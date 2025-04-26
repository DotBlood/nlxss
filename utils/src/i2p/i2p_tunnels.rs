use crate::crypto::{
    decrypt_aes_gcm, derive_session_keys, derive_shared_secret, encrypt_aes_gcm,
    generate_x25519_keypair, SessionKeys,
};
use crate::headers::{Packet, PacketHeader, PacketOption, PacketType};
use crate::i2p::i2p_crypto::ElGamalKeypair;
use crate::i2p::i2p_crypto::I2pCrypto;
use crate::i2p::i2p_netdb::NetDb;
use crate::i2p::i2p_netdb::RouterInfo;
use crate::i2p::types::TransportProtocol;
use crate::net::Network;
use base32;
use bytes::BufMut;
use bytes::{Bytes, BytesMut};
use rand::seq::SliceRandom;
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration};

#[derive(Error, Debug)]
pub enum TunnelError {
    #[error("No nodes available")]
    NoNodes,
    #[error("Invalid hop index: {0}")]
    InvalidHop(usize),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Network error: {0}")]
    Network(String),
    #[error("Session establishment failed")]
    SessionFailed,
    #[error("Timeout")]
    Timeout,
    #[error("Packet error: {0}")]
    Packet(String),
}

pub struct Tunnel {
    id: u32,
    nodes: Vec<RouterInfo>,
    session_keys: Vec<SessionKeys>,
    network: Arc<Mutex<Network>>,
}

impl RouterInfo {
    /// Returns the first NTCP2 address if available.
    pub fn ntcp2_address(&self) -> Option<std::net::SocketAddr> {
        for transport in &self.transports {
            if let TransportProtocol::Ntcp2 { address } = transport {
                return Some(*address);
            }
        }
        None
    }
}

impl Tunnel {
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn session_keys(&self) -> &[SessionKeys] {
        &self.session_keys
    }

    pub async fn new(
        netdb: &NetDb,
        crypto: I2pCrypto,
        network: Arc<Mutex<Network>>,
        hop_count: usize,
    ) -> Result<Self, TunnelError> {
        let local_id = netdb.local_id().clone();
        let nodes = netdb
            .find_closest_nodes(&local_id, hop_count + 10, true)
            .into_iter()
            .filter(|node| node.reputation > 0 && (node.capabilities & 0x07) != 0)
            .collect::<Vec<_>>();
        if nodes.len() < hop_count {
            return Err(TunnelError::NoNodes);
        }
        let mut nodes = nodes;
        nodes.shuffle(&mut rand::thread_rng());
        nodes.truncate(hop_count);

        // Establish sessions and derive session keys
        let mut session_keys = Vec::new();
        for node in &nodes {
            let keys = Self::establish_session(&crypto, &network, node).await?;
            session_keys.push(keys);
        }

        Ok(Tunnel {
            id: rand::random(),
            nodes,
            session_keys,
            network,
        })
    }

    async fn establish_session(
        crypto: &I2pCrypto,
        network: &Arc<Mutex<Network>>,
        node: &RouterInfo,
    ) -> Result<SessionKeys, TunnelError> {
        let (secret, public) = generate_x25519_keypair();
        let elgamal_keypair = ElGamalKeypair::new();
        let addr = node.ntcp2_address().ok_or(TunnelError::SessionFailed)?;
        let auth_packet = Self::create_auth_packet(crypto, &elgamal_keypair, &public, node)?;
        {
            let network = network.lock().await;
            network
                .send_packet(&auth_packet.to_bytes(), addr)
                .await
                .map_err(|e| TunnelError::Network(e.to_string()))?;
            let (response_bytes, _) = timeout(Duration::from_secs(5), network.receive_packet())
                .await
                .map_err(|_| TunnelError::Timeout)?
                .map_err(|e| TunnelError::Network(e.to_string()))?;
            let dummy_mac_key = [0u8; 32];
            let mut response_buf = response_bytes.clone();
            let response_packet = crate::headers::Packet::parse(&mut response_buf, &dummy_mac_key)
                .map_err(|e| TunnelError::Packet(e.to_string()))?;
            if response_packet.header.packet_type != PacketType::Ack {
                return Err(TunnelError::SessionFailed);
            }
            let peer_pub_bytes = response_packet.payload;
            let peer_pub_array: [u8; 32] = peer_pub_bytes
                .as_ref()
                .try_into()
                .map_err(|_| TunnelError::SessionFailed)?;
            let peer_pub = x25519_dalek::PublicKey::from(peer_pub_array);
            let shared_secret = derive_shared_secret(&secret, &peer_pub);
            return Ok(derive_session_keys(&shared_secret));
        }
    }

    fn create_auth_packet(
        crypto: &I2pCrypto,
        elgamal_keypair: &ElGamalKeypair, // Use the passed keypair
        public_key: &x25519_dalek::PublicKey,
        node: &RouterInfo,
    ) -> Result<Packet, TunnelError> {
        let uuid = crypto.generate_node_id(); // Assuming this is correct
        let pow = crate::i2p::i2p_crypto::compute_pow(&uuid, 12)
            .map_err(|e| TunnelError::Crypto(e.to_string()))?; // Map error to TunnelError
        let elgamal_pub_bytes = elgamal_keypair.public.to_bytes_be(); // Use .public

        let options = vec![
            PacketOption::ProofOfWork(pow),
            // Assuming AddressI2p takes String, construct it correctly
            PacketOption::AddressI2p(format!(
                "{}.b32.i2p",
                base32::encode(
                    base32::Alphabet::RFC4648 { padding: false },
                    &node.node_id.0
                )
            )),
            // Add ElGamal public key as an option (assuming a custom option type or encoding)
            // For now, let's assume it's part of the payload or another option type is defined
        ];

        // Payload includes X25519 public key and potentially ElGamal public key
        let mut payload_bytes = BytesMut::new();
        payload_bytes.put_slice(public_key.as_bytes());
        payload_bytes.put_slice(&elgamal_pub_bytes); // Add ElGamal public key bytes
        let payload = payload_bytes.freeze();

        let header = PacketHeader::new(
            PacketType::Auth,
            0, // Session ID for Auth?
            payload.len(),
            0,              // Flags
            rand::random(), // Nonce
            options,
        )
        .map_err(|e| TunnelError::Packet(e.to_string()))?;

        // TODO: Derive the correct MAC key based on handshake context
        let dummy_mac_key = [0u8; 32];
        Packet::new(header, payload, &dummy_mac_key).map_err(|e| TunnelError::Packet(e.to_string()))
    }

    /// Sends data through the tunnel with multi-layered encryption
    pub async fn send_data(&self, data: &[u8]) -> Result<Bytes, TunnelError> {
        let mut payload = Bytes::from(data.to_vec());
        let mut next_hop_addr: Option<SocketAddr> = None; // Explicit type SocketAddr

        // Apply layered encryption in reverse order
        for (keys, node) in self.session_keys.iter().zip(self.nodes.iter()).rev() {
            let mut layer = BytesMut::new();
            // Prepend next hop address if not the last hop
            if let Some(addr) = next_hop_addr {
                let addr_str = addr.to_string();
                layer.put_slice(addr_str.as_bytes());
                layer.put_u8(0); // Delimiter
            }
            layer.put_slice(&payload); // Append current payload

            let nonce = rand::random::<[u8; 12]>();
            // Encrypt layer: encrypt_aes_gcm(key: &[u8; 32], nonce: &[u8; 12], data: &[u8], aad: &[u8])
            let encrypted = encrypt_aes_gcm(&keys.enc_key, &nonce, &layer, &[])
                .map_err(|e| TunnelError::Crypto(e.to_string()))?; // Pass aad as empty slice

            let mut new_payload = BytesMut::new();
            new_payload.put_slice(&nonce);
            new_payload.put_slice(&encrypted);
            payload = new_payload.freeze();

            // Update next_hop_addr for the *next* iteration (previous node in the path)
            next_hop_addr = node.ntcp2_address(); // Get Option<SocketAddr>
            if next_hop_addr.is_none() {
                // Handle case where node doesn't support NTCP2
                return Err(TunnelError::SessionFailed); // Or a more specific error
            }
        }

        // Ensure there is a final next_hop_addr (the first node in the tunnel)
        let final_addr = next_hop_addr.ok_or(TunnelError::SessionFailed)?;

        // Create the final data packet
        let packet = Self::create_data_packet(
            self.id,
            &payload,
            final_addr,                    // Use the determined address
            &self.session_keys[0].mac_key, // Use MAC key of the first hop
        )?;

        let network = self.network.lock().await;
        // Send the packet to the first hop
        network
            .send_packet(&packet.to_bytes(), final_addr)
            .await
            .map_err(|e| TunnelError::Network(e.to_string()))?; // Use packet.to_bytes()
        Ok(payload) // Return the final encrypted payload sent
    }

    /// Creates a DataTCP packet
    fn create_data_packet(
        id: u32,
        payload: &Bytes,
        next_hop: SocketAddr, // Type is SocketAddr
        mac_key: &[u8; 32],
    ) -> Result<Packet, TunnelError> {
        // Create AddressIpv4/Ipv6 option based on SocketAddr
        let addr_option = match next_hop.ip() {
            std::net::IpAddr::V4(ipv4) => PacketOption::AddressIpv4(ipv4.octets()),
            std::net::IpAddr::V6(ipv6) => PacketOption::AddressIpv6(ipv6.octets()),
        };
        let options = vec![addr_option];

        let header = PacketHeader::new(
            PacketType::DataTCP, // Or DataUDP depending on context
            id,
            payload.len(),
            0,              // Flags
            rand::random(), // Nonce
            options,
        )
        .map_err(|e| TunnelError::Packet(e.to_string()))?;
        Packet::new(header, payload.clone(), mac_key)
            .map_err(|e| TunnelError::Packet(e.to_string()))
    }

    /// Decrypts one layer of the tunnel data
    pub fn decrypt_layer(
        &self,
        data: &[u8],
        hop_index: usize,
    ) -> Result<(Bytes, Option<SocketAddr>), TunnelError> {
        let keys = self
            .session_keys
            .get(hop_index)
            .ok_or(TunnelError::InvalidHop(hop_index))?;

        if data.len() < 12 {
            return Err(TunnelError::Crypto("Data too short for nonce".to_string()));
        }
        let nonce: [u8; 12] = data[..12]
            .try_into()
            .map_err(|_| TunnelError::Crypto("Invalid nonce length".to_string()))?;
        let ciphertext = &data[12..];

        let decrypted_vec = decrypt_aes_gcm(&keys.enc_key, &nonce, ciphertext, &[])
            .map_err(|e| TunnelError::Crypto(e.to_string()))?;
        let decrypted = Bytes::from(decrypted_vec);

        // Check if this is the final hop
        if hop_index == self.nodes.len() - 1 {
            // Final hop, no next address expected
            Ok((decrypted, None))
        } else {
            // Intermediate hop, extract next address and payload
            let delimiter_pos = decrypted.iter().position(|&b| b == 0);
            if let Some(pos) = delimiter_pos {
                let addr_bytes = &decrypted[..pos];
                let payload_bytes = decrypted.slice(pos + 1..);

                let addr_str = String::from_utf8(addr_bytes.to_vec()).map_err(|_| {
                    TunnelError::Crypto("Invalid UTF-8 in next hop address".to_string())
                })?;
                let next_hop_addr: SocketAddr = addr_str.parse().map_err(|_| {
                    TunnelError::Crypto("Invalid next hop address format".to_string())
                })?;

                Ok((payload_bytes, Some(next_hop_addr)))
            } else {
                Err(TunnelError::Crypto(
                    "Missing delimiter for next hop address".to_string(),
                ))
            }
        }
    }
}
