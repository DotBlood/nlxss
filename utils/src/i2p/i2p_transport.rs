use crate::crypto::{
    decrypt_aes_gcm, derive_session_keys, derive_shared_secret, encrypt_aes_gcm,
    generate_x25519_keypair, CryptoError, SessionKeys,
};
use crate::headers::{Packet, PacketHeader, PacketOption, PacketType};
use crate::i2p::i2p_crypto::ElGamalKeypair;
use base32;
use bytes::BufMut;
use bytes::{Bytes, BytesMut};
use tokio::time::{timeout, Duration};

use crate::i2p::i2p_crypto::I2pCrypto;
use crate::i2p::i2p_netdb::NetDb;
use crate::i2p::i2p_netdb::RouterInfo;
use crate::i2p::types::NodeId;
use crate::net::Network;
use rand::seq::SliceRandom;
use std::net::SocketAddr;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TunnelError {
    #[error("No nodes available")]
    NoNodes,
    #[error("Invalid hop index: {0}")]
    InvalidHop(usize),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Network error: {0}")]
    Network(#[from] crate::net::NetworkError),
    #[error("Session establishment failed")]
    SessionFailed,
    #[error("Timeout")]
    Timeout,
    #[error("Packet error: {0}")]
    Packet(#[from] crate::headers::PacketError),
}

pub struct Tunnel {
    id: u32,
    nodes: Vec<RouterInfo>,
    session_keys: Vec<SessionKeys>,
    network: Network,
}

impl Tunnel {
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn session_keys(&self) -> &Vec<SessionKeys> {
        &self.session_keys
    }
    pub async fn new(
        netdb: &NetDb,
        crypto: I2pCrypto,
        mut network: Network,
        hop_count: usize,
        local_id: NodeId, // Added local_id
    ) -> Result<Self, TunnelError> {
        let mut nodes = netdb.find_closest_nodes(&local_id, hop_count + 10, true);
        nodes.retain(|node| node.reputation > 0 && node.capabilities & 0x03 != 0);
        if nodes.len() < hop_count {
            return Err(TunnelError::NoNodes);
        }
        let mut nodes = nodes;
        nodes.shuffle(&mut rand::thread_rng());
        nodes.truncate(hop_count);

        let mut session_keys = Vec::new();
        for node in &nodes {
            let keys = Self::establish_session(&crypto, &mut network, node).await?;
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
        network: &mut Network,
        node: &RouterInfo,
    ) -> Result<SessionKeys, TunnelError> {
        let (secret, public) = generate_x25519_keypair(); // Use imported function
        let elgamal_keypair = ElGamalKeypair::new();

        let addr = node.ntcp2_address().ok_or(TunnelError::SessionFailed)?; // Use ntcp2_address

        let auth_packet = Self::create_auth_packet(crypto, &elgamal_keypair, &public, node)?;
        network.send_packet(&auth_packet.to_bytes(), addr).await?; // Use to_bytes()

        let (response_bytes, _) = timeout(Duration::from_secs(5), network.receive_packet())
            .await
            .map_err(|_| TunnelError::Timeout)??;

        // TODO: Derive the correct MAC key based on handshake context
        let dummy_mac_key = [0u8; 32];
        let mut response_buf = response_bytes.clone();
        let response_packet = Packet::parse(&mut response_buf, &dummy_mac_key)?; // Use Packet::parse

        if response_packet.header.packet_type != PacketType::Ack {
            return Err(TunnelError::SessionFailed);
        }

        let peer_pub_bytes = response_packet.payload;
        let peer_pub_array: [u8; 32] = peer_pub_bytes
            .as_ref()
            .try_into()
            .map_err(|_| TunnelError::SessionFailed)?;

        let peer_pub = x25519_dalek::PublicKey::from(peer_pub_array);
        let shared_secret = derive_shared_secret(&secret, &peer_pub); // Use imported function
        Ok(derive_session_keys(&shared_secret)) // Use imported function
    }

    fn create_auth_packet(
        crypto: &I2pCrypto,
        elgamal_keypair: &ElGamalKeypair,
        public_key: &x25519_dalek::PublicKey,
        node: &RouterInfo,
    ) -> Result<Packet, TunnelError> {
        let uuid = crypto.generate_node_id();
        let pow = crate::i2p::i2p_crypto::compute_pow(&uuid, 12)
            .map_err(|e| TunnelError::Crypto(CryptoError::Encryption(e.to_string())))?;
        // Use the public part of the ElGamal keypair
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
        ];

        let mut payload_bytes = BytesMut::new();
        payload_bytes.put_slice(public_key.as_bytes());
        payload_bytes.put_slice(&elgamal_pub_bytes);
        let payload = payload_bytes.freeze();

        let header = PacketHeader::new(
            PacketType::Auth,
            0,
            payload.len(),
            0,
            rand::random(),
            options,
        )?;

        // TODO: Derive the correct MAC key based on handshake context
        let dummy_mac_key = [0u8; 32];
        Packet::new(header, payload, &dummy_mac_key).map_err(TunnelError::from) // Use TunnelError::from
    }

    pub async fn send_data(&self, data: &[u8]) -> Result<Bytes, TunnelError> {
        let mut payload = Bytes::from(data.to_vec());
        let mut next_hop_addr: Option<SocketAddr> = None; // Explicit type SocketAddr

        for (keys, node) in self.session_keys.iter().zip(self.nodes.iter()).rev() {
            let mut layer = BytesMut::new();
            if let Some(addr) = next_hop_addr {
                let addr_str = addr.to_string();
                layer.put_slice(addr_str.as_bytes());
                layer.put_u8(0); // Delimiter
            }
            layer.put_slice(&payload);

            let nonce = rand::random::<[u8; 12]>();
            let encrypted = encrypt_aes_gcm(&keys.enc_key, &nonce, &layer, &[])?;

            let mut new_payload = BytesMut::new();
            new_payload.put_slice(&nonce);
            new_payload.put_slice(&encrypted);
            payload = new_payload.freeze();

            next_hop_addr = node.ntcp2_address();
            if next_hop_addr.is_none() {
                return Err(TunnelError::SessionFailed);
            }
        }

        let final_addr = next_hop_addr.ok_or(TunnelError::SessionFailed)?;

        let packet =
            Self::create_data_packet(self.id, &payload, final_addr, &self.session_keys[0].mac_key)?;

        // Send packet using its bytes
        self.network
            .send_packet(&packet.to_bytes(), final_addr)
            .await?;
        Ok(payload)
    }

    fn create_data_packet(
        id: u32,
        payload: &Bytes,
        next_hop: SocketAddr,
        mac_key: &[u8; 32],
    ) -> Result<Packet, TunnelError> {
        let addr_option = match next_hop.ip() {
            // Use next_hop directly
            std::net::IpAddr::V4(ipv4) => PacketOption::AddressIpv4(ipv4.octets()),
            std::net::IpAddr::V6(ipv6) => PacketOption::AddressIpv6(ipv6.octets()),
        };
        let options = vec![addr_option];

        let header = PacketHeader::new(
            PacketType::DataTCP,
            id,
            payload.len(),
            0,
            rand::random(),
            options,
        )?;
        Packet::new(header, payload.clone(), mac_key).map_err(TunnelError::from)
        // Use TunnelError::from
    }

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
            return Err(TunnelError::Crypto(CryptoError::Decryption(
                "Data too short for nonce".to_string(),
            )));
        }
        let nonce: [u8; 12] = data[..12].try_into().map_err(|_| {
            TunnelError::Crypto(CryptoError::Decryption("Invalid nonce length".to_string()))
        })?;
        let ciphertext = &data[12..];

        let decrypted_vec = decrypt_aes_gcm(&keys.enc_key, &nonce, ciphertext, &[])?;
        let decrypted = Bytes::from(decrypted_vec);

        if hop_index == self.nodes.len() - 1 {
            Ok((decrypted, None))
        } else {
            let delimiter_pos = decrypted.iter().position(|&b| b == 0);
            if let Some(pos) = delimiter_pos {
                let addr_bytes = &decrypted[..pos];
                let payload_bytes = decrypted.slice(pos + 1..);

                let addr_str = String::from_utf8(addr_bytes.to_vec()).map_err(|_| {
                    TunnelError::Crypto(CryptoError::Decryption(
                        "Invalid UTF-8 in next hop address".to_string(),
                    ))
                })?;
                let next_hop_addr: SocketAddr = addr_str.parse().map_err(|_| {
                    TunnelError::Crypto(CryptoError::Decryption(
                        "Invalid next hop address format".to_string(),
                    ))
                })?;

                Ok((payload_bytes, Some(next_hop_addr)))
            } else {
                Err(TunnelError::Crypto(CryptoError::Decryption(
                    "Missing delimiter for next hop address".to_string(),
                )))
            }
        }
    }
}
