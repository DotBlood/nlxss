use headers::{self, Packet, PacketError, PacketHeader, PacketOption, PacketType};

use crate::crypto::{
    calculate_pow_difficulty, compute_pow, decrypt_aes_gcm, encrypt_aes_gcm, poly1305_mac,
    verify_poly1305_mac, verify_pow, SessionKeys,
};
use crate::i2p::crypto::I2pCrypto;
use crate::i2p::netdb::{NetDb, RouterInfo};
use crate::i2p::transport::Ntcp2;
use crate::i2p::tunnels::Tunnel;
use bytes::{Bytes, BytesMut};
use rand::RngCore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[derive(Error, Debug)]
pub enum NetworkError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Tunnel error: {0}")]
    Tunnel(#[from] crate::utils::i2p::tunnels::TunnelError),
    #[error("Transport error: {0}")]
    Transport(#[from] crate::utils::i2p::transport::TransportError),
    #[error("Packet error: {0}")]
    Packet(#[from] PacketError),
    #[error("Rate limit exceeded for {0}")]
    RateLimitExceeded(SocketAddr),
    #[error("Shutdown received")]
    Shutdown,
    #[error("Invalid PoW")]
    InvalidPoW,
}

#[derive(Debug, Clone)]
pub struct NetworkConfig {
    pub port: u16,
    pub rate_limit: usize,
    pub pow_difficulty: usize, // Добавлено
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            port: 443,
            rate_limit: 1000,
            pow_difficulty: 2, // Требуем 2 ведущих нуля
        }
    }
}

pub struct Network {
    socket: UdpSocket,
    config: NetworkConfig,
    rate_limits: HashMap<SocketAddr, (usize, Instant)>,
    packet_tx: mpsc::Sender<(Packet, String)>, // .b32.i2p адрес
    packet_rx: mpsc::Receiver<(Packet, String)>,
    netdb: NetDb,
    tunnel: Tunnel,
    ntcp2: Ntcp2,
    shutdown: bool,
}

impl Network {
    pub async fn new(
        config: NetworkConfig,
        netdb: NetDb,
        crypto: crate::utils::i2p::crypto::I2pCrypto,
        addr: SocketAddr,
    ) -> Result<Self, NetworkError> {
        let socket = UdpSocket::bind(format!("0.0.0.0:{}", config.port)).await?;
        let (packet_tx, packet_rx) = mpsc::channel(100);
        let tunnel = Tunnel::new(&netdb, crypto, 3)?;
        let ntcp2 = Ntcp2::new(addr).await?;
        Ok(Network {
            socket,
            config,
            rate_limits: HashMap::new(),
            packet_tx,
            packet_rx,
            netdb,
            tunnel,
            ntcp2,
            shutdown: false,
        })
    }

    fn check_rate_limit(&mut self, addr: SocketAddr) -> Result<(), NetworkError> {
        let now = Instant::now();
        let entry = self.rate_limits.entry(addr).or_insert((0, now));
        if now.duration_since(entry.1) >= Duration::from_secs(1) {
            *entry = (0, now);
        }
        if entry.0 >= self.config.rate_limit {
            return Err(NetworkError::RateLimitExceeded(addr));
        }
        entry.0 += 1;
        Ok(())
    }

    pub async fn send_packet(
        &mut self,
        packet: Packet,
        keys: &SessionKeys,
        dest: &str, // .b32.i2p адрес
    ) -> Result<(), NetworkError> {
        if self.shutdown {
            return Err(NetworkError::Shutdown);
        }
        let mut buf = BytesMut::new();
        let encrypted_payload = encrypt_aes_gcm(
            &keys.enc_key,
            &packet.header.nonce,
            &packet.payload,
            b"vpn-header",
        )
        .map_err(|e| NetworkError::Packet(PacketError::InvalidLength(0)))?;
        let mut new_packet = packet.clone();
        new_packet.payload = encrypted_payload;
        new_packet.write(&mut buf);
        self.tunnel.send_data(&buf).await?;
        Ok(())
    }

    pub async fn start(&mut self, keys: SessionKeys) -> Result<(), NetworkError> {
        let mut buf = BytesMut::with_capacity(1500);
        let aad = b"vpn-header";

        loop {
            if self.shutdown {
                return Err(NetworkError::Shutdown);
            }

            buf.clear();
            let (len, addr) = self.socket.recv_from(&mut buf).await?;
            if len == 0 {
                continue;
            }
            buf.truncate(len);

            if let Err(e) = self.check_rate_limit(addr) {
                log::warn!("Rate limit error: {}", e);
                continue;
            }

            let mut bytes = buf.freeze();
            let packet = match Packet::parse(&mut bytes) {
                Ok(p) => p,
                Err(e) => {
                    log::warn!("Failed to parse packet from {}: {}", addr, e);
                    continue;
                }
            };

            if packet.header.packet_type == PacketType::Shutdown {
                log::info!("Received shutdown signal from {}", addr);
                self.shutdown = true;
                return Err(NetworkError::Shutdown);
            }

            // Проверка PoW
            let pow = packet.header.options.iter().find_map(|opt| {
                if let PacketOption::ProofOfWork(pow) = opt {
                    Some(pow)
                } else {
                    None
                }
            });
            if let Some(pow) = pow {
                let mut pow_data = BytesMut::new();
                packet.header.write(&mut pow_data);
                pow_data.put_slice(&packet.payload);
                if verify_pow(&pow_data, pow, self.config.pow_difficulty).is_err() {
                    log::warn!("Invalid PoW from {}", addr);
                    continue;
                }
            } else {
                log::warn!("Missing PoW from {}", addr);
                continue;
            }

            let mut mac_data = BytesMut::new();
            packet.header.write(&mut mac_data);
            mac_data.put_slice(&packet.payload);
            if let Err(e) = verify_poly1305_mac(&keys.mac_key, &mac_data, &packet.mac) {
                log::warn!("Invalid MAC from {}: {}", addr, e);
                continue;
            }

            let decrypted_payload =
                match decrypt_aes_gcm(&keys.enc_key, &packet.header.nonce, &packet.payload, aad) {
                    Ok(p) => p,
                    Err(e) => {
                        log::warn!("Failed to decrypt packet from {}: {}", addr, e);
                        continue;
                    }
                };

            let final_packet = Packet {
                header: packet.header,
                payload: decrypted_payload,
                mac: packet.mac,
            };

            if let Err(e) = self.packet_tx.send((final_packet, addr.to_string())).await {
                log::error!("Failed to send packet to channel: {}", e);
            }
        }
    }

    pub async fn receive_packet(&mut self) -> Option<(Packet, String)> {
        self.packet_rx.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::crypto::{compute_pow, derive_session_keys, generate_x25519_keypair};

    #[tokio::test]
    async fn test_network_pow() {
        let config = NetworkConfig {
            port: 0,
            rate_limit: 2,
            pow_difficulty: 2,
        };
        let crypto = I2pCrypto::new();
        let netdb = NetDb::new(&crypto);
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut network = Network::new(config, netdb, crypto, addr).await.unwrap();
        let (secret, public) = generate_x25519_keypair();
        let shared_secret = derive_session_keys(&secret.diffie_hellman(&public).to_bytes());

        let mut header =
            PacketHeader::new(PacketType::DataTCP, 0, 0, 0, [1u8; 12], vec![]).unwrap();
        let mut pow_data = BytesMut::new();
        header.write(&mut pow_data);
        let pow = compute_pow(&pow_data, network.config.pow_difficulty);
        header.options.push(PacketOption::ProofOfWork(pow));

        let packet = Packet::new(header, Bytes::new(), [0u8; 16]).unwrap();

        // Тест отправки пакета с корректным PoW
        let result = network
            .send_packet(packet, &shared_secret, "test.b32.i2p")
            .await;
        assert!(result.is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2p::crypto::I2pCrypto;

    #[tokio::test]
    async fn test_network_shutdown() {
        let config = NetworkConfig::default();
        let crypto = I2pCrypto::new();
        let netdb = NetDb::new(&crypto);
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut network = Network::new(config, netdb, crypto, addr).await.unwrap();
        network.shutdown = true;
        let (secret, public) = generate_x25519_keypair();
        let shared_secret = derive_session_keys(&secret.diffie_hellman(&public).to_bytes());
        let packet = Packet::new(
            PacketHeader::new(PacketType::DataTCP, 0, 0, 0, [1u8; 12], vec![]).unwrap(),
            Bytes::new(),
            [0u8; 16],
        )
        .unwrap();
        let result = network
            .send_packet(packet, &shared_secret, "test.b32.i2p")
            .await;
        assert!(matches!(result, Err(NetworkError::Shutdown)));
    }
}
