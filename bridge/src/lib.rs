use crate::utils::crypto::{SessionKeys, generate_x25519_keypair, derive_session_keys};
use crate::utils::headers::{Packet, PacketHeader, PacketOption, PacketType};
use crate::utils::i2p::crypto::I2pCrypto;
use crate::utils::i2p::netdb::{NetDb, RouterInfo};
use crate::utils::i2p::tunnels::Tunnel;
use crate::utils::net::{Network, NetworkConfig};
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::time::Instant;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum BridgeError {
    #[error("Network error: {0}")]
    Network(#[from] crate::utils::net::NetworkError),
    #[error("Tunnel error: {0}")]
    Tunnel(#[from] crate::utils::i2p::tunnels::TunnelError),
    #[error("Crypto error: {0}")]
    Crypto(String),
}

pub struct Bridge {
    network: Network,
    tunnel: Tunnel,
    keys: SessionKeys,
    next_hop: String, // .b32.i2p адрес следующего узла
}

impl Bridge {
    pub async fn new(addr: SocketAddr, next_hop: &str) -> Result<Self, BridgeError> {
        let i2p_crypto = I2pCrypto::new();
        let netdb = NetDb::new(&i2p_crypto);
        let network_config = NetworkConfig::default();
        let network = Network::new(network_config, netdb, i2p_crypto.clone(), addr).await
            .map_err(BridgeError::Network)?;
        let tunnel = Tunnel::new(&network.netdb, i2p_crypto, 3)?;

        let (secret, public) = generate_x25519_keypair();
        let shared_secret = derive_session_keys(&secret.diffie_hellman(&public).to_bytes());
        
        Ok(Bridge {
            network,
            tunnel,
            keys: shared_secret,
            next_hop: next_hop.to_string(),
        })
    }

    pub async fn start(&mut self) -> Result<(), BridgeError> {
        // Регистрация в NetDB
        let router_info = RouterInfo {
            node_id: self.network.netdb.local_id.clone(),
            address: "127.0.0.1:443".parse().unwrap(),
            public_key: vec![], // Заполнить реальным ключом
            last_seen: Instant::now(),
        };
        self.network.netdb.store_router_info(router_info)
            .map_err(|e| BridgeError::Crypto(e.to_string()))?;

        loop {
            if let Some((packet, _addr)) = self.network.receive_packet().await {
                match packet.header.packet_type {
                    PacketType::Shutdown => {
                        log::info!("Bridge received shutdown signal");
                        return Err(BridgeError::Network(crate::utils::net::NetworkError::Shutdown));
                    }
                    PacketType::DataTCP | PacketType::DataUDP => {
                        // Снимаем слой шифрования
                        let decrypted = self.tunnel.decrypt_layer(&packet.payload, 0)?;
                        let mut forwarded_packet = packet.clone();
                        forwarded_packet.payload = Bytes::from(decrypted);
                        self.network.send_packet(
                            forwarded_packet,
                            &self.keys,
                            &self.next_hop,
                        ).await?;
                    }
                    _ => log::warn!("Unsupported packet type: {:?}", packet.header.packet_type),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bridge_creation() {
        let addr = "127.0.0.1:0".parse().unwrap();
        let bridge = Bridge::new(addr, "test.b32.i2p").await;
        assert!(bridge.is_ok());
    }
}