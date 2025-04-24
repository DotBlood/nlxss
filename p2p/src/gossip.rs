use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::time::{interval, Interval};
use utils::headers::{Packet, PacketHeader, PacketOption, PacketType};
use utils::i2p::i2np::I2npMessage;
use utils::i2p::i2p_netdb::{NetDb, NetDbError};
use utils::i2p::types::TransportProtocol;
use utils::i2p::{NodeId, RouterInfo};
use utils::net::{Network, NetworkError};

#[derive(Error, Debug)]
pub enum GossipError {
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),
    #[error("NetDb error: {0}")]
    NetDb(#[from] NetDbError),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReputationUpdate {
    pub node_id: NodeId,
    pub reputation: i32,
    pub timestamp: u64,
}

pub struct GossipProtocol {
    netdb: NetDb,
    network: Network,
    interval: Interval,
    mac_key: [u8; 32], // Stub: derive from tunnel or crypto
}

impl GossipProtocol {
    pub async fn new(netdb: NetDb, network: Network) -> Result<Self, GossipError> {
        let interval = interval(Duration::from_secs(60)); // Отправка каждые 60 секунд
        Ok(GossipProtocol {
            netdb,
            network,
            interval,
            mac_key: [0u8; 32], // Stub
        })
    }

    pub async fn run(&mut self) -> Result<(), GossipError> {
        loop {
            self.interval.tick().await;
            self.broadcast_reputation().await?;
            self.process_incoming().await?;
        }
    }

    async fn broadcast_reputation(&mut self) -> Result<(), GossipError> {
        let nodes = self
            .netdb
            .find_closest_nodes(&self.netdb.local_id(), 20, false);
        let updates: Vec<ReputationUpdate> = self
            .netdb
            .nodes
            .iter()
            .map(|(node_id, info)| ReputationUpdate {
                node_id: node_id.clone(),
                reputation: info.capabilities as i32, // capabilities вместо reputation
                timestamp: SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            })
            .collect();

        for node in nodes {
            let message = I2npMessage::DatabaseStore {
                node_id: self.netdb.local_id().clone(),
                router_info: RouterInfo {
                    node_id: self.netdb.local_id().clone(),
                    transports: node.transports.clone(),
                    last_seen_secs: 0,
                    reputation: node.reputation,
                    capabilities: node.capabilities,
                },
            };

            let payload = message
                .serialize()
                .map_err(|e| GossipError::Serialization(e.to_string()))?;
            let packet = Packet::new(
                PacketHeader::new(
                    PacketType::I2np,
                    0,
                    payload.len(),
                    0,
                    rand::random(),
                    vec![PacketOption::AddressI2p(format!(
                        "{}.b32.i2p",
                        hex::encode(node.node_id.0)
                    ))],
                )
                .map_err(|e| GossipError::Crypto(e.to_string()))?,
                payload,
                &self.mac_key,
            )
            .map_err(|e| GossipError::Crypto(e.to_string()))?;

            // Исправить вызов packet.to_bytes():
            let packet_bytes = packet.to_bytes();
            // Исправить получение адреса из TransportProtocol
            let addr = match &node.transports[0] {
                TransportProtocol::Ntcp2 { address } => *address,
                TransportProtocol::Ssu { address } => *address,
            };
            // Использовать addr вместо node.address
            self.network.send_packet(&packet_bytes, addr).await?;

            // Исправить логирование: использовать addr вместо node.address
            Self::log_event(
                "Reputation broadcast",
                json!({
                    "to": addr.to_string(),
                    "nodes": updates.len()
                }),
            );
        }
        Ok(())
    }

    async fn process_incoming(&mut self) -> Result<(), GossipError> {
        match self.network.receive_packet().await {
            Ok((data, addr)) => {
                let mut bytes = Bytes::from(data);
                if let Ok(packet) = Packet::parse(&mut bytes, &self.mac_key) {
                    if packet.header.packet_type == PacketType::I2np {
                        if let Ok(message) = I2npMessage::from_packet(&packet) {
                            // Исправить pattern matching для I2npMessage::DatabaseStore
                            if let I2npMessage::DatabaseStore {
                                node_id,
                                router_info,
                            } = message
                            {
                                self.netdb
                                    .store_router_info(router_info.clone())
                                    .map_err(|e| GossipError::NetDb(e))?;
                                Self::log_event(
                                    "Reputation update received",
                                    json!({
                                        "from": addr.to_string(),
                                        "node_id": hex::encode(node_id.0),
                                        "reputation": router_info.capabilities
                                    }),
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                log::error!("Gossip receive error: {}", e);
            }
        }
        Ok(())
    }

    fn log_event(event: &str, details: serde_json::Value) {
        let log_entry = json!({
            "timestamp": SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "event": event,
            "details": details
        });
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("F:\\nlxss\\logs\\res.json")
            .expect("Failed to open log file");
        writeln!(file, "{}", log_entry).expect("Failed to write to log file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use utils::{i2p::i2p_crypto::I2pCrypto, net::NetworkConfig};

    #[tokio::test]
    async fn test_gossip_broadcast() {
        let crypto = I2pCrypto::new();
        let addr = "127.0.0.1:4570".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        // Populate NetDb
        for i in 0..5 {
            let node_id = NodeId([i as u8; 20]);
            netdb
                .store_router_info(RouterInfo {
                    node_id,
                    transports: vec![TransportProtocol::Ntcp2 {
                        address: format!("127.0.0.1:{}", 4571 + i).parse().unwrap(),
                    }],
                    last_seen_secs: 0,
                    reputation: 0,
                    capabilities: 0x03,
                })
                .unwrap();
        }

        let network = Network::new(addr, NetworkConfig::default()).await.unwrap();
        let mut gossip = GossipProtocol::new(netdb, network).await.unwrap();

        // Test broadcast
        gossip.broadcast_reputation().await.unwrap();

        // Check logs
        let logs = std::fs::read_to_string("F:\\nlxss\\logs\\res.json").unwrap();
        assert!(logs.contains("Reputation broadcast"));
    }
}
