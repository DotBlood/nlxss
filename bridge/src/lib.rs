use bytes::Bytes;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;
use thiserror::Error;
use utils::config::Config;
use utils::headers::{Packet, PacketType};
use utils::i2p::i2np::I2npMessage;
use utils::i2p::i2p_crypto::I2pCrypto;
use utils::i2p::i2p_netdb::NetDb;
use utils::i2p::i2p_sam::SamClient;
use utils::i2p::i2p_tunnels::{Tunnel, TunnelError};
use utils::i2p::{NodeId, RouterInfo};
use utils::net::{Network, NetworkConfig, NetworkError};

#[derive(Error, Debug)]
pub enum BridgeError {
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),
    #[error("Tunnel error: {0}")]
    Tunnel(#[from] TunnelError),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("NetDb error: {0}")]
    NetDb(String),
    #[error("SAM error: {0}")]
    Sam(String),
}

pub struct Bridge {
    network: Arc<tokio::sync::Mutex<Network>>,
    tunnel: Tunnel,
    netdb: NetDb,
    #[allow(dead_code)]
    crypto: I2pCrypto,
    #[allow(dead_code)]
    next_hop: String,
    #[allow(dead_code)]
    sam_client: Option<SamClient>,
}

impl Bridge {
    pub async fn new(
        _addr: SocketAddr,
        _next_hop: &str,
        use_sam: bool,
    ) -> Result<Self, BridgeError> {
        let config = Config::from_env();
        let addr = config.bridge_addr;
        let sam_addr = config.sam_addr;
        let crypto = I2pCrypto::new();
        let mut netdb = NetDb::new(&crypto, addr)
            .await
            .map_err(|e| BridgeError::NetDb(e.to_string()))?;

        // Регистрация узла в NetDb
        let router_info = RouterInfo {
            node_id: NodeId(crypto.generate_node_id()),
            transports: vec![utils::i2p::TransportProtocol::Ntcp2 { address: addr }],
            last_seen_secs: 0,
            reputation: 0,
            capabilities: 0x03,
        };
        netdb
            .store_router_info(router_info.clone())
            .map_err(|e| BridgeError::NetDb(e.to_string()))?;

        let network_config = NetworkConfig::default();
        let network = Arc::new(tokio::sync::Mutex::new(
            Network::new(addr, network_config)
                .await
                .map_err(BridgeError::Network)?,
        ));

        // Создание туннеля
        // Передаём Arc<Mutex<Network>> вместо &Network или network.clone()
        let tunnel = Tunnel::new(&netdb, crypto.clone(), Arc::clone(&network), 3)
            .await
            .map_err(BridgeError::Tunnel)?;

        // Подключение через SAM, если указано
        let sam_client = if use_sam {
            let mut client = SamClient::connect(&sam_addr.to_string())
                .await
                .map_err(|e| BridgeError::Sam(e.to_string()))?;
            client
                .create_session(_next_hop)
                .await
                .map_err(|e| BridgeError::Sam(e.to_string()))?;
            Some(client)
        } else {
            None
        };

        // Логирование создания бриджа
        Self::log_event(
            "Bridge created",
            json!({
                "addr": addr.to_string(),
                "next_hop": _next_hop,
                "use_sam": use_sam
            }),
        );

        Ok(Bridge {
            network,
            tunnel,
            netdb,
            crypto,
            next_hop: _next_hop.to_string(),
            sam_client,
        })
    }

    pub async fn start(&mut self) -> Result<(), BridgeError> {
        // Запуск NetDb в фоне (удалено, так как нет метода run)
        let mut netdb_handle = self.netdb.clone();
        tokio::spawn(async move {
            if let Err(e) = netdb_handle.run().await {
                log::error!("NetDb run failed: {}", e);
            }
        });

        loop {
            match self.network.lock().await.receive_packet().await {
                Ok((data, addr)) => {
                    let mut bytes = Bytes::from(data);
                    if let Ok(packet) = Packet::parse(&mut bytes, &[0u8; 32]) {
                        match packet.header.packet_type {
                            PacketType::Shutdown => {
                                log::info!("Bridge received shutdown signal");
                                Self::log_event("Bridge shutdown", json!({}));
                                break;
                            }
                            PacketType::DataTCP | PacketType::DataUDP => {
                                // Снятие слоя шифрования
                                let (decrypted, next_hop) =
                                    self.tunnel.decrypt_layer(&packet.payload, 0)?;
                                let next_hop_addr = next_hop.unwrap_or(addr);
                                // Пересылка пакета
                                let mut forwarded_packet = packet.clone();
                                forwarded_packet.payload = decrypted;
                                let bytes = forwarded_packet.to_bytes();
                                if let Err(e) = self
                                    .network
                                    .lock()
                                    .await
                                    .send_packet(bytes.as_ref(), next_hop_addr)
                                    .await
                                {
                                    log::error!("Failed to send packet: {}", e);
                                }

                                Self::log_event(
                                    "Packet forwarded",
                                    json!({
                                        "from": addr.to_string(),
                                        "to": next_hop_addr.to_string(),
                                        "size": packet.payload.len()
                                    }),
                                );
                            }
                            PacketType::I2np => {
                                if let Ok(message) =
                                    utils::i2p::i2np::I2npMessage::from_packet(&packet)
                                {
                                    match message {
                                        I2npMessage::DatabaseStore {
                                            node_id,
                                            router_info,
                                        } => {
                                            self.netdb
                                                .store_router_info(router_info.clone())
                                                .map_err(|e| BridgeError::NetDb(e.to_string()))?;
                                            Self::log_event(
                                                "DatabaseStore processed",
                                                json!({
                                                    "node_id": hex::encode(node_id.0)
                                                }),
                                            );
                                        }
                                        I2npMessage::DatabaseLookup { node_id, .. } => {
                                            // TODO: Implement DatabaseLookup handling logic
                                            Self::log_event(
                                                "DatabaseLookup received",
                                                json!({
                                                    "node_id": hex::encode(node_id.0)
                                                }),
                                            );
                                        }
                                    }
                                }
                            }
                            _ => {
                                log::warn!(
                                    "Unsupported packet type: {:?}",
                                    packet.header.packet_type
                                );
                                Self::log_event(
                                    "Unsupported packet",
                                    json!({
                                        "type": format!("{:?}", packet.header.packet_type)
                                    }),
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    log::error!("Receive packet error: {}", e);
                    continue;
                }
            }
        }
        Ok(())
    }

    pub async fn receive_packet(&mut self) -> Option<(Packet, SocketAddr)> {
        match self.network.lock().await.receive_packet().await {
            Ok((data, addr)) => {
                let mut bytes = Bytes::from(data);
                if let Ok(packet) = Packet::parse(&mut bytes, &[0u8; 32]) {
                    Some((packet, addr))
                } else {
                    None
                }
            }
            Err(_) => None,
        }
    }

    fn log_event(event: &str, details: serde_json::Value) {
        let config = Config::from_env();
        let log_path = config.log_path.join("bridge.json");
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
            .open(log_path)
            .expect("Failed to open log file");
        writeln!(file, "{}", log_entry).expect("Failed to write to log file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::fs;

    #[tokio::test]
    async fn test_bridge_new() {
        let addr = "127.0.0.1:45678".parse().unwrap();
        let bridge = Bridge::new(addr, "next.b32.i2p", false).await;
        assert!(bridge.is_ok());
    }

    #[tokio::test]
    async fn test_bridge_process_invalid_packet() {
        let mut bad_packet = Bytes::from(vec![0u8; 64]);
        let res = Packet::parse(&mut bad_packet, &[0u8; 32]);
        assert!(res.is_err());
    }

    #[test]
    fn test_bridge_log_event() {
        let path = "F:/nlxss/logs/bridge_test.json";
        if fs::metadata(path).is_ok() {
            fs::remove_file(path).unwrap();
        }
        Bridge::log_event("test_event", json!({"foo": 1}));
        let logs = fs::read_to_string("F:/nlxss/logs/bridge.json").unwrap();
        assert!(logs.contains("test_event"));
    }

    #[tokio::test]
    async fn test_bridge_new_and_start() {
        let addr = "127.0.0.1:45678".parse().unwrap();
        let mut bridge = Bridge::new(addr, "next.b32.i2p", false).await.unwrap();
        let _ = bridge.start().await;
    }
}
