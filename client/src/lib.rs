use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tun::AsyncDevice;
use utils::config::Config;
use utils::headers::{Packet, PacketHeader, PacketOption, PacketType};
use utils::i2p::i2p_crypto::I2pCrypto;
use utils::i2p::i2p_netdb::NetDb;
use utils::i2p::i2p_sam::SamClient;
use utils::i2p::i2p_tunnels::{Tunnel, TunnelError};
use utils::i2p::types::TransportProtocol;
use utils::i2p::{NetDbError, NodeId, RouterInfo};
use utils::net::{Network, NetworkConfig, NetworkError};

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("TUN error: {0}")]
    Tun(#[from] tun::Error),
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),
    #[error("Tunnel error: {0}")]
    Tunnel(#[from] TunnelError),
    #[error("NetDb error: {0}")]
    NetDb(#[from] NetDbError),
    #[error("SAM error: {0}")]
    Sam(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
}

pub struct Client {
    tun: AsyncDevice,
    network: Arc<Mutex<Network>>,
    tunnel: Tunnel,
    netdb: NetDb,
    crypto: I2pCrypto,
    bridge_addr: String, // .b32.i2p адрес бриджа
    #[allow(dead_code)]
    sam_client: Option<SamClient>,
}

impl Client {
    pub async fn new(
        tun_name: &str,
        _addr: SocketAddr,
        _bridge_addr: &str,
        use_sam: bool,
    ) -> Result<Self, ClientError> {
        let config = Config::from_env();
        let addr = config.client_addr;
        let bridge_addr = config.bridge_addr;
        let sam_addr = config.sam_addr;
        let crypto = I2pCrypto::new();
        let mut netdb = NetDb::new(&crypto, addr)
            .await
            .map_err(|e| ClientError::NetDb(e))?;

        // Регистрация клиента в NetDb
        let node_id = NodeId([1; 20]);
        // RouterInfo только с существующими полями
        let router_info = RouterInfo {
            node_id: node_id.clone(),
            last_seen_secs: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            reputation: 0,
            capabilities: 0x01,
            transports: vec![TransportProtocol::Ntcp2 { address: addr }],
        };
        netdb
            .store_router_info(router_info)
            .map_err(|e| ClientError::NetDb(e))?;

        let network_config = NetworkConfig::default();
        // Network как Arc<Mutex<Network>>
        let network = Arc::new(Mutex::new(
            Network::new(addr, network_config)
                .await
                .map_err(ClientError::Network)?,
        ));

        // Создание туннеля
        // Tunnel::new принимает Arc<Mutex<Network>>
        let tunnel = Tunnel::new(&netdb, crypto.clone(), Arc::clone(&network), 1)
            .await
            .map_err(ClientError::Tunnel)?;

        // Подключение через SAM, если указано
        let sam_client = if use_sam {
            let mut client = SamClient::connect(&sam_addr.to_string())
                .await
                .map_err(|e| ClientError::Sam(e.to_string()))?;
            client
                .create_session(&bridge_addr.to_string())
                .await
                .map_err(|e| ClientError::Sam(e.to_string()))?;
            Some(client)
        } else {
            None
        };

        // Логирование создания клиента
        Self::log_event(
            "Client created",
            json!({
                "tun_name": tun_name,
                "addr": addr.to_string(),
                "bridge_addr": bridge_addr,
                "use_sam": use_sam
            }),
        );

        Ok(Client {
            tun: AsyncDevice::new(tun::create(&tun::Configuration::default()).unwrap()).unwrap(),
            network,
            tunnel,
            netdb,
            crypto,
            bridge_addr: bridge_addr.to_string(),
            sam_client,
        })
    }

    pub async fn start(&mut self) -> Result<(), ClientError> {
        // Запуск NetDb в фоне
        let mut netdb_handle = self.netdb.clone();
        tokio::spawn(async move {
            if let Err(e) = netdb_handle.run().await {
                log::error!("NetDb run failed: {}", e);
            }
        });

        let mut tun_buf = vec![0u8; 1500];
        use tokio::sync::mpsc;
        let (tx, mut rx) = mpsc::channel::<(Packet, SocketAddr)>(32);
        let network = Arc::clone(&self.network);
        let mac_key = self.tunnel.session_keys()[0].mac_key;
        tokio::spawn(async move {
            loop {
                let result = network.lock().await.receive_packet().await;
                match result {
                    Ok((data, addr)) => {
                        let mut bytes = data.clone();
                        if let Ok(packet) = Packet::parse(&mut bytes, &mac_key) {
                            let _ = tx.send((packet, addr)).await;
                        }
                    }
                    Err(e) => {
                        log::error!("Network receive error: {}", e);
                    }
                }
            }
        });

        loop {
            tokio::select! {
                len = self.tun.read(&mut tun_buf) => {
                    let tun_len = len.unwrap();
                    if tun_len > 0 {
                        // Шифрование и отправка через туннель
                        let encrypted = self
                            .tunnel
                            .send_data(&tun_buf[..tun_len])
                            .await
                            .map_err(ClientError::Tunnel)?;

                        // Поиск адреса бриджа в NetDb
                        let bridge_node_id = NodeId(self.crypto.generate_node_id()); // Stub: use real node_id
                        let bridge_info = self
                            .netdb
                            .lookup_router_info(&bridge_node_id)
                            .ok_or_else(|| ClientError::NetDb(NetDbError::NodeNotFound))?;
                        let bridge_socket_addr = match bridge_info.transports.get(0) {
                            Some(TransportProtocol::Ntcp2 { address }) => *address,
                            Some(TransportProtocol::Ssu { address }) => *address,
                            _ => return Err(ClientError::NetDb(NetDbError::NodeNotFound)),
                        };

                        let packet = Packet::new(
                            PacketHeader::new(
                                PacketType::DataTCP,
                                self.tunnel.id(),
                                encrypted.len(),
                                0,
                                rand::random(),
                                vec![PacketOption::AddressI2p(self.bridge_addr.clone())],
                            )
                            .map_err(|e| ClientError::Crypto(e.to_string()))?,
                            encrypted,
                            &self.tunnel.session_keys()[0].mac_key,
                        )
                        .map_err(|e| ClientError::Crypto(e.to_string()))?;

                        let bytes = packet.to_bytes();
                        self.network
                            .lock()
                            .await
                            .send_packet(bytes.as_ref(), bridge_socket_addr)
                            .await?;

                        Self::log_event(
                            "Packet sent to bridge",
                            json!({
                                "size": tun_len,
                                "bridge_addr": bridge_socket_addr.to_string()
                            }),
                        );
                    }
                }
                Some((packet, addr)) = rx.recv() => {
                    match packet.header.packet_type {
                        PacketType::DataTCP | PacketType::DataUDP => {
                            // Временно убираем проверку MAC
                            // if let Err(e) = packet.verify_mac(&self.tunnel.session_keys()[0].mac_key) {
                            //     log::warn!("Invalid MAC: {}", e);
                            //     continue;
                            // }
                            let (decrypted, _next_hop) = self
                                .tunnel
                                .decrypt_layer(&packet.payload, 0)
                                .map_err(ClientError::Tunnel)?;
                            self.tun
                                .write_all(&decrypted)
                                .await
                                .map_err(|e| ClientError::Tun(tun::Error::Io(e)))?;
                            Self::log_event(
                                "Packet received from bridge",
                                json!({
                                    "size": decrypted.len(),
                                    "from": addr.to_string()
                                }),
                            );
                        }
                        PacketType::I2np => {
                            if let Ok(message) = utils::i2p::i2np::I2npMessage::from_packet(&packet) {
                                match message {
                                    utils::i2p::i2np::I2npMessage::DatabaseStore {
                                        node_id,
                                        router_info,
                                    } => {
                                        self.netdb
                                            .store_router_info(router_info)
                                            .map_err(|e| ClientError::NetDb(e))?;
                                        Self::log_event(
                                            "DatabaseStore processed",
                                            json!({
                                                "node_id": hex::encode(node_id.0)
                                            }),
                                        );
                                    }
                                    _ => (),
                                }
                            }
                        }
                        PacketType::Shutdown => {
                            log::info!("Client received shutdown signal");
                            Self::log_event("Client shutdown", json!({}));
                            break;
                        }
                        _ => {
                            log::warn!("Unsupported packet type: {:?}", packet.header.packet_type);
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
        }
        Ok(())
    }

    pub async fn send_packet(&self, data: &[u8], addr: SocketAddr) -> Result<(), ClientError> {
        self.network
            .lock()
            .await
            .send_packet(data, addr)
            .await
            .map_err(ClientError::Network)
    }

    fn log_event(event: &str, details: serde_json::Value) {
        let config = Config::from_env();
        let log_path = config.log_path.join("client.json");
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
    use utils::i2p::i2p_crypto::I2pCrypto;

    #[tokio::test]
    async fn test_client_creation() {
        let addr = "127.0.0.1:45677".parse().unwrap();
        let client = Client::new("tun0", addr, "test.b32.i2p", false).await;
        assert!(client.is_ok());
    }

    #[tokio::test]
    async fn test_client_packet_processing() {
        let crypto = I2pCrypto::new();
        let addr = "127.0.0.1:45677".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        // Populate NetDb
        let bridge_node_id = NodeId([1; 20]);
        netdb
            .store_router_info(RouterInfo {
                node_id: bridge_node_id.clone(),
                last_seen_secs: SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                reputation: 10,
                capabilities: 0x03,
                transports: vec![TransportProtocol::Ntcp2 { address: addr }],
            })
            .unwrap();

        let network = Network::new(addr, NetworkConfig::default()).await.unwrap();
        let network = Arc::new(Mutex::new(network));
        let tunnel = Tunnel::new(&netdb, crypto.clone(), Arc::clone(&network), 1)
            .await
            .unwrap();

        let mut client = Client {
            tun: tun::create_as_async(&tun::Configuration::default()).unwrap(),
            network: Arc::clone(&network),
            tunnel,
            netdb,
            crypto,
            bridge_addr: "test.b32.i2p".to_string(),
            sam_client: None,
        };

        // Simulate sending data through TUN
        let data = b"test data".to_vec();
        client.tun.write_all(&data).await.unwrap();

        // Simulate receiving a packet
        let encrypted = client.tunnel.send_data(&data).await.unwrap();
        let packet = Packet::new(
            PacketHeader::new(
                PacketType::DataTCP,
                client.tunnel.id(),
                encrypted.len(),
                0,
                rand::random(),
                vec![PacketOption::AddressI2p("test.b32.i2p".to_string())],
            )
            .unwrap(),
            encrypted,
            &client.tunnel.session_keys()[0].mac_key,
        )
        .unwrap();

        client
            .network
            .lock()
            .await
            .send_packet(
                packet.to_bytes().as_ref(),
                "127.0.0.1:4568".parse().unwrap(),
            )
            .await
            .unwrap();

        // Run start in a separate task and test packet processing
        let mut client_clone = client;
        tokio::spawn(async move {
            client_clone.start().await.unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Check logs
        let logs = std::fs::read_to_string("F:\\nlxss\\logs\\client.json").unwrap();
        assert!(logs.contains("Packet sent to bridge"));
    }

    #[tokio::test]
    async fn test_client_creation_error() {
        // Некорректный адрес
        let addr = "invalid_addr".parse::<std::net::SocketAddr>();
        assert!(addr.is_err());
    }

    #[tokio::test]
    async fn test_client_process_invalid_packet() {
        let mut bad_packet = Bytes::from(vec![0u8; 64]);
        let res = Packet::parse(&mut bad_packet, &[0u8; 32]);
        assert!(res.is_err());
    }

    #[test]
    fn test_client_log_event_error() {
        let path = "F:/nlxss/logs/client_test.json";
        if fs::metadata(path).is_ok() {
            fs::remove_file(path).unwrap();
        }
        Client::log_event("test_event", json!({"foo": 1}));
        let logs = fs::read_to_string("F:/nlxss/logs/client.json").unwrap();
        assert!(logs.contains("test_event"));
    }

    #[tokio::test]
    async fn test_client_new_and_start() {
        use super::Client;
        let addr = "127.0.0.1:45677".parse().unwrap();
        let mut client = Client::new("tun0", addr, "test.b32.i2p", false)
            .await
            .unwrap();
        let _ = client.start().await;
    }
}
