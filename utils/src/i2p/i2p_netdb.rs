use crate::i2p::i2np::I2npMessage;
use crate::i2p::i2p_crypto::I2pCrypto;
use crate::i2p::types::{NodeId, TransportProtocol};
use serde_json::json;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::time::SystemTime;
use thiserror::Error;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RouterInfo {
    pub node_id: NodeId,
    pub transports: Vec<TransportProtocol>,
    pub last_seen_secs: u64,
    pub reputation: i32,
    pub capabilities: u32,
}

impl RouterInfo {
    pub fn supports_ntcp2(&self) -> bool {
        self.transports
            .iter()
            .any(|t| matches!(t, TransportProtocol::Ntcp2 { .. }))
    }
}

impl Default for RouterInfo {
    fn default() -> Self {
        RouterInfo {
            node_id: NodeId([0; 20]),
            transports: vec![],
            last_seen_secs: 0,
            reputation: 0,
            capabilities: 0,
        }
    }
}

#[derive(Error, Debug)]
pub enum NetDbError {
    #[error("Invalid node ID")]
    InvalidNodeId,
    #[error("Invalid address format: {0}")]
    InvalidAddress(String),
    #[error("Node not found")]
    NodeNotFound,
}

#[derive(Clone)]
pub struct NetDb {
    pub nodes: HashMap<NodeId, RouterInfo>,
    pub local_id: NodeId,
    pub max_age: std::time::Duration,
}

impl NetDb {
    pub async fn new(crypto: &I2pCrypto, addr: SocketAddr) -> Result<Self, NetDbError> {
        let local_id = NodeId(crypto.generate_node_id());
        let log_id = local_id.0.clone();
        let netdb = NetDb {
            nodes: HashMap::new(),
            local_id,
            max_age: std::time::Duration::from_secs(24 * 3600), // 24 hours
        };
        netdb.log_event(
            "NetDb initialized",
            json!({
                "local_id": hex::encode(log_id),
                "address": addr.to_string()
            }),
        );
        Ok(netdb)
    }

    pub fn local_id(&self) -> &NodeId {
        &self.local_id
    }

    pub fn store_router_info(&mut self, info: RouterInfo) -> Result<(), NetDbError> {
        if info.node_id.0 == [0u8; 20] {
            return Err(NetDbError::InvalidNodeId);
        }
        let node_id = info.node_id.clone();
        self.nodes.insert(node_id.clone(), info);
        self.log_event(
            "Node added",
            json!({
                "node_id": hex::encode(node_id.0),
                "transports": self.nodes[&node_id]
                    .transports
                    .iter()
                    .map(|t| match t {
                        TransportProtocol::Ntcp2 { address } => format!("NTCP2:{}", address),
                        TransportProtocol::Ssu { address } => format!("SSU:{}", address),
                    })
                    .collect::<Vec<_>>()
            }),
        );
        Ok(())
    }

    pub fn find_closest_nodes(
        &self,
        target: &NodeId,
        count: usize,
        require_ntcp2: bool,
    ) -> Vec<RouterInfo> {
        let now_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut nodes: Vec<_> = self
            .nodes
            .values()
            .filter(|node| {
                (now_secs - node.last_seen_secs) <= self.max_age.as_secs()
                    && node.reputation > 0
                    && (!require_ntcp2 || node.supports_ntcp2())
            })
            .cloned()
            .collect();
        nodes.sort_by_key(|node| {
            let mut xor = [0u8; 20];
            for i in 0..20 {
                xor[i] = node.node_id.0[i] ^ target.0[i];
            }
            xor
        });
        nodes.truncate(count);
        self.log_event(
            "Nodes queried",
            json!({
                "target": hex::encode(target.0),
                "count": count,
                "returned": nodes.len(),
                "require_ntcp2": require_ntcp2
            }),
        );
        nodes
    }

    pub fn handle_i2np_message(
        &mut self,
        msg: I2npMessage, // Use the imported I2npMessage
    ) -> Result<Option<I2npMessage>, NetDbError> {
        match msg {
            I2npMessage::DatabaseStore {
                node_id: _,
                router_info,
                ..
            } => {
                // Use router_info.node_id instead of the separate node_id from the message
                let node_id_from_info = router_info.node_id.clone();
                self.store_router_info(router_info)?; // store_router_info uses the node_id within RouterInfo
                                                      // Log using the node_id from the stored info
                self.log_event(
                    "Node added/updated via I2NP",
                    json!({ "node_id": hex::encode(node_id_from_info.0) }),
                );
                Ok(None)
            }
            I2npMessage::DatabaseLookup { node_id } => {
                let router_info = self
                    .nodes
                    .get(&node_id)
                    .cloned()
                    .ok_or(NetDbError::NodeNotFound)?;
                Ok(Some(I2npMessage::DatabaseStore {
                    node_id,
                    router_info,
                }))
            }
        }
    }

    fn log_event(&self, event: &str, details: serde_json::Value) {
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

    pub async fn run(&mut self) -> Result<(), NetDbError> {
        // Простейший слушатель: просто ждёт и ничего не делает (заглушка для тестов)
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        // Ok(()) // Никогда не завершится
    }
}

// Реализовать lookup_router_info для NetDb
impl NetDb {
    pub fn lookup_router_info(&self, node_id: &NodeId) -> Option<&RouterInfo> {
        self.nodes.get(node_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i2p::i2p_crypto::I2pCrypto;
    use crate::i2p::types::TransportProtocol;
    use std::net::SocketAddr;
    use std::time::SystemTime;

    fn create_dummy_router_info(id_byte: u8, addr_port: u16) -> RouterInfo {
        let node_id = NodeId([id_byte; 20]);
        let addr: SocketAddr = format!("127.0.0.1:{}", addr_port).parse().unwrap();
        RouterInfo {
            node_id,
            transports: vec![TransportProtocol::Ntcp2 { address: addr }],
            last_seen_secs: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            reputation: 100,
            capabilities: 3, // Supports NTCP2
        }
    }

    #[tokio::test]
    async fn test_netdb_new() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap(); // Bind to any available port
        let netdb_result = NetDb::new(&crypto, addr).await;
        assert!(netdb_result.is_ok());
        let netdb = netdb_result.unwrap();
        assert_eq!(netdb.local_id().0, crypto.generate_node_id());
        assert!(netdb.nodes.is_empty());
    }

    #[tokio::test]
    async fn test_store_and_lookup_router_info() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        let info1 = create_dummy_router_info(1, 1001);
        let node_id1 = info1.node_id.clone();
        assert!(netdb.store_router_info(info1.clone()).is_ok());

        let retrieved_info = netdb.lookup_router_info(&node_id1);
        assert!(retrieved_info.is_some());
        assert_eq!(retrieved_info.unwrap().node_id, node_id1);

        let non_existent_id = NodeId([99; 20]);
        assert!(netdb.lookup_router_info(&non_existent_id).is_none());
    }

    #[tokio::test]
    async fn test_find_closest_nodes() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        let info1 = create_dummy_router_info(1, 1001);
        let info2 = create_dummy_router_info(2, 1002);
        let info3 = create_dummy_router_info(10, 1003); // Closer to target
        let info4 = create_dummy_router_info(11, 1004); // Closer to target
        let mut info_expired = create_dummy_router_info(5, 1005);
        info_expired.last_seen_secs = 0; // Expired
        let mut info_low_rep = create_dummy_router_info(6, 1006);
        info_low_rep.reputation = -10; // Low reputation
        let mut info_no_ntcp2 = create_dummy_router_info(7, 1007);
        info_no_ntcp2.transports = vec![]; // No NTCP2

        netdb.store_router_info(info1).unwrap();
        netdb.store_router_info(info2).unwrap();
        netdb.store_router_info(info3.clone()).unwrap();
        netdb.store_router_info(info4.clone()).unwrap();
        netdb.store_router_info(info_expired).unwrap();
        netdb.store_router_info(info_low_rep).unwrap();
        netdb.store_router_info(info_no_ntcp2).unwrap();

        let target_id = NodeId([10; 20]); // Target node ID

        // Find 2 closest nodes, require NTCP2
        let closest = netdb.find_closest_nodes(&target_id, 2, true);
        assert_eq!(closest.len(), 2);
        // Should return info3 and info4 as they are closest and support NTCP2
        assert!(closest.iter().any(|n| n.node_id == info3.node_id));
        assert!(closest.iter().any(|n| n.node_id == info4.node_id));

        // Find 5 closest nodes, don't require NTCP2
        let closest_any = netdb.find_closest_nodes(&target_id, 5, false);
        // Проверяем, что в результате нет expired, low_rep и только валидные узлы
        for n in &closest_any {
            assert!(
                n.reputation > 0,
                "Node with low reputation попал в результат"
            );
            assert!(n.last_seen_secs > 0, "Expired node попал в результат");
        }
        // Ожидаем 5 валидных узлов (по данным теста)
        assert_eq!(closest_any.len(), 5);
    }

    #[tokio::test]
    async fn test_handle_i2np_message_store() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        let info = create_dummy_router_info(20, 2001);
        let node_id = info.node_id.clone();
        let msg = I2npMessage::DatabaseStore {
            node_id: node_id.clone(), // This field might be redundant if RouterInfo has it
            router_info: info.clone(),
        };

        let result = netdb.handle_i2np_message(msg);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none()); // Store returns None

        // Verify the info was stored
        let retrieved_info = netdb.lookup_router_info(&node_id);
        assert!(retrieved_info.is_some());
        assert_eq!(retrieved_info.unwrap().node_id, node_id);
    }

    #[tokio::test]
    async fn test_handle_i2np_message_lookup() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        let info = create_dummy_router_info(21, 2002);
        let node_id = info.node_id.clone();
        netdb.store_router_info(info.clone()).unwrap();

        let lookup_msg = I2npMessage::DatabaseLookup {
            node_id: node_id.clone(),
        };

        let result = netdb.handle_i2np_message(lookup_msg);
        assert!(result.is_ok());
        let response = result.unwrap();
        assert!(response.is_some());

        match response.unwrap() {
            I2npMessage::DatabaseStore {
                node_id: resp_id,
                router_info: resp_info,
            } => {
                assert_eq!(resp_id, node_id);
                assert_eq!(resp_info.node_id, node_id);
            }
            _ => panic!("Expected DatabaseStore response"),
        }
    }

    #[tokio::test]
    async fn test_handle_i2np_message_lookup_not_found() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();

        let non_existent_id = NodeId([98; 20]);
        let lookup_msg = I2npMessage::DatabaseLookup {
            node_id: non_existent_id,
        };

        let result = netdb.handle_i2np_message(lookup_msg);
        assert!(result.is_err());
        assert!(matches!(result.err().unwrap(), NetDbError::NodeNotFound));
    }

    #[tokio::test]
    async fn test_netdb_log_event() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let _netdb = NetDb::new(&crypto, addr).await.unwrap();
        // Проверяем, что лог-файл был создан и содержит событие
        let logs = std::fs::read_to_string("F:/nlxss/logs/res.json").unwrap();
        assert!(logs.contains("NetDb initialized"));
    }

    #[tokio::test]
    async fn test_store_router_info_invalid_node_id() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();
        let info = RouterInfo {
            node_id: NodeId([0u8; 20]),
            transports: vec![],
            last_seen_secs: 0,
            reputation: 10,
            capabilities: 0,
        };
        let res = netdb.store_router_info(info);
        assert!(matches!(res, Err(NetDbError::InvalidNodeId)));
    }

    #[tokio::test]
    async fn test_find_closest_nodes_empty() {
        let crypto = I2pCrypto::new();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let netdb = NetDb::new(&crypto, addr).await.unwrap();
        let target_id = NodeId([1; 20]);
        let closest = netdb.find_closest_nodes(&target_id, 3, true);
        assert!(closest.is_empty());
    }
}
