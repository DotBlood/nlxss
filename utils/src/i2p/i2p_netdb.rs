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
