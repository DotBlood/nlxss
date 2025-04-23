use crate::utils::i2p::crypto::I2pCrypto;
use crate::utils::i2p::i2np::{I2npError, I2npMessage};
use crate::utils::i2p::transport::Ntcp2;
use crypto::I2pCrypto;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[derive(Error, Debug)]
pub enum NetDbError {
    #[error("Node not found: {0}")]
    NodeNotFound(String),
    #[error("Invalid node ID")]
    InvalidNodeId,
    #[error("Transport error: {0}")]
    Transport(#[from] crate::utils::i2p::transport::TransportError),
    #[error("I2NP error: {0}")]
    I2np(#[from] I2npError),
    #[error("Timeout")]
    Timeout,
}

const K: usize = 20; // Размер k-бакета
const ID_LEN: usize = 20; // 160 бит для SHA-1
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeId([u8; ID_LEN]);

impl NodeId {
    pub fn new(data: [u8; 20]) -> Self {
        NodeId(data)
    }

    pub fn xor(&self, other: &NodeId) -> NodeId {
        let mut result = [0u8; ID_LEN];
        for i in 0..ID_LEN {
            result[i] = self.0[i] ^ other.0[i];
        }
        NodeId(result)
    }

    pub fn leading_zeros(&self) -> usize {
        for i in 0..ID_LEN {
            let byte = self.0[i];
            for bit in 0..8 {
                if (byte & (1 << (7 - bit))) != 0 {
                    return i * 8 + bit;
                }
            }
        }
        ID_LEN * 8
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouterInfo {
    pub node_id: NodeId,
    pub address: SocketAddr,
    pub public_key: Vec<u8>,
    pub last_seen: Instant,
    pub reputation: i32, // Добавлено
}

#[derive(Clone, Debug)]
pub struct Bucket {
    nodes: VecDeque<RouterInfo>,
}

impl Bucket {
    pub fn new() -> Self {
        Bucket {
            nodes: VecDeque::new(),
        }
    }

    pub fn add_node(&mut self, node: RouterInfo) {
        if self.nodes.len() < K {
            self.nodes.push_back(node);
        } else {
            self.nodes.pop_front();
            self.nodes.push_back(node);
        }
    }

    pub fn get_nodes(&self) -> Vec<RouterInfo> {
        self.nodes.iter().cloned().collect()
    }
}

pub struct RoutingTable {
    local_id: NodeId,
    buckets: Vec<Bucket>,
}

impl RoutingTable {
    pub fn new(local_id: NodeId) -> Self {
        let mut buckets = Vec::with_capacity(ID_LEN * 8);
        for _ in 0..ID_LEN * 8 {
            buckets.push(Bucket::new());
        }
        RoutingTable { local_id, buckets }
    }

    pub fn add_node(&mut self, node: RouterInfo) {
        let distance = self.local_id.xor(&node.node_id);
        let bucket_index = distance.leading_zeros();
        self.buckets[bucket_index].add_node(node);
    }

    pub fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo> {
        let distance = self.local_id.xor(target);
        let bucket_index = distance.leading_zeros();
        let mut nodes = self.buckets[bucket_index].get_nodes();
        nodes.sort_by_key(|node| node.reputation); // Сортировка по репутации
        nodes.truncate(count);
        nodes
    }
}

pub struct NetDb {
    local_id: NodeId,
    table: RoutingTable,
    storage: HashMap<NodeId, RouterInfo>,
    transport: Ntcp2,
    message_tx: mpsc::Sender<I2npMessage>,
    message_rx: mpsc::Receiver<I2npMessage>,
}

impl NetDb {
    pub async fn new(crypto: &I2pCrypto, addr: SocketAddr) -> Result<Self, NetDbError> {
        let local_id = NodeId::new(crypto.generate_node_id());
        let transport = Ntcp2::new(addr).await?;
        let (message_tx, message_rx) = mpsc::channel(100);
        Ok(NetDb {
            local_id,
            table: RoutingTable::new(local_id.clone()),
            storage: HashMap::new(),
            transport,
            message_tx,
            message_rx,
        })
    }

    pub fn store_router_info(&mut self, router_info: RouterInfo) -> Result<(), NetDbError> {
        self.storage
            .insert(router_info.node_id.clone(), router_info.clone());
        self.table.add_node(router_info);
        Ok(())
    }

    pub fn lookup_router_info(&self, node_id: &NodeId) -> Result<&RouterInfo, NetDbError> {
        self.storage
            .get(node_id)
            .ok_or_else(|| NetDbError::NodeNotFound(hex::encode(&node_id.0)))
    }

    pub fn update_reputation(&mut self, node_id: &NodeId, delta: i32) -> Result<(), NetDbError> {
        let info = self
            .storage
            .get_mut(node_id)
            .ok_or_else(|| NetDbError::NodeNotFound(hex::encode(&node_id.0)))?;
        info.reputation = info.reputation.saturating_add(delta);
        Ok(())
    }

    pub fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo> {
        self.table.find_closest_nodes(target, count)
    }

    pub async fn find_node(&mut self, target: NodeId) -> Result<RouterInfo, NetDbError> {
        if let Ok(info) = self.lookup_router_info(&target) {
            return Ok(info.clone());
        }

        let closest = self.find_closest_nodes(&target, K);
        let message = I2npMessage::DatabaseStore {
            key: target.clone(),
            value: RouterInfo {
                node_id: target.clone(),
                address: "0.0.0.0:0".parse().unwrap(),
                public_key: vec![],
                last_seen: Instant::now(),
                reputation: 0,
            },
        };

        for node in closest {
            let mut stream = self.transport.connect(node.address).await?;
            let data = message.serialize()?;
            stream
                .write_all(&data)
                .await
                .map_err(NetDbError::Transport)?;
        }

        let start = Instant::now();
        while start.elapsed() < QUERY_TIMEOUT {
            if let Some(msg) = self.message_rx.recv().await {
                if let I2npMessage::DatabaseStore { key, value } = msg {
                    if key == target {
                        self.store_router_info(value.clone())?;
                        self.update_reputation(&value.node_id, 10)?; // Награда за ответ
                        return Ok(value);
                    }
                }
            }
        }

        Err(NetDbError::Timeout)
    }

    pub async fn store(&mut self, router_info: RouterInfo) -> Result<(), NetDbError> {
        let message = I2npMessage::DatabaseStore {
            key: router_info.node_id.clone(),
            value: router_info.clone(),
        };
        let closest = self.find_closest_nodes(&router_info.node_id, K);
        for node in closest {
            let mut stream = self.transport.connect(node.address).await?;
            let data = message.serialize()?;
            stream
                .write_all(&data)
                .await
                .map_err(NetDbError::Transport)?;
            self.update_reputation(&node.node_id, 5)?; // Награда за хранение
        }
        self.store_router_info(router_info)
    }

    pub async fn run(&mut self) -> Result<(), NetDbError> {
        loop {
            let mut stream = self.transport.accept().await?;
            let mut buf = vec![0u8; 1024];
            if let Ok(n) = stream.read(&mut buf).await {
                if let Ok(msg) = I2npMessage::deserialize(&buf[..n]) {
                    match msg {
                        I2npMessage::DatabaseStore { key, value } => {
                            self.store_router_info(value)?;
                            self.message_tx
                                .send(I2npMessage::DatabaseStore { key, value })
                                .await
                                .map_err(|e| {
                                    NetDbError::I2np(I2npError::Serialization(e.to_string()))
                                })?;
                        }
                        _ => log::warn!("Unsupported I2NP message"),
                    }
                }
            }
        }
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.storage
            .retain(|_, info| now.duration_since(info.last_seen) < Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::I2pCrypto;

    #[tokio::test]
    async fn test_netdb_find_node() {
        let crypto = I2pCrypto::new();
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut netdb = NetDb::new(&crypto, addr).await.unwrap();
        let node_id = NodeId::new([1; 20]);
        let router_info = RouterInfo {
            node_id: node_id.clone(),
            address: "127.0.0.1:4567".parse().unwrap(),
            public_key: crypto.public_key_bytes().to_vec(),
            last_seen: Instant::now(),
            reputation: 0,
        };
        netdb.store_router_info(router_info.clone()).unwrap();
        let found = netdb.find_node(node_id).await;
        assert!(found.is_ok());
        assert_eq!(found.unwrap().address, router_info.address);
    }
}
