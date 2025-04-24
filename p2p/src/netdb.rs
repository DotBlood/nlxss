use std::collections::HashMap;
use std::net::SocketAddr;
use utils::i2p::i2p_crypto::I2pCrypto;
use utils::i2p::i2p_netdb::{NetDbError, RouterInfo};
use utils::i2p::types::NodeId;

pub struct NetDb {
    pub nodes: HashMap<NodeId, RouterInfo>,
    local_id: NodeId,
}

impl NetDb {
    pub async fn new(crypto: &I2pCrypto, _: SocketAddr) -> Result<Self, NetDbError> {
        Ok(NetDb {
            nodes: HashMap::new(),
            local_id: NodeId(crypto.generate_node_id()),
        })
    }

    pub fn local_id(&self) -> &NodeId {
        &self.local_id
    }

    pub fn store_router_info(&mut self, info: RouterInfo) -> Result<(), NetDbError> {
        self.nodes.insert(info.node_id.clone(), info);
        Ok(())
    }

    pub fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo> {
        let mut nodes: Vec<_> = self.nodes.values().cloned().collect();
        nodes.sort_by_key(|node| {
            let mut xor = [0u8; 20];
            for i in 0..20 {
                xor[i] = node.node_id.0[i] ^ target.0[i];
            }
            xor
        });
        nodes.truncate(count);
        nodes
    }

    pub fn update_reputation(&mut self, _node_id: &NodeId, _delta: i32) -> Result<(), NetDbError> {
        // Заглушка для совместимости
        // ...реализация...
        Ok(())
    }
}
