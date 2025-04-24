#[cfg(test)]
mod tests {
    use tokio::runtime::Runtime;
    use utils::i2p::i2p_crypto::I2pCrypto;
    use utils::i2p::i2p_netdb::*;
    use utils::i2p::types::*;

    #[test]
    fn test_netdb_find_node() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let crypto = I2pCrypto::new();
            let addr = "127.0.0.1:45678".parse().unwrap();
            let mut netdb = NetDb::new(&crypto, addr).await.unwrap();
            let node_id = NodeId([1; 20]);
            let info = RouterInfo {
                node_id: node_id.clone(),
                transports: vec![],
                last_seen_secs: 0,
                reputation: 10,
                capabilities: 0x01,
            };
            netdb.store_router_info(info.clone()).unwrap();
            let found = netdb.lookup_router_info(&node_id).unwrap();
            assert_eq!(found.node_id, node_id);
        });
    }
}
