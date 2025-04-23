use crate::crypto::I2pCrypto;
use crate::netdb::{NetDb, NodeId, RouterInfo};
use crate::tunnels::Tunnel;
use std::net::SocketAddr;
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn test_netdb_find_node() {
    let crypto = I2pCrypto::new();
    let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
    let mut netdb = NetDb::new(&crypto, addr).await.unwrap();
    let node_id = NodeId::new([1; 20]);
    let router_info = RouterInfo {
        node_id: node_id.clone(),
        address: "127.0.0.1:4567".parse().unwrap(),
        public_key: crypto.ed25519_keypair.public.as_bytes().to_vec(),
        last_seen: Instant::now(),
        reputation: 0,
    };
    netdb.store_router_info(router_info.clone()).unwrap();
    let found = netdb.find_node(node_id).await;
    assert!(found.is_ok());
    assert_eq!(found.unwrap().address, router_info.address);
}

#[tokio::test]
async fn test_tunnel_encrypt_decrypt() {
    let crypto = I2pCrypto::new();
    let mut netdb = NetDb::new(&crypto);
    for i in 0..5 {
        let node_id = NodeId::new([i as u8; 20]);
        netdb
            .store_router_info(RouterInfo {
                node_id,
                address: format!("127.0.0.1:{}", 4567 + i).parse().unwrap(),
                public_key: crypto.ed25519_keypair.public.as_bytes().to_vec(),
                last_seen: Instant::now(),
                reputation: 0,
            })
            .unwrap();
    }
    let tunnel = Tunnel::new(&netdb, crypto, 3).unwrap();
    let data = b"test";
    let encrypted = tunnel.send_data(data).await.unwrap();
    let decrypted = tunnel.decrypt_layer(&encrypted, 0).unwrap();
    assert_eq!(decrypted.len(), data.len());
}
