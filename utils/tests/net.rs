#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use std::net::SocketAddr;
    use tokio::runtime::Runtime;
    use utils::net::*;

    #[test]
    fn test_send_receive_packet() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let addr1: SocketAddr = "127.0.0.1:4000".parse().unwrap();
            let addr2: SocketAddr = "127.0.0.1:4001".parse().unwrap();
            let net1 = Network::new(addr1, NetworkConfig::default()).await.unwrap();
            let net2 = Network::new(addr2, NetworkConfig::default()).await.unwrap();
            let data = Bytes::from_static(b"hello");
            net1.send_packet(&data, addr2).await.unwrap();
            let (recv, from) = net2.receive_packet().await.unwrap();
            assert_eq!(recv, data);
            assert_eq!(from, addr1);
        });
    }
}
