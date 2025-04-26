#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::runtime::Runtime;
    use utils::net::*;

    #[test]
    fn test_send_receive_packet() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let config = utils::config::Config::from_env();
            let addr1 = config.test_client_addr;
            let addr2 = config.test_bridge_addr;
            let net1 = Network::new(addr1, NetworkConfig::default()).await.unwrap();
            let net2 = Network::new(addr2, NetworkConfig::default()).await.unwrap();
            let data = Bytes::from_static(b"hello");
            net1.send_packet(&data, addr2).await.unwrap();
            let (recv, from) = net2.receive_packet().await.unwrap();
            assert_eq!(recv.as_ref(), data.as_ref());
            assert_eq!(from, addr1);
        });
    }

    #[tokio::test]
    async fn test_network_timeout() {
        use std::net::SocketAddr;
        use tokio::time::timeout;
        use utils::net::{Network, NetworkConfig};
        let addr = "127.0.0.1:45678".parse::<SocketAddr>().unwrap();
        let network = Network::new(addr, NetworkConfig::default()).await.unwrap();
        let result = timeout(
            std::time::Duration::from_millis(10),
            network.receive_packet(),
        )
        .await;
        assert!(result.is_err() || result.as_ref().unwrap().is_err());
    }

    #[tokio::test]
    async fn test_network_with_pow() {
        use std::net::SocketAddr;
        use utils::crypto::{compute_pow, verify_pow};
        use utils::net::{Network, NetworkConfig};
        let addr1 = "127.0.0.1:45678".parse::<SocketAddr>().unwrap();
        let addr2 = "127.0.0.1:45679".parse::<SocketAddr>().unwrap();
        let net1 = Network::new(addr1, NetworkConfig::default()).await.unwrap();
        let net2 = Network::new(addr2, NetworkConfig::default()).await.unwrap();
        let data = b"powtest";
        let pow = compute_pow(data, 8).unwrap();
        assert!(verify_pow(data, &pow, 8).is_ok());
        net1.send_packet(data, addr2).await.unwrap();
        let (recv, from) = net2.receive_packet().await.unwrap();
        // Compare Bytes using as_ref()
        assert_eq!(recv.as_ref(), data);
        assert_eq!(from, addr1);
    }

    #[tokio::test]
    async fn test_send_packet_error() {
        use std::net::SocketAddr;
        let config = NetworkConfig::default();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let network = Network::new(addr, config).await.unwrap();
        // Некорректный адрес (порт 0 невалиден для отправки)
        let result = network
            .send_packet(b"data", "0.0.0.0:0".parse().unwrap())
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_receive_packet_timeout() {
        use tokio::time::{timeout, Duration};
        let config = NetworkConfig::default();
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let network = Network::new(addr, config).await.unwrap();
        // Таймаут на получение (ничего не отправляем)
        let result = timeout(Duration::from_millis(100), network.receive_packet()).await;
        assert!(result.is_err() || result.unwrap().is_err());
    }

    #[tokio::test]
    async fn test_receive_packet_invalid_pow() {
        use std::net::SocketAddr;
        let config = NetworkConfig::default();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let _network = Network::new(addr, config).await.unwrap();
        // Отправляем пакет с некорректным PoW (заглушка)
        // Здесь можно смоделировать вызов verify_pow с ошибкой вручную, если есть доступ к внутренним методам
        // Либо протестировать через публичный API, если реализовано
    }
}
