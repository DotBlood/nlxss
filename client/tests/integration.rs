use bridge::Bridge;
use bytes::{Bytes, BytesMut};
use client::Client;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;
use utils::crypto::{derive_session_keys, generate_x25519_keypair};
use utils::headers::{PacketHeader, PacketOption, PacketType};

#[tokio::test]
async fn test_client_bridge_integration() {
    let bridge_addr = "0.0.0.0:123".parse::<SocketAddr>().unwrap();
    let bridge = Bridge::new(
        bridge_addr,
        "next.b32.i2p",
        /* third_argument */ Default::default(),
    )
    .await;
    let bridge = Arc::new(Mutex::new(bridge));
    let client_addr = "0.0.0.0:123".parse::<SocketAddr>().unwrap();
    let client = Arc::new(Mutex::new(
        Client::new("tun0", client_addr, "next.b32.i2p", false)
            .await
            .unwrap(),
    ));

    // Запускаем только start в отдельной задаче
    let bridge_for_task = Arc::clone(&bridge);
    let _bridge_task = tokio::spawn(async move {
        let mut guard = bridge_for_task.lock().await;
        guard.as_mut().ok().unwrap().start().await
    });
    let client_for_task = Arc::clone(&client);
    let _client_task = tokio::spawn(async move { client_for_task.lock().await.start().await });

    let (secret, public) = generate_x25519_keypair();
    let shared_secret = secret.diffie_hellman(&public).to_bytes();
    let _session_keys = derive_session_keys(&shared_secret);
    let header = PacketHeader::new(
        PacketType::DataTCP,
        rand::random(),
        4,
        0,
        [1u8; 12],
        vec![PacketOption::AddressI2p("test.b32.i2p".to_string())],
    )
    .unwrap();
    let mut pow_data = BytesMut::new();
    header.write(&mut pow_data);
    client
        .lock()
        .await
        .send_packet(pow_data.as_ref(), client_addr)
        .await
        .unwrap();

    // Проверяем доставку пакета через bridge.receive_packet()
    let received = timeout(Duration::from_secs(5), async {
        bridge
            .lock()
            .await
            .as_mut()
            .ok()
            .unwrap()
            .receive_packet()
            .await
    })
    .await;
    assert!(received.is_ok());
    if let Ok(Some((received_packet, _addr))) = received {
        assert_eq!(received_packet.header.packet_type, PacketType::DataTCP);
        assert_eq!(received_packet.payload, Bytes::from_static(b"test"));
    }
}
