use crate::Client;
use bridge::Bridge;
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use tokio::time::{timeout, Duration};
use utils::crypto::{compute_pow, derive_session_keys, generate_x25519_keypair};
use utils::headers::{Packet, PacketHeader, PacketOption, PacketType};

#[tokio::test]
async fn test_client_bridge_integration() {
    let bridge_addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
    let mut bridge = Bridge::new(bridge_addr, "next.b32.i2p").await.unwrap();
    let bridge_task = tokio::spawn(async move { bridge.start().await });

    let client_addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
    let mut client = Client::new("tun0", client_addr).await.unwrap();
    let client_task = tokio::spawn(async move { client.start().await });

    let (secret, public) = generate_x25519_keypair();
    let shared_secret = derive_session_keys(&secret.diffie_hellman(&public).to_bytes());
    let mut header = PacketHeader::new(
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
    let pow = compute_pow(&pow_data, 2);
    header.options.push(PacketOption::ProofOfWork(pow));
    let packet = Packet::new(header, Bytes::from_static(b"test"), [0u8; 16]).unwrap();

    client
        .network
        .send_packet(packet, &shared_secret, "test.b32.i2p")
        .await
        .unwrap();

    let received = timeout(Duration::from_secs(5), bridge.network.receive_packet()).await;
    assert!(received.is_ok());
    if let Ok(Some((received_packet, _addr))) = received {
        assert_eq!(received_packet.header.packet_type, PacketType::DataTCP);
        assert_eq!(received_packet.payload, Bytes::from_static(b"test"));
    }

    client_task.abort();
    bridge_task.abort();
}
