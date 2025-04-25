use bytes::Bytes;
use utils::headers::*;

#[test]
fn test_parse_serialize_packet() {
    let i2p_addr = format!("{}{}", "a".repeat(52), ".b32.i2p"); // 52+8=60
    assert_eq!(i2p_addr.len(), 60);
    let header = PacketHeader {
        version: 0x00,
        packet_type: PacketType::DataTCP,
        session_id: 42,
        length: 4,
        flags: 0,
        nonce: [1u8; 12],
        options: vec![PacketOption::AddressI2p(i2p_addr)],
        reserved: [0u8; 4],
    };
    let packet = Packet {
        header: header.clone(),
        payload: Bytes::from_static(&[1, 2, 3, 4]),
        mac: [0u8; 16],
    };
    let bytes = packet.to_bytes();
    let parsed = Packet::parse(&mut bytes.clone(), &[0u8; 32]).unwrap();
    assert_eq!(parsed.header.packet_type, header.packet_type);
    assert_eq!(parsed.payload, Bytes::from_static(&[1, 2, 3, 4]));
}
