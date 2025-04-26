use bytes::{Bytes, BytesMut};
use utils::headers::*;

#[test]
fn test_packet_header_new_valid() {
    let options = vec![PacketOption::AddressIpv4([127, 0, 0, 1])];
    let header = PacketHeader::new(
        PacketType::DataTCP,
        12345,
        100,
        0b00000001, // Example flag
        [1; 12],    // Nonce
        options.clone(),
    );
    assert!(header.is_ok());
    let h = header.unwrap();
    assert_eq!(h.packet_type, PacketType::DataTCP);
    assert_eq!(h.session_id, 12345);
    assert_eq!(h.length, 100);
    assert_eq!(h.flags, 0b00000001);
    assert_eq!(h.nonce, [1; 12]);
    assert_eq!(h.options, options);
}

#[test]
fn test_packet_header_invalid_length() {
    let options = vec![];
    let result = PacketHeader::new(
        PacketType::DataTCP,
        1,
        u16::MAX as usize + 1,
        0,
        [1; 12],
        options,
    );
    assert!(matches!(result, Err(PacketError::InvalidLength(_))));
}

#[test]
fn test_packet_header_invalid_nonce() {
    let options = vec![];
    let result = PacketHeader::new(PacketType::DataTCP, 1, 10, 0, [0; 12], options);
    assert!(matches!(result, Err(PacketError::InvalidNonce)));
}

#[test]
fn test_packet_header_too_many_options() {
    let options = vec![PacketOption::Port(1); 17];
    let result = PacketHeader::new(PacketType::DataTCP, 1, 10, 0, [1; 12], options);
    assert!(matches!(result, Err(PacketError::TooManyOptions)));
}

#[test]
fn test_packet_clone_and_eq() {
    let options = vec![PacketOption::Port(443)];
    let header = PacketHeader::new(PacketType::DataUDP, 1, 5, 0, [1; 12], options).unwrap();
    let payload = Bytes::from_static(b"abcde");
    let mac_key = [1u8; 32];
    let packet = Packet::new(header, payload, &mac_key).unwrap();
    let cloned = packet.clone();
    assert_eq!(packet, cloned);
}

#[test]
fn test_packet_option_parse_all_invalid() {
    let mut buf = Bytes::from_static(&[0x04, 0x00]); // Invalid: zero length for non-padding
    let result = PacketOption::parse_all(&mut buf);
    assert!(matches!(result, Err(PacketError::InvalidOption)));
}

#[test]
fn test_packet_option_parse_all_padding() {
    let mut buf = Bytes::from_static(&[0x00, 0x00]);
    let (opts, found_padding) = PacketOption::parse_all(&mut buf).unwrap();
    assert!(opts.is_empty());
    assert!(found_padding);
}

#[test]
fn test_packet_header_write_read() {
    let options = vec![
        PacketOption::AddressIpv4([192, 168, 1, 1]),
        PacketOption::Port(8080),
    ];
    let header =
        PacketHeader::new(PacketType::Auth, 54321, 256, 0b00000010, [2; 12], options).unwrap();

    let mut buffer = BytesMut::new();
    header.write(&mut buffer);

    let mac_key = [3u8; 32];
    let mut read_buffer = Bytes::from(buffer.clone());
    let parsed_header = PacketHeader::parse(&mut read_buffer, &mac_key).unwrap();

    assert_eq!(header.packet_type, parsed_header.packet_type);
    assert_eq!(header.session_id, parsed_header.session_id);
    assert_eq!(header.length, parsed_header.length);
    assert_eq!(header.flags, parsed_header.flags);
    assert_eq!(header.nonce, parsed_header.nonce);
    assert_eq!(header.options.len(), parsed_header.options.len());
    for (opt1, opt2) in header.options.iter().zip(parsed_header.options.iter()) {
        assert_eq!(opt1, opt2);
    }
    assert_eq!(header.total_len(), parsed_header.total_len());
}

#[test]
fn test_packet_new_verify_mac() {
    let options = vec![PacketOption::Port(443)];
    let header = PacketHeader::new(PacketType::DataUDP, 999, 50, 0, [3; 12], options).unwrap();
    let payload = Bytes::from_static(b"some payload data");
    let mac_key = [5u8; 32];

    let packet = Packet::new(header.clone(), payload.clone(), &mac_key).unwrap();

    // Verify correct MAC
    assert!(packet.verify_mac(&mac_key).is_ok());

    // Verify incorrect MAC
    let wrong_mac_key = [6u8; 32];
    assert!(packet.verify_mac(&wrong_mac_key).is_err());
    assert!(matches!(
        packet.verify_mac(&wrong_mac_key),
        Err(PacketError::InvalidMac)
    ));
}

#[test]
fn test_packet_to_from_bytes() {
    let options = vec![PacketOption::AddressIpv6([1; 16])];
    let header = PacketHeader::new(PacketType::Shutdown, 0, 0, 0, [4; 12], options).unwrap();
    let payload = Bytes::new(); // Empty payload
    let mac_key = [7u8; 32];

    let packet = Packet::new(header.clone(), payload.clone(), &mac_key).unwrap();
    let packet_bytes = packet.to_bytes();

    let mut read_buffer = Bytes::from(packet_bytes.clone());
    let parsed_packet = Packet::parse(&mut read_buffer, &mac_key).unwrap();

    assert_eq!(packet.header.packet_type, parsed_packet.header.packet_type);
    assert_eq!(packet.header.session_id, parsed_packet.header.session_id);
    assert_eq!(packet.header.length, parsed_packet.header.length);
    assert_eq!(packet.header.flags, parsed_packet.header.flags);
    assert_eq!(packet.header.nonce, parsed_packet.header.nonce);
    assert_eq!(packet.header.options, parsed_packet.header.options);
    assert_eq!(packet.payload, parsed_packet.payload);
    assert_eq!(packet.mac, parsed_packet.mac);
}

#[test]
fn test_packet_parse_invalid_mac() {
    let options = vec![PacketOption::AddressIpv4([10, 0, 0, 1])];
    let header = PacketHeader::new(PacketType::DataTCP, 111, 10, 0, [5; 12], options).unwrap();
    let payload = Bytes::from_static(b"0123456789");
    let correct_mac_key = [8u8; 32];
    let incorrect_mac_key = [9u8; 32];

    let packet = Packet::new(header.clone(), payload.clone(), &correct_mac_key).unwrap();
    let packet_bytes = packet.to_bytes();

    let mut read_buffer = Bytes::from(packet_bytes.clone());
    // Try parsing with incorrect MAC key
    let parse_result = Packet::parse(&mut read_buffer, &incorrect_mac_key);
    assert!(matches!(parse_result, Err(PacketError::InvalidMac)));
}

#[test]
fn test_packet_parse_incomplete_data() {
    let options = vec![PacketOption::Port(1234)];
    let header = PacketHeader::new(
        PacketType::DataTCP,
        222,
        100, // Expects 100 bytes payload
        0,
        [6; 12],
        options,
    )
    .unwrap();
    let payload = Bytes::from_static(b"short payload"); // Payload is too short
    let mac_key = [10u8; 32];

    let packet = Packet::new(header.clone(), payload.clone(), &mac_key).unwrap();
    let mut packet_bytes = packet.to_bytes();

    // Truncate the bytes to simulate incomplete data
    packet_bytes.truncate(packet_bytes.len() - 5);

    let mut read_buffer = Bytes::from(packet_bytes);
    let parse_result = Packet::parse(&mut read_buffer, &mac_key);
    // Expect an error, likely related to buffer underflow or incorrect length
    assert!(parse_result.is_err());
    // The specific error might vary depending on where the truncation happens
    // assert!(matches!(parse_result, Err(PacketError::Io(_)))); // Or another specific error
}
