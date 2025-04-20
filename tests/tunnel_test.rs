#[cfg(test)]
mod tunnel_tests {
    use bytes::Bytes;
    use std::net::{IpAddr, Ipv4Addr};
    use nlxss_vpn::server::net::packet::{VpnPacket, PacketClass, PacketType};

    #[test]
    fn test_ipv4_packet_creation() {
        // Create source and destination IP addresses
        let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        
        // Create a simple TCP payload (source port 12345, destination port 443)
        let payload = Bytes::from(vec![
            0x30, 0x39, // Source port: 12345
            0x01, 0xBB, // Destination port: 443 (HTTPS)
            0x00, 0x00, 0x00, 0x01, // Sequence number
            0x00, 0x00, 0x00, 0x00, // Acknowledgement number
            0x50, 0x02, // Data offset, flags (SYN)
            0x20, 0x00, // Window size
            0x00, 0x00, // Checksum (placeholder)
            0x00, 0x00, // Urgent pointer
            // TCP payload data would follow
        ]);
        
        // Create a new VPN packet (protocol 6 is TCP)
        let packet = VpnPacket::new(src_ip, dst_ip, 6, payload);
        
        // Check basic packet properties
        assert_eq!(packet.source_ip, src_ip);
        assert_eq!(packet.destination_ip, dst_ip);
        assert_eq!(packet.protocol, 6);
        
        // Test packet classification
        let class = packet.classify();
        assert_eq!(class, PacketClass::Http); // Port 443 should classify as HTTP
        
        // Test port extraction
        assert_eq!(packet.get_source_port(), Some(12345));
        assert_eq!(packet.get_destination_port(), Some(443));
        
        // Convert to bytes and back
        let bytes = packet.to_bytes().expect("Failed to convert packet to bytes");
        let parsed_packet = VpnPacket::from_tun_packet(&bytes).expect("Failed to parse packet");
        
        // Verify packet was reconstructed correctly
        assert_eq!(parsed_packet.source_ip, src_ip);
        assert_eq!(parsed_packet.destination_ip, dst_ip);
        assert_eq!(parsed_packet.protocol, 6);
        assert_eq!(parsed_packet.get_destination_port(), Some(443));
    }
    
    #[test]
    fn test_control_packet() {
        // Create a ping packet for keepalive
        let ping_packet = VpnPacket::new_ping();
        
        // Verify it's a control packet
        assert_eq!(ping_packet.packet_type, PacketType::Control);
        assert!(ping_packet.is_ping());
        
        // Encode and decode
        let encoded = ping_packet.encode().expect("Failed to encode ping packet");
        let decoded = VpnPacket::decode(encoded).expect("Failed to decode ping packet");
        
        // Verify decoded packet is still a ping
        assert_eq!(decoded.packet_type, PacketType::Control);
        assert!(decoded.is_ping());
    }
    
    #[test]
    fn test_packet_encoding_decoding() {
        // Create a data packet with some random content
        let data = Bytes::from(vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let packet = VpnPacket::new_data(data.clone());
        
        // Encode the packet
        let encoded = packet.encode().expect("Failed to encode packet");
        
        // Decode the packet
        let decoded = VpnPacket::decode(encoded).expect("Failed to decode packet");
        
        // Verify data is preserved
        assert_eq!(decoded.data, data);
        assert_eq!(decoded.packet_type, PacketType::Data);
    }
    
    #[test]
    fn test_packet_classification() {
        // Test ICMP packet classification
        let icmp_packet = create_test_packet(1, 0, 0); // ICMP protocol
        assert_eq!(icmp_packet.classify(), PacketClass::Icmp);
        
        // Test HTTP packet classification (TCP to port 80)
        let http_packet = create_test_packet(6, 12345, 80);
        assert_eq!(http_packet.classify(), PacketClass::Http);
        
        // Test HTTPS packet classification (TCP to port 443)
        let https_packet = create_test_packet(6, 12345, 443);
        assert_eq!(https_packet.classify(), PacketClass::Http);
        
        // Test DNS packet classification (UDP to port 53)
        let dns_packet = create_test_packet(17, 12345, 53);
        assert_eq!(dns_packet.classify(), PacketClass::Dns);
        
        // Test SSH packet classification (TCP to port 22)
        let ssh_packet = create_test_packet(6, 12345, 22);
        assert_eq!(ssh_packet.classify(), PacketClass::Ssh);
    }
    
    // Helper function to create a test packet with specific protocol and ports
    fn create_test_packet(protocol: u8, src_port: u16, dst_port: u16) -> VpnPacket {
        let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        
        let mut payload = vec![0u8; 8];
        
        // Set the port numbers if it's TCP or UDP
        if protocol == 6 || protocol == 17 {
            payload[0] = (src_port >> 8) as u8;
            payload[1] = (src_port & 0xFF) as u8;
            payload[2] = (dst_port >> 8) as u8;
            payload[3] = (dst_port & 0xFF) as u8;
        }
        
        VpnPacket::new(src_ip, dst_ip, protocol, Bytes::from(payload))
    }
}