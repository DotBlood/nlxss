use std::io;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("Invalid packet format: {0}")]
    InvalidFormat(String),
    
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    
    #[error("Packet too large")]
    PacketTooLarge,

    #[error("Invalid packet format")]
    InvalidFormat,
    #[error("Packet too small")]
    PacketTooSmall,
    #[error("Invalid IP version")]
    InvalidIpVersion,
    #[error("Error processing packet: {0}")]
    ProcessingError(String),
    #[error("Unsupported IP version (IPv6 in IPv4-only mode)")]
    UnsupportedIpVersion,
}

const MAX_PACKET_SIZE: usize = 1500; // Standard MTU size
const PACKET_HEADER_SIZE: usize = 4; // 4 bytes for length

/// VPN packet structure used for data exchange in the tunnel
#[derive(Debug, Clone)]
pub struct VpnPacket {
    /// Packet data
    pub data: Bytes,
    /// Packet type (control or data)
    pub packet_type: PacketType,
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub protocol: u8,
    pub payload: Bytes,
    // Original IP header can be stored here if needed for reconstruction
    pub original_header: Option<Bytes>,
}

/// Types of packets that can be exchanged
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// Control packet for tunnel management
    Control = 0,
    /// Data packet containing actual VPN traffic
    Data = 1,
}

impl VpnPacket {
    /// Create a new data packet
    pub fn new_data(data: Bytes) -> Self {
        Self {
            data,
            packet_type: PacketType::Data,
            source_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            protocol: 0,
            payload: Bytes::new(),
            original_header: None,
        }
    }
    
    /// Create a new control packet
    pub fn new_control(data: Bytes) -> Self {
        Self {
            data,
            packet_type: PacketType::Control,
            source_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            protocol: 0,
            payload: Bytes::new(),
            original_header: None,
        }
    }
    
    /// Encode packet to bytes for transmission
    pub fn encode(&self) -> Result<BytesMut, PacketError> {
        let data_len = self.data.len();
        if data_len > MAX_PACKET_SIZE - PACKET_HEADER_SIZE {
            return Err(PacketError::PacketTooLarge);
        }
        
        // 1 byte for type, 3 bytes for length (supports packets up to 16MB)
        let mut buf = BytesMut::with_capacity(PACKET_HEADER_SIZE + data_len);
        buf.put_u8(self.packet_type as u8);
        buf.put_uint(data_len as u64, 3); // 3 bytes for length
        buf.put_slice(&self.data);
        
        Ok(buf)
    }
    
    /// Decode packet from received bytes
    pub fn decode(mut buf: BytesMut) -> Result<Self, PacketError> {
        if buf.len() < PACKET_HEADER_SIZE {
            return Err(PacketError::InvalidFormat("Buffer too small for header".into()));
        }
        
        // Read packet type
        let packet_type_byte = buf.get_u8();
        let packet_type = match packet_type_byte {
            0 => PacketType::Control,
            1 => PacketType::Data,
            _ => return Err(PacketError::InvalidFormat(format!("Unknown packet type: {}", packet_type_byte))),
        };
        
        // Read length
        let length = buf.get_uint(3) as usize;
        
        if buf.len() < length {
            return Err(PacketError::InvalidFormat("Buffer smaller than claimed packet size".into()));
        }
        
        // Extract packet data
        let data = buf.split_to(length).freeze();
        
        Ok(Self {
            data,
            packet_type,
            source_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            protocol: 0,
            payload: Bytes::new(),
            original_header: None,
        })
    }

    /// Create a new VPN packet
    pub fn new(source_ip: IpAddr, destination_ip: IpAddr, protocol: u8, payload: Bytes) -> Self {
        Self {
            source_ip,
            destination_ip,
            protocol,
            payload,
            original_header: None,
            data: Bytes::new(),
            packet_type: PacketType::Data,
        }
    }

    /// Parse a TUN device packet into a VpnPacket
    pub fn from_tun_packet(data: &[u8]) -> Result<Self, PacketError> {
        if data.len() < 20 {
            return Err(PacketError::PacketTooSmall);
        }

        // Check IP version in the first byte's high nibble
        let version = (data[0] >> 4) & 0xF;
        
        match version {
            4 => Self::parse_ipv4_packet(data),
            6 => Self::parse_ipv6_packet(data),
            _ => Err(PacketError::InvalidIpVersion),
        }
    }

    /// Parse an IPv4 packet
    fn parse_ipv4_packet(data: &[u8]) -> Result<Self, PacketError> {
        if data.len() < 20 {
            return Err(PacketError::PacketTooSmall);
        }

        // Extract header length (IHL)
        let header_len = ((data[0] & 0x0F) * 4) as usize;
        if data.len() < header_len {
            return Err(PacketError::PacketTooSmall);
        }

        // Extract source and destination IP addresses
        let src_ip = IpAddr::V4(Ipv4Addr::new(
            data[12], data[13], data[14], data[15]
        ));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(
            data[16], data[17], data[18], data[19]
        ));

        // Protocol field is at offset 9
        let protocol = data[9];
        
        // Extract payload
        let payload = Bytes::copy_from_slice(&data[header_len..]);
        
        // Store original header for reconstruction
        let original_header = Bytes::copy_from_slice(&data[0..header_len]);

        Ok(Self {
            source_ip: src_ip,
            destination_ip: dst_ip,
            protocol,
            payload,
            original_header: Some(original_header),
            data: Bytes::new(),
            packet_type: PacketType::Data,
        })
    }

    /// Parse an IPv6 packet
    fn parse_ipv6_packet(data: &[u8]) -> Result<Self, PacketError> {
        if data.len() < 40 {
            return Err(PacketError::PacketTooSmall);
        }

        // Extract source IP
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&data[8..24]);
        let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));

        // Extract destination IP
        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&data[24..40]);
        let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

        // Next header field is at offset 6
        let protocol = data[6];
        
        // Extract payload
        let payload = Bytes::copy_from_slice(&data[40..]);
        
        // Store original header for reconstruction
        let original_header = Bytes::copy_from_slice(&data[0..40]);

        Ok(Self {
            source_ip: src_ip,
            destination_ip: dst_ip,
            protocol,
            payload,
            original_header: Some(original_header),
            data: Bytes::new(),
            packet_type: PacketType::Data,
        })
    }

    /// Convert the packet back to bytes to be sent through the TUN device
    pub fn to_bytes(&self) -> Result<Bytes, PacketError> {
        // If we have the original header, we can use it for more accurate reconstruction
        if let Some(header) = &self.original_header {
            let mut buffer = BytesMut::with_capacity(header.len() + self.payload.len());
            buffer.extend_from_slice(header);
            buffer.extend_from_slice(&self.payload);
            return Ok(buffer.freeze());
        }

        // Otherwise construct a new packet from scratch
        match self.source_ip {
            IpAddr::V4(src_v4) => {
                if let IpAddr::V4(dst_v4) = self.destination_ip {
                    let mut buffer = BytesMut::with_capacity(20 + self.payload.len());
                    
                    // Construct IPv4 header
                    buffer.put_u8(0x45); // Version 4, header length 5 words
                    buffer.put_u8(0x00); // DSCP/ECN
                    
                    // Total length (header + payload)
                    let total_len = 20 + self.payload.len();
                    buffer.put_u16(total_len as u16);
                    
                    buffer.put_u16(0); // Identification
                    buffer.put_u16(0); // Flags and fragment offset
                    buffer.put_u8(64); // TTL
                    buffer.put_u8(self.protocol); // Protocol
                    
                    let checksum_pos = buffer.len();
                    buffer.put_u16(0); // Placeholder for checksum
                    
                    // Source and destination IPs
                    buffer.extend_from_slice(&src_v4.octets());
                    buffer.extend_from_slice(&dst_v4.octets());
                    
                    // Add payload
                    buffer.extend_from_slice(&self.payload);
                    
                    // Calculate IP header checksum
                    let checksum = Self::calculate_ipv4_checksum(&buffer[0..20]);
                    buffer[checksum_pos] = (checksum >> 8) as u8;
                    buffer[checksum_pos + 1] = (checksum & 0xFF) as u8;
                    
                    Ok(buffer.freeze())
                } else {
                    Err(PacketError::InvalidFormat)
                }
            },
            IpAddr::V6(_) => {
                // Since TODO specifies "servers only by ipv4",
                // we need to handle IPv6 packets appropriately
                if cfg!(feature = "ipv6_support") {
                    // If IPv6 is supported in the future, implement here
                    let mut buffer = BytesMut::with_capacity(40 + self.payload.len());
                    
                    if let IpAddr::V6(src_v6) = self.source_ip {
                        if let IpAddr::V6(dst_v6) = self.destination_ip {
                            // IPv6 header (40 bytes)
                            // Version (4 bits) + Traffic Class (8 bits) + Flow Label (20 bits)
                            buffer.put_u32(0x60000000); // Version 6
                            
                            // Payload Length (16 bits)
                            buffer.put_u16(self.payload.len() as u16);
                            
                            // Next Header (8 bits)
                            buffer.put_u8(self.protocol);
                            
                            // Hop Limit (8 bits)
                            buffer.put_u8(64);
                            
                            // Source and Destination Addresses (16 bytes each)
                            buffer.extend_from_slice(&src_v6.octets());
                            buffer.extend_from_slice(&dst_v6.octets());
                            
                            // Add payload
                            buffer.extend_from_slice(&self.payload);
                            
                            return Ok(buffer.freeze());
                        }
                    }
                    
                    Err(PacketError::InvalidFormat)
                } else {
                    // Return unsupported IP version error when in IPv4-only mode
                    Err(PacketError::UnsupportedIpVersion)
                }
            }
        }
    }
    
    /// Calculate IPv4 header checksum
    fn calculate_ipv4_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        
        // Sum up 16-bit words
        for i in 0..header.len() / 2 {
            sum += u16::from_be_bytes([header[i*2], header[i*2 + 1]]) as u32;
        }
        
        // Add any odd byte
        if header.len() % 2 == 1 {
            sum += (header[header.len() - 1] as u32) << 8;
        }
        
        // Add carry and take one's complement
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        
        !sum as u16
    }
    
    /// Get source port if applicable
    pub fn get_source_port(&self) -> Option<u16> {
        self.get_port_from_payload(0)
    }
    
    /// Get destination port if applicable
    pub fn get_destination_port(&self) -> Option<u16> {
        self.get_port_from_payload(2)
    }
    
    /// Helper to extract ports from common transport protocols (TCP/UDP)
    fn get_port_from_payload(&self, offset: usize) -> Option<u16> {
        // Only TCP and UDP have port numbers at these offsets
        if (self.protocol == 6 || self.protocol == 17) && self.payload.len() >= 4 {
            let port_bytes = [self.payload[offset], self.payload[offset+1]];
            Some(u16::from_be_bytes(port_bytes))
        } else {
            None
        }
    }
    
    /// Create a new ping packet for keepalive
    pub fn new_ping() -> Self {
        let mut data = BytesMut::with_capacity(4);
        data.put_u32(0); // Simple ping packet with 4 bytes of zeros
        
        Self::new_control(data.freeze())
    }
    
    /// Check if this packet is a ping/keepalive
    pub fn is_ping(&self) -> bool {
        self.packet_type == PacketType::Control && 
        self.data.len() == 4 && 
        self.data[0] == 0 && self.data[1] == 0 && self.data[2] == 0 && self.data[3] == 0
    }
    
    /// Classify packet based on protocol and ports
    pub fn classify(&self) -> PacketClass {
        match self.protocol {
            1 => PacketClass::Icmp,
            6 => {
                let src_port = self.get_source_port();
                let dst_port = self.get_destination_port();
                
                match (src_port, dst_port) {
                    (_, Some(80)) | (_, Some(443)) => PacketClass::Http,
                    (_, Some(53)) => PacketClass::Dns,
                    (_, Some(22)) => PacketClass::Ssh,
                    _ => PacketClass::Tcp,
                }
            },
            17 => {
                let dst_port = self.get_destination_port();
                match dst_port {
                    Some(53) => PacketClass::Dns,
                    _ => PacketClass::Udp,
                }
            },
            _ => PacketClass::Other,
        }
    }
}

/// Classification of packet types for analysis and processing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketClass {
    Http,
    Dns,
    Icmp,
    Ssh,
    Tcp,
    Udp,
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_encode_decode() {
        let data = Bytes::from(vec![1, 2, 3, 4]);
        let packet = VpnPacket::new_data(data.clone());
        
        let encoded = packet.encode().unwrap();
        let decoded = VpnPacket::decode(encoded).unwrap();
        
        assert_eq!(decoded.data, data);
        assert_eq!(decoded.packet_type, PacketType::Data);
    }
    
    #[test]
    fn test_ipv4_packet_parsing() {
        // Create a simple IPv4 packet
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x1c, // Ver, IHL, DSCP, ECN, Total Length
            0x00, 0x00, 0x00, 0x00, // Identification, Flags, Fragment Offset 
            0x40, 0x06, 0x00, 0x00, // TTL, Protocol (TCP), Header Checksum
            0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
            0xc0, 0xa8, 0x01, 0x02, // Destination IP (192.168.1.2)
            0x01, 0x02, 0x03, 0x04, // Payload
        ];
        
        let vpn_packet = VpnPacket::from_tun_packet(&packet).unwrap();
        
        assert_eq!(vpn_packet.protocol, 6); // TCP
        assert_eq!(vpn_packet.source_ip.to_string(), "192.168.1.1");
        assert_eq!(vpn_packet.destination_ip.to_string(), "192.168.1.2");
        
        // Test reconstruction
        let reconstructed = vpn_packet.to_bytes().unwrap();
        assert_eq!(packet.len(), reconstructed.len());
    }
    
    #[test]
    fn test_checksum_calculation() {
        // Simple IP header with known checksum
        let header = [
            0x45, 0x00, 0x00, 0x1c, // Ver, IHL, DSCP, ECN, Total Length
            0x00, 0x00, 0x00, 0x00, // Identification, Flags, Fragment Offset 
            0x40, 0x06, 0x00, 0x00, // TTL, Protocol (TCP), Header Checksum placeholder
            0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
            0xc0, 0xa8, 0x01, 0x02, // Destination IP (192.168.1.2)
        ];
        
        let calculated = VpnPacket::calculate_ipv4_checksum(&header);
        
        // Verify checksum matches expected value (actual value depends on header)
        assert_ne!(calculated, 0); // Just verify it's not zero
    }
}