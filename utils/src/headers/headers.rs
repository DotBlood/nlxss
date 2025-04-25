use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum PacketError {
    #[error("Insufficient buffer size: expected {0}, got {1}")]
    InsufficientBuffer(usize, usize),
    #[error("Invalid version: {0}")]
    InvalidVersion(u8),
    #[error("Invalid length: {0}")]
    InvalidLength(u16),
    #[error("Invalid nonce")]
    InvalidNonce,
    #[error("Invalid MAC")]
    InvalidMac,
    #[error("Invalid option format")]
    InvalidOption,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Auth = 0x01,
    DataTCP = 0x02,
    DataUDP = 0x03,
    Control = 0x04,
    Ack = 0x05,
    Error = 0x06,
    Ping = 0x07,
    Shutdown = 0x99,
    I2np = 0x09,
}

impl From<u8> for PacketType {
    fn from(val: u8) -> Self {
        match val {
            0x01 => PacketType::Auth,
            0x02 => PacketType::DataTCP,
            0x03 => PacketType::DataUDP,
            0x04 => PacketType::Control,
            0x05 => PacketType::Ack,
            0x06 => PacketType::Error,
            0x07 => PacketType::Ping,
            0x99 => PacketType::Shutdown,
            0x09 => PacketType::I2np,
            _ => panic!("Unknown packet type: {}", val),
        }
    }
}

impl PacketType {
    pub fn to_u8(&self) -> u8 {
        match self {
            PacketType::Auth => 0x01,
            PacketType::DataTCP => 0x02,
            PacketType::DataUDP => 0x03,
            PacketType::Control => 0x04,
            PacketType::Ack => 0x05,
            PacketType::Error => 0x06,
            PacketType::Ping => 0x07,
            PacketType::Shutdown => 0x99,
            PacketType::I2np => 0x09,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketOption {
    AddressIpv4([u8; 4]),
    AddressIpv6([u8; 16]),
    AddressDomain(String),
    AddressI2p(String),
    Port(u16),
    ProofOfWork(Vec<u8>),
    CommandCode(u8),
    ErrorCode(u8),
    Signature([u8; 64]), // Ed25519 signature for Shutdown
    Timestamp(u64),      // For Shutdown
    SequenceNumber(u64), // For Shutdown
}

impl PacketOption {
    pub fn parse_all(buf: &mut Bytes) -> Result<(Vec<Self>, bool), PacketError> {
        let mut options = Vec::new();
        let mut found_padding = false;
        while buf.has_remaining() {
            if buf.remaining() < 2 {
                return Err(PacketError::InvalidOption);
            }
            let opt_type = buf.get_u8();
            let opt_len = buf.get_u8() as usize;
            // Если встретили padding (нулевые байты), корректно завершаем парсинг
            if opt_type == 0 && opt_len == 0 {
                found_padding = true;
                break;
            }
            if opt_len == 0 || buf.remaining() < opt_len {
                return Err(PacketError::InvalidOption);
            }
            let opt_data = buf.copy_to_bytes(opt_len);
            match opt_type {
                0x03 => {
                    if opt_len != 8 {
                        return Err(PacketError::InvalidOption);
                    }
                    options.push(PacketOption::ProofOfWork(opt_data.to_vec()));
                }
                0x04 => {
                    if opt_len == 4 {
                        let mut addr = [0u8; 4];
                        addr.copy_from_slice(&opt_data);
                        options.push(PacketOption::AddressIpv4(addr));
                    } else if opt_len == 16 {
                        let mut addr = [0u8; 16];
                        addr.copy_from_slice(&opt_data);
                        options.push(PacketOption::AddressIpv6(addr));
                    } else if opt_len == 60 {
                        let domain = String::from_utf8(opt_data.to_vec())
                            .map_err(|_| PacketError::InvalidOption)?;
                        if domain.ends_with(".b32.i2p") {
                            options.push(PacketOption::AddressI2p(domain));
                        } else {
                            return Err(PacketError::InvalidOption);
                        }
                    } else if opt_len > 0 && opt_len <= 255 {
                        let domain = String::from_utf8(opt_data.to_vec())
                            .map_err(|_| PacketError::InvalidOption)?;
                        options.push(PacketOption::AddressDomain(domain));
                    } else {
                        return Err(PacketError::InvalidOption);
                    }
                }
                0x05 if opt_len == 2 => {
                    let port = u16::from_be_bytes([opt_data[0], opt_data[1]]);
                    options.push(PacketOption::Port(port));
                }
                0x06 if opt_len == 1 => options.push(PacketOption::CommandCode(opt_data[0])),
                0x07 if opt_len == 1 => options.push(PacketOption::ErrorCode(opt_data[0])),
                0x08 if opt_len == 64 => {
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&opt_data);
                    options.push(PacketOption::Signature(sig));
                }
                0x09 if opt_len == 8 => {
                    let ts = u64::from_be_bytes(
                        opt_data[..8]
                            .try_into()
                            .map_err(|_| PacketError::InvalidOption)?,
                    );
                    options.push(PacketOption::Timestamp(ts));
                }
                0x0A if opt_len == 8 => {
                    let seq = u64::from_be_bytes(
                        opt_data[..8]
                            .try_into()
                            .map_err(|_| PacketError::InvalidOption)?,
                    );
                    options.push(PacketOption::SequenceNumber(seq));
                }
                _ => {
                    return Err(PacketError::InvalidOption);
                }
            }
        }
        Ok((options, found_padding))
    }

    pub fn write_all(options: &[Self], buf: &mut BytesMut) {
        for opt in options {
            match opt {
                PacketOption::AddressIpv4(addr) => {
                    buf.put_u8(0x04);
                    buf.put_u8(4);
                    buf.put_slice(&addr[..]);
                }
                PacketOption::AddressIpv6(addr) => {
                    buf.put_u8(0x04);
                    buf.put_u8(16);
                    buf.put_slice(&addr[..]);
                }
                PacketOption::AddressDomain(domain) => {
                    buf.put_u8(0x04);
                    buf.put_u8(domain.len() as u8);
                    buf.put_slice(domain.as_bytes());
                }
                PacketOption::AddressI2p(addr) => {
                    buf.put_u8(0x04);
                    buf.put_u8(addr.len() as u8);
                    buf.put_slice(addr.as_bytes());
                }
                PacketOption::Port(port) => {
                    buf.put_u8(0x05);
                    buf.put_u8(2);
                    buf.put_u16(*port);
                }
                PacketOption::ProofOfWork(pow) => {
                    buf.put_u8(0x03);
                    buf.put_u8(pow.len() as u8);
                    buf.put_slice(pow);
                }
                PacketOption::CommandCode(code) => {
                    buf.put_u8(0x06);
                    buf.put_u8(1);
                    buf.put_u8(*code);
                }
                PacketOption::ErrorCode(code) => {
                    buf.put_u8(0x07);
                    buf.put_u8(1);
                    buf.put_u8(*code);
                }
                PacketOption::Signature(sig) => {
                    buf.put_u8(0x08);
                    buf.put_u8(64);
                    buf.put_slice(&sig[..]);
                }
                PacketOption::Timestamp(ts) => {
                    buf.put_u8(0x09);
                    buf.put_u8(8);
                    buf.put_u64(*ts);
                }
                PacketOption::SequenceNumber(seq) => {
                    buf.put_u8(0x0A);
                    buf.put_u8(8);
                    buf.put_u64(*seq);
                }
            }
        }
        // Добавляем padding (0x00, 0x00) после всех опций для симметрии сериализации/десериализации
        buf.put_u8(0x00);
        buf.put_u8(0x00);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub packet_type: PacketType,
    pub session_id: u32,
    pub length: u16,
    pub flags: u8,
    pub nonce: [u8; 12],
    pub options: Vec<PacketOption>,
    pub reserved: [u8; 4],
}

impl PacketHeader {
    pub const MIN_SIZE: usize = 1 + 1 + 4 + 2 + 1 + 12 + 4;

    pub fn new(
        packet_type: PacketType,
        session_id: u32,
        payload_len: usize,
        flags: u8,
        nonce: [u8; 12],
        options: Vec<PacketOption>,
    ) -> Result<Self, PacketError> {
        if payload_len > u16::MAX as usize {
            return Err(PacketError::InvalidLength(payload_len as u16));
        }
        if nonce.iter().all(|&x| x == 0) {
            return Err(PacketError::InvalidNonce);
        }
        Ok(PacketHeader {
            version: 0x00, // Версия протокола 0x00
            packet_type,
            session_id,
            length: payload_len as u16,
            flags,
            nonce,
            options,
            reserved: [0; 4],
        })
    }

    pub fn parse(buf: &mut Bytes) -> Result<Self, PacketError> {
        if buf.remaining() < Self::MIN_SIZE {
            return Err(PacketError::InsufficientBuffer(
                Self::MIN_SIZE,
                buf.remaining(),
            ));
        }
        let version = buf.get_u8();
        if version != 0x00 {
            // Ожидаем версию 0x00
            return Err(PacketError::InvalidVersion(version));
        }
        let packet_type = PacketType::from(buf.get_u8());
        let session_id = buf.get_u32();
        let length = buf.get_u16();
        let flags = buf.get_u8();
        let mut nonce = [0u8; 12];
        buf.copy_to_slice(&mut nonce);
        if nonce.iter().all(|&x| x == 0) {
            return Err(PacketError::InvalidNonce);
        }
        // Парсим опции до padding, затем сразу читаем reserved (4 байта)
        let mut options = Vec::new();
        let mut found_padding = false;
        if buf.remaining() > 4 {
            let mut options_buf = buf.split_to(buf.remaining() - 4);
            let (opts, padding) = PacketOption::parse_all(&mut options_buf)?;
            options = opts;
            found_padding = padding;
            if !found_padding {
                return Err(PacketError::InvalidOption);
            }
        }
        if buf.remaining() != 4 {
            return Err(PacketError::InvalidOption);
        }
        let mut reserved = [0u8; 4];
        buf.copy_to_slice(&mut reserved);
        Ok(PacketHeader {
            version,
            packet_type,
            session_id,
            length,
            flags,
            nonce,
            options,
            reserved,
        })
    }

    pub fn write(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version);
        buf.put_u8(self.packet_type.to_u8());
        buf.put_u32(self.session_id);
        buf.put_u16(self.length);
        buf.put_u8(self.flags);
        buf.put_slice(&self.nonce);
        PacketOption::write_all(&self.options, buf);
        buf.put_slice(&self.reserved);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: Bytes,
    pub mac: [u8; 16],
}

impl Packet {
    pub fn new(
        header: PacketHeader,
        payload: Bytes,
        mac_key: &[u8; 32],
    ) -> Result<Self, PacketError> {
        if header.length as usize != payload.len() {
            return Err(PacketError::InvalidLength(header.length));
        }
        let mut buf = BytesMut::new();
        header.write(&mut buf);
        buf.put_slice(&payload);
        let mac = crate::i2p::i2p_crypto::poly1305_mac(mac_key, &buf);
        Ok(Packet {
            header,
            payload,
            mac,
        })
    }

    pub fn parse(buf: &mut Bytes, mac_key: &[u8; 32]) -> Result<Self, PacketError> {
        let mut header_buf = buf.clone();
        let header = PacketHeader::parse(&mut header_buf)?;
        if buf.remaining() < header.length as usize + 16 {
            return Err(PacketError::InsufficientBuffer(
                header.length as usize + 16,
                buf.remaining(),
            ));
        }
        let payload = buf.copy_to_bytes(header.length as usize);
        let mut mac = [0u8; 16];
        buf.copy_to_slice(&mut mac);

        // Verify MAC
        let mut mac_buf = BytesMut::new();
        header.write(&mut mac_buf);
        mac_buf.put_slice(&payload);
        crate::i2p::i2p_crypto::verify_poly1305_mac(mac_key, &mac_buf, &mac)
            .map_err(|_| PacketError::InvalidMac)?;
        Ok(Packet {
            header,
            payload,
            mac,
        })
    }

    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.write(&mut buf);
        buf.freeze()
    }

    pub fn write(&self, buf: &mut BytesMut) {
        self.header.write(buf);
        buf.put_slice(&self.payload);
        buf.put_slice(&self.mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_packet_shutdown() {
        let mac_key = [0u8; 32];
        let i2p_addr = format!("{}{}", "a".repeat(52), ".b32.i2p"); // 52+8=60
        assert_eq!(i2p_addr.len(), 60);
        let header = PacketHeader::new(
            PacketType::Shutdown,
            0x12345678,
            0,
            0x01,
            [1u8; 12],
            vec![
                PacketOption::AddressI2p(i2p_addr.clone()),
                PacketOption::Signature([0u8; 64]),
                PacketOption::Timestamp(1234567890),
                PacketOption::SequenceNumber(1),
            ],
        )
        .unwrap();
        let payload = Bytes::new();
        let packet = Packet::new(header, payload.clone(), &mac_key).unwrap();
        let mut buf = BytesMut::with_capacity(128);
        packet.write(&mut buf);
        let mut bytes = buf.freeze();
        let parsed = Packet::parse(&mut bytes, &mac_key).unwrap();
        assert_eq!(parsed.header.packet_type, PacketType::Shutdown);
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.mac, packet.mac);
    }
    #[test]
    fn test_packet_auth() {
        let mac_key = [0u8; 32];
        let header = PacketHeader::new(
            PacketType::Auth,
            0,
            16,
            0,
            [1u8; 12],
            vec![PacketOption::ProofOfWork(vec![0u8; 8])],
        )
        .unwrap();
        let payload = Bytes::from(vec![0u8; 16]);
        let packet = Packet::new(header, payload.clone(), &mac_key).unwrap();
        let mut buf = BytesMut::with_capacity(128);
        packet.write(&mut buf);
        let mut bytes = buf.freeze();
        let parsed = Packet::parse(&mut bytes, &mac_key).unwrap();
        assert_eq!(parsed.header.packet_type, PacketType::Auth);
        assert_eq!(parsed.payload, payload);
    }
    #[test]
    fn test_invalid_mac() {
        let mac_key = [0u8; 32];
        let header = PacketHeader::new(PacketType::DataTCP, 0, 10, 0, [1u8; 12], vec![]).unwrap();
        let payload = Bytes::from(vec![0u8; 10]);
        let packet = Packet::new(header, payload, &mac_key).unwrap();
        let mut buf = BytesMut::new();
        packet.write(&mut buf);
        // Портим весь MAC (16 байт)
        let len = buf.len();
        for i in (len - 16)..len {
            buf[i] ^= 0xFF;
        }
        let mut bytes = buf.freeze();
        let result = Packet::parse(&mut bytes, &mac_key);
        assert!(matches!(result, Err(PacketError::InvalidMac)));
    }
}
