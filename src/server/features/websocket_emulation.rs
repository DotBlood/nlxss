use std::io;
use bytes::{BufMut, Bytes, BytesMut};
use sha1::{Digest, Sha1};
use base64::{Engine as _, engine::general_purpose};
use thiserror::Error;
use tracing::{debug, trace, warn};

/// WebSocket emulation errors
#[derive(Debug, Error)]
pub enum WebSocketError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),
    
    #[error("Invalid format: {0}")]
    InvalidFormat(String),
    
    #[error("Protocol error: {0}")]
    ProtocolError(String),
}

/// WebSocket frame opcodes as per RFC 6455
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpCode {
    /// Continuation frame
    Continuation = 0,
    /// Text frame
    Text = 1,
    /// Binary frame
    Binary = 2,
    /// Connection close
    Close = 8,
    /// Ping
    Ping = 9,
    /// Pong
    Pong = 10,
}

impl OpCode {
    fn from_u8(value: u8) -> Result<Self, WebSocketError> {
        match value {
            0 => Ok(OpCode::Continuation),
            1 => Ok(OpCode::Text),
            2 => Ok(OpCode::Binary),
            8 => Ok(OpCode::Close),
            9 => Ok(OpCode::Ping),
            10 => Ok(OpCode::Pong),
            _ => Err(WebSocketError::InvalidFormat(format!("Invalid opcode: {}", value))),
        }
    }
}

/// WebSocket frame for RFC 6455 protocol emulation
#[derive(Debug)]
pub struct WebSocketFrame {
    fin: bool,
    rsv1: bool,
    rsv2: bool,
    rsv3: bool,
    opcode: OpCode,
    mask: bool,
    payload_len: usize,
    masking_key: Option<[u8; 4]>,
    payload: Bytes,
}

impl WebSocketFrame {
    /// Create a new WebSocket frame with binary data
    pub fn new_binary(payload: Bytes, mask: bool) -> Self {
        Self {
            fin: true,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: OpCode::Binary,
            mask,
            payload_len: payload.len(),
            masking_key: if mask {
                Some(rand::random())
            } else {
                None
            },
            payload,
        }
    }
    
    /// Create a new WebSocket frame with text data
    pub fn new_text(text: &str, mask: bool) -> Self {
        Self::new_binary(Bytes::copy_from_slice(text.as_bytes()), mask)
    }
    
    /// Create a ping frame
    pub fn new_ping(data: &[u8], mask: bool) -> Self {
        Self {
            fin: true,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: OpCode::Ping,
            mask,
            payload_len: data.len(),
            masking_key: if mask {
                Some(rand::random())
            } else {
                None
            },
            payload: Bytes::copy_from_slice(data),
        }
    }
    
    /// Create a pong frame in response to a ping
    pub fn new_pong(ping_data: &[u8], mask: bool) -> Self {
        Self {
            fin: true,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: OpCode::Pong,
            mask,
            payload_len: ping_data.len(),
            masking_key: if mask {
                Some(rand::random())
            } else {
                None
            },
            payload: Bytes::copy_from_slice(ping_data),
        }
    }
    
    /// Create a close frame with optional reason
    pub fn new_close(code: u16, reason: Option<&str>, mask: bool) -> Self {
        let mut payload = BytesMut::with_capacity(2 + reason.map_or(0, |r| r.len()));
        payload.put_u16(code);
        if let Some(reason) = reason {
            payload.put_slice(reason.as_bytes());
        }
        
        Self {
            fin: true,
            rsv1: false,
            rsv2: false,
            rsv3: false,
            opcode: OpCode::Close,
            mask,
            payload_len: payload.len(),
            masking_key: if mask {
                Some(rand::random())
            } else {
                None
            },
            payload: payload.freeze(),
        }
    }
    
    /// Parse a WebSocket frame from bytes
    pub fn parse(mut data: Bytes) -> Result<Self, WebSocketError> {
        if data.len() < 2 {
            return Err(WebSocketError::InvalidFormat("Frame too short".into()));
        }
        
        // Parse first byte
        let byte1 = data[0];
        let fin = (byte1 & 0x80) != 0;
        let rsv1 = (byte1 & 0x40) != 0;
        let rsv2 = (byte1 & 0x20) != 0;
        let rsv3 = (byte1 & 0x10) != 0;
        let opcode = OpCode::from_u8(byte1 & 0x0F)?;
        
        // Parse second byte
        let byte2 = data[1];
        let mask = (byte2 & 0x80) != 0;
        let mut payload_len = (byte2 & 0x7F) as usize;
        
        // Determine header length based on payload length
        let mut header_len = 2;
        
        if payload_len == 126 {
            if data.len() < 4 {
                return Err(WebSocketError::InvalidFormat("Frame too short for 16-bit length".into()));
            }
            
            payload_len = ((data[2] as usize) << 8) | (data[3] as usize);
            header_len += 2;
        } else if payload_len == 127 {
            if data.len() < 10 {
                return Err(WebSocketError::InvalidFormat("Frame too short for 64-bit length".into()));
            }
            
            // Check that the most significant bit is not set (would make payload len negative)
            if data[2] >= 0x80 {
                return Err(WebSocketError::InvalidFormat("Invalid payload length: most significant bit is set".into()));
            }
            
            payload_len = 0;
            for i in 0..8 {
                payload_len = (payload_len << 8) | (data[2 + i] as usize);
            }
            header_len += 8;
        }
        
        // Parse masking key if present
        let masking_key = if mask {
            if data.len() < header_len + 4 {
                return Err(WebSocketError::InvalidFormat("Frame too short for masking key".into()));
            }
            
            let mut key = [0u8; 4];
            key.copy_from_slice(&data[header_len..header_len + 4]);
            header_len += 4;
            Some(key)
        } else {
            None
        };
        
        // Ensure we have the full frame
        if data.len() < header_len + payload_len {
            return Err(WebSocketError::InvalidFormat(format!(
                "Frame too short: expected {} bytes, got {}",
                header_len + payload_len,
                data.len()
            )));
        }
        
        // Extract payload
        let payload_start = header_len;
        let payload_end = payload_start + payload_len;
        let mut payload = data.slice(payload_start..payload_end);
        
        // Unmask the payload if needed
        if let Some(key) = masking_key {
            let mut unmasked = BytesMut::with_capacity(payload_len);
            
            for (i, &byte) in payload.iter().enumerate() {
                unmasked.put_u8(byte ^ key[i % 4]);
            }
            
            payload = unmasked.freeze();
        }
        
        Ok(Self {
            fin,
            rsv1,
            rsv2,
            rsv3,
            opcode,
            mask,
            payload_len,
            masking_key,
            payload,
        })
    }
    
    /// Encode the WebSocket frame to bytes
    pub fn encode(&self) -> Bytes {
        let mut header_len = 2;
        
        // Determine payload length encoding
        if self.payload_len >= 65536 {
            header_len += 8;
        } else if self.payload_len >= 126 {
            header_len += 2;
        }
        
        // Add space for masking key
        if self.mask {
            header_len += 4;
        }
        
        // Create buffer for header + payload
        let mut buf = BytesMut::with_capacity(header_len + self.payload_len);
        
        // Encode first byte
        let mut byte1 = 0;
        if self.fin {
            byte1 |= 0x80;
        }
        if self.rsv1 {
            byte1 |= 0x40;
        }
        if self.rsv2 {
            byte1 |= 0x20;
        }
        if self.rsv3 {
            byte1 |= 0x10;
        }
        byte1 |= self.opcode as u8;
        buf.put_u8(byte1);
        
        // Encode second byte
        let mut byte2 = 0;
        if self.mask {
            byte2 |= 0x80;
        }
        
        // Encode payload length
        if self.payload_len >= 65536 {
            byte2 |= 127;
            buf.put_u8(byte2);
            
            // Add 64-bit payload length
            buf.put_u64((self.payload_len as u64).to_be());
        } else if self.payload_len >= 126 {
            byte2 |= 126;
            buf.put_u8(byte2);
            
            // Add 16-bit payload length
            buf.put_u16((self.payload_len as u16).to_be());
        } else {
            byte2 |= self.payload_len as u8;
            buf.put_u8(byte2);
        }
        
        // Add masking key if needed
        if self.mask {
            if let Some(key) = self.masking_key {
                buf.put_slice(&key);
                
                // Copy and mask payload
                for (i, &byte) in self.payload.iter().enumerate() {
                    buf.put_u8(byte ^ key[i % 4]);
                }
            } else {
                // This shouldn't happen - mask flag is set but no key is present
                warn!("WebSocket frame has mask flag set but no masking key");
                let key = [0, 0, 0, 0];
                buf.put_slice(&key);
                
                // Copy payload without masking
                buf.put_slice(&self.payload);
            }
        } else {
            // Copy payload directly
            buf.put_slice(&self.payload);
        }
        
        buf.freeze()
    }
    
    /// Get the payload of this frame
    pub fn payload(&self) -> &Bytes {
        &self.payload
    }
    
    /// Get the opcode of this frame
    pub fn opcode(&self) -> OpCode {
        self.opcode
    }
    
    /// Check if this is a control frame
    pub fn is_control(&self) -> bool {
        matches!(self.opcode, OpCode::Close | OpCode::Ping | OpCode::Pong)
    }
    
    /// Check if this frame is final (FIN bit set)
    pub fn is_final(&self) -> bool {
        self.fin
    }
}

/// WebSocket handshake helper for establishing WebSocket connections
pub struct WebSocketHandshake;

impl WebSocketHandshake {
    /// WebSocket protocol GUID from RFC 6455
    const WS_GUID: &'static str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    
    /// Generate the Sec-WebSocket-Accept header value from a client key
    pub fn generate_accept(client_key: &str) -> String {
        let mut hasher = Sha1::new();
        hasher.update(client_key.as_bytes());
        hasher.update(Self::WS_GUID.as_bytes());
        let result = hasher.finalize();
        
        general_purpose::STANDARD.encode(result)
    }
    
    /// Generate a random WebSocket key
    pub fn generate_key() -> String {
        let mut key = [0u8; 16];
        for byte in &mut key {
            *byte = rand::random();
        }
        
        general_purpose::STANDARD.encode(key)
    }
    
    /// Create a WebSocket client handshake request
    pub fn client_handshake(host: &str, path: &str) -> String {
        let key = Self::generate_key();
        
        format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36\r\n\
             \r\n",
            path, host, key
        )
    }
    
    /// Create a WebSocket server handshake response
    pub fn server_handshake(client_key: &str) -> String {
        let accept = Self::generate_accept(client_key);
        
        format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\
             \r\n",
            accept
        )
    }
    
    /// Parse the Sec-WebSocket-Key from a client handshake
    pub fn parse_client_key(handshake: &str) -> Option<String> {
        for line in handshake.lines() {
            if line.starts_with("Sec-WebSocket-Key:") {
                return Some(line[18..].trim().to_string());
            }
        }
        None
    }
}

/// WebSocket emulation for VPN traffic
pub struct WebSocketEmulator {
    is_client: bool,
}

impl WebSocketEmulator {
    /// Create a new WebSocket emulator
    pub fn new(is_client: bool) -> Self {
        Self { is_client }
    }
    
    /// Wrap VPN traffic in a WebSocket frame
    pub fn wrap(&self, data: &[u8]) -> Bytes {
        let frame = WebSocketFrame::new_binary(Bytes::copy_from_slice(data), self.is_client);
        frame.encode()
    }
    
    /// Unwrap VPN traffic from a WebSocket frame
    pub fn unwrap(&self, data: Bytes) -> Result<Bytes, WebSocketError> {
        let frame = WebSocketFrame::parse(data)?;
        
        match frame.opcode() {
            OpCode::Binary => Ok(frame.payload().clone()),
            OpCode::Ping => {
                // For ping frames, return a pong frame
                let pong = WebSocketFrame::new_pong(frame.payload(), self.is_client);
                Ok(pong.encode())
            },
            OpCode::Close => {
                // For close frames, return a close frame
                Err(WebSocketError::ProtocolError("Connection closed by peer".into()))
            },
            _ => Err(WebSocketError::InvalidFormat(format!(
                "Unexpected WebSocket frame type: {:?}", 
                frame.opcode()
            ))),
        }
    }
    
    /// Create a WebSocket ping frame
    pub fn create_ping(&self) -> Bytes {
        let ping_data = rand::random::<u32>().to_be_bytes();
        let frame = WebSocketFrame::new_ping(&ping_data, self.is_client);
        frame.encode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_websocket_handshake() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let accept = WebSocketHandshake::generate_accept(key);
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }
    
    #[test]
    fn test_websocket_frame_encoding() {
        let test_data = b"Hello, WebSocket!";
        let frame = WebSocketFrame::new_binary(Bytes::copy_from_slice(test_data), false);
        let encoded = frame.encode();
        
        let parsed = WebSocketFrame::parse(encoded).unwrap();
        assert_eq!(parsed.payload().as_ref(), test_data);
        assert_eq!(parsed.opcode(), OpCode::Binary);
        assert!(parsed.is_final());
    }
    
    #[test]
    fn test_websocket_emulator() {
        let emulator = WebSocketEmulator::new(true);
        let test_data = b"VPN traffic payload";
        
        let wrapped = emulator.wrap(test_data);
        let unwrapped = emulator.unwrap(wrapped).unwrap();
        
        assert_eq!(unwrapped.as_ref(), test_data);
    }
}