use bytes::{BufMut, BytesMut};
use rand::{rngs::OsRng, Rng, RngCore};
use snow::{Builder, HandshakeState, TransportState, params::NoiseParams};
use std::error::Error;
use std::sync::Arc;
use tokio::sync::MutexGuard;
use thiserror::Error;
use crate::server::config::types::NlxssServerConfig; // Update path

#[derive(Debug, Error)] // Add Error derive
pub enum NoiseError {
    #[error("Snow error: {0}")]
    Snow(#[from] snow::Error),
    #[error("Buffer too small for Noise operation")]
    BufferTooSmall,
    #[error("Invalid or missing obfuscation header")] 
    InvalidHeader,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

// Define different header types for obfuscation
#[derive(Clone, Copy, Debug)]
pub enum ObfuscationHeader {
    ClientHttp1, // Simulates a client HTTP/1.1 request
    ServerHttp1, // Simulates a server HTTP/1.1 response
    // Add other types like HTTP/2, WebSocket, etc. as needed
}

impl ObfuscationHeader {
    fn get_header_bytes(&self) -> &'static [u8] {
        match self {
            ObfuscationHeader::ClientHttp1 => b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n",
            ObfuscationHeader::ServerHttp1 => b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nServer: Nginx\r\nConnection: keep-alive\r\n\r\n",
        }
    }

    // Simple check to see if data starts with a potential header pattern
    // This needs to be robust in a real implementation
    fn matches(&self, data: &[u8]) -> bool {
        match self {
            ObfuscationHeader::ClientHttp1 => data.starts_with(b"GET /"),
            ObfuscationHeader::ServerHttp1 => data.starts_with(b"HTTP/1.1"),
        }
    }

    // Find the end of the header (double CRLF)
    fn find_header_end(data: &[u8]) -> Option<usize> {
        data.windows(4).position(|window| window == b"\r\n\r\n")
    }
}

pub struct NoiseConfig {
    pub key: Arc<Vec<u8>>,
    pub params: NoiseParams, // Store params directly
}

impl NoiseConfig {
    pub fn new() -> Self {
        let mut key = vec![0u8; 32];
        OsRng.fill_bytes(&mut key);
        // Use consistent parameters: XX, Curve25519, ChaChaPoly, BLAKE2s
        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
        Self {
            key: Arc::new(key),
            params,
        }
    }

    // Builder for Initiator (Client)
    pub fn build_initiator(&self) -> Result<HandshakeState, NoiseError> {
        Ok(Builder::new(self.params.clone())
            .local_private_key(&self.key)
            // .remote_public_key(&server_static_public_key) // Needed for IK, not XX initially
            .build_initiator()?)
    }

    // Builder for Responder (Server)
    pub fn build_responder(&self) -> Result<HandshakeState, NoiseError> {
        // TODO: заменить [0u8;32] на настоящий приватный ключ сервера
        let builder = Builder::new(self.params.clone())
            .local_private_key(&[0u8; 32]);
        Ok(builder.build_responder()?)
    }
}

// Encrypt data using the transport state, adding padding and obfuscation header
pub fn encrypt_data(
    noise: &mut TransportState,
    data: &[u8],
    header_type: ObfuscationHeader,
) -> Result<BytesMut, NoiseError> {
    // 1. Add random padding (variable length)
    let padding_len = OsRng.gen_range(16..128); // Example range for padding
    let padded_data_len = data.len() + padding_len;
    let mut padded_data = BytesMut::with_capacity(padded_data_len);
    padded_data.put_slice(data);
    padded_data.put_bytes(0, padding_len); // Append padding bytes

    // 2. Encrypt the padded data
    // Max Noise message size is 65535. Ciphertext adds tag (e.g., 16 bytes for ChaChaPoly).
    let mut ciphertext_buf = BytesMut::with_capacity(padded_data_len + 16);
    // Resize to allow write_message to place ciphertext + tag
    ciphertext_buf.resize(padded_data_len + 16, 0);
    let ciphertext_len = noise.write_message(&padded_data, &mut ciphertext_buf)?;
    ciphertext_buf.truncate(ciphertext_len);

    // 3. Prepend the obfuscation header
    let header_bytes = header_type.get_header_bytes();
    let mut final_packet = BytesMut::with_capacity(header_bytes.len() + ciphertext_len);
    final_packet.put_slice(header_bytes);
    final_packet.put(ciphertext_buf);

    Ok(final_packet)
}

// Decrypt data using the transport state, removing potential obfuscation header and padding
pub fn decrypt_data(
    noise: &mut TransportState,
    received_packet: &[u8],
) -> Result<Option<BytesMut>, NoiseError> {
    // 1. Attempt to identify and strip a known header
    let payload = if let Some(header_end_pos) = ObfuscationHeader::find_header_end(received_packet) {
        // Check if it matches *any* known server/client header pattern before stripping
        // In a real scenario, you'd know which header to expect based on context (client/server)
        if ObfuscationHeader::ServerHttp1.matches(received_packet) || ObfuscationHeader::ClientHttp1.matches(received_packet) {
             &received_packet[header_end_pos + 4..]
        } else {
            // Header end found, but doesn't match known patterns - could be noise or attack
            // For now, assume it's the payload if header pattern is wrong but looks like a header
             &received_packet[header_end_pos + 4..]
            // Alternatively, return Err(NoiseError::InvalidHeader)?
        }
    } else {
        // No header structure found, assume entire packet is payload
        received_packet
    };

    if payload.is_empty() {
        // If after stripping header, payload is empty, nothing to decrypt.
        // This might happen with just keep-alive headers.
        return Ok(None);
    }

    // 2. Decrypt the payload
    // Provide a buffer large enough for plaintext (at most payload.len() - tag_len)
    let mut plaintext_buf = BytesMut::with_capacity(payload.len());
    // Resize allows read_message to write the plaintext
    plaintext_buf.resize(payload.len(), 0);
    let plaintext_len = noise.read_message(payload, &mut plaintext_buf)?;
    plaintext_buf.truncate(plaintext_len);

    // 3. Check for special internal messages (NOISE/EMPTY)
    if plaintext_buf.starts_with(b"NOISE") || plaintext_buf.starts_with(b"EMPTY") || plaintext_buf.starts_with(b"COMMAND") || plaintext_buf.starts_with(b"RESPONSE") {
        // These are internal signals, not user data. Return None.
        // The handling logic in server.rs needs to differentiate based on these prefixes if needed.
        // For now, decrypt_data just indicates it wasn't user VPN data.
        Ok(None)
    } else {
        // 4. Remove padding (find last non-zero byte)
        // This padding removal assumes padding bytes are *only* zeros.
        // A more robust method might involve length prefix, but that adds overhead/signature.
        let data_end = plaintext_buf.iter().rposition(|&b| b != 0);
        if let Some(end_index) = data_end {
            plaintext_buf.truncate(end_index + 1);
        } else {
            // If buffer was all zeros (possible if original data was empty and only padding was sent)
            plaintext_buf.clear();
        }
        Ok(Some(plaintext_buf))
    }
}

// Helper function specifically for decrypting handshake messages
// Handshake messages don't have obfuscation headers or padding
pub fn decrypt_handshake_message(
    noise: &mut HandshakeState,
    message: &[u8],
    payload_buf: &mut [u8], // Provide buffer for potential payload
) -> Result<usize, NoiseError> {
    let len = noise.read_message(message, payload_buf)?;
    Ok(len)
}

// Helper function specifically for encrypting handshake messages
// Handshake messages don't have obfuscation headers or padding
pub fn encrypt_handshake_message(
    noise: &mut HandshakeState,
    payload: &[u8],
    message_buf: &mut [u8], // Provide buffer for ciphertext
) -> Result<usize, NoiseError> {
    let len = noise.write_message(payload, message_buf)?;
    Ok(len)
}

// Async version of decrypt_data that takes a MutexGuard
pub async fn decrypt_data_async<'a>(
    noise: &mut MutexGuard<'a, TransportState>,
    received_packet: &[u8],
) -> Result<Option<BytesMut>, NoiseError> {
    decrypt_data(&mut **noise, received_packet)
}

// Async version of encrypt_data that takes a MutexGuard
pub async fn encrypt_data_async<'a>(
    noise: &mut MutexGuard<'a, TransportState>,
    data: &[u8],
    header_type: ObfuscationHeader,
) -> Result<BytesMut, NoiseError> {
    encrypt_data(&mut **noise, data, header_type)
}
