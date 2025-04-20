use rand::{Rng, thread_rng, rngs::OsRng};
use tokio::time::Duration;
use tracing::trace;
use zeroize::{Zeroize, ZeroizeOnDrop};
use bytes::{BufMut, BytesMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::io;
use bytes::{Bytes, BytesMut, BufMut};
use rand::Rng;
use thiserror::Error;
use tracing::{debug, trace};

// Удалено: теперь используйте core::obfuscation::*
/// Структура для хранения заголовка-обфускатора данных
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct ObfuscationHeader {
    /// Размер случайного паддинга
    pub padding_size: u16,
    /// Случайное значение для предотвращения повторов
    pub nonce: [u8; 12],
}

impl ObfuscationHeader {
    /// Создает новый заголовок с рандомным паддингом
    pub fn new() -> Self {
        let mut header = Self {
            padding_size: thread_rng().gen_range(600..1400),
            nonce: [0u8; 12],
        };
        thread_rng().fill(&mut header.nonce[..]);
        header
    }
}

/// Padding strategies for obfuscation
#[derive(Debug, Clone, Copy)]
pub enum PaddingStrategy {
    /// No padding
    None,
    /// Fixed amount of padding
    Fixed(usize),
    /// Random padding within a range
    Random { min: usize, max: usize },
    /// Pad to a multiple of a specified size
    Multiple { base: usize, max_pad: usize },
    /// Smart padding that varies based on traffic analysis
    Smart,
}

/// Obfuscation methods for network packets
#[derive(Debug, Clone, Copy)]
pub enum ObfuscationMethod {
    /// No obfuscation
    None,
    /// Add HTTP-like headers
    HttpHeader,
    /// Add WebSocket-like framing
    WebSocket,
    /// Custom binary obfuscation
    CustomBinary,
}

/// Traffic padding and obfuscation manager
pub struct TrafficObfuscator {
    /// Current padding strategy
    padding_strategy: PaddingStrategy,
    /// Obfuscation method
    obfuscation_method: ObfuscationMethod,
    /// Statistics for smart padding
    stats: Arc<ObfuscationStats>,
}

/// Statistics for smart padding decisions
pub struct ObfuscationStats {
    /// Total bytes sent
    bytes_sent: AtomicUsize,
    /// Total bytes received
    bytes_received: AtomicUsize,
    /// Number of packets sent
    packets_sent: AtomicUsize,
    /// Number of packets received
    packets_received: AtomicUsize,
    /// Last padding used
    last_padding: AtomicUsize,
}

impl Default for TrafficObfuscator {
    fn default() -> Self {
        Self {
            padding_strategy: PaddingStrategy::Random { min: 16, max: 128 },
            obfuscation_method: ObfuscationMethod::HttpHeader,
            stats: Arc::new(ObfuscationStats {
                bytes_sent: AtomicUsize::new(0),
                bytes_received: AtomicUsize::new(0),
                packets_sent: AtomicUsize::new(0),
                packets_received: AtomicUsize::new(0),
                last_padding: AtomicUsize::new(0),
            }),
        }
    }
}

impl TrafficObfuscator {
    /// Create a new traffic obfuscator
    pub fn new(padding: PaddingStrategy, method: ObfuscationMethod) -> Self {
        Self {
            padding_strategy: padding,
            obfuscation_method: method,
            stats: Arc::new(ObfuscationStats {
                bytes_sent: AtomicUsize::new(0),
                bytes_received: AtomicUsize::new(0),
                packets_sent: AtomicUsize::new(0),
                packets_received: AtomicUsize::new(0),
                last_padding: AtomicUsize::new(0),
            }),
        }
    }
    
    /// Apply padding and obfuscation to data
    pub fn obfuscate(&self, data: &[u8]) -> BytesMut {
        let mut rng = OsRng;
        let padding_size = match self.padding_strategy {
            PaddingStrategy::None => 0,
            PaddingStrategy::Fixed(size) => size,
            PaddingStrategy::Random { min, max } => rng.gen_range(min..=max),
            PaddingStrategy::Multiple { base, max_pad } => {
                let remainder = data.len() % base;
                if (remainder == 0) {
                    rng.gen_range(0..=max_pad)
                } else {
                    (base - remainder) + rng.gen_range(0..=max_pad)
                }
            },
            PaddingStrategy::Smart => self.calculate_smart_padding(data.len()),
        };
        
        // Create a buffer with room for obfuscation headers, data, and padding
        let mut output = match self.obfuscation_method {
            ObfuscationMethod::None => {
                let mut buf = BytesMut::with_capacity(data.len() + padding_size);
                buf.put_slice(data);
                buf
            },
            ObfuscationMethod::HttpHeader => {
                self.apply_http_header_obfuscation(data, padding_size)
            },
            ObfuscationMethod::WebSocket => {
                self.apply_websocket_obfuscation(data, padding_size)
            },
            ObfuscationMethod::CustomBinary => {
                self.apply_custom_binary_obfuscation(data, padding_size)
            },
        };
        
        // Update statistics
        self.stats.bytes_sent.fetch_add(output.len(), Ordering::Relaxed);
        self.stats.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.stats.last_padding.store(padding_size, Ordering::Relaxed);
        
        trace!(
            "Applied obfuscation: method={:?}, data_len={}, padding_size={}, total_size={}",
            self.obfuscation_method,
            data.len(),
            padding_size,
            output.len()
        );
        
        output
    }
    
    /// Record received data for statistics
    pub fn record_received(&self, data: &[u8]) {
        self.stats.bytes_received.fetch_add(data.len(), Ordering::Relaxed);
        self.stats.packets_received.fetch_add(1, Ordering::Relaxed);
    }
    
    /// Calculate padding size based on smart algorithm
    fn calculate_smart_padding(&self, data_len: usize) -> usize {
        let mut rng = OsRng;
        
        // Basic idea: vary padding more when we detect patterns or surveillance
        
        // Get current statistics
        let sent = self.stats.bytes_sent.load(Ordering::Relaxed);
        let received = self.stats.bytes_received.load(Ordering::Relaxed);
        let last_pad = self.stats.last_padding.load(Ordering::Relaxed);
        
        // Calculate padding based on various factors
        let base_padding = match data_len {
            0..=128 => rng.gen_range(16..=128), // Small packets get moderate padding
            129..=512 => rng.gen_range(32..=256), // Medium packets get more padding
            _ => rng.gen_range(64..=512), // Large packets get substantial padding
        };
        
        // Adjust padding based on traffic balance
        let ratio_factor = if received > 0 {
            let ratio = sent as f64 / received as f64;
            if ratio > 2.0 {
                // We're sending much more than receiving; look less suspicious
                0.8 // Reduce padding
            } else if ratio < 0.5 {
                // We're receiving much more than sending; add noise
                1.5 // Increase padding
            } else {
                1.0 // Balanced traffic
            }
        } else {
            1.2 // No received data yet, be cautious
        };
        
        // Avoid consistent padding patterns
        let avoid_repeat_factor = if last_pad > 0 && 
           (last_pad >= base_padding * 0.8 as usize && last_pad <= base_padding * 1.2 as usize) {
            // Last padding was similar, change it more significantly
            if rng.gen_bool(0.5) {
                0.6 // Much less padding
            } else {
                1.4 // Much more padding
            }
        } else {
            1.0 // No need to adjust
        };
        
        // Calculate final padding size
        let final_padding = (base_padding as f64 * ratio_factor * avoid_repeat_factor) as usize;
        
        // Ensure we stay within reasonable bounds
        final_padding.clamp(16, 1024)
    }
    
    /// Apply HTTP-like header obfuscation
    fn apply_http_header_obfuscation(&self, data: &[u8], padding_size: usize) -> BytesMut {
        let mut rng = OsRng;
        
        // Choose a random HTTP status or request for camouflage
        let is_response = rng.gen_bool(0.5);
        
        let mut buf = BytesMut::with_capacity(data.len() + padding_size + 200); // Extra space for headers
        
        if (is_response) {
            // HTTP Response camouflage
            buf.put_slice(b"HTTP/1.1 200 OK\r\n");
            buf.put_slice(b"Server: nginx/1.20.0\r\n");
            buf.put_slice(b"Date: Mon, 01 Jan 2023 12:00:00 GMT\r\n");
            buf.put_slice(b"Content-Type: application/octet-stream\r\n");
            buf.put_slice(format!("Content-Length: {}\r\n", data.len() + padding_size).as_bytes());
            buf.put_slice(b"Connection: keep-alive\r\n");
            
            // Add some random headers
            if (rng.gen_bool(0.7)) {
                buf.put_slice(b"Cache-Control: max-age=3600\r\n");
            }
            if (rng.gen_bool(0.5)) {
                buf.put_slice(b"X-Frame-Options: SAMEORIGIN\r\n");
            }
            if (rng.gen_bool(0.6)) {
                buf.put_slice(b"X-Content-Type-Options: nosniff\r\n");
            }
        } else {
            // HTTP Request camouflage
            let paths = ["/api/v1/data", "/index.html", "/status", "/content/file"];
            let path = paths[rng.gen_range(0..paths.len())];
            
            buf.put_slice(format!("GET {} HTTP/1.1\r\n", path).as_bytes());
            buf.put_slice(b"Host: example.com\r\n");
            buf.put_slice(b"Accept: */*\r\n");
            buf.put_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36\r\n");
            
            if (rng.gen_bool(0.6)) {
                buf.put_slice(b"Accept-Language: en-US,en;q=0.9\r\n");
            }
            if (rng.gen_bool(0.5)) {
                buf.put_slice(b"Accept-Encoding: gzip, deflate, br\r\n");
            }
        }
        
        // End of headers
        buf.put_slice(b"\r\n");
        
        // Original data
        buf.put_slice(data);
        
        // Add padding
        if (padding_size > 0) {
            let mut padding = vec![0u8; padding_size];
            rng.fill(&mut padding[..]);
            buf.put_slice(&padding);
        }
        
        buf
    }
    
    /// Apply WebSocket-like obfuscation
    fn apply_websocket_obfuscation(&self, data: &[u8], padding_size: usize) -> BytesMut {
        let mut rng = OsRng;
        let total_len = data.len() + padding_size;
        
        let mut buf = BytesMut::with_capacity(total_len + 14); // Max WebSocket overhead
        
        // WebSocket frame header
        // FIN bit (1) | RSV bits (000) | Opcode (0010 for binary)
        buf.put_u8(0x82);
        
        // Mask bit (0 for server frames) | Length
        if (total_len < 126) {
            buf.put_u8(total_len as u8);
        } else if (total_len <= 65535) {
            buf.put_u8(126);
            buf.put_u16(total_len as u16);
        } else {
            buf.put_u8(127);
            buf.put_u64(total_len as u64);
        }
        
        // Original data
        buf.put_slice(data);
        
        // Add padding
        if (padding_size > 0) {
            let mut padding = vec![0u8; padding_size];
            rng.fill(&mut padding[..]);
            buf.put_slice(&padding);
        }
        
        buf
    }
    
    /// Apply custom binary obfuscation
    fn apply_custom_binary_obfuscation(&self, data: &[u8], padding_size: usize) -> BytesMut {
        let mut rng = OsRng;
        
        // Create a 16-byte custom header with some recognizable pattern and randomness
        let mut header = [0u8; 16];
        // Magic bytes for internally recognizing our protocol
        header[0] = 0x4E; // 'N'
        header[1] = 0x4C; // 'L'
        header[2] = 0x58; // 'X'
        header[3] = 0x53; // 'S'
        // Version
        header[4] = 0x01;
        // Random bytes to vary the pattern
        rng.fill(&mut header[5..12]);
        // Length (for simplicity, just 32-bit value)
        let total_len = (data.len() + padding_size) as u32;
        header[12] = ((total_len >> 24) & 0xFF) as u8;
        header[13] = ((total_len >> 16) & 0xFF) as u8;
        header[14] = ((total_len >> 8) & 0xFF) as u8;
        header[15] = (total_len & 0xFF) as u8;
        
        let mut buf = BytesMut::with_capacity(16 + data.len() + padding_size);
        
        // Add header
        buf.put_slice(&header);
        
        // Add original data
        buf.put_slice(data);
        
        // Add padding
        if (padding_size > 0) {
            let mut padding = vec![0u8; padding_size];
            rng.fill(&mut padding[..]);
            buf.put_slice(&padding);
        }
        
        buf
    }
    
    /// Generate random padding traffic for cover
    pub fn generate_noise_packet(&self) -> BytesMut {
        let mut rng = OsRng;
        
        // Generate random payload size
        let payload_size = rng.gen_range(32..512);
        let mut payload = vec![0u8; payload_size];
        rng.fill(&mut payload[..]);
        
        // Add a marker to identify this as a noise packet
        payload[0] = b'N';
        payload[1] = b'O';
        payload[2] = b'I';
        payload[3] = b'S';
        payload[4] = b'E';
        
        // Obfuscate the noise packet
        self.obfuscate(&payload)
    }
    
    /// Schedule periodic noise to help evade traffic analysis
    pub async fn schedule_noise(self, interval_range: (Duration, Duration)) -> tokio::task::JoinHandle<()> {
        let stats = self.stats.clone();
        
        tokio::spawn(async move {
            let mut rng = OsRng;
            
            loop {
                // Generate a random interval within the specified range
                let min_ms = interval_range.0.as_millis() as u64;
                let max_ms = interval_range.1.as_millis() as u64;
                let delay_ms = rng.gen_range(min_ms..=max_ms);
                
                // Wait for the random interval
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                
                // Generate a noise packet
                let _noise = self.generate_noise_packet();
                
                // Update statistics
                stats.bytes_sent.fetch_add(_noise.len(), Ordering::Relaxed);
                stats.packets_sent.fetch_add(1, Ordering::Relaxed);
            }
        })
    }
}

/// Добавляет случайную задержку для имитации естественного поведения
pub async fn add_traffic_jitter() {
    let jitter_ms = thread_rng().gen_range(2..50);
    trace!("Добавлена задержка трафика: {} мс", jitter_ms);
    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
}

/// Обфускация размера пакета добавлением случайного количества мусорных данных
pub fn obfuscate_packet_size(data: &[u8]) -> Vec<u8> {
    let header = ObfuscationHeader::new();
    let padding_size = header.padding_size as usize;
    
    let mut result = Vec::with_capacity(data.len() + padding_size + 16); // 16 байт - размер заголовка
    
    // Добавляем заголовок
    result.extend_from_slice(&header.padding_size.to_be_bytes());
    result.extend_from_slice(&header.nonce);
    
    // Добавляем полезные данные
    result.extend_from_slice(data);
    
    // Добавляем паддинг
    let padding = vec![0u8; padding_size];
    result.extend_from_slice(&padding);
    
    result
}

/// Деобфускация пакета, удаление мусорных данных
pub fn deobfuscate_packet(data: &[u8]) -> Option<Vec<u8>> {
    if (data.len() < 14) { // минимум 2 байта размер + 12 байт nonce
        return None;
    }
    
    // Извлекаем размер паддинга
    let padding_size = u16::from_be_bytes([data[0], data[1]]) as usize;
    
    // Извлекаем данные без заголовка и паддинга
    let payload_start = 14; // 2 байта размер + 12 байт nonce
    let payload_end = data.len() - padding_size;
    
    if (payload_end <= payload_start || payload_end > data.len()) {
        return None;
    }
    
    Some(data[payload_start..payload_end].to_vec())
}

/// Obfuscation errors
#[derive(Debug, Error)]
pub enum ObfuscationError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),
    
    #[error("Invalid format: {0}")]
    InvalidFormat(String),
}

/// Types of traffic obfuscation methods
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfuscationType {
    /// No obfuscation, data is passed through unchanged
    None,
    /// Traffic padding: add random padding to mask packet sizes
    Padding,
    /// HTTP emulation: make traffic look like HTTP requests/responses
    Http,
}

/// Obfuscation settings
pub struct ObfuscationSettings {
    /// Type of obfuscation to use
    obfuscation_type: ObfuscationType,
    
    /// Minimum padding size (for Padding type)
    min_padding: usize,
    
    /// Maximum padding size (for Padding type)
    max_padding: usize,
    
    /// Whether to randomize padding size
    randomize_padding: bool,
}

impl Default for ObfuscationSettings {
    fn default() -> Self {
        Self {
            obfuscation_type: ObfuscationType::None,
            min_padding: 0,
            max_padding: 128,
            randomize_padding: true,
        }
    }
}

impl ObfuscationSettings {
    /// Create new settings with specified obfuscation type
    pub fn new(obfuscation_type: ObfuscationType) -> Self {
        let mut settings = Self::default();
        settings.obfuscation_type = obfuscation_type;
        settings
    }
    
    /// Set padding range
    pub fn with_padding_range(mut self, min: usize, max: usize) -> Self {
        self.min_padding = min.min(max);
        self.max_padding = max;
        self
    }
    
    /// Set whether to randomize padding
    pub fn with_randomized_padding(mut self, randomize: bool) -> Self {
        self.randomize_padding = randomize;
        self
    }
}

/// Handler for traffic obfuscation
pub struct ObfuscationHandler {
    settings: ObfuscationSettings,
}

impl ObfuscationHandler {
    /// Create a new obfuscation handler with the given settings
    pub fn new(settings: ObfuscationSettings) -> Self {
        Self { settings }
    }
    
    /// Obfuscate the given data according to settings
    pub fn obfuscate(&self, data: &[u8]) -> Result<Bytes, ObfuscationError> {
        match self.settings.obfuscation_type {
            ObfuscationType::None => Ok(Bytes::copy_from_slice(data)),
            ObfuscationType::Padding => self.add_padding(data),
            ObfuscationType::Http => self.http_obfuscate(data),
        }
    }
    
    /// De-obfuscate the given data according to settings
    pub fn deobfuscate(&self, data: Bytes) -> Result<Bytes, ObfuscationError> {
        match self.settings.obfuscation_type {
            ObfuscationType::None => Ok(data),
            ObfuscationType::Padding => self.remove_padding(data),
            ObfuscationType::Http => self.http_deobfuscate(data),
        }
    }
    
    /// Add padding to data
    fn add_padding(&self, data: &[u8]) -> Result<Bytes, ObfuscationError> {
        let padding_size = if (self.settings.randomize_padding) {
            let mut rng = rand::thread_rng();
            rng.gen_range(self.settings.min_padding..=self.settings.max_padding)
        } else {
            self.settings.max_padding
        };
        
        // Create buffer with format: [original_size(4 bytes)][original_data][padding]
        let mut buffer = BytesMut::with_capacity(4 + data.len() + padding_size);
        
        // Write original data size
        buffer.put_u32(data.len() as u32);
        
        // Write original data
        buffer.extend_from_slice(data);
        
        // Add random padding
        let mut rng = rand::thread_rng();
        for _ in 0..padding_size {
            buffer.put_u8(rng.gen());
        }
        
        trace!("Added padding: original={}, padded={}", data.len(), buffer.len());
        Ok(buffer.freeze())
    }
    
    /// Remove padding from data
    fn remove_padding(&self, data: Bytes) -> Result<Bytes, ObfuscationError> {
        if (data.len() < 4) {
            return Err(ObfuscationError::InvalidFormat("Data too short to contain size header".into()));
        }
        
        // Extract original data size
        let original_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        
        if (data.len() < 4 + original_size) {
            return Err(ObfuscationError::InvalidFormat(format!(
                "Data too short: expected at least {} bytes, got {}",
                4 + original_size, 
                data.len()
            )));
        }
        
        // Extract original data
        Ok(data.slice(4..4 + original_size))
    }
    
    /// Make data look like HTTP traffic
    fn http_obfuscate(&self, data: &[u8]) -> Result<Bytes, ObfuscationError> {
        // Create a fake HTTP request/response to hide the data
        // Format: [type(1)][size(4)][http_headers][data]
        // where type is 0 for request and 1 for response
        
        let mut rng = rand::thread_rng();
        let is_response = rng.gen_bool(0.5);
        
        let mut buffer = BytesMut::new();
        
        // Write message type
        buffer.put_u8(if (is_response) { 1 } else { 0 });
        
        // Placeholder for data size (will be filled later)
        buffer.put_u32(0);
        
        // Create HTTP headers
        let (headers, body_prefix, body_suffix) = if (is_response) {
            // HTTP response
            let status = rng.gen_range(200..=299); // Success status codes
            let headers = format!(
                "HTTP/1.1 {} OK\r\n\
                 Server: nginx/1.18.0\r\n\
                 Date: {}\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\
                 Connection: keep-alive\r\n\
                 \r\n",
                status,
                httpdate::fmt_http_date(std::time::SystemTime::now()),
                data.len()
            );
            
            (headers, "", "")
        } else {
            // HTTP request
            let methods = ["GET", "POST", "PUT", "DELETE"];
            let method = methods[rng.gen_range(0..methods.len())];
            let paths = ["/api/v1/data", "/stream", "/upload", "/resources", "/assets/content"];
            let path = paths[rng.gen_range(0..paths.len())];
            
            let headers = format!(
                "{} {} HTTP/1.1\r\n\
                 Host: api.example.com\r\n\
                 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36\r\n\
                 Accept: */*\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\
                 Connection: keep-alive\r\n\
                 \r\n",
                method, path, data.len()
            );
            
            (headers, "", "")
        };
        
        // Write headers
        buffer.extend_from_slice(headers.as_bytes());
        buffer.extend_from_slice(body_prefix.as_bytes());
        
        // Write actual data
        buffer.extend_from_slice(data);
        buffer.extend_from_slice(body_suffix.as_bytes());
        
        // Update the size field
        let data_size = buffer.len() - 5; // Minus the type and size field
        let size_bytes = (data_size as u32).to_be_bytes();
        buffer[1] = size_bytes[0];
        buffer[2] = size_bytes[1];
        buffer[3] = size_bytes[2];
        buffer[4] = size_bytes[3];
        
        trace!("Created HTTP obfuscated data: original={}, obfuscated={}", data.len(), buffer.len());
        Ok(buffer.freeze())
    }
    
    /// Extract real data from HTTP obfuscated traffic
    fn http_deobfuscate(&self, data: Bytes) -> Result<Bytes, ObfuscationError> {
        if (data.len() < 5) {
            return Err(ObfuscationError::InvalidFormat("Data too short to contain header".into()));
        }
        
        // Extract message type and size
        let _is_response = data[0] == 1;
        let data_size = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
        
        if (data.len() < 5 + data_size) {
            return Err(ObfuscationError::InvalidFormat(format!(
                "Data too short: expected at least {} bytes, got {}",
                5 + data_size,
                data.len()
            )));
        }
        
        // Find the start of HTTP body (after \r\n\r\n)
        let headers_end = find_headers_end(&data[5..]);
        if (headers_end == 0) {
            return Err(ObfuscationError::InvalidFormat("Invalid HTTP headers".into()));
        }
        
        // Extract body (real data)
        let body_start = 5 + headers_end;
        let http_end = body_start + data_size - headers_end;
        
        if (http_end > data.len()) {
            return Err(ObfuscationError::InvalidFormat("Invalid data size".into()));
        }
        
        Ok(data.slice(body_start..http_end))
    }
}

/// Find the end of HTTP headers (position after \r\n\r\n)
fn find_headers_end(data: &[u8]) -> usize {
    let mut i = 0;
    let len = data.len();
    
    while (i + 3 < len) {
        if (data[i] == b'\r' && data[i + 1] == b'\n' && data[i + 2] == b'\r' && data[i + 3] == b'\n') {
            return i + 4;
        }
        i += 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_padding_obfuscation() {
        let settings = ObfuscationSettings::new(ObfuscationType::Padding)
            .with_padding_range(10, 20);
        
        let handler = ObfuscationHandler::new(settings);
        
        let test_data = b"Test data for obfuscation";
        let obfuscated = handler.obfuscate(test_data).unwrap();
        
        // Verify that obfuscated data is larger than original
        assert!(obfuscated.len() > test_data.len());
        
        // Deobfuscate and verify data is unchanged
        let deobfuscated = handler.deobfuscate(obfuscated).unwrap();
        assert_eq!(&deobfuscated[..], test_data);
    }
    
    #[test]
    fn test_http_obfuscation() {
        let settings = ObfuscationSettings::new(ObfuscationType::Http);
        let handler = ObfuscationHandler::new(settings);
        
        let test_data = b"Test data for HTTP obfuscation";
        let obfuscated = handler.obfuscate(test_data).unwrap();
        
        // Verify HTTP headers are present
        let headers = String::from_utf8_lossy(&obfuscated[5..]);
        assert!(headers.contains("HTTP/1.1") || headers.contains("Host:"));
        
        // Deobfuscate and verify
        let deobfuscated = handler.deobfuscate(obfuscated).unwrap();
        assert_eq!(&deobfuscated[..], test_data);
    }
}
