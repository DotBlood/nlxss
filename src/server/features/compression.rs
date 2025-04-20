use std::io::Result;
use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use std::io::{self, Read, Write};
use tracing::{debug, warn};
use bytes::{Bytes, BytesMut, BufMut};
use thiserror::Error;
use tracing::{debug, trace};

/// Тип алгоритма сжатия
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionType {
    None,
    Lz4,
    Snappy,
}

/// Compression algorithms supported
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgorithm {
    None,
    Deflate,
    Gzip,
    Zlib,
}

/// Compression level to use
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionLevel {
    None = 0,
    Fast = 1,
    Default = 6,
    Best = 9,
}

impl From<u32> for CompressionLevel {
    fn from(level: u32) -> Self {
        match level {
            0 => CompressionLevel::None,
            1..=3 => CompressionLevel::Fast,
            4..=6 => CompressionLevel::Default,
            _ => CompressionLevel::Best,
        }
    }
}

impl Into<Compression> for CompressionLevel {
    fn into(self) -> Compression {
        match self {
            CompressionLevel::None => Compression::none(),
            CompressionLevel::Fast => Compression::fast(),
            CompressionLevel::Default => Compression::default(),
            CompressionLevel::Best => Compression::best(),
        }
    }
}

impl CompressionType {
    /// Получает код алгоритма сжатия
    pub fn as_code(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Lz4 => 1,
            Self::Snappy => 2,
        }
    }
    
    /// Создает из кода алгоритма сжатия
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Lz4),
            2 => Some(Self::Snappy),
            _ => None,
        }
    }
}

/// Сжимает данные указанным алгоритмом
pub fn compress(data: &[u8], comp_type: CompressionType) -> Result<Vec<u8>> {
    match comp_type {
        CompressionType::None => Ok(data.to_vec()),
        CompressionType::Lz4 => {
            // TODO: реализовать LZ4 сжатие
            // Для этого нужно добавить зависимость lz4 в Cargo.toml
            Ok(data.to_vec())
        }
        CompressionType::Snappy => {
            // TODO: реализовать Snappy сжатие
            // Для этого нужно добавить зависимость snap в Cargo.toml
            Ok(data.to_vec())
        }
    }
}

/// Распаковывает данные указанным алгоритмом
pub fn decompress(data: &[u8], comp_type: CompressionType) -> Result<Vec<u8>> {
    match comp_type {
        CompressionType::None => Ok(data.to_vec()),
        CompressionType::Lz4 => {
            // TODO: реализовать LZ4 распаковку
            Ok(data.to_vec())
        }
        CompressionType::Snappy => {
            // TODO: реализовать Snappy распаковку
            Ok(data.to_vec())
        }
    }
}

/// Compress data using the specified algorithm and level
pub fn compress(data: &[u8], algorithm: CompressionAlgorithm, level: CompressionLevel) -> io::Result<Vec<u8>> {
    if data.is_empty() || algorithm == CompressionAlgorithm::None || level == CompressionLevel::None {
        return Ok(data.to_vec());
    }

    let compression: Compression = level.into();
    
    let mut output = Vec::with_capacity(data.len());
    match algorithm {
        CompressionAlgorithm::None => return Ok(data.to_vec()),
        CompressionAlgorithm::Deflate => {
            let mut encoder = DeflateEncoder::new(output, compression);
            encoder.write_all(data)?;
            output = encoder.finish()?;
        },
        CompressionAlgorithm::Gzip => {
            let mut encoder = GzEncoder::new(output, compression);
            encoder.write_all(data)?;
            output = encoder.finish()?;
        },
        CompressionAlgorithm::Zlib => {
            let mut encoder = ZlibEncoder::new(output, compression);
            encoder.write_all(data)?;
            output = encoder.finish()?;
        },
    }
    
    // If compressed size is larger than original, return original
    if output.len() >= data.len() {
        debug!(
            "Compression ineffective: original={}, compressed={}, algorithm={:?}",
            data.len(), output.len(), algorithm
        );
        return Ok(data.to_vec());
    }
    
    debug!(
        "Compressed data: original={}, compressed={}, ratio={:.2}, algorithm={:?}",
        data.len(), output.len(), data.len() as f64 / output.len() as f64, algorithm
    );
    
    Ok(output)
}

/// Decompress data using the specified algorithm
pub fn decompress(data: &[u8], algorithm: CompressionAlgorithm) -> io::Result<Vec<u8>> {
    if data.is_empty() || algorithm == CompressionAlgorithm::None {
        return Ok(data.to_vec());
    }
    
    let mut output = Vec::new();
    match algorithm {
        CompressionAlgorithm::None => return Ok(data.to_vec()),
        CompressionAlgorithm::Deflate => {
            let mut decoder = DeflateDecoder::new(data);
            decoder.read_to_end(&mut output)?;
        },
        CompressionAlgorithm::Gzip => {
            let mut decoder = GzDecoder::new(data);
            decoder.read_to_end(&mut output)?;
        },
        CompressionAlgorithm::Zlib => {
            let mut decoder = ZlibDecoder::new(data);
            decoder.read_to_end(&mut output)?;
        },
    }
    
    debug!(
        "Decompressed data: compressed={}, decompressed={}, ratio={:.2}, algorithm={:?}",
        data.len(), output.len(), output.len() as f64 / data.len() as f64, algorithm
    );
    
    Ok(output)
}

/// Attempt to compress data with multiple algorithms and choose the best one
pub fn auto_compress(data: &[u8], min_size: usize) -> (CompressionAlgorithm, Vec<u8>) {
    // Don't try to compress small data
    if data.len() <= min_size {
        return (CompressionAlgorithm::None, data.to_vec());
    }
    
    let level = CompressionLevel::Default;
    
    // Try each algorithm
    let deflate_result = compress(data, CompressionAlgorithm::Deflate, level);
    let gzip_result = compress(data, CompressionAlgorithm::Gzip, level);
    let zlib_result = compress(data, CompressionAlgorithm::Zlib, level);
    
    // Compare results and choose the best one
    let mut best_size = data.len();
    let mut best_alg = CompressionAlgorithm::None;
    let mut best_data = data.to_vec();
    
    if let Ok(compressed) = deflate_result {
        if compressed.len() < best_size {
            best_size = compressed.len();
            best_alg = CompressionAlgorithm::Deflate;
            best_data = compressed;
        }
    }
    
    if let Ok(compressed) = gzip_result {
        if compressed.len() < best_size {
            best_size = compressed.len();
            best_alg = CompressionAlgorithm::Gzip;
            best_data = compressed;
        }
    }
    
    if let Ok(compressed) = zlib_result {
        if compressed.len() < best_size {
            best_size = compressed.len();
            best_alg = CompressionAlgorithm::Zlib;
            best_data = compressed;
        }
    }
    
    if best_alg != CompressionAlgorithm::None {
        debug!(
            "Auto-compression selected {:?}: original={}, compressed={}, ratio={:.2}",
            best_alg, data.len(), best_size, data.len() as f64 / best_size as f64
        );
    }
    
    (best_alg, best_data)
}

/// Compression errors
#[derive(Debug, Error)]
pub enum CompressionError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),
    
    #[error("Compression failed: {0}")]
    CompressionFailed(String),
}

/// Compression algorithm options
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgorithm {
    /// No compression
    None,
    /// DEFLATE/Zlib with specified level
    Zlib(u32),
}

impl Default for CompressionAlgorithm {
    fn default() -> Self {
        Self::None
    }
}

impl CompressionAlgorithm {
    /// Convert compression level to flate2 Compression
    pub fn to_flate2_compression(&self) -> Compression {
        match self {
            CompressionAlgorithm::None => Compression::none(),
            CompressionAlgorithm::Zlib(level) => Compression::new(*level),
        }
    }
    
    /// Get compression level as byte for encoding in protocol
    pub fn as_byte(&self) -> u8 {
        match self {
            CompressionAlgorithm::None => 0,
            CompressionAlgorithm::Zlib(level) => {
                // Map compression levels 1-9 to bytes 1-9
                level.clamp(0, 9) as u8
            }
        }
    }
    
    /// Create from protocol byte
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0 => CompressionAlgorithm::None,
            level @ 1..=9 => CompressionAlgorithm::Zlib(level as u32),
            _ => CompressionAlgorithm::None,
        }
    }
}

/// Handler for compression and decompression of packets
pub struct CompressionHandler {
    algorithm: CompressionAlgorithm,
    min_size: usize,
}

impl CompressionHandler {
    /// Create a new compression handler with the specified algorithm
    pub fn new(algorithm: CompressionAlgorithm, min_size: usize) -> Self {
        Self {
            algorithm,
            min_size,
        }
    }
    
    /// Get the current compression algorithm
    pub fn algorithm(&self) -> CompressionAlgorithm {
        self.algorithm
    }
    
    /// Set the compression algorithm
    pub fn set_algorithm(&mut self, algorithm: CompressionAlgorithm) {
        self.algorithm = algorithm;
    }
    
    /// Set the minimum size for compression (smaller packets won't be compressed)
    pub fn set_min_size(&mut self, min_size: usize) {
        self.min_size = min_size;
    }
    
    /// Compress data if applicable
    pub fn compress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        // Skip compression for small packets or if compression is disabled
        if data.len() < self.min_size || self.algorithm == CompressionAlgorithm::None {
            let mut buf = BytesMut::with_capacity(data.len() + 1);
            buf.put_u8(CompressionAlgorithm::None.as_byte());
            buf.extend_from_slice(data);
            return Ok(buf.freeze());
        }
        
        // Compress data
        let mut encoder = ZlibEncoder::new(Vec::new(), self.algorithm.to_flate2_compression());
        
        encoder.write_all(data)
            .map_err(|e| CompressionError::IoError(e))?;
        
        let compressed_data = encoder.finish()
            .map_err(|e| CompressionError::IoError(e))?;
        
        // Only use compression if it actually reduced the size
        if compressed_data.len() < data.len() {
            trace!("Compressed {} bytes to {} bytes", data.len(), compressed_data.len());
            
            let mut buf = BytesMut::with_capacity(compressed_data.len() + 1);
            buf.put_u8(self.algorithm.as_byte());
            buf.extend_from_slice(&compressed_data);
            Ok(buf.freeze())
        } else {
            trace!("Compression not efficient, using uncompressed data");
            
            let mut buf = BytesMut::with_capacity(data.len() + 1);
            buf.put_u8(CompressionAlgorithm::None.as_byte());
            buf.extend_from_slice(data);
            Ok(buf.freeze())
        }
    }
    
    /// Decompress data if applicable
    pub fn decompress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        if data.is_empty() {
            return Ok(Bytes::new());
        }
        
        // First byte indicates compression algorithm
        let alg_byte = data[0];
        let alg = CompressionAlgorithm::from_byte(alg_byte);
        
        // Data starts after the algorithm byte
        let payload = &data[1..];
        
        match alg {
            CompressionAlgorithm::None => {
                // No compression, just return the data
                Ok(Bytes::copy_from_slice(payload))
            },
            CompressionAlgorithm::Zlib(_) => {
                // Decompress using ZLIB
                let mut decoder = ZlibDecoder::new(payload);
                let mut buf = Vec::new();
                
                decoder.read_to_end(&mut buf)
                    .map_err(|e| CompressionError::CompressionFailed(e.to_string()))?;
                
                trace!("Decompressed {} bytes to {} bytes", payload.len(), buf.len());
                Ok(Bytes::from(buf))
            },
        }
    }
    
    /// Wrap a packet with compression if needed
    pub fn maybe_compress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        if self.algorithm == CompressionAlgorithm::None || data.len() < self.min_size {
            // Skip compression for small packets or if disabled
            Ok(Bytes::copy_from_slice(data))
        } else {
            self.compress(data)
        }
    }
}

/// Default settings for the compression handler
impl Default for CompressionHandler {
    fn default() -> Self {
        Self {
            algorithm: CompressionAlgorithm::None,
            min_size: 256, // Don't compress packets smaller than 256 bytes
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_compression() {
        let handler = CompressionHandler::new(CompressionAlgorithm::Zlib(6), 10);
        
        // Create a test payload that is compressible (repeated data)
        let test_data = [0; 1000];
        
        let compressed = handler.compress(&test_data).unwrap();
        assert!(compressed.len() < test_data.len() + 1); // +1 for the algorithm byte
        
        let decompressed = handler.decompress(&compressed).unwrap();
        assert_eq!(&decompressed[..], &test_data[..]);
    }
    
    #[test]
    fn test_small_packet_not_compressed() {
        let handler = CompressionHandler::new(CompressionAlgorithm::Zlib(6), 100);
        
        // Create a small payload
        let test_data = [0; 50];
        
        let result = handler.compress(&test_data).unwrap();
        
        // Should be uncompressed (algorithm byte 0 + original data)
        assert_eq!(result.len(), test_data.len() + 1);
        assert_eq!(result[0], CompressionAlgorithm::None.as_byte());
    }
}
