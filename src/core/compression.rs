// Сжатие ядра NLXSS VPN (перенос из features/compression.rs)
use bytes::{Bytes, BytesMut};
use thiserror::Error;
use std::io;

#[derive(Debug, Error)]
pub enum CompressionError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),
    #[error("Compression failed: {0}")]
    CompressionFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgorithm {
    None,
    Zlib(u32),
}

impl Default for CompressionAlgorithm {
    fn default() -> Self {
        CompressionAlgorithm::None
    }
}

impl CompressionAlgorithm {
    pub fn compress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        match self {
            CompressionAlgorithm::None => Ok(Bytes::copy_from_slice(data)),
            CompressionAlgorithm::Zlib(level) => {
                let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(*level));
                encoder.write_all(data)?;
                let compressed_data = encoder.finish()?;
                Ok(Bytes::from(compressed_data))
            }
        }
    }

    pub fn decompress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        match self {
            CompressionAlgorithm::None => Ok(Bytes::copy_from_slice(data)),
            CompressionAlgorithm::Zlib(_) => {
                let mut decoder = flate2::write::ZlibDecoder::new(Vec::new());
                decoder.write_all(data)?;
                let decompressed_data = decoder.finish()?;
                Ok(Bytes::from(decompressed_data))
            }
        }
    }
}

pub struct CompressionHandler {
    algorithm: CompressionAlgorithm,
}

impl CompressionHandler {
    pub fn new(algorithm: CompressionAlgorithm) -> Self {
        CompressionHandler { algorithm }
    }

    pub fn compress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        self.algorithm.compress(data)
    }

    pub fn decompress(&self, data: &[u8]) -> Result<Bytes, CompressionError> {
        self.algorithm.decompress(data)
    }
}