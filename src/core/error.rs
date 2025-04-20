// Централизованные ошибки ядра NLXSS VPN
use thiserror::Error;
use std::io;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Packet error: {0}")]
    Packet(String),
    #[error("Tunnel error: {0}")]
    Tunnel(String),
    #[error("Auth error: {0}")]
    Auth(String),
    #[error("Command error: {0}")]
    Command(String),
    #[error("Noise error: {0}")]
    Noise(String),
    #[error("Compression error: {0}")]
    Compression(String),
    #[error("Certificate error: {0}")]
    Certificate(String),
    #[error("Config error: {0}")]
    Config(String),
    #[error("Other: {0}")]
    Other(String),
}
// ...можно добавить From-реализации для конвертации из старых ошибок...
