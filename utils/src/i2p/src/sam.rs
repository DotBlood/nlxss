use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Error, Debug)]
pub enum SamError {
    #[error("IO error: {0}")]
    Io(std::io::Error),
    #[error("Invalid command: {0}")]
    InvalidCommand(String),
}

pub struct SamApi {
    listener: TcpListener,
}

impl SamApi {
    pub async fn new(addr: &str) -> Result<Self, SamError> {
        let listener = TcpListener::bind(addr).await.map_err(SamError::Io)?;
        Ok(SamApi { listener })
    }

    pub async fn run(&mut self) -> Result<(), SamError> {
        loop {
            let (mut socket, _) = self.listener.accept().await.map_err(SamError::Io)?;
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = socket.read(&mut buf).await {
                    let command = String::from_utf8_lossy(&buf[..n]);
                    if command.contains("TUNNEL CREATE") {
                        socket.write_all(b"RESULT=OK\n").await.unwrap();
                    } else {
                        socket.write_all(b"RESULT=ERROR\n").await.unwrap();
                    }
                }
            });
        }
    }
}

use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Error, Debug)]
pub enum SamError {
    #[error("Connection error: {0}")]
    Connection(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
}

pub struct SamClient {
    stream: TcpStream,
}

impl SamClient {
    pub async fn connect(addr: &str) -> Result<Self, SamError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| SamError::Connection(e.to_string()))?;
        Ok(SamClient { stream })
    }

    pub async fn create_session(&mut self, destination: &str) -> Result<String, SamError> {
        // Заглушка: отправка команды SAM для создания сессии
        Ok(format!("session_{}", destination))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_sam_connect() {
        // Требуется локальный I2P-роутер для реального теста
        let result = SamClient::connect("127.0.0.1:7656").await;
        assert!(result.is_err()); // Ожидаем ошибку, если роутер не запущен
    }
}
