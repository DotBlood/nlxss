use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Error, Debug)]
pub enum SamError {
    #[error("IO error: {0}")]
    Io(#[from] tokio::io::Error),
    #[error("Invalid command: {0}")]
    InvalidCommand(String),
    #[error("Connection error: {0}")]
    Connection(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
}

pub struct SamApi {
    listener: TcpListener,
}

impl SamApi {
    pub async fn new(addr: &str) -> Result<Self, SamError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(SamApi { listener })
    }

    pub async fn run(&mut self) -> Result<(), SamError> {
        loop {
            let (mut socket, _) = self.listener.accept().await?;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                if let Ok(n) = socket.read(&mut buf).await {
                    let command = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                    let response = match Self::process_command(&command) {
                        Ok(resp) => resp,
                        Err(e) => format!("RESULT=ERROR MESSAGE={}\n", e),
                    };
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            });
        }
    }

    fn process_command(command: &str) -> Result<String, SamError> {
        let parts: Vec<&str> = command.split_whitespace().collect();
        if parts.is_empty() {
            return Err(SamError::InvalidCommand("Empty command".to_string()));
        }
        match parts[0] {
            "HELLO" => {
                if parts.len() > 1 && parts[1] == "VERSION" && parts[2].starts_with("3.") {
                    Ok("HELLO REPLY RESULT=OK VERSION=3.1\n".to_string())
                } else {
                    Err(SamError::Protocol("Invalid HELLO format".to_string()))
                }
            }
            "SESSION" if parts.len() > 2 && parts[1] == "CREATE" => {
                let mut destination = None;
                for part in parts.iter().skip(2) {
                    if part.starts_with("DESTINATION=") {
                        destination = Some(part.split('=').nth(1).unwrap());
                    }
                }
                if let Some(dest) = destination {
                    Ok(format!("SESSION STATUS RESULT=OK DESTINATION={}\n", dest))
                } else {
                    Err(SamError::InvalidCommand("Missing DESTINATION".to_string()))
                }
            }
            "STREAM" if parts.len() > 2 && parts[1] == "CONNECT" => {
                let mut destination = None;
                for part in parts.iter().skip(2) {
                    if part.starts_with("DESTINATION=") {
                        destination = Some(part.split('=').nth(1).unwrap());
                    }
                }
                if let Some(dest) = destination {
                    Ok(format!("STREAM STATUS RESULT=OK DESTINATION={}\n", dest))
                } else {
                    Err(SamError::InvalidCommand("Missing DESTINATION".to_string()))
                }
            }
            _ => Err(SamError::InvalidCommand(format!(
                "Unknown command: {}",
                parts[0]
            ))),
        }
    }
}

pub struct SamClient {
    stream: TcpStream,
}

impl SamClient {
    pub async fn connect(addr: &str) -> Result<Self, SamError> {
        let stream = TcpStream::connect(addr).await?;
        let mut client = SamClient { stream };
        client.hello().await?;
        Ok(client)
    }

    async fn hello(&mut self) -> Result<(), SamError> {
        self.stream.write_all(b"HELLO VERSION 3.1\n").await?;
        let mut buf = vec![0u8; 1024];
        let n = self.stream.read(&mut buf).await?;
        let response = String::from_utf8_lossy(&buf[..n]);
        if response.contains("RESULT=OK") {
            Ok(())
        } else {
            Err(SamError::Protocol("HELLO failed".to_string()))
        }
    }

    pub async fn create_session(&mut self, destination: &str) -> Result<String, SamError> {
        let command = format!(
            "SESSION CREATE STYLE=STREAM ID={} DESTINATION={}\n",
            rand::random::<u32>(),
            destination
        );
        self.stream.write_all(command.as_bytes()).await?;
        let mut buf = vec![0u8; 1024];
        let n = self.stream.read(&mut buf).await?;
        let response = String::from_utf8_lossy(&buf[..n]);
        if response.contains("RESULT=OK") {
            Ok(destination.to_string())
        } else {
            Err(SamError::Protocol("SESSION CREATE failed".to_string()))
        }
    }

    pub async fn stream_connect(&mut self, destination: &str) -> Result<(), SamError> {
        let command = format!(
            "STREAM CONNECT ID={} DESTINATION={}\n",
            rand::random::<u32>(),
            destination
        );
        self.stream.write_all(command.as_bytes()).await?;
        let mut buf = vec![0u8; 1024];
        let n = self.stream.read(&mut buf).await?;
        let response = String::from_utf8_lossy(&buf[..n]);
        if response.contains("RESULT=OK") {
            Ok(())
        } else {
            Err(SamError::Protocol("STREAM CONNECT failed".to_string()))
        }
    }

    // Added based on todo.md snippet
    pub async fn generate_dest() -> Result<String, SamError> {
        // Assuming default SAM address for generation, might need configuration
        let config = crate::config::Config::from_env();
        let sam_addr = config.sam_addr.to_string();
        let mut client = Self::connect(&sam_addr).await?;
        client.stream.write_all(b"DEST GENERATE\n").await?;
        let mut buf = vec![0u8; 1024];
        let n = client.stream.read(&mut buf).await?;
        let response = String::from_utf8_lossy(&buf[..n]);
        if response.contains("RESULT=OK") {
            let dest_part = response.split("DEST=").nth(1).ok_or_else(|| {
                SamError::Protocol("DEST GENERATE response missing DEST=".to_string())
            })?;
            let dest = dest_part.split('\n').next().unwrap_or(dest_part).trim();
            Ok(dest.to_string())
        } else {
            Err(SamError::Protocol(format!(
                "DEST GENERATE failed: {}",
                response
            )))
        }
    }
}
