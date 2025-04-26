use bytes::Bytes;
use serde_json::json;
use snow::{Builder, TransportState};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::time::SystemTime;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Error, Debug)]
pub enum NetworkError {
    #[error("IO error: {0}")]
    Io(String),
    #[error("Noise handshake error: {0}")]
    Noise(String),
}

#[derive(Clone, Debug, Default)]
pub struct NetworkConfig {
    pub max_packet_size: usize,
}

impl NetworkConfig {
    pub fn default() -> Self {
        NetworkConfig {
            max_packet_size: 1500,
        }
    }
}

pub struct Network {
    socket: UdpSocket,
    config: NetworkConfig,
}

impl Network {
    pub async fn new(addr: SocketAddr, config: NetworkConfig) -> Result<Self, NetworkError> {
        let socket = UdpSocket::bind(addr)
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        Ok(Network { socket, config })
    }

    pub async fn send_packet(&self, data: &[u8], addr: SocketAddr) -> Result<(), NetworkError> {
        self.socket
            .send_to(data, addr)
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        Self::log_event(
            "Packet sent (UDP)",
            json!({
                "addr": addr.to_string(),
                "data_len": data.len()
            }),
        );
        Ok(())
    }

    pub async fn receive_packet(&self) -> Result<(Bytes, SocketAddr), NetworkError> {
        let mut buf = vec![0u8; self.config.max_packet_size];
        let (len, addr) = self
            .socket
            .recv_from(&mut buf)
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let data = Bytes::from(buf[..len].to_vec());
        Self::log_event(
            "Packet received (UDP)",
            json!({
                "addr": addr.to_string(),
                "data_len": len
            }),
        );
        Ok((data, addr))
    }

    pub fn get_config(&self) -> &NetworkConfig {
        &self.config
    }

    fn log_event(event: &str, details: serde_json::Value) {
        let log_entry = json!({
            "timestamp": SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "event": event,
            "details": details
        });
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("F:\\nlxss\\logs\\res.json")
            .expect("Failed to open log file");
        writeln!(file, "{}", log_entry).expect("Failed to write to log file");
    }
}

pub struct Ntcp2Transport {
    stream: TcpStream,
    noise: TransportState,
    config: NetworkConfig,
}

impl Ntcp2Transport {
    pub async fn connect(
        addr: SocketAddr,
        config: NetworkConfig,
        local_key: &[u8; 32],
        _remote_key: &[u8], // Mark remote_key as unused if it's not needed yet
    ) -> Result<Self, NetworkError> {
        let mut stream = TcpStream::connect(addr) // Make stream mutable
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;

        // Initialize Noise handshake (NN pattern for simplicity)
        let builder = Builder::new("Noise_NN_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
            .local_private_key(local_key);
        let mut noise = builder
            .build_initiator()
            .map_err(|e| NetworkError::Noise(e.to_string()))?;

        // Perform Noise handshake
        let mut buf = vec![0u8; 1024];
        let mut handshake_buf = vec![0u8; 1024];
        // Step 1: Send -> e
        let len = noise
            .write_message(&[], &mut handshake_buf)
            .map_err(|e| NetworkError::Noise(e.to_string()))?;
        stream
            .write_all(&handshake_buf[..len])
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;

        // Step 2: Receive <- e, ee
        let len = stream
            .read(&mut buf)
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        noise
            .read_message(&buf[..len], &mut handshake_buf)
            .map_err(|e| NetworkError::Noise(e.to_string()))?;

        // Transition to transport mode
        let noise = noise
            .into_transport_mode()
            .map_err(|e| NetworkError::Noise(e.to_string()))?;

        Self::log_event(
            "NTCP2 session established",
            json!({
                "addr": addr.to_string()
            }),
        );

        Ok(Ntcp2Transport {
            stream,
            noise,
            config,
        })
    }

    pub async fn send_packet(&mut self, data: &[u8]) -> Result<(), NetworkError> {
        let mut buf = vec![0u8; data.len() + 16];
        let len = self
            .noise
            .write_message(data, &mut buf)
            .map_err(|e| NetworkError::Noise(e.to_string()))?;
        self.stream
            .write_all(&buf[..len])
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        Self::log_event(
            "Packet sent (NTCP2)",
            json!({
                "data_len": data.len()
            }),
        );
        Ok(())
    }

    pub async fn receive_packet(&mut self) -> Result<Bytes, NetworkError> {
        let mut read_buf = vec![0u8; self.config.max_packet_size];
        let len = self
            .stream
            .read(&mut read_buf)
            .await
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let mut decrypted = vec![0u8; len];
        let decrypted_len = self
            .noise
            .read_message(&read_buf[..len], &mut decrypted)
            .map_err(|e| NetworkError::Noise(e.to_string()))?;
        let data = Bytes::from(decrypted[..decrypted_len].to_vec());
        Self::log_event(
            "Packet received (NTCP2)",
            json!({
                "data_len": decrypted_len
            }),
        );
        Ok(data)
    }

    fn log_event(event: &str, details: serde_json::Value) {
        let log_entry = json!({
            "timestamp": SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "event": event,
            "details": details
        });
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("F:\\nlxss\\logs\\client.json")
            .expect("Failed to open log file");
        writeln!(file, "{}", log_entry).expect("Failed to write to log file");
    }
}
