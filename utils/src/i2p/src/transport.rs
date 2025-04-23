use snow::{Builder, TransportState};
use tokio::net::{TcpStream, TcpListener};
use std::net::SocketAddr;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("Noise handshake failed: {0}")]
    Noise(String),
    #[error("IO error: {0}")]
    Io(std::io::Error),
}

pub struct Ntcp2 {
    listener: TcpListener,
    noise: TransportState,
}

impl Ntcp2 {
    pub async fn new(addr: SocketAddr) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await
            .map_err(TransportError::Io)?;
        let builder = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap());
        let keypair = builder.generate_keypair().map_err(|e| TransportError::Noise(e.to_string()))?;
        let noise = builder.local_private_key(&keypair.private)
            .build_initiator()
            .map_err(|e| TransportError::Noise(e.to_string()))?
            .into_transport_mode()
            .map_err(|e| TransportError::Noise(e.to_string()))?;
        Ok(Ntcp2 { listener, noise })
    }

    pub async fn accept(&mut self) -> Result<TcpStream, TransportError> {
        let (stream, _) = self.listener.accept().await
            .map_err(TransportError::Io)?;
        Ok(stream)
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, TransportError> {
        let stream = TcpStream::connect(addr).await
            .map_err(TransportError::Io)?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ntcp2_connect() {
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut ntcp2 = Ntcp2::new(addr).await.unwrap();
        let local_addr = ntcp2.listener.local_addr().unwrap();
        let connect_result = ntcp2.connect(local_addr).await;
        assert!(connect_result.is_ok());
    }
}