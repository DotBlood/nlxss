use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use thiserror::Error;
use tun::AsyncDevice;
use utils::crypto::{derive_session_keys, generate_x25519_keypair};
use utils::headers::{Packet, PacketHeader, PacketOption, PacketType};
use utils::i2p::crypto::I2pCrypto;
use utils::i2p::netdb::NetDb;
use utils::net::{Network, NetworkConfig};

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("TUN error: {0}")]
    Tun(#[from] tun::Error),
    #[error("Network error: {0}")]
    Network(#[from] utils::net::NetworkError),
    #[error("Crypto error: {0}")]
    Crypto(String),
}

pub struct Client {
    tun: AsyncDevice,
    network: Network,
}

impl Client {
    pub async fn new(tun_name: &str, addr: SocketAddr) -> Result<Self, ClientError> {
        let mut config = tun::Configuration::default();
        config.name(tun_name).up();
        let tun = tun::create_as_async(&config)?;
        let i2p_crypto = I2pCrypto::new();
        let netdb = NetDb::new(&i2p_crypto);
        let network_config = NetworkConfig::default();
        let network = Network::new(network_config, netdb, i2p_crypto, addr).await?;
        Ok(Client { tun, network })
    }

    pub async fn start(&mut self) -> Result<(), ClientError> {
        let (secret, public) = generate_x25519_keypair();
        let shared_secret = derive_session_keys(&secret.diffie_hellman(&public).to_bytes());
        let mut tun_buf = vec![0u8; 1500];
        let mut packet_buf = BytesMut::with_capacity(1500);

        loop {
            let (tun_len, packet) = tokio::select! {
                len = self.tun.read(&mut tun_buf) => {
                    (len.unwrap(), None)
                }
                packet = self.network.receive_packet() => {
                    (0, packet)
                }
            };

            if tun_len > 0 {
                let packet = Packet::new(
                    PacketHeader::new(
                        PacketType::DataTCP,
                        rand::random(),
                        tun_len,
                        0,
                        [1u8; 12],
                        vec![PacketOption::AddressI2p("test.b32.i2p".to_string())],
                    )
                    .unwrap(),
                    Bytes::from(tun_buf[..tun_len].to_vec()),
                    [0u8; 16],
                )
                .unwrap();
                self.network
                    .send_packet(packet, &shared_secret, "test.b32.i2p")
                    .await?;
            }

            if let Some((packet, _addr)) = packet {
                packet_buf.clear();
                packet.write(&mut packet_buf);
                self.tun.write_all(&packet_buf).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_client_creation() {
        let addr = "127.0.0.1:0".parse().unwrap();
        let client = Client::new("tun0", addr).await;
        assert!(client.is_ok());
    }
}
