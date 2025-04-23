use crate::utils::i2p::crypto::{ElGamalKeypair, I2pCrypto};
use crate::utils::i2p::netdb::{NetDb, RouterInfo};
use crate::utils::i2p::I2pError;
use rand::seq::SliceRandom;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TunnelError {
    #[error("No nodes available")]
    NoNodes,
    #[error("Crypto error: {0}")]
    Crypto(String),
}

pub struct Tunnel {
    id: u32,
    nodes: Vec<RouterInfo>,
    crypto: I2pCrypto,
    elgamal_keys: Vec<ElGamalKeypair>,
}

impl Tunnel {
    pub fn new(netdb: &NetDb, crypto: I2pCrypto, hop_count: usize) -> Result<Self, TunnelError> {
        let mut nodes = netdb.find_closest_nodes(&netdb.local_id, hop_count + 10);
        if nodes.len() < hop_count {
            return Err(TunnelError::NoNodes);
        }
        nodes.shuffle(&mut rand::thread_rng());
        nodes.truncate(hop_count);

        let mut elgamal_keys = Vec::new();
        for _ in 0..hop_count {
            elgamal_keys.push(ElGamalKeypair::new());
        }

        Ok(Tunnel {
            id: rand::random(),
            nodes,
            crypto,
            elgamal_keys,
        })
    }

    pub async fn send_data(&self, data: &[u8]) -> Result<(), TunnelError> {
        let mut encrypted = data.to_vec();
        for key in self.elgamal_keys.iter().rev() {
            encrypted = key
                .encrypt(&encrypted)
                .map_err(|e| TunnelError::Crypto(e.to_string()))?;
        }
        // В реальной системе: отправка через transport
        log::info!("Tunnel data sent (stub): {} bytes", encrypted.len());
        Ok(())
    }

    pub fn decrypt_layer(&self, data: &[u8], hop_index: usize) -> Result<Vec<u8>, TunnelError> {
        let key = self
            .elgamal_keys
            .get(hop_index)
            .ok_or_else(|| TunnelError::Crypto("Invalid hop index".to_string()))?;
        key.decrypt(data)
            .map_err(|e| TunnelError::Crypto(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::I2pCrypto;

    #[test]
    fn test_tunnel_creation() {
        let crypto = I2pCrypto::new();
        let mut netdb = NetDb::new(&crypto);
        for i in 0..5 {
            let node_id = NodeId::new([i as u8; 20]);
            netdb
                .store_router_info(RouterInfo {
                    node_id,
                    address: format!("127.0.0.1:{}", 4567 + i).parse().unwrap(),
                    public_key: crypto.public_key_bytes().to_vec(),
                    last_seen: Instant::now(),
                    reputation: 0,
                })
                .unwrap();
        }
        let tunnel = Tunnel::new(&netdb, crypto, 3).unwrap();
        assert_eq!(tunnel.nodes.len(), 3);
    }
}
