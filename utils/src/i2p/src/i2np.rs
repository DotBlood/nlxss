use crate::utils::i2p::netdb::{NodeId, RouterInfo};
use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum I2npError {
    #[error("Serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum I2npMessage {
    DatabaseStore { key: NodeId, value: RouterInfo },
    TunnelData { tunnel_id: u32, data: Vec<u8> },
}

impl I2npMessage {
    pub fn serialize(&self) -> Result<Bytes, I2npError> {
        let data = serde_json::to_vec(self).map_err(|e| I2npError::Serialization(e.to_string()))?;
        Ok(Bytes::from(data))
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, I2npError> {
        serde_json::from_slice(data).map_err(|e| I2npError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i2np_serialization() {
        let msg = I2npMessage::DatabaseStore {
            key: NodeId::new([1; 20]),
            value: RouterInfo {
                node_id: NodeId::new([1; 20]),
                address: "127.0.0.1:4567".parse().unwrap(),
                public_key: vec![2; 32],
                last_seen: Instant::now(),
            },
        };
        let serialized = msg.serialize().unwrap();
        let deserialized = I2npMessage::deserialize(&serialized).unwrap();
        match deserialized {
            I2npMessage::DatabaseStore { key, value } => {
                assert_eq!(key.0, [1; 20]);
                assert_eq!(value.address, "127.0.0.1:4567".parse().unwrap());
            }
            _ => panic!("Unexpected message type"),
        }
    }
}
