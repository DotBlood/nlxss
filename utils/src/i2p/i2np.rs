use crate::headers::{Packet, PacketError, PacketHeader, PacketType};
use crate::i2p::i2p_netdb::RouterInfo;
use crate::i2p::types::NodeId;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum I2npError {
    #[error("Packet error: {0}")]
    Packet(#[from] PacketError),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Deserialization error: {0}")]
    Deserialization(String),
    #[error("Invalid message format")]
    InvalidFormat,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum I2npMessage {
    DatabaseStore {
        node_id: NodeId,
        router_info: RouterInfo,
    },
    DatabaseLookup {
        node_id: NodeId,
    },
}

impl I2npMessage {
    pub fn serialize(&self) -> Result<Bytes, I2npError> {
        let data = serde_json::to_vec(self).map_err(|e| I2npError::Serialization(e.to_string()))?;
        Ok(Bytes::from(data))
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, I2npError> {
        serde_json::from_slice(data).map_err(|e| I2npError::Deserialization(e.to_string()))
    }

    pub fn to_packet(&self, session_id: u32, mac_key: &[u8; 32]) -> Result<Packet, I2npError> {
        let payload = self.serialize()?;
        let header = PacketHeader::new(
            PacketType::I2np,
            session_id,
            payload.len(),
            0,
            rand::random(),
            vec![],
        )
        .map_err(|e| I2npError::Serialization(e.to_string()))?;
        Packet::new(header, payload, mac_key).map_err(|e| I2npError::Serialization(e.to_string()))
    }

    pub fn from_packet(packet: &Packet) -> Result<Self, I2npError> {
        if packet.header.packet_type != PacketType::I2np {
            return Err(I2npError::Deserialization(
                "Invalid packet type".to_string(),
            ));
        }
        Self::deserialize(&packet.payload)
    }
}
