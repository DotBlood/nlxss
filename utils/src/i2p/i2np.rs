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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i2p::i2p_netdb::RouterInfo;
    use crate::i2p::types::{NodeId, TransportProtocol};
    use std::net::SocketAddr;
    use std::time::SystemTime;

    #[test]
    fn test_i2np_message_serialize_deserialize() {
        let node_id = NodeId([1; 20]);
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let router_info = RouterInfo {
            node_id: node_id.clone(),
            transports: vec![TransportProtocol::Ntcp2 { address: addr }],
            last_seen_secs: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            reputation: 10,
            capabilities: 1,
        };
        let msg = I2npMessage::DatabaseStore {
            node_id: node_id.clone(),
            router_info,
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = I2npMessage::deserialize(&serialized).unwrap();

        match deserialized {
            I2npMessage::DatabaseStore { node_id: dnid, .. } => {
                assert_eq!(dnid, node_id);
            }
            _ => panic!("Deserialized into wrong type"),
        }
    }

    #[test]
    fn test_i2np_message_to_from_packet() {
        let node_id = NodeId([2; 20]);
        let addr: SocketAddr = "127.0.0.1:5678".parse().unwrap();
        let router_info = RouterInfo {
            node_id: node_id.clone(),
            transports: vec![TransportProtocol::Ssu { address: addr }],
            last_seen_secs: SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            reputation: 5,
            capabilities: 2,
        };
        let msg = I2npMessage::DatabaseStore {
            node_id: node_id.clone(),
            router_info,
        };
        let mac_key = [3u8; 32];
        let session_id = 98765;

        let packet = msg.to_packet(session_id, &mac_key).unwrap();
        assert_eq!(packet.header.packet_type, PacketType::I2np);
        assert_eq!(packet.header.session_id, session_id);

        let deserialized_msg = I2npMessage::from_packet(&packet).unwrap();
        match deserialized_msg {
            I2npMessage::DatabaseStore { node_id: dnid, .. } => {
                assert_eq!(dnid, node_id);
            }
            _ => panic!("Deserialized into wrong type"),
        }
    }

    #[test]
    fn test_i2np_message_from_wrong_packet_type() {
        let mac_key = [4u8; 32];
        let header = PacketHeader::new(
            PacketType::DataTCP, // Wrong type
            12345,
            10,
            0,
            rand::random(),
            vec![],
        )
        .unwrap();
        let payload = Bytes::from(vec![0; 10]);
        let packet = Packet::new(header, payload, &mac_key).unwrap();

        let result = I2npMessage::from_packet(&packet);
        assert!(matches!(result, Err(I2npError::Deserialization(_))));
    }
}
