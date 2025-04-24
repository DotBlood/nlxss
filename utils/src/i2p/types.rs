// Тип идентификатора узла (SHA-1, 20 байт)
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct NodeId(pub [u8; 20]);

// Протоколы транспорта I2P
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum TransportProtocol {
    Ntcp2 { address: std::net::SocketAddr },
    Ssu { address: std::net::SocketAddr },
}
