pub mod crypto;
pub mod i2np;
pub mod netdb;
pub mod sam;
pub mod transport;
pub mod tunnels;

use thiserror::Error;   

#[derive(Error, Debug)]
pub enum I2pError {
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Network error: {0}")]
    Network(String),
    #[error("NetDB error: {0}")]
    NetDb(String),
    #[error("Tunnel error: {0}")]
    Tunnel(String),
}
