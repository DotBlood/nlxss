// Криптография ядра NLXSS VPN (HMAC, Noise, ECDH, токены)
use hmac::{Hmac, Mac};
use sha2::Sha256;
use secrecy::{ExposeSecret, Secret};
use rand::{rngs::OsRng, RngCore};
use snow::{Builder, HandshakeState, TransportState, params::NoiseParams};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("HMAC error: {0}")]
    Hmac(String),
    #[error("Noise error: {0}")]
    Noise(#[from] snow::Error),
    #[error("Key exchange error: {0}")]
    KeyExchange(String),
    #[error("Token error: {0}")]
    Token(String),
}

pub struct HmacAuth {
    secret: Secret<Vec<u8>>,
}

impl HmacAuth {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret: Secret::new(secret) }
    }
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.expose_secret())
            .map_err(|e| CryptoError::Hmac(format!("init: {e}")))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<(), CryptoError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.expose_secret())
            .map_err(|e| CryptoError::Hmac(format!("init: {e}")))?;
        mac.update(data);
        mac.verify_slice(tag).map_err(|_| CryptoError::Hmac("verify fail".into()))
    }
}

pub struct NoiseWrapper {
    pub state: TransportState,
}

impl NoiseWrapper {
    pub fn new(params: &str) -> Result<Self, CryptoError> {
        let builder: Builder<'_> = Builder::new(params.parse().unwrap());
        let static_key = {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            key
        };
        let hs = builder.local_private_key(&static_key).build_initiator()?;
        let state = hs.into_transport_mode()?;
        Ok(Self { state })
    }
    // ... handshake, encrypt, decrypt ...
}