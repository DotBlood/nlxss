use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use bytes::Bytes;
use ed25519_dalek::{Keypair, PublicKey, Signature, Signer, Verifier};
use poly1305::Poly1305;
use rand::rngs::OsRng;
use sha1::{Digest, Sha1};
use sha2::{Digest as Sha256Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Encryption failed: {0}")]
    Encryption(String),
    #[error("Decryption failed: {0}")]
    Decryption(String),
    #[error("Invalid MAC")]
    InvalidMac,
    #[error("Invalid key length: expected {0}, got {1}")]
    InvalidKeyLength(usize, usize),
    #[error("Signature verification failed")]
    InvalidSignature,
    #[error("Invalid PoW")]
    InvalidPoW,
}

#[derive(Debug, Zeroize)]
#[zeroize(drop)]
pub struct SessionKeys {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

pub fn generate_x25519_keypair() -> (StaticSecret, X25519PublicKey) {
    let secret = StaticSecret::random_from_rng(&mut OsRng);
    let public = X25519PublicKey::from(&secret);
    (secret, public)
}

pub fn derive_shared_secret(secret: &StaticSecret, peer_pub: &X25519PublicKey) -> [u8; 32] {
    secret.diffie_hellman(peer_pub).to_bytes()
}

pub fn derive_session_keys(shared_secret: &[u8; 32]) -> SessionKeys {
    let mut enc_key = [0u8; 32];
    let mut mac_key = [u8; 32];
    enc_key[..16].copy_from_slice(&shared_secret[..16]);
    mac_key[..16].copy_from_slice(&shared_secret[16..]);
    SessionKeys { enc_key, mac_key }
}

pub fn encrypt_aes_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Bytes, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::InvalidKeyLength(32, key.len()))?;
    let nonce = Nonce::from_slice(nonce);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    Ok(Bytes::from(ciphertext))
}

pub fn decrypt_aes_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Bytes, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::InvalidKeyLength(32, key.len()))?;
    let nonce = Nonce::from_slice(nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Decryption(e.to_string()))?;
    Ok(Bytes::from(plaintext))
}

pub fn poly1305_mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let key = poly1305::Key::from_slice(key);
    let mac = Poly1305::new(key);
    let tag = mac.compute_unpadded(data);
    tag.into()
}

pub fn verify_poly1305_mac(key: &[u8; 32], data: &[u8], mac: &[u8; 16]) -> Result<(), CryptoError> {
    let computed_mac = poly1305_mac(key, data);
    if computed_mac == *mac {
        Ok(())
    } else {
        Err(CryptoError::InvalidMac)
    }
}

pub fn sign_message(keypair: &Keypair, message: &[u8]) -> Signature {
    keypair.sign(message)
}

pub fn verify_signature(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    public_key
        .verify(message, signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sha1_hash(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn compute_pow(data: &[u8], difficulty: usize) -> Vec<u8> {
    let mut nonce = [0u8; 8];
    loop {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.update(&nonce);
        let hash = hasher.finalize();
        if hash[..difficulty].iter().all(|&b| b == 0) {
            return nonce.to_vec();
        }
        nonce[7] = nonce[7].wrapping_add(1);
    }
}

pub fn verify_pow(data: &[u8], nonce: &[u8], difficulty: usize) -> Result<(), CryptoError> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.update(nonce);
    let hash = hasher.finalize();
    if hash[..difficulty].iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(CryptoError::InvalidPoW)
    }
}

pub fn calculate_pow_difficulty(reputation: i32) -> usize {
    if reputation > 100 {
        1 // Минимальная сложность для доверенных узлов
    } else if reputation > 50 {
        2
    } else if reputation > 0 {
        3
    } else {
        4 // Максимальная сложность для новых/недоверенных узлов
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elgamal_encrypt_decrypt() {
        let keypair = ElGamalKeypair::new();
        let data = b"test";
        let encrypted = keypair.encrypt(data).unwrap();
        let decrypted = keypair.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_pow_difficulty() {
        assert_eq!(calculate_pow_difficulty(150), 1);
        assert_eq!(calculate_pow_difficulty(75), 2);
        assert_eq!(calculate_pow_difficulty(25), 3);
        assert_eq!(calculate_pow_difficulty(0), 4);
    }
}
