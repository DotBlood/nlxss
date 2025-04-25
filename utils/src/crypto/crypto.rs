use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use hkdf::Hkdf;
use poly1305::Poly1305;
use rand::rngs::OsRng;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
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

pub fn generate_x25519_keypair() -> (StaticSecret, PublicKey) {
    let secret = StaticSecret::random_from_rng(&mut OsRng);
    let public = PublicKey::from(&secret);
    (secret, public)
}

pub fn derive_shared_secret(secret: &StaticSecret, peer_pub: &PublicKey) -> [u8; 32] {
    secret.diffie_hellman(peer_pub).to_bytes()
}

pub fn derive_session_keys(shared_secret: &[u8; 32]) -> SessionKeys {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; 64];
    hkdf.expand(b"nlxss-session", &mut okm)
        .expect("HKDF expand failed");
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..]);
    SessionKeys { enc_key, mac_key }
}

pub fn encrypt_aes_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Bytes, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(32, key.len()))?;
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
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength(32, key.len()))?;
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

pub fn sign_message(keypair: &ed25519_dalek::SigningKey, message: &[u8]) -> Signature {
    keypair.sign(message)
}

pub fn verify_signature(
    public_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    public_key
        .verify(message, signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sha1_hash(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new_with_prefix(b"nlxss-hash");
    hasher.update(data);
    hasher.finalize().into()
}

pub fn compute_pow(data: &[u8], difficulty: usize) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; 8];
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(10) {
        let mut hasher = Sha256::new_with_prefix(b"nlxss-pow");
        hasher.update(data);
        hasher.update(&nonce);
        let hash = hasher.finalize();
        if hash[..difficulty].iter().all(|&b| b == 0) {
            return Ok(nonce.to_vec());
        }
        // Optimized nonce increment
        for i in (0..8).rev() {
            nonce[i] = nonce[i].wrapping_add(1);
            if nonce[i] != 0 {
                break;
            }
        }
    }
    Err(CryptoError::InvalidPoW)
}

pub fn verify_pow(data: &[u8], nonce: &[u8], difficulty: usize) -> Result<(), CryptoError> {
    let mut hasher = Sha256::new_with_prefix(b"nlxss-pow");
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
    if reputation > 1000 {
        4 // Минимальная сложность для доверенных узлов
    } else if reputation > 500 {
        8
    } else if reputation > 100 {
        12
    } else {
        16 // Максимальная сложность для новых/недоверенных узлов
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_key_exchange() {
        let (secret1, public1) = generate_x25519_keypair();
        let (secret2, public2) = generate_x25519_keypair();
        let shared1 = derive_shared_secret(&secret1, &public2);
        let shared2 = derive_shared_secret(&secret2, &public1);
        assert_eq!(shared1, shared2);
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = [0u8; 32];
        let nonce = [1u8; 12];
        let plaintext = b"test data";
        let aad = b"aad";
        let ciphertext = encrypt_aes_gcm(&key, &nonce, plaintext, aad).unwrap();
        let decrypted = decrypt_aes_gcm(&key, &nonce, &ciphertext, aad).unwrap();
        assert_eq!(decrypted.as_ref(), plaintext);
    }

    #[test]
    fn test_poly1305_mac() {
        let key = [0u8; 32];
        let data = b"test data";
        let mac = poly1305_mac(&key, data);
        assert!(verify_poly1305_mac(&key, data, &mac).is_ok());
        let mut wrong_mac = mac;
        wrong_mac[0] ^= 0xFF;
        assert!(verify_poly1305_mac(&key, data, &wrong_mac).is_err());
    }

    #[test]
    fn test_pow_difficulty() {
        assert_eq!(calculate_pow_difficulty(1500), 4);
        assert_eq!(calculate_pow_difficulty(750), 8);
        assert_eq!(calculate_pow_difficulty(200), 12);
        assert_eq!(calculate_pow_difficulty(0), 16);
    }

    #[test]
    fn test_compute_pow() {
        let data = b"test";
        let difficulty = 2; // Низкая сложность для теста
        let nonce = compute_pow(data, difficulty).unwrap();
        assert!(verify_pow(data, &nonce, difficulty).is_ok());
    }
}
