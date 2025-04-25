use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use bytes::Bytes;
use ed25519_dalek::{
    Signature,
    Signer,
    SigningKey,
    Verifier,
    VerifyingKey, // Added Signature
};
use hkdf::Hkdf; // Added Hkdf import
use num_bigint::{BigInt, BigUint, RandBigInt};
use num_traits::One; // Removed unused Zero
use poly1305::universal_hash::UniversalHash;
use poly1305::{Key, Poly1305, Tag};
use rand::rngs::OsRng;
use rand::Rng;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use snow::{Builder, TransportState};
use std::sync::{Arc, Mutex};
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
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Invalid PoW")]
    InvalidPoW,
    #[error("ElGamal encryption failed: {0}")]
    ElGamalEncryption(String),
    #[error("ElGamal decryption failed: {0}")]
    ElGamalDecryption(String),
    #[error("HKDF error: {0}")]
    Hkdf(String),
}

#[derive(Debug, Zeroize)]
#[zeroize(drop)]
pub struct SessionKeys {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

pub fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    // Расширенный алгоритм Евклида для BigUint
    let mut mn = (m.clone(), a.clone());
    let mut xy = (BigInt::from(0), BigInt::from(1));
    while mn.1 != BigUint::from(0u8) {
        let q = &mn.0 / &mn.1;
        mn = (mn.1.clone(), &mn.0 - &q * &mn.1);
        xy = (xy.1.clone(), &xy.0 - BigInt::from(q) * &xy.1);
    }
    if mn.0 != BigUint::from(1u8) {
        return None;
    }
    let mut res = xy.0;
    while res < BigInt::from(0) {
        res += BigInt::from(m.clone());
    }
    Some(res.to_biguint().unwrap() % m)
}

#[derive(Clone)]
pub struct ElGamalKeypair {
    pub p: BigUint,
    pub g: BigUint,
    pub public: BigUint,
    pub private: BigUint,
}

impl ElGamalKeypair {
    pub fn new() -> Self {
        let p = BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16).unwrap();
        let g = BigUint::from(2u32);
        let private = rand::thread_rng().gen_biguint_below(&(&p - BigUint::one()));
        let public = g.modpow(&private, &p);
        ElGamalKeypair {
            p,
            g,
            public,
            private,
        }
    }

    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let data_int = BigUint::from_bytes_be(data);
        if data_int >= self.p {
            return Err(CryptoError::ElGamalEncryption("Data too large".to_string()));
        }
        let k = rand::thread_rng().gen_biguint_below(&(&self.p - BigUint::one()));
        let c1 = self.g.modpow(&k, &self.p);
        let c2 = (data_int * self.public.modpow(&k, &self.p)) % &self.p;
        let p_len = self.p.to_bytes_be().len();
        let mut c1_bytes = c1.to_bytes_be();
        let mut c2_bytes = c2.to_bytes_be();
        // Дополняем ведущими нулями до длины p
        if c1_bytes.len() < p_len {
            let mut pad = vec![0u8; p_len - c1_bytes.len()];
            pad.extend_from_slice(&c1_bytes);
            c1_bytes = pad;
        }
        if c2_bytes.len() < p_len {
            let mut pad = vec![0u8; p_len - c2_bytes.len()];
            pad.extend_from_slice(&c2_bytes);
            c2_bytes = pad;
        }
        let mut result = Vec::new();
        result.extend_from_slice(&c1_bytes);
        result.extend_from_slice(&c2_bytes);
        Ok(result)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let p_len = self.p.to_bytes_be().len();
        if data.len() != p_len * 2 {
            return Err(CryptoError::ElGamalDecryption(
                "Invalid ciphertext length".to_string(),
            ));
        }
        let c1 = BigUint::from_bytes_be(&data[..p_len]);
        let c2 = BigUint::from_bytes_be(&data[p_len..]);
        let s = c1.modpow(&self.private, &self.p);
        let s_inv = mod_inverse(&s, &self.p)
            .ok_or_else(|| CryptoError::ElGamalDecryption("No modular inverse".to_string()))?;
        let m = (&c2 * &s_inv) % &self.p;
        Ok(m.to_bytes_be())
    }
}

#[derive(Clone)]
pub struct I2pCrypto {
    ed25519_keypair: SigningKey,
    #[allow(dead_code)]
    elgamal_keypair: Option<ElGamalKeypair>,
    #[allow(dead_code)]
    noise: Arc<Mutex<Option<TransportState>>>,
}

impl I2pCrypto {
    pub fn new() -> Self {
        let ed25519_keypair = SigningKey::from_bytes(&rand::rngs::OsRng.gen::<[u8; 32]>());
        let builder = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap());
        let keypair = builder.generate_keypair().unwrap();
        let noise = builder
            .local_private_key(&keypair.private)
            .build_initiator()
            .ok()
            .and_then(|s| s.into_transport_mode().ok());
        I2pCrypto {
            ed25519_keypair,
            elgamal_keypair: Some(ElGamalKeypair::new()),
            noise: Arc::new(Mutex::new(noise)),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.ed25519_keypair.sign(message)
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature,
        public_key: &VerifyingKey,
    ) -> Result<(), CryptoError> {
        public_key
            .verify(message, signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    pub fn generate_node_id(&self) -> [u8; 20] {
        let mut hasher = Sha1::new_with_prefix(b"nlxss-node");
        hasher.update(self.ed25519_keypair.verifying_key().to_bytes());
        let result = hasher.finalize();
        let mut node_id = [0u8; 20];
        node_id.copy_from_slice(&result);
        node_id
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.ed25519_keypair.verifying_key()
    }
}

pub fn generate_x25519_keypair() -> (StaticSecret, PublicKey) {
    let secret = StaticSecret::random_from_rng(&mut OsRng);
    let public = PublicKey::from(&secret);
    (secret, public)
}

pub fn derive_shared_secret(secret: &StaticSecret, peer_pub: &PublicKey) -> [u8; 32] {
    secret.diffie_hellman(peer_pub).to_bytes()
}

pub fn derive_session_keys(shared_secret: &[u8; 32]) -> Result<SessionKeys, CryptoError> {
    // Return Result
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; 64];
    hkdf.expand(b"nlxss-session", &mut okm)
        .map_err(|e| CryptoError::Hkdf(e.to_string()))?; // Handle error
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..]);
    Ok(SessionKeys { enc_key, mac_key }) // Return Ok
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
    let poly_key = Key::from_slice(key);
    let mut mac = Poly1305::new(poly_key);
    use poly1305::universal_hash::UniversalHash;
    mac.update_padded(data);
    mac.finalize().into()
}

pub fn verify_poly1305_mac(key: &[u8; 32], data: &[u8], tag: &[u8; 16]) -> Result<(), CryptoError> {
    let poly_key = Key::from_slice(key);
    let mut mac = Poly1305::new(poly_key);
    mac.update_padded(data);
    let expected_tag = Tag::from_slice(tag);
    mac.verify(expected_tag)
        .map_err(|_| CryptoError::InvalidMac)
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
        let mut hasher = Sha256::new(); // Use Sha256 directly
        hasher.update(b"nlxss-pow"); // Add prefix manually if needed
        hasher.update(data);
        hasher.update(&nonce);
        let hash = hasher.finalize();
        // Check leading zero bytes for difficulty
        if hash.iter().take(difficulty).all(|&b| b == 0) {
            return Ok(nonce.to_vec());
        }
        // Increment nonce (simple counter)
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
    let mut hasher = Sha256::new(); // Use Sha256 directly
    hasher.update(b"nlxss-pow"); // Add prefix manually if needed
    hasher.update(data);
    hasher.update(nonce);
    let hash = hasher.finalize();
    // Check leading zero bytes for difficulty
    if hash.iter().take(difficulty).all(|&b| b == 0) {
        Ok(())
    } else {
        Err(CryptoError::InvalidPoW)
    }
}

pub fn calculate_pow_difficulty(reputation: i32) -> usize {
    if reputation > 1000 {
        4
    } else if reputation > 500 {
        8
    } else if reputation > 100 {
        12
    } else {
        16
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes; // Import Bytes for test_verify_poly1305_mac_bytes
    use ed25519_dalek::Signer; // Import Signer trait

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
        assert_eq!(decrypted.as_ref(), plaintext); // Compare slices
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
    fn test_elgamal_encrypt_decrypt() {
        let keypair = ElGamalKeypair::new();
        let data = &[42u8]; // 1 байт, гарантированно меньше p
        let encrypted = keypair.encrypt(data).unwrap();
        let decrypted = keypair.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_sign_verify() {
        let crypto = I2pCrypto::new();
        let message = b"test";
        let signature = crypto.sign(message);
        let public_key = crypto.public_key();
        assert!(crypto.verify(message, &signature, &public_key).is_ok());
        let wrong_message = b"wrong";
        assert!(crypto
            .verify(wrong_message, &signature, &public_key)
            .is_err());
    }

    #[test]
    fn test_node_id() {
        let crypto = I2pCrypto::new();
        let node_id = crypto.generate_node_id();
        assert_eq!(node_id.len(), 20);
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
        let difficulty = 2; // Difficulty is number of leading zero bytes
        let nonce = compute_pow(data, difficulty).unwrap();
        assert!(verify_pow(data, &nonce, difficulty).is_ok());
    }

    #[test]
    fn test_verify_poly1305_mac_bytes() {
        let key = [1u8; 32];
        let data = Bytes::from_static(b"hello world"); // Use Bytes
        let tag = poly1305_mac(&key, &data); // Pass &[u8] slice from Bytes

        // Correct verification
        assert!(verify_poly1305_mac(&key, &data, &tag).is_ok()); // Pass &[u8] slice

        // Incorrect key
        let wrong_key = [2u8; 32];
        assert!(verify_poly1305_mac(&wrong_key, &data, &tag).is_err()); // Pass &[u8] slice

        // Incorrect data
        let wrong_data = Bytes::from_static(b"hello world!");
        assert!(verify_poly1305_mac(&key, &wrong_data, &tag).is_err()); // Pass &[u8] slice

        // Incorrect tag
        let mut wrong_tag = tag;
        wrong_tag[0] ^= 1;
        assert!(verify_poly1305_mac(&key, &data, &wrong_tag).is_err()); // Pass &[u8] slice
    }

    // Helper function for ed25519 tests
    fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
        let signing_key = SigningKey::from_bytes(&OsRng.gen::<[u8; 32]>());
        let verifying_key = signing_key.verifying_key();
        (signing_key, verifying_key)
    }

    #[test]
    fn test_ed25519_sign_verify() {
        let (signing_key, verifying_key) = generate_ed25519_keypair();
        let message = b"This is a test message.";

        let signature = signing_key.sign(message); // Use SigningKey::sign
        assert!(verifying_key.verify(message, &signature).is_ok()); // Use VerifyingKey::verify

        // Test with wrong key
        let (other_signing_key, _) = generate_ed25519_keypair();
        let wrong_signature = other_signing_key.sign(message); // Use SigningKey::sign
        assert!(verifying_key.verify(message, &wrong_signature).is_err()); // Use VerifyingKey::verify

        // Test with wrong message
        let wrong_message = b"This is a different message.";
        assert!(verifying_key.verify(wrong_message, &signature).is_err()); // Use VerifyingKey::verify
    }
}
