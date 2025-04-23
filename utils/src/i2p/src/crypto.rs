use crate::utils::crypto::{decrypt_aes_gcm, encrypt_aes_gcm, SessionKeys};
use ed25519_dalek::{Keypair, PublicKey, Signature, Signer, Verifier};
use num_bigint::{BigUint, RandBigInt};
use num_traits::{One, Zero};
use rand::rngs::OsRng;
use sha1::{Digest, Sha1};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum I2pCryptoError {
    #[error("ElGamal encryption failed: {0}")]
    ElGamalEncryption(String),
    #[error("ElGamal decryption failed: {0}")]
    ElGamalDecryption(String),
    #[error("Invalid signature")]
    InvalidSignature,
}

pub struct ElGamalKeypair {
    pub p: BigUint,       // Простое число
    pub g: BigUint,       // Генератор
    pub public: BigUint,  // y = g^x mod p
    pub private: BigUint, // x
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

    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, I2pCryptoError> {
        let data_int = BigUint::from_bytes_be(data);
        if data_int >= self.p {
            return Err(I2pCryptoError::ElGamalEncryption(
                "Data too large".to_string(),
            ));
        }
        let k = rand::thread_rng().gen_biguint_below(&(&self.p - BigUint::one()));
        let c1 = self.g.modpow(&k, &self.p);
        let c2 = (data_int * self.public.modpow(&k, &self.p)) % &self.p;

        let mut result = Vec::new();
        result.extend_from_slice(&c1.to_bytes_be());
        result.extend_from_slice(&c2.to_bytes_be());
        Ok(result)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, I2pCryptoError> {
        if data.len() < self.p.to_bytes_be().len() * 2 {
            return Err(I2pCryptoError::ElGamalDecryption(
                "Invalid ciphertext length".to_string(),
            ));
        }
        let c1 = BigUint::from_bytes_be(&data[..data.len() / 2]);
        let c2 = BigUint::from_bytes_be(&data[data.len() / 2..]);
        let s = c1.modpow(&self.private, &self.p);
        let s_inv = s
            .mod_inverse(&self.p)
            .ok_or_else(|| I2pCryptoError::ElGamalDecryption("No modular inverse".to_string()))?;
        let m = (c2 * s_inv) % &self.p;
        Ok(m.to_bytes_be())
    }
}

pub struct I2pCrypto {
    ed25519_keypair: Keypair,
    elgamal_keypair: ElGamalKeypair,
}

impl I2pCrypto {
    pub fn new() -> Self {
        I2pCrypto {
            ed25519_keypair: Keypair::generate(&mut OsRng),
            elgamal_keypair: ElGamalKeypair::new(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.ed25519_keypair.sign(message)
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature,
        public_key: &PublicKey,
    ) -> Result<(), I2pCryptoError> {
        public_key
            .verify(message, signature)
            .map_err(|_| I2pCryptoError::InvalidSignature)
    }

    pub fn generate_node_id(&self) -> [u8; 20] {
        let mut hasher = Sha1::new();
        hasher.update(self.ed25519_keypair.public.as_bytes());
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elgamal_encrypt_decrypt() {
        let crypto = I2pCrypto::new();
        let data = b"test";
        let encrypted = crypto.elgamal_keypair.encrypt(data).unwrap();
        let decrypted = crypto.elgamal_keypair.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_sign_verify() {
        let crypto = I2pCrypto::new();
        let message = b"test";
        let signature = crypto.sign(message);
        let public_key = crypto.ed25519_keypair.public;
        assert!(crypto.verify(message, &signature, &public_key).is_ok());
    }

    #[test]
    fn test_node_id() {
        let crypto = I2pCrypto::new();
        let node_id = crypto.generate_node_id();
        assert_eq!(node_id.len(), 20);
    }
}
