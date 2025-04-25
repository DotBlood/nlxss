#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use utils::config::Config;
    use utils::crypto::*;

    #[test]
    fn test_encrypt_decrypt() {
        let config = Config::from_env();
        let _addr1 = config.test_client_addr;
        let _addr2 = config.test_bridge_addr;
        let key = [1u8; 32];
        let nonce = [2u8; 12];
        let data = b"secret";
        let encrypted = encrypt_aes_gcm(&key, &nonce, data, b"127.0.0.1:45678").unwrap();
        let decrypted =
            decrypt_aes_gcm(&key, &nonce, encrypted.as_ref(), b"127.0.0.1:45678").unwrap();
        assert_eq!(Bytes::from(decrypted), Bytes::from_static(data));
    }

    #[test]
    fn test_pow_solve_verify() {
        let challenge = b"test";
        let difficulty = 10;
        let nonce = compute_pow(challenge, difficulty).unwrap();
        assert!(verify_pow(challenge, &nonce, difficulty).is_ok());
    }

    #[test]
    fn test_x25519_key_derivation() {
        let (sk1, pk1) = generate_x25519_keypair();
        let (sk2, pk2) = generate_x25519_keypair();
        let s1 = derive_session_keys(&sk1.diffie_hellman(&pk2).to_bytes());
        let s2 = derive_session_keys(&sk2.diffie_hellman(&pk1).to_bytes());
        assert_eq!(s1.enc_key, s2.enc_key);
        assert_eq!(s1.mac_key, s2.mac_key);
    }
}
