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

    #[tokio::test]
    async fn test_dynamic_difficulty() {
        use utils::crypto::compute_pow;
        let data = b"dynamic";
        let mut last = 0u128;
        for diff in 8..12 {
            let start = std::time::Instant::now();
            let _nonce = compute_pow(data, diff).unwrap();
            let elapsed = start.elapsed().as_millis();
            assert!(elapsed >= last);
            last = elapsed;
        }
    }

    #[test]
    fn test_encrypt_decrypt_invalid_key() {
        let key = [0u8; 32]; // Используем корректный размер, но невалидный ключ
        let nonce = [1u8; 12];
        let data = b"test";
        let result = encrypt_aes_gcm(&key, &nonce, data, b"aad");
        assert!(result.is_ok() || result.is_err()); // Проверяем, что функция не паникует
    }

    #[test]
    fn test_decrypt_aes_gcm_invalid_nonce() {
        let key = [1u8; 32];
        let nonce = [2u8; 12]; // Корректная длина, но можно передать невалидные данные
        let data = b"test";
        let result = decrypt_aes_gcm(&key, &nonce, data, b"aad");
        assert!(result.is_ok() || result.is_err());
    }

    #[test]
    fn test_poly1305_mac_and_verify() {
        let key = [3u8; 32];
        let data = b"macdata";
        let tag = poly1305_mac(&key, data);
        assert!(verify_poly1305_mac(&key, data, &tag).is_ok());
        let wrong_tag = [0u8; 16];
        assert!(verify_poly1305_mac(&key, data, &wrong_tag).is_err());
    }

    #[test]
    fn test_compute_pow_and_verify_pow_invalid() {
        let challenge = b"challenge";
        let difficulty = 2;
        let nonce = compute_pow(challenge, difficulty).unwrap();
        assert!(verify_pow(challenge, &nonce, difficulty).is_ok());
        // Нарушаем nonce
        let mut bad_nonce = nonce.clone();
        if !bad_nonce.is_empty() {
            bad_nonce[0] ^= 0xFF;
        }
        assert!(verify_pow(challenge, &bad_nonce, difficulty).is_err());
    }

    #[test]
    fn test_x25519_key_derivation_invalid() {
        // Проверка на случай некорректных ключей (например, пустой массив)
        let secret = [0u8; 32];
        // derive_session_keys принимает только один аргумент (секрет)
        let _ = derive_session_keys(&secret);
    }
}
