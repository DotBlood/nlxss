use nlxss_vpn::server::noise::{NoiseConfig, decrypt_handshake_message, encrypt_handshake_message};

#[tokio::test]
async fn noise_xx_roundtrip() {
    let cfg = NoiseConfig::new();
    let mut hs_i = cfg.build_responder().unwrap();
    let mut hs_r = cfg.build_responder().unwrap();
    let mut buf_i = vec![0u8; 256];
    let mut buf_r = vec![0u8; 256];

    // инициатор -> респондер
    let len_i = encrypt_handshake_message(&mut hs_i, b"ping", &mut buf_i).unwrap();
    let _ = decrypt_handshake_message(&mut hs_r, &buf_i[..len_i], &mut buf_r).unwrap();
    assert_eq!(&buf_r[..4], b"ping");
}

#[tokio::test]
async fn test_noise_config_creation() {
    let config = NoiseConfig::new();
    assert!(config.build_responder().is_ok());
}

#[test]
fn test_noise_handshake_encrypt_decrypt() {
    let config = NoiseConfig::new();
    let mut initiator = config.build_responder().unwrap();
    let mut responder = config.build_responder().unwrap();
    
    let test_message = b"test message for encryption";
    let mut encrypted = vec![0u8; 1024];
    let mut decrypted = vec![0u8; 1024];
    
    // Инициатор → Респондер
    let len_enc = encrypt_handshake_message(&mut initiator, test_message, &mut encrypted).unwrap();
    let len_dec = decrypt_handshake_message(&mut responder, &encrypted[..len_enc], &mut decrypted).unwrap();
    
    assert_eq!(&decrypted[..len_dec], test_message);
}
