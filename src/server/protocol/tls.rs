use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::Arc;

use rustls::{Certificate, PrivateKey, ServerConfig};
use rustls_pemfile::{certs, pkcs8_private_keys};

pub async fn init_tls_config_env(
    cert_path: &Path,
    key_path: &Path,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let cert_file = &mut BufReader::new(File::open(cert_path)?);
    let key_file = &mut BufReader::new(File::open(key_path)?);

    // Fix type conversion with correct closure
    let cert_chain: Vec<Certificate> = certs(cert_file)
        .map(|result| result.map(|der| Certificate(der.to_vec())))
        .collect::<Result<_, _>>()?;

    // Fix type conversion with correct closure
    let mut keys: Vec<PrivateKey> = pkcs8_private_keys(key_file)
        .map(|result| result.map(|der| PrivateKey(der.to_vec())))
        .collect::<Result<_, _>>()?;

    if keys.is_empty() {
        return Err("No PKCS8 private keys found in key file".into());
    }

    let config = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(cert_chain, keys.remove(0))?;

    Ok(config)
}
