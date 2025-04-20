use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use rcgen::{Certificate, CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256, PKCS_ECDSA_P256_SHA256};
use rand::{rngs::OsRng, Rng};
use tracing::{info, warn, error, debug};
use thiserror::Error;

const DEFAULT_CERT_PATH: &str = "cert.pem";
const DEFAULT_KEY_PATH: &str = "key.pem";

/// Certificate generation errors
#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),
    
    #[error("Certificate generation error: {0}")]
    GenerationError(String),
    
    #[error("Invalid path: {0}")]
    InvalidPath(String),
}

/// Certificate manager for generating and managing TLS certificates
pub struct CertificateManager {
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl CertificateManager {
    /// Create a new certificate manager with given paths
    pub fn new<P: AsRef<Path>>(cert_path: P, key_path: P) -> Self {
        Self {
            cert_path: cert_path.as_ref().to_path_buf(),
            key_path: key_path.as_ref().to_path_buf(),
        }
    }
    
    /// Get the path to the certificate file
    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }
    
    /// Get the path to the key file
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }
    
    /// Check if certificate and key files exist
    pub fn certificates_exist(&self) -> bool {
        self.cert_path.exists() && self.key_path.exists()
    }
    
    /// Generate a new self-signed certificate and key
    pub fn generate_self_signed(&self, common_name: &str, days_valid: u32) -> Result<(), CertificateError> {
        info!("Generating new self-signed certificate for: {}", common_name);
        
        let mut params = CertificateParams::new(vec![common_name.to_string()]);
        
        // Set validity period
        params.not_before = time::OffsetDateTime::now_utc();
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days_valid as i64);
        
        // Set distinguished name
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        dn.push(DnType::OrganizationName, "NLXSS VPN");
        dn.push(DnType::CountryName, "RU");
        params.distinguished_name = dn;
        
        // Set key algorithm
        params.alg = &PKCS_ECDSA_P256_SHA256;
        
        // Generate the certificate
        let cert = Certificate::from_params(params)
            .map_err(|e| CertificateError::GenerationError(e.to_string()))?;
        
        // Save the certificate
        let cert_pem = cert.serialize_pem()
            .map_err(|e| CertificateError::GenerationError(e.to_string()))?;
        fs::write(&self.cert_path, cert_pem)
            .map_err(|e| CertificateError::IoError(e))?;
        
        // Save the private key
        let key_pem = cert.serialize_private_key_pem();
        fs::write(&self.key_path, key_pem)
            .map_err(|e| CertificateError::IoError(e))?;
        
        info!("Generated certificate and key at: {}, {}", 
            self.cert_path.display(), self.key_path.display());
        Ok(())
    }
    
    /// Ensure certificates exist, generating them if they don't
    pub fn ensure_certificates(&self, common_name: &str, days_valid: u32) -> Result<(), CertificateError> {
        if !self.certificates_exist() {
            info!("Certificates not found, generating new ones");
            self.generate_self_signed(common_name, days_valid)?;
        } else {
            debug!("Using existing certificates");
        }
        
        Ok(())
    }
    
    /// Load the certificate and key for use with rustls
    pub fn load_certificates(&self) -> Result<(Vec<rustls::Certificate>, rustls::PrivateKey), CertificateError> {
        // Load certificate
        let cert_file = fs::File::open(&self.cert_path)
            .map_err(|e| CertificateError::IoError(e))?;
        let mut cert_reader = io::BufReader::new(cert_file);
        let certs = rustls_pemfile::certs(&mut cert_reader)
            .map_err(|e| CertificateError::GenerationError(e.to_string()))?;
        
        let certs = certs.into_iter()
            .map(rustls::Certificate)
            .collect();
        
        // Load private key
        let key_file = fs::File::open(&self.key_path)
            .map_err(|e| CertificateError::IoError(e))?;
        let mut key_reader = io::BufReader::new(key_file);
        
        // Try PKCS8 format first, then RSA
        let key = match rustls_pemfile::pkcs8_private_keys(&mut key_reader) {
            Ok(keys) if !keys.is_empty() => keys[0].clone(),
            _ => {
                // Reset reader and try RSA format
                key_reader = io::BufReader::new(fs::File::open(&self.key_path)
                    .map_err(|e| CertificateError::IoError(e))?);
                match rustls_pemfile::rsa_private_keys(&mut key_reader) {
                    Ok(keys) if !keys.is_empty() => keys[0].clone(),
                    _ => return Err(CertificateError::GenerationError(
                        "Failed to parse private key".into()
                    )),
                }
            }
        };
        
        Ok((certs, rustls::PrivateKey(key)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    
    #[test]
    fn test_generate_certificates() {
        let temp_dir = TempDir::new().unwrap();
        let cert_path = temp_dir.path().join("cert.pem");
        let key_path = temp_dir.path().join("key.pem");
        
        let cert_manager = CertificateManager::new(&cert_path, &key_path);
        assert!(!cert_manager.certificates_exist());
        
        // Generate certificates
        cert_manager.generate_self_signed("localhost", 365).unwrap();
        assert!(cert_manager.certificates_exist());
        
        // Load certificates
        let (certs, key) = cert_manager.load_certificates().unwrap();
        assert!(!certs.is_empty());
    }
}