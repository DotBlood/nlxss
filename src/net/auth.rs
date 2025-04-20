use std::env;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use secrecy::{ExposeSecret, Secret};
use thiserror::Error;
use tracing::{debug, error, info, warn};
use base64::{Engine as _, engine::general_purpose};

/// Authentication errors
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Missing HMAC secret")]
    MissingSecret,
    
    #[error("Invalid HMAC secret format")]
    InvalidSecretFormat,
    
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    
    #[error("Token expired")]
    TokenExpired,
    
    #[error("Invalid token format")]
    InvalidTokenFormat,
    
    #[error("Invalid HMAC")]
    InvalidHmac,
}

/// HMAC-based authentication handler
#[derive(Clone)]
pub struct AuthHandler {
    secret: Secret<Vec<u8>>,
}

impl AuthHandler {
    /// Create a new authentication handler
    pub fn new() -> Result<Self, AuthError> {
        // Get HMAC secret from environment
        let secret_b64 = env::var("NLXSS_HMAC_SECRET")
            .map_err(|_| AuthError::MissingSecret)?;
        
        let secret = general_purpose::STANDARD.decode(&secret_b64)
            .map_err(|_| AuthError::InvalidSecretFormat)?;
        
        Ok(Self {
            secret: Secret::new(secret),
        })
    }
    
    /// Create a new authentication handler with a specific secret
    pub fn with_secret(secret: Vec<u8>) -> Self {
        Self {
            secret: Secret::new(secret),
        }
    }
    
    /// Generate an authentication token
    pub fn generate_token(&self, client_id: &str) -> Result<String, AuthError> {
        // Get current timestamp
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| AuthError::AuthFailed("Invalid system time".into()))?
            .as_secs();
        
        // Create token
        let token_data = format!("{}:{}", client_id, timestamp);
        
        // Generate HMAC
        let hmac = self.generate_hmac(token_data.as_bytes())?;
        
        // Combine data and HMAC into token
        let token = format!("{}:{}", token_data, general_purpose::STANDARD.encode(hmac));
        Ok(token)
    }
    
    /// Verify an authentication token
    pub fn verify_token(&self, token: &str, max_age_secs: u64) -> Result<String, AuthError> {
        // Parse token
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 3 {
            return Err(AuthError::InvalidTokenFormat);
        }
        
        let client_id = parts[0];
        let timestamp = parts[1].parse::<u64>()
            .map_err(|_| AuthError::InvalidTokenFormat)?;
        let provided_hmac_b64 = parts[2];
        
        // Check token age
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| AuthError::AuthFailed("Invalid system time".into()))?
            .as_secs();
        
        if current_time - timestamp > max_age_secs {
            return Err(AuthError::TokenExpired);
        }
        
        // Verify HMAC
        let token_data = format!("{}:{}", client_id, timestamp);
        let calculated_hmac = self.generate_hmac(token_data.as_bytes())?;
        
        // Parse provided HMAC
        let provided_hmac = general_purpose::STANDARD.decode(provided_hmac_b64)
            .map_err(|_| AuthError::InvalidHmac)?;
        
        // Compare HMACs in constant time to prevent timing attacks
        if calculated_hmac.len() != provided_hmac.len() {
            return Err(AuthError::InvalidHmac);
        }
        
        let mut valid = true;
        for (a, b) in calculated_hmac.iter().zip(provided_hmac.iter()) {
            if a != b {
                valid = false;
            }
        }
        
        if !valid {
            return Err(AuthError::InvalidHmac);
        }
        
        Ok(client_id.to_string())
    }
    
    /// Generate HMAC for authentication
    fn generate_hmac(&self, data: &[u8]) -> Result<Vec<u8>, AuthError> {
        // Create HMAC-SHA256
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.expose_secret())
            .map_err(|_| AuthError::AuthFailed("Failed to create HMAC".into()))?;
        
        // Update with data
        mac.update(data);
        
        // Get HMAC result
        let result = mac.finalize();
        let hmac_bytes = result.into_bytes().to_vec();
        
        Ok(hmac_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    
    #[test]
    fn test_token_generation_and_verification() {
        let secret = b"test_secret_key_for_hmac_authentication".to_vec();
        let auth = AuthHandler::with_secret(secret);
        
        let client_id = "test-client";
        let token = auth.generate_token(client_id).unwrap();
        
        // Test valid token
        let verified_id = auth.verify_token(&token, 3600).unwrap();
        assert_eq!(verified_id, client_id);
    }
    
    #[test]
    fn test_token_expiration() {
        let secret = b"test_secret_key_for_hmac_authentication".to_vec();
        let auth = AuthHandler::with_secret(secret);
        
        // Create an expired token by manually constructing it
        let client_id = "test-client";
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() - 3601; // 1 hour and 1 second ago
            
        let token_data = format!("{}:{}", client_id, timestamp);
        let hmac = auth.generate_hmac(token_data.as_bytes()).unwrap();
        let token = format!("{}:{}", token_data, general_purpose::STANDARD.encode(hmac));
        
        // Token should be expired
        let result = auth.verify_token(&token, 3600);
        assert!(matches!(result, Err(AuthError::TokenExpired)));
    }
    
    #[test]
    fn test_invalid_token_format() {
        let secret = b"test_secret_key_for_hmac_authentication".to_vec();
        let auth = AuthHandler::with_secret(secret);
        
        // Invalid token format
        let result = auth.verify_token("invalid_token", 3600);
        assert!(matches!(result, Err(AuthError::InvalidTokenFormat)));
    }
    
    #[test]
    fn test_tampered_token() {
        let secret = b"test_secret_key_for_hmac_authentication".to_vec();
        let auth = AuthHandler::with_secret(secret);
        
        let client_id = "test-client";
        let mut token = auth.generate_token(client_id).unwrap();
        
        // Tamper with the token
        token = token.replace("test-client", "hacker");
        
        // Token should be invalid
        let result = auth.verify_token(&token, 3600);
        assert!(matches!(result, Err(AuthError::InvalidHmac)));
    }
}