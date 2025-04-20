use serde::{Deserialize, Serialize};
use secrecy::{ExposeSecret, Secret};
use std::time::Duration;
use std::env;
use base64::{engine::general_purpose::STANDARD as base64_standard, Engine as _};
use tokio::sync::mpsc;
use std::path::PathBuf;
use crate::server::protocol::command::ServerCommand as CommandServerCommand; // Import the command ServerCommand with an alias to avoid naming conflicts
use thiserror::Error;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ConfigServerCommand {
    FetchUrl {
        url: String,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
    Shutdown,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ClientResponse {
    FetchResult {
        url: String,
        status: u16,
        body: Vec<u8>,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AuthToken {
    pub user_id: String,
    pub timestamp: u64,
    pub nonce: [u8; 32],
    pub hmac: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub user_id: String,
    pub command_tx: mpsc::Sender<ConfigServerCommand>, // Use ConfigServerCommand to match our renamed enum
}

#[derive(Debug, Clone)]
pub struct NlxssServerConfig {
    pub listen_ip: String,
    pub listen_port: u16,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub max_connections: usize,
    pub connection_rate_limit: usize,
    pub key_rotation_interval: Duration,
    pub command_rate_limit_secs: u64,
    pub hmac_secret: Vec<u8>,
}

impl NlxssServerConfig {
    pub fn load_from_env() -> Self { // Rename function
        let listen_ip = env::var("NLXSS_LISTEN_IP").unwrap_or_else(|_| "0.0.0.0".into());
        let listen_port = env::var("NLXSS_LISTEN_PORT")
            .unwrap_or_else(|_| "51820".into())
            .parse()
            .expect("Invalid NLXSS_LISTEN_PORT");
        let cert_path = env::var("NLXSS_CERT").unwrap_or_else(|_| "cert.pem".into()).into();
        let key_path = env::var("NLXSS_KEY").unwrap_or_else(|_| "key.pem".into()).into();
        let max_connections = env::var("NLXSS_MAX_CONNECTIONS")
            .unwrap_or_else(|_| "100".into())
            .parse()
            .expect("Invalid NLXSS_MAX_CONNECTIONS");
        let connection_rate_limit = env::var("NLXSS_CONNECTION_RATE_LIMIT")
            .unwrap_or_else(|_| "10".into())
            .parse()
            .expect("Invalid NLXSS_CONNECTION_RATE_LIMIT");
        let key_rotation_interval = Duration::from_secs(
            env::var("NLXSS_KEY_ROTATION_INTERVAL_SECS")
                .unwrap_or_else(|_| "86400".into())
                .parse()
                .expect("Invalid NLXSS_KEY_ROTATION_INTERVAL_SECS"),
        );
        let command_rate_limit_secs = env::var("NLXSS_COMMAND_RATE_LIMIT_SECS")
            .unwrap_or_else(|_| "60".into())
            .parse()
            .expect("Invalid NLXSS_COMMAND_RATE_LIMIT_SECS");
        let hmac_secret_b64 = env::var("NLXSS_HMAC_SECRET")
            .expect("NLXSS_HMAC_SECRET must be set");
        let hmac_secret = base64_standard.decode(&hmac_secret_b64) // Use base64 engine
            .expect("NLXSS_HMAC_SECRET must be valid base64");

        Self {
            listen_ip,
            listen_port,
            cert_path,
            key_path,
            max_connections,
            connection_rate_limit,
            key_rotation_interval,
            command_rate_limit_secs,
            hmac_secret,
        }
    }
}

/// Server configuration errors
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Invalid value for {0}: {1}")]
    InvalidValue(String, String),
    
    #[error("Missing required environment variable: {0}")]
    MissingEnv(String),
}

/// Server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    // Network settings
    pub listen_ip: IpAddr,
    pub listen_port: u16,
    pub max_connections: u32,
    
    // TUN device settings
    pub create_tun: bool,
    pub tun_name: String,
    
    // Security settings
    pub handshake_timeout_secs: u64,
    pub key_rotation_hours: u32,
    
    // Feature flags
    pub compression_enabled: bool,
    pub obfuscation_enabled: bool,
    pub websocket_enabled: bool,
    pub ja3_evasion_enabled: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_ip: "0.0.0.0".parse().unwrap(),
            listen_port: 51820,
            max_connections: 100,
            
            create_tun: true,
            tun_name: "nlxss0".to_string(),
            
            handshake_timeout_secs: 30,
            key_rotation_hours: 24,
            
            compression_enabled: true,
            obfuscation_enabled: true,
            websocket_enabled: false,
            ja3_evasion_enabled: true,
        }
    }
}

impl ServerConfig {
    /// Create a new server configuration from environment variables
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut config = Self::default();
        
        // Parse network settings
        if let Ok(ip_str) = std::env::var("NLXSS_LISTEN_IP") {
            config.listen_ip = IpAddr::from_str(&ip_str)
                .map_err(|e| ConfigError::InvalidValue("NLXSS_LISTEN_IP".to_string(), e.to_string()))?;
        }
        
        if let Ok(port_str) = std::env::var("NLXSS_LISTEN_PORT") {
            config.listen_port = port_str.parse()
                .map_err(|e| ConfigError::InvalidValue("NLXSS_LISTEN_PORT".to_string(), e.to_string()))?;
        }
        
        if let Ok(max_conn_str) = std::env::var("NLXSS_MAX_CONNECTIONS") {
            config.max_connections = max_conn_str.parse()
                .map_err(|e| ConfigError::InvalidValue("NLXSS_MAX_CONNECTIONS".to_string(), e.to_string()))?;
        }
        
        // Parse TUN settings
        if let Ok(create_tun_str) = std::env::var("NLXSS_CREATE_TUN") {
            config.create_tun = create_tun_str.to_lowercase() == "true";
        }
        
        if let Ok(tun_name) = std::env::var("NLXSS_TUN_NAME") {
            if !tun_name.is_empty() {
                config.tun_name = tun_name;
            }
        }
        
        // Parse security settings
        if let Ok(timeout_str) = std::env::var("NLXSS_HANDSHAKE_TIMEOUT_SECS") {
            config.handshake_timeout_secs = timeout_str.parse()
                .map_err(|e| ConfigError::InvalidValue("NLXSS_HANDSHAKE_TIMEOUT_SECS".to_string(), e.to_string()))?;
        }
        
        if let Ok(rotation_str) = std::env::var("NLXSS_KEY_ROTATION_HOURS") {
            config.key_rotation_hours = rotation_str.parse()
                .map_err(|e| ConfigError::InvalidValue("NLXSS_KEY_ROTATION_HOURS".to_string(), e.to_string()))?;
        }
        
        // Parse feature flags
        if let Ok(compression_str) = std::env::var("NLXSS_COMPRESSION_ENABLED") {
            config.compression_enabled = compression_str.to_lowercase() == "true";
        }
        
        if let Ok(obfuscation_str) = std::env::var("NLXSS_OBFUSCATION_ENABLED") {
            config.obfuscation_enabled = obfuscation_str.to_lowercase() == "true";
        }
        
        if let Ok(websocket_str) = std::env::var("NLXSS_WEBSOCKET_ENABLED") {
            config.websocket_enabled = websocket_str.to_lowercase() == "true";
        }
        
        if let Ok(ja3_str) = std::env::var("NLXSS_JA3_EVASION_ENABLED") {
            config.ja3_evasion_enabled = ja3_str.to_lowercase() == "true";
        }
        
        Ok(config)
    }
}
