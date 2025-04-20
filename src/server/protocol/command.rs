use tokio::process::Command;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use tokio_smux::Stream as SmuxStream;
use std::net::SocketAddr;
use crate::server::config::types::ConfigServerCommand;

// Define the structure for commands sent from server to client
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerCommand {
    FetchUrl { url: String, signature: String },
    Connect { target: String, signature: String },
    Reconnect { reason: String, signature: String },
    Close { reason: String, signature: String },
    Success { message: String, signature: String },
}

/// Type alias for HMAC-SHA256
type HmacSha256 = Hmac<Sha256>;

// Function to generate a FetchUrl command with proper HMAC
pub fn generate_fetch_url_command(url: &str, hmac_secret: &[u8]) -> ServerCommand {
    // Sign the URL using the HMAC secret
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    mac.update(url.as_bytes());
    
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes()
    );

    ServerCommand::FetchUrl {
        url: url.to_string(),
        signature,
    }
}

// Generate a Connect command
pub fn generate_connect_command(target: &str, hmac_secret: &[u8]) -> ServerCommand {
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    mac.update(target.as_bytes());
    
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes()
    );

    ServerCommand::Connect {
        target: target.to_string(),
        signature,
    }
}

// Generate a Reconnect command
pub fn generate_reconnect_command(reason: &str, hmac_secret: &[u8]) -> ServerCommand {
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    mac.update(reason.as_bytes());
    
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes()
    );

    ServerCommand::Reconnect {
        reason: reason.to_string(),
        signature,
    }
}

// Generate a Close command
pub fn generate_close_command(reason: &str, hmac_secret: &[u8]) -> ServerCommand {
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    mac.update(reason.as_bytes());
    
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes()
    );

    ServerCommand::Close {
        reason: reason.to_string(),
        signature,
    }
}

// Generate a Success command
pub fn generate_success_command(message: &str, hmac_secret: &[u8]) -> ServerCommand {
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    mac.update(message.as_bytes());
    
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes()
    );

    ServerCommand::Success {
        message: message.to_string(),
        signature,
    }
}

// Function to verify the signature (used on client side)
pub fn verify_signature(data: &str, signature: &str, hmac_secret: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(hmac_secret)
        .expect("HMAC can take key of any size");
    
    mac.update(data.as_bytes());
    
    let expected_signature_bytes = match base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature
    ) {
        Ok(bytes) => bytes,
        Err(_) => return false, // Invalid base64 signature
    };
    
    mac.verify_slice(&expected_signature_bytes).is_ok()
}

// Convert a ServerCommand to a ConfigServerCommand (for internal use)
pub fn to_config_command(cmd: &ServerCommand, hmac_secret: &[u8]) -> ConfigServerCommand {
    match cmd {
        ServerCommand::FetchUrl { url, .. } => {
            // Create a deterministic nonce for reproducibility
            let mut nonce = [0u8; 32];
            let mut mac = HmacSha256::new_from_slice(hmac_secret).unwrap();
            mac.update(b"nonce");
            mac.update(url.as_bytes());
            let nonce_bytes = mac.finalize().into_bytes();
            nonce.copy_from_slice(&nonce_bytes[..32]);
            
            // Create HMAC signature
            let mut hmac = [0u8; 32];
            let mut mac = HmacSha256::new_from_slice(hmac_secret).unwrap();
            mac.update(url.as_bytes());
            mac.update(&nonce);
            let hmac_bytes = mac.finalize().into_bytes();
            hmac.copy_from_slice(&hmac_bytes[..32]);
            
            ConfigServerCommand::FetchUrl {
                url: url.clone(),
                nonce,
                hmac,
            }
        },
        _ => {
            // For now, all other commands map to Shutdown
            // TODO: Add proper mapping for other command types
            ConfigServerCommand::Shutdown
        }
    }
}

// Send a command through a stream
pub async fn send_command_through_stream(
    stream: &mut SmuxStream,
    command: &ServerCommand,
    client_addr: &SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(client_addr = %client_addr, "Sending command to client");
    
    // Serialize the command to JSON
    match serde_json::to_vec(command) {
        Ok(command_data) => {
            // Send the serialized command
            if let Err(e) = stream.send_message(command_data).await {
                warn!(client_addr = %client_addr, error = %e, "Failed to send command: {}", e);
                return Err(e.into());
            } 
            info!(client_addr = %client_addr, "Command sent successfully");
            Ok(())
        },
        Err(e) => {
            error!(client_addr = %client_addr, error = %e, "Failed to serialize command: {}", e);
            Err(e.into())
        }
    }
}
