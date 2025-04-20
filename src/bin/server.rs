use std::env;

// Импортируем точку входа сервера через абсолютный путь
use crate::net::start_nlxss_server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Check if running on Unix platform (as per TODO requirement)
    #[cfg(not(target_family = "unix"))]
    {
        eprintln!("Error: This server implementation only supports Unix-based operating systems.");
        return Err("Unsupported operating system".into());
    }

    // Set up logging
    tracing_subscriber::fmt::init();
    
    // Load environment variables from .env file if present
    dotenvy::dotenv().ok();

    // Ensure required environment variables are set
    if env::var("NLXSS_HMAC_SECRET").is_err() {
        eprintln!("Error: NLXSS_HMAC_SECRET environment variable is not set.");
        eprintln!("Please provide a base64 encoded secret.");
        return Err("Missing NLXSS_HMAC_SECRET".into());
    }
    if env::var("NLXSS_CERT").is_err() || env::var("NLXSS_KEY").is_err() {
        eprintln!("Warning: NLXSS_CERT or NLXSS_KEY environment variable not set. Using defaults 'cert.pem' and 'key.pem'.");
    }

    tracing::info!("Starting NLXSS VPN server...");
    start_nlxss_server().await
}
