mod server;
use std::env;

use server::start_nlxss_server;

#[tokio::main]
// Add main function if this is the main binary
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Ensure required environment variables are set (e.g., in .env)
    // NLXSS_HMAC_SECRET=... (base64 encoded)
    // NLXSS_CERT=path/to/cert.pem
    // NLXSS_KEY=path/to/key.pem
    // Optional: NLXSS_LISTEN_IP, NLXSS_LISTEN_PORT, etc.

    if env::var("NLXSS_HMAC_SECRET").is_err() {
        eprintln!("Error: NLXSS_HMAC_SECRET environment variable is not set.");
        eprintln!("Please provide a base64 encoded secret.");
        return Err("Missing NLXSS_HMAC_SECRET".into());
    }
    if env::var("NLXSS_CERT").is_err() || env::var("NLXSS_KEY").is_err() {
        eprintln!("Warning: NLXSS_CERT or NLXSS_KEY environment variable not set. Using defaults 'cert.pem' and 'key.pem'.");
    }

    start_nlxss_server().await
}
