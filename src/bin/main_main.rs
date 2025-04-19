mod client;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let hmac_secret = vec![0u8; 32]; // Replace with your secret key
    client::start_nlxss_client("user123".to_string(), hmac_secret).await?;
    Ok(())
}