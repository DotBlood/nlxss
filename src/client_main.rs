mod client;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    client::start_nlxss_client();
    Ok(())
}
