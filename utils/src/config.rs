use dotenv::dotenv;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

pub struct Config {
    pub client_addr: SocketAddr,
    pub bridge_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub sam_addr: SocketAddr,
    pub log_path: PathBuf,
    pub test_client_addr: SocketAddr,
    pub test_bridge_addr: SocketAddr,
}

impl Config {
    pub fn from_env() -> Self {
        dotenv().ok();
        Config {
            client_addr: env::var("CLIENT_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:4567".into())
                .parse()
                .unwrap(),
            bridge_addr: env::var("BRIDGE_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:4568".into())
                .parse()
                .unwrap(),
            server_addr: env::var("SERVER_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:4569".into())
                .parse()
                .unwrap(),
            sam_addr: env::var("SAM_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:7656".into())
                .parse()
                .unwrap(),
            log_path: env::var("LOG_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("logs")),
            test_client_addr: env::var("TEST_CLIENT_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:4570".into())
                .parse()
                .unwrap(),
            test_bridge_addr: env::var("TEST_BRIDGE_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:4571".into())
                .parse()
                .unwrap(),
        }
    }
}
