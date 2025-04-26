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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_config_from_env_defaults() {
        // Ensure env vars are unset for this test
        env::remove_var("CLIENT_ADDR");
        env::remove_var("BRIDGE_ADDR");
        env::remove_var("SERVER_ADDR");
        env::remove_var("SAM_ADDR");
        env::remove_var("LOG_PATH");
        env::remove_var("TEST_CLIENT_ADDR");
        env::remove_var("TEST_BRIDGE_ADDR");

        let config = Config::from_env();

        assert_eq!(
            config.client_addr,
            "127.0.0.1:4567".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.bridge_addr,
            "127.0.0.1:4568".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.server_addr,
            "127.0.0.1:4569".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.sam_addr,
            "127.0.0.1:7656".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.log_path, PathBuf::from("logs"));
        assert_eq!(
            config.test_client_addr,
            "127.0.0.1:4570".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.test_bridge_addr,
            "127.0.0.1:4571".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn test_config_from_env_custom() {
        // Set custom env vars
        env::set_var("CLIENT_ADDR", "192.168.1.100:8000");
        env::set_var("LOG_PATH", "/var/log/nlxss");

        let config = Config::from_env();

        assert_eq!(
            config.client_addr,
            "192.168.1.100:8000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.log_path, PathBuf::from("/var/log/nlxss"));

        // Clean up env vars
        env::remove_var("CLIENT_ADDR");
        env::remove_var("LOG_PATH");
    }
}
