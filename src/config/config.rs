use std::env;
use std::net::Ipv4Addr;
use std::time::Duration;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen_ip: Ipv4Addr,
    pub listen_port: u16,
    pub hmac_secret: String,
    pub cert_path: String,
    pub key_path: String,
    pub max_connections: usize,
    pub noise_interval_min_secs: f32,
    pub noise_interval_max_secs: f32,
    pub connection_rate_limit: usize,
    pub key_rotation_interval_secs: u64,
    pub command_rate_limit_secs: u64,
}

impl ServerConfigTune {
    pub fn from_env() -> Self {
        dotenvy::dotenv().ok();
        ServerConfig {
            listen_ip: env::var("NLXSS_LISTEN_IP").unwrap_or_else(|_| "0.0.0.0".into()).parse().expect("NLXSS_LISTEN_IP must be IPv4"),
            listen_port: env::var("NLXSS_LISTEN_PORT").unwrap_or_else(|_| "443".into()).parse().expect("NLXSS_LISTEN_PORT must be u16"),
            hmac_secret: env::var("NLXSS_HMAC_SECRET").expect("NLXSS_HMAC_SECRET missing in .env"),
            cert_path: env::var("NLXSS_CERT").unwrap_or_else(|_| "cert.pem".into()),
            key_path: env::var("NLXSS_KEY").unwrap_or_else(|_| "key.pem".into()),
            max_connections: env::var("NLXSS_MAX_CONNECTIONS").unwrap_or_else(|_| "10000".into()).parse().expect("NLXSS_MAX_CONNECTIONS must be usize"),
            noise_interval_min_secs: env::var("NLXSS_NOISE_INTERVAL_MIN_SECS").unwrap_or_else(|_| "5.0".into()).parse().expect("NLXSS_NOISE_INTERVAL_MIN_SECS must be f32"),
            noise_interval_max_secs: env::var("NLXSS_NOISE_INTERVAL_MAX_SECS").unwrap_or_else(|_| "15.0".into()).parse().expect("NLXSS_NOISE_INTERVAL_MAX_SECS must be f32"),
            connection_rate_limit: env::var("NLXSS_CONNECTION_RATE_LIMIT").unwrap_or_else(|_| "10".into()).parse().expect("NLXSS_CONNECTION_RATE_LIMIT must be usize"),
            key_rotation_interval_secs: env::var("NLXSS_KEY_ROTATION_INTERVAL_SECS").unwrap_or_else(|_| "86400".into()).parse().expect("NLXSS_KEY_ROTATION_INTERVAL_SECS must be u64"),
            command_rate_limit_secs: env::var("NLXSS_COMMAND_RATE_LIMIT_SECS").unwrap_or_else(|_| "60".into()).parse().expect("NLXSS_COMMAND_RATE_LIMIT_SECS must be u64"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub hmac_secret: String,
    pub user_id: String,
}

impl ClientConfigTune {
    pub fn from_ini() -> Self {
        let mut settings = config::Config::default();
        settings.merge(config::File::with_name("config.ini")).expect("Failed to read config.ini");
        let server_ip: String = settings.get("server_ip").expect("server_ip missing in config.ini");
        let server_port: u16 = settings.get("server_port").expect("server_port missing in config.ini");
        let hmac_secret: String = settings.get("hmac_secret").expect("hmac_secret missing in config.ini");
        let user_id: String = settings.get("user_id").expect("user_id missing in config.ini");
        ClientConfig {
            server_ip: server_ip.parse().expect("server_ip must be IPv4"),
            server_port,
            hmac_secret,
            user_id,
        }
    }
}