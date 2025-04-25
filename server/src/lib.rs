use chrono::Utc;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use utils::config::Config;

#[allow(dead_code)]
fn get_secret_key() -> String {
    std::env::var("SERVER_SECRET_KEY").expect("SERVER_SECRET_KEY not set in .env")
}

pub struct Server {
    _addr: String,
    _log_path: String,
}

impl Server {
    pub fn new() -> Self {
        let config = Config::from_env();
        let addr = config.server_addr.to_string();
        let log_path = config
            .log_path
            .join("server.json")
            .to_string_lossy()
            .to_string();

        Server {
            _addr: addr,
            _log_path: log_path,
        }
    }

    fn _log_event(event: &str, details: serde_json::Value) {
        let config = Config::from_env();
        let log_path = config.log_path.join("server.json");

        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(log_path)
            .expect("Failed to open log file");

        let log_entry = json!({
            "event": event,
            "details": details,
            "timestamp": Utc::now().to_rfc3339(),
        });

        writeln!(file, "{}", log_entry.to_string()).expect("Failed to write to log file");
    }
}
