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

    pub fn handle_packet(&mut self, _packet: &[u8]) {
        // stub for test
    }

    fn _log_event(event: &str, details: serde_json::Value) {
        let config = Config::from_env();
        let log_path = config.log_path.join("logs/server.json");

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;

    #[test]
    fn test_server_new() {
        let server = Server::new();
        assert!(!server._addr.is_empty());
        assert!(!server._log_path.is_empty());
    }

    #[test]
    #[should_panic]
    fn test_server_secret_key_missing() {
        env::remove_var("SERVER_SECRET_KEY");
        get_secret_key();
    }

    #[test]
    fn test_server_log_event() {
        let path = "F:/nlxss/logs/server.json";
        if fs::metadata(path).is_ok() {
            fs::remove_file(path).unwrap();
        }
        Server::_log_event("test_event", serde_json::json!({"foo": 1}));
        let logs = fs::read_to_string("F:/nlxss/logs/server.json").unwrap();
        assert!(logs.contains("test_event"));
    }

    #[test]
    fn test_server_handle_packet_stub() {
        // Пока нет handle_packet, просто проверяем, что Server создаётся и не паникует
        let _server = Server::new();
    }

    #[test]
    fn test_server_new_and_handle_packet() {
        use super::Server;
        let mut server = Server::new();
        server.handle_packet(&[1, 2, 3, 4]);
    }
}
