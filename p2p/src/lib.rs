use chrono::Utc;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use tokio::sync::Mutex;
use utils::config::Config;
use utils::i2p::i2p_netdb::NetDb;
use utils::i2p::NodeId;
use utils::net::{Network, NetworkConfig};

pub mod gossip;
pub use gossip::GossipProtocol;

pub struct P2p {
    pub node_id: NodeId,
    pub secret_key: String,
    pub listen_addr: String,
    pub gossiper: GossipProtocol,
    pub log_path: std::path::PathBuf,
    pub netdb: Arc<Mutex<NetDb>>,
    pub network: Arc<Mutex<Network>>,
}

fn get_p2p_key() -> String {
    std::env::var("P2P_SECRET_KEY").expect("P2P_SECRET_KEY not set in .env")
}

impl P2p {
    pub async fn new() -> Self {
        let config = Config::from_env();
        let addr = config.client_addr;
        let log_path = config.log_path.join("p2p.json");
        let secret_key = get_p2p_key();
        let node_id = NodeId([0u8; 20]);
        let listen_addr = addr.to_string();
        let crypto = utils::i2p::i2p_crypto::I2pCrypto::new();
        let netdb_obj = NetDb::new(&crypto, addr).await.unwrap();
        let network_obj = Network::new(addr, NetworkConfig::default()).await.unwrap();
        let gossiper = GossipProtocol::new(netdb_obj, network_obj).await.unwrap();
        let netdb = Arc::new(Mutex::new(NetDb::new(&crypto, addr).await.unwrap()));
        let network = Arc::new(Mutex::new(
            Network::new(addr, NetworkConfig::default()).await.unwrap(),
        ));
        let res = Self {
            node_id,
            secret_key,
            listen_addr,
            gossiper,
            log_path,
            netdb,
            network,
        };
        Self::log_event(
            "Node started",
            json!({"node_id": hex::encode(&res.node_id.0)}),
        );
        res
    }
    pub fn find_node(&mut self, _id: &str) {
        // stub for test
    }
    fn log_event(event: &str, details: serde_json::Value) {
        let config = Config::from_env();
        let log_path = config.log_path.join("p2p.json");
        let timestamp = Utc::now().to_rfc3339();
        let log_entry = json!({
            "timestamp": timestamp,
            "event": event,
            "details": details,
        });
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(log_path)
            .expect("Failed to open log file");
        writeln!(file, "{}", log_entry.to_string()).expect("Failed to write to log file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;

    #[tokio::test]
    async fn test_p2p_new() {
        env::set_var("P2P_SECRET_KEY", "testkey");
        let p2p = P2p::new().await;
        assert_eq!(p2p.secret_key, "testkey");
        assert!(!p2p.listen_addr.is_empty());
    }

    #[test]
    #[should_panic]
    fn test_p2p_key_missing() {
        env::remove_var("P2P_SECRET_KEY");
        get_p2p_key();
    }

    #[test]
    fn test_p2p_log_event() {
        let path = "F:/nlxss/logs/p2p_test.json";
        if fs::metadata(path).is_ok() {
            fs::remove_file(path).unwrap();
        }
        P2p::log_event("test_event", serde_json::json!({"foo": 1}));
        let logs = fs::read_to_string("F:/nlxss/logs/p2p.json").unwrap();
        assert!(logs.contains("test_event"));
    }

    #[tokio::test]
    async fn test_p2p_new_and_find_node() {
        let mut p2p = P2p::new().await;
        p2p.find_node("testid");
    }
}
