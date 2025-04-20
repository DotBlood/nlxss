use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time;
use tracing::{debug, info};

/// Metrics collection for NLXSS VPN server
pub struct MetricsCollector {
    // Connection statistics
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    failed_connections: AtomicU64,
    
    // Traffic statistics
    bytes_received: AtomicU64,
    bytes_sent: AtomicU64,
    packets_received: AtomicU64,
    packets_sent: AtomicU64,
    
    // Authentication statistics
    auth_successes: AtomicU64,
    auth_failures: AtomicU64,
    
    // Performance metrics
    avg_connection_time_ms: AtomicU64,
    connection_times: Mutex<Vec<u64>>,
    
    // IP-based statistics
    ip_connections: Mutex<HashMap<String, u64>>,
    
    // Rate limiting statistics
    rate_limit_hits: AtomicU64,
    
    // Last report time
    last_report: Mutex<Instant>,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self {
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            failed_connections: AtomicU64::new(0),
            
            bytes_received: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            
            auth_successes: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            
            avg_connection_time_ms: AtomicU64::new(0),
            connection_times: Mutex::new(Vec::new()),
            
            ip_connections: Mutex::new(HashMap::new()),
            
            rate_limit_hits: AtomicU64::new(0),
            
            last_report: Mutex::new(Instant::now()),
        }
    }
}

impl MetricsCollector {
    /// Create a new metrics collector
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Get the shared metrics collector
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::new())
    }
    
    /// Record a new connection
    pub fn record_connection(&self, client_ip: &str) {
        self.active_connections.fetch_add(1, Ordering::SeqCst);
        self.total_connections.fetch_add(1, Ordering::SeqCst);
        
        // Record IP statistics
        let mut ip_stats = self.ip_connections.lock().unwrap();
        *ip_stats.entry(client_ip.to_string()).or_insert(0) += 1;
    }
    
    /// Record a connection close
    pub fn record_connection_close(&self, duration_ms: u64) {
        self.active_connections.fetch_sub(1, Ordering::SeqCst);
        
        // Update average connection time
        let mut connection_times = self.connection_times.lock().unwrap();
        connection_times.push(duration_ms);
        
        // Only keep the last 100 connection times
        if connection_times.len() > 100 {
            connection_times.remove(0);
        }
        
        // Calculate new average
        if !connection_times.is_empty() {
            let sum: u64 = connection_times.iter().sum();
            let avg = sum / connection_times.len() as u64;
            self.avg_connection_time_ms.store(avg, Ordering::SeqCst);
        }
    }
    
    /// Record a failed connection attempt
    pub fn record_failed_connection(&self) {
        self.failed_connections.fetch_add(1, Ordering::SeqCst);
    }
    
    /// Record data received
    pub fn record_data_received(&self, bytes: u64, packets: u64) {
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
        self.packets_received.fetch_add(packets, Ordering::Relaxed);
    }
    
    /// Record data sent
    pub fn record_data_sent(&self, bytes: u64, packets: u64) {
        self.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
        self.packets_sent.fetch_add(packets, Ordering::Relaxed);
    }
    
    /// Record successful authentication
    pub fn record_auth_success(&self) {
        self.auth_successes.fetch_add(1, Ordering::SeqCst);
    }
    
    /// Record failed authentication
    pub fn record_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::SeqCst);
    }
    
    /// Record rate limit hit
    pub fn record_rate_limit_hit(&self) {
        self.rate_limit_hits.fetch_add(1, Ordering::SeqCst);
    }
    
    /// Get the current number of active connections
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::SeqCst)
    }
    
    /// Get the total number of connections
    pub fn total_connections(&self) -> u64 {
        self.total_connections.load(Ordering::SeqCst)
    }
    
    /// Generate a metrics report
    pub fn generate_report(&self) -> HashMap<String, String> {
        let mut report = HashMap::new();
        
        // Connection statistics
        report.insert("active_connections".to_string(), self.active_connections.load(Ordering::SeqCst).to_string());
        report.insert("total_connections".to_string(), self.total_connections.load(Ordering::SeqCst).to_string());
        report.insert("failed_connections".to_string(), self.failed_connections.load(Ordering::SeqCst).to_string());
        
        // Traffic statistics
        report.insert("bytes_received".to_string(), self.bytes_received.load(Ordering::Relaxed).to_string());
        report.insert("bytes_sent".to_string(), self.bytes_sent.load(Ordering::Relaxed).to_string());
        report.insert("packets_received".to_string(), self.packets_received.load(Ordering::Relaxed).to_string());
        report.insert("packets_sent".to_string(), self.packets_sent.load(Ordering::Relaxed).to_string());
        
        // Authentication statistics
        report.insert("auth_successes".to_string(), self.auth_successes.load(Ordering::SeqCst).to_string());
        report.insert("auth_failures".to_string(), self.auth_failures.load(Ordering::SeqCst).to_string());
        
        // Performance metrics
        report.insert("avg_connection_time_ms".to_string(), self.avg_connection_time_ms.load(Ordering::SeqCst).to_string());
        
        // Rate limiting statistics
        report.insert("rate_limit_hits".to_string(), self.rate_limit_hits.load(Ordering::SeqCst).to_string());
        
        report
    }
    
    /// Print metrics report to log
    pub fn log_report(&self) {
        let report = self.generate_report();
        
        info!("NLXSS VPN Server Metrics Report:");
        info!("Active Connections: {}", report["active_connections"]);
        info!("Total Connections: {}", report["total_connections"]);
        info!("Failed Connections: {}", report["failed_connections"]);
        info!("Bytes Received: {}", report["bytes_received"]);
        info!("Bytes Sent: {}", report["bytes_sent"]);
        info!("Packets Received: {}", report["packets_received"]);
        info!("Packets Sent: {}", report["packets_sent"]);
        info!("Authentication Successes: {}", report["auth_successes"]);
        info!("Authentication Failures: {}", report["auth_failures"]);
        info!("Average Connection Time (ms): {}", report["avg_connection_time_ms"]);
        info!("Rate Limit Hits: {}", report["rate_limit_hits"]);
        
        // Update last report time
        *self.last_report.lock().unwrap() = Instant::now();
    }
    
    /// Start periodic metrics reporting
    pub async fn start_reporting(metrics: Arc<Self>, interval: Duration) {
        let mut interval_timer = time::interval(interval);
        
        tokio::spawn(async move {
            loop {
                interval_timer.tick().await;
                metrics.log_report();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_metrics_recording() {
        let metrics = MetricsCollector::new();
        
        metrics.record_connection("192.168.1.1");
        metrics.record_data_received(100, 1);
        metrics.record_data_sent(200, 2);
        metrics.record_auth_success();
        metrics.record_connection_close(1000);
        
        let report = metrics.generate_report();
        
        assert_eq!(report["active_connections"], "0");
        assert_eq!(report["total_connections"], "1");
        assert_eq!(report["bytes_received"], "100");
        assert_eq!(report["bytes_sent"], "200");
        assert_eq!(report["auth_successes"], "1");
        assert_eq!(report["avg_connection_time_ms"], "1000");
    }
}
