use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time;
use tracing::{debug, info};

// Удалено: теперь используйте core::metrics::*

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
