use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time;
use tracing::{debug, info};

pub struct MetricsCollector {
    // поля и методы перенесены из features/metrics.rs
}

impl Default for MetricsCollector {
    // ...
}

impl MetricsCollector {
    // ...
}