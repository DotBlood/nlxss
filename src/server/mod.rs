pub mod config;
pub mod features;
pub mod net;
pub mod protocol;

// Re-export the main server function from its new location
pub use net::server::start_nlxss_server;
