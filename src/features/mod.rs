// Features module for NLXSS VPN server
// Contains all feature implementations like certificates, compression, obfuscation, etc.

pub mod certificates;
pub mod compression;
pub mod ja3_evasion;
pub mod metrics;
pub mod obfuscation;
pub mod websocket_emulation;

// Re-export main types for easier access
pub use certificates::CertificateManager;
pub use compression::{CompressionHandler, CompressionLevel};
pub use ja3_evasion::{Ja3Evasion, BrowserType};
pub use websocket_emulation::{WebSocketEmulator, WebSocketHandshake};

// Используйте core::{compression, obfuscation, metrics} для базовых сервисов
pub use crate::core::compression::{CompressionAlgorithm};
pub use crate::core::obfuscation::{ObfuscationHandler, ObfuscationSettings, ObfuscationType};
pub use crate::core::metrics::MetricsCollector;

// Feature configuration struct
pub struct FeatureConfig {
    // Certificate configuration
    pub cert_path: String,
    pub key_path: String,
    pub auto_generate_certs: bool,
    
    // Compression configuration
    pub compression_enabled: bool,
    pub compression_algorithm: CompressionAlgorithm,
    
    // Obfuscation configuration
    pub obfuscation_enabled: bool,
    pub obfuscation_type: ObfuscationType,
    
    // WebSocket emulation
    pub websocket_emulation_enabled: bool,
    
    // JA3 fingerprint evasion
    pub ja3_evasion_enabled: bool,
    pub emulate_browser: Option<BrowserType>,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            cert_path: "cert.pem".to_string(),
            key_path: "key.pem".to_string(),
            auto_generate_certs: true,
            
            compression_enabled: true,
            compression_algorithm: CompressionAlgorithm::Zlib(6),
            
            obfuscation_enabled: true,
            obfuscation_type: ObfuscationType::Http,
            
            websocket_emulation_enabled: true,
            
            ja3_evasion_enabled: true,
            emulate_browser: Some(BrowserType::Chrome),
        }
    }
}

impl FeatureConfig {
    /// Create a new feature configuration with default settings
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Create a minimal configuration with most features disabled
    pub fn minimal() -> Self {
        Self {
            cert_path: "cert.pem".to_string(),
            key_path: "key.pem".to_string(),
            auto_generate_certs: true,
            
            compression_enabled: false,
            compression_algorithm: CompressionAlgorithm::None,
            
            obfuscation_enabled: false,
            obfuscation_type: ObfuscationType::None,
            
            websocket_emulation_enabled: false,
            
            ja3_evasion_enabled: false,
            emulate_browser: None,
        }
    }
    
    /// Enable or disable compression
    pub fn with_compression(mut self, enabled: bool, algorithm: Option<CompressionAlgorithm>) -> Self {
        self.compression_enabled = enabled;
        if let Some(alg) = algorithm {
            self.compression_algorithm = alg;
        }
        self
    }
    
    /// Enable or disable obfuscation
    pub fn with_obfuscation(mut self, enabled: bool, obfuscation_type: Option<ObfuscationType>) -> Self {
        self.obfuscation_enabled = enabled;
        if let Some(obftype) = obfuscation_type {
            self.obfuscation_type = obftype;
        }
        self
    }
    
    /// Enable or disable WebSocket emulation
    pub fn with_websocket_emulation(mut self, enabled: bool) -> Self {
        self.websocket_emulation_enabled = enabled;
        self
    }
    
    /// Enable or disable JA3 fingerprint evasion
    pub fn with_ja3_evasion(mut self, enabled: bool, browser: Option<BrowserType>) -> Self {
        self.ja3_evasion_enabled = enabled;
        self.emulate_browser = browser;
        self
    }
}