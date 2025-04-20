use rustls::ProtocolVersion;
use tracing::{debug, info};
use std::sync::Arc;
use rand::{thread_rng, Rng};
use rustls::ServerConfig;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Ja3Error {
    #[error("Configuration error: {0}")]
    ConfigError(String),
}

/// JA3 fingerprint evasion settings
pub struct Ja3Evasion {
    /// Use randomized cipher suite order
    pub randomize_ciphers: bool,
    
    /// Use randomized extension order
    pub randomize_extensions: bool,
    
    /// Emulate a specific browser's JA3 fingerprint
    pub emulate_browser: Option<BrowserType>,
}

/// Browser types for JA3 emulation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserType {
    Chrome,
    Firefox,
    Safari,
    Edge,
}

impl BrowserType {
    /// Get cipher suites for the specified browser
    pub fn get_cipher_suites(&self) -> Vec<rustls::SupportedCipherSuite> {
        match self {
            // Simplified cipher suites for each browser
            // In a real implementation, these would match the actual browser fingerprints
            BrowserType::Chrome => vec![
                // Chrome preferred cipher suites (example)
                rustls::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ],
            BrowserType::Firefox => vec![
                // Firefox preferred cipher suites (example)
                rustls::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ],
            BrowserType::Safari => vec![
                // Safari preferred cipher suites (example)
                rustls::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ],
            BrowserType::Edge => vec![
                // Edge preferred cipher suites (example)
                rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                rustls::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ],
        }
    }
}

impl Default for Ja3Evasion {
    fn default() -> Self {
        Self {
            randomize_ciphers: true,
            randomize_extensions: true,
            emulate_browser: None,
        }
    }
}

impl Ja3Evasion {
    /// Create a new JA3 evasion configuration
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Set browser emulation
    pub fn with_browser_emulation(mut self, browser: BrowserType) -> Self {
        self.emulate_browser = Some(browser);
        self
    }
    
    /// Set whether to randomize ciphers
    pub fn with_randomized_ciphers(mut self, randomize: bool) -> Self {
        self.randomize_ciphers = randomize;
        self
    }
    
    /// Set whether to randomize extensions
    pub fn with_randomized_extensions(mut self, randomize: bool) -> Self {
        self.randomize_extensions = randomize;
        self
    }
    
    /// Apply JA3 evasion settings to a rustls ServerConfig
    pub fn apply_to_config(&self, mut config: ServerConfig) -> Result<ServerConfig, Ja3Error> {
        // Use specific browser cipher suites if emulating
        if let Some(browser) = self.emulate_browser {
            info!("Applying JA3 fingerprint for {:?}", browser);
            let cipher_suites = browser.get_cipher_suites();
            
            let config_builder = ServerConfig::builder()
                .with_cipher_suites(&cipher_suites)
                .with_safe_default_kx_groups()
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| Ja3Error::ConfigError(e.to_string()))?;
                
            // Need to rebuild config with the new parameters
            // In a real implementation, you'd need to copy over certificates and other settings
            return Err(Ja3Error::ConfigError("Not fully implemented yet".to_string()));
        }
        
        // Randomize cipher suite order if enabled
        if self.randomize_ciphers {
            debug!("Randomizing cipher suite order");
            
            // This is a placeholder - in a real implementation,
            // you'd need to reorder the cipher suites in the config
            // Currently rustls doesn't provide a direct way to do this
        }
        
        Ok(config)
    }
    
    /// Generate a random TLS fingerprint
    pub fn generate_random_fingerprint(&self) -> String {
        // In a real implementation, this would generate a valid JA3 fingerprint
        // JA3 format: SSLVersion,Cipher,SSLExtension,EllipticCurve,EllipticCurvePointFormat
        
        let mut rng = thread_rng();
        
        // Example JA3 string (simplified)
        let version = "771"; // TLS 1.2
        
        // Random selection of common cipher suites
        let cipher_count = rng.gen_range(5..15);
        let mut ciphers = Vec::with_capacity(cipher_count);
        for _ in 0..cipher_count {
            ciphers.push(format!("{}", rng.gen_range(1..100)));
        }
        
        // Random selection of extensions
        let ext_count = rng.gen_range(5..10);
        let mut extensions = Vec::with_capacity(ext_count);
        for _ in 0..ext_count {
            extensions.push(format!("{}", rng.gen_range(1..30)));
        }
        
        // Random elliptic curves
        let curves = ["23", "24", "25", "29", "30"];
        let curve_count = rng.gen_range(1..curves.len());
        let selected_curves: Vec<&str> = curves
            .iter()
            .take(curve_count)
            .copied()
            .collect();
        
        // Elliptic curve formats
        let formats = ["0", "1"];
        let format_count = rng.gen_range(1..formats.len());
        let selected_formats: Vec<&str> = formats
            .iter()
            .take(format_count)
            .copied()
            .collect();
        
        format!(
            "{},{}|{}|{}|{}",
            version,
            ciphers.join("-"),
            extensions.join("-"),
            selected_curves.join("-"),
            selected_formats.join("-")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_ja3_evasion_fingerprints() {
        let evasion = Ja3Evasion::default();
        
        // Test that fingerprints are consistently formatted but different
        let fp1 = evasion.generate_random_fingerprint();
        let fp2 = evasion.generate_random_fingerprint();
        
        // Should be different every time
        assert_ne!(fp1, fp2);
        
        // Both should have 5 parts separated by |
        assert_eq!(fp1.matches('|').count(), 3);
        assert_eq!(fp2.matches('|').count(), 3);
    }
}

// JA3 fingerprint components
const DEFAULT_TLS_VERSION: ProtocolVersion = ProtocolVersion::TLSv1_2;

/// Main cipher suites used by popular browsers for better camouflage
const CHROME_CIPHER_SUITES: &[rustls::CipherSuite] = &[
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

const FIREFOX_CIPHER_SUITES: &[rustls::CipherSuite] = &[
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// Browser profiles for JA3 fingerprint emulation
#[derive(Debug, Clone, Copy)]
pub enum BrowserProfile {
    Chrome,
    Firefox,
    Safari,
    Edge,
    Custom,
}

/// Configuration for JA3 fingerprint evasion
pub struct Ja3EvasionConfig {
    browser_profile: BrowserProfile,
    tls_version: ProtocolVersion,
    cipher_suites: Vec<rustls::CipherSuite>,
    extensions: Vec<u16>, // TLS extensions
    ec_point_formats: Vec<u8>,
    elliptic_curves: Vec<u16>, // Named groups in TLS 1.3
}

impl Default for Ja3EvasionConfig {
    fn default() -> Self {
        Self {
            browser_profile: BrowserProfile::Chrome,
            tls_version: DEFAULT_TLS_VERSION,
            cipher_suites: CHROME_CIPHER_SUITES.to_vec(),
            extensions: vec![0, 5, 10, 11, 13, 16, 18, 23, 65281], // Common Chrome extensions
            ec_point_formats: vec![0], // uncompressed
            elliptic_curves: vec![23, 24, 25, 29, 30], // x25519, p256, p384, p521, bp256
        }
    }
}

impl Ja3EvasionConfig {
    /// Create a new configuration based on a browser profile
    pub fn new(profile: BrowserProfile) -> Self {
        let mut config = Self::default();
        config.browser_profile = profile;
        
        match profile {
            BrowserProfile::Chrome => {
                config.cipher_suites = CHROME_CIPHER_SUITES.to_vec();
                config.extensions = vec![0, 5, 10, 11, 13, 16, 18, 23, 65281];
                config.elliptic_curves = vec![23, 24, 25, 29, 30];
            },
            BrowserProfile::Firefox => {
                config.cipher_suites = FIREFOX_CIPHER_SUITES.to_vec();
                config.extensions = vec![0, 5, 10, 13, 16, 22, 23, 49, 65281];
                config.elliptic_curves = vec![29, 23, 24, 25, 256, 257];
            },
            BrowserProfile::Safari => {
                config.cipher_suites = CHROME_CIPHER_SUITES.to_vec(); // Similar to Chrome
                config.extensions = vec![0, 5, 10, 11, 13, 16, 17, 65281];
                config.elliptic_curves = vec![29, 23, 24, 30];
            },
            BrowserProfile::Edge => {
                config.cipher_suites = CHROME_CIPHER_SUITES.to_vec(); // Similar to Chrome (Chromium-based)
                config.extensions = vec![0, 5, 10, 11, 13, 16, 18, 23, 65281];
                config.elliptic_curves = vec![23, 24, 25, 29, 30];
            },
            BrowserProfile::Custom => {
                // Default values applied
            },
        }
        
        config
    }
    
    /// Calculate the JA3 fingerprint string for current configuration
    pub fn calculate_ja3_fingerprint(&self) -> String {
        // Format: TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
        
        // TLS Version (as decimal)
        let tls_version = match self.tls_version {
            ProtocolVersion::TLSv1_0 => 769,
            ProtocolVersion::TLSv1_1 => 770,
            ProtocolVersion::TLSv1_2 => 771,
            ProtocolVersion::TLSv1_3 => 772,
            _ => 771, // Default to TLS 1.2
        };
        
        // Ciphers - convert cipher suites to their two-byte identifiers
        let ciphers = self.cipher_suites.iter()
            .map(|cs| cs.get_u16())
            .collect::<Vec<_>>()
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join("-");
        
        // Extensions - already stored as u16 values
        let extensions = self.extensions.iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("-");
        
        // Elliptic Curves (Named Groups)
        let elliptic_curves = self.elliptic_curves.iter()
            .map(|ec| ec.to_string())
            .collect::<Vec<_>>()
            .join("-");
        
        // EC Point Formats
        let ec_point_formats = self.ec_point_formats.iter()
            .map(|pf| pf.to_string())
            .collect::<Vec<_>>()
            .join("-");
        
        format!("{},{},{},{},{}", 
            tls_version, 
            ciphers, 
            extensions, 
            elliptic_curves, 
            ec_point_formats
        )
    }
    
    /// Apply this JA3 configuration to a rustls client config builder
    pub fn apply_to_client_config(&self, client_config: &mut rustls::ClientConfig) {
        // Set cipher suites
        client_config.ciphersuites = self.cipher_suites.clone();
        
        // Set TLS versions
        client_config.versions = vec![self.tls_version];
        
        debug!("Applied JA3 evasion profile: {:?}", self.browser_profile);
        info!("JA3 fingerprint: {}", self.calculate_ja3_fingerprint());
    }
    
    /// Create a rustls client config with this JA3 configuration
    pub fn build_client_config(&self) -> Arc<rustls::ClientConfig> {
        // Create a default config
        let mut client_config = rustls::ClientConfig::new();
        
        // Apply JA3 evasion settings
        self.apply_to_client_config(&mut client_config);
        
        Arc::new(client_config)
    }
}

/// Create a JA3 evasion config that resembles a particular browser
pub fn create_browser_profile(browser: BrowserProfile) -> Ja3EvasionConfig {
    Ja3EvasionConfig::new(browser)
}

/// Generate a random client_hello that mimics a popular browser
pub fn generate_random_browser_profile() -> Ja3EvasionConfig {
    let profiles = [
        BrowserProfile::Chrome,
        BrowserProfile::Firefox,
        BrowserProfile::Safari,
        BrowserProfile::Edge,
    ];
    
    let profile = profiles[rand::random::<usize>() % profiles.len()];
    Ja3EvasionConfig::new(profile)
}