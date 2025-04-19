use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use log::{error, info, warn};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
// Import NoiseError explicitly
use snow::{params, Builder, Error as NoiseError, TransportState};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
// Use tokio::io::split and specific read/write halves
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::time::{interval, sleep, Duration};
// Use specific types from tokio_rustls and rustls
use config::ServerConfigTune;
use base64::{engine::general_purpose, Engine as _};
use dotenvy::dotenv;
use std::io::Seek;
use tokio_rustls::rustls::{Certificate, PrivateKey, ServerConfig as RustlsServerConfig};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

// --- Enums and Structs (Unchanged unless necessary) ---

#[derive(Serialize, Deserialize, Debug, Clone)] // Added Debug and Clone
enum ServerCommand {
    FetchUrl {
        url: String,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
    // Added a command to signal shutdown to the writer task
    Shutdown,
}

#[derive(Serialize, Deserialize, Debug)] // Added Debug
enum ClientResponse {
    FetchResult {
        url: String,
        status: u16,
        body: Vec<u8>,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
}

#[derive(Clone)]
struct NlxssServerConfig {
    max_connections: usize,
    noise_interval_min_secs: f32,
    noise_interval_max_secs: f32,
    hmac_secret: Vec<u8>,
    connection_rate_limit: usize,
    key_rotation_interval: Duration,
    command_rate_limit_secs: u64,
}

impl NlxssServerConfig {
    fn from_env() -> Self {
        dotenv().ok();
        let max_connections = env::var("NLXSS_MAX_CONNECTIONS")
            .unwrap_or_else(|_| "10000".to_string())
            .parse()
            .expect("NLXSS_MAX_CONNECTIONS must be usize");
        let noise_interval_min_secs = env::var("NLXSS_NOISE_INTERVAL_MIN_SECS")
            .unwrap_or_else(|_| "5.0".to_string())
            .parse()
            .expect("NLXSS_NOISE_INTERVAL_MIN_SECS must be f32");
        let noise_interval_max_secs = env::var("NLXSS_NOISE_INTERVAL_MAX_SECS")
            .unwrap_or_else(|_| "15.0".to_string())
            .parse()
            .expect("NLXSS_NOISE_INTERVAL_MAX_SECS must be f32");
        let connection_rate_limit = env::var("NLXSS_CONNECTION_RATE_LIMIT")
            .unwrap_or_else(|_| "10".to_string())
            .parse()
            .expect("NLXSS_CONNECTION_RATE_LIMIT must be usize");
        let key_rotation_interval = Duration::from_secs(
            env::var("NLXSS_KEY_ROTATION_INTERVAL_SECS")
                .unwrap_or_else(|_| "86400".to_string()) // 24 hours
                .parse()
                .expect("NLXSS_KEY_ROTATION_INTERVAL_SECS must be u64"),
        );
        let command_rate_limit_secs = env::var("NLXSS_COMMAND_RATE_LIMIT_SECS")
            .unwrap_or_else(|_| "60".to_string())
            .parse()
            .expect("NLXSS_COMMAND_RATE_LIMIT_SECS must be u64");
        let hmac_secret = env::var("NLXSS_HMAC_SECRET").expect("NLXSS_HMAC_SECRET missing in .env");
        let hmac_secret = general_purpose::STANDARD
            .decode(hmac_secret)
            .expect("NLXSS_HMAC_SECRET must be base64");

        // Validate intervals
        if noise_interval_min_secs >= noise_interval_max_secs || noise_interval_min_secs < 0.1 {
            panic!("Invalid noise interval settings");
        }

        NlxssServerConfig {
            max_connections,
            noise_interval_min_secs,
            noise_interval_max_secs,
            hmac_secret,
            connection_rate_limit,
            key_rotation_interval,
            command_rate_limit_secs,
        }
    }
}

#[derive(Serialize, Deserialize, Debug)] // Added Debug
struct AuthToken {
    user_id: String,
    timestamp: u64,
    nonce: [u8; 32],
    hmac: [u8; 32],
}

#[derive(Clone)] // Added Clone
struct ClientInfo {
    user_id: String,
    command_tx: mpsc::Sender<ServerCommand>,
}

// --- Verification Functions (Unchanged) ---

fn verify_token(token: &AuthToken, secret: &[u8]) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(token.user_id.as_bytes());
    mac.update(&token.timestamp.to_be_bytes());
    mac.update(&token.nonce);
    mac.verify_slice(&token.hmac).is_ok()
}

// Removed unused verify_command_hmac

fn verify_response_hmac(response: &ClientResponse, secret: &[u8]) -> bool {
    match response {
        ClientResponse::FetchResult {
            url,
            status,
            body,
            nonce,
            hmac,
        } => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
            mac.update(url.as_bytes());
            mac.update(&status.to_be_bytes());
            mac.update(body);
            mac.update(nonce);
            mac.verify_slice(hmac).is_ok()
        }
    }
}

// --- Command Generation (Unchanged) ---

fn generate_fetch_url_command(url: &str, secret: &[u8]) -> ServerCommand {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(url.as_bytes());
    mac.update(&nonce);
    let hmac_result = mac.finalize().into_bytes();
    let mut hmac = [0u8; 32];
    hmac.copy_from_slice(&hmac_result[..32]); // Ensure it's exactly 32 bytes
    ServerCommand::FetchUrl {
        url: url.to_string(),
        nonce,
        hmac,
    }
}

// --- Initialization Functions ---

// Store the static key and pattern globally for reuse
struct NoiseConfig {
    key: Arc<Vec<u8>>,
    pattern: &'static str,
}

impl NoiseConfig {
    fn new() -> Self {
        let mut key = vec![0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self {
            key: Arc::new(key),
            pattern: "Noise_XX_25519_AESGCM_SHA256",
        }
    }
    fn builder(&self) -> Builder<'static> {
        // Manually construct NoiseParams for "Noise_XX_25519_ChaChaPoly_BLAKE2s"
        let params = snow::params::NoiseParams::new(
            "Noise_XX_25519_ChaChaPoly_BLAKE2s".to_string(),
            snow::params::BaseChoice::Noise,
            {
            params::patterns::HandshakePattern::XX,
            params::patterns::HandshakeModifierList::new(
                vec![
                    params::patterns::HandshakeModifier::Noise,
                    params::patterns::HandshakeModifier::PSK,
                ],
            )
            },
            params::DHChoice::Curve25519,
            params::CipherChoice::ChaChaPoly,
            params::HashChoice::Blake2s,
        );
        Builder::new(params)
            .local_private_key(&self.key)
            .psk(0, &self.key)
    }
}

async fn init_tls_config_env(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<RustlsServerConfig>, Box<dyn std::error::Error>> {
    // Read certificates
    let certs = {
        let cert_file = fs::File::open(cert_path)
            .map_err(|e| format!("Failed to open cert file '{}': {}", cert_path, e))?;
        let mut reader = std::io::BufReader::new(cert_file);
        let mut certs = Vec::new();
        for cert in rustls_pemfile::certs(&mut reader) {
            match cert {
                Ok(cert_der) => certs.push(Certificate(cert_der.to_vec())),
                Err(e) => return Err(format!("Failed to parse certificate: {}", e).into()),
            }
        }
        certs
    };

    // Read private key
    let key = {
        let key_file = fs::File::open(key_path)
            .map_err(|e| format!("Failed to open key file '{}': {}", key_path, e))?;
        let mut reader = std::io::BufReader::new(key_file);
        // Try reading pkcs8 first, then rsa
        let mut key_opt = None;
        for key in rustls_pemfile::pkcs8_private_keys(&mut reader) {
            match key {
                Ok(key_der) => {
                    key_opt = Some(PrivateKey(key_der.secret_pkcs8_der().to_vec()));
                    break;
                }
                Err(e) => return Err(format!("Failed to parse pkcs8 private key: {}", e).into()),
            }
        }
        if key_opt.is_none() {
            reader.seek(std::io::SeekFrom::Start(0))?;
            for key in rustls_pemfile::rsa_private_keys(&mut reader) {
                match key {
                    Ok(key_der) => {
                        key_opt = Some(PrivateKey(key_der.secret_pkcs1_der().to_vec()));
                        break;
                    }
                    Err(e) => return Err(format!("Failed to parse rsa private key: {}", e).into()),
                }
            }
        }
        match key_opt {
            Some(key) => key,
            None => return Err(format!("No valid private key found in '{}'", key_path).into()),
        }
    };

    if certs.is_empty() {
        return Err(format!("No valid certificates found in '{}'", cert_path).into());
    }

    let tls_config = RustlsServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, key)?; // Use the loaded certs and key
    Ok(Arc::new(tls_config))
}

// --- Encryption/Decryption ---

// Encrypts data using the Noise transport state. Adds random padding.
// Prepends a fake HTTP header for obfuscation.
fn encrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<BytesMut, Box<dyn std::error::Error>> {
    // Add random padding (0-99 bytes)
    let padding_len = OsRng.gen_range(0..100);
    let padded_data_len = data.len() + padding_len;
    let mut padded_data = BytesMut::with_capacity(padded_data_len);
    padded_data.put_slice(data);
    padded_data.put_bytes(0, padding_len); // Append padding bytes

    // Encrypt the padded data
    // Noise requires buffer capacity: payload len + 16 bytes for the tag
    let mut ciphertext_buf = BytesMut::with_capacity(padded_data_len + 16);
    // Resize before writing, noise.write doesn't resize automatically
    ciphertext_buf.resize(padded_data_len + 16, 0);
    let ciphertext_len = noise.write_message(&padded_data, &mut ciphertext_buf)?;
    ciphertext_buf.truncate(ciphertext_len); // Truncate to actual ciphertext length

    // Prepend fake HTTP header
    // Using BytesMut for efficient prepending might be slightly complex here.
    // Creating a new BytesMut is simpler.
    let mut packet = BytesMut::new();
    // Simplified header
    packet.put_slice(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n");
    packet.extend_from_slice(&ciphertext_buf); // Append ciphertext

    Ok(packet)
}

// Decrypts data using the Noise transport state. Handles fake HTTP header and padding.
fn decrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<Option<BytesMut>, Box<dyn std::error::Error>> {
    // Attempt to find the end of the fake HTTP header
    let payload =
        if let Some(header_end_pos) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            // Payload starts after the "\r\n\r\n"
            &data[header_end_pos + 4..]
        } else {
            // Assume no header if delimiter not found (might be fragmented)
            // This could be an error case depending on protocol strictness
            warn!("Received data chunk without expected delimiter, attempting decryption anyway.");
            data
        };

    // Decrypt the payload
    // Noise requires buffer capacity >= ciphertext len
    let mut plaintext_buf = BytesMut::with_capacity(payload.len());
    // Resize before reading, noise.read doesn't resize
    plaintext_buf.resize(payload.len(), 0);
    let plaintext_len = noise.read_message(payload, &mut plaintext_buf)?;
    plaintext_buf.truncate(plaintext_len); // Truncate to actual plaintext length

    // Check for special internal packets (NOISE, EMPTY)
    if plaintext_buf.starts_with(b"NOISE") || plaintext_buf.starts_with(b"EMPTY") {
        Ok(None) // These are internal noise/keepalive, not user data
    } else {
        // Remove padding: Find the last non-zero byte
        let data_end = plaintext_buf.iter().rposition(|&b| b != 0);
        if let Some(end_index) = data_end {
            plaintext_buf.truncate(end_index + 1);
        } else {
            // If all bytes were zero (or buffer was empty), it's empty after padding removal
            plaintext_buf.clear();
        }
        Ok(Some(plaintext_buf))
    }
}

// --- Sending Helper Functions ---
// These now take Arc<Mutex<WriteHalf>> and Arc<Mutex<TransportState>>

type SharedWriter = Arc<Mutex<WriteHalf<TlsStream<TcpStream>>>>;
type SharedNoise = Arc<Mutex<TransportState>>;

// Sends random noise data encrypted over the stream
async fn send_noise(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut noise_data = vec![0u8; OsRng.gen_range(100..1000)];
    OsRng.fill_bytes(&mut noise_data);
    let mut noise_packet = b"NOISE".to_vec(); // Internal marker
    noise_packet.extend_from_slice(&noise_data);

    let encrypted_noise = {
        let mut noise = noise_state.lock().await;
        encrypt_data(&mut noise, &noise_packet)?
    }; // Lock released here

    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_noise).await?;
        stream_writer.flush().await?; // Ensure data is sent
    } // Lock released here

    // Random small delay after sending noise
    sleep(Duration::from_millis(OsRng.gen_range(10..100))).await;
    Ok(())
}

// Sends an encrypted empty packet (keepalive / traffic shaping)
async fn send_empty_packet(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
) -> Result<(), Box<dyn std::error::Error>> {
    let empty_packet = b"EMPTY".to_vec(); // Internal marker

    let encrypted_empty = {
        let mut noise = noise_state.lock().await;
        encrypt_data(&mut noise, &empty_packet)?
    }; // Lock released here

    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_empty).await?;
        stream_writer.flush().await?; // Ensure data is sent
    } // Lock released here

    // Random small delay after sending empty packet
    sleep(Duration::from_millis(OsRng.gen_range(50..200))).await;
    Ok(())
}

// Sends a server command encrypted over the stream
async fn send_command(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
    command: &ServerCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let command_bytes = bincode::serialize(command)?;
    let mut command_packet = b"COMMAND".to_vec(); // Internal marker
    command_packet.extend_from_slice(&command_bytes);

    let encrypted_command = {
        let mut noise = noise_state.lock().await;
        encrypt_data(&mut noise, &command_packet)?
    }; // Lock released here

    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_command).await?;
        stream_writer.flush().await?; // Ensure data is sent
    } // Lock released here
    Ok(())
}

// Sends a response (forwarded packet data) encrypted over the stream
async fn send_response(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
    response_data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    // No special prefix needed for forwarded data, encryption handles it
    let encrypted_response = {
        let mut noise = noise_state.lock().await;
        encrypt_data(&mut noise, response_data)?
    }; // Lock released here

    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_response).await?;
        stream_writer.flush().await?; // Ensure data is sent
    } // Lock released here

    // Small random delay after sending response data
    sleep(Duration::from_millis(OsRng.gen_range(10..50))).await;
    Ok(())
}

// --- Main Server Logic ---

pub async fn start_nlxss_server() -> Result<(), Box<dyn std::error::Error>> {
    dotenv().ok();
    env_logger::init(); // Initialize logger

    let config = ServerConfigTune::from_env();
    let listen_ip = config.listen_ip;
    let listen_port = config.listen_port;
    let cert_path = config.cert_path.clone();
    let key_path = config.key_path.clone();
    let addr = format!("{}:{}", listen_ip, listen_port);
    let listener = TcpListener::bind(addr.parse::<std::net::SocketAddr>()?).await?; // Bind TCP listener
    info!("NLXSS Server listening on {}...", addr);

    // Shared state across connections
    let connections: Arc<Mutex<HashMap<String, ClientInfo>>> = Arc::new(Mutex::new(HashMap::new()));
    let ip_connections: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let last_command_times: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let semaphore = Arc::new(Semaphore::new(config.max_connections));

    // Initialize TLS
    let tls_config = init_tls_config_env(&cert_path, &key_path).await?;
    let tls_acceptor = TlsAcceptor::from(tls_config);
    info!("TLS configuration loaded successfully.");

    // Initialize Noise Config (once)
    let noise_config = Arc::new(NoiseConfig::new());
    info!("Noise protocol config initialized.");

    // --- Background Tasks ---

    // Key Rotation Task (Demo)
    let config_clone_key = config.clone();
    tokio::spawn(async move {
        let mut interval = interval(config_clone_key.key_rotation_interval);
        loop {
            interval.tick().await;
            // In a real scenario, you'd generate a new secret, update config.hmac_secret (needs Mutex),
            // and potentially notify clients or require reconnection.
            info!("(DEMO) Triggering HMAC secret rotation (current implementation doesn't change the running secret)");
        }
    });

    // Periodic Command Task
    let connections_clone_cmd = Arc::clone(&connections);
    let last_command_times_clone_cmd = Arc::clone(&last_command_times);
    let config_clone_cmd = config.clone();
    tokio::spawn(async move {
        // Use a slightly randomized interval to avoid thundering herd
        let base_interval = Duration::from_secs(300);
        loop {
            let jitter = Duration::from_millis(OsRng.gen_range(0..10000)); // +/- 5 seconds
            sleep(base_interval + jitter).await;

            let connections_map = connections_clone_cmd.lock().await;
            let mut last_times_map = last_command_times_clone_cmd.lock().await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            info!(
                "Periodic command check: {} active connections",
                connections_map.len()
            );

            for (addr_str, client_info) in connections_map.iter() {
                let last_time = *last_times_map.entry(addr_str.clone()).or_insert(0);

                // Check rate limit
                if now.saturating_sub(last_time) < config_clone_cmd.command_rate_limit_secs {
                    // info!("Rate limit check skipped for {}: last command {}s ago", addr_str, now - last_time);
                    continue;
                }

                // Generate and send command
                let command = generate_fetch_url_command(
                    "https://example.com/status", // Example URL
                    &config_clone_cmd.hmac_secret,
                );

                match client_info.command_tx.try_send(command) {
                    // Use try_send to avoid blocking task
                    Ok(_) => {
                        last_times_map.insert(addr_str.clone(), now); // Update last command time on success
                        info!(
                            "Command FetchUrl sent to client {} (user_id: {})",
                            addr_str, client_info.user_id
                        );
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        warn!(
                            "Command channel full for client {}, skipping command.",
                            addr_str
                        );
                        // Optionally: Disconnect client if channel is persistently full?
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        warn!(
                            "Command channel closed for client {}, likely disconnected.",
                            addr_str
                        );
                        // The main connection handler should clean up the maps eventually.
                    }
                }
            }
        }
    });

    // --- Accept Loop ---
    loop {
        // Wait for a permit from the semaphore
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                error!("Semaphore closed unexpectedly. Shutting down.");
                break;
            }
        };

        // Accept raw TCP connection
        let (stream, addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("Failed to accept connection: {}", e);
                drop(permit); // Release permit if accept fails
                continue;
            }
        };
        let ip = addr.ip().to_string();
        let config_conn = config.clone();
        let tls_acceptor_conn = tls_acceptor.clone();
        let noise_config_conn = Arc::clone(&noise_config);
        let connections_conn = Arc::clone(&connections);
        let ip_connections_conn = Arc::clone(&ip_connections);
        let last_command_times_conn = Arc::clone(&last_command_times);
        {
            // Scope for ip_conns lock
            let mut ip_conns = ip_connections_conn.lock().await;
            let count = ip_conns.entry(ip.clone()).or_insert(0);
            *count += 1;
            if *count > config_conn.connection_rate_limit {
                warn!(
                    "Connection rate limit exceeded for IP {}: count = {}. Dropping connection.",
                    ip, *count
                );
                *count -= 1; // Decrement count as we're dropping
                if *count == 0 {
                    ip_conns.remove(&ip); // Clean up entry if count drops to 0
                }
                drop(permit); // Release permit
                continue; // Skip spawning the handler task
            }
            info!("Connection count for IP {}: {}", ip, *count);
        } // ip_conns lock released
        tokio::spawn(async move {
            let _permit = permit;
            let handler_result = handle_connection(
                stream,
                addr,
                tls_acceptor_conn,
                noise_config_conn,
                config_conn,
                connections_conn.clone(),
                last_command_times_conn.clone(),
            )
            .await;
            if let Err(e) = handler_result {
                error!("Handler error for {}: {}", addr, e);

                let mut ip_conns = ip_connections_conn.lock().await;
                if let Some(count) = ip_conns.get_mut(&ip) {
                    *count -= 1;
                    info!("Connection closed for {}, IP count now {}", addr, *count);
                    if *count == 0 {
                        ip_conns.remove(&ip);
                        info!("Removed IP {} from rate limit tracking.", ip);
                    }
                } else {
                    warn!("IP count tracking inconsistency for {}", ip);
                }
                let addr_str = addr.to_string();
                connections_conn.lock().await.remove(&addr_str);
                last_command_times_conn.lock().await.remove(&addr_str);
                info!("Cleaned up resources for {}", addr);
            } // Added missing closing brace for if-let block
        });
    }
    Ok(())
}
async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    noise_config: Arc<NoiseConfig>,
    config: NlxssServerConfig,
    connections: Arc<Mutex<HashMap<String, ClientInfo>>>,
    last_command_times: Arc<Mutex<HashMap<String, u64>>>,
) -> Result<(), Box<dyn std::error::Error>> {
    // --- 1. TLS Handshake ---
    let tls_stream = match tls_acceptor.accept(stream).await {
        Ok(s) => s,
        Err(e) => {
            // Don't log as error, could be port scanners
            warn!("TLS handshake failed for {}: {}", addr, e);
            // No need to decrement IP count here, cleanup happens outside this function
            return Err(format!("TLS handshake error: {}", e).into());
        }
    };
    info!("TLS handshake successful for {}", addr);

    // Split TLS stream for concurrent read/write BEFORE Noise handshake if needed
    // For Noise XX, Responder reads first, then writes. Sequential is fine for handshake.
    let (mut tls_reader, mut tls_writer) = tokio::io::split(tls_stream);

    // --- 2. Noise Handshake (XX Pattern - Responder Role) ---
    // Build a responder state for this specific connection
    let mut noise_handshake = noise_config.builder().build_responder()?;

    // Buffer for handshake messages
    let mut handshake_buf = vec![0u8; 2048]; // Max Noise message size is 65535, but handshake is smaller

    // -> e (Read initiator's first message)
    let n = match tls_reader.read(&mut handshake_buf).await {
        Ok(0) => return Err("Connection closed during Noise handshake read".into()),
        Ok(n) => n,
        Err(e) => return Err(format!("Noise handshake read error: {}", e).into()),
    };
    if let Err(e) = noise_handshake.read_message(&handshake_buf[..n], &mut []) {
        // No payload expected yet
        return Err(format!("Noise handshake read_message failed: {}", e).into());
    }

    // <- e, ee, s, es (Write responder's message)
    let len = noise_handshake.write_message(&[], &mut handshake_buf)?; // No payload to send yet
    if let Err(e) = tls_writer.write_all(&handshake_buf[..len]).await {
        return Err(format!("Noise handshake write error: {}", e).into());
    }
    if let Err(e) = tls_writer.flush().await {
        return Err(format!("Noise handshake flush error: {}", e).into());
    }
    info!("Noise handshake part 1/2 completed for {}", addr);

    // --- 3. Authentication Token Exchange ---
    // Client should send AuthToken immediately after handshake message
    let mut token_buf = vec![0u8; 512]; // Reasonably sized buffer for the token
    let n = match tls_reader.read(&mut token_buf).await {
        Ok(0) => return Err("Connection closed before sending auth token".into()),
        Ok(n) => n,
        Err(e) => return Err(format!("Auth token read error: {}", e).into()),
    };

    // Decrypt the token (it's sent within the Noise session after initial handshake message)
    // We need to transition to transport mode *temporarily*? No, XX requires one more read/write.
    // Let's assume the token is sent *after* the handshake completes.
    // Re-read the Noise spec for XX... Responder reads, writes, then transitions.
    // So the token must be sent *after* the handshake completes below.

    // Transition to transport mode *after* the handshake read/write cycle
    let mut noise_transport = match noise_handshake.into_transport_mode() {
        Ok(t) => t,
        Err(e) => return Err(format!("Noise transition to transport mode failed: {}", e).into()),
    };
    info!(
        "Noise handshake completed, transitioned to transport mode for {}",
        addr
    );

    // Decrypt the received token data using the transport state
    let mut decrypted_token_buf = vec![0u8; n]; // Buffer for plaintext
    let decrypted_len =
        match noise_transport.read_message(&token_buf[..n], &mut decrypted_token_buf) {
            Ok(len) => len,
            Err(e) => return Err(format!("Auth token decryption failed: {}", e).into()),
        };
    decrypted_token_buf.truncate(decrypted_len);

    let token: AuthToken = match bincode::deserialize(&decrypted_token_buf) {
        Ok(t) => t,
        Err(e) => return Err(format!("Auth token deserialization error: {}", e).into()),
    };

    // Verify token (HMAC and timestamp)
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // Allow some clock skew (e.g., 5 minutes)
    if now.saturating_sub(token.timestamp) > 300 || token.timestamp > now + 300 {
        warn!(
            "Auth token timestamp invalid for {}: server_now={}, token_ts={}",
            addr, now, token.timestamp
        );
        return Err("Auth token timestamp invalid".into());
    }
    if !verify_token(&token, &config.hmac_secret) {
        warn!("Auth token HMAC verification failed for {}", addr);
        return Err("Auth token invalid".into());
    }
    info!(
        "Authentication successful for user '{}' from {}",
        token.user_id, addr
    );

    // --- 4. Setup for Data Phase ---

    // Wrap Noise transport state and writer in Arc<Mutex> for sharing
    let shared_noise = Arc::new(Mutex::new(noise_transport));
    let shared_writer = Arc::new(Mutex::new(tls_writer)); // Wrap the WriteHalf

    // Channel for server commands specific to this client
    let (command_tx, mut command_rx) = mpsc::channel::<ServerCommand>(100); // Buffer size 100

    // Add client to the main connection map
    let client_info = ClientInfo {
        user_id: token.user_id.clone(),
        command_tx,
    };
    connections
        .lock()
        .await
        .insert(addr.to_string(), client_info);
    // Initialize last command time for this client
    last_command_times.lock().await.insert(addr.to_string(), 0);

    // --- 5. Spawn Writer Task ---
    // This task handles sending noise, empty packets, and server commands.
    let writer_task_noise = Arc::clone(&shared_noise);
    let writer_task_writer = Arc::clone(&shared_writer);
    let config_writer = config.clone(); // Clone config for writer task
    let addr_writer = addr; // Copy addr for logging
    let writer_handle = tokio::spawn(async move {
        let mut noise_interval = interval(Duration::from_secs_f32(OsRng.gen_range(
            config_writer.noise_interval_min_secs..config_writer.noise_interval_max_secs,
        )));
        let mut empty_interval = interval(Duration::from_secs_f32(OsRng.gen_range(20.0..60.0)));

        loop {
            tokio::select! {
                // Biased select ensures commands are prioritized if available
                biased;

                // Receive server commands to send
                Some(command) = command_rx.recv() => {
                    match command {
                        ServerCommand::Shutdown => {
                            info!("Writer task for {} received shutdown signal.", addr_writer);
                            break; // Exit the writer loop
                        }
                        cmd => {
                            if let Err(e) = send_command(&writer_task_writer, &writer_task_noise, &cmd).await {
                                warn!("Writer task failed to send command for {}: {}", addr_writer, e);
                                break; // Exit loop on write error
                            }
                             info!("Writer task sent command {:?} to {}", cmd, addr_writer);
                        }
                    }
                }

                // Send periodic noise
                _ = noise_interval.tick() => {
                    if let Err(e) = send_noise(&writer_task_writer, &writer_task_noise).await {
                        warn!("Writer task failed to send noise for {}: {}", addr_writer, e);
                        break; // Exit loop on write error
                    }
                    // info!("Writer task sent noise to {}", addr_writer); // Can be noisy
                }

                // Send periodic empty packets (keepalive)
                _ = empty_interval.tick() => {
                    if let Err(e) = send_empty_packet(&writer_task_writer, &writer_task_noise).await {
                        warn!("Writer task failed to send empty packet for {}: {}", addr_writer, e);
                        break; // Exit loop on write error
                    }
                     // info!("Writer task sent empty packet to {}", addr_writer); // Can be noisy
                }

                // else => {
                //     // This branch runs if all other branches are pending,
                //     // preventing tight loops if channels close unexpectedly.
                //     // However, with interval ticks, it might not be strictly necessary.
                //     // If command_rx closes, the loop will eventually break.
                //     tokio::task::yield_now().await;
                // }
            }
        }
        info!("Writer task for {} exiting.", addr_writer);
    });

    // --- 6. Main Read Loop (Handles incoming data from client) ---
    let mut read_buffer = BytesMut::with_capacity(65535 + 256); // Max UDP payload + overhead/padding
    let reader_noise = Arc::clone(&shared_noise);
    let reader_writer = Arc::clone(&shared_writer); // Needed for sending responses

    loop {
        match tls_reader.read_buf(&mut read_buffer).await {
            Ok(0) => {
                info!("Connection closed by client {}", addr);
                break; // Clean exit
            }
            Ok(n) => {
                // Process the received bytes
                let received_data = read_buffer.split_to(n); // Get the data read

                match decrypt_data(&mut *reader_noise.lock().await, &received_data) {
                    Ok(Some(decrypted_packet)) => {
                        // Check if it's a ClientResponse or VPN data
                        if decrypted_packet.starts_with(b"RESPONSE") {
                            // Assuming a prefix for client responses
                            match bincode::deserialize::<ClientResponse>(&decrypted_packet[8..]) {
                                // Skip "RESPONSE" prefix
                                Ok(response) => {
                                    if verify_response_hmac(&response, &config.hmac_secret) {
                                        info!(
                                            "Received valid ClientResponse from {}: {:?}",
                                            addr, response
                                        );
                                        // TODO: Process the response (e.g., log fetch result)
                                        match response {
                                            ClientResponse::FetchResult {
                                                url,
                                                status,
                                                body,
                                                ..
                                            } => {
                                                info!("-> Fetch Result for '{}': Status {}, Body {} bytes", url, status, body.len());
                                                // Potentially store or act on this result
                                            }
                                        }
                                    } else {
                                        warn!("Invalid HMAC on ClientResponse from {}", addr);
                                        // Optionally disconnect client for sending invalid HMACs
                                    }
                                }
                                Err(e) => {
                                    warn!(
                                        "Failed to deserialize ClientResponse from {}: {}",
                                        addr, e
                                    );
                                }
                            }
                        } else {
                            // Assume it's VPN data to be forwarded
                            // info!("Received VPN data packet from {} ({} bytes decrypted)", addr, decrypted_packet.len()); // Can be very noisy

                            // --- Forwarding Logic (Placeholder) ---
                            // In a real VPN, parse packet (IP/UDP/TCP), find destination,
                            // route through a TUN/TAP interface or raw socket.
                            // For now, we just echo it back (or simulate a response).
                            let response_data = forward_packet(&decrypted_packet).await?;
                            // info!("Forwarded packet, sending response ({} bytes encrypted)", response_data.len()); // Noisy

                            // Send the response back to the client
                            if let Err(e) =
                                send_response(&reader_writer, &reader_noise, &response_data).await
                            {
                                warn!("Read loop failed to send response for {}: {}", addr, e);
                                break; // Exit loop on write error
                            }
                        }
                    }
                    Ok(None) => {
                        // Decrypted packet was internal (NOISE/EMPTY), ignore.
                        // info!("Ignored internal packet from {}", addr);
                    }
                    Err(e) => {
                        warn!("Decryption failed for data from {}: {}", addr, e);
                        // Decide whether to disconnect on decryption errors
                        // break;
                    }
                }
            }
            Err(e) => {
                warn!("Read error for {}: {}", addr, e);
                break; // Exit loop on read error
            }
        }
        // Ensure buffer has capacity for next read
        if read_buffer.capacity() < 1024 {
            // Maintain some minimum capacity
            read_buffer.reserve(65535 + 256 - read_buffer.len());
        }
    }

    // --- 7. Cleanup for this connection ---
    info!("Read loop for {} finished.", addr);

    // Signal the writer task to shut down
    // Ignore error if channel is already closed (writer might have exited due to error)
    let _ = connections
        .lock()
        .await
        .get(&addr.to_string())
        .map(|ci| ci.command_tx.try_send(ServerCommand::Shutdown));

    // Wait for the writer task to finish (optional, but good practice)
    if let Err(e) = writer_handle.await {
        error!("Writer task for {} panicked or failed: {}", addr, e);
    } else {
        info!("Writer task for {} joined successfully.", addr);
    }

    // Resources associated with Arc<Mutex<...>> (noise, writer) will be dropped
    // when the last Arc reference goes out of scope here and in the writer task.
    // The main cleanup (maps, IP count) happens *after* handle_connection returns.

    Ok(()) // Indicate successful handling (even if client disconnected normally)
}

// Placeholder function for packet forwarding logic
async fn forward_packet(packet: &[u8]) -> Result<BytesMut, Box<dyn std::error::Error>> {
    // TODO: Implement actual VPN packet forwarding logic here.
    // This might involve:
    // 1. Parsing the packet (e.g., IP header) to find the destination.
    // 2. Sending the packet to the appropriate network interface (e.g., TUN/TAP device).
    // 3. Receiving the response from the network interface.
    // 4. Returning the response packet.

    // For now, just simulate receiving a response by returning the original packet.
    // In a real scenario, this would likely involve interaction with the OS network stack.
    // warn!("forward_packet is a placeholder, echoing packet back.");
    Ok(BytesMut::from(packet))
}
