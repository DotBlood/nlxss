use hmac::{Hmac, Mac};
use log::{error, info, warn};
use rand::Rng;
use rand::{rngs::OsRng, RngCore};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use snow::{Builder, TransportState};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{interval, sleep, Duration};
use tokio_rustls::rustls::{self, ClientConfig as RustlsClientConfig, OwnedTrustAnchor, ServerName};
use tokio_rustls::TlsConnector;
use dotenvy::dotenv;
use base64::{engine::general_purpose, Engine as _};

#[cfg(target_os = "linux")]
use tun_tap::{Iface, Mode};

#[cfg(target_os = "windows")]
use wintun::{Session, Wintun};

use crate::bincode::config::ClientConfig;

#[derive(Serialize, Deserialize)]
enum ServerCommand {
    FetchUrl {
        url: String,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
}

#[derive(Serialize, Deserialize)]
enum ClientResponse {
    FetchResult {
        url: String,
        status: u16,
        body: Vec<u8>,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
}

#[derive(Serialize, Deserialize)]
struct AuthToken {
    user_id: String,
    timestamp: u64,
    nonce: [u8; 32],
    hmac: [u8; 32],
}

fn get_env_config() -> (std::net::Ipv4Addr, u16, Vec<u8>, String) {
    let cfg = ClientConfig::from_ini();
    let hmac_secret = general_purpose::STANDARD
        .decode(&cfg.hmac_secret)
        .expect("hmac_secret must be base64");
    (cfg.server_ip, cfg.server_port, hmac_secret, cfg.user_id)
}

fn generate_token(user_id: &str, secret: &[u8]) -> AuthToken {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(user_id.as_bytes());
    mac.update(&timestamp.to_be_bytes());
    mac.update(&nonce);
    let hmac = mac.finalize().into_bytes().into();

    AuthToken {
        user_id: user_id.to_string(),
        timestamp,
        nonce,
        hmac,
    }
}

fn verify_command_hmac(command: &ServerCommand, secret: &[u8]) -> bool {
    match command {
        ServerCommand::FetchUrl { url, nonce, hmac } => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
            mac.update(url.as_bytes());
            mac.update(nonce);
            mac.verify_slice(hmac).is_ok()
        }
    }
}

fn generate_fetch_result(
    url: &str,
    status: u16,
    body: Vec<u8>,
    secret: &[u8],
    nonce: [u8; 32],
) -> ClientResponse {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(url.as_bytes());
    mac.update(&status.to_be_bytes());
    mac.update(&body);
    mac.update(&nonce);
    let hmac = mac.finalize().into_bytes().into();
    ClientResponse::FetchResult {
        url: url.to_string(),
        status,
        body,
        nonce,
        hmac,
    }
}

fn init_noise() -> Result<TransportState, snow::Error> {
    let mut key = vec![0u8; 32];
    OsRng.fill_bytes(&mut key);
    let builder = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse()?)
        .local_private_key(&key);
    let initiator = builder.build_initiator()?;
    initiator.into_transport_mode()
}

fn init_tls_config() -> Arc<RustlsClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
        OwnedTrustAnchor::from_subject_spki_name_constraints(
            ta.subject.to_vec(),
            ta.spki.to_vec(),
            ta.name_constraints.as_ref().map(|nc| nc.to_vec()),
        )
    }));
    let config = RustlsClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(config)
}

async fn encrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut padded_data = data.to_vec();
    let padding_len = OsRng.gen_range(0..100);
    padded_data.extend(vec![0u8; padding_len]);

    let mut ciphertext = vec![0u8; padded_data.len() + 16];
    noise.write_message(&padded_data, &mut ciphertext)?;

    let mut packet =
        b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

fn decrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let payload = if data.starts_with(b"HTTP/3.0") {
        &data[60..]
    } else {
        data
    };

    let mut plaintext = vec![0u8; payload.len()];
    let len = noise.read_message(payload, &mut plaintext)?;
    plaintext.truncate(len);

    if plaintext.starts_with(b"NOISE") || plaintext.starts_with(b"EMPTY") {
        Ok(None)
    } else {
        while plaintext.last() == Some(&0) {
            plaintext.pop();
        }
        Ok(Some(plaintext))
    }
}

async fn send_noise(
    stream: &mut (impl AsyncWriteExt + Unpin),
    noise: &mut TransportState,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut noise_data = vec![0u8; OsRng.gen_range(100..1000)];
    OsRng.fill_bytes(&mut noise_data);
    let mut noise_packet = b"NOISE".to_vec();
    noise_packet.extend_from_slice(&noise_data);
    let encrypted_noise = encrypt_data(noise, &noise_packet).await?;
    stream.write_all(&encrypted_noise).await?;
    sleep(Duration::from_millis(OsRng.gen_range(10..100))).await;
    Ok(())
}

trait TunInterface {
    fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize>;
    fn send(&self, buffer: &[u8]) -> std::io::Result<usize>;
}

#[cfg(target_os = "linux")]
impl TunInterface for Iface {
    fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        Iface::recv(self, buffer)
    }

    fn send(&self, buffer: &[u8]) -> std::io::Result<usize> {
        Iface::send(self, buffer)
    }
}

#[cfg(target_os = "windows")]
impl TunInterface for Session {
    fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.receive() {
            Ok(packet) => {
                let len = packet.len().min(buffer.len());
                buffer[..len].copy_from_slice(&packet[..len]);
                Ok(len)
            }
            Err(e) => Err(std::io::Error::new(std::io::ErrorKind::Other, e)),
        }
    }

    fn send(&self, buffer: &[u8]) -> std::io::Result<usize> {
        match self.send_packet(&self, &buffer) {
            Ok(_) => Ok(buffer.len()),
            Err(e) => Err(std::io::Error::new(std::io::ErrorKind::Other, e)),
        }
    }
}

pub async fn start_nlxss_client() -> Result<(), Box<dyn std::error::Error>> {
    dotenv().ok();
    env_logger::init();

    let (server_ip, server_port, hmac_secret, user_id) = get_env_config();
    let tls_config = init_tls_config();
    let connector = TlsConnector::from(tls_config);

    let addr = std::net::SocketAddr::new(server_ip.into(), server_port);
    let stream = TcpStream::connect(addr).await?;
    let server_name = ServerName::IpAddress(server_ip.into());
    let stream = connector.connect(server_name, stream).await?;

    let (mut reader, mut writer) = tokio::io::split(stream);

    info!("Подключено к NLXSS серверу!");

    let mut noise = init_noise()?;
    let mut buf = [0u8; 1024];
    let request_len = noise.write_message(&[], &mut buf)?;
    writer.write_all(&buf[..request_len]).await?;

    let n = reader.read(&mut buf).await?;
    noise.read_message(&buf[..n], &mut buf)?;

    let token = generate_token(&user_id, &hmac_secret);
    let token_bytes = bincode::serialize(&token)?;
    let encrypted_token = encrypt_data(&mut noise, &token_bytes).await?;
    writer.write_all(&encrypted_token).await?;

    let mut noise = noise.into_transport_mode()?;

    #[cfg(target_os = "linux")]
    let iface: Box<dyn TunInterface> = {
        let iface = Iface::without_packet_info("tun0", Mode::Tun)?;
        info!("TUN интерфейс настроен: tun0");
        Box::new(iface)
    };

    #[cfg(target_os = "windows")]
    let iface: Box<dyn TunInterface> = {
        let wintun = unsafe { Wintun::load()? };
        let adapter = wintun.create_adapter("NLXSS VPN", "NLXSS", None)?;
        let session = adapter.start_session(0x4000000)?;
        info!("Wintun интерфейс настроен");
        Box::new(session)
    };

    let http_client = Client::new();
    let mut noise_interval = interval(Duration::from_secs_f32(OsRng.gen_range(5.0..15.0)));
    let mut buffer = [0u8; 65535];
    let mut response_buffer = [0u8; 65535];

    loop {
        tokio::select! {
            _ = noise_interval.tick() => {
                if let Err(e) = send_noise(&mut writer, &mut noise).await {
                    error!("Ошибка отправки шума: {}", e);
                    break;
                }
            }
            result = iface.recv(&mut buffer) => {
                match result {
                    Ok(n) => {
                        let packet = &buffer[..n];
                        let encrypted_packet = encrypt_data(&mut noise, packet).await?;
                        writer.write_all(&encrypted_packet).await?;
                        sleep(Duration::from_millis(OsRng.gen_range(10..50))).await;
                    }
                    Err(e) => {
                        error!("Ошибка чтения из TUN: {}", e);
                        break;
                    }
                }
            }
            result = reader.read(&mut response_buffer) => {
                match result {
                    Ok(n) if n > 0 => {
                        let encrypted_response = &response_buffer[..n];
                        match decrypt_data(&mut noise, encrypted_response)? {
                            Some(packet) => {
                                if packet.starts_with(b"COMMAND") {
                                    match bincode::deserialize::<ServerCommand>(&packet[7..]) {
                                        Ok(command) if verify_command_hmac(&command, &hmac_secret) => {
                                            match command {
                                                ServerCommand::FetchUrl { url, nonce, .. } => {
                                                    info!("Получена команда FetchUrl: {}", url);
                                                    let response = match http_client.get(&url).send().await {
                                                        Ok(resp) => {
                                                            let status = resp.status().as_u16();
                                                            let body = resp.bytes().await.unwrap_or_default().to_vec();
                                                            generate_fetch_result(&url, status, body, &hmac_secret, nonce)
                                                        }
                                                        Err(e) => {
                                                            warn!("Ошибка HTTP запроса для {}: {}", url, e);
                                                            generate_fetch_result(&url, 500, vec![], &hmac_secret, nonce)
                                                        }
                                                    };
                                                    let response_bytes = bincode::serialize(&response)?;
                                                    let mut response_packet = b"RESPONSE".to_vec();
                                                    response_packet.extend_from_slice(&response_bytes);
                                                    let encrypted_response = encrypt_data(&mut noise, &response_packet).await?;
                                                    writer.write_all(&encrypted_response).await?;
                                                }
                                            }
                                        }
                                        Ok(_) => warn!("Недействительный HMAC команды"),
                                        Err(e) => warn!("Ошибка десериализации команды: {}", e),
                                    }
                                } else {
                                    if let Err(e) = iface.send(&packet) {
                                        error!("Ошибка отправки в TUN: {}", e);
                                        break;
                                    }
                                }
                            }
                            None => {}
                        }
                    }
                    Ok(0) => {
                        info!("Соединение закрыто сервером");
                        break;
                    }
                    Err(e) => {
                        error!("Ошибка чтения от сервера: {}", e);
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}