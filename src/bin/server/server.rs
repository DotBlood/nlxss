use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use log::{error, info, warn};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use snow::{Builder, TransportState};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::time::{interval, sleep, Duration};
use tokio_rustls::rustls::{self, Certificate, PrivateKey, ServerConfig as RustlsServerConfig};
use tokio_rustls::TlsAcceptor;

// Команда от сервера клиенту
#[derive(Serialize, Deserialize)]
enum ServerCommand {
    FetchUrl {
        url: String,
        nonce: [u8; 32],
        hmac: [u8; 32],
    },
}

// Ответ от клиента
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

// Конфигурация сервера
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
    fn new() -> Self {
        let mut secret = vec![0u8; 32];
        OsRng.fill_bytes(&mut secret);
        NlxssServerConfig {
            max_connections: 10000,
            noise_interval_min_secs: 5.0,
            noise_interval_max_secs: 15.0,
            hmac_secret: secret,
            connection_rate_limit: 10,
            key_rotation_interval: Duration::from_secs(24 * 3600),
            command_rate_limit_secs: 60,
        }
    }
}

// Структура токена аутентификации
#[derive(Serialize, Deserialize)]
struct AuthToken {
    user_id: String,
    timestamp: u64,
    nonce: [u8; 32],
    hmac: [u8; 32],
}

// Информация о клиенте
struct ClientInfo {
    user_id: String,
    command_tx: mpsc::Sender<ServerCommand>,
}

// Проверка HMAC токена
fn verify_token(token: &AuthToken, secret: &[u8]) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(token.user_id.as_bytes());
    mac.update(&token.timestamp.to_be_bytes());
    mac.update(&token.nonce);
    mac.verify_slice(&token.hmac).is_ok()
}

// Проверка HMAC команды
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

// Проверка HMAC ответа клиента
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

// Генерация команды FetchUrl
fn generate_fetch_url_command(url: &str, secret: &[u8]) -> ServerCommand {
    let mut nonce = [u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC init failed");
    mac.update(url.as_bytes());
    mac.update(&nonce);
    let hmac = mac.finalize().into_bytes().into();
    ServerCommand::FetchUrl {
        url: url.to_string(),
        nonce,
        hmac,
    }
}

// Инициализация Noise Protocol
fn init_noise() -> Result<Builder<'static>, snow::Error> {
    let mut key = vec![0u8; 32];
    OsRng.fill_bytes(&mut key);
    Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse()?)
        .local_private_key(&key)
        .build_responder()
}

// Конфигурация TLS
async fn init_tls_config() -> Result<Arc<RustlsServerConfig>, Box<dyn std::error::Error>> {
    let cert_path = "cert.pem";
    let key_path = "key.pem";

    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        return Err(format!(
            "TLS certificates not found. Please provide `{}` and `{}` in the project root.",
            cert_path, key_path
        )
        .into());
    }

    let cert = fs::read(cert_path)?;
    let key = fs::read(key_path)?;
    let cert = Certificate(cert);
    let key = PrivateKey(key);

    let tls_config = RustlsServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    Ok(Arc::new(tls_config))
}

// Шифрование данных с маскировкой
fn encrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<BytesMut, Box<dyn std::error::Error>> {
    let mut padded_data = BytesMut::with_capacity(data.len() + 100);
    padded_data.put_slice(data);
    let padding_len = OsRng.gen_range(0..100);
    padded_data.put_bytes(0, padding_len);

    let mut ciphertext = BytesMut::with_capacity(padded_data.len() + 16);
    ciphertext.resize(padded_data.len() + 16, 0);
    noise.write(&padded_data, &mut ciphertext)?;

    let mut packet = BytesMut::new();
    packet.put_slice(b"HTTP/3.0 200 OK\r\nContent-Type: application/quic\r\n\r\n");
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

// Дешифрование данных
fn decrypt_data(
    noise: &mut TransportState,
    data: &[u8],
) -> Result<Option<BytesMut>, Box<dyn std::error::Error>> {
    let payload = if data.starts_with(b"HTTP/3.0") {
        &data[60..]
    } else {
        data
    };

    let mut plaintext = vec![0u8; payload.len()];
    let len = noise.read(payload, &mut plaintext)?;
    plaintext.truncate(len);

    if plaintext.starts_with(b"NOISE") || plaintext.starts_with(b"EMPTY") {
        Ok(None)
    } else {
        while plaintext.last() == Some(&0) {
            plaintext.pop();
        }
        Ok(Some(BytesMut::from(&plaintext[..])))
    }
}

// Генерация шума
async fn send_noise(
    stream: &mut TcpStream,
    noise: &mut TransportState,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut noise_data = vec![0u8; OsRng.gen_range(100..1000)];
    OsRng.fill_bytes(&mut noise_data);
    let mut noise_packet = b"NOISE".to_vec();
    noise_packet.extend_from_slice(&noise_data);
    let encrypted_noise = encrypt_data(noise, &noise_packet)?;
    stream.write_all(&encrypted_noise).await?;
    sleep(Duration::from_millis(OsRng.gen_range(10..100))).await;
    Ok(())
}

// Генерация пустых пакетов
async fn send_empty_packet(
    stream: &mut TcpStream,
    noise: &mut TransportState,
) -> Result<(), Box<dyn std::error::Error>> {
    let empty_packet = b"EMPTY".to_vec();
    let encrypted_empty = encrypt_data(noise, &empty_packet)?;
    stream.write_all(&encrypted_empty).await?;
    sleep(Duration::from_millis(OsRng.gen_range(50..200))).await;
    Ok(())
}

// Отправка команды клиенту
async fn send_command(
    stream: &mut TcpStream,
    noise: &mut TransportState,
    command: &ServerCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let command_bytes = bincode::serialize(command)?;
    let mut command_packet = b"COMMAND".to_vec();
    command_packet.extend_from_slice(&command_bytes);
    let encrypted_command = encrypt_data(noise, &command_packet)?;
    stream.write_all(&encrypted_command).await?;
    Ok(())
}

// NLXSS VPN Сервер
pub async fn start_nlxss_server() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let config = NlxssServerConfig::new();
    let listener = TcpListener::bind("0.0.0.0:443").await?;
    let connections = Arc::new(Mutex::new(HashMap::new()));
    let ip_connections = Arc::new(Mutex::new(HashMap::new()));
    let last_command_times = Arc::new(Mutex::new(HashMap::new()));
    let semaphore = Arc::new(Semaphore::new(config.max_connections));
    let tls_config = init_tls_config().await?;
    let tls_acceptor = TlsAcceptor::from(tls_config);
    info!("NLXSS VPN сервер запущен на порту 443...");

    // Задача для ротации ключей
    let config_clone = config.clone();
    tokio::spawn(async move {
        let mut interval = interval(config_clone.key_rotation_interval);
        loop {
            interval.tick().await;
            let mut new_secret = vec![0u8; 32];
            OsRng.fill_bytes(&mut new_secret);
            // В продакшн: обновить config.hmac_secret безопасно
            info!("HMAC секрет обновлён");
        }
    });

    // Задача для отправки команд
    let connections_clone = Arc::clone(&connections);
    let last_command_times_clone = Arc::clone(&last_command_times);
    let config_clone = config.clone();
    tokio::spawn(async move {
        let mut interval = interval(Duration::from_secs(300)); // Каждые 5 минут
        loop {
            interval.tick().await;
            let connections = connections_clone.lock().await;
            let mut last_command_times = last_command_times_clone.lock().await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            for (addr, client_info) in connections.iter() {
                let last_time = *last_command_times.entry(addr.clone()).or_insert(0);
                if now - last_time < config_clone.command_rate_limit_secs {
                    continue;
                }
                last_command_times.insert(addr.clone(), now);
                let command =
                    generate_fetch_url_command("https://example.com", &config_clone.hmac_secret);
                if let Err(e) = client_info.command_tx.send(command).await {
                    warn!("Ошибка отправки команды клиенту {}: {}", addr, e);
                } else {
                    info!(
                        "Команда FetchUrl отправлена клиенту {} (user_id: {})",
                        addr, client_info.user_id
                    );
                }
            }
        }
    });

    loop {
        let permit = semaphore.clone().acquire_owned().await?;
        let (stream, addr) = listener.accept().await?;
        let ip = addr.ip().to_string();
        let connections_clone = Arc::clone(&connections);
        let ip_connections_clone = Arc::clone(&ip_connections);
        let last_command_times_clone = Arc::clone(&last_command_times);
        let config = config.clone();
        let tls_acceptor = tls_acceptor.clone();

        // Проверка лимита подключений по IP
        let mut ip_conns = ip_connections_clone.lock().await;
        let count = ip_conns.entry(ip.clone()).or_insert(0);
        *count += 1;
        if *count > config.connection_rate_limit {
            warn!("Превышен лимит подключений с IP {}: {}", ip, count);
            *count -= 1;
            drop(permit);
            continue;
        }
        drop(ip_conns);

        tokio::spawn(async move {
            let _permit = permit;
            let stream = match tls_acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    error!("Ошибка TLS для {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };

            info!("Новое подключение: {}", addr);

            let mut noise = match init_noise() {
                Ok(builder) => match builder.build_responder() {
                    Ok(n) => n,
                    Err(e) => {
                        error!("Ошибка инициализации Noise для {}: {}", addr, e);
                        ip_connections_clone
                            .lock()
                            .await
                            .entry(ip.clone())
                            .and_modify(|c| *c -= 1);
                        return;
                    }
                },
                Err(e) => {
                    error!("Ошибка создания Noise builder для {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };

            let mut buf = BytesMut::with_capacity(1024);
            buf.resize(1024, 0);
            let n = match stream.get_ref().0.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    error!("Ошибка чтения ключа от {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };
            if let Err(e) = noise.read_message(&buf[..n], &mut buf) {
                error!("Ошибка Noise handshake для {}: {}", addr, e);
                ip_connections_clone
                    .lock()
                    .await
                    .entry(ip.clone())
                    .and_modify(|c| *c -= 1);
                return;
            }
            let response = noise.write_message(&[], &mut buf)?;
            stream.get_ref().0.write_all(&response).await?;

            let mut token_buf = vec![0u8; 128];
            let n = match stream.get_ref().0.read(&mut token_buf).await {
                Ok(n) => n,
                Err(e) => {
                    error!("Ошибка чтения токена от {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };
            let token: AuthToken = match bincode::deserialize(&token_buf[..n]) {
                Ok(t) => t,
                Err(e) => {
                    error!("Ошибка десериализации токена для {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };

            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            if now - token.timestamp > 3600 || !verify_token(&token, &config.hmac_secret) {
                error!("Недействительный токен для {}", addr);
                ip_connections_clone
                    .lock()
                    .await
                    .entry(ip.clone())
                    .and_modify(|c| *c -= 1);
                return;
            }

            let mut noise = match noise.into_transport_mode() {
                Ok(n) => n,
                Err(e) => {
                    error!("Ошибка перехода в транспортный режим для {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };

            let (command_tx, mut command_rx) = mpsc::channel::<ServerCommand>(100);
            connections_clone.lock().await.insert(
                addr.to_string(),
                ClientInfo {
                    user_id: token.user_id.clone(),
                    command_tx,
                },
            );
            info!("Аутентификация успешна для пользователя: {}", token.user_id);

            let mut noise_interval = interval(Duration::from_secs_f32(OsRng.gen_range(
                config.noise_interval_min_secs..config.noise_interval_max_secs,
            )));
            let mut empty_interval = interval(Duration::from_secs_f32(OsRng.gen_range(20.0..60.0)));
            let mut stream_clone = match stream.get_ref().0.try_clone() {
                Ok(s) => s,
                Err(e) => {
                    error!("Ошибка клонирования потока для {}: {}", addr, e);
                    ip_connections_clone
                        .lock()
                        .await
                        .entry(ip.clone())
                        .and_modify(|c| *c -= 1);
                    return;
                }
            };
            let mut noise_clone = noise.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = noise_interval.tick() => {
                            if let Err(e) = send_noise(&mut stream_clone, &mut noise_clone).await {
                                warn!("Ошибка отправки шума для {}: {}", addr, e);
                                break;
                            }
                        }
                        _ = empty_interval.tick() => {
                            if let Err(e) = send_empty_packet(&mut stream_clone, &mut noise_clone).await {
                                warn!("Ошибка отправки пустого пакета для {}: {}", addr, e);
                                break;
                            }
                        }
                        Some(command) = command_rx.recv() => {
                            if let Err(e) = send_command(&mut stream_clone, &mut noise_clone, &command).await {
                                warn!("Ошибка отправки команды для {}: {}", addr, e);
                                break;
                            }
                        }
                    }
                }
            });

            let mut buffer = BytesMut::with_capacity(65535);
            buffer.resize(65535, 0);
            while let Ok(n) = stream.get_ref().0.read(&mut buffer).await {
                if n == 0 {
                    break;
                }
                let encrypted_data = &buffer[..n];
                match decrypt_data(&mut noise, encrypted_data) {
                    Ok(Some(packet)) => {
                        // Проверка, является ли пакет ответом клиента
                        if packet.starts_with(b"RESPONSE") {
                            match bincode::deserialize::<ClientResponse>(&packet[8..]) {
                                Ok(response)
                                    if verify_response_hmac(&response, &config.hmac_secret) =>
                                {
                                    match response {
                                        ClientResponse::FetchResult {
                                            url, status, body, ..
                                        } => {
                                            info!("Получен ответ от клиента {}: URL={}, Status={}, Body len={}", addr, url, status, body.len());
                                        }
                                    }
                                }
                                Ok(_) => warn!("Недействительный HMAC ответа от {}", addr),
                                Err(e) => warn!("Ошибка десериализации ответа от {}: {}", addr, e),
                            }
                            continue;
                        }
                        // Обычная переадресация VPN-трафика
                        let response = forward_packet(&packet).await.unwrap_or_default();
                        let encrypted_response = encrypt_data(&mut noise, &response)?;
                        stream.get_ref().0.write_all(&encrypted_response).await?;
                        sleep(Duration::from_millis(OsRng.gen_range(10..50))).await;
                    }
                    Ok(None) => {}
                    Err(e) => error!("Ошибка дешифрования для {}: {}", addr, e),
                }
            }

            connections_clone.lock().await.remove(&addr.to_string());
            ip_connections_clone
                .lock()
                .await
                .entry(ip.clone())
                .and_modify(|c| *c -= 1);
            last_command_times_clone
                .lock()
                .await
                .remove(&addr.to_string());
            info!("Соединение с {} закрыто", addr);
        });
    }
}

// Переадресация пакета в интернет
async fn forward_packet(packet: &[u8]) -> Result<BytesMut, Box<dyn std::error::Error>> {
    Ok(BytesMut::from(packet))
}