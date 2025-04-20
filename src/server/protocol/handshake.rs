use bytes::BytesMut;
use rand::{Rng, thread_rng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info};

use super::noise::{NoiseConfig, decrypt_handshake_message, encrypt_handshake_message};

/// Имитация HTTP-запроса в начале соединения для маскировки под обычный веб-трафик
pub async fn perform_fake_http<RW>(
    stream: &mut RW,
    client_addr: &std::net::SocketAddr,
) -> std::io::Result<bool>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // Буфер для чтения HTTP-запроса
    let mut buf = BytesMut::with_capacity(2048);
    let mut read_buf = vec![0u8; 2048];

    // Читаем данные из потока
    let n = stream.read(&mut read_buf).await?;
    if n == 0 {
        return Ok(false); // Соединение закрыто
    }

    buf.extend_from_slice(&read_buf[..n]);
    
    // Проверяем, похож ли запрос на HTTP
    let req_str = String::from_utf8_lossy(&buf);
    if req_str.starts_with("GET ") || req_str.starts_with("POST ") {
        debug!("Получен HTTP-запрос от {}: {:.30}...", client_addr, req_str);
        
        // Отвечаем как обычный веб-сервер
        let resp = "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";
        stream.write_all(resp.as_bytes()).await?;
        
        // Добавляем случайный padding для маскировки
        let pad_len = thread_rng().gen_range(96..128);
        let padding = vec![0u8; pad_len];
        stream.write_all(&padding).await?;
        
        stream.flush().await?;
        info!("Отправлен поддельный HTTP-ответ клиенту {}", client_addr);
        
        // Добавляем задержку для имитации поведения веб-сервера
        tokio::time::sleep(tokio::time::Duration::from_millis(
            thread_rng().gen_range(300..800)
        )).await;
        
        return Ok(true);
    }

    // Это не HTTP-запрос, возможно уже шифрованный трафик
    Ok(false)
}

/// Выполнение Noise handshake c паддингом фиксированной длины
pub async fn perform_noise_handshake<RW>(
    stream: &mut RW,
    noise_config: &NoiseConfig,
    client_addr: &std::net::SocketAddr,
) -> Result<snow::TransportState, Box<dyn std::error::Error>>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // TODO: Реализовать полный Noise_XX handshake с добавлением паддинга
    Err("Not implemented yet".into())
}
