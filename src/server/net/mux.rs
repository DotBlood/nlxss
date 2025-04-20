use std::net::SocketAddr;
use tracing::{info, warn, error};
use tokio_smux::{Session, Stream}; // Remove the Config import since it's not accessible
use super::stream::NoiseStream;

/// Запускает mux-сессию поверх NoiseStream
pub async fn handle_mux_session(
    noise_stream: NoiseStream,
    client_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(client_addr = %client_addr, "Инициализация SMUX-сессии");
    
    // Create the session with default configuration
    // We can't access the Config type directly to customize it
    let mut session = Session::server(noise_stream, )?;
    
    info!(client_addr = %client_addr, "SMUX-сессия установлена");
    
    // Обрабатываем все входящие потоки
    while let Ok(stream) = session.accept_stream().await {
        info!(client_addr = %client_addr, "Принят новый SMUX-поток");
        tokio::spawn(handle_mux_stream(stream, client_addr));
    }
    
    info!(client_addr = %client_addr, "SMUX-сессия закрыта");
    Ok(())
}

/// Обрабатывает отдельный mux-поток
async fn handle_mux_stream(mut stream: Stream, client_addr: SocketAddr) {
    match process_stream(&mut stream, client_addr).await {
        Ok(_) => info!(client_addr = %client_addr, "SMUX-поток успешно обработан"),
        Err(e) => warn!(client_addr = %client_addr, error = %e, "Ошибка при обработке SMUX-потока"),
    }
}

/// Обработка данных в потоке
async fn process_stream(stream: &mut Stream, client_addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    // TODO: реализовать логику обработки потока
    // Например, SOCKS5-прокси или перенаправление на TUN/TAP
    
    // Временная реализация эхо-сервера
    loop {
        match stream.recv_message().await {
            Ok(Some(data)) => {
                if let Err(e) = stream.send_message(data).await {
                    error!(client_addr = %client_addr, error = %e, "Ошибка отправки данных в SMUX-поток");
                    break;
                }
            }
            Ok(None) => {
                info!(client_addr = %client_addr, "SMUX-поток закрыт клиентом");
                break;
            }
            Err(e) => {
                error!(client_addr = %client_addr, error = %e, "Ошибка чтения из SMUX-потока");
                break;
            }
        }
    }
    
    Ok(())
}
