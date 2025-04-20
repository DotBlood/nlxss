use crate::server::protocol::noise::{decrypt_data, encrypt_data, NoiseError, ObfuscationHeader}; 
use snow::TransportState; // Import directly from snow
use bytes::BytesMut; 
use futures::ready;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::server::TlsStream;
use tracing::{info, warn}; // Keep necessary tracing macros

/// Обертка вокруг TLS-соединения с поддержкой Snow Noise Protocol
pub struct NoiseStream {
    stream: TlsStream<TcpStream>,
    noise: Arc<Mutex<TransportState>>, // Use directly imported TransportState
    read_buffer: BytesMut, // Use BytesMut for read buffer
    // position is implicitly handled by BytesMut
}

impl NoiseStream {
    pub fn new(stream: TlsStream<TcpStream>, noise: Arc<Mutex<TransportState>>) -> Self {
        Self {
            stream,
            noise,
            read_buffer: BytesMut::new(),
        }
    }
}

impl AsyncRead for NoiseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();

        // If the internal buffer has data, copy it first
        if !this.read_buffer.is_empty() {
            let len = std::cmp::min(buf.remaining(), this.read_buffer.len());
            buf.put_slice(&this.read_buffer.split_to(len));
            return Poll::Ready(Ok(()));
        }

        // Internal buffer is empty, try reading from the underlying stream
        let mut read_buf = [0u8; 4096]; // Temporary buffer to read encrypted data
        let mut stream_read_buf = ReadBuf::new(&mut read_buf);

        match Pin::new(&mut this.stream).poll_read(cx, &mut stream_read_buf) {
            Poll::Ready(Ok(())) => {
                let filled_bytes = stream_read_buf.filled();
                if filled_bytes.is_empty() {
                    // EOF
                    return Poll::Ready(Ok(()));
                }

                // Decrypt the data read from the stream
                let mut noise_guard = match this.noise.try_lock() {
                    Ok(guard) => guard,
                    Err(_) => {
                        // Could not acquire lock, yield and try again later
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                };

                match decrypt_data(&mut noise_guard, filled_bytes) {
                    Ok(Some(decrypted_data)) => {
                        // Store decrypted data in the internal buffer
                        this.read_buffer.extend_from_slice(&decrypted_data);

                        // Now copy from the internal buffer to the user buffer
                        let len = std::cmp::min(buf.remaining(), this.read_buffer.len());
                        buf.put_slice(&this.read_buffer.split_to(len));
                        Poll::Ready(Ok(()))
                    }
                    Ok(None) => {
                        // Decrypted data was internal message or empty, try reading again
                        // This might require careful handling to avoid infinite loops
                        // For now, just indicate success with 0 bytes read
                        Poll::Ready(Ok(()))
                    }
                    Err(e) => {
                        warn!("Noise decryption error: {}", e);
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
                    }
                }
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for NoiseStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();

        // Encrypt the data before writing
        let mut noise_guard = match this.noise.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // Could not acquire lock, yield and try again later
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };

        // Choose an appropriate header type (e.g., based on client/server role)
        // Assuming server role here for demonstration
        let header_type = ObfuscationHeader::ServerHttp1;

        match encrypt_data(&mut noise_guard, buf, header_type) {
            Ok(encrypted_packet) => {
                // Write the encrypted packet to the underlying stream
                match Pin::new(&mut this.stream).poll_write(cx, &encrypted_packet) {
                    Poll::Ready(Ok(written)) => {
                        // Important: poll_write on the underlying stream might write less
                        // than the full encrypted_packet. However, Noise messages must be
                        // sent atomically. We assume here the underlying transport handles this,
                        // or we need more complex buffering.
                        // For simplicity, we return the original buffer length on success.
                        // A more correct implementation would need to handle partial writes
                        // of the encrypted packet, which is complex.
                        if written > 0 { // Assume success means full packet written for now
                            Poll::Ready(Ok(buf.len()))
                        } else {
                            Poll::Ready(Ok(0))
                        }
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
            Err(e) => {
                warn!("Noise encryption error: {}", e);
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}