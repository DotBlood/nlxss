use bytes::BytesMut;
use crate::server::transport::TunInterface;
use tokio::sync::mpsc;
use tokio_smux::Stream as SmuxStream;
use tracing::{error, info, warn};
use std::sync::Arc;
use std::net::SocketAddr;

pub async fn forward_packet(packet: &[u8]) -> Result<BytesMut, Box<dyn std::error::Error>> {
    Ok(BytesMut::from(packet))
}

/// Structure representing a forwarding channel between VPN tunnel and SMUX stream
pub struct ForwardChannel {
    tun_interface: Arc<TunInterface>,
    client_addr: SocketAddr,
    buffer_size: usize,
}

impl ForwardChannel {
    /// Create a new forwarding channel
    pub fn new(tun_interface: Arc<TunInterface>, client_addr: SocketAddr, buffer_size: usize) -> Self {
        Self {
            tun_interface,
            client_addr,
            buffer_size,
        }
    }

    /// Start forwarding packets between TUN interface and SMUX stream
    pub async fn start_forwarding(&self, mut stream: SmuxStream) -> Result<(), Box<dyn std::error::Error>> {
        // Create channels for internal communication
        let (tun_to_stream_tx, mut tun_to_stream_rx) = mpsc::channel::<Vec<u8>>(self.buffer_size);
        let (stream_to_tun_tx, mut stream_to_tun_rx) = mpsc::channel::<Vec<u8>>(self.buffer_size);

        // Clone interface for use in tasks
        let tun_interface = self.tun_interface.clone();
        let client_addr = self.client_addr;

        // Task 1: Read from TUN, send to stream
        let tun_read_task = tokio::spawn(async move {
            loop {
                match tun_interface.read_packet().await {
                    Ok(packet) => {
                        if let Err(e) = tun_to_stream_tx.send(packet).await {
                            error!(client_addr = %client_addr, "Failed to send packet from TUN to channel: {}", e);
                            break;
                        }
                    }
                    Err(e) => {
                        error!(client_addr = %client_addr, "Error reading from TUN: {}", e);
                        break;
                    }
                }
            }
        });

        // Task 2: Read from stream, send to TUN
        let mut stream_clone = stream.clone();
        let stream_read_task = tokio::spawn(async move {
            loop {
                match stream_clone.recv_message().await {
                    Ok(Some(packet)) => {
                        if let Err(e) = stream_to_tun_tx.send(packet).await {
                            error!(client_addr = %client_addr, "Failed to send packet from stream to channel: {}", e);
                            break;
                        }
                    }
                    Ok(None) => {
                        info!(client_addr = %client_addr, "Stream closed by peer");
                        break;
                    }
                    Err(e) => {
                        error!(client_addr = %client_addr, "Error reading from stream: {}", e);
                        break;
                    }
                }
            }
        });

        // Task 3: Forward from channel to TUN
        let tun_interface_clone = self.tun_interface.clone();
        let client_addr_clone = self.client_addr;
        let tun_write_task = tokio::spawn(async move {
            while let Some(packet) = stream_to_tun_rx.recv().await {
                match tun_interface_clone.write_packet(&packet).await {
                    Ok(size) => {
                        if size != packet.len() {
                            warn!(
                                client_addr = %client_addr_clone,
                                "Incomplete packet write to TUN: {} of {} bytes",
                                size,
                                packet.len()
                            );
                        }
                    }
                    Err(e) => {
                        error!(client_addr = %client_addr_clone, "Error writing to TUN: {}", e);
                        break;
                    }
                }
            }
        });

        // Task 4: Forward from channel to stream
        let client_addr_clone = self.client_addr;
        let stream_write_task = tokio::spawn(async move {
            while let Some(packet) = tun_to_stream_rx.recv().await {
                match stream.send_message(packet).await {
                    Ok(_) => {}
                    Err(e) => {
                        error!(client_addr = %client_addr_clone, "Error writing to stream: {}", e);
                        break;
                    }
                }
            }
        });

        // Wait for any task to complete (which means it encountered an error)
        tokio::select! {
            _ = tun_read_task => {},
            _ = stream_read_task => {},
            _ = tun_write_task => {},
            _ = stream_write_task => {},
        }

        info!(client_addr = %self.client_addr, "Forwarding stopped");
        Ok(())
    }
}

/// Function to handle a VPN stream by setting up forwarding
pub async fn handle_vpn_stream(
    stream: SmuxStream,
    tun_interface: Arc<TunInterface>,
    client_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(client_addr = %client_addr, "Setting up VPN forwarding");
    
    // Create and start forwarding channel
    let forward_channel = ForwardChannel::new(tun_interface, client_addr, 100);
    forward_channel.start_forwarding(stream).await?;
    
    Ok(())
}
