use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{self, Receiver, Sender};
use bytes::Bytes;
use tracing::{debug, error, info, warn};
use thiserror::Error;

use super::packet::{VpnPacket, PacketError};

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("I/O error: {0}")]
    IoError(#[from] io::Error),
    
    #[error("Packet error: {0}")]
    PacketError(#[from] PacketError),
    
    #[error("Channel error: {0}")]
    ChannelError(String),
    
    #[error("Tunnel configuration error: {0}")]
    ConfigError(String),

    #[error("Platform not supported")]
    PlatformNotSupported,
}

#[cfg(target_family = "unix")]
pub struct TunDevice {
    device: tun_tap::Iface,
}

#[cfg(target_family = "unix")]
impl TunDevice {
    pub fn new(name: &str) -> Result<Self, TunnelError> {
        let device = tun_tap::Iface::new(name, tun_tap::Mode::Tun)
            .map_err(|e| TunnelError::IoError(io::Error::new(io::ErrorKind::Other, e)))?;
        
        info!("Created TUN device: {}", name);
        Ok(Self { device })
    }
    
    pub fn read_packet(&mut self) -> Result<Bytes, TunnelError> {
        let mut buffer = [0u8; 2048];
        let n = self.device.recv(&mut buffer)
            .map_err(TunnelError::IoError)?;
        
        Ok(Bytes::copy_from_slice(&buffer[..n]))
    }
    
    pub fn write_packet(&mut self, packet: &VpnPacket) -> Result<usize, TunnelError> {
        let bytes = packet.to_bytes()?;
        self.device.send(&bytes)
            .map_err(TunnelError::IoError)
    }
}

#[cfg(target_os = "windows")]
pub struct TunDevice {
    // This is a placeholder for the Windows implementation
    // In a real implementation, this would use the WinTun driver or similar
    _handle: std::ptr::NonNull<std::ffi::c_void>,
}

#[cfg(target_os = "windows")]
impl TunDevice {
    pub fn new(_name: &str) -> Result<Self, TunnelError> {
        // TODO: Implement Windows TUN device using WinTun or similar
        // For now, just return an error as Windows is not yet implemented
        Err(TunnelError::PlatformNotSupported)
    }
    
    pub fn read_packet(&mut self) -> Result<Bytes, TunnelError> {
        Err(TunnelError::PlatformNotSupported)
    }
    
    pub fn write_packet(&mut self, _packet: &VpnPacket) -> Result<usize, TunnelError> {
        Err(TunnelError::PlatformNotSupported)
    }
}

pub struct VpnTunnel {
    packet_sender: Sender<VpnPacket>,
    packet_receiver: Receiver<VpnPacket>,
}

impl VpnTunnel {
    pub fn new(buffer_size: usize) -> Self {
        let (packet_sender, packet_receiver) = mpsc::channel(buffer_size);
        
        Self {
            packet_sender,
            packet_receiver,
        }
    }
    
    pub fn sender(&self) -> Sender<VpnPacket> {
        self.packet_sender.clone()
    }
    
    pub fn receiver(&mut self) -> &mut Receiver<VpnPacket> {
        &mut self.packet_receiver
    }
    
    #[cfg(target_family = "unix")]
    pub async fn process_tun_device(
        tun_device: Arc<tokio::sync::Mutex<TunDevice>>,
        mut packet_sender: Sender<VpnPacket>,
    ) -> Result<(), TunnelError> {
        loop {
            let packet_bytes = {
                let mut device = tun_device.lock().await;
                device.read_packet()?
            };
            
            match VpnPacket::from_tun_packet(&packet_bytes) {
                Ok(packet) => {
                    if let Err(e) = packet_sender.send(packet).await {
                        error!("Failed to send packet to tunnel: {}", e);
                        return Err(TunnelError::ChannelError(e.to_string()));
                    }
                },
                Err(e) => {
                    warn!("Failed to parse TUN packet: {}", e);
                }
            }
        }
    }
    
    #[cfg(target_family = "unix")]
    pub async fn write_to_tun_device(
        tun_device: Arc<tokio::sync::Mutex<TunDevice>>,
        mut packet_receiver: Receiver<VpnPacket>,
    ) -> Result<(), TunnelError> {
        while let Some(packet) = packet_receiver.recv().await {
            let mut device = tun_device.lock().await;
            if let Err(e) = device.write_packet(&packet) {
                error!("Failed to write packet to TUN device: {}", e);
            }
        }
        
        Ok(())
    }
}

/// VpnConnection represents an encrypted connection to transport VPN packets
pub struct VpnConnection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream: T,
    tunnel: VpnTunnel,
}

impl<T> VpnConnection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            tunnel: VpnTunnel::new(100), // Buffer size of 100 packets
        }
    }
    
    pub async fn start(&mut self) -> Result<(), TunnelError> {
        let (mut read_half, mut write_half) = tokio::io::split(&mut self.stream);
        
        // Create packet channels for bidirectional communication
        let tunnel_sender = self.tunnel.sender();
        let mut tunnel_receiver = self.tunnel.receiver().clone();
        
        // Spawn task to read from network and write to tunnel
        let read_task = tokio::spawn(async move {
            let mut buffer = BytesMut::with_capacity(MAX_PACKET_SIZE);
            
            loop {
                let bytes_read = match read_half.read_buf(&mut buffer).await {
                    Ok(n) => n,
                    Err(e) => {
                        error!("Error reading from network: {}", e);
                        return Err(TunnelError::IoError(e));
                    }
                };
                
                if bytes_read == 0 {
                    // Connection closed
                    return Ok(());
                }
                
                // Process received data
                match VpnPacket::decode(buffer.split()) {
                    Ok(packet) => {
                        if let Err(e) = tunnel_sender.send(packet).await {
                            error!("Failed to forward packet to tunnel: {}", e);
                            return Err(TunnelError::ChannelError(e.to_string()));
                        }
                    }
                    Err(e) => {
                        warn!("Failed to decode packet: {}", e);
                        // Continue trying to read more packets
                    }
                }
            }
        });
        
        // Spawn task to read from tunnel and write to network
        let write_task = tokio::spawn(async move {
            while let Some(packet) = tunnel_receiver.recv().await {
                match packet.encode() {
                    Ok(encoded) => {
                        if let Err(e) = write_half.write_all(&encoded).await {
                            error!("Error writing to network: {}", e);
                            return Err(TunnelError::IoError(e));
                        }
                    }
                    Err(e) => {
                        warn!("Failed to encode packet: {}", e);
                        // Skip this packet and continue
                    }
                }
            }
            
            // Tunnel closed
            Ok(())
        });
        
        // Wait for either task to complete (or error)
        tokio::select! {
            read_result = read_task => {
                read_result.unwrap_or_else(|e| {
                    error!("Read task panicked: {}", e);
                    Err(TunnelError::IoError(io::Error::new(io::ErrorKind::Other, "Read task failed")))
                })
            }
            write_result = write_task => {
                write_result.unwrap_or_else(|e| {
                    error!("Write task panicked: {}", e);
                    Err(TunnelError::IoError(io::Error::new(io::ErrorKind::Other, "Write task failed")))
                })
            }
        }
    }
    
    pub fn get_tunnel(&self) -> &VpnTunnel {
        &self.tunnel
    }
    
    pub fn get_tunnel_mut(&mut self) -> &mut VpnTunnel {
        &mut self.tunnel
    }
}

// The maximum packet size for VPN packets
const MAX_PACKET_SIZE: usize = 1500;
