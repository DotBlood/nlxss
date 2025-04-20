use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{self, Receiver, Sender};
use bytes::{Bytes, BytesMut};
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
    stats: TunStats,
    mtu: usize,
}

/// Statistics for TUN device traffic
#[derive(Debug, Default, Clone)]
pub struct TunStats {
    pub packets_received: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[cfg(target_family = "unix")]
impl TunDevice {
    pub fn new(name: &str) -> Result<Self, TunnelError> {
        let device = tun_tap::Iface::new(name, tun_tap::Mode::Tun)
            .map_err(|e| TunnelError::IoError(io::Error::new(io::ErrorKind::Other, e)))?;
        
        info!("Created TUN device: {}", name);
        Ok(Self { 
            device, 
            stats: TunStats::default(),
            mtu: 1500, // Default MTU
        })
    }
    
    /// Creates a new TUN device with specified MTU
    pub fn new_with_mtu(name: &str, mtu: usize) -> Result<Self, TunnelError> {
        let mut device = Self::new(name)?;
        device.mtu = mtu;
        Ok(device)
    }
    
    pub fn read_packet(&mut self) -> Result<Bytes, TunnelError> {
        let mut buffer = vec![0u8; self.mtu];
        match self.device.recv(&mut buffer) {
            Ok(n) => {
                // Update statistics
                self.stats.packets_received += 1;
                self.stats.bytes_received += n as u64;
                
                // Return the actual packet data
                Ok(Bytes::copy_from_slice(&buffer[..n]))
            },
            Err(e) => {
                self.stats.rx_errors += 1;
                error!("Error reading from TUN device: {}", e);
                Err(TunnelError::IoError(e))
            }
        }
    }
    
    pub fn write_packet(&mut self, packet: &VpnPacket) -> Result<usize, TunnelError> {
        match packet.to_bytes() {
            Ok(bytes) => {
                match self.device.send(&bytes) {
                    Ok(n) => {
                        // Update statistics
                        self.stats.packets_sent += 1;
                        self.stats.bytes_sent += n as u64;
                        Ok(n)
                    },
                    Err(e) => {
                        self.stats.tx_errors += 1;
                        error!("Error writing to TUN device: {}", e);
                        Err(TunnelError::IoError(e))
                    }
                }
            },
            Err(e) => {
                self.stats.tx_errors += 1;
                error!("Error converting packet to bytes: {}", e);
                Err(TunnelError::PacketError(e))
            }
        }
    }
    
    /// Get current statistics
    pub fn get_stats(&self) -> TunStats {
        self.stats.clone()
    }
    
    /// Get the MTU of the device
    pub fn get_mtu(&self) -> usize {
        self.mtu
    }
    
    /// Set the MTU of the device
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu;
    }
}

#[cfg(target_os = "windows")]
pub struct TunDevice {
    adapter: Arc<wintun::Adapter>,
    session: Arc<wintun::Session>,
    receive_buffer: Vec<u8>,
}

#[cfg(target_os = "windows")]
impl TunDevice {
    pub fn new(name: &str) -> Result<Self, TunnelError> {
        // Load the wintun driver
        unsafe {
            wintun::load_from_path("wintun.dll")
                .or_else(|_| wintun::load())
                .map_err(|e| TunnelError::IoError(io::Error::new(io::ErrorKind::Other, format!("Failed to load wintun driver: {}", e))))?;
        }
        
        // Create a new wintun adapter
        let adapter = wintun::Adapter::create(&format!("NLXSS-{}", name), name, None)
            .map_err(|e| TunnelError::IoError(io::Error::new(io::ErrorKind::Other, format!("Failed to create wintun adapter: {}", e))))?;
        
        info!("Created TUN device: {}", name);
        
        // Start a session
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| TunnelError::IoError(io::Error::new(io::ErrorKind::Other, format!("Failed to start wintun session: {}", e))))?;
        
        Ok(Self {
            adapter: Arc::new(adapter),
            session: Arc::new(session),
            receive_buffer: vec![0u8; 2048], // Buffer for receiving packets
        })
    }
    
    pub fn read_packet(&mut self) -> Result<Bytes, TunnelError> {
        match self.session.receive_blocking() {
            Ok(packet) => {
                let packet_size = packet.size() as usize;
                let packet_bytes = unsafe {
                    std::slice::from_raw_parts(packet.bytes(), packet_size)
                };
                
                // Create a copy of the packet data
                let bytes = Bytes::copy_from_slice(packet_bytes);
                
                // Release the packet when done
                packet.release();
                
                Ok(bytes)
            },
            Err(e) => {
                error!("Error reading from wintun: {}", e);
                Err(TunnelError::IoError(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Wintun receive error: {}", e),
                )))
            }
        }
    }
    
    pub fn write_packet(&mut self, packet: &VpnPacket) -> Result<usize, TunnelError> {
        let bytes = packet.to_bytes()?;
        let size = bytes.len();
        
        // Allocate a packet in the wintun session
        let wintun_packet = self.session.allocate_send_packet(size as u16)
            .map_err(|e| TunnelError::IoError(io::Error::new(
                io::ErrorKind::Other,
                format!("Wintun allocate packet error: {}", e),
            )))?;
        
        // Copy our packet data to the wintun packet
        let wintun_buffer = unsafe { std::slice::from_raw_parts_mut(wintun_packet.bytes(), size) };
        wintun_buffer.copy_from_slice(&bytes);
        
        // Send the packet
        wintun_packet.send()
            .map_err(|e| TunnelError::IoError(io::Error::new(
                io::ErrorKind::Other,
                format!("Wintun send error: {}", e),
            )))?;
        
        Ok(size)
    }
}

pub struct VpnTunnel {
    packet_sender: Sender<VpnPacket>,
    packet_receiver: Receiver<VpnPacket>,
    shutdown_signal: Option<mpsc::Sender<()>>,
    stats: Arc<tokio::sync::RwLock<TunnelStats>>,
}

/// Statistics for the VPN tunnel
#[derive(Debug, Default, Clone)]
pub struct TunnelStats {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub ipv4_packets: u64,
    pub ipv6_packets: u64,
    pub errors: u64,
}

impl VpnTunnel {
    pub fn new(buffer_size: usize) -> Self {
        let (packet_sender, packet_receiver) = mpsc::channel(buffer_size);
        
        Self {
            packet_sender,
            packet_receiver,
            shutdown_signal: None,
            stats: Arc::new(tokio::sync::RwLock::new(TunnelStats::default())),
        }
    }
    
    pub fn sender(&self) -> Sender<VpnPacket> {
        self.packet_sender.clone()
    }
    
    pub fn receiver(&mut self) -> Receiver<VpnPacket> {
        std::mem::take(&mut self.packet_receiver)
    }
    
    /// Get a reference to the tunnel statistics
    pub fn stats(&self) -> Arc<tokio::sync::RwLock<TunnelStats>> {
        self.stats.clone()
    }
    
    /// Create a shutdown signal channel
    pub fn setup_shutdown(&mut self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel::<()>(1);
        self.shutdown_signal = Some(tx);
        rx
    }
    
    /// Send a shutdown signal
    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        if let Some(tx) = &self.shutdown_signal {
            if let Err(e) = tx.send(()).await {
                return Err(TunnelError::ChannelError(format!("Failed to send shutdown signal: {}", e)));
            }
        }
        Ok(())
    }
    
    #[cfg(target_family = "unix")]
    pub async fn process_tun_device(
        tun_device: Arc<tokio::sync::Mutex<TunDevice>>,
        mut packet_sender: Sender<VpnPacket>,
        mut shutdown_rx: Option<mpsc::Receiver<()>>,
        stats: Arc<tokio::sync::RwLock<TunnelStats>>,
    ) -> Result<(), TunnelError> {
        loop {
            // Check for shutdown signal if available
            if let Some(rx) = &mut shutdown_rx {
                let mut shutdown_future = rx.recv();
                
                let packet_bytes = tokio::select! {
                    _ = &mut shutdown_future => {
                        info!("TUN device processor received shutdown signal");
                        return Ok(());
                    }
                    result = async {
                        let mut device = tun_device.lock().await;
                        device.read_packet()
                    } => {
                        match result {
                            Ok(bytes) => bytes,
                            Err(e) => {
                                // Update error stats
                                let mut stats_write = stats.write().await;
                                stats_write.errors += 1;
                                drop(stats_write);
                                
                                // Handle transient errors by retrying
                                if e.to_string().contains("Resource temporarily unavailable") {
                                    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                                    continue;
                                }
                                
                                error!("Error reading from TUN device: {}", e);
                                return Err(e);
                            }
                        }
                    }
                };
            } else {
                // No shutdown signal available, just process packets
                let packet_bytes = {
                    let mut device = tun_device.lock().await;
                    match device.read_packet() {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            // Update error stats
                            let mut stats_write = stats.write().await;
                            stats_write.errors += 1;
                            drop(stats_write);
                            
                            error!("Error reading from TUN device: {}", e);
                            
                            // Handle transient errors by retrying
                            if e.to_string().contains("Resource temporarily unavailable") {
                                tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                                continue;
                            }
                            
                            return Err(e);
                        }
                    }
                };
                
                // Process the packet
                match VpnPacket::from_tun_packet(&packet_bytes) {
                    Ok(packet) => {
                        // Update statistics
                        {
                            let mut stats_write = stats.write().await;
                            stats_write.packets_received += 1;
                            stats_write.bytes_received += packet_bytes.len() as u64;
                            
                            // Track IPv4/IPv6 statistics
                            match packet.source_ip {
                                std::net::IpAddr::V4(_) => stats_write.ipv4_packets += 1,
                                std::net::IpAddr::V6(_) => stats_write.ipv6_packets += 1,
                            }
                        }
                        
                        // Forward the packet to the tunnel
                        if let Err(e) = packet_sender.send(packet).await {
                            error!("Failed to send packet to tunnel: {}", e);
                            return Err(TunnelError::ChannelError(e.to_string()));
                        }
                    },
                    Err(e) => {
                        // Update error stats
                        let mut stats_write = stats.write().await;
                        stats_write.errors += 1;
                        drop(stats_write);
                        
                        warn!("Failed to parse TUN packet: {}", e);
                    }
                }
            }
        }
    }
    
    #[cfg(target_family = "unix")]
    pub async fn write_to_tun_device(
        tun_device: Arc<tokio::sync::Mutex<TunDevice>>,
        mut packet_receiver: Receiver<VpnPacket>,
        mut shutdown_rx: Option<mpsc::Receiver<()>>,
        stats: Arc<tokio::sync::RwLock<TunnelStats>>,
    ) -> Result<(), TunnelError> {
        loop {
            let packet = if let Some(rx) = &mut shutdown_rx {
                tokio::select! {
                    _ = rx.recv() => {
                        info!("TUN device writer received shutdown signal");
                        return Ok(());
                    }
                    packet = packet_receiver.recv() => {
                        match packet {
                            Some(p) => p,
                            None => {
                                info!("Packet channel closed, stopping TUN writer");
                                return Ok(());
                            }
                        }
                    }
                }
            } else {
                match packet_receiver.recv().await {
                    Some(p) => p,
                    None => {
                        info!("Packet channel closed, stopping TUN writer");
                        return Ok(());
                    }
                }
            };
            
            // Process the packet and write to TUN device
            let bytes_len = packet.payload.len();
            
            // Update IPv4/IPv6 statistics before writing
            {
                let mut stats_write = stats.write().await;
                match packet.source_ip {
                    std::net::IpAddr::V4(_) => stats_write.ipv4_packets += 1,
                    std::net::IpAddr::V6(_) => stats_write.ipv6_packets += 1,
                }
            }
            
            // Write the packet to the TUN device
            let mut device = tun_device.lock().await;
            match device.write_packet(&packet) {
                Ok(_) => {
                    // Update statistics
                    let mut stats_write = stats.write().await;
                    stats_write.packets_sent += 1;
                    stats_write.bytes_sent += bytes_len as u64;
                },
                Err(e) => {
                    // Update error stats
                    let mut stats_write = stats.write().await;
                    stats_write.errors += 1;
                    drop(stats_write);
                    
                    error!("Failed to write packet to TUN device: {}", e);
                    
                    // For transient errors, we continue processing
                    if e.to_string().contains("Resource temporarily unavailable") {
                        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                        continue;
                    }
                }
            }
        }
    }
    
    #[cfg(target_os = "windows")]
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
                    // Continue processing more packets
                }
            }
        }
    }
    
    #[cfg(target_os = "windows")]
    pub async fn write_to_tun_device(
        tun_device: Arc<tokio::sync::Mutex<TunDevice>>,
        mut packet_receiver: Receiver<VpnPacket>,
    ) -> Result<(), TunnelError> {
        while let Some(packet) = packet_receiver.recv().await {
            let mut device = tun_device.lock().await;
            if let Err(e) = device.write_packet(&packet) {
                error!("Failed to write packet to TUN device: {}", e);
                // Continue processing more packets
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
    connection_id: String,
    last_activity: std::time::Instant,
}

impl<T> VpnConnection<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(stream: T) -> Self {
        // Generate a unique connection ID
        let id = format!("conn_{}", rand::random::<u32>());
        
        Self {
            stream,
            tunnel: VpnTunnel::new(100), // Buffer size of 100 packets
            connection_id: id,
            last_activity: std::time::Instant::now(),
        }
    }
    
    /// Get the connection ID
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }
    
    /// Get the time since last activity
    pub fn idle_duration(&self) -> std::time::Duration {
        self.last_activity.elapsed()
    }
    
    /// Update the last activity timestamp
    fn update_activity_timestamp(&mut self) {
        self.last_activity = std::time::Instant::now();
    }
    
    pub async fn start(&mut self) -> Result<(), TunnelError> {
        let (mut read_half, mut write_half) = tokio::io::split(&mut self.stream);
        
        // Create packet channels for bidirectional communication
        let tunnel_sender = self.tunnel.sender();
        let tunnel_receiver = std::mem::take(self.tunnel.receiver());  // Take ownership instead of cloning
        let stats = self.tunnel.stats();
        let connection_id = self.connection_id.clone();
        
        // Create a heartbeat channel for detecting connection timeouts
        let (heartbeat_tx, mut heartbeat_rx) = mpsc::channel::<()>(1);
        
        // Setup shutdown channel
        let shutdown_rx = self.tunnel.setup_shutdown();
        
        // Spawn task to read from network and write to tunnel
        let read_task = tokio::spawn(async move {
            let mut buffer = BytesMut::with_capacity(MAX_PACKET_SIZE);
            let mut consecutive_errors = 0;
            
            loop {
                let bytes_read = match read_half.read_buf(&mut buffer).await {
                    Ok(n) => {
                        // Reset error counter on successful read
                        consecutive_errors = 0;
                        n
                    },
                    Err(e) => {
                        consecutive_errors += 1;
                        error!(
                            connection_id = %connection_id,
                            "Error reading from network: {} (consecutive errors: {})", 
                            e, consecutive_errors
                        );
                        
                        // If we have too many consecutive errors, fail the connection
                        if consecutive_errors > 5 {
                            return Err(TunnelError::IoError(e));
                        }
                        
                        // Otherwise, retry after a short delay
                        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                
                // Send a heartbeat to indicate activity
                let _ = heartbeat_tx.send(()).await;
                
                if bytes_read == 0 {
                    info!(connection_id = %connection_id, "Connection closed by peer");
                    return Ok(());
                }
                
                // Process received data
                match VpnPacket::decode(buffer.split()) {
                    Ok(packet) => {
                        // Update statistics
                        {
                            let mut stats_write = stats.write().await;
                            stats_write.packets_received += 1;
                            stats_write.bytes_received += bytes_read as u64;
                            
                            // Track IPv4/IPv6 statistics
                            match packet.source_ip {
                                std::net::IpAddr::V4(_) => stats_write.ipv4_packets += 1,
                                std::net::IpAddr::V6(_) => stats_write.ipv6_packets += 1,
                            }
                        }
                        
                        debug!(
                            connection_id = %connection_id,
                            src = %packet.source_ip,
                            dst = %packet.destination_ip,
                            protocol = packet.protocol,
                            "Network -> Tunnel packet"
                        );
                        
                        if let Err(e) = tunnel_sender.send(packet).await {
                            error!(
                                connection_id = %connection_id,
                                "Failed to forward packet to tunnel: {}", e
                            );
                            return Err(TunnelError::ChannelError(e.to_string()));
                        }
                    }
                    Err(e) => {
                        warn!(
                            connection_id = %connection_id,
                            "Failed to decode packet: {}", e
                        );
                        
                        // Update error stats
                        let mut stats_write = stats.write().await;
                        stats_write.errors += 1;
                        
                        // Continue trying to read more packets
                    }
                }
            }
        });
        
        // Spawn task to read from tunnel and write to network
        let stats_clone = stats.clone();
        let connection_id_clone = connection_id.clone();
        let write_task = tokio::spawn(async move {
            let mut consecutive_errors = 0;
            
            while let Some(packet) = tunnel_receiver.recv().await {
                // Send a heartbeat to indicate activity
                let _ = heartbeat_tx.send(()).await;
                
                match packet.encode() {
                    Ok(encoded) => {
                        debug!(
                            connection_id = %connection_id_clone,
                            src = %packet.source_ip,
                            dst = %packet.destination_ip,
                            protocol = packet.protocol,
                            "Tunnel -> Network packet"
                        );
                        
                        // Update statistics before writing
                        let bytes_len = encoded.len();
                        {
                            let mut stats_write = stats_clone.write().await;
                            stats_write.packets_sent += 1;
                            stats_write.bytes_sent += bytes_len as u64;
                        }
                        
                        if let Err(e) = write_half.write_all(&encoded).await {
                            consecutive_errors += 1;
                            error!(
                                connection_id = %connection_id_clone,
                                "Error writing to network: {} (consecutive errors: {})", 
                                e, consecutive_errors
                            );
                            
                            // If we have too many consecutive errors, fail the connection
                            if consecutive_errors > 5 {
                                return Err(TunnelError::IoError(e));
                            }
                            
                            // Otherwise continue with next packet
                            continue;
                        }
                        
                        // Reset error counter on successful write
                        consecutive_errors = 0;
                    }
                    Err(e) => {
                        warn!(
                            connection_id = %connection_id_clone,
                            "Failed to encode packet: {}", e
                        );
                        
                        // Update error stats
                        let mut stats_write = stats_clone.write().await;
                        stats_write.errors += 1;
                    }
                }
            }
            
            info!(connection_id = %connection_id_clone, "Tunnel closed, stopping network writer");
            Ok(())
        });
        
        // Setup a connection monitor task
        let connection_id_clone = connection_id.clone();
        let monitor_task = tokio::spawn(async move {
            let idle_timeout = std::time::Duration::from_secs(300); // 5 minutes timeout
            let mut shutdown_rx = shutdown_rx;
            
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(idle_timeout) => {
                        error!(
                            connection_id = %connection_id_clone,
                            "Connection timed out after {} seconds of inactivity", 
                            idle_timeout.as_secs()
                        );
                        return Err(TunnelError::ConfigError("Connection timed out".to_string()));
                    }
                    _ = heartbeat_rx.recv() => {
                        // Activity detected, reset the timer
                        continue;
                    }
                    _ = shutdown_rx.recv() => {
                        info!(connection_id = %connection_id_clone, "Connection shutdown requested");
                        return Ok(());
                    }
                }
            }
        });
        
        // Wait for any task to complete (which means either success or error)
        tokio::select! {
            read_result = read_task => {
                self.update_activity_timestamp();
                read_result.unwrap_or_else(|e| {
                    error!(
                        connection_id = %self.connection_id,
                        "Read task panicked: {}", e
                    );
                    Err(TunnelError::IoError(io::Error::new(io::ErrorKind::Other, "Read task failed")))
                })
            }
            write_result = write_task => {
                self.update_activity_timestamp();
                write_result.unwrap_or_else(|e| {
                    error!(
                        connection_id = %self.connection_id,
                        "Write task panicked: {}", e
                    );
                    Err(TunnelError::IoError(io::Error::new(io::ErrorKind::Other, "Write task failed")))
                })
            }
            monitor_result = monitor_task => {
                monitor_result.unwrap_or_else(|e| {
                    error!(
                        connection_id = %self.connection_id,
                        "Monitor task panicked: {}", e
                    );
                    Err(TunnelError::IoError(io::Error::new(io::ErrorKind::Other, "Monitor task failed")))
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
    
    /// Try to shut down the connection gracefully
    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        self.tunnel.shutdown().await
    }
}

// The maximum packet size for VPN packets
const MAX_PACKET_SIZE: usize = 1500;
