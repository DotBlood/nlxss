use crate::server::noise::{encrypt_data, ObfuscationHeader};
use rand::{rngs::OsRng, Rng, RngCore};
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration};
use tokio_rustls::server::TlsStream;

use std::io;
use tracing::{error, info, warn};

#[cfg(target_os = "linux")]
use tun_tap::{Iface, Mode};

use crate::core::crypto::{NoiseWrapper, CryptoError};
use crate::core::obfuscation::ObfuscationHeader;

pub type SharedWriter = Arc<Mutex<WriteHalf<TlsStream<TcpStream>>>>;
pub type SharedNoise = Arc<Mutex<snow::TransportState>>;

pub async fn send_noise(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut noise_data = vec![0u8; OsRng.gen_range(100..1000)];
    OsRng.fill_bytes(&mut noise_data);
    let mut noise_packet = b"NOISE".to_vec();
    noise_packet.extend_from_slice(&noise_data);
    
    let encrypted_noise = {
        let mut noise = noise_state.lock().await;
        encrypt_data(
            &mut noise, 
            &noise_packet, 
            ObfuscationHeader::ServerHttp1
        )?
    };
    
    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_noise).await?;
        stream_writer.flush().await?;
    }
    
    sleep(Duration::from_millis(OsRng.gen_range(10..100))).await;
    Ok(())
}

pub async fn send_empty_packet(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
) -> Result<(), Box<dyn std::error::Error>> {
    let empty_packet = b"EMPTY".to_vec();
    let encrypted_empty = {
        let mut noise = noise_state.lock().await;
        encrypt_data(
            &mut noise, 
            &empty_packet, 
            ObfuscationHeader::ServerHttp1
        )?
    };
    
    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_empty).await?;
        stream_writer.flush().await?;
    }
    
    sleep(Duration::from_millis(OsRng.gen_range(50..200))).await;
    Ok(())
}

pub async fn send_command(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
    command: &crate::server::types::ServerCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let command_bytes = bincode::serialize(command)?;
    let mut command_packet = b"COMMAND".to_vec();
    command_packet.extend_from_slice(&command_bytes);
    
    let encrypted_command = {
        let mut noise = noise_state.lock().await;
        encrypt_data(
            &mut noise, 
            &command_packet, 
            ObfuscationHeader::ServerHttp1
        )?
    };
    
    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_command).await?;
        stream_writer.flush().await?;
    }
    Ok(())
}

pub async fn send_response(
    writer: &SharedWriter,
    noise_state: &SharedNoise,
    response_data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let encrypted_response = {
        let mut noise = noise_state.lock().await;
        encrypt_data(
            &mut noise,
            response_data,
            ObfuscationHeader::ServerHttp1, // Use enum for header type
        )?
    };
    {
        let mut stream_writer = writer.lock().await;
        stream_writer.write_all(&encrypted_response).await?;
        stream_writer.flush().await?;
    }
    sleep(Duration::from_millis(OsRng.gen_range(10..50))).await;
    Ok(())
}

/// Interface encapsulating platform-specific TUN/TAP functionality
pub struct TunInterface {
    #[cfg(target_os = "linux")]
    tun: Arc<Mutex<Iface>>,
    
    #[cfg(target_os = "windows")]
    tun: Arc<Mutex<crate::server::net::tunnel::TunDevice>>,
    
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    _placeholder: (), // Placeholder for unsupported platforms
    
    name: String,
    mtu: u16,
}

impl TunInterface {
    /// Create a new TUN interface with the given name and MTU
    pub async fn new(name: &str, mtu: u16) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let tun = Iface::new(name, Mode::Tun)?;
            info!("Created TUN interface: {}", tun.name());
            
            // Set MTU if needed using external command
            if mtu > 0 {
                use std::process::Command;
                let output = Command::new("ip")
                    .args(&["link", "set", "dev", tun.name(), "mtu", &mtu.to_string()])
                    .output()?;
                
                if !output.status.success() {
                    let error = String::from_utf8_lossy(&output.stderr);
                    warn!("Failed to set MTU on {}: {}", tun.name(), error);
                } else {
                    info!("Set MTU {} on interface {}", mtu, tun.name());
                }
            }
            
            Ok(Self {
                tun: Arc::new(Mutex::new(tun)),
                name: tun.name().to_string(),
                mtu,
            })
        }
        
        #[cfg(target_os = "windows")]
        {
            match crate::server::net::tunnel::TunDevice::new(name) {
                Ok(tun) => {
                    info!("Created Windows TUN interface: {}", name);
                    
                    // Set MTU if needed (would need to use netsh or similar)
                    if mtu > 0 {
                        use std::process::Command;
                        let output = Command::new("netsh")
                            .args(&["interface", "ipv4", "set", "subinterface", name, 
                                  "mtu", &mtu.to_string(), "store=persistent"])
                            .output()?;
                        
                        if !output.status.success() {
                            let error = String::from_utf8_lossy(&output.stderr);
                            warn!("Failed to set MTU on {}: {}", name, error);
                        } else {
                            info!("Set MTU {} on interface {}", mtu, name);
                        }
                    }
                    
                    Ok(Self {
                        tun: Arc::new(Mutex::new(tun)),
                        name: name.to_string(),
                        mtu,
                    })
                },
                Err(e) => {
                    Err(io::Error::new(io::ErrorKind::Other, format!("Failed to create Windows TUN device: {}", e)))
                }
            }
        }
        
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            warn!("TUN interface creation not supported on this platform");
            Ok(Self {
                _placeholder: (),
                name: name.to_string(),
                mtu,
            })
        }
    }
    
    /// Read a packet from the TUN interface
    pub async fn read_packet(&self) -> io::Result<Vec<u8>> {
        #[cfg(target_os = "linux")]
        {
            let mut tun = self.tun.lock().await;
            let mut buffer = vec![0u8; self.mtu as usize];
            
            match tun.recv(&mut buffer) {
                Ok(size) => {
                    buffer.truncate(size);
                    Ok(buffer)
                },
                Err(e) => {
                    error!("Error reading from TUN interface: {}", e);
                    Err(e)
                }
            }
        }
        
        #[cfg(target_os = "windows")]
        {
            let mut tun = self.tun.lock().await;
            match tun.read_packet() {
                Ok(bytes) => Ok(bytes.to_vec()),
                Err(e) => {
                    error!("Error reading from Windows TUN interface: {}", e);
                    Err(io::Error::new(io::ErrorKind::Other, format!("TUN read error: {}", e)))
                }
            }
        }
        
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "TUN interface not supported on this platform"))
        }
    }
    
    /// Write a packet to the TUN interface
    pub async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let mut tun = self.tun.lock().await;
            match tun.send(packet) {
                Ok(size) => Ok(size),
                Err(e) => {
                    error!("Error writing to TUN interface: {}", e);
                    Err(e)
                }
            }
        }
        
        #[cfg(target_os = "windows")]
        {
            use bytes::Bytes;
            use crate::server::net::packet::VpnPacket;
            
            let mut tun = self.tun.lock().await;
            
            // Create a VPN packet from the raw bytes
            // This is a bit inefficient but allows us to use the existing API
            match VpnPacket::from_tun_packet(packet) {
                Ok(vpn_packet) => {
                    match tun.write_packet(&vpn_packet) {
                        Ok(size) => Ok(size),
                        Err(e) => {
                            error!("Error writing to Windows TUN interface: {}", e);
                            Err(io::Error::new(io::ErrorKind::Other, format!("TUN write error: {}", e)))
                        }
                    }
                },
                Err(e) => {
                    error!("Error parsing packet for Windows TUN write: {}", e);
                    Err(io::Error::new(io::ErrorKind::InvalidData, format!("Invalid packet: {}", e)))
                }
            }
        }
        
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "TUN interface not supported on this platform"))
        }
    }
    
    /// Get the name of the interface
    pub fn name(&self) -> &str {
        &self.name
    }
    
    /// Get the MTU of the interface
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}
