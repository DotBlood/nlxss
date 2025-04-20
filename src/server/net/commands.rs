use bytes::{Bytes, BytesMut, Buf, BufMut};
use serde::{Serialize, Deserialize};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{self, Duration};
use thiserror::Error;
use tracing::{debug, error, info, trace, warn};

/// Command errors
#[derive(Debug, Error)]
pub enum CommandError {
    #[error("Command channel closed")]
    ChannelClosed,
    
    #[error("Invalid command format: {0}")]
    InvalidFormat(String),
    
    #[error("Command timeout")]
    Timeout,
    
    #[error("Rate limit exceeded")]
    RateLimited,
    
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    
    #[error("Channel error: {0}")]
    ChannelError(String),
    
    #[error("Authentication error: {0}")]
    AuthError(String),
    
    #[error("Command execution error: {0}")]
    ExecutionError(String),
}

/// Command types for client-server communication
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CommandType {
    /// Connect to a remote server
    Connect,
    
    /// Reconnect to an existing session
    Reconnect,
    
    /// Close a connection
    Close,
    
    /// Command succeeded
    Success,
    
    /// Command failed
    Error,
    
    /// Ping to keep connection alive
    Ping,
    
    /// Pong response to ping
    Pong,
}

/// Command data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Command {
    /// Command type
    pub command_type: CommandType,
    
    /// Command ID for matching requests and responses
    pub id: u32,
    
    /// Target address for connect/reconnect commands
    pub target: Option<String>,
    
    /// Error message for error commands
    pub error: Option<String>,
    
    /// Additional data for command
    pub data: Option<Bytes>,
}

impl Command {
    /// Create a new command
    pub fn new(command_type: CommandType, id: u32) -> Self {
        Self {
            command_type,
            id,
            target: None,
            error: None,
            data: None,
        }
    }
    
    /// Create a connect command
    pub fn connect(id: u32, target: String) -> Self {
        Self {
            command_type: CommandType::Connect,
            id,
            target: Some(target),
            error: None,
            data: None,
        }
    }
    
    /// Create a reconnect command
    pub fn reconnect(id: u32, target: String) -> Self {
        Self {
            command_type: CommandType::Reconnect,
            id,
            target: Some(target),
            error: None,
            data: None,
        }
    }
    
    /// Create a close command
    pub fn close(id: u32) -> Self {
        Self {
            command_type: CommandType::Close,
            id,
            target: None,
            error: None,
            data: None,
        }
    }
    
    /// Create a success command
    pub fn success(id: u32) -> Self {
        Self {
            command_type: CommandType::Success,
            id,
            target: None,
            error: None,
            data: None,
        }
    }
    
    /// Create an error command
    pub fn error(id: u32, message: String) -> Self {
        Self {
            command_type: CommandType::Error,
            id,
            target: None,
            error: Some(message),
            data: None,
        }
    }
    
    /// Create a ping command
    pub fn ping(id: u32) -> Self {
        Self {
            command_type: CommandType::Ping,
            id,
            target: None,
            error: None,
            data: None,
        }
    }
    
    /// Create a pong command in response to a ping
    pub fn pong(id: u32) -> Self {
        Self {
            command_type: CommandType::Pong,
            id,
            target: None,
            error: None,
            data: None,
        }
    }
    
    /// Set command data
    pub fn with_data(mut self, data: Bytes) -> Self {
        self.data = Some(data);
        self
    }
    
    /// Serialize command to bytes
    pub fn to_bytes(&self) -> Result<Bytes, CommandError> {
        let serialized = bincode::serialize(self)
            .map_err(|e| CommandError::InvalidFormat(e.to_string()))?;
        
        Ok(Bytes::from(serialized))
    }
    
    /// Deserialize command from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommandError> {
        let command = bincode::deserialize(bytes)
            .map_err(|e| CommandError::InvalidFormat(e.to_string()))?;
        
        Ok(command)
    }
}

/// Command processor for managing command channels
pub struct CommandProcessor {
    sender: mpsc::Sender<Command>,
    receiver: Mutex<mpsc::Receiver<Command>>,
    next_id: Mutex<u32>,
    rate_limiter: Arc<RateLimiter>,
}

impl CommandProcessor {
    /// Create a new command processor with the specified buffer size
    pub fn new(buffer_size: usize) -> Self {
        let (sender, receiver) = mpsc::channel(buffer_size);
        
        Self {
            sender,
            receiver: Mutex::new(receiver),
            next_id: Mutex::new(0),
            rate_limiter: Arc::new(RateLimiter::new(10, Duration::from_secs(1))),
        }
    }
    
    /// Get the command sender
    pub fn sender(&self) -> mpsc::Sender<Command> {
        self.sender.clone()
    }
    
    /// Generate a new command ID
    pub async fn next_id(&self) -> u32 {
        let mut id = self.next_id.lock().await;
        *id = id.wrapping_add(1);
        *id
    }
    
    /// Send a command with rate limiting
    pub async fn send_command(&self, command: Command) -> Result<(), CommandError> {
        // Check rate limit
        if !self.rate_limiter.allow().await {
            return Err(CommandError::RateLimited);
        }
        
        // Send command
        self.sender.send(command)
            .await
            .map_err(|_| CommandError::ChannelClosed)
    }
    
    /// Receive a command with timeout
    pub async fn receive_command(&self, timeout_duration: Duration) -> Result<Command, CommandError> {
        let mut receiver = self.receiver.lock().await;
        
        // Wait for command with timeout
        let command = time::timeout(timeout_duration, receiver.recv())
            .await
            .map_err(|_| CommandError::Timeout)?
            .ok_or(CommandError::ChannelClosed)?;
        
        Ok(command)
    }
    
    /// Send a connect command and wait for response
    pub async fn connect(&self, target: String, timeout_duration: Duration) -> Result<(), CommandError> {
        // Generate command ID
        let id = self.next_id().await;
        
        // Send connect command
        let command = Command::connect(id, target);
        self.send_command(command).await?;
        
        // Wait for response
        let response = self.receive_command(timeout_duration).await?;
        
        // Check response
        if response.id != id {
            return Err(CommandError::InvalidFormat("Mismatched command ID".into()));
        }
        
        match response.command_type {
            CommandType::Success => Ok(()),
            CommandType::Error => Err(CommandError::InvalidFormat(
                response.error.unwrap_or_else(|| "Unknown error".into())
            )),
            _ => Err(CommandError::InvalidFormat("Unexpected response type".into())),
        }
    }
    
    /// Send a reconnect command and wait for response
    pub async fn reconnect(&self, target: String, timeout_duration: Duration) -> Result<(), CommandError> {
        // Generate command ID
        let id = self.next_id().await;
        
        // Send reconnect command
        let command = Command::reconnect(id, target);
        self.send_command(command).await?;
        
        // Wait for response
        let response = self.receive_command(timeout_duration).await?;
        
        // Check response
        if response.id != id {
            return Err(CommandError::InvalidFormat("Mismatched command ID".into()));
        }
        
        match response.command_type {
            CommandType::Success => Ok(()),
            CommandType::Error => Err(CommandError::InvalidFormat(
                response.error.unwrap_or_else(|| "Unknown error".into())
            )),
            _ => Err(CommandError::InvalidFormat("Unexpected response type".into())),
        }
    }
    
    /// Send a close command
    pub async fn close(&self) -> Result<(), CommandError> {
        // Generate command ID
        let id = self.next_id().await;
        
        // Send close command
        let command = Command::close(id);
        self.send_command(command).await?;
        
        Ok(())
    }
    
    /// Send a ping and wait for pong
    pub async fn ping(&self, timeout_duration: Duration) -> Result<(), CommandError> {
        // Generate command ID
        let id = self.next_id().await;
        
        // Send ping command
        let command = Command::ping(id);
        self.send_command(command).await?;
        
        // Wait for response
        let response = self.receive_command(timeout_duration).await?;
        
        // Check response
        if response.id != id || response.command_type != CommandType::Pong {
            return Err(CommandError::InvalidFormat("Invalid ping response".into()));
        }
        
        Ok(())
    }
    
    /// Start a ping loop to keep the connection alive
    pub fn start_ping_loop(self: Arc<Self>, interval: Duration) {
        tokio::spawn(async move {
            let mut interval_timer = time::interval(interval);
            
            loop {
                interval_timer.tick().await;
                
                match self.ping(Duration::from_secs(5)).await {
                    Ok(_) => trace!("Ping successful"),
                    Err(e) => {
                        error!("Ping failed: {}", e);
                        break;
                    }
                }
            }
        });
    }
}

/// Simple rate limiter for commands
struct RateLimiter {
    limit: usize,
    interval: Duration,
    timestamps: Mutex<Vec<tokio::time::Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter
    pub fn new(limit: usize, interval: Duration) -> Self {
        Self {
            limit,
            interval,
            timestamps: Mutex::new(Vec::with_capacity(limit)),
        }
    }
    
    /// Check if an action is allowed by the rate limiter
    pub async fn allow(&self) -> bool {
        let now = tokio::time::Instant::now();
        let mut timestamps = self.timestamps.lock().await;
        
        // Remove expired timestamps
        timestamps.retain(|&t| now - t < self.interval);
        
        // Check if under the limit
        if timestamps.len() < self.limit {
            timestamps.push(now);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_command_serialization() {
        let cmd1 = Command::connect(1, "192.168.1.1:8080".to_string());
        let bytes = cmd1.to_bytes().unwrap();
        let cmd2 = Command::from_bytes(&bytes).unwrap();
        
        assert_eq!(cmd1.command_type, cmd2.command_type);
        assert_eq!(cmd1.id, cmd2.id);
        assert_eq!(cmd1.target, cmd2.target);
    }
    
    #[tokio::test]
    async fn test_rate_limiter() {
        let limiter = RateLimiter::new(3, Duration::from_secs(1));
        
        // First three should be allowed
        assert!(limiter.allow().await);
        assert!(limiter.allow().await);
        assert!(limiter.allow().await);
        
        // Fourth should be denied
        assert!(!limiter.allow().await);
        
        // Wait for interval to pass
        tokio::time::sleep(Duration::from_secs(1)).await;
        
        // Should be allowed again
        assert!(limiter.allow().await);
    }
    
    #[tokio::test]
    async fn test_command_processor() {
        let processor = CommandProcessor::new(10);
        let id = processor.next_id().await;
        
        // Create and send a command
        let cmd = Command::connect(id, "test".to_string());
        processor.send_command(cmd.clone()).await.unwrap();
        
        // Receive the command
        let received = processor.receive_command(Duration::from_secs(1)).await.unwrap();
        
        assert_eq!(received.command_type, cmd.command_type);
        assert_eq!(received.id, cmd.id);
        assert_eq!(received.target, cmd.target);
    }
}