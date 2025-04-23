# Todo List for Decentralized VPN Protocol Implementation

This document outlines the step-by-step tasks required to implement a decentralized VPN protocol, starting with the core **Client → Bridge → Server** chain and progressing to the **Client ↔ Client** P2P mode. The tasks are prioritized to ensure a working prototype with onion routing, multi-layer encryption, DHT integration, and robust security.

## 1. Core Implementation: Client → Bridge → Server

### 1.1. Setup and Dependencies

- [ ] **Add dependencies to `Cargo.toml`**:
  - `tokio` (async I/O).
  - `tun` (TUN interface).
  - `aes-gcm` (AES-256-GCM encryption).
  - `x25519-dalek` (Curve25519 key exchange).
  - `ring` (Poly1305 MAC).
  - `libp2p` (Kademlia DHT and P2P networking).
  - `bytes` (buffer manipulation).
  - `uuid` (UUID generation).
  - `rand` (random number generation).
- [ ] **Configure project structure**:
  - Create modules: `client`, `bridge`, `server`, `protocol`, `crypto`, `dht`.
  - Set up logging with `log` and `env_logger` (disabled in production for zero-log policy).

### 1.2. Protocol Implementation

- [ ] **Implement packet structure**:
  - Define `Packet` struct with fields: `version`, `type`, `session_id`, `length`, `flags`, `nonce`, `options`, `payload`, `mac`.
  - Write parser for headers (handle `Auth`, `DataTCP`, `DataUDP`, `Control`, `Ack`, `Error`, `Ping`, `Shutdown`).
  - Ensure backward compatibility (ignore unknown options, reserved fields).
- [ ] **Implement encryption**:
  - Create `Crypto` module for AES-256-GCM encryption/decryption.
  - Integrate Poly1305 for MAC generation/verification.
  - Implement Curve25519 key exchange for session keys.
- [ ] **Implement onion routing**:
  - Write logic for multi-layer encryption:
    - Client encrypts 3 layers (Server, Bridge, content).
    - Bridge decrypts one layer, forwards to Server.
    - Server decrypts final layer, processes payload.
  - Handle reverse path (encrypt responses in reverse order).

### 1.3. VPN Client

- [ ] **TUN interface setup**:
  - Initialize TUN interface using `tun` crate.
  - Configure routing to intercept IP packets (system-specific: Linux `ip`, Windows Wintun).
- [ ] **DHT integration**:
  - Connect to Kademlia DHT via `libp2p`.
  - Register client with UUID, public key, and timestamp.
  - Query DHT for available Bridge and Server nodes (filter by `Reputation Score`).
- [ ] **Session establishment**:
  - Send `Auth` packet (`0x01`) to Bridge and Server with UUID, public key, and Proof-of-Work.
  - Perform Curve25519 key exchange to establish session keys.
  - Store `Session ID` and keys in memory.
- [ ] **Traffic handling**:
  - Read IP packets from TUN.
  - Create `DataTCP`/`DataUDP` packets with 3-layer encryption.
  - Send packets to Bridge via UDP.
  - Receive responses, decrypt, and write to TUN.
- [ ] **Session termination**:
  - Send `Control` packet (`0x04`) to terminate session.
  - Remove UUID and keys from DHT.

### 1.4. VPN Bridge

- [ ] **DHT registration**:
  - Register as Bridge in DHT with UUID, public key, and `Capabilities` (Bridge flag).
  - Periodically update timestamp to avoid expiration.
- [ ] **Packet processing**:
  - Receive UDP packets, parse headers, verify MAC.
  - Handle `Auth` packets: validate PoW, establish session key.
  - Handle `DataTCP`/`DataUDP`: decrypt one layer, extract next node address, forward to Server.
- [ ] **Reverse path**:
  - Receive responses from Server, re-encrypt, and send to Client.
- [ ] **Session cleanup**:
  - Remove session data on `Control` packet or timeout (30 minutes).

### 1.5. VPN Server

- [ ] **DHT registration**:
  - Register as Server in DHT with UUID, public key, and `Capabilities` (Server flag).
- [ ] **Packet processing**:
  - Receive packets from Bridge, parse headers, verify MAC.
  - Handle `Auth` packets: validate PoW, establish session key.
  - Handle `DataTCP`/`DataUDP`: decrypt final layer, extract IP packet.
- [ ] **Internet interaction**:
  - Send IP packets to the internet via system socket.
  - Receive responses, encrypt with 2 layers (for Bridge, Client), send back.
- [ ] **Session cleanup**:
  - Remove session data on `Control` packet or timeout (1 hour).

### 1.6. Security Features

- [ ] **Proof-of-Work**:
  - Implement PoW for `Auth` packets (e.g., find `nonce` where `hash(UUID + nonce)` starts with N zeros).
  - Verify PoW on Bridge and Server.
- [ ] **Rate limiting**:
  - Limit packets per second per IP (e.g., 1000 packets/s) using `tokio::time::throttle`.
- [ ] **Dummy traffic**:
  - Send `Ping` packets (`0x07`) with random delays to mask activity.
- [ ] **Obfuscation**:
  - Encapsulate packets in HTTPS-like format (port 443, TLS-like headers).
  - Randomize packet sizes with padding.

### 1.7. Testing

- [ ] **Unit tests**:
  - Test packet parsing, encryption/decryption, and MAC verification.
  - Test key exchange and session establishment.
- [ ] **Integration tests**:
  - Set up local network with 1 Client, 1 Bridge, 1 Server.
  - Verify TCP/UDP traffic forwarding.
  - Test session termination and DHT cleanup.
- [ ] **Security tests**:
  - Simulate DDoS (high packet rate).
  - Simulate Sybil attack (register multiple fake nodes).
  - Verify zero-log policy (no data persists after session).

## 2. P2P Implementation: Client ↔ Client

### 2.1. P2P Mode Overview

- Enable clients to act as Bridge or Server when primary servers are unavailable.
- Example path: Client1 → Client2 (Bridge) → Client3 (Server) → Internet.
- Ensure Client2 cannot decrypt Client1’s traffic, and vice versa.

### 2.2. DHT Enhancements

- [ ] **Extend DHT schema**:
  - Add `Capabilities` field to indicate if client can act as Bridge or Server.
  - Update `Reputation Score` based on successful sessions.
- [ ] **Dynamic role assignment**:
  - Allow clients to advertise Bridge/Server capabilities when servers are down.
  - Query DHT for clients with high reputation and appropriate capabilities.
- [ ] **Expiration handling**:
  - Remove client records after 30 minutes of inactivity.
  - Allow clients to re-register with new capabilities.

### 2.3. P2P Session Establishment

- [ ] **Client discovery**:
  - Client1 queries DHT for Client2 (Bridge) and Client3 (Server).
  - Prefer nodes with high `Reputation Score` and recent timestamps.
- [ ] **Session setup**:
  - Send `Auth` packets to Client2 and Client3, establishing session keys.
  - Use same onion routing as in core mode (3-layer encryption).
- [ ] **Role switching**:
  - Allow Client2 to switch to Bridge mode dynamically (listen on UDP port).
  - Allow Client3 to switch to Server mode (forward traffic to internet).

### 2.4. Traffic Handling

- [ ] **Forwarding**:
  - Client2 (Bridge) decrypts one layer, forwards to Client3.
  - Client3 (Server) decrypts final layer, sends to internet.
- [ ] **Reverse path**:
  - Client3 encrypts responses, sends to Client2.
  - Client2 re-encrypts, sends to Client1.
- [ ] **Security**:
  - Ensure Client2 cannot access Client1’s payload (onion routing).
  - Protect Client3’s responses from Client2 (reverse encryption).
  - Use same headers (`DataTCP`, `DataUDP`) for consistency.

### 2.5. Security in P2P

- [ ] **Anonymity**:
  - Client2 sees only encrypted payload and next node address.
  - Client3 sees only final payload, not Client1’s identity.
- [ ] **Reputation system**:
  - Increment `Reputation Score` for successful P2P sessions.
  - Penalize nodes for failed sessions (e.g., dropped packets).
- [ ] **Rate limiting**:
  - Apply same rate limits as in core mode to prevent abuse.
- [ ] **Proof-of-Work**:
  - Require PoW for P2P `Auth` packets to deter malicious clients.

### 2.6. Testing

- [ ] **P2P network setup**:
  - Simulate network with 5 clients, 2 acting as Bridge/Server.
  - Test TCP/UDP traffic through P2P path.
- [ ] **Security tests**:
  - Verify Client2 cannot decrypt Client1’s traffic.
  - Simulate malicious Client2 dropping packets, ensure Client1 switches paths.
- [ ] **Resilience tests**:
  - Disable primary servers, verify automatic switch to P2P mode.
  - Test DHT cleanup in P2P mode.

## 3. Emergency Shutdown

- [ ] **Implement `Shutdown` packet (`0x08`)**:
  - Define packet with `Signature` (Ed25519), `Timestamp`, `Sequence Number`.
  - Embed creator’s public key in all nodes.
- [ ] **Propagation**:
  - Broadcast `Shutdown` via P2P gossip protocol (using `libp2p`).
  - Store in DHT under `shutdown` key with 24-hour TTL.
- [ ] **Verification**:
  - Nodes verify signature, timestamp, and sequence number.
  - Reject invalid or outdated `Shutdown` packets.
- [ ] **Action**:
  - Nodes stop processing traffic and exit gracefully.
- [ ] **Testing**:
  - Simulate zero-day attack, broadcast `Shutdown`.
  - Verify all nodes (core and P2P) terminate correctly.

## 4. Additional Features

- [ ] **Traffic obfuscation**:
  - Implement HTTPS-like encapsulation (TLS headers, port 443).
  - Add random padding to payloads.
- [ ] **Randomized timings**:
  - Send packets with random delays (10-50ms) to prevent timing analysis.
- [ ] **Code audit preparation**:
  - Structure code for open-source release.
  - Add documentation for security auditing.
- [ ] **Cross-platform support**:
  - Test TUN setup on Linux, Windows (Wintun), macOS (utun).
  - Ensure `libp2p` works across platforms.

## 5. Timeline

- **Weeks 1-2**: Setup, protocol implementation, encryption.
- **Weeks 3-4**: VPN Client with TUN and DHT integration.
- **Weeks 5-6**: VPN Bridge and Server implementation.
- **Weeks 7-8**: Security features (PoW, rate limiting, obfuscation).
- **Weeks 9-10**: P2P mode (Client ↔ Client).
- **Weeks 11-12**: Emergency shutdown, testing, and optimization.

## 6. Notes

- **Prioritize**: Start with Client to ensure core functionality (TUN, encryption, DHT).
- **Iterate**: Test each component before moving to P2P mode.
- **Security**: Regularly review code for zero-log compliance and vulnerabilities.
- **Dependencies**: Minimize external crates to reduce attack surface.
