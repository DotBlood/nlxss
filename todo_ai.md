# Optimized Todo List for Decentralized VPN Protocol (nlxss)

This Todo list outlines the tasks required to implement a decentralized VPN protocol with onion routing, P2P support, and robust security. The list is optimized for clarity, prioritization, and alignment with project goals: confidentiality, zero-log policy, resilience, and attack resistance. Tasks are grouped by module and stage, with completed tasks marked and future tasks detailed.

## Project Status

- **Completed**:
  - Project setup with core dependencies.
  - Basic crypto module (`utils/crypto`) with encryption, key exchange, and MAC.
  - Initial DHT module (`utils/dht`) with structure and bootstrap functionality.
- **In Progress**:
  - Enhancing DHT for registration, search, and messaging.
- **Next Priorities**:
  - Packet headers (`utils/headers`).
  - Network handling (`utils/net`).
  - Client TUN interface and session logic.

## 1. Core Modules

### 1.1. Project Setup

- \[x\] Initialize project structure (`client`, `bridge`, `server`, `utils`).
- \[x\] Add dependencies to `Cargo.toml`:
  - `tokio` (async I/O).
  - `tun` (TUN interface).
  - `aes-gcm` (AES-256-GCM).
  - `x25519-dalek` (Curve25519).
  - `ring` (Poly1305).
  - `libp2p = "0.55.0"` (Kademlia, TCP, noise, yamux).
  - `bytes`, `uuid`, `serde`, `chrono`, `futures`.
- \[x\] Configure logging (`log`, `env_logger`) for development, disabled in production.

### 1.2. Crypto Module (`utils/crypto`)

- \[x\] Implement AES-256-GCM encryption/decryption.
- \[x\] Implement Curve25519 key exchange for session keys.
- \[x\] Implement Poly1305 MAC for packet integrity.
- \[ \] Add Proof-of-Work (PoW) function (e.g., hash-based challenge).
- \[ \] Write unit tests for crypto functions.
- \[ \] Optimize for performance (e.g., minimize allocations).

### 1.3. DHT Module (`utils/dht`)

- \[x\] Create initial `Dht` structure with `Swarm` and Kademlia (`libp2p 0.55.0`).
- \[x\] Implement `NodeInfo` struct (UUID, public key, reputation, timestamp, capabilities).
- \[x\] Implement bootstrap and peer addition (`add_bootstrap_node`, `bootstrap`).
- \[ \] Complete registration and role announcement:
  - \[ \] Store `NodeInfo` under `PeerId`-based key.
  - \[ \] Announce roles (`vpn-bridge`, `vpn-server`) via `start_providing`.
- \[ \] Implement node search:
  - \[ \] Query providers for `vpn-bridge` and `vpn-server`.
  - \[ \] Retrieve `NodeInfo` for found peers.
  - \[ \] Filter by `capabilities` and `reputation_score`.
- \[ \] Implement messaging via DHT:
  - \[ \] Store small messages (e.g., `Auth` metadata) under unique keys.
  - \[ \] Retrieve messages with timeout (30 seconds).
- \[ \] Add cleanup logic:
  - \[ \] Remove records after TTL (30 minutes for clients, 1 hour for servers).
  - \[ \] Handle explicit removal (`Control` packet).
- \[ \] Add PoW verification for registration.
- \[ \] Write unit tests for DHT operations.
- \[ \] Test DHT in a multi-node setup (local network).

### 1.4. Headers Module (`utils/headers`)

- \[ \] Define packet structure:
  - Fields: `version`, `type`, `session_id`, `length`, `flags`, `nonce`, `options`, `reserved`.
  - Types: `Auth` (`0x01`), `DataTCP` (`0x02`), `DataUDP` (`0x03`), `Control` (`0x04`), `Ack` (`0x05`), `Error` (`0x06`), `Ping` (`0x07`), `Shutdown` (`0x08`).
- \[ \] Implement parser and serializer:
  - Handle variable-length `options` (e.g., address, port).
  - Validate `nonce` and `mac`.
- \[ \] Ensure backward compatibility (ignore unknown options).
- \[ \] Write unit tests for parsing/serialization.

### 1.5. Network Module (`utils/net`)

- \[ \] Implement UDP transport for packet exchange.
- \[ \] Add TCP fallback for restrictive networks.
- \[ \] Handle connection timeouts and retries.
- \[ \] Implement rate limiting (e.g., 1000 packets/s per IP).
- \[ \] Add HTTPS-like obfuscation (port 443, TLS-like headers).
- \[ \] Write unit tests for network operations.

## 2. Core Components

### 2.1. VPN Client

- \[ \] **TUN Interface**:
  - Initialize TUN (`tun` crate for Linux, Wintun for Windows).
  - Configure routing to intercept IP packets.
- \[ \] **DHT Integration**:
  - Register client with `NodeInfo` (no Bridge/Server capabilities).
  - Query DHT for Bridge and Server nodes (prefer high `reputation_score`).
- \[ \] **Session Establishment**:
  - Send `Auth` packet (`0x01`) with UUID, public key, PoW.
  - Perform Curve25519 key exchange for session keys.
  - Store `Session ID` and keys in memory.
- \[ \] **Onion Encryption**:
  - Encrypt packets in 3 layers (Server, Bridge, content).
  - Use `utils/crypto` for AES-256-GCM and Poly1305.
- \[ \] **Traffic Handling**:
  - Read IP packets from TUN, create `DataTCP`/`DataUDP` packets.
  - Send to Bridge via UDP.
  - Receive responses, decrypt, write to TUN.
- \[ \] **Session Termination**:
  - Send `Control` packet (`0x04`) to end session.
  - Remove UUID from DHT.
- \[ \] Write integration tests for client functionality.

### 2.2. VPN Bridge

- \[ \] **DHT Registration**:
  - Register with `NodeInfo` (capabilities: `0x01` for Bridge).
  - Announce as `vpn-bridge` provider.
- \[ \] **Packet Processing**:
  - Receive UDP packets, parse headers (`utils/headers`).
  - Verify MAC and decrypt one layer (`utils/crypto`).
  - Forward to Server based on `options` (next node address).
- \[ \] **Reverse Path**:
  - Receive responses from Server, re-encrypt, send to Client.
- \[ \] **Session Management**:
  - Store session keys in memory.
  - Clean up on `Control` packet or timeout (30 minutes).
- \[ \] Write integration tests for bridge forwarding.

### 2.3. VPN Server

- \[ \] **DHT Registration**:
  - Register with `NodeInfo` (capabilities: `0x02` for Server).
  - Announce as `vpn-server` provider.
- \[ \] **Packet Processing**:
  - Receive packets from Bridge, parse headers.
  - Decrypt final layer, extract IP packet.
- \[ \] **Internet Interaction**:
  - Send IP packets to internet via system socket.
  - Receive responses, encrypt in 2 layers (Bridge, Client), send back.
- \[ \] **Session Management**:
  - Store session keys in memory.
  - Clean up on `Control` packet or timeout (1 hour).
- \[ \] Write integration tests for server internet forwarding.

## 3. Security Features

- \[ \] **Proof-of-Work**:
  - Implement PoW for `Auth` packets and DHT registration (e.g., hash with N leading zeros).
  - Verify PoW on Bridge, Server, and DHT.
- \[ \] **Rate Limiting**:
  - Limit packets per IP (`tokio::time::throttle`).
  - Apply to Client, Bridge, and Server.
- \[ \] **Dummy Traffic**:
  - Send `Ping` packets (`0x07`) with random delays (10-50ms).
  - Add random padding to payloads.
- \[ \] **Traffic Obfuscation**:
  - Encapsulate packets in HTTPS-like format (port 443).
  - Randomize packet sizes and timings.
- \[ \] Write security tests (DDoS, packet injection).

## 4. P2P Mode

- \[ \] **Extend DHT Schema**:
  - Add `Capabilities` for clients (Bridge: `0x01`, Server: `0x02`).
  - Update `Reputation Score` based on session success.
- \[ \] **Dynamic Role Switching**:
  - Allow clients to advertise Bridge/Server roles when servers are unavailable.
  - Update `NodeInfo` in DHT with new capabilities.
- \[ \] **P2P Session**:
  - Client1 queries DHT for Client2 (Bridge) and Client3 (Server).
  - Establish session with onion routing (same as core mode).
  - Handle traffic forwarding (Client1 → Client2 → Client3 → Internet).
- \[ \] **Security**:
  - Ensure Client2 cannot decrypt Client1’s payload.
  - Apply PoW and rate limiting in P2P mode.
- \[ \] Write integration tests for P2P mode.

## 5. Emergency Shutdown

- \[ \] **Implement** `Shutdown` **Packet**:
  - Define `0x08` packet with Ed25519 signature, timestamp, sequence number.
  - Embed creator’s public key in code.
- \[ \] **Propagation**:
  - Broadcast via P2P gossip protocol (`libp2p`).
  - Store in DHT under `shutdown` key (TTL: 24 hours).
- \[ \] **Verification**:
  - Nodes verify signature, timestamp, and sequence number.
  - Terminate on valid packet.
- \[ \] Write tests for shutdown propagation and node termination.

## 6. Testing

- \[ \] **Unit Tests**:
  - Crypto: encryption, key exchange, MAC.
  - Headers: parsing, serialization.
  - DHT: registration, search, cleanup.
  - Net: UDP/TCP handling, rate limiting.
- \[ \] **Integration Tests**:
  - Core chain: Client → Bridge → Server (TCP/UDP traffic).
  - P2P mode: Client1 → Client2 (Bridge) → Client3 (Server).
  - Session lifecycle (start, data transfer, termination).
- \[ \] **Security Tests**:
  - Simulate DDoS (high packet rate).
  - Simulate Sybil attack (multiple fake nodes).
  - Verify zero-log policy (no persistent data).
- \[ \] **Cross-Platform Tests**:
  - Test TUN on Linux, Windows (Wintun), macOS (utun).
  - Verify DHT and P2P on all platforms.

## 7. Documentation and Cleanup

- \[ \] Add inline comments for all modules.
- \[ \] Write README with architecture overview and setup instructions.
- \[ \] Document security guarantees (zero-log, onion routing).
- \[ \] Prepare code for open-source audit:
  - Remove unused dependencies.
  - Ensure consistent error handling.
- \[ \] Create API documentation with `cargo doc`.

## Timeline

- **Weeks 1-2**: Complete DHT module, headers, net module.
- **Weeks 3-4**: Client TUN, session, and encryption.
- **Weeks 5-6**: Bridge and Server implementation.
- **Weeks 7-8**: Security features (PoW, obfuscation).
- **Weeks 9-10**: P2P mode and emergency shutdown.
- **Weeks 11-12**: Comprehensive testing and documentation.

## Notes

- **Priorities**: Focus on DHT completion, then headers and client TUN for a minimal prototype.
- **Zero-Log**: Ensure no data persists after sessions (memory-only storage, DHT cleanup).
- **Security**: Integrate PoW and rate limiting early to prevent attack vectors.
- **Testing**: Test each module incrementally to catch issues early.
- **Dependencies**: Keep `libp2p 0.55.0` and minimize external crates.
