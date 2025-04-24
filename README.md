# nlxss - Decentralized VPN with I2P Integration

**nlxss** is a decentralized Virtual Private Network (VPN) protocol built to prioritize privacy, security, and resilience. By integrating the Invisible Internet Project (I2P) for anonymity, leveraging Rust for performance and safety, and employing advanced cryptographic techniques, `nlxss` ensures user traffic remains confidential and untraceable. Unlike traditional VPNs that rely on centralized servers, `nlxss` operates in a peer-to-peer (P2P) environment using a Kademlia-based Distributed Hash Table (DHT) for node discovery, making it resistant to censorship, single points of failure, and surveillance. Key features include:

- **Anonymity**: Multi-layered encryption and I2P integration ensure no single node knows both the source and destination of traffic.
- **Zero-Log Policy**: No user data is stored, protecting privacy even under scrutiny.
- **Decentralized Resilience**: Operates seamlessly in P2P mode without servers, adapting to network disruptions.
- **Security**: Protects against DDoS, Sybil attacks, and traffic analysis through Proof-of-Work (PoW), reputation systems, and cryptographic primitives like AES-256-GCM, X25519, and ElGamal.
- **User-Friendly Authentication**: Integrates Telegram-based authentication via a Tauri application for secure and accessible user onboarding.

Built in Rust, `nlxss` combines I2P's anonymity layer, a Kademlia DHT for node discovery, and modern cryptography to deliver a robust, scalable, and privacy-focused VPN solution.

## Table of Contents

- [Purpose and Vision](#purpose-and-vision)
- [Architecture](#architecture)
- [Technologies and Rationale](#technologies-and-rationale)
- [Onion Routing with I2P](#onion-routing-with-i2p)
- [Packet Format](#packet-format)
- [Kademlia DHT and P2P Mode](#kademlia-dht-and-p2p-mode)
- [Security Mechanisms](#security-mechanisms)
- [Telegram Authentication](#telegram-authentication)
- [Installation](#installation)
- [Usage](#usage)
- [Testing](#testing)
- [Contributing](#contributing)
- [License](#license)

## Purpose and Vision

The `nlxss` project aims to create a decentralized VPN that empowers users with unparalleled privacy and control over their internet traffic. Traditional VPNs rely on centralized servers, which can be censored, compromised, or forced to log user activity. By contrast, `nlxss` leverages a P2P architecture and I2P to eliminate single points of failure and ensure anonymity. The vision is to provide a censorship-resistant, privacy-first internet access solution that operates reliably even in adversarial environments.

**Why Decentralized?**

- **Censorship Resistance**: Centralized VPN servers can be blocked or seized by authorities. A P2P network distributes trust, making it nearly impossible to shut down.
- **Privacy**: No single entity can track user activity, as traffic is split across multiple nodes, each seeing only a fragment of the data.
- **Resilience**: The absence of central servers ensures the network remains operational during outages or attacks.

**Why I2P?**
I2P was chosen over alternatives like Tor because it is specifically designed for hidden services and P2P communication. Unlike Tor, which focuses on accessing the clearnet anonymously, I2P creates an isolated network where all nodes are peers, enhancing anonymity and reducing exposure to exit node vulnerabilities. I2P's SAM (Simple Anonymous Messaging) protocol also allows seamless integration with external applications like `nlxss`.

## Architecture

### Components

The `nlxss` protocol consists of three primary components, each implemented as a Rust crate within a Cargo workspace:

| Component | Role          | Description                                                                                         |
| --------- | ------------- | --------------------------------------------------------------------------------------------------- |
| Client    | User Endpoint | Captures user traffic via a TUN interface, initiates VPN connections, and manages I2P tunnels.      |
| Bridge    | Relay Node    | Relays encrypted traffic through I2P tunnels, decrypting one layer and forwarding to the next node. |
| Server    | Exit Node     | Decrypts the final layer of traffic and forwards it to the destination (internet or I2P).           |

### Normal Operation

- **Path**: Client → Bridge → Server → Destination.
- The client queries the Kademlia DHT to select a Bridge and Server based on reputation and availability.
- Traffic is encrypted in multiple layers using ElGamal and AES-256-GCM, with session keys derived via X25519 Diffie-Hellman.
- Each node only knows its immediate predecessor and successor, ensuring no single node can reconstruct the full path or payload.

### P2P Mode

- **Scenario**: No servers are available (e.g., due to censorship or maintenance).
- **Path Example**: Client1 → Client2 (acting as Bridge) → Client3 (acting as Server) → Destination.
- Nodes advertise their capabilities (Bridge or Server) in the DHT, allowing clients to dynamically construct paths.
- I2P tunnels and onion routing ensure intermediate nodes cannot access the payload, maintaining anonymity.

### Module Structure

The project is organized as a Cargo workspace with the following crates:

- **client**: Handles TUN interface, I2P tunnel creation, and user authentication.
- **bridge**: Manages traffic relaying and layer decryption within I2P tunnels.
- **server**: Acts as the exit node, forwarding traffic to the final destination.
- **p2p**: Implements Kademlia DHT for node discovery and routing table management.
- **utils**: Shared utilities, including:
  - `headers`: Packet serialization and parsing.
  - `crypto`: Cryptographic primitives (X25519, AES-256-GCM, ElGamal, Poly1305, PoW).
  - `net`: UDP networking with rate limiting and PoW verification.
  - `i2p`: I2P integration (SAM, NetDb, tunnels, crypto).

**Why This Structure?**

- **Modularity**: Separating concerns into crates enhances maintainability and reusability.
- **Scalability**: The workspace allows independent development and testing of components.
- **Reusability**: The `utils` crate centralizes common functionality, reducing code duplication.

## Technologies and Rationale

### Rust

**Why Rust?**

- **Memory Safety**: Rust's ownership model eliminates common vulnerabilities like buffer overflows, critical for a security-focused application.
- **Performance**: Rust compiles to native code, offering C-like performance, essential for handling high-throughput VPN traffic.
- **Ecosystem**: Libraries like `tokio` (async runtime), `aes-gcm`, `x25519-dalek`, and `serde` provide robust tools for networking and cryptography.
- **Type Safety**: Strong typing reduces runtime errors, improving reliability in a distributed system.

**Alternatives Considered**:

- **C++**: Lacks memory safety guarantees, increasing the risk of vulnerabilities.
- **Go**: Simpler concurrency but less performant and lacks fine-grained memory control.
- **Python**: Too slow for low-level networking and cryptography.

### I2P

**Why I2P?**

- **Anonymity**: I2P's garlic routing (similar to onion routing) hides both source and destination, unlike Tor's focus on clearnet access.
- **P2P Design**: I2P's peer-based network aligns with `nlxss`'s decentralized architecture.
- **SAM Protocol**: Simplifies integration by allowing external applications to control I2P sessions.
- **Tunnels**: I2P's unidirectional tunnels provide flexible routing for VPN traffic.

**Alternatives Considered**:

- **Tor**: Exposes exit nodes to the clearnet, increasing vulnerability to traffic analysis. Tor is also less suited for P2P applications.
- **Freenet**: Focuses on content storage rather than real-time traffic routing, making it unsuitable for VPN use cases.

### Cryptography

- **X25519 (Curve25519 Diffie-Hellman)**:

  - **Purpose**: Session key derivation for each node.
  - **Why?**: Provides high-speed, secure key exchange with 128-bit security. Its constant-time operations resist timing attacks.
  - **Alternatives**: RSA (slower, larger keys), ECDH on NIST curves (less resistant to quantum attacks).

- **AES-256-GCM**:

  - **Purpose**: Payload encryption.
  - **Why?**: Offers authenticated encryption with high performance and 256-bit security. GCM mode provides integrity and authenticity.
  - **Alternatives**: ChaCha20 (slightly slower on some hardware), AES-CBC (lacks built-in authentication).

- **ElGamal**:

  - **Purpose**: Multi-layered encryption for I2P tunnels.
  - **Why?**: Supports homomorphic properties, allowing layered encryption/decryption without exposing intermediate data. Its probabilistic nature enhances security.
  - **Alternatives**: RSA (slower, deterministic), ECC-based encryption (less flexible for layering).

- **Poly1305**:

  - **Purpose**: Message authentication code (MAC) for packet integrity.
  - **Why?**: Fast, secure, and designed for use with stream ciphers or AEAD modes like AES-GCM.
  - **Alternatives**: HMAC-SHA256 (slower), BLAKE2 (less widely adopted).

- **Proof-of-Work (PoW)**:
  - **Purpose**: Mitigates DDoS and Sybil attacks by requiring computational effort.
  - **Why?**: A dynamic difficulty system based on network load ensures scalability and fairness. SHA-256-based PoW is simple and widely supported.
  - **Alternatives**: CAPTCHA (user-unfriendly), token-based systems (require centralization).

### Kademlia DHT

**Why Kademlia?**

- **Scalability**: Logarithmic lookup time ensures efficient node discovery in large networks.
- **Decentralization**: No central coordinator, aligning with `nlxss`'s P2P philosophy.
- **Robustness**: Tolerates node churn, critical for dynamic P2P networks.
- **Reputation Integration**: Custom extensions allow storing and querying node reputation scores.

**Alternatives Considered**:

- **Chord**: Less resilient to churn and more complex to implement.
- **Gossip Protocols**: Higher bandwidth overhead and less efficient for lookups.

### Tokio

**Why Tokio?**

- **Asynchronous I/O**: Handles thousands of concurrent connections, essential for VPN traffic.
- **Ecosystem**: Integrates seamlessly with Rust's networking and cryptography libraries.
- **Reliability**: Battle-tested in production systems, ensuring stability.

**Alternatives Considered**:

- **Async-std**: Less mature ecosystem and fewer features.
- **Mio**: Lower-level, requiring more manual management.

### Tauri + Vue for Authentication

**Why Tauri?**

- **Cross-Platform**: Builds lightweight, native applications for Windows, macOS, and Linux.
- **Security**: Rust-based backend minimizes vulnerabilities in the authentication flow.
- **Small Footprint**: Produces smaller binaries compared to Electron.

**Why Vue?**

- **Simplicity**: Lightweight and intuitive for building a Telegram login UI.
- **Reactivity**: Simplifies dynamic UI updates during authentication.
- **Ecosystem**: Integrates well with Tauri and Telegram's Web Apps.

**Alternatives Considered**:

- **Electron**: Larger binaries and higher resource usage.
- **React**: More complex for a simple login UI.
- **Svelte**: Less mature ecosystem for Tauri integration.

## Onion Routing with I2P

### Principles

`nlxss` adopts I2P's garlic routing, a variant of onion routing, to achieve anonymity:

- **Multi-Layered Encryption**: Data is encrypted in layers corresponding to each hop (Client → Bridge → Server). Each node decrypts its layer and forwards the packet.
- **I2P Tunnels**: Unidirectional tunnels route traffic through I2P's network, hiding node identities.
- **Session Keys**: X25519-derived keys ensure perfect forward secrecy for each session.
- **Reverse Path**: Responses follow the reverse path, re-encrypted at each hop.

### Process

1. The client queries the Kademlia DHT to select a Bridge and Server based on reputation and I2P destination addresses.
2. Establishes I2P tunnels using the SAM protocol, creating sessions with each node.
3. For data transmission:
   - The client encrypts the IP packet: `C3 = Encrypt(K_server, P)` (AES-256-GCM), `C2 = Encrypt(K_bridge, [Next: Server, C3])` (ElGamal), `C1 = Encrypt(K_client, [Next: Bridge, C2])` (ElGamal).
   - Sends `C1` through an I2P tunnel to the Bridge.
4. The Bridge decrypts `C1`, extracts the Server’s I2P address, and forwards `C2` through another I2P tunnel.
5. The Server decrypts `C2`, retrieves the IP packet, and forwards it to the destination (internet or I2P service).
6. Responses are encrypted in reverse order and routed back through I2P tunnels.

**Why I2P Tunnels Over Tor?**

- I2P's tunnels are unidirectional, allowing finer control over inbound and outbound traffic.
- I2P hides both source and destination within its network, unlike Tor's exit node exposure.
- I2P's SAM protocol simplifies tunnel management for external applications.

## Packet Format

Packets in `nlxss` are designed for security, flexibility, and efficiency, consisting of a header, encrypted payload, and Poly1305 MAC.

### Header

| Field      | Size     | Description                              |
| ---------- | -------- | ---------------------------------------- |
| Version    | 1 byte   | Protocol version (`0x01` for 1.0).       |
| Type       | 1 byte   | Packet type (see below).                 |
| Session ID | 4 bytes  | Unique identifier for the circuit.       |
| Length     | 2 bytes  | Payload length (up to 65535 bytes).      |
| Flags      | 1 byte   | Bits: `0x01` (ACK), `0x02` (Dummy), etc. |
| Nonce      | 12 bytes | Nonce for AES-256-GCM encryption.        |
| Options    | Variable | I2P address, PoW, etc.                   |
| Reserved   | Variable | Zero-filled for future extensions.       |

### Packet Types

| Type     | Code   | Description                      | Options                      |
| -------- | ------ | -------------------------------- | ---------------------------- |
| Auth     | `0x01` | Session setup and key exchange   | I2P Address, Public Key, PoW |
| DataTCP  | `0x02` | TCP data transmission            | Destination Address, Port    |
| DataUDP  | `0x03` | UDP data transmission            | Destination Address, Port    |
| Control  | `0x04` | Session management (e.g., close) | Command Code                 |
| Ack      | `0x05` | Acknowledgment                   | None                         |
| Error    | `0x06` | Error notification               | Error Code                   |
| Ping     | `0x07` | Liveness check                   | None                         |
| Shutdown | `0x99` | Emergency shutdown               | Signature, Timestamp         |

### Payload

- Encrypted with AES-256-GCM for data packets and ElGamal for tunnel layers.
- Contains IP packets (for data) or the next encryption layer.
- Control packets carry commands or metadata (e.g., session close).

### MAC

- 16-byte Poly1305 MAC, computed over `Header + Payload`, ensuring integrity and authenticity.

**Why This Format?**

- **Compactness**: Minimizes overhead for high-throughput VPN traffic.
- **Extensibility**: Variable-length options and reserved fields allow future enhancements.
- **Security**: Nonce and MAC prevent tampering and replay attacks.

## Kademlia DHT and P2P Mode

### DHT Role

The Kademlia DHT is the backbone of node discovery and routing:

- **Stored Data**:
  - **Node ID**: 20-byte SHA-1 hash of the node’s I2P address.
  - **Router Info**: I2P address, public key, last seen timestamp, reputation score, and capabilities (Bridge/Server).
  - **Expiration**: Records expire after 30 minutes (clients) or 1 hour (servers) unless refreshed.
- **Operations**:
  - `store_router_info`: Adds or updates node metadata.
  - `lookup_router_info`: Retrieves a node’s metadata by ID.
  - `find_closest_nodes`: Returns the K closest nodes to a target ID (K=20).
  - `find_node`: Iteratively searches for a node across the network.

**Why Kademlia?**

- **Efficiency**: O(log n) lookup time scales to large networks.
- **Decentralization**: No central coordinator, ensuring resilience.
- **Reputation**: Custom extensions store reputation scores, prioritizing reliable nodes.

### P2P Mode

- **Process**:
  1. A client queries the DHT for nodes with Bridge or Server capabilities.
  2. Selects a path (e.g., Client1 → Client2 as Bridge → Client3 as Server).
  3. Establishes I2P tunnels using SAM, authenticating with `Auth` packets.
  4. Transmits data via `DataTCP`/`DataUDP` packets through the tunnels.
- **Security**:
  - I2P tunnels hide node identities, preventing traffic correlation.
  - Multi-layered encryption ensures intermediate nodes cannot access the payload.
  - Reputation scores and PoW deter malicious nodes.

**Why P2P Mode?**

- **Resilience**: Operates without servers, surviving censorship or outages.
- **Anonymity**: I2P ensures no node knows the full path or payload.
- **Flexibility**: Clients can act as Bridges or Servers, increasing network capacity.

## Security Mechanisms

### Proof-of-Work (PoW)

- **Purpose**: Prevents DDoS and Sybil attacks by requiring computational effort.
- **Implementation**: SHA-256-based PoW with dynamic difficulty based on network load (e.g., 10-30 leading zeros).
- **Why?**: Balances security and accessibility, deterring attackers without burdening legitimate users.

### Reputation System

- **Purpose**: Prioritizes reliable nodes in the DHT.
- **Implementation**: Nodes earn reputation (+5 for successful packets, -10 for invalid PoW) within a -100 to +100 range.
- **Why?**: Encourages honest behavior and marginalizes malicious nodes without centralized control.

### Multi-Layered Encryption

- **Purpose**: Ensures no single node can access the full payload or path.
- **Implementation**: ElGamal for tunnel layers, AES-256-GCM for payloads, and X25519 for session keys.
- **Why?**: Combines probabilistic (ElGamal) and deterministic (AES) encryption for robust security.

### Emergency Shutdown

- **Purpose**: Allows the creator to halt the network in extreme cases (e.g., critical vulnerabilities).
- **Implementation**:
  - `Shutdown` packet (`0x99`) with Ed25519 signature, timestamp, and sequence number.
  - Propagated via DHT under the `shutdown` key (TTL: 24 hours).
  - Nodes verify the signature and cease operations.
- **Why?**: Provides a fail-safe without compromising decentralization, as only the creator’s key can trigger it.

**Why These Mechanisms?**

- **Comprehensive Protection**: Addresses DDoS, Sybil, traffic analysis, and insider threats.
- **Decentralized Trust**: Reputation and PoW enable trust without central authorities.
- **Fail-Safe**: Emergency shutdown ensures rapid response to existential threats.

## Telegram Authentication

### Purpose

To simplify user onboarding while maintaining security, `nlxss` uses Telegram-based authentication via a Tauri application with a Vue frontend.

### Implementation

- **Tauri Application**:
  - Backend: Rust-based, communicates with Telegram’s Bot API to verify user identity.
  - Frontend: Vue.js interface with Telegram’s Web App widget for login.
  - Session Management: Generates a session token tied to the user’s Telegram ID, valid for 1 hour.
- **Integration**:
  - The client uses the session token to authenticate with I2P’s SAM protocol, linking the user’s identity to an I2P destination.
  - Tokens are validated by the `client` crate before establishing VPN connections.

### Why Telegram?

- **Accessibility**: Telegram’s widespread use ensures easy adoption.
- **Security**: End-to-end encrypted chats and bot APIs provide a secure authentication channel.
- **Simplicity**: Users can authenticate with a single click, avoiding complex key management.

**Alternatives Considered**:

- **OAuth**: Requires third-party providers (e.g., Google), compromising decentralization.
- **Custom Authentication**: Increases complexity for users and developers.
- **Zero-Knowledge Proofs**: Computationally expensive and less user-friendly.

## Installation

### Prerequisites

- **Rust**: Stable toolchain (`rustc >= 1.70`).
- **I2P Router**: Running locally (default: `127.0.0.1:7656`).
- **Node.js**: For Tauri frontend development (`npm >= 8`).
- **Dependencies**: Install via `cargo` and `npm`.

### Steps

1. **Clone the Repository**:

   ```bash
   git clone https://github.com/<user>/nlxss.git
   cd nlxss
   ```

2. **Install Rust Dependencies**:

   ```bash
   cargo build --release
   ```

3. **Install Tauri Frontend**:

   ```bash
   cd auth
   npm install
   cargo tauri build
   ```

4. **Run I2P Router**:

   - Download and start I2P (e.g., `i2prouter start`).
   - Ensure SAM is enabled (`127.0.0.1:7656`).

5. **Verify Setup**:
   ```bash
   cargo test --all
   ```

## Usage

### Running the Client

1. **Authenticate**:

   ```bash
   cd auth
   cargo tauri dev
   ```

   - Open the Tauri app, log in via Telegram, and copy the session token.

2. **Start the Client**:

   ```bash
   cargo run --bin client -- --session <token>
   ```

   - The client connects to I2P, establishes tunnels, and routes traffic via the TUN interface.

3. **Configure Network**:
   - Set your OS to use the TUN interface (e.g., `tun0`) as the default gateway.

### Running a Bridge or Server

```bash
cargo run --bin bridge
cargo run --bin server
```

- Nodes register with the DHT, advertising their capabilities.
- Ensure I2P is running and SAM is accessible.

## Testing

### Unit Tests

- Located in each crate (e.g., `client/src/lib.rs`, `utils/src/i2p/netdb.rs`).
- Run with:
  ```bash
  cargo test --all
  ```

### Integration Tests

- Located in `utils/tests/integration.rs` and `client/tests/integration.rs`.
- Test client-bridge-server interactions and I2P tunnel functionality.
- Requires a local I2P router.

### Coverage

- Measure with `cargo tarpaulin`:
  ```bash
  cargo tarpaulin --out Html
  ```
- Target: >80% coverage.

### Load Testing

- Located in `tests/load.rs` and `benches/network.rs`.
- Simulates high-throughput traffic and measures latency/CPU usage.
- Run with:
  ```bash
  cargo test --test load
  cargo bench
  ```

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository.
2. Create a feature branch (`git checkout -b feature/<name>`).
3. Commit changes (`git commit -m "Add <feature>"`).
4. Run linters and tests:
   ```bash
   cargo clippy -- -D warnings
   cargo fmt -- --check
   cargo test --all
   ```
5. Push to your fork and open a pull request.

See `CONTRIBUTING.md` for detailed guidelines.

## License

`nlxss` is licensed under the MIT License. See `LICENSE` for details.
