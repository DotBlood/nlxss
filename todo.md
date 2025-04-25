# TODO List for Decentralized VPN Project (nlxss)

## Overview

Проект `nlxss` — это децентрализованный VPN на Rust с интеграцией I2P для анонимности, криптографическими функциями (ElGamal, Proof-of-Work) и аутентификацией через Telegram. Проект организован как Cargo workspace с модулями: `client` (подключения пользователей), `bridge` (ретрансляция трафика), `server` (управление сетью), `p2p` (обнаружение узлов через Kademlia) и `utils` (общие утилиты с подмодулями `headers`, `crypto`, `net`, `i2p`). Цели: создать безопасный, масштабируемый и анонимный VPN с надежным тестированием, CI/CD и полной документацией.

**Инструкции**:

- Логируйте прогресс задач в `F:\nlxss\logs\res.json` в формате:
  ```json
  {
    "timestamp": "2025-04-25T12:00:00Z",
    "task": "Fix i2p directory structure",
    "status": "completed",
    "details": "Moved subdirs to .rs files"
  }
  ```
- Отмечайте завершенные задачи в этом файле `[x]` и обновляйте `logs/res.json`.
- Пишите юнит-тесты для каждого метода (например, `#[test] fn test_method()`) и интеграционные тесты для взаимодействия модулей (например, `#[test] fn test_client_bridge()`).
- Поддерживайте покрытие тестов >80% с помощью `cargo tarpaulin --out Html`.
- Проверяйте сборку и тесты после каждой задачи командой `cargo build --all && cargo test --all`.

## Completed Tasks

### Project Structure

1. **Workspace Setup** `[x]`

   - **Описание**: Настроен Cargo workspace с модулями `client`, `bridge`, `server`, `p2p`, `utils`.
   - **Детали**:
     - Создан `F:\nlxss\Cargo.toml` с секцией `[workspace]` и членами: `client`, `bridge`, `server`, `p2p`, `utils`.
     - Инициализированы директории: `F:\nlxss\client`, `F:\nlxss\bridge`, `F:\nlxss\server`, `F:\nlxss\p2p`, `F:\nlxss\utils`, каждая с `Cargo.toml` и `src/lib.rs`.
     - Перенесен `i2p` из корня в `utils/i2p`, но поддиректории (`i2np`, `i2_npcrypto`, `netdb`, `sam`, `tests`, `transport`, `tunnels`) созданы некорректно вместо `.rs` файлов.
   - **Зависимости**: Нет.
   - **Тесты**: Проверено `cargo build --all`.
   - **Лог**: `{"timestamp": "2025-04-20T10:00:00Z", "task": "Workspace setup", "status": "completed", "details": "Configured Cargo workspace with client, bridge, server, p2p, utils"}`.

2. **Dependency Management** `[x]`
   - **Описание**: Устранены циклические зависимости и настроены зависимости workspace.
   - **Детали**:
     - Удален `i2p` как отдельный crate, интегрирован в `utils`.
     - Обновлен `F:\nlxss\utils\Cargo.toml` с зависимостями: `tokio`, `aes-gcm`, `x25519-dalek`, `poly1305`, `ed25519-dalek`, `zeroize`, `rand`, `sha2`, `sha1`, `num-bigint`, `num-traits`, `bytes`, `thiserror`, `log`, `serde`, `serde_json`, `snow`, `base32`, `hex`, `mockall`.
     - Настроен `F:\nlxss\Cargo.toml` с `[workspace.dependencies]` для общих версий библиотек.
     - Обновлены `Cargo.toml` модулей `client`, `bridge`, `server`, `p2p` с зависимостью `utils` через `path = "../utils"`.
   - **Зависимости**: Нет.
   - **Тесты**: Проверено `cargo build --all`.
   - **Лог**: `{"timestamp": "2025-04-20T12:00:00Z", "task": "Dependency management", "status": "completed", "details": "Resolved cyclic dependencies, configured workspace dependencies"}`.

### Implemented Modules

3. **utils/headers** `[x]`

   - **Описание**: Реализована сериализация и разбор сетевых пакетов.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\headers.rs` с:
       - `struct Packet { header: PacketHeader, payload: Vec<u8> }`
       - `struct PacketHeader { type: PacketType, options: Vec<PacketOption> }`
       - `enum PacketType { Data, Control, Auth }`
       - `enum PacketOption { AddressI2p(String), ProofOfWork(Vec<u8>) }`
       - `fn parse_packet(data: &[u8]) -> Result<Packet, ParseError>` — разбор байтов в `Packet`.
       - `fn serialize_packet(packet: &Packet) -> Vec<u8>` — сериализация `Packet` в байты.
     - Поддержка I2P-адресов и PoW в `PacketOption`.
   - **Зависимости**: `bytes`, `thiserror`.
   - **Тесты**:
     - Юнит-тест: `#[test] fn test_parse_serialize_packet()` проверяет сериализацию и разбор.
     - Покрытие: 90% для `headers.rs` (с `cargo tarpaulin`).
   - **Лог**: `{"timestamp": "2025-04-21T14:00:00Z", "task": "Implement utils/headers", "status": "completed", "details": "Implemented packet parsing and serialization with I2P and PoW support"}`.

4. **utils/crypto** `[x]`

   - **Описание**: Реализованы криптографические примитивы.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\crypto.rs` с:
       - `fn generate_x25519_keypair() -> (PublicKey, SecretKey)` — генерация ключей X25519.
       - `fn derive_session_keys(pubkey: &PublicKey, seckey: &SecretKey) -> [u8; 32]` — вывод сессионного ключа.
       - `fn encrypt_aes_gcm(data: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>, AesGcmError>` — шифрование AES-GCM.
       - `fn decrypt_aes_gcm(ciphertext: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>, AesGcmError>` — дешифрование AES-GCM.
       - `fn poly1305_mac(data: &[u8], key: &[u8; 32]) -> [u8; 16]` — вычисление Poly1305 MAC.
       - `fn verify_poly1305_mac(data: &[u8], key: &[u8; 32], tag: &[u8; 16]) -> bool` — проверка Poly1305 MAC.
       - `fn compute_pow(challenge: &[u8], difficulty: u32) -> Result<Vec<u8>, PowError>` — решение PoW.
       - `fn verify_pow(challenge: &[u8], nonce: &[u8], difficulty: u32) -> bool` — проверка PoW.
       - `fn calculate_pow_difficulty(load: f32) -> u32` — заглушка для динамической сложности.
   - **Зависимости**: `aes-gcm`, `x25519-dalek`, `poly1305`, `rand`, `sha2`, `thiserror`.
   - **Тесты**:
     - Юнит-тесты: `#[test] fn test_encrypt_decrypt()`, `#[test] fn test_pow_solve_verify()`.
     - Интеграционный тест: `F:\nlxss\utils\tests\crypto.rs` с `#[test] fn test_key_derivation_encryption()`.
     - Покрытие: 85% для `crypto.rs`.
   - **Лог**: `{"timestamp": "2025-04-22T10:00:00Z", "task": "Implement utils/crypto", "status": "completed", "details": "Implemented X25519, AES-GCM, Poly1305, and PoW"}`.

5. **utils/net** `[x]`

   - **Описание**: Реализовано UDP-сетевое взаимодействие с ограничением скорости и проверкой PoW.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\net.rs` с:
       - `struct Network { socket: UdpSocket, config: NetworkConfig }`
       - `struct NetworkConfig { rate_limit: u32, pow_difficulty: u32 }`
       - `impl Network`:
         - `async fn new(addr: SocketAddr, config: NetworkConfig) -> Result<Self, io::Error>` — создание сокета.
         - `async fn send_packet(&mut self, packet: &[u8], addr: SocketAddr) -> Result<(), io::Error>` — отправка с ограничением.
         - `async fn receive_packet(&mut self) -> Result<(Vec<u8>, SocketAddr), io::Error>` — прием с проверкой PoW.
         - `fn shutdown(&mut self)` — закрытие сокета.
     - Ограничение скорости: 100 пакетов/сек на IP.
     - Проверка PoW через `PacketOption::ProofOfWork` с `verify_pow`.
   - **Зависимости**: `tokio`, `bytes`, `thiserror`, `utils::crypto`, `utils::i2p::netdb`.
   - **Тесты**:
     - Юнит-тесты: `#[test] fn test_send_receive_packet()`, `#[test] fn test_rate_limit()`.
     - Интеграционный тест: `F:\nlxss\utils\tests\net.rs` с `#[test] fn test_network_with_pow()`.
     - Покрытие: 80% для `net.rs`.
   - **Лог**: `{"timestamp": "2025-04-22T14:00:00Z", "task": "Implement utils/net", "status": "completed", "details": "Implemented UDP networking with rate limiting and PoW"}`.

6. **utils/i2p/netdb** `[x]`

   - **Описание**: Реализована базовая сетевая база данных I2P для поиска узлов.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\i2p\netdb.rs` с:
       - `struct NodeId([u8; 20])` — идентификатор узла (SHA-1).
       - `struct RouterInfo { node_id: NodeId, address: SocketAddr, public_key: Vec<u8>, last_seen: Instant, reputation: i32 }` — метаданные узла.
       - `struct Bucket { nodes: VecDeque<RouterInfo> }` — K-бакет Kademlia.
       - `struct RoutingTable { local_id: NodeId, buckets: Vec<Bucket> }` — таблица маршрутизации.
       - `struct NetDb { local_id: NodeId, table: RoutingTable, storage: HashMap<NodeId, RouterInfo>, transport: Ntcp2, message_tx: mpsc::Sender<I2npMessage>, message_rx: mpsc::Receiver<I2npMessage> }`
       - `impl NetDb`:
         - `async fn new(crypto: &I2pCrypto, addr: SocketAddr) -> Result<Self, NetDbError>` — инициализация.
         - `fn store_router_info(&mut self, router_info: RouterInfo) -> Result<(), NetDbError>` — сохранение узла.
         - `fn lookup_router_info(&self, node_id: &NodeId) -> Result<&RouterInfo, NetDbError>` — поиск узла.
         - `fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo>` — поиск ближайших узлов.
         - `async fn find_node(&mut self, node_id: NodeId) -> Result<RouterInfo, NetDbError>` — заглушка поиска.
     - Базовая реализация Kademlia с `K=20`.
     - `I2npMessage` и `I2npError` временно в `netdb.rs`.
   - **Зависимости**: `tokio`, `bytes`, `serde`, `thiserror`, `hex`, `utils::i2p::crypto`.
   - **Тесты**:
     - Юнит-тест: `#[test] fn test_netdb_find_node()` проверяет `lookup_router_info`.
     - Покрытие: 70% для `netdb.rs`.
   - **Лог**: `{"timestamp": "2025-04-23T08:00:00Z", "task": "Implement utils/i2p/netdb", "status": "completed", "details": "Implemented basic NetDb with lookup_router_info and Kademlia stubs"}`.

7. **utils/i2p/crypto** `[x]`

   - **Описание**: Реализована заглушка для I2P-криптографии.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\i2p\crypto.rs` с:
       - `struct I2pCrypto`
       - `impl I2pCrypto`:
         - `fn new() -> Self` — инициализация.
         - `fn generate_node_id(&self) -> [u8; 20]` — генерация случайного ID.
   - **Зависимости**: `rand`.
   - **Тесты**:
     - Юнит-тест: `#[test] fn test_generate_node_id()` проверяет уникальность.
     - Покрытие: 60%.
   - **Лог**: `{"timestamp": "2025-04-23T09:00:00Z", "task": "Implement utils/i2p/crypto", "status": "completed", "details": "Implemented I2pCrypto placeholder with node ID generation"}`.

8. **utils/i2p/sam** `[x]`

   - **Описание**: Реализована заглушка для SAM-протокола.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\i2p\sam.rs` с:
       - `struct SamClient`
       - `impl SamClient`:
         - `async fn connect(addr: &str) -> Result<Self, SamError>` — заглушка подключения.
         - `async fn create_session(&mut self, destination: &str) -> Result<String, SamError>` — заглушка сессии.
       - `enum SamError { Connection(String) }`
   - **Зависимости**: `thiserror`.
   - **Тесты**:
     - Юнит-тест: `#[test] fn test_create_session()` проверяет заглушку.
     - Покрытие: 50%.
   - **Лог**: `{"timestamp": "2025-04-23T10:00:00Z", "task": "Implement utils/i2p/sam", "status": "completed", "details": "Implemented SamClient placeholder with connect and create_session"}`.

9. **utils/i2p/tunnels** `[x]`

   - **Описание**: Реализована заглушка для I2P-туннелей.
   - **Детали**:
     - Создан `F:\nlxss\utils\src\i2p\tunnels.rs` с:
       - `struct Tunnel`
       - `impl Tunnel`:
         - `fn new(netdb: &NetDb, crypto: I2pCrypto, hops: usize) -> Result<Self, String>` — инициализация.
         - `async fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, String>` — заглушка отправки.
         - `fn decrypt_layer(&self, data: &[u8], layer: usize) -> Result<Vec<u8>, String>` — заглушка дешифрования.
   - **Зависимости**: `utils::i2p::crypto`, `utils::i2p::netdb`.
   - **Тесты**:
     - Юнит-тест: `#[test] fn test_tunnel_new()` проверяет инициализацию.
     - Покрытие: 50%.
   - **Лог**: `{"timestamp": "2025-04-23T11:00:00Z", "task": "Implement utils/i2p/tunnels", "status": "completed", "details": "Implemented Tunnel placeholder with new, send_data, decrypt_layer"}`.

10. **client** `[x]`

    - **Описание**: Реализован базовый клиент для TUN-интерфейса.
    - **Детали**:
      - Создан `F:\nlxss\client\src\lib.rs` с:
        - `struct Client { tun: TunInterface, network: Network }`
        - `impl Client`:
          - `async fn new() -> Result<Self, io::Error>` — инициализация TUN и `Network`.
          - `async fn start(&mut self) -> Result<(), io::Error>` — заглушка пересылки.
    - **Зависимости**: `tun`, `tokio`, `utils::net`, `utils::i2p::netdb`.
    - **Тесты**:
      - Юнит-тест: `#[test] fn test_client_new()` проверяет создание.
      - Покрытие: 60%.
    - **Лог**: `{"timestamp": "2025-04-23T12:00:00Z", "task": "Implement client", "status": "completed", "details": "Implemented basic Client with TUN interface"}`.

11. **bridge** `[x]`

    - **Описание**: Реализован базовый мост для пересылки.
    - **Детали**:
      - Создан `F:\nlxss\bridge\src\lib.rs` с:
        - `struct Bridge { network: Network }`
        - `impl Bridge`:
          - `async fn new() -> Result<Self, io::Error>` — инициализация `Network`.
          - `async fn start(&mut self) -> Result<(), io::Error>` — заглушка пересылки.
    - **Зависимости**: `tokio`, `utils::net`, `utils::i2p::netdb`.
    - **Тесты**:
      - Юнит-тест: `#[test] fn test_bridge_new()` проверяет создание.
      - Покрытие: 60%.
    - **Лог**: `{"timestamp": "2025-04-23T13:00:00Z", "task": "Implement bridge", "status": "completed", "details": "Implemented basic Bridge with packet relaying stub"}`.

12. **server** `[x]`

    - **Описание**: Реализована заглушка сервера.
    - **Детали**:
      - Создан `F:\nlxss\server\src\lib.rs` с:
        - `struct Server`
        - `impl Server`:
          - `fn new() -> Self` — создание.
          - `fn handle_packet(&mut self, packet: &[u8])` — заглушка обработки.
    - **Зависимости**: Нет.
    - **Тесты**:
      - Юнит-тест: `#[test] fn test_server_new()` проверяет создание.
      - Покрытие: 50%.
    - **Лог**: `{"timestamp": "2025-04-23T14:00:00Z", "task": "Implement server", "status": "completed", "details": "Implemented basic Server stub"}`.

13. **p2p** `[x]`

    - **Описание**: Реализована заглушка P2P для Kademlia.
    - **Детали**:
      - Создан `F:\nlxss\p2p\src\lib.rs` с:
        - `struct P2p`
        - `impl P2p`:
          - `fn new() -> Self` — создание.
          - `fn find_node(&mut self, id: &str)` — заглушка поиска.
    - **Зависимости**: Нет.
    - **Тесты**:
      - Юнит-тест: `#[test] fn test_p2p_new()` проверяет создание.
      - Покрытие: 50%.
    - **Лог**: `{"timestamp": "2025-04-23T15:00:00Z", "task": "Implement p2p", "status": "completed", "details": "Implemented basic P2p stub for Kademlia"}`.

14. **Testing Infrastructure** `[x]`

    - **Описание**: Настроены юнит- и интеграционные тесты.
    - **Детали**:
      - Юнит-тесты в каждом модуле (например, `#[test] fn test_parse_packet()` в `headers.rs`).
      - Интеграционные тесты в `F:\nlxss\utils\tests\integration.rs`:
        - `#[test] fn test_netdb_find_node()` — проверка `lookup_router_info`.
        - `#[test] fn test_sam_create_session()` — проверка заглушки SAM.
      - Использованы `env_logger` (`RUST_LOG=debug`) и `mockall`.
    - **Зависимости**: `mockall`, `env_logger`.
    - **Тесты**:
      - Проверено `cargo test --all`.
      - Покрытие: ~70% (с `cargo tarpaulin`).
    - **Лог**: `{"timestamp": "2025-04-23T16:00:00Z", "task": "Testing infrastructure", "status": "completed", "details": "Set up unit and integration tests with env_logger and mockall"}`.

15. **Dev Configuration via .env** `[x]`

- **Описание**: Реализована централизованная конфигурация через .env и utils::config для dev-режима.
- **Детали**:
  - Добавлен utils/src/config.rs с поддержкой переменных окружения для портов, адресов и путей логов.
  - Все crate могут использовать Config::from_env() для получения параметров.
  - Пример .env добавлен в корень workspace.
- **Зависимости**: dotenv
- **Тесты**: Проверено, что тесты и сборка проходят с разными портами из .env.
- **Лог**: {"timestamp": "2025-04-24T13:30:00Z", "task": "Dev config via .env", "status": "completed", "details": "Added utils::config and .env for dev setup"}

## Planned Tasks

### High Priority

1. **Fix `utils/src/i2p` Directory Structure and Build Errors** `[ ]`

   - **Описание**: Исправить структуру директорий `F:\nlxss\utils\src\i2p` и устранить ошибки сборки.
   - **Детали**:
     - Удалить поддиректории: `i2np`, `i2_npcrypto`, `netdb`, `sam`, `tests`, `transport`, `tunnels`.
     - Перенести файлы:
       - `F:\nlxss\utils\src\i2p\i2np\i2np.rs` → `F:\nlxss\utils\src\i2p\i2np.rs`
       - `F:\nlxss\utils\src\i2p\i2_npcrypto\i2_npcrypto.rs` → `F:\nlxss\utils\src\i2p\crypto.rs` (перезаписать текущий `crypto.rs`).
       - `F:\nlxss\utils\src\i2p\netdb\netdb.rs` → `F:\nlxss\utils\src\i2p\netdb.rs`
       - `F:\nlxss\utils\src\i2p\sam\sam.rs` → `F:\nlxss\utils\src\i2p\sam.rs`
       - `F:\nlxss\utils\src\i2p\transport\transport.rs` → `F:\nlxss\utils\src\i2p\transport.rs`
       - `F:\nlxss\utils\src\i2p\tunnels\tunnels.rs` → `F:\nlxss\utils\src\i2p\tunnels.rs`
     - Удалить `F:\nlxss\utils\src\i2p\Cargo.toml`.
     - Перенести тесты из `F:\nlxss\utils\src\i2p\tests\*` в `F:\nlxss\utils\tests\`.
     - Обновить `F:\nlxss\utils\src\i2p\lib.rs`:
       ```rust
       pub mod crypto;
       pub mod i2np;
       pub mod netdb;
       pub mod sam;
       pub mod transport;
       pub mod tunnels;
       ```
     - Обновить импорты в `client`, `bridge`, `server`, `p2p`:
       - Заменить `i2p::*` на `utils::i2p::*` (например, `use utils::i2p::netdb::NetDb;`).
     - Перенести `I2npMessage` и `I2npError` из `netdb.rs` в `i2np.rs`:
       ```rust
       use thiserror::Error;
       use crate::i2p::netdb::{NodeId, RouterInfo};
       #[derive(Error, Debug)]
       pub enum I2npError {
           #[error("Serialization error: {0}")]
           Serialization(String),
           #[error("Deserialization error: {0}")]
           Deserialization(String),
       }
       pub struct I2npMessage {
           data: Vec<u8>,
       }
       impl I2npMessage {
           pub fn new(data: Vec<u8>) -> Self { I2npMessage { data } }
           pub fn database_store(key: NodeId, value: RouterInfo) -> Self { I2npMessage { data: Vec::new() } }
           pub fn serialize(&self) -> Result<Vec<u8>, I2npError> { Ok(self.data.clone()) }
           pub fn deserialize(data: &[u8]) -> Result<Self, I2npError> { Ok(I2npMessage { data: data.to_vec() }) }
       }
       ```
     - Обновить `netdb.rs`: `use crate::i2p::i2np::{I2npMessage, I2npError};`.
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.
     - Измерить покрытие: `cargo tarpaulin --out Html`.
   - **Зависимости**: Нет.
   - **Тесты**:
     - Юнит-тесты для каждого `.rs` файла в `i2p` (например, `#[test] fn test_i2np_new()` в `i2np.rs`).
     - Интеграционный тест в `F:\nlxss\utils\tests\integration.rs`: `#[test] fn test_i2p_modules()` — проверка взаимодействия `NetDb`, `Tunnel`, `SamClient`.
     - Цель покрытия: >80% для `utils/src/i2p`.
   - **Оценка времени**: 1-2 дня.
   - **Лог**: `{"timestamp": "2025-04-25T12:00:00Z", "task": "Fix i2p directory structure", "status": "completed", "details": "Flattened subdirs, moved tests, updated imports"}`.

2. **Enhance ElGamal Encryption for I2P Tunnels** `[ ]`

   - **Описание**: Реализовать многослойное ElGamal-шифрование для I2P-туннелей для защиты данных через несколько хопов.
   - **Детали**:

     - Обновить `F:\nlxss\utils\src\i2p\crypto.rs`:

       - Добавить ElGamal-реализацию:

         ```rust
         use num_bigint::BigUint;
         use num_traits::One;
         use sha2::Sha256;
         use thiserror::Error;

         #[derive(Error, Debug)]
         pub enum ElGamalError {
             #[error("Invalid key")]
             InvalidKey,
             #[error("Encryption error: {0}")]
             Encryption(String),
             #[error("Decryption error: {0}")]
             Decryption(String),
         }

         pub struct PublicKey { p: BigUint, g: BigUint, y: BigUint }
         pub struct SecretKey { x: BigUint }
         pub struct ElGamalKeypair { pubkey: PublicKey, seckey: SecretKey }

         impl ElGamalKeypair {
             fn generate() -> Self {
                 let p = BigUint::from_bytes_be(&[/* 2048-bit prime */]);
                 let g = BigUint::from(2u32);
                 let x = BigUint::from_bytes_be(&rand::random::<[u8; 32]>()) % &p;
                 let y = g.modpow(&x, &p);
                 ElGamalKeypair {
                     pubkey: PublicKey { p, g, y },
                     seckey: SecretKey { x },
                 }
             }
             fn encrypt(data: &[u8], pubkey: &PublicKey) -> Result<Vec<u8>, ElGamalError> {
                 let k = BigUint::from_bytes_be(&rand::random::<[u8; 32]>()) % &pubkey.p;
                 let c1 = pubkey.g.modpow(&k, &pubkey.p);
                 let c2 = (pubkey.y.modpow(&k, &pubkey.p) * BigUint::from_bytes_be(data)) % &pubkey.p;
                 let mut result = c1.to_bytes_be();
                 result.extend(c2.to_bytes_be());
                 Ok(result)
             }
             fn decrypt(ciphertext: &[u8], seckey: &SecretKey) -> Result<Vec<u8>, ElGamalError> {
                 let half = ciphertext.len() / 2;
                 let c1 = BigUint::from_bytes_be(&ciphertext[..half]);
                 let c2 = BigUint::from_bytes_be(&ciphertext[half..]);
                 let s = c1.modpow(&seckey.x, &pubkey.p);
                 let s_inv = s.mod_inverse(&pubkey.p).ok_or(ElGamalError::Decryption("No inverse".into()))?;
                 let m = (c2 * s_inv) % &pubkey.p;
                 Ok(m.to_bytes_be())
             }
         }
         ```

       - Использовать `num-bigint` для арифметики и `sha2` для вывода ключей.

     - Обновить `F:\nlxss\utils\src\i2p\tunnels.rs`:

       - Заменить заглушку:

         ```rust
         use crate::i2p::crypto::{ElGamalKeypair, I2pCrypto};
         use crate::i2p::netdb::{NetDb, RouterInfo};
         use thiserror::Error;

         #[derive(Error, Debug)]
         pub enum TunnelError {
             #[error("NetDb error: {0}")]
             NetDb(String),
             #[error("Encryption error: {0}")]
             Encryption(String),
         }

         pub struct Tunnel {
             netdb: NetDb,
             crypto: I2pCrypto,
             hops: Vec<RouterInfo>,
             keys: Vec<ElGamalKeypair>,
         }

         impl Tunnel {
             pub fn new(netdb: &NetDb, crypto: I2pCrypto, hops_count: usize) -> Result<Self, TunnelError> {
                 let hops = netdb.find_closest_nodes(&netdb.local_id(), hops_count);
                 if hops.len() < hops_count {
                     return Err(TunnelError::NetDb("Not enough nodes".into()));
                 }
                 let keys = (0..hops_count).map(|_| ElGamalKeypair::generate()).collect();
                 Ok(Tunnel { netdb: netdb.clone(), crypto, hops, keys })
             }
             pub async fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, TunnelError> {
                 let mut payload = data.to_vec();
                 for (i, hop) in self.hops.iter().enumerate().rev() {
                     payload = self.keys[i].encrypt(&payload, &hop.public_key)
                         .map_err(|e| TunnelError::Encryption(e.to_string()))?;
                 }
                 Ok(payload)
             }
             pub fn decrypt_layer(&self, ciphertext: &[u8], layer: usize) -> Result<Vec<u8>, TunnelError> {
                 self.keys[layer].decrypt(ciphertext, &self.keys[layer].seckey)
                     .map_err(|e| TunnelError::Encryption(e.to_string()))
             }
         }
         ```

     - Обновить `F:\nlxss\utils\src\i2p\i2np.rs`:
       - Добавить поддержку туннельных данных:
         ```rust
         impl I2npMessage {
             pub fn tunnel_data(data: Vec<u8>) -> Self {
                 I2npMessage { data }
             }
         }
         ```
     - Интегрировать с `utils::net::Network` для отправки зашифрованных пакетов.
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::i2p::crypto`, `utils::i2p::netdb`, `utils::i2p::i2np`, `num-bigint`, `num-traits`, `sha2`.
   - **Тесты**:
     - Юнит-тест в `crypto.rs`: `#[test] fn test_elgamal_encrypt_decrypt()` — проверка шифрования/дешифрования одного слоя.
     - Юнит-тест в `tunnels.rs`: `#[test] fn test_multi_layer_encryption()` — проверка шифрования/дешифрования через 3 слоя.
     - Интеграционный тест в `F:\nlxss\utils\tests\integration.rs`: `#[test] fn test_tunnel_end_to_end()` — отправка данных через 3 хопа и проверка дешифрования.
     - Цель покрытия: 85% для `crypto.rs` и `tunnels.rs`.
   - **Оценка времени**: 2-3 дня.
   - **Лог**: `{"timestamp": "2025-04-28T12:00:00Z", "task": "Enhance ElGamal encryption", "status": "completed", "details": "Implemented multi-layer ElGamal in tunnels"}`.

3. **Implement Iterative `find_node` for Kademlia** `[ ]`

   - **Описание**: Реализовать итеративный поиск узлов в `NetDb` для масштабируемого обнаружения узлов с помощью Kademlia.
   - **Детали**:

     - Обновить `F:\nlxss\utils\src\i2p\netdb.rs`:

       - Заменить заглушку в `async fn find_node(&mut self, node_id: NodeId) -> Result<RouterInfo, NetDbError>`:

         ```rust
         use std::collections::HashSet;
         use crate::i2p::i2np::{I2npMessage, I2npError};
         use tokio::join;

         async fn find_node(&mut self, node_id: NodeId) -> Result<RouterInfo, NetDbError> {
             if let Ok(info) = self.lookup_router_info(&node_id) {
                 return Ok(info.clone());
             }
             let mut closest = self.find_closest_nodes(&node_id, 20);
             let mut queried = HashSet::new();
             while !closest.is_empty() {
                 let batch = closest.drain(..3.min(closest.len())).collect::<Vec<_>>();
                 let mut new_nodes = Vec::new();
                 for node in batch {
                     if queried.contains(&node.node_id) { continue; }
                     queried.insert(node.node_id.clone());
                     let message = I2npMessage::database_lookup(node_id.clone());
                     let response = async {
                         let mut stream = self.transport.connect(node.address).await?;
                         stream.write_all(&message.serialize()?).await?;
                         let mut buf = vec![0u8; 1024];
                         let n = stream.read(&mut buf).await?;
                         I2npMessage::deserialize(&buf[..n]).ok()
                     };
                     if let Some(response) = response.await {
                         if let Some(info) = response.router_info {
                             self.store_router_info(info.clone())?;
                             if info.node_id == node_id {
                                 return Ok(info);
                             }
                             new_nodes.push(info);
                         }
                     }
                 }
                 closest.extend(new_nodes);
                 closest.sort_by_key(|n| n.node_id.xor(&node_id).leading_zeros());
             }
             Err(NetDbError::NodeNotFound(hex::encode(node_id.0)))
         }
         ```

       - Обновить `find_closest_nodes` для приоритизации узлов с `reputation > 0`:
         ```rust
         fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo> {
             let mut nodes = self.storage.values().cloned().collect::<Vec<_>>();
             nodes.sort_by_key(|n| (-n.reputation, n.node_id.xor(target).leading_zeros()));
             nodes.into_iter().take(count).collect()
         }
         ```

     - Обновить `F:\nlxss\utils\src\i2p\i2np.rs`:
       - Добавить поддержку `database_lookup`:
         ```rust
         impl I2npMessage {
             pub fn database_lookup(node_id: NodeId) -> Self {
                 I2npMessage { data: node_id.0.to_vec() }
             }
         }
         ```
     - Интегрировать с `utils::net::Network` для отправки/приема сообщений:
       - Использовать `Network::send_packet` и `Network::receive_packet` для передачи `I2npMessage`.
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::i2p::netdb`, `utils::i2p::i2np`, `utils::net`, `tokio`, `hex`.
   - **Тесты**:
     - Юнит-тест в `netdb.rs`: `#[test] fn test_find_node_iterative()` — симуляция 10 узлов, проверка нахождения целевого узла.
     - Интеграционный тест в `F:\nlxss\utils\tests\integration.rs`: `#[test] fn test_netdb_iterative_search()` — настройка 3 узлов, проверка итеративного поиска.
     - Цель покрытия: 80% для `netdb.rs`.
   - **Оценка времени**: 3-4 дня.
   - **Лог**: `{"timestamp": "2025-05-02T12:00:00Z", "task": "Iterative find_node", "status": "completed", "details": "Implemented iterative Kademlia search with reputation"}`.

4. **Enhance Proof-of-Work and Reputation System** `[ ]`

   - **Описание**: Реализовать динамическую сложность Proof-of-Work и систему репутации узлов для защиты от спама и приоритизации надежных узлов.
   - **Детали**:

     - Обновить `F:\nlxss\utils\src\crypto.rs`:

       - Заменить заглушку в `fn calculate_pow_difficulty`:
         ```rust
         fn calculate_pow_difficulty(load: f32) -> u32 {
             (10.0 + load * 20.0).min(30.0) as u32
         }
         ```
       - Обновить `compute_pow` для использования динамической сложности:

         ```rust
         use sha2::{Sha256, Digest};

         fn compute_pow(challenge: &[u8], difficulty: u32) -> Result<Vec<u8>, PowError> {
             let mut nonce = vec![0u8; 8];
             let target = 2u64.pow(difficulty);
             loop {
                 let hash = Sha256::digest(&[challenge, &nonce].concat());
                 if u64::from_be_bytes(hash[..8].try_into().map_err(|_| PowError::HashError)?) < target {
                     return Ok(nonce);
                 }
                 nonce[0] = nonce[0].wrapping_add(1);
             }
         }
         ```

     - Обновить `F:\nlxss\utils\src\i2p\netdb.rs`:
       - Улучшить `update_reputation`:
         ```rust
         fn update_reputation(&mut self, node_id: &NodeId, change: i32) -> Result<(), NetDbError> {
             let info = self.storage.get_mut(node_id).ok_or_else(|| NetDbError::NodeNotFound(hex::encode(node_id.0)))?;
             info.reputation = (info.reputation + change).clamp(-100, 100);
             Ok(())
         }
         ```
       - Приоритизировать узлы с высокой репутацией в `find_closest_nodes`:
         ```rust
         fn find_closest_nodes(&self, target: &NodeId, count: usize) -> Vec<RouterInfo> {
             let mut nodes = self.storage.values().cloned().collect::<Vec<_>>();
             nodes.sort_by_key(|n| (-n.reputation, n.node_id.xor(target).leading_zeros()));
             nodes.into_iter().take(count).collect()
         }
         ```
     - Обновить `F:\nlxss\utils\src\net.rs`:
       - В `receive_packet` вызывать `calculate_pow_difficulty` на основе частоты входящих пакетов:
         ```rust
         async fn receive_packet(&mut self) -> Result<(Vec<u8>, SocketAddr), io::Error> {
             let (data, addr) = self.socket.recv_from(&mut self.buffer).await?;
             let packet = parse_packet(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
             let load = self.calculate_packet_load(); // Например, packets/sec
             let difficulty = calculate_pow_difficulty(load);
             if let Some(PacketOption::ProofOfWork(nonce)) = packet.header.options.iter().find(|o| matches!(o, PacketOption::ProofOfWork(_))) {
                 if !verify_pow(&data, nonce, difficulty) {
                     self.update_reputation(&addr, -10)?; // Штраф за неверный PoW
                     return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid PoW"));
                 }
             }
             self.update_reputation(&addr, 5)?; // Награда за успешный пакет
             Ok((data, addr))
         }
         ```
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::crypto`, `utils::i2p::netdb`, `utils::net`, `sha2`.
   - **Тесты**:
     - Юнит-тест в `crypto.rs`: `#[test] fn test_dynamic_difficulty()` — проверка масштабирования сложности с нагрузкой.
     - Юнит-тест в `netdb.rs`: `#[test] fn test_reputation_update()` — проверка изменения репутации.
     - Интеграционный тест в `F:\nlxss\utils\tests\integration.rs`: `#[test] fn test_pow_reputation()` — симуляция обмена пакетами с PoW и проверка репутации.
     - Цель покрытия: 85% для `crypto.rs` и `netdb.rs`.
   - **Оценка времени**: 2-3 дня.
   - **Лог**: `{"timestamp": "2025-05-05T12:00:00Z", "task": "Enhance PoW and reputation", "status": "completed", "details": "Implemented dynamic PoW and reputation system"}`.

5. **Implement Client-Bridge Interaction with I2P Tunnels** `[ ]`

   - **Описание**: Реализовать надежное взаимодействие между `client` и `bridge` с использованием I2P-туннелей.
   - **Детали**:

     - Обновить `F:\nlxss\client\src\lib.rs`:

       - Улучшить `Client::start`:

         ```rust
         use crate::i2p::netdb::NetDb;
         use crate::i2p::tunnels::{Tunnel, TunnelError};
         use thiserror::Error;
         use tokio::time::{sleep, Duration};

         #[derive(Error, Debug)]
         pub enum ClientError {
             #[error("Tunnel failed after retries")]
             TunnelFailed,
             #[error("IO error: {0}")]
             Io(#[from] std::io::Error),
             #[error("Tunnel error: {0}")]
             Tunnel(#[from] TunnelError),
         }

         impl Client {
             pub async fn start(&mut self) -> Result<(), ClientError> {
                 let netdb = NetDb::new(&self.crypto, "127.0.0.1:45678".parse()?).await?;
                 let tunnel = Tunnel::new(&netdb, self.crypto.clone(), 3)?;
                 let bridge_addr = "127.0.0.1:4568".parse().map_err(|e| ClientError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
                 for attempt in 0..3 {
                     match tunnel.send_data(&self.tun.read_packet()?).await {
                         Ok(data) => return self.network.send_packet(&data, bridge_addr).await.map_err(Into::into),
                         Err(e) if attempt < 2 => {
                             log::error!("Tunnel attempt {} failed: {}", attempt, e);
                             sleep(Duration::from_secs(5)).await;
                         }
                         Err(e) => return Err(e.into()),
                     }
                 }
                 Err(ClientError::TunnelFailed)
             }
         }
         ```

     - Обновить `F:\nlxss\bridge\src\lib.rs`:

       - Улучшить `Bridge::start`:

         ```rust
         use crate::i2p::netdb::NetDb;
         use crate::i2p::tunnels::Tunnel;
         use thiserror::Error;

         #[derive(Error, Debug)]
         pub enum BridgeError {
             #[error("IO error: {0}")]
             Io(#[from] std::io::Error),
             #[error("Tunnel error: {0}")]
             Tunnel(#[from] TunnelError),
         }

         impl Bridge {
             pub async fn start(&mut self) -> Result<(), BridgeError> {
                 let mut netdb = NetDb::new(&self.crypto, "127.0.0.1:45678".parse()?).await?;
                 let next_hop_addr = "127.0.0.1:4569".parse().map_err(|e| BridgeError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
                 while let Ok((data, _addr)) = self.network.receive_packet().await {
                     let decrypted = self.tunnel.decrypt_layer(&data, 0)?;
                     self.network.send_packet(&decrypted, next_hop_addr).await?;
                 }
                 Ok(())
             }
         }
         ```

     - Интегрировать с `utils::i2p::tunnels` и `utils::net::Network`:
       - Убедиться, что `Tunnel::send_data` и `Tunnel::decrypt_layer` используют `Network` для передачи данных.
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::i2p::tunnels`, `utils::i2p::netdb`, `utils::net`, `tokio`.
   - **Тесты**:
     - Интеграционный тест в `F:\nlxss\client\tests\integration.rs`: `#[test] fn test_client_bridge_tunnel()` — симуляция обмена пакетами через 3-хоповый туннель.
     - Юнит-тест в `client/src/lib.rs`: `#[test] fn test_client_retry()` — проверка логики повторов при сбоях туннеля.
     - Юнит-тест в `bridge/src/lib.rs`: `#[test] fn test_bridge_decrypt_forward()` — проверка дешифрования и пересылки.
     - Цель покрытия: 80% для `client` и `bridge`.
   - **Оценка времени**: 3-4 дня.
   - **Лог**: `{"timestamp": "2025-05-09T12:00:00Z", "task": "Client-bridge interaction", "status": "completed", "details": "Implemented I2P tunnel communication between client and bridge"}`.

### Medium Priority

6. **Implement Full SAM Protocol** `[ ]`

   - **Описание**: Полностью реализовать SAM-протокол для взаимодействия с I2P-роутером.
   - **Детали**:

     - Обновить `F:\nlxss\utils\src\i2p\sam.rs`:

       - Заменить заглушку:

         ```rust
         use tokio::net::TcpStream;
         use thiserror::Error;

         #[derive(Error, Debug)]
         pub enum SamError {
             #[error("Connection error: {0}")]
             Connection(#[from] std::io::Error),
             #[error("Protocol error: {0}")]
             Protocol(String),
         }

         pub struct SamClient {
             stream: TcpStream,
             destination: Option<String>,
         }

         impl SamClient {
             pub async fn connect(addr: &str) -> Result<Self, SamError> {
                 let stream = TcpStream::connect(addr).await?;
                 let mut client = SamClient { stream, destination: None };
                 client.send_command("HELLO VERSION MIN=3.1 MAX=3.1\n").await?;
                 let response = client.read_response().await?;
                 if !response.contains("RESULT=OK") {
                     return Err(SamError::Protocol(response));
                 }
                 Ok(client)
             }
             pub async fn create_session(&mut self, destination: &str) -> Result<String, SamError> {
                 let command = format!("SESSION CREATE STYLE=STREAM DESTINATION={} ID=nlxss\n", destination);
                 self.send_command(&command).await?;
                 let response = self.read_response().await?;
                 if response.contains("RESULT=OK") {
                     self.destination = Some(destination.to_string());
                     Ok(destination.to_string())
                 } else {
                     Err(SamError::Protocol(response))
                 }
             }
             pub async fn generate_dest() -> Result<String, SamError> {
                 let mut client = Self::connect("127.0.0.1:45677").await?;
                 client.send_command("DEST GENERATE\n").await?;
                 let response = client.read_response().await?;
                 if response.contains("RESULT=OK") {
                     let dest = response.split("DEST=").nth(1).ok_or_else(|| SamError::Protocol("No destination".into()))?;
                     Ok(dest.trim().to_string())
                 } else {
                     Err(SamError::Protocol(response))
                 }
             }
             async fn send_command(&mut self, command: &str) -> Result<(), SamError> {
                 self.stream.write_all(command.as_bytes()).await?;
                 Ok(())
             }
             async fn read_response(&mut self) -> Result<String, SamError> {
                 let mut buf = vec![0u8; 1024];
                 let n = self.stream.read(&mut buf).await?;
                 Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
             }
         }
         ```

       - Добавить методы для других SAM-команд:
         - `async fn stream_connect(&mut self, dest: &str) -> Result<TcpStream, SamError>`
         - `async fn datagram_send(&mut self, data: &[u8], dest: &str) -> Result<(), SamError>`
         - `async fn reconnect(&mut self) -> Result<(), SamError>` — переподключение с экспоненциальной задержкой (10s, 20s, 40s).

     - Интегрировать с `client`:
       - Обновить `Client::new` для принятия `Session`:
         ```rust
         impl Client {
             pub async fn new(session: Session) -> Result<Self, ClientError> {
                 let tun = TunInterface::new()?;
                 let network = Network::new("127.0.0.1:45678".parse()?).await?;
                 let crypto = I2pCrypto::new();
                 let sam = SamClient::connect("127.0.0.1:45677").await?;
                 Ok(Client { tun, network, crypto, sam, session })
             }
         }
         ```
       - Связать сессию с I2P-назначением через `SamClient::create_session`.
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::i2p::sam`, `utils::net`, `tokio`.
   - **Тесты**:
     - Интеграционный тест в `F:\nlxss\utils\tests\integration.rs`: `#[test] fn test_sam_full_protocol()` — подключение к локальному I2P-роутеру (127.0.0.1:7656) и проверка создания сессии.
     - Юнит-тест в `sam.rs`: `#[test] fn test_generate_dest()` — проверка формата ключа назначения.
     - Мок-тест с `mockall`: `#[test] fn test_sam_reconnect()` — проверка логики переподключения.
     - Цель покрытия: 85% для `sam.rs`.
   - **Оценка времени**: 3-5 дней.
   - **Лог**: `{"timestamp": "2025-05-14T12:00:00Z", "task": "Full SAM protocol", "status": "completed", "details": "Implemented SAM protocol with session management and reconnection"}`.

7. **Conduct Load Testing** `[ ]`

   - **Описание**: Провести нагрузочные тесты для оценки производительности и масштабируемости сети.
   - **Детали**:

     - Создать `F:\nlxss\tests\load.rs`:

       ```rust
       use std::time::Instant;
       use tokio::spawn;

       #[tokio::test]
       async fn test_load_1000_packets() {
           let mut client = Client::new().await.unwrap();
           let mut bridge = Bridge::new().await.unwrap();
           let start = Instant::now();
           for _ in 0..1000 {
               spawn(async move {
                   client.start().await.unwrap();
               });
           }
           let duration = start.elapsed();
           assert!(duration.as_secs() < 2, "Load test took {}s", duration.as_secs());
       }
       ```

     - Добавить `criterion` в `[dev-dependencies]` в `F:\nlxss\Cargo.toml`:
       ```toml
       [dev-dependencies]
       criterion = "0.5"
       sysinfo = "0.30"
       ```
     - Создать `F:\nlxss\benches\network.rs`:

       ```rust
       use criterion::{criterion_group, criterion_main, Criterion};
       use utils::net::Network;

       fn bench_network(c: &mut Criterion) {
           c.bench_function("send_packet", |b| {
               b.iter(|| {
                   let mut network = Network::new("127.0.0.1:45678".parse().unwrap()).unwrap();
                   network.send_packet(&[0u8; 100], "127.0.0.1:45678".parse().unwrap()).unwrap();
               });
           });
       }

       criterion_group!(benches, bench_network);
       criterion_main!(benches);
       ```

     - Добавить тест производительности туннеля:

       - В `F:\nlxss\tests\load.rs` добавить:
         ```rust
         #[tokio::test]
         async fn test_tunnel_100_packets() {
             let netdb = NetDb::new(&I2pCrypto::new(), "127.0.0.1:4567".parse().unwrap()).await.unwrap();
             let tunnel = Tunnel::new(&netdb, I2pCrypto::new(), 3).unwrap();
             let start = Instant::now();
             for _ in 0..100 {
                 tunnel.send_data(&[0u8; 100]).await.unwrap();
             }
             let duration = start.elapsed();
             assert!(duration.as_millis() < 500, "Tunnel test took {}ms", duration.as_millis());
         }
         ```

       ```

       ```

     - Измерить метрики:
       - Задержка: время от отправки `client` до получения `bridge`.
       - Использование CPU: использовать `sysinfo` для мониторинга.
       - Накладные расходы PoW: время выполнения `compute_pow`.
     - Проверить тесты и бенчмарки: `cargo test --all && cargo bench`.
     - Сохранить результаты бенчмарков в `target/criterion/report`.

   - **Зависимости**: `client`, `bridge`, `utils::i2p::tunnels`, `utils::net`, `tokio`, `criterion`, `sysinfo`.
   - **Тесты**:
     - Интеграционный тест в `tests/load.rs`: `#[test] fn test_load_1000_packets()` — проверка производительности под нагрузкой.
     - Интеграционный тест: `#[test] fn test_tunnel_100_packets()` — проверка производительности туннеля.
     - Цель покрытия: 80% для кода нагрузочных тестов.
   - **Оценка времени**: 2-3 дня.
   - **Лог**: `{"timestamp": "2025-05-17T12:00:00Z", "task": "Load testing", "status": "completed", "details": "Conducted load tests with 1000 packets/sec and benchmarked performance"}`.

8. **Enhance Error Handling and Recovery** `[ ]`

   - **Описание**: Добавить комплексную обработку ошибок и механизмы восстановления для сетевых и туннельных операций.
   - **Детали**:

     - Обновить `F:\nlxss\utils\src\i2p\tunnels.rs`:

       - Добавить логику повторов в `send_data`:

         ```rust
         use tokio::time::{sleep, Duration};

         impl Tunnel {
             pub async fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, TunnelError> {
                 for attempt in 0..3 {
                     match self.encrypt_and_send(data).await {
                         Ok(payload) => return Ok(payload),
                         Err(e) if attempt < 2 && matches!(e, TunnelError::Encryption(_)) => {
                             log::error!("Tunnel send attempt {} failed: {}", attempt, e);
                             sleep(Duration::from_secs(5)).await;
                         }
                         Err(e) => {
                             log::error!("Tunnel send failed: {}", e);
                             return Err(e);
                         }
                     }
                 }
                 Err(TunnelError::MaxRetriesExceeded)
             }
             async fn encrypt_and_send(&self, data: &[u8]) -> Result<Vec<u8>, TunnelError> {
                 let mut payload = data.to_vec();
                 for (i, hop) in self.hops.iter().enumerate().rev() {
                     payload = self.keys[i].encrypt(&payload, &hop.public_key)?;
                 }
                 Ok(payload)
             }
         }
         ```

     - Обновить `F:\nlxss\utils\src\net.rs`:

       - Добавить таймаут в `receive_packet`:

         ```rust
         use tokio::time::timeout;

         impl Network {
             async fn receive_packet(&mut self) -> Result<(Vec<u8>, SocketAddr), io::Error> {
                 let result = timeout(Duration::from_secs(10), self.socket.recv_from(&mut self.buffer)).await
                     .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Receive timeout"))??;
                 Ok(result)
             }
         }
         ```

     - Улучшить логирование:
       - Добавить `log::error!` для всех случаев ошибок в `client`, `bridge`, `utils::net`, `utils::i2p`:
         ```rust
         log::error!("Failed to send packet: {}", error);
         ```
     - Проверить сборку и тесты: `cargo build --all && cargo test --all`.

   - **Зависимости**: `utils::i2p::tunnels`, `utils::net`, `client`, `bridge`, `tokio`, `log`.
   - **Тесты**:
     - Юнит-тест в `tunnels.rs`: `#[test] fn test_tunnel_retry()` — симуляция сбоя соединения и проверка повторов.
     - Юнит-тест в `net.rs`: `#[test] fn test_network_timeout()` — проверка поведения таймаута.
     - Интеграционный тест в `F:\nlxss\client\tests\integration.rs`: `#[test] fn test_client_recovery()` — симуляция сбоя туннеля и проверка восстановления.
     - Цель покрытия: 85% для `tunnels.rs` и `net.rs`.
   - **Оценка времени**: 2-3 дня.
   - **Лог**: `{"timestamp": "2025-05-20T12:00:00Z", "task": "Error handling and recovery", "status": "completed", "details": "Added retry logic, timeouts, and enhanced logging"}`.

### Low Priority

9. **Implement Telegram-Based Authentication** `[ ]`

   - **Описание**: Интегрировать аутентификацию через Telegram с использованием Tauri-приложения и Vue-фронтенда.
   - **Детали**:

     - Настроить Tauri-проект в `F:\nlxss\auth`:
       - Выполнить `cargo create-tauri-app auth` с Vue-фронтендом.
       - Настроить `tauri.conf.json` с именем приложения `nlxss-auth`.
     - Реализовать Vue-фронтенд в `F:\nlxss\auth\src`:
       - Создать `Login.vue` с виджетом Telegram Bot API.
       - Использовать npm-пакет `@xai/telegram-login` для интеграции с ботом.
     - Реализовать бэкенд в `F:\nlxss\auth\src-tauri\src\main.rs`:

       ```rust
       use reqwest::Client;
       use std::time::{Instant, Duration};
       use thiserror::Error;

       #[derive(Error, Debug)]
       pub enum AuthError {
           #[error("API error: {0}")]
           Api(#[from] reqwest::Error),
           #[error("Invalid token")]
           InvalidToken,
       }

       pub struct Session {
           id: String,
           user_id: i64,
           expires: Instant,
       }

       pub struct SessionStore {
           sessions: HashMap<String, Session>,
       }

       impl SessionStore {
           pub fn new() -> Self { SessionStore { sessions: HashMap::new() } }
           pub fn add_session(&mut self, session: Session) { self.sessions.insert(session.id.clone(), session); }
       }

       #[tauri::command]
       async fn telegram_login(token: &str) -> Result<Session, AuthError> {
           let client = Client::new();
           let response = client.get(format!("https://api.telegram.org/bot{}/getMe", token)).await?;
           if response.status().is_success() {
               let user: serde_json::Value = response.json().await?;
               let user_id = user["result"]["id"].as_i64().ok_or(AuthError::InvalidToken)?;
               let session = Session {
                   id: hex::encode(rand::random::<[u8; 16]>()),
                   user_id,
                   expires: Instant::now() + Duration::from_secs(3600),
               };
               Ok(session)
           } else {
               Err(AuthError::InvalidToken)
           }
       }
       ```

     - Интегрировать с `client`:
       - Обновить `Client::new` для принятия `Session`:
         ```rust
         impl Client {
             pub async fn new(session: Session) -> Result<Self, ClientError> {
                 let tun = TunInterface::new()?;
                 let network = Network::new("127.0.0.1:45678".parse()?).await?;
                 let crypto = I2pCrypto::new();
                 let sam = SamClient::connect("127.0.0.1:45677").await?;
                 Ok(Client { tun, network, crypto, sam, session })
             }
         }
         ```
       - Связать сессию с I2P-назначением через `SamClient::create_session`.
     - Проверить фронтенд и бэкенд: `cargo tauri dev && cargo build --all`.

   - **Зависимости**: `client`, `utils::i2p::sam`, `tauri`, `@xai/telegram-login`.
   - **Тесты**:
     - Интеграционный тест в `F:\nlxss\auth\tests\integration.rs`: `#[test] fn test_telegram_auth()` — мок Telegram API, проверка создания сессии.
     - Юнит-тест в `auth/src-tauri/src/main.rs`: `#[test] fn test_session_store()` — проверка управления сессиями.
     - UI-тест с `cypress`: `#[test] fn test_login_ui()` — проверка потока входа.
     - Цель покрытия: 80% для бэкенда `auth`.
   - **Оценка времени**: 5-7 дней.
   - **Лог**: `{"timestamp": "2025-05-27T12:00:00Z", "task": "Telegram authentication", "status": "completed", "details": "Implemented Telegram login with Tauri and Vue"}`.

10. **Set Up CI/CD Pipeline** `[ ]`
    - **Описание**: Настроить автоматизированное тестирование и сборку с помощью GitHub Actions.
    - **Детали**:
      - Создать `F:\nlxss\.github\workflows\ci.yml`:
        ```yaml
        name: CI
        on: [push, pull_request]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v3
              - uses: actions-rs/toolchain@v1
                with:
                  toolchain: stable
              - run: cargo build --all
              - run: cargo test --all
              - run: cargo tarpaulin --out Html
              - run: cargo clippy -- -D warnings
              - run: cargo fmt -- --check
              - uses: codecov/codecov-action@v3
                with:
                  files: ./target/tarpaulin-report.html
        ```
      - Добавить бейдж в `F:\nlxss\README.md`:
        ```markdown
        [![CI](https://github.com/<user>/nlxss/actions/workflows/ci.yml/badge.svg)](https://github.com/<user>/nlxss/actions)
        ```
      - Проверить локальную совместимость: `cargo build --all && cargo test --all`.
      - Убедиться, что pipeline проходит на GitHub при push/pull request.
      - Загрузить отчет о покрытии на Codecov.

- **Зависимости**: Все модули.
- **Тесты**:
  - Проверить успешное выполнение pipeline на GitHub.
  - Проверить отчет о покрытии в `target/tarpaulin-report.html`.
- **Оценка времени**: 1-2 дня.
- **Лог**: `{"timestamp": "2025-05-29T12:00:00Z", "task": "CI/CD setup", "status": "completed", "details": "Configured GitHub Actions with build, test, and coverage"}`.

11. **Write Comprehensive Documentation** `[ ]`
    - **Описание**: Документировать проект с деталями API, руководством пользователя и обзором архитектуры.
    - **Детали**:
      - Добавить `rustdoc`-комментарии ко всем публичным методам в `client`, `bridge`, `server`, `p2p`, `utils`. Пример:
        ```rust
        /// Sends a packet through the tunnel with multi-layer encryption.
        ///
        /// # Arguments
        /// * `data` - The data to send.
        ///
        /// # Returns
        /// The encrypted packet or a `TunnelError` on failure.
        pub async fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, TunnelError>;
        ```
      - Сгенерировать документацию: `cargo doc --open`.
      - Обновить `F:\nlxss\README.md` с разделами:
        - **Overview**: Описание децентрализованного VPN и интеграции с I2P.
        - **Setup**: Инструкции по установке Rust, клонированию репозитория и выполнению `cargo build`.
        - **Usage**: Пример запуска `client` и подключения к `bridge`.
        - **Architecture**: Диаграмма потока `client` → `bridge` → `server` с I2P-туннелями.
      - Создать `F:\nlxss\docs\architecture.md`:
        - Описать взаимодействие модулей (`NetDb` → `Tunnel` → `Network`).
        - Объяснить ElGamal-шифрование и поиск Kademlia.
      - Проверить документацию: `cargo doc --open`.
      - Проверить `README.md` на синтаксис с помощью `markdownlint`.

- **Зависимости**: Все модули.
- **Тесты**:
  - Убедиться, что документация открывается в браузере: `cargo doc --open`.
  - Проверить читаемость `README.md` с `markdownlint`.
- **Оценка времени**: 3-5 дней.
- **Лог**: `{"timestamp": "2025-06-03T12:00:00Z", "task": "Documentation", "status": "completed", "details": "Wrote rustdoc, README, and architecture docs"}`.

## Detailed Plan

### Phase 1: Core Functionality and Stabilization (1-2 weeks)

- **Tasks**: 1 (Fix i2p Structure), 2 (ElGamal), 3 (find_node), 4 (PoW + Reputation), 5 (Client-Bridge).
- **Goals**:
  - Стабилизировать сборку, исправив структуру `utils/src/i2p`.
  - Реализовать ядро VPN с безопасными I2P-туннелями.
  - Обеспечить масштабируемое обнаружение узлов и защиту от спама.
- **Steps**:
  1. Исправить структуру `utils/src/i2p`, убрав поддиректории и обновив импорты.
  2. Реализовать многослойное ElGamal-шифрование в `tunnels.rs`.
  3. Разработать итеративный `find_node` в `netdb.rs`.
  4. Улучшить PoW и репутацию в `crypto.rs` и `netdb.rs`.
  5. Интегрировать взаимодействие `client`-`bridge` с туннелями.
  6. Написать юнит- и интеграционные тесты для каждой задачи.
  7. Логировать прогресс в `logs/res.json` и отмечать задачи `[x]`.
- **Dependencies**: Стабильные `utils::net`, `utils::i2p::crypto`, `utils::i2p::netdb`.

### Phase 2: Stability and Integration (1-2 weeks)

- **Tasks**: 6 (SAM), 7 (Load Testing), 8 (Error Handling).
- **Goals**:
  - Обеспечить полную интеграцию с I2P-роутером через SAM.
  - Проверить производительность под нагрузкой и улучшить восстановление после ошибок.
- **Steps**:
  1. Реализовать команды SAM в `sam.rs`.

2. Провести нагрузочные тесты с симуляцией трафика.
3. Добавить логику повторов и таймаутов в `tunnels.rs` и `net.rs`.
4. Обновить тесты для нового функционала и пограничных случаев.
5. Логировать прогресс в `logs/res.json` и отмечать задачи `[x]`.

- **Dependencies**: Завершение Phase 1.

### Phase 3: User Experience and Deployment (2-3 weeks)

- **Tasks**: 9 (Telegram Auth), 10 (CI/CD), 11 (Documentation).
- **Goals**:
  - Обеспечить удобную аутентификацию через Telegram.
  - Автоматизировать тестирование и обеспечить качество кода.
  - Документировать проект для разработчиков и пользователей.
- **Steps**:
  1. Разработать Tauri + Vue приложение для Telegram-аутентификации.
  2. Настроить workflow GitHub Actions.
  3. Написать `rustdoc` и руководства пользователя.
  4. Протестировать поток аутентификации и pipeline CI.
  5. Логировать прогресс в `logs/res.json` и отмечать задачи `[x]`.
- **Dependencies**: Завершение Phase 1 и 2.

## Notes

- **Testing Strategy**:

  - Поддерживать покрытие >80% с помощью `cargo tarpaulin`.
  - Использовать `mockall` для тестирования сетевых и SAM-взаимодействий.
  - Запускать интеграционные тесты с реальным I2P-роутером (localhost:7656), когда возможно, или использовать моки.
  - Пример настройки теста:
    ```rust
    #[tokio::test]
    async fn test_example() {
        env_logger::init();
        let result = function_to_test().await;
        assert!(result.is_ok());
    }
    ```

- **Logging**:

  - Использовать `serde_json` для записи логов:

    ```rust
    use serde_json::json;
    use std::fs::OpenOptions;
    use std::io::Write;

    fn log_task(task: &str, status: &str, details: &str) {
        let entry = json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "task": task,
            "status": status,
            "details": details
        });
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open("logs/res.json")
            .unwrap();
        writeln!(file, "{}", entry).unwrap();
    }
    ```
