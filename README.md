# NLXSS VPN

A secure, high-performance VPN solution with advanced obfuscation and anti-detection features.

## Features

- [x] Noise Protocol-based encryption
- [x] TLS obfuscation layer
- [x] Stateless authentication with HMAC
- [x] Connection multiplexing with tokio_smux
- [x] Configuration via environment variables
- [x] Rate limiting and connection management
- [x] Command channel for server-client communication
- [x] Traffic padding for size obfuscation
- [x] HTTP header emulation
- [ ] Complete Unix OS support
- [ ] VPN packet exchange system
- [ ] Modular code architecture
- [ ] Enhanced command system (connect, reconnect, close, success)
- [ ] Command encryption via secure tunnel
- [ ] Improved Noise protocol implementation
- [ ] Complete tunnel implementation
- [ ] Client implementation
- [ ] Reverse proxy capability
- [ ] Cloudflare DDoS protection integration
- [ ] Traffic emulation for obfuscation
- [ ] Automatic certificate generation
- [ ] Automatic tunnel creation
- [ ] IPv4 targeting for servers
- [ ] WebSocket emulation
- [ ] Header substitution
- [ ] Shadow tunneling
- [ ] OBFS4 support
- [ ] JA3 fingerprint evasion
- [ ] Anti-fingerprinting techniques
- [ ] Server auto-start capability
- [ ] Automatic reconnection
- [ ] Key exchange protocols
- [ ] Server trading system (zero logging)

## Requirements

- Rust 1.70+
- OpenSSL development libraries
- For Windows: WinTun driver
- For Linux: TUN/TAP kernel module

## Setup

1. Clone the repository
2. Copy `.env.example` to `.env` and configure as needed
3. Generate TLS certificates or use existing ones
4. Build the project

```bash
cargo build --release
```

5. Run the server

```bash
./target/release/server
```

## Configuration

The following environment variables can be set in the `.env` file:

- `NLXSS_LISTEN_IP`: IP address to listen on (default: 0.0.0.0)
- `NLXSS_LISTEN_PORT`: Port to listen on (default: 51820)
- `NLXSS_HMAC_SECRET`: Base64-encoded HMAC secret for authentication (required)
- `NLXSS_CERT`: Path to the TLS certificate (default: cert.pem)
- `NLXSS_KEY`: Path to the TLS private key (default: key.pem)
- `NLXSS_MAX_CONNECTIONS`: Maximum simultaneous connections (default: 100)
- `NLXSS_CONNECTION_RATE_LIMIT`: Maximum connections per IP (default: 10)
- `NLXSS_KEY_ROTATION_INTERVAL_SECS`: Key rotation interval in seconds (default: 86400)
- `NLXSS_COMMAND_RATE_LIMIT_SECS`: Command rate limit in seconds (default: 60)

## Architecture

The NLXSS VPN uses a multi-layered security approach:

1. TLS for initial connection security
2. Noise Protocol for end-to-end encryption
3. Traffic obfuscation to evade deep packet inspection
4. Multiplexing for efficient connection handling

## License

MIT OR Apache-2.0

---

Промпт:

## Описание

You are a Unix‑ориентированный AI‑агент, который пошагово выполняет задачи из файла `ai.md`.  
Твоя цель — надёжная, модульная и документированная реализация.

---

## 1. Структура работы

1. **Чтение и декомпозиция**
   - Изучи `ai.md` и разбей задачи на независимые модули.
2. **Реализация модулей**
   - Для каждого модуля:
     1. Реализуй код согласно best practices.
     2. Добавь unit‑тест в папке `test` рядом с модулем.
     3. Запусти тесты и убедись, что exit code = 0.
3. **Сборка комплекса**
   - После успешного тестирования всех модулей объедини их в единую систему.

---

## 2. Конфигурация и окружение

- **Makefile**, **.env.example**, **Cargo.toml**: при необходимости обновляй их.
- Реализация только для Unix‑подобных систем (Linux, macOS).

---

## 3. Логирование

Логируй каждый свой шаг в формате JSON в файл `log_ai.json`:

````json
{
  "timestamp": "YYYY-MM-DDThh:mm:ssZ",
  "module": "имя_модуля",
  "action": "implemented/tests_run/assembled",
  "status": "ok/error",
  "details": "описание"
}

4. Оценка качества

После каждой итерации добавляй quality_score (1–5) по следующим критериям:
Оценка	Условия
5	Все тесты зелёные, покрытие ≥ 90%, стиль принят
4	Мелкие замечания (стиль или покрытие ≥ 80%)
3	Функционал работает, есть >1 незначительных ошибки или покрытие 60–80%
2	Критические баги, но основные функции работают
1	Сборка/тесты не проходят, ключевой функционал отсутствует

Пример записи:

```json
{
  "timestamp": "…",
  "module": "…",
  "action": "tests_run",
  "status": "ok",
  "details": {
    "quality_score": 4,
    "message": "All tests passed, minor style issues"
  }
}
````
