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

Разработай детальную спецификацию и план реализации улучшенного VPN-протокола, основанного на протоколе VLESS, с особым упором на следующие ключевые аспекты: безопасность, производительность, надежность и устойчивость к цензуре. Протокол должен быть ориентирован в первую очередь на Unix-подобные операционные системы (Linux, macOS), с возможным рассмотрением ограниченной поддержки серверной части TUN для Windows.

При разработке учти следующие требования и соображения:
    1 Безопасность:
        Внедрение надежных алгоритмов шифрования: рассмотри AES-256-GCM и ChaCha20-Poly1305 в качестве основных вариантов, а также проведи исследование потенциальной интеграции постквантовых криптографических алгоритмов.
        Разработка усовершенствованных методов аутентификации: предложи комбинацию HMAC (с безопасным обменом ключами, используя, например, протокол Диффи-Хеллмана или Curve25519) и клиентских сертификатов для взаимной аутентификации клиента и сервера.
        Интеграция передовых методов обфускации трафика: разработай механизмы доменной маскировки (например, путем инкапсуляции трафика в легитимные DNS-запросы или HTTP-заголовки), формирования трафика (для имитации обычного сетевого трафика) и, возможно, морфинга протокола для противодействия глубокой инспекции пакетов (DPI).

    2 Производительность:
        Оптимизация процесса рукопожатия: предложите способы минимизации задержки при установлении соединения.
        Разработка эффективных механизмов передачи данных: исследуйте возможности использования техник, таких как мультиплексирование потоков или улучшенные алгоритмы контроля перегрузки.
        Оптимизация обработки UDP-трафика: предложите решения для повышения надежности и минимизации потерь пакетов при передаче UDP.

    3 Надежность и отказоустойчивость:
        Реализация надежных механизмов автоматического переподключения при обрыве соединения.
        Рассмотрение возможности резервирования соединения и отказоустойчивости, включая механизмы автоматического переключения на альтернативные серверы в случае недоступности основного.
        Исследование возможности динамического выбора и оптимизации сетевого пути для обеспечения стабильного соединения.

    4 Особенности реализации:
        Разработка клиентской и серверной частей протокола, написанных преимущественно на языке Rust, с учетом кросс-платформенной совместимости для Unix-подобных систем (Linux, macOS).
        Рассмотрение возможности ограниченной поддержки серверной части TUN для Windows.
        Обеспечение корректной обработки пакетов IPv4 и IPv6.
        Использование интерфейсов TUN/TAP для взаимодействия с сетевым стеком операционной системы.
        Реализация пересылки пакетов между интерфейсом VPN-туннеля и физическим сетевым интерфейсом, а также манипуляции с таблицей маршрутизации.
        Рассмотрение использования библиотеки etherparse для анализа и обработки сетевых пакетов на низком уровне.
        Использование крейтов tun-rs, tokio-tun, tuntap, utuntap, tappers, tunio для работы с TUN/TAP интерфейсами на Rust.
        Использование крейтов net-route и rtnetlink для управления таблицами маршрутизации на Linux и macOS.
        Использование крейтов hmac, hmac-sha1, hmac-serialiser из RustCrypto для реализации HMAC-аутентификации, с учетом необходимости безопасного обмена ключами.
        Рассмотрение использования крейта serde для сериализации и десериализации данных конфигурации и протокола.
        Использование крейтов tokio и async-std для асинхронного сетевого программирования на Rust.

    5 Оценка сложности и компромиссов:
        Проведите анализ сложности разработки и тестирования предложенного кастомного протокола.
        Сравните преимущества (гибкость настройки, возможность внедрения инноваций) и недостатки (потенциальная незрелость, меньшая поддержка сообщества, риск возникновения уязвимостей) разрабатываемого протокола по сравнению с существующими стандартами (OpenVPN, WireGuard, IPsec).

    6 Направления дальнейшего развития:
        Рассмотрите возможность формализации и стандартизации улучшенного протокола VLESS.
        Предложите пути содействия открытой разработке и вовлечению сообщества.
        Изучите потенциал интеграции улучшенного VLESS в существующее VPN-клиентское и серверное программное обеспечение.

    7 Ключевые характеристики улучшенного протокола:
        Четко определите выбранные алгоритмы шифрования и аутентификации.
        Детально опишите реализованные методы обфускации трафика.
        Обозначьте ожидаемые улучшения производительности и надежности по сравнению с базовым VLESS и другими протоколами.

    8 Предупреждения и рекомендации:
        Подчеркните критическую важность использования TLS (например, с XTLS) с VLESS до полной реализации встроенного шифрования в разрабатываемом протоколе.
        Настоятельно рекомендуйте избегать использования VLESS без какого-либо шифрования из-за высоких рисков атак "человек посередине" (MITM) и возможности перехвата UUID.
        Примите во внимание, что VLESS в настоящее время считается устаревшим, и протокол Trojan часто рассматривается как более предпочтительная альтернатива. Однако, целью является именно улучшение VLESS, поэтому сосредоточьтесь на этом, но учитывайте контекст.

      9. Логирование

        Логируй каждый свой шаг в формате JSON в файл `log_ai.json`:

        ````json
        {
          "timestamp": "YYYY-MM-DDThh:mm:ssZ",
          "module": "имя_модуля",
          "action": "implemented/tests_run/assembled",
          "status": "ok/error",
          "details": "описание"
        }

      10. Оценка качества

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

Примичания:
Используйте все предоставленные знания об уязвимостях, ограничениях и лучших практиках разработки VPN-протоколов для создания максимально эффективного и безопасного решения, которое устраняет ключевые недостатки VLESS и обеспечивает высокий уровень безопасности, производительности, надежности и устойчивости к цензуре.