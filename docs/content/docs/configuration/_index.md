---
title: Configuration
weight: 20
---

LockPin reads an optional YAML configuration file (`--config /etc/lockpin/lockpin.yaml`), overlays `LOCKPIN_*` environment variables, applies built-in defaults, and validates every security and storage invariant before starting.

## Precedence

1. **CLI runtime flags** (`--dev-insecure-localhost`, `--lift-lockdown-on-boot` on `serve`) — never accepted from YAML.
2. **Environment variables** (`LOCKPIN_*`, plus legacy aliases `SESSION_TTL` and `ENABLE_LEGACY_RS256`) — override YAML values.
3. **YAML configuration file** (`--config <path>`).
4. **Built-in defaults** applied when keys are omitted or zero-valued.

Secrets (`master_key`, PostgreSQL `dsn`, SMTP `password`, Telegram `bot_token`) are never deserialized from YAML. Provide them either through `*_file` paths pointing to restricted files (`0600`/`0400`) or via their corresponding environment variables.

## Complete Annotated `lockpin.yaml`

This matches [`lockpin.example.yaml`](https://github.com/sphildreth/lockpin/blob/main/lockpin.example.yaml) in the repository:

```yaml
# LockPin Example Configuration
# Secrets must be supplied via file paths (*_file) or LOCKPIN_* environment variables.

issuer: "https://auth.lab.example.com"   # Must be HTTPS (except explicit --dev-insecure-localhost)
listen_addr: "0.0.0.0:8080"
# control_socket: "/var/lib/lockpin/lockpin.ctl.sock" # Optional 0600 Unix socket for out-of-band CLI lockdown control

trusted_proxies:
  - "127.0.0.1/32"
  - "10.10.0.0/24"                       # Forwarded / X-Forwarded-* ignored outside these CIDRs

security:
  master_key_file: "/run/secrets/lockpin_master.key" # Raw 32-byte or 64-char hex key (mode 0600 or 0400)
  session_idle_timeout: "12h"
  session_max_lifetime: "168h"
  admin_require_mfa: true                # Require MFA for all /api/v1/admin/* endpoints
  admin_mfa_max_age: "1h"                # Maximum MFA freshness for general admin access
  admin_sensitive_mfa_max_age: "15m"     # Tighter MFA freshness for key rotation, backup, admin/app edits
  account_reauth_window: "10m"           # Fresh auth window before modifying TOTP, passkeys, or recovery codes
  enable_legacy_rs256: false             # Opt-in only (ENABLE_LEGACY_RS256 / LOCKPIN_ENABLE_LEGACY_RS256)
  personas_enabled: false                # Hard v1 kill-switch; reserved for v2 non-prod Persona Mode
  password_min_length: 12
  argon2_memory_kib: 65536
  argon2_iterations: 3
  argon2_parallelism: 2
  rate_limit:
    general_requests_per_window: 60      # Per-IP limit for /oidc/token, /auth/tx, /auth/webauthn/*
    credential_requests_per_window: 10   # Per-IP limit for /password, /totp, /recovery, /enroll, /account/password
    window: "1m"
    max_tracked_keys: 4096
    account_lockout_threshold: 5         # Consecutive failures before exponential cooldown
    account_lockout_window: "15m"
    account_lockout_base_duration: "1m"
    account_lockout_max_duration: "15m"

storage:
  provider: "decentdb"                   # Required: "decentdb" or "postgres" (never auto-switches)
  decentdb:
    path: "/var/lib/lockpin/lockpin.ddb"
    encrypt: false                       # Optional: enable XChaCha20-Poly1305 TDE (LOCKPIN_DECENTDB_ENCRYPT)
  postgres:
    dsn_file: "/run/secrets/lockpin_pg_dsn"
    max_open_conns: 15

logging:
  level: "info"
  format: "json"                         # "json" or "text" via log/slog

smtp:                                    # Optional; required only for outbound invite/recovery emails
  enabled: false
  host: ""
  port: 587
  from: "LockPin <auth@lab.example.com>"
  username: ""
  password_file: ""

notifications:
  telegram:                              # Optional; security alerts via Telegram Bot API outbox
    enabled: false
    bot_token_file: ""                   # Path to bot token (mode 0600/0400) or LOCKPIN_TELEGRAM_BOT_TOKEN
    chat_id: ""                          # User, group, or supergroup/channel chat ID
    thread_id: 0                         # Optional forum topic ID for Telegram supergroups
    api_base_url: "https://api.telegram.org"
    timeout: "10s"
    dedup_window: "5m"                   # Cooldown per (event_type, target, ip) to prevent alert storms
    events:
      - "auth.rate_limited"
      - "oidc.refresh_reuse_detected"
      - "admin.access_denied"
      - "credential.webauthn_failed"
      - "auth.webauthn_failed"
      - "credential.changed"
      - "admin.sessions.revoke_all"
      - "signing_key.rotated"
      - "security.lockdown_changed"
```

## Reference Tables

### Core & Server

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `issuer` | `LOCKPIN_ISSUER` | string | — | Yes | Exact `https://` origin without trailing slash, query, or fragment. Used for OIDC discovery, cookies, and WebAuthn `RPID`/`Origin`. `http://` is permitted only on loopback (`localhost`, `127.0.0.1`, `::1`) with `--dev-insecure-localhost`. |
| `listen_addr` | `LOCKPIN_LISTEN_ADDR` | string | `0.0.0.0:8080` | No | HTTP bind address and port. |
| `control_socket` | `LOCKPIN_CONTROL_SOCKET` | string | `<decentdb_dir>/lockpin.ctl.sock` (DecentDB); empty (PostgreSQL) | No | Path to the `0600` Unix domain socket used for out-of-band `lockpin lockdown` commands. Its parent directory must be a dedicated `0700` directory (shared system directories such as `/tmp` or `/run` are rejected). |
| `trusted_proxies` | `LOCKPIN_TRUSTED_PROXIES` | list / CSV | `[]` | Recommended | Reverse-proxy IPs or small CIDRs trusted to supply `X-Forwarded-For` and call `/auth/forward`. Wildcards and prefixes wider than IPv4 `/24` or IPv6 `/64` are rejected by validation; empty lists degrade proxy trust on `/about` and in `lockpin doctor`. |
| *(runtime only)* | `LOCKPIN_DEV_INSECURE_LOCALHOST` | bool | `false` | No | Same as `--dev-insecure-localhost`. Allows `http://` loopback issuer and Telegram API URL for local development only. |
| *(runtime only)* | `LOCKPIN_EMERGENCY_LIFT_ON_BOOT` | bool | `false` | No | Same as `serve --lift-lockdown-on-boot`. One-shot failsafe that lifts active `freeze`/`evacuate` lockdown during startup. Surfaces `Degraded` on `/about` until unset. |

### Security & Sessions

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `security.master_key_file` | `LOCKPIN_MASTER_KEY_FILE` | string | — | Yes* | Path to raw 32-byte or 64-character hex master key. Permissions must be `0600` or `0400`. |
| *(env only)* | `LOCKPIN_MASTER_KEY` | string | — | Yes* | Inline master key alternative to `master_key_file`. (*At least one of file or env is required.) |
| `security.session_idle_timeout` | `LOCKPIN_SESSION_IDLE_TIMEOUT` | duration | `12h` | No | Must be positive. Idle expiration for browser sessions. |
| `security.session_max_lifetime` | `LOCKPIN_SESSION_MAX_LIFETIME` (fallback: `SESSION_TTL`) | duration | `168h` | No | Must be `>= session_idle_timeout`. Absolute maximum browser session lifetime; rotation preserves immutable `created_at` and caps `expires_at` at `created_at + session_max_lifetime`. |
| `security.admin_require_mfa` | `LOCKPIN_ADMIN_REQUIRE_MFA` | bool | `true` | No | Require MFA verification for all `/api/v1/admin/*` endpoints. |
| `security.admin_mfa_max_age` | `LOCKPIN_ADMIN_MFA_MAX_AGE` | duration | `1h` | No | Must not be negative. Maximum MFA freshness for general admin API reads. |
| `security.admin_sensitive_mfa_max_age` | `LOCKPIN_ADMIN_SENSITIVE_MFA_MAX_AGE` | duration | `15m` | No | Must not be negative and must be `<= admin_mfa_max_age` (when `admin_mfa_max_age > 0`). Enforced on all mutating `/api/v1/admin/*` routes even if `admin_require_mfa` is `false`. |
| `security.account_reauth_window` | `LOCKPIN_ACCOUNT_REAUTH_WINDOW` | duration | `10m` | No | Must not be negative. Fresh authentication window required before changing passwords or managing TOTP, passkeys, or recovery codes. |
| `security.enable_legacy_rs256` | `LOCKPIN_ENABLE_LEGACY_RS256` (fallback: `ENABLE_LEGACY_RS256`) | bool | `false` | No | Opt-in only. Loads/generates legacy `RS256` signing keys alongside `EdDSA` and `ES256`. |
| `security.personas_enabled` | `LOCKPIN_PERSONAS_ENABLED` | bool | `false` | No | Hard v1 kill-switch keeping `synthetic` principals disabled. |
| `security.password_min_length` | `LOCKPIN_PASSWORD_MIN_LENGTH` | int | `12` | No | Minimum password length; enforced floor is `12`. |
| `security.argon2_memory_kib` | — | uint32 | `65536` | No | Argon2id memory in KiB; enforced floor is `65536` (64 MiB). |
| `security.argon2_iterations` | — | uint32 | `3` | No | Argon2id iteration count; enforced floor is `3`. |
| `security.argon2_parallelism` | — | uint8 | `2` | No | Argon2id parallelism; enforced floor is `2`. |

### Rate Limiting & Account Lockout

All counts and durations must be non-negative. `account_lockout_max_duration` must be `>= account_lockout_base_duration` when both are positive.

| YAML Key | Environment Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `security.rate_limit.general_requests_per_window` | `LOCKPIN_RATE_LIMIT_GENERAL_REQUESTS` | int | `60` | Per-IP (and per-client on `/oidc/token`) limit for `/oidc/token`, `/api/about/public`, `/api/v1/auth/tx`, `/api/v1/auth/webauthn/begin`, and `/api/v1/account/reauth/webauthn/begin`. |
| `security.rate_limit.credential_requests_per_window` | `LOCKPIN_RATE_LIMIT_CREDENTIAL_REQUESTS` | int | `10` | Per-IP limit for credential submission endpoints (`/auth/password`, `/auth/totp`, `/auth/recovery`, `/auth/webauthn/finish`, `/auth/enroll`, `/account/password`, `/account/reauth`, `/account/reauth/webauthn/finish`, and `/admin/notifications/test`). |
| `security.rate_limit.window` | `LOCKPIN_RATE_LIMIT_WINDOW` | duration | `1m` | Fixed rate-limit window duration. |
| `security.rate_limit.max_tracked_keys` | `LOCKPIN_RATE_LIMIT_MAX_TRACKED_KEYS` | int | `4096` | Maximum bounded map entries tracked in memory for rate limiting and lockout fallback. |
| `security.rate_limit.account_lockout_threshold` | `LOCKPIN_ACCOUNT_LOCKOUT_THRESHOLD` | int | `5` | Consecutive credential failures per `(account, IP)` before triggering exponential cooldown. |
| `security.rate_limit.account_lockout_window` | `LOCKPIN_ACCOUNT_LOCKOUT_WINDOW` | duration | `15m` | Sliding window for counting consecutive failures. |
| `security.rate_limit.account_lockout_base_duration` | `LOCKPIN_ACCOUNT_LOCKOUT_BASE_DURATION` | duration | `1m` | Initial cooldown duration on first lockout. |
| `security.rate_limit.account_lockout_max_duration` | `LOCKPIN_ACCOUNT_LOCKOUT_MAX_DURATION` | duration | `15m` | Maximum exponential cooldown duration. |

### Storage

See [Storage](storage) for detailed provider guidance.

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `storage.provider` | `LOCKPIN_STORAGE_PROVIDER` | string | — | Yes | Must be `decentdb` or `postgres`. Never auto-switches. |
| `storage.decentdb.path` | `LOCKPIN_DECENTDB_PATH` | string | — | When `decentdb` | Path to the DecentDB `.ddb` database file. |
| `storage.decentdb.encrypt` | `LOCKPIN_DECENTDB_ENCRYPT` | bool | `false` | No | Enables XChaCha20-Poly1305 transparent data encryption derived from the master key (`lockpin-decentdb-tde-v1`). |
| `storage.postgres.dsn_file` | `LOCKPIN_POSTGRES_DSN_FILE` | string | — | When `postgres`* | Path to file containing PostgreSQL connection string. |
| *(env only)* | `LOCKPIN_POSTGRES_DSN` | string | — | When `postgres`* | Inline PostgreSQL DSN alternative to `dsn_file`. (*At least one required for `postgres`.) |
| `storage.postgres.max_open_conns` | `LOCKPIN_POSTGRES_MAX_OPEN_CONNS` | int | `15` | No | Must be positive. Maximum open database connections. |

### Logging

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `logging.level` | `LOCKPIN_LOG_LEVEL` | string | `info` | No | One of `debug`, `info`, `warn`, `error`. |
| `logging.format` | `LOCKPIN_LOG_FORMAT` | string | `json` | No | Structured `log/slog` output format: `json` or `text`. |

### SMTP (Optional Outbound Email)

When `smtp.enabled` is `true`, `smtp.host` and `smtp.from` are required and `smtp.port` must be between `1` and `65535`. Used by the outbox worker for transactional invitation and recovery emails.

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `smtp.enabled` | `LOCKPIN_SMTP_ENABLED` | bool | `false` | No | Enable outbound SMTP delivery. |
| `smtp.host` | `LOCKPIN_SMTP_HOST` | string | `""` | When enabled | SMTP server hostname. |
| `smtp.port` | `LOCKPIN_SMTP_PORT` | int | `587` | No | SMTP server port (`1`–`65535`). |
| `smtp.from` | `LOCKPIN_SMTP_FROM` | string | `""` | When enabled | RFC 5322 sender address (e.g., `LockPin <auth@lab.example.com>`). |
| `smtp.username` | `LOCKPIN_SMTP_USERNAME` | string | `""` | No | Optional SMTP authentication username. |
| `smtp.password_file` | `LOCKPIN_SMTP_PASSWORD_FILE` | string | `""` | No | Path to file containing SMTP password (trailing CR/LF trimmed). |
| *(env only)* | `LOCKPIN_SMTP_PASSWORD` | string | `""` | No | Inline SMTP password alternative to `password_file`. |

### Telegram Security Alerts (Optional)

When `notifications.telegram.enabled` is `true`, a bot token and `chat_id` are required, `timeout` must be positive, and `api_base_url` must use `https://` (`http://` allowed only on loopback with `--dev-insecure-localhost`).

| YAML Key | Environment Variable | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `notifications.telegram.enabled` | `LOCKPIN_TELEGRAM_ENABLED` | bool | `false` | No | Enable Telegram Bot API security alert delivery. |
| `notifications.telegram.bot_token_file` | `LOCKPIN_TELEGRAM_BOT_TOKEN_FILE` | string | `""` | When enabled* | Path to bot token file (must be mode `0600` or `0400`). |
| *(env only)* | `LOCKPIN_TELEGRAM_BOT_TOKEN` | string | `""` | When enabled* | Inline bot token alternative to `bot_token_file`. (*At least one required.) |
| `notifications.telegram.chat_id` | `LOCKPIN_TELEGRAM_CHAT_ID` | string | `""` | When enabled | Target Telegram user, group, or supergroup/channel chat ID. |
| `notifications.telegram.thread_id` | `LOCKPIN_TELEGRAM_THREAD_ID` | int64 | `0` | No | Optional forum topic ID for supergroups (must be `>= 0`). |
| `notifications.telegram.api_base_url` | `LOCKPIN_TELEGRAM_API_BASE_URL` | string | `https://api.telegram.org` | No | Base URL without query or fragment (trailing slash stripped). |
| `notifications.telegram.timeout` | `LOCKPIN_TELEGRAM_TIMEOUT` | duration | `10s` | No | HTTP timeout for Telegram API calls (positive when enabled). |
| `notifications.telegram.dedup_window` | `LOCKPIN_TELEGRAM_DEDUP_WINDOW` | duration | `5m` | No | Cooldown per `(event_type, target, ip)` to suppress alert storms. |
| `notifications.telegram.events` | `LOCKPIN_TELEGRAM_EVENTS` | list / CSV | All 9 default events | No | Allowlist of alertable security events (see [Security](security#telegram-security-alerts)). |
