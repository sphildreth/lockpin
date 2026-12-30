# LockPin — Technical Architecture & Implementation Specification

28 December 2026 · Version 1.0 · Companion to [PROD.md](PROD.md)

---

## 1. System Architecture Overview

LockPin is packaged as a single Go module and single deployable server binary (`lockpin`) that embeds the compiled Vite/React/Mantine frontend (`dist/`) via `embed.FS` and serves all browser UI, REST management APIs, reverse-proxy Forward Auth checks, and OpenID Connect protocol endpoints over one HTTPS origin.

```mermaid
flowchart TD
    RP["OIDC Relying Parties\n(Proxmox, PBS, Vaultwarden, Melodee)"] -->|HTTPS /oidc/* & /.well-known/*| PX
    Browser["User / Admin Browser"] -->|HTTPS UI & /api/v1/*| PX
    Proxy["Caddy / Traefik / Nginx"] -->|Subrequest /auth/forward| PX["Reverse Proxy (TLS Termination)"]
    
    PX -->|Trusted Proxy Check| Web["internal/web\nRouter, Security Headers, Static Assets, CSRF, ForwardAuth"]
    
    Web --> OIDC["internal/oidc\nAnti-Corruption Adapter over zitadel/oidc"]
    Web --> Login["internal/login & internal/methods\nArgon2id, WebAuthn, TOTP, Recovery"]
    Web --> Access["internal/access\nApp Assignments, Presets, Assurance Policies"]
    Web --> Dir["internal/directory\nPrincipals, Linked Identities, Groups"]
    
    OIDC --> Crypto["internal/crypto\nAES-256-GCM Master Key Envelope"]
    Login --> Crypto
    
    OIDC --> Store["internal/storage\nConsumer Outcome Interfaces & Tx Unit of Work"]
    Login --> Store
    Access --> Store
    Dir --> Store
    Events["internal/events\nAudit & Transactional Outbox Worker"] --> Store
    
    Store --> DDB["internal/storage/decentdb\nExclusive File Lock + Native Binding"]
    Store --> PG["internal/storage/postgres\npgx/v5/stdlib Pool"]
```

---

## 2. Repository & Go Package Boundaries

Use a single Go module (`github.com/<owner>/lockpin`). Dependencies are wired explicitly in `cmd/lockpin/main.go` without reflection-based DI containers.

```text
lockpin/
├── cmd/lockpin/             # CLI entrypoint: bootstrap, serve, migrate, doctor, backup, verify-backup, keygen, notices, version, help
├── internal/
│   ├── config/              # YAML + env loader, validation, trusted CIDR parsing
│   ├── crypto/              # Master key loader, AES-256-GCM envelope encryption, Argon2id, SHA-256 token hashing
│   ├── directory/           # Principals (human/service/synthetic), linked identities, groups, invitations
│   ├── access/              # Applications, bookmarks, presets, group bindings, claim builders, assurance policy evaluation
│   ├── login/               # Stateful login/enrollment/recovery transaction state machine
│   ├── methods/             # Auth factor verifiers: password, webauthn (go-webauthn), totp (pquerna/otp), recovery codes
│   ├── oidc/                # Anti-corruption adapter using zitadel/oidc/v3/pkg/oidc types; JWK rotation & token issuance
│   ├── events/              # Structured audit definitions & background transactional outbox dispatcher (SMTP & Telegram alerts)
│   ├── web/                 # HTTP mux (go-chi), embedded SPA handler, CSRF, cookies, /api/v1/*, /auth/forward, /notices
│   └── storage/             # Shared domain errors, Tx unit-of-work contract, provider registry
│       ├── decentdb/        # DecentDB driver adapter, flock volume lock, migrations, backup helper
│       ├── postgres/        # pgx/v5/stdlib adapter, migrations
│       └── contracttest/    # Shared provider acceptance suite executed against real DecentDB & Postgres instances
└── ui/                      # Vite + React + TypeScript + Mantine SPA source & license-extraction build script
```

### Strict Dependency Rules
1. **No Driver Leakage:** Only `internal/storage/decentdb` and `internal/storage/postgres` may import `database/sql` or database drivers. Business packages never touch SQL strings, `sql.Rows`, or driver error codes.
2. **OIDC Anti-Corruption Layer:** `internal/oidc` uses `github.com/zitadel/oidc/v3/pkg/oidc` protocol types (e.g., discovery and token responses) with direct HTTP handlers wired to narrow domain interfaces (`CodeRedeemer`, `RefreshRotator`, `SigningKeyReader`, `AccessEvaluator`). No `zitadel/oidc` struct or interface may appear outside `internal/oidc`. RP-Initiated Logout accepts both `GET` and `POST` on `/oidc/end_session` per OIDC RP-Initiated Logout 1.0 (forced-logout CSRF risk is low; `post_logout_redirect_uri` is exact-match validated).
3. **Consumer-Owned Interfaces:** Narrow interfaces live in (or immediately adjacent to) the consuming domain package, not in a monolithic per-table `IRepository` layer.

---

## 3. Configuration & CLI Contract

### 3.1 CLI Subcommands
* `lockpin bootstrap [--config lockpin.yaml]` — Acquires storage lock, verifies the database is uninitialized, runs initial schema migrations, generates initial encrypted `EdDSA` (`Ed25519`) and `ES256` (ECDSA P-256) signing keys (plus `RS256` only when `security.enable_legacy_rs256` / `ENABLE_LEGACY_RS256=true` is set), creates an initial single-use 15-minute admin enrollment token, writes the enrollment URL to `stdout`, and exits. Fails if storage is already initialized.
* `lockpin serve [--config lockpin.yaml]` — Verifies storage is already bootstrapped and schema version matches (or applies safe forward point-migrations if explicitly configured), verifies master key decryption against active signing keys, starts the outbox worker, and serves HTTP. **Fails closed immediately** if the database is empty, missing, locked, or unmigrated.
* `lockpin migrate [--config lockpin.yaml]` — Applies pending forward database schema migrations idempotently up to the binary's expected version and prints previous and current schema versions.
* `lockpin backup [--config lockpin.yaml] --out <path>` — Produces a consistent **offline** backup for `decentdb` (`Checkpoint` + `SaveAs`; stop `lockpin serve` first due to the exclusive `flock`). For an online backup of a running DecentDB instance, use `POST /api/v1/admin/backup` (Admin → Overview). For `postgres`, checks `pg_dump` availability and prints the recommended command.
* `lockpin verify-backup [--config lockpin.yaml] --file <path>` — Opens the backup (or configured PostgreSQL store) and verifies active `RS256` and `EdDSA` signing keys decrypt cleanly under the master key.
* `lockpin doctor [--config lockpin.yaml] [--strict]` — Validates configuration, TLS/issuer alignment, `master_key_file` permissions (`0600`/`0400`), `notifications.telegram.bot_token_file` permissions and token resolution when Telegram is enabled, database connectivity/schema version, signing key decryption, and all runtime conditions that can surface as `Degraded` on `/about` ("Security & Trust"): HTTPS/HSTS/`__Host-` cookies/WebAuthn origin binding, explicit `trusted_proxies` allowlist, Argon2id baseline, and S256 PKCE across enabled OIDC clients. Pass `--strict` to exit non-zero on any posture warning.
* `lockpin keygen [--out <path>] [--force]` — Generates a 32-byte (64-char hex) master encryption key (mode `0600` when written to `--out`, refusing to overwrite without `--force`).
* `lockpin lockdown <status|lift|freeze|evacuate> [flags]` (alias: `lockpin admin lockdown`) — Out-of-band Emergency Lockdown ("Deadbolt Mode" / `auth_lockdown_mode`) CLI escape hatch operating directly against the configured database or the running daemon's `0600` local Unix control socket without requiring HTTP/OIDC. `status --json` reports mode, metadata, active KIDs, and active session/grant counts; `lift` is idempotent with a default reason; `freeze` engages Level 1 Auth Freeze (optional `--revoke-sessions`); `evacuate` engages Level 2 Hard Evacuation (session/token wipe, pending artifact purge, emergency signing key rotation + JWKS purge + monotonic `evacuation_epoch` bump; requires `--yes`/`--confirm` when non-interactive, and `confirm: "EVACUATE"` on the `SO_PEERCRED`-verified Unix control socket). All auth-state mutations (sessions, auth codes, refresh grants, invitations, and password changes) are fenced by the lockdown advisory lock/state check. Legacy pre-session-bound refresh grants/codes are revoked by schema v6 migration. `evacuate` immediately invalidates pre-incident tokens at LockPin's own endpoints (`/oidc/userinfo`, replicas) via the `le` evacuation epoch and retires keys from JWKS, but cannot retroactively revoke stateless JWTs already verified locally by external relying parties until their locally cached JWKS or token TTL expires (LockPin serves JWKS with `no-store, max-age=0`; external RPs that ignore cache headers must use short token TTLs or their own revocation/introspection policy). `lockpin serve --lift-lockdown-on-boot` / `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true` provides a one-shot boot recovery override that surfaces as `Degraded` on `/about` until unset.
* `lockpin notices` — Prints the embedded third-party FOSS license notice archive (identical to `GET /notices`).
* `lockpin version [--short]` — Prints LockPin's version, Go runtime, OS/arch, and compiled storage providers.
* `lockpin help [command]` — Prints top-level help or full usage, flags, examples, and environment variables for a specific command.

### 3.2 Configuration Schema (`lockpin.yaml` & Environment Overrides)

Secrets must be supplied via file paths (`*_file`) or environment variables (`LOCKPIN_*`), never persisted or echoed through the Admin UI.

```yaml
issuer: "https://auth.lab.example.com"   # Must be HTTPS (except explicit --dev-insecure-localhost)
listen_addr: "0.0.0.0:8080"
# control_socket: "/var/lib/lockpin/lockpin.ctl.sock" # Optional 0600 Unix socket for out-of-band CLI lockdown control

trusted_proxies:
  - "127.0.0.1/32"
  - "10.10.0.0/24"                       # Forwarded / X-Forwarded-* ignored outside these CIDRs

security:
  master_key_file: "/run/secrets/lockpin_master.key" # Raw 32-byte or 64-char hex key
  session_idle_timeout: "12h"
  session_max_lifetime: "168h"
  admin_require_mfa: true
  admin_mfa_max_age: "1h"
  admin_sensitive_mfa_max_age: "15m"
  account_reauth_window: "10m"
  enable_legacy_rs256: false             # Opt-in only (ENABLE_LEGACY_RS256 / LOCKPIN_ENABLE_LEGACY_RS256)
  personas_enabled: false                # Hard v1 kill-switch; reserved for v2 non-prod Persona Mode
  password_min_length: 12
  argon2_memory_kib: 65536
  argon2_iterations: 3
  argon2_parallelism: 2
  rate_limit:
    general_requests_per_window: 60
    credential_requests_per_window: 10
    window: "1m"
    max_tracked_keys: 4096
    account_lockout_threshold: 5
    account_lockout_window: "15m"
    account_lockout_base_duration: "1m"
    account_lockout_max_duration: "15m"

storage:
  provider: "decentdb"                   # Required: "decentdb" or "postgres" (never auto-switches)
  decentdb:
    path: "/var/lib/lockpin/lockpin.ddb"
    encrypt: false                       # Optional: enable XChaCha20-Poly1305 TDE via HKDF subkey from master key (LOCKPIN_DECENTDB_ENCRYPT)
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
    bot_token_file: ""                   # Mode 0600/0400 or LOCKPIN_TELEGRAM_BOT_TOKEN
    chat_id: ""
    thread_id: 0
    api_base_url: "https://api.telegram.org"
    timeout: "10s"
    dedup_window: "5m"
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

---

## 4. Storage Design & Canonical Data Model

Timestamps are stored in UTC with millisecond or microsecond precision preserved across round trips. Identifiers use sortable 128-bit **UUIDv7** (stored as canonical `TEXT` in both Postgres and DecentDB). All bearer secrets (authorization codes, refresh tokens, session tokens, invitations, recovery codes, client secrets) are stored **hashed** (SHA-256 for high-entropy random tokens; Argon2id for user passwords and formatted client secrets).

### 4.1 Core Tables

1. **`schema_migrations`**
   * `version` (INT PK), `applied_at` (TIMESTAMP).
2. **`principals`** *(Immutable internal subject)*
   * `id` (UUIDv7 PK)
   * `kind` (`TEXT`: `'human'`, `'service'`, `'synthetic'`) — v1 UI creates `'human'` and `'service'`; `'synthetic'` is schema-valid and gated behind `security.personas_enabled`.
   * `username` (`TEXT` display form), `username_norm` (`TEXT UNIQUE` — NFKC + lowercase)
   * `display_name` (`TEXT`), `email` (`TEXT`), `email_verified` (`BOOL`)
   * `status` (`TEXT`: `'invited'`, `'active'`, `'disabled'`)
   * `is_system_admin` (`BOOL`)
   * `created_at`, `updated_at`, `disabled_at`
3. **`principal_identities`** *(Separates internal user from auth source for v2 federation)*
   * `id` (UUIDv7 PK)
   * `principal_id` (FK -> `principals.id` ON DELETE CASCADE)
   * `provider` (`TEXT` — `'local'` in v1; `'oidc:<slug>'` in v2)
   * `external_subject` (`TEXT` — equals `principal_id` for `'local'`; immutable upstream `iss`+`sub` or Entra `tid`+`oid` in v2; **never** linked implicitly by email)
   * `linked_at` (TIMESTAMP), `UNIQUE (provider, external_subject)`
4. **`credentials_password`**
   * `principal_id` (PK FK), `argon2id_hash` (`TEXT`), `updated_at` (TIMESTAMP).
5. **`credentials_webauthn`**
   * `id` (UUIDv7 PK), `principal_id` (FK), `name` (`TEXT`), `credential_id` (`BYTEA` UNIQUE), `public_key_cbor` (`BYTEA`), `aaguid` (`BYTEA`), `sign_count` (`BIGINT`), `discoverable` (`BOOL`), `backup_eligible` (`BOOL`), `backup_state` (`BOOL`), `transports` (`TEXT`), `last_used_at`, `created_at`.
6. **`credentials_totp`, `credentials_recovery_codes` & `auth_lockouts`** *(Schema v2)*
   * `credentials_totp`: `principal_id` (PK FK), `secret_ciphertext` (`BYTEA` — AES-256-GCM encrypted with `principal_id` as AAD), `digits` (`INT`), `period` (`INT`), `verified_at`, `last_used_step` (`BIGINT`/`INT64` — atomic CAS replay guard).
   * `credentials_recovery_codes`: `id` (UUIDv7 PK), `principal_id` (FK), `code_sha256` (`BYTEA` — HKDF-derived `HMAC-SHA256` bound to `principal_id`, with legacy SHA-256 verification fallback for pre-v2 codes), `consumed_at` (TIMESTAMP NULL).
   * `auth_lockouts`: `lock_key` (`TEXT` PK — keyed by `(scope, user/principal, client_ip)`), `failures`, `window_end`, `locked_until`, `lockout_count`, `last_seen`.
7. **`groups` & `group_members`**
   * `groups`: `id` (UUIDv7 PK), `slug` (`TEXT UNIQUE`), `display_name` (`TEXT`), `description` (`TEXT`), `created_at`.
   * `group_members`: `group_id` (FK), `principal_id` (FK), `added_at`, `PRIMARY KEY (group_id, principal_id)`.
8. **`applications`** *(Unifies OIDC Clients, Forward-Auth Apps, and Portal Bookmarks)*
   * `id` (UUIDv7 PK), `slug` (`TEXT UNIQUE`), `display_name` (`TEXT`), `category` (`TEXT`), `icon` (`TEXT`), `launch_url` (`TEXT`), `show_in_portal` (`BOOL`)
   * `mode` (`TEXT`: `'oidc'`, `'forward_auth'`, `'bookmark'`)
   * `preset` (`TEXT`: `'custom'`, `'proxmox'`, `'vaultwarden'`, `'grafana'`, `'pgadmin'`, `'jellyfin'`, `'entra_compat'`)
   * `assurance_policy` (`TEXT`: `'standard'`, `'mfa_required'`, `'passkey_required'`)
   * `max_auth_age_seconds` (`INT NULL` — step-up freshness threshold)
   * `allowed_principal_kinds` (`TEXT` JSON array — defaults to `["human"]`)
   * `allowed_auth_sources` (`TEXT` JSON array — defaults to `["local"]`)
   * `enabled` (`BOOL`), `created_at`, `updated_at`
9. **`oidc_clients`** *(1:1 with `applications` where `mode = 'oidc'`)*
   * `application_id` (PK FK), `client_id` (`TEXT UNIQUE`), `client_type` (`'confidential'` | `'public'`)
   * `client_secret_hash` (`TEXT NULL` — Argon2id)
   * `redirect_uris` (`TEXT` JSON array — exact match only, no wildcards)
   * `post_logout_redirect_uris` (`TEXT` JSON array)
   * `grant_types` (`TEXT` JSON array — `authorization_code`, `refresh_token`, `client_credentials`)
   * `require_pkce` (`BOOL` — default `true`)
   * `signing_alg` (`TEXT` — `'EdDSA'`, `'ES256'`, or `'RS256'`, default `'EdDSA'`; `'RS256'` retained for legacy homelab compatibility)
   * `access_token_ttl_seconds` (`INT` — default `900`), `refresh_token_ttl_seconds` (`INT` — default `2592000`)
   * `claims_mapping` (`TEXT` JSON — maps LockPin groups to application `roles`, `groups`, or Entra `oid`/`tid`/`scp` claims)
10. **`application_grants`** *(Deny-by-default group/principal bindings)*
    * `application_id` (FK), `group_id` (FK NULL), `principal_id` (FK NULL), `app_roles` (`TEXT` JSON array).
11. **`browser_sessions`**
    * `id` (UUIDv7 PK), `token_sha256` (`BYTEA UNIQUE`)
    * `subject_principal_id` (FK -> `principals.id`)
    * `actor_principal_id` (FK -> `principals.id` — equals `subject_principal_id` in v1)
    * `auth_source` (`TEXT` — `'local'`)
    * `amr` (`TEXT` JSON array — e.g., `["pwd","hwk"]`, `["hwk","user"]`, `["pwd","otp"]`)
    * `last_password_at`, `last_mfa_at`, `last_webauthn_at`, `last_seen_at`, `created_at` (`TIMESTAMP` — Schema v5 immutable creation time; rotation preserves it and caps `expires_at` at `created_at + session_max_lifetime`), `expires_at`
    * `ip_addr` (`TEXT`), `user_agent` (`TEXT`), `revoked_at` (TIMESTAMP NULL)
12. **`pending_auth_transactions`** *(Server-side OIDC / Login state)*
    * `id` (UUIDv7 PK), `tx_ref_sha256` (`BYTEA UNIQUE`), `application_id` (FK NULL)
    * `oidc_params_json` (`TEXT` — validated `client_id`, `redirect_uri`, `state`, `nonce`, `scopes`, `code_challenge`, `code_challenge_method`; in-flight TOTP enrollment secret encrypted as `enc:v1:` AES-256-GCM with AAD `(txID, principalID)`)
    * `webauthn_session_json` (`TEXT NULL` — ephemeral challenge bytes)
    * `authenticated_principal_id` (UUID NULL), `completed_amr` (`TEXT` JSON)
    * `expires_at` (TIMESTAMP — max 10 minutes), `consumed_at` (TIMESTAMP NULL)
13. **`oidc_auth_codes` & `oidc_grants`**
    * `oidc_auth_codes`: `code_sha256` (`BYTEA` PK), `application_id` (FK), `subject_principal_id` (FK), `actor_principal_id` (FK), `session_id` (`TEXT` — Schema v5 originating browser session), `auth_source` (`TEXT`), `redirect_uri` (`TEXT`), `scopes` (`TEXT`), `nonce` (`TEXT`), `amr` (`TEXT`), `auth_time` (TIMESTAMP), `code_challenge` (`TEXT`), `code_challenge_method` (`TEXT`), `expires_at` (TIMESTAMP — 60s), `consumed_at` (TIMESTAMP NULL), `granted_family_id` (`TEXT NULL` — revokes issued grant family on code replay). Legacy codes with empty `session_id` are consumed by schema v6 migration.
    * `oidc_grants` *(Refresh token families)*: `id` (UUIDv7 PK), `family_id` (UUIDv7), `current_token_sha256` (`BYTEA UNIQUE`), `previous_token_sha256` (`BYTEA NULL` — legacy replay detection fallback), `application_id` (FK), `subject_principal_id` (FK), `actor_principal_id` (FK), `session_id` (`TEXT` — Schema v5; rebound on session rotation; empty legacy grants revoked by schema v6 migration), `auth_source` (`TEXT`), `scopes` (`TEXT`), `amr` (`TEXT`), `auth_time` (TIMESTAMP), `expires_at`, `revoked_at`, `revocation_reason` (`TEXT` — Schema v4, e.g. `'emergency_evacuation'`, `'emergency_freeze'`, `'session_revoked'`, `'legacy_unbound_session'`).
    * `oidc_refresh_token_history`: `token_sha256` (PK), `family_id`, `application_id`, `subject_principal_id`, `actor_principal_id`, `rotated_at` — retains rotated refresh token hashes for multi-generation replay detection and family revocation.
14. **`signing_keys`**
    * `kid` (`TEXT` PK), `alg` (`'RS256'` | `'EdDSA'` | `'ES256'`), `status` (`'active'` | `'verify_only'` | `'retired'`), `public_jwk_json` (`TEXT`), `private_key_ciphertext` (`BYTEA` — AES-256-GCM encrypted with `kid`+`alg` as AAD), `created_at`, `rotated_at`, `expires_at`.
15. **`invitations`**
    * `id` (UUIDv7 PK), `token_sha256` (`BYTEA UNIQUE`), `principal_id` (FK NULL), `preset_groups_json` (`TEXT`), `created_by` (FK NULL), `expires_at`, `consumed_at`.
16. **`audit_events` & `outbox_messages`** *(Written inside the mutating domain transaction)*
    * `audit_events`: `id` (UUIDv7 PK), `occurred_at`, `event_type` (`TEXT`), `actor_principal_id` (UUID NULL), `subject_principal_id` (UUID NULL), `application_id` (UUID NULL), `ip_addr` (`TEXT`), `outcome` (`'success'` | `'denied'` | `'error'`), `reason_code` (`TEXT`), `metadata_json` (`TEXT` — strictly scrubbed of secrets).
    * `outbox_messages`: `id` (UUIDv7 PK), `topic` (`'email.invite'` | `'email.recovery'` | `'alert.security'` | `'alert.test'`), `payload_json` (`TEXT`), `attempts` (`INT`), `next_attempt_at` (TIMESTAMP), `locked_until` (TIMESTAMP NULL), `delivered_at` (TIMESTAMP NULL), `last_error` (`TEXT`).
17. **`system_lockdown`** *(Schema v6 — global two-stage Emergency Lockdown / `auth_lockdown_mode`)*
    * `id` (`INT` PK fixed to `1`), `mode` (`TEXT`: `'normal'` | `'freeze'` | `'evacuate'`), `reason` (`TEXT`), `actor` (`TEXT`), `source` (`TEXT`), `generation` (`BIGINT` — monotonic transition counter), `evacuation_epoch` (`BIGINT` — increments on each Level 2 evacuation and stamps JWTs with `le`), `engaged_at` (TIMESTAMP NULL), `updated_at` (TIMESTAMP).

---

## 5. Outcome-Oriented Storage Interfaces

Domain packages define small interfaces expressing **atomic business outcomes**. Adapters execute the state mutation, `audit_events` insert, and `outbox_messages` insert inside a single database transaction.

```go
package oidc

import (
	"context"
	"time"
)

type CodeRedemption struct {
	CodeSHA256          []byte
	ClientID            string
	RedirectURI         string
	Now                 time.Time
	InitialRefreshHash  []byte // Optional if offline_access / refresh granted
	RefreshExpiresAt    time.Time
	ClientIP            string
}

type RedeemedGrant struct {
	GrantID            string
	ApplicationID      string
	SubjectPrincipalID string
	ActorPrincipalID   string
	AuthSource         string
	Scopes             []string
	Nonce              string
	AMR                []string
	AuthTime           time.Time
	CodeChallenge      string
	CodeChallengeMeth  string
}

// CodeRedeemer atomically consumes an authorization code once (WHERE consumed_at IS NULL AND expires_at > Now),
// verifies client_id and redirect_uri match, persists the refresh grant if requested,
// and writes the audit_events row in a single transaction.
// Concurrent calls with the same CodeSHA256 MUST result in exactly one success and one ErrCodeAlreadyUsed.
type CodeRedeemer interface {
	RedeemCode(ctx context.Context, req CodeRedemption) (RedeemedGrant, error)
}
```

### DecentDB Concurrency & Packaging Rules
* **Exclusive Process Lock:** On startup, `storage/decentdb` opens `<db_path>.lock` using `flock(LOCK_EX | LOCK_NB)`. If locked, `lockpin` logs a fatal error (`decentdb volume is already locked by another process`) and exits with code `1` before opening the database engine.
* **Write Contention Discipline:** Transactions must contain zero network/SMTP/HTTP calls and zero Argon2id hashing (compute hashes *before* beginning the SQL transaction) so DecentDB write locks are held for sub-millisecond durations, allowing foreground logins and the background `events` outbox worker to interleave cleanly.
* **Native Shared Library Packaging:** Official dual-engine GHCR release images (`Dockerfile.release`) use `gcr.io/distroless/cc-debian13:nonroot` (`glibc` included, no shell) with `libdecentdb.so` placed in `/usr/lib` (and `$ORIGIN/../lib` `rpath` in release tarballs for `linux/amd64` and `linux/arm64`). The local `Dockerfile` defaults to `gcr.io/distroless/base-debian12:nonroot` with `-tags nodecentdb` (`CGO_ENABLED=0`) for a self-contained static PostgreSQL-only binary.

---

## 6. Cryptography & Secret Protection (`internal/crypto`)

1. **Master Key Envelope Encryption:**
   * Read 32 bytes of entropy from `security.master_key_file` (or `LOCKPIN_MASTER_KEY`).
   * Derive subkeys using **HKDF-SHA256** (`info = "lockpin-jwk-v1"`, `info = "lockpin-totp-v1"`, and `info = "lockpin-outbox-v1"`).
   * Encrypt private JWKs, TOTP secrets, pending TOTP enrollment secrets, and outbox email payloads with **AES-256-GCM** using a fresh 96-bit cryptographic random nonce prepended to the ciphertext (`version_byte || nonce_12b || ciphertext || tag_16b`) and bind the record's primary key (`kid`, `principal_id`, or `outbox_messages.id`) as Additional Authenticated Data (AAD) so ciphertexts cannot be swapped across rows. Delivered outbox rows have `payload_json` scrubbed to `'{}'` immediately.
   * Master-key file permissions (`0600` or `0400`) are enforced at startup across `serve`, `bootstrap`, `verify-backup`, and `doctor` (fail-closed).
2. **Password & Client Secret Hashing:**
   * **Argon2id** (`golang.org/x/crypto/argon2`) encoded in standard PHC string format (`$argon2id$v=19$m=65536,t=3,p=2$...` — 64 MiB memory, 3 iterations, 2 parallelism lanes, 16-byte salt, 32-byte tag), tunable upwards via config (hard floor: `m=65536, t=3, p=2`).
3. **Signing Key Rotation:**
   * LockPin maintains active `RS256` and `EdDSA` (`Ed25519`) keys and supports `ES256` (`ECDSA P-256`, generated on `lockpin bootstrap` and rotatable via Admin UI/API).
   * Admin key rotation promotes a newly generated key to `active` and moves the prior key to `verify_only` (still published in `/.well-known/jwks.json` and `/oidc/jwks` until `expires_at` exceeds max token lifetime) before retiring it.

---

## 7. HTTP Routing, Browser Security & SPA Contract (`internal/web`)

### 7.1 Route Table & Fallback Isolation

| Path Prefix | Auth / Protection | Fallback on Unknown Path |
| :--- | :--- | :--- |
| `GET /.well-known/openid-configuration` | Public OIDC discovery | Native `404` JSON |
| `/oidc/*` (`authorize`, `token`, `userinfo`, `jwks`, `end_session`) | OIDC protocol rules; tiered per-IP rate limiting on `POST /oidc/token` | Native `404` / OIDC JSON error |
| `GET /auth/forward` | App-scoped `__Host-lockpin_fa_<slug>` cookie or single-use handoff + pre-auth state cookie -> group/assurance policy evaluation | Native `401` / `302` / `403` |
| `/api/about/public` (alias `/api/v1/about/public`) | Public static-safe Tier 1 transparency DTO + general per-IP rate limiting (never reflects `Host`) | Native `404` JSON |
| `/api/about/posture` (alias `/api/v1/about/posture`) | Valid session cookie (`401` if unauthenticated) + `Cache-Control: no-store` + `Pragma: no-cache` | Native `404` JSON |
| `/api/v1/auth/*` | Transaction cookie + process-local tiered per-IP rate limiter + cross-IP per-account exponential lockout + CSRF check | Native `404` JSON |
| `/api/v1/account/*` | Valid session cookie + CSRF check on mutating methods + credential rate limit/lockout on `POST /account/password` & `POST /account/reauth` + fresh re-auth window on credential mutations | Native `404` JSON |
| `/api/v1/admin/*` | Valid session + `is_system_admin` + fresh MFA policy (`admin_require_mfa`, `admin_mfa_max_age`, route-level `admin_sensitive_mfa_max_age` on all mutating routes) + CSRF check + credential rate limit on `POST /notifications/test` | Native `404` JSON |
| `/assets/*`, `/favicon.ico`, `/notices` | Embedded static files (`Cache-Control: immutable` on hashed assets) | **Native `404` text/plain** (never SPA HTML!) |
| `/`, `/login`, `/enroll`, `/consent`, `/recover`, `/about`, `/account/*`, `/admin/*` | Declared SPA routes only | Serve embedded `index.html` with strict CSP, `Cache-Control: no-store`, and `Pragma: no-cache` |

### 7.2 Cookie & CSRF Contract
* **Session Cookie (`__Host-lockpin_session`):** `Secure; HttpOnly; Path=/; SameSite=Lax`. Using the `__Host-` prefix forces HTTPS, forbids `Domain` widening, and locks `Path=/`. `SameSite=Lax` guarantees SSO session cookies are sent when Proxmox or Grafana redirects the user's browser to `GET /oidc/authorize`.
* **App-Scoped Forward Auth Cookie (`__Host-lockpin_fa_<slug>`):** Issued on the protected application's host after exchanging a single-use, 60-second `forward_auth_handoff` token (`__lockpin_fa`). Forward Auth applications MUST use an absolute `launch_url` on an origin distinct from the issuer; same-origin applications are rejected at creation/update and by `/auth/forward` so the browser's full `__Host-lockpin_session` cookie is never sent to the protected app host. Scoped strictly to that application (`auth_source = "forward_auth:<app_id>"`) so it cannot access `/api/v1/account/*`, `/api/v1/admin/*`, or `/oidc/*`; `/auth/forward` never accepts the full `__Host-lockpin_session` cookie. Reverse proxies MUST strip `Cookie: __Host-lockpin_fa_*` and `Cookie: __Host-lockpin_session` (plus client-supplied identity headers such as `X-Forwarded-User`, `X-Auth-Request-*`, `X-Remote-*`, and `Remote-*`) before forwarding authorized requests upstream.
* **WebAuthn User Verification (UV):** Ceremonies bound to `passkey_required` applications and account/admin step-up re-authentication request `VerificationRequired` and reject `UV=0` assertions; `pwd` in AMR never substitutes for UV.
* **Client-Side Bundle Metadata:** While `GET /notices` and `lockpin notices` redact dependency versions and build commits, publicly served Vite JavaScript bundles under `/assets/*` inherently contain standard client-side framework/library metadata.
* **Pending Transaction Cookie (`__Host-lockpin_tx`):** `Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=600`. Binds the browser to the `pending_auth_transactions` row; the React UI only sees an opaque `tx_id` state identifier and queries `GET /api/v1/auth/tx` to discover which step (`password`, `passkey`, `totp`, `consent`, or `redirect`) comes next. Cross-host Forward Auth initiation redirects to `/login#tx=<raw_ref>` and the login SPA exchanges that fragment value once via the `X-LockPin-Tx` header so the IdP origin sets its own host-only transaction cookie.
* **CSRF Protection:** All mutating `/api/v1/*` requests must:
  1. Present `Sec-Fetch-Site: same-origin` (if header is supplied by browser), **and**
  2. Present `X-LockPin-CSRF` matching the signed double-submit CSRF token returned by `/api/v1/session` and stored in the `__Host-lockpin_csrf` cookie.

### 7.3 Security Headers & Trusted Proxies
* Default response headers:
  * `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` *(Note: `http:` is added to `img-src` only in non-HTTPS local dev mode; OIDC redirects use HTTP `302`/`303`, not HTML forms).*
  * `Strict-Transport-Security: max-age=63072000; includeSubDomains`
  * `X-Content-Type-Options: nosniff`
  * `Referrer-Policy: no-referrer`
* **Forwarded Headers:** Middleware inspects `r.RemoteAddr`. Only if `RemoteAddr` falls within `config.trusted_proxies` does LockPin honor `X-Forwarded-For`; `X-Real-IP` is ignored. `X-Forwarded-For` is walked right-to-left skipping configured trusted proxy addresses so a client-supplied leftmost hop cannot spoof rate-limit buckets or audit IPs; if every hop is trusted, the peer IP is used. `trusted_proxies` entries must be actual reverse-proxy peers: wildcard CIDRs and prefixes wider than IPv4 `/24` or IPv6 `/64` are rejected, and only non-wildcard allowlists render `proxy_trust: enforced` on `/about`.

---

## 8. OIDC Presets & Claims Architecture (`internal/access` & `internal/oidc`)

### 8.1 Standard ID Token & Access Token Claims
```json
{
  "iss": "https://auth.lab.example.com",
  "sub": "01940c7a-8b2e-7410-9c12-44a81f0e9901",
  "aud": "proxmox-ve",
  "exp": 1798503600,
  "iat": 1798502700,
  "auth_time": 1798502695,
  "amr": ["hwk", "user"],
  "preferred_username": "steven-admin",
  "name": "Steven",
  "email": "steven@lab.example.com",
  "email_verified": true,
  "groups": ["proxmox-admins", "homelab-admins"]
}
```
*(In v2 Persona Mode, when `actor_principal_id != subject_principal_id`, LockPin additionally emits RFC 8693 `"act": { "sub": "<actor-uuid>", "preferred_username": "steven" }`.)*

### 8.2 Built-In Application Presets
Presets pre-populate claims mapping, token algorithms, PKCE rules, and copy-paste integration instructions in LockPin Admin:
1. **`proxmox` (Proxmox VE 8/9 & Proxmox Backup Server):** `RS256`, confidential client, `PKCE` optional (Proxmox Perl OIDC client compatibility), maps `preferred_username` and `groups`. Displays exact `Issuer URL`, `Username Claim = preferred_username`, and `Autocreate Users` setup table.
2. **`vaultwarden`:** `RS256`, confidential client, `S256` PKCE, `email` + `profile` scopes, warns operator in UI to retain `SSO_ONLY=false` for break-glass vault decryption.
3. **`jellyfin` (`jellyfin-plugin-sso`):** `RS256`, confidential client, `groups` claim for admin/user role mapping, recommends pairing with Quick Connect for TV devices.
4. **`pgadmin` / `grafana`:** `EdDSA` (`grafana`) or `RS256` (`pgadmin`), confidential client, `S256` PKCE, maps `groups` / `roles` to Admin/Editor/Viewer roles.
5. **`entra_compat` (ASP.NET Core / `Microsoft.Identity.Web` Compatibility):** Emits `oid` (mapped from `sub`), `tid` (deterministic installation UUID), `preferred_username` (UPN format), `roles` (application-scoped role strings from `application_grants.app_roles`), and `scp` so enterprise apps can switch between LockPin in Dev/UAT and Microsoft Entra ID in Production via configuration alone.

---

## 9. Reverse-Proxy Forward Auth Specification (`GET /auth/forward`)

Designed for zero-outpost integration with **Caddy** (`forward_auth`), **Traefik** (`forwardAuth`), and **Nginx** (`auth_request`).

* **Request Parameters & Headers:**
  * Query: `?app=<application_slug>` (required; selects the `forward_auth` application record and its group/assurance policy). The application's `launch_url` MUST be an absolute `http(s)` URL on an origin distinct from the issuer; same-origin or relative Forward Auth apps are rejected.
  * Forwarded headers (from trusted proxy CIDRs only): `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Uri`.
* **Decision Matrix:**
  1. **Unknown/disabled `app` or untrusted proxy peer:** Return `403 Forbidden` (plain error, zero identity headers).
  2. **No valid app-scoped `__Host-lockpin_fa_<slug>` cookie (or step-up assurance expired):**
     * If `Accept` includes `text/html` and `X-Forwarded-Method` is `GET`/`HEAD`: create a `pending_auth_transactions` entry bound to the registered `launch_url` host of `<application_slug>` (preventing open redirects to unapproved hosts!) and return `302 Found` to `https://auth.lab.example.com/login#tx=<raw_ref>`.
     * Otherwise (XHR/API fetch): return `401 Unauthorized`.
  3. **Authenticated principal lacks an `application_grants` binding for `<application_slug>`:** Write `'denied'` audit record and return `403 Forbidden`.
  4. **Authorized:** Return `200 OK` with empty body and response headers:
     * `X-LockPin-Sub: <principal_uuid>`
     * `X-LockPin-User: <username>`
     * `X-LockPin-Email: <email>`
     * `X-LockPin-Groups: <comma-separated-group-slugs>`

Caddy configuration example generated in LockPin Admin:
```caddyfile
dashboard.lab.example.com {
    forward_auth auth.lab.example.com {
        uri /auth/forward?app=ai-dashboard
        copy_headers X-LockPin-User X-LockPin-Email X-LockPin-Groups
    }
    reverse_proxy 10.10.0.50:3000
}
```

---

## 10. Frontend SPA Architecture (`ui/`)

* **Stack:** Vite + React + TypeScript + Mantine UI (`@mantine/core`, `@mantine/form`, `@mantine/hooks`) + `@tabler/icons-react` (MIT). Zero external CDN font/script calls—all fonts (e.g., Inter / JetBrains Mono under SIL OFL-1.1) and assets are self-hosted inside the embedded `dist/` bundle.
* **Bundle Splitting:**
  * Core chunk (`Login`, `Enroll`, `Consent`, `Recover`, `Account Portal`): kept lean for instant initial authentication load.
  * Admin chunk (`/admin/*`): lazy-loaded via `React.lazy()` so regular login requests never download administration tables/forms.
* **State Machine Driven Login:** The `/login` route does not hardcode factor sequences. It calls `GET /api/v1/auth/tx`, which returns `{ step: "identify" | "authenticate" | "mfa" | "step_up_passkey" | "consent" | "complete", allowed_methods: ["passkey", "password"], app_display_name: "Proxmox VE" }`, and renders the corresponding accessible form.

---

## 11. Verification and Acceptance Test Matrix

Both `decentdb` and `postgres` providers must pass this matrix in automated CI before any release tag is cut.

| Test ID | Scope | Verification Procedure & Expected Outcome |
| :--- | :--- | :--- |
| **T01** | Schema & v2 Hooks | Create `human` and `service` principals with `local` `principal_identities`. Verify immutable UUIDv7 `sub`, `actor == subject` recording, and rejection of `synthetic` login when `personas_enabled=false`. |
| **T02** | Invitation Race | Fire 10 concurrent requests consuming one invitation token; exactly 1 succeeds (`200`), 9 return `ErrInvitationConsumed`, and 1 audit record is committed. |
| **T03** | Auth Factors | Verify Argon2id password login, discoverable & 2FA WebAuthn registration/assertion (including `sign_count` clone detection), TOTP verification, and single-use recovery code consumption. |
| **T04** | Deny-by-Default RBAC | Create an OIDC app with no `application_grants`; verify non-admin and admin users alike are denied OIDC authorization until explicitly granted group access. |
| **T05** | Atomic Code Redemption | Fire concurrent `POST /oidc/token` requests with the same `code`; exactly 1 issues tokens, 1 fails, and simulated DB failure mid-tx leaves zero partial grants, audit rows, or outbox rows. |
| **T06** | Refresh Reuse & Disablement | Replay a rotated `previous_token_sha256` refresh token -> verify the entire `family_id` grant is revoked immediately. Disable a principal -> verify immediate rejection across refresh, userinfo, and forward-auth. |
| **T07** | Unicode Normalization | Attempt to create `Steven` and `steven` (and NFKC compatibility equivalents) -> second insert fails cleanly with `ErrUsernameTaken`; timestamp precision survives write/read across DecentDB and Postgres. |
| **T08** | Fail-Closed Startup | Run `lockpin serve` against a missing file, empty DB, wrong master key, and corrupted DSN -> verify immediate non-zero exit with zero schema creation or engine fallback. |
| **T09** | Contention & Outbox | Run 50 concurrent login + code-redemption workers simultaneously with continuous `events` outbox polling/updates on `decentdb` (`amd64` & `arm64`) -> zero deadlocks, zero lost writes, zero unhandled busy timeouts. |
| **T10** | DecentDB Exclusive Lock | Start a second `lockpin serve` pointing at an active `lockpin.ddb` directory -> second process exits immediately on `flock` without corrupting the active instance. |
| **T11** | Master Key AAD Envelope | Tamper with encrypted `signing_keys` or `credentials_totp` ciphertext, or swap ciphertexts across two rows -> AES-256-GCM authentication fails closed due to primary-key AAD mismatch. |
| **T12** | Open Redirect & Tx Binding | Attempt `/oidc/authorize` with unregistered/wildcard redirect URI -> rejected before rendering SPA. Attempt to submit an arbitrary return URL to `/api/v1/auth/*` -> ignored/rejected. |
| **T13** | Clean VM Disaster Restore | Backup `lockpin.ddb` (and `pg_dump`), wipe VM, restore DB + `master.key` at same `issuer` URL -> verify existing Relying Party trusts JWKS without restart and existing hardware passkey authenticates cleanly. |
| **T14** | Audit Redaction | Inspect all `audit_events`, HTTP error payloads, and `slog` output during failed/successful auth flows -> zero passwords, raw tokens, auth codes, TOTP secrets, or master key bytes appear. |
| **T15** | Step-Up Assurance | Authenticate with password+TOTP, advance clock past `max_auth_age_seconds` for a `passkey_required` app -> verify `/oidc/authorize` requires fresh WebAuthn assertion before issuing code. |
| **T16** | OIDC Security Matrix | Verify mandatory `S256` PKCE by default, cross-client token rejection, expired code rejection, `RS256` and `EdDSA` signature verification, and RP-Initiated Logout. |
| **T17** | Presets & Entra Compat | Configure one client with `proxmox` preset (PKCE off, `RS256`) and one with `entra_compat` preset -> verify `oid`, `tid`, `roles`, `scp`, and `preferred_username` validate cleanly against ASP.NET Core JWT validation. |
| **T18** | Forward Auth & Proxy Trust | Verify `/auth/forward` rejects same-origin/relative apps, redirects unauthenticated browsers to the IdP `/login#tx=` handoff without setting app-host transaction cookies, denies unauthorized groups (`403`), strips spoofed client identity headers, accepts only app-scoped Forward Auth cookies/handoffs (never the IdP session cookie), and ignores `X-Forwarded-*` from untrusted or overly broad `trusted_proxies`. |
| **T19** | SPA Routing & CSRF | Refresh deep link `/account/security` -> serves SPA. Request `/assets/missing.js`, `/api/v1/unknown`, `/oidc/unknown` -> returns real `404` (never SPA HTML). Mutate `/api/v1/*` without CSRF header -> rejected (`403`). |
| **T20** | Admin Isolation | Call every `/api/v1/admin/*` endpoint using a valid non-admin session cookie -> all return `403 Forbidden` and emit `'denied'` audit events. |
| **T21** | Live Homelab Targets | End-to-end integration test against containerized/VM instances of Proxmox VE OIDC realm, Vaultwarden OIDC (`SSO_ONLY=false`), and Caddy `forward_auth`. |
| **T22** | Break-Glass Verification | Stop LockPin container completely; verify documented independent emergency login procedures succeed on Proxmox (`root@pam`), Vaultwarden (master password), and host SSH. |
| **T23** | FOSS Graph & SBOM Gate | CI compares `go version -m`, `go list -deps`, `pnpm-lock.yaml` / `package-lock.json`, font/icon licenses, `libdecentdb.so` linkage, and container base layers against allowlisted OSI/FSF licenses; fails build on unknown/non-FOSS license. |
| **T24** | Embedded Attribution | Request `GET /notices` (and `lockpin notices` CLI) -> outputs complete bundled license texts and copyright notices for all compiled Go, JS, CSS, icon, font, and native components. |

---

## 12. FOSS Governance & Dependency Baseline

LockPin requires 100% OSI-approved Free and Open-Source licensing across every compiled module, frontend package, visual asset, native shared library, and container OS package.

### 12.1 Primary Stack License Baseline

| Layer | Component | Version Baseline | License |
| :--- | :--- | :--- | :--- |
| **Core Language** | Go Standard Library & Toolchain | Go 1.27.5+ (pinned in CI via `go.mod`) | BSD-3-Clause |
| **OIDC Types** | `github.com/zitadel/oidc/v3` (`pkg/oidc` types only) | `v3.57.1` | Apache-2.0 |
| **JOSE / JWT** | `github.com/go-jose/go-jose/v4` | `v4.1.9` | Apache-2.0 |
| **WebAuthn / Passkeys** | `github.com/go-webauthn/webauthn` | `v0.18.2` | BSD-3-Clause |
| **TOTP** | `github.com/pquerna/otp` | `v1.5.0` | Apache-2.0 |
| **PostgreSQL Driver** | `github.com/jackc/pgx/v5` | `v5.14.1` | MIT |
| **Cryptography** | `golang.org/x/crypto` (Argon2id, HKDF, Ed25519) | `v0.62.0` | BSD-3-Clause |
| **Embedded Storage** | `DecentDB` + `decentdb-go/v3` binding | `v3.3.0` | Apache-2.0 |
| **HTTP Router** | `github.com/go-chi/chi/v5` | `v5.5.0` | MIT |
| **Frontend UI** | `React`, `Vite`, `Mantine`, `@tabler/icons-react` | Pinned lockfile | MIT |
| **Frontend Compiler** | `TypeScript` | Pinned lockfile | Apache-2.0 |
| **Self-Hosted Fonts** | Bundled UI / Monospace Fonts | Embedded WOFF2 | SIL OFL-1.1 / Apache-2.0 |

*(Automated FOSS verification via `./scripts/generate-notices.sh` validates the assembled `go.mod` + `ui/package-lock.json` dependency graph against allowlisted OSI-approved licenses and regenerates `THIRD_PARTY_NOTICES` and the embedded notice archive served at `GET /notices` and `lockpin notices`.)*