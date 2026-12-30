<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/svg/logo-horizontal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/svg/logo-horizontal-light.svg" />
    <img src="assets/svg/logo-horizontal-light.svg" alt="LockPin logo" width="420" />
  </picture>
</p>

<h1 align="center">LockPin</h1>

<p align="center">
  Self-hosted, Apache-2.0 OpenID Connect (OIDC) Identity Provider, application portal, and forward-auth service shipped as a single Go binary with an embedded React + Mantine SPA.
</p>

<p align="center">
  <a href="https://github.com/sphildreth/lockpin/actions/workflows/release.yml"><img src="https://github.com/sphildreth/lockpin/actions/workflows/release.yml/badge.svg" alt="Release workflow status" /></a>
  <a href="https://github.com/sphildreth/lockpin/releases"><img src="https://img.shields.io/github/v/release/sphildreth/lockpin" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-1E5AA8.svg" alt="License: Apache-2.0" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8.svg" alt="Go 1.27.5" /></a>
  <a href="ui/package.json"><img src="https://img.shields.io/badge/UI-React%2018%20%C2%B7%20Mantine%207-339AF0.svg" alt="UI: React 18 and Mantine 7" /></a>
  <a href="internal/storage/provider.go"><img src="https://img.shields.io/badge/storage-DecentDB%20%C2%B7%20PostgreSQL-2E7D32.svg" alt="Storage: DecentDB and PostgreSQL" /></a>
  <a href="design/SPEC.md"><img src="https://img.shields.io/badge/protocol-OpenID%20Connect%201.0-E09F24.svg" alt="Protocol: OpenID Connect 1.0" /></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#forward-auth">Forward Auth</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#development">Development</a>
</p>

---

LockPin replaces heavyweight multi-container IAM stacks and hand-stitched YAML auth middleware with **one deployable Go binary** embedding **one React + TypeScript + Mantine single-page application** backed by your explicit choice of **DecentDB** (embedded single-node) or **PostgreSQL** (shared/external).

- No Redis, no Docker socket access, and no runtime Node.js server.
- Explicit day-0 initialization (`lockpin bootstrap`) and fail-closed startup (`lockpin serve`).
- 100% OSI-approved FOSS dependency graph verified by [`scripts/generate-notices.sh`](scripts/generate-notices.sh) and served directly from `GET /notices` and `lockpin notices`.

<p align="center">
  <img src="docs/assets/readme/login.png" alt="LockPin sign-in screen showing the cobalt brand theme and password authentication form" width="48%" />
  <img src="docs/assets/readme/enroll.png" alt="LockPin single-use invitation enrollment screen" width="48%" />
</p>
<p align="center"><sub>Authentic screenshots captured locally from the embedded SPA (<code>/login</code> and <code>/enroll</code>).</sub></p>

## Features

### Implemented in v1

- **Identity & Directory (`internal/directory`):** Immutable UUIDv7 principals (`human` and `service`, plus schema-ready `synthetic` gated behind `security.personas_enabled=false`), separated `principal_identities` (no implicit email linking), Unicode NFKC + lowercase unique usernames, flat groups, and single-use expiring invitations.
- **Authentication Factors (`internal/methods`, `internal/login`):**
  - Argon2id password hashing (`m=65536, t=3, p=2` default; RFC 9106 floor enforced) with configurable minimum length (>= 12).
  - WebAuthn / FIDO2 passkeys and hardware security keys (`go-webauthn/webauthn`) with strict `RPID`/`Origin` alignment and `sign_count` clone detection.
  - RFC 6238 TOTP (`pquerna/otp`) with locally rendered PNG QR codes (no external QR API calls) and single-use hashed recovery codes.
  - Server-bound transaction state machine driving password, passkey, TOTP, recovery code, and step-up MFA flows.
- **OpenID Connect 1.0 Provider (`internal/oidc`):** Discovery (`/.well-known/openid-configuration`), JWKS (`/oidc/jwks`), Authorization Code flow with mandatory `S256` PKCE for public clients and by default for confidential clients (per-client opt-out only for legacy confidential apps; verified atomically inside `RedeemCode` before grant creation, burning codes on failure), `prompt=login`, `prompt=none`, and `max_age` handling, `RS256` and `EdDSA` signing with multi-replica key cache refresh and rotation, Refresh Token rotation with family replay revocation, Client Credentials grant, UserInfo, and RP-Initiated Logout.
- **Application Presets & Access Control (`internal/access`):** Deny-by-default group/principal grants, per-application assurance tiers (`standard`, `mfa_required`, `passkey_required`) with `max_auth_age_seconds` step-up windows, validated **Branding Image URLs** (`icon`, allowing empty, root-relative `/...`, or `http(s)://` URLs; unsafe schemes rejected), and built-in presets for **Proxmox VE/PBS**, **Vaultwarden**, **Jellyfin**, **Grafana**, **pgAdmin**, and **`entra_compat`** (`oid`, `tid`, `roles`, `scp`, UPN `preferred_username`).
- **Reverse-Proxy Forward Auth (`GET /auth/forward`):** Built-in subrequest endpoint for Caddy, Traefik, and Nginx enforcing group and assurance policies, stripping spoofed `X-LockPin-*` headers, restricting redirects to registered app hosts, performing single-use cross-host handoffs (`__lockpin_fa` under a dedicated `forward_auth_handoff` transaction kind) that mint app-scoped cookies (`__Host-lockpin_fa_<slug>`, rejected on IdP and `/api/v1/*` routes), and honoring `X-Forwarded-*` only from `trusted_proxies` CIDRs.
- **Unified Portal & Lazy-Loaded Admin SPA (`ui/`):**
  - **User Account Overview & Security (`/account`, `/account/security`):** Application launcher displaying app branding icons, overview dashboard (`GET /api/v1/account/overview`) with last authenticated time, current vs. previous sign-in IP change alerts, MFA/recovery/session concerns, Recent Activity table, and self-service passkey, TOTP, password, and session management (requiring fresh re-authentication via `POST /api/v1/account/reauth` and revoking other sessions on credential changes).
  - **Lazy-Loaded Admin Console (`/admin/*`):**
    - **Overview** tab (`GET /api/v1/admin/overview`): system status and uptime, KPIs (principals, sessions, apps, MFA adoption, signing keys, 24h issues), actionable concerns, recent error/denied audit events, online DecentDB **Download Backup** button (`POST /api/v1/admin/backup`), and Telegram **Send Test Alert** button (`POST /api/v1/admin/notifications/test`).
    - **Principals & Invites:** create, edit, enable, and disable users (with self-demote and self-disable lockout guards), plus a dedicated **User Profile Detail** view (`/admin/principals/:id` via `GET /api/v1/admin/principals/:id`) showing stats, application grants, credentials, recent audit events, and immediate revoke-all-sessions.
    - **Groups & Applications:** create, delete, and manage group memberships; create, edit (including Branding Image URL with live preview thumbnail), and delete applications; rotate OIDC client secrets; manage group/principal access grants; and copy a ready-to-use Caddy `forward_auth` snippet for forward-auth apps.
    - **Operations:** active `RS256` / `EdDSA` signing key rotation and server-backed sortable/filterable **Audit Log** (`GET /api/v1/admin/audit` with free-text `q` search, `outcome`, `actor_id`, `subject_id`, `application_id`, allowlisted `sort_by`/`sort_dir`, and Subject profile links).
- **Security & Operations:** HKDF-SHA256 + AES-256-GCM envelope encryption with row-bound AAD for stored JWK private keys, TOTP secrets, and encrypted outbox payloads (purged to `{}` immediately on delivery); strict startup `master_key_file` permission enforcement (`0600`/`0400`); `__Host-` `HttpOnly` `SameSite=Lax` cookies; deterministic HKDF-derived CSRF HMAC key (`lockpin-csrf-v1`) with `Sec-Fetch-Site` + `X-LockPin-CSRF`; atomic single-use `ConsumePendingTx`; ordered Schema v2 migrations (`lockpin migrate`); right-to-left `X-Forwarded-For` parsing for `trusted_proxies`; CSP `img-src` scoped to `'self' data: https:` (plus `http:` only in non-HTTPS dev mode); bounded request bodies (`64 KiB`) on `/oidc/token` and WebAuthn finish endpoints; real WebAuthn User Verification (`UV`) tracking in `amr`; dummy Argon2id timing equalization and generic login errors to prevent username enumeration; admin MFA & freshness policies (`security.admin_require_mfa`, `security.admin_mfa_max_age`, `security.admin_sensitive_mfa_max_age`) and account credential re-auth (`security.account_reauth_window`); strict service-layer enum validation with fail-closed assurance evaluation; configuration-driven brute-force protection (`security.rate_limit`: tiered per-IP rate limiting, DB-backed per-`(account, IP)` exponential cooldown lockouts, `Retry-After` headers, and `auth.rate_limited` audit events); persistent TOTP step replay prevention (`credentials_totp.last_used_step`); HKDF-keyed HMAC-SHA256 recovery codes bound to `principal_id` (with legacy SHA-256 fallback); transactional audit + outbox worker (`internal/events`) with zero network I/O inside DB transactions delivering optional SMTP emails (`email.*`) and Telegram security alerts (`notifications.telegram` / `alert.security`, `alert.test` with HTML escaping, token redaction, and per-`(event, target, ip)` deduplication); and exclusive `flock` volume locking for DecentDB.

### Planned for v2 (Not Yet Implemented)

- Upstream OIDC federation (`zitadel/oidc/v3/pkg/client/rp`), including Microsoft Entra ID brokering.
- Interactive Persona Mode UI and bulk synthetic persona provisioning (schema columns and `actor_principal_id` / RFC 8693 `act` claim hook are already present in v1).
- Pure-Go SQLite storage adapter.

> **Out of scope:** SAML 2.0, LDAP/RADIUS servers, visual flow/scripting engines, automatic email-based account linking, and silent runtime database fallback or auto-bootstrap.

## Installation

### Prebuilt Releases & GHCR Container Image

Download signed-checksum tarballs (`linux/amd64` and `linux/arm64`, both dual-engine and pure-Go `postgres-only`) from [GitHub Releases](https://github.com/sphildreth/lockpin/releases), or pull the multi-arch dual-engine container image from GHCR:

```sh
docker pull ghcr.io/sphildreth/lockpin:latest
```

### Prerequisites (Source Builds)

- **Go 1.27.5+** (per [`go.mod`](go.mod), for source builds)
- **Node.js 24+** and `npm` (only when rebuilding the embedded frontend in `ui/`)
- **C toolchain + `libdecentdb.so`** (`v3.3.0`) for the default dual-engine build (`decentdb` + `postgres`); if `libdecentdb.so` is not installed in `/usr/local/lib`, pass `DECENTDB_LIB_DIR=/path/to/dir` (or `CGO_LDFLAGS`) — or build with `-tags nodecentdb` (`CGO_ENABLED=0`) for a pure-Go PostgreSQL-only binary (no sibling `decentdb` Go checkout required; `decentdb-go/v3` `v3.3.0` is pinned in `go.mod`).

### Build from Source

```sh
# Dual-engine build (DecentDB + PostgreSQL + embedded SPA)
make build

# Pure-Go PostgreSQL-only static build (no CGO or libdecentdb.so required)
make build-postgres-only
```

### Local Container Build & CI/Release Pipelines

For local builds, [`Dockerfile`](Dockerfile) builds a multi-stage non-root image on `gcr.io/distroless/base-debian12:nonroot`:

```sh
docker build -t lockpin:local .
```

*(The default `Dockerfile` build args use `BUILD_TAGS=nodecentdb` and `CGO_ENABLED=0` for a self-contained PostgreSQL-only image.)*

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on pushes to `main` and pull requests, executing `npm --prefix ui audit --omit=dev`, `./scripts/do-prechecks.py --postgres` against PostgreSQL 18, `govulncheck`, the embedded `internal/web/dist` sync check, and a standalone `Dockerfile` smoke build.

Automated releases are defined in [`.github/workflows/release.yml`](.github/workflows/release.yml) (triggered on `v*` tag pushes, or `workflow_dispatch` for dry-run verification). Each release:

1. Runs FOSS license verification ([`scripts/generate-notices.sh`](scripts/generate-notices.sh)), `go vet`, and `go test -race -count=1 ./...` against both DecentDB and PostgreSQL 18.
2. Builds `linux/amd64` and `linux/arm64` tarballs for both dual-engine (`decentdb` + `postgres` with `$ORIGIN/../lib` rpath and bundled `libdecentdb.so`) and pure-Go `postgres-only` binaries, accompanied by `SHA256SUMS`.
3. Publishes multi-arch (`linux/amd64`, `linux/arm64`) container images to `ghcr.io/sphildreth/lockpin` using [`Dockerfile.release`](Dockerfile.release) (`gcr.io/distroless/cc-debian13:nonroot`, dual-engine).
4. Creates the GitHub Release (automatically marked `--prerelease` when the tag contains `-`).

## Quick Start

Start a local single-node instance using embedded DecentDB. Use `localhost` (not a raw IP like `127.0.0.1`) for `LOCKPIN_ISSUER` so WebAuthn `RPID` validation passes.

```sh
# 1. Create a 32-byte hex master key with mode 0600 (refuses to overwrite without --force)
mkdir -p ./data
./bin/lockpin keygen --out ./data/master.key

# 2. Configure local development environment
export LOCKPIN_ISSUER="http://localhost:8080"
export LOCKPIN_LISTEN_ADDR="127.0.0.1:8080"
export LOCKPIN_STORAGE_PROVIDER="decentdb"
export LOCKPIN_DECENTDB_PATH="./data/lockpin.ddb"
export LOCKPIN_MASTER_KEY_FILE="./data/master.key"

# 3. Explicitly initialize the database and print the one-time admin enrollment link
./bin/lockpin bootstrap --dev-insecure-localhost

# 4. Run startup diagnostics
./bin/lockpin doctor --dev-insecure-localhost

# 5. Start the server
./bin/lockpin serve --dev-insecure-localhost
```

Open the printed `/enroll?token=...` URL in your browser to create the first system administrator account, then sign in at `http://localhost:8080/login`. In production, terminate TLS in front of LockPin and use an `https://` issuer without `--dev-insecure-localhost`.

## Forward Auth

Protect non-OIDC web UIs with Caddy's `forward_auth` directive pointing to `/auth/forward?app=<slug>`:

```caddyfile
dashboard.lab.example.com {
    forward_auth auth.lab.example.com {
        uri /auth/forward?app=ai-dashboard
        copy_headers X-LockPin-Sub X-LockPin-User X-LockPin-Email X-LockPin-Groups
    }
    reverse_proxy 10.10.0.50:3000
}
```

Ensure your reverse proxy peer IP/CIDR is listed in `trusted_proxies`; requests from untrusted peers are rejected with `403 Forbidden`, and spoofed client `X-LockPin-*` headers are always stripped. Cross-host authentication completes via a single-use `__lockpin_fa` handoff token that mints an app-scoped `__Host-lockpin_fa_<slug>` cookie (rejected on IdP and `/api/v1/*` routes). Strip LockPin cookies before forwarding to upstream apps that do not need them.

## CLI Reference

Running `lockpin` with no arguments prints full help text for every command (usage, description, flags, examples, and shared `LOCKPIN_*` environment variables) and exits `0`. Every command also supports `--help` / `-h`.

| Command | Purpose |
| :--- | :--- |
| `lockpin bootstrap [--config lockpin.yaml]` | Initializes an empty database, generates encrypted `RS256` & `EdDSA` signing keys, prints a single-use 15-minute admin enrollment URL, and exits. Fails if already initialized. |
| `lockpin serve [--config lockpin.yaml]` | Verifies the database is initialized and active signing keys decrypt with the master key, starts the outbox worker, and serves HTTP with graceful shutdown. **Fails closed** on missing, empty, locked, or mismatched storage. |
| `lockpin migrate [--config lockpin.yaml]` | Applies pending forward database schema migrations idempotently up to the binary's expected version and prints the previous and current versions. |
| `lockpin doctor [--config lockpin.yaml]` | Validates config, HTTPS issuer alignment, `master_key_file` permissions (`0600`/`0400`), `notifications.telegram.bot_token_file` permissions and resolution when Telegram is enabled, database initialization, and signing key decryption. |
| `lockpin backup [--config lockpin.yaml] --out <path>` | Produces a consistent **offline** backup for `decentdb` (`Checkpoint` + `SaveAs`; stop `lockpin serve` first, or use `POST /api/v1/admin/backup` / Admin → Overview for an online backup of a running server). For `postgres`, checks `pg_dump` readiness and prints the exact command. |
| `lockpin verify-backup [--config lockpin.yaml] --file <path>` | Opens the backup and confirms active `RS256` and `EdDSA` signing keys decrypt cleanly under the configured master key. |
| `lockpin keygen [--out <path>] [--force]` | Generates a 32-byte (64-char hex) master encryption key. Writes mode `0600` to `--out` (refusing to overwrite without `--force`) or prints to stdout. |
| `lockpin notices` | Prints the embedded third-party license attribution archive (also served at `GET /notices`). |
| `lockpin version [--short]` | Prints the version string, Go runtime, OS/arch, and compiled storage providers (or only the version with `--short`). |
| `lockpin help [command]` | Shows the command overview or detailed help, flags, examples, and env vars for a single command. |

All config-loading commands (`bootstrap`, `serve`, `migrate`, `doctor`, `backup`, `verify-backup`) also accept `--dev-insecure-localhost` for `http://localhost` development only.

## Configuration

Copy [`lockpin.example.yaml`](lockpin.example.yaml) to `lockpin.yaml` and supply secrets via file paths (`*_file`) or `LOCKPIN_*` environment variables (never through the Admin UI). See [`lockpin.service`](lockpin.service) for a hardened systemd unit.

| YAML Key | Environment Variable | Default | Notes |
| :--- | :--- | :--- | :--- |
| `issuer` | `LOCKPIN_ISSUER` | *(required)* | Exact `https://` origin without trailing slash (used for OIDC discovery & WebAuthn `RPID`/`Origin`). |
| `listen_addr` | `LOCKPIN_LISTEN_ADDR` | `0.0.0.0:8080` | HTTP bind address. |
| `trusted_proxies` | `LOCKPIN_TRUSTED_PROXIES` | `[]` | Comma-separated CIDRs/IPs allowed to supply `X-Forwarded-*` headers. |
| `security.master_key_file` | `LOCKPIN_MASTER_KEY_FILE` / `LOCKPIN_MASTER_KEY` | *(required)* | Raw 32-byte or 64-char hex key (`0600` or `0400` permissions). |
| `security.session_idle_timeout` | `LOCKPIN_SESSION_IDLE_TIMEOUT` | `12h` | Idle expiration for browser sessions. |
| `security.session_max_lifetime` | `LOCKPIN_SESSION_MAX_LIFETIME` | `168h` | Must be `>= session_idle_timeout`. |
| `security.admin_require_mfa` | `LOCKPIN_ADMIN_REQUIRE_MFA` | `true` | Require MFA verification for all `/api/v1/admin/*` endpoints. |
| `security.admin_mfa_max_age` | `LOCKPIN_ADMIN_MFA_MAX_AGE` | `1h` | Maximum MFA age for general admin API requests. |
| `security.admin_sensitive_mfa_max_age` | `LOCKPIN_ADMIN_SENSITIVE_MFA_MAX_AGE` | `15m` | Tighter MFA age for key rotation, online backup, admin/user edits, and app/grant mutations. |
| `security.account_reauth_window` | `LOCKPIN_ACCOUNT_REAUTH_WINDOW` | `10m` | Required fresh auth window before changing passwords (`POST /api/v1/account/password`) or modifying TOTP, passkeys, or recovery codes (`POST /api/v1/account/reauth`). |
| `security.personas_enabled` | `LOCKPIN_PERSONAS_ENABLED` | `false` | Hard v1 kill-switch keeping `synthetic` principals disabled. |
| `security.rate_limit.general_requests_per_window` | `LOCKPIN_RATE_LIMIT_GENERAL_REQUESTS` | `60` | Process-local per-IP limit for `/oidc/token`, `/api/v1/auth/tx`, and `/api/v1/auth/webauthn/*`. |
| `security.rate_limit.credential_requests_per_window` | `LOCKPIN_RATE_LIMIT_CREDENTIAL_REQUESTS` | `10` | Process-local per-IP limit for `/password`, `/totp`, `/recovery`, `/enroll`, `/account/password`, and `/account/reauth`. |
| `security.rate_limit.window` | `LOCKPIN_RATE_LIMIT_WINDOW` | `1m` | Window length for per-IP rate limiters. |
| `security.rate_limit.max_tracked_keys` | `LOCKPIN_RATE_LIMIT_MAX_TRACKED_KEYS` | `4096` | Bound on in-memory per-IP rate-limiter entries (and in-memory lockout fallback). |
| `security.rate_limit.account_lockout_threshold` | `LOCKPIN_ACCOUNT_LOCKOUT_THRESHOLD` | `5` | Consecutive failures per `(account, IP)` pair before exponential lockout (persisted in `auth_lockouts` across restarts and PostgreSQL replicas). |
| `security.rate_limit.account_lockout_window` | `LOCKPIN_ACCOUNT_LOCKOUT_WINDOW` | `15m` | Failure counting window for account lockout. |
| `security.rate_limit.account_lockout_base_duration` | `LOCKPIN_ACCOUNT_LOCKOUT_BASE_DURATION` | `1m` | Initial cooldown duration on lockout (doubles per repeat lockout). |
| `security.rate_limit.account_lockout_max_duration` | `LOCKPIN_ACCOUNT_LOCKOUT_MAX_DURATION` | `15m` | Maximum cooldown duration on repeated lockouts. |
| `storage.provider` | `LOCKPIN_STORAGE_PROVIDER` | *(required)* | Explicitly `decentdb` or `postgres`; never auto-switches. |
| `storage.decentdb.path` | `LOCKPIN_DECENTDB_PATH` | *(required for decentdb)* | Path to `.ddb` file (uses `<path>.lock` exclusive `flock`). |
| `storage.postgres.dsn_file` | `LOCKPIN_POSTGRES_DSN_FILE` / `LOCKPIN_POSTGRES_DSN` | *(required for postgres)* | PostgreSQL connection string. |
| `logging.level` / `format` | `LOCKPIN_LOG_LEVEL` / `LOCKPIN_LOG_FORMAT` | `info` / `json` | `log/slog` level (`debug`–`error`) and format (`json` or `text`). |
| `smtp.enabled` | `LOCKPIN_SMTP_ENABLED` | `false` | Optional SMTP delivery for transactional outbox emails (`email.invite`, `email.recovery`). |
| `notifications.telegram.enabled` | `LOCKPIN_TELEGRAM_ENABLED` | `false` | Optional Telegram Bot API delivery for security alerts (`alert.security`, `alert.test`). |
| `notifications.telegram.bot_token_file` | `LOCKPIN_TELEGRAM_BOT_TOKEN_FILE` / `LOCKPIN_TELEGRAM_BOT_TOKEN` | *(required if enabled)* | Path to bot token (`0600` or `0400` permissions) or env override; never logged or exposed in the UI. |
| `notifications.telegram.chat_id` | `LOCKPIN_TELEGRAM_CHAT_ID` | *(required if enabled)* | Target user, group, or supergroup/channel ID. |
| `notifications.telegram.thread_id` | `LOCKPIN_TELEGRAM_THREAD_ID` | `0` | Optional forum topic ID for Telegram supergroups. |
| `notifications.telegram.api_base_url` | `LOCKPIN_TELEGRAM_API_BASE_URL` | `https://api.telegram.org` | Telegram Bot API base URL (HTTPS required except localhost dev). |
| `notifications.telegram.timeout` | `LOCKPIN_TELEGRAM_TIMEOUT` | `10s` | Per-request HTTP timeout for Telegram delivery. |
| `notifications.telegram.dedup_window` | `LOCKPIN_TELEGRAM_DEDUP_WINDOW` | `5m` | Cooldown per `(event_type, target, ip)` to suppress alert storms. |
| `notifications.telegram.events` | `LOCKPIN_TELEGRAM_EVENTS` | *(security defaults)* | Comma-separated allowlist of event types (`auth.rate_limited`, `oidc.refresh_reuse_detected`, `admin.access_denied`, `credential.webauthn_failed`, `auth.webauthn_failed`, `credential.changed`, `admin.sessions.revoke_all`, `signing_key.rotated`). |

## Architecture

```mermaid
flowchart TD
    RP["OIDC Relying Parties"] -->|"/.well-known/*, /oidc/*"| Web["internal/web (chi + embedded SPA)"]
    Browser["User / Admin Browser"] -->|"UI, /api/v1/*"| Web
    Proxy["Caddy / Traefik / Nginx"] -->|"/auth/forward"| Web

    Web --> OIDC["internal/oidc (zitadel/oidc adapter)"]
    Web --> Login["internal/login & internal/methods"]
    Web --> Access["internal/access"]
    Web --> Dir["internal/directory"]

    OIDC --> Crypto["internal/crypto (AES-256-GCM + Argon2id)"]
    Login --> Crypto

    OIDC --> Store["internal/storage (outcome interfaces)"]
    Login --> Store
    Access --> Store
    Dir --> Store
    Events["internal/events (audit + outbox worker)"] --> Store

    Store --> DDB["internal/storage/decentdb (flock + LockOSThread)"]
    Store --> PG["internal/storage/postgres (pgx/v5/stdlib)"]
```

### Tech Stack

| Layer | Technology | License |
| :--- | :--- | :--- |
| Language & Runtime | Go 1.27.5 | BSD-3-Clause |
| HTTP Router | `github.com/go-chi/chi/v5` | MIT |
| OIDC Types & JWT | `github.com/zitadel/oidc/v3`, `github.com/go-jose/go-jose/v4` | Apache-2.0 |
| WebAuthn / Passkeys | `github.com/go-webauthn/webauthn` | BSD-3-Clause |
| TOTP | `github.com/pquerna/otp` | Apache-2.0 |
| Cryptography | `golang.org/x/crypto` (Argon2id) + Go stdlib (HKDF, AES-256-GCM, RSA, Ed25519) | BSD-3-Clause |
| Storage | DecentDB (`decentdb-go/v3` `v3.3.0`), PostgreSQL (`github.com/jackc/pgx/v5`) | Apache-2.0 / MIT |
| Frontend | React 18, React Router 7, TypeScript, Vite 6, Mantine 7, Tabler Icons | MIT / Apache-2.0 |

## Development

```sh
# Run the full fail-fast quality gate before committing/pushing
make prechecks

# Fast static checks only (toolchain, hygiene, SPDX, gofmt, go vet, UI typecheck)
make prechecks-quick

# Install as a git pre-commit hook (optional)
./scripts/do-prechecks.py --install-hook

# Rebuild embedded React + Mantine SPA into internal/web/dist/
make ui-build

# Run static checks and race-enabled tests (includes DecentDB contract tests)
make vet
make test

# Run the shared storage contract suite against PostgreSQL
LOCKPIN_TEST_POSTGRES_DSN="postgres://postgres:password@127.0.0.1:5432/lockpin?sslmode=disable" \
  go test -race -v ./internal/storage/postgres/...

# Audit Go & npm licenses and regenerate THIRD_PARTY_NOTICES + internal/web/notices.txt
make verify-foss
```

Key repository paths:

- `cmd/lockpin/` — CLI entrypoint and explicit dependency wiring
- `internal/config/` — YAML & `LOCKPIN_*` env loader and strict validation
- `internal/crypto/` — Master key envelope encryption, Argon2id, tokens, JWKs, UUIDv7
- `internal/storage/` — Provider contracts, `decentdb`, `postgres`, and shared `contracttest`
- `internal/directory/`, `internal/access/`, `internal/events/`, `internal/methods/`, `internal/login/` — Core domain packages
- `internal/oidc/` — Anti-corruption adapter keeping third-party OIDC types isolated
- `internal/web/` — HTTP router, CSRF/security middleware, Forward Auth, embedded `dist/`
- `ui/` — Vite + React + TypeScript + Mantine source and brand assets (`ui/public/`, `ui/src/theme.ts`)

## Documentation & Status

- [`AGENTS.md`](AGENTS.md) — Contributor and coding-agent rules, build prerequisites, and quality gates
- [`CHANGELOG.md`](CHANGELOG.md) — Release and capability history (Keep a Changelog / SemVer 2.0.0)
- [`design/PROD.md`](design/PROD.md) — Product Requirements Document (`FR-01`–`FR-22`)
- [`design/SPEC.md`](design/SPEC.md) — Technical Architecture, Schema v2, and test matrix (`T01`–`T24`)
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Push/PR CI (`--postgres`, `npm audit`, `govulncheck`, `dist` sync, Docker smoke build)
- [`.github/workflows/release.yml`](.github/workflows/release.yml) — Automated multi-arch release and GHCR publishing workflow
- [`Dockerfile.release`](Dockerfile.release) — Multi-arch dual-engine release container image (`gcr.io/distroless/cc-debian13:nonroot`)
- [`assets/README.md`](assets/README.md) — Brand kit, SVGs, favicons, and design tokens
- [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) — Generated license attribution for compiled Go modules and npm packages

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
