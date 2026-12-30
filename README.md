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
  <a href="https://github.com/sphildreth/lockpin/actions/workflows/ci.yml"><img src="https://github.com/sphildreth/lockpin/actions/workflows/ci.yml/badge.svg" alt="CI workflow status" /></a>
  <a href="https://github.com/sphildreth/lockpin/actions/workflows/release.yml"><img src="https://github.com/sphildreth/lockpin/actions/workflows/release.yml/badge.svg" alt="Release workflow status" /></a>
  <a href="https://github.com/sphildreth/lockpin/releases"><img src="https://img.shields.io/github/v/release/sphildreth/lockpin" alt="Latest release" /></a>
  <a href="https://sphildreth.github.io/lockpin/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-1E5AA8.svg" alt="Documentation" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-1E5AA8.svg" alt="License: Apache-2.0" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8.svg" alt="Go 1.27.5" /></a>
  <a href="ui/package.json"><img src="https://img.shields.io/badge/UI-React%2018%20%C2%B7%20Mantine%207-339AF0.svg" alt="UI: React 18 and Mantine 7" /></a>
  <a href="internal/storage/provider.go"><img src="https://img.shields.io/badge/storage-DecentDB%20%C2%B7%20PostgreSQL-2E7D32.svg" alt="Storage: DecentDB and PostgreSQL" /></a>
  <a href="design/SPEC.md"><img src="https://img.shields.io/badge/protocol-OpenID%20Connect%201.0-E09F24.svg" alt="Protocol: OpenID Connect 1.0" /></a>
</p>

<p align="center">
  <a href="https://sphildreth.github.io/lockpin/">Documentation</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#emergency-lockdown-deadbolt-mode">Lockdown</a> ·
  <a href="#forward-auth">Forward Auth</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#development">Development</a>
</p>

---

LockPin replaces heavyweight multi-container IAM stacks and hand-stitched YAML auth middleware with **one deployable Go binary** embedding **one React + TypeScript + Mantine single-page application** backed by your explicit choice of **DecentDB** (embedded single-node) or **PostgreSQL** (shared/external).

> **Documentation:** Full operator and configuration guides live at **[sphildreth.github.io/lockpin](https://sphildreth.github.io/lockpin/)**. Preview locally with `make docs-serve` (or `cd docs && hugo server --buildDrafts --disableFastRender`).

- No Redis, no Docker socket access, and no runtime Node.js server.
- Explicit day-0 initialization (`lockpin bootstrap`) and fail-closed startup (`lockpin serve`).
- 100% OSI-approved FOSS dependency graph verified by [`scripts/generate-notices.sh`](scripts/generate-notices.sh) and served directly from `GET /notices` and `lockpin notices` (with exact dependency versions and commit hashes redacted to prevent CVE fingerprinting).

<p align="center">
  <img src="docs/assets/readme/demo.gif" alt="Animated walkthrough of LockPin cycling through the Sign In screen, Application Portal, Admin Overview with Emergency Lockdown controls, and Security &amp; Trust posture view" width="92%" />
</p>
<p align="center"><sub>Walkthrough captured from the live embedded SPA (<code>/login</code> &rarr; <code>/account</code> &rarr; <code>/admin</code> &rarr; <code>/about</code>) using synthetic demo data.</sub></p>

<p align="center">
  <img src="docs/assets/readme/login.png" alt="LockPin sign-in screen showing password authentication, passkey button, and Tier 1 Security &amp; Standards footer" width="48%" />
  <img src="docs/assets/readme/enroll.png" alt="LockPin single-use invitation enrollment screen with Tier 1 Security &amp; Standards footer" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/readme/account.png" alt="LockPin user account portal showing session summary cards and assigned OIDC and Forward Auth applications" width="48%" />
  <img src="docs/assets/readme/admin.png" alt="LockPin admin overview console showing Emergency Lockdown (Deadbolt Mode) controls, system KPIs, and status notices" width="48%" />
</p>
<p align="center">
  <img src="docs/assets/readme/about.png" alt="LockPin Tier 2 Security &amp; Trust page showing active session posture and live runtime security attestations" width="92%" />
</p>
<p align="center"><sub>Static captures from the current embedded SPA: <code>/login</code>, <code>/enroll</code>, <code>/account</code>, <code>/admin</code>, and <code>/about</code>.</sub></p>

## Features

### Implemented in v1

- **Identity & Directory (`internal/directory`):** Immutable UUIDv7 principals (`human` and `service`, plus schema-ready `synthetic` gated behind `security.personas_enabled=false`), separated `principal_identities` (no implicit email linking), Unicode NFKC + lowercase unique usernames, flat groups, and single-use expiring invitations.
- **Authentication Factors (`internal/methods`, `internal/login`):**
  - Argon2id password hashing (`m=65536, t=3, p=2` default and enforced floor) with configurable minimum length (>= 12).
  - WebAuthn / FIDO2 passkeys and hardware security keys (`go-webauthn/webauthn`) with strict `RPID`/`Origin` alignment, required user verification (`UV`) for `passkey_required` and account/admin step-up, `sign_count` clone detection, and truthful `AuthenticatorData` `BE`/`BS` flag tracking (`Hardware-Bound Passkey` when `BE=0`, `Synced / Multi-Device Passkey` when `BE=1`, generic `Passkey` on legacy metadata).
  - RFC 6238 TOTP (`pquerna/otp`) with locally rendered PNG QR codes (no external QR API calls) and single-use hashed recovery codes.
  - Server-bound transaction state machine driving password, passkey, TOTP, recovery code, and step-up MFA flows.
- **OpenID Connect 1.0 Provider (`internal/oidc`):** Discovery (`/.well-known/openid-configuration`), JWKS (`/oidc/jwks` and `/.well-known/jwks.json`), Authorization Code flow with required non-empty `state` and mandatory `S256` PKCE for public clients and by default for confidential clients (per-client opt-out only for legacy confidential apps; verified atomically inside `RedeemCode` before grant creation, burning codes on failure), auth-code replay grant-family revocation (`oidc.code_replay_detected`), `prompt=login`, `prompt=none`, and `max_age` handling, **`EdDSA` and `ES256` default signing** (with legacy `RS256` strictly opt-in via `security.enable_legacy_rs256` / `ENABLE_LEGACY_RS256=true`), multi-replica key cache refresh and rotation, Refresh Token rotation with multi-generation replay history (`oidc_refresh_token_history`) and family revocation, Client Credentials grant, UserInfo, and RP-Initiated Logout.
- **Application Presets & Access Control (`internal/access`):** Deny-by-default group/principal grants, per-application assurance tiers (`standard`, `mfa_required`, `passkey_required`, accepting both `hwk` and `swk` passkeys) with `max_auth_age_seconds` step-up windows, validated **Branding Image URLs** (`icon`, allowing empty, root-relative `/...`, or `http(s)://` URLs; unsafe schemes rejected), and built-in presets for **Proxmox VE/PBS**, **Vaultwarden**, **Jellyfin**, **Grafana**, **pgAdmin**, and **`entra_compat`** (`oid`, `tid`, `roles`, `scp`, UPN `preferred_username`).
- **Reverse-Proxy Forward Auth (`GET /auth/forward`):** Built-in subrequest endpoint for Caddy, Traefik, and Nginx enforcing group and assurance policies, rejecting same-origin applications so the IdP session cookie never reaches an upstream app, stripping spoofed `X-LockPin-*`/`Remote-*`/`X-Auth-Request-*`/`X-Remote-*`/`X-Forwarded-User` headers, restricting redirects to registered app hosts, performing single-use handoffs (`__lockpin_fa` under a dedicated `forward_auth_handoff` transaction kind) that mint app-scoped cookies (`__Host-lockpin_fa_<slug>`, rejected on IdP and `/api/v1/*` routes), and honoring `X-Forwarded-*` only from `trusted_proxies` CIDRs. Cross-host login exchanges the transaction reference through the URL fragment (`/login#tx=`) and `X-LockPin-Tx` header so the IdP sets its own host-only tx cookie.
- **Two-Tier "About & Security Posture" (`internal/web`, `ui/src/pages/AboutPage.tsx`):**
  - **Tier 1 (Unauthenticated):** Minimal footer and zero-external-asset `"Security & Standards"` modal (`GET /api/about/public`) on `/login`, `/consent`, `/enroll`, and `/recover`, showing the static server-configured expected login origin (never reflected from `Host`), capability pills, cookie notice, and Tier 2 callout.
  - **Tier 2 (Authenticated `/about`):** Dedicated lazy-loaded `"Security & Trust"` view (`GET /api/about/posture`, `Cache-Control: no-store`, `Pragma: no-cache`) enforcing strict Zero-Reconnaissance DTO redaction across caller-scoped session posture, live computed runtime security attestations (`Enforced` vs. `Degraded`), and a dynamic standards alignment table (`ALIGNED` vs. `PARTIAL (DEV)`).
- **Two-Stage Emergency Lockdown ("Deadbolt Mode" / `auth_lockdown_mode`):** Schema v6 durable state (`normal`, `freeze`, `evacuate`, `generation`, `evacuation_epoch`) shared across DB and atomic in-memory cache (`1s` polling + local `0600` Unix control socket), halting auth endpoints with neutral zero-recon `503` responses (`Retry-After: 300`, `Cache-Control: no-store`, `Pragma: no-cache`), atomically wiping sessions/grants/pending auth codes under a shared/exclusive advisory-lock fencing barrier, rotating signing keys (purging pre-evacuation keys from JWKS and bumping `evacuation_epoch`), requiring 5-minute step-up verification in `/admin`, and paired with the out-of-band `lockpin lockdown` CLI escape hatch and `LOCKPIN_EMERGENCY_LIFT_ON_BOOT` failsafe.
- **Unified Portal & Lazy-Loaded Admin SPA (`ui/`):**
  - **User Account Overview & Security (`/account`, `/account/security`):** Application launcher displaying app branding icons, overview dashboard (`GET /api/v1/account/overview`) with last authenticated time, current vs. previous sign-in IP change alerts, MFA/recovery/session concerns, Recent Activity table, and self-service passkey, TOTP, password, and session management (requiring fresh re-authentication via `POST /api/v1/account/reauth` and revoking other sessions on credential changes).
  - **Lazy-Loaded Admin Console (`/admin/*`):**
    - **Overview** tab (`GET /api/v1/admin/overview`): system status and uptime, KPIs, actionable concerns, **Emergency Lockdown (Deadbolt Mode)** card and pre-flight confirmation modal with copy-paste CLI recovery command, online DecentDB **Download Backup** button (`POST /api/v1/admin/backup`), and Telegram **Send Test Alert** button (`POST /api/v1/admin/notifications/test`).
    - **Principals & Invites:** create, edit, enable, and disable users (with self-demote and self-disable lockout guards), plus a dedicated **User Profile Detail** view (`/admin/principals/:id` via `GET /api/v1/admin/principals/:id`) showing stats, application grants, credentials, recent audit events, and immediate revoke-all-sessions.
    - **Groups & Applications:** create, delete, and manage group memberships; create, edit (including Branding Image URL with live preview thumbnail), and delete applications; rotate OIDC client secrets; manage group/principal access grants; and copy a ready-to-use Caddy `forward_auth` snippet for forward-auth apps.
    - **Operations:** active `EdDSA` / `ES256` (and opt-in `RS256`) signing key rotation and server-backed sortable/filterable **Audit Log** (`GET /api/v1/admin/audit`) with **Export** (`GET /api/v1/admin/audit/export`) and **Purge** (`DELETE /api/v1/admin/audit`).
- **Security & Operations:** HKDF-SHA256 + AES-256-GCM envelope encryption with row-bound AAD for stored JWK private keys, TOTP secrets, and encrypted outbox payloads (purged to `{}` immediately on delivery); opt-in DecentDB Transparent Data Encryption (`storage.decentdb.encrypt` / `LOCKPIN_DECENTDB_ENCRYPT=true`, XChaCha20-Poly1305); strict startup `master_key_file` permission enforcement (`0600`/`0400`); `__Host-` `HttpOnly` `SameSite=Lax` session cookies and `SameSite=Strict` CSRF cookie (`__Host-lockpin_csrf`); deterministic HKDF-derived CSRF HMAC key (`lockpin-csrf-v1`) with `Sec-Fetch-Site` + `X-LockPin-CSRF`; ordered Schema v6 migrations (`lockpin migrate`) with legacy unbound-token revocation; session-bound OIDC authorization codes and refresh grants with logout/credential-change revocation; AES-256-GCM-encrypted pending TOTP enrollment secrets; strict WebAuthn UV enforcement for `passkey_required` and step-up; right-to-left `X-Forwarded-For` parsing with wildcard/broad `trusted_proxies` rejection and no `X-Real-IP` trust; dedicated `0700` DecentDB/socket directories and `0600` files; CSP `img-src` scoped to `'self' data: https:` (plus `http:` only in non-HTTPS dev mode); bounded request bodies (`64 KiB`) on `/oidc/token` and WebAuthn finish endpoints; dummy Argon2id timing equalization; admin MFA & freshness policies (including unconditional 15-minute step-up freshness on mutating `/api/v1/admin/*` endpoints); brute-force protection (`security.rate_limit`); persistent TOTP step replay prevention; HKDF-keyed HMAC-SHA256 recovery codes; transactional audit + outbox worker (`internal/events`) delivering optional SMTP emails and Telegram security alerts (including `security.lockdown_changed`); and exclusive `flock` volume locking for DecentDB.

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

Automated releases are defined in [`.github/workflows/release.yml`](.github/workflows/release.yml) (triggered on `v*` tag pushes, or `workflow_dispatch` for dry-run verification). Each release builds `linux/amd64` and `linux/arm64` tarballs (dual-engine and pure-Go `postgres-only`) with `SHA256SUMS`, publishes multi-arch container images to `ghcr.io/sphildreth/lockpin` via [`Dockerfile.release`](Dockerfile.release), and creates the GitHub Release.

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

# 4. Run startup & Security & Trust posture diagnostics
./bin/lockpin doctor --dev-insecure-localhost

# 5. Start the server
./bin/lockpin serve --dev-insecure-localhost
```

Open the printed `/enroll?token=...` URL in your browser to create the first system administrator account, then sign in at `http://localhost:8080/login`. In production, terminate TLS in front of LockPin and use an `https://` issuer without `--dev-insecure-localhost`.

## Emergency Lockdown (Deadbolt Mode)

LockPin persists a two-stage `auth_lockdown_mode` (`normal`, `freeze`, `evacuate`) in storage and caches it in memory with `1s` polling plus a `0600` local Unix control socket so out-of-band CLI actions apply immediately without restarting the server:

- **Level 1 (`freeze`):** Blocks `/login`, `/authorize`, `/token`, `/userinfo`, `/introspect`, `/auth/forward`, and `/api/v1/auth/*` with neutral `503` responses (`Retry-After: 300`, `Cache-Control: no-store`, `Pragma: no-cache`, zero incident detail leakage) while keeping `/healthz`, discovery, logout, `no-store` JWKS, and existing valid admin sessions on `/admin` available.
- **Level 2 (`evacuate`):** Applies all Level 1 blocks plus atomically revokes every browser session and refresh token family, purges pending auth codes/transactions, rotates signing keys, removes pre-evacuation keys from `/.well-known/jwks.json`, and blocks `/api/v1/admin/*`. Recovery requires the CLI escape hatch:

```sh
# Inspect status (supports --json)
lockpin lockdown status --config /etc/lockpin/lockpin.yaml

# Engage Level 1 Auth Freeze (optional --revoke-sessions)
lockpin lockdown freeze --reason "Investigating alert" --config /etc/lockpin/lockpin.yaml

# Engage Level 2 Hard Evacuation (requires --yes or --confirm non-interactively)
lockpin lockdown evacuate --reason "Key compromise" --yes --config /etc/lockpin/lockpin.yaml

# Crucial escape hatch: restore normal operation (idempotent; also aliased as `lockpin admin lockdown lift`)
lockpin lockdown lift --reason "Incident resolved" --config /etc/lockpin/lockpin.yaml
```

For container platforms with restricted `exec` access, set `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true` (or pass `lockpin serve --lift-lockdown-on-boot`) once to lift lockdown during startup. `/about` displays a `Degraded` warning until the override is removed.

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

Ensure your reverse proxy peer IP/CIDR is listed in `trusted_proxies` (use exact proxy addresses or a dedicated small CIDR; prefixes wider than IPv4 `/24` or IPv6 `/64` are rejected); requests from untrusted peers are rejected with `403 Forbidden`, and spoofed client identity headers are stripped. Forward Auth applications must use a distinct origin from the issuer so browser IdP session cookies are never sent to the protected app. Cross-host authentication completes via a single-use `__lockpin_fa` handoff token that mints an app-scoped `__Host-lockpin_fa_<slug>` cookie (rejected on IdP and `/api/v1/*` routes); strip LockPin cookies before forwarding to upstream apps that do not need them.

## CLI Reference

Running `lockpin` with no arguments prints full help text for every command (usage, description, flags, examples, and shared `LOCKPIN_*` environment variables) and exits `0`. Every command also supports `--help` / `-h`.

| Command | Purpose |
| :--- | :--- |
| `lockpin bootstrap [--config lockpin.yaml]` | Initializes an empty database, generates encrypted `EdDSA` & `ES256` signing keys (plus `RS256` only when `security.enable_legacy_rs256` is enabled), prints a single-use 15-minute admin enrollment URL, and exits. Fails if already initialized. |
| `lockpin serve [--config lockpin.yaml] [--lift-lockdown-on-boot]` | Verifies the database is initialized and active signing keys decrypt with the master key, starts the outbox worker, `1s` lockdown poller, and `0600` control socket, and serves HTTP with graceful shutdown. **Fails closed** on missing, empty, locked, or mismatched storage. |
| `lockpin migrate [--config lockpin.yaml]` | Applies pending forward database schema migrations idempotently up to Schema v6 and prints the previous and current versions. |
| `lockpin doctor [--config lockpin.yaml] [--strict]` | Validates config, HTTPS issuer alignment, `master_key_file` permissions (`0600`/`0400`), Telegram token permissions/resolution, DecentDB dedicated `0700` directory/`0600` file permissions before opening storage, database initialization, signing key decryption, and every runtime condition that can surface as `Degraded` on `/about` (HTTPS/HSTS/cookies/WebAuthn origin binding, explicit non-wildcard `trusted_proxies` allowlist, Argon2id baseline, and S256 PKCE across enabled OIDC clients). `--strict` exits non-zero on any posture warning. |
| `lockpin lockdown <status\|lift\|freeze\|evacuate> [flags]` | Out-of-band Emergency Lockdown escape hatch (also aliased as `lockpin admin lockdown`) operating via the `0600` Unix control socket or directly against the DB. |
| `lockpin backup [--config lockpin.yaml] --out <path>` | Produces a consistent **offline** backup for `decentdb` (`Checkpoint` + `SaveAs`; stop `lockpin serve` first, or use `POST /api/v1/admin/backup` / Admin → Overview for an online backup). For `postgres`, checks `pg_dump` readiness and prints the command. |
| `lockpin verify-backup [--config lockpin.yaml] --file <path>` | Opens the backup and confirms active signing keys decrypt cleanly under the configured master key. |
| `lockpin keygen [--out <path>] [--force]` | Generates a 32-byte (64-char hex) master encryption key (`0600` when written to `--out`, refusing to overwrite without `--force`). |
| `lockpin notices` | Prints the embedded, version-redacted third-party license attribution archive (also served at `GET /notices`). |
| `lockpin version [--short]` | Prints the version string, Go runtime, OS/arch, and compiled storage providers (or only the version with `--short`). |
| `lockpin help [command]` | Shows the command overview or detailed help, flags, examples, and env vars for a single command. |

All config-loading commands (`bootstrap`, `serve`, `migrate`, `doctor`, `lockdown`, `backup`, `verify-backup`) also accept `--dev-insecure-localhost` for `http://localhost` development only.

## Configuration

Copy [`lockpin.example.yaml`](lockpin.example.yaml) to `lockpin.yaml` and supply secrets via file paths (`*_file`) or `LOCKPIN_*` environment variables (never through the Admin UI). See [`lockpin.service`](lockpin.service) for a hardened systemd unit.

| YAML Key | Environment Variable | Default | Notes |
| :--- | :--- | :--- | :--- |
| `issuer` | `LOCKPIN_ISSUER` | *(required)* | Exact `https://` origin without trailing slash (used for OIDC discovery & WebAuthn `RPID`/`Origin`). |
| `listen_addr` | `LOCKPIN_LISTEN_ADDR` | `0.0.0.0:8080` | HTTP bind address. |
| `control_socket` | `LOCKPIN_CONTROL_SOCKET` | `<decentdb_dir>/lockpin.ctl.sock` (DecentDB) | Optional `0600` Unix control socket for out-of-band `lockpin lockdown` commands. |
| *(boot flag only)* | `LOCKPIN_EMERGENCY_LIFT_ON_BOOT` | `false` | One-shot failsafe lifting active lockdown on startup (`--lift-lockdown-on-boot`); surfaces `Degraded` on `/about` until unset. |
| `trusted_proxies` | `LOCKPIN_TRUSTED_PROXIES` | `[]` | Comma-separated reverse-proxy IPs/CIDRs allowed to supply `X-Forwarded-For` headers. Wildcards and prefixes wider than IPv4 `/24` or IPv6 `/64` are rejected; only actual reverse-proxy peers may be listed. |
| `security.master_key_file` | `LOCKPIN_MASTER_KEY_FILE` / `LOCKPIN_MASTER_KEY` | *(required)* | Raw 32-byte or 64-char hex key (`0600` or `0400` permissions). |
| `security.session_idle_timeout` | `LOCKPIN_SESSION_IDLE_TIMEOUT` | `12h` | Idle expiration for browser sessions. |
| `security.session_max_lifetime` | `LOCKPIN_SESSION_MAX_LIFETIME` / `SESSION_TTL` | `168h` | Must be `>= session_idle_timeout`. |
| `security.admin_require_mfa` | `LOCKPIN_ADMIN_REQUIRE_MFA` | `true` | Require MFA verification for all `/api/v1/admin/*` endpoints. |
| `security.admin_mfa_max_age` | `LOCKPIN_ADMIN_MFA_MAX_AGE` | `1h` | Maximum MFA age for general admin API requests. |
| `security.admin_sensitive_mfa_max_age` | `LOCKPIN_ADMIN_SENSITIVE_MFA_MAX_AGE` | `15m` | Tighter freshness window enforced on all mutating `/api/v1/admin/*` endpoints (even when `admin_require_mfa` is `false`). |
| `security.account_reauth_window` | `LOCKPIN_ACCOUNT_REAUTH_WINDOW` | `10m` | Required fresh auth window before changing passwords or modifying TOTP, passkeys, or recovery codes. |
| `security.enable_legacy_rs256` | `LOCKPIN_ENABLE_LEGACY_RS256` / `ENABLE_LEGACY_RS256` | `false` | Opt-in only: loads/generates legacy `RS256` signing keys alongside `EdDSA` and `ES256`. |
| `security.personas_enabled` | `LOCKPIN_PERSONAS_ENABLED` | `false` | Hard v1 kill-switch keeping `synthetic` principals disabled. |
| `security.rate_limit.*` | `LOCKPIN_RATE_LIMIT_*` / `LOCKPIN_ACCOUNT_LOCKOUT_*` | `60`/`10` per `1m`, lockout `5` in `15m` | Tiered per-IP rate limiting and persistent per-`(account, IP)` exponential cooldowns. |
| `storage.provider` | `LOCKPIN_STORAGE_PROVIDER` | *(required)* | Explicitly `decentdb` or `postgres`; never auto-switches. |
| `storage.decentdb.path` | `LOCKPIN_DECENTDB_PATH` | *(required for decentdb)* | Path to `.ddb` file (uses `<path>.lock` exclusive `flock`). |
| `storage.decentdb.encrypt` | `LOCKPIN_DECENTDB_ENCRYPT` | `false` | Optional XChaCha20-Poly1305 TDE derived from master key via HKDF (`lockpin-decentdb-tde-v1`). |
| `storage.postgres.dsn_file` | `LOCKPIN_POSTGRES_DSN_FILE` / `LOCKPIN_POSTGRES_DSN` | *(required for postgres)* | PostgreSQL connection string. |
| `logging.level` / `format` | `LOCKPIN_LOG_LEVEL` / `LOCKPIN_LOG_FORMAT` | `info` / `json` | `log/slog` level (`debug`–`error`) and format (`json` or `text`). |
| `smtp.enabled` | `LOCKPIN_SMTP_ENABLED` | `false` | Optional SMTP delivery for transactional outbox emails (`email.invite`, `email.recovery`). |
| `notifications.telegram.*` | `LOCKPIN_TELEGRAM_*` | `enabled: false` | Optional Telegram Bot API security alerts (`auth.rate_limited`, `oidc.refresh_reuse_detected`, `admin.access_denied`, `credential.webauthn_failed`, `auth.webauthn_failed`, `credential.changed`, `admin.sessions.revoke_all`, `signing_key.rotated`, `security.lockdown_changed`). |

## Architecture

```mermaid
flowchart TD
    RP["OIDC Relying Parties"] -->|"/.well-known/*, /oidc/*"| Web["internal/web (chi + embedded SPA)"]
    Browser["User / Admin Browser"] -->|"UI, /api/v1/*, /api/about/*"| Web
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

| Layer | Technology | Version | License |
| :--- | :--- | :--- | :--- |
| Language & Runtime | Go | `1.27.5` | BSD-3-Clause |
| HTTP Router | `github.com/go-chi/chi/v5` | `v5.5.0` | MIT |
| OIDC Types & JWT | `github.com/zitadel/oidc/v3`, `github.com/go-jose/go-jose/v4` | `v3.57.1` / `v4.1.9` | Apache-2.0 |
| WebAuthn / Passkeys | `github.com/go-webauthn/webauthn` | `v0.18.2` | BSD-3-Clause |
| TOTP | `github.com/pquerna/otp` | `v1.5.0` | Apache-2.0 |
| Cryptography | `golang.org/x/crypto` (Argon2id) + Go stdlib (HKDF, AES-256-GCM, Ed25519, ECDSA P-256, RSA) | `v0.62.0` | BSD-3-Clause |
| Storage | DecentDB (`decentdb-go/v3`), PostgreSQL (`github.com/jackc/pgx/v5`) | `v3.3.0` / `v5.14.1` | Apache-2.0 / MIT |
| Frontend | React, React Router, TypeScript, Vite, Mantine, Tabler Icons | `18` / `7` / `5.9` / `6` / `7` / `3.64` | MIT / Apache-2.0 |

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

- `cmd/lockpin/` — CLI entrypoint, `lockdown` escape hatch, `0600` control socket, and explicit wiring
- `internal/config/` — YAML & `LOCKPIN_*` env loader and strict validation
- `internal/crypto/` — Master key envelope encryption, Argon2id, tokens, JWKs, UUIDv7
- `internal/storage/` — Provider contracts, `decentdb`, `postgres`, and shared `contracttest` (Schema v6)
- `internal/directory/`, `internal/access/`, `internal/events/`, `internal/methods/`, `internal/login/` — Core domain packages
- `internal/oidc/` — Anti-corruption adapter keeping third-party OIDC types isolated
- `internal/web/` — HTTP router, Lockdown & CSRF/security middleware, About & Security Posture APIs, Forward Auth, embedded `dist/`
- `ui/` — Vite + React + TypeScript + Mantine source and brand assets (`ui/public/`, `ui/src/theme.ts`)
