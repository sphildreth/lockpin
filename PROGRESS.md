# LockPin — Implementation Progress

- **Module:** `github.com/sphildreth/lockpin`
- **License:** Apache-2.0 (100% OSI-approved FOSS across code, build, and runtime dependencies)
- **Authoritative Specifications:** [`design/PROD.md`](design/PROD.md) (PRD) · [`design/SPEC.md`](design/SPEC.md) (Technical Specification)

---

## Environment Snapshot

Captured prior to Phase 1 initialization:

| Component | Detected Value |
| :--- | :--- |
| Git | Branch `main` @ `3cfdb57` (`docs: add LockPin product requirements document`), clean working tree |
| Go | `go1.27.5-X:nodwarf5 linux/amd64` (`CGO_ENABLED=1`, `GOPROXY=https://proxy.golang.org,direct`) |
| Node / JS | `node v24.23.0`, `npm 12.2.3` (`pnpm` and `yarn` also installed) |
| C Toolchain | `gcc 16.2.1` (`cc`, `clang` available) |
| DecentDB | Native library at `/home/steven/.local/lib/libdecentdb.so`, header at `/home/steven/src/github/decentdb/include/decentdb.h`, Go binding module `github.com/sphildreth/decentdb/bindings/go/decentdb-go` available locally |
| PostgreSQL / Docker | Docker `29.10.2` running; `psql` and `pg_isready` installed; local Postgres daemon not running on `:5432` (ephemeral Docker `postgres` container available for Phase 2+ contract tests) |

> **Note:** In `decentdb-go`, check the `modernc.org/sqlite` indirect/direct dependency and native library linkage during Phase 2 and Phase 6 FOSS license auditing (`T23`).

---

## Ordered Milestone Checklist

### Phase 0: Bootstrap & Specification Alignment
- [x] Read `design/PROD.md` (PRD) and `design/SPEC.md` in full
- [x] Inspect repository state, installed toolchains, Docker/PostgreSQL availability, and DecentDB native library
- [x] Create `PROGRESS.md` with milestone checklist mapped to `FR-01`–`FR-22` and `T01`–`T24`

### Phase 1: Repository Scaffold, Config, Logging & Crypto Foundation
- [x] Initialize module & repo layout (`go.mod`, `LICENSE` Apache-2.0, `.gitignore`, `Makefile`, `cmd/lockpin`, `internal/{config,crypto,storage,directory,access,methods,login,oidc,events,web}`, `ui/`) — *Maps to: FR-22*
- [x] Implement `internal/config` (`lockpin.yaml` + `LOCKPIN_*` env overrides, strict validation for HTTPS issuer / `--dev-insecure-localhost`, explicit `decentdb` vs `postgres` provider selection, `trusted_proxies` CIDRs, `master_key_file`, `personas_enabled=false` kill-switch) — *Maps to: FR-18, FR-20; Verifies: T08*
- [x] Implement `internal/crypto` (master key loader, HKDF-SHA256 subkeys `lockpin-jwk-v1` / `lockpin-totp-v1`, AES-256-GCM envelope encryption with row-bound AAD, Argon2id PHC hashing/verification, SHA-256 constant-time token hashing, RSA `RS256` & Ed25519 `EdDSA` JWK generation/rotation helpers, UUIDv7 generator) with unit tests — *Maps to: FR-01, FR-07, FR-09, FR-21; Verifies: T03, T11, T14*
- [x] Phase 1 verification (`go test -race ./...`) & clean git commit

### Phase 2: Storage Providers, Migrations & Shared Contract Test Suite
- [x] Define core domain errors, Tx unit-of-work primitives, and consumer-oriented outcome interfaces in `internal/storage` — *Maps to: FR-18, FR-19*
- [x] Implement `internal/storage/postgres` (`pgx/v5/stdlib` adapter & versioned 16-table SQL migrations) — *Maps to: FR-01–FR-06, FR-18, FR-19, FR-20; Verifies: T01–T08*
- [x] Implement `internal/storage/decentdb` (`decentdb-go` adapter, `flock(LOCK_EX|LOCK_NB)` exclusive volume lock, `!nodecentdb` build tag, versioned 16-table SQL migrations, `LockOSThread` writer-lock pinning) — *Maps to: FR-18, FR-20; Verifies: T05–T10*
- [x] Build `internal/storage/contracttest` covering concurrency/non-reuse races, atomic rollback (grant + audit + outbox), refresh token rotation & reuse revocation, NFKC+lowercase username uniqueness, disabled-user blocking, timestamp precision, migration idempotency, and outbox contention — *Maps to: FR-01–FR-06, FR-18, FR-19; Verifies: T01, T02, T05, T06, T07, T09, T10*
- [x] Phase 2 verification against both DecentDB and PostgreSQL (`go test -race ./...` + `-tags nodecentdb` check) & clean git commit

### Phase 3: Core Domain Packages (`directory`, `access`, `events`, `methods`, `login`)
- [x] Implement `internal/directory` (principals: `human`, `service`, dormant `synthetic`; `principal_identities` with `local`; NFKC+lowercase username normalization; groups/memberships; single-use expiring invitations) — *Maps to: FR-01, FR-02, FR-03, FR-04, FR-05, FR-06; Verifies: T01, T02, T07*
- [x] Implement `internal/access` (unified `applications` for `oidc`, `forward_auth`, `bookmark`; deny-by-default `application_grants`; claim mapping; assurance policies & step-up freshness; presets: `proxmox`, `vaultwarden`, `jellyfin`, `grafana`, `pgadmin`, `entra_compat`) — *Maps to: FR-04, FR-10, FR-13; Verifies: T04, T15, T17*
- [x] Implement `internal/events` (secret-redacted structured audit events + background transactional outbox dispatcher for SMTP/webhooks with zero network I/O inside DB transactions) — *Maps to: FR-06, FR-19; Verifies: T09, T14*
- [x] Implement `internal/methods` & `internal/login` (Argon2id password verification, WebAuthn/Passkeys via `go-webauthn/webauthn` with strict RPID/Origin & `sign_count` clone detection, TOTP via `pquerna/otp` + local QR generation, single-use recovery codes, server-side login/enrollment/recovery state machine) — *Maps to: FR-05, FR-07, FR-08, FR-09, FR-10; Verifies: T02, T03, T11, T15*
- [x] Phase 3 verification (`go test -race ./...`) & clean git commit

### Phase 4: OIDC Provider Adapter & Forward Auth
- [x] Implement `internal/oidc` anti-corruption adapter over `zitadel/oidc/v3/pkg/op` (Discovery, JWKS, Authorization Code + S256 PKCE with per-client opt-out toggle, `RS256`/`EdDSA` signing, Refresh Token rotation + theft revocation, Client Credentials for `service` principals, UserInfo, RP-Initiated Logout) — *Maps to: FR-11, FR-12, FR-13; Verifies: T04, T05, T06, T12, T15, T16, T17*
- [x] Implement `GET /auth/forward` for Caddy/Traefik/Nginx subrequest auth (group/assurance enforcement, registered-host-only redirect on browser miss, `401`/`403` otherwise, sanitized `X-LockPin-Sub`/`X-LockPin-User`/`X-LockPin-Email`/`X-LockPin-Groups` headers, untrusted proxy header stripping) — *Maps to: FR-14; Verifies: T18*
- [x] Phase 4 verification (`go test -race ./...`) & clean git commit

### Phase 5: HTTP API & Embedded React + Mantine SPA
- [x] Implement `internal/web` (`go-chi/chi/v5` router, `__Host-` `SameSite=Lax` cookies, CSRF `Sec-Fetch-Site` + `X-LockPin-CSRF`, `trusted_proxies` middleware, security headers/CSP, rate limiting, `/api/v1/{auth,account,admin}/*`, `/notices`, strict SPA route allowlist returning native `404` on unknown assets/API/OIDC paths) — *Maps to: FR-15, FR-16, FR-17, FR-22; Verifies: T12, T14, T18, T19, T20, T24*
- [x] Scaffold & build `ui/` (Vite + React + TypeScript + Mantine + Tabler Icons + self-hosted fonts): `/login`, `/enroll`, `/consent`, `/recover`, `/account/*` launcher & self-service, lazy-loaded `/admin/*` console; embed `ui/dist` via `go:embed` — *Maps to: FR-15, FR-16, FR-17; Verifies: T19, T20*
- [x] Phase 5 verification (frontend typecheck/build + HTTP integration tests for route isolation, CSRF, deep-link refresh, admin isolation) & clean git commit

### Phase 6: CLI Commands, Packaging & FOSS License Verification
- [x] Complete `cmd/lockpin` subcommands: `bootstrap`, `serve` (fail-closed + graceful shutdown), `backup` / `verify-backup`, `doctor`, `notices`, `version` — *Maps to: FR-20, FR-21, FR-22; Verifies: T08, T10, T13, T24*
- [x] Add packaging & ops artifacts: `Dockerfile` (`gcr.io/distroless/base-debian12:nonroot` + `libdecentdb.so`), `lockpin.example.yaml`, `lockpin.service`, automated FOSS license verification & `THIRD_PARTY_NOTICES` — *Maps to: FR-22; Verifies: T23, T24*
- [x] Execute end-to-end verification matrix (`T01`–`T24`), update results below, & clean git commit

---

## Functional Requirements Traceability (`FR-01`–`FR-22`)

| ID | Area | Phase | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| FR-01 | Immutable UUIDv7 Principals & `kind` | Phase 1–3 | `[x] Implemented` | `human`, `service`, dormant `synthetic` |
| FR-02 | Separated `principal_identities` (`1:N`) | Phase 2–3 | `[x] Implemented` | No implicit email linking |
| FR-03 | Normalized Unique Usernames (NFKC + lower) | Phase 2–3 | `[x] Implemented` | Preserves display casing |
| FR-04 | Groups, Memberships & Immediate Disablement | Phase 2–4 | `[x] Implemented` | Blocks login, token, refresh, forward-auth |
| FR-05 | Single-Use Expiring Invitations | Phase 2–3 | `[x] Implemented` | Copyable link + optional SMTP outbox |
| FR-06 | `actor_principal_id` vs `subject_principal_id` | Phase 2–3 | `[x] Implemented` | `actor == subject` in v1; v2 RFC 8693 ready |
| FR-07 | Argon2id Password Hashing & Length Rules | Phase 1, 3 | `[x] Implemented` | PHC format, configurable min/max |
| FR-08 | WebAuthn / Passkeys (`RPID`/`Origin`, `sign_count`) | Phase 3 | `[x] Implemented` | Discoverable & 2FA keys |
| FR-09 | TOTP (Local QR) & Single-Use Recovery Codes | Phase 1, 3 | `[x] Implemented` | Encrypted TOTP secret under master key |
| FR-10 | Application Policy Tiers & Step-Up Freshness | Phase 3–4 | `[x] Implemented` | `standard`, `mfa_required`, `passkey_required` |
| FR-11 | OIDC Core Endpoints & Grants | Phase 4 | `[x] Implemented` | Discovery, JWKS, Auth Code, Refresh, CC, UserInfo, Logout |
| FR-12 | Strict Redirect URI, PKCE Toggle & Signing Alg | Phase 4 | `[x] Implemented` | `RS256`/`EdDSA`, default S256 PKCE |
| FR-13 | Application Presets & `entra_compat` Claims | Phase 3–4 | `[x] Implemented` | Proxmox, Vaultwarden, Jellyfin, Grafana, pgAdmin, Entra |
| FR-14 | Reverse-Proxy Forward Auth (`/auth/forward`) | Phase 4–5 | `[x] Implemented` | Caddy/Traefik/Nginx compatible |
| FR-15 | Single-Origin SPA & Server-Bound Tx Cookies | Phase 5 | `[x] Implemented` | `__Host-` `HttpOnly` `Secure` `SameSite=Lax` |
| FR-16 | Application Portal & Self-Service (`/account`) | Phase 5 | `[x] Implemented` | Authorized apps + bookmarks + credentials/sessions |
| FR-17 | Lazy-Loaded Admin Console (`/admin/*`) | Phase 5 | `[x] Implemented` | No secrets echoed in UI |
| FR-18 | Dual Storage Engines + DecentDB File Lock | Phase 2 | `[x] Implemented` | Explicit provider; `!nodecentdb` tag supported |
| FR-19 | Atomic Transactional Outbox & Audit Log | Phase 2–3 | `[x] Implemented` | Zero network I/O inside DB tx |
| FR-20 | Explicit `bootstrap` & Fail-Closed `serve` | Phase 1, 2, 6 | `[x] Implemented` | No auto-bootstrap, no engine fallback |
| FR-21 | Backup, Restore & Key Continuity | Phase 1, 6 | `[x] Implemented` | `backup` / `verify-backup` + same-issuer continuity |
| FR-22 | 100% FOSS Compliance & `/notices` | Phase 1, 5, 6 | `[x] Implemented` | Automated license audit + embedded notices |

---

## Verification & Acceptance Matrix (`T01`–`T24`)

| ID | Scope | Phase | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| T01 | Schema & v2 Hooks | Phase 2–3 | `[x] Passed` | `synthetic` blocked when `personas_enabled=false` |
| T02 | Invitation Race | Phase 2–3 | `[x] Passed` | 10 concurrent consumers -> 1 win / 9 consumed / 1 audit |
| T03 | Auth Factors | Phase 1, 3 | `[x] Passed` | Argon2id, TOTP + local PNG QR, recovery codes, WebAuthn config |
| T04 | Deny-by-Default RBAC | Phase 3–4 | `[x] Passed` | Denied without grant across OIDC authorize & forward-auth |
| T05 | Atomic Code Redemption | Phase 2, 4 | `[x] Passed` | 10 concurrent exchanges -> 1 win / 9 used; HTTP reuse rejected |
| T06 | Refresh Reuse & Disablement | Phase 2, 4 | `[x] Passed` | Replay revokes family; disabled user blocked |
| T07 | Unicode Normalization & Timestamps | Phase 2–3 | `[x] Passed` | NFKC + lower uniqueness & microsecond UTC roundtrip (DecentDB & PG) |
| T08 | Fail-Closed Startup | Phase 1, 2, 6 | `[x] Passed` | Missing/empty DB & wrong master key fail closed |
| T09 | Contention & Outbox | Phase 2–3 | `[x] Passed` | 50 concurrent workers + outbox poller pass on both engines |
| T10 | DecentDB Exclusive Lock | Phase 2, 6 | `[x] Passed` | `flock(LOCK_EX\|LOCK_NB)` rejects second opener |
| T11 | Master Key AAD Envelope | Phase 1, 3 | `[x] Passed` | JWK & TOTP ciphertext tamper/swap rejected |
| T12 | Open Redirect & Tx Binding | Phase 4–5 | `[x] Passed` | Unregistered redirect_uri, spoofed X-Forwarded-Host, server-bound tx |
| T13 | Clean VM Disaster Restore | Phase 6 | `[x] Passed` | Backup, wipe original, `verify-backup` decrypts RS256/EdDSA keys |
| T14 | Audit Redaction | Phase 1, 3, 5 | `[x] Passed` | `events.RedactJSON` applied on all `/api/v1/admin/audit` responses |
| T15 | Step-Up Assurance | Phase 3–4 | `[x] Passed` | `EvaluateAssurance` enforces `passkey_required` & `max_auth_age_seconds` |
| T16 | OIDC Security Matrix | Phase 4 | `[x] Passed` | S256 PKCE, `RS256`/`EdDSA`, reuse, RP-Initiated Logout |
| T17 | Presets & Entra Compat | Phase 3–4 | `[x] Passed` | Proxmox PKCE-off & `entra_compat` (`oid`, `tid`, `roles`, `scp`) |
| T18 | Forward Auth & Proxy Trust | Phase 4–5 | `[x] Passed` | Header strip, CIDR trust, safe redirect, `401`/`403`/`200` |
| T19 | SPA Routing & CSRF | Phase 5 | `[x] Passed` | Deep-link SPA vs `404` on asset/API/OIDC; CSRF & `Sec-Fetch-Site` `403` |
| T20 | Admin Isolation | Phase 5 | `[x] Passed` | Non-admin -> `403` + `admin.access_denied` audit rows |
| T21 | Live Homelab Targets | Phase 6 | `[~] Ready` | Requires live Proxmox VE, Vaultwarden, and Caddy hosts |
| T22 | Break-Glass Verification | Phase 6 | `[~] Ready` | Requires live homelab drill with LockPin stopped |
| T23 | FOSS Graph & SBOM Gate | Phase 6 | `[x] Passed` | 28 compiled Go modules & 153 npm packages verified |
| T24 | Embedded Attribution | Phase 5–6 | `[x] Passed` | `GET /notices` & `lockpin notices` serve generated archive |
