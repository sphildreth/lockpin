# Changelog

This file records notable project changes. It follows the
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/) format and uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

All notable changes are recorded by capability and acceptance criteria, not by
date or duration estimates.

## [Unreleased]

## [1.2.1] - 2026-12-30

### Added

- **LockPin version on `/login`**: Added `version` (from build-time
  `main.version`) to `GET /api/about/public` and displayed it alongside the
  LockPin name in the `/login` footer. Build SHAs, Go runtime versions, DB
  engines, CIDRs, KDF parameters, and client inventories remain excluded.

### Changed

- **Larger login logo & emblem-only app header icon**: Increased the LockPin
  SVG logo height on `/login` from `44px` to `120px`, and switched the
  authenticated app header logo (Account, Admin, Principal Detail, and About
  pages) to the text-free `/icon-192x192.png` emblem at `38px` for clarity.

### Security

- **Emergency lockdown transactional fencing (`HIGH-01`)**: Added schema v5
  monotonic `generation` and `evacuation_epoch` columns on `system_lockdown`.
  PostgreSQL now acquires `pg_advisory_xact_lock_shared(hashtext('lockpin_lockdown'))`
  (and DecentDB checks under `writeMu`) inside `CreateSession`, `RotateSession`,
  `ChangePasswordAndRevokeAccess`, `CreatePendingTx`, `CreateAuthCode`,
  `RedeemCode`, `RotateRefreshToken`, `ConsumeInvitation`, and
  `CreateInvitation`, failing closed with `storage.ErrLockdownActive` (`503`)
  when locked down. `RotateSession` also requires the old session row update
  to affect 1 row so revoked sessions cannot be resurrected by racing rotations.
- **Session-bound refresh tokens & credential-change grant revocation (`HIGH-02`)**:
  Bound `oidc_auth_codes` and `oidc_grants` to `session_id` (schema v5) and
  added schema v6 migration that revokes legacy pre-session-bound codes and
  refresh grants (empty `session_id`) so upgrades cannot leave unbound bearer
  tokens usable after logout. `RotateSession` rebinds active grants/codes to the
  rotated session ID, `RevokeSession` (used by `/api/v1/logout` and
  `/oidc/end_session`) atomically revokes bound and legacy-unbound subject
  grants, and `RedeemCode` / `RotateRefreshToken` reject grants whose
  originating browser session is missing, revoked, or expired. Added
  `RevokeAllPrincipalGrants` and invoked it with error propagation on TOTP
  confirmation, recovery-code regeneration, passkey registration, and passkey
  deletion; `end_session` now propagates session revocation failures.
- **Evacuation epoch & JWKS cache tightening (`HIGH-03`)**: Stamped tokens with
  the authoritative `le` evacuation epoch claim and enforced
  `le >= evacuation_epoch` in `KeyManager.VerifyJWT`, plus fail-closed
  lockdown/epoch checks in OIDC token issuance and `/oidc/userinfo`. JWKS now
  serves `Cache-Control: no-store, max-age=0`/`Pragma: no-cache` in all modes,
  `le` is reserved against custom group/role claim names, and the inherent
  external-RP stateless JWT boundary is documented in `design/SPEC.md`.
- **DecentDB & backup file permissions (`MEDIUM-01`, `MEDIUM-02`)**: Set
  process umask `0077` on Unix startup, requires a dedicated `0700` DecentDB
  parent directory (refusing group/world-writable or shared system directories
  rather than chmodding them), keeps `.ddb`/`.wal`/`.coord`/`.lock`/backup files
  at `0600`, refuses symlink backup destinations, uses a `0700` temp directory
  for online backups, and verifies DecentDB directory/file permissions before
  opening storage in `lockpin doctor`.
- **Encrypted pending TOTP enrollment secrets (`MEDIUM-03`)**: Encrypted
  in-flight `pending_totp_secret` values in `pending_auth_transactions` with
  HKDF-derived AES-256-GCM AAD bound to `(txID, principalID)` (`enc:v1:`) and
  cleared them upon confirmation.
- **Trusted-proxy & `ClientIP` hardening (`MEDIUM-04`)**: Rejected wildcard,
  broad super-net, and client-network CIDRs in `Config.Validate()` (requiring
  IPv4 `/24`-`/32` or IPv6 `/64`-`/128`), aligned
  `HasExplicitProxyAllowlist()` with the same threshold, and removed the
  leftmost-trusted XFF fallback and unverified `X-Real-IP` handling in
  `ClientIP`.
- **WebAuthn user verification enforcement (`MEDIUM-05`)**: Enforced
  `VerificationRequired` (rejecting `UV=0` assertions) for `passkey_required`
  applications, login step-up, and account/admin WebAuthn re-authentication,
  removed `|| containsAMR("pwd")` fallbacks from `EvaluateAssurance` and
  `sessionMFATime`, and removed the password-only account reauth branch that
  had allowed a non-UV hardware-passkey session to acquire `LastMFAAt`.
- **Control socket hardening (`MEDIUM-06`)**: Requires a dedicated `0700`
  parent directory (refusing to chmod shared system or group/world-writable
  directories), refused to unlink non-socket files via `Lstat`, verified peer
  UID with `SO_PEERCRED` (Linux), derived actor/source server-side
  (`control_socket:uid=<uid>` / `control_socket`), and required server-side
  `confirm: "EVACUATE"` for socket-driven Level 2 evacuations.
- **Forward Auth cookie isolation (`MEDIUM-07`)**: Rejects same-origin or
  relative Forward Auth applications so the browser IdP session cookie is never
  sent to an upstream app, rejects full `__Host-lockpin_session` cookies on
  `/auth/forward`, always mints single-use `__lockpin_fa` handoff tokens and
  app-scoped `__Host-lockpin_fa_<slug>` sessions, completes existing-session
  Forward Auth flows through a handoff, and exchanges cross-host transaction
  references via `/login#tx=` plus the `X-LockPin-Tx` header so the IdP origin
  sets its own host-only transaction cookie.
- **Posture, session lifetime, audit purge, headers, body limits & timing (`LOW-01`..`LOW-07`)**:
  Degraded `/api/about/posture` during active lockdown, persisted immutable
  `browser_sessions.created_at` and capped rotated session `ExpiresAt` at
  `created_at + session_max_lifetime`, validated `end_session` redirect params
  before revoking the session and propagated revocation failures, equalized
  unknown-client Argon2id timing even with an empty client secret, recorded a
  durable `admin.audit_purged` row
  inside `PurgeAuditEvents`, expanded Forward-Auth header stripping to
  `X-Forwarded-*`/`X-Auth-Request-*`/`X-Remote-*`/`Remote-*`, tightened
  `exact_redirect_uri` and `signing_alg_family` posture evaluations, bounded
  `POST /api/v1/account/webauthn/begin` to 8 KiB, checked JSON decode errors on
  `POST /api/v1/admin/invitations`, and equalized Argon2id timing on
  no-password accounts and unknown `/oidc/token` client IDs.
- **PostgreSQL refresh replay race (`HIGH-01`)**: `RotateRefreshToken` now
  re-checks `oidc_refresh_token_history` and `previous_token_sha256` when the
  locked `current_token_sha256` query returns no rows under `READ COMMITTED`,
  ensuring concurrent replay always detects reuse, emits
  `oidc.refresh_reuse_detected`, and revokes the grant family.
- **Credential-change & bulk-revoke grant revocation (`HIGH-02`)**: Added
  transactional `ChangePasswordAndRevokeAccess` and `RevokeAllPrincipalAccess`
  storage operations so password changes and admin bulk session revocations
  atomically revoke all active `oidc_grants` alongside browser sessions.
- **Auth initiation rate limiting & expired artifact janitor (`HIGH-03`)**:
  Added per-IP and per-client/app rate limiting on `GET /oidc/authorize` and
  unauthenticated HTML initiation on `GET /auth/forward`, plus a periodic
  bounded-batch `PurgeExpiredAuthArtifacts` janitor (`Server.StartJanitor`) for
  expired/consumed `pending_auth_transactions` and `oidc_auth_codes`.
- **Cross-host Forward Auth handoff state binding (`MEDIUM-01`)**: Bound
  `__lockpin_fa` handoff redemption to a short-lived app-host pre-auth state
  cookie (`__Host-lockpin_fa_state_<slug>`) verified in constant time before
  consuming the handoff or minting an app session.
- **Conditional WebAuthn `signCount` updates (`MEDIUM-02`)**: Replaced
  unconditional `UpdateWebAuthnSignCount` writes with conditional monotonicity
  and zero-counter checks returning `ErrAuthenticatorCloned` on lost races or
  regressions.
- **Fail-closed evacuation key reload (`MEDIUM-03`)**: Added
  `InvalidateKeys()` on key managers and dirty-state tracking on
  `LockdownManager` so failed signing-key reloads clear cached verifier keys,
  block lift until reload succeeds, retry on subsequent `Refresh` polls, and
  degrade `jwks_rotation` posture until healthy.
- **Transactional session rotation & error propagation (`MEDIUM-04`)**: Added
  atomic `RotateSession` storage transactions and propagated revocation errors
  in logout, account self-revocation, password change, and TOTP confirmation
  handlers.
- **HTTPS-only non-loopback redirect URIs (`LOW-01`)**: Restricted
  `ValidateRedirectURI` to reject non-loopback `http://` URIs, userinfo, and
  backslashes, and degraded `exact_redirect_uri` (and RFC 9700 alignment) if
  any enabled OIDC client uses an insecure callback URI.
- **Truthful PKCE & passkey step-up wording (`LOW-02`)**: Updated Tier 1 PKCE
  copy to "OAuth 2.0 + S256 PKCE (Required by Default)" and step-up login text
  to "fresh passkey verification" (matching `swk`/`hwk` policy acceptance).
- **Public authentication error redaction (`LOW-03`)**: Added neutral domain
  error mapping on public `/api/v1/auth/*` endpoints and password updates so
  raw storage/driver/WebAuthn error details stay in server logs only.
- **Unix control socket hardening (`LOW-04`)**: Added a bounded connection
  semaphore, `64 KiB` JSON decode limit, unknown/trailing-data rejection,
  `CloseWrite()` in the CLI client, and field length limits on
  `lockpin.ctl.sock`.

### Changed

- **Schema v6 forward migration required:** Upgrading requires
  `lockpin migrate` before `lockpin serve`; the v6 migration revokes legacy
  unbound OIDC authorization codes and refresh grants.
- **Forward Auth applications require a distinct origin:** Same-origin or
  relative `forward_auth` `launch_url` values are now rejected at creation,
  update, and `/auth/forward` time. Cross-host login exchanges the raw
  transaction reference through `/login#tx=` and the `X-LockPin-Tx` header.
- **Trusted proxy allowlist bounds:** `trusted_proxies` now accepts only
  reverse-proxy IPs or prefixes IPv4 `/24`-`/32` and IPv6 `/64`-`/128`;
  wildcard/broad/client-network ranges are rejected and `X-Real-IP` is ignored.
- **Dedicated storage/control directories:** Existing group/world-writable or
  shared system parent directories for DecentDB and the control socket are
  rejected instead of chmodded; use dedicated `0700` directories.
- **JWKS cache policy:** Public JWKS responses are served with
  `Cache-Control: no-store, max-age=0` and `Pragma: no-cache` in all modes.

## [1.2.0] - 2026-12-30

### Added

- `ES256` (ECDSA P-256) JWT signing key support alongside `EdDSA` and `RS256`
  (schema v3, `lockpin bootstrap`, Admin UI key rotation and client settings).
- `GET /.well-known/jwks.json` alias serving the public JWKS alongside `/oidc/jwks`.
- Audit Log **Export** (`GET /api/v1/admin/audit/export`) and **Purge**
  (`DELETE /api/v1/admin/audit`, protected by CSRF and sensitive admin MFA)
  buttons with a confirmation dialog in the Admin UI.
- Opt-in DecentDB Transparent Data Encryption (TDE) via `storage.decentdb.encrypt`
  / `LOCKPIN_DECENTDB_ENCRYPT=true`, using a domain-separated HKDF-SHA256 subkey
  (`lockpin-decentdb-tde-v1`) derived from `LOCKPIN_MASTER_KEY_FILE` (encrypting
  `.ddb`, WAL, and backups with XChaCha20-Poly1305).
- Two-stage Emergency Lockdown ("Deadbolt Mode" / `auth_lockdown_mode`:
  `normal`, `freeze`, `evacuate`) persisted in schema v4 (`system_lockdown`
  and `oidc_grants.revocation_reason`) across both DecentDB and PostgreSQL:
  - High-priority lockdown middleware blocking `/login`, `/authorize`, `/token`,
    `/userinfo`, `/auth/forward`, and `/api/v1/auth/*` with neutral `503`
    responses (`Retry-After: 300`, `Cache-Control: no-store`,
    `Pragma: no-cache`, zero incident detail leakage) while preserving
    `/healthz`, OIDC discovery, logout, and `no-store, max-age=0` JWKS.
  - Level 2 (`evacuate`) atomically revokes all browser sessions and refresh
    token families, purges unconsumed auth codes and pending transactions,
    rotates signing keys, and removes pre-evacuation keys from JWKS.
  - Out-of-band CLI escape hatch (`lockpin lockdown status|lift|freeze|evacuate`
    and `lockpin admin lockdown` alias) working over a `0600` local Unix control
    socket or directly against the DB, plus `lockpin serve --lift-lockdown-on-boot`
    / `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true` (surfaced as `Degraded` on `/about`
    until unset).
  - Admin UI "Emergency Lockdown (Deadbolt Mode)" card and confirmation modal
    with pre-flight CLI recovery command and 5-minute step-up enforcement.
- Two-tier "About & Security Posture" transparency system enforcing a strict
  Zero-Reconnaissance Policy via separate DTOs: Tier 1 unauthenticated footer
  and modal (`GET /api/about/public`) on `/login`, `/consent`, `/enroll`, and
  `/recover`, and Tier 2 authenticated `/about` ("Security & Trust") view
  (`GET /api/about/posture`, `Cache-Control: no-store`, `Pragma: no-cache`)
  displaying caller-scoped session posture, live computed runtime security
  attestations, and the standards alignment matrix.
- Opt-in `security.enable_legacy_rs256` (`ENABLE_LEGACY_RS256` /
  `LOCKPIN_ENABLE_LEGACY_RS256`, defaulting to `false`): `EdDSA` and `ES256`
  are now the sole active signing key families unless legacy `RS256` is
  explicitly enabled.
- Truthful WebAuthn passkey assurance detection using `AuthenticatorData`
  `BE`/`BS` flags (`Hardware-Bound Passkey (WebAuthn)` when `BE=0`,
  `Synced / Multi-Device Passkey (WebAuthn)` when `BE=1`, generic
  `Passkey (WebAuthn)` when flag metadata is unavailable).
- Dynamic Standards & Specifications Alignment badges (`ALIGNED` vs.
  `PARTIAL (DEV)`) on `/about` derived from live runtime posture checks, with
  non-truncating column layout.
- Version-redacted `THIRD_PARTY_NOTICES` and `/notices` output (module names,
  copyright, and license identifiers without exact dependency versions or commit
  hashes) to prevent CVE fingerprinting.
- Enforced 15-minute step-up freshness on mutating `/api/v1/admin/*` endpoints
  even when `admin_require_mfa` is disabled (accepting `SESSION_TTL` as an alias
  for `LOCKPIN_SESSION_MAX_LIFETIME`).
- Expanded `lockpin doctor` (with optional `--strict` flag) to check all
  runtime conditions that can surface as `Degraded` on `/about` ("Security &
  Trust"): HTTPS/HSTS/`__Host-` cookies/WebAuthn HTTPS origin binding, explicit
  `trusted_proxies` allowlist (empty or wildcard CIDR), Argon2id baseline, and
  S256 PKCE across enabled OIDC clients.
- Isolated Hugo + Hextra user and operator documentation site under `docs/`
  (getting started, configuration reference, storage/security guides, systemd
  and Docker deployment, Caddy/Nginx/Traefik reverse-proxy & Forward Auth
  examples, CLI reference, architecture diagrams, and troubleshooting),
  `Makefile` `docs-serve` / `docs-build` targets, and automated GitHub Pages
  deployment workflow (`.github/workflows/docs-pages.yaml`).

### Changed

- Updated Go dependencies (`github.com/jackc/pgx/v5` to `v5.14.1`,
  `golang.org/x/crypto` to `v0.62.0`, and compatible indirect refreshes) and
  frontend icons (`@tabler/icons-react` to `3.64.0`); refreshed `README.md`,
  `lockpin.example.yaml`, `design/SPEC.md`, and `design/PROD.md`.
- Default new OIDC applications and the `custom`/`grafana` presets to `EdDSA`
  (keeping `RS256` available for legacy RP compatibility).
- Raise the configurable Argon2id validation floor to 64 MiB memory, 3 iterations,
  and 2 parallelism lanes (`65536 / 3 / 2`).
- Require non-empty `state` on `/oidc/authorize` requests.
- Change the CSRF cookie (`__Host-lockpin_csrf`) from `SameSite=Lax` to
  `SameSite=Strict`.

### Security

- Schema v3 adds `oidc_auth_codes.granted_family_id` and
  `oidc_refresh_token_history`: replaying a consumed authorization code now
  revokes its issued grant family and emits a critical `oidc.code_replay_detected`
  alert, and replaying any previously rotated refresh token (not just the most
  recent generation) revokes the entire token family.
- Reject unsolicited `code_verifier` parameters at `/oidc/token` when no
  `code_challenge` was bound to the authorization code.
- Enforce `alg` header binding against the signing key's stored algorithm in
  `VerifyJWT`, and protect core JWT claims (`iss`, `sub`, `aud`, `exp`, `iat`,
  `jti`, `token_use`, `nonce`, `scope`) from custom claim mapping overwrites.
- Apply `Cache-Control: no-store` and `Pragma: no-cache` on all `/oidc/authorize`,
  `/oidc/authorize/resume`, `/oidc/token`, and `/oidc/userinfo` responses.
- Rotate browser session IDs/tokens on WebAuthn step-up, `/api/v1/account/reauth`,
  `/api/v1/account/reauth/webauthn/finish`, password change, and TOTP enrollment
  confirmation.
- Strip inbound `Remote-User`, `Remote-Email`, `Remote-Name`, and `Remote-Groups`
  headers on `/auth/forward` ingress alongside `X-LockPin-*`.
- Enforce uniform lockout accounting for disabled accounts and disabled synthetic
  principals, add per-account (IP-independent) lockout keys alongside
  per-`(account, IP)` keys, move `/api/v1/auth/webauthn/finish` to the credential
  rate limiter, add per-client rate limiting on `POST /oidc/token`, use
  constant-time comparison for pending TOTP enrollment secrets, and emit critical
  `authenticator_cloned` audit/alerts on WebAuthn clone warnings during re-auth.

## [1.1.0] - 2026-12-29

### Added

- Configuration-driven Telegram system notifications (`notifications.telegram`
  YAML and `LOCKPIN_TELEGRAM_*` env vars) delivered via the existing
  transactional outbox (`alert.security` / `alert.test`) with zero new
  dependencies: topic-routing `TopicRouterDispatcher`, HTML-escaped
  `TelegramDispatcher` with strict bot-token redaction, bounded per-`(event,
  target, ip)` deduplicating `AlertEnqueuer`, alert hooks on brute-force
  lockouts, IP rate limits, refresh-token reuse, unauthorized admin probing,
  WebAuthn failures, bulk session revocation, signing-key rotation, and online
  backups, `lockpin doctor` token-file checks, `POST /api/v1/admin/notifications/test`,
  and a **Send Test Alert** button in Admin → Overview.
- Admin System Overview Dashboard (`GET /api/v1/admin/overview` and default
  **Overview** tab in `/admin`): displays system status, KPIs (principals,
  active sessions, applications, MFA adoption, signing keys, 24h issues),
  actionable concerns (non-HTTPS issuer, missing trusted proxies, admins without
  MFA, apps without grants, missing signing keys, recent failures), and recent
  error/denied audit events with links to user profile views.
- Server-backed sorting and filtering on the Admin **Audit Log** tab and
  `GET /api/v1/admin/audit` (free-text `q` search, `outcome`, `actor_id`,
  `subject_id`, `application_id`, `limit`, and allowlisted `sort_by`/`sort_dir`
  on clickable column headers, with Subject profile links).
- Configuration-driven brute-force protection (`security.rate_limit` YAML and
  `LOCKPIN_RATE_LIMIT_*` / `LOCKPIN_ACCOUNT_LOCKOUT_*` env vars): tiered per-IP
  rate limiting (`60/m` general, `10/m` credential endpoints including
  `POST /api/v1/account/password`), DB-backed per-`(account, IP)` exponential
  cooldown lockouts (surviving restarts and shared across PostgreSQL replicas),
  `Retry-After` headers, and `auth.rate_limited` audit events.
- Online DecentDB backup endpoint (`POST /api/v1/admin/backup`) and **Download
  Backup** button in Admin → Overview, checkpointing and streaming a consistent
  `.ddb` snapshot from the running server with `admin.backup.created` audit
  logging.
- User Account Overview Dashboard (`GET /api/v1/account/overview` and summary
  cards/alerts in `/account`): displays last authenticated time, current vs.
  previous sign-in IP with IP-change warning, MFA status, active sessions,
  account concerns (IP change, missing MFA, low recovery codes, recent failed
  logins, multiple sessions, unverified email), and a Recent Activity table
  under Security & Sessions.

### Changed

- Removed the local `replace` directive in `go.mod` by pinning the published
  `github.com/sphildreth/decentdb/bindings/go/decentdb-go/v3@v3.3.0` submodule
  tag (aligned with DecentDB `v3.3.0`), bumped `DECENTDB_VERSION` to `v3.3.0`
  in CI/release workflows, and removed redundant sibling `decentdb` repo
  checkouts.
- Upgraded canonical database schema to **v2** (`002_hardening.sql`) with an
  ordered migration runner in both DecentDB and PostgreSQL: adds
  `credentials_totp.last_used_step`, the `auth_lockouts` table, and secondary
  index parity across `oidc_grants`, `oidc_auth_codes`,
  `pending_auth_transactions`, `audit_events`, and `application_grants`. Run
  `lockpin migrate` to upgrade existing v1 databases before starting `serve`.

### Security

- Upgraded minimum Go toolchain to `1.27.5` (resolving stdlib advisories
  `GO-2026-7052`, `GO-2026-7051`, `GO-2026-7049`, `GO-2026-7038`,
  `GO-2026-7037`, `GO-2026-6859`, and `GO-2026-6809`) and
  `github.com/jackc/pgx/v5` to `v5.9.2` (resolving `GO-2026-5004`).
- Made TOTP replay prevention persistent and atomic via
  `credentials_totp.last_used_step` compare-and-swap (`RecordTOTPStepIfNewer`)
  across restarts and PostgreSQL replicas (`M1`).
- Moved authentication lockouts into `auth_lockouts` keyed on `(account, IP)`
  to survive restarts, share state across PostgreSQL replicas, and prevent
  remote attackers from locking out legitimate users from other IPs (`M6`).
- Added preset group existence verification in DecentDB `ConsumeInvitation`
  for referential rollback parity with PostgreSQL (`M7`).
- Upgraded recovery code hashing to HKDF-derived `HMAC-SHA256` bound to
  `principal_id` (`lockpin-recovery-v1`) with transparent fallback to legacy
  SHA-256 hashes for existing v1 codes (`M10`).
- Moved PKCE S256 verification inside the `RedeemCode` transaction (`M3`),
  burning failed authorization codes and emitting a denied audit event without
  persisting an `oidc_grants` row (`storage.VerifyPKCES256`, `storage.ErrPKCEFailed`).
- Tightened DecentDB `isUniqueViolation` (`M8`) to return strictly on typed
  `*decentdbdrv.DecentDBError` codes without falling through to broad
  `"constraint"` string matching.
- Added `govulncheck` and a standalone `Dockerfile` smoke-build job to
  `.github/workflows/ci.yml`.
- Fixed critical Forward Auth MFA bypass (`C1`) by isolating cross-host
  handoff tokens under a distinct `forward_auth_handoff` transaction kind
  created only after full auth + MFA completion.
- Made `ConsumePendingTx` atomic (`WHERE consumed_at IS NULL AND expires_at > $now`)
  in both DecentDB and PostgreSQL, returning `ErrNotFound` on 0 affected rows
  and checking the error at every caller (with concurrent race test).
- Scoped cross-host Forward Auth cookies to `__Host-lockpin_fa_<slug>` with
  `auth_source = "forward_auth:<app_id>"` so they cannot access IdP account,
  admin, or OIDC endpoints.
- Made `mfaMethodsFor` and `GetApplicationByID` lookups fail closed during
  login so DB/decryption errors never bypass MFA or assurance policies.
- Added single-use TOTP step replay prevention (`+/-1` step window), forced
  PKCE for `public` OIDC clients, checked `RevokeGrant` on PKCE failure,
  enforced `prompt=login` at resume and OIDC `max_age`, and validated
  `launch_url` schemes.
- Derived the CSRF HMAC key from the master key via HKDF-SHA256
  (`lockpin-csrf-v1`) for multi-replica PostgreSQL consistency.
- Serialized PostgreSQL `Migrate` with `pg_advisory_xact_lock`, checked all
  DecentDB `DeleteGroup` errors, failed closed on empty `authSource` in
  `EvaluatePrincipalAccess`, added `15s` dial/connection deadlines to
  `SMTPDispatcher`, verified `application_id` ownership on grant deletion,
  isolated `InspectTransaction` from mismatched sessions, bound TOTP
  enrollment secrets server-side in the pending transaction cookie, and added
  `npm --prefix ui audit --omit=dev` to CI.
- Enforced configurable MFA and freshness policies on `/api/v1/admin/*`
  (`security.admin_require_mfa=true`, `security.admin_mfa_max_age=1h`,
  `security.admin_sensitive_mfa_max_age=15m`) with clear UI guidance to enroll
  MFA or re-authenticate.
- Enforced fresh re-authentication (`security.account_reauth_window=10m` and
  `POST /api/v1/account/reauth`) before modifying TOTP, passkeys, or recovery
  codes, revoking other active sessions and emitting `credential.changed`
  alerts after credential changes.
- Encrypted `email.*` outbox payloads under a dedicated HKDF-SHA256 subkey
  (`lockpin-outbox-v1`) with row-bound AAD (`outbox_messages:payload_json:<id>`)
  and scrubbed `payload_json` to `'{}'` on delivery in both DecentDB and
  PostgreSQL.
- Validated security-critical application/OIDC enums (`assurance_policy`,
  `client_type`, `signing_alg`, `grant_types`, `allowed_principal_kinds`,
  `allowed_auth_sources`, non-negative `max_auth_age_seconds`) in
  `internal/access`, made `EvaluateAssurance` fail closed on unknown policies,
  and rejected unknown `client_type` values in `POST /oidc/token`.
- Tracked actual WebAuthn User Verification (`UV`) flag instead of
  unconditionally emitting `amr: ["user"]`, preventing standalone non-UV
  possession keys from satisfying `mfa_required` or `passkey_required`.
- Parsed `X-Forwarded-For` right-to-left skipping trusted proxy CIDRs so
  client-supplied leftmost entries cannot spoof rate-limit buckets or audit IPs.
- Bounded request bodies to `64 KiB` (`http.MaxBytesReader`) on
  `POST /oidc/token` and WebAuthn finish endpoints.
- Enforced master-key file permissions (`0600`/`0400`) inside `loadEnvelope`
  so `serve`, `bootstrap`, and `verify-backup` fail closed on permissive keys.
- Mitigated username enumeration with dummy Argon2id verification on
  unknown/disabled accounts and uniform external `401 invalid username or password`
  responses.
- Upgraded `react-router-dom` to `^7.18.3` (`npm audit --omit=dev`: 0
  vulnerabilities).

### Fixed

- Extracted shared `storage.EvaluatePrincipalAccess` policy helper used by
  both DecentDB and PostgreSQL storage adapters.
- Added passkey re-authentication endpoints
  (`POST /api/v1/account/reauth/webauthn/begin` and `/finish`) and **Verify
  with Passkey** buttons in both Account and Admin re-auth modals.
- Completed Admin **Create Principal** form (supporting both `human` and
  `service` accounts for `client_credentials`), interactive recovery-code
  sign-in on `/recover`, and transaction-aware approval on `/consent`.
- Added end-to-end regression tests for interactive OIDC login -> resume ->
  token, cross-host Forward Auth handoff, multi-replica key rotation, MFA
  step-up principal persistence, multi-page audit search, and
  `DeleteApplication` cascade parity.
- Fixed interactive OIDC login by deferring `ConsumePendingTx` until
  `HandleAuthorizeResume` instead of consuming the transaction during
  `completeAuth` / WebAuthn step-up.
- Fixed cross-host Forward Auth by issuing a single-use, 60-second, app-bound
  `__lockpin_fa` handoff token that sets a host-only session cookie on the
  protected app host and narrowed `ForwardAuthHandler` to a consumer-owned
  `ForwardAuthStore` interface.
- Fixed multi-replica signing-key rotation by reloading `KeyManager` keys on
  unknown `kid` (throttled `2s`) and stale signing caches (`30s`).
- Fixed MFA step-up from existing sessions by persisting
  `tx.AuthenticatedPrincipalID` and `CompletedAMR` before returning `mfa` /
  `step_up_passkey`.
- Serialized PostgreSQL `Bootstrap` with `pg_advisory_xact_lock` inside the
  initialization transaction.
- Removed the silent file-copy fallback from DecentDB `Backup()` so backups
  fail closed if checkpointing cannot run, and brought DecentDB
  `DeleteApplication` into cascade parity with PostgreSQL (covered by
  `contracttest`).
- Removed duplicate in-memory pagination on audit free-text search (`q`),
  surfaced preset `description` / `setup_notes` in the Admin UI, and added
  `.github/workflows/ci.yml` running full prechecks on PRs and `main`.
- Fixed `POST /api/v1/account/reauth` to enforce account lockout and
  `account.reauth_failed` audit logging, and prevented password-only re-auth
  from bypassing TOTP on `hwk` sessions when TOTP is enrolled.
- Fixed `POST /api/v1/account/password` to fail closed on non-`ErrNotFound`
  storage errors, enforce fresh MFA re-auth when MFA is enrolled, and emit
  `credential.changed` alerts.
- Fixed `POST /api/v1/admin/backup` streaming truncation by extending the
  response write deadline beyond the global 30-second `WriteTimeout`.
- Enforced `0600`/`0400` permissions on `notifications.telegram.bot_token_file`
  at `lockpin serve` startup (and skipped reading it when Telegram is disabled).
- Replaced hardcoded `isSensitiveAdminAction` path checks with route-level
  `requireSensitiveAdminMFA` middleware across all mutating admin routes.
- Pushed audit free-text search (`q`) into parameterized SQL `LIKE` queries in
  both DecentDB and PostgreSQL (removing the 500-row in-memory cap) and
  returned explicit `500` errors on critical overview query failures.
- Added a `maxAttempts` (`10`) dead-letter cap to `OutboxWorker` so permanent
  delivery failures scrub `payload_json` and stop retrying indefinitely.
- Fixed `go-webauthn` ceremony `UV` detection by reading
  `parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified()` instead
  of the latched registration-time `cred.Flags.UserVerified` field, and added
  an inline **Verify now** step-up modal on `/admin`.
- Aligned `AccountPage.tsx` re-auth modal with `AdminPage.tsx`, suppressed
  the `no_trusted_proxies` info banner in `--dev-insecure-localhost` mode
  unless Forward Auth apps exist, and synced `credential.changed` in default
  Telegram event docs.

- Improved `lockpin backup` error messaging when a DecentDB volume is locked by
  `lockpin serve`, directing operators to stop `lockpin serve` or use the new
  online `POST /api/v1/admin/backup` endpoint, and corrected CLI/README wording.
- Fixed WebAuthn passkey registration and login failures with software passkey
  managers by using `UserVerification: preferred` on discoverable registration
  and login assertions, sending `transports`/`clientExtensionResults` from the
  SPA, normalizing nil `AAGUID` bytes to non-nil empty slices, persisting
  `oidc_params_json` in `UpdatePendingTx`, checking all transaction errors in
  `handleAccountWebAuthnBegin`, and logging/auditing WebAuthn failures.

## [1.0.0] - 2026-12-28

### Added

- Core identity and directory management (`internal/directory`): immutable
  UUIDv7 principals (`human`, `service`, and dormant schema-ready `synthetic`
  gated by `security.personas_enabled=false`), separated
  `principal_identities`, NFKC/lowercase unique usernames, flat groups, and
  single-use expiring invitations.
- Multi-factor authentication and login state machine (`internal/methods`,
  `internal/login`): Argon2id password hashing with RFC 9106 floors, WebAuthn /
  FIDO2 passkeys (`go-webauthn/webauthn`) with strict `RPID`/`Origin` validation
  and `sign_count` checks, RFC 6238 TOTP (`pquerna/otp`) with locally rendered
  PNG QR codes, and confusable-free single-use recovery codes.
- OpenID Connect 1.0 provider (`internal/oidc`): Discovery
  (`/.well-known/openid-configuration`), JWKS (`/oidc/jwks`), Authorization Code
  with mandatory `S256` PKCE by default (per-client opt-out), `RS256` and
  `EdDSA` signing with key rotation, Refresh Token rotation with family replay
  revocation, Client Credentials grant, UserInfo, and RP-Initiated Logout.
- Application presets and access control (`internal/access`): deny-by-default
  group/principal grants, per-application assurance policies (`standard`,
  `mfa_required`, `passkey_required`) with `max_auth_age_seconds` step-up,
  validated per-application branding image URLs (`icon`), and built-in presets
  for Proxmox VE/PBS, Vaultwarden, Jellyfin, Grafana, pgAdmin, and
  `entra_compat`.
- Reverse-proxy Forward Auth endpoint (`GET /auth/forward`) enforcing group and
  assurance policies, stripping spoofed `X-LockPin-*` headers, and trusting
  `X-Forwarded-*` only from configured `trusted_proxies` CIDRs.
- Dual storage providers (`internal/storage/decentdb` and
  `internal/storage/postgres`) with 16-table versioned SQL migrations,
  exclusive `flock` volume locking for DecentDB, `!nodecentdb` pure-Go build
  tag support, and a shared concurrency/rollback contract test suite.
- Transactional audit log and sanitized outbox worker (`internal/events`) with
  recursive secret redaction and zero network I/O inside database transactions.
- Envelope encryption (`internal/crypto`): HKDF-SHA256 subkeys and AES-256-GCM
  with row-bound AAD for stored JWK private keys and TOTP secrets.
- Embedded React 18 + TypeScript + Mantine 7 SPA (`ui/` →
  `internal/web/dist/`): `/login`, `/enroll`, `/consent`, `/recover`,
  `/account/*` launcher and security management, and lazy-loaded `/admin/*`
  console with user editing, group membership management, application editing
  (with branding URL preview and Caddy `forward_auth` snippet), OIDC client
  secret rotation, grant management, signing key rotation, and audit log viewer.
- Admin Principal Profile Detail view (`/admin/principals/:id`) with
  `GET /api/v1/admin/principals/{id}`,
  `POST /api/v1/admin/principals/{id}/sessions/revoke-all`, and
  `DELETE /api/v1/admin/principals/{id}/sessions/{sessionId}`, displaying
  account stats, linked identities, security factors, direct and group-inherited
  grants, active sessions, recent audit activity, and immediate session
  invalidation.
- CLI (`cmd/lockpin`) with per-command help text, full help on no-arg
  invocation, and subcommands `bootstrap`, `serve`, `migrate`, `doctor`,
  `backup`, `verify-backup`, `keygen`, `notices`, `version`, and `help`.
- Packaging, FOSS verification, and release automation: `Dockerfile`,
  `Dockerfile.release` (multi-arch `gcr.io/distroless/cc-debian13:nonroot`),
  `.dockerignore`, `lockpin.example.yaml`, `lockpin.service`,
  `scripts/generate-notices.sh` (`THIRD_PARTY_NOTICES` and `GET /notices`), and
  `.github/workflows/release.yml` publishing dual-engine/`postgres-only`
  tarballs and multi-arch GHCR images on `v*` tags.
- Local fail-fast quality gate (`scripts/do-prechecks.py`) covering toolchain,
  repository hygiene, SPDX headers, `gofmt`, `go vet` (default and
  `nodecentdb`), UI typecheck/build, embedded SPA asset integrity, FOSS audit,
  Go builds, race-enabled and `nodecentdb` tests, and optional PostgreSQL
  contract tests.

### Changed

- Updated `Dockerfile` Go build stage to `golang:1.27-bookworm` to match
  `go.mod` (`go 1.27.2`).
- Aligned `design/SPEC.md` and `README.md` with implemented behavior, CLI
  commands, Go version, `pkg/oidc`-types adapter design, and release workflow.
- CI release verification now runs against PostgreSQL 18, runs
  `CGO_ENABLED=0 go test -tags nodecentdb`, and checks that committed
  `internal/web/dist/` matches the UI build.

### Fixed

- Decoded RFC 6749 §2.3.1 form-urlencoded Basic Auth credentials on
  `/oidc/token` for compatibility with OIDC clients such as `oauth4webapi`.
- Enforced sliding `session_idle_timeout` (`LastSeenAt`, throttled writes) and
  absolute `session_max_lifetime` (`ExpiresAt`) in session validation, and
  preserved the original `PasswordAuthAt` timestamp across TOTP/recovery
  verification.
- Required `current_password` verification on password changes and revoked all
  other active sessions for that principal.
- Restricted `/oidc/userinfo` to `token_use: "access"` tokens with a valid
  enabled OIDC client audience, and gated `profile`, `email`/`email_verified`,
  and `groups` claims by granted `scope`.
- Moved refresh-token client-ownership checks inside the storage rotation
  transaction so wrong-client attempts cannot burn or revoke another client's
  grant family, and checked `grant_types` before redeeming authorization codes
  or rotating refresh tokens.
- Assigned initial system-admin status atomically inside `ConsumeInvitation`
  only for bootstrap invitations (`created_by IS NULL`) on an empty directory.
- Returned RFC 6749 §4.1.2.1 `error=access_denied` redirects on unauthorized
  authorize/resume requests, handled `prompt=none` with `login_required` /
  `interaction_required`, required active `service` principals (UUID `sub`) for
  `client_credentials`, and removed silent `RS256` fallback in `SignJWT`.
- Tightened CSP `form-action` from `'self' *` to `'self'`, bounded
  `simpleRateLimiter` entries with oldest-window eviction, handled CSRF token
  generation errors, passed `ResponseWriter` to `http.MaxBytesReader`, and
  skipped DecentDB-only tests cleanly under `-tags nodecentdb`.
