# Changelog

This file records notable project changes. It follows the
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/) format and uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

All notable changes are recorded by capability and acceptance criteria, not by
date or duration estimates.

## [Unreleased]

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
