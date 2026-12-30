---
title: Architecture & Security
weight: 50
---

LockPin enforces strict package and storage boundaries in a single Go binary with an embedded React + TypeScript + Mantine SPA.

## Component Architecture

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

### Package Responsibilities

- `cmd/lockpin/` — CLI entrypoint, `lockdown` escape hatch, `0600` Unix control socket, and explicit constructor injection.
- `internal/config/` — YAML & `LOCKPIN_*` env loader and strict validation.
- `internal/crypto/` — HKDF-SHA256 + AES-256-GCM envelope encryption, Argon2id hashing, token hashing, JWK generation, and UUIDv7.
- `internal/storage/` — Outcome-oriented persistence contracts shared by `decentdb` and `postgres` (Schema v6). No `database/sql` or driver imports leak outside those two packages.
- `internal/oidc/` — Anti-corruption adapter keeping `github.com/zitadel/oidc/v3` types isolated from the rest of the codebase.
- `internal/directory/`, `internal/access/`, `internal/methods/`, `internal/login/`, `internal/events/` — Core domain services and transactional audit/outbox dispatcher.
- `internal/web/` — HTTP router, Lockdown & CSRF/security middleware, Forward Auth, Two-Tier About & Security Posture DTOs, and embedded SPA (`internal/web/dist/`).

## Request Flows

### OIDC Authorization Code + S256 PKCE

```mermaid
sequenceDiagram
    participant U as User Browser
    participant RP as Relying Party
    participant LP as LockPin (/oidc & /login)

    RP->>U: Redirect to /oidc/authorize (state + S256 code_challenge)
    U->>LP: GET /oidc/authorize
    LP->>LP: Validate client_id & exact redirect_uri
    LP-->>U: Redirect to /login?tx=... (if unauthenticated / step-up needed)
    U->>LP: Authenticate (password / passkey / TOTP)
    LP-->>U: Redirect to /oidc/authorize/resume -> redirect_uri?code=...&state=...
    RP->>LP: POST /oidc/token (code + code_verifier)
    LP->>LP: Atomically verify PKCE & redeem code
    LP-->>RP: ID Token + Access Token (+ Refresh Token)
```

### Forward Auth Cross-Host Handoff

```mermaid
sequenceDiagram
    participant U as User Browser
    participant PX as Reverse Proxy
    participant LP as LockPin (/auth/forward & /login)
    participant APP as Protected App

    U->>PX: GET https://app.example.com/
    PX->>LP: GET /auth/forward?app=slug
    LP-->>PX: 302 -> https://auth.example.com/login#tx=<raw_ref>
    PX-->>U: Redirect to LockPin login
    U->>LP: Exchange fragment via X-LockPin-Tx, authenticate + satisfy assurance policy
    LP-->>U: 302 -> https://app.example.com/?__lockpin_fa=<token>
    U->>PX: GET /?__lockpin_fa=<token>
    PX->>LP: GET /auth/forward?app=slug (X-Forwarded-Uri)
    LP->>LP: Consume single-use token & mint app-scoped cookie
    LP-->>PX: 302 -> clean URL + Set-Cookie: __Host-lockpin_fa_<slug>
    U->>PX: GET https://app.example.com/ (with app cookie)
    PX->>LP: GET /auth/forward?app=slug
    LP-->>PX: 200 OK (X-LockPin-Sub, User, Email, Groups)
    PX->>APP: Proxy request with identity headers
```

## Built-In Application Presets

Templates available when creating OIDC applications in **Admin → Applications**:

| Preset ID | Name | Default Assurance | PKCE | Signing Alg | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `custom` | Generic OIDC Application | `standard` | Required | `EdDSA` | Standard Authorization Code + `S256` PKCE. |
| `proxmox` | Proxmox VE / Backup Server | `passkey_required` (15m max age) | Optional | `RS256` | Keep independent `root@pam` break-glass access. |
| `vaultwarden` | Vaultwarden | `mfa_required` | Required | `RS256` | Keep `SSO_ONLY=false` for master-password vault decryption. |
| `jellyfin` | Jellyfin (SSO Plugin) | `standard` | Required | `RS256` | Maps LockPin group slugs to Jellyfin roles. |
| `grafana` | Grafana | `standard` | Required | `EdDSA` | Maps `groups` or `roles` via `role_attribute_path`. |
| `pgadmin` | pgAdmin 4 | `mfa_required` (1h max age) | Required | `RS256` | Uses `/oidc/authorize`, `/oidc/token`, `/oidc/userinfo`. |
| `entra_compat` | Entra-Compatible (ASP.NET Core) | `mfa_required` | Required | `RS256` | Emits `oid`, `tid`, `roles`, `scp`, and UPN `preferred_username`. |

Presets using `RS256` require `security.enable_legacy_rs256: true` (`LOCKPIN_ENABLE_LEGACY_RS256=true`).

## Core Security Invariants

- **Fail-closed startup & storage:** `lockpin serve` never auto-bootstraps an empty database and never switches storage engines silently.
- **No implicit email linking:** Identities live in `principal_identities` separated from immutable UUIDv7 principals.
- **Route boundary isolation:** Only declared SPA routes (`/`, `/login`, `/enroll`, `/consent`, `/recover`, `/about`, `/account`, `/account/*`, `/admin`, `/admin/*`) return `index.html`. Unknown `/api/v1/*`, `/api/about/*`, `/oidc/*`, `/.well-known/*`, `/auth/forward`, and asset paths return native `4xx`/`5xx` responses.
- **CSRF protection:** Mutating `/api/v1/*` routes enforce `Sec-Fetch-Site: same-origin` (when present) and double-submit `X-LockPin-CSRF` matching the HMAC-signed `SameSite=Strict` cookie (`__Host-lockpin_csrf` on HTTPS).
- **Strict headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, HSTS on HTTPS, and CSP (`default-src 'self'`, `script-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'`, `img-src 'self' data: https:` plus `http:` only in non-HTTPS dev mode).
- **Zero-reconnaissance `/about`:** Unauthenticated `GET /api/about/public` exposes no versions, database engines, CIDRs, or client inventories; authenticated `GET /api/about/posture` serves `Cache-Control: no-store` live attestations.
- **Auth-code & refresh replay defense:** PKCE is verified atomically inside `RedeemCode` before grant creation; replaying an auth code or rotated refresh token revokes the entire grant family. New grants and auth codes are bound to the originating `browser_sessions.id`, rebound across `RotateSession`, and revoked on logout, `end_session`, credential changes, and admin bulk revocation; schema v6 revokes legacy unbound grants/codes.
- **Lockdown fencing & evacuation epoch:** Every auth-state mutation (`CreateSession`, `RotateSession`, `ChangePasswordAndRevokeAccess`, `CreatePendingTx`, `CreateAuthCode`, `RedeemCode`, `RotateRefreshToken`, `ConsumeInvitation`, `CreateInvitation`) is fenced against `auth_lockdown_mode`. Level 2 evacuation retires signing keys, rotates to new keys, and increments `evacuation_epoch`; LockPin stamps and verifies the `le` claim and serves JWKS with `no-store, max-age=0`.
- **WebAuthn UV:** `VerificationRequired` is enforced for `passkey_required` applications and account/admin step-up; `pwd` in AMR never substitutes for UV.
- **Forward Auth origin isolation:** Forward Auth applications require an absolute `launch_url` on a distinct origin from the issuer; same-origin apps are rejected, and `/auth/forward` accepts only app-scoped `__Host-lockpin_fa_<slug>` cookies (never the full IdP session cookie).
- **No network I/O inside DB transactions:** Outbound SMTP and Telegram alerts are written to the transactional outbox and delivered asynchronously by the outbox worker (payloads purged to `{}` on delivery).
