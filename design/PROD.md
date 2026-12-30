# LockPin — Product Requirements Document (PRD)

28 December 2026 · Version 1.0 · Baseline for Engineering & Architecture Review

| Document control | Value |
| :--- | :--- |
| **Project / Brand** | **LockPin** (`lockpin`) |
| **License** | Apache License 2.0 (100% FOSS across code, build, and runtime dependencies) |
| **Companion specification** | [SPEC.md](SPEC.md) defines wire protocols, database schema, Go package contracts, security cryptography, and verification tests `T01`–`T24`. |
| **Target environments** | Self-hosted homelabs, independent software studios, and non-production enterprise application development/testing environments |
| **Launch storage engines** | **DecentDB** (embedded single-node default) and **PostgreSQL** (external/multi-replica) |

---

## 1. Product Vision & Philosophy

**LockPin** is a lightweight, self-hosted, 100% Free and Open-Source (FOSS) OpenID Connect (OIDC) Identity Provider (IdP) and application portal engineered for operational simplicity, tiny resource consumption, and strict security boundaries.

Existing self-hosted identity platforms force operators into an uncomfortable trade-off: either deploy heavyweight enterprise IAM suites (consuming gigabytes of RAM, multiple containers, Redis/Postgres dependencies, and labyrinthine visual flow/stage engines) or stitch together YAML-configured reverse-proxy middleware that lacks an approachable user portal and administrative UI.

LockPin solves this by shipping **one Go executable** embedding **one React + Mantine single-page application (SPA)** backed by **one explicitly chosen storage provider** (`decentdb` for zero-dependency single-node installs, or `postgres` for shared infrastructure).

### Foundational Product Principles

1. **100% FOSS Without Compromise:** Licensed under Apache-2.0. Zero open-core paywalls, zero "enterprise edition" nags, zero telemetry phone-home, and strict verification of every transitive Go, npm, font, icon, and native library license.
2. **Simple by Default, Extensible by Contract:** Configure an application in 60 seconds using validated presets rather than programming visual authentication pipelines. Advanced compatibility knobs remain opt-in.
3. **Self-Contained & Low Footprint:** Idles in tens of megabytes of RAM inside a minimal container or tiny VM with no production Node.js process, no Redis dependency, and no Docker-socket access.
4. **Storage Independent:** DecentDB and PostgreSQL are co-equal launch providers tested against the exact same transactional contract suite in CI.
5. **Operationally Boring:** Explicit day-0 bootstrap (`lockpin bootstrap`), deterministic backups with separately protected master keys, fail-closed startup semantics, and clean disaster recovery.
6. **Future-Ready Identity Model:** Separate immutable principals from authentication identities and distinguish the authenticated *actor* from the effective *subject* in v1 so v2 upstream federation and synthetic test personas require zero breaking schema migrations.

---

## 2. Target Audiences & Use Cases

| Audience | Core Problem | LockPin Outcome |
| :--- | :--- | :--- |
| **Homelab Operator** | Runs Proxmox VE, Proxmox Backup Server, Vaultwarden, Jellyfin, pgAdmin, and internal dashboards; wants passkey/MFA SSO and a household app launcher without dedicating 4 GB RAM or creating circular boot dependencies on a central DB server. | Deploys `lockpin` with embedded `lockpin.ddb` in a 256–512 MB VM. Family members get a clean bookmark/SSO launchpad; infrastructure apps get hardware-backed MFA and group-based RBAC; internal web tools use built-in reverse-proxy `forward_auth`. |
| **Independent Software Studio** | Builds custom web/API products (e.g., *Melodee*, *BandZero Studio*) and internal tools; wants standards-compliant OIDC without SaaS per-MAU fees or maintaining custom auth code per app. | Runs LockPin backed by DecentDB or PostgreSQL with clean OIDC Authorization Code + PKCE flows, group/role claims, and consistent branding. |
| **Software Engineering & UAT Teams (v2 Expansion)** | Needs to test multi-role approval workflows in Dev/QA/UAT combining real corporate employees (via Entra ID / upstream OIDC) with controlled synthetic test accounts ("Jane Test — Approver") without waiting weeks for IT tickets or sharing passwords. | **v1 lays the schema foundation** (`human` vs. `synthetic` principals, `actor` vs. `subject` audit/token attribution, Entra-compatible claim presets); **v2 delivers** upstream OIDC brokering and interactive *Persona Mode*. |

---

## 3. Product Scope & Roadmap

### 3.1 v1.0 Scope (Initial Production Release)

* **Identity & Directory:** Immutable principals (`human`, `service`, and dormant `synthetic` support), normalized unique usernames, display profiles, groups, group memberships, invitations, and account lifecycle states (`invited`, `active`, `disabled`).
* **Authentication Methods:**
  * Argon2id password authentication with breach-hygiene length rules.
  * WebAuthn / FIDO2 Passkeys (discoverable passwordless passkeys and second-factor hardware security keys).
  * Time-based One-Time Passwords (TOTP, RFC 6238) with single-use hashed recovery codes.
  * Email verification and password/account recovery challenges via configurable SMTP (optional for passkey/local-only homelabs).
* **Authentication Policies & Access Control:**
  * Per-application group assignments (deny-by-default unless explicitly assigned).
  * Application sensitivity tiers controlling required authentication assurance (e.g., standard single-factor/long session for media apps vs. mandatory phishing-resistant MFA + short re-authentication window for infrastructure administration).
  * Per-application custom role/group claim mapping and **Application Presets** (including Proxmox VE/PBS, Vaultwarden, Grafana, pgAdmin, Generic OIDC, and an Entra-Compatible Claims Preset for ASP.NET Core / `Microsoft.Identity.Web` UAT compatibility).
* **Protocols & Endpoints:**
  * OpenID Connect Core 1.0 Provider (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/oidc/jwks`, Authorization Code Flow with S256 PKCE, Refresh Token rotation with multi-generation replay history, Client Credentials for `service` accounts, UserInfo, RP-Initiated Logout).
  * Modern asymmetric signing defaults (`EdDSA` and `ES256`), with `RS256` strictly opt-in via `security.enable_legacy_rs256` / `ENABLE_LEGACY_RS256=true` for legacy self-hosted apps; strict vs. optional PKCE toggle for legacy confidential apps.
  * Built-in Reverse-Proxy **Forward Auth** verification endpoint (`/auth/forward`) compatible with Caddy, Traefik, and Nginx `auth_request` for protecting non-OIDC web UIs.
* **Unified Browser SPA (`React + TypeScript + Mantine`):**
  * Interactive authentication flows (`/login`, `/enroll`, `/consent`, `/recover`).
  * **LockPin Portal (`/account`):** User-facing **Application Launcher Dashboard** displaying authorized OIDC apps and non-SSO household/infra bookmark tiles, an account overview dashboard (`GET /api/v1/account/overview` with last sign-in time, current vs. previous IP change warning, MFA/recovery/session concerns, and Recent Activity), and self-service passkey, TOTP, password, and active-session management.
  * **LockPin Admin (`/admin`):** Lazy-loaded administrative console featuring a **System Overview** dashboard (`GET /api/v1/admin/overview`, online DecentDB backup via `POST /api/v1/admin/backup`, Telegram test alert trigger via `POST /api/v1/admin/notifications/test`), **Emergency Lockdown ("Deadbolt Mode")** controls (Level 1 Auth Freeze / Level 2 Hard Evacuation with 5-minute step-up gate and pre-flight CLI escape hatch), principals (including a profile detail view `/admin/principals/:id` with stats, grants, and immediate revoke-all-sessions), groups, applications, presets, signing key rotation, and a sortable/filterable audit log viewer with export and purge (`GET /api/v1/admin/audit`, `GET /api/v1/admin/audit/export`, `DELETE /api/v1/admin/audit`).
  * **Two-Tier About & Security Posture (`/about`):** Zero-Reconnaissance transparency system pairing an unauthenticated Tier 1 footer/modal (`GET /api/about/public`) with an authenticated Tier 2 `/about` view (`GET /api/about/posture`, `Cache-Control: no-store`, `Pragma: no-cache`) surfacing truthful WebAuthn `BE`/`BS` passkey assurance, live runtime security attestations, and dynamic `ALIGNED` / `PARTIAL (DEV)` standards alignment.
* **Storage & Operations:**
  * First-class **DecentDB** (single-instance, exclusive volume lock, opt-in XChaCha20-Poly1305 TDE via `storage.decentdb.encrypt`) and **PostgreSQL** (`pgx/stdlib`) storage providers.
  * Explicit CLI initialization (`lockpin bootstrap`), expanded readiness & posture diagnostics (`lockpin doctor --strict`), out-of-band Emergency Lockdown CLI escape hatch (`lockpin lockdown` / `lockpin admin lockdown`, `0600` Unix control socket, `LOCKPIN_EMERGENCY_LIFT_ON_BOOT`), health/readiness probes, structured JSON/text logging (`log/slog`), configuration-driven brute-force protection (`security.rate_limit`: tiered per-IP limits + cross-IP per-account exponential cooldowns), transactional outbox for SMTP email (`email.*`) and Telegram security alerts (`notifications.telegram` / `alert.security`, `alert.test`), and AES-256-GCM envelope encryption for database secrets via an external 32-byte master key.

### 3.2 v2.0 Roadmap (Planned Architectural Extensions)

* **Upstream OIDC Federation (`LockPin Federation`):** Act as an OIDC Relying Party (`zitadel/oidc/v3/pkg/client/rp`) to broker upstream providers, shipping with a first-class Microsoft Entra ID template and generic OIDC support.
* **Synthetic Identities & Persona Mode (`LockPin Personas`):** Allow authorized developers in non-production environments to authenticate via real corporate SSO + MFA, then select an authorized synthetic test persona while recording the real human `actor` in audit logs and RFC 8693 `act` JWT claims.
* **Bulk Persona Provisioning API:** Declarative import/reset of application test persona suites for automated integration and UAT pipelines.
* **SQLite Storage Provider:** Pure-Go SQLite adapter (`modernc.org/sqlite`) validated against `storage/contracttest`.

### 3.3 Explicit Non-Goals (Out of Scope)

* **No SAML 2.0, LDAP Server, or RADIUS Server:** Legacy directory and network-equipment protocols expand attack surface and operational complexity disproportionately.
* **No Visual Flow / Scripting Engine:** Authentication stages are policy-driven state machines compiled in Go, not user-authored graphs or embedded Lua/Python/JS scripts.
* **No Automatic Email-Based Account Linking:** External and local identities are never merged implicitly because an email string matches.
* **No Implicit Runtime Database Fallback or Auto-Bootstrap:** `lockpin serve` never creates a blank database on a failed volume mount and never falls back across storage drivers.
* **No Linux Host PAM/NSS/SSH Agent in v1:** Host-level OS login integration is excluded from the v1 release gate.

---

## 4. Personas & User Journeys

### Journey 1 — Day-0 Homelab Bootstrap & First Passkey Admin
1. Operator deploys the `lockpin` container or binary on a dedicated Proxmox VM with a mounted `/var/lib/lockpin` volume, `lockpin.yaml` (`provider: decentdb`), and a 32-byte `LOCKPIN_MASTER_KEY_FILE`.
2. Attempting to run `lockpin serve` before initialization fails closed with an explicit message instructing the operator to run `lockpin bootstrap`.
3. Operator runs `lockpin bootstrap`, which initializes `lockpin.ddb`, generates initial `EdDSA` and `ES256` signing keys encrypted under the master key (plus `RS256` only when `security.enable_legacy_rs256` is enabled), and prints a one-time, 15-minute admin enrollment URL/token to `stdout`.
4. Operator opens the URL, sets their admin username (`steven-admin`), registers a hardware security key / passkey (and backup recovery codes), and lands in **LockPin Admin**.

### Journey 2 — Everyday SSO & Household Application Portal
1. Family user (`angie`) navigates to `https://auth.lab.example.com` and signs in once with a device passkey.
2. LockPin renders the **Application Launcher** showing only tiles assigned to the `family` and `media-users` groups (e.g., *Jellyfin*, *Melodee*, *Vaultwarden*, and household bookmarks), hiding *Proxmox*, *PBS*, and *pgAdmin*.
3. Clicking an OIDC-enabled app redirects seamlessly via `SameSite=Lax` session cookies without re-prompting for credentials.

### Journey 3 — Step-Up Assurance for Infrastructure Administration
1. Operator is signed in as `steven-admin` from earlier in the day and opens Proxmox VE (`https://pve.lab.example.com`), selecting the LockPin OIDC realm.
2. Proxmox redirects to `/oidc/authorize`. LockPin validates the client ID and strict redirect URI, stores the pending request server-side, and checks the application's access policy (`Infrastructure Administration`: requires hardware-backed WebAuthn verification within the last 15 minutes).
3. Because the last WebAuthn assertion occurred 3 hours ago, LockPin prompts solely for a passkey/security-key tap, completes the server-bound transaction, and redirects back to Proxmox with `groups: ["proxmox-admins"]`.

### Journey 4 — Protecting a Dumb Internal Web UI via Forward Auth
1. Operator runs an internal AI/monitoring dashboard (`https://dashboard.lab.example.com`) that has no built-in login.
2. Operator configures Caddy's `forward_auth` directive pointing to `https://auth.lab.example.com/auth/forward?app=ai-dashboard`.
3. Unauthenticated browser requests receive a `302` redirect to LockPin's login screen (returning to the dashboard upon completion), while unauthorized authenticated users receive `403 Forbidden`. Authorized requests receive `200 OK` with sanitized `X-LockPin-User`, `X-LockPin-Email`, and `X-LockPin-Groups` headers.

### Journey 5 — Clean Disaster Recovery
1. The LockPin VM is destroyed during a host failure. Operator logs into Proxmox and PBS using independent break-glass `root@pam` credentials.
2. Operator restores `lockpin.ddb` (or a `pg_dump` backup) and the separately stored `master.key` onto a fresh VM at the same `issuer` URL.
3. Upon `lockpin serve`, all encrypted JWKs load intact; relying parties continue trusting existing `kid` signatures without reconfiguration, and users authenticate immediately with their existing passkeys.

---

## 5. Functional Requirements

All requirements apply to v1.0 unless explicitly marked as a v1 schema accommodation for v2. Verification IDs map directly to [SPEC.md Section 11](SPEC.md#11-verification-and-acceptance-test-matrix).

### 5.1 Identity, Directory & v2-Ready Data Model

| ID | Area | Requirement | Verification |
| :--- | :--- | :--- | :--- |
| **FR-01** | Principals | Assign every user or workload an immutable internal identifier (UUIDv7 or ULID) and an explicit `kind` (`human`, `service`, `synthetic`). Never use mutable usernames or emails as primary foreign keys or OIDC `sub` claims. | T01, T07 |
| **FR-02** | Linked Identities | Separate the `principals` record from `principal_identities` (`1:N`) so a principal can hold a `local` credential identity today and explicitly linked upstream OIDC identities in v2 without automatic email merging. | T01 |
| **FR-03** | Usernames | Enforce case-insensitive uniqueness on normalized usernames (Unicode NFKC + lowercase) while preserving display casing. | T07 |
| **FR-04** | Groups & Roles | Support flat groups with many-to-many principal memberships and per-application role/claim mappings. Disabling a principal immediately blocks new logins, token exchanges, refresh rotations, and forward-auth checks. | T04, T06 |
| **FR-05** | Invitations | Onboard new users via cryptographically random, single-use, expiring enrollment tokens generated by an administrator (delivered via copyable link or optional SMTP outbox). | T02, T05 |
| **FR-06** | Actor vs. Subject | Record both `subject_principal_id` and `actor_principal_id` (plus `auth_source`) on sessions, OIDC grants, and audit events (`actor == subject` in v1; supports RFC 8693 `act` attribution in v2 Persona Mode). | T01, T14 |

### 5.2 Authentication & Assurance Policies

| ID | Area | Requirement | Verification |
| :--- | :--- | :--- | :--- |
| **FR-07** | Passwords | Hash passwords exclusively with **Argon2id** using safe memory-hard parameters. Enforce configurable minimum length (default 12 characters, max >= 128) without arbitrary composition complexity rules. | T03 |
| **FR-08** | WebAuthn / Passkeys | Support FIDO2/WebAuthn registration and assertion for both passwordless/discoverable passkeys and second-factor security keys. Enforce strict `RPID` and HTTPS `Origin` matching against the configured `issuer`. Allow multiple named keys per user. | T03, T13 |
| **FR-09** | TOTP & Recovery | Support RFC 6238 TOTP enrollment (with locally rendered SVG/PNG QR codes—no external QR API calls) and generate single-use hashed recovery codes upon MFA enrollment. Encrypt stored TOTP secrets under the master key. | T03, T11 |
| **FR-10** | Policy Tiers | Allow administrators to assign an authentication policy to each application specifying: allowed principal kinds (`human` only by default), required assurance (`password_only`, `mfa_required`, `passkey_required`), maximum session age, and fresh-MFA step-up window. | T04, T15 |

### 5.3 OIDC, Presets & Forward Auth

| ID | Area | Requirement | Verification |
| :--- | :--- | :--- | :--- |
| **FR-11** | OIDC Core | Provide OpenID Connect Discovery, JWKS, Authorization Code Flow, Refresh Token rotation with reuse detection, Client Credentials grant (for `service` principals), UserInfo, and RP-Initiated Logout. | T04, T06, T16 |
| **FR-12** | Client Security & Compatibility | Default OIDC clients to strict redirect URI matching (no wildcards), mandatory `S256` PKCE, and `RS256` or `EdDSA` signing. Allow per-client opt-out of PKCE enforcement and explicit signing algorithm selection for legacy homelab apps. | T16, T17 |
| **FR-13** | Application Presets | Ship validated data presets for common self-hosted targets (Proxmox VE/PBS, Vaultwarden, Jellyfin OIDC, Grafana, pgAdmin) and an **Entra-Compatible Claims Preset** (`oid`, `tid`, `roles`, `scp`, `preferred_username`) for ASP.NET Core / enterprise app compatibility. | T17 |
| **FR-14** | Forward Auth | Expose `/auth/forward` supporting reverse-proxy subrequests (Caddy/Traefik/Nginx). Enforce per-application group authorization, redirect interactive browser misses to login, and emit configured identity headers (`X-LockPin-User`, `X-LockPin-Groups`, `X-LockPin-Email`) only on `200 OK`. | T18 |

### 5.4 Browser SPA, Portal & Administration

| ID | Area | Requirement | Verification |
| :--- | :--- | :--- | :--- |
| **FR-15** | Single-Origin SPA | Serve the embedded React + Mantine SPA and Go API from one HTTPS origin. Bind pending OIDC authorization requests server-side to an `HttpOnly`, `Secure`, `SameSite=Lax` cookie and pass only an opaque transaction ID to the UI. Never accept arbitrary redirect URLs from browser parameters. | T12, T19 |
| **FR-16** | Application Portal | Provide a user-facing launcher at `/account` showing only authorized OIDC applications and authorized bookmark tiles (with custom name, URL, category, and icon), alongside self-service credential and session revocation controls. | T19 |
| **FR-17** | Admin Console | Provide lazy-loaded `/admin/*` views for managing principals, groups, applications, forward-auth targets, invitations, signing key rotation, and filterable audit logs. Never display raw connection strings, master keys, or previously issued client secrets. | T19, T20 |

### 5.5 Storage, Operations & FOSS Governance

| ID | Area | Requirement | Verification |
| :--- | :--- | :--- | :--- |
| **FR-18** | Dual Launch Engines | Support `decentdb` and `postgres` in the official release binary, selected explicitly via config/env at startup. Enforce an exclusive OS file lock on DecentDB volumes to prevent multi-process corruption. | T05–T10 |
| **FR-19** | Atomic Outbox & Audit | Commit domain mutations, structured audit records, and outbound notification jobs atomically in one database transaction. Never perform network I/O inside a database transaction. | T05, T09 |
| **FR-20** | Explicit Bootstrap & Fail-Closed Startup | `lockpin serve` must fail closed if the configured database is missing, empty, unreachable, or locked, or if the master key cannot decrypt stored key material. Only `lockpin bootstrap` may initialize an empty store. | T08, T10 |
| **FR-21** | Backup & Key Continuity | Support clean backup and restore on a fresh host when supplied with the provider backup, the external master key, and the same `issuer` URL, preserving passkey trust and active JWKS verification keys. | T13 |
| **FR-22** | 100% FOSS Compliance | Automate SBOM and license verification across Go modules, npm packages, bundled fonts/icons, native libraries, and container layers. Serve third-party attribution notices from the embedded binary (`/notices`). | T23, T24 |

---

## 6. Non-Functional Targets & Operational Constraints

| Category | Target / Constraint |
| :--- | :--- |
| **Memory Footprint** | `<= 50 MB` RSS idle in single-node DecentDB mode; comfortably operable inside a `256–512 MB` RAM VM or container. |
| **Startup Time** | `< 500 ms` from process start to healthy `/healthz` readiness on warm storage. |
| **Authentication Latency** | Warm OIDC `/oidc/authorize` (active session, no prompt) and `/auth/forward` checks complete in `< 25 ms` p95 locally (excluding intentional Argon2id hashing on password login). |
| **Supported Platforms** | `linux/amd64` and `linux/arm64` container images and release archives (with pre-wired native `decentdb` shared library loader paths and zero manual `LD_LIBRARY_PATH` setup), plus optional `!nodecentdb` pure-Go build tag for Postgres-only static builds. |
| **Workload Isolation** | Must run without `root` privileges, without `CAP_SYS_ADMIN`, and without mounting `/var/run/docker.sock`. |
| **Accessibility** | Keyboard-navigable login, MFA, portal, and admin forms via Mantine ARIA primitives; status never conveyed by color alone. |

---

## 7. Release & Acceptance Gates

1. **Gate G0 — License & Dependency Clearance:** All Go, npm, icon/font, native `.so`, and base container image dependencies pass automated OSI/FSF FOSS verification (`T23`, `T24`) with zero unresolved or source-available/proprietary licenses.
2. **Gate G1 — Storage Contract Parity:** Both `decentdb` and `postgres` pass 100% of `internal/storage/contracttest` (`T05`–`T10`) on `linux/amd64` and `linux/arm64`, including concurrent code-redemption races and simultaneous outbox draining.
3. **Gate G2 — Protocol & Security Verification:** Pass OIDC, PKCE, WebAuthn, Argon2id, CSRF, `SameSite=Lax` redirect, `trusted_proxies`, and SPA route-boundary security tests (`T11`–`T20`).
4. **Gate G3 — Real Homelab & Disaster Recovery Drill:** Successfully integrate and verify live logins against Proxmox VE, Vaultwarden (`SSO_ONLY=false`), an app using the Entra-Compatible Claims Preset, and a Caddy `forward_auth` service (`T21`), followed by a full VM wipe and backup/master-key restore verifying existing passkey login (`T13`, `T22`).