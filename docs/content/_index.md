---
title: LockPin
layout: hextra-home
---

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  LockPin
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-10">
{{< hextra/hero-subtitle >}}
  Self-hosted, Apache-2.0 OpenID Connect (OIDC) Identity Provider, application portal, and reverse-proxy forward-auth service shipped as a single Go binary with an embedded React + Mantine SPA.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:mb-12">
{{< hextra/hero-button text="Quickstart" link="docs/getting-started/quickstart" >}}
</div>

{{< cards >}}
  {{< card link="docs/getting-started/quickstart" title="Quickstart" subtitle="Bootstrap a local single-node LockPin instance with embedded DecentDB and enroll the first administrator." icon="play" >}}
  {{< card link="docs/configuration" title="Configuration" subtitle="Complete reference for lockpin.yaml, LOCKPIN_* environment variables, storage providers, and security defaults." icon="adjustments" >}}
  {{< card link="docs/deployment/production" title="Production Deployment" subtitle="Hardened systemd unit, container deployments, secret permissions, and production readiness checks." icon="server" >}}
  {{< card link="docs/deployment/reverse-proxy" title="Forward Auth & Reverse Proxy" subtitle="Caddy, Nginx, and Traefik snippets, trusted proxy CIDRs, and cross-host app-scoped sessions." icon="shield-check" >}}
  {{< card link="docs/cli" title="CLI Reference" subtitle="Every lockpin subcommand, flag, exit code, backup workflow, and emergency lockdown escape hatch." icon="terminal" >}}
  {{< card link="docs/architecture" title="Architecture & Security" subtitle="Package boundaries, OIDC & Forward Auth flows, application presets, and fail-closed security invariants." icon="cube" >}}
{{< /cards >}}

## Why LockPin

LockPin replaces heavyweight multi-container IAM stacks and hand-stitched YAML auth middleware with **one deployable Go binary** embedding **one React + TypeScript + Mantine single-page application**, backed by your explicit choice of **DecentDB** (embedded single-node) or **PostgreSQL** (shared/external).

- **No Redis, no Docker socket, and no runtime Node.js server.**
- **Explicit day-0 initialization (`lockpin bootstrap`) and fail-closed startup (`lockpin serve`).**
- **Phishing-resistant authentication:** WebAuthn/FIDO2 passkeys, Argon2id passwords, RFC 6238 TOTP, and single-use HMAC-SHA256 recovery codes.
- **Modern OIDC defaults:** `EdDSA` and `ES256` signing keys, mandatory `S256` PKCE, refresh-token rotation with replay family revocation, and opt-in legacy `RS256`.
- **Two-stage Emergency Lockdown ("Deadbolt Mode"):** Out-of-band `freeze` and `evacuate` controls via Unix control socket or CLI escape hatch.
- **100% OSI-approved FOSS:** Every compiled Go module and npm package is license-audited and served from `GET /notices` and `lockpin notices`.
