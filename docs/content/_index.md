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

{{< hextra/feature-grid cols="3" >}}
  {{< hextra/feature-card
    title="Single Binary, Embedded SPA"
    subtitle="One Go binary embedding a React + Mantine SPA backed by DecentDB or PostgreSQL. No Redis, no Docker socket, no runtime Node.js."
    icon="cube"
    link="docs/getting-started"
  >}}
  {{< hextra/feature-card
    title="Phishing-Resistant Auth"
    subtitle="WebAuthn/FIDO2 passkeys, Argon2id passwords, RFC 6238 TOTP, and single-use HMAC-SHA256 recovery codes."
    icon="shield-check"
    link="docs/configuration/security"
  >}}
  {{< hextra/feature-card
    title="Modern OIDC 1.0 Provider"
    subtitle="`EdDSA` and `ES256` default signing, mandatory `S256` PKCE, refresh-token replay family revocation, and opt-in legacy `RS256`."
    icon="lock-closed"
    link="docs/architecture"
  >}}
  {{< hextra/feature-card
    title="Built-In Forward Auth"
    subtitle="Native `/auth/forward` endpoint for Caddy, Nginx, and Traefik with app-scoped cookies and spoofed header stripping."
    icon="server"
    link="docs/deployment/reverse-proxy"
  >}}
  {{< hextra/feature-card
    title="Deadbolt Emergency Lockdown"
    subtitle="Two-stage `freeze` and `evacuate` modes with out-of-band CLI and `0600` Unix control socket recovery."
    icon="exclamation-circle"
    link="docs/deployment/operations"
  >}}
  {{< hextra/feature-card
    title="100% OSI-Approved FOSS"
    subtitle="Apache-2.0 licensed with an audited dependency graph served directly from `GET /notices` and `lockpin notices`."
    icon="book-open"
    link="docs/cli"
  >}}
{{< /hextra/feature-grid >}}

<div class="hx:mt-14 hx:w-full">
  <h2 class="hx:text-2xl hx:font-bold hx:tracking-tight hx:mb-4">Explore the Documentation</h2>
{{< cards cols="3" >}}
  {{< card link="docs/getting-started/quickstart" title="Quickstart" subtitle="Bootstrap a local single-node LockPin instance with embedded DecentDB and enroll the first administrator." icon="play" >}}
  {{< card link="docs/configuration" title="Configuration" subtitle="Complete reference for lockpin.yaml, LOCKPIN_* environment variables, storage providers, and security defaults." icon="adjustments" >}}
  {{< card link="docs/deployment/production" title="Production Deployment" subtitle="Hardened systemd unit, container deployments, secret permissions, and production readiness checks." icon="server" >}}
  {{< card link="docs/deployment/reverse-proxy" title="Forward Auth & Reverse Proxy" subtitle="Caddy, Nginx, and Traefik snippets, trusted proxy CIDRs, and cross-host app-scoped sessions." icon="shield-check" >}}
  {{< card link="docs/cli" title="CLI Reference" subtitle="Every lockpin subcommand, flag, exit code, backup workflow, and emergency lockdown escape hatch." icon="terminal" >}}
  {{< card link="docs/troubleshooting" title="Troubleshooting" subtitle="Common startup, proxy, database, key, and doctor --strict failure modes and fixes." icon="exclamation-circle" >}}
{{< /cards >}}
</div>
