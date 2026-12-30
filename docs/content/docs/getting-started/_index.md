---
title: Getting Started
weight: 10
---

LockPin ships as a single Go binary with the React + TypeScript + Mantine SPA embedded inside it. No external Node.js runtime, Redis instance, or Docker socket is required.

## Supported Platforms & Variants

| Variant | Platforms | Storage Engines | CGO |
| :--- | :--- | :--- | :--- |
| **Dual-engine** (`lockpin`) | `linux/amd64`, `linux/arm64` | DecentDB + PostgreSQL | Enabled (ships `libdecentdb.so`) |
| **PostgreSQL-only** (`postgres-only`) | `linux/amd64`, `linux/arm64` | PostgreSQL only (`-tags nodecentdb`) | Disabled (`CGO_ENABLED=0`) |

Both variants serve HTTP on port `8080` by default (`listen_addr: 0.0.0.0:8080`). Terminate TLS in front of LockPin with a reverse proxy such as Caddy, Traefik, or Nginx.

## Choosing a Storage Backend

LockPin requires you to select **one** storage provider explicitly (`storage.provider` / `LOCKPIN_STORAGE_PROVIDER`). It never auto-selects or falls back between engines.

- **DecentDB (`decentdb`):** Embedded single-node database stored as a `.ddb` file with an exclusive `<path>.lock` OS `flock` lock and optional XChaCha20-Poly1305 transparent data encryption (`storage.decentdb.encrypt`). Best for single-host homelab and standalone deployments.
- **PostgreSQL (`postgres`):** External/shared database via `pgx/v5`. Required for multi-replica deployments and environments where you prefer centralized database management.

## Source Build Prerequisites

If you build LockPin from source instead of downloading a release tarball or container image:

- **Go `1.27.5` or newer** (matches root `go.mod`).
- **Node.js `24` or newer** and `npm` (required to rebuild the embedded SPA in `ui/`).
- **C toolchain and `libdecentdb.so` (`v3.3.0`)** only for dual-engine builds. Pass `DECENTDB_LIB_DIR=/path/to/dir` if `libdecentdb.so` is not installed in `/usr/local/lib`, or use `make build-postgres-only` for a pure-Go static binary.

{{< cards >}}
  {{< card link="installation" title="Installation" subtitle="Prebuilt releases, GHCR container image, and source builds." icon="download" >}}
  {{< card link="quickstart" title="Quickstart" subtitle="Start a local DecentDB instance and enroll the first admin account." icon="play" >}}
{{< /cards >}}
