---
title: Installation
weight: 1
---

Choose the installation method that matches your environment.

{{< tabs >}}

{{< tab name="Prebuilt Releases" >}}
Download signed-checksum tarballs (`linux/amd64` and `linux/arm64`) from [GitHub Releases](https://github.com/sphildreth/lockpin/releases). Each release publishes:

- `lockpin_<version>_linux_<arch>.tar.gz` — Dual-engine binary (DecentDB + PostgreSQL) with `lib/libdecentdb.so` and `$ORIGIN/../lib` rpath.
- `lockpin_<version>_linux_<arch>_postgres-only.tar.gz` — Static pure-Go PostgreSQL-only binary (`CGO_ENABLED=0`, no `libdecentdb.so`).
- `SHA256SUMS` — SHA-256 checksums for every tarball.

Each archive also contains `lockpin.example.yaml`, `lockpin.service`, `LICENSE`, and `THIRD_PARTY_NOTICES`.

```sh
# Replace VERSION and ARCH (amd64 or arm64)
VERSION="v1.2.0"
ARCH="amd64"

curl -fsSLO "https://github.com/sphildreth/lockpin/releases/download/${VERSION}/lockpin_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/sphildreth/lockpin/releases/download/${VERSION}/SHA256SUMS"
grep "lockpin_${VERSION}_linux_${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -

sudo mkdir -p /opt/lockpin
sudo tar -xzf "lockpin_${VERSION}_linux_${ARCH}.tar.gz" -C /opt/lockpin
sudo ln -sf /opt/lockpin/bin/lockpin /usr/local/bin/lockpin

lockpin version
```

{{< callout type="info" >}}
Keep `bin/lockpin` and `lib/libdecentdb.so` in the same directory layout when installing the dual-engine archive, because the binary uses `$ORIGIN/../lib` to locate `libdecentdb.so`. For the `postgres-only` tarball, you can place `bin/lockpin` anywhere on `PATH`.
{{< /callout >}}
{{< /tab >}}

{{< tab name="Container Image" >}}
Multi-arch (`linux/amd64`, `linux/arm64`) dual-engine container images are published to GitHub Container Registry on release tags (`v*`) using `Dockerfile.release` (`gcr.io/distroless/cc-debian13:nonroot`, running as `nonroot:nonroot`, exposing port `8080`, entrypoint `["/usr/local/bin/lockpin", "serve"]`):

```sh
docker pull ghcr.io/sphildreth/lockpin:latest
docker run --rm ghcr.io/sphildreth/lockpin:latest version
```

To build a local PostgreSQL-only container image from source using the repository's `Dockerfile` (`BUILD_TAGS=nodecentdb`, `CGO_ENABLED=0`, `gcr.io/distroless/base-debian12:nonroot`):

```sh
docker build -t lockpin:local .
```

To verify available storage providers inside any binary or image, run `lockpin version`.
{{< /tab >}}

{{< tab name="Build from Source" >}}
Clone the repository and build using `Makefile`:

```sh
git clone https://github.com/sphildreth/lockpin.git
cd lockpin

# Install UI dependencies once before building
npm --prefix ui ci
```

**Dual-engine build (DecentDB + PostgreSQL + embedded SPA):**

```sh
make build
# If libdecentdb.so is not in /usr/local/lib:
DECENTDB_LIB_DIR=/path/to/dir make build
```

Output: `bin/lockpin`.

**Pure-Go PostgreSQL-only static build (no CGO or `libdecentdb.so` required):**

```sh
make build-postgres-only
```

Output: `bin/lockpin-postgres`.

Both targets run `ui-build` (`cd ui && npm run typecheck && npm run build`) first so the embedded SPA in `internal/web/dist/` is up to date.
{{< /tab >}}

{{< /tabs >}}
