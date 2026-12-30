---
title: Production Deployment
weight: 1
---

Run LockPin behind a TLS-terminating reverse proxy with an exact `https://` issuer, restricted secret file permissions, and an explicit `trusted_proxies` allowlist.

## Production Readiness Checklist

- [ ] `issuer` uses `https://` with no trailing slash and matches the public origin users visit in the browser.
- [ ] `--dev-insecure-localhost` and `LOCKPIN_DEV_INSECURE_LOCALHOST` are **not** set.
- [ ] `LOCKPIN_EMERGENCY_LIFT_ON_BOOT` and `--lift-lockdown-on-boot` are **not** set.
- [ ] `security.master_key_file` (and `notifications.telegram.bot_token_file`, if enabled) has permissions `0600` or `0400` owned by the `lockpin` service user.
- [ ] `trusted_proxies` lists only actual reverse-proxy IPs or small CIDRs (IPv4 `/24`-`/32`, IPv6 `/64`-`/128`; no empty list, no wildcards/overly broad prefixes, no client networks).
- [ ] DecentDB parent directory and control-socket parent directory are dedicated `0700` directories not shared with other services.
- [ ] Database is initialized via `lockpin bootstrap` and verified with `lockpin doctor --strict`.
- [ ] Master key is backed up separately from database backups.
- [ ] Break-glass local admin access remains available on relying parties such as Proxmox (`root@pam`) and Vaultwarden (`SSO_ONLY=false`).

## Systemd Deployment

LockPin ships with a hardened systemd unit file ([`lockpin.service`](https://github.com/sphildreth/lockpin/blob/main/lockpin.service)).

### 1. Create service user and directories

```sh
sudo useradd --system --home-dir /var/lib/lockpin --shell /usr/sbin/nologin lockpin
sudo mkdir -p /etc/lockpin /var/lib/lockpin /run/secrets
sudo chown lockpin:lockpin /var/lib/lockpin
sudo chmod 0750 /var/lib/lockpin
```

### 2. Install configuration and master key

```sh
sudo install -m 0640 -o root -g lockpin lockpin.example.yaml /etc/lockpin/lockpin.yaml
sudo -u lockpin lockpin keygen --out /run/secrets/lockpin_master.key
sudo chmod 0600 /run/secrets/lockpin_master.key
```

Edit `/etc/lockpin/lockpin.yaml` with your `issuer`, `trusted_proxies`, and `storage` settings.

### 3. Bootstrap and verify

```sh
sudo -u lockpin lockpin bootstrap --config /etc/lockpin/lockpin.yaml
sudo -u lockpin lockpin doctor --strict --config /etc/lockpin/lockpin.yaml
```

Complete the printed `/enroll?token=...` URL after starting the service (or immediately once the reverse proxy is routing traffic to port `8080`).

### 4. Install and start `lockpin.service`

```ini
[Unit]
Description=LockPin OpenID Connect Identity Provider & Portal
Documentation=https://github.com/sphildreth/lockpin
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lockpin
Group=lockpin
ExecStart=/usr/local/bin/lockpin serve --config /etc/lockpin/lockpin.yaml
Restart=on-failure
RestartSec=5s

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadWritePaths=/var/lib/lockpin
ReadOnlyPaths=/etc/lockpin /run/secrets

[Install]
WantedBy=multi-user.target
```

```sh
sudo cp lockpin.service /etc/systemd/system/lockpin.service
sudo systemctl daemon-reload
sudo systemctl enable --now lockpin
sudo systemctl status lockpin
```

## Docker Compose Deployment

The release image (`ghcr.io/sphildreth/lockpin:latest`) runs as `nonroot:nonroot` (`uid 65532`) on `gcr.io/distroless/cc-debian13:nonroot`, exposes port `8080`, and sets `ENTRYPOINT ["/usr/local/bin/lockpin", "serve"]`.

{{< tabs >}}

{{< tab name="DecentDB (Single-Node)" >}}
```yaml
services:
  lockpin:
    image: ghcr.io/sphildreth/lockpin:latest
    container_name: lockpin
    restart: unless-stopped
    command: ["--config", "/etc/lockpin/lockpin.yaml"]
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./lockpin.yaml:/etc/lockpin/lockpin.yaml:ro
      - ./data:/var/lib/lockpin
      - ./secrets/lockpin_master.key:/run/secrets/lockpin_master.key:ro
```

Generate the master key and bootstrap once before starting the service:

```sh
mkdir -p ./data ./secrets
# Ensure uid 65532 (distroless nonroot) owns ./data and can read the 0600/0400 key file
docker run --rm -v "$PWD/secrets:/secrets" ghcr.io/sphildreth/lockpin:latest \
  keygen --out /secrets/lockpin_master.key

docker run --rm \
  -v "$PWD/lockpin.yaml:/etc/lockpin/lockpin.yaml:ro" \
  -v "$PWD/data:/var/lib/lockpin" \
  -v "$PWD/secrets/lockpin_master.key:/run/secrets/lockpin_master.key:ro" \
  ghcr.io/sphildreth/lockpin:latest \
  bootstrap --config /etc/lockpin/lockpin.yaml

docker compose up -d
```
{{< /tab >}}

{{< tab name="PostgreSQL (Shared / Multi-Replica)" >}}
```yaml
services:
  postgres:
    image: postgres:18-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: lockpin
      POSTGRES_USER: lockpin
      POSTGRES_PASSWORD: change-me-strong-password
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U lockpin -d lockpin"]
      interval: 5s
      timeout: 5s
      retries: 10

  lockpin:
    image: ghcr.io/sphildreth/lockpin:latest
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    command: ["--config", "/etc/lockpin/lockpin.yaml"]
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      LOCKPIN_STORAGE_PROVIDER: "postgres"
      LOCKPIN_POSTGRES_DSN: "postgres://lockpin:change-me-strong-password@postgres:5432/lockpin?sslmode=disable"
    volumes:
      - ./lockpin.yaml:/etc/lockpin/lockpin.yaml:ro
      - ./secrets/lockpin_master.key:/run/secrets/lockpin_master.key:ro

volumes:
  pgdata:
```

Run `bootstrap` once with the same environment/mounts before `docker compose up -d`.
{{< /tab >}}

{{< /tabs >}}

{{< callout type="info" >}}
Bind the published port to `127.0.0.1:8080:8080` (or an internal Docker network) so clients must pass through your TLS-terminating reverse proxy. Do not expose plaintext port `8080` directly to the internet.
{{< /callout >}}
