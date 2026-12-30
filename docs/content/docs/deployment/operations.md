---
title: Operations
weight: 3
---

Day-2 operational procedures for monitoring, backing up, upgrading, rotating keys, and responding to security incidents.

## Health & Readiness Endpoints

| Endpoint | Purpose | Success Response |
| :--- | :--- | :--- |
| `GET /healthz` | Liveness probe (available even during Emergency Lockdown) | `200 OK` `{"status":"ok"}` |
| `GET /readyz` | Readiness probe (pings the configured storage provider) | `200 OK` `{"status":"ready"}` (`503` if DB unreachable) |
| `GET /notices` | Embedded, version-redacted third-party FOSS license notices | `200 OK` `text/plain; charset=utf-8` |

## Backups & Verification

{{< tabs >}}

{{< tab name="DecentDB (Offline CLI)" >}}
Stop `lockpin serve` first so the exclusive `<path>.lock` volume lock is released, then run `backup` (checkpoints the WAL and calls DecentDB's `SaveAs` API) and `verify-backup`:

```sh
sudo systemctl stop lockpin

sudo -u lockpin lockpin backup \
  --config /etc/lockpin/lockpin.yaml \
  --out /var/backups/lockpin-$(date -u +%Y%m%dT%H%M%SZ).ddb

sudo -u lockpin lockpin verify-backup \
  --config /etc/lockpin/lockpin.yaml \
  --file /var/backups/lockpin-$(date -u +%Y%m%dT%H%M%SZ).ddb

sudo systemctl start lockpin
```
{{< /tab >}}

{{< tab name="DecentDB (Online Admin)" >}}
Trigger a consistent online backup while `lockpin serve` is running from **Admin → Overview → Download Backup**, or call `POST /api/v1/admin/backup` (requires an authenticated admin session with fresh sensitive MFA verification and `X-LockPin-CSRF` header).

Verify downloaded backup files offline with:

```sh
lockpin verify-backup \
  --config /etc/lockpin/lockpin.yaml \
  --file /path/to/downloaded-backup.ddb
```
{{< /tab >}}

{{< tab name="PostgreSQL" >}}
Use `pg_dump` in custom format (`lockpin backup` checks whether `pg_dump` is on `PATH` and prints the command):

```sh
pg_dump --format=custom --file=/var/backups/lockpin.pgdump "$LOCKPIN_POSTGRES_DSN"

# Verify active signing keys decrypt cleanly with the configured master key
lockpin verify-backup --config /etc/lockpin/lockpin.yaml
```
{{< /tab >}}

{{< /tabs >}}

{{< callout type="warning" >}}
Back up `security.master_key_file` separately from database backups. Without the matching master key, stored JWK private keys, TOTP secrets, and TDE-encrypted DecentDB files cannot be decrypted.
{{< /callout >}}

## Upgrades & Schema Migrations

1. Back up the database (see above).
2. Replace the `lockpin` binary (keep `lib/libdecentdb.so` paired for dual-engine releases) or pull the new container image tag.
3. Run idempotent forward migrations before starting the new binary:

```sh
sudo -u lockpin lockpin migrate --config /etc/lockpin/lockpin.yaml
```

4. Validate config and runtime security posture:

```sh
sudo -u lockpin lockpin doctor --strict --config /etc/lockpin/lockpin.yaml
```

5. Restart the service (`sudo systemctl restart lockpin` or `docker compose up -d`).

## Signing Key Rotation

Rotate active `EdDSA`, `ES256` (and opt-in `RS256`) signing keys from **Admin → Operations** (`POST /api/v1/admin/keys/rotate`).

- Rotated keys remain published in JWKS during the verification grace period so relying parties can validate previously issued tokens. LockPin serves JWKS with `Cache-Control: no-store, max-age=0`; external RPs that cache keys locally must refresh them or use short access-token TTLs.
- PostgreSQL multi-replica deployments automatically refresh signing key caches from storage.
- Level 2 Emergency Lockdown (`evacuate`) performs immediate hard rotation, removes pre-evacuation keys from `/.well-known/jwks.json` and `/oidc/jwks`, increments `evacuation_epoch`, and causes LockPin to reject pre-evacuation `le` tokens at its own endpoints. External relying parties that verify stateless JWTs locally cannot be force-revoked; they must refresh JWKS/use short TTLs or their own introspection policy.

## Two-Tier Security Posture (`/about`)

- **Tier 1 (Unauthenticated):** `GET /api/about/public` powers the minimal `"Security & Standards"` modal on `/login`, `/enroll`, `/consent`, and `/recover` without exposing versions, database engines, CIDRs, or client inventories.
- **Tier 2 (Authenticated `/about`):** `GET /api/about/posture` (`Cache-Control: no-store`, `Pragma: no-cache`) displays your active session posture and live runtime attestations (`Enforced` vs. `Degraded`).

Run `lockpin doctor --strict` in automation or after configuration changes to fail on any condition that surfaces as `Degraded` on `/about`.

## Emergency Lockdown ("Deadbolt Mode")

LockPin persists a two-stage `auth_lockdown_mode` (`normal`, `freeze`, `evacuate`), monotonic `generation`, and `evacuation_epoch` in storage, cached in memory with `1s` polling and exposed over a local `0600` Unix control socket (`<decentdb_dir>/lockpin.ctl.sock` by default on DecentDB, or `control_socket` / `LOCKPIN_CONTROL_SOCKET`). The socket parent directory must be a dedicated `0700` directory; peer credentials are verified via `SO_PEERCRED` on Linux, and socket-driven evacuations require server-side `confirm: "EVACUATE"`.

| Mode | Effect |
| :--- | :--- |
| `normal` | Standard operation. |
| `freeze` (Level 1) | Blocks `/login`, `/authorize`, `/token`, `/userinfo`, `/introspect`, `/auth/forward`, and `/api/v1/auth/*` with neutral `503` responses (`Retry-After: 300`, `Cache-Control: no-store`, `Pragma: no-cache`). Keeps `/healthz`, `/readyz`, `/notices`, discovery, logout, `no-store` JWKS, `/about`, and existing valid admin sessions on `/admin` available. |
| `evacuate` (Level 2) | Applies all Level 1 blocks, atomically rewrites the database under the lockdown advisory lock to revoke every browser session and refresh token family (including legacy unbound grants via migration v6), purges pending transactions and auth codes, rotates signing keys, increments `evacuation_epoch`, removes pre-evacuation keys from JWKS, and blocks `/api/v1/admin/*`. All in-flight auth mutations are fenced by the same advisory lock/state check. |

### Out-of-Band CLI Recovery

```sh
# Inspect status (add --json for machine-readable output)
lockpin lockdown status --config /etc/lockpin/lockpin.yaml

# Engage Level 1 Auth Freeze (optionally add --revoke-sessions)
lockpin lockdown freeze --reason "Investigating alert" --config /etc/lockpin/lockpin.yaml

# Engage Level 2 Hard Evacuation (non-interactive requires --yes or --confirm)
lockpin lockdown evacuate --reason "Key compromise" --yes --config /etc/lockpin/lockpin.yaml

# Restore normal operation (idempotent; also aliased as `lockpin admin lockdown lift`)
lockpin lockdown lift --reason "Incident resolved" --config /etc/lockpin/lockpin.yaml
```

### Container Boot Override Failsafe

For platforms where interactive `exec` access is restricted, set `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true` (or pass `lockpin serve --lift-lockdown-on-boot`) once to lift active lockdown during startup. Remove the override immediately after recovery; `/about` and `lockpin lockdown status` display a warning until it is unset.

## Logging & Audit Trail

- **Application logs:** Structured `log/slog` output configured via `logging.level` (`debug`, `info`, `warn`, `error`) and `logging.format` (`json` or `text`). Under systemd, view with `journalctl -u lockpin -f`.
- **Audit log:** Immutable transactional security events browsable, filterable, exportable, and purgeable in **Admin → Operations** (`GET /api/v1/admin/audit`, `GET /api/v1/admin/audit/export`, `DELETE /api/v1/admin/audit`).
