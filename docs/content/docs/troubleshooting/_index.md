---
title: Troubleshooting
weight: 60
---

Common failure modes derived directly from LockPin's startup checks, validation rules, and runtime error paths.

## `issuer ... must use https scheme`

**Cause:** `issuer` uses `http://` without `--dev-insecure-localhost` (or uses a non-loopback hostname with `http://`).

**Fix:**
- In production, configure an `https://` issuer without a trailing slash (e.g., `https://auth.lab.example.com`) behind a TLS-terminating reverse proxy.
- In local development, use `http://localhost:8080` and pass `--dev-insecure-localhost`.

## `issuer ... must not have a trailing slash`

**Cause:** `issuer` ends with `/` (e.g., `https://auth.lab.example.com/`).

**Fix:** Remove the trailing slash (`https://auth.lab.example.com`).

## WebAuthn / Passkey Fails on `http://127.0.0.1`

**Cause:** Browsers require a domain hostname (`localhost`) rather than a raw IP address for WebAuthn `RPID` validation.

**Fix:** Use `LOCKPIN_ISSUER="http://localhost:8080"` for local development instead of `127.0.0.1`.

## Master Key or Telegram Token Permission Error

**Cause:** `security.master_key_file` or `notifications.telegram.bot_token_file` has group or world read/write/execute bits set.

**Fix:** Restrict permissions to `0600` or `0400` and ensure the `lockpin` service user owns or can read the file:

```sh
sudo chmod 0600 /run/secrets/lockpin_master.key
sudo chown lockpin:lockpin /run/secrets/lockpin_master.key
```

## `signing key verification failed (check master key)`

**Cause:** The configured master key does not match the key used when the database was bootstrapped, or the key file was modified/replaced.

**Fix:**
- Restore the original `master_key_file` matching this database.
- If `storage.decentdb.encrypt` is enabled, ensure the same master key is supplied to `serve`, `migrate`, `doctor`, and `verify-backup`.

## DecentDB Volume Locked (`ErrVolumeLocked`)

**Cause:** Another process holds the exclusive `<path>.lock` OS `flock` — typically a running `lockpin serve` instance when you run offline `lockpin backup` or a second `lockpin serve`.

**Fix:**
- For backups while running, use **Admin → Overview → Download Backup** (`POST /api/v1/admin/backup`), or stop `lockpin serve` before running `lockpin backup`.
- For Emergency Lockdown operations while running, ensure `control_socket` (default `<decentdb_dir>/lockpin.ctl.sock`) is accessible to the user running `lockpin lockdown`.

## `lockpin serve` Fails on Empty or Missing Database

**Cause:** LockPin intentionally fails closed and never auto-bootstraps during `serve`.

**Fix:** Run `lockpin bootstrap --config /etc/lockpin/lockpin.yaml` once on a new database, or `lockpin migrate --config /etc/lockpin/lockpin.yaml` when upgrading an existing database.

## Forward Auth Returns `403 untrusted proxy`

**Cause:** `trusted_proxies` is configured, and the TCP peer IP calling `GET /auth/forward` is outside the listed CIDRs.

**Fix:** Add the reverse proxy's source IP/CIDR (e.g., `127.0.0.1/32` or a dedicated `/24`) to `trusted_proxies` / `LOCKPIN_TRUSTED_PROXIES` and restart LockPin. Wildcards and prefixes wider than IPv4 `/24` or IPv6 `/64` are rejected; listing client networks allows XFF spoofing.

## `503 Service Temporarily Unavailable` on `/login`, `/oidc/token`, or `/auth/forward`

**Cause:** Emergency Lockdown (`auth_lockdown_mode`) is set to `freeze` or `evacuate`.

**Fix:** Inspect the active lockdown state and lift it out-of-band:

```sh
lockpin lockdown status --config /etc/lockpin/lockpin.yaml
lockpin lockdown lift --reason "Incident resolved" --config /etc/lockpin/lockpin.yaml
```

If you cannot run `lockpin lockdown` directly (for example, in a restricted container platform), start once with `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true` (or `--lift-lockdown-on-boot`), verify recovery, and then remove the override immediately.

## `lockpin doctor --strict` Reports Degraded Posture

Each warning maps directly to a `Degraded` indicator on `/about`:

| Warning | Resolution |
| :--- | :--- |
| `transport/cookies/WebAuthn degraded` | Configure an `https://` issuer and remove `--dev-insecure-localhost` / `LOCKPIN_DEV_INSECURE_LOCALHOST`. |
| `proxy trust degraded: trusted_proxies is empty` | Set `trusted_proxies` to explicit reverse-proxy IPs/CIDRs (e.g., `127.0.0.1/32`). |
| `proxy trust degraded: trusted_proxies contains an overly broad CIDR` | Replace wildcard/broad ranges with explicit reverse-proxy IPs or IPv4 `/24`-`/32` / IPv6 `/64`-`/128` prefixes. |
| `password KDF degraded` | Ensure Argon2id parameters meet or exceed `m=65536, t=3, p=2`. |
| `mandatory PKCE degraded` | Enable `require_pkce` on the listed confidential OIDC client(s) in **Admin → Applications** if the relying party supports `S256` PKCE. |

## `RS256` Preset or Client Fails

**Cause:** `RS256` is disabled by default (`security.enable_legacy_rs256: false`).

**Fix:** Set `security.enable_legacy_rs256: true` (or `LOCKPIN_ENABLE_LEGACY_RS256=true` / `ENABLE_LEGACY_RS256=true`), restart LockPin, and rotate/generate signing keys if needed.
