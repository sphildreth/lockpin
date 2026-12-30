---
title: CLI Reference
weight: 40
---

Running `lockpin` with no arguments prints full help for every command, flag, example, and shared `LOCKPIN_*` environment variable, then exits `0`. Every subcommand supports `-h` / `--help`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or help text printed). |
| `1` | Runtime, configuration validation, storage, key, or `doctor --strict` error. |
| `2` | CLI usage, unknown command, unknown flag, or unexpected positional argument. |

## Shared Configuration Flags

All config-loading commands (`bootstrap`, `serve`, `migrate`, `doctor`, `lockdown`, `backup`, `verify-backup`) accept:

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | bool | `false` | Allow `http://` loopback issuer (`localhost`, `127.0.0.1`, `::1`) for local development only. |

## Command Overview

| Command | Summary |
| :--- | :--- |
| `bootstrap` | Initialize an empty database and print a one-time admin enrollment URL |
| `serve` | Run the LockPin HTTP server, outbox worker, lockdown poller, and control socket |
| `migrate` | Apply pending forward database schema migrations idempotently |
| `doctor` | Validate config, key permissions, storage, and Security & Trust posture |
| `backup` | Create an offline consistent DecentDB backup or verify `pg_dump` for PostgreSQL |
| `verify-backup` | Verify backup integrity and master-key signing key decryption |
| `keygen` | Generate a 32-byte (64-char hex) master encryption key |
| `notices` | Print embedded, version-redacted third-party FOSS license notices |
| `version` | Print version, Go runtime, OS/arch, and compiled storage providers |
| `lockdown` | Inspect, engage, or lift Emergency Lockdown (Deadbolt Mode) out-of-band |
| `admin` | Alias namespace providing `lockpin admin lockdown ...` |
| `help` | Show general help or detailed help for a single command |

---

## `bootstrap`

Acquires the storage lock, verifies the database is uninitialized, creates the canonical Schema v6 tables, generates master-key-encrypted `EdDSA` and `ES256` signing keys (plus `RS256` only when `security.enable_legacy_rs256` / `ENABLE_LEGACY_RS256` is enabled), creates a single-use 15-minute admin enrollment token, and prints the enrollment URL to stdout. Fails closed if the database is already initialized.

**Flags:** Shared config flags (`--config`, `--dev-insecure-localhost`).

```sh
lockpin bootstrap --config /etc/lockpin/lockpin.yaml
lockpin bootstrap --dev-insecure-localhost
```

## `serve`

Verifies storage is bootstrapped and schema version matches, confirms active signing keys decrypt with the master key, starts the transactional outbox worker, `1s` lockdown poller, and `0600` local Unix control socket, and serves HTTP with graceful `SIGINT`/`SIGTERM` shutdown. Fails closed if storage is missing, empty, locked, unreachable, or fails key decryption.

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | bool | `false` | Allow `http://localhost` issuer for local development only. |
| `--lift-lockdown-on-boot` | bool | `false` | Lift any active `freeze`/`evacuate` lockdown during startup (same as `LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true`). |

```sh
lockpin serve --config /etc/lockpin/lockpin.yaml
lockpin serve --lift-lockdown-on-boot --config /etc/lockpin/lockpin.yaml
lockpin serve --dev-insecure-localhost
```

## `migrate`

Opens the configured storage provider and applies any pending forward schema migrations idempotently up to the version expected by this binary (Schema v6). Prints the previous and current schema versions.

**Flags:** Shared config flags (`--config`, `--dev-insecure-localhost`).

```sh
lockpin migrate --config /etc/lockpin/lockpin.yaml
```

## `doctor`

Runs non-destructive readiness and Security & Trust posture diagnostics:

- Validates configuration and HTTPS issuer alignment.
- Verifies `master_key_file` permissions (`0600` or `0400`).
- Verifies `notifications.telegram.bot_token_file` permissions and token resolution when Telegram alerts are enabled.
- Verifies DecentDB dedicated directory (`0700`) and database/sidecar file (`0600`) permissions before opening storage (failing closed on group/world-writable directories or overly permissive files), storage connectivity, TDE status (if enabled), and schema version.
- Confirms active signing keys decrypt cleanly.
- Checks every runtime condition that can surface as `Degraded` on `/about`:
  - HTTPS transport, HSTS, `__Host-` / `Secure` cookies, and WebAuthn origin binding.
  - Explicit `trusted_proxies` allowlist containing only reverse-proxy IPs or small prefixes (IPv4 /24-/32, IPv6 /64-/128; wildcards and wider super-nets are rejected).
  - Argon2id baseline (`m>=65536, t>=3, p>=2`).
  - Mandatory `S256` PKCE across all enabled OIDC clients.

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | bool | `false` | Allow `http://localhost` issuer for local development only. |
| `--strict` | bool | `false` | Exit non-zero if any Security & Trust posture check is degraded. |

```sh
lockpin doctor --config /etc/lockpin/lockpin.yaml
lockpin doctor --strict --config /etc/lockpin/lockpin.yaml
lockpin doctor --dev-insecure-localhost
```

## `backup`

For **`decentdb`**, acquires the exclusive volume lock, checkpoints the WAL, and writes a consistent snapshot using DecentDB's `SaveAs` API. Stop `lockpin serve` first, or trigger an online backup via `POST /api/v1/admin/backup` (**Admin → Overview**).

For **`postgres`**, checks whether `pg_dump` is available on `PATH` and prints the recommended custom-format `pg_dump` command.

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | bool | `false` | Allow `http://localhost` issuer for local development only. |
| `--out` | string | `""` | Destination backup file path (required for `decentdb`). |

```sh
lockpin backup --config /etc/lockpin/lockpin.yaml --out /var/backups/lockpin.ddb
lockpin backup --config /etc/lockpin/lockpin.yaml --out /var/backups/lockpin.pgdump
```

## `verify-backup`

Opens the specified DecentDB backup file (or the configured PostgreSQL database), verifies schema initialization, and confirms active signing keys decrypt cleanly with the configured master key.

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | bool | `false` | Allow `http://localhost` issuer for local development only. |
| `--file` | string | `""` | Backup file path to verify (required for `decentdb`). |

```sh
lockpin verify-backup --config /etc/lockpin/lockpin.yaml --file /var/backups/lockpin.ddb
```

## `keygen`

Generates 32 cryptographically random bytes encoded as lowercase hex (64 characters) suitable for `LOCKPIN_MASTER_KEY_FILE` / `security.master_key_file`. When `--out` is specified, creates the file with mode `0600` and refuses to overwrite an existing file unless `--force` is passed.

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--out` | string | `""` | Write generated key to path with mode `0600` (default: stdout). |
| `--force` | bool | `false` | Overwrite an existing file at `--out`. |

```sh
lockpin keygen
lockpin keygen --out /run/secrets/lockpin_master.key
```

## `notices`

Prints the embedded third-party FOSS license attribution archive for all compiled Go modules and frontend npm packages (identical to `GET /notices`, with exact versions and commit hashes redacted).

```sh
lockpin notices
lockpin notices > THIRD_PARTY_NOTICES.txt
```

## `version`

Prints LockPin's version string, Go runtime version, OS/arch, and compiled storage providers (`decentdb, postgres` for dual-engine builds, or `postgres` for `-tags nodecentdb`).

**Flags:**

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--short` | bool | `false` | Print only `lockpin <version>`. |

```sh
lockpin version
lockpin version --short
```

## `lockdown` (and `admin lockdown`)

Out-of-band Emergency Lockdown ("Deadbolt Mode") escape hatch operating via the running daemon's `0600` local Unix control socket or directly against the configured database (never requires HTTP/OIDC). Also available as `lockpin admin lockdown ...`.

**Subcommands:**

| Subcommand | Description |
| :--- | :--- |
| `status` | Print `auth_lockdown_mode`, timestamp, actor, source, reason, active session/grant counts, active KIDs, and boot-override warning. Supports `--json`. |
| `lift` | Restore `normal` operating mode (idempotent). |
| `freeze` | Engage Level 1 Auth Freeze. Optional `--revoke-sessions` also revokes active sessions and refresh token families. |
| `evacuate` | Engage Level 2 Hard Evacuation (revokes all sessions/tokens, purges pending tx/auth codes, rotates signing keys, increments `evacuation_epoch`). Prompts for `EVACUATE` interactively, or requires `--yes` / `--confirm` non-interactively. |

**Flags:**

| Flag | Subcommand(s) | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--config` | all | string | `""` | Path to `lockpin.yaml` configuration file. |
| `--dev-insecure-localhost` | all | bool | `false` | Allow `http://localhost` issuer for local development only. |
| `--json` | `status` | bool | `false` | Output status as JSON. |
| `--reason` | `lift`, `freeze`, `evacuate` | string | *(default per subcommand)* | Incident or recovery reason recorded in audit logs. |
| `--revoke-sessions` | `freeze` | bool | `false` | Also revoke active browser sessions and refresh grants. |
| `--yes`, `--confirm` | `evacuate` | bool | `false` | Confirm destructive Level 2 evacuation non-interactively. |

```sh
lockpin lockdown status --config /etc/lockpin/lockpin.yaml
lockpin lockdown status --json --config /etc/lockpin/lockpin.yaml
lockpin lockdown freeze --reason "Investigating alert" --config /etc/lockpin/lockpin.yaml
lockpin lockdown evacuate --reason "Key compromise" --yes --config /etc/lockpin/lockpin.yaml
lockpin lockdown lift --reason "Incident resolved" --config /etc/lockpin/lockpin.yaml
```

## `help`

```sh
lockpin help
lockpin help serve
```
