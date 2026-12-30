---
title: Storage
weight: 1
---

LockPin supports two storage backends selected explicitly with `storage.provider` (`LOCKPIN_STORAGE_PROVIDER`). It **never** auto-selects a backend, never auto-bootstraps during `lockpin serve`, and never falls back from one engine to the other.

The canonical database schema is **version 6** (`LatestSchemaVersion = 6`) across both engines.

## DecentDB (Embedded Single-Node)

DecentDB stores the database in a single `.ddb` file with zero external database servers to run.

```yaml
storage:
  provider: "decentdb"
  decentdb:
    path: "/var/lib/lockpin/lockpin.ddb"
    encrypt: false
```

### Locking

Opening a DecentDB volume acquires an exclusive OS `flock` on `<path>.lock`. This prevents two processes (such as a second `lockpin serve` or an offline `lockpin backup`) from corrupting the same database file simultaneously.

- DecentDB requires a dedicated `0700` parent directory; the database, WAL, coordination, lock, and backup files are kept `0600`. Opening refuses group/world-writable or shared system directories instead of changing their permissions. `lockpin doctor` verifies directory/file modes before opening storage.
- Always stop `lockpin serve` before running offline `lockpin backup`.
- For **online** backups while `lockpin serve` is running, use `POST /api/v1/admin/backup` (or **Admin → Overview → Download Backup**).
- Out-of-band `lockpin lockdown` commands communicate over the `0600` Unix control socket (`<decentdb_dir>/lockpin.ctl.sock` by default) so they never contend with the `flock` lock.

### Transparent Data Encryption (TDE)

Set `storage.decentdb.encrypt: true` (or `LOCKPIN_DECENTDB_ENCRYPT=true`) to enable DecentDB XChaCha20-Poly1305 encryption at rest. The encryption key is deterministically derived from LockPin's master key via HKDF-SHA256 (`lockpin-decentdb-tde-v1`).

{{< callout type="warning" >}}
If you enable `storage.decentdb.encrypt`, losing the master key renders the entire database unrecoverable. Store backed-up copies of the master key separately from database backups.
{{< /callout >}}

## PostgreSQL (Shared / Multi-Replica)

Use PostgreSQL (`pgx/v5`) for multi-replica deployments or when managing LockPin alongside existing PostgreSQL infrastructure.

```yaml
storage:
  provider: "postgres"
  postgres:
    dsn_file: "/run/secrets/lockpin_pg_dsn"
    max_open_conns: 15
```

- Provide the connection string in `storage.postgres.dsn_file` (recommended) or `LOCKPIN_POSTGRES_DSN`.
- `max_open_conns` defaults to `15` and must be positive.
- Both dual-engine and `postgres-only` (`-tags nodecentdb`, `CGO_ENABLED=0`) builds support PostgreSQL.
- Multi-replica deployments automatically refresh signing key caches and synchronize `auth_lockdown_mode` and persistent account lockouts through PostgreSQL.

## Schema Migrations

When upgrading LockPin to a release with a newer schema version, run `lockpin migrate` before starting the new binary:

```sh
lockpin migrate --config /etc/lockpin/lockpin.yaml
```

`lockpin migrate` is idempotent and prints the previous and resulting schema versions. `lockpin serve` fails closed if the schema is missing or does not match the version expected by the binary. Schema v6 revokes legacy pre-session-bound authorization codes and refresh grants (empty `session_id`) so upgraded deployments cannot leave unbound bearer tokens usable after logout.
