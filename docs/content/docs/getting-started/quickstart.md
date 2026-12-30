---
title: Quickstart
weight: 2
---

This guide shows the fastest path from zero to a running, verified single-node LockPin instance using embedded **DecentDB**.

{{< callout type="warning" >}}
Use `http://localhost:8080` and `--dev-insecure-localhost` **for local development only**. Use `localhost` (not a raw IP such as `127.0.0.1`) for `LOCKPIN_ISSUER` so WebAuthn `RPID` validation passes. In production, terminate TLS in front of LockPin and use an `https://` issuer without `--dev-insecure-localhost`.
{{< /callout >}}

{{% steps %}}

### Generate a master encryption key

Create a 32-byte (64-character hex) master key with strict `0600` file permissions. `lockpin keygen` refuses to overwrite an existing file unless `--force` is passed.

```sh
mkdir -p ./data
lockpin keygen --out ./data/master.key
```

### Set local environment variables

Configure LockPin to listen on loopback and store its DecentDB database in `./data/lockpin.ddb`:

```sh
export LOCKPIN_ISSUER="http://localhost:8080"
export LOCKPIN_LISTEN_ADDR="127.0.0.1:8080"
export LOCKPIN_STORAGE_PROVIDER="decentdb"
export LOCKPIN_DECENTDB_PATH="./data/lockpin.ddb"
export LOCKPIN_MASTER_KEY_FILE="./data/master.key"
```

### Bootstrap the database

Initialize the empty database, generate encrypted `EdDSA` and `ES256` signing keys, and print a single-use 15-minute admin enrollment link:

```sh
lockpin bootstrap --dev-insecure-localhost
```

Save the printed URL (`http://localhost:8080/enroll?token=...`). Running `bootstrap` again on an already-initialized database fails closed.

### Run readiness diagnostics

Verify configuration, key permissions, schema initialization, and signing-key decryption:

```sh
lockpin doctor --dev-insecure-localhost
```

In local dev mode, `doctor` prints expected `[WARN]` lines for non-HTTPS transport and empty `trusted_proxies`. Production deployments should pass `lockpin doctor --strict`.

### Start the server

```sh
lockpin serve --dev-insecure-localhost
```

### Enroll the first administrator and verify

1. Open the printed `/enroll?token=...` URL in your browser to create the first system administrator account.
2. Verify health, readiness, and OIDC discovery from another terminal:

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/.well-known/openid-configuration | head -n 20
```

3. Sign in at `http://localhost:8080/login`. From `/account`, enroll a passkey or TOTP factor, then open `/admin` to configure groups and applications.

{{% /steps %}}

## Next Steps

- Review [Configuration](../../configuration/) to create a `lockpin.yaml` file.
- Switch to [Production Deployment](../../deployment/production/) and [Reverse Proxy](../../deployment/reverse-proxy/) before exposing LockPin to a network.
