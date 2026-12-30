# AGENTS.md

Guidance for coding agents working in the LockPin repository. Read this before
making changes. Human contributors should follow the same rules.

## Project summary

LockPin (`lockpin`) is an Apache-2.0 licensed, self-hosted OpenID Connect
(OIDC) Identity Provider, application portal, and reverse-proxy forward-auth
service written in Go with an embedded React + TypeScript + Mantine (Vite) SPA
and explicit storage selection between **DecentDB** (embedded single-node) and
**PostgreSQL** (shared/external).

Authoritative specifications live in `design/PROD.md` and `design/SPEC.md`.
When implementation and documentation diverge, resolve the ambiguity in favor
of `design/SPEC.md`, simplicity, explicit error handling, and
security-by-default — and update the spec to match any intentional change.

## Versioning policy

LockPin follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
(SemVer) because it exposes public APIs, protocol endpoints, CLI commands, and
configuration contracts (`/api/v1/*`, `/oidc/*`, `/.well-known/*`,
`/auth/forward`, `lockpin` subcommands, and `lockpin.yaml` / `LOCKPIN_*`).

- **MAJOR** (`X.0.0`): Incompatible changes to `/api/v1/*`, OIDC/token claims
  or protocol behavior, Forward Auth headers, CLI flags/exit codes, database
  schema without automatic forward migration, or configuration keys.
- **MINOR** (`x.Y.0`): Backwards-compatible new capabilities, endpoints,
  application presets, CLI subcommands, or optional configuration fields.
- **PATCH** (`x.y.Z`): Backwards-compatible bug fixes, security patches,
  dependency refreshes, and documentation/build corrections.

Release tags (`vX.Y.Z`, or `vX.Y.Z-rc.N` for pre-releases) drive
`.github/workflows/release.yml`, which injects `main.version` at build time.

## Non-negotiable rules

1. **No time estimates.** Do not provide calendar, sprint, week, month, or
   duration estimates. Track work by completed capabilities and acceptance
   criteria only. Do not add time estimates to documentation, comments,
   commits, issues, or PRs.

2. **100% OSI-approved FOSS only.** License all original files under
   `Apache-2.0` (`SPDX-License-Identifier: Apache-2.0`). Use only the approved
   dependency stack documented in `design/SPEC.md`. Do not pull in unreviewed
   dependencies, ORMs, reflection DI frameworks, or non-FOSS fonts/assets. Keep
   `./scripts/generate-notices.sh` green.

3. **Single binary and embedded SPA.** Build the React + TypeScript + Mantine
   UI into `internal/web/dist/` with Vite and embed it via `go:embed`. No SSR
   templates and no runtime Node.js server. Keep `/admin/*` routes lazy-loaded
   so `/login` stays fast and minimal.

4. **Strict package and storage boundaries.**
   - Keep `database/sql` and driver imports strictly inside
     `internal/storage/decentdb` and `internal/storage/postgres`.
   - Use small, outcome-oriented interfaces near their consumers — no generic
     per-table CRUD repositories or query builders.
   - Never perform network I/O inside a database transaction.
   - Keep third-party OIDC types (`github.com/zitadel/oidc/v3`) isolated
     inside `internal/oidc`.

5. **Fail-closed startup, bootstrap, and locking.**
   - `lockpin serve` must fail closed if storage is missing, uninitialized,
     locked, unreachable, or fails signing-key decryption. Never
     auto-bootstrap during `serve` and never fall back between storage engines.
   - Schema initialization and the one-time bootstrap admin invitation happen
     exclusively via `lockpin bootstrap`.
   - Maintain the exclusive OS `flock` on DecentDB volumes and keep pure-Go
     `-tags nodecentdb` builds compiling and passing tests.

6. **Cryptography and browser/OIDC/proxy security invariants.**
   - Load the master key from `LOCKPIN_MASTER_KEY_FILE` / config; never log or
     expose secrets in APIs or the UI.
   - Use HKDF-SHA256 subkeys and AES-256-GCM with row-bound AAD for stored
     secrets; hash passwords with Argon2id and high-entropy tokens with SHA-256.
   - Validate OIDC `client_id` and exact `redirect_uri` in Go before any
     browser UI flow. Keep `__Host-` `HttpOnly` `SameSite=Lax` cookies on HTTPS
     and enforce `Sec-Fetch-Site` + `X-LockPin-CSRF` on mutating `/api/v1/*`
     routes.
   - Honor `Forwarded` / `X-Forwarded-*` only from configured `trusted_proxies`
     CIDRs, strip client `X-LockPin-*` headers on `/auth/forward`, and maintain
     strict CSP (`form-action 'self'`).
   - Only declared SPA routes may serve `index.html`. Unknown `/api/v1/*`,
     `/oidc/*`, `/.well-known/*`, `/auth/forward`, and static asset paths must
     return native HTTP `4xx`/`5xx` responses.

## Local build prerequisites (`libdecentdb.so`)

`github.com/sphildreth/decentdb/bindings/go/decentdb-go/v3` is pinned to a tagged
module version in `go.mod`/`go.sum` (no sibling Go checkout required). The
default dual-engine build still links `libdecentdb.so` via CGO; if
`libdecentdb.so` is not installed in `/usr/local/lib`, pass
`DECENTDB_LIB_DIR=/path/to/dir` (or `CGO_LDFLAGS`) for dual-engine builds, or
build and test the pure-Go PostgreSQL-only variant with `-tags nodecentdb`
(`CGO_ENABLED=0`) / `make build-postgres-only`.

## Common commands

```sh
make prechecks                                          # Full fail-fast quality gate
make prechecks-quick                                    # Fast static, vet, and UI typecheck gates
./scripts/do-prechecks.py --install-hook                # Install git pre-commit hook (optional)
make build                                              # Build embedded SPA + dual-engine binary
make build-postgres-only                                # Build embedded SPA + pure-Go Postgres binary
make ui-build                                           # Typecheck and rebuild internal/web/dist/
LOCKPIN_TEST_POSTGRES_DSN="postgres://..." ./scripts/do-prechecks.py --postgres
./bin/lockpin bootstrap --dev-insecure-localhost        # Explicit local DB init + admin invite URL
```

## Quality gates and testing expectations

- Run `./scripts/do-prechecks.py` (or `make prechecks`) as the final gate
  before finishing work or opening a PR (targeted `go test` runs are fine
  during iteration). It runs fail-fast across static checks, SPDX headers,
  `gofmt`, `go vet` (default and `nodecentdb`), UI typecheck/build, embedded
  SPA asset integrity, FOSS license audit, Go builds (default and
  `nodecentdb`), `go test -race -count=1 ./...`, and `CGO_ENABLED=0 go test
  -tags nodecentdb -count=1 ./...`. Run `./scripts/do-prechecks.py --install-hook`
  to wire it to git `pre-commit` automatically.
- Use `./scripts/do-prechecks.py --quick` (`make prechecks-quick`) for fast
  iteration, and pass `--postgres` (with `LOCKPIN_TEST_POSTGRES_DSN`) when
  modifying storage providers or SQL migrations.
- Add or update tests alongside every behavior change. Storage changes must
  pass `internal/storage/contracttest` on both `decentdb` and `postgres`.
- Tests that require DecentDB must `t.Skip("decentdb disabled in this build")`
  when `storage.ErrDecentDBDisabled` is returned (or `compiledProviders`
  contains `nodecentdb`) so `-tags nodecentdb` runs cleanly.
- Whenever files under `ui/` change, rebuild `internal/web/dist/` (`make
  ui-build`) so the embedded SPA committed in the repo stays in sync. CI
  enforces `git diff --exit-code -- internal/web/dist`.

## Go and frontend code expectations

- Add `// SPDX-License-Identifier: Apache-2.0` to new Go, Python, and shell
  source files (first 5 lines).
- Keep Go code `gofmt`-clean and `go vet`-clean under both default and
  `-tags nodecentdb` builds.
- Use idiomatic Go: `log/slog`, explicit constructor injection in
  `cmd/lockpin`, `context.Context` propagation, `errors.Is`/`errors.As`, and
  table-driven tests.
- Never leave stubbed `TODO` security checks (e.g., bypassing CSRF, PKCE,
  WebAuthn origin checks, or transaction locking).
- Keep TypeScript strict and `npm --prefix ui run typecheck` warning/error-free.

## Documentation and CHANGELOG expectations

- Keep `design/PROD.md`, `design/SPEC.md`, and `README.md` aligned with
  implemented behavior. Resolve spec-vs-code drift promptly.
- Do not add time estimates to documentation.
- Update `CHANGELOG.md` for notable changes, recorded by capability under
  `## [Unreleased]` in [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
  format (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).
  When cutting a release, move `## [Unreleased]` entries under the new SemVer
  section `## [X.Y.Z] - YYYY-MM-DD`.

## Dependency and license expectations

- Do not add unnecessary dependencies.
- New Go modules or npm packages must use OSI-approved licenses compatible with
  `Apache-2.0`.
- Run `./scripts/generate-notices.sh` (`make verify-foss`) whenever
  dependencies change to keep `THIRD_PARTY_NOTICES` and
  `internal/web/notices.txt` current.

## Git hygiene expectations

- Write concise commit messages matching repository style (e.g.,
  `feat(web): ...`, `fix(oidc): ...`, `docs: ...`).
- Do not commit unless explicitly asked.
- Stage only intended files. Never commit secrets, `*.key`, `.env`, `*.ddb*`,
  `bin/`, `data/`, or `ui/node_modules/`.
- Do not include time estimates in commit messages or PR descriptions.
