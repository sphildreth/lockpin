// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sphildreth/lockpin/internal/config"
)

// usageError marks CLI syntax / flag errors so main() exits with code 2.
type usageError struct {
	err error
}

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func newUsageErr(format string, args ...any) error {
	return usageError{err: fmt.Errorf(format, args...)}
}

type commandSpec struct {
	Name        string
	Summary     string
	Usage       string
	Description string
	Flags       func(fs *flag.FlagSet)
	Examples    []string
	EnvVars     []string
	Run         func(args []string, stdout, stderr io.Writer) error
}

var commonEnvVars = []string{
	"LOCKPIN_ISSUER                   Exact https:// issuer origin (no trailing slash)",
	"LOCKPIN_LISTEN_ADDR              HTTP bind address (default: 0.0.0.0:8080)",
	"LOCKPIN_TRUSTED_PROXIES          Comma-separated CIDRs/IPs trusted for X-Forwarded-*",
	"LOCKPIN_MASTER_KEY_FILE          Path to 32-byte raw or 64-char hex master key (0600)",
	"LOCKPIN_MASTER_KEY               Master key value (alternative to file)",
	"LOCKPIN_STORAGE_PROVIDER         Required: decentdb or postgres (never auto-switches)",
	"LOCKPIN_DECENTDB_PATH            Path to DecentDB .ddb file",
	"LOCKPIN_POSTGRES_DSN_FILE        Path to file containing PostgreSQL DSN",
	"LOCKPIN_POSTGRES_DSN             PostgreSQL DSN (alternative to file)",
	"LOCKPIN_LOG_LEVEL                debug | info | warn | error (default: info)",
	"LOCKPIN_LOG_FORMAT               json | text (default: json)",
	"LOCKPIN_TELEGRAM_ENABLED         true to enable Telegram security alert notifications",
	"LOCKPIN_TELEGRAM_BOT_TOKEN_FILE  Path to Telegram bot token file (0600 or 0400)",
	"LOCKPIN_TELEGRAM_CHAT_ID         Target Telegram user, group, or channel chat ID",
	"LOCKPIN_DEV_INSECURE_LOCALHOST   true to allow http://localhost issuer in dev",
}

func buildCommands() []commandSpec {
	return []commandSpec{
		{
			Name:    "bootstrap",
			Summary: "Initialize an empty database and print a one-time admin enrollment URL",
			Usage:   "lockpin bootstrap [flags]",
			Description: `Acquires the storage lock, verifies the database is uninitialized, creates the
canonical 16-table schema, generates master-key-encrypted EdDSA and ES256 signing
keys (plus RS256 only when security.enable_legacy_rs256 / ENABLE_LEGACY_RS256 is true),
keys, creates a single-use 15-minute admin enrollment token, and writes the
enrollment URL to stdout. Fails closed if the database is already initialized.`,
			Flags: addCommonConfigFlags,
			Examples: []string{
				"lockpin bootstrap --config /etc/lockpin/lockpin.yaml",
				"lockpin bootstrap --dev-insecure-localhost",
			},
			EnvVars: commonEnvVars,
			Run:     cmdBootstrap,
		},
		{
			Name:    "serve",
			Summary: "Run the LockPin HTTP server and transactional outbox worker",
			Usage:   "lockpin serve [flags]",
			Description: `Verifies that storage is already bootstrapped and schema version matches, checks
that the master key decrypts active signing keys (EdDSA/ES256, plus RS256 when opted in), starts the
background outbox dispatcher, and serves OIDC, Forward Auth, REST APIs, and the
embedded React + Mantine SPA with graceful SIGINT/SIGTERM shutdown. Fails closed
if the database is missing, empty, locked, or unreachable.`,
			Flags: func(fs *flag.FlagSet) {
				addCommonConfigFlags(fs)
				fs.Bool("lift-lockdown-on-boot", false, "lift any active freeze/evacuate lockdown on startup")
			},
			Examples: []string{
				"lockpin serve --config /etc/lockpin/lockpin.yaml",
				"lockpin serve --lift-lockdown-on-boot --config /etc/lockpin/lockpin.yaml",
				"lockpin serve --dev-insecure-localhost",
			},
			EnvVars: commonEnvVars,
			Run:     cmdServe,
		},
		{
			Name:    "migrate",
			Summary: "Apply pending forward database schema migrations idempotently",
			Usage:   "lockpin migrate [flags]",
			Description: `Opens the configured storage provider and applies any pending forward schema
migrations up to the version expected by this binary. Safe to run repeatedly;
prints the previous and current schema versions.`,
			Flags: addCommonConfigFlags,
			Examples: []string{
				"lockpin migrate --config /etc/lockpin/lockpin.yaml",
			},
			EnvVars: []string{
				"LOCKPIN_STORAGE_PROVIDER         Required: decentdb or postgres",
				"LOCKPIN_DECENTDB_PATH            Path to DecentDB .ddb file",
				"LOCKPIN_POSTGRES_DSN_FILE        Path to file containing PostgreSQL DSN",
				"LOCKPIN_POSTGRES_DSN             PostgreSQL DSN (alternative to file)",
			},
			Run: cmdMigrate,
		},
		{
			Name:    "doctor",
			Summary: "Validate config, keys, storage, and Security & Trust posture",
			Usage:   "lockpin doctor [flags]",
			Description: `Runs non-destructive readiness and security posture diagnostics: validates
configuration and HTTPS issuer alignment, checks master_key_file permissions
(must be 0600 or 0400), verifies notifications.telegram.bot_token_file
permissions and token resolution when Telegram alerts are enabled, verifies
storage connectivity and schema version, confirms active signing keys (EdDSA/ES256,
plus RS256 when security.enable_legacy_rs256 / ENABLE_LEGACY_RS256 is true)
runtime condition that can surface as Degraded on the /about ("Security &
Trust") page (HTTPS/HSTS/cookies/WebAuthn origin binding, explicit
trusted_proxies allowlist, Argon2id baseline, and S256 PKCE across enabled
OIDC clients). Pass --strict to exit non-zero on any posture warning.`,
			Flags: func(fs *flag.FlagSet) {
				addCommonConfigFlags(fs)
				fs.Bool("strict", false, "exit non-zero if any Security & Trust posture check is degraded")
			},
			Examples: []string{
				"lockpin doctor --config /etc/lockpin/lockpin.yaml",
				"lockpin doctor --strict --config /etc/lockpin/lockpin.yaml",
				"lockpin doctor --dev-insecure-localhost",
			},
			EnvVars: commonEnvVars,
			Run:     cmdDoctor,
		},
		{
			Name:    "backup",
			Summary: "Create an offline consistent backup (decentdb) or verify pg_dump (postgres)",
			Usage:   "lockpin backup --out <path> [flags]",
			Description: `For decentdb, acquires the volume lock, checkpoints the WAL, and exports a
consistent snapshot using DecentDB's SaveAs API (stop lockpin serve first, or
use POST /api/v1/admin/backup / Admin -> Overview for an online backup while
serving). For postgres, checks pg_dump availability on PATH and prints the
recommended custom-format pg_dump command.`,
			Flags: func(fs *flag.FlagSet) {
				addCommonConfigFlags(fs)
				fs.String("out", "", "destination backup file path (required for decentdb)")
			},
			Examples: []string{
				"lockpin backup --config /etc/lockpin/lockpin.yaml --out /var/backups/lockpin.ddb",
				"lockpin backup --config /etc/lockpin/lockpin.yaml --out /var/backups/lockpin.pgdump",
			},
			EnvVars: commonEnvVars,
			Run:     cmdBackup,
		},
		{
			Name:    "verify-backup",
			Summary: "Verify backup integrity and master-key signing key decryption",
			Usage:   "lockpin verify-backup --file <path> [flags]",
			Description: `Opens the backup database (for decentdb) or configured PostgreSQL store,
verifies schema initialization, and confirms that active signing keys decrypt
cleanly with the configured master key.
keys decrypt cleanly with the supplied master key.`,
			Flags: func(fs *flag.FlagSet) {
				addCommonConfigFlags(fs)
				fs.String("file", "", "backup file path to verify (required for decentdb)")
			},
			Examples: []string{
				"lockpin verify-backup --config /etc/lockpin/lockpin.yaml --file /var/backups/lockpin.ddb",
			},
			EnvVars: commonEnvVars,
			Run:     cmdVerifyBackup,
		},
		{
			Name:    "keygen",
			Summary: "Generate a new 32-byte (64-char hex) master encryption key",
			Usage:   "lockpin keygen [--out <path>] [--force]",
			Description: `Generates 32 cryptographically random bytes encoded as lowercase hex suitable
for LOCKPIN_MASTER_KEY_FILE / master_key_file. When --out is specified, the file
is created with strict 0600 permissions and refuses to overwrite an existing file
unless --force is passed.`,
			Flags: func(fs *flag.FlagSet) {
				fs.String("out", "", "write generated key to path with mode 0600 (default: stdout)")
				fs.Bool("force", false, "overwrite existing file at --out")
			},
			Examples: []string{
				"lockpin keygen",
				"lockpin keygen --out /run/secrets/lockpin_master.key",
			},
			Run: cmdKeygen,
		},
		{
			Name:    "notices",
			Summary: "Print embedded third-party FOSS license notices",
			Usage:   "lockpin notices",
			Description: `Outputs the complete embedded third-party license attribution archive for all
compiled Go modules and frontend npm packages (identical to GET /notices).`,
			Examples: []string{
				"lockpin notices",
				"lockpin notices > THIRD_PARTY_NOTICES.txt",
			},
			Run: cmdNotices,
		},
		{
			Name:    "version",
			Summary: "Print version, Go runtime, platform, and compiled storage providers",
			Usage:   "lockpin version [--short]",
			Description: `Prints LockPin's version string along with the Go runtime version, OS/arch,
and which storage providers are compiled into this binary.`,
			Flags: func(fs *flag.FlagSet) {
				fs.Bool("short", false, "print only the lockpin version string")
			},
			Examples: []string{
				"lockpin version",
				"lockpin version --short",
			},
			Run: cmdVersion,
		},
		{
			Name:    "lockdown",
			Summary: "Inspect, engage, or lift Emergency Lockdown (Deadbolt Mode) out-of-band",
			Usage:   "lockpin lockdown <status|lift|freeze|evacuate> [flags]",
			Description: `Out-of-band CLI escape hatch operating directly against the configured database
or the running daemon's 0600 local Unix control socket (never requires HTTP/OIDC):
  status    Print current auth_lockdown_mode, metadata, active KIDs, and counts (--json supported)
  lift      Restore normal operation (idempotent; default reason provided)
  freeze    Engage Level 1 Auth Freeze (optional --revoke-sessions)
  evacuate  Engage Level 2 Hard Evacuation (wipes all sessions/tokens and rotates signing keys; requires --yes/--confirm non-interactively)

Also aliased as "lockpin admin lockdown ...".`,
			Flags: func(fs *flag.FlagSet) {
				addCommonConfigFlags(fs)
				fs.Bool("json", false, "output status as JSON (status subcommand)")
				fs.String("reason", "", "incident or recovery reason string")
				fs.Bool("revoke-sessions", false, "revoke active sessions and refresh tokens (freeze subcommand)")
				fs.Bool("yes", false, "confirm destructive evacuation non-interactively")
				fs.Bool("confirm", false, "confirm destructive evacuation non-interactively")
			},
			Examples: []string{
				"lockpin lockdown status --config /etc/lockpin/lockpin.yaml",
				"lockpin lockdown lift --reason \"Incident resolved\" --config /etc/lockpin/lockpin.yaml",
				"lockpin lockdown freeze --reason \"Investigating alert\" --config /etc/lockpin/lockpin.yaml",
				"lockpin lockdown evacuate --reason \"Key compromise\" --yes --config /etc/lockpin/lockpin.yaml",
			},
			EnvVars: commonEnvVars,
			Run:     cmdLockdown,
		},
		{
			Name:    "admin",
			Summary: "Admin CLI command alias (supports: lockpin admin lockdown ...)",
			Usage:   "lockpin admin lockdown <status|lift|freeze|evacuate> [flags]",
			Description: `Alias namespace providing "lockpin admin lockdown ..." identically to
"lockpin lockdown ...".`,
			Examples: []string{
				"lockpin admin lockdown status --config /etc/lockpin/lockpin.yaml",
				"lockpin admin lockdown lift --reason \"Incident resolved\" --config /etc/lockpin/lockpin.yaml",
			},
			EnvVars: commonEnvVars,
			Run:     cmdAdmin,
		},
		{
			Name:    "help",
			Summary: "Show general help or detailed help for a specific command",
			Usage:   "lockpin help [command]",
			Description: `Displays the top-level command overview or full usage, flags, examples, and
environment variables for a single subcommand.`,
			Examples: []string{
				"lockpin help",
				"lockpin help serve",
			},
		},
	}
}

func addCommonConfigFlags(fs *flag.FlagSet) {
	fs.String("config", "", "path to lockpin.yaml configuration file")
	fs.Bool("dev-insecure-localhost", false, "allow http://localhost issuer for local development only")
}

func findCommand(cmds []commandSpec, name string) (commandSpec, bool) {
	for _, c := range cmds {
		if c.Name == name {
			return c, true
		}
	}
	return commandSpec{}, false
}

func printTopHelp(w io.Writer, cmds []commandSpec) {
	fmt.Fprintf(w, "LockPin (%s) — self-hosted OIDC Identity Provider, portal, and forward-auth service\n\n", version)
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  lockpin <command> [flags]\n")
	fmt.Fprintf(w, "  lockpin help <command>\n")
	fmt.Fprintf(w, "  lockpin <command> --help\n\n")
	fmt.Fprintf(w, "Commands:\n")
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-15s %s\n", c.Name, c.Summary)
	}
	fmt.Fprintf(w, "\nCompiled storage providers: %s\n", compiledProviders)
	fmt.Fprintf(w, "Run \"lockpin help <command>\" for detailed flags, examples, and environment variables.\n")
}

func printCommandHelp(w io.Writer, c commandSpec) {
	printCommandHelpSection(w, c, true)
}

func printAllCommandsHelp(w io.Writer, cmds []commandSpec) {
	printTopHelp(w, cmds)
	for _, c := range cmds {
		fmt.Fprintf(w, "\n--------------------------------------------------------------------------------\n")
		printCommandHelpSection(w, c, false)
	}
	fmt.Fprintf(w, "\n--------------------------------------------------------------------------------\n")
	fmt.Fprintf(w, "Environment variables (override lockpin.yaml):\n")
	for _, ev := range commonEnvVars {
		fmt.Fprintf(w, "  %s\n", ev)
	}
}

func printCommandHelpSection(w io.Writer, c commandSpec, includeEnv bool) {
	fmt.Fprintf(w, "%s — %s\n\n", c.Name, c.Summary)
	fmt.Fprintf(w, "Usage:\n  %s\n\n", c.Usage)
	if c.Description != "" {
		fmt.Fprintf(w, "%s\n\n", c.Description)
	}
	if c.Flags != nil {
		fs := flag.NewFlagSet(c.Name, flag.ContinueOnError)
		fs.SetOutput(w)
		c.Flags(fs)
		fmt.Fprintf(w, "Flags:\n")
		fs.PrintDefaults()
		fmt.Fprintln(w)
	}
	if len(c.Examples) > 0 {
		fmt.Fprintf(w, "Examples:\n")
		for _, ex := range c.Examples {
			fmt.Fprintf(w, "  %s\n", ex)
		}
		if includeEnv && len(c.EnvVars) > 0 {
			fmt.Fprintln(w)
		}
	}
	if includeEnv && len(c.EnvVars) > 0 {
		fmt.Fprintf(w, "Environment variables (override lockpin.yaml):\n")
		for _, ev := range c.EnvVars {
			fmt.Fprintf(w, "  %s\n", ev)
		}
	}
}

func parseCommandFlags(spec commandSpec, args []string, stdout, stderr io.Writer, bind func(*flag.FlagSet)) (shownHelp bool, err error) {
	fs := flag.NewFlagSet(spec.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if bind != nil {
		bind(fs)
	}
	err = fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		printCommandHelp(stdout, spec)
		return true, nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "lockpin %s: %v\nRun \"lockpin help %s\" for usage.\n", spec.Name, err, spec.Name)
		return false, newUsageErr("%s", err.Error())
	}
	if extra := fs.Args(); len(extra) > 0 {
		fmt.Fprintf(stderr, "lockpin %s: unexpected argument(s): %s\nRun \"lockpin help %s\" for usage.\n", spec.Name, strings.Join(extra, " "), spec.Name)
		return false, newUsageErr("unexpected argument(s): %s", strings.Join(extra, " "))
	}
	return false, nil
}

func parseConfigFlags(spec commandSpec, args []string, stdout, stderr io.Writer, extra func(*flag.FlagSet)) (cfg *config.Config, shownHelp bool, err error) {
	var cfgPath string
	var devLocal bool
	shownHelp, err = parseCommandFlags(spec, args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&cfgPath, "config", "", "path to lockpin.yaml configuration file")
		fs.BoolVar(&devLocal, "dev-insecure-localhost", false, "allow http://localhost issuer for local development only")
		if extra != nil {
			extra(fs)
		}
	})
	if err != nil || shownHelp {
		return nil, shownHelp, err
	}
	cfg, err = config.Load(cfgPath, config.LoadOptions{DevInsecureLocalhost: devLocal})
	if err != nil {
		return nil, false, err
	}
	return cfg, false, nil
}
