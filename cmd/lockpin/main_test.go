// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/web"
)

func writeKeyFile(t *testing.T, dir string) (string, string) {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	hexKey := hex.EncodeToString(k)
	p := filepath.Join(dir, "master.key")
	if err := os.WriteFile(p, []byte(hexKey), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, hexKey
}

func clearLockPinEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(key, "LOCKPIN_") || key == "LOCKPIN_TEST_POSTGRES_DSN" {
			continue
		}
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
}

func TestCLIFailClosedStartup_T08(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	missingDB := filepath.Join(dir, "missing.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", missingDB)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"serve"}, &out, &errBuf); err == nil {
		t.Fatal("expected serve on missing DB to fail closed")
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatal("serve must NOT create missing database file")
	}

	// Bootstrap, then try serve with wrong master key -> must fail closed.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	wrongKeyPath, _ := writeKeyFile(t, dir)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", wrongKeyPath)
	if err := run([]string{"serve"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "signing key verification failed") {
		t.Fatalf("expected signing key verification failure with wrong master key, got %v", err)
	}
}

func TestCLIBootstrapDoctorBackupVerifyAndNotices_T13_T24(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	dbPath := filepath.Join(dir, "lockpin.ddb")
	backupPath := filepath.Join(dir, "backup.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", dbPath)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	if !strings.Contains(out.String(), "/enroll?token=") {
		t.Fatalf("expected enrollment URL in stdout, got: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"doctor"}, &out, &errBuf); err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	if !strings.Contains(out.String(), "[OK] active signing keys decrypt cleanly (EdDSA, ES256)") {
		t.Fatalf("unexpected doctor output: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"backup", "--out", backupPath}, &out, &errBuf); err != nil {
		t.Fatalf("backup failed: %v", err)
	}

	// Simulate VM wipe: delete original DB file, verify restored backup with same master key.
	_ = os.Remove(dbPath)
	out.Reset()
	if err := run([]string{"verify-backup", "--file", backupPath}, &out, &errBuf); err != nil {
		t.Fatalf("verify-backup failed: %v", err)
	}
	if !strings.Contains(out.String(), "Backup verified OK") {
		t.Fatalf("unexpected verify-backup output: %s", out.String())
	}

	// T24: notices subcommand.
	out.Reset()
	if err := run([]string{"notices"}, &out, &errBuf); err != nil {
		t.Fatalf("notices failed: %v", err)
	}
	if !strings.Contains(out.String(), "Apache License") {
		t.Fatalf("expected Apache License in notices output")
	}
}

func TestCLIHelpAndPerCommandHelp(t *testing.T) {
	cmds := buildCommands()
	{
		var out, errBuf bytes.Buffer
		if err := run([]string{}, &out, &errBuf); err != nil {
			t.Fatalf("run() with no args returned error: %v", err)
		}
		txt := out.String()
		for _, c := range cmds {
			if !strings.Contains(txt, c.Usage) {
				t.Fatalf("no-arg help missing usage %q for command %q", c.Usage, c.Name)
			}
			for _, ex := range c.Examples {
				if !strings.Contains(txt, ex) {
					t.Fatalf("no-arg help missing example %q for command %q", ex, c.Name)
				}
			}
		}
		if !strings.Contains(txt, "Environment variables (override lockpin.yaml):") {
			t.Fatal("no-arg help missing shared environment variables section")
		}
	}

	for _, topArgs := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		var out, errBuf bytes.Buffer
		if err := run(topArgs, &out, &errBuf); err != nil {
			t.Fatalf("run(%v) returned error: %v", topArgs, err)
		}
		if !strings.Contains(out.String(), "Commands:") || !strings.Contains(out.String(), "Compiled storage providers:") {
			t.Fatalf("unexpected top help for %v: %s", topArgs, out.String())
		}
		for _, c := range cmds {
			if !strings.Contains(out.String(), c.Name) {
				t.Fatalf("top help missing command %q", c.Name)
			}
		}
	}

	for _, c := range cmds {
		if c.Name == "help" {
			continue
		}
		for _, args := range [][]string{{"help", c.Name}, {c.Name, "--help"}, {c.Name, "-h"}} {
			var out, errBuf bytes.Buffer
			if err := run(args, &out, &errBuf); err != nil {
				t.Fatalf("run(%v) failed: %v", args, err)
			}
			txt := out.String()
			if !strings.Contains(txt, "Usage:") || !strings.Contains(txt, c.Name) {
				t.Fatalf("help for %v missing Usage/name: %s", args, txt)
			}
			if len(c.Examples) > 0 && !strings.Contains(txt, "Examples:") {
				t.Fatalf("help for %v missing Examples: %s", args, txt)
			}
		}
	}
}

func TestCLIUnknownCommandAndUnexpectedArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	err := run([]string{"nope"}, &out, &errBuf)
	var uerr usageError
	if !errors.As(err, &uerr) {
		t.Fatalf("expected usageError for unknown command, got %v", err)
	}
	if !strings.Contains(errBuf.String(), "lockpin help") {
		t.Fatalf("expected help hint on stderr, got %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	err = run([]string{"version", "extra-arg"}, &out, &errBuf)
	if !errors.As(err, &uerr) {
		t.Fatalf("expected usageError for extra positional arg, got %v", err)
	}
}

func TestCLIKeygenPermissionsAndNoOverwrite(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen stdout failed: %v", err)
	}
	keyHex := strings.TrimSpace(out.String())
	if len(keyHex) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(keyHex))
	}
	if _, err := hex.DecodeString(keyHex); err != nil {
		t.Fatalf("invalid hex key: %v", err)
	}

	keyFile := filepath.Join(t.TempDir(), "sub", "master.key")
	out.Reset()
	if err := run([]string{"keygen", "--out", keyFile}, &out, &errBuf); err != nil {
		t.Fatalf("keygen --out failed: %v", err)
	}
	info, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected mode 0600, got %04o", perm)
	}
	if err := run([]string{"keygen", "--out", keyFile}, &out, &errBuf); err == nil {
		t.Fatal("expected overwrite refusal without --force")
	}
	if err := run([]string{"keygen", "--out", keyFile, "--force"}, &out, &errBuf); err != nil {
		t.Fatalf("expected --force overwrite to succeed: %v", err)
	}
}

func TestCLIMigrateIdempotentAndVersion(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	dbPath := filepath.Join(dir, "lockpin.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", dbPath)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"migrate"}, &out, &errBuf); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}
	if !strings.Contains(out.String(), "already up to date") {
		t.Fatalf("unexpected migrate output: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "storage:") || !strings.Contains(out.String(), "go") {
		t.Fatalf("unexpected version output: %s", out.String())
	}
	out.Reset()
	if err := run([]string{"version", "--short"}, &out, &errBuf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "storage:") {
		t.Fatalf("version --short should be concise, got: %s", out.String())
	}
}

func TestCLIBackupLockedVolumeMessage(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	dbPath := filepath.Join(dir, "lockpin.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", dbPath)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load("", config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := openStorage(context.Background(), cfg, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	err = run([]string{"backup", "--out", filepath.Join(dir, "bak.ddb")}, &out, &errBuf)
	if err == nil {
		t.Fatal("expected backup to fail while volume is locked")
	}
	if !strings.Contains(err.Error(), "stop `lockpin serve`") || !strings.Contains(err.Error(), "/api/v1/admin/backup") {
		t.Fatalf("expected friendly locked-volume guidance, got: %v", err)
	}
}

func TestLoadEnvelopeRejectsInsecureKeyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("ab", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Security: config.SecurityConfig{MasterKeyFile: keyPath},
	}
	if _, err := loadEnvelope(cfg); !errors.Is(err, crypto.ErrInsecureKeyFile) {
		t.Fatalf("expected ErrInsecureKeyFile for 0644 key file, got %v", err)
	}
}

func TestLoadTelegramBotTokenEnforcesPermissions(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "tg.token")
	if err := os.WriteFile(tokPath, []byte("123:secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgDisabled := &config.Config{
		Notifications: config.NotificationsConfig{
			Telegram: config.TelegramConfig{Enabled: false, BotTokenFile: tokPath},
		},
	}
	if tok, err := loadTelegramBotToken(cfgDisabled); err != nil || tok != "" {
		t.Fatalf("expected disabled telegram to skip token read, got tok=%q err=%v", tok, err)
	}
	cfgEnabled := &config.Config{
		Notifications: config.NotificationsConfig{
			Telegram: config.TelegramConfig{Enabled: true, BotTokenFile: tokPath},
		},
	}
	if _, err := loadTelegramBotToken(cfgEnabled); !errors.Is(err, crypto.ErrInsecureKeyFile) {
		t.Fatalf("expected ErrInsecureKeyFile for 0644 telegram token file, got %v", err)
	}
}

func TestCLIDoctorSecurityPostureChecks(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	dbPath := filepath.Join(dir, "lockpin.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", dbPath)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 1. All Enforced: HTTPS + explicit trusted_proxies allowlist + bootstrapped DB.
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "127.0.0.1/32")
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"doctor", "--strict"}, &out, &errBuf); err != nil {
		t.Fatalf("expected doctor --strict to pass when enforced, got %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "[OK] Security & Trust posture: ENFORCED") {
		t.Fatalf("expected ENFORCED summary, got:\n%s", out.String())
	}

	// 2. Empty trusted_proxies => WARN, non-strict exits 0, strict fails.
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "")
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"doctor"}, &out, &errBuf); err != nil {
		t.Fatalf("expected non-strict doctor to exit 0, got %v", err)
	}
	if !strings.Contains(out.String(), "[WARN] proxy trust degraded: trusted_proxies is empty") ||
		!strings.Contains(out.String(), "[WARN] Security & Trust posture: DEGRADED") {
		t.Fatalf("expected empty trusted_proxies warning, got:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"doctor", "--strict"}, &out, &errBuf); err == nil {
		t.Fatal("expected doctor --strict to fail with empty trusted_proxies")
	}

	// 3. Wildcard CIDR in trusted_proxies => rejected by config validation; overly broad super-net => WARN, strict fails.
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "0.0.0.0/0")
	out.Reset()
	if err := run([]string{"doctor"}, &out, &errBuf); err == nil {
		t.Fatal("expected doctor to reject wildcard 0.0.0.0/0 in trusted_proxies")
	}
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "10.0.0.0/4")
	out.Reset()
	if err := run([]string{"doctor"}, &out, &errBuf); err != nil {
		t.Fatalf("expected non-strict doctor to exit 0 for super-net, got %v", err)
	}
	if !strings.Contains(out.String(), "[WARN] proxy trust degraded: trusted_proxies contains a wildcard CIDR") {
		t.Fatalf("expected proxy trust warning, got:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"doctor", "--strict"}, &out, &errBuf); err == nil {
		t.Fatal("expected doctor --strict to fail with overly broad trusted_proxies")
	}

	// 4. Dev-mode HTTP (--dev-insecure-localhost) => transport/cookies/WebAuthn WARN, strict fails.
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "127.0.0.1/32")
	t.Setenv("LOCKPIN_ISSUER", "http://localhost:8080")
	out.Reset()
	if err := run([]string{"doctor", "--dev-insecure-localhost"}, &out, &errBuf); err != nil {
		t.Fatalf("expected non-strict dev doctor to exit 0, got %v", err)
	}
	if !strings.Contains(out.String(), "[WARN] transport/cookies/WebAuthn degraded") {
		t.Fatalf("expected transport/cookies/WebAuthn degraded warning, got:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"doctor", "--dev-insecure-localhost", "--strict"}, &out, &errBuf); err == nil {
		t.Fatal("expected doctor --dev-insecure-localhost --strict to fail")
	}

	// 5. Legacy non-PKCE enabled OIDC client => PKCE WARN naming client slug, strict fails.
	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	cfg, err := config.Load("", config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := openStorage(context.Background(), cfg, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.CreateApplication(context.Background(), storage.Application{
		ID: crypto.NewUUIDv7(), Slug: "legacy-pve", DisplayName: "Legacy Proxmox",
		Mode: storage.AppModeOIDC, Preset: "proxmox", AssurancePolicy: storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{"human"}, AllowedAuthSources: []string{"local"}, Enabled: true,
	}, &storage.OIDCClient{
		ClientID: "legacy-pve-client", ClientType: "confidential",
		RedirectURIs: []string{"https://pve.example.com/"},
		GrantTypes:   []string{"authorization_code"}, RequirePKCE: false, SigningAlg: "RS256",
	}, "", "127.0.0.1")
	_ = store.Close()
	if err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := run([]string{"doctor"}, &out, &errBuf); err != nil {
		t.Fatalf("expected non-strict doctor to exit 0 with legacy PKCE client, got %v", err)
	}
	if !strings.Contains(out.String(), "[WARN] mandatory PKCE degraded") || !strings.Contains(out.String(), "legacy-pve") {
		t.Fatalf("expected mandatory PKCE degraded warning naming legacy-pve, got:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"doctor", "--strict"}, &out, &errBuf); err == nil {
		t.Fatal("expected doctor --strict to fail with legacy non-PKCE client")
	}
}

func TestCLILockdownEscapeHatchAndSocket(t *testing.T) {
	if strings.Contains(compiledProviders, "nodecentdb") {
		t.Skip("decentdb disabled in this build")
	}
	clearLockPinEnv(t)
	dir := t.TempDir()
	keyPath, _ := writeKeyFile(t, dir)
	dbPath := filepath.Join(dir, "lockpin.ddb")

	t.Setenv("LOCKPIN_ISSUER", "https://auth.lab.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", dbPath)
	t.Setenv("LOCKPIN_MASTER_KEY_FILE", keyPath)

	var out, errBuf bytes.Buffer
	if err := run([]string{"bootstrap"}, &out, &errBuf); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 1. Direct DB: status (JSON), freeze, idempotent lift, non-interactive evacuate guard, evacuate --yes, admin alias lift.
	out.Reset()
	if err := run([]string{"lockdown", "status", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdown status --json failed: %v", err)
	}
	if !strings.Contains(out.String(), `"mode": "normal"`) {
		t.Fatalf("expected normal mode in status json, got:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"lockdown", "lift"}, &out, &errBuf); err != nil {
		t.Fatalf("idempotent lift failed: %v", err)
	}
	if !strings.Contains(out.String(), "already in normal operating mode") {
		t.Fatalf("expected idempotent message, got:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"lockdown", "freeze", "--reason", "ssh incident"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdown freeze failed: %v", err)
	}
	if !strings.Contains(out.String(), "Level 1 Auth Freeze engaged") {
		t.Fatalf("unexpected freeze output:\n%s", out.String())
	}

	if err := run([]string{"lockdown", "evacuate", "--reason", "no confirm"}, &out, &errBuf); err == nil {
		t.Fatal("expected non-interactive evacuate without --yes/--confirm to fail")
	}

	out.Reset()
	if err := run([]string{"lockdown", "evacuate", "--reason", "breach", "--yes"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdown evacuate --yes failed: %v", err)
	}
	if !strings.Contains(out.String(), "Level 2 Hard Evacuation complete") {
		t.Fatalf("unexpected evacuate output:\n%s", out.String())
	}

	// Alias: lockpin admin lockdown lift (with default reason).
	out.Reset()
	if err := run([]string{"admin", "lockdown", "lift"}, &out, &errBuf); err != nil {
		t.Fatalf("admin lockdown lift failed: %v", err)
	}
	if !strings.Contains(out.String(), "Emergency lockdown lifted (evacuate -> normal)") {
		t.Fatalf("unexpected lift output:\n%s", out.String())
	}

	// 2. Live 0600 Unix control socket while server holds the DB volume lock.
	cfg, err := config.Load("", config.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := openStorage(ctx, cfg, env, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	lm := web.NewLockdownManager(cfg, store, env, nil, nil, nil)
	sockPath := cfg.EffectiveControlSocket()
	cleanup, err := startLockdownControlSocket(ctx, sockPath, store, lm, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected control socket mode 0600, got %04o", perm)
	}

	out.Reset()
	if err := run([]string{"lockdown", "freeze", "--reason", "via socket"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdown freeze via socket failed: %v", err)
	}
	if st := lm.State(); st.Mode != storage.LockdownFreeze {
		t.Fatalf("expected in-memory LockdownManager updated to freeze, got %q", st.Mode)
	}

	out.Reset()
	if err := run([]string{"lockdown", "lift", "--reason", "socket resolved"}, &out, &errBuf); err != nil {
		t.Fatalf("lockdown lift via socket failed: %v", err)
	}
	if st := lm.State(); st.Mode != storage.LockdownNormal {
		t.Fatalf("expected in-memory LockdownManager updated to normal, got %q", st.Mode)
	}
}
