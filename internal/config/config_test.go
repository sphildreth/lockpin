// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return p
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

func TestLoadValidDecentDBYAML(t *testing.T) {
	clearLockPinEnv(t)
	cfgPath := writeTempFile(t, "lockpin.yaml", `
issuer: "https://auth.lab.example.com"
listen_addr: "127.0.0.1:9090"
trusted_proxies:
  - "127.0.0.1/32"
  - "10.10.0.0/24"
  - "192.168.1.5"
security:
  master_key_file: "/run/secrets/lockpin_master.key"
  session_idle_timeout: "6h"
  session_max_lifetime: "72h"
  personas_enabled: false
storage:
  provider: "decentdb"
  decentdb:
    path: "/var/lib/lockpin/lockpin.ddb"
logging:
  level: "debug"
  format: "text"
`)

	cfg, err := Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Issuer != "https://auth.lab.example.com" {
		t.Fatalf("issuer mismatch: %q", cfg.Issuer)
	}
	if cfg.IssuerOrigin() != "https://auth.lab.example.com" {
		t.Fatalf("origin mismatch: %q", cfg.IssuerOrigin())
	}
	if cfg.WebAuthnRPID() != "auth.lab.example.com" {
		t.Fatalf("RPID mismatch: %q", cfg.WebAuthnRPID())
	}
	if !cfg.IsHTTPS() {
		t.Fatal("expected IsHTTPS=true")
	}
	if cfg.Security.SessionIdleTimeout.Std() != 6*time.Hour {
		t.Fatalf("idle timeout mismatch: %v", cfg.Security.SessionIdleTimeout.Std())
	}
	if cfg.Security.SessionMaxLifetime.Std() != 72*time.Hour {
		t.Fatalf("max lifetime mismatch: %v", cfg.Security.SessionMaxLifetime.Std())
	}
	if cfg.Security.PersonasEnabled {
		t.Fatal("expected personas_enabled=false")
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("10.10.0.42")) {
		t.Fatal("expected 10.10.0.42 to be trusted")
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("192.168.1.5")) {
		t.Fatal("expected bare IP 192.168.1.5 to be trusted")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("expected 203.0.113.9 to be untrusted")
	}
}

func TestLoadEnvOverridesPrecedence(t *testing.T) {
	clearLockPinEnv(t)
	cfgPath := writeTempFile(t, "lockpin.yaml", `
issuer: "https://old.example.com"
security:
  master_key_file: "/old/key"
storage:
  provider: "decentdb"
  decentdb:
    path: "/old/lockpin.ddb"
`)
	dsnFile := writeTempFile(t, "pg_dsn", "postgres://user:pass@localhost:5432/lockpin?sslmode=disable\n")

	t.Setenv("LOCKPIN_ISSUER", "https://new.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "postgres")
	t.Setenv("LOCKPIN_POSTGRES_DSN_FILE", dsnFile)
	t.Setenv("LOCKPIN_TRUSTED_PROXIES", "10.0.0.0/8, 172.16.0.1")
	t.Setenv("LOCKPIN_MASTER_KEY", strings.Repeat("ab", 32))

	cfg, err := Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Issuer != "https://new.example.com" {
		t.Fatalf("expected env issuer override, got %q", cfg.Issuer)
	}
	if cfg.Storage.Provider != ProviderPostgres {
		t.Fatalf("expected postgres provider, got %q", cfg.Storage.Provider)
	}
	dsn, err := cfg.ResolvePostgresDSN()
	if err != nil || !strings.HasPrefix(dsn, "postgres://") {
		t.Fatalf("unexpected DSN result: %q, err=%v", dsn, err)
	}
	if len(cfg.TrustedProxyPrefixes) != 2 {
		t.Fatalf("expected 2 trusted proxies, got %d", len(cfg.TrustedProxyPrefixes))
	}
}

func TestValidateRejections(t *testing.T) {
	validBase := func() *Config {
		c := &Config{
			Issuer: "https://auth.example.com",
			Security: SecurityConfig{
				MasterKeyFile:      "/run/secrets/key",
				SessionIdleTimeout: Duration(12 * time.Hour),
				SessionMaxLifetime: Duration(24 * time.Hour),
				PasswordMinLength:  12,
				Argon2MemoryKiB:    65536,
				Argon2Iterations:   3,
				Argon2Parallelism:  2,
			},
			Storage: StorageConfig{
				Provider: ProviderDecentDB,
				DecentDB: DecentDBConfig{Path: "/var/lib/lockpin/lockpin.ddb"},
			},
			Logging: LoggingConfig{Level: "info", Format: "json"},
		}
		return c
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"missing issuer", func(c *Config) { c.Issuer = "" }, "issuer is required"},
		{"trailing slash", func(c *Config) { c.Issuer = "https://auth.example.com/" }, "trailing slash"},
		{"query in issuer", func(c *Config) { c.Issuer = "https://auth.example.com?a=1" }, "query"},
		{"http without dev flag", func(c *Config) { c.Issuer = "http://localhost:8080" }, "must use https"},
		{"http remote with dev flag", func(c *Config) { c.Issuer = "http://auth.example.com"; c.DevInsecureLocalhost = true }, "must use https"},
		{"unknown provider", func(c *Config) { c.Storage.Provider = "sqlite" }, "storage.provider"},
		{"empty provider", func(c *Config) { c.Storage.Provider = "" }, "storage.provider"},
		{"missing decentdb path", func(c *Config) { c.Storage.DecentDB.Path = "" }, "storage.decentdb.path"},
		{"missing postgres dsn", func(c *Config) { c.Storage.Provider = ProviderPostgres }, "dsn_file"},
		{"missing master key", func(c *Config) { c.Security.MasterKeyFile = ""; c.Security.MasterKey = "" }, "master_key_file"},
		{"argon2 memory floor", func(c *Config) { c.Security.Argon2MemoryKiB = 19456 }, "argon2_memory_kib"},
		{"argon2 iter floor", func(c *Config) { c.Security.Argon2Iterations = 2 }, "argon2_iterations"},
		{"argon2 parallel floor", func(c *Config) { c.Security.Argon2Parallelism = 1 }, "argon2_parallelism"},
		{"password min length", func(c *Config) { c.Security.PasswordMinLength = 8 }, "password_min_length"},
		{"max < idle timeout", func(c *Config) { c.Security.SessionMaxLifetime = Duration(1 * time.Hour) }, "session_max_lifetime"},
		{"invalid cidr", func(c *Config) { c.TrustedProxies = []string{"not-a-cidr"} }, "trusted_proxies"},
		{"invalid log level", func(c *Config) { c.Logging.Level = "verbose" }, "logging.level"},
		{"invalid log format", func(c *Config) { c.Logging.Format = "xml" }, "logging.format"},
		{"smtp missing host", func(c *Config) { c.SMTP.Enabled = true; c.SMTP.From = "a@b.com"; c.SMTP.Port = 587 }, "smtp.host"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBase()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestDevInsecureLocalhostAllowed(t *testing.T) {
	clearLockPinEnv(t)
	t.Setenv("LOCKPIN_ISSUER", "http://localhost:8080")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", "/tmp/test.ddb")
	t.Setenv("LOCKPIN_MASTER_KEY", strings.Repeat("01", 32))

	cfg, err := Load("", LoadOptions{DevInsecureLocalhost: true})
	if err != nil {
		t.Fatalf("expected localhost http with dev flag to succeed: %v", err)
	}
	if cfg.IsHTTPS() {
		t.Fatal("expected IsHTTPS=false")
	}
}

func TestNewLoggerFormats(t *testing.T) {
	var jsonBuf bytes.Buffer
	NewLogger(LoggingConfig{Level: "info", Format: "json"}, &jsonBuf).Info("hello", "k", "v")
	var parsed map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid JSON log line: %v (got %q)", err, jsonBuf.String())
	}
	if parsed["msg"] != "hello" || parsed["k"] != "v" {
		t.Fatalf("unexpected log fields: %v", parsed)
	}

	var textBuf bytes.Buffer
	NewLogger(LoggingConfig{Level: "debug", Format: "text"}, &textBuf).Debug("dbg")
	if !strings.Contains(textBuf.String(), "msg=dbg") {
		t.Fatalf("unexpected text log output: %q", textBuf.String())
	}
}

func TestRateLimitConfigEnvAndValidation(t *testing.T) {
	clearLockPinEnv(t)
	cfgPath := writeTempFile(t, "lockpin.yaml", `
issuer: "https://auth.lab.example.com"
security:
  master_key_file: "/run/secrets/key"
  rate_limit:
    general_requests_per_window: 100
    credential_requests_per_window: 8
    window: "2m"
    account_lockout_threshold: 4
    account_lockout_base_duration: "30s"
    account_lockout_max_duration: "10m"
storage:
  provider: "decentdb"
  decentdb:
    path: "/tmp/lockpin.ddb"
`)
	t.Setenv("LOCKPIN_RATE_LIMIT_CREDENTIAL_REQUESTS", "6")
	t.Setenv("LOCKPIN_ACCOUNT_LOCKOUT_THRESHOLD", "3")

	cfg, err := Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rl := cfg.Security.RateLimit
	if rl.GeneralRequestsPerWindow != 100 || rl.CredentialRequestsPerWindow != 6 || rl.AccountLockoutThreshold != 3 {
		t.Fatalf("unexpected rate limit config: %+v", rl)
	}
	if rl.Window.Std() != 2*time.Minute || rl.AccountLockoutBaseDuration.Std() != 30*time.Second || rl.AccountLockoutMaxDuration.Std() != 10*time.Minute {
		t.Fatalf("unexpected rate limit durations: %+v", rl)
	}
	if rl.MaxTrackedKeys != DefaultRateLimitMaxTrackedKeys {
		t.Fatalf("expected default max_tracked_keys=%d, got %d", DefaultRateLimitMaxTrackedKeys, rl.MaxTrackedKeys)
	}

	// Reject max < base.
	t.Setenv("LOCKPIN_ACCOUNT_LOCKOUT_MAX_DURATION", "10s")
	if _, err := Load(cfgPath, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "account_lockout_max_duration") {
		t.Fatalf("expected validation error for max < base, got %v", err)
	}
}

func TestTelegramConfigEnvValidationAndTokenResolution(t *testing.T) {
	clearLockPinEnv(t)
	tokenFile := writeTempFile(t, "tg_token", "123456:ABCDEF-secret-token\n")
	cfgPath := writeTempFile(t, "lockpin.yaml", `
issuer: "https://auth.lab.example.com"
security:
  master_key_file: "/run/secrets/key"
storage:
  provider: "decentdb"
  decentdb:
    path: "/tmp/lockpin.ddb"
notifications:
  telegram:
    enabled: true
    bot_token_file: "`+tokenFile+`"
    chat_id: "-1001234567890"
    thread_id: 42
    timeout: "7s"
    dedup_window: "2m"
`)

	cfg, err := Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	tg := cfg.Notifications.Telegram
	if !tg.Enabled || tg.ChatID != "-1001234567890" || tg.ThreadID != 42 {
		t.Fatalf("unexpected telegram config: %+v", tg)
	}
	if tg.APIBaseURL != DefaultTelegramAPIBaseURL {
		t.Fatalf("expected default api_base_url %q, got %q", DefaultTelegramAPIBaseURL, tg.APIBaseURL)
	}
	if tg.Timeout.Std() != 7*time.Second || tg.DedupWindow.Std() != 2*time.Minute {
		t.Fatalf("unexpected telegram durations: timeout=%v dedup=%v", tg.Timeout.Std(), tg.DedupWindow.Std())
	}
	if len(tg.Events) != len(DefaultTelegramEvents()) {
		t.Fatalf("expected default events, got %v", tg.Events)
	}
	tok, err := cfg.ResolveTelegramBotToken()
	if err != nil || tok != "123456:ABCDEF-secret-token" {
		t.Fatalf("unexpected resolved token: %q err=%v", tok, err)
	}

	// Env overrides.
	t.Setenv("LOCKPIN_TELEGRAM_BOT_TOKEN", "999999:env-override-token")
	t.Setenv("LOCKPIN_TELEGRAM_EVENTS", "auth.rate_limited, oidc.refresh_reuse_detected")
	t.Setenv("LOCKPIN_TELEGRAM_THREAD_ID", "77")
	cfg, err = Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected env override error: %v", err)
	}
	if len(cfg.Notifications.Telegram.Events) != 2 || cfg.Notifications.Telegram.ThreadID != 77 {
		t.Fatalf("unexpected env override config: %+v", cfg.Notifications.Telegram)
	}
	if tok, err := cfg.ResolveTelegramBotToken(); err != nil || tok != "999999:env-override-token" {
		t.Fatalf("expected env token override, got %q err=%v", tok, err)
	}

	// Validation rejections.
	t.Setenv("LOCKPIN_TELEGRAM_CHAT_ID", "")
	if _, err := Load(cfgPath, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "chat_id") {
		t.Fatalf("expected chat_id validation error, got %v", err)
	}
	t.Setenv("LOCKPIN_TELEGRAM_CHAT_ID", "-1001")
	t.Setenv("LOCKPIN_TELEGRAM_API_BASE_URL", "http://api.telegram.org")
	if _, err := Load(cfgPath, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https validation error, got %v", err)
	}
	t.Setenv("LOCKPIN_TELEGRAM_API_BASE_URL", "http://127.0.0.1:9999")
	if _, err := Load(cfgPath, LoadOptions{DevInsecureLocalhost: true}); err != nil {
		t.Fatalf("expected loopback http allowed with dev flag, got %v", err)
	}
	t.Setenv("LOCKPIN_TELEGRAM_THREAD_ID", "-5")
	if _, err := Load(cfgPath, LoadOptions{DevInsecureLocalhost: true}); err == nil || !strings.Contains(err.Error(), "thread_id") {
		t.Fatalf("expected thread_id validation error, got %v", err)
	}
}

func TestAdminMFAAndAccountReauthConfig(t *testing.T) {
	clearLockPinEnv(t)
	cfgPath := writeTempFile(t, "lockpin.yaml", `
issuer: "https://auth.lab.example.com"
security:
  master_key_file: "/run/secrets/key"
storage:
  provider: "decentdb"
  decentdb:
    path: "/tmp/lockpin.ddb"
`)
	cfg, err := Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.Security.AdminMFARequired() {
		t.Fatal("expected admin_require_mfa to default to true")
	}
	if cfg.Security.AdminMFAMaxAge.Std() != DefaultAdminMFAMaxAge ||
		cfg.Security.AdminSensitiveMFAMaxAge.Std() != DefaultAdminSensitiveMFAMaxAge ||
		cfg.Security.AccountReauthWindow.Std() != DefaultAccountReauthWindow {
		t.Fatalf("unexpected defaults: %+v", cfg.Security)
	}

	t.Setenv("LOCKPIN_ADMIN_REQUIRE_MFA", "false")
	t.Setenv("LOCKPIN_ADMIN_MFA_MAX_AGE", "30m")
	t.Setenv("LOCKPIN_ADMIN_SENSITIVE_MFA_MAX_AGE", "5m")
	t.Setenv("LOCKPIN_ACCOUNT_REAUTH_WINDOW", "3m")
	cfg, err = Load(cfgPath, LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error with env overrides: %v", err)
	}
	if cfg.Security.AdminMFARequired() || cfg.Security.AdminMFAMaxAge.Std() != 30*time.Minute ||
		cfg.Security.AdminSensitiveMFAMaxAge.Std() != 5*time.Minute || cfg.Security.AccountReauthWindow.Std() != 3*time.Minute {
		t.Fatalf("unexpected env overrides: %+v", cfg.Security)
	}

	// Reject sensitive > max.
	t.Setenv("LOCKPIN_ADMIN_SENSITIVE_MFA_MAX_AGE", "45m")
	if _, err := Load(cfgPath, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "admin_sensitive_mfa_max_age") {
		t.Fatalf("expected validation error for sensitive > max, got %v", err)
	}
}

func TestDecentDBEncryptConfig(t *testing.T) {
	clearLockPinEnv(t)
	t.Setenv("LOCKPIN_ISSUER", "https://auth.example.com")
	t.Setenv("LOCKPIN_STORAGE_PROVIDER", "decentdb")
	t.Setenv("LOCKPIN_DECENTDB_PATH", "/tmp/lockpin.ddb")
	t.Setenv("LOCKPIN_MASTER_KEY", strings.Repeat("ab", 32))

	cfg, err := Load("", LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Storage.DecentDB.Encrypt {
		t.Fatal("expected storage.decentdb.encrypt to default to false")
	}

	t.Setenv("LOCKPIN_DECENTDB_ENCRYPT", "true")
	cfg, err = Load("", LoadOptions{})
	if err != nil {
		t.Fatalf("unexpected error with LOCKPIN_DECENTDB_ENCRYPT=true: %v", err)
	}
	if !cfg.Storage.DecentDB.Encrypt {
		t.Fatal("expected storage.decentdb.encrypt to be true")
	}
}

func TestTrustedProxyWildcardAndSupernetValidation_MEDIUM04(t *testing.T) {
	base := func(proxies ...string) *Config {
		return &Config{
			Issuer:         "https://auth.example.com",
			ListenAddr:     ":8080",
			TrustedProxies: proxies,
			Security: SecurityConfig{
				MasterKey:          strings.Repeat("ab", 32),
				SessionIdleTimeout: Duration(time.Hour),
				SessionMaxLifetime: Duration(24 * time.Hour),
				PasswordMinLength:  MinPasswordMinLength,
				Argon2MemoryKiB:    MinArgon2MemoryKiB,
				Argon2Iterations:   MinArgon2Iterations,
				Argon2Parallelism:  MinArgon2Parallelism,
			},
			Storage: StorageConfig{
				Provider: ProviderDecentDB,
				DecentDB: DecentDBConfig{Path: "/tmp/lockpin.ddb"},
			},
			Logging: LoggingConfig{Level: "info", Format: "json"},
		}
	}

	for _, bad := range []string{"0.0.0.0/0", "::/0"} {
		if err := base(bad).Validate(); err == nil {
			t.Fatalf("expected wildcard CIDR %q to fail Validate()", bad)
		}
	}
	for _, broad := range []string{"0.0.0.0/1", "10.0.0.0/4", "::/8"} {
		cfg := base(broad)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error for %q: %v", broad, err)
		}
		if cfg.HasExplicitProxyAllowlist() {
			t.Fatalf("expected HasExplicitProxyAllowlist() false for super-net %q", broad)
		}
	}
	for _, explicit := range []string{"127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "fd00::/48"} {
		cfg := base(explicit)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error for %q: %v", explicit, err)
		}
		if !cfg.HasExplicitProxyAllowlist() {
			t.Fatalf("expected HasExplicitProxyAllowlist() true for explicit CIDR %q", explicit)
		}
	}
}
