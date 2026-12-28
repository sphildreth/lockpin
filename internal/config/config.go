// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates LockPin YAML configuration and
// LOCKPIN_* environment variable overrides.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	ProviderDecentDB = "decentdb"
	ProviderPostgres = "postgres"

	DefaultListenAddr         = "0.0.0.0:8080"
	DefaultSessionIdleTimeout = 12 * time.Hour
	DefaultSessionMaxLifetime = 168 * time.Hour
	DefaultPasswordMinLength  = 12
	DefaultArgon2MemoryKiB    = 65536
	DefaultArgon2Iterations   = 3
	DefaultArgon2Parallelism  = 2
	DefaultPostgresMaxConns   = 15
	DefaultLogLevel           = "info"
	DefaultLogFormat          = "json"
	DefaultSMTPPort           = 587

	// RFC 9106 second recommendation floors.
	MinArgon2MemoryKiB   = 19456
	MinArgon2Iterations  = 2
	MinArgon2Parallelism = 1
	MinPasswordMinLength = 12
)

// Duration wraps time.Duration with YAML string unmarshaling (e.g. "12h").
type Duration time.Duration

// UnmarshalYAML parses a duration string such as "12h" or "15m".
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML encodes the duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// LoadOptions carries explicit runtime flags that are never accepted from YAML.
type LoadOptions struct {
	DevInsecureLocalhost bool
}

// Config is the validated runtime configuration for LockPin.
type Config struct {
	Issuer         string         `yaml:"issuer"`
	ListenAddr     string         `yaml:"listen_addr"`
	TrustedProxies []string       `yaml:"trusted_proxies"`
	Security       SecurityConfig `yaml:"security"`
	Storage        StorageConfig  `yaml:"storage"`
	Logging        LoggingConfig  `yaml:"logging"`
	SMTP           SMTPConfig     `yaml:"smtp"`

	// Derived / runtime-only fields (never deserialized from YAML).
	DevInsecureLocalhost bool           `yaml:"-"`
	TrustedProxyPrefixes []netip.Prefix `yaml:"-"`
	issuerURL            *url.URL
}

// SecurityConfig controls cryptography, sessions, and authentication defaults.
type SecurityConfig struct {
	MasterKeyFile      string   `yaml:"master_key_file"`
	MasterKey          string   `yaml:"-"` // env-only: LOCKPIN_MASTER_KEY
	SessionIdleTimeout Duration `yaml:"session_idle_timeout"`
	SessionMaxLifetime Duration `yaml:"session_max_lifetime"`
	PersonasEnabled    bool     `yaml:"personas_enabled"`
	PasswordMinLength  int      `yaml:"password_min_length"`
	Argon2MemoryKiB    uint32   `yaml:"argon2_memory_kib"`
	Argon2Iterations   uint32   `yaml:"argon2_iterations"`
	Argon2Parallelism  uint8    `yaml:"argon2_parallelism"`
}

// StorageConfig selects and configures exactly one storage provider.
type StorageConfig struct {
	Provider string         `yaml:"provider"`
	DecentDB DecentDBConfig `yaml:"decentdb"`
	Postgres PostgresConfig `yaml:"postgres"`
}

// DecentDBConfig configures the embedded DecentDB storage provider.
type DecentDBConfig struct {
	Path string `yaml:"path"`
}

// PostgresConfig configures the PostgreSQL storage provider.
type PostgresConfig struct {
	DSNFile      string `yaml:"dsn_file"`
	DSN          string `yaml:"-"` // env-only: LOCKPIN_POSTGRES_DSN
	MaxOpenConns int    `yaml:"max_open_conns"`
}

// LoggingConfig configures structured slog output.
type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// SMTPConfig configures optional outbound SMTP email delivery.
type SMTPConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	From         string `yaml:"from"`
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"password_file"`
	Password     string `yaml:"-"` // env-only: LOCKPIN_SMTP_PASSWORD
}

// Load reads configuration from path (if non-empty), applies LOCKPIN_*
// environment variable overrides, sets defaults, and validates strictly.
func Load(path string, opts LoadOptions) (*Config, error) {
	cfg := &Config{
		DevInsecureLocalhost: opts.DevInsecureLocalhost,
	}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}
	applyDefaults(cfg)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	if v, ok := os.LookupEnv("LOCKPIN_ISSUER"); ok {
		cfg.Issuer = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_LISTEN_ADDR"); ok {
		cfg.ListenAddr = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_TRUSTED_PROXIES"); ok {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			cfg.TrustedProxies = nil
		} else {
			parts := strings.Split(trimmed, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					out = append(out, p)
				}
			}
			cfg.TrustedProxies = out
		}
	}
	if v, ok := os.LookupEnv("LOCKPIN_MASTER_KEY_FILE"); ok {
		cfg.Security.MasterKeyFile = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_MASTER_KEY"); ok {
		cfg.Security.MasterKey = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SESSION_IDLE_TIMEOUT"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_SESSION_IDLE_TIMEOUT: %w", err)
		}
		cfg.Security.SessionIdleTimeout = Duration(d)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SESSION_MAX_LIFETIME"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_SESSION_MAX_LIFETIME: %w", err)
		}
		cfg.Security.SessionMaxLifetime = Duration(d)
	}
	if v, ok := os.LookupEnv("LOCKPIN_PERSONAS_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_PERSONAS_ENABLED: %w", err)
		}
		cfg.Security.PersonasEnabled = b
	}
	if v, ok := os.LookupEnv("LOCKPIN_PASSWORD_MIN_LENGTH"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_PASSWORD_MIN_LENGTH: %w", err)
		}
		cfg.Security.PasswordMinLength = n
	}
	if v, ok := os.LookupEnv("LOCKPIN_STORAGE_PROVIDER"); ok {
		cfg.Storage.Provider = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_DECENTDB_PATH"); ok {
		cfg.Storage.DecentDB.Path = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_POSTGRES_DSN_FILE"); ok {
		cfg.Storage.Postgres.DSNFile = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_POSTGRES_DSN"); ok {
		cfg.Storage.Postgres.DSN = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_POSTGRES_MAX_OPEN_CONNS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_POSTGRES_MAX_OPEN_CONNS: %w", err)
		}
		cfg.Storage.Postgres.MaxOpenConns = n
	}
	if v, ok := os.LookupEnv("LOCKPIN_LOG_LEVEL"); ok {
		cfg.Logging.Level = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_LOG_FORMAT"); ok {
		cfg.Logging.Format = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_SMTP_ENABLED: %w", err)
		}
		cfg.SMTP.Enabled = b
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_HOST"); ok {
		cfg.SMTP.Host = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_PORT"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_SMTP_PORT: %w", err)
		}
		cfg.SMTP.Port = n
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_FROM"); ok {
		cfg.SMTP.From = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_USERNAME"); ok {
		cfg.SMTP.Username = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_PASSWORD_FILE"); ok {
		cfg.SMTP.PasswordFile = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LOCKPIN_SMTP_PASSWORD"); ok {
		cfg.SMTP.Password = v
	}
	if v, ok := os.LookupEnv("LOCKPIN_DEV_INSECURE_LOCALHOST"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid LOCKPIN_DEV_INSECURE_LOCALHOST: %w", err)
		}
		cfg.DevInsecureLocalhost = b
	}
	return nil
}

func applyDefaults(cfg *Config) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.Security.SessionIdleTimeout == 0 {
		cfg.Security.SessionIdleTimeout = Duration(DefaultSessionIdleTimeout)
	}
	if cfg.Security.SessionMaxLifetime == 0 {
		cfg.Security.SessionMaxLifetime = Duration(DefaultSessionMaxLifetime)
	}
	if cfg.Security.PasswordMinLength == 0 {
		cfg.Security.PasswordMinLength = DefaultPasswordMinLength
	}
	if cfg.Security.Argon2MemoryKiB == 0 {
		cfg.Security.Argon2MemoryKiB = DefaultArgon2MemoryKiB
	}
	if cfg.Security.Argon2Iterations == 0 {
		cfg.Security.Argon2Iterations = DefaultArgon2Iterations
	}
	if cfg.Security.Argon2Parallelism == 0 {
		cfg.Security.Argon2Parallelism = DefaultArgon2Parallelism
	}
	if cfg.Storage.Postgres.MaxOpenConns == 0 {
		cfg.Storage.Postgres.MaxOpenConns = DefaultPostgresMaxConns
	}
	if cfg.Logging.Level == "" {
		cfg.Logging.Level = DefaultLogLevel
	}
	if cfg.Logging.Format == "" {
		cfg.Logging.Format = DefaultLogFormat
	}
	if cfg.SMTP.Port == 0 {
		cfg.SMTP.Port = DefaultSMTPPort
	}
}

// Validate enforces all strict security and consistency invariants.
func (c *Config) Validate() error {
	if c.Issuer == "" {
		return errors.New("issuer is required")
	}
	if strings.HasSuffix(c.Issuer, "/") {
		return fmt.Errorf("issuer %q must not have a trailing slash", c.Issuer)
	}
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return fmt.Errorf("invalid issuer URL %q: %w", c.Issuer, err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("issuer %q must include a host", c.Issuer)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("issuer %q must not contain query parameters or fragments", c.Issuer)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		// OK
	case "http":
		if !c.DevInsecureLocalhost || !isLoopbackHostname(u.Hostname()) {
			return fmt.Errorf("issuer %q must use https scheme (http is only allowed on localhost with --dev-insecure-localhost)", c.Issuer)
		}
	default:
		return fmt.Errorf("issuer %q has unsupported scheme %q", c.Issuer, u.Scheme)
	}
	c.issuerURL = u

	// Trusted proxies CIDR parsing (bare IPs normalized to /32 or /128).
	prefixes := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, raw := range c.TrustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return fmt.Errorf("invalid trusted_proxies CIDR %q: %w", entry, err)
			}
			prefixes = append(prefixes, p.Masked())
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return fmt.Errorf("invalid trusted_proxies address %q: %w", entry, err)
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	c.TrustedProxyPrefixes = prefixes

	// Security invariants.
	if c.Security.MasterKeyFile == "" && c.Security.MasterKey == "" {
		return errors.New("security.master_key_file (or LOCKPIN_MASTER_KEY) is required")
	}
	if c.Security.SessionIdleTimeout.Std() <= 0 {
		return errors.New("security.session_idle_timeout must be positive")
	}
	if c.Security.SessionMaxLifetime.Std() < c.Security.SessionIdleTimeout.Std() {
		return errors.New("security.session_max_lifetime must be >= security.session_idle_timeout")
	}
	if c.Security.PasswordMinLength < MinPasswordMinLength {
		return fmt.Errorf("security.password_min_length must be >= %d", MinPasswordMinLength)
	}
	if c.Security.Argon2MemoryKiB < MinArgon2MemoryKiB {
		return fmt.Errorf("security.argon2_memory_kib must be >= %d", MinArgon2MemoryKiB)
	}
	if c.Security.Argon2Iterations < MinArgon2Iterations {
		return fmt.Errorf("security.argon2_iterations must be >= %d", MinArgon2Iterations)
	}
	if c.Security.Argon2Parallelism < MinArgon2Parallelism {
		return fmt.Errorf("security.argon2_parallelism must be >= %d", MinArgon2Parallelism)
	}

	// Explicit storage provider selection — never auto-select or fall back.
	switch strings.ToLower(strings.TrimSpace(c.Storage.Provider)) {
	case ProviderDecentDB:
		c.Storage.Provider = ProviderDecentDB
		if c.Storage.DecentDB.Path == "" {
			return errors.New("storage.decentdb.path is required when storage.provider is decentdb")
		}
	case ProviderPostgres:
		c.Storage.Provider = ProviderPostgres
		if c.Storage.Postgres.DSNFile == "" && c.Storage.Postgres.DSN == "" {
			return errors.New("storage.postgres.dsn_file (or LOCKPIN_POSTGRES_DSN) is required when storage.provider is postgres")
		}
		if c.Storage.Postgres.MaxOpenConns <= 0 {
			return errors.New("storage.postgres.max_open_conns must be positive")
		}
	default:
		return fmt.Errorf("storage.provider must be %q or %q, got %q", ProviderDecentDB, ProviderPostgres, c.Storage.Provider)
	}

	// Logging validation.
	switch strings.ToLower(strings.TrimSpace(c.Logging.Level)) {
	case "debug", "info", "warn", "error":
		c.Logging.Level = strings.ToLower(strings.TrimSpace(c.Logging.Level))
	default:
		return fmt.Errorf("logging.level must be debug, info, warn, or error, got %q", c.Logging.Level)
	}
	switch strings.ToLower(strings.TrimSpace(c.Logging.Format)) {
	case "json", "text":
		c.Logging.Format = strings.ToLower(strings.TrimSpace(c.Logging.Format))
	default:
		return fmt.Errorf("logging.format must be json or text, got %q", c.Logging.Format)
	}

	// SMTP validation (only when enabled).
	if c.SMTP.Enabled {
		if c.SMTP.Host == "" {
			return errors.New("smtp.host is required when smtp.enabled is true")
		}
		if c.SMTP.From == "" {
			return errors.New("smtp.from is required when smtp.enabled is true")
		}
		if c.SMTP.Port <= 0 || c.SMTP.Port > 65535 {
			return fmt.Errorf("smtp.port must be between 1 and 65535, got %d", c.SMTP.Port)
		}
	}

	return nil
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

// IsTrustedProxy reports whether addr falls within any configured trusted_proxies CIDR.
func (c *Config) IsTrustedProxy(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range c.TrustedProxyPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IssuerOrigin returns scheme://host for origin checks (WebAuthn, CSRF).
func (c *Config) IssuerOrigin() string {
	if c.issuerURL == nil {
		return ""
	}
	return c.issuerURL.Scheme + "://" + c.issuerURL.Host
}

// WebAuthnRPID returns the hostname of the configured issuer.
func (c *Config) WebAuthnRPID() string {
	if c.issuerURL == nil {
		return ""
	}
	return c.issuerURL.Hostname()
}

// IsHTTPS reports whether the configured issuer uses the https scheme.
func (c *Config) IsHTTPS() bool {
	return c.issuerURL != nil && strings.EqualFold(c.issuerURL.Scheme, "https")
}

// ResolvePostgresDSN returns the PostgreSQL DSN from env or file.
func (c *Config) ResolvePostgresDSN() (string, error) {
	if c.Storage.Postgres.DSN != "" {
		return c.Storage.Postgres.DSN, nil
	}
	if c.Storage.Postgres.DSNFile == "" {
		return "", errors.New("postgres DSN not configured")
	}
	data, err := os.ReadFile(c.Storage.Postgres.DSNFile)
	if err != nil {
		return "", fmt.Errorf("read postgres dsn_file %q: %w", c.Storage.Postgres.DSNFile, err)
	}
	dsn := strings.TrimSpace(string(data))
	if dsn == "" {
		return "", fmt.Errorf("postgres dsn_file %q is empty", c.Storage.Postgres.DSNFile)
	}
	return dsn, nil
}

// ResolveSMTPPassword returns the SMTP password from env or file (empty if unset).
func (c *Config) ResolveSMTPPassword() (string, error) {
	if c.SMTP.Password != "" {
		return c.SMTP.Password, nil
	}
	if c.SMTP.PasswordFile == "" {
		return "", nil
	}
	data, err := os.ReadFile(c.SMTP.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("read smtp password_file %q: %w", c.SMTP.PasswordFile, err)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}
