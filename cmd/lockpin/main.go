// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/oidc"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
	"github.com/sphildreth/lockpin/internal/storage/postgres"
	"github.com/sphildreth/lockpin/internal/web"
)

var version = "1.2.1-dev"

func main() {
	restrictUmask()
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var uerr usageError
		if errors.As(err, &uerr) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	cmds := buildCommands()
	if len(args) < 1 {
		printAllCommandsHelp(stdout, cmds)
		return nil
	}

	switch args[0] {
	case "-h", "--help":
		printTopHelp(stdout, cmds)
		return nil
	case "help":
		if len(args) == 1 {
			printTopHelp(stdout, cmds)
			return nil
		}
		if len(args) > 2 {
			fmt.Fprintf(stderr, "lockpin help: unexpected argument(s)\n")
			return newUsageErr("unexpected argument(s) for help")
		}
		spec, ok := findCommand(cmds, args[1])
		if !ok {
			fmt.Fprintf(stderr, "lockpin help: unknown command %q\nRun \"lockpin help\" for available commands.\n", args[1])
			return newUsageErr("unknown command %q", args[1])
		}
		printCommandHelp(stdout, spec)
		return nil
	}

	spec, ok := findCommand(cmds, args[0])
	if !ok {
		fmt.Fprintf(stderr, "lockpin: unknown command %q\nRun \"lockpin help\" for available commands.\n", args[0])
		return newUsageErr("unknown command %q", args[0])
	}
	return spec.Run(args[1:], stdout, stderr)
}

func openStorage(ctx context.Context, cfg *config.Config, env *crypto.Envelope, raw bool) (storage.Provider, error) {
	switch cfg.Storage.Provider {
	case config.ProviderDecentDB:
		var opts decentdb.OpenOptions
		if cfg.Storage.DecentDB.Encrypt {
			if env == nil {
				return nil, errors.New("master key envelope required when storage.decentdb.encrypt is enabled")
			}
			opts.EncryptionKeyHex = env.DecentDBKeyHex()
		}
		if raw {
			return decentdb.OpenRawWithOptions(ctx, cfg.Storage.DecentDB.Path, opts)
		}
		return decentdb.OpenWithOptions(ctx, cfg.Storage.DecentDB.Path, opts)
	case config.ProviderPostgres:
		dsn, err := cfg.ResolvePostgresDSN()
		if err != nil {
			return nil, err
		}
		if raw {
			return postgres.OpenRaw(ctx, dsn, cfg.Storage.Postgres.MaxOpenConns)
		}
		return postgres.Open(ctx, dsn, cfg.Storage.Postgres.MaxOpenConns)
	default:
		return nil, fmt.Errorf("unsupported storage provider %q", cfg.Storage.Provider)
	}
}

func loadEnvelope(cfg *config.Config) (*crypto.Envelope, error) {
	if cfg.Security.MasterKeyFile != "" && cfg.Security.MasterKey == "" {
		if err := crypto.CheckKeyFilePermissions(cfg.Security.MasterKeyFile); err != nil {
			return nil, err
		}
	}
	mk, err := crypto.LoadMasterKey(cfg.Security.MasterKeyFile, cfg.Security.MasterKey)
	if err != nil {
		return nil, err
	}
	return crypto.NewEnvelope(mk)
}

func loadTelegramBotToken(cfg *config.Config) (string, error) {
	if !cfg.Notifications.Telegram.Enabled {
		return "", nil
	}
	if cfg.Notifications.Telegram.BotTokenFile != "" && cfg.Notifications.Telegram.BotToken == "" {
		if err := crypto.CheckKeyFilePermissions(cfg.Notifications.Telegram.BotTokenFile); err != nil {
			return "", fmt.Errorf("telegram bot_token_file permissions: %w", err)
		}
	}
	return cfg.ResolveTelegramBotToken()
}

func specByName(name string) commandSpec {
	spec, _ := findCommand(buildCommands(), name)
	return spec
}

func cmdVersion(args []string, stdout, stderr io.Writer) error {
	var short bool
	shown, err := parseCommandFlags(specByName("version"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&short, "short", false, "print only the lockpin version string")
	})
	if err != nil || shown {
		return err
	}
	if short {
		_, err = fmt.Fprintf(stdout, "lockpin %s\n", version)
		return err
	}
	_, err = fmt.Fprintf(stdout, "lockpin %s (%s %s/%s; storage: %s)\n",
		version, runtime.Version(), runtime.GOOS, runtime.GOARCH, compiledProviders)
	return err
}

func cmdNotices(args []string, stdout, stderr io.Writer) error {
	shown, err := parseCommandFlags(specByName("notices"), args, stdout, stderr, nil)
	if err != nil || shown {
		return err
	}
	_, err = io.WriteString(stdout, web.NoticesText)
	return err
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	var outPath string
	var force bool
	shown, err := parseCommandFlags(specByName("keygen"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&outPath, "out", "", "write generated key to path with mode 0600 (default: stdout)")
		fs.BoolVar(&force, "force", false, "overwrite existing file at --out")
	})
	if err != nil || shown {
		return err
	}
	buf := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("generate master key: %w", err)
	}
	hexKey := hex.EncodeToString(buf)

	if outPath == "" {
		_, err = fmt.Fprintln(stdout, hexKey)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return fmt.Errorf("create directory for master key: %w", err)
	}
	flags := os.O_CREATE | os.O_WRONLY
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(outPath, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (pass --force to replace)", outPath)
		}
		return fmt.Errorf("open master key output %q: %w", outPath, err)
	}
	if _, err := fmt.Fprintln(f, hexKey); err != nil {
		_ = f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Generated 32-byte master key at %s (mode 0600)\n", outPath)
	return nil
}

func cmdMigrate(args []string, stdout, stderr io.Writer) error {
	cfg, shown, err := parseConfigFlags(specByName("migrate"), args, stdout, stderr, nil)
	if err != nil || shown {
		return err
	}
	var env *crypto.Envelope
	if cfg.Storage.Provider == config.ProviderDecentDB && cfg.Storage.DecentDB.Encrypt {
		env, err = loadEnvelope(cfg)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := openStorage(ctx, cfg, env, true)
	if err != nil {
		return err
	}
	defer store.Close()

	before, err := store.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if err := store.Migrate(ctx); err != nil {
		return err
	}
	after, err := store.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if before == after {
		fmt.Fprintf(stdout, "Schema is already up to date (version %d).\n", after)
	} else {
		fmt.Fprintf(stdout, "Migrated schema from version %d to %d.\n", before, after)
	}
	return nil
}

func cmdBootstrap(args []string, stdout, stderr io.Writer) error {
	cfg, shown, err := parseConfigFlags(specByName("bootstrap"), args, stdout, stderr, nil)
	if err != nil || shown {
		return err
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := openStorage(ctx, cfg, env, true)
	if err != nil {
		return err
	}
	defer store.Close()

	// Generate initial EdDSA and ES256 signing keys (plus RS256 only if opted in).
	edKP, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		return err
	}
	esKP, err := crypto.GenerateSigningKey(crypto.AlgES256)
	if err != nil {
		return err
	}
	edCT, err := env.EncryptJWK(edKP.KID, string(edKP.Alg), edKP.PrivateKeyPEM)
	if err != nil {
		return err
	}
	esCT, err := env.EncryptJWK(esKP.KID, string(esKP.Alg), esKP.PrivateKeyPEM)
	if err != nil {
		return err
	}

	rawInvite, invHash, err := crypto.GenerateToken(32)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	keys := []storage.SigningKey{
		{
			KID: edKP.KID, Alg: string(edKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: edKP.PublicJWKJSON, PrivateKeyCiphertext: edCT, CreatedAt: now,
		},
		{
			KID: esKP.KID, Alg: string(esKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: esKP.PublicJWKJSON, PrivateKeyCiphertext: esCT, CreatedAt: now,
		},
	}
	var rsaKID string
	if cfg.Security.EnableLegacyRS256 {
		rsaKP, err := crypto.GenerateSigningKey(crypto.AlgRS256)
		if err != nil {
			return err
		}
		rsaCT, err := env.EncryptJWK(rsaKP.KID, string(rsaKP.Alg), rsaKP.PrivateKeyPEM)
		if err != nil {
			return err
		}
		keys = append(keys, storage.SigningKey{
			KID: rsaKP.KID, Alg: string(rsaKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: rsaKP.PublicJWKJSON, PrivateKeyCiphertext: rsaCT, CreatedAt: now,
		})
		rsaKID = rsaKP.KID
	}
	invite := storage.Invitation{
		ID:           crypto.NewUUIDv7(),
		TokenSHA256:  invHash,
		PresetGroups: []string{},
		ExpiresAt:    now.Add(15 * time.Minute),
	}
	if err := store.Bootstrap(ctx, keys, invite); err != nil {
		return err
	}

	enrollURL := cfg.Issuer + "/enroll?token=" + rawInvite
	fmt.Fprintf(stdout, "LockPin bootstrapped successfully.\n")
	fmt.Fprintf(stdout, "EdDSA KID: %s\n", edKP.KID)
	fmt.Fprintf(stdout, "ES256 KID: %s\n", esKP.KID)
	if rsaKID != "" {
		fmt.Fprintf(stdout, "RS256 KID: %s\n", rsaKID)
	}
	fmt.Fprintf(stdout, "Admin enrollment URL (single-use, expires in 15m):\n%s\n", enrollURL)
	return nil
}

func cmdServe(args []string, stdout, stderr io.Writer) error {
	var liftOnBoot bool
	cfg, shown, err := parseConfigFlags(specByName("serve"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&liftOnBoot, "lift-lockdown-on-boot", false, "lift any active freeze/evacuate lockdown on startup")
	})
	if err != nil || shown {
		return err
	}
	if liftOnBoot {
		cfg.EmergencyLiftOnBoot = true
	}
	logger := config.NewLogger(cfg.Logging, stderr)
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Fail closed: Open never creates/auto-bootstraps an empty or missing database.
	store, err := openStorage(ctx, cfg, env, false)
	if err != nil {
		return err
	}
	defer store.Close()

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
	km.SetLegacyRS256(cfg.Security.EnableLegacyRS256)
	if err := km.VerifyStartup(ctx); err != nil {
		return fmt.Errorf("signing key verification failed (check master key): %w", err)
	}

	argon := crypto.Argon2Params{
		MemoryKiB:   cfg.Security.Argon2MemoryKiB,
		Iterations:  cfg.Security.Argon2Iterations,
		Parallelism: cfg.Security.Argon2Parallelism,
	}
	dirSvc := directory.NewService(store, directory.Options{
		PersonasEnabled: cfg.Security.PersonasEnabled,
		ArgonParams:     argon,
		MinPasswordLen:  cfg.Security.PasswordMinLength,
		Issuer:          cfg.Issuer,
		Envelope:        env,
	})
	accessSvc := access.NewService(store, cfg.Issuer, argon)
	pwVerifier := methods.NewPasswordVerifier(store, argon, cfg.Security.PasswordMinLength)
	totpSvc := methods.NewTOTPService(store, env, "LockPin")
	waSvc, err := methods.NewWebAuthnService(store, "LockPin", cfg.WebAuthnRPID(), cfg.IssuerOrigin())
	if err != nil {
		return err
	}
	loginSvc := login.NewService(store, dirSvc, accessSvc, pwVerifier, totpSvc, waSvc, cfg)
	oidcProv := oidc.NewProvider(cfg, store, accessSvc, loginSvc, km, oidc.SessionResolver{
		SessionCookieName: web.SessionCookieName(cfg.IsHTTPS()),
		TxCookieName:      web.TxCookieName(cfg.IsHTTPS()),
		ClientIPFunc: func(r *http.Request) string {
			return web.ClientIP(r, cfg)
		},
	})

	smtpPass, err := cfg.ResolveSMTPPassword()
	if err != nil {
		return err
	}
	tgToken, err := loadTelegramBotToken(cfg)
	if err != nil {
		return err
	}
	smtpDisp := events.NewSMTPDispatcher(cfg.SMTP, smtpPass, logger)
	smtpDisp.SetEnvelope(env)
	tgDisp := events.NewTelegramDispatcher(cfg.Notifications.Telegram, tgToken, logger)
	alertEnq := events.NewAlertEnqueuer(store, cfg.Notifications.Telegram, cfg.Issuer, logger)
	oidcProv.SetAlerts(alertEnq)

	routerDisp := events.NewTopicRouterDispatcher(smtpDisp, tgDisp, logger)
	worker := events.NewOutboxWorker(store, routerDisp, logger)
	go worker.Run(ctx)

	webSrv := web.NewServer(web.ServerDeps{
		Config:    cfg,
		Version:   version,
		Store:     store,
		Directory: dirSvc,
		Access:    accessSvc,
		Login:     loginSvc,
		Passwords: pwVerifier,
		TOTP:      totpSvc,
		WebAuthn:  waSvc,
		OIDC:      &oidcWebAdapter{provider: oidcProv, keys: km},
		Envelope:  env,
		Alerts:    alertEnq,
		Telegram:  tgDisp,
		Logger:    logger,
	})

	if err := webSrv.Lockdown().ApplyBootFailsafe(ctx); err != nil {
		return fmt.Errorf("apply lockdown boot failsafe: %w", err)
	}
	webSrv.Lockdown().StartPoller(ctx, time.Second)
	webSrv.StartJanitor(ctx, time.Minute)

	cleanupCTL, err := startLockdownControlSocket(ctx, cfg.EffectiveControlSocket(), store, webSrv.Lockdown(), cfg.Security.EnableLegacyRS256)
	if err != nil {
		return err
	}
	defer cleanupCTL()

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("lockpin listening", "addr", cfg.ListenAddr, "issuer", cfg.Issuer, "provider", cfg.Storage.Provider)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down gracefully")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

func cmdBackup(args []string, stdout, stderr io.Writer) error {
	var outPath string
	cfg, shown, err := parseConfigFlags(specByName("backup"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&outPath, "out", "", "destination backup file path (required for decentdb)")
	})
	if err != nil || shown {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if cfg.Storage.Provider == config.ProviderPostgres {
		if path, err := exec.LookPath("pg_dump"); err == nil {
			fmt.Fprintf(stdout, "PostgreSQL detected (pg_dump available at %s).\n", path)
		} else {
			fmt.Fprintf(stdout, "PostgreSQL detected (pg_dump not found on PATH).\n")
		}
		target := outPath
		if target == "" {
			target = "lockpin.pgdump"
		}
		fmt.Fprintf(stdout, "Run: pg_dump --format=custom --file=%s \"$LOCKPIN_POSTGRES_DSN\"\n", target)
		return nil
	}
	if outPath == "" {
		return newUsageErr("--out <path> is required for decentdb backup")
	}
	var env *crypto.Envelope
	if cfg.Storage.DecentDB.Encrypt {
		env, err = loadEnvelope(cfg)
		if err != nil {
			return err
		}
	}
	store, err := openStorage(ctx, cfg, env, false)
	if err != nil {
		if errors.Is(err, storage.ErrVolumeLocked) {
			return fmt.Errorf("%w: stop `lockpin serve` before running `lockpin backup` on DecentDB, or trigger an online backup via POST /api/v1/admin/backup (Admin -> Overview)", err)
		}
		return err
	}
	defer store.Close()

	if err := store.Backup(ctx, outPath); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Backup written to %s\n", outPath)
	return nil
}

func cmdVerifyBackup(args []string, stdout, stderr io.Writer) error {
	var backupFile string
	cfg, shown, err := parseConfigFlags(specByName("verify-backup"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&backupFile, "file", "", "backup file path to verify (required for decentdb)")
	})
	if err != nil || shown {
		return err
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var store storage.Provider
	if cfg.Storage.Provider == config.ProviderDecentDB {
		if backupFile == "" {
			return newUsageErr("--file <path> is required for decentdb verify-backup")
		}
		var opts decentdb.OpenOptions
		if cfg.Storage.DecentDB.Encrypt {
			opts.EncryptionKeyHex = env.DecentDBKeyHex()
		}
		store, err = decentdb.OpenWithOptions(ctx, backupFile, opts)
	} else {
		store, err = openStorage(ctx, cfg, env, false)
	}
	if err != nil {
		return err
	}
	defer store.Close()

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
	km.SetLegacyRS256(cfg.Security.EnableLegacyRS256)
	if err := km.VerifyStartup(ctx); err != nil {
		return fmt.Errorf("backup key verification failed: %w", err)
	}
	keys, err := store.ListSigningKeys(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Backup verified OK (%d signing keys; master key decrypts active keys: %s).\n", len(keys), strings.Join(km.ActiveAlgorithms(), ", "))
	return nil
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	var strict bool
	cfg, shown, err := parseConfigFlags(specByName("doctor"), args, stdout, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&strict, "strict", false, "exit non-zero if any Security & Trust posture check is degraded")
	})
	if err != nil || shown {
		return err
	}
	fmt.Fprintf(stdout, "[OK] config valid (issuer=%s provider=%s)\n", cfg.Issuer, cfg.Storage.Provider)

	if cfg.Security.MasterKeyFile != "" {
		if err := crypto.CheckKeyFilePermissions(cfg.Security.MasterKeyFile); err != nil {
			return fmt.Errorf("[FAIL] master key file permissions: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] master key file permissions restricted\n")
	}
	if cfg.Notifications.Telegram.Enabled {
		if cfg.Notifications.Telegram.BotTokenFile != "" {
			if err := crypto.CheckKeyFilePermissions(cfg.Notifications.Telegram.BotTokenFile); err != nil {
				return fmt.Errorf("[FAIL] telegram bot_token_file permissions: %w", err)
			}
			fmt.Fprintf(stdout, "[OK] telegram bot_token_file permissions restricted\n")
		}
		if _, err := cfg.ResolveTelegramBotToken(); err != nil {
			return fmt.Errorf("[FAIL] telegram bot token: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] telegram notifications configured\n")
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		return fmt.Errorf("[FAIL] master key: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] master key loaded and HKDF subkeys derived\n")

	if cfg.Storage.Provider == config.ProviderDecentDB {
		dbPath := cfg.Storage.DecentDB.Path
		dbDir := filepath.Dir(dbPath)
		if fi, sErr := os.Stat(dbDir); sErr == nil && fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("[FAIL] decentdb directory %q has overly permissive mode %04o (expected 0700)", dbDir, fi.Mode().Perm())
		}
		for _, p := range []string{dbPath, dbPath + ".wal", dbPath + "-wal", dbPath + ".coord", dbPath + "-coord", dbPath + ".lock"} {
			if fi, sErr := os.Stat(p); sErr == nil && fi.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("[FAIL] decentdb file %q has overly permissive mode %04o (expected 0600)", p, fi.Mode().Perm())
			}
		}
		fmt.Fprintf(stdout, "[OK] decentdb directory and file permissions restricted\n")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := openStorage(ctx, cfg, env, false)
	if err != nil {
		return fmt.Errorf("[FAIL] storage: %w", err)
	}
	defer store.Close()

	if cfg.Storage.Provider == config.ProviderDecentDB && cfg.Storage.DecentDB.Encrypt {
		fmt.Fprintf(stdout, "[OK] decentdb transparent data encryption enabled\n")
	}
	ver, err := store.SchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("[FAIL] schema version: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] storage initialized (schema version %d)\n", ver)

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
	km.SetLegacyRS256(cfg.Security.EnableLegacyRS256)
	if err := km.VerifyStartup(ctx); err != nil {
		return fmt.Errorf("[FAIL] signing keys: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] active signing keys decrypt cleanly (%s)\n", strings.Join(km.ActiveAlgorithms(), ", "))

	// Security & Trust posture checks (mirrors /about live runtime attestations).
	warnings := 0

	if cfg.IsHTTPS() && !cfg.DevInsecureLocalhost && cfg.WebAuthnRPID() != "" && cfg.IssuerOrigin() != "" {
		fmt.Fprintf(stdout, "[OK] transport, HSTS, __Host- cookies, and WebAuthn HTTPS origin binding enforced\n")
	} else {
		warnings++
		fmt.Fprintf(stdout, "[WARN] transport/cookies/WebAuthn degraded: non-HTTPS issuer or --dev-insecure-localhost active (disables HTTPS enforcement, HSTS, __Host-/Secure cookies, and HTTPS WebAuthn origin binding; configure an https:// issuer without --dev-insecure-localhost for production)\n")
	}

	if cfg.HasExplicitProxyAllowlist() {
		fmt.Fprintf(stdout, "[OK] proxy trust explicit allowlist enforced (%d CIDR(s))\n", len(cfg.TrustedProxyPrefixes))
	} else if len(cfg.TrustedProxyPrefixes) == 0 {
		warnings++
		fmt.Fprintf(stdout, "[WARN] proxy trust degraded: trusted_proxies is empty (Security & Trust shows \"Degraded: Permissive\"; set trusted_proxies / LOCKPIN_TRUSTED_PROXIES to explicit reverse-proxy CIDRs such as 127.0.0.1/32)\n")
	} else {
		warnings++
		fmt.Fprintf(stdout, "[WARN] proxy trust degraded: trusted_proxies contains an overly broad CIDR (require IPv4 /24-/32 or IPv6 /64-/128) (Security & Trust shows \"Degraded: Permissive\"; use explicit reverse-proxy addresses or a dedicated small CIDR)\n")
	}

	if cfg.Security.Argon2MemoryKiB >= config.MinArgon2MemoryKiB &&
		cfg.Security.Argon2Iterations >= config.MinArgon2Iterations &&
		cfg.Security.Argon2Parallelism >= config.MinArgon2Parallelism {
		fmt.Fprintf(stdout, "[OK] password KDF baseline enforced (Argon2id)\n")
	} else {
		warnings++
		fmt.Fprintf(stdout, "[WARN] password KDF degraded: Argon2id parameters below hardened baseline\n")
	}

	apps, err := store.ListApplications(ctx)
	if err != nil {
		return fmt.Errorf("[FAIL] list applications for PKCE check: %w", err)
	}
	clients, err := store.ListOIDCClients(ctx)
	if err != nil {
		return fmt.Errorf("[FAIL] list OIDC clients for PKCE check: %w", err)
	}
	enabledOIDCSlug := make(map[string]string, len(apps))
	for _, app := range apps {
		if app.Enabled && app.Mode == storage.AppModeOIDC {
			enabledOIDCSlug[app.ID] = app.Slug
		}
	}
	var nonPKCE []string
	for _, cl := range clients {
		slug, ok := enabledOIDCSlug[cl.ApplicationID]
		if !ok {
			continue
		}
		if !cl.RequirePKCE && cl.ClientType != "public" {
			nonPKCE = append(nonPKCE, slug)
		}
	}
	sort.Strings(nonPKCE)
	if len(nonPKCE) == 0 {
		fmt.Fprintf(stdout, "[OK] mandatory S256 PKCE enforced across all enabled OIDC clients\n")
	} else {
		warnings++
		fmt.Fprintf(stdout, "[WARN] mandatory PKCE degraded: %d enabled OIDC client(s) allow non-PKCE flows (%s) (enable require_pkce in Admin -> Applications if supported by the relying party)\n", len(nonPKCE), strings.Join(nonPKCE, ", "))
	}

	if warnings == 0 {
		fmt.Fprintf(stdout, "[OK] Security & Trust posture: ENFORCED (all runtime attestations passing)\n")
		return nil
	}
	fmt.Fprintf(stdout, "[WARN] Security & Trust posture: DEGRADED (%d warning(s) above will surface as Degraded on /about)\n", warnings)
	if strict {
		return fmt.Errorf("doctor --strict failed: %d security posture warning(s) detected", warnings)
	}
	return nil
}
