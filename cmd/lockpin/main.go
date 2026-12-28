// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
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

const version = "1.0.0-dev"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		fmt.Fprintf(stderr, "usage: lockpin <bootstrap|serve|backup|verify-backup|doctor|notices|version> [flags]\n")
		return errors.New("missing subcommand")
	}

	switch args[0] {
	case "version":
		_, err := fmt.Fprintf(stdout, "lockpin %s\n", version)
		return err
	case "notices":
		_, err := io.WriteString(stdout, web.NoticesText)
		return err
	case "bootstrap":
		return cmdBootstrap(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "backup":
		return cmdBackup(args[1:], stdout, stderr)
	case "verify-backup":
		return cmdVerifyBackup(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func parseCommonFlags(name string, args []string, stderr io.Writer, extra func(*flag.FlagSet)) (*config.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to lockpin.yaml configuration file")
	devLocal := fs.Bool("dev-insecure-localhost", false, "allow http:// issuer on localhost only")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.Load(*cfgPath, config.LoadOptions{DevInsecureLocalhost: *devLocal})
}

func openStorage(ctx context.Context, cfg *config.Config, raw bool) (storage.Provider, error) {
	switch cfg.Storage.Provider {
	case config.ProviderDecentDB:
		if raw {
			return decentdb.OpenRaw(ctx, cfg.Storage.DecentDB.Path)
		}
		return decentdb.Open(ctx, cfg.Storage.DecentDB.Path)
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
	mk, err := crypto.LoadMasterKey(cfg.Security.MasterKeyFile, cfg.Security.MasterKey)
	if err != nil {
		return nil, err
	}
	return crypto.NewEnvelope(mk)
}

func cmdBootstrap(args []string, stdout, stderr io.Writer) error {
	cfg, err := parseCommonFlags("bootstrap", args, stderr, nil)
	if err != nil {
		return err
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := openStorage(ctx, cfg, true)
	if err != nil {
		return err
	}
	defer store.Close()

	// Generate initial RS256 and EdDSA signing keys encrypted with row-bound AAD.
	rsaKP, err := crypto.GenerateSigningKey(crypto.AlgRS256)
	if err != nil {
		return err
	}
	edKP, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		return err
	}
	rsaCT, err := env.EncryptJWK(rsaKP.KID, string(rsaKP.Alg), rsaKP.PrivateKeyPEM)
	if err != nil {
		return err
	}
	edCT, err := env.EncryptJWK(edKP.KID, string(edKP.Alg), edKP.PrivateKeyPEM)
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
			KID: rsaKP.KID, Alg: string(rsaKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: rsaKP.PublicJWKJSON, PrivateKeyCiphertext: rsaCT, CreatedAt: now,
		},
		{
			KID: edKP.KID, Alg: string(edKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: edKP.PublicJWKJSON, PrivateKeyCiphertext: edCT, CreatedAt: now,
		},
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
	fmt.Fprintf(stdout, "RS256 KID: %s\n", rsaKP.KID)
	fmt.Fprintf(stdout, "EdDSA KID: %s\n", edKP.KID)
	fmt.Fprintf(stdout, "Admin enrollment URL (single-use, expires in 15m):\n%s\n", enrollURL)
	return nil
}

func cmdServe(args []string, stdout, stderr io.Writer) error {
	cfg, err := parseCommonFlags("serve", args, stderr, nil)
	if err != nil {
		return err
	}
	logger := config.NewLogger(cfg.Logging, stderr)
	env, err := loadEnvelope(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Fail closed: Open never creates/auto-bootstraps an empty or missing database.
	store, err := openStorage(ctx, cfg, false)
	if err != nil {
		return err
	}
	defer store.Close()

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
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
	worker := events.NewOutboxWorker(store, events.NewSMTPDispatcher(cfg.SMTP, smtpPass, logger), logger)
	go worker.Run(ctx)

	webSrv := web.NewServer(web.ServerDeps{
		Config:    cfg,
		Store:     store,
		Directory: dirSvc,
		Access:    accessSvc,
		Login:     loginSvc,
		Passwords: pwVerifier,
		TOTP:      totpSvc,
		WebAuthn:  waSvc,
		OIDC:      &oidcWebAdapter{provider: oidcProv, keys: km},
		Logger:    logger,
	})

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
	cfg, err := parseCommonFlags("backup", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&outPath, "out", "", "destination backup file path")
	})
	if err != nil {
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
		fmt.Fprintf(stdout, "Run: pg_dump --format=custom --file=%s \"$LOCKPIN_POSTGRES_DSN\"\n", outPath)
		return nil
	}
	if outPath == "" {
		return errors.New("--out <path> is required for decentdb backup")
	}
	store, err := openStorage(ctx, cfg, false)
	if err != nil {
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
	cfg, err := parseCommonFlags("verify-backup", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&backupFile, "file", "", "backup file path to verify (decentdb)")
	})
	if err != nil {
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
			return errors.New("--file <path> is required for decentdb verify-backup")
		}
		store, err = decentdb.Open(ctx, backupFile)
	} else {
		store, err = openStorage(ctx, cfg, false)
	}
	if err != nil {
		return err
	}
	defer store.Close()

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
	if err := km.VerifyStartup(ctx); err != nil {
		return fmt.Errorf("backup key verification failed: %w", err)
	}
	keys, err := store.ListSigningKeys(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Backup verified OK (%d signing keys; master key decrypts active RS256 & EdDSA keys).\n", len(keys))
	return nil
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	cfg, err := parseCommonFlags("doctor", args, stderr, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[OK] config valid (issuer=%s provider=%s)\n", cfg.Issuer, cfg.Storage.Provider)

	if cfg.Security.MasterKeyFile != "" {
		if err := crypto.CheckKeyFilePermissions(cfg.Security.MasterKeyFile); err != nil {
			return fmt.Errorf("[FAIL] master key file permissions: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] master key file permissions restricted\n")
	}
	env, err := loadEnvelope(cfg)
	if err != nil {
		return fmt.Errorf("[FAIL] master key: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] master key loaded and HKDF subkeys derived\n")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := openStorage(ctx, cfg, false)
	if err != nil {
		return fmt.Errorf("[FAIL] storage: %w", err)
	}
	defer store.Close()

	ver, err := store.SchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("[FAIL] schema version: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] storage initialized (schema version %d)\n", ver)

	km := oidc.NewKeyManager(store, env, cfg.Issuer)
	if err := km.VerifyStartup(ctx); err != nil {
		return fmt.Errorf("[FAIL] signing keys: %w", err)
	}
	fmt.Fprintf(stdout, "[OK] active RS256 and EdDSA signing keys decrypt cleanly\n")
	return nil
}
