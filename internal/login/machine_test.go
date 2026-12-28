// SPDX-License-Identifier: Apache-2.0

package login

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

func setupLogin(t *testing.T) (*Service, storage.Provider, *directory.Service, *access.Service, *methods.TOTPService) {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "login.ddb"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	kp, _ := crypto.GenerateSigningKey(crypto.AlgRS256)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"), CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(key)
	env, _ := crypto.NewEnvelope(key)

	cfg := &config.Config{
		Issuer: "https://auth.example.com",
		Security: config.SecurityConfig{
			SessionIdleTimeout: config.Duration(12 * time.Hour),
			SessionMaxLifetime: config.Duration(168 * time.Hour),
			PersonasEnabled:    false,
		},
	}
	fastArgon := crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1}
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	totpSvc := methods.NewTOTPService(s, env, "LockPin")
	svc := NewService(s, dir, acc, pw, totpSvc, nil, cfg)
	return svc, s, dir, acc, totpSvc
}

func TestLoginPasswordMFARecoveryAndEnrollment(t *testing.T) {
	ctx := context.Background()
	svc, _, dir, _, totpSvc := setupLogin(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	// Enroll via invitation.
	inv, err := dir.CreateInvitation(ctx, directory.CreateInvitationInput{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	enrollRes, err := svc.EnrollWithInvitation(ctx, inv.RawToken, "steven", "Steven", "steven@example.com", "correct horse battery", "127.0.0.1", "test", true, now)
	if err != nil {
		t.Fatalf("EnrollWithInvitation failed: %v", err)
	}
	if !enrollRes.Principal.IsSystemAdmin || enrollRes.SessionTokenRaw == "" {
		t.Fatalf("unexpected enroll result: %+v", enrollRes)
	}

	// Enable TOTP.
	setup, err := totpSvc.BeginEnrollment("steven")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(setup.Secret, now)
	recovery, err := totpSvc.ConfirmEnrollment(ctx, enrollRes.Principal.ID, setup.Secret, code, enrollRes.Principal.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Login with password -> requires MFA step.
	txRef, _, err := svc.StartTransaction(ctx, "", TxPayload{Kind: TxKindPortal}, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.AuthenticatePassword(ctx, txRef, "steven", "correct horse battery", "127.0.0.1", "test", now)
	if err != nil {
		t.Fatalf("AuthenticatePassword failed: %v", err)
	}
	if res.State.Step != StepMFA || res.SessionTokenRaw != "" {
		t.Fatalf("expected MFA step before issuing session, got %+v", res.State)
	}

	// Complete MFA with TOTP.
	res, err = svc.VerifyTOTP(ctx, txRef, code, "127.0.0.1", "test", now)
	if err != nil {
		t.Fatalf("VerifyTOTP failed: %v", err)
	}
	if res.State.Step != StepComplete || res.SessionTokenRaw == "" {
		t.Fatalf("expected complete step with session token, got %+v", res.State)
	}

	// Second login completed via single-use recovery code.
	txRef2, _, _ := svc.StartTransaction(ctx, "", TxPayload{Kind: TxKindPortal}, now)
	_, err = svc.AuthenticatePassword(ctx, txRef2, "steven", "correct horse battery", "127.0.0.1", "test", now)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc.VerifyRecoveryCode(ctx, txRef2, recovery[0], "127.0.0.1", "test", now)
	if err != nil || res2.State.Step != StepComplete {
		t.Fatalf("VerifyRecoveryCode failed: res=%+v err=%v", res2, err)
	}

	// Reusing recovery code must fail.
	txRef3, _, _ := svc.StartTransaction(ctx, "", TxPayload{Kind: TxKindPortal}, now)
	_, _ = svc.AuthenticatePassword(ctx, txRef3, "steven", "correct horse battery", "127.0.0.1", "test", now)
	if _, err := svc.VerifyRecoveryCode(ctx, txRef3, recovery[0], "127.0.0.1", "test", now); !errors.Is(err, storage.ErrRecoveryCodeConsumed) {
		t.Fatalf("expected ErrRecoveryCodeConsumed, got %v", err)
	}
}

func TestInspectTransactionIncludesAppIconURL(t *testing.T) {
	ctx := context.Background()
	svc, _, _, acc, _ := setupLogin(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	created, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "grafana", DisplayName: "Grafana", Icon: "https://cdn.example.com/grafana.png",
		Mode: storage.AppModeOIDC, Preset: "grafana",
		RedirectURIs: []string{"https://grafana.lab.example.com/login/generic_oauth"},
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	txRef, _, err := svc.StartTransaction(ctx, created.Application.ID, TxPayload{Kind: TxKindOIDC}, now)
	if err != nil {
		t.Fatal(err)
	}
	st, err := svc.InspectTransaction(ctx, txRef, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if st.AppDisplayName != "Grafana" || st.AppIconURL != "https://cdn.example.com/grafana.png" {
		t.Fatalf("expected Grafana branding metadata, got %+v", st)
	}
}
