// SPDX-License-Identifier: Apache-2.0

package methods

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

func newTestStore(t *testing.T) (storage.Provider, storage.Principal) {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "test.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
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
	pid := crypto.NewUUIDv7()
	p, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: pid, Kind: storage.PrincipalKindHuman, Username: "alice", DisplayName: "Alice",
			Status: storage.PrincipalStatusActive, CreatedAt: now, UpdatedAt: now,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), PrincipalID: pid, Provider: "local", ExternalSubject: pid, LinkedAt: now,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func TestTOTPEnrollVerifyTamperAndRecovery_T03_T11(t *testing.T) {
	ctx := context.Background()
	s, p := newTestStore(t)

	key := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(key)
	env, _ := crypto.NewEnvelope(key)
	totpSvc := NewTOTPService(s, env, "LockPin")

	enroll, err := totpSvc.BeginEnrollment("alice")
	if err != nil {
		t.Fatalf("BeginEnrollment failed: %v", err)
	}
	if !bytes.HasPrefix(enroll.QRCodePNG, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatal("expected valid PNG QR code bytes")
	}
	liveCode, err := totp.GenerateCode(enroll.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := totpSvc.ConfirmEnrollment(ctx, p.ID, enroll.Secret, liveCode, p.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("ConfirmEnrollment failed: %v", err)
	}
	if len(recovery) != DefaultRecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", DefaultRecoveryCodeCount, len(recovery))
	}

	ok, err := totpSvc.VerifyCode(ctx, p.ID, liveCode)
	if err != nil || !ok {
		t.Fatalf("VerifyCode failed: ok=%v err=%v", ok, err)
	}

	// Single-use recovery code.
	if err := totpSvc.VerifyAndConsumeRecoveryCode(ctx, p.ID, recovery[0], time.Now().UTC(), "127.0.0.1"); err != nil {
		t.Fatalf("VerifyAndConsumeRecoveryCode failed: %v", err)
	}
	if err := totpSvc.VerifyAndConsumeRecoveryCode(ctx, p.ID, recovery[0], time.Now().UTC(), "127.0.0.1"); !errors.Is(err, storage.ErrRecoveryCodeConsumed) {
		t.Fatalf("expected ErrRecoveryCodeConsumed on reuse, got %v", err)
	}

	// T11: tampering with stored TOTP ciphertext must fail closed.
	cred, _ := s.GetTOTPCredential(ctx, p.ID)
	cred.SecretCiphertext[len(cred.SecretCiphertext)-1] ^= 0xff
	_ = s.SetTOTPCredential(ctx, cred, p.ID, "127.0.0.1")
	if _, err := totpSvc.VerifyCode(ctx, p.ID, liveCode); !errors.Is(err, crypto.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on tampered TOTP ciphertext, got %v", err)
	}
}

func TestWebAuthnStrictOriginConfig(t *testing.T) {
	s, p := newTestStore(t)
	wa, err := NewWebAuthnService(s, "LockPin", "auth.lab.example.com", "https://auth.lab.example.com")
	if err != nil {
		t.Fatalf("NewWebAuthnService failed: %v", err)
	}
	if wa.RPID() != "auth.lab.example.com" {
		t.Fatalf("RPID mismatch: %q", wa.RPID())
	}
	if len(wa.Origins()) != 1 || wa.Origins()[0] != "https://auth.lab.example.com" {
		t.Fatalf("Origins mismatch: %v", wa.Origins())
	}
	creation, _, err := wa.BeginRegistration(context.Background(), p, true)
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}
	if creation.Response.AuthenticatorSelection.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Fatalf("expected required resident key for discoverable passkey, got %q", creation.Response.AuthenticatorSelection.ResidentKey)
	}
	if creation.Response.AuthenticatorSelection.UserVerification != protocol.VerificationPreferred {
		t.Fatalf("expected preferred user verification for broad passkey manager compatibility, got %q", creation.Response.AuthenticatorSelection.UserVerification)
	}
}
