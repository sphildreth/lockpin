// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

func newTestStore(t *testing.T) storage.Provider {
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
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"),
		CreatedAt: time.Now().UTC(),
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDirectoryPrincipalsAndPersonasKillSwitch_T01_T07(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	svc := NewService(s, Options{
		PersonasEnabled: false,
		ArgonParams:     crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1},
		MinPasswordLen:  12,
		Issuer:          "https://auth.example.com",
	})

	// Synthetic rejected while personas_enabled=false.
	if _, err := svc.CreatePrincipal(ctx, CreatePrincipalInput{
		Kind: storage.PrincipalKindSynthetic, Username: "jane-test",
	}); !errors.Is(err, ErrPersonasDisabled) {
		t.Fatalf("expected ErrPersonasDisabled, got %v", err)
	}

	// Human + service succeed.
	human, err := svc.CreatePrincipal(ctx, CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "Steven", Email: "steven@example.com", Password: "correct horse battery",
	})
	if err != nil {
		t.Fatalf("create human failed: %v", err)
	}
	if human.UsernameNorm != "steven" {
		t.Fatalf("unexpected norm: %q", human.UsernameNorm)
	}
	if _, err := svc.CreatePrincipal(ctx, CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "ｓｔｅｖｅｎ",
	}); !errors.Is(err, storage.ErrUsernameTaken) {
		t.Fatalf("expected ErrUsernameTaken for NFKC duplicate, got %v", err)
	}
	if _, err := svc.CreatePrincipal(ctx, CreatePrincipalInput{
		Kind: storage.PrincipalKindService, Username: "backup-svc",
	}); err != nil {
		t.Fatalf("create service failed: %v", err)
	}

	// Invitation creates hashed token and optional outbox entry.
	inv, err := svc.CreateInvitation(ctx, CreateInvitationInput{
		EmailTo: "angie@example.com", TTL: time.Hour, CreatedBy: human.ID,
	})
	if err != nil {
		t.Fatalf("CreateInvitation failed: %v", err)
	}
	if inv.RawToken == "" || inv.EnrollURL == "" {
		t.Fatal("expected raw token and enroll URL")
	}
	msgs, err := s.ClaimOutboxMessages(ctx, 5, time.Now().UTC(), time.Now().UTC().Add(time.Minute))
	if err != nil || len(msgs) != 1 || msgs[0].Topic != "email.invite" {
		t.Fatalf("expected 1 email.invite outbox message, got %+v err=%v", msgs, err)
	}
}
