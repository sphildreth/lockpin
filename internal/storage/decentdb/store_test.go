// SPDX-License-Identifier: Apache-2.0
//go:build !nodecentdb

package decentdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/contracttest"
)

func TestDecentDBContract(t *testing.T) {
	contracttest.Run(t, func(t *testing.T) storage.Provider {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "lockpin.ddb")
		s, err := OpenRaw(context.Background(), dbPath)
		if err != nil {
			t.Fatalf("OpenRaw decentdb: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

func TestExclusiveFileLock_T10(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lockpin.ddb")
	s1, err := OpenRaw(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("first OpenRaw failed: %v", err)
	}
	defer s1.Close()

	if _, err := OpenRaw(context.Background(), dbPath); !errors.Is(err, storage.ErrVolumeLocked) {
		t.Fatalf("expected ErrVolumeLocked on second opener, got %v", err)
	}
}

func TestFailClosedMissingFile_T08(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nonexistent.ddb")
	if _, err := Open(context.Background(), dbPath); !errors.Is(err, storage.ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized for missing file, got %v", err)
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open must NOT create missing database file")
	}
	if _, err := os.Stat(dbPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open must NOT create lock file for missing database")
	}
}

func TestBackup_T13(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "lockpin.ddb")
	backupPath := filepath.Join(dir, "backup.ddb")

	s, err := OpenRaw(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	kp, err := crypto.GenerateSigningKey(crypto.AlgRS256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"), CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}

	if err := s.Backup(ctx, backupPath); err != nil {
		t.Fatalf("Backup failed: %v", err)
	}
	restored, err := Open(ctx, backupPath)
	if err != nil {
		t.Fatalf("Open restored backup failed: %v", err)
	}
	defer restored.Close()

	keys, err := restored.ListSigningKeys(ctx)
	if err != nil || len(keys) != 1 || keys[0].KID != kp.KID {
		t.Fatalf("restored signing keys mismatch: keys=%+v err=%v", keys, err)
	}
}

func TestEncryptedDecentDBRoundtripAndBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "encrypted.ddb")
	backupPath := filepath.Join(dir, "encrypted-backup.ddb")

	mk1 := make([]byte, crypto.MasterKeySize)
	mk2 := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(mk1)
	_, _ = rand.Read(mk2)
	env1, err := crypto.NewEnvelope(mk1)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := crypto.NewEnvelope(mk2)
	if err != nil {
		t.Fatal(err)
	}

	s, err := OpenRawWithOptions(ctx, dbPath, OpenOptions{EncryptionKeyHex: env1.DecentDBKeyHex()})
	if err != nil {
		t.Fatalf("OpenRawWithOptions encrypted failed: %v", err)
	}
	kp, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"), CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	const markerEmail = "tde_secret_marker_user@example.test"
	pid := crypto.NewUUIDv7()
	if _, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: pid, Kind: storage.PrincipalKindHuman, Username: "tdeuser",
			DisplayName: "TDE User", Email: markerEmail, Status: storage.PrincipalStatusActive,
			CreatedAt: now, UpdatedAt: now,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), PrincipalID: pid, Provider: "local",
			ExternalSubject: pid, LinkedAt: now,
		},
		ActorID: pid, ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Raw database bytes must not contain plaintext marker email.
	rawBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawBytes, []byte(markerEmail)) {
		t.Fatalf("expected encrypted .ddb file not to contain plaintext %q", markerEmail)
	}

	// Opening without key or with wrong key must fail.
	if bad, err := Open(ctx, dbPath); err == nil {
		_ = bad.Close()
		t.Fatal("expected Open without encryption key to fail")
	}
	if bad, err := OpenWithOptions(ctx, dbPath, OpenOptions{EncryptionKeyHex: env2.DecentDBKeyHex()}); err == nil {
		_ = bad.Close()
		t.Fatal("expected OpenWithOptions with wrong key to fail")
	}

	// Reopen with correct key, verify principal, and create backup.
	s, err = OpenWithOptions(ctx, dbPath, OpenOptions{EncryptionKeyHex: env1.DecentDBKeyHex()})
	if err != nil {
		t.Fatalf("reopen encrypted failed: %v", err)
	}
	got, err := s.GetPrincipalByID(ctx, pid)
	if err != nil || got.Email != markerEmail {
		t.Fatalf("expected principal email %q, got %+v err=%v", markerEmail, got, err)
	}
	if err := s.Backup(ctx, backupPath); err != nil {
		t.Fatalf("encrypted Backup failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Backup must fail without key and succeed with correct key.
	if bad, err := Open(ctx, backupPath); err == nil {
		_ = bad.Close()
		t.Fatal("expected encrypted backup to fail opening without key")
	}
	restored, err := OpenWithOptions(ctx, backupPath, OpenOptions{EncryptionKeyHex: env1.DecentDBKeyHex()})
	if err != nil {
		t.Fatalf("open encrypted backup with key failed: %v", err)
	}
	defer restored.Close()
	gotBackup, err := restored.GetPrincipalByID(ctx, pid)
	if err != nil || gotBackup.Email != markerEmail {
		t.Fatalf("restored principal mismatch: %+v err=%v", gotBackup, err)
	}
}
