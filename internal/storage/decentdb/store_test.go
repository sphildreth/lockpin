// SPDX-License-Identifier: Apache-2.0
//go:build !nodecentdb

package decentdb

import (
	"context"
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
