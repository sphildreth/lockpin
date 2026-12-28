// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestCLIFailClosedStartup_T08(t *testing.T) {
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
	if !strings.Contains(out.String(), "[OK] active RS256 and EdDSA signing keys decrypt cleanly") {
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
