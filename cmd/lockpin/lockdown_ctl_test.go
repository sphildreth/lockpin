// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
	"github.com/sphildreth/lockpin/internal/web"
)

func TestControlSocketHardening_MEDIUM06(t *testing.T) {
	tmp := t.TempDir()
	sockDir := filepath.Join(tmp, "ctl")
	if err := os.MkdirAll(sockDir, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sockDir, 0o775)
	sockPath := filepath.Join(sockDir, "lockpin.ctl.sock")

	// 1. Refuse to use/chmod an existing overly permissive parent directory.
	if err := os.WriteFile(sockPath, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := startLockdownControlSocket(context.Background(), sockPath, nil, nil, false); err == nil || !strings.Contains(err.Error(), "group/world-writable") {
		t.Fatalf("expected error refusing overly permissive socket directory, got %v", err)
	}
	if fi, err := os.Stat(sockDir); err != nil || fi.Mode().Perm() != 0o775 {
		t.Fatalf("expected socket dir permissions unchanged, got %v err=%v", fi.Mode().Perm(), err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 2. Refuse to remove a non-socket regular file at sockPath.
	if _, err := startLockdownControlSocket(context.Background(), sockPath, nil, nil, false); err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("expected error refusing to remove non-socket file, got %v", err)
	}
	if data, err := os.ReadFile(sockPath); err != nil || string(data) != "keep-me" {
		t.Fatalf("expected regular file preserved, got %q err=%v", string(data), err)
	}
	_ = os.Remove(sockPath)

	// Bootstrap DecentDB store for live socket transition tests.
	dbPath := filepath.Join(tmp, "test.ddb")
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, dbPath)
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	masterKey := make([]byte, crypto.MasterKeySize)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	env, err := crypto.NewEnvelope(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := env.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: ct, CreatedAt: time.Now().UTC(),
	}}, storage.Invitation{
		ID: crypto.NewUUIDv7(), TokenSHA256: crypto.HashTokenSHA256("inv"), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Issuer: "https://auth.example.com"}
	lm := web.NewLockdownManager(cfg, s, env, nil, nil, nil)
	cleanup, err := startLockdownControlSocket(ctx, sockPath, s, lm, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// 2. Parent directory tightened to 0700 and socket created as 0600.
	dirInfo, err := os.Stat(sockDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected control socket dir mode 0700, got %04o", perm)
	}
	sockInfo, err := os.Stat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected control socket mode 0600, got %04o", perm)
	}

	send := func(req lockdownCTLRequest) lockdownCTLResponse {
		t.Helper()
		conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := json.NewEncoder(conn).Encode(req); err != nil {
			t.Fatal(err)
		}
		var resp lockdownCTLResponse
		if err := json.NewDecoder(conn).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 3. Evacuate without server-side confirmation MUST be rejected.
	r1 := send(lockdownCTLRequest{Op: "evacuate", Reason: "unconfirmed"})
	if r1.OK || !strings.Contains(r1.Error, "EVACUATE") {
		t.Fatalf("expected unconfirmed evacuate rejected, got %+v", r1)
	}

	// 4. Spoofed actor/source ignored in favor of peer UID & control_socket source.
	r2 := send(lockdownCTLRequest{
		Op: "freeze", Reason: "spoof attempt", Actor: "evil-admin", Source: "tty",
	})
	if !r2.OK || r2.Result == nil {
		t.Fatalf("expected freeze to succeed, got %+v", r2)
	}
	if !strings.HasPrefix(r2.Result.State.Actor, "control_socket:uid=") || r2.Result.State.Source != "control_socket" {
		t.Fatalf("expected server-derived actor/source, got actor=%q source=%q", r2.Result.State.Actor, r2.Result.State.Source)
	}

	// 5. Evacuate WITH confirm: "EVACUATE" succeeds.
	r3 := send(lockdownCTLRequest{
		Op: "evacuate", Reason: "confirmed breach", Confirm: "EVACUATE",
	})
	if !r3.OK || r3.Result == nil || r3.Result.State.Mode != storage.LockdownEvacuate {
		t.Fatalf("expected confirmed evacuate to succeed, got %+v", r3)
	}
}
