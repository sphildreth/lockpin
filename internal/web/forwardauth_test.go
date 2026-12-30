// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

func TestForwardAuthAndProxyTrust_T18(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "fw.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	kp, _ := crypto.GenerateSigningKey(crypto.AlgRS256)
	now := time.Now().UTC().Truncate(time.Microsecond)
	_ = s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"), CreatedAt: now,
	}}, storage.Invitation{})

	cfg := &config.Config{
		Issuer:         "https://auth.lab.example.com",
		TrustedProxies: []string{"10.10.0.0/24"},
		Security: config.SecurityConfig{
			MasterKey:          strings.Repeat("ab", 32),
			SessionIdleTimeout: config.Duration(12 * time.Hour),
			SessionMaxLifetime: config.Duration(168 * time.Hour),
			PasswordMinLength:  12,
			Argon2MemoryKiB:    65536,
			Argon2Iterations:   3,
			Argon2Parallelism:  2,
		},
		Storage: config.StorageConfig{
			Provider: config.ProviderDecentDB,
			DecentDB: config.DecentDBConfig{Path: "/tmp/test.ddb"},
		},
		Logging: config.LoggingConfig{Level: "info", Format: "json"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	fastArgon := crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1}
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	loginSvc := login.NewService(s, dir, acc, pw, nil, nil, cfg)

	u, _ := dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "angie", Email: "angie@lab.example.com",
	})
	g, _ := dir.CreateGroup(ctx, "family", "Family", "", u.ID, "10.10.0.1")
	_ = dir.AddGroupMember(ctx, g.ID, u.ID, u.ID, "10.10.0.1")
	rawSess, _, _ := loginSvc.CreateSession(ctx, u.ID, "local", []string{"pwd"}, &now, nil, nil, "10.10.0.1", "test", now)

	appRes, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "ai-dashboard", DisplayName: "AI Dashboard", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://dashboard.lab.example.com", ShowInPortal: true, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	handler := ForwardAuthHandler(cfg, s, acc, loginSvc)

	// 1. Untrusted proxy peer rejected with 403 and zero identity headers.
	req := httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "203.0.113.55:12345"
	req.Header.Set("X-LockPin-User", "spoofed-admin")
	req.Header.Set("Remote-User", "spoofed-remote")
	req.Header.Set("Remote-Email", "evil@example.com")
	req.Header.Set("Remote-Name", "Evil")
	req.Header.Set("Remote-Groups", "admins")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || w.Header().Get("X-LockPin-User") != "" || req.Header.Get("Remote-User") != "" || req.Header.Get("Remote-Email") != "" || req.Header.Get("Remote-Name") != "" || req.Header.Get("Remote-Groups") != "" {
		t.Fatalf("expected 403 with stripped headers for untrusted peer, got %d user=%q remote=%+v", w.Code, w.Header().Get("X-LockPin-User"), req.Header)
	}

	// 2. Unauthenticated browser request redirects to LockPin /login (never evil X-Forwarded-Host).
	req = httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "10.10.0.5:4321"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-Method", "GET")
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	req.Header.Set("X-Forwarded-Uri", "/metrics?tab=cpu")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "https://auth.lab.example.com/login?tx=") {
		t.Fatalf("expected 302 to login tx, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// 3. Unauthenticated XHR gets 401.
	req = httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "10.10.0.5:4321"
	req.Header.Set("Accept", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for XHR miss, got %d", w.Code)
	}

	// 4. Full IdP session cookie MUST be rejected on /auth/forward (MEDIUM-07 isolation).
	req = httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "10.10.0.5:4321"
	req.Header.Set("X-LockPin-User", "spoofed")
	req.Header.Set("X-Forwarded-User", "spoofed-xfu")
	req.Header.Set("X-Auth-Request-User", "spoofed-xaru")
	req.Header.Set("X-Remote-User", "spoofed-xru")
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: rawSess})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || w.Header().Get("X-LockPin-User") != "" ||
		req.Header.Get("X-Forwarded-User") != "" || req.Header.Get("X-Auth-Request-User") != "" || req.Header.Get("X-Remote-User") != "" {
		t.Fatalf("expected 401 with stripped headers for full IdP session on /auth/forward, got %d", w.Code)
	}

	// Mint app-scoped Forward Auth session for ai-dashboard.
	rawFASess, _, err := loginSvc.CreateSession(ctx, u.ID, login.ForwardAuthSourcePrefix+appRes.Application.ID, []string{"pwd"}, &now, nil, nil, "10.10.0.1", "test-agent", now)
	if err != nil {
		t.Fatal(err)
	}

	// 5. Authenticated (app-scoped) but unauthorized principal gets 403 + denied audit event.
	req = httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "10.10.0.5:4321"
	req.Header.Set("X-LockPin-User", "spoofed")
	req.AddCookie(&http.Cookie{Name: ForwardAuthCookieName(true, "ai-dashboard"), Value: rawFASess})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || w.Header().Get("X-LockPin-User") != "" {
		t.Fatalf("expected 403 for unauthorized user, got %d", w.Code)
	}

	// 6. Grant group access -> 200 OK with sanitized X-LockPin-* headers.
	_ = acc.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: appRes.Application.ID, GroupID: g.ID,
	}, u.ID, "10.10.0.1")
	req = httptest.NewRequest(http.MethodGet, "/auth/forward?app=ai-dashboard", nil)
	req.RemoteAddr = "10.10.0.5:4321"
	req.AddCookie(&http.Cookie{Name: ForwardAuthCookieName(true, "ai-dashboard"), Value: rawFASess})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorized user, got %d", w.Code)
	}
	if w.Header().Get("X-LockPin-User") != "angie" || w.Header().Get("X-LockPin-Groups") != "family" || w.Header().Get("X-LockPin-Email") != "angie@lab.example.com" {
		t.Fatalf("unexpected identity headers: %+v", w.Header())
	}
}
