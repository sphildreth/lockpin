// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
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

func newTestServer(t *testing.T) (http.Handler, storage.Provider, string) {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "web.ddb"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(mk)
	env, _ := crypto.NewEnvelope(mk)
	kp, _ := crypto.GenerateSigningKey(crypto.AlgRS256)
	rawInv, invHash, _ := crypto.GenerateToken(32)
	now := time.Now().UTC().Truncate(time.Microsecond)

	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"), CreatedAt: now,
	}}, storage.Invitation{
		ID: crypto.NewUUIDv7(), TokenSHA256: invHash, PresetGroups: []string{}, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Issuer: "https://auth.lab.example.com",
		Security: config.SecurityConfig{
			MasterKey:          strings.Repeat("ab", 32),
			SessionIdleTimeout: config.Duration(12 * time.Hour),
			SessionMaxLifetime: config.Duration(168 * time.Hour),
			PasswordMinLength:  12,
			Argon2MemoryKiB:    19456,
			Argon2Iterations:   2,
			Argon2Parallelism:  1,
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
	totpSvc := methods.NewTOTPService(s, env, "LockPin")
	waSvc, err := methods.NewWebAuthnService(s, "LockPin", cfg.WebAuthnRPID(), cfg.IssuerOrigin())
	if err != nil {
		t.Fatal(err)
	}
	loginSvc := login.NewService(s, dir, acc, pw, totpSvc, waSvc, cfg)

	srv := NewServer(ServerDeps{
		Config:    cfg,
		Store:     s,
		Directory: dir,
		Access:    acc,
		Login:     loginSvc,
		Passwords: pw,
		TOTP:      totpSvc,
		WebAuthn:  waSvc,
	})
	return srv.Handler(), s, rawInv
}

func fetchCSRF(t *testing.T, h http.Handler, extraCookies ...*http.Cookie) (string, *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	for _, c := range extraCookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/session status=%d", w.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	var csrfCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_csrf") {
			csrfCookie = c
		}
	}
	return body.CSRFToken, csrfCookie
}

func TestSPARoutingCSRFNoticesAndAdminIsolation_T19_T20_T24(t *testing.T) {
	ctx := context.Background()
	h, store, rawInv := newTestServer(t)

	// T19: Declared SPA deep links return 200 HTML shell.
	for _, route := range []string{"/", "/login", "/enroll", "/account/security", "/admin/principals"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, route, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("expected 200 HTML for %s, got %d ct=%q", route, w.Code, w.Header().Get("Content-Type"))
		}
	}

	// Static brand assets from ui/public/ are served with exact MIME types.
	for path, wantCT := range map[string]string{
		"/favicon.ico":          "image/x-icon",
		"/favicon.svg":          "image/svg+xml",
		"/apple-touch-icon.png": "image/png",
		"/icon-192x192.png":     "image/png",
		"/icon-512x512.png":     "image/png",
		"/logo.svg":             "image/svg+xml",
		"/logo-dark.svg":        "image/svg+xml",
		"/logo.png":             "image/png",
		"/logo-with-text.png":   "image/png",
		"/site.webmanifest":     "application/manifest+json",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for static asset %s, got %d", path, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != wantCT {
			t.Fatalf("asset %s Content-Type: want %q, got %q", path, wantCT, got)
		}
	}

	// T19: Missing static assets, unknown API, unknown OIDC, unknown random path return real 404 (never HTML).
	for _, missing := range []string{"/assets/missing.js", "/api/v1/unknown", "/oidc/unknown", "/definitely-not-a-route"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, missing, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", missing, w.Code)
		}
		if strings.Contains(strings.ToLower(w.Body.String()), "<html") || strings.Contains(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s MUST NOT return SPA HTML shell", missing)
		}
	}

	// T24: /notices returns Apache-2.0 text/plain attribution.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/notices", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Apache License, Version 2.0") {
		t.Fatalf("unexpected /notices response: %d", w.Code)
	}

	// T19: Mutating API without CSRF header or cross-site Sec-Fetch-Site must return 403.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", w.Code)
	}
	csrfTok, csrfCookie := fetchCSRF(t, h)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	req.AddCookie(csrfCookie)
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", w.Code)
	}

	// Enroll first user via bootstrap invitation -> becomes system admin.
	enrollPayload, _ := json.Marshal(map[string]string{
		"token": rawInv, "username": "steven-admin", "display_name": "Steven",
		"email": "steven@lab.example.com", "password": "correct horse battery",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/enroll", bytes.NewReader(enrollPayload))
	req.AddCookie(csrfCookie)
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap enroll failed: %d %s", w.Code, w.Body.String())
	}
	var adminSessCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminSessCookie = c
		}
	}
	if adminSessCookie == nil {
		t.Fatal("missing admin session cookie after enroll")
	}

	// Admin creates a non-admin user.
	uPayload, _ := json.Marshal(map[string]any{
		"kind": "human", "username": "regular", "display_name": "Regular User",
		"password": "regular password here", "is_system_admin": false,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/principals", bytes.NewReader(uPayload))
	req.AddCookie(csrfCookie)
	req.AddCookie(adminSessCookie)
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("admin create user failed: %d %s", w.Code, w.Body.String())
	}

	// Log in as non-admin user.
	loginPayload, _ := json.Marshal(map[string]string{"username": "regular", "password": "regular password here"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", bytes.NewReader(loginPayload))
	req.AddCookie(csrfCookie)
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("regular user login failed: %d %s", w.Code, w.Body.String())
	}
	var userSessCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			userSessCookie = c
		}
	}

	// T20: Every /api/v1/admin/* endpoint rejects non-admin with 403 and emits denied audit event.
	for _, path := range []string{
		"/api/v1/admin/principals",
		"/api/v1/admin/groups",
		"/api/v1/admin/applications",
		"/api/v1/admin/keys",
		"/api/v1/admin/audit",
	} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(userSessCookie)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("non-admin GET %s: expected 403, got %d", path, w.Code)
		}
	}
	denied, err := store.ListAuditEvents(ctx, storage.AuditFilter{EventType: "admin.access_denied", Outcome: storage.AuditOutcomeDenied, Limit: 20})
	if err != nil || len(denied) < 5 {
		t.Fatalf("expected >= 5 admin.access_denied audit rows, got %d (err=%v)", len(denied), err)
	}
}
