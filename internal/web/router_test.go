// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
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

func newTestServer(t *testing.T) (http.Handler, storage.Provider, string) {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "web.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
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

func TestAdminEditUsersGroupsAppsAndGrants(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doJSON := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.AddCookie(csrfCookie)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-LockPin-CSRF", csrfTok)
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Enroll admin.
	w := doJSON(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "admin1", "display_name": "Admin One",
		"email": "admin1@lab.example.com", "password": "correct horse battery",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", w.Code, w.Body.String())
	}
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}
	w = doJSON(http.MethodGet, "/api/v1/session", nil, adminCookie)
	var sess struct {
		Principal struct {
			ID string `json:"id"`
		} `json:"principal"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	adminID := sess.Principal.ID

	// Self-demote and self-disable must fail closed with 400.
	if w := doJSON(http.MethodPatch, "/api/v1/admin/principals/"+adminID, map[string]any{"is_system_admin": false}, adminCookie); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on self-demote, got %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(http.MethodPost, "/api/v1/admin/principals/"+adminID+"/disable", nil, adminCookie); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on self-disable, got %d %s", w.Code, w.Body.String())
	}

	// Create & edit non-admin user.
	w = doJSON(http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob", "password": "bob secret password",
	}, adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create bob failed: %d %s", w.Code, w.Body.String())
	}
	var bob struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &bob)

	w = doJSON(http.MethodPatch, "/api/v1/admin/principals/"+bob.ID, map[string]any{
		"display_name": "Bob Updated", "email": "bob@lab.example.com",
	}, adminCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Bob Updated") {
		t.Fatalf("update bob failed: %d %s", w.Code, w.Body.String())
	}

	// Log in as bob.
	w = doJSON(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "bob secret password",
	})
	var bobCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			bobCookie = c
		}
	}

	// Group CRUD + member management.
	w = doJSON(http.MethodPost, "/api/v1/admin/groups", map[string]string{"slug": "homelab", "display_name": "Homelab"}, adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group failed: %d %s", w.Code, w.Body.String())
	}
	var grp struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &grp)

	if w := doJSON(http.MethodPost, "/api/v1/admin/groups/"+grp.ID+"/members", map[string]string{"principal_id": bob.ID}, adminCookie); w.Code != http.StatusNoContent {
		t.Fatalf("add member failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/v1/admin/groups/"+grp.ID+"/members", nil, adminCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "bob") {
		t.Fatalf("list group members failed: %d %s", w.Code, w.Body.String())
	}

	// Application create, edit, rotate secret, grant, verify bob portal, remove grant, verify hidden, delete app & group.
	w = doJSON(http.MethodPost, "/api/v1/admin/applications", map[string]any{
		"slug": "pve", "display_name": "Proxmox", "icon": "https://cdn.example.com/pve.png",
		"mode": "oidc", "preset": "proxmox",
		"redirect_uris": []string{"https://pve.lab.example.com/"}, "show_in_portal": true, "enabled": true,
	}, adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create app failed: %d %s", w.Code, w.Body.String())
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' data: https:") {
		t.Fatalf("expected CSP img-src to allow https: branding images, got %q", csp)
	}
	var app struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &app)

	w = doJSON(http.MethodPut, "/api/v1/admin/applications/"+app.ID, map[string]any{
		"display_name": "Proxmox VE 9", "icon": "https://cdn.example.com/pve-v9.png",
		"signing_alg": "EdDSA", "require_pkce": true,
		"redirect_uris": []string{"https://pve.lab.example.com/", "https://pve2.lab.example.com/"},
	}, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update app failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/v1/admin/applications", nil, adminCookie)
	if !strings.Contains(w.Body.String(), "https://cdn.example.com/pve-v9.png") {
		t.Fatalf("expected updated icon URL in admin list, got %s", w.Body.String())
	}

	w = doJSON(http.MethodPost, "/api/v1/admin/applications/"+app.ID+"/rotate-secret", nil, adminCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "client_secret") {
		t.Fatalf("rotate secret failed: %d %s", w.Code, w.Body.String())
	}

	// Grant group access to app.
	w = doJSON(http.MethodPost, "/api/v1/admin/applications/"+app.ID+"/grants", map[string]any{
		"group_id": grp.ID, "app_roles": []string{"Administrator"},
	}, adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("add grant failed: %d %s", w.Code, w.Body.String())
	}

	// Bob now sees Proxmox VE 9 in /api/v1/account/apps.
	w = doJSON(http.MethodGet, "/api/v1/account/apps", nil, bobCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Proxmox VE 9") {
		t.Fatalf("expected bob to see granted app, got %d %s", w.Code, w.Body.String())
	}

	// Remove grant -> bob no longer sees it.
	w = doJSON(http.MethodGet, "/api/v1/admin/applications/"+app.ID+"/grants", nil, adminCookie)
	var grants []struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &grants)
	if len(grants) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(grants))
	}
	if w := doJSON(http.MethodDelete, "/api/v1/admin/applications/"+app.ID+"/grants/"+grants[0].ID, nil, adminCookie); w.Code != http.StatusNoContent {
		t.Fatalf("delete grant failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/v1/account/apps", nil, bobCookie)
	if strings.Contains(w.Body.String(), "Proxmox VE 9") {
		t.Fatalf("bob should no longer see app after grant removal: %s", w.Body.String())
	}

	// Remove member, delete app, delete group.
	if w := doJSON(http.MethodDelete, "/api/v1/admin/groups/"+grp.ID+"/members/"+bob.ID, nil, adminCookie); w.Code != http.StatusNoContent {
		t.Fatalf("remove member failed: %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(http.MethodDelete, "/api/v1/admin/applications/"+app.ID, nil, adminCookie); w.Code != http.StatusNoContent {
		t.Fatalf("delete app failed: %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(http.MethodDelete, "/api/v1/admin/groups/"+grp.ID, nil, adminCookie); w.Code != http.StatusNoContent {
		t.Fatalf("delete group failed: %d %s", w.Code, w.Body.String())
	}
}

func TestAdminPrincipalDetailAndSessionRevocation(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doJSON := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.AddCookie(csrfCookie)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-LockPin-CSRF", csrfTok)
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Enroll admin.
	w := doJSON(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice Admin",
		"email": "alice@example.com", "password": "alice secret password",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("enroll admin failed: %d %s", w.Code, w.Body.String())
	}
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}

	login := func(username, password string) *http.Cookie {
		lw := doJSON(http.MethodPost, "/api/v1/auth/password", map[string]string{
			"username": username, "password": password,
		})
		if lw.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", username, lw.Code, lw.Body.String())
		}
		for _, c := range lw.Result().Cookies() {
			if strings.Contains(c.Name, "lockpin_session") {
				return c
			}
		}
		t.Fatalf("no session cookie returned for %s", username)
		return nil
	}

	// Create target user bob + two active browser sessions.
	w = doJSON(http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob User",
		"email": "bob@example.com", "password": "bob secret password",
	}, adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create bob failed: %d %s", w.Code, w.Body.String())
	}
	var bob struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &bob)

	bobCookie1 := login("bob", "bob secret password")
	bobCookie2 := login("bob", "bob secret password")

	// Create group + membership + app + both group & direct grants.
	w = doJSON(http.MethodPost, "/api/v1/admin/groups", map[string]string{"slug": "writers", "display_name": "Writers"}, adminCookie)
	var grp struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &grp)
	_ = doJSON(http.MethodPost, "/api/v1/admin/groups/"+grp.ID+"/members", map[string]string{"principal_id": bob.ID}, adminCookie)

	w = doJSON(http.MethodPost, "/api/v1/admin/applications", map[string]any{
		"slug": "narravo", "display_name": "Narravo", "mode": "oidc", "preset": "custom",
		"redirect_uris":  []string{"https://narravo.example.com/api/auth/callback/lockpin"},
		"show_in_portal": true, "enabled": true,
	}, adminCookie)
	var app struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &app)

	_ = doJSON(http.MethodPost, "/api/v1/admin/applications/"+app.ID+"/grants", map[string]any{
		"group_id": grp.ID, "app_roles": []string{"editor"},
	}, adminCookie)
	_ = doJSON(http.MethodPost, "/api/v1/admin/applications/"+app.ID+"/grants", map[string]any{
		"principal_id": bob.ID, "app_roles": []string{"admin"},
	}, adminCookie)

	// SPA deep link must return HTML shell.
	spaReq := httptest.NewRequest(http.MethodGet, "/admin/principals/"+bob.ID, nil)
	spaW := httptest.NewRecorder()
	h.ServeHTTP(spaW, spaReq)
	if spaW.Code != http.StatusOK || !strings.Contains(spaW.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected SPA HTML for /admin/principals/{id}, got %d %s", spaW.Code, spaW.Header().Get("Content-Type"))
	}

	// Non-admin must get 403.
	if w := doJSON(http.MethodGet, "/api/v1/admin/principals/"+bob.ID, nil, bobCookie1); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin detail request, got %d", w.Code)
	}

	// Unknown ID must return 404.
	if w := doJSON(http.MethodGet, "/api/v1/admin/principals/does-not-exist", nil, adminCookie); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown principal, got %d", w.Code)
	}

	// Admin fetches profile detail.
	w = doJSON(http.MethodGet, "/api/v1/admin/principals/"+bob.ID, nil, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("get principal detail failed: %d %s", w.Code, w.Body.String())
	}
	var detail struct {
		Principal struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"principal"`
		Groups []struct {
			Slug string `json:"slug"`
		} `json:"groups"`
		Grants []struct {
			ApplicationSlug string   `json:"application_slug"`
			Source          string   `json:"source"`
			AppRoles        []string `json:"app_roles"`
		} `json:"grants"`
		Sessions []struct {
			ID string `json:"id"`
		} `json:"sessions"`
		Security struct {
			HasPassword bool `json:"has_password"`
		} `json:"security"`
		Stats struct {
			ActiveSessionsCount int `json:"active_sessions_count"`
			GroupsCount         int `json:"groups_count"`
			GrantsCount         int `json:"grants_count"`
			AuthorizedAppsCount int `json:"authorized_apps_count"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal detail failed: %v", err)
	}
	if detail.Principal.Username != "bob" || !detail.Security.HasPassword {
		t.Fatalf("unexpected principal/security payload: %+v", detail)
	}
	if detail.Stats.ActiveSessionsCount != 2 || detail.Stats.GroupsCount != 1 || detail.Stats.GrantsCount != 2 || detail.Stats.AuthorizedAppsCount != 1 {
		t.Fatalf("unexpected stats: %+v", detail.Stats)
	}

	// Mismatched session revocation returns 404.
	if w := doJSON(http.MethodDelete, "/api/v1/admin/principals/does-not-exist/sessions/"+detail.Sessions[0].ID, nil, adminCookie); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown principal session delete, got %d", w.Code)
	}

	// Revoke one session.
	firstSessID := detail.Sessions[0].ID
	w = doJSON(http.MethodDelete, "/api/v1/admin/principals/"+bob.ID+"/sessions/"+firstSessID, nil, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke single session failed: %d %s", w.Code, w.Body.String())
	}
	// Repeat revoke returns 404.
	if w := doJSON(http.MethodDelete, "/api/v1/admin/principals/"+bob.ID+"/sessions/"+firstSessID, nil, adminCookie); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 revoking already-revoked session, got %d", w.Code)
	}

	// Revoke all remaining sessions.
	w = doJSON(http.MethodPost, "/api/v1/admin/principals/"+bob.ID+"/sessions/revoke-all", nil, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke-all sessions failed: %d %s", w.Code, w.Body.String())
	}
	var revResp struct {
		RevokedCount int  `json:"revoked_count"`
		SelfRevoked  bool `json:"self_revoked"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &revResp)
	if revResp.RevokedCount != 1 || revResp.SelfRevoked {
		t.Fatalf("unexpected revoke-all response: %+v", revResp)
	}

	// Both of bob's session cookies are now immediately unauthenticated.
	for i, c := range []*http.Cookie{bobCookie1, bobCookie2} {
		chk := doJSON(http.MethodGet, "/api/v1/session", nil, c)
		var sr struct {
			Authenticated bool `json:"authenticated"`
		}
		_ = json.Unmarshal(chk.Body.Bytes(), &sr)
		if sr.Authenticated {
			t.Fatalf("expected bob cookie %d to be invalidated", i+1)
		}
	}

	// Audit log contains admin.sessions.revoke_all.
	auditW := doJSON(http.MethodGet, "/api/v1/admin/audit?event_type=admin.sessions.revoke_all", nil, adminCookie)
	if auditW.Code != http.StatusOK || !strings.Contains(auditW.Body.String(), bob.ID) {
		t.Fatalf("expected revoke_all audit event for bob, got %d %s", auditW.Code, auditW.Body.String())
	}
}

func TestPasswordChangeRequiresCurrentAndRevokesOtherSessions(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doJSON := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.AddCookie(csrfCookie)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-LockPin-CSRF", csrfTok)
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Verify CSP omits trailing '*' on form-action.
	w := doJSON(http.MethodGet, "/healthz", nil)
	if csp := w.Header().Get("Content-Security-Policy"); strings.Contains(csp, "form-action 'self' *") || !strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("expected strict form-action 'self' in CSP, got %q", csp)
	}

	// Enroll admin via bootstrap invitation (created_by IS NULL -> atomic system admin).
	w = doJSON(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "old secret password",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", w.Code, w.Body.String())
	}
	var sess1 *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			sess1 = c
		}
	}
	// Second concurrent/separate session for Alice.
	w = doJSON(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "old secret password",
	})
	var sess2 *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			sess2 = c
		}
	}

	// Missing current password -> 400.
	if w := doJSON(http.MethodPost, "/api/v1/account/password", map[string]string{
		"new_password": "new secret password 123",
	}, sess1); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without current_password, got %d %s", w.Code, w.Body.String())
	}
	// Wrong current password -> 401.
	if w := doJSON(http.MethodPost, "/api/v1/account/password", map[string]string{
		"current_password": "wrong password", "new_password": "new secret password 123",
	}, sess1); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong current_password, got %d %s", w.Code, w.Body.String())
	}
	// Valid change -> 200, sess1 remains valid, sess2 is revoked.
	if w := doJSON(http.MethodPost, "/api/v1/account/password", map[string]string{
		"current_password": "old secret password", "new_password": "new secret password 123",
	}, sess1); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on password change, got %d %s", w.Code, w.Body.String())
	}
	var s1, s2 struct{ Authenticated bool }
	_ = json.Unmarshal(doJSON(http.MethodGet, "/api/v1/session", nil, sess1).Body.Bytes(), &s1)
	_ = json.Unmarshal(doJSON(http.MethodGet, "/api/v1/session", nil, sess2).Body.Bytes(), &s2)
	if !s1.Authenticated {
		t.Fatal("expected current session to remain authenticated")
	}
	if s2.Authenticated {
		t.Fatal("expected other session to be revoked after password change")
	}
}
