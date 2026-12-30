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
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/oidc"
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
			AdminRequireMFA:    func() *bool { b := false; return &b }(),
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
	// Valid change -> 200, sess1 is rotated (old token revoked, new cookie valid), sess2 is revoked.
	pwChangeW := doJSON(http.MethodPost, "/api/v1/account/password", map[string]string{
		"current_password": "old secret password", "new_password": "new secret password 123",
	}, sess1)
	if pwChangeW.Code != http.StatusOK {
		t.Fatalf("expected 200 on password change, got %d %s", pwChangeW.Code, pwChangeW.Body.String())
	}
	var newSess1 *http.Cookie
	for _, c := range pwChangeW.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			newSess1 = c
		}
	}
	if newSess1 == nil || newSess1.Value == sess1.Value {
		t.Fatalf("expected rotated session cookie on password change, old=%q new=%v", sess1.Value, newSess1)
	}
	var sOld, sNew, s2 struct{ Authenticated bool }
	_ = json.Unmarshal(doJSON(http.MethodGet, "/api/v1/session", nil, sess1).Body.Bytes(), &sOld)
	_ = json.Unmarshal(doJSON(http.MethodGet, "/api/v1/session", nil, newSess1).Body.Bytes(), &sNew)
	_ = json.Unmarshal(doJSON(http.MethodGet, "/api/v1/session", nil, sess2).Body.Bytes(), &s2)
	if sOld.Authenticated {
		t.Fatal("expected old session token to be revoked after password change rotation")
	}
	if !sNew.Authenticated {
		t.Fatal("expected rotated current session to remain authenticated")
	}
	if s2.Authenticated {
		t.Fatal("expected other session to be revoked after password change")
	}
}

func TestAdminAndAccountOverviewDashboards(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doJSON := func(method, path string, body any, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.RemoteAddr = ip + ":12345"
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

	// Unauthenticated overview requests must fail closed with 401.
	if w := doJSON(http.MethodGet, "/api/v1/account/overview", nil, "198.51.100.1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated account overview, got %d", w.Code)
	}
	if w := doJSON(http.MethodGet, "/api/v1/admin/overview", nil, "198.51.100.1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated admin overview, got %d", w.Code)
	}

	// Enroll admin from IP 198.51.100.10.
	w := doJSON(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
	}, "198.51.100.10")
	if w.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", w.Code, w.Body.String())
	}
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}

	// Create non-admin user bob and sign him in from 198.51.100.20.
	w = doJSON(http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob",
		"email": "bob@example.com", "password": "bob secret password",
	}, "198.51.100.10", adminCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create bob failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "bob secret password",
	}, "198.51.100.20")
	var bobCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			bobCookie = c
		}
	}

	// Non-admin must get 403 on admin overview.
	if w := doJSON(http.MethodGet, "/api/v1/admin/overview", nil, "198.51.100.20", bobCookie); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin admin overview, got %d", w.Code)
	}

	// Bob requests /api/v1/account/overview from a DIFFERENT IP (198.51.100.99) -> ip_changed must be true.
	w = doJSON(http.MethodGet, "/api/v1/account/overview", nil, "198.51.100.99", bobCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("account overview failed: %d %s", w.Code, w.Body.String())
	}
	var acctOv struct {
		CurrentIP string `json:"current_ip"`
		IPChanged bool   `json:"ip_changed"`
		LastAuth  string `json:"last_auth_at"`
		Stats     struct {
			ActiveSessionsCount int `json:"active_sessions_count"`
		} `json:"stats"`
		Concerns []struct {
			Code string `json:"code"`
		} `json:"concerns"`
		RecentActivity []struct {
			EventType string `json:"event_type"`
		} `json:"recent_activity"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &acctOv); err != nil {
		t.Fatalf("unmarshal account overview: %v", err)
	}
	if !acctOv.IPChanged || acctOv.CurrentIP != "198.51.100.99" || acctOv.LastAuth == "" {
		t.Fatalf("unexpected account overview: %+v", acctOv)
	}
	foundIPConcern, foundNoMFA := false, false
	for _, c := range acctOv.Concerns {
		if c.Code == "ip_changed" {
			foundIPConcern = true
		}
		if c.Code == "no_mfa" {
			foundNoMFA = true
		}
	}
	if !foundIPConcern || !foundNoMFA {
		t.Fatalf("expected ip_changed and no_mfa concerns, got %+v", acctOv.Concerns)
	}

	// Admin fetches /api/v1/admin/overview -> sees stats, concerns (admin without MFA + denied event), and recent_issues.
	w = doJSON(http.MethodGet, "/api/v1/admin/overview", nil, "198.51.100.10", adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("admin overview failed: %d %s", w.Code, w.Body.String())
	}
	var admOv struct {
		Stats struct {
			PrincipalsTotal int `json:"principals_total"`
			AdminsCount     int `json:"admins_count"`
			RecentDenied24h int `json:"recent_denied_24h"`
		} `json:"stats"`
		Concerns []struct {
			Code string `json:"code"`
		} `json:"concerns"`
		RecentIssues []struct {
			EventType string `json:"event_type"`
		} `json:"recent_issues"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &admOv); err != nil {
		t.Fatalf("unmarshal admin overview: %v", err)
	}
	if admOv.Stats.PrincipalsTotal != 2 || admOv.Stats.AdminsCount != 1 || admOv.Stats.RecentDenied24h < 1 {
		t.Fatalf("unexpected admin overview stats: %+v", admOv.Stats)
	}
	if len(admOv.RecentIssues) == 0 || len(admOv.Concerns) == 0 {
		t.Fatalf("expected recent_issues and concerns in admin overview: %+v", admOv)
	}
}

func TestAdminOnlineDecentDBBackup(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doReq := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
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
	w := doReq(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
	})
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}

	// Create non-admin user bob and verify 403.
	_ = doReq(http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob", "password": "bob secret password",
	}, adminCookie)
	w = doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "bob secret password",
	})
	var bobCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			bobCookie = c
		}
	}
	if w := doReq(http.MethodPost, "/api/v1/admin/backup", nil, bobCookie); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin backup, got %d", w.Code)
	}

	// Admin triggers online backup -> 200 attachment with non-empty .ddb bytes.
	w = doReq(http.MethodPost, "/api/v1/admin/backup", nil, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for online backup, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), ".ddb") || w.Body.Len() == 0 {
		t.Fatalf("expected non-empty .ddb attachment, got disp=%q len=%d", w.Header().Get("Content-Disposition"), w.Body.Len())
	}

	// Verify audit event recorded and DB remains usable after in-process reopen.
	auditW := doReq(http.MethodGet, "/api/v1/admin/audit?event_type=admin.backup.created", nil, adminCookie)
	if auditW.Code != http.StatusOK || !strings.Contains(auditW.Body.String(), "admin.backup.created") {
		t.Fatalf("expected admin.backup.created audit event, got %d %s", auditW.Code, auditW.Body.String())
	}
}

func TestAdminAuditSortAndFilter(t *testing.T) {
	h, _, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doReq := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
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

	w := doReq(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
	})
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}

	// Create bob and trigger a denied login event.
	w = doReq(http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob", "password": "bob secret password",
	}, adminCookie)
	var bob struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &bob)

	_ = doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "wrong password",
	})

	// Filter by outcome=denied and subject_id=bob.
	w = doReq(http.MethodGet, "/api/v1/admin/audit?outcome=denied&subject_id="+bob.ID, nil, adminCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("filtered audit failed: %d %s", w.Code, w.Body.String())
	}
	var denied []struct {
		EventType string `json:"event_type"`
		Outcome   string `json:"outcome"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &denied); err != nil {
		t.Fatal(err)
	}
	if len(denied) != 1 || denied[0].EventType != "auth.password_failed" || denied[0].Outcome != "denied" {
		t.Fatalf("unexpected filtered audit rows: %+v", denied)
	}

	// Free-text search q=bad_password matches reason_code and paginates accurately without double slicing.
	_ = doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "wrong password 2",
	})
	w = doReq(http.MethodGet, "/api/v1/admin/audit?q=bad_password", nil, adminCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "auth.password_failed") {
		t.Fatalf("expected search match for bad_password, got %d %s", w.Code, w.Body.String())
	}
	wPage2 := doReq(http.MethodGet, "/api/v1/admin/audit?q=bad_password&limit=1&offset=1", nil, adminCookie)
	var page2 []struct {
		EventType string `json:"event_type"`
	}
	if err := json.Unmarshal(wPage2.Body.Bytes(), &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 || page2[0].EventType != "auth.password_failed" {
		t.Fatalf("expected 1 row on page 2 of bad_password search (no double pagination), got %d %s", len(page2), wPage2.Body.String())
	}

	// Sorting by event_type asc vs desc reverses order and invalid sort_by falls back safely.
	wAsc := doReq(http.MethodGet, "/api/v1/admin/audit?sort_by=event_type&sort_dir=asc", nil, adminCookie)
	wDesc := doReq(http.MethodGet, "/api/v1/admin/audit?sort_by=event_type&sort_dir=desc", nil, adminCookie)
	wBad := doReq(http.MethodGet, "/api/v1/admin/audit?sort_by=DROP_TABLE&sort_dir=asc", nil, adminCookie)
	if wAsc.Code != http.StatusOK || wDesc.Code != http.StatusOK || wBad.Code != http.StatusOK {
		t.Fatalf("expected 200 for sort queries, got asc=%d desc=%d bad=%d", wAsc.Code, wDesc.Code, wBad.Code)
	}
	var ascRows, descRows []struct {
		EventType string `json:"event_type"`
	}
	_ = json.Unmarshal(wAsc.Body.Bytes(), &ascRows)
	_ = json.Unmarshal(wDesc.Body.Bytes(), &descRows)
	if len(ascRows) < 2 || ascRows[0].EventType > ascRows[len(ascRows)-1].EventType {
		t.Fatalf("expected ascending event_type order, got %+v", ascRows)
	}
	if len(descRows) < 2 || descRows[0].EventType < descRows[len(descRows)-1].EventType {
		t.Fatalf("expected descending event_type order, got %+v", descRows)
	}
}

func TestBruteForceRateLimitingAndAccountLockout(t *testing.T) {
	h, store, rawInv := newTestServer(t)
	csrfTok, csrfCookie := fetchCSRF(t, h)

	doReq := func(method, path string, body any, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.RemoteAddr = ip + ":12345"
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

	w := doReq(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
	}, "198.51.100.1")
	if w.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", w.Code, w.Body.String())
	}

	// Default account_lockout_threshold is 5 per (user, IP).
	for i := 1; i <= 4; i++ {
		fw := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
			"username": "alice", "password": "wrong password",
		}, "203.0.113.10")
		if fw.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d %s", i, fw.Code, fw.Body.String())
		}
	}
	// 5th failure from the same IP triggers lockout -> 429 with Retry-After.
	lockW := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "wrong password",
	}, "203.0.113.10")
	if lockW.Code != http.StatusTooManyRequests || lockW.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After on lockout, got %d retry=%q %s", lockW.Code, lockW.Header().Get("Retry-After"), lockW.Body.String())
	}
	// Even with the CORRECT password from the locked IP, alice remains locked out.
	stillLocked := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "alice secret password",
	}, "203.0.113.10")
	if stillLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected locked (user, IP) to stay 429, got %d", stillLocked.Code)
	}
	// A fresh tracker sharing the same store observes the persisted lockout.
	restartedTracker := newAccountLockoutTracker(config.RateLimitConfig{}, store)
	if locked, _ := restartedTracker.Check(context.Background(), "user:alice:ip:203.0.113.10", time.Now().UTC()); !locked {
		t.Fatal("expected lockout state to persist across tracker restarts")
	}
	// Per-account lockout also blocks distributed brute force from a DIFFERENT IP.
	otherIP := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "alice secret password",
	}, "198.51.100.99")
	if otherIP.Code != http.StatusTooManyRequests {
		t.Fatalf("expected per-account lockout to return 429 from different IP, got %d %s", otherIP.Code, otherIP.Body.String())
	}

	// Verify per-IP credential rate limit (default 10/min) triggers 429 + Retry-After.
	var gotIP429 bool
	for i := 0; i < 12; i++ {
		rw := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
			"username": "unknown-" + strconv.Itoa(i), "password": "wrong password",
		}, "192.0.2.50")
		if rw.Code == http.StatusTooManyRequests && rw.Header().Get("Retry-After") != "" {
			gotIP429 = true
			break
		}
	}
	if !gotIP429 {
		t.Fatal("expected per-IP credential rate limit to return 429 with Retry-After")
	}

	// Both account_locked and ip_rate_limit audit events should be recorded.
	evs, err := store.ListAuditEvents(context.Background(), storage.AuditFilter{EventType: "auth.rate_limited", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var sawLockout, sawIPLimit bool
	for _, ev := range evs {
		if ev.ReasonCode == "account_locked" {
			sawLockout = true
		}
		if ev.ReasonCode == "ip_rate_limit" {
			sawIPLimit = true
		}
	}
	if !sawLockout || !sawIPLimit {
		t.Fatalf("expected both account_locked and ip_rate_limit audit events, got %+v", evs)
	}
}

func TestTelegramAlertsAndTestEndpoint(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "tg.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	var received atomic.Int32
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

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

	buildSrv := func(enabled bool) http.Handler {
		cfg := &config.Config{
			Issuer:               "http://localhost:8080",
			DevInsecureLocalhost: true,
			Security: config.SecurityConfig{
				MasterKey:          strings.Repeat("ab", 32),
				SessionIdleTimeout: config.Duration(12 * time.Hour),
				SessionMaxLifetime: config.Duration(168 * time.Hour),
				AdminRequireMFA:    func() *bool { b := false; return &b }(),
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
			Notifications: config.NotificationsConfig{
				Telegram: config.TelegramConfig{
					Enabled:     enabled,
					BotToken:    "123:test-token",
					ChatID:      "-1001",
					APIBaseURL:  tgSrv.URL,
					Timeout:     config.Duration(5 * time.Second),
					DedupWindow: config.Duration(5 * time.Minute),
					Events:      config.DefaultTelegramEvents(),
				},
			},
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
		tgDisp := events.NewTelegramDispatcher(cfg.Notifications.Telegram, cfg.Notifications.Telegram.BotToken, nil)
		alertEnq := events.NewAlertEnqueuer(s, cfg.Notifications.Telegram, cfg.Issuer, nil)
		return NewServer(ServerDeps{
			Config:    cfg,
			Store:     s,
			Directory: dir,
			Access:    acc,
			Login:     loginSvc,
			Passwords: pw,
			TOTP:      totpSvc,
			WebAuthn:  waSvc,
			Alerts:    alertEnq,
			Telegram:  tgDisp,
		}).Handler()
	}

	h := buildSrv(true)
	csrfTok, csrfCookie := fetchCSRF(t, h)
	doReq := func(handler http.Handler, method, path string, body any, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		req.RemoteAddr = ip + ":12345"
		req.AddCookie(csrfCookie)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-LockPin-CSRF", csrfTok)
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	// Enroll admin + create non-admin bob.
	w := doReq(h, http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
	}, "198.51.100.1")
	var adminCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}
	_ = doReq(h, http.MethodPost, "/api/v1/admin/principals", map[string]any{
		"kind": "human", "username": "bob", "display_name": "Bob", "password": "bob secret password",
	}, "198.51.100.1", adminCookie)
	w = doReq(h, http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "bob", "password": "bob secret password",
	}, "198.51.100.2")
	var bobCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			bobCookie = c
		}
	}

	// Non-admin calling test notification -> 403 and enqueues admin.access_denied alert.
	if w := doReq(h, http.MethodPost, "/api/v1/admin/notifications/test", nil, "198.51.100.2", bobCookie); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin test alert, got %d", w.Code)
	}

	// Trigger (user, IP) lockout for bob -> enqueues alert.security outbox message.
	for i := 1; i <= 5; i++ {
		_ = doReq(h, http.MethodPost, "/api/v1/auth/password", map[string]string{
			"username": "bob", "password": "wrong password",
		}, "203.0.113.10")
	}
	msgs, err := s.ClaimOutboxMessages(ctx, 20, time.Now().UTC().Add(time.Second), time.Now().UTC().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var sawLockoutAlert, sawAdminDeniedAlert bool
	for _, m := range msgs {
		if m.Topic != "alert.security" {
			continue
		}
		if strings.Contains(m.PayloadJSON, "account_locked") {
			sawLockoutAlert = true
		}
		if strings.Contains(m.PayloadJSON, "admin.access_denied") {
			sawAdminDeniedAlert = true
		}
	}
	if !sawLockoutAlert || !sawAdminDeniedAlert {
		t.Fatalf("expected account_locked and admin.access_denied outbox alerts, got %+v", msgs)
	}

	// Admin test notification -> 200 and hits mock Telegram server.
	w = doReq(h, http.MethodPost, "/api/v1/admin/notifications/test", nil, "198.51.100.1", adminCookie)
	if w.Code != http.StatusOK || received.Load() != 1 {
		t.Fatalf("expected 200 and 1 telegram POST, got code=%d received=%d body=%s", w.Code, received.Load(), w.Body.String())
	}

	// Overview exposes telegram_enabled: true.
	ovW := doReq(h, http.MethodGet, "/api/v1/admin/overview", nil, "198.51.100.1", adminCookie)
	if !strings.Contains(ovW.Body.String(), `"telegram_enabled":true`) {
		t.Fatalf("expected telegram_enabled:true in overview, got %s", ovW.Body.String())
	}

	// Disabled Telegram -> 400 on test endpoint.
	hDisabled := buildSrv(false)
	csrfTok2, csrfCookie2 := fetchCSRF(t, hDisabled)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/notifications/test", nil)
	req.AddCookie(csrfCookie2)
	req.AddCookie(adminCookie)
	req.Header.Set("X-LockPin-CSRF", csrfTok2)
	wDis := httptest.NewRecorder()
	hDisabled.ServeHTTP(wDis, req)
	if wDis.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when telegram disabled, got %d %s", wDis.Code, wDis.Body.String())
	}
}

func TestClientIPRightToLeftXFF(t *testing.T) {
	cfg := &config.Config{
		Issuer:         "https://auth.example.com",
		TrustedProxies: []string{"10.10.0.0/24", "127.0.0.1/32"},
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
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.10.0.2:44321"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77, 10.10.0.5")
	if got := ClientIP(req, cfg); got != "198.51.100.77" {
		t.Fatalf("expected right-to-left untrusted hop 198.51.100.77, got %q", got)
	}
	// Untrusted direct peer must ignore XFF completely.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "203.0.113.9:1234"
	req2.Header.Set("X-Forwarded-For", "198.51.100.77")
	if got := ClientIP(req2, cfg); got != "203.0.113.9" {
		t.Fatalf("expected untrusted peer IP 203.0.113.9, got %q", got)
	}
}

func TestAdminMFAAndAccountReauthEnforcement(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "mfa.ddb"))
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

	reqMFA := true
	cfg := &config.Config{
		Issuer: "https://auth.lab.example.com",
		Security: config.SecurityConfig{
			MasterKey:               strings.Repeat("ab", 32),
			SessionIdleTimeout:      config.Duration(12 * time.Hour),
			SessionMaxLifetime:      config.Duration(168 * time.Hour),
			AdminRequireMFA:         &reqMFA,
			AdminMFAMaxAge:          config.Duration(1 * time.Hour),
			AdminSensitiveMFAMaxAge: config.Duration(15 * time.Minute),
			AccountReauthWindow:     config.Duration(10 * time.Minute),
			PasswordMinLength:       12,
			Argon2MemoryKiB:         65536,
			Argon2Iterations:        3,
			Argon2Parallelism:       2,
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
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer, Envelope: env})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	totpSvc := methods.NewTOTPService(s, env, "LockPin")
	waSvc, err := methods.NewWebAuthnService(s, "LockPin", cfg.WebAuthnRPID(), cfg.IssuerOrigin())
	if err != nil {
		t.Fatal(err)
	}
	loginSvc := login.NewService(s, dir, acc, pw, totpSvc, waSvc, cfg)
	h := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc,
		Passwords: pw, TOTP: totpSvc, WebAuthn: waSvc, Envelope: env,
	}).Handler()

	csrfTok, csrfCookie := fetchCSRF(t, h)
	doReq := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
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

	// Enroll admin with password only -> admin API must reject with 403 admin_mfa_required.
	w := doReq(http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "alice", "display_name": "Alice",
		"email": "alice@example.com", "password": "alice secret password",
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
	wAdm := doReq(http.MethodGet, "/api/v1/admin/overview", nil, adminCookie)
	if wAdm.Code != http.StatusForbidden || !strings.Contains(wAdm.Body.String(), "admin_mfa_required") {
		t.Fatalf("expected 403 admin_mfa_required for password-only admin, got %d %s", wAdm.Code, wAdm.Body.String())
	}

	// Create a second session for alice and confirm TOTP enrollment revokes it.
	w2 := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "alice secret password",
	})
	var secondCookie *http.Cookie
	for _, c := range w2.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			secondCookie = c
		}
	}

	// Fresh password-only session (no MFA enrolled yet) can start TOTP enrollment.
	wBeg := doReq(http.MethodPost, "/api/v1/account/totp/begin", nil, adminCookie)
	if wBeg.Code != http.StatusOK {
		t.Fatalf("expected totp/begin 200 for fresh session, got %d %s", wBeg.Code, wBeg.Body.String())
	}
	var begTxCookie *http.Cookie
	for _, c := range wBeg.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_tx") {
			begTxCookie = c
		}
	}
	var begResp struct{ Secret string }
	_ = json.Unmarshal(wBeg.Body.Bytes(), &begResp)
	code, err := totpCodeForNow(begResp.Secret)
	if err != nil {
		t.Fatal(err)
	}
	confirmCookies := []*http.Cookie{adminCookie}
	if begTxCookie != nil {
		confirmCookies = append(confirmCookies, begTxCookie)
	}
	wConf := doReq(http.MethodPost, "/api/v1/account/totp/confirm", map[string]string{
		"secret": begResp.Secret, "code": code,
	}, confirmCookies...)
	if wConf.Code != http.StatusOK {
		t.Fatalf("expected totp/confirm 200, got %d %s", wConf.Code, wConf.Body.String())
	}
	oldAdminCookie := adminCookie
	for _, c := range wConf.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}
	if adminCookie.Value == oldAdminCookie.Value {
		t.Fatal("expected session cookie rotation on totp/confirm")
	}
	if wOld := doReq(http.MethodGet, "/api/v1/admin/overview", nil, oldAdminCookie); wOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session rejected after totp/confirm rotation, got %d", wOld.Code)
	}

	// Second session must be revoked after TOTP enrollment.
	var s2 struct{ Authenticated bool }
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/session", nil, secondCookie).Body.Bytes(), &s2)
	if s2.Authenticated {
		t.Fatal("expected other session revoked after TOTP enrollment")
	}

	// Now admin overview succeeds because LastMFAAt is fresh.
	if wOk := doReq(http.MethodGet, "/api/v1/admin/overview", nil, adminCookie); wOk.Code != http.StatusOK {
		t.Fatalf("expected 200 admin overview after MFA enrollment, got %d %s", wOk.Code, wOk.Body.String())
	}

	// Age LastMFAAt past 15m sensitive window (30m ago): overview (1h) still passes, backup (15m) fails, account reauth fails.
	sess, err := s.GetSessionByTokenHash(ctx, hashToken(adminCookie.Value), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	staleMFA := time.Now().UTC().Add(-30 * time.Minute)
	sess.LastMFAAt = &staleMFA
	if err := s.UpdateSessionActivity(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if wOk := doReq(http.MethodGet, "/api/v1/admin/overview", nil, adminCookie); wOk.Code != http.StatusOK {
		t.Fatalf("expected overview 200 within 1h window, got %d %s", wOk.Code, wOk.Body.String())
	}
	wBak := doReq(http.MethodPost, "/api/v1/admin/backup", nil, adminCookie)
	if wBak.Code != http.StatusForbidden || !strings.Contains(wBak.Body.String(), "admin_mfa_step_up_required") {
		t.Fatalf("expected 403 step_up_required for stale sensitive admin action, got %d %s", wBak.Code, wBak.Body.String())
	}
	wRegen := doReq(http.MethodPost, "/api/v1/account/recovery-codes/regenerate", nil, adminCookie)
	if wRegen.Code != http.StatusForbidden || !strings.Contains(wRegen.Body.String(), "reauth_required") {
		t.Fatalf("expected 403 reauth_required for stale account credential action, got %d %s", wRegen.Code, wRegen.Body.String())
	}

	// Group creation must also enforce the sensitive MFA window (route-level middleware).
	wGrpStale := doReq(http.MethodPost, "/api/v1/admin/groups", map[string]string{
		"slug": "ops", "display_name": "Ops",
	}, adminCookie)
	if wGrpStale.Code != http.StatusForbidden || !strings.Contains(wGrpStale.Body.String(), "admin_mfa_step_up_required") {
		t.Fatalf("expected 403 admin_mfa_step_up_required on stale group creation, got %d %s", wGrpStale.Code, wGrpStale.Body.String())
	}

	// Re-auth with password + TOTP (step -1) refreshes LastMFAAt and restores sensitive actions.
	reauthCode, err := totp.GenerateCode(begResp.Secret, time.Now().UTC().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	wReauth := doReq(http.MethodPost, "/api/v1/account/reauth", map[string]string{
		"password": "alice secret password", "totp_code": reauthCode,
	}, adminCookie)
	if wReauth.Code != http.StatusOK {
		t.Fatalf("expected 200 from /account/reauth, got %d %s", wReauth.Code, wReauth.Body.String())
	}
	oldAdminCookie2 := adminCookie
	for _, c := range wReauth.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			adminCookie = c
		}
	}
	if adminCookie.Value == oldAdminCookie2.Value {
		t.Fatal("expected session cookie rotation on /account/reauth")
	}
	if wOld := doReq(http.MethodGet, "/api/v1/admin/overview", nil, oldAdminCookie2); wOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session rejected after reauth rotation, got %d", wOld.Code)
	}
	if wBak2 := doReq(http.MethodPost, "/api/v1/admin/backup", nil, adminCookie); wBak2.Code != http.StatusOK {
		t.Fatalf("expected 200 from /admin/backup after reauth, got %d %s", wBak2.Code, wBak2.Body.String())
	}

	// Simulate a non-UV (UV=0) passkey session: AMR=["hwk"], LastWebAuthnAt!=nil, LastMFAAt==nil.
	waAt := time.Now().UTC()
	sessUV0 := storage.BrowserSession{
		ID:                 crypto.NewUUIDv7(),
		TokenSHA256:        hashToken("uv0-session-token"),
		SubjectPrincipalID: sess.SubjectPrincipalID,
		ActorPrincipalID:   sess.ActorPrincipalID,
		AuthSource:         "local",
		AMR:                []string{"hwk"},
		LastWebAuthnAt:     &waAt,
		LastSeenAt:         waAt,
		ExpiresAt:          waAt.Add(time.Hour),
		IPAddr:             "127.0.0.1",
		UserAgent:          "test",
	}
	if err := s.CreateSession(ctx, sessUV0); err != nil {
		t.Fatal(err)
	}
	uv0Cookie := &http.Cookie{Name: SessionCookieName(true), Value: "uv0-session-token"}
	wUV0 := doReq(http.MethodGet, "/api/v1/admin/overview", nil, uv0Cookie)
	if wUV0.Code != http.StatusForbidden || !strings.Contains(wUV0.Body.String(), "admin_mfa_step_up_required") {
		t.Fatalf("expected 403 admin_mfa_step_up_required for UV=0 passkey session, got %d %s", wUV0.Code, wUV0.Body.String())
	}
	// Because TOTP is enrolled, password-only re-auth MUST be rejected with totp_required.
	wUpPwdOnly := doReq(http.MethodPost, "/api/v1/account/reauth", map[string]string{
		"password": "alice secret password",
	}, uv0Cookie)
	if wUpPwdOnly.Code != http.StatusUnauthorized || !strings.Contains(wUpPwdOnly.Body.String(), "totp_required") {
		t.Fatalf("expected 401 totp_required for password-only reauth when TOTP enrolled, got %d %s", wUpPwdOnly.Code, wUpPwdOnly.Body.String())
	}
	// Providing TOTP code (step 0, advancing past step -1) upgrades the hwk session to MFA.
	upCode, err := totp.GenerateCode(begResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	wUp := doReq(http.MethodPost, "/api/v1/account/reauth", map[string]string{
		"totp_code": upCode,
	}, uv0Cookie)
	if wUp.Code != http.StatusOK {
		t.Fatalf("expected 200 upgrading UV=0 passkey session with TOTP, got %d %s", wUp.Code, wUp.Body.String())
	}
	oldUV0 := uv0Cookie
	for _, c := range wUp.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			uv0Cookie = c
		}
	}
	if uv0Cookie.Value == oldUV0.Value {
		t.Fatal("expected session cookie rotation on UV=0 upgrade")
	}
	if wAdmOK := doReq(http.MethodGet, "/api/v1/admin/overview", nil, uv0Cookie); wAdmOK.Code != http.StatusOK {
		t.Fatalf("expected 200 admin overview after UV=0 passkey upgrade, got %d %s", wAdmOK.Code, wAdmOK.Body.String())
	}

	// Cross-host Forward Auth handoff test (auth.lab.example.com -> dashboard.lab.example.com).
	faApp, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "dash", DisplayName: "Dashboard", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://dashboard.lab.example.com/", ShowInPortal: true, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = acc.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: faApp.Application.ID, PrincipalID: sess.SubjectPrincipalID,
	}, sess.SubjectPrincipalID, "127.0.0.1")

	faReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash", nil)
	faReq.Header.Set("Accept", "text/html")
	faW := httptest.NewRecorder()
	h.ServeHTTP(faW, faReq)
	if faW.Code != http.StatusFound || !strings.Contains(faW.Header().Get("Location"), "/login#tx=") {
		t.Fatalf("expected redirect to /login#tx=, got %d %q", faW.Code, faW.Header().Get("Location"))
	}
	faLoc, err := url.Parse(faW.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	faTxRef := strings.TrimPrefix(faLoc.Fragment, "tx=")
	if faTxRef == "" || faTxRef == faLoc.Fragment {
		t.Fatalf("expected raw tx ref in location fragment, got %q", faW.Header().Get("Location"))
	}
	faTxCookie := &http.Cookie{Name: TxCookieName(true), Value: faTxRef}
	var faStateCookie *http.Cookie
	for _, c := range faW.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_fa_state_dash") {
			faStateCookie = c
		}
	}
	if faStateCookie == nil {
		t.Fatal("expected pre-auth state cookie from /auth/forward")
	}

	// Complete login on auth host -> password step stops at MFA (C1 regression check!).
	loginFA := doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"username": "alice", "password": "alice secret password",
	}, faTxCookie)
	if loginFA.Code != http.StatusOK {
		t.Fatalf("forward auth password step failed: %d %s", loginFA.Code, loginFA.Body.String())
	}
	var faState struct {
		Step       string `json:"step"`
		RedirectTo string `json:"redirect_to"`
	}
	_ = json.Unmarshal(loginFA.Body.Bytes(), &faState)
	if faState.Step != login.StepMFA {
		t.Fatalf("expected MFA step before handoff, got %+v", faState)
	}
	// C1 attack: passing the pre-MFA login tx cookie as __lockpin_fa MUST fail closed (401).
	c1Req := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash&__lockpin_fa="+faTxCookie.Value, nil)
	c1Req.Header.Set("Accept", "text/html")
	c1W := httptest.NewRecorder()
	h.ServeHTTP(c1W, c1Req)
	if c1W.Code != http.StatusUnauthorized {
		t.Fatalf("C1 MFA bypass regression: expected 401 when passing pre-MFA tx as __lockpin_fa, got %d %s", c1W.Code, c1W.Body.String())
	}
	// Complete MFA with next-step TOTP code (avoiding M1 same-step replay).
	tc, _ := totp.GenerateCode(begResp.Secret, time.Now().UTC().Add(30*time.Second))
	totpFA := doReq(http.MethodPost, "/api/v1/auth/totp", map[string]string{"code": tc}, faTxCookie)
	if totpFA.Code != http.StatusOK {
		t.Fatalf("forward auth totp step failed: %d %s", totpFA.Code, totpFA.Body.String())
	}
	_ = json.Unmarshal(totpFA.Body.Bytes(), &faState)
	if faState.Step != login.StepComplete || !strings.Contains(faState.RedirectTo, "__lockpin_fa=") {
		t.Fatalf("expected cross-host __lockpin_fa handoff redirect, got %+v", faState)
	}

	// Exchange handoff token on app host -> sets app-scoped cookie & redirects cleanly without token.
	exchReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash", nil)
	exchReq.Header.Set("Accept", "text/html")
	exchReq.AddCookie(faStateCookie)
	exchReq.URL.RawQuery = "app=dash&__lockpin_fa=" + strings.SplitN(faState.RedirectTo, "__lockpin_fa=", 2)[1]
	exchW := httptest.NewRecorder()
	h.ServeHTTP(exchW, exchReq)
	if exchW.Code != http.StatusFound || strings.Contains(exchW.Header().Get("Location"), "__lockpin_fa=") {
		t.Fatalf("expected clean redirect after handoff exchange, got %d %q", exchW.Code, exchW.Header().Get("Location"))
	}
	var appHostSess *http.Cookie
	for _, c := range exchW.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_fa_dash") {
			appHostSess = c
		}
	}
	if appHostSess == nil {
		t.Fatal("expected app-scoped lockpin_fa_dash cookie minted on app host")
	}
	// H2 regression: app-scoped Forward Auth cookie MUST NOT work as an IdP session cookie.
	faAsIdP := &http.Cookie{Name: SessionCookieName(true), Value: appHostSess.Value}
	if wAcct := doReq(http.MethodGet, "/api/v1/account/overview", nil, faAsIdP); wAcct.Code != http.StatusUnauthorized {
		t.Fatalf("H2 regression: expected app-scoped forward-auth cookie rejected on /api/v1/account/overview, got %d", wAcct.Code)
	}
	// Replay of handoff token must fail closed (401).
	replayW := httptest.NewRecorder()
	h.ServeHTTP(replayW, exchReq)
	if replayW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed __lockpin_fa handoff token, got %d", replayW.Code)
	}
	// Subsequent request with app-host cookie returns 200 with identity headers.
	okReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash", nil)
	okReq.AddCookie(appHostSess)
	okW := httptest.NewRecorder()
	h.ServeHTTP(okW, okReq)
	if okW.Code != http.StatusOK || okW.Header().Get("X-LockPin-User") != "alice" {
		t.Fatalf("expected 200 X-LockPin-User: alice, got %d user=%q", okW.Code, okW.Header().Get("X-LockPin-User"))
	}

	// Failed /account/reauth attempts must trigger lockout (429) and audit account.reauth_failed.
	var gotLockout bool
	for i := 0; i < 6; i++ {
		wf := doReq(http.MethodPost, "/api/v1/account/reauth", map[string]string{
			"password": "definitely wrong password",
		}, uv0Cookie)
		if wf.Code == http.StatusTooManyRequests {
			gotLockout = true
			break
		}
	}
	if !gotLockout {
		t.Fatal("expected repeated failed /account/reauth attempts to trigger 429 lockout")
	}
	evs, err := s.ListAuditEvents(ctx, storage.AuditFilter{EventType: "account.reauth_failed", Limit: 10})
	if err != nil || len(evs) == 0 {
		t.Fatalf("expected account.reauth_failed audit events, got len=%d err=%v", len(evs), err)
	}
}

func totpCodeForNow(secret string) (string, error) {
	return totp.GenerateCode(secret, time.Now().UTC())
}

type testOIDCAdapter struct {
	*oidc.Provider
	keys *oidc.KeyManager
}

func (a testOIDCAdapter) RotateSigningKey(ctx context.Context, alg string, verifyGrace time.Duration, actorID, clientIP string) (storage.SigningKey, error) {
	return a.keys.RotateKey(ctx, alg, verifyGrace, actorID, clientIP)
}
func (a testOIDCAdapter) ActiveSigningAlgorithms() []string {
	return a.keys.ActiveAlgorithms()
}
func (a testOIDCAdapter) ReloadSigningKeys(ctx context.Context) error {
	return a.keys.Reload(ctx, time.Now().UTC())
}
func (a testOIDCAdapter) InvalidateKeys() {
	a.keys.InvalidateKeys()
}
func (a testOIDCAdapter) SetEvacuationEpoch(epoch int64) {
	a.keys.SetEvacuationEpoch(epoch)
}

func TestInteractiveOIDCAuthorizeLoginResumeToken(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "oidc_int.ddb"))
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
	ct, err := env.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: ct, CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Issuer: "https://auth.lab.example.com",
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
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer, Envelope: env})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	totpSvc := methods.NewTOTPService(s, env, "LockPin")
	loginSvc := login.NewService(s, dir, acc, pw, totpSvc, nil, cfg)
	km := oidc.NewKeyManager(s, env, cfg.Issuer)
	km.SetLegacyRS256(true)
	if err := km.Reload(ctx, now); err != nil {
		t.Fatal(err)
	}
	prov := oidc.NewProvider(cfg, s, acc, loginSvc, km, oidc.SessionResolver{
		SessionCookieName: SessionCookieName(true),
		TxCookieName:      TxCookieName(true),
		ClientIPFunc:      func(r *http.Request) string { return ClientIP(r, cfg) },
	})
	h := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc,
		Passwords: pw, TOTP: totpSvc, OIDC: testOIDCAdapter{Provider: prov, keys: km},
	}).Handler()

	u, err := dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "carol", DisplayName: "Carol",
		Email: "carol@example.com", Password: "carol secret password",
	})
	if err != nil {
		t.Fatal(err)
	}
	app, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "rp", DisplayName: "RP", Mode: storage.AppModeOIDC,
		SigningAlg: "RS256", RedirectURIs: []string{"https://rp.example.com/cb"},
		RequirePKCE: func() *bool { b := false; return &b }(),
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = acc.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: app.Application.ID, PrincipalID: u.ID,
	}, u.ID, "127.0.0.1")

	// 1. Fresh unauthenticated /oidc/authorize -> 302 /login?tx=... with tx cookie.
	authReq := httptest.NewRequest(http.MethodGet, "/oidc/authorize?client_id=rp&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&state=xyz", nil)
	authW := httptest.NewRecorder()
	h.ServeHTTP(authW, authReq)
	if authW.Code != http.StatusFound || !strings.HasPrefix(authW.Header().Get("Location"), "/login?tx=") {
		t.Fatalf("expected 302 to /login?tx=, got %d %q", authW.Code, authW.Header().Get("Location"))
	}
	var txCookie *http.Cookie
	for _, c := range authW.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_tx") {
			txCookie = c
		}
	}

	// 2. Complete interactive password login with that tx cookie.
	csrfTok, csrfCookie := fetchCSRF(t, h)
	body, _ := json.Marshal(map[string]string{"username": "carol", "password": "carol secret password"})
	pwReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", bytes.NewReader(body))
	pwReq.Header.Set("Content-Type", "application/json")
	pwReq.Header.Set("X-LockPin-CSRF", csrfTok)
	pwReq.AddCookie(csrfCookie)
	pwReq.AddCookie(txCookie)
	pwW := httptest.NewRecorder()
	h.ServeHTTP(pwW, pwReq)
	if pwW.Code != http.StatusOK {
		t.Fatalf("interactive login failed: %d %s", pwW.Code, pwW.Body.String())
	}
	var loginState struct {
		Step       string `json:"step"`
		RedirectTo string `json:"redirect_to"`
	}
	_ = json.Unmarshal(pwW.Body.Bytes(), &loginState)
	if loginState.Step != login.StepComplete || !strings.HasPrefix(loginState.RedirectTo, "/oidc/authorize/resume?tx=") {
		t.Fatalf("unexpected interactive login state: %+v", loginState)
	}
	var sessCookie *http.Cookie
	for _, c := range pwW.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			sessCookie = c
		}
	}

	// 3. /oidc/authorize/resume MUST still find the unconsumed tx and redirect with ?code=...
	resReq := httptest.NewRequest(http.MethodGet, loginState.RedirectTo, nil)
	resReq.AddCookie(txCookie)
	resReq.AddCookie(sessCookie)
	resW := httptest.NewRecorder()
	h.ServeHTTP(resW, resReq)
	if resW.Code != http.StatusFound || !strings.Contains(resW.Header().Get("Location"), "code=") {
		t.Fatalf("expected 302 with code= from resume, got %d %q %s", resW.Code, resW.Header().Get("Location"), resW.Body.String())
	}

	// 4. Replaying /oidc/authorize/resume MUST fail closed (400) because resume consumed the tx.
	replayW := httptest.NewRecorder()
	h.ServeHTTP(replayW, resReq)
	if replayW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replayed /oidc/authorize/resume, got %d %s", replayW.Code, replayW.Body.String())
	}
}

func TestSecurityInvariants_JWKS_CSRF_Lockout_Disabled(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "sec_inv.ddb"))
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
	kp, _ := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	ct, err := env.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: ct, CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Issuer:         "https://auth.lab.example.com",
		TrustedProxies: []string{"10.0.0.0/24"},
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
	km := oidc.NewKeyManager(s, env, cfg.Issuer)
	_ = km.Reload(ctx, now)
	prov := oidc.NewProvider(cfg, s, acc, loginSvc, km, oidc.SessionResolver{
		SessionCookieName: SessionCookieName(true), TxCookieName: TxCookieName(true),
		ClientIPFunc: func(r *http.Request) string { return ClientIP(r, cfg) },
	})
	h := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc,
		Passwords: pw, OIDC: testOIDCAdapter{Provider: prov, keys: km},
	}).Handler()

	// 1. /.well-known/jwks.json serves public JWKS.
	jwksW := httptest.NewRecorder()
	h.ServeHTTP(jwksW, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if jwksW.Code != http.StatusOK || !strings.Contains(jwksW.Body.String(), `"keys"`) {
		t.Fatalf("expected 200 JWKS on /.well-known/jwks.json, got %d %s", jwksW.Code, jwksW.Body.String())
	}

	// 2. CSRF cookie must use SameSite=Strict.
	csrfTok, csrfCookie := fetchCSRF(t, h)
	if csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected SameSite=Strict on CSRF cookie, got %v", csrfCookie.SameSite)
	}

	// 3. Disabled user login records lockout identically to unknown user (prevents enumeration via 429).
	disabledUser, err := dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "disabled_user", DisplayName: "Disabled",
		Email: "disabled@example.com", Password: "secret password 123",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DisablePrincipal(ctx, disabledUser.ID, disabledUser.ID, "127.0.0.1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	postLogin := func(user, pass, ip string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", bytes.NewReader(body))
		req.RemoteAddr = "10.0.0.1:1234"
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LockPin-CSRF", csrfTok)
		req.AddCookie(csrfCookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	var got429 bool
	for i := 0; i < 6; i++ {
		w := postLogin("disabled_user", "wrong password", "198.51.100.10")
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected disabled user login failures to trigger 429 lockout uniformly")
	}

	// 4. Distributed multi-IP brute force against the same account triggers per-account lockout.
	_, err = dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "target_user", DisplayName: "Target",
		Email: "target@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatal(err)
	}
	got429 = false
	for i := 1; i <= 6; i++ {
		w := postLogin("target_user", "wrong password", "203.0.113."+strconv.Itoa(i))
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected distributed multi-IP failures to trigger per-account 429 lockout")
	}
}

func TestAdminAuditExportAndPurge(t *testing.T) {
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "audit_ep.ddb"))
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
	kp, _ := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	ct, _ := env.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: ct, CreatedAt: now,
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Issuer: "https://auth.lab.example.com",
		Security: config.SecurityConfig{
			MasterKey:               strings.Repeat("ab", 32),
			SessionIdleTimeout:      config.Duration(12 * time.Hour),
			SessionMaxLifetime:      config.Duration(168 * time.Hour),
			AdminMFAMaxAge:          config.Duration(time.Hour),
			AdminSensitiveMFAMaxAge: config.Duration(15 * time.Minute),
			PasswordMinLength:       12,
			Argon2MemoryKiB:         65536,
			Argon2Iterations:        3,
			Argon2Parallelism:       2,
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
	h := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc, Passwords: pw, Envelope: env,
	}).Handler()

	admin, err := dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "admin", DisplayName: "Admin",
		Email: "admin@example.com", Password: "admin secret password", IsSystemAdmin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawSess, _, err := loginSvc.CreateSession(ctx, admin.ID, "local", []string{"pwd", "otp"}, &now, &now, nil, "127.0.0.1", "test", now)
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: SessionCookieName(true), Value: rawSess}
	csrfTok, csrfCookie := fetchCSRF(t, h)

	// Export returns all events with attachment and no-store headers.
	expReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit/export", nil)
	expReq.AddCookie(sessCookie)
	expW := httptest.NewRecorder()
	h.ServeHTTP(expW, expReq)
	if expW.Code != http.StatusOK {
		t.Fatalf("expected 200 on export, got %d %s", expW.Code, expW.Body.String())
	}
	if disp := expW.Header().Get("Content-Disposition"); !strings.HasPrefix(disp, `attachment; filename="lockpin-audit-`) {
		t.Fatalf("unexpected Content-Disposition: %q", disp)
	}
	if expW.Header().Get("Cache-Control") != "no-store" || expW.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store/no-cache headers on export, got cc=%q pragma=%q", expW.Header().Get("Cache-Control"), expW.Header().Get("Pragma"))
	}
	var expResp struct {
		Count  int               `json:"count"`
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(expW.Body.Bytes(), &expResp); err != nil {
		t.Fatalf("invalid export JSON: %v", err)
	}
	if expResp.Count == 0 || expResp.Count != len(expResp.Events) {
		t.Fatalf("unexpected export payload: count=%d len=%d", expResp.Count, len(expResp.Events))
	}

	// Purge requires CSRF.
	noCSRFReq := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/audit", nil)
	noCSRFReq.AddCookie(sessCookie)
	noCSRFW := httptest.NewRecorder()
	h.ServeHTTP(noCSRFW, noCSRFReq)
	if noCSRFW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on purge, got %d", noCSRFW.Code)
	}

	// Purge deletes all rows and returns count.
	purgeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/audit", nil)
	purgeReq.AddCookie(sessCookie)
	purgeReq.AddCookie(csrfCookie)
	purgeReq.Header.Set("X-LockPin-CSRF", csrfTok)
	purgeW := httptest.NewRecorder()
	h.ServeHTTP(purgeW, purgeReq)
	if purgeW.Code != http.StatusOK {
		t.Fatalf("expected 200 on purge, got %d %s", purgeW.Code, purgeW.Body.String())
	}
	var purgeResp struct {
		Deleted int `json:"deleted"`
	}
	_ = json.Unmarshal(purgeW.Body.Bytes(), &purgeResp)
	if purgeResp.Deleted != expResp.Count {
		t.Fatalf("expected deleted=%d, got %d", expResp.Count, purgeResp.Deleted)
	}

	// Listing after purge contains the durable admin.audit_purged record.
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit", nil)
	listReq.AddCookie(sessCookie)
	listW := httptest.NewRecorder()
	h.ServeHTTP(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("expected 200 listing audit after purge, got %d %s", listW.Code, listW.Body.String())
	}
	var afterPurge []struct {
		EventType string `json:"event_type"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &afterPurge); err != nil {
		t.Fatalf("decode audit after purge: %v %s", err, listW.Body.String())
	}
	if len(afterPurge) != 1 || afterPurge[0].EventType != "admin.audit_purged" {
		t.Fatalf("expected 1 admin.audit_purged record after purge, got %+v", afterPurge)
	}
}
