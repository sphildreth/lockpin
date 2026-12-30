// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/storage"
)

type fakeSecurityStore struct {
	storage.Provider
	mu sync.Mutex

	apps          map[string]storage.Application
	clients       []storage.OIDCClient
	principals    map[string]storage.Principal
	sessions      map[string]storage.BrowserSession
	sessionsByID  map[string]storage.BrowserSession
	pendingByHash map[string]storage.PendingAuthTransaction
	pendingByID   map[string]storage.PendingAuthTransaction
	lockdown      storage.LockdownState

	revokeErr error
	txErr     error
}

func newFakeSecurityStore() *fakeSecurityStore {
	return &fakeSecurityStore{
		apps:          make(map[string]storage.Application),
		principals:    make(map[string]storage.Principal),
		sessions:      make(map[string]storage.BrowserSession),
		sessionsByID:  make(map[string]storage.BrowserSession),
		pendingByHash: make(map[string]storage.PendingAuthTransaction),
		pendingByID:   make(map[string]storage.PendingAuthTransaction),
		lockdown:      storage.LockdownState{Mode: storage.LockdownNormal, UpdatedAt: time.Now().UTC()},
	}
}

func (f *fakeSecurityStore) WriteAuditEvent(context.Context, storage.AuditEvent) error { return nil }
func (f *fakeSecurityStore) EnqueueOutbox(context.Context, storage.OutboxMessage) error {
	return nil
}

func (f *fakeSecurityStore) GetApplicationBySlug(_ context.Context, slug string) (storage.Application, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, app := range f.apps {
		if app.Slug == slug {
			return app, nil
		}
	}
	return storage.Application{}, storage.ErrNotFound
}

func (f *fakeSecurityStore) GetApplicationByID(_ context.Context, id string) (storage.Application, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	app, ok := f.apps[id]
	if !ok {
		return storage.Application{}, storage.ErrNotFound
	}
	return app, nil
}

func (f *fakeSecurityStore) ListApplications(context.Context) ([]storage.Application, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]storage.Application, 0, len(f.apps))
	for _, a := range f.apps {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeSecurityStore) ListOIDCClients(context.Context) ([]storage.OIDCClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]storage.OIDCClient(nil), f.clients...), nil
}

func (f *fakeSecurityStore) ListSigningKeys(context.Context) ([]storage.SigningKey, error) {
	return []storage.SigningKey{{KID: "k1", Alg: "EdDSA", Status: storage.KeyStatusActive}}, nil
}

func (f *fakeSecurityStore) GetPrincipalByID(_ context.Context, id string) (storage.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.principals[id]
	if !ok {
		return storage.Principal{}, storage.ErrNotFound
	}
	return p, nil
}

func (f *fakeSecurityStore) CreateSession(_ context.Context, s storage.BrowserSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := base64.RawURLEncoding.EncodeToString(s.TokenSHA256)
	f.sessions[key] = s
	f.sessionsByID[s.ID] = s
	return nil
}

func (f *fakeSecurityStore) GetSessionByTokenHash(_ context.Context, hash []byte, _ time.Time) (storage.BrowserSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := base64.RawURLEncoding.EncodeToString(hash)
	s, ok := f.sessions[key]
	if !ok || s.RevokedAt != nil {
		return storage.BrowserSession{}, storage.ErrNotFound
	}
	return s, nil
}

func (f *fakeSecurityStore) UpdateSessionActivity(context.Context, storage.BrowserSession) error {
	return nil
}

func (f *fakeSecurityStore) ListPrincipalSessions(_ context.Context, pid string, _ time.Time) ([]storage.BrowserSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.BrowserSession
	for _, s := range f.sessionsByID {
		if s.SubjectPrincipalID == pid && s.RevokedAt == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeSecurityStore) RevokeSession(_ context.Context, id string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revokeErr != nil {
		return f.revokeErr
	}
	s, ok := f.sessionsByID[id]
	if ok {
		s.RevokedAt = &now
		f.sessionsByID[id] = s
		f.sessions[base64.RawURLEncoding.EncodeToString(s.TokenSHA256)] = s
	}
	return nil
}

func (f *fakeSecurityStore) CreatePendingTx(_ context.Context, tx storage.PendingAuthTransaction) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.txErr != nil {
		return f.txErr
	}
	f.pendingByHash[base64.RawURLEncoding.EncodeToString(tx.TxRefSHA256)] = tx
	f.pendingByID[tx.ID] = tx
	return nil
}

func (f *fakeSecurityStore) GetPendingTxByRefHash(_ context.Context, refSHA256 []byte, _ time.Time) (storage.PendingAuthTransaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.txErr != nil {
		return storage.PendingAuthTransaction{}, f.txErr
	}
	tx, ok := f.pendingByHash[base64.RawURLEncoding.EncodeToString(refSHA256)]
	if !ok || tx.ConsumedAt != nil {
		return storage.PendingAuthTransaction{}, storage.ErrNotFound
	}
	return tx, nil
}

func (f *fakeSecurityStore) ConsumePendingTx(_ context.Context, id string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	tx, ok := f.pendingByID[id]
	if !ok || tx.ConsumedAt != nil {
		return storage.ErrNotFound
	}
	tx.ConsumedAt = &now
	f.pendingByID[id] = tx
	f.pendingByHash[base64.RawURLEncoding.EncodeToString(tx.TxRefSHA256)] = tx
	return nil
}

func (f *fakeSecurityStore) GetLockdownState(context.Context) (storage.LockdownState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lockdown, nil
}

func (f *fakeSecurityStore) SetLockdownState(_ context.Context, params storage.SetLockdownParams) (storage.SetLockdownResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := f.lockdown.Mode
	f.lockdown = storage.LockdownState{
		Mode: params.Mode, Reason: params.Reason, Actor: params.Actor, Source: params.Source, UpdatedAt: params.Now,
	}
	return storage.SetLockdownResult{FromMode: prev, State: f.lockdown}, nil
}

type fakeOIDC struct {
	mu          sync.Mutex
	reloadErr   error
	reloadCalls int
	invalidated int
	authCalls   int
}

func (o *fakeOIDC) HandleDiscovery(w http.ResponseWriter, _ *http.Request)       { w.WriteHeader(200) }
func (o *fakeOIDC) HandleJWKS(w http.ResponseWriter, _ *http.Request)            { w.WriteHeader(200) }
func (o *fakeOIDC) HandleAuthorizeResume(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }
func (o *fakeOIDC) HandleToken(w http.ResponseWriter, _ *http.Request)           { w.WriteHeader(200) }
func (o *fakeOIDC) HandleUserInfo(w http.ResponseWriter, _ *http.Request)        { w.WriteHeader(200) }
func (o *fakeOIDC) HandleEndSession(w http.ResponseWriter, _ *http.Request)      { w.WriteHeader(200) }
func (o *fakeOIDC) HandleAuthorize(w http.ResponseWriter, _ *http.Request) {
	o.mu.Lock()
	o.authCalls++
	o.mu.Unlock()
	w.WriteHeader(http.StatusFound)
}
func (o *fakeOIDC) RotateSigningKey(context.Context, string, time.Duration, string, string) (storage.SigningKey, error) {
	return storage.SigningKey{}, nil
}
func (o *fakeOIDC) ActiveSigningAlgorithms() []string { return []string{"EdDSA"} }
func (o *fakeOIDC) ReloadSigningKeys(context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.reloadCalls++
	return o.reloadErr
}
func (o *fakeOIDC) InvalidateKeys() {
	o.mu.Lock()
	o.invalidated++
	o.mu.Unlock()
}
func (o *fakeOIDC) SetEvacuationEpoch(int64) {}

func newTestSecurityConfig(rateLimit int) *config.Config {
	return &config.Config{
		Issuer:         "https://auth.example.com",
		TrustedProxies: []string{"10.0.0.0/24"},
		Security: config.SecurityConfig{
			MasterKey:          strings.Repeat("ab", 32),
			SessionIdleTimeout: config.Duration(time.Hour),
			SessionMaxLifetime: config.Duration(24 * time.Hour),
			PasswordMinLength:  12,
			Argon2MemoryKiB:    65536,
			Argon2Iterations:   3,
			Argon2Parallelism:  2,
			RateLimit: config.RateLimitConfig{
				GeneralRequestsPerWindow:    rateLimit,
				CredentialRequestsPerWindow: rateLimit,
				Window:                      config.Duration(time.Minute),
			},
		},
		Storage: config.StorageConfig{
			Provider: config.ProviderPostgres,
			Postgres: config.PostgresConfig{DSN: "postgres://user:pass@localhost/db"},
		},
		Logging: config.LoggingConfig{Level: "error", Format: "json"},
	}
}

func TestForwardAuthHandoffStateCookieBinding_MEDIUM01(t *testing.T) {
	ctx := context.Background()
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	now := time.Now().UTC()

	app := storage.Application{
		ID: "app-1", Slug: "dash", DisplayName: "Dash", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://dash.example.com/", Enabled: true,
	}
	fs.apps[app.ID] = app
	fs.principals["u-1"] = storage.Principal{
		ID: "u-1", Username: "attacker", Status: storage.PrincipalStatusActive,
	}

	acc := access.NewService(fs, cfg.Issuer, crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1})
	loginSvc := login.NewService(fs, nil, acc, nil, nil, nil, cfg)
	handler := ForwardAuthHandler(cfg, fs, acc, loginSvc)

	// Step 1: Browser A starts unauthenticated HTML navigation -> receives state cookie.
	initReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash", nil)
	initReq.RemoteAddr = "10.0.0.1:1234"
	initReq.Header.Set("Accept", "text/html")
	initReq.Header.Set("X-Forwarded-Method", "GET")
	initW := httptest.NewRecorder()
	handler.ServeHTTP(initW, initReq)
	if initW.Code != http.StatusFound {
		t.Fatalf("expected 302 init redirect, got %d", initW.Code)
	}
	var stateCookie *http.Cookie
	for _, c := range initW.Result().Cookies() {
		if c.Name == ForwardAuthStateCookieName(true, "dash") {
			stateCookie = c
		}
	}
	if stateCookie == nil || stateCookie.Value == "" {
		t.Fatalf("expected pre-auth state cookie on init response, got %+v", initW.Result().Cookies())
	}

	// Simulate login completing and minting a cross-host handoff bound to stateCookie hash.
	rawHandoff, handoffHash, _ := crypto.GenerateToken(32)
	payloadJSON, _ := json.Marshal(login.TxPayload{
		Kind:                   login.TxKindForwardAuthHandoff,
		ForwardURL:             "https://dash.example.com/",
		ForwardAuthStateSHA256: base64.RawURLEncoding.EncodeToString(crypto.HashTokenSHA256(stateCookie.Value)),
	})
	_ = fs.CreatePendingTx(ctx, storage.PendingAuthTransaction{
		ID: "handoff-1", TxRefSHA256: handoffHash, ApplicationID: app.ID,
		OIDCParamsJSON: string(payloadJSON), AuthenticatedPrincipalID: "u-1",
		CompletedAMR: []string{"pwd"}, ExpiresAt: now.Add(time.Minute),
	})

	// Step 2: Browser B (no state cookie) tries to redeem attacker's handoff -> MUST be 401.
	bReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash&__lockpin_fa="+rawHandoff, nil)
	bReq.RemoteAddr = "10.0.0.1:1234"
	bW := httptest.NewRecorder()
	handler.ServeHTTP(bW, bReq)
	if bW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when redeeming handoff without state cookie, got %d", bW.Code)
	}

	// Step 3: Browser B with wrong state cookie -> MUST be 401.
	wrongReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash&__lockpin_fa="+rawHandoff, nil)
	wrongReq.RemoteAddr = "10.0.0.1:1234"
	wrongReq.AddCookie(&http.Cookie{Name: stateCookie.Name, Value: "wrong-state"})
	wrongW := httptest.NewRecorder()
	handler.ServeHTTP(wrongW, wrongReq)
	if wrongW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on state cookie mismatch, got %d", wrongW.Code)
	}

	// Step 4: Browser A (correct state cookie) succeeds -> 302 with session cookie & cleared state cookie.
	aReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=dash&__lockpin_fa="+rawHandoff, nil)
	aReq.RemoteAddr = "10.0.0.1:1234"
	aReq.AddCookie(stateCookie)
	aW := httptest.NewRecorder()
	handler.ServeHTTP(aW, aReq)
	if aW.Code != http.StatusFound {
		t.Fatalf("expected 302 on valid handoff redemption, got %d (%s)", aW.Code, aW.Body.String())
	}
	var gotAppSess, clearedState bool
	for _, c := range aW.Result().Cookies() {
		if c.Name == ForwardAuthCookieName(true, "dash") && c.Value != "" {
			gotAppSess = true
		}
		if c.Name == stateCookie.Name && c.MaxAge < 0 {
			clearedState = true
		}
	}
	if !gotAppSess || !clearedState {
		t.Fatalf("expected app session cookie and cleared state cookie, got gotAppSess=%v clearedState=%v", gotAppSess, clearedState)
	}
}

func TestAuthorizeAndForwardAuthRateLimiting_HIGH03(t *testing.T) {
	cfg := newTestSecurityConfig(2)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	fs.apps["fa-1"] = storage.Application{
		ID: "fa-1", Slug: "app1", DisplayName: "App1", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://app1.example.com/", Enabled: true,
	}
	fo := &fakeOIDC{}
	acc := access.NewService(fs, cfg.Issuer, crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1})
	loginSvc := login.NewService(fs, nil, acc, nil, nil, nil, cfg)
	srv := NewServer(ServerDeps{Config: cfg, Store: fs, Access: acc, Login: loginSvc, OIDC: fo})
	h := srv.Handler()

	// /oidc/authorize allows 2 then 429.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?client_id=pub&response_type=code", nil)
		req.RemoteAddr = "198.51.100.10:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if i < 2 && w.Code != http.StatusFound {
			t.Fatalf("authorize req %d expected 302, got %d", i, w.Code)
		}
		if i == 2 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("authorize req %d expected 429, got %d", i, w.Code)
		}
	}

	// /auth/forward HTML initiation allows 2 then 429.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/auth/forward?app=app1", nil)
		req.RemoteAddr = "10.0.0.2:1234"
		req.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if i < 2 && w.Code != http.StatusFound {
			t.Fatalf("forward init req %d expected 302, got %d", i, w.Code)
		}
		if i == 2 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("forward init req %d expected 429, got %d", i, w.Code)
		}
	}
}

func TestEvacuationReloadFailureInvalidatesAndRetries_MEDIUM03(t *testing.T) {
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	fo := &fakeOIDC{reloadErr: errors.New("db hiccup during reload")}
	env, _ := crypto.NewEnvelope(bytes.Repeat([]byte{0x11}, crypto.MasterKeySize))
	lm := NewLockdownManager(cfg, fs, env, fo, nil, nil)

	_, err := lm.Transition(context.Background(), LockdownTransitionRequest{
		Mode: storage.LockdownEvacuate, Reason: "incident", Actor: "admin", Source: "test",
	})
	if err == nil {
		t.Fatal("expected error when evacuate reload fails")
	}
	if !lm.KeyringDirty() {
		t.Fatal("expected keyringDirty=true after failed reload")
	}
	if fo.invalidated != 1 {
		t.Fatalf("expected InvalidateKeys called once, got %d", fo.invalidated)
	}

	// Lifting while reload still fails must NOT report success.
	if _, err := lm.Transition(context.Background(), LockdownTransitionRequest{
		Mode: storage.LockdownNormal, Reason: "lift", Actor: "admin", Source: "test",
	}); err == nil {
		t.Fatal("expected lift to fail while keyring reload fails")
	}
	if !lm.KeyringDirty() {
		t.Fatal("expected keyringDirty to remain true")
	}

	// Restore reload health -> normal->normal Refresh MUST retry and clear dirty flag.
	fo.mu.Lock()
	fo.reloadErr = nil
	fo.mu.Unlock()
	if err := lm.Refresh(context.Background()); err != nil {
		t.Fatalf("expected Refresh retry to succeed, got %v", err)
	}
	if lm.KeyringDirty() {
		t.Fatal("expected keyringDirty=false after successful Refresh retry")
	}
}

func TestRevocationFailuresPropagate_MEDIUM04(t *testing.T) {
	ctx := context.Background()
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	now := time.Now().UTC()
	fs.principals["u1"] = storage.Principal{ID: "u1", Username: "alice", Status: storage.PrincipalStatusActive}
	dir := directory.NewService(fs, directory.Options{Issuer: cfg.Issuer})
	acc := access.NewService(fs, cfg.Issuer, crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1})
	loginSvc := login.NewService(fs, dir, acc, nil, nil, nil, cfg)
	rawSess, sess, _ := loginSvc.CreateSession(ctx, "u1", "local", []string{"pwd"}, &now, nil, nil, "127.0.0.1", "test", now)

	srv := NewServer(ServerDeps{Config: cfg, Store: fs, Directory: dir, Access: acc, Login: loginSvc, OIDC: &fakeOIDC{}})
	h := srv.Handler()
	csrfTok := srv.issueCSRFToken(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	fs.revokeErr = errors.New("storage write failed")

	// Logout returns 500 when revocation fails.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: SessionCookieName(true), Value: rawSess})
	logoutReq.AddCookie(&http.Cookie{Name: srv.csrfCookieName(), Value: csrfTok})
	logoutReq.Header.Set("X-LockPin-CSRF", csrfTok)
	logoutW := httptest.NewRecorder()
	h.ServeHTTP(logoutW, logoutReq)
	if logoutW.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failed logout revocation, got %d (%s)", logoutW.Code, logoutW.Body.String())
	}

	// Self-revocation returns 500 when revocation fails.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/account/sessions/"+sess.ID, nil)
	delReq.AddCookie(&http.Cookie{Name: SessionCookieName(true), Value: rawSess})
	delReq.AddCookie(&http.Cookie{Name: srv.csrfCookieName(), Value: csrfTok})
	delReq.Header.Set("X-LockPin-CSRF", csrfTok)
	delW := httptest.NewRecorder()
	h.ServeHTTP(delW, delReq)
	if delW.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failed self-revocation, got %d (%s)", delW.Code, delW.Body.String())
	}
}

func TestPublicAuthErrorRedaction_LOW03(t *testing.T) {
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	fs.txErr = errors.New("pq: password authentication failed for user secret_pg_user at 10.99.88.77:5432")
	acc := access.NewService(fs, cfg.Issuer, crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1})
	loginSvc := login.NewService(fs, nil, acc, nil, nil, nil, cfg)
	srv := NewServer(ServerDeps{Config: cfg, Store: fs, Access: acc, Login: loginSvc, OIDC: &fakeOIDC{}})
	h := srv.Handler()
	csrfTok := srv.issueCSRFToken(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/totp", strings.NewReader(`{"code":"123456"}`))
	req.AddCookie(&http.Cookie{Name: TxCookieName(true), Value: "some-tx"})
	req.AddCookie(&http.Cookie{Name: srv.csrfCookieName(), Value: csrfTok})
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	body := w.Body.String()
	for _, leak := range []string{"pq:", "secret_pg_user", "10.99.88.77", "5432"} {
		if strings.Contains(body, leak) {
			t.Fatalf("raw storage error leaked %q in response: %s", leak, body)
		}
	}
}

func TestPostureDegradesOnInsecureRedirectAndDirtyKeyring_LOW01_MEDIUM03(t *testing.T) {
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	fs.apps["a1"] = storage.Application{ID: "a1", Slug: "legacy", Mode: storage.AppModeOIDC, Enabled: true}
	fs.clients = []storage.OIDCClient{{
		ApplicationID: "a1", ClientID: "legacy", ClientType: "confidential",
		RedirectURIs: []string{"http://rp.example.com/callback"},
		RequirePKCE:  true,
	}}
	srv := NewServer(ServerDeps{Config: cfg, Store: fs, OIDC: &fakeOIDC{}})
	srv.Lockdown().keyringDirty.Store(true)

	groups := srv.buildAttestationGroups(context.Background())
	byID := map[string]string{}
	for _, g := range groups {
		for _, c := range g.Checks {
			byID[c.ID] = c.Status
		}
	}
	if byID["exact_redirect_uri"] != postureDegraded {
		t.Fatalf("expected exact_redirect_uri degraded for non-loopback http://, got %q", byID["exact_redirect_uri"])
	}
	if byID["jwks_rotation"] != postureDegraded {
		t.Fatalf("expected jwks_rotation degraded when keyringDirty=true, got %q", byID["jwks_rotation"])
	}
	matrix := standardsAlignmentMatrix(groups)
	for _, std := range matrix {
		if std.Spec == "RFC 9700" && std.Aligned {
			t.Fatalf("expected RFC 9700 not aligned when redirect URI is insecure, got %+v", std)
		}
	}
}

func TestAPIRouteRegistrationExists(t *testing.T) {
	cfg := newTestSecurityConfig(60)
	_ = cfg.Validate()
	fs := newFakeSecurityStore()
	srv := NewServer(ServerDeps{Config: cfg, Store: fs, OIDC: &fakeOIDC{}})
	mux := srv.Handler().(chi.Routes)

	var apiMutations []string
	var adminRoutes []string
	err := chi.Walk(mux, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(route, "/api/v1/") && method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			apiMutations = append(apiMutations, method+" "+route)
		}
		if strings.HasPrefix(route, "/api/v1/admin/") {
			adminRoutes = append(adminRoutes, method+" "+route)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(apiMutations) == 0 || len(adminRoutes) == 0 {
		t.Fatalf("expected registered API mutations and admin routes, got mutations=%d admin=%d", len(apiMutations), len(adminRoutes))
	}

	// Smoke-test that every registered /api/v1/* mutating route rejects missing CSRF token with 403.
	for _, entry := range apiMutations {
		method, route, _ := strings.Cut(entry, " ")
		path := strings.ReplaceAll(route, "{id}", "test-id")
		path = strings.ReplaceAll(path, "{sessionId}", "test-sid")
		path = strings.ReplaceAll(path, "{principalId}", "test-pid")
		path = strings.ReplaceAll(path, "{grantId}", "test-gid")
		req := httptest.NewRequest(method, path, nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("expected 403 CSRF rejection for %s %s, got %d", method, path, w.Code)
		}
	}

	// Smoke-test that every registered /api/v1/admin/* route rejects unauthenticated access.
	for _, entry := range adminRoutes {
		method, route, _ := strings.Cut(entry, " ")
		if method != http.MethodGet {
			continue
		}
		path := strings.ReplaceAll(route, "{id}", "test-id")
		req := httptest.NewRequest(method, path, nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 auth rejection for %s %s, got %d", method, path, w.Code)
		}
	}
}
