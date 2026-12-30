// SPDX-License-Identifier: Apache-2.0

package web

import (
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
	"github.com/sphildreth/lockpin/internal/oidc"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

type lockdownTestHarness struct {
	srv     *Server
	handler http.Handler
	store   storage.Provider
	cfg     *config.Config
	env     *crypto.Envelope
	km      *oidc.KeyManager
	rawInv  string
}

func newLockdownTestHarness(t *testing.T, mutateCfg func(*config.Config)) lockdownTestHarness {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "lockdown.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	mk := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(mk)
	env, err := crypto.NewEnvelope(mk)
	if err != nil {
		t.Fatal(err)
	}
	edKP, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	edCT, err := env.EncryptJWK(edKP.KID, string(edKP.Alg), edKP.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	rawInv, invHash, err := crypto.GenerateToken(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: edKP.KID, Alg: string(edKP.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: edKP.PublicJWKJSON, PrivateKeyCiphertext: edCT, CreatedAt: now,
	}}, storage.Invitation{
		ID: crypto.NewUUIDv7(), TokenSHA256: invHash, PresetGroups: []string{}, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Issuer:         "https://auth.lab.example.com",
		TrustedProxies: []string{"127.0.0.1/32"},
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
			DecentDB: config.DecentDBConfig{Path: "/tmp/lockdown.ddb"},
		},
		Logging: config.LoggingConfig{Level: "info", Format: "json"},
	}
	if mutateCfg != nil {
		mutateCfg(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	fastArgon := crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1}
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer, Envelope: env})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	loginSvc := login.NewService(s, dir, acc, pw, nil, nil, cfg)
	km := oidc.NewKeyManager(s, env, cfg.Issuer)
	if err := km.Reload(ctx, now); err != nil {
		t.Fatal(err)
	}
	prov := oidc.NewProvider(cfg, s, acc, loginSvc, km, oidc.SessionResolver{
		SessionCookieName: SessionCookieName(true),
		TxCookieName:      TxCookieName(true),
		ClientIPFunc:      func(r *http.Request) string { return ClientIP(r, cfg) },
	})
	srv := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc,
		Passwords: pw, OIDC: testOIDCAdapter{Provider: prov, keys: km}, Envelope: env,
	})
	return lockdownTestHarness{
		srv: srv, handler: srv.Handler(), store: s, cfg: cfg, env: env, km: km, rawInv: rawInv,
	}
}

func TestLockdownEndpointMatrixAndZeroRecon(t *testing.T) {
	th := newLockdownTestHarness(t, nil)
	ctx := context.Background()

	// Capture pre-evacuation JWKS KID.
	preKeys, err := th.store.ListSigningKeys(ctx)
	if err != nil || len(preKeys) == 0 {
		t.Fatalf("expected initial signing key: %v", err)
	}
	preKID := preKeys[0].KID

	adminCookie := enrollAndLogin(t, th.handler, th.rawInv, "ldadmin")
	csrfTok, csrfCookie := fetchCSRF(t, th.handler, adminCookie)

	// Engage Level 1 (freeze) via Admin API.
	freezeReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/lockdown/freeze", strings.NewReader(`{"reason":"top-secret-incident-123","revoke_sessions":false}`))
	freezeReq.Header.Set("Content-Type", "application/json")
	freezeReq.Header.Set("X-LockPin-CSRF", csrfTok)
	freezeReq.AddCookie(csrfCookie)
	freezeReq.AddCookie(adminCookie)
	fw := httptest.NewRecorder()
	th.handler.ServeHTTP(fw, freezeReq)
	if fw.Code != http.StatusOK {
		t.Fatalf("freeze status=%d body=%s", fw.Code, fw.Body.String())
	}

	// Verify freeze endpoint matrix & Zero-Reconnaissance.
	assertBlocked503 := func(method, path string, wantJSON bool) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		if path == "/auth/forward" {
			req.Header.Set("X-LockPin-User", "spoofed")
		}
		w := httptest.NewRecorder()
		th.handler.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 503, got %d body=%s", method, path, w.Code, w.Body.String())
		}
		if w.Header().Get("Retry-After") != "300" {
			t.Fatalf("%s %s missing Retry-After: 300 (got %q)", method, path, w.Header().Get("Retry-After"))
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("%s %s missing no-store/no-cache headers: cc=%q pr=%q", method, path, w.Header().Get("Cache-Control"), w.Header().Get("Pragma"))
		}
		body := w.Body.String()
		for _, secret := range []string{"top-secret-incident-123", "freeze", "evacuate", "level 1", "level 2", "lockpin lockdown lift"} {
			if strings.Contains(strings.ToLower(body), secret) {
				t.Fatalf("%s %s leaked recon detail %q: %s", method, path, secret, body)
			}
		}
		if wantJSON && !strings.Contains(body, "temporarily_unavailable") {
			t.Fatalf("%s %s expected temporarily_unavailable JSON, got %s", method, path, body)
		}
		if w.Header().Get("Location") != "" {
			t.Fatalf("%s %s must not redirect during lockdown, got Location=%q", method, path, w.Header().Get("Location"))
		}
	}

	assertBlocked503(http.MethodGet, "/login", false)
	assertBlocked503(http.MethodGet, "/oidc/authorize?client_id=foo&redirect_uri=https://evil.example.com", false)
	assertBlocked503(http.MethodPost, "/oidc/token", true)
	assertBlocked503(http.MethodGet, "/oidc/userinfo", true)
	assertBlocked503(http.MethodGet, "/auth/forward?app=demo", true)
	assertBlocked503(http.MethodPost, "/api/v1/auth/password", true)

	// Allowed during freeze: liveness, discovery, JWKS (no-store, max-age=0), logout, admin status.
	for _, path := range []string{"/healthz", "/.well-known/openid-configuration", "/oidc/end_session"} {
		w := httptest.NewRecorder()
		th.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s during freeze, got %d", path, w.Code)
		}
	}
	jwksW := httptest.NewRecorder()
	th.handler.ServeHTTP(jwksW, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if jwksW.Code != http.StatusOK {
		t.Fatalf("expected 200 JWKS during freeze, got %d", jwksW.Code)
	}
	if cc := jwksW.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") || !strings.Contains(cc, "max-age=0") {
		t.Fatalf("expected JWKS Cache-Control: no-store, max-age=0 during freeze, got %q", cc)
	}
	adminStatusReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lockdown", nil)
	adminStatusReq.AddCookie(adminCookie)
	asw := httptest.NewRecorder()
	th.handler.ServeHTTP(asw, adminStatusReq)
	if asw.Code != http.StatusOK || !strings.Contains(asw.Body.String(), `"mode":"freeze"`) {
		t.Fatalf("expected admin lockdown status allowed during freeze, got %d body=%s", asw.Code, asw.Body.String())
	}

	// Engage Level 2 (evacuate) via Admin API.
	evReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/lockdown/evacuate", strings.NewReader(`{"reason":"confirmed-breach","confirm":"EVACUATE"}`))
	evReq.Header.Set("Content-Type", "application/json")
	evReq.Header.Set("X-LockPin-CSRF", csrfTok)
	evReq.AddCookie(csrfCookie)
	evReq.AddCookie(adminCookie)
	ew := httptest.NewRecorder()
	th.handler.ServeHTTP(ew, evReq)
	if ew.Code != http.StatusOK {
		t.Fatalf("evacuate status=%d body=%s", ew.Code, ew.Body.String())
	}

	// Admin API is now blocked during evacuate (401).
	postEvAdmin := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lockdown", nil)
	postEvAdmin.AddCookie(adminCookie)
	pew := httptest.NewRecorder()
	th.handler.ServeHTTP(pew, postEvAdmin)
	if pew.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on admin API after evacuate, got %d", pew.Code)
	}

	// JWKS serves ONLY newly rotated key (pre-evacuation KID purged) with no-store, max-age=0.
	evJWKS := httptest.NewRecorder()
	th.handler.ServeHTTP(evJWKS, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if evJWKS.Code != http.StatusOK {
		t.Fatalf("expected 200 JWKS during evacuate, got %d", evJWKS.Code)
	}
	if strings.Contains(evJWKS.Body.String(), preKID) {
		t.Fatalf("JWKS still contains pre-evacuation key %q after evacuate: %s", preKID, evJWKS.Body.String())
	}
	if cc := evJWKS.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") || !strings.Contains(cc, "max-age=0") {
		t.Fatalf("expected JWKS Cache-Control: no-store, max-age=0 during evacuate, got %q", cc)
	}

	// /healthz remains 200 OK during evacuate.
	hw := httptest.NewRecorder()
	th.handler.ServeHTTP(hw, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hw.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz during evacuate, got %d", hw.Code)
	}
}

func TestLockdownStepUp5MinutesAndBootFailsafe(t *testing.T) {
	th := newLockdownTestHarness(t, func(cfg *config.Config) {
		cfg.EmergencyLiftOnBoot = true
	})
	ctx := context.Background()

	// Seed freeze state before boot failsafe runs.
	if _, err := th.store.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownFreeze, Reason: "pre-boot freeze",
		Actor: "cli_local:root@host", Source: "cli", Now: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := th.srv.Lockdown().ApplyBootFailsafe(ctx); err != nil {
		t.Fatalf("ApplyBootFailsafe failed: %v", err)
	}
	if st := th.srv.Lockdown().State(); st.Mode != storage.LockdownNormal {
		t.Fatalf("expected boot failsafe to lift freeze to normal, got %q", st.Mode)
	}
	if !th.srv.Lockdown().BootOverrideActive() {
		t.Fatal("expected BootOverrideActive()=true")
	}

	// Enroll admin and verify /api/about/posture surfaces DEGRADED emergency_lift_override.
	adminCookie := enrollAndLogin(t, th.handler, th.rawInv, "bootadmin")
	pr := httptest.NewRequest(http.MethodGet, "/api/about/posture", nil)
	pr.AddCookie(adminCookie)
	pw := httptest.NewRecorder()
	th.handler.ServeHTTP(pw, pr)
	if pw.Code != http.StatusOK {
		t.Fatalf("posture status=%d", pw.Code)
	}
	var dto postureAboutDTO
	if err := json.Unmarshal(pw.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	ovCheck := findCheck(t, dto.Attestations, "credential_proxy", "emergency_lift_override")
	if ovCheck.Status != postureDegraded || !strings.Contains(ovCheck.Detail, "Emergency Lift Env Override Still Set") {
		t.Fatalf("unexpected emergency_lift_override check: %+v", ovCheck)
	}

	// Stale session (10m old) MUST be rejected on lockdown endpoints (5m step-up).
	adminUser, err := th.store.GetPrincipalByUsername(ctx, "bootadmin")
	if err != nil {
		t.Fatal(err)
	}
	staleRaw, staleHash, _ := crypto.GenerateToken(32)
	now := time.Now().UTC()
	staleAt := now.Add(-10 * time.Minute)
	if err := th.store.CreateSession(ctx, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: staleHash,
		SubjectPrincipalID: adminUser.ID, ActorPrincipalID: adminUser.ID,
		AuthSource: "local", AMR: []string{"pwd"},
		LastPasswordAt: &staleAt, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	staleCookie := &http.Cookie{Name: SessionCookieName(true), Value: staleRaw}
	csrfTok, csrfCookie := fetchCSRF(t, th.handler, staleCookie)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/lockdown/freeze", strings.NewReader(`{"reason":"stale"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	req.AddCookie(csrfCookie)
	req.AddCookie(staleCookie)
	w := httptest.NewRecorder()
	th.handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "admin_mfa_step_up_required") {
		t.Fatalf("expected 403 step-up required for 10m-old session, got %d body=%s", w.Code, w.Body.String())
	}
}
