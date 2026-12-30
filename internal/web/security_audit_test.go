// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

func newAuditTestEnv(t *testing.T, mutate func(*config.Config)) (*Server, storage.Provider, *crypto.Envelope, *oidc.KeyManager, *oidc.Provider, *login.Service, *access.Service, *directory.Service, *config.Config, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.ddb")
	s, err := decentdb.OpenRaw(ctx, dbPath)
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	masterKey := make([]byte, crypto.MasterKeySize)
	for i := range masterKey {
		masterKey[i] = byte(i + 7)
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
	rawInv, invHash, _ := crypto.GenerateToken(32)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: ct, CreatedAt: time.Now().UTC(),
	}}, storage.Invitation{
		ID: crypto.NewUUIDv7(), TokenSHA256: invHash, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Issuer:         "https://auth.example.com",
		ListenAddr:     ":8080",
		TrustedProxies: []string{"10.0.0.0/24"},
		Security: config.SecurityConfig{
			MasterKey:               strings.Repeat("ab", 32),
			SessionIdleTimeout:      config.Duration(time.Hour),
			SessionMaxLifetime:      config.Duration(2 * time.Hour),
			AdminMFAMaxAge:          config.Duration(time.Hour),
			AdminSensitiveMFAMaxAge: config.Duration(15 * time.Minute),
			AccountReauthWindow:     config.Duration(10 * time.Minute),
			PasswordMinLength:       12,
			Argon2MemoryKiB:         65536,
			Argon2Iterations:        3,
			Argon2Parallelism:       2,
		},
		Storage: config.StorageConfig{
			Provider: config.ProviderDecentDB,
			DecentDB: config.DecentDBConfig{Path: dbPath},
		},
		Logging: config.LoggingConfig{Level: "info", Format: "json"},
	}
	if mutate != nil {
		mutate(cfg)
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
	km := oidc.NewKeyManager(s, env, cfg.Issuer)
	if err := km.VerifyStartup(ctx); err != nil {
		t.Fatal(err)
	}
	prov := oidc.NewProvider(cfg, s, acc, loginSvc, km, oidc.SessionResolver{
		SessionCookieName: SessionCookieName(cfg.IsHTTPS()),
		TxCookieName:      TxCookieName(cfg.IsHTTPS()),
		ClientIPFunc:      func(r *http.Request) string { return ClientIP(r, cfg) },
	})
	srv := NewServer(ServerDeps{
		Config: cfg, Store: s, Directory: dir, Access: acc, Login: loginSvc,
		Passwords: pw, TOTP: totpSvc, WebAuthn: waSvc,
		OIDC: testOIDCAdapter{Provider: prov, keys: km}, Envelope: env,
	})
	return srv, s, env, km, prov, loginSvc, acc, dir, cfg, rawInv
}

func auditCSRFReq(t *testing.T, h http.Handler, method, target string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	var csrfCookie *http.Cookie
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	for _, c := range cookies {
		if c != nil {
			req1.AddCookie(c)
		}
	}
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req1)
	var sessResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &sessResp)
	for _, c := range w1.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_csrf") {
			csrfCookie = c
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-LockPin-CSRF", sessResp.CSRFToken)
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func issueOIDCRefreshToken(t *testing.T, h http.Handler, sessCookie *http.Cookie, clientID, redirectURI string) string {
	t.Helper()
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authURL := "/oidc/authorize?response_type=code&client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&scope=openid+offline_access&state=st1&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256"
	req := httptest.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(sessCookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize expected 302, got %d %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code in redirect %q", w.Header().Get("Location"))
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tW := httptest.NewRecorder()
	h.ServeHTTP(tW, tReq)
	if tW.Code != http.StatusOK {
		t.Fatalf("token exchange expected 200, got %d %s", tW.Code, tW.Body.String())
	}
	var tr struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tW.Body.Bytes(), &tr); err != nil || tr.RefreshToken == "" {
		t.Fatalf("missing refresh_token: %s", tW.Body.String())
	}
	return tr.RefreshToken
}

func attemptRefresh(h http.Handler, clientID, rt string) *httptest.ResponseRecorder {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {rt},
	}
	req := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func findCookie(w *httptest.ResponseRecorder, substr string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, substr) && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestRefreshTokenRevocationMatrix_HIGH02(t *testing.T) {
	srv, s, _, _, _, _, acc, _, _, rawInv := newAuditTestEnv(t, nil)
	h := srv.Handler()
	ctx := context.Background()

	// Enroll admin with password.
	wEnroll := auditCSRFReq(t, h, http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "victim", "display_name": "Victim",
		"email": "victim@example.com", "password": "victim strong password",
	})
	if wEnroll.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", wEnroll.Code, wEnroll.Body.String())
	}
	sess1 := findCookie(wEnroll, "lockpin_session")
	p, err := s.GetPrincipalByUsername(ctx, "victim")
	if err != nil {
		t.Fatal(err)
	}

	reqPKCE := true
	appRes, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "pkce-app", DisplayName: "PKCE App", Mode: storage.AppModeOIDC,
		AssurancePolicy: storage.AssuranceStandard, ClientType: "public", Enabled: true,
		RedirectURIs:           []string{"https://app.example.com/cb"},
		PostLogoutRedirectURIs: []string{"https://app.example.com/bye"},
		GrantTypes:             []string{"authorization_code", "refresh_token"},
		RequirePKCE:            &reqPKCE, SigningAlg: "EdDSA",
		ActorID: p.ID, ClientIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	clientID := appRes.OIDCClient.ClientID
	if err := acc.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: appRes.Application.ID, PrincipalID: p.ID,
	}, p.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	loginSecond := func() *http.Cookie {
		w := auditCSRFReq(t, h, http.MethodPost, "/api/v1/auth/password", map[string]string{
			"username": "victim", "password": "victim strong password",
		})
		if w.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
		}
		return findCookie(w, "lockpin_session")
	}

	// 1. /api/v1/logout revokes only that session's grant; sibling session grant survives.
	sess2 := loginSecond()
	rt1 := issueOIDCRefreshToken(t, h, sess1, clientID, "https://app.example.com/cb")
	rt2 := issueOIDCRefreshToken(t, h, sess2, clientID, "https://app.example.com/cb")
	if w := auditCSRFReq(t, h, http.MethodPost, "/api/v1/logout", nil, sess1); w.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", w.Code, w.Body.String())
	}
	if w := attemptRefresh(h, clientID, rt1); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("expected invalid_grant after /api/v1/logout, got %d %s", w.Code, w.Body.String())
	}
	wRot2 := attemptRefresh(h, clientID, rt2)
	if wRot2.Code != http.StatusOK {
		t.Fatalf("expected sibling session refresh token valid, got %d %s", wRot2.Code, wRot2.Body.String())
	}
	var tr2 struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(wRot2.Body.Bytes(), &tr2)

	// 2. /oidc/end_session invalid redirect MUST NOT revoke session or refresh token (LOW-03).
	badEnd := httptest.NewRequest(http.MethodGet, "/oidc/end_session?post_logout_redirect_uri=https://evil.example.com", nil)
	badEnd.AddCookie(sess2)
	badEndW := httptest.NewRecorder()
	h.ServeHTTP(badEndW, badEnd)
	if badEndW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid end_session redirect, got %d", badEndW.Code)
	}
	wRot2b := attemptRefresh(h, clientID, tr2.RefreshToken)
	if wRot2b.Code != http.StatusOK {
		t.Fatalf("invalid end_session must not revoke session/grant, got %d %s", wRot2b.Code, wRot2b.Body.String())
	}
	_ = json.Unmarshal(wRot2b.Body.Bytes(), &tr2)

	// 3. Valid /oidc/end_session revokes session and its bound grant (HIGH-02).
	okEnd := httptest.NewRequest(http.MethodGet, "/oidc/end_session?client_id="+url.QueryEscape(clientID)+"&post_logout_redirect_uri="+url.QueryEscape("https://app.example.com/bye"), nil)
	okEnd.AddCookie(sess2)
	okEndW := httptest.NewRecorder()
	h.ServeHTTP(okEndW, okEnd)
	if okEndW.Code != http.StatusFound {
		t.Fatalf("expected 302 on valid end_session, got %d %s", okEndW.Code, okEndW.Body.String())
	}
	if w := attemptRefresh(h, clientID, tr2.RefreshToken); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("expected invalid_grant after end_session, got %d %s", w.Code, w.Body.String())
	}

	// 4. TOTP enrollment encrypts pending secret at rest (MEDIUM-03) and revokes grants on confirm (HIGH-02).
	sess3 := loginSecond()
	rt3 := issueOIDCRefreshToken(t, h, sess3, clientID, "https://app.example.com/cb")
	wBeg := auditCSRFReq(t, h, http.MethodPost, "/api/v1/account/totp/begin", nil, sess3)
	if wBeg.Code != http.StatusOK {
		t.Fatalf("totp/begin failed: %d %s", wBeg.Code, wBeg.Body.String())
	}
	var begResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(wBeg.Body.Bytes(), &begResp)
	txCookie := findCookie(wBeg, "lockpin_tx")
	txRow, err := s.GetPendingTxByRefHash(ctx, crypto.HashTokenSHA256(txCookie.Value), time.Now().UTC())
	if err != nil {
		t.Fatalf("load pending tx: %v", err)
	}
	if strings.Contains(txRow.OIDCParamsJSON, begResp.Secret) {
		t.Fatalf("plaintext TOTP secret leaked into pending_auth_transactions: %s", txRow.OIDCParamsJSON)
	}
	if !strings.Contains(txRow.OIDCParamsJSON, crypto.PendingTOTPEncryptedPrefix) {
		t.Fatalf("expected encrypted pending TOTP secret prefix, got: %s", txRow.OIDCParamsJSON)
	}
	totpCode, err := totpCodeForNow(begResp.Secret)
	if err != nil {
		t.Fatal(err)
	}
	wConf := auditCSRFReq(t, h, http.MethodPost, "/api/v1/account/totp/confirm", map[string]string{
		"secret": begResp.Secret, "code": totpCode,
	}, sess3, txCookie)
	if wConf.Code != http.StatusOK {
		t.Fatalf("totp/confirm failed: %d %s", wConf.Code, wConf.Body.String())
	}
	sess4 := findCookie(wConf, "lockpin_session")
	if w := attemptRefresh(h, clientID, rt3); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("expected invalid_grant after TOTP confirm, got %d %s", w.Code, w.Body.String())
	}

	// 5. Recovery-code regeneration revokes grants.
	rt4 := issueOIDCRefreshToken(t, h, sess4, clientID, "https://app.example.com/cb")
	wRegen := auditCSRFReq(t, h, http.MethodPost, "/api/v1/account/recovery-codes/regenerate", nil, sess4)
	if wRegen.Code != http.StatusOK {
		t.Fatalf("recovery-codes/regenerate failed: %d %s", wRegen.Code, wRegen.Body.String())
	}
	if w := attemptRefresh(h, clientID, rt4); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("expected invalid_grant after recovery-code regen, got %d %s", w.Code, w.Body.String())
	}
}

func TestEvacuationEpochAndJWKSCacheControl_HIGH03(t *testing.T) {
	srv, _, _, km, _, _, _, _, _, _ := newAuditTestEnv(t, nil)
	h := srv.Handler()

	// Normal mode JWKS must not be cacheable across evacuation transitions.
	req := httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("unexpected normal JWKS Cache-Control: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}

	// Mint token at epoch 0, then advance evacuation epoch to 1: VerifyJWT must reject immediately.
	tok, err := km.SignJWT("EdDSA", map[string]any{
		"iss": "https://auth.example.com",
		"sub": "u1",
		"iat": time.Now().UTC().Unix(),
		"exp": time.Now().UTC().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyJWT(tok); err != nil {
		t.Fatalf("expected token valid at epoch 0, got %v", err)
	}
	km.SetEvacuationEpoch(1)
	if _, err := km.VerifyJWT(tok); err == nil {
		t.Fatal("expected pre-evacuation token rejected after evacuation epoch advanced")
	}
}

func TestDecentDBAndBackupPermissions_MEDIUM01_02(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	defer syscall.Umask(oldUmask)

	// Existing overly permissive parent directory must be rejected, not chmodded.
	sharedDir := filepath.Join(t.TempDir(), "shared")
	if err := os.MkdirAll(sharedDir, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sharedDir, 0o775)
	sharedDB := filepath.Join(sharedDir, "lockpin.ddb")
	if _, err := decentdb.OpenRaw(context.Background(), sharedDB); errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	} else if err == nil {
		t.Fatal("expected OpenRaw to reject group-writable parent directory")
	}
	if fi, err := os.Stat(sharedDir); err != nil || fi.Mode().Perm() != 0o775 {
		t.Fatalf("expected shared dir permissions unchanged, got %v err=%v", fi.Mode().Perm(), err)
	}

	// Missing parent directory is created as 0700.
	dir := filepath.Join(t.TempDir(), "data")
	dbPath := filepath.Join(dir, "lockpin.ddb")
	s, err := decentdb.OpenRaw(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected new db dir 0700, got %v err=%v", fi.Mode().Perm(), err)
	}
	for _, p := range []string{dbPath, dbPath + ".wal", dbPath + ".coord", dbPath + ".lock"} {
		fi, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected %s mode 0600, got %04o", p, fi.Mode().Perm())
		}
	}

	backupPath := filepath.Join(t.TempDir(), "backup.ddb")
	if err := s.Backup(context.Background(), backupPath); err != nil {
		t.Fatalf("Backup failed: %v", err)
	}
	if fi, err := os.Stat(backupPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup mode 0600, got %04o err=%v", fi.Mode().Perm(), err)
	}

	// Refuse symlink destination.
	symTarget := filepath.Join(t.TempDir(), "target.ddb")
	symPath := filepath.Join(t.TempDir(), "link.ddb")
	_ = os.WriteFile(symTarget, []byte("x"), 0o600)
	if err := os.Symlink(symTarget, symPath); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(context.Background(), symPath); err == nil {
		t.Fatal("expected Backup to refuse symlink destination")
	}
}

func TestClientIPNoLeftmostFallbackOrXRealIP_MEDIUM04(t *testing.T) {
	cfg := &config.Config{
		TrustedProxies: []string{"10.0.0.0/24"},
	}
	if err := cfg.Validate(); err == nil {
		// Validate requires issuer etc.; parse prefix directly instead.
	}
	cfg.Issuer = "https://auth.example.com"
	cfg.Security = config.SecurityConfig{
		MasterKey: strings.Repeat("ab", 32), SessionIdleTimeout: config.Duration(time.Hour),
		SessionMaxLifetime: config.Duration(24 * time.Hour), PasswordMinLength: 12,
		Argon2MemoryKiB: 65536, Argon2Iterations: 3, Argon2Parallelism: 2,
	}
	cfg.Storage = config.StorageConfig{Provider: config.ProviderDecentDB, DecentDB: config.DecentDBConfig{Path: "/tmp/x.ddb"}}
	cfg.Logging = config.LoggingConfig{Level: "info", Format: "json"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	// All XFF hops trusted -> must fall back to peer IP, not leftmost entry.
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "10.0.0.5:1234"
	r1.Header.Set("X-Forwarded-For", "10.0.0.3, 10.0.0.6")
	if got := ClientIP(r1, cfg); got != "10.0.0.5" {
		t.Fatalf("expected peer fallback 10.0.0.5 when all XFF hops trusted, got %q", got)
	}

	// X-Real-IP without untrusted XFF hop MUST be ignored.
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "10.0.0.5:1234"
	r2.Header.Set("X-Real-IP", "203.0.113.99")
	if got := ClientIP(r2, cfg); got != "10.0.0.5" {
		t.Fatalf("expected X-Real-IP ignored (peer 10.0.0.5), got %q", got)
	}

	// Normal right-to-left XFF with untrusted client hop still works.
	r3 := httptest.NewRequest(http.MethodGet, "/", nil)
	r3.RemoteAddr = "10.0.0.5:1234"
	r3.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.7, 10.0.0.9")
	if got := ClientIP(r3, cfg); got != "203.0.113.7" {
		t.Fatalf("expected rightmost untrusted hop 203.0.113.7, got %q", got)
	}
}

func TestSessionMFATimeRejectsUPOnlyPasskey_MEDIUM05(t *testing.T) {
	now := time.Now().UTC()
	sess := storage.BrowserSession{
		AMR:            []string{"pwd", "hwk"},
		LastPasswordAt: &now,
		LastWebAuthnAt: &now,
	}
	if got := sessionMFATime(sess); got != nil {
		t.Fatalf("expected nil sessionMFATime for pwd+UP-only passkey, got %v", got)
	}
	sessUV := storage.BrowserSession{
		AMR:            []string{"pwd", "hwk", "user"},
		LastPasswordAt: &now,
		LastWebAuthnAt: &now,
	}
	if got := sessionMFATime(sessUV); got == nil {
		t.Fatal("expected non-nil sessionMFATime for UV passkey")
	}
}

func TestForwardAuthOriginAndExistingSessionHandoff_MEDIUM07(t *testing.T) {
	srv, s, _, _, _, _, acc, _, _, rawInv := newAuditTestEnv(t, nil)
	h := srv.Handler()
	ctx := context.Background()

	wEnroll := auditCSRFReq(t, h, http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "fauser", "display_name": "FA",
		"email": "fa@example.com", "password": "fa strong password",
	})
	if wEnroll.Code != http.StatusOK {
		t.Fatal(wEnroll.Body.String())
	}
	idpCookie := findCookie(wEnroll, "lockpin_session")
	p, _ := s.GetPrincipalByUsername(ctx, "fauser")

	// Same-origin forward_auth apps must be rejected to prevent IdP session cookie leakage upstream.
	if _, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "same-origin-fa", DisplayName: "Same Origin", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://auth.example.com/protected", AssurancePolicy: storage.AssuranceStandard,
		Enabled: true, ActorID: p.ID, ClientIP: "127.0.0.1",
	}); err == nil {
		t.Fatal("expected same-origin forward_auth application creation to fail")
	}

	appRes, err := acc.CreateApplication(ctx, access.CreateAppInput{
		Slug: "cross-origin-fa", DisplayName: "Cross Origin", Mode: storage.AppModeForwardAuth,
		LaunchURL: "https://app.example.com/protected", AssurancePolicy: storage.AssuranceStandard,
		Enabled: true, ActorID: p.ID, ClientIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = acc.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: appRes.Application.ID, PrincipalID: p.ID,
	}, p.ID, "127.0.0.1")

	// Browser HTML init on the app host redirects to IdP /login#tx=<raw> without setting a tx cookie.
	initReq := httptest.NewRequest(http.MethodGet, "/auth/forward?app=cross-origin-fa", nil)
	initReq.RemoteAddr = "10.0.0.2:1234"
	initReq.Header.Set("Accept", "text/html")
	initW := httptest.NewRecorder()
	h.ServeHTTP(initW, initReq)
	if initW.Code != http.StatusFound {
		t.Fatalf("expected 302 init, got %d", initW.Code)
	}
	loc, err := url.Parse(initW.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.Fragment, "tx=") {
		t.Fatalf("expected fragment tx ref, got %q err=%v", initW.Header().Get("Location"), err)
	}
	txRef := strings.TrimPrefix(loc.Fragment, "tx=")
	if findCookie(initW, "lockpin_tx") != nil {
		t.Fatal("cross-host /auth/forward must not set a tx cookie on the app host")
	}

	// Existing IdP session exchanges the raw tx ref via header and completes with a handoff redirect.
	txReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/tx", nil)
	txReq.RemoteAddr = "10.0.0.2:1234"
	txReq.AddCookie(idpCookie)
	txReq.Header.Set("X-LockPin-Tx", txRef)
	txW := httptest.NewRecorder()
	h.ServeHTTP(txW, txReq)
	if txW.Code != http.StatusOK {
		t.Fatalf("expected 200 from auth tx, got %d %s", txW.Code, txW.Body.String())
	}
	var txState struct {
		Step       string `json:"step"`
		RedirectTo string `json:"redirect_to"`
	}
	if err := json.Unmarshal(txW.Body.Bytes(), &txState); err != nil {
		t.Fatal(err)
	}
	if txState.Step != "complete" || !strings.Contains(txState.RedirectTo, "__lockpin_fa=") {
		t.Fatalf("expected existing-session forward_auth handoff redirect, got %+v", txState)
	}
	if findCookie(txW, "lockpin_tx") == nil {
		t.Fatal("expected IdP tx cookie to be set by header exchange")
	}
}

func TestAboutPostureDuringLockdownAndBodyLimits_LOW01_02_06(t *testing.T) {
	srv, s, _, _, _, loginSvc, _, _, _, rawInv := newAuditTestEnv(t, nil)
	h := srv.Handler()
	ctx := context.Background()

	wEnroll := auditCSRFReq(t, h, http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "posture-admin", "display_name": "Admin",
		"email": "a@example.com", "password": "admin strong password",
	})
	sessCookie := findCookie(wEnroll, "lockpin_session")
	p, _ := s.GetPrincipalByUsername(ctx, "posture-admin")

	// LOW-06: oversized /api/v1/account/webauthn/begin returns 400.
	bigBody := `{"pad":"` + strings.Repeat("a", 10<<10) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/api/v1/account/webauthn/begin", strings.NewReader(bigBody))
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.Header.Set("Sec-Fetch-Site", "same-origin")
	reqBig.AddCookie(sessCookie)
	// Grab CSRF.
	sReq := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	sReq.AddCookie(sessCookie)
	sW := httptest.NewRecorder()
	h.ServeHTTP(sW, sReq)
	var sr struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(sW.Body.Bytes(), &sr)
	reqBig.Header.Set("X-LockPin-CSRF", sr.CSRFToken)
	reqBig.AddCookie(findCookie(sW, "lockpin_csrf"))
	wBig := httptest.NewRecorder()
	h.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusBadRequest && wBig.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 400 (or 503 if webauthn nil) for oversized webauthn/begin body, got %d %s", wBig.Code, wBig.Body.String())
	}

	// LOW-02: RotateSession preserves original CreatedAt and caps ExpiresAt at CreatedAt + SessionMaxLifetime.
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	_, s0, err := loginSvc.CreateSession(ctx, p.ID, "local", []string{"pwd"}, &t0, nil, nil, "127.0.0.1", "ua", t0)
	if err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(time.Hour)
	_, s1, err := loginSvc.RotateSession(ctx, s0, "127.0.0.1", "ua", t1)
	if err != nil {
		t.Fatal(err)
	}
	if !s1.CreatedAt.Equal(t0) {
		t.Fatalf("expected rotated CreatedAt=%v, got %v", t0, s1.CreatedAt)
	}
	if !s1.ExpiresAt.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("expected rotated ExpiresAt capped at %v, got %v", t0.Add(2*time.Hour), s1.ExpiresAt)
	}

	// LOW-01: /api/about/posture degrades during Level 1 freeze.
	if _, err := srv.Lockdown().Transition(ctx, LockdownTransitionRequest{
		Mode: storage.LockdownFreeze, Reason: "test freeze", Actor: "test", Source: "unit",
	}); err != nil {
		t.Fatal(err)
	}
	pReq := httptest.NewRequest(http.MethodGet, "/api/about/posture", nil)
	pReq.AddCookie(sessCookie)
	pW := httptest.NewRecorder()
	h.ServeHTTP(pW, pReq)
	if pW.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/about/posture during freeze, got %d %s", pW.Code, pW.Body.String())
	}
	var posture postureAboutDTO
	if err := json.Unmarshal(pW.Body.Bytes(), &posture); err != nil {
		t.Fatal(err)
	}
	if posture.OverallStatus != postureDegraded {
		t.Fatalf("expected overall_status=degraded during freeze, got %q", posture.OverallStatus)
	}
	foundLockdownCheck := false
	for _, g := range posture.Attestations {
		for _, c := range g.Checks {
			if c.ID == "emergency_lockdown" && c.Status == postureDegraded {
				foundLockdownCheck = true
			}
		}
	}
	if !foundLockdownCheck {
		t.Fatalf("expected degraded emergency_lockdown check during freeze, got %+v", posture.Attestations)
	}
}

func TestAccountReauthDoesNotUpgradeNonUVPasskeySession_HIGH04(t *testing.T) {
	srv, s, _, _, _, loginSvc, _, _, _, rawInv := newAuditTestEnv(t, nil)
	h := srv.Handler()
	ctx := context.Background()

	wEnroll := auditCSRFReq(t, h, http.MethodPost, "/api/v1/auth/enroll", map[string]string{
		"token": rawInv, "username": "reauth-admin", "display_name": "Reauth Admin",
		"email": "reauth@example.com", "password": "admin strong password",
	})
	if wEnroll.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", wEnroll.Code, wEnroll.Body.String())
	}
	p, err := s.GetPrincipalByUsername(ctx, "reauth-admin")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	raw, _, err := loginSvc.CreateSession(ctx, p.ID, "local", []string{"pwd", "hwk", "be0"}, &now, nil, &now, "10.0.0.2", "ua", now)
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: SessionCookieName(true), Value: raw}
	wReauth := auditCSRFReq(t, h, http.MethodPost, "/api/v1/account/reauth", map[string]string{
		"password": "admin strong password",
	}, sessCookie)
	if wReauth.Code != http.StatusOK {
		t.Fatalf("reauth failed: %d %s", wReauth.Code, wReauth.Body.String())
	}
	newCookie := findCookie(wReauth, "lockpin_session")
	if newCookie == nil {
		t.Fatal("expected rotated session cookie after reauth")
	}
	rotated, err := s.GetSessionByTokenHash(ctx, crypto.HashTokenSHA256(newCookie.Value), time.Now().UTC().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if rotated.LastMFAAt != nil {
		t.Fatalf("password-only reauth must not establish MFA for a non-UV passkey session: %v", rotated.LastMFAAt)
	}
	adminReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	adminReq.AddCookie(newCookie)
	adminW := httptest.NewRecorder()
	h.ServeHTTP(adminW, adminReq)
	if adminW.Code != http.StatusForbidden {
		t.Fatalf("expected admin step-up denial after password-only reauth, got %d %s", adminW.Code, adminW.Body.String())
	}
}
