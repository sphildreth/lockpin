// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	lockcrypto "github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

type testEnv struct {
	provider *Provider
	store    storage.Provider
	dir      *directory.Service
	access   *access.Service
	login    *login.Service
	keys     *KeyManager
	mux      *http.ServeMux
	user     storage.Principal
	group    storage.Group
	rawSess  string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "oidc.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	mk := make([]byte, lockcrypto.MasterKeySize)
	_, _ = rand.Read(mk)
	env, _ := lockcrypto.NewEnvelope(mk)

	rsaKP, _ := lockcrypto.GenerateSigningKey(lockcrypto.AlgRS256)
	edKP, _ := lockcrypto.GenerateSigningKey(lockcrypto.AlgEdDSA)
	rsaCT, _ := env.EncryptJWK(rsaKP.KID, string(rsaKP.Alg), rsaKP.PrivateKeyPEM)
	edCT, _ := env.EncryptJWK(edKP.KID, string(edKP.Alg), edKP.PrivateKeyPEM)
	now := time.Now().UTC().Truncate(time.Microsecond)

	if err := s.Bootstrap(ctx, []storage.SigningKey{
		{KID: rsaKP.KID, Alg: string(rsaKP.Alg), Status: storage.KeyStatusActive, PublicJWKJSON: rsaKP.PublicJWKJSON, PrivateKeyCiphertext: rsaCT, CreatedAt: now},
		{KID: edKP.KID, Alg: string(edKP.Alg), Status: storage.KeyStatusActive, PublicJWKJSON: edKP.PublicJWKJSON, PrivateKeyCiphertext: edCT, CreatedAt: now},
	}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Issuer: "https://auth.lab.example.com",
		Security: config.SecurityConfig{
			SessionIdleTimeout: config.Duration(12 * time.Hour),
			SessionMaxLifetime: config.Duration(168 * time.Hour),
		},
	}
	fastArgon := lockcrypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1}
	dir := directory.NewService(s, directory.Options{ArgonParams: fastArgon, MinPasswordLen: 12, Issuer: cfg.Issuer})
	acc := access.NewService(s, cfg.Issuer, fastArgon)
	pw := methods.NewPasswordVerifier(s, fastArgon, 12)
	loginSvc := login.NewService(s, dir, acc, pw, nil, nil, cfg)
	km := NewKeyManager(s, env, cfg.Issuer)
	km.SetLegacyRS256(true)
	if err := km.VerifyStartup(ctx); err != nil {
		t.Fatalf("VerifyStartup failed: %v", err)
	}
	prov := NewProvider(cfg, s, acc, loginSvc, km, SessionResolver{
		SessionCookieName: "__Host-lockpin_session",
		TxCookieName:      "__Host-lockpin_tx",
		ClientIPFunc:      func(*http.Request) string { return "127.0.0.1" },
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", prov.HandleDiscovery)
	mux.HandleFunc("GET /oidc/jwks", prov.HandleJWKS)
	mux.HandleFunc("GET /oidc/authorize", prov.HandleAuthorize)
	mux.HandleFunc("GET /oidc/authorize/resume", prov.HandleAuthorizeResume)
	mux.HandleFunc("POST /oidc/token", prov.HandleToken)
	mux.HandleFunc("GET /oidc/userinfo", prov.HandleUserInfo)
	mux.HandleFunc("GET /oidc/end_session", prov.HandleEndSession)

	u, err := dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindHuman, Username: "steven", DisplayName: "Steven",
		Email: "steven@lab.example.com", EmailVerified: true, Password: "correct horse battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err := dir.CreateGroup(ctx, "devs", "Developers", "", u.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.AddGroupMember(ctx, g.ID, u.ID, u.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	rawSess, _, err := loginSvc.CreateSession(ctx, u.ID, "local", []string{"pwd", "hwk", "user"}, &now, &now, &now, "127.0.0.1", "test", now)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{provider: prov, store: s, dir: dir, access: acc, login: loginSvc, keys: km, mux: mux, user: u, group: g, rawSess: rawSess}
}

func pkcePair(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestOIDCFullLifecycleSecurityAndEntra_T04_T05_T06_T12_T16_T17(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	// Discovery & JWKS
	w := httptest.NewRecorder()
	te.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("discovery status=%d body=%s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	var jwks struct{ Keys []map[string]any }
	_ = json.Unmarshal(w.Body.Bytes(), &jwks)
	if len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 JWKs (RS256 + EdDSA), got %d", len(jwks.Keys))
	}

	// Create Entra-compat app (PKCE required, RS256)
	entraRes, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "my-dotnet", DisplayName: "My .NET App", Preset: "entra_compat",
		RedirectURIs:           []string{"https://app.lab.example.com/signin-oidc"},
		PostLogoutRedirectURIs: []string{"https://app.lab.example.com/signout-oidc"},
		Enabled:                true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// T12: Unregistered redirect_uri must fail with 400 before UI redirect.
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oidc/authorize?client_id=my-dotnet&response_type=code&redirect_uri=https://evil.example.com/cb", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unregistered redirect_uri, got %d", w.Code)
	}

	verifier := "a-very-long-pkce-code-verifier-string-1234567890"
	challenge := pkcePair(verifier)
	authURL := "/oidc/authorize?client_id=my-dotnet&response_type=code&scope=" + url.QueryEscape("openid profile email offline_access access_as_user") +
		"&redirect_uri=" + url.QueryEscape("https://app.lab.example.com/signin-oidc") +
		"&state=xyz&nonce=n1&code_challenge=" + challenge + "&code_challenge_method=S256"

	// T04: Deny-by-default before explicit group grant (RFC 6749 §4.1.2.1 redirect with error=access_denied).
	req := httptest.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("expected 302 error=access_denied deny-by-default, got %d %q", w.Code, w.Header().Get("Location"))
	}

	// Grant access with app role "Approver".
	if err := te.access.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: entraRes.Application.ID, GroupID: te.group.ID, AppRoles: []string{"Approver"},
	}, te.user.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// T16: Missing PKCE must redirect with error when require_pkce=true.
	noPKCE := "/oidc/authorize?client_id=my-dotnet&response_type=code&redirect_uri=" + url.QueryEscape("https://app.lab.example.com/signin-oidc") + "&state=s1"
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, noPKCE, nil))
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "error=invalid_request") {
		t.Fatalf("expected PKCE error redirect, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Authorized request issues code redirect.
	req = httptest.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("expected 302 with code, got %d body=%s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("missing code/state in redirect %q", loc.String())
	}

	// Exchange code with valid PKCE verifier.
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.lab.example.com/signin-oidc"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("my-dotnet", entraRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, tokReq)
	if w.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", w.Code, w.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
	idTok, _ := tokResp["id_token"].(string)
	accessTok, _ := tokResp["access_token"].(string)
	ref1, _ := tokResp["refresh_token"].(string)

	// Verify JWT signature & Entra-compat claims (T17).
	claims, err := te.keys.VerifyJWT(idTok)
	if err != nil {
		t.Fatalf("VerifyJWT(id_token) failed: %v", err)
	}
	if claims["oid"] != te.user.ID || claims["tid"] == "" || claims["scp"] != "access_as_user" {
		t.Fatalf("missing Entra claims: %+v", claims)
	}
	if claims["nonce"] != "n1" {
		t.Fatalf("missing nonce claim: %+v", claims)
	}

	// UserInfo works with Bearer token.
	uiReq := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+accessTok)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, uiReq)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "steven@lab.example.com") {
		t.Fatalf("userinfo failed: %d %s", w.Code, w.Body.String())
	}

	// T06: Refresh rotation & replay revocation.
	rForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ref1}}
	rReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(rForm.Encode()))
	rReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rReq.SetBasicAuth("my-dotnet", entraRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, rReq)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh rotation failed: %d %s", w.Code, w.Body.String())
	}
	var rResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &rResp)
	ref2, _ := rResp["refresh_token"].(string)

	// Replay ref1 -> fails & revokes ref2.
	replayReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(rForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.SetBasicAuth("my-dotnet", entraRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, replayReq)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh replay, got %d", w.Code)
	}
	rForm2 := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ref2}}
	rReq2 := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(rForm2.Encode()))
	rReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rReq2.SetBasicAuth("my-dotnet", entraRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, rReq2)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on revoked family refresh token, got %d", w.Code)
	}

	// T05: Reusing auth code must also fail (and revoke any active family).
	tokReq2 := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tokReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq2.SetBasicAuth("my-dotnet", entraRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, tokReq2)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on auth code reuse, got %d", w.Code)
	}

	// RP-Initiated Logout validates post_logout_redirect_uri (T16).
	badLogout := httptest.NewRequest(http.MethodGet, "/oidc/end_session?client_id=my-dotnet&post_logout_redirect_uri=https://evil.example.com", nil)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, badLogout)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unregistered post_logout_redirect_uri, got %d", w.Code)
	}
	goodLogout := httptest.NewRequest(http.MethodGet, "/oidc/end_session?client_id=my-dotnet&post_logout_redirect_uri="+url.QueryEscape("https://app.lab.example.com/signout-oidc")+"&state=bye", nil)
	goodLogout.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, goodLogout)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "state=bye") {
		t.Fatalf("expected valid logout redirect, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}
}

func TestOIDCProxmoxPresetAndEdDSA_T16_T17(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	pveRes, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "pve", DisplayName: "Proxmox VE", Preset: "proxmox",
		SigningAlg:   "EdDSA",
		RedirectURIs: []string{"https://pve.lab.example.com/"},
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = te.access.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: pveRes.Application.ID, GroupID: te.group.ID, AppRoles: []string{"Administrator"},
	}, te.user.ID, "127.0.0.1")

	// Proxmox preset allows omitting PKCE, but still requires state.
	authURL := "/oidc/authorize?client_id=pve&response_type=code&state=pve-s1&redirect_uri=" + url.QueryEscape("https://pve.lab.example.com/")
	req := httptest.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w := httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("proxmox PKCE-less authorize failed: %d %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {loc.Query().Get("code")},
		"redirect_uri": {"https://pve.lab.example.com/"},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("pve", pveRes.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, tokReq)
	if w.Code != http.StatusOK {
		t.Fatalf("proxmox token failed: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	claims, err := te.keys.VerifyJWT(resp["id_token"].(string))
	if err != nil {
		t.Fatalf("EdDSA VerifyJWT failed: %v", err)
	}
	if claims["preferred_username"] != "steven" {
		t.Fatalf("unexpected preferred_username: %+v", claims)
	}
}

func TestExtractClientAuth_BasicAuthUnescaping(t *testing.T) {
	t.Run("decodes RFC 6749 form-urlencoded basic auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
		req.SetBasicAuth(url.QueryEscape("my+client/id"), url.QueryEscape("s3cr3t+value/with=chars&more"))
		id, secret := extractClientAuth(req)
		if id != "my+client/id" || secret != "s3cr3t+value/with=chars&more" {
			t.Fatalf("unexpected decoded credentials: id=%q secret=%q", id, secret)
		}
	})

	t.Run("handles plain unencoded basic auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
		req.SetBasicAuth("narravo", "plain-secret-123")
		id, secret := extractClientAuth(req)
		if id != "narravo" || secret != "plain-secret-123" {
			t.Fatalf("unexpected credentials: id=%q secret=%q", id, secret)
		}
	})

	t.Run("falls back to raw value on invalid escape sequence", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
		req.SetBasicAuth("narravo", "bad%ZZescape")
		id, secret := extractClientAuth(req)
		if id != "narravo" || secret != "bad%ZZescape" {
			t.Fatalf("unexpected fallback credentials: id=%q secret=%q", id, secret)
		}
	})
}

func TestOIDCHardening_UserInfoPromptRefreshClientCredsAndSignJWT(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()

	appA, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "app-a", DisplayName: "App A", Mode: storage.AppModeOIDC, Preset: "custom",
		SigningAlg:   "RS256",
		RedirectURIs: []string{"https://appa.example.com/cb"},
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	appB, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "app-b", DisplayName: "App B", Mode: storage.AppModeOIDC, Preset: "custom",
		SigningAlg:   "RS256",
		RedirectURIs: []string{"https://appb.example.com/cb"},
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = te.access.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: appA.Application.ID, GroupID: te.group.ID, AppRoles: []string{"user"},
	}, te.user.ID, "127.0.0.1")

	// prompt=none without session redirects with login_required instead of /login.
	noneURL := "/oidc/authorize?client_id=app-a&response_type=code&prompt=none&redirect_uri=" +
		url.QueryEscape("https://appa.example.com/cb") + "&state=s1&code_challenge=" + pkcePair("long-verifier-12345678901234567890") + "&code_challenge_method=S256"
	req := httptest.NewRequest(http.MethodGet, noneURL, nil)
	w := httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "error=login_required") {
		t.Fatalf("expected prompt=none login_required redirect, got %d %q", w.Code, w.Header().Get("Location"))
	}

	// Authorize app-a with ONLY "openid" scope (no email/profile/groups).
	verifier := "a-very-long-pkce-code-verifier-string-0987654321"
	authURL := "/oidc/authorize?client_id=app-a&response_type=code&scope=openid&redirect_uri=" +
		url.QueryEscape("https://appa.example.com/cb") + "&state=s2&code_challenge=" + pkcePair(verifier) + "&code_challenge_method=S256"
	req = httptest.NewRequest(http.MethodGet, authURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize app-a failed: %d %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {"https://appa.example.com/cb"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("app-a", appA.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, tokReq)
	if w.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", w.Code, w.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
	idTok := tokResp["id_token"].(string)
	accessTok := tokResp["access_token"].(string)
	refreshTok := tokResp["refresh_token"].(string)

	// UserInfo MUST reject ID tokens.
	uiReq := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+idTok)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, uiReq)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when ID token used at userinfo, got %d %s", w.Code, w.Body.String())
	}

	// UserInfo MUST gate email/profile/groups by granted scope (only openid was granted).
	uiReq = httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+accessTok)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, uiReq)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 userinfo with access token, got %d %s", w.Code, w.Body.String())
	}
	var uiBody map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &uiBody)
	if uiBody["sub"] != te.user.ID {
		t.Fatalf("expected sub=%s, got %+v", te.user.ID, uiBody)
	}
	if _, ok := uiBody["email"]; ok {
		t.Fatalf("email claim leaked without email scope: %+v", uiBody)
	}
	if _, ok := uiBody["groups"]; ok {
		t.Fatalf("groups claim leaked without groups scope: %+v", uiBody)
	}

	// Presenting app-a's refresh token to app-b MUST fail without burning app-a's token.
	badRefresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshTok}}
	rReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(badRefresh.Encode()))
	rReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rReq.SetBasicAuth("app-b", appB.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, rReq)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when wrong client presents refresh token, got %d %s", w.Code, w.Body.String())
	}
	// app-a can still rotate its own refresh token cleanly.
	goodReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(badRefresh.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodReq.SetBasicAuth("app-a", appA.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, goodReq)
	if w.Code != http.StatusOK {
		t.Fatalf("expected app-a refresh token to remain usable after wrong-client attempt, got %d %s", w.Code, w.Body.String())
	}

	// client_credentials requires an active service principal matching client_id.
	ccApp, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "svc-app", DisplayName: "Service App", Mode: storage.AppModeOIDC, Preset: "custom",
		SigningAlg:   "RS256",
		GrantTypes:   []string{"client_credentials"},
		RedirectURIs: []string{"https://svc.example.com/cb"},
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ccForm := url.Values{"grant_type": {"client_credentials"}}
	ccReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(ccForm.Encode()))
	ccReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ccReq.SetBasicAuth("svc-app", ccApp.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, ccReq)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without service principal, got %d %s", w.Code, w.Body.String())
	}
	svcPrincipal, err := te.dir.CreatePrincipal(ctx, directory.CreatePrincipalInput{
		Kind: storage.PrincipalKindService, Username: "svc-app", DisplayName: "Service Account",
	})
	if err != nil {
		t.Fatal(err)
	}
	ccReq = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(ccForm.Encode()))
	ccReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ccReq.SetBasicAuth("svc-app", ccApp.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, ccReq)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with active service principal, got %d %s", w.Code, w.Body.String())
	}
	var ccResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ccResp)
	ccClaims, err := te.keys.VerifyJWT(ccResp["access_token"].(string))
	if err != nil || ccClaims["sub"] != svcPrincipal.ID || ccClaims["token_use"] != "access" {
		t.Fatalf("unexpected client_credentials claims: err=%v claims=%+v", err, ccClaims)
	}

	// SignJWT MUST NOT silently fall back when an unknown/unavailable alg is requested.
	if _, err := te.keys.SignJWT("ES256", map[string]any{"sub": "x"}); err == nil {
		t.Fatal("expected SignJWT to error on unavailable algorithm instead of falling back")
	}
}

func TestKeyManagerMultiReplicaRotation(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()

	// Replica B shares the same underlying store and starts with pre-rotation keys.
	kmB := NewKeyManager(te.store, te.keys.envelope, te.keys.issuer)
	kmB.SetLegacyRS256(true)
	if err := kmB.VerifyStartup(ctx); err != nil {
		t.Fatal(err)
	}
	// Backdate replica B's lastReload so cache-miss refresh triggers immediately.
	kmB.mu.Lock()
	kmB.lastReload = time.Now().UTC().Add(-10 * time.Second)
	kmB.mu.Unlock()

	// Replica A rotates RS256 and signs a token with the brand-new kid.
	if _, err := te.keys.RotateKey(ctx, string(lockcrypto.AlgRS256), time.Hour, te.user.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	tok, err := te.keys.SignJWT(string(lockcrypto.AlgRS256), map[string]any{
		"iss": te.keys.issuer,
		"sub": te.user.ID,
		"exp": time.Now().UTC().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Replica B must auto-reload on unknown kid and verify the newly signed token.
	claims, err := kmB.VerifyJWT(tok)
	if err != nil {
		t.Fatalf("expected replica B to auto-reload rotated key and verify token, got err=%v", err)
	}
	if claims["sub"] != te.user.ID {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestOIDCSecurityInvariants_ES256_State_CacheControl_Claims(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	// Rotate/add an active ES256 key.
	esKey, err := te.keys.RotateKey(ctx, string(lockcrypto.AlgES256), time.Hour, te.user.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("RotateKey(ES256) failed: %v", err)
	}
	tok, err := te.keys.SignJWT(string(lockcrypto.AlgES256), map[string]any{
		"iss": te.keys.issuer,
		"sub": te.user.ID,
		"exp": time.Now().UTC().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignJWT(ES256) failed: %v", err)
	}
	claims, err := te.keys.VerifyJWT(tok)
	if err != nil || claims["sub"] != te.user.ID {
		t.Fatalf("VerifyJWT(ES256) failed: err=%v claims=%+v", err, claims)
	}

	// Verify alg mismatch against key record is rejected.
	te.keys.mu.Lock()
	te.keys.verify[esKey.KID].alg = string(lockcrypto.AlgRS256)
	te.keys.mu.Unlock()
	if _, err := te.keys.VerifyJWT(tok); err == nil {
		t.Fatal("expected VerifyJWT to reject alg mismatch between header and key")
	}
	te.keys.mu.Lock()
	te.keys.verify[esKey.KID].alg = string(lockcrypto.AlgES256)
	te.keys.mu.Unlock()

	// Create ES256 app with reserved claim name in ClaimsMapping (must not overwrite core claims).
	esApp, err := te.access.CreateApplication(ctx, access.CreateAppInput{
		Slug: "es-app", DisplayName: "ES256 App", Mode: storage.AppModeOIDC,
		SigningAlg:   "ES256",
		RedirectURIs: []string{"https://es.lab.example.com/cb"},
		ClaimsMapping: &access.ClaimsMapping{
			IncludeGroups: true, IncludeRoles: true,
			GroupClaimName: "sub", RoleClaimName: "aud",
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = te.access.UpsertGrant(ctx, storage.ApplicationGrant{
		ApplicationID: esApp.Application.ID, GroupID: te.group.ID, AppRoles: []string{"reader"},
	}, te.user.ID, "127.0.0.1")

	assertNoStore := func(name string, h http.Header) {
		t.Helper()
		if got := h.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s: expected Cache-Control: no-store, got %q", name, got)
		}
		if got := h.Get("Pragma"); got != "no-cache" {
			t.Fatalf("%s: expected Pragma: no-cache, got %q", name, got)
		}
	}

	// Missing state must redirect with error=invalid_request and carry no-store/no-cache.
	noStateURL := "/oidc/authorize?client_id=es-app&response_type=code&redirect_uri=" + url.QueryEscape("https://es.lab.example.com/cb")
	req := httptest.NewRequest(http.MethodGet, noStateURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w := httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	assertNoStore("authorize(missing state)", w.Header())
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "error=invalid_request") {
		t.Fatalf("expected invalid_request redirect for missing state, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Authorize with state & PKCE -> exchange token -> verify ES256 and immutable sub/aud.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	okURL := noStateURL + "&state=st-1&code_challenge=" + challenge + "&code_challenge_method=S256"
	req = httptest.NewRequest(http.MethodGet, okURL, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lockpin_session", Value: te.rawSess})
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, req)
	assertNoStore("authorize(ok)", w.Header())
	loc, _ := url.Parse(w.Header().Get("Location"))
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {"https://es.lab.example.com/cb"}, "code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("es-app", esApp.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, tokReq)
	assertNoStore("token(ok)", w.Header())
	if w.Code != http.StatusOK {
		t.Fatalf("token failed: %d %s", w.Code, w.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
	idClaims, err := te.keys.VerifyJWT(tokResp["id_token"].(string))
	if err != nil {
		t.Fatalf("VerifyJWT(ES256 id_token) failed: %v", err)
	}
	if idClaims["sub"] != te.user.ID || idClaims["aud"] != "es-app" {
		t.Fatalf("reserved claims overwritten: %+v", idClaims)
	}

	// Token error response must carry no-store/no-cache.
	badTok := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader("grant_type=invalid"))
	badTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badTok.SetBasicAuth("es-app", esApp.ClientSecret)
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, badTok)
	assertNoStore("token(err)", w.Header())

	// UserInfo must carry no-store/no-cache.
	uiReq := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp["access_token"].(string))
	w = httptest.NewRecorder()
	te.mux.ServeHTTP(w, uiReq)
	assertNoStore("userinfo", w.Header())
}
