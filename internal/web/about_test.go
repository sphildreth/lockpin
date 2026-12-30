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

type aboutTestEnv struct {
	handler http.Handler
	store   storage.Provider
	cfg     *config.Config
	env     *crypto.Envelope
	rawInv  string
}

func newAboutTestEnv(t *testing.T, mutateCfg func(*config.Config)) aboutTestEnv {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "about.ddb"))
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
	kpRS, err := crypto.GenerateSigningKey(crypto.AlgRS256)
	if err != nil {
		t.Fatal(err)
	}
	kpEd, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	rawInv, invHash, err := crypto.GenerateToken(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)

	if err := s.Bootstrap(ctx, []storage.SigningKey{
		{
			KID: kpRS.KID, Alg: string(kpRS.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: kpRS.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc-rs"), CreatedAt: now,
		},
		{
			KID: kpEd.KID, Alg: string(kpEd.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: kpEd.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc-ed"), CreatedAt: now,
		},
	}, storage.Invitation{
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
			RateLimit: config.RateLimitConfig{
				GeneralRequestsPerWindow:    60,
				CredentialRequestsPerWindow: 10,
				Window:                      config.Duration(time.Minute),
			},
		},
		Storage: config.StorageConfig{
			Provider: config.ProviderDecentDB,
			DecentDB: config.DecentDBConfig{Path: "/tmp/test.ddb"},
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
		Version:   "1.2.1",
		Store:     s,
		Directory: dir,
		Access:    acc,
		Login:     loginSvc,
		Passwords: pw,
		TOTP:      totpSvc,
		WebAuthn:  waSvc,
	})
	return aboutTestEnv{handler: srv.Handler(), store: s, cfg: cfg, env: env, rawInv: rawInv}
}

func enrollAndLogin(t *testing.T, h http.Handler, rawInv, username string) *http.Cookie {
	t.Helper()
	csrfTok, csrfCookie := fetchCSRF(t, h)
	payload, _ := json.Marshal(map[string]string{
		"token":        rawInv,
		"username":     username,
		"display_name": "Test User",
		"email":        username + "@example.com",
		"password":     "correct-horse-battery-staple",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/enroll", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LockPin-CSRF", csrfTok)
	req.AddCookie(csrfCookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "lockpin_session") {
			return c
		}
	}
	t.Fatal("missing session cookie after enroll")
	return nil
}

func findCheck(t *testing.T, groups []postureGroupDTO, groupID, checkID string) postureCheckDTO {
	t.Helper()
	for _, g := range groups {
		if g.ID != groupID {
			continue
		}
		for _, c := range g.Checks {
			if c.ID == checkID {
				return c
			}
		}
	}
	t.Fatalf("check %s.%s not found", groupID, checkID)
	return postureCheckDTO{}
}

func TestAboutPublicTier1(t *testing.T) {
	ae := newAboutTestEnv(t, func(cfg *config.Config) {
		cfg.Security.RateLimit.GeneralRequestsPerWindow = 2
	})

	// Request with spoofed Host and X-Forwarded-Host headers must never reflect them.
	req := httptest.NewRequest(http.MethodGet, "/api/about/public", nil)
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-Host", "phish.example.com")
	req.RemoteAddr = "198.51.100.10:12345"
	w := httptest.NewRecorder()
	ae.handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/about/public status=%d body=%s", w.Code, w.Body.String())
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing CSP frame-ancestors 'none': %q", csp)
	}

	rawBody := w.Body.String()
	var dto publicAboutDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.Version != "1.2.1" {
		t.Fatalf("expected version 1.2.1, got %q", dto.Version)
	}
	if dto.CanonicalOrigin != "https://auth.lab.example.com" {
		t.Fatalf("expected static canonical_origin, got %q", dto.CanonicalOrigin)
	}
	if strings.Contains(rawBody, "evil.example.com") || strings.Contains(rawBody, "phish.example.com") {
		t.Fatalf("Tier 1 reflected spoofed host header: %s", rawBody)
	}
	for _, wantCap := range []string{
		"OpenID Connect Core",
		"OAuth 2.0 + S256 PKCE (Required by Default)",
		"Phishing-Resistant WebAuthn / Passkeys",
		"Strict Session Isolation",
	} {
		found := false
		for _, got := range dto.Capabilities {
			if got == wantCap {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Tier 1 capability %q in %v", wantCap, dto.Capabilities)
		}
	}
	if dto.CookieNotice == "" || !strings.Contains(dto.CookieNotice, "HttpOnly") {
		t.Fatalf("unexpected cookie notice: %q", dto.CookieNotice)
	}
	if dto.Tier2Callout != "Sign in to view live system security attestations and your active session posture." {
		t.Fatalf("unexpected tier2_callout: %q", dto.Tier2Callout)
	}

	// Zero-Reconnaissance check on Tier 1 payload.
	lower := strings.ToLower(rawBody)
	for _, forbidden := range []string{
		"go1.", "decentdb", "postgres", "127.0.0.1/32", "argon2",
		"eddsa", "rs256", "es256", "degraded", "client_id", "redirect_uri",
		"65536", "trusted_proxies",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("Tier 1 leaked forbidden token %q in body: %s", forbidden, rawBody)
		}
	}

	// Unknown /api/about/* returns native 404 JSON.
	w404 := httptest.NewRecorder()
	ae.handler.ServeHTTP(w404, httptest.NewRequest(http.MethodGet, "/api/about/unknown", nil))
	if w404.Code != http.StatusNotFound || !strings.Contains(w404.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected 404 JSON for /api/about/unknown, got %d ct=%q", w404.Code, w404.Header().Get("Content-Type"))
	}

	// Public rate limiting applies (limit=2 per window; 2nd ok, 3rd => 429).
	req2 := httptest.NewRequest(http.MethodGet, "/api/about/public", nil)
	req2.RemoteAddr = "198.51.100.10:12346"
	w2 := httptest.NewRecorder()
	ae.handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 2nd request 200, got %d", w2.Code)
	}
	req3 := httptest.NewRequest(http.MethodGet, "/api/about/public", nil)
	req3.RemoteAddr = "198.51.100.10:12347"
	w3 := httptest.NewRecorder()
	ae.handler.ServeHTTP(w3, req3)
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 3rd request 429 rate limited, got %d", w3.Code)
	}
}

func TestAboutPostureTier2Unauthenticated(t *testing.T) {
	ae := newAboutTestEnv(t, nil)

	for _, path := range []string{"/api/about/posture", "/api/v1/about/posture"} {
		w := httptest.NewRecorder()
		ae.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s expected 401, got %d", path, w.Code)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s expected Cache-Control: no-store, got %q", path, cc)
		}
		if pr := w.Header().Get("Pragma"); pr != "no-cache" {
			t.Fatalf("%s expected Pragma: no-cache, got %q", path, pr)
		}
	}

	// /about SPA route serves HTML with no-store, no-cache, and strict CSP.
	w := httptest.NewRecorder()
	ae.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/about", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET /about expected 200 HTML, got %d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /about expected Cache-Control: no-store, got %q", cc)
	}
	if pr := w.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("GET /about expected Pragma: no-cache, got %q", pr)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("GET /about missing CSP frame-ancestors 'none': %q", csp)
	}
}

func TestAboutPostureTier2AuthenticatedAndZeroRecon(t *testing.T) {
	ae := newAboutTestEnv(t, nil)
	ctx := context.Background()

	// Create another user and an OIDC app to ensure Tier 2 never leaks them.
	otherUser, err := ae.store.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: crypto.NewUUIDv7(), Kind: storage.PrincipalKindHuman,
			Username: "secret-other-user", DisplayName: "Secret Other",
			Email: "secret-other@example.com", Status: storage.PrincipalStatusActive,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), Provider: "local", ExternalSubject: crypto.NewUUIDv7(), LinkedAt: time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ae.store.CreateApplication(ctx, storage.Application{
		ID: crypto.NewUUIDv7(), Slug: "secret-app", DisplayName: "Secret App",
		Mode: storage.AppModeOIDC, Preset: "custom", AssurancePolicy: storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{"human"}, AllowedAuthSources: []string{"local"}, Enabled: true,
	}, &storage.OIDCClient{
		ClientID: "secret-client-id-xyz", ClientType: "confidential",
		RedirectURIs: []string{"https://secret.example.com/callback"},
		GrantTypes:   []string{"authorization_code"}, RequirePKCE: true, SigningAlg: "EdDSA",
	}, otherUser.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	keys, err := ae.store.ListSigningKeys(ctx)
	if err != nil || len(keys) == 0 {
		t.Fatalf("expected signing keys: %v", err)
	}

	sessCookie := enrollAndLogin(t, ae.handler, ae.rawInv, "alice")
	req := httptest.NewRequest(http.MethodGet, "/api/about/posture", nil)
	req.AddCookie(sessCookie)
	w := httptest.NewRecorder()
	ae.handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/about/posture status=%d body=%s", w.Code, w.Body.String())
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	if pr := w.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("expected Pragma: no-cache, got %q", pr)
	}

	rawBody := w.Body.String()
	var dto postureAboutDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.OverallStatus != postureEnforced {
		t.Fatalf("expected overall_status=enforced, got %q (groups=%+v)", dto.OverallStatus, dto.Attestations)
	}
	if !dto.SessionPosture.CookieIsolated {
		t.Fatalf("expected cookie_isolated=true on HTTPS config")
	}
	if dto.SessionPosture.Assurance != "Password Only" {
		t.Fatalf("expected Password Only assurance, got %q", dto.SessionPosture.Assurance)
	}

	// Verify RS256 is excluded by default even when present in storage, without leaking KIDs.
	algCheck := findCheck(t, dto.Attestations, "token_crypto", "signing_alg_family")
	if algCheck.Status != postureEnforced || !strings.Contains(algCheck.Detail, "EdDSA") || strings.Contains(algCheck.Detail, "RS256") {
		t.Fatalf("expected EdDSA only (RS256 disabled by default), got: %+v", algCheck)
	}
	if c := findCheck(t, dto.Attestations, "credential_proxy", "proxy_trust"); c.Status != postureEnforced || c.Detail != "Explicit Allowlist Enforced" {
		t.Fatalf("unexpected proxy_trust check: %+v", c)
	}
	if c := findCheck(t, dto.Attestations, "oidc_guards", "mandatory_pkce"); c.Status != postureEnforced {
		t.Fatalf("unexpected mandatory_pkce check: %+v", c)
	}

	// Zero-Reconnaissance check on Tier 2 payload.
	lower := strings.ToLower(rawBody)
	for _, forbidden := range []string{
		"127.0.0.1/32", "0.0.0.0/0", "65536", "decentdb", "postgres", "go1.",
		"secret-client-id-xyz", "https://secret.example.com/callback", "secret-other-user",
		strings.ToLower(keys[0].KID),
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("Tier 2 leaked forbidden token %q in body: %s", forbidden, rawBody)
		}
	}

	// Standards matrix includes all 6 required specs framed dynamically as "ALIGNED".
	wantSpecs := []string{
		"RFC 9700", "RFC 7636", "OpenID Connect Core 1.0",
		"W3C WebAuthn / FIDO2", "OWASP ASVS v4.0", "NIST SP 800-63B",
	}
	for _, want := range wantSpecs {
		found := false
		for _, s := range dto.Standards {
			if strings.Contains(s.Spec, want) {
				found = true
				if s.Alignment != "ALIGNED" || !s.Aligned {
					t.Fatalf("standard %q alignment=%q aligned=%v, want 'ALIGNED'/true", s.Spec, s.Alignment, s.Aligned)
				}
			}
		}
		if !found {
			t.Fatalf("missing standard %q in Tier 2 matrix", want)
		}
	}

	// Verify MFA and WebAuthn BE/BS session assurance classification.
	now := time.Now().UTC()
	mfaAt := now
	mfaSess, err := ae.store.GetPrincipalByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	pInfo := buildSessionPosture(storage.BrowserSession{
		SubjectPrincipalID: mfaSess.ID,
		AuthSource:         "local",
		AMR:                []string{"pwd", "otp"},
		LastMFAAt:          &mfaAt,
		ExpiresAt:          now.Add(24 * time.Hour),
	}, ae.cfg, now)
	if pInfo.Assurance != "Password + MFA" {
		t.Fatalf("expected Password + MFA, got %q", pInfo.Assurance)
	}
	be0Info := buildSessionPosture(storage.BrowserSession{
		SubjectPrincipalID: mfaSess.ID,
		AuthSource:         "local",
		AMR:                []string{"hwk", "be0", "user"},
		ExpiresAt:          now.Add(24 * time.Hour),
	}, ae.cfg, now)
	if be0Info.Assurance != "Hardware-Bound Passkey (WebAuthn)" {
		t.Fatalf("expected Hardware-Bound Passkey (WebAuthn) for be0, got %q", be0Info.Assurance)
	}
	be1Info := buildSessionPosture(storage.BrowserSession{
		SubjectPrincipalID: mfaSess.ID,
		AuthSource:         "local",
		AMR:                []string{"swk", "be1", "user"},
		ExpiresAt:          now.Add(24 * time.Hour),
	}, ae.cfg, now)
	if be1Info.Assurance != "Synced / Multi-Device Passkey (WebAuthn)" {
		t.Fatalf("expected Synced / Multi-Device Passkey (WebAuthn) for be1, got %q", be1Info.Assurance)
	}
	legacyHWK := buildSessionPosture(storage.BrowserSession{
		SubjectPrincipalID: mfaSess.ID,
		AuthSource:         "local",
		AMR:                []string{"hwk", "user"},
		ExpiresAt:          now.Add(24 * time.Hour),
	}, ae.cfg, now)
	if legacyHWK.Assurance != "Passkey (WebAuthn)" {
		t.Fatalf("expected generic Passkey (WebAuthn) when BE flag metadata unavailable, got %q", legacyHWK.Assurance)
	}
	fedInfo := buildSessionPosture(storage.BrowserSession{
		SubjectPrincipalID: mfaSess.ID,
		AuthSource:         "oidc:corp",
		ExpiresAt:          now.Add(24 * time.Hour),
	}, ae.cfg, now)
	if fedInfo.Assurance != "Federated Upstream IdP" {
		t.Fatalf("expected Federated Upstream IdP, got %q", fedInfo.Assurance)
	}
}

func TestAboutPostureLiveDegradation(t *testing.T) {
	// Dev-mode HTTP + overly broad super-net proxy trust + legacy non-PKCE client.
	ae := newAboutTestEnv(t, func(cfg *config.Config) {
		cfg.Issuer = "http://localhost:8080"
		cfg.DevInsecureLocalhost = true
		cfg.TrustedProxies = nil
	})
	ctx := context.Background()

	sessCookie := enrollAndLogin(t, ae.handler, ae.rawInv, "devuser")
	devPrincipal, err := ae.store.GetPrincipalByUsername(ctx, "devuser")
	if err != nil {
		t.Fatal(err)
	}
	_, err = ae.store.CreateApplication(ctx, storage.Application{
		ID: crypto.NewUUIDv7(), Slug: "legacy-pve", DisplayName: "Legacy Proxmox",
		Mode: storage.AppModeOIDC, Preset: "proxmox", AssurancePolicy: storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{"human"}, AllowedAuthSources: []string{"local"}, Enabled: true,
	}, &storage.OIDCClient{
		ClientID: "legacy-pve-client", ClientType: "confidential",
		RedirectURIs: []string{"https://pve.example.com/"},
		GrantTypes:   []string{"authorization_code"}, RequirePKCE: false, SigningAlg: "RS256",
	}, devPrincipal.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/about/posture", nil)
	req.AddCookie(sessCookie)
	w := httptest.NewRecorder()
	ae.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/about/posture status=%d body=%s", w.Code, w.Body.String())
	}

	var dto postureAboutDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.OverallStatus != postureDegraded {
		t.Fatalf("expected overall_status=degraded, got %q", dto.OverallStatus)
	}
	if dto.SessionPosture.CookieIsolated {
		t.Fatalf("expected cookie_isolated=false in non-HTTPS dev mode")
	}
	for _, tc := range []struct {
		group string
		check string
		want  string
	}{
		{"transport_cookies", "https_enforced", postureDegraded},
		{"transport_cookies", "hsts_active", postureDegraded},
		{"transport_cookies", "cookie_hardening", postureDegraded},
		{"credential_proxy", "webauthn_binding", postureDegraded},
		{"credential_proxy", "proxy_trust", postureDegraded},
		{"oidc_guards", "mandatory_pkce", postureDegraded},
	} {
		got := findCheck(t, dto.Attestations, tc.group, tc.check)
		if got.Status != tc.want {
			t.Fatalf("check %s.%s status=%q, want %q (detail=%q)", tc.group, tc.check, got.Status, tc.want, got.Detail)
		}
	}
	if proxyCheck := findCheck(t, dto.Attestations, "credential_proxy", "proxy_trust"); proxyCheck.Detail != "Degraded: Permissive" {
		t.Fatalf("expected 'Degraded: Permissive', got %q", proxyCheck.Detail)
	}
	for _, s := range dto.Standards {
		if strings.Contains(s.Spec, "W3C WebAuthn") || strings.Contains(s.Spec, "OWASP ASVS") {
			if s.Alignment != "PARTIAL (DEV)" || s.Aligned {
				t.Fatalf("expected %q to flip to PARTIAL (DEV) in degraded dev mode, got %q (%v)", s.Spec, s.Alignment, s.Aligned)
			}
		}
	}
	if strings.Contains(w.Body.String(), "legacy-pve-client") || strings.Contains(w.Body.String(), "0.0.0.0/0") {
		t.Fatalf("degraded posture leaked client_id or CIDR: %s", w.Body.String())
	}
}

func TestLegacyRS256OptInAndNoticesRedactionAndAdminStepUp(t *testing.T) {
	ae := newAboutTestEnv(t, func(cfg *config.Config) {
		cfg.Security.EnableLegacyRS256 = true
		cfg.Security.AdminSensitiveMFAMaxAge = config.Duration(15 * time.Minute)
	})
	sessCookie := enrollAndLogin(t, ae.handler, ae.rawInv, "adminop")

	// 1. When EnableLegacyRS256=true, RS256 surfaces alongside EdDSA.
	req := httptest.NewRequest(http.MethodGet, "/api/about/posture", nil)
	req.AddCookie(sessCookie)
	w := httptest.NewRecorder()
	ae.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("posture status=%d", w.Code)
	}
	var dto postureAboutDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	algCheck := findCheck(t, dto.Attestations, "token_crypto", "signing_alg_family")
	if !strings.Contains(algCheck.Detail, "EdDSA") || !strings.Contains(algCheck.Detail, "RS256") {
		t.Fatalf("expected EdDSA and RS256 when opted in, got %q", algCheck.Detail)
	}

	// 2. /notices must redact exact dependency versions and commit hashes.
	nw := httptest.NewRecorder()
	ae.handler.ServeHTTP(nw, httptest.NewRequest(http.MethodGet, "/notices", nil))
	if nw.Code != http.StatusOK {
		t.Fatalf("GET /notices status=%d", nw.Code)
	}
	noticesBody := nw.Body.String()
	if !strings.Contains(noticesBody, "Apache License") || !strings.Contains(noticesBody, "github.com/go-chi/chi") {
		t.Fatalf("expected license header and module names in /notices")
	}
	for _, leaked := range []string{" v0.", " v1.", " v2.", " v3.", " v4.", " v5.", "go1."} {
		if strings.Contains(noticesBody, leaked) {
			t.Fatalf("/notices leaked version marker %q", leaked)
		}
	}

	// 3. Admin write endpoint enforces 15m step-up even when admin_require_mfa is false.
	ctx := context.Background()
	adminUser, err := ae.store.GetPrincipalByUsername(ctx, "adminop")
	if err != nil {
		t.Fatal(err)
	}
	staleRaw, staleHash, err := crypto.GenerateToken(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	staleTime := now.Add(-30 * time.Minute)
	if err := ae.store.CreateSession(ctx, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: staleHash,
		SubjectPrincipalID: adminUser.ID, ActorPrincipalID: adminUser.ID,
		AuthSource: "local", AMR: []string{"pwd"},
		LastPasswordAt: &staleTime, LastSeenAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	staleCookie := &http.Cookie{Name: SessionCookieName(ae.cfg.IsHTTPS()), Value: staleRaw}
	csrfTok, csrfCookie := fetchCSRF(t, ae.handler, staleCookie)
	mreq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/groups", strings.NewReader(`{"slug":"test","display_name":"Test"}`))
	mreq.Header.Set("Content-Type", "application/json")
	mreq.Header.Set("X-LockPin-CSRF", csrfTok)
	mreq.AddCookie(csrfCookie)
	mreq.AddCookie(staleCookie)
	mw := httptest.NewRecorder()
	ae.handler.ServeHTTP(mw, mreq)
	if mw.Code != http.StatusForbidden || !strings.Contains(mw.Body.String(), "admin_mfa_step_up_required") {
		t.Fatalf("expected 403 step-up required on stale session, got %d body=%s", mw.Code, mw.Body.String())
	}
}
