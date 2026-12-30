// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/decentdb"
)

func newTestStore(t *testing.T) storage.Provider {
	t.Helper()
	ctx := context.Background()
	s, err := decentdb.OpenRaw(ctx, filepath.Join(t.TempDir(), "test.ddb"))
	if errors.Is(err, storage.ErrDecentDBDisabled) {
		t.Skip("decentdb disabled in this build")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	kp, _ := crypto.GenerateSigningKey(crypto.AlgRS256)
	if err := s.Bootstrap(ctx, []storage.SigningKey{{
		KID: kp.KID, Alg: string(kp.Alg), Status: storage.KeyStatusActive,
		PublicJWKJSON: kp.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc"),
		CreatedAt: time.Now().UTC(),
	}}, storage.Invitation{}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPresetsAndEntraClaims_T17(t *testing.T) {
	pve, ok := GetPreset("proxmox")
	if !ok || pve.RequirePKCE || pve.SigningAlg != "RS256" {
		t.Fatalf("unexpected proxmox preset: %+v", pve)
	}
	entra, ok := GetPreset("entra_compat")
	if !ok || !entra.ClaimsMapping.EntraCompat {
		t.Fatalf("unexpected entra_compat preset: %+v", entra)
	}

	tid1 := DeterministicTenantID("https://auth.lab.example.com")
	tid2 := DeterministicTenantID("https://auth.lab.example.com/")
	if tid1 != tid2 || !crypto.IsValidUUID(tid1) {
		t.Fatalf("expected deterministic valid UUID tenant ID, got %q vs %q", tid1, tid2)
	}

	now := time.Now().UTC()
	claims := BuildTokenClaims(TokenClaimInput{
		Issuer: "https://auth.lab.example.com",
		Principal: storage.Principal{
			ID: "01940c7a-8b2e-7410-9c12-44a81f0e9901", Username: "steven", DisplayName: "Steven",
			Email: "steven@lab.example.com", EmailVerified: true,
		},
		ActorPrincipalID: "01940c7a-8b2e-7410-9c12-44a81f0e9901",
		Groups:           []string{"devs"},
		AppRoles:         []string{"Approver"},
		Scopes:           []string{"openid", "profile", "access_as_user"},
		AMR:              []string{"hwk", "user"},
		AuthTime:         now,
		Mapping:          entra.ClaimsMapping,
	})
	if claims["oid"] != "01940c7a-8b2e-7410-9c12-44a81f0e9901" {
		t.Fatalf("missing oid claim: %v", claims)
	}
	if claims["tid"] != tid1 {
		t.Fatalf("tid mismatch: %v", claims)
	}
	if claims["scp"] != "access_as_user" {
		t.Fatalf("scp mismatch: %v", claims)
	}
	if claims["preferred_username"] != "steven@lab.example.com" {
		t.Fatalf("expected UPN preferred_username, got %v", claims["preferred_username"])
	}
	if _, hasAct := claims["act"]; hasAct {
		t.Fatal("v1 actor==subject must not emit act claim")
	}

	// Verify v2 actor != subject emits RFC 8693 act claim.
	reservedLe := BuildTokenClaims(TokenClaimInput{
		Issuer:    "https://auth.lab.example.com",
		Principal: storage.Principal{ID: "sub-id", Username: "jane-test", DisplayName: "Jane Test"},
		Groups:    []string{"devs"},
		Mapping:   ClaimsMapping{IncludeGroups: true, GroupClaimName: "le"},
	})
	if _, hasLe := reservedLe["le"]; hasLe {
		t.Fatal("reserved evacuation epoch claim le must not be overridden by custom group claim name")
	}
	if _, hasGroups := reservedLe["groups"]; !hasGroups {
		t.Fatal("expected fallback to groups claim when custom name is reserved")
	}

	claimsV2 := BuildTokenClaims(TokenClaimInput{
		Issuer:           "https://auth.lab.example.com",
		Principal:        storage.Principal{ID: "sub-id", Username: "jane-test", DisplayName: "Jane Test"},
		ActorPrincipalID: "actor-id",
		Mapping:          entra.ClaimsMapping,
	})
	act, ok := claimsV2["act"].(map[string]string)
	if !ok || act["sub"] != "actor-id" {
		t.Fatalf("expected RFC 8693 act claim, got %v", claimsV2["act"])
	}
}

func TestEvaluateAssuranceStepUp_T15(t *testing.T) {
	now := time.Now().UTC()
	maxAge := 900
	app := storage.Application{AssurancePolicy: storage.AssurancePasskeyRequired, MaxAuthAgeSeconds: &maxAge}

	stale := now.Add(-20 * time.Minute)
	fresh := now.Add(-5 * time.Minute)

	res := EvaluateAssurance(app, storage.BrowserSession{LastMFAAt: &fresh}, now)
	if res.Satisfied || res.RequiredStep != "step_up_passkey" {
		t.Fatalf("expected step_up_passkey when only TOTP MFA present, got %+v", res)
	}
	res = EvaluateAssurance(app, storage.BrowserSession{LastWebAuthnAt: &stale}, now)
	if res.Satisfied || res.RequiredStep != "step_up_passkey" {
		t.Fatalf("expected step_up_passkey when WebAuthn stale, got %+v", res)
	}
	// Non-UV passkey (even with "pwd" in AMR) must NOT satisfy passkey_required.
	res = EvaluateAssurance(app, storage.BrowserSession{LastWebAuthnAt: &fresh, AMR: []string{"hwk"}}, now)
	if res.Satisfied || res.RequiredStep != "step_up_passkey" {
		t.Fatalf("expected step_up_passkey when WebAuthn lacks UV, got %+v", res)
	}
	res = EvaluateAssurance(app, storage.BrowserSession{LastWebAuthnAt: &fresh, AMR: []string{"pwd", "hwk"}}, now)
	if res.Satisfied || res.RequiredStep != "step_up_passkey" {
		t.Fatalf("expected step_up_passkey when password + UP-only WebAuthn lacks UV, got %+v", res)
	}
	res = EvaluateAssurance(app, storage.BrowserSession{LastWebAuthnAt: &fresh, AMR: []string{"hwk", "user"}}, now)
	if !res.Satisfied {
		t.Fatalf("expected satisfied when WebAuthn fresh with UV, got %+v", res)
	}
	// Unknown assurance policy must fail closed (never fall back to standard).
	badApp := storage.Application{AssurancePolicy: "mfa_requried"}
	res = EvaluateAssurance(badApp, storage.BrowserSession{LastWebAuthnAt: &fresh, LastMFAAt: &fresh, AMR: []string{"pwd", "hwk", "user"}}, now)
	if res.Satisfied || res.RequiredStep != "denied" {
		t.Fatalf("expected unknown assurance policy to fail closed, got %+v", res)
	}
}

func TestValidateApplicationSettings(t *testing.T) {
	baseApp := storage.Application{
		AssurancePolicy:       storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{storage.PrincipalKindHuman},
		AllowedAuthSources:    []string{"local"},
	}
	baseClient := &storage.OIDCClient{
		ClientType: "confidential",
		SigningAlg: "RS256",
		GrantTypes: []string{"authorization_code"},
	}
	if err := ValidateApplicationSettings(baseApp, baseClient); err != nil {
		t.Fatalf("expected valid settings, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*storage.Application, *storage.OIDCClient)
	}{
		{"bad assurance", func(a *storage.Application, _ *storage.OIDCClient) { a.AssurancePolicy = "mfa_requried" }},
		{"negative max age", func(a *storage.Application, _ *storage.OIDCClient) { n := -1; a.MaxAuthAgeSeconds = &n }},
		{"bad principal kind", func(a *storage.Application, _ *storage.OIDCClient) { a.AllowedPrincipalKinds = []string{"alien"} }},
		{"bad auth source", func(a *storage.Application, _ *storage.OIDCClient) { a.AllowedAuthSources = []string{"ldap"} }},
		{"bad client type", func(_ *storage.Application, c *storage.OIDCClient) { c.ClientType = "confidental" }},
		{"bad signing alg", func(_ *storage.Application, c *storage.OIDCClient) { c.SigningAlg = "HS256" }},
		{"bad grant type", func(_ *storage.Application, c *storage.OIDCClient) { c.GrantTypes = []string{"implicit"} }},
		{"public without pkce", func(_ *storage.Application, c *storage.OIDCClient) { c.ClientType = "public"; c.RequirePKCE = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := baseApp
			c := *baseClient
			tc.mutate(&a, &c)
			if err := ValidateApplicationSettings(a, &c); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestRedirectURIValidationAndAppCreation_T04_T12(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	svc := NewService(s, "https://auth.example.com", crypto.Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1})

	if _, err := svc.CreateApplication(ctx, CreateAppInput{
		Slug: "bad", DisplayName: "Bad", Mode: storage.AppModeOIDC,
		RedirectURIs: []string{"https://*.example.com/cb"}, Enabled: true,
	}); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("expected ErrInvalidRedirectURI for wildcard, got %v", err)
	}

	created, err := svc.CreateApplication(ctx, CreateAppInput{
		Slug: "proxmox", DisplayName: "Proxmox VE", Preset: "proxmox",
		RedirectURIs: []string{"https://pve.lab.example.com/"}, ShowInPortal: true, Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateApplication failed: %v", err)
	}
	if created.ClientSecret == "" || created.OIDCClient.RequirePKCE {
		t.Fatalf("expected secret generated & PKCE off for proxmox preset: %+v", created.OIDCClient)
	}

	// ValidateIconURL checks.
	for _, valid := range []string{"", "/logo.svg", "https://cdn.example.com/app.png", "http://localhost:8080/icon.png"} {
		if err := ValidateIconURL(valid); err != nil {
			t.Fatalf("expected valid icon URL %q, got %v", valid, err)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "data:image/svg+xml,<svg/>", "//evil.example.com/x.png", "not-a-url"} {
		if err := ValidateIconURL(bad); !errors.Is(err, ErrInvalidIconURL) {
			t.Fatalf("expected ErrInvalidIconURL for %q, got %v", bad, err)
		}
	}
}

func TestValidateRedirectURIAdversarialCorpus(t *testing.T) {
	valid := []string{
		"https://rp.example.com/callback",
		"https://rp.example.com:8443/cb?x=1",
		"http://localhost/cb",
		"http://localhost:3000/callback",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:8080/cb",
	}
	for _, u := range valid {
		if err := ValidateRedirectURI(u); err != nil {
			t.Errorf("expected valid redirect URI %q, got %v", u, err)
		}
	}

	invalid := []string{
		"http://rp.example.com/callback",
		"http://10.0.0.5/callback",
		"http://192.168.1.10:8080/cb",
		"https://*.example.com/cb",
		"https://rp.example.com/cb#frag",
		"https://user:pass@rp.example.com/cb",
		`https://rp.example.com\evil`,
		"javascript:alert(1)",
		"ftp://rp.example.com/cb",
		"/relative/cb",
		"",
	}
	for _, u := range invalid {
		if err := ValidateRedirectURI(u); !errors.Is(err, ErrInvalidRedirectURI) {
			t.Errorf("expected ErrInvalidRedirectURI for %q, got %v", u, err)
		}
	}
}
