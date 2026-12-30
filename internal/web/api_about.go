// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/storage"
)

const (
	postureEnforced = "enforced"
	postureDegraded = "degraded"
)

// publicAboutDTO is the strictly minimal, static-safe Tier 1 response DTO.
// It exposes the LockPin version for display on /login, and MUST NEVER expose
// build SHAs, Go runtime versions, DB engines, CIDRs, degraded flags,
// cryptographic algorithm/KDF names, proxy trust states, or client inventories.
type publicAboutDTO struct {
	DisplayName     string   `json:"display_name"`
	Version         string   `json:"version,omitempty"`
	CanonicalOrigin string   `json:"canonical_origin"`
	Capabilities    []string `json:"capabilities"`
	CookieNotice    string   `json:"cookie_notice"`
	Tier2Callout    string   `json:"tier2_callout"`
}

// postureAboutDTO is the purpose-built Tier 2 response DTO for authenticated callers.
// It enforces the Zero-Reconnaissance Policy by emitting only safe boolean/enum
// posture indicators and caller-scoped session facts.
type postureAboutDTO struct {
	DisplayName     string                 `json:"display_name"`
	CanonicalOrigin string                 `json:"canonical_origin"`
	OverallStatus   string                 `json:"overall_status"`
	SessionPosture  sessionPostureDTO      `json:"session_posture"`
	Attestations    []postureGroupDTO      `json:"attestations"`
	Standards       []standardAlignmentDTO `json:"standards"`
}

type sessionPostureDTO struct {
	Assurance        string    `json:"assurance"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	AgeSeconds       int64     `json:"age_seconds"`
	ExpiresInSeconds int64     `json:"expires_in_seconds"`
	CookieIsolated   bool      `json:"cookie_isolated"`
	CookieStatus     string    `json:"cookie_status"`
}

type postureGroupDTO struct {
	ID     string            `json:"id"`
	Title  string            `json:"title"`
	Checks []postureCheckDTO `json:"checks"`
}

type postureCheckDTO struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type standardAlignmentDTO struct {
	Spec      string `json:"spec"`
	Title     string `json:"title"`
	Alignment string `json:"alignment"`
	Aligned   bool   `json:"aligned"`
	Summary   string `json:"summary"`
}

func noStoreNoCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAboutPublic(w http.ResponseWriter, _ *http.Request) {
	dto := publicAboutDTO{
		DisplayName:     "LockPin",
		Version:         s.version,
		CanonicalOrigin: s.cfg.IssuerOrigin(), // strictly from static server config
		Capabilities: []string{
			"OpenID Connect Core",
			"OAuth 2.0 + S256 PKCE (Required by Default)",
			"Phishing-Resistant WebAuthn / Passkeys",
			"Strict Session Isolation",
		},
		CookieNotice: "Only strictly necessary, HttpOnly cryptographic session cookies are used for authentication — no third-party tracking.",
		Tier2Callout: "Sign in to view live system security attestations and your active session posture.",
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handleAboutPosture(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	sess, _, ok := s.currentSession(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	now := time.Now().UTC()
	ctx := r.Context()

	sessionPosture := buildSessionPosture(sess, s.cfg, now)
	groups := s.buildAttestationGroups(ctx)

	overall := postureEnforced
	for _, g := range groups {
		for _, c := range g.Checks {
			if c.Status != postureEnforced {
				overall = postureDegraded
				break
			}
		}
		if overall == postureDegraded {
			break
		}
	}

	dto := postureAboutDTO{
		DisplayName:     "LockPin",
		CanonicalOrigin: s.cfg.IssuerOrigin(),
		OverallStatus:   overall,
		SessionPosture:  sessionPosture,
		Attestations:    groups,
		Standards:       standardsAlignmentMatrix(groups),
	}
	writeJSON(w, http.StatusOK, dto)
}

func buildSessionPosture(sess storage.BrowserSession, cfg *config.Config, now time.Time) sessionPostureDTO {
	maxLifetime := cfg.Security.SessionMaxLifetime.Std()
	createdAt := sess.CreatedAt
	if createdAt.IsZero() {
		createdAt = sess.ExpiresAt.Add(-maxLifetime)
	}
	if createdAt.After(now) {
		createdAt = now
	}
	ageSeconds := int64(now.Sub(createdAt).Seconds())
	if ageSeconds < 0 {
		ageSeconds = 0
	}
	expiresInSeconds := int64(sess.ExpiresAt.Sub(now).Seconds())
	if expiresInSeconds < 0 {
		expiresInSeconds = 0
	}

	isHTTPS := cfg.IsHTTPS()
	cookieStatus := "Degraded / Dev Mode (Non-HTTPS, no __Host- prefix)"
	if isHTTPS {
		cookieStatus = "__Host- Isolated (Secure, HttpOnly, SameSite=Lax)"
	}

	return sessionPostureDTO{
		Assurance:        classifySessionAssurance(sess),
		CreatedAt:        createdAt.UTC(),
		ExpiresAt:        sess.ExpiresAt.UTC(),
		AgeSeconds:       ageSeconds,
		ExpiresInSeconds: expiresInSeconds,
		CookieIsolated:   isHTTPS,
		CookieStatus:     cookieStatus,
	}
}

func classifySessionAssurance(sess storage.BrowserSession) string {
	if strings.HasPrefix(sess.AuthSource, "oidc:") {
		return "Federated Upstream IdP"
	}
	hasPWD := sessionContainsAMR(sess.AMR, "pwd")
	hasBE0 := sessionContainsAMR(sess.AMR, "be0")
	hasBE1 := sessionContainsAMR(sess.AMR, "be1")
	hasSWK := sessionContainsAMR(sess.AMR, "swk")
	hasHWK := sessionContainsAMR(sess.AMR, "hwk")
	hasMFA := sessionContainsAMR(sess.AMR, "otp") || sessionContainsAMR(sess.AMR, "mfa")
	switch {
	case hasBE0 && hasPWD:
		return "Password + Hardware-Bound Passkey (WebAuthn)"
	case hasBE0:
		return "Hardware-Bound Passkey (WebAuthn)"
	case (hasBE1 || hasSWK) && hasPWD:
		return "Password + Synced / Multi-Device Passkey (WebAuthn)"
	case hasBE1 || hasSWK:
		return "Synced / Multi-Device Passkey (WebAuthn)"
	case hasHWK && hasPWD:
		return "Password + Passkey (WebAuthn)"
	case hasHWK:
		return "Passkey (WebAuthn)"
	case hasPWD && hasMFA:
		return "Password + MFA"
	case hasPWD:
		return "Password Only"
	default:
		return "Authenticated Session"
	}
}

func (s *Server) buildAttestationGroups(ctx context.Context) []postureGroupDTO {
	isHTTPS := s.cfg.IsHTTPS()

	// Group 1: Transport & Cookie Hardening
	httpsCheck := postureCheckDTO{
		ID:     "https_enforced",
		Label:  "HTTPS Enforced",
		Status: postureEnforced,
		Detail: "Canonical issuer requires TLS transport",
	}
	if !isHTTPS || s.cfg.DevInsecureLocalhost {
		httpsCheck.Status = postureDegraded
		httpsCheck.Detail = "Degraded / Dev Mode: insecure HTTP transport permitted"
	}

	hstsCheck := postureCheckDTO{
		ID:     "hsts_active",
		Label:  "HSTS Active",
		Status: postureEnforced,
		Detail: "Strict-Transport-Security header sent on responses",
	}
	if !isHTTPS {
		hstsCheck.Status = postureDegraded
		hstsCheck.Detail = "Degraded / Dev Mode: HSTS disabled on non-HTTPS issuer"
	}

	cookieCheck := postureCheckDTO{
		ID:     "cookie_hardening",
		Label:  "Cookie Hardening",
		Status: postureEnforced,
		Detail: "__Host- prefix with HttpOnly, Secure, and SameSite isolation",
	}
	if !isHTTPS {
		cookieCheck.Status = postureDegraded
		cookieCheck.Detail = "Degraded / Dev Mode: __Host- and Secure cookie attributes inactive"
	}

	transportGroup := postureGroupDTO{
		ID:    "transport_cookies",
		Title: "Transport & Cookie Hardening",
		Checks: []postureCheckDTO{
			httpsCheck,
			hstsCheck,
			cookieCheck,
			{
				ID:     "referrer_policy",
				Label:  "Referrer Policy",
				Status: postureEnforced,
				Detail: "Referrer-Policy: no-referrer enforced globally",
			},
			{
				ID:     "csp_frame_ancestors",
				Label:  "Clickjacking Protection",
				Status: postureEnforced,
				Detail: "CSP frame-ancestors 'none' enforced globally",
			},
		},
	}

	// Group 2: OAuth 2.0 / OIDC Protocol Guards
	pkceCheck := s.evaluatePKCEPosture(ctx)
	redirectCheck := s.evaluateRedirectURIPosture(ctx)
	oidcGroup := postureGroupDTO{
		ID:    "oidc_guards",
		Title: "OAuth 2.0 / OIDC Protocol Guards",
		Checks: []postureCheckDTO{
			redirectCheck,
			pkceCheck,
			{
				ID:     "single_use_auth_codes",
				Label:  "Single-Use Auth Codes",
				Status: postureEnforced,
				Detail: "Short-lived authorization codes (<=60s TTL) with replay token-family revocation",
			},
			{
				ID:     "legacy_grants_disabled",
				Label:  "Legacy Grants Disabled",
				Status: postureEnforced,
				Detail: "Implicit and Resource Owner Password (ROPC) grants disabled",
			},
		},
	}

	// Group 3: Token Cryptography
	signingAlgCheck := s.evaluateSigningAlgPosture(ctx)
	issCheck := postureCheckDTO{
		ID:     "static_iss_pinning",
		Label:  "Static Issuer Pinning",
		Status: postureEnforced,
		Detail: "Issuer claim pinned to static server configuration",
	}
	if s.cfg.Issuer == "" {
		issCheck.Status = postureDegraded
		issCheck.Detail = "Degraded: static issuer not configured"
	}

	jwksCheck := postureCheckDTO{
		ID:     "jwks_rotation",
		Label:  "JWKS Multi-Key Rotation",
		Status: postureEnforced,
		Detail: "Active and verify-only key overlap supported; JWKS served no-store (external RPs verifying stateless JWTs locally must honor JWKS refresh or short token TTLs)",
	}
	if s.lockdown != nil && s.lockdown.KeyringDirty() {
		jwksCheck.Status = postureDegraded
		jwksCheck.Detail = "Degraded: signing keyring reload failed and verifier keys are invalidated until reload succeeds"
	}

	cryptoGroup := postureGroupDTO{
		ID:    "token_crypto",
		Title: "Token Cryptography",
		Checks: []postureCheckDTO{
			signingAlgCheck,
			jwksCheck,
			issCheck,
			{
				ID:     "immutable_uuid_sub",
				Label:  "Immutable UUID Subject Claims",
				Status: postureEnforced,
				Detail: "Tokens emit immutable UUID sub identifiers",
			},
			{
				ID:     "refresh_token_rotation",
				Label:  "Refresh Token Rotation",
				Status: postureEnforced,
				Detail: "Single-use rotation with reuse detection and family revocation",
			},
		},
	}

	// Group 4: Credential & Proxy Defenses
	kdfCheck := postureCheckDTO{
		ID:     "password_kdf",
		Label:  "Password KDF Family",
		Status: postureEnforced,
		Detail: "Argon2id memory-hard password hashing enforced",
	}
	if s.cfg.Security.Argon2MemoryKiB < config.MinArgon2MemoryKiB ||
		s.cfg.Security.Argon2Iterations < config.MinArgon2Iterations ||
		s.cfg.Security.Argon2Parallelism < config.MinArgon2Parallelism {
		kdfCheck.Status = postureDegraded
		kdfCheck.Detail = "Degraded: Argon2id configuration below hardened baseline"
	}

	webauthnCheck := postureCheckDTO{
		ID:     "webauthn_binding",
		Label:  "WebAuthn RP ID / Origin Binding",
		Status: postureEnforced,
		Detail: "Passkeys cryptographically bound to configured RP ID and HTTPS origin",
	}
	if s.webauthn == nil || s.cfg.WebAuthnRPID() == "" || s.cfg.IssuerOrigin() == "" || !isHTTPS {
		webauthnCheck.Status = postureDegraded
		webauthnCheck.Detail = "Degraded / Dev Mode: HTTPS WebAuthn origin binding inactive"
	}

	proxyCheck := postureCheckDTO{
		ID:     "proxy_trust",
		Label:  "Proxy Trust Policy",
		Status: postureDegraded,
		Detail: "Degraded: Permissive",
	}
	if s.cfg.HasExplicitProxyAllowlist() {
		proxyCheck.Status = postureEnforced
		proxyCheck.Detail = "Explicit Allowlist Enforced"
	}

	credChecks := []postureCheckDTO{
		kdfCheck,
		{
			ID:     "constant_time_verify",
			Label:  "Constant-Time Verification",
			Status: postureEnforced,
			Detail: "Constant-time comparison used for secret and token checks",
		},
		webauthnCheck,
		{
			ID:     "forward_auth_header_stripping",
			Label:  "Forward-Auth Header Stripping",
			Status: postureEnforced,
			Detail: "Inbound client identity headers stripped by /auth/forward before evaluation (upstream proxies must also strip headers forwarded to apps)",
		},
		proxyCheck,
	}
	if s.lockdown != nil {
		mode := s.lockdown.State().Mode
		if mode == storage.LockdownFreeze || mode == storage.LockdownEvacuate {
			credChecks = append(credChecks, postureCheckDTO{
				ID:     "emergency_lockdown",
				Label:  "Emergency Lockdown State",
				Status: postureDegraded,
				Detail: "Degraded: Emergency Lockdown is active (authentication endpoints suspended)",
			})
		} else {
			credChecks = append(credChecks, postureCheckDTO{
				ID:     "emergency_lockdown",
				Label:  "Emergency Lockdown State",
				Status: postureEnforced,
				Detail: "Normal operating mode",
			})
		}
	}
	if s.lockdown != nil && s.lockdown.BootOverrideActive() {
		credChecks = append(credChecks, postureCheckDTO{
			ID:     "emergency_lift_override",
			Label:  "Emergency Boot Lift Override",
			Status: postureDegraded,
			Detail: "Degraded: Emergency Lift Env Override Still Set (unset LOCKPIN_EMERGENCY_LIFT_ON_BOOT after recovery)",
		})
	}

	credProxyGroup := postureGroupDTO{
		ID:     "credential_proxy",
		Title:  "Credential & Proxy Defenses",
		Checks: credChecks,
	}

	return []postureGroupDTO{transportGroup, oidcGroup, cryptoGroup, credProxyGroup}
}

func (s *Server) evaluateRedirectURIPosture(ctx context.Context) postureCheckDTO {
	apps, err := s.store.ListApplications(ctx)
	if err != nil {
		return postureCheckDTO{
			ID:     "exact_redirect_uri",
			Label:  "Exact Redirect URI Matching",
			Status: postureDegraded,
			Detail: "Degraded: unable to evaluate registered callback URIs",
		}
	}
	clients, err := s.store.ListOIDCClients(ctx)
	if err != nil {
		return postureCheckDTO{
			ID:     "exact_redirect_uri",
			Label:  "Exact Redirect URI Matching",
			Status: postureDegraded,
			Detail: "Degraded: unable to evaluate registered callback URIs",
		}
	}
	enabledOIDC := make(map[string]struct{}, len(apps))
	for _, app := range apps {
		if app.Enabled && app.Mode == storage.AppModeOIDC {
			enabledOIDC[app.ID] = struct{}{}
		}
	}
	for _, cl := range clients {
		if _, ok := enabledOIDC[cl.ApplicationID]; !ok {
			continue
		}
		if len(cl.RedirectURIs) == 0 {
			return postureCheckDTO{
				ID:     "exact_redirect_uri",
				Label:  "Exact Redirect URI Matching",
				Status: postureDegraded,
				Detail: "Degraded: one or more enabled clients have no registered redirect URIs",
			}
		}
		for _, uri := range cl.RedirectURIs {
			if err := access.ValidateRedirectURI(uri); err != nil {
				return postureCheckDTO{
					ID:     "exact_redirect_uri",
					Label:  "Exact Redirect URI Matching",
					Status: postureDegraded,
					Detail: "Degraded: one or more enabled clients use non-loopback HTTP, wildcards, fragments, or insecure redirect URIs",
				}
			}
		}
		for _, uri := range cl.PostLogoutRedirectURIs {
			if err := access.ValidateRedirectURI(uri); err != nil {
				return postureCheckDTO{
					ID:     "exact_redirect_uri",
					Label:  "Exact Redirect URI Matching",
					Status: postureDegraded,
					Detail: "Degraded: one or more enabled clients use non-loopback HTTP, wildcards, fragments, or insecure post-logout redirect URIs",
				}
			}
		}
	}
	return postureCheckDTO{
		ID:     "exact_redirect_uri",
		Label:  "Exact Redirect URI Matching",
		Status: postureEnforced,
		Detail: "Exact byte-matching enforced with wildcards rejected and HTTPS required for non-loopback callbacks",
	}
}

func (s *Server) evaluatePKCEPosture(ctx context.Context) postureCheckDTO {
	apps, err := s.store.ListApplications(ctx)
	if err != nil {
		return postureCheckDTO{
			ID:     "mandatory_pkce",
			Label:  "Mandatory PKCE (S256)",
			Status: postureDegraded,
			Detail: "Degraded: unable to evaluate live client policy",
		}
	}
	clients, err := s.store.ListOIDCClients(ctx)
	if err != nil {
		return postureCheckDTO{
			ID:     "mandatory_pkce",
			Label:  "Mandatory PKCE (S256)",
			Status: postureDegraded,
			Detail: "Degraded: unable to evaluate live client policy",
		}
	}

	enabledOIDC := make(map[string]struct{}, len(apps))
	for _, app := range apps {
		if app.Enabled && app.Mode == storage.AppModeOIDC {
			enabledOIDC[app.ID] = struct{}{}
		}
	}
	for _, cl := range clients {
		if _, ok := enabledOIDC[cl.ApplicationID]; !ok {
			continue
		}
		if !cl.RequirePKCE && cl.ClientType != "public" {
			return postureCheckDTO{
				ID:     "mandatory_pkce",
				Label:  "Mandatory PKCE (S256)",
				Status: postureDegraded,
				Detail: "Degraded: one or more legacy clients allow non-PKCE flows",
			}
		}
	}

	return postureCheckDTO{
		ID:     "mandatory_pkce",
		Label:  "Mandatory PKCE (S256)",
		Status: postureEnforced,
		Detail: "S256 PKCE required across all enabled authorization flows",
	}
}

func (s *Server) evaluateSigningAlgPosture(ctx context.Context) postureCheckDTO {
	var families []string
	if s.oidc != nil {
		families = s.oidc.ActiveSigningAlgorithms()
	} else {
		keys, err := s.store.ListSigningKeys(ctx)
		if err != nil {
			return postureCheckDTO{
				ID:     "signing_alg_family",
				Label:  "Asymmetric Signing Algorithms",
				Status: postureDegraded,
				Detail: "Degraded: unable to inspect active signing families",
			}
		}
		seen := make(map[string]struct{})
		for _, k := range keys {
			if k.Status != storage.KeyStatusActive || k.Alg == "" {
				continue
			}
			if k.Alg == "RS256" && !s.cfg.Security.EnableLegacyRS256 {
				continue
			}
			seen[k.Alg] = struct{}{}
		}
		preferred := []string{"EdDSA", "ES256", "RS256"}
		for _, alg := range preferred {
			if _, ok := seen[alg]; ok {
				families = append(families, alg)
				delete(seen, alg)
			}
		}
		if len(seen) > 0 {
			extras := make([]string, 0, len(seen))
			for alg := range seen {
				extras = append(extras, alg)
			}
			sort.Strings(extras)
			families = append(families, extras...)
		}
	}
	if len(families) == 0 {
		return postureCheckDTO{
			ID:     "signing_alg_family",
			Label:  "Asymmetric Signing Algorithms",
			Status: postureDegraded,
			Detail: "Degraded: no active asymmetric signing family detected",
		}
	}
	if !s.cfg.Security.EnableLegacyRS256 {
		if apps, err := s.store.ListApplications(ctx); err == nil {
			if clients, cErr := s.store.ListOIDCClients(ctx); cErr == nil {
				enabledOIDC := make(map[string]struct{}, len(apps))
				for _, app := range apps {
					if app.Enabled && app.Mode == storage.AppModeOIDC {
						enabledOIDC[app.ID] = struct{}{}
					}
				}
				for _, cl := range clients {
					if _, ok := enabledOIDC[cl.ApplicationID]; ok && cl.SigningAlg == "RS256" {
						return postureCheckDTO{
							ID:     "signing_alg_family",
							Label:  "Asymmetric Signing Algorithms",
							Status: postureDegraded,
							Detail: "Degraded: one or more enabled clients request RS256 while legacy RS256 is disabled",
						}
					}
				}
			}
		}
	}

	return postureCheckDTO{
		ID:     "signing_alg_family",
		Label:  "Asymmetric Signing Algorithms",
		Status: postureEnforced,
		Detail: "Active asymmetric signing families: " + strings.Join(families, ", "),
	}
}

func standardsAlignmentMatrix(groups []postureGroupDTO) []standardAlignmentDTO {
	statusByID := make(map[string]string)
	for _, g := range groups {
		for _, c := range g.Checks {
			statusByID[c.ID] = c.Status
		}
	}
	eval := func(checkIDs ...string) (string, bool) {
		for _, id := range checkIDs {
			if st, ok := statusByID[id]; !ok || st != postureEnforced {
				return "PARTIAL (DEV)", false
			}
		}
		return "ALIGNED", true
	}

	rfc9700Label, rfc9700OK := eval("https_enforced", "exact_redirect_uri", "mandatory_pkce", "single_use_auth_codes", "legacy_grants_disabled", "refresh_token_rotation")
	rfc7636Label, rfc7636OK := eval("mandatory_pkce")
	oidcLabel, oidcOK := eval("https_enforced", "signing_alg_family", "jwks_rotation", "static_iss_pinning", "immutable_uuid_sub")
	webauthnLabel, webauthnOK := eval("https_enforced", "webauthn_binding")
	asvsLabel, asvsOK := eval("https_enforced", "hsts_active", "cookie_hardening", "referrer_policy", "csp_frame_ancestors", "password_kdf", "constant_time_verify", "proxy_trust")
	nistLabel, nistOK := eval("https_enforced", "cookie_hardening", "password_kdf", "webauthn_binding")

	return []standardAlignmentDTO{
		{
			Spec:      "RFC 9700",
			Title:     "OAuth 2.0 Security Best Current Practice",
			Alignment: rfc9700Label,
			Aligned:   rfc9700OK,
			Summary:   "Exact redirect URI matching, disabled Implicit/ROPC grants, short-lived single-use codes, and refresh token rotation with reuse detection.",
		},
		{
			Spec:      "RFC 7636",
			Title:     "Proof Key for Code Exchange (Mandatory S256)",
			Alignment: rfc7636Label,
			Aligned:   rfc7636OK,
			Summary:   "S256 code challenge verification enforced by default for authorization code flows.",
		},
		{
			Spec:      "OpenID Connect Core 1.0",
			Title:     "Asymmetric ID Tokens, Nonce Binding & Immutable Sub",
			Alignment: oidcLabel,
			Aligned:   oidcOK,
			Summary:   "Asymmetrically signed ID tokens with static issuer pinning, nonce session binding, and immutable UUID sub identifiers.",
		},
		{
			Spec:      "W3C WebAuthn / FIDO2",
			Title:     "Phishing-Resistant Passkey Authentication",
			Alignment: webauthnLabel,
			Aligned:   webauthnOK,
			Summary:   "Origin- and RP-ID-bound passkey registration and assertion with user verification checks and signature counter tracking.",
		},
		{
			Spec:      "OWASP ASVS v4.0 (Auth & Session)",
			Title:     "Authentication & Session Management",
			Alignment: asvsLabel,
			Aligned:   asvsOK,
			Summary:   "Argon2id password storage, constant-time secret comparisons, session regeneration on login, and hardened cookies and HTTP security headers.",
		},
		{
			Spec:      "NIST SP 800-63B",
			Title:     "Digital Identity & Authenticator Lifecycle",
			Alignment: nistLabel,
			Aligned:   nistOK,
			Summary:   "Multi-factor assurance tracking, phishing-resistant authenticator support, single-use recovery codes, and session revocation controls.",
		},
	}
}
