// SPDX-License-Identifier: Apache-2.0

// Package oidc provides an anti-corruption adapter around zitadel/oidc/v3
// protocol types and LockPin's outcome-oriented domain interfaces.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	lockcrypto "github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/storage"
)

// CodeRedeemer atomically consumes an authorization code once and persists the grant + audit row.
type CodeRedeemer interface {
	CreateAuthCode(ctx context.Context, params storage.CreateAuthCodeParams) error
	RedeemCode(ctx context.Context, params storage.RedeemCodeParams) (storage.RedeemedGrant, error)
}

// RefreshRotator atomically rotates refresh tokens and revokes families on reuse.
type RefreshRotator interface {
	RotateRefreshToken(ctx context.Context, params storage.RotateRefreshTokenParams) (storage.RotatedRefreshToken, error)
}

// SessionResolver resolves session cookies and client IPs without importing internal/web.
type SessionResolver struct {
	SessionCookieName string
	TxCookieName      string
	ClientIPFunc      func(*http.Request) string
}

// Provider exposes LockPin's OpenID Connect endpoints using zitadel/oidc wire schemas.
type Provider struct {
	cfg             *config.Config
	store           storage.Provider
	access          *access.Service
	login           *login.Service
	keys            *KeyManager
	sessions        SessionResolver
	alerts          *events.AlertEnqueuer
	dummySecretHash string
}

// SetAlerts attaches an optional AlertEnqueuer for high-priority OIDC security alerts.
func (p *Provider) SetAlerts(a *events.AlertEnqueuer) {
	p.alerts = a
}

// NewProvider constructs an OIDC Provider.
func NewProvider(
	cfg *config.Config,
	store storage.Provider,
	accessSvc *access.Service,
	loginSvc *login.Service,
	keys *KeyManager,
	sessions SessionResolver,
) *Provider {
	argon := lockcrypto.Argon2Params{
		MemoryKiB:   cfg.Security.Argon2MemoryKiB,
		Iterations:  cfg.Security.Argon2Iterations,
		Parallelism: cfg.Security.Argon2Parallelism,
	}
	if argon.MemoryKiB == 0 {
		argon = lockcrypto.DefaultArgon2Params()
	}
	dummy, _ := lockcrypto.HashPassword("lockpin-dummy-client-secret-timing-equalizer", argon)
	return &Provider{
		cfg:             cfg,
		store:           store,
		access:          accessSvc,
		login:           loginSvc,
		keys:            keys,
		sessions:        sessions,
		dummySecretHash: dummy,
	}
}

// HandleDiscovery serves GET /.well-known/openid-configuration.
func (p *Provider) HandleDiscovery(w http.ResponseWriter, _ *http.Request) {
	iss := p.cfg.Issuer
	algs := p.keys.ActiveAlgorithms()
	if len(algs) == 0 {
		algs = []string{"EdDSA", "ES256"}
	}
	doc := zoidc.DiscoveryConfiguration{
		Issuer:                            iss,
		AuthorizationEndpoint:             iss + "/oidc/authorize",
		TokenEndpoint:                     iss + "/oidc/token",
		UserinfoEndpoint:                  iss + "/oidc/userinfo",
		JwksURI:                           iss + "/oidc/jwks",
		EndSessionEndpoint:                iss + "/oidc/end_session",
		ResponseTypesSupported:            []string{"code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  algs,
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access", "groups", "roles"},
		TokenEndpointAuthMethodsSupported: []zoidc.AuthMethod{zoidc.AuthMethodBasic, zoidc.AuthMethodPost, zoidc.AuthMethodNone},
		ClaimsSupported:                   []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "preferred_username", "name", "email", "email_verified", "groups", "roles", "oid", "tid", "scp", "act"},
		CodeChallengeMethodsSupported:     []zoidc.CodeChallengeMethod{zoidc.CodeChallengeMethodS256},
		GrantTypesSupported:               []zoidc.GrantType{zoidc.GrantTypeCode, zoidc.GrantTypeRefreshToken, zoidc.GrantTypeClientCredentials},
	}
	writeJSON(w, http.StatusOK, doc)
}

// HandleJWKS serves GET /oidc/jwks.
func (p *Provider) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	keys, err := p.keys.PublicJWKS(r.Context())
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to load signing keys")
		return
	}
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// ensureLockdownReady fails closed if the durable lockdown state cannot be read,
// if a lockdown is active, or if this instance's evacuation epoch is stale.
func (p *Provider) ensureLockdownReady(ctx context.Context) error {
	st, err := p.store.GetLockdownState(ctx)
	if err != nil {
		return err
	}
	if st.Mode != storage.LockdownNormal || st.EvacuationEpoch != p.keys.EvacuationEpoch() {
		return storage.ErrLockdownActive
	}
	return nil
}

// HandleAuthorize serves GET /oidc/authorize.
// Strictly validates client_id, exact redirect_uri, response_type, and PKCE
// BEFORE starting any browser login UI flow (T12, T16).
func (p *Provider) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	ctx := r.Context()
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	scopeRaw := strings.TrimSpace(q.Get("scope"))
	state := q.Get("state")
	nonce := q.Get("nonce")
	prompt := strings.TrimSpace(q.Get("prompt"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMeth := strings.TrimSpace(q.Get("code_challenge_method"))

	if clientID == "" || redirectURI == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "client_id and redirect_uri are required")
		return
	}
	app, client, err := p.access.GetApplicationByClientID(ctx, clientID)
	if err != nil || !app.Enabled || app.Mode != storage.AppModeOIDC {
		writeOIDCError(w, http.StatusBadRequest, "invalid_client", "unknown or disabled client")
		return
	}
	if !exactMatch(client.RedirectURIs, redirectURI) {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not registered for this client")
		return
	}
	if strings.TrimSpace(state) == "" {
		redirectError(w, r, redirectURI, "", "invalid_request", "state parameter is required")
		return
	}
	if responseType != "code" {
		redirectError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	requirePKCE := client.RequirePKCE || client.ClientType == "public"
	if requirePKCE {
		if codeChallenge == "" || codeChallengeMeth != "S256" {
			redirectError(w, r, redirectURI, state, "invalid_request", "S256 PKCE code_challenge is required")
			return
		}
	} else if codeChallenge != "" && codeChallengeMeth != "S256" {
		redirectError(w, r, redirectURI, state, "invalid_request", "only S256 code_challenge_method is supported")
		return
	}
	var maxAge *int
	if rawMaxAge := strings.TrimSpace(q.Get("max_age")); rawMaxAge != "" {
		v, err := strconv.Atoi(rawMaxAge)
		if err != nil || v < 0 {
			redirectError(w, r, redirectURI, state, "invalid_request", "invalid max_age parameter")
			return
		}
		maxAge = &v
	}
	scopes := strings.Fields(scopeRaw)
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}

	now := time.Now().UTC()
	clientIP := p.clientIP(r)
	sessToken := readCookie(r, p.sessions.SessionCookieName)
	sess, principal, sessErr := p.login.ValidateSession(ctx, sessToken, now)

	maxAgeSatisfied := true
	if sessErr == nil && maxAge != nil {
		authTime := sess.LastSeenAt
		if sess.LastPasswordAt != nil {
			authTime = *sess.LastPasswordAt
		}
		if sess.LastWebAuthnAt != nil && sess.LastWebAuthnAt.After(authTime) {
			authTime = *sess.LastWebAuthnAt
		}
		if now.Sub(authTime) > time.Duration(*maxAge)*time.Second {
			maxAgeSatisfied = false
		}
	}

	if sessErr == nil && prompt != "login" && maxAgeSatisfied {
		check, err := p.access.CheckAccess(ctx, principal.ID, app.ID, sess.AuthSource)
		if err != nil {
			writeOIDCError(w, http.StatusInternalServerError, "server_error", "authorization check failed")
			return
		}
		if !check.Allowed {
			_ = p.store.WriteAuditEvent(ctx, storage.AuditEvent{
				ID: lockcrypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.authorize_denied",
				ActorPrincipalID: sess.ActorPrincipalID, SubjectPrincipalID: principal.ID,
				ApplicationID: app.ID, IPAddr: clientIP, Outcome: storage.AuditOutcomeDenied,
				ReasonCode: check.Reason, MetadataJSON: "{}",
			})
			redirectError(w, r, redirectURI, state, "access_denied", "user is not authorized for this application")
			return
		}
		assur := access.EvaluateAssurance(app, sess, now)
		if assur.Satisfied {
			p.issueCodeRedirect(w, r, app, client, sess, principal, redirectURI, state, nonce, scopes, codeChallenge, codeChallengeMeth, now, clientIP)
			return
		}
		if prompt == "none" {
			redirectError(w, r, redirectURI, state, "interaction_required", "additional authentication required")
			return
		}
	}
	if prompt == "none" {
		if sessErr != nil {
			redirectError(w, r, redirectURI, state, "login_required", "user authentication is required")
		} else {
			redirectError(w, r, redirectURI, state, "interaction_required", "user interaction is required")
		}
		return
	}

	// Start server-side pending transaction and redirect browser to /login?tx=<id>.
	rawTx, tx, err := p.login.StartTransaction(ctx, app.ID, login.TxPayload{
		Kind:                login.TxKindOIDC,
		ClientID:            client.ClientID,
		RedirectURI:         redirectURI,
		State:               state,
		Nonce:               nonce,
		Scopes:              scopes,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMeth,
		Prompt:              prompt,
		CreatedAt:           &now,
		MaxAge:              maxAge,
		AppDisplayName:      app.DisplayName,
		AppIconURL:          app.Icon,
	}, now)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to initialize login transaction")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     p.sessions.TxCookieName,
		Value:    rawTx,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   p.cfg.IsHTTPS(),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
}

// HandleAuthorizeResume completes an OIDC authorization flow after interactive login/MFA.
func (p *Provider) HandleAuthorizeResume(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	ctx := r.Context()
	now := time.Now().UTC()
	rawTx := readCookie(r, p.sessions.TxCookieName)
	if rawTx == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "missing authorization transaction")
		return
	}
	tx, err := p.store.GetPendingTxByRefHash(ctx, lockcrypto.HashTokenSHA256(rawTx), now)
	if err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "authorization transaction expired or invalid")
		return
	}
	var payload login.TxPayload
	if err := json.Unmarshal([]byte(tx.OIDCParamsJSON), &payload); err != nil || payload.Kind != login.TxKindOIDC {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "invalid transaction payload")
		return
	}
	app, client, err := p.access.GetApplicationByClientID(ctx, payload.ClientID)
	if err != nil || !app.Enabled || !exactMatch(client.RedirectURIs, payload.RedirectURI) {
		writeOIDCError(w, http.StatusBadRequest, "invalid_client", "client or redirect_uri no longer valid")
		return
	}
	sessToken := readCookie(r, p.sessions.SessionCookieName)
	sess, principal, err := p.login.ValidateSession(ctx, sessToken, now)
	if err != nil {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
		return
	}
	check, err := p.access.CheckAccess(ctx, principal.ID, app.ID, sess.AuthSource)
	if err != nil || !check.Allowed {
		redirectError(w, r, payload.RedirectURI, payload.State, "access_denied", "user is not authorized for this application")
		return
	}
	if assur := access.EvaluateAssurance(app, sess, now); !assur.Satisfied {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
		return
	}
	authTime := sess.LastSeenAt
	if sess.LastPasswordAt != nil {
		authTime = *sess.LastPasswordAt
	}
	if sess.LastWebAuthnAt != nil && sess.LastWebAuthnAt.After(authTime) {
		authTime = *sess.LastWebAuthnAt
	}
	if payload.Prompt == "login" && payload.CreatedAt != nil && authTime.Before(*payload.CreatedAt) {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
		return
	}
	if payload.MaxAge != nil && now.Sub(authTime) > time.Duration(*payload.MaxAge)*time.Second {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
		return
	}
	if err := p.store.ConsumePendingTx(ctx, tx.ID, now); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "authorization transaction already consumed or expired")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.sessions.TxCookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: p.cfg.IsHTTPS(), SameSite: http.SameSiteLaxMode,
	})
	p.issueCodeRedirect(w, r, app, client, sess, principal, payload.RedirectURI, payload.State, payload.Nonce, payload.Scopes, payload.CodeChallenge, payload.CodeChallengeMethod, now, p.clientIP(r))
}

func (p *Provider) issueCodeRedirect(
	w http.ResponseWriter, r *http.Request,
	app storage.Application, client storage.OIDCClient,
	sess storage.BrowserSession, principal storage.Principal,
	redirectURI, state, nonce string, scopes []string,
	codeChallenge, codeChallengeMeth string,
	now time.Time, clientIP string,
) {
	rawCode, codeHash, err := lockcrypto.GenerateToken(32)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to generate authorization code")
		return
	}
	authTime := sess.LastSeenAt
	if sess.LastPasswordAt != nil {
		authTime = *sess.LastPasswordAt
	}
	if sess.LastWebAuthnAt != nil && sess.LastWebAuthnAt.After(authTime) {
		authTime = *sess.LastWebAuthnAt
	}
	if err := p.store.CreateAuthCode(r.Context(), storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256:          codeHash,
			ApplicationID:       app.ID,
			SubjectPrincipalID:  principal.ID,
			ActorPrincipalID:    sess.ActorPrincipalID,
			SessionID:           sess.ID,
			AuthSource:          sess.AuthSource,
			RedirectURI:         redirectURI,
			Scopes:              scopes,
			Nonce:               nonce,
			AMR:                 sess.AMR,
			AuthTime:            authTime,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMeth,
			ExpiresAt:           now.Add(60 * time.Second),
		},
		ClientIP: clientIP,
	}); err != nil {
		if errors.Is(err, storage.ErrLockdownActive) {
			writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
			return
		}
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to persist authorization code")
		return
	}
	u, _ := url.Parse(redirectURI)
	params := u.Query()
	params.Set("code", rawCode)
	if state != "" {
		params.Set("state", state)
	}
	u.RawQuery = params.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// HandleToken serves POST /oidc/token supporting authorization_code, refresh_token,
// and client_credentials grants.
func (p *Provider) HandleToken(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		writeOIDCError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "malformed or oversized form body")
		return
	}
	clientID, clientSecret := extractClientAuth(r)
	if clientID == "" {
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "missing client_id")
		return
	}
	ctx := r.Context()
	app, client, err := p.access.GetApplicationByClientID(ctx, clientID)
	if err != nil || !app.Enabled || app.Mode != storage.AppModeOIDC {
		if p.dummySecretHash != "" {
			_, _ = lockcrypto.VerifyPassword(clientSecret, p.dummySecretHash)
		}
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "unknown or disabled client")
		return
	}
	switch client.ClientType {
	case "confidential":
		ok, err := lockcrypto.VerifyPassword(clientSecret, client.ClientSecretHash)
		if err != nil || !ok {
			writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
			return
		}
	case "public":
		// Public clients authenticate via PKCE / exact redirect_uri.
	default:
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "invalid client configuration")
		return
	}

	now := time.Now().UTC()
	clientIP := p.clientIP(r)
	grantType := r.Form.Get("grant_type")

	switch grantType {
	case "authorization_code":
		p.handleAuthCodeGrant(w, r, app, client, now, clientIP)
	case "refresh_token":
		p.handleRefreshGrant(w, r, app, client, now, clientIP)
	case "client_credentials":
		p.handleClientCredentialsGrant(w, r, app, client, now)
	default:
		writeOIDCError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (p *Provider) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, app storage.Application, client storage.OIDCClient, now time.Time, clientIP string) {
	if !exactMatch(client.GrantTypes, "authorization_code") {
		writeOIDCError(w, http.StatusBadRequest, "unauthorized_client", "authorization_code grant not enabled")
		return
	}
	ctx := r.Context()
	rawCode := strings.TrimSpace(r.Form.Get("code"))
	redirectURI := strings.TrimSpace(r.Form.Get("redirect_uri"))
	verifier := strings.TrimSpace(r.Form.Get("code_verifier"))
	if rawCode == "" || redirectURI == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "code and redirect_uri are required")
		return
	}

	var rawRefresh string
	var refreshHash []byte
	refreshTTL := time.Duration(client.RefreshTokenTTLSeconds) * time.Second
	if refreshTTL <= 0 {
		refreshTTL = 30 * 24 * time.Hour
	}
	if exactMatch(client.GrantTypes, "refresh_token") {
		rawRefresh, refreshHash, _ = lockcrypto.GenerateToken(32)
	}

	grant, err := p.store.RedeemCode(ctx, storage.RedeemCodeParams{
		CodeSHA256:         lockcrypto.HashTokenSHA256(rawCode),
		ClientID:           client.ClientID,
		RedirectURI:        redirectURI,
		RequirePKCE:        client.RequirePKCE || client.ClientType == "public",
		CodeVerifier:       verifier,
		Now:                now,
		InitialRefreshHash: refreshHash,
		RefreshExpiresAt:   now.Add(refreshTTL),
		ClientIP:           clientIP,
		GrantID:            lockcrypto.NewUUIDv7(),
		FamilyID:           lockcrypto.NewUUIDv7(),
	})
	if err != nil {
		if errors.Is(err, storage.ErrCodeAlreadyUsed) && p.alerts != nil {
			p.alerts.Notify(ctx, events.AlertPayload{
				Severity:   "critical",
				EventType:  "oidc.code_replay_detected",
				ReasonCode: "code_replay",
				Target:     app.Slug,
				IPAddr:     clientIP,
				Detail:     "Authorization code replay detected; associated grant family revoked.",
				OccurredAt: now,
			})
		}
		if errors.Is(err, storage.ErrLockdownActive) {
			writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
			return
		}
		if errors.Is(err, storage.ErrPKCEFailed) {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		if errors.Is(err, storage.ErrCodeAlreadyUsed) || errors.Is(err, storage.ErrCodeExpired) || errors.Is(err, storage.ErrCodeMismatch) || errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrPrincipalDisabled) || errors.Is(err, storage.ErrRefreshRevoked) {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", err.Error())
			return
		}
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "code redemption failed")
		return
	}

	p.issueTokenResponse(w, ctx, app, client, grant.SubjectPrincipalID, grant.ActorPrincipalID, grant.AuthSource, grant.Scopes, grant.AMR, grant.AuthTime, grant.Nonce, rawRefresh, now)
}

func (p *Provider) handleRefreshGrant(w http.ResponseWriter, r *http.Request, app storage.Application, client storage.OIDCClient, now time.Time, clientIP string) {
	if !exactMatch(client.GrantTypes, "refresh_token") {
		writeOIDCError(w, http.StatusBadRequest, "unauthorized_client", "refresh_token grant not enabled")
		return
	}
	ctx := r.Context()
	rawPresented := strings.TrimSpace(r.Form.Get("refresh_token"))
	if rawPresented == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	newRaw, newHash, err := lockcrypto.GenerateToken(32)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return
	}
	refreshTTL := time.Duration(client.RefreshTokenTTLSeconds) * time.Second
	if refreshTTL <= 0 {
		refreshTTL = 30 * 24 * time.Hour
	}

	rotated, err := p.store.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256:  lockcrypto.HashTokenSHA256(rawPresented),
		NewTokenSHA256:        newHash,
		NewExpiresAt:          now.Add(refreshTTL),
		Now:                   now,
		ClientIP:              clientIP,
		ExpectedApplicationID: app.ID,
	})
	if err != nil {
		if errors.Is(err, storage.ErrLockdownActive) {
			writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
			return
		}
		if errors.Is(err, storage.ErrRefreshReuseDetected) && p.alerts != nil {
			p.alerts.Notify(ctx, events.AlertPayload{
				Severity:   "critical",
				EventType:  "oidc.refresh_reuse_detected",
				ReasonCode: "token_replay",
				Target:     app.Slug,
				IPAddr:     clientIP,
				Detail:     "Refresh token reuse detected; grant family revoked.",
				OccurredAt: now,
			})
		}
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	p.issueTokenResponse(w, ctx, app, client, rotated.SubjectPrincipalID, rotated.ActorPrincipalID, rotated.AuthSource, rotated.Scopes, rotated.AMR, rotated.AuthTime, "", newRaw, now)
}

func (p *Provider) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request, app storage.Application, client storage.OIDCClient, now time.Time) {
	if client.ClientType != "confidential" || !exactMatch(client.GrantTypes, "client_credentials") {
		writeOIDCError(w, http.StatusBadRequest, "unauthorized_client", "client_credentials grant not enabled")
		return
	}
	principal, err := p.store.GetPrincipalByUsername(r.Context(), client.ClientID)
	if err != nil || principal.Kind != storage.PrincipalKindService || principal.Status != storage.PrincipalStatusActive {
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", "no active service principal for client")
		return
	}
	ttl := time.Duration(client.AccessTokenTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	claims := map[string]any{
		"iss":       p.cfg.Issuer,
		"sub":       principal.ID,
		"aud":       client.ClientID,
		"token_use": "access",
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"jti":       lockcrypto.NewUUIDv7(),
	}
	if err := p.ensureLockdownReady(r.Context()); err != nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
		return
	}
	at, err := p.keys.SignJWT(client.SigningAlg, claims)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}
	setNoStoreHeaders(w)
	writeJSON(w, http.StatusOK, zoidc.AccessTokenResponse{
		AccessToken: at,
		TokenType:   "Bearer",
		ExpiresIn:   uint64(ttl.Seconds()),
	})
}

func (p *Provider) issueTokenResponse(
	w http.ResponseWriter, ctx context.Context,
	app storage.Application, client storage.OIDCClient,
	subjectID, actorID, authSource string,
	scopes, amr []string, authTime time.Time, nonce, rawRefresh string, now time.Time,
) {
	principal, err := p.store.GetPrincipalByID(ctx, subjectID)
	if err != nil || principal.Status != storage.PrincipalStatusActive {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "principal is disabled")
		return
	}
	check, err := p.access.CheckAccess(ctx, principal.ID, app.ID, authSource)
	if err != nil || !check.Allowed {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "principal no longer authorized")
		return
	}

	atTTL := time.Duration(client.AccessTokenTTLSeconds) * time.Second
	if atTTL <= 0 {
		atTTL = 15 * time.Minute
	}
	mapping := access.ParseClaimsMapping(client.ClaimsMappingJSON)
	shaped := access.BuildTokenClaims(access.TokenClaimInput{
		Issuer:           p.cfg.Issuer,
		Principal:        principal,
		ActorPrincipalID: actorID,
		Groups:           check.Groups,
		AppRoles:         check.AppRoles,
		Scopes:           scopes,
		AMR:              amr,
		AuthTime:         authTime,
		Mapping:          mapping,
	})

	idClaims := make(map[string]any, len(shaped)+8)
	for k, v := range shaped {
		idClaims[k] = v
	}
	idClaims["iss"] = p.cfg.Issuer
	idClaims["sub"] = principal.ID
	idClaims["aud"] = client.ClientID
	idClaims["token_use"] = "id"
	idClaims["iat"] = now.Unix()
	idClaims["exp"] = now.Add(atTTL).Unix()
	idClaims["jti"] = lockcrypto.NewUUIDv7()
	if nonce != "" {
		idClaims["nonce"] = nonce
	}

	atClaims := make(map[string]any, len(shaped)+8)
	for k, v := range shaped {
		atClaims[k] = v
	}
	atClaims["iss"] = p.cfg.Issuer
	atClaims["sub"] = principal.ID
	atClaims["aud"] = client.ClientID
	atClaims["token_use"] = "access"
	atClaims["iat"] = now.Unix()
	atClaims["exp"] = now.Add(atTTL).Unix()
	atClaims["jti"] = lockcrypto.NewUUIDv7()
	atClaims["scope"] = strings.Join(scopes, " ")

	if err := p.ensureLockdownReady(ctx); err != nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
		return
	}
	idToken, err := p.keys.SignJWT(client.SigningAlg, idClaims)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to sign id_token")
		return
	}
	accessToken, err := p.keys.SignJWT(client.SigningAlg, atClaims)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to sign access_token")
		return
	}

	resp := zoidc.AccessTokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    uint64(atTTL.Seconds()),
		IDToken:      idToken,
		RefreshToken: rawRefresh,
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

// HandleUserInfo serves GET/POST /oidc/userinfo.
func (p *Provider) HandleUserInfo(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	tok := strings.TrimSpace(auth[7:])
	if err := p.ensureLockdownReady(r.Context()); err != nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authentication services are temporarily unavailable")
		return
	}
	claims, err := p.keys.VerifyJWT(tok)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
		return
	}
	if use, _ := claims["token_use"].(string); use != "access" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "access token required")
		return
	}
	aud, _ := claims["aud"].(string)
	if aud == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing token audience")
		return
	}
	if app, _, err := p.access.GetApplicationByClientID(r.Context(), aud); err != nil || !app.Enabled || app.Mode != storage.AppModeOIDC {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "unknown or disabled client")
		return
	}
	sub, _ := claims["sub"].(string)
	principal, err := p.store.GetPrincipalByID(r.Context(), sub)
	if err != nil || principal.Status != storage.PrincipalStatusActive {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "principal disabled or not found")
		return
	}
	scopeStr, _ := claims["scope"].(string)
	scopes := strings.Fields(scopeStr)
	out := map[string]any{
		"sub": principal.ID,
	}
	if exactMatch(scopes, "profile") {
		out["preferred_username"] = principal.Username
		out["name"] = principal.DisplayName
	}
	if exactMatch(scopes, "email") && principal.Email != "" {
		out["email"] = principal.Email
		out["email_verified"] = principal.EmailVerified
	}
	if exactMatch(scopes, "groups") {
		groups, _ := p.store.ListPrincipalGroups(r.Context(), principal.ID)
		slugs := make([]string, len(groups))
		for i, g := range groups {
			slugs[i] = g.Slug
		}
		out["groups"] = slugs
	}
	writeJSON(w, http.StatusOK, out)
}

// HandleEndSession serves RP-Initiated Logout (/oidc/end_session).
// Post-logout redirect parameters are validated before mutating session state
// so malformed or unregistered logout redirects cannot force-logout a caller.
func (p *Provider) HandleEndSession(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	postLogout := strings.TrimSpace(r.URL.Query().Get("post_logout_redirect_uri"))
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	var target string
	if postLogout != "" {
		if clientID == "" {
			writeOIDCError(w, http.StatusBadRequest, "invalid_request", "client_id required for post_logout_redirect_uri")
			return
		}
		_, client, err := p.access.GetApplicationByClientID(r.Context(), clientID)
		if err != nil || !exactMatch(client.PostLogoutRedirectURIs, postLogout) {
			writeOIDCError(w, http.StatusBadRequest, "invalid_request", "unregistered post_logout_redirect_uri")
			return
		}
		target = postLogout
		if state := r.URL.Query().Get("state"); state != "" {
			if u, err := url.Parse(postLogout); err == nil {
				q := u.Query()
				q.Set("state", state)
				u.RawQuery = q.Encode()
				target = u.String()
			}
		}
	}

	now := time.Now().UTC()
	sessToken := readCookie(r, p.sessions.SessionCookieName)
	if sessToken != "" {
		sess, _, err := p.login.ValidateSession(r.Context(), sessToken, now)
		switch {
		case err == nil:
			if revokeErr := p.login.RevokeSession(r.Context(), sess.ID, now); revokeErr != nil {
				writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to revoke session")
				return
			}
		case errors.Is(err, storage.ErrNotFound), errors.Is(err, storage.ErrPrincipalDisabled):
			// Already revoked/expired/disabled; clearing the cookie is sufficient.
		default:
			writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to validate session")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.sessions.SessionCookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: p.cfg.IsHTTPS(), SameSite: http.SameSiteLaxMode,
	})

	if target == "" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("logged out"))
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (p *Provider) clientIP(r *http.Request) string {
	if p.sessions.ClientIPFunc != nil {
		return p.sessions.ClientIPFunc(r)
	}
	return r.RemoteAddr
}

func extractClientAuth(r *http.Request) (clientID, clientSecret string) {
	if u, p, ok := r.BasicAuth(); ok {
		if decU, err := url.QueryUnescape(u); err == nil {
			u = decU
		}
		if decP, err := url.QueryUnescape(p); err == nil {
			p = decP
		}
		return u, p
	}
	return strings.TrimSpace(r.Form.Get("client_id")), r.Form.Get("client_secret")
}

func exactMatch(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func readCookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		writeOIDCError(w, http.StatusBadRequest, code, desc)
		return
	}
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeOIDCError(w http.ResponseWriter, status int, errCode, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
