// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

var (
	// ErrInvalidRedirectURI is returned when a redirect URI uses wildcards or invalid scheme.
	ErrInvalidRedirectURI = errors.New("redirect_uri must be an exact URL without wildcards")
	// ErrInvalidIconURL is returned when an application branding image URL is malformed or unsafe.
	ErrInvalidIconURL = errors.New("icon URL must be empty, a root-relative path, or an http(s) URL")
	// ErrInvalidMode is returned when an unsupported application mode is supplied.
	ErrInvalidMode = errors.New("application mode must be oidc, forward_auth, or bookmark")
)

// Store is the narrow persistence contract required by access operations.
type Store interface {
	CreateApplication(ctx context.Context, app storage.Application, client *storage.OIDCClient, actorID, clientIP string) (storage.Application, error)
	GetApplicationByID(ctx context.Context, id string) (storage.Application, error)
	GetApplicationBySlug(ctx context.Context, slug string) (storage.Application, error)
	GetApplicationByClientID(ctx context.Context, clientID string) (storage.Application, storage.OIDCClient, error)
	ListApplications(ctx context.Context) ([]storage.Application, error)
	ListOIDCClients(ctx context.Context) ([]storage.OIDCClient, error)
	UpdateApplication(ctx context.Context, app storage.Application, client *storage.OIDCClient, actorID, clientIP string) error
	DeleteApplication(ctx context.Context, id, actorID, clientIP string) error
	UpsertApplicationGrant(ctx context.Context, grant storage.ApplicationGrant, actorID, clientIP string) error
	DeleteApplicationGrant(ctx context.Context, id, actorID, clientIP string) error
	ListApplicationGrants(ctx context.Context, applicationID string) ([]storage.ApplicationGrant, error)
	CheckPrincipalApplicationAccess(ctx context.Context, principalID, applicationID, authSource string) (storage.AccessCheckResult, error)
	ListAuthorizedApplications(ctx context.Context, principalID, authSource string) ([]storage.Application, error)
}

// AssuranceResult describes whether a browser session satisfies an application's policy.
type AssuranceResult struct {
	Satisfied    bool
	RequiredStep string // "", "mfa", "step_up_passkey"
	Reason       string
}

// EvaluateAssurance checks an application's assurance_policy and max_auth_age_seconds
// against a session's recorded factor timestamps. Unknown policies fail closed.
func EvaluateAssurance(app storage.Application, sess storage.BrowserSession, now time.Time) AssuranceResult {
	switch app.AssurancePolicy {
	case storage.AssurancePasskeyRequired:
		if sess.LastWebAuthnAt == nil || (!containsAMR(sess.AMR, "hwk") && !containsAMR(sess.AMR, "swk")) || !containsAMR(sess.AMR, "user") {
			return AssuranceResult{Satisfied: false, RequiredStep: "step_up_passkey", Reason: "passkey_required"}
		}
		if app.MaxAuthAgeSeconds != nil && *app.MaxAuthAgeSeconds > 0 {
			maxAge := time.Duration(*app.MaxAuthAgeSeconds) * time.Second
			if now.Sub(*sess.LastWebAuthnAt) > maxAge {
				return AssuranceResult{Satisfied: false, RequiredStep: "step_up_passkey", Reason: "passkey_step_up_expired"}
			}
		}
		return AssuranceResult{Satisfied: true}

	case storage.AssuranceMFARequired:
		var latest *time.Time
		if sess.LastMFAAt != nil {
			t := *sess.LastMFAAt
			latest = &t
		}
		if sess.LastWebAuthnAt != nil && containsAMR(sess.AMR, "user") {
			if latest == nil || sess.LastWebAuthnAt.After(*latest) {
				t := *sess.LastWebAuthnAt
				latest = &t
			}
		}
		if latest == nil {
			return AssuranceResult{Satisfied: false, RequiredStep: "mfa", Reason: "mfa_required"}
		}
		if app.MaxAuthAgeSeconds != nil && *app.MaxAuthAgeSeconds > 0 {
			maxAge := time.Duration(*app.MaxAuthAgeSeconds) * time.Second
			if now.Sub(*latest) > maxAge {
				return AssuranceResult{Satisfied: false, RequiredStep: "mfa", Reason: "mfa_step_up_expired"}
			}
		}
		return AssuranceResult{Satisfied: true}

	case storage.AssuranceStandard, "":
		if app.MaxAuthAgeSeconds != nil && *app.MaxAuthAgeSeconds > 0 {
			maxAge := time.Duration(*app.MaxAuthAgeSeconds) * time.Second
			last := sess.LastSeenAt
			if sess.LastPasswordAt != nil {
				last = *sess.LastPasswordAt
			}
			if sess.LastWebAuthnAt != nil && sess.LastWebAuthnAt.After(last) {
				last = *sess.LastWebAuthnAt
			}
			if now.Sub(last) > maxAge {
				return AssuranceResult{Satisfied: false, RequiredStep: "authenticate", Reason: "max_auth_age_expired"}
			}
		}
		return AssuranceResult{Satisfied: true}

	default:
		return AssuranceResult{Satisfied: false, RequiredStep: "denied", Reason: "invalid_assurance_policy"}
	}
}

func containsAMR(amr []string, target string) bool {
	for _, a := range amr {
		if a == target {
			return true
		}
	}
	return false
}

// ValidateApplicationSettings validates security-critical enum and bound fields
// on an application and optional OIDC client before reaching either storage provider.
func ValidateApplicationSettings(app storage.Application, client *storage.OIDCClient) error {
	switch app.AssurancePolicy {
	case storage.AssuranceStandard, storage.AssuranceMFARequired, storage.AssurancePasskeyRequired:
	default:
		return fmt.Errorf("invalid assurance_policy %q", app.AssurancePolicy)
	}
	if app.MaxAuthAgeSeconds != nil && *app.MaxAuthAgeSeconds < 0 {
		return fmt.Errorf("max_auth_age_seconds must not be negative")
	}
	if len(app.AllowedPrincipalKinds) == 0 {
		return errors.New("allowed_principal_kinds must not be empty")
	}
	for _, k := range app.AllowedPrincipalKinds {
		switch k {
		case storage.PrincipalKindHuman, storage.PrincipalKindService, storage.PrincipalKindSynthetic:
		default:
			return fmt.Errorf("invalid allowed_principal_kind %q", k)
		}
	}
	if len(app.AllowedAuthSources) == 0 {
		return errors.New("allowed_auth_sources must not be empty")
	}
	for _, src := range app.AllowedAuthSources {
		if src != "local" && !strings.HasPrefix(src, "oidc:") {
			return fmt.Errorf("invalid allowed_auth_source %q", src)
		}
	}
	if client != nil {
		switch client.ClientType {
		case "confidential":
		case "public":
			if !client.RequirePKCE {
				return errors.New("public OIDC clients must require PKCE")
			}
		default:
			return fmt.Errorf("invalid client_type %q (must be confidential or public)", client.ClientType)
		}
		switch client.SigningAlg {
		case "RS256", "EdDSA", "ES256":
		default:
			return fmt.Errorf("invalid signing_alg %q (must be EdDSA, ES256, or RS256)", client.SigningAlg)
		}
		if len(client.GrantTypes) == 0 {
			return errors.New("grant_types must not be empty")
		}
		for _, gt := range client.GrantTypes {
			switch gt {
			case "authorization_code", "refresh_token", "client_credentials":
			default:
				return fmt.Errorf("invalid grant_type %q", gt)
			}
		}
	}
	return nil
}

// Service manages applications, presets, grants, and access decisions.
type Service struct {
	store       Store
	argonParams crypto.Argon2Params
	issuer      string
}

// NewService constructs an access Service.
func NewService(store Store, issuer string, argonParams crypto.Argon2Params) *Service {
	if argonParams.MemoryKiB == 0 {
		argonParams = crypto.DefaultArgon2Params()
	}
	return &Service{
		store:       store,
		argonParams: argonParams,
		issuer:      strings.TrimRight(issuer, "/"),
	}
}

// IsLoopbackHost reports whether host is a loopback hostname or IP literal.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// IsSecureRedirectURI reports whether a redirect URI uses HTTPS, or HTTP strictly
// for a loopback host (RFC 9700 / RFC 8252).
func IsSecureRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		return IsLoopbackHost(u.Hostname())
	default:
		return false
	}
}

// ValidateRedirectURI rejects wildcards, fragments, userinfo, backslashes,
// non-http(s) schemes, and non-loopback http:// redirect URIs.
func ValidateRedirectURI(raw string) error {
	if strings.Contains(raw, "*") || strings.Contains(raw, `\`) {
		return ErrInvalidRedirectURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return ErrInvalidRedirectURI
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && IsLoopbackHost(u.Hostname()) {
		return nil
	}
	return ErrInvalidRedirectURI
}

// ValidateIconURL allows empty strings, root-relative paths (not //), or http(s) URLs.
func ValidateIconURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return ErrInvalidIconURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ErrInvalidIconURL
	}
	return nil
}

// CreateAppInput defines parameters for creating an application.
type CreateAppInput struct {
	Slug                  string
	DisplayName           string
	Category              string
	Icon                  string
	LaunchURL             string
	ShowInPortal          bool
	Mode                  string
	Preset                string
	AssurancePolicy       string
	MaxAuthAgeSeconds     *int
	AllowedPrincipalKinds []string
	AllowedAuthSources    []string
	Enabled               bool

	// OIDC-specific (used when Mode == "oidc")
	ClientID               string
	ClientType             string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	GrantTypes             []string
	RequirePKCE            *bool
	SigningAlg             string
	AccessTokenTTLSeconds  int
	RefreshTokenTTLSeconds int
	ClaimsMapping          *ClaimsMapping

	ActorID  string
	ClientIP string
}

// CreateAppResult returns the created application and any one-time generated client secret.
type CreateAppResult struct {
	Application  storage.Application
	OIDCClient   *storage.OIDCClient
	ClientSecret string // Returned once on creation; never stored plaintext or re-displayed.
}

func (s *Service) CreateApplication(ctx context.Context, in CreateAppInput) (CreateAppResult, error) {
	mode := in.Mode
	presetID := in.Preset
	if presetID == "" {
		presetID = "custom"
	}
	preset, hasPreset := GetPreset(presetID)
	if mode == "" && hasPreset {
		mode = preset.Mode
	}
	switch mode {
	case storage.AppModeOIDC, storage.AppModeForwardAuth, storage.AppModeBookmark:
	default:
		return CreateAppResult{}, ErrInvalidMode
	}

	policy := in.AssurancePolicy
	if policy == "" {
		if hasPreset && preset.AssurancePolicy != "" {
			policy = preset.AssurancePolicy
		} else {
			policy = storage.AssuranceStandard
		}
	}
	maxAge := in.MaxAuthAgeSeconds
	if maxAge == nil && hasPreset && preset.MaxAuthAgeSeconds != nil {
		v := *preset.MaxAuthAgeSeconds
		maxAge = &v
	}
	kinds := in.AllowedPrincipalKinds
	if len(kinds) == 0 {
		kinds = []string{storage.PrincipalKindHuman}
	}
	sources := in.AllowedAuthSources
	if len(sources) == 0 {
		sources = []string{"local"}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	app := storage.Application{
		ID:                    crypto.NewUUIDv7(),
		Slug:                  strings.ToLower(strings.TrimSpace(in.Slug)),
		DisplayName:           strings.TrimSpace(in.DisplayName),
		Category:              strings.TrimSpace(in.Category),
		Icon:                  strings.TrimSpace(in.Icon),
		LaunchURL:             strings.TrimSpace(in.LaunchURL),
		ShowInPortal:          in.ShowInPortal,
		Mode:                  mode,
		Preset:                presetID,
		AssurancePolicy:       policy,
		MaxAuthAgeSeconds:     maxAge,
		AllowedPrincipalKinds: kinds,
		AllowedAuthSources:    sources,
		Enabled:               in.Enabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := ValidateIconURL(app.Icon); err != nil {
		return CreateAppResult{}, err
	}
	if err := ValidateLaunchURL(app.LaunchURL); err != nil {
		return CreateAppResult{}, err
	}

	var client *storage.OIDCClient
	var rawSecret string
	if mode == storage.AppModeOIDC {
		for _, uri := range in.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return CreateAppResult{}, fmt.Errorf("redirect_uri %q: %w", uri, err)
			}
		}
		for _, uri := range in.PostLogoutRedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return CreateAppResult{}, fmt.Errorf("post_logout_redirect_uri %q: %w", uri, err)
			}
		}
		cid := strings.TrimSpace(in.ClientID)
		if cid == "" {
			cid = app.Slug
		}
		ctype := in.ClientType
		if ctype == "" {
			ctype = "confidential"
		}
		reqPKCE := true
		if hasPreset {
			reqPKCE = preset.RequirePKCE
		}
		if in.RequirePKCE != nil {
			reqPKCE = *in.RequirePKCE
		}
		alg := in.SigningAlg
		if alg == "" {
			alg = "EdDSA"
			if hasPreset && preset.SigningAlg != "" {
				alg = preset.SigningAlg
			}
		}
		grants := in.GrantTypes
		if len(grants) == 0 {
			grants = []string{"authorization_code", "refresh_token"}
			if hasPreset && len(preset.GrantTypes) > 0 {
				grants = preset.GrantTypes
			}
		}
		atTTL := in.AccessTokenTTLSeconds
		if atTTL <= 0 {
			atTTL = 900
		}
		rtTTL := in.RefreshTokenTTLSeconds
		if rtTTL <= 0 {
			rtTTL = 2592000
		}
		mapping := ClaimsMapping{IncludeGroups: true, IncludeRoles: true}
		if hasPreset {
			mapping = preset.ClaimsMapping
		}
		if in.ClaimsMapping != nil {
			mapping = *in.ClaimsMapping
		}

		var secretHash string
		if ctype == "confidential" {
			var err error
			rawSecret, _, err = crypto.GenerateToken(32)
			if err != nil {
				return CreateAppResult{}, err
			}
			// Hash client secret BEFORE starting the DB transaction.
			secretHash, err = crypto.HashPassword(rawSecret, s.argonParams)
			if err != nil {
				return CreateAppResult{}, err
			}
		}
		client = &storage.OIDCClient{
			ApplicationID:          app.ID,
			ClientID:               cid,
			ClientType:             ctype,
			ClientSecretHash:       secretHash,
			RedirectURIs:           in.RedirectURIs,
			PostLogoutRedirectURIs: in.PostLogoutRedirectURIs,
			GrantTypes:             grants,
			RequirePKCE:            reqPKCE,
			SigningAlg:             alg,
			AccessTokenTTLSeconds:  atTTL,
			RefreshTokenTTLSeconds: rtTTL,
			ClaimsMappingJSON:      MarshalClaimsMapping(mapping),
		}
	}
	if err := ValidateApplicationSettings(app, client); err != nil {
		return CreateAppResult{}, err
	}
	if app.Mode == storage.AppModeForwardAuth {
		if err := ValidateForwardAuthOrigin(s.issuer, app.LaunchURL); err != nil {
			return CreateAppResult{}, err
		}
	}

	created, err := s.store.CreateApplication(ctx, app, client, in.ActorID, in.ClientIP)
	if err != nil {
		return CreateAppResult{}, err
	}
	return CreateAppResult{
		Application:  created,
		OIDCClient:   client,
		ClientSecret: rawSecret,
	}, nil
}

func (s *Service) GetApplicationByID(ctx context.Context, id string) (storage.Application, error) {
	return s.store.GetApplicationByID(ctx, id)
}

func (s *Service) GetApplicationBySlug(ctx context.Context, slug string) (storage.Application, error) {
	return s.store.GetApplicationBySlug(ctx, slug)
}

func (s *Service) GetApplicationByClientID(ctx context.Context, clientID string) (storage.Application, storage.OIDCClient, error) {
	return s.store.GetApplicationByClientID(ctx, clientID)
}

func (s *Service) ListApplications(ctx context.Context) ([]storage.Application, error) {
	return s.store.ListApplications(ctx)
}

func (s *Service) ListOIDCClients(ctx context.Context) ([]storage.OIDCClient, error) {
	return s.store.ListOIDCClients(ctx)
}

func (s *Service) UpdateApplication(ctx context.Context, app storage.Application, client *storage.OIDCClient, actorID, clientIP string) error {
	app.Icon = strings.TrimSpace(app.Icon)
	if err := ValidateIconURL(app.Icon); err != nil {
		return err
	}
	if err := ValidateLaunchURL(app.LaunchURL); err != nil {
		return err
	}
	if app.AssurancePolicy == "" {
		app.AssurancePolicy = storage.AssuranceStandard
	}
	if err := ValidateApplicationSettings(app, client); err != nil {
		return err
	}
	if app.Mode == storage.AppModeForwardAuth {
		if err := ValidateForwardAuthOrigin(s.issuer, app.LaunchURL); err != nil {
			return err
		}
	}
	if client != nil {
		for _, uri := range client.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return fmt.Errorf("redirect_uri %q: %w", uri, err)
			}
		}
		for _, uri := range client.PostLogoutRedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return fmt.Errorf("post_logout_redirect_uri %q: %w", uri, err)
			}
		}
	}
	return s.store.UpdateApplication(ctx, app, client, actorID, clientIP)
}

func (s *Service) RotateClientSecret(ctx context.Context, clientID, actorID, clientIP string) (string, error) {
	app, client, err := s.store.GetApplicationByClientID(ctx, clientID)
	if err != nil {
		return "", err
	}
	raw, _, err := crypto.GenerateToken(32)
	if err != nil {
		return "", err
	}
	hash, err := crypto.HashPassword(raw, s.argonParams)
	if err != nil {
		return "", err
	}
	client.ClientSecretHash = hash
	if err := s.store.UpdateApplication(ctx, app, &client, actorID, clientIP); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Service) DeleteApplication(ctx context.Context, id, actorID, clientIP string) error {
	return s.store.DeleteApplication(ctx, id, actorID, clientIP)
}

func (s *Service) UpsertGrant(ctx context.Context, grant storage.ApplicationGrant, actorID, clientIP string) error {
	return s.store.UpsertApplicationGrant(ctx, grant, actorID, clientIP)
}

func (s *Service) DeleteGrant(ctx context.Context, id, actorID, clientIP string) error {
	return s.store.DeleteApplicationGrant(ctx, id, actorID, clientIP)
}

func (s *Service) ListGrants(ctx context.Context, applicationID string) ([]storage.ApplicationGrant, error) {
	return s.store.ListApplicationGrants(ctx, applicationID)
}

func (s *Service) CheckAccess(ctx context.Context, principalID, applicationID, authSource string) (storage.AccessCheckResult, error) {
	return s.store.CheckPrincipalApplicationAccess(ctx, principalID, applicationID, authSource)
}

func (s *Service) ListPortalApplications(ctx context.Context, principalID, authSource string) ([]storage.Application, error) {
	apps, err := s.store.ListAuthorizedApplications(ctx, principalID, authSource)
	if err != nil {
		return nil, err
	}
	var out []storage.Application
	for _, a := range apps {
		if a.ShowInPortal {
			out = append(out, a)
		}
	}
	return out, nil
}

// ValidateForwardAuthOrigin requires forward_auth applications to use an absolute
// http(s) launch URL on a different origin from the configured issuer so browser
// IdP session cookies are never sent to the protected application's host.
func ValidateForwardAuthOrigin(issuer, launchURL string) error {
	u, err := url.Parse(strings.TrimSpace(launchURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("forward_auth launch_url must be an absolute http(s) URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return errors.New("forward_auth launch_url scheme must be http or https")
	}
	iu, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || iu.Scheme == "" || iu.Host == "" {
		return errors.New("configured issuer is invalid")
	}
	if strings.EqualFold(u.Scheme+"://"+u.Host, iu.Scheme+"://"+iu.Host) {
		return errors.New("forward_auth launch_url must use a different origin from the issuer")
	}
	return nil
}

// ValidateLaunchURL restricts application launch_url values to empty, root-relative,
// or http(s) URLs with a host (preventing unsafe schemes such as javascript:).
func ValidateLaunchURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return errors.New("launch_url must be a root-relative path or http(s) URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return errors.New("launch_url scheme must be http or https")
	}
	return nil
}
