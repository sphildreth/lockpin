// SPDX-License-Identifier: Apache-2.0

package login

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
)

const (
	TxKindPortal             = "portal"
	TxKindOIDC               = "oidc"
	TxKindForwardAuth        = "forward_auth"
	TxKindForwardAuthHandoff = "forward_auth_handoff"

	ForwardAuthSourcePrefix = "forward_auth:"

	StepIdentify      = "identify"
	StepAuthenticate  = "authenticate"
	StepMFA           = "mfa"
	StepStepUpPasskey = "step_up_passkey"
	StepConsent       = "consent"
	StepComplete      = "complete"
)

var (
	// ErrInvalidCredentials is returned on wrong username/password (avoids user enumeration).
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrAccessDenied is returned when a principal lacks authorization for an application.
	ErrAccessDenied = errors.New("access denied")
	// ErrNoWebAuthnFactor is returned when passkey step-up is required but none are registered.
	ErrNoWebAuthnFactor = errors.New("no passkey registered for this account")
	// ErrNoMFAFactor is returned when MFA is required but no MFA factor is enrolled.
	ErrNoMFAFactor = errors.New("mfa enrollment required before accessing this application")
)

// TxPayload stores validated server-side request metadata inside pending_auth_transactions.
// Never accept arbitrary redirect URLs from the browser client.
type TxPayload struct {
	Kind                   string     `json:"kind"`
	ClientID               string     `json:"client_id,omitempty"`
	RedirectURI            string     `json:"redirect_uri,omitempty"`
	State                  string     `json:"state,omitempty"`
	Nonce                  string     `json:"nonce,omitempty"`
	Scopes                 []string   `json:"scopes,omitempty"`
	CodeChallenge          string     `json:"code_challenge,omitempty"`
	CodeChallengeMethod    string     `json:"code_challenge_method,omitempty"`
	Prompt                 string     `json:"prompt,omitempty"`
	ForwardURL             string     `json:"forward_url,omitempty"`
	ForwardAuthStateSHA256 string     `json:"forward_auth_state_sha256,omitempty"`
	AppDisplayName         string     `json:"app_display_name,omitempty"`
	AppIconURL             string     `json:"app_icon_url,omitempty"`
	PasswordAuthAt         *time.Time `json:"password_auth_at,omitempty"`
	MFAAuthAt              *time.Time `json:"mfa_auth_at,omitempty"`
	WebAuthnAuthAt         *time.Time `json:"webauthn_auth_at,omitempty"`
	CreatedAt              *time.Time `json:"created_at,omitempty"`
	MaxAge                 *int       `json:"max_age,omitempty"`
	PendingTOTPSecret      string     `json:"pending_totp_secret,omitempty"`
}

// TxState is the safe, non-sensitive state returned to the /login SPA.
type TxState struct {
	TxID           string   `json:"tx_id"`
	Kind           string   `json:"kind"`
	Step           string   `json:"step"`
	AllowedMethods []string `json:"allowed_methods"`
	AppDisplayName string   `json:"app_display_name,omitempty"`
	AppIconURL     string   `json:"app_icon_url,omitempty"`
	Username       string   `json:"username,omitempty"`
	RedirectTo     string   `json:"redirect_to,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// AuthResult reports the outcome of a login/MFA/enrollment step along with
// any newly issued or updated session cookie token.
type AuthResult struct {
	State           TxState
	SessionTokenRaw string
	Session         storage.BrowserSession
	Principal       storage.Principal
}

// Service drives LockPin's login, enrollment, step-up MFA, and session state machine.
type Service struct {
	store     storage.Provider
	dir       *directory.Service
	access    *access.Service
	passwords *methods.PasswordVerifier
	totp      *methods.TOTPService
	webauthn  *methods.WebAuthnService
	cfg       *config.Config

	dummyOnce sync.Once
	dummyHash string
}

func (s *Service) burnDummyPassword(password string) {
	s.dummyOnce.Do(func() {
		if h, err := s.passwords.Hash("lockpin-dummy-timing-equalizer"); err == nil {
			s.dummyHash = h
		}
	})
	if s.dummyHash != "" {
		_, _ = crypto.VerifyPassword(password, s.dummyHash)
	}
}

// NewService constructs a login Service.
func NewService(
	store storage.Provider,
	dir *directory.Service,
	acc *access.Service,
	passwords *methods.PasswordVerifier,
	totpSvc *methods.TOTPService,
	webauthnSvc *methods.WebAuthnService,
	cfg *config.Config,
) *Service {
	return &Service{
		store:     store,
		dir:       dir,
		access:    acc,
		passwords: passwords,
		totp:      totpSvc,
		webauthn:  webauthnSvc,
		cfg:       cfg,
	}
}

// StartTransaction creates a server-side pending_auth_transactions row bound to an opaque token.
func (s *Service) StartTransaction(ctx context.Context, applicationID string, payload TxPayload, now time.Time) (rawTxRef string, tx storage.PendingAuthTransaction, err error) {
	rawTxRef, refHash, err := crypto.GenerateToken(32)
	if err != nil {
		return "", storage.PendingAuthTransaction{}, err
	}
	if payload.Kind == "" {
		payload.Kind = TxKindPortal
	}
	payloadJSON, _ := json.Marshal(payload)
	tx = storage.PendingAuthTransaction{
		ID:             crypto.NewUUIDv7(),
		TxRefSHA256:    refHash,
		ApplicationID:  applicationID,
		OIDCParamsJSON: string(payloadJSON),
		CompletedAMR:   []string{},
		ExpiresAt:      now.UTC().Truncate(time.Microsecond).Add(10 * time.Minute),
	}
	if err := s.store.CreatePendingTx(ctx, tx); err != nil {
		return "", storage.PendingAuthTransaction{}, err
	}
	return rawTxRef, tx, nil
}

// InspectTransaction determines the next authentication step for the SPA.
func (s *Service) InspectTransaction(ctx context.Context, rawTxRef string, activeSess *storage.BrowserSession, now time.Time) (TxState, error) {
	tx, payload, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return TxState{}, err
	}
	st := TxState{
		TxID:           tx.ID,
		Kind:           payload.Kind,
		AppDisplayName: payload.AppDisplayName,
		AppIconURL:     payload.AppIconURL,
	}
	if tx.ApplicationID != "" && (st.AppDisplayName == "" || st.AppIconURL == "") {
		if app, err := s.access.GetApplicationByID(ctx, tx.ApplicationID); err == nil {
			if st.AppDisplayName == "" {
				st.AppDisplayName = app.DisplayName
			}
			if st.AppIconURL == "" {
				st.AppIconURL = app.Icon
			}
		}
	}

	// If a principal already completed first factor in this tx, evaluate MFA/step-up.
	if tx.AuthenticatedPrincipalID != "" {
		p, err := s.dir.GetPrincipal(ctx, tx.AuthenticatedPrincipalID)
		if err != nil {
			return TxState{}, err
		}
		st.Username = p.Username
		if activeSess != nil && activeSess.SubjectPrincipalID != p.ID {
			activeSess = nil
		}
		return s.evaluateNextStep(ctx, tx, payload, p, activeSess, now)
	}

	// If user has an active browser session, check if it already satisfies this transaction.
	if activeSess != nil && payload.Prompt != "login" {
		p, err := s.dir.GetPrincipal(ctx, activeSess.SubjectPrincipalID)
		if err == nil && p.Status == storage.PrincipalStatusActive {
			st.Username = p.Username
			next, err := s.evaluateNextStep(ctx, tx, payload, p, activeSess, now)
			if err != nil {
				return TxState{}, err
			}
			// Persist the validated session principal so subsequent step-up TOTP/recovery
			// verification can resolve the principal from the pending transaction.
			if next.Step == StepMFA || next.Step == StepStepUpPasskey {
				tx.AuthenticatedPrincipalID = p.ID
				tx.CompletedAMR = mergeAMR(tx.CompletedAMR, activeSess.AMR)
				if activeSess.LastPasswordAt != nil {
					payload.PasswordAuthAt = activeSess.LastPasswordAt
				}
				if b, mErr := json.Marshal(payload); mErr == nil {
					tx.OIDCParamsJSON = string(b)
				}
				if err := s.store.UpdatePendingTx(ctx, tx); err != nil {
					return TxState{}, err
				}
			}
			return next, nil
		}
	}

	st.Step = StepIdentify
	st.AllowedMethods = []string{"password"}
	if s.webauthn != nil {
		st.AllowedMethods = append(st.AllowedMethods, "passkey")
	}
	return st, nil
}

func (s *Service) evaluateNextStep(ctx context.Context, tx storage.PendingAuthTransaction, payload TxPayload, p storage.Principal, sess *storage.BrowserSession, now time.Time) (TxState, error) {
	st := TxState{
		TxID:           tx.ID,
		Kind:           payload.Kind,
		AppDisplayName: payload.AppDisplayName,
		AppIconURL:     payload.AppIconURL,
		Username:       p.Username,
	}
	if tx.ApplicationID != "" {
		app, err := s.access.GetApplicationByID(ctx, tx.ApplicationID)
		if err != nil {
			return TxState{}, err
		}
		st.AppDisplayName = app.DisplayName
		st.AppIconURL = app.Icon
		res, err := s.access.CheckAccess(ctx, p.ID, app.ID, "local")
		if err != nil {
			return TxState{}, err
		}
		if !res.Allowed {
			return TxState{}, fmt.Errorf("%w: %s", ErrAccessDenied, res.Reason)
		}
		if sess != nil {
			assur := access.EvaluateAssurance(app, *sess, now)
			if !assur.Satisfied {
				st.Reason = assur.Reason
				if assur.RequiredStep == StepStepUpPasskey {
					creds, _ := s.listWebAuthn(ctx, p.ID)
					if len(creds) == 0 {
						return TxState{}, ErrNoWebAuthnFactor
					}
					st.Step = StepStepUpPasskey
					st.AllowedMethods = []string{"passkey"}
					return st, nil
				}
				if assur.RequiredStep == StepMFA {
					st.Step = StepMFA
					methodsList, err := s.mfaMethodsFor(ctx, p.ID)
					if err != nil {
						return TxState{}, err
					}
					st.AllowedMethods = methodsList
					if len(st.AllowedMethods) == 0 {
						return TxState{}, ErrNoMFAFactor
					}
					return st, nil
				}
				st.Step = StepIdentify
				st.AllowedMethods = []string{"password", "passkey"}
				return st, nil
			}
		}
	}

	st.Step = StepComplete
	if payload.Kind == TxKindForwardAuth && payload.ForwardURL != "" {
		if sess == nil {
			st.Step = StepIdentify
			st.AllowedMethods = []string{"password", "passkey"}
			return st, nil
		}
		redirectTo, err := s.buildCompletionRedirect(ctx, tx, payload, p, sess.AMR, sess.LastPasswordAt, sess.LastMFAAt, sess.LastWebAuthnAt, now)
		if err != nil {
			return TxState{}, err
		}
		st.RedirectTo = redirectTo
		return st, nil
	}
	st.RedirectTo = s.completionRedirect(payload, tx.ID)
	return st, nil
}

func (s *Service) completionRedirect(payload TxPayload, txID string) string {
	switch payload.Kind {
	case TxKindOIDC:
		return "/oidc/authorize/resume?tx=" + txID
	case TxKindForwardAuth:
		if payload.ForwardURL != "" {
			return payload.ForwardURL
		}
		return "/account"
	default:
		return "/account"
	}
}

// buildCompletionRedirect returns the redirect URL for a completed auth flow.
// For Forward Auth apps (both cross-host and same-origin), it creates a single-use,
// 60-second handoff token bound to the application so host-only cookies remain
// isolated and the full IdP session cookie is never used for upstream apps.
func (s *Service) buildCompletionRedirect(ctx context.Context, tx storage.PendingAuthTransaction, payload TxPayload, p storage.Principal, amr []string, lastPwd, lastMFA, lastWebAuthn *time.Time, now time.Time) (string, error) {
	if payload.Kind != TxKindForwardAuth || payload.ForwardURL == "" {
		return s.completionRedirect(payload, tx.ID), nil
	}
	target, err := url.Parse(payload.ForwardURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return s.completionRedirect(payload, tx.ID), nil
	}
	rawHandoff, handoffHash, err := crypto.GenerateToken(32)
	if err != nil {
		return "", err
	}
	handoffPayload := TxPayload{
		Kind:                   TxKindForwardAuthHandoff,
		ForwardURL:             payload.ForwardURL,
		ForwardAuthStateSHA256: payload.ForwardAuthStateSHA256,
		AppDisplayName:         payload.AppDisplayName,
		AppIconURL:             payload.AppIconURL,
		PasswordAuthAt:         lastPwd,
		MFAAuthAt:              lastMFA,
		WebAuthnAuthAt:         lastWebAuthn,
	}
	rawParams, _ := json.Marshal(handoffPayload)
	handoffTx := storage.PendingAuthTransaction{
		ID:                       crypto.NewUUIDv7(),
		TxRefSHA256:              handoffHash,
		ApplicationID:            tx.ApplicationID,
		OIDCParamsJSON:           string(rawParams),
		AuthenticatedPrincipalID: p.ID,
		CompletedAMR:             amr,
		ExpiresAt:                now.Add(60 * time.Second),
	}
	if err := s.store.CreatePendingTx(ctx, handoffTx); err != nil {
		return "", err
	}
	q := target.Query()
	q.Set("__lockpin_fa", rawHandoff)
	target.RawQuery = q.Encode()
	return target.String(), nil
}

func (s *Service) mfaMethodsFor(ctx context.Context, principalID string) ([]string, error) {
	var out []string
	if s.webauthn != nil {
		creds, err := s.webauthn.ListCredentials(ctx, principalID)
		if err != nil {
			return nil, fmt.Errorf("list webauthn credentials: %w", err)
		}
		if len(creds) > 0 {
			out = append(out, "passkey")
		}
	}
	if s.totp != nil {
		ok, err := s.totp.IsEnrolled(ctx, principalID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return nil, fmt.Errorf("check totp enrollment: %w", err)
		}
		if ok {
			out = append(out, "totp", "recovery_code")
		}
	}
	return out, nil
}

func (s *Service) listWebAuthn(ctx context.Context, principalID string) ([]storage.WebAuthnCredential, error) {
	if s.webauthn == nil {
		return nil, nil
	}
	return s.webauthn.ListCredentials(ctx, principalID)
}

// AuthenticatePassword verifies username + Argon2id password, enforces personas_enabled
// and disabled status, and advances the transaction (to MFA step or session completion).
func (s *Service) AuthenticatePassword(ctx context.Context, rawTxRef, username, password, clientIP, userAgent string, now time.Time) (AuthResult, error) {
	now = now.UTC().Truncate(time.Microsecond)
	tx, payload, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return AuthResult{}, err
	}

	p, err := s.dir.GetPrincipalByUsername(ctx, username)
	if err != nil {
		s.burnDummyPassword(password)
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.password_failed",
			IPAddr: clientIP, Outcome: storage.AuditOutcomeDenied, ReasonCode: "unknown_user",
			MetadataJSON: "{}",
		})
		return AuthResult{}, ErrInvalidCredentials
	}
	if p.Kind == storage.PrincipalKindSynthetic && !s.cfg.Security.PersonasEnabled {
		s.burnDummyPassword(password)
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.password_failed",
			SubjectPrincipalID: p.ID, IPAddr: clientIP, Outcome: storage.AuditOutcomeDenied,
			ReasonCode: "personas_disabled", MetadataJSON: "{}",
		})
		return AuthResult{}, ErrInvalidCredentials
	}
	if p.Status != storage.PrincipalStatusActive {
		s.burnDummyPassword(password)
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.password_failed",
			SubjectPrincipalID: p.ID, IPAddr: clientIP, Outcome: storage.AuditOutcomeDenied,
			ReasonCode: "principal_disabled", MetadataJSON: "{}",
		})
		return AuthResult{}, storage.ErrPrincipalDisabled
	}

	ok, err := s.passwords.Verify(ctx, p.ID, password)
	if err != nil || !ok {
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.password_failed",
			ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, IPAddr: clientIP,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: "bad_password", MetadataJSON: "{}",
		})
		return AuthResult{}, ErrInvalidCredentials
	}

	// Determine whether a second factor is required (user enrolled MFA or app policy).
	mfaMethods, err := s.mfaMethodsFor(ctx, p.ID)
	if err != nil {
		return AuthResult{}, err
	}
	tx.AuthenticatedPrincipalID = p.ID
	tx.CompletedAMR = appendUnique(tx.CompletedAMR, "pwd")
	pwdAt := now
	payload.PasswordAuthAt = &pwdAt
	if b, mErr := json.Marshal(payload); mErr == nil {
		tx.OIDCParamsJSON = string(b)
	}
	if err := s.store.UpdatePendingTx(ctx, tx); err != nil {
		return AuthResult{}, err
	}

	if len(mfaMethods) > 0 {
		// Check if app explicitly demands passkey-only.
		step := StepMFA
		allowed := mfaMethods
		if tx.ApplicationID != "" {
			app, err := s.access.GetApplicationByID(ctx, tx.ApplicationID)
			if err != nil {
				return AuthResult{}, err
			}
			if app.AssurancePolicy == storage.AssurancePasskeyRequired {
				creds, err := s.listWebAuthn(ctx, p.ID)
				if err != nil {
					return AuthResult{}, err
				}
				if len(creds) == 0 {
					return AuthResult{}, ErrNoWebAuthnFactor
				}
				step = StepStepUpPasskey
				allowed = []string{"passkey"}
			}
		}
		return AuthResult{
			State: TxState{
				TxID:           tx.ID,
				Kind:           payload.Kind,
				Step:           step,
				AllowedMethods: allowed,
				AppDisplayName: payload.AppDisplayName,
				AppIconURL:     payload.AppIconURL,
				Username:       p.Username,
			},
			Principal: p,
		}, nil
	}

	// No MFA enrolled: check if target app mandates MFA/passkey.
	if tx.ApplicationID != "" {
		app, err := s.access.GetApplicationByID(ctx, tx.ApplicationID)
		if err != nil {
			return AuthResult{}, err
		}
		if app.AssurancePolicy == storage.AssurancePasskeyRequired {
			return AuthResult{}, ErrNoWebAuthnFactor
		}
		if app.AssurancePolicy == storage.AssuranceMFARequired {
			return AuthResult{}, ErrNoMFAFactor
		}
	}

	return s.completeAuth(ctx, tx, payload, p, tx.CompletedAMR, &now, nil, nil, clientIP, userAgent, now)
}

// VerifyTOTP completes MFA using an RFC 6238 code.
func (s *Service) VerifyTOTP(ctx context.Context, rawTxRef, code, clientIP, userAgent string, now time.Time) (AuthResult, error) {
	now = now.UTC().Truncate(time.Microsecond)
	tx, payload, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return AuthResult{}, err
	}
	if tx.AuthenticatedPrincipalID == "" {
		return AuthResult{}, ErrInvalidCredentials
	}
	p, err := s.dir.GetPrincipal(ctx, tx.AuthenticatedPrincipalID)
	if err != nil {
		return AuthResult{}, err
	}
	if p.Status != storage.PrincipalStatusActive {
		return AuthResult{}, storage.ErrPrincipalDisabled
	}
	ok, err := s.totp.VerifyCode(ctx, p.ID, code)
	if err != nil || !ok {
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.totp_failed",
			ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, IPAddr: clientIP,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: "bad_totp", MetadataJSON: "{}",
		})
		return AuthResult{}, methods.ErrInvalidTOTPCode
	}
	amr := appendUnique(tx.CompletedAMR, "otp")
	var lastPwd *time.Time
	if contains(amr, "pwd") {
		if payload.PasswordAuthAt != nil {
			t := *payload.PasswordAuthAt
			lastPwd = &t
		} else {
			lastPwd = &now
		}
	}
	return s.completeAuth(ctx, tx, payload, p, amr, lastPwd, &now, nil, clientIP, userAgent, now)
}

// VerifyRecoveryCode completes MFA using a single-use recovery code.
func (s *Service) VerifyRecoveryCode(ctx context.Context, rawTxRef, code, clientIP, userAgent string, now time.Time) (AuthResult, error) {
	now = now.UTC().Truncate(time.Microsecond)
	tx, payload, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return AuthResult{}, err
	}
	if tx.AuthenticatedPrincipalID == "" {
		return AuthResult{}, ErrInvalidCredentials
	}
	p, err := s.dir.GetPrincipal(ctx, tx.AuthenticatedPrincipalID)
	if err != nil {
		return AuthResult{}, err
	}
	if p.Status != storage.PrincipalStatusActive {
		return AuthResult{}, storage.ErrPrincipalDisabled
	}
	if err := s.totp.VerifyAndConsumeRecoveryCode(ctx, p.ID, code, now, clientIP); err != nil {
		return AuthResult{}, err
	}
	amr := appendUnique(tx.CompletedAMR, "recovery")
	var lastPwd *time.Time
	if contains(amr, "pwd") {
		if payload.PasswordAuthAt != nil {
			t := *payload.PasswordAuthAt
			lastPwd = &t
		} else {
			lastPwd = &now
		}
	}
	return s.completeAuth(ctx, tx, payload, p, amr, lastPwd, &now, nil, clientIP, userAgent, now)
}

// BeginWebAuthnLogin initiates either a discoverable passkey assertion or a 2FA/step-up assertion.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, rawTxRef string, activeSess *storage.BrowserSession, now time.Time) (any, error) {
	if s.webauthn == nil {
		return nil, ErrNoWebAuthnFactor
	}
	tx, _, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return nil, err
	}
	requireUV := activeSess != nil
	if !requireUV && tx.ApplicationID != "" {
		if app, aErr := s.access.GetApplicationByID(ctx, tx.ApplicationID); aErr == nil && app.AssurancePolicy == storage.AssurancePasskeyRequired {
			requireUV = true
		}
	}
	pid := tx.AuthenticatedPrincipalID
	if pid == "" && activeSess != nil {
		pid = activeSess.SubjectPrincipalID
	}
	if pid != "" {
		p, err := s.dir.GetPrincipal(ctx, pid)
		if err != nil {
			return nil, err
		}
		assertion, sessJSON, err := s.webauthn.BeginLoginWithOptions(ctx, p, requireUV)
		if err != nil {
			return nil, err
		}
		tx.AuthenticatedPrincipalID = p.ID
		tx.WebAuthnSessionJSON = sessJSON
		if err := s.store.UpdatePendingTx(ctx, tx); err != nil {
			return nil, err
		}
		return assertion, nil
	}
	assertion, sessJSON, err := s.webauthn.BeginDiscoverableLoginWithOptions(requireUV)
	if err != nil {
		return nil, err
	}
	tx.WebAuthnSessionJSON = sessJSON
	if err := s.store.UpdatePendingTx(ctx, tx); err != nil {
		return nil, err
	}
	return assertion, nil
}

// FinishWebAuthnLogin completes a WebAuthn assertion (discoverable, 2FA, or step-up).
func (s *Service) FinishWebAuthnLogin(ctx context.Context, rawTxRef string, r *http.Request, activeSess *storage.BrowserSession, clientIP, userAgent string, now time.Time) (AuthResult, error) {
	if s.webauthn == nil {
		return AuthResult{}, ErrNoWebAuthnFactor
	}
	now = now.UTC().Truncate(time.Microsecond)
	tx, payload, err := s.loadTx(ctx, rawTxRef, now)
	if err != nil {
		return AuthResult{}, err
	}
	var p storage.Principal
	var cred storage.WebAuthnCredential
	var userVerified bool
	if tx.AuthenticatedPrincipalID != "" {
		p, err = s.dir.GetPrincipal(ctx, tx.AuthenticatedPrincipalID)
		if err != nil {
			return AuthResult{}, err
		}
		if cred, userVerified, err = s.webauthn.FinishLogin(ctx, p, tx.WebAuthnSessionJSON, r); err != nil {
			return AuthResult{}, err
		}
	} else {
		p, cred, userVerified, err = s.webauthn.FinishDiscoverableLogin(ctx, tx.WebAuthnSessionJSON, r)
		if err != nil {
			return AuthResult{}, err
		}
	}
	if p.Kind == storage.PrincipalKindSynthetic && !s.cfg.Security.PersonasEnabled {
		return AuthResult{}, directory.ErrPersonasDisabled
	}
	if p.Status != storage.PrincipalStatusActive {
		return AuthResult{}, storage.ErrPrincipalDisabled
	}

	amr := make([]string, 0, len(tx.CompletedAMR)+3)
	for _, a := range tx.CompletedAMR {
		if a != "be0" && a != "be1" {
			amr = append(amr, a)
		}
	}
	if cred.BackupEligible {
		amr = appendUnique(amr, "swk")
		amr = appendUnique(amr, "be1")
	} else {
		amr = appendUnique(amr, "hwk")
		amr = appendUnique(amr, "be0")
	}
	if userVerified {
		amr = appendUnique(amr, "user")
	}
	if tx.ApplicationID != "" && !userVerified {
		if app, aErr := s.access.GetApplicationByID(ctx, tx.ApplicationID); aErr == nil && app.AssurancePolicy == storage.AssurancePasskeyRequired {
			return AuthResult{}, methods.ErrUserVerificationRequired
		}
	}
	var lastPwd *time.Time
	var lastMFA *time.Time
	if userVerified {
		lastMFA = &now
	}
	if activeSess != nil && activeSess.SubjectPrincipalID == p.ID {
		// Step-up on an existing session rotates the session token to prevent session fixation.
		updatedSess := *activeSess
		cleaned := make([]string, 0, len(updatedSess.AMR))
		for _, a := range updatedSess.AMR {
			if a != "be0" && a != "be1" {
				cleaned = append(cleaned, a)
			}
		}
		updatedSess.AMR = mergeAMR(cleaned, amr)
		if userVerified {
			updatedSess.LastMFAAt = &now
		}
		updatedSess.LastWebAuthnAt = &now
		updatedSess.LastSeenAt = now
		newRaw, newSess, err := s.RotateSession(ctx, updatedSess, clientIP, userAgent, now)
		if err != nil {
			return AuthResult{}, err
		}
		// Keep OIDC transactions pending until HandleAuthorizeResume consumes them.
		if payload.Kind != TxKindOIDC {
			if err := s.store.ConsumePendingTx(ctx, tx.ID, now); err != nil {
				return AuthResult{}, err
			}
		}
		redirectTo, err := s.buildCompletionRedirect(ctx, tx, payload, p, newSess.AMR, newSess.LastPasswordAt, newSess.LastMFAAt, newSess.LastWebAuthnAt, now)
		if err != nil {
			return AuthResult{}, err
		}
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.webauthn_step_up",
			ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, ApplicationID: tx.ApplicationID,
			IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
		})
		return AuthResult{
			State: TxState{
				TxID:           tx.ID,
				Kind:           payload.Kind,
				Step:           StepComplete,
				AppDisplayName: payload.AppDisplayName,
				AppIconURL:     payload.AppIconURL,
				Username:       p.Username,
				RedirectTo:     redirectTo,
			},
			SessionTokenRaw: newRaw,
			Session:         newSess,
			Principal:       p,
		}, nil
	}
	if contains(amr, "pwd") {
		lastPwd = payload.PasswordAuthAt
		if lastPwd == nil {
			lastPwd = &now
		}
	}
	return s.completeAuth(ctx, tx, payload, p, amr, lastPwd, lastMFA, &now, clientIP, userAgent, now)
}

// EnrollWithInvitation consumes a single-use invitation token atomically, creates the
// principal (or activates a pre-bound one), and starts a browser session.
func (s *Service) EnrollWithInvitation(ctx context.Context, rawToken, username, displayName, email, password, clientIP, userAgent string, makeAdmin bool, now time.Time) (AuthResult, error) {
	now = now.UTC().Truncate(time.Microsecond)
	if err := directory.ValidateUsername(username); err != nil {
		return AuthResult{}, err
	}
	pwHash, err := s.passwords.Hash(password)
	if err != nil {
		return AuthResult{}, err
	}
	tokHash := crypto.HashTokenSHA256(strings.TrimSpace(rawToken))
	res, err := s.store.ConsumeInvitation(ctx, storage.ConsumeInvitationParams{
		TokenSHA256: tokHash,
		Now:         now,
		Principal: &storage.Principal{
			ID:          crypto.NewUUIDv7(),
			Kind:        storage.PrincipalKindHuman,
			Username:    strings.TrimSpace(username),
			DisplayName: strings.TrimSpace(displayName),
			Email:       strings.TrimSpace(email),
			Status:      storage.PrincipalStatusActive,
		},
		PasswordHash:    pwHash,
		MakeSystemAdmin: makeAdmin,
		ClientIP:        clientIP,
	})
	if err != nil {
		return AuthResult{}, err
	}
	rawSess, sess, err := s.CreateSession(ctx, res.Principal.ID, "local", []string{"pwd"}, &now, nil, nil, clientIP, userAgent, now)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{
		State:           TxState{Step: StepComplete, Username: res.Principal.Username, RedirectTo: "/account/security"},
		SessionTokenRaw: rawSess,
		Session:         sess,
		Principal:       res.Principal,
	}, nil
}

func (s *Service) completeAuth(ctx context.Context, tx storage.PendingAuthTransaction, payload TxPayload, p storage.Principal, amr []string, lastPwd, lastMFA, lastWebAuthn *time.Time, clientIP, userAgent string, now time.Time) (AuthResult, error) {
	if tx.ApplicationID != "" {
		res, err := s.access.CheckAccess(ctx, p.ID, tx.ApplicationID, "local")
		if err != nil {
			return AuthResult{}, err
		}
		if !res.Allowed {
			_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
				ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.app_denied",
				ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, ApplicationID: tx.ApplicationID,
				IPAddr: clientIP, Outcome: storage.AuditOutcomeDenied, ReasonCode: res.Reason, MetadataJSON: "{}",
			})
			return AuthResult{}, fmt.Errorf("%w: %s", ErrAccessDenied, res.Reason)
		}
	}
	rawSess, sess, err := s.CreateSession(ctx, p.ID, "local", amr, lastPwd, lastMFA, lastWebAuthn, clientIP, userAgent, now)
	if err != nil {
		return AuthResult{}, err
	}
	// Keep OIDC transactions pending until HandleAuthorizeResume consumes them.
	if payload.Kind != TxKindOIDC {
		if err := s.store.ConsumePendingTx(ctx, tx.ID, now); err != nil {
			return AuthResult{}, err
		}
	}
	redirectTo, err := s.buildCompletionRedirect(ctx, tx, payload, p, amr, lastPwd, lastMFA, lastWebAuthn, now)
	if err != nil {
		return AuthResult{}, err
	}
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "auth.login_succeeded",
		ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, ApplicationID: tx.ApplicationID,
		IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	})
	return AuthResult{
		State: TxState{
			TxID:           tx.ID,
			Kind:           payload.Kind,
			Step:           StepComplete,
			AppDisplayName: payload.AppDisplayName,
			AppIconURL:     payload.AppIconURL,
			Username:       p.Username,
			RedirectTo:     redirectTo,
		},
		SessionTokenRaw: rawSess,
		Session:         sess,
		Principal:       p,
	}, nil
}

// CreateSession persists a new browser session with actor == subject in v1.
func (s *Service) CreateSession(ctx context.Context, principalID, authSource string, amr []string, lastPwd, lastMFA, lastWebAuthn *time.Time, clientIP, userAgent string, now time.Time) (string, storage.BrowserSession, error) {
	raw, hash, err := crypto.GenerateToken(32)
	if err != nil {
		return "", storage.BrowserSession{}, err
	}
	sess := storage.BrowserSession{
		ID:                 crypto.NewUUIDv7(),
		TokenSHA256:        hash,
		SubjectPrincipalID: principalID,
		ActorPrincipalID:   principalID, // v1 invariant: actor == subject
		AuthSource:         authSource,
		AMR:                amr,
		LastPasswordAt:     lastPwd,
		LastMFAAt:          lastMFA,
		LastWebAuthnAt:     lastWebAuthn,
		LastSeenAt:         now,
		CreatedAt:          now,
		ExpiresAt:          now.Add(s.cfg.Security.SessionMaxLifetime.Std()),
		IPAddr:             clientIP,
		UserAgent:          userAgent,
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return "", storage.BrowserSession{}, err
	}
	return raw, sess, nil
}

func (s *Service) newRotatedSession(old storage.BrowserSession, clientIP, userAgent string, now time.Time) (string, storage.BrowserSession, error) {
	now = now.UTC().Truncate(time.Microsecond)
	createdAt := old.CreatedAt.UTC().Truncate(time.Microsecond)
	if old.CreatedAt.IsZero() {
		createdAt = now
	}
	maxLifetime := s.cfg.Security.SessionMaxLifetime.Std()
	maxExp := createdAt.Add(maxLifetime)
	if !maxExp.After(now) {
		return "", storage.BrowserSession{}, storage.ErrNotFound
	}
	exp := now.Add(maxLifetime)
	if exp.After(maxExp) {
		exp = maxExp
	}
	raw, hash, err := crypto.GenerateToken(32)
	if err != nil {
		return "", storage.BrowserSession{}, err
	}
	actorID := old.SubjectPrincipalID
	if old.ActorPrincipalID != "" && old.ActorPrincipalID != old.SubjectPrincipalID {
		actorID = old.ActorPrincipalID
	}
	newSess := storage.BrowserSession{
		ID:                 crypto.NewUUIDv7(),
		TokenSHA256:        hash,
		SubjectPrincipalID: old.SubjectPrincipalID,
		ActorPrincipalID:   actorID,
		AuthSource:         old.AuthSource,
		AMR:                append([]string(nil), old.AMR...),
		LastPasswordAt:     old.LastPasswordAt,
		LastMFAAt:          old.LastMFAAt,
		LastWebAuthnAt:     old.LastWebAuthnAt,
		LastSeenAt:         now,
		CreatedAt:          createdAt,
		ExpiresAt:          exp,
		IPAddr:             clientIP,
		UserAgent:          userAgent,
	}
	return raw, newSess, nil
}

// RotateSession mints a new session ID and bearer token carrying forward the
// session's identity and assurance state, and atomically revokes the previous session.
func (s *Service) RotateSession(ctx context.Context, old storage.BrowserSession, clientIP, userAgent string, now time.Time) (string, storage.BrowserSession, error) {
	now = now.UTC().Truncate(time.Microsecond)
	raw, newSess, err := s.newRotatedSession(old, clientIP, userAgent, now)
	if err != nil {
		return "", storage.BrowserSession{}, err
	}
	if err := s.store.RotateSession(ctx, old.ID, newSess, now); err != nil {
		return "", storage.BrowserSession{}, err
	}
	return raw, newSess, nil
}

// ChangePassword atomically updates the principal's password credential (hash
// must already be computed via Argon2id outside any transaction), rotates the
// caller's browser session, revokes all other browser sessions, and revokes all
// active OIDC refresh grants.
func (s *Service) ChangePassword(ctx context.Context, old storage.BrowserSession, argon2Hash, actorID, clientIP, userAgent string, now time.Time) (string, storage.BrowserSession, error) {
	now = now.UTC().Truncate(time.Microsecond)
	raw, newSess, err := s.newRotatedSession(old, clientIP, userAgent, now)
	if err != nil {
		return "", storage.BrowserSession{}, err
	}
	if err := s.store.ChangePasswordAndRevokeAccess(ctx, storage.ChangePasswordParams{
		PrincipalID: old.SubjectPrincipalID,
		Argon2Hash:  argon2Hash,
		NewSession:  newSess,
		Now:         now,
		ActorID:     actorID,
		ClientIP:    clientIP,
	}); err != nil {
		return "", storage.BrowserSession{}, err
	}
	return raw, newSess, nil
}

// ValidateSession resolves a raw IdP browser session cookie token and enforces idle & disabled checks.
// App-scoped Forward Auth sessions (auth_source = "forward_auth:<appID>") are strictly rejected.
func (s *Service) ValidateSession(ctx context.Context, rawToken string, now time.Time) (storage.BrowserSession, storage.Principal, error) {
	if rawToken == "" {
		return storage.BrowserSession{}, storage.Principal{}, storage.ErrNotFound
	}
	sess, err := s.store.GetSessionByTokenHash(ctx, crypto.HashTokenSHA256(rawToken), now)
	if err != nil {
		return storage.BrowserSession{}, storage.Principal{}, err
	}
	if strings.HasPrefix(sess.AuthSource, ForwardAuthSourcePrefix) {
		return storage.BrowserSession{}, storage.Principal{}, storage.ErrNotFound
	}
	return s.finishValidateSession(ctx, sess, now)
}

// ValidateForwardAuthSession validates a Forward Auth session scoped strictly
// to appID, returning the effective auth source ("local"). Full IdP sessions
// are rejected so the IdP session cookie is never accepted for protected apps.
func (s *Service) ValidateForwardAuthSession(ctx context.Context, rawToken, appID string, now time.Time) (storage.BrowserSession, storage.Principal, string, error) {
	if rawToken == "" {
		return storage.BrowserSession{}, storage.Principal{}, "", storage.ErrNotFound
	}
	sess, err := s.store.GetSessionByTokenHash(ctx, crypto.HashTokenSHA256(rawToken), now)
	if err != nil {
		return storage.BrowserSession{}, storage.Principal{}, "", err
	}
	if sess.AuthSource != ForwardAuthSourcePrefix+appID {
		return storage.BrowserSession{}, storage.Principal{}, "", storage.ErrNotFound
	}
	sess, p, err := s.finishValidateSession(ctx, sess, now)
	if err != nil {
		return storage.BrowserSession{}, storage.Principal{}, "", err
	}
	return sess, p, "local", nil
}

func (s *Service) finishValidateSession(ctx context.Context, sess storage.BrowserSession, now time.Time) (storage.BrowserSession, storage.Principal, error) {
	p, err := s.dir.GetPrincipal(ctx, sess.SubjectPrincipalID)
	if err != nil {
		return storage.BrowserSession{}, storage.Principal{}, err
	}
	if p.Status != storage.PrincipalStatusActive {
		return storage.BrowserSession{}, storage.Principal{}, storage.ErrPrincipalDisabled
	}
	if idle := s.cfg.Security.SessionIdleTimeout.Std(); idle > 0 && now.Sub(sess.LastSeenAt) > idle {
		return storage.BrowserSession{}, storage.Principal{}, storage.ErrNotFound
	}
	// Slide LastSeenAt on active use (throttled to avoid writing on every request).
	if now.Sub(sess.LastSeenAt) >= time.Minute {
		sess.LastSeenAt = now
		_ = s.store.UpdateSessionActivity(ctx, sess)
	}
	return sess, p, nil
}

func (s *Service) RevokeSession(ctx context.Context, id string, now time.Time) error {
	return s.store.RevokeSession(ctx, id, now)
}

func (s *Service) RevokeAllSessions(ctx context.Context, principalID string, now time.Time) error {
	return s.store.RevokeAllPrincipalSessions(ctx, principalID, now)
}

func (s *Service) ListSessions(ctx context.Context, principalID string, now time.Time) ([]storage.BrowserSession, error) {
	return s.store.ListPrincipalSessions(ctx, principalID, now)
}

func (s *Service) loadTx(ctx context.Context, rawTxRef string, now time.Time) (storage.PendingAuthTransaction, TxPayload, error) {
	if rawTxRef == "" {
		return storage.PendingAuthTransaction{}, TxPayload{}, storage.ErrNotFound
	}
	tx, err := s.store.GetPendingTxByRefHash(ctx, crypto.HashTokenSHA256(rawTxRef), now)
	if err != nil {
		return storage.PendingAuthTransaction{}, TxPayload{}, err
	}
	var payload TxPayload
	if tx.OIDCParamsJSON != "" {
		_ = json.Unmarshal([]byte(tx.OIDCParamsJSON), &payload)
	}
	return tx, payload, nil
}

func contains(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func appendUnique(list []string, item string) []string {
	if contains(list, item) {
		return list
	}
	return append(list, item)
}

func mergeAMR(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, v := range b {
		out = appendUnique(out, v)
	}
	return out
}
