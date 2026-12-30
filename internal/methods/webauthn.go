// SPDX-License-Identifier: Apache-2.0

package methods

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

// ErrAuthenticatorCloned is returned when WebAuthn sign_count indicates a cloned key.
var ErrAuthenticatorCloned = errors.New("authenticator clone warning detected")

// ErrUserVerificationRequired is returned when an authenticator did not perform
// required user verification (UV=0).
var ErrUserVerificationRequired = errors.New("authenticator user verification (UV) is required")

// WebAuthnStore is the narrow persistence contract for WebAuthn credentials.
type WebAuthnStore interface {
	AddWebAuthnCredential(ctx context.Context, cred storage.WebAuthnCredential, actorID, clientIP string) error
	ListWebAuthnCredentials(ctx context.Context, principalID string) ([]storage.WebAuthnCredential, error)
	GetWebAuthnCredentialByCredID(ctx context.Context, credID []byte) (storage.WebAuthnCredential, error)
	UpdateWebAuthnSignCount(ctx context.Context, id string, expectedOldCount, newCount int64, backupState bool, usedAt time.Time) (bool, error)
	DeleteWebAuthnCredential(ctx context.Context, principalID, credID, actorID, clientIP string) error
	GetPrincipalByID(ctx context.Context, id string) (storage.Principal, error)
}

// WebAuthnService wraps go-webauthn/webauthn with strict RPID/Origin matching
// bound to the configured LockPin issuer.
type WebAuthnService struct {
	store WebAuthnStore
	wa    *webauthn.WebAuthn
}

// NewWebAuthnService initializes WebAuthn strictly aligned with rpID and origin.
func NewWebAuthnService(store WebAuthnStore, rpDisplayName, rpID, origin string) (*WebAuthnService, error) {
	if rpDisplayName == "" {
		rpDisplayName = "LockPin"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: rpDisplayName,
		RPID:          rpID,
		RPOrigins:     []string{origin},
	})
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}
	return &WebAuthnService{store: store, wa: wa}, nil
}

// RPID returns the configured WebAuthn Relying Party ID.
func (s *WebAuthnService) RPID() string { return s.wa.Config.RPID }

// Origins returns the configured strict WebAuthn origins.
func (s *WebAuthnService) Origins() []string { return append([]string(nil), s.wa.Config.RPOrigins...) }

type waUser struct {
	principal storage.Principal
	creds     []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return []byte(u.principal.ID) }
func (u *waUser) WebAuthnName() string                       { return u.principal.Username }
func (u *waUser) WebAuthnDisplayName() string                { return u.principal.DisplayName }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func toWebAuthnCred(c storage.WebAuthnCredential) webauthn.Credential {
	var transports []protocol.AuthenticatorTransport
	if c.Transports != "" {
		for _, t := range strings.Split(c.Transports, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				transports = append(transports, protocol.AuthenticatorTransport(t))
			}
		}
	}
	return webauthn.Credential{
		ID:        c.CredentialID,
		PublicKey: c.PublicKeyCBOR,
		Transport: transports,
		Flags: webauthn.CredentialFlags{
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    c.AAGUID,
			SignCount: uint32(c.SignCount),
		},
	}
}

func (s *WebAuthnService) loadUser(ctx context.Context, principal storage.Principal) (*waUser, error) {
	stored, err := s.store.ListWebAuthnCredentials(ctx, principal.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, len(stored))
	for i, c := range stored {
		creds[i] = toWebAuthnCred(c)
	}
	return &waUser{principal: principal, creds: creds}, nil
}

// BeginRegistration generates WebAuthn creation options and serializable session data.
func (s *WebAuthnService) BeginRegistration(ctx context.Context, principal storage.Principal, discoverable bool) (*protocol.CredentialCreation, string, error) {
	u, err := s.loadUser(ctx, principal)
	if err != nil {
		return nil, "", err
	}
	opts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
	}
	if discoverable {
		opts = []webauthn.RegistrationOption{
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey:      protocol.ResidentKeyRequirementRequired,
				UserVerification: protocol.VerificationPreferred,
			}),
		}
	}
	creation, sessionData, err := s.wa.BeginRegistration(u, opts...)
	if err != nil {
		return nil, "", err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return nil, "", err
	}
	return creation, string(sessJSON), nil
}

// FinishRegistration verifies a registration response and persists the new credential.
func (s *WebAuthnService) FinishRegistration(ctx context.Context, principal storage.Principal, name string, discoverable bool, sessionJSON string, r *http.Request, actorID, clientIP string) (storage.WebAuthnCredential, error) {
	u, err := s.loadUser(ctx, principal)
	if err != nil {
		return storage.WebAuthnCredential{}, err
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionJSON), &sessionData); err != nil {
		return storage.WebAuthnCredential{}, fmt.Errorf("invalid webauthn session: %w", err)
	}
	cred, err := s.wa.FinishRegistration(u, sessionData, r)
	if err != nil {
		return storage.WebAuthnCredential{}, err
	}
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	if strings.TrimSpace(name) == "" {
		name = "Passkey"
	}
	aaguid := cred.Authenticator.AAGUID
	if aaguid == nil {
		aaguid = []byte{}
	}
	stored := storage.WebAuthnCredential{
		ID:             crypto.NewUUIDv7(),
		PrincipalID:    principal.ID,
		Name:           strings.TrimSpace(name),
		CredentialID:   cred.ID,
		PublicKeyCBOR:  cred.PublicKey,
		AAGUID:         aaguid,
		SignCount:      int64(cred.Authenticator.SignCount),
		Discoverable:   discoverable,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		Transports:     strings.Join(transports, ","),
		CreatedAt:      time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := s.store.AddWebAuthnCredential(ctx, stored, actorID, clientIP); err != nil {
		return storage.WebAuthnCredential{}, err
	}
	return stored, nil
}

// BeginLogin starts a 2FA/step-up assertion scoped to principal's registered credentials.
func (s *WebAuthnService) BeginLogin(ctx context.Context, principal storage.Principal) (*protocol.CredentialAssertion, string, error) {
	return s.BeginLoginWithOptions(ctx, principal, false)
}

// BeginLoginWithOptions starts a 2FA/step-up assertion scoped to principal's
// registered credentials, optionally requiring user verification (UV).
func (s *WebAuthnService) BeginLoginWithOptions(ctx context.Context, principal storage.Principal, requireUV bool) (*protocol.CredentialAssertion, string, error) {
	u, err := s.loadUser(ctx, principal)
	if err != nil {
		return nil, "", err
	}
	uv := protocol.VerificationPreferred
	if requireUV {
		uv = protocol.VerificationRequired
	}
	assertion, sessionData, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(uv))
	if err != nil {
		return nil, "", err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return nil, "", err
	}
	return assertion, string(sessJSON), nil
}

func findLoadedSignCount(u *waUser, credID []byte) int64 {
	if u == nil {
		return 0
	}
	for _, c := range u.creds {
		if len(c.ID) == len(credID) {
			match := true
			for i := range c.ID {
				if c.ID[i] != credID[i] {
					match = false
					break
				}
			}
			if match {
				return int64(c.Authenticator.SignCount)
			}
		}
	}
	return 0
}

// FinishLogin verifies a 2FA/step-up assertion, checks clone warning, updates sign_count,
// and reports whether the authenticator performed user verification (UV).
func (s *WebAuthnService) FinishLogin(ctx context.Context, principal storage.Principal, sessionJSON string, r *http.Request) (storage.WebAuthnCredential, bool, error) {
	u, err := s.loadUser(ctx, principal)
	if err != nil {
		return storage.WebAuthnCredential{}, false, err
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionJSON), &sessionData); err != nil {
		return storage.WebAuthnCredential{}, false, fmt.Errorf("invalid webauthn session: %w", err)
	}
	parsedResponse, err := protocol.ParseCredentialRequestResponse(r)
	if err != nil {
		return storage.WebAuthnCredential{}, false, err
	}
	cred, err := s.wa.ValidateLogin(u, sessionData, parsedResponse)
	if err != nil {
		return storage.WebAuthnCredential{}, false, err
	}
	if cred.Authenticator.CloneWarning {
		return storage.WebAuthnCredential{}, false, ErrAuthenticatorCloned
	}
	uv := parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified()
	if sessionData.UserVerification == protocol.VerificationRequired && !uv {
		return storage.WebAuthnCredential{}, false, ErrUserVerificationRequired
	}
	expectedOldCount := findLoadedSignCount(u, cred.ID)
	stored, err := s.store.GetWebAuthnCredentialByCredID(ctx, cred.ID)
	if err != nil {
		return storage.WebAuthnCredential{}, false, err
	}
	be := parsedResponse.Response.AuthenticatorData.Flags.HasBackupEligible()
	bs := parsedResponse.Response.AuthenticatorData.Flags.HasBackupState()
	now := time.Now().UTC().Truncate(time.Microsecond)
	updated, err := s.store.UpdateWebAuthnSignCount(ctx, stored.ID, expectedOldCount, int64(cred.Authenticator.SignCount), bs, now)
	if err != nil {
		return storage.WebAuthnCredential{}, false, err
	}
	if !updated {
		return storage.WebAuthnCredential{}, false, ErrAuthenticatorCloned
	}
	stored.SignCount = int64(cred.Authenticator.SignCount)
	stored.BackupEligible = be
	stored.BackupState = bs
	stored.LastUsedAt = &now
	return stored, uv, nil
}

// BeginDiscoverableLogin starts a passwordless discoverable passkey assertion.
func (s *WebAuthnService) BeginDiscoverableLogin() (*protocol.CredentialAssertion, string, error) {
	return s.BeginDiscoverableLoginWithOptions(false)
}

// BeginDiscoverableLoginWithOptions starts a passwordless discoverable passkey
// assertion, optionally requiring user verification (UV).
func (s *WebAuthnService) BeginDiscoverableLoginWithOptions(requireUV bool) (*protocol.CredentialAssertion, string, error) {
	uv := protocol.VerificationPreferred
	if requireUV {
		uv = protocol.VerificationRequired
	}
	assertion, sessionData, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(uv))
	if err != nil {
		return nil, "", err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return nil, "", err
	}
	return assertion, string(sessJSON), nil
}

// FinishDiscoverableLogin verifies a passwordless assertion and returns the authenticated principal
// along with whether the authenticator performed user verification (UV).
func (s *WebAuthnService) FinishDiscoverableLogin(ctx context.Context, sessionJSON string, r *http.Request) (storage.Principal, storage.WebAuthnCredential, bool, error) {
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionJSON), &sessionData); err != nil {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, fmt.Errorf("invalid webauthn session: %w", err)
	}
	var matched storage.Principal
	var matchedUser *waUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		p, err := s.store.GetPrincipalByID(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		if p.Status != storage.PrincipalStatusActive {
			return nil, storage.ErrPrincipalDisabled
		}
		u, err := s.loadUser(ctx, p)
		if err != nil {
			return nil, err
		}
		matched = p
		matchedUser = u
		return u, nil
	}
	parsedResponse, err := protocol.ParseCredentialRequestResponse(r)
	if err != nil {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, err
	}
	cred, err := s.wa.ValidateDiscoverableLogin(handler, sessionData, parsedResponse)
	if err != nil {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, err
	}
	if cred.Authenticator.CloneWarning {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, ErrAuthenticatorCloned
	}
	uv := parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified()
	if sessionData.UserVerification == protocol.VerificationRequired && !uv {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, ErrUserVerificationRequired
	}
	expectedOldCount := findLoadedSignCount(matchedUser, cred.ID)
	stored, err := s.store.GetWebAuthnCredentialByCredID(ctx, cred.ID)
	if err != nil {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, err
	}
	be := parsedResponse.Response.AuthenticatorData.Flags.HasBackupEligible()
	bs := parsedResponse.Response.AuthenticatorData.Flags.HasBackupState()
	now := time.Now().UTC().Truncate(time.Microsecond)
	updated, err := s.store.UpdateWebAuthnSignCount(ctx, stored.ID, expectedOldCount, int64(cred.Authenticator.SignCount), bs, now)
	if err != nil {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, err
	}
	if !updated {
		return storage.Principal{}, storage.WebAuthnCredential{}, false, ErrAuthenticatorCloned
	}
	stored.SignCount = int64(cred.Authenticator.SignCount)
	stored.BackupEligible = be
	stored.BackupState = bs
	stored.LastUsedAt = &now
	return matched, stored, uv, nil
}

func (s *WebAuthnService) ListCredentials(ctx context.Context, principalID string) ([]storage.WebAuthnCredential, error) {
	return s.store.ListWebAuthnCredentials(ctx, principalID)
}

func (s *WebAuthnService) DeleteCredential(ctx context.Context, principalID, id, actorID, clientIP string) error {
	return s.store.DeleteWebAuthnCredential(ctx, principalID, id, actorID, clientIP)
}
