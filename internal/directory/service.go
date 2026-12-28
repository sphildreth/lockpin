// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

var (
	// ErrPersonasDisabled is returned when creating or using a synthetic principal
	// while security.personas_enabled is false.
	ErrPersonasDisabled = errors.New("synthetic personas are disabled")
	// ErrInvalidUsername is returned when a username fails length/format validation.
	ErrInvalidUsername = errors.New("username must be between 2 and 64 characters")
	// ErrInvalidKind is returned when an unknown principal kind is supplied.
	ErrInvalidKind = errors.New("invalid principal kind")
	// ErrInvalidSlug is returned when a group slug is empty or malformed.
	ErrInvalidSlug = errors.New("invalid group slug")
)

// Store is the narrow persistence contract required by directory operations.
type Store interface {
	CreatePrincipal(ctx context.Context, params storage.CreatePrincipalParams) (storage.Principal, error)
	GetPrincipalByID(ctx context.Context, id string) (storage.Principal, error)
	GetPrincipalByUsername(ctx context.Context, username string) (storage.Principal, error)
	GetPrincipalByIdentity(ctx context.Context, provider, externalSubject string) (storage.Principal, error)
	ListPrincipals(ctx context.Context) ([]storage.Principal, error)
	UpdatePrincipal(ctx context.Context, p storage.Principal, actorID, clientIP string) error
	DisablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error
	EnablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error
	ListPrincipalIdentities(ctx context.Context, principalID string) ([]storage.PrincipalIdentity, error)

	CreateGroup(ctx context.Context, g storage.Group, actorID, clientIP string) (storage.Group, error)
	GetGroupByID(ctx context.Context, id string) (storage.Group, error)
	GetGroupBySlug(ctx context.Context, slug string) (storage.Group, error)
	ListGroups(ctx context.Context) ([]storage.Group, error)
	DeleteGroup(ctx context.Context, id, actorID, clientIP string) error
	AddGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string, now time.Time) error
	RemoveGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string) error
	ListGroupMembers(ctx context.Context, groupID string) ([]storage.Principal, error)
	ListPrincipalGroups(ctx context.Context, principalID string) ([]storage.Group, error)

	CreateInvitation(ctx context.Context, inv storage.Invitation, outbox *storage.OutboxMessage, actorID, clientIP string) error
	GetInvitationByTokenHash(ctx context.Context, tokenSHA256 []byte) (storage.Invitation, error)
	ListInvitations(ctx context.Context) ([]storage.Invitation, error)
}

// Service manages principals, linked identities, groups, and invitations.
type Service struct {
	store           Store
	personasEnabled bool
	argonParams     crypto.Argon2Params
	minPassLen      int
	issuer          string
	env             *crypto.Envelope
}

// Options configures a directory Service.
type Options struct {
	PersonasEnabled bool
	ArgonParams     crypto.Argon2Params
	MinPasswordLen  int
	Issuer          string
	Envelope        *crypto.Envelope
}

// NewService constructs a directory Service.
func NewService(store Store, opts Options) *Service {
	if opts.ArgonParams.MemoryKiB == 0 {
		opts.ArgonParams = crypto.DefaultArgon2Params()
	}
	if opts.MinPasswordLen < 12 {
		opts.MinPasswordLen = 12
	}
	return &Service{
		store:           store,
		personasEnabled: opts.PersonasEnabled,
		argonParams:     opts.ArgonParams,
		minPassLen:      opts.MinPasswordLen,
		issuer:          strings.TrimRight(opts.Issuer, "/"),
		env:             opts.Envelope,
	}
}

// CreatePrincipalInput specifies fields for creating a new principal.
type CreatePrincipalInput struct {
	Kind          string
	Username      string
	DisplayName   string
	Email         string
	EmailVerified bool
	IsSystemAdmin bool
	Password      string // Optional; hashed with Argon2id outside DB transaction.
	ActorID       string
	ClientIP      string
}

// ValidateUsername checks display username length bounds.
func ValidateUsername(raw string) error {
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < 2 || n > 64 {
		return ErrInvalidUsername
	}
	return nil
}

// CreatePrincipal validates inputs, hashes any password before starting a DB
// transaction, and persists the principal with a linked local identity.
func (s *Service) CreatePrincipal(ctx context.Context, in CreatePrincipalInput) (storage.Principal, error) {
	if in.Kind == "" {
		in.Kind = storage.PrincipalKindHuman
	}
	switch in.Kind {
	case storage.PrincipalKindHuman, storage.PrincipalKindService:
	case storage.PrincipalKindSynthetic:
		if !s.personasEnabled {
			return storage.Principal{}, ErrPersonasDisabled
		}
	default:
		return storage.Principal{}, fmt.Errorf("%w: %q", ErrInvalidKind, in.Kind)
	}

	username := strings.TrimSpace(in.Username)
	if err := ValidateUsername(username); err != nil {
		return storage.Principal{}, err
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = username
	}

	var pwHash string
	if in.Password != "" {
		if err := crypto.ValidatePasswordLength(in.Password, s.minPassLen); err != nil {
			return storage.Principal{}, err
		}
		var err error
		pwHash, err = crypto.HashPassword(in.Password, s.argonParams)
		if err != nil {
			return storage.Principal{}, err
		}
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	pid := crypto.NewUUIDv7()
	return s.store.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID:            pid,
			Kind:          in.Kind,
			Username:      username,
			DisplayName:   displayName,
			Email:         strings.TrimSpace(in.Email),
			EmailVerified: in.EmailVerified,
			Status:        storage.PrincipalStatusActive,
			IsSystemAdmin: in.IsSystemAdmin,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		Identity: storage.PrincipalIdentity{
			ID:              crypto.NewUUIDv7(),
			PrincipalID:     pid,
			Provider:        "local",
			ExternalSubject: pid,
			LinkedAt:        now,
		},
		PasswordHash: pwHash,
		ActorID:      in.ActorID,
		ClientIP:     in.ClientIP,
	})
}

func (s *Service) GetPrincipal(ctx context.Context, id string) (storage.Principal, error) {
	return s.store.GetPrincipalByID(ctx, id)
}

func (s *Service) GetPrincipalByUsername(ctx context.Context, username string) (storage.Principal, error) {
	return s.store.GetPrincipalByUsername(ctx, username)
}

func (s *Service) ListPrincipals(ctx context.Context) ([]storage.Principal, error) {
	return s.store.ListPrincipals(ctx)
}

func (s *Service) ListPrincipalIdentities(ctx context.Context, principalID string) ([]storage.PrincipalIdentity, error) {
	return s.store.ListPrincipalIdentities(ctx, principalID)
}

func (s *Service) UpdatePrincipal(ctx context.Context, p storage.Principal, actorID, clientIP string) error {
	if err := ValidateUsername(p.Username); err != nil {
		return err
	}
	return s.store.UpdatePrincipal(ctx, p, actorID, clientIP)
}

func (s *Service) DisablePrincipal(ctx context.Context, id, actorID, clientIP string) error {
	return s.store.DisablePrincipal(ctx, id, actorID, clientIP, time.Now().UTC())
}

func (s *Service) EnablePrincipal(ctx context.Context, id, actorID, clientIP string) error {
	return s.store.EnablePrincipal(ctx, id, actorID, clientIP, time.Now().UTC())
}

func (s *Service) CreateGroup(ctx context.Context, slug, displayName, description, actorID, clientIP string) (storage.Group, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" || strings.ContainsAny(slug, " \t\n/\\") {
		return storage.Group{}, ErrInvalidSlug
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = slug
	}
	return s.store.CreateGroup(ctx, storage.Group{
		ID:          crypto.NewUUIDv7(),
		Slug:        slug,
		DisplayName: strings.TrimSpace(displayName),
		Description: strings.TrimSpace(description),
		CreatedAt:   time.Now().UTC().Truncate(time.Microsecond),
	}, actorID, clientIP)
}

func (s *Service) GetGroup(ctx context.Context, id string) (storage.Group, error) {
	return s.store.GetGroupByID(ctx, id)
}

func (s *Service) GetGroupBySlug(ctx context.Context, slug string) (storage.Group, error) {
	return s.store.GetGroupBySlug(ctx, slug)
}

func (s *Service) ListGroups(ctx context.Context) ([]storage.Group, error) {
	return s.store.ListGroups(ctx)
}

func (s *Service) DeleteGroup(ctx context.Context, id, actorID, clientIP string) error {
	return s.store.DeleteGroup(ctx, id, actorID, clientIP)
}

func (s *Service) AddGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string) error {
	return s.store.AddGroupMember(ctx, groupID, principalID, actorID, clientIP, time.Now().UTC())
}

func (s *Service) RemoveGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string) error {
	return s.store.RemoveGroupMember(ctx, groupID, principalID, actorID, clientIP)
}

func (s *Service) ListGroupMembers(ctx context.Context, groupID string) ([]storage.Principal, error) {
	return s.store.ListGroupMembers(ctx, groupID)
}

func (s *Service) ListPrincipalGroups(ctx context.Context, principalID string) ([]storage.Group, error) {
	return s.store.ListPrincipalGroups(ctx, principalID)
}

// CreateInvitationInput configures a single-use expiring onboarding token.
type CreateInvitationInput struct {
	PrincipalID  string
	PresetGroups []string
	EmailTo      string // Optional: if non-empty, enqueue email.invite outbox job.
	TTL          time.Duration
	CreatedBy    string
	ClientIP     string
}

// CreatedInvitation returns the persisted invitation alongside the raw token once.
type CreatedInvitation struct {
	Invitation storage.Invitation
	RawToken   string
	EnrollURL  string
}

func (s *Service) CreateInvitation(ctx context.Context, in CreateInvitationInput) (CreatedInvitation, error) {
	ttl := in.TTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	raw, hash, err := crypto.GenerateToken(32)
	if err != nil {
		return CreatedInvitation{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	inv := storage.Invitation{
		ID:           crypto.NewUUIDv7(),
		TokenSHA256:  hash,
		PrincipalID:  in.PrincipalID,
		PresetGroups: in.PresetGroups,
		CreatedBy:    in.CreatedBy,
		ExpiresAt:    now.Add(ttl),
	}
	if inv.PresetGroups == nil {
		inv.PresetGroups = []string{}
	}

	enrollURL := "/enroll?token=" + raw
	if s.issuer != "" {
		enrollURL = s.issuer + enrollURL
	}

	var outbox *storage.OutboxMessage
	if strings.TrimSpace(in.EmailTo) != "" {
		msgID := crypto.NewUUIDv7()
		payload, _ := json.Marshal(map[string]string{
			"to":         strings.TrimSpace(in.EmailTo),
			"enroll_url": enrollURL,
			"expires_at": inv.ExpiresAt.Format(time.RFC3339),
		})
		payloadStr := string(payload)
		if s.env != nil {
			enc, err := s.env.EncryptOutboxPayload(msgID, payload)
			if err != nil {
				return CreatedInvitation{}, fmt.Errorf("encrypt invitation outbox payload: %w", err)
			}
			payloadStr = enc
		}
		outbox = &storage.OutboxMessage{
			ID:            msgID,
			Topic:         "email.invite",
			PayloadJSON:   payloadStr,
			NextAttemptAt: now,
		}
	}

	if err := s.store.CreateInvitation(ctx, inv, outbox, in.CreatedBy, in.ClientIP); err != nil {
		return CreatedInvitation{}, err
	}
	return CreatedInvitation{
		Invitation: inv,
		RawToken:   raw,
		EnrollURL:  enrollURL,
	}, nil
}

func (s *Service) GetInvitationByToken(ctx context.Context, rawToken string) (storage.Invitation, error) {
	return s.store.GetInvitationByTokenHash(ctx, crypto.HashTokenSHA256(rawToken))
}

func (s *Service) ListInvitations(ctx context.Context) ([]storage.Invitation, error) {
	return s.store.ListInvitations(ctx)
}
