// SPDX-License-Identifier: Apache-2.0

package storage

import "time"

// Principal kinds (v1 creates human and service; synthetic is dormant behind personas_enabled).
const (
	PrincipalKindHuman     = "human"
	PrincipalKindService   = "service"
	PrincipalKindSynthetic = "synthetic"
)

// Principal statuses.
const (
	PrincipalStatusInvited  = "invited"
	PrincipalStatusActive   = "active"
	PrincipalStatusDisabled = "disabled"
)

// Application modes.
const (
	AppModeOIDC        = "oidc"
	AppModeForwardAuth = "forward_auth"
	AppModeBookmark    = "bookmark"
)

// Assurance policies.
const (
	AssuranceStandard        = "standard"
	AssuranceMFARequired     = "mfa_required"
	AssurancePasskeyRequired = "passkey_required"
)

// Signing key statuses.
const (
	KeyStatusActive     = "active"
	KeyStatusVerifyOnly = "verify_only"
	KeyStatusRetired    = "retired"
)

// Audit outcomes.
const (
	AuditOutcomeSuccess = "success"
	AuditOutcomeDenied  = "denied"
	AuditOutcomeError   = "error"
)

// Emergency lockdown modes (auth_lockdown_mode).
const (
	LockdownNormal   = "normal"
	LockdownFreeze   = "freeze"
	LockdownEvacuate = "evacuate"
)

// LockdownState holds the persisted global auth_lockdown_mode state.
type LockdownState struct {
	Mode            string     `json:"mode"`
	Reason          string     `json:"reason"`
	Actor           string     `json:"actor"`
	Source          string     `json:"source"`
	Generation      int64      `json:"generation"`
	EvacuationEpoch int64      `json:"evacuation_epoch"`
	EngagedAt       *time.Time `json:"engaged_at,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// LockdownStats holds live counts of active sessions and refresh token families.
type LockdownStats struct {
	ActiveSessions      int `json:"active_sessions"`
	ActiveRefreshGrants int `json:"active_refresh_grants"`
}

// SetLockdownParams describes an atomic auth_lockdown_mode transition.
type SetLockdownParams struct {
	Mode             string
	Reason           string
	Actor            string
	ActorPrincipalID string
	Source           string
	RevokeSessions   bool
	ReplacementKeys  []SigningKey
	Now              time.Time
}

// SetLockdownResult reports the transition outcome and affected record counts.
type SetLockdownResult struct {
	FromMode             string        `json:"from_mode"`
	State                LockdownState `json:"state"`
	SessionsRevoked      int64         `json:"sessions_revoked"`
	GrantsRevoked        int64         `json:"grants_revoked"`
	PendingTxPurged      int64         `json:"pending_tx_purged"`
	AuthCodesPurged      int64         `json:"auth_codes_purged"`
	SigningKeysRetired   int64         `json:"signing_keys_retired"`
	SigningKeysInstalled int           `json:"signing_keys_installed"`
}

// Principal represents an immutable internal LockPin identity subject.
type Principal struct {
	ID            string
	Kind          string
	Username      string
	UsernameNorm  string
	DisplayName   string
	Email         string
	EmailVerified bool
	Status        string
	IsSystemAdmin bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DisabledAt    *time.Time
}

// PrincipalIdentity links an internal principal to an authentication source.
type PrincipalIdentity struct {
	ID              string
	PrincipalID     string
	Provider        string
	ExternalSubject string
	LinkedAt        time.Time
}

// PasswordCredential stores an Argon2id PHC hash.
type PasswordCredential struct {
	PrincipalID  string
	Argon2IDHash string
	UpdatedAt    time.Time
}

// WebAuthnCredential stores a registered FIDO2 passkey / security key.
type WebAuthnCredential struct {
	ID             string
	PrincipalID    string
	Name           string
	CredentialID   []byte
	PublicKeyCBOR  []byte
	AAGUID         []byte
	SignCount      int64
	Discoverable   bool
	BackupEligible bool
	BackupState    bool
	Transports     string
	LastUsedAt     *time.Time
	CreatedAt      time.Time
}

// TOTPCredential stores an AES-256-GCM encrypted TOTP secret bound to PrincipalID.
type TOTPCredential struct {
	PrincipalID      string
	SecretCiphertext []byte
	Digits           int
	Period           int
	VerifiedAt       *time.Time
}

// RecoveryCode stores a SHA-256 hashed single-use recovery code.
type RecoveryCode struct {
	ID          string
	PrincipalID string
	CodeSHA256  []byte
	ConsumedAt  *time.Time
}

// Group represents a flat directory group.
type Group struct {
	ID          string
	Slug        string
	DisplayName string
	Description string
	CreatedAt   time.Time
}

// Application unifies OIDC clients, forward-auth targets, and portal bookmarks.
type Application struct {
	ID                    string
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
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// OIDCClient holds OIDC-specific configuration (1:1 with Application where mode='oidc').
type OIDCClient struct {
	ApplicationID          string
	ClientID               string
	ClientType             string
	ClientSecretHash       string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	GrantTypes             []string
	RequirePKCE            bool
	SigningAlg             string
	AccessTokenTTLSeconds  int
	RefreshTokenTTLSeconds int
	ClaimsMappingJSON      string
}

// ApplicationGrant binds a group or principal to an application with app-scoped roles.
type ApplicationGrant struct {
	ID            string
	ApplicationID string
	GroupID       string
	PrincipalID   string
	AppRoles      []string
}

// BrowserSession tracks an active authenticated browser session.
type BrowserSession struct {
	ID                 string
	TokenSHA256        []byte
	SubjectPrincipalID string
	ActorPrincipalID   string
	AuthSource         string
	AMR                []string
	LastPasswordAt     *time.Time
	LastMFAAt          *time.Time
	LastWebAuthnAt     *time.Time
	LastSeenAt         time.Time
	CreatedAt          time.Time
	ExpiresAt          time.Time
	IPAddr             string
	UserAgent          string
	RevokedAt          *time.Time
}

// PendingAuthTransaction tracks server-side login/OIDC/WebAuthn transaction state.
type PendingAuthTransaction struct {
	ID                       string
	TxRefSHA256              []byte
	ApplicationID            string
	OIDCParamsJSON           string
	WebAuthnSessionJSON      string
	AuthenticatedPrincipalID string
	CompletedAMR             []string
	ExpiresAt                time.Time
	ConsumedAt               *time.Time
}

// OIDCAuthCode represents a short-lived single-use authorization code.
type OIDCAuthCode struct {
	CodeSHA256          []byte
	ApplicationID       string
	SubjectPrincipalID  string
	ActorPrincipalID    string
	SessionID           string
	AuthSource          string
	RedirectURI         string
	Scopes              []string
	Nonce               string
	AMR                 []string
	AuthTime            time.Time
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
	ConsumedAt          *time.Time
}

// OIDCGrant represents a refresh token family.
type OIDCGrant struct {
	ID                  string
	FamilyID            string
	CurrentTokenSHA256  []byte
	PreviousTokenSHA256 []byte
	ApplicationID       string
	SubjectPrincipalID  string
	ActorPrincipalID    string
	SessionID           string
	AuthSource          string
	Scopes              []string
	AMR                 []string
	AuthTime            time.Time
	ExpiresAt           time.Time
	RevokedAt           *time.Time
}

// SigningKey holds a public JWK and master-key-encrypted private key payload.
type SigningKey struct {
	KID                  string
	Alg                  string
	Status               string
	PublicJWKJSON        string
	PrivateKeyCiphertext []byte
	CreatedAt            time.Time
	RotatedAt            *time.Time
	ExpiresAt            *time.Time
}

// Invitation represents a single-use expiring onboarding/enrollment token.
type Invitation struct {
	ID           string
	TokenSHA256  []byte
	PrincipalID  string
	PresetGroups []string
	CreatedBy    string
	ExpiresAt    time.Time
	ConsumedAt   *time.Time
}

// AuditEvent records an immutable security/domain audit entry.
type AuditEvent struct {
	ID                 string
	OccurredAt         time.Time
	EventType          string
	ActorPrincipalID   string
	SubjectPrincipalID string
	ApplicationID      string
	IPAddr             string
	Outcome            string
	ReasonCode         string
	MetadataJSON       string
}

// OutboxMessage represents a transactional outbox job processed asynchronously.
type OutboxMessage struct {
	ID            string
	Topic         string
	PayloadJSON   string
	Attempts      int
	NextAttemptAt time.Time
	LockedUntil   *time.Time
	DeliveredAt   *time.Time
	LastError     string
}

// CreatePrincipalParams bundles creation of a principal, its initial identity,
// optional password hash, and audit record.
type CreatePrincipalParams struct {
	Principal    Principal
	Identity     PrincipalIdentity
	PasswordHash string
	ActorID      string
	ClientIP     string
}

// ConsumeInvitationParams specifies an atomic invitation consumption request.
type ConsumeInvitationParams struct {
	TokenSHA256       []byte
	Now               time.Time
	Principal         *Principal // Used when invitation has no pre-bound PrincipalID.
	PasswordHash      string
	MakeSystemAdmin   bool
	ClientIP          string
	AuditMetadataJSON string
}

// ConsumeInvitationResult is returned on successful invitation redemption.
type ConsumeInvitationResult struct {
	InvitationID string
	Principal    Principal
	PresetGroups []string
}

// AuthFailureParams specifies the threshold and exponential backoff settings
// for recording a failed authentication attempt against a lockout key.
type AuthFailureParams struct {
	LockKey      string
	Now          time.Time
	Threshold    int
	Window       time.Duration
	BaseDuration time.Duration
	MaxDuration  time.Duration
}

// CreateAuthCodeParams persists an authorization code and optional audit row.
type CreateAuthCodeParams struct {
	Code     OIDCAuthCode
	ClientIP string
}

// RedeemCodeParams specifies an atomic authorization code exchange.
type RedeemCodeParams struct {
	CodeSHA256         []byte
	ClientID           string
	RedirectURI        string
	RequirePKCE        bool
	CodeVerifier       string
	Now                time.Time
	InitialRefreshHash []byte
	RefreshExpiresAt   time.Time
	ClientIP           string
	GrantID            string
	FamilyID           string
}

// RedeemedGrant contains grant details returned when a code is redeemed once.
type RedeemedGrant struct {
	GrantID            string
	FamilyID           string
	ApplicationID      string
	SubjectPrincipalID string
	ActorPrincipalID   string
	AuthSource         string
	Scopes             []string
	Nonce              string
	AMR                []string
	AuthTime           time.Time
	CodeChallenge      string
	CodeChallengeMeth  string
}

// RotateRefreshTokenParams rotates a refresh token atomically within its family.
type RotateRefreshTokenParams struct {
	PresentedTokenSHA256  []byte
	NewTokenSHA256        []byte
	NewExpiresAt          time.Time
	Now                   time.Time
	ClientIP              string
	ExpectedApplicationID string
}

// RotatedRefreshToken contains the updated grant metadata after rotation.
type RotatedRefreshToken struct {
	GrantID            string
	FamilyID           string
	ApplicationID      string
	SubjectPrincipalID string
	ActorPrincipalID   string
	AuthSource         string
	Scopes             []string
	AMR                []string
	AuthTime           time.Time
	ExpiresAt          time.Time
}

// AccessCheckResult describes whether a principal can access an application.
type AccessCheckResult struct {
	Allowed  bool
	AppRoles []string
	Groups   []string
	Reason   string
}

// ChangePasswordParams atomically updates a password credential, rotates the
// caller's browser session, revokes other browser sessions, and revokes all
// active OIDC refresh grants for the principal.
type ChangePasswordParams struct {
	PrincipalID string
	Argon2Hash  string
	NewSession  BrowserSession
	Now         time.Time
	ActorID     string
	ClientIP    string
}

// PurgeResult reports the number of expired/consumed auth rows purged.
type PurgeResult struct {
	PendingTxDeleted int64
	AuthCodesDeleted int64
}

// AuditFilter narrows audit log queries.
type AuditFilter struct {
	EventType     string
	ActorID       string
	SubjectID     string
	ApplicationID string
	Outcome       string
	Query         string
	SortBy        string
	SortDir       string
	Limit         int
	Offset        int
}
