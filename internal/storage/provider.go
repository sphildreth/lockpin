// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"time"
)

// LatestSchemaVersion is the canonical schema version implemented by both
// storage providers.
const LatestSchemaVersion = 6

// Provider exposes LockPin's outcome-oriented persistence operations.
// Implementations MUST keep all database/sql and driver imports private,
// execute domain mutations + audit + outbox writes in a single transaction,
// and never perform network I/O inside a transaction.
type Provider interface {
	// Lifecycle
	Close() error
	Ping(ctx context.Context) error
	SchemaVersion(ctx context.Context) (int, error)
	Migrate(ctx context.Context) error
	VerifyInitialized(ctx context.Context) error
	Bootstrap(ctx context.Context, keys []SigningKey, adminInvite Invitation) error
	Backup(ctx context.Context, destPath string) error

	// Principals & Identities
	CreatePrincipal(ctx context.Context, params CreatePrincipalParams) (Principal, error)
	GetPrincipalByID(ctx context.Context, id string) (Principal, error)
	GetPrincipalByUsername(ctx context.Context, username string) (Principal, error)
	GetPrincipalByIdentity(ctx context.Context, provider, externalSubject string) (Principal, error)
	ListPrincipals(ctx context.Context) ([]Principal, error)
	UpdatePrincipal(ctx context.Context, p Principal, actorID, clientIP string) error
	DisablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error
	EnablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error
	ListPrincipalIdentities(ctx context.Context, principalID string) ([]PrincipalIdentity, error)

	// Credentials
	SetPasswordCredential(ctx context.Context, principalID, argon2Hash string, now time.Time, actorID, clientIP string) error
	ChangePasswordAndRevokeAccess(ctx context.Context, params ChangePasswordParams) error
	GetPasswordCredential(ctx context.Context, principalID string) (PasswordCredential, error)
	AddWebAuthnCredential(ctx context.Context, cred WebAuthnCredential, actorID, clientIP string) error
	ListWebAuthnCredentials(ctx context.Context, principalID string) ([]WebAuthnCredential, error)
	GetWebAuthnCredentialByCredID(ctx context.Context, credID []byte) (WebAuthnCredential, error)
	UpdateWebAuthnSignCount(ctx context.Context, id string, expectedOldCount, newCount int64, backupState bool, usedAt time.Time) (bool, error)
	DeleteWebAuthnCredential(ctx context.Context, principalID, credID, actorID, clientIP string) error
	SetTOTPCredential(ctx context.Context, cred TOTPCredential, actorID, clientIP string) error
	GetTOTPCredential(ctx context.Context, principalID string) (TOTPCredential, error)
	RecordTOTPStepIfNewer(ctx context.Context, principalID string, step int64) (bool, error)
	DeleteTOTPCredential(ctx context.Context, principalID, actorID, clientIP string) error
	ReplaceRecoveryCodes(ctx context.Context, principalID string, codes []RecoveryCode, actorID, clientIP string) error
	ConsumeRecoveryCode(ctx context.Context, principalID string, codeSHA256 []byte, now time.Time, clientIP string) error
	CountUnusedRecoveryCodes(ctx context.Context, principalID string) (int, error)

	// Groups
	CreateGroup(ctx context.Context, g Group, actorID, clientIP string) (Group, error)
	GetGroupByID(ctx context.Context, id string) (Group, error)
	GetGroupBySlug(ctx context.Context, slug string) (Group, error)
	ListGroups(ctx context.Context) ([]Group, error)
	DeleteGroup(ctx context.Context, id, actorID, clientIP string) error
	AddGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string, now time.Time) error
	RemoveGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string) error
	ListGroupMembers(ctx context.Context, groupID string) ([]Principal, error)
	ListPrincipalGroups(ctx context.Context, principalID string) ([]Group, error)

	// Applications, OIDC Clients & Grants
	CreateApplication(ctx context.Context, app Application, client *OIDCClient, actorID, clientIP string) (Application, error)
	GetApplicationByID(ctx context.Context, id string) (Application, error)
	GetApplicationBySlug(ctx context.Context, slug string) (Application, error)
	GetApplicationByClientID(ctx context.Context, clientID string) (Application, OIDCClient, error)
	ListApplications(ctx context.Context) ([]Application, error)
	ListOIDCClients(ctx context.Context) ([]OIDCClient, error)
	UpdateApplication(ctx context.Context, app Application, client *OIDCClient, actorID, clientIP string) error
	DeleteApplication(ctx context.Context, id, actorID, clientIP string) error
	UpsertApplicationGrant(ctx context.Context, grant ApplicationGrant, actorID, clientIP string) error
	DeleteApplicationGrant(ctx context.Context, id, actorID, clientIP string) error
	ListApplicationGrants(ctx context.Context, applicationID string) ([]ApplicationGrant, error)
	CheckPrincipalApplicationAccess(ctx context.Context, principalID, applicationID, authSource string) (AccessCheckResult, error)
	ListAuthorizedApplications(ctx context.Context, principalID, authSource string) ([]Application, error)

	// Browser Sessions
	CreateSession(ctx context.Context, s BrowserSession) error
	RotateSession(ctx context.Context, oldSessionID string, newSession BrowserSession, now time.Time) error
	GetSessionByTokenHash(ctx context.Context, tokenSHA256 []byte, now time.Time) (BrowserSession, error)
	UpdateSessionActivity(ctx context.Context, s BrowserSession) error
	RevokeSession(ctx context.Context, id string, now time.Time) error
	RevokeAllPrincipalSessions(ctx context.Context, principalID string, now time.Time) error
	RevokeAllPrincipalAccess(ctx context.Context, principalID string, now time.Time, actorID, clientIP string) (sessionsRevoked int64, grantsRevoked int64, err error)
	ListPrincipalSessions(ctx context.Context, principalID string, now time.Time) ([]BrowserSession, error)

	// Pending Auth Transactions
	CreatePendingTx(ctx context.Context, tx PendingAuthTransaction) error
	GetPendingTxByRefHash(ctx context.Context, refSHA256 []byte, now time.Time) (PendingAuthTransaction, error)
	UpdatePendingTx(ctx context.Context, tx PendingAuthTransaction) error
	ConsumePendingTx(ctx context.Context, id string, now time.Time) error
	PurgeExpiredAuthArtifacts(ctx context.Context, now time.Time, batchLimit int) (PurgeResult, error)

	// OIDC Codes & Refresh Token Families
	CreateAuthCode(ctx context.Context, params CreateAuthCodeParams) error
	RedeemCode(ctx context.Context, params RedeemCodeParams) (RedeemedGrant, error)
	RotateRefreshToken(ctx context.Context, params RotateRefreshTokenParams) (RotatedRefreshToken, error)
	RevokeGrant(ctx context.Context, grantID string, now time.Time, actorID, clientIP string) error
	RevokeAllPrincipalGrants(ctx context.Context, principalID, reason string, now time.Time) (int64, error)
	GetGrantByID(ctx context.Context, grantID string) (OIDCGrant, error)

	// Signing Keys
	CreateSigningKey(ctx context.Context, key SigningKey, actorID, clientIP string) error
	ListSigningKeys(ctx context.Context) ([]SigningKey, error)
	RotateSigningKey(ctx context.Context, alg string, newKey SigningKey, verifyUntil time.Time, now time.Time, actorID, clientIP string) error

	// Invitations
	CreateInvitation(ctx context.Context, inv Invitation, outbox *OutboxMessage, actorID, clientIP string) error
	GetInvitationByTokenHash(ctx context.Context, tokenSHA256 []byte) (Invitation, error)
	ListInvitations(ctx context.Context) ([]Invitation, error)
	ConsumeInvitation(ctx context.Context, params ConsumeInvitationParams) (ConsumeInvitationResult, error)

	// Audit & Outbox
	WriteAuditEvent(ctx context.Context, ev AuditEvent) error
	ListAuditEvents(ctx context.Context, filter AuditFilter) ([]AuditEvent, error)
	ExportAuditEvents(ctx context.Context) ([]AuditEvent, error)
	PurgeAuditEvents(ctx context.Context, actorID, clientIP string, now time.Time) (int64, error)
	EnqueueOutbox(ctx context.Context, msg OutboxMessage) error
	ClaimOutboxMessages(ctx context.Context, limit int, now, lockUntil time.Time) ([]OutboxMessage, error)
	MarkOutboxDelivered(ctx context.Context, id string, deliveredAt time.Time) error
	MarkOutboxFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastErr string) error

	// Auth Lockouts
	CheckAuthLockout(ctx context.Context, lockKey string, now time.Time) (locked bool, retryAfter time.Duration, err error)
	RecordAuthFailure(ctx context.Context, params AuthFailureParams) (lockedNow bool, retryAfter time.Duration, err error)
	ResetAuthLockout(ctx context.Context, lockKey string) error

	// Emergency Lockdown ("Deadbolt Mode" / auth_lockdown_mode)
	GetLockdownState(ctx context.Context) (LockdownState, error)
	GetLockdownStats(ctx context.Context, now time.Time) (LockdownStats, error)
	SetLockdownState(ctx context.Context, params SetLockdownParams) (SetLockdownResult, error)
}
