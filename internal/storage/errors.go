// SPDX-License-Identifier: Apache-2.0

package storage

import "errors"

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict indicates a uniqueness or state conflict.
	ErrConflict = errors.New("record conflict")
	// ErrUsernameTaken indicates the normalized username already exists.
	ErrUsernameTaken = errors.New("username already taken")
	// ErrSlugTaken indicates an application or group slug already exists.
	ErrSlugTaken = errors.New("slug already taken")
	// ErrClientIDTaken indicates an OIDC client_id already exists.
	ErrClientIDTaken = errors.New("client_id already taken")
	// ErrCodeAlreadyUsed indicates an OIDC authorization code has already been redeemed.
	ErrCodeAlreadyUsed = errors.New("authorization code already used")
	// ErrCodeExpired indicates an OIDC authorization code has expired.
	ErrCodeExpired = errors.New("authorization code expired")
	// ErrCodeMismatch indicates client_id or redirect_uri did not match the issued code.
	ErrCodeMismatch = errors.New("authorization code client or redirect_uri mismatch")
	// ErrPKCEFailed indicates PKCE S256 code_verifier validation failed; the code was consumed.
	ErrPKCEFailed = errors.New("PKCE verification failed")
	// ErrClientMismatch indicates a refresh token was presented by a different client.
	ErrClientMismatch = errors.New("token does not belong to client")
	// ErrInvitationConsumed indicates an invitation token has already been used.
	ErrInvitationConsumed = errors.New("invitation already consumed")
	// ErrInvitationExpired indicates an invitation token has expired.
	ErrInvitationExpired = errors.New("invitation expired")
	// ErrRefreshReuseDetected indicates a previously rotated refresh token was replayed;
	// the entire grant family has been revoked.
	ErrRefreshReuseDetected = errors.New("refresh token reuse detected")
	// ErrRefreshRevoked indicates a refresh token or its grant family is revoked or expired.
	ErrRefreshRevoked = errors.New("refresh token revoked or expired")
	// ErrPrincipalDisabled indicates the target principal is disabled or not active.
	ErrPrincipalDisabled = errors.New("principal is disabled")
	// ErrVolumeLocked indicates another process holds the exclusive DecentDB volume lock.
	ErrVolumeLocked = errors.New("decentdb volume is already locked by another process")
	// ErrNotInitialized indicates storage has not been bootstrapped yet.
	ErrNotInitialized = errors.New("storage is not initialized; run lockpin bootstrap first")
	// ErrAlreadyInitialized indicates bootstrap was attempted on an initialized store.
	ErrAlreadyInitialized = errors.New("storage is already initialized")
	// ErrSchemaMismatch indicates the database schema version does not match this binary.
	ErrSchemaMismatch = errors.New("storage schema version mismatch")
	// ErrRecoveryCodeConsumed indicates a recovery code has already been used.
	ErrRecoveryCodeConsumed = errors.New("recovery code already consumed")
	// ErrDecentDBDisabled indicates the binary was built with -tags nodecentdb.
	ErrDecentDBDisabled = errors.New("decentdb storage provider is disabled in this build")
	// ErrLockdownActive indicates an authentication mutation was rejected because emergency lockdown is active.
	ErrLockdownActive = errors.New("authentication is locked down")
)
