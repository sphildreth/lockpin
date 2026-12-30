// SPDX-License-Identifier: Apache-2.0

package methods

import (
	"context"
	"errors"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

// PasswordStore is the narrow persistence contract for password credentials.
type PasswordStore interface {
	SetPasswordCredential(ctx context.Context, principalID, argon2Hash string, now time.Time, actorID, clientIP string) error
	GetPasswordCredential(ctx context.Context, principalID string) (storage.PasswordCredential, error)
}

// PasswordVerifier hashes and verifies passwords using Argon2id.
type PasswordVerifier struct {
	store     PasswordStore
	params    crypto.Argon2Params
	minLen    int
	dummyHash string
}

// NewPasswordVerifier constructs a PasswordVerifier.
func NewPasswordVerifier(store PasswordStore, params crypto.Argon2Params, minLen int) *PasswordVerifier {
	if params.MemoryKiB == 0 {
		params = crypto.DefaultArgon2Params()
	}
	if minLen < 12 {
		minLen = 12
	}
	dummy, _ := crypto.HashPassword("lockpin-dummy-password-timing-equalizer", params)
	return &PasswordVerifier{store: store, params: params, minLen: minLen, dummyHash: dummy}
}

// Hash validates length and computes an Argon2id PHC hash outside any DB transaction.
func (p *PasswordVerifier) Hash(plaintext string) (string, error) {
	if err := crypto.ValidatePasswordLength(plaintext, p.minLen); err != nil {
		return "", err
	}
	return crypto.HashPassword(plaintext, p.params)
}

// Set validates, hashes (before DB tx), and stores a principal's password.
func (p *PasswordVerifier) Set(ctx context.Context, principalID, plaintext, actorID, clientIP string) error {
	hash, err := p.Hash(plaintext)
	if err != nil {
		return err
	}
	return p.store.SetPasswordCredential(ctx, principalID, hash, time.Now().UTC(), actorID, clientIP)
}

// Verify checks a plaintext password against the stored Argon2id hash.
func (p *PasswordVerifier) Verify(ctx context.Context, principalID, plaintext string) (bool, error) {
	cred, err := p.store.GetPasswordCredential(ctx, principalID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			if p.dummyHash != "" {
				_, _ = crypto.VerifyPassword(plaintext, p.dummyHash)
			}
			return false, nil
		}
		return false, err
	}
	return crypto.VerifyPassword(plaintext, cred.Argon2IDHash)
}
