// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	lockcrypto "github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

// KeyStore is the narrow persistence contract needed by KeyManager.
type KeyStore interface {
	ListSigningKeys(ctx context.Context) ([]storage.SigningKey, error)
	RotateSigningKey(ctx context.Context, alg string, newKey storage.SigningKey, verifyUntil, now time.Time, actorID, clientIP string) error
}

type loadedKey struct {
	kid       string
	alg       string
	status    string
	publicJWK jose.JSONWebKey
	pubRaw    json.RawMessage
	signer    crypto.Signer
	expiresAt *time.Time
}

// KeyManager caches decrypted signing keys and public JWKs loaded from storage
// using LockPin's master-key AAD envelope.
type KeyManager struct {
	store    KeyStore
	envelope *lockcrypto.Envelope
	issuer   string

	mu         sync.RWMutex
	active     map[string]*loadedKey // alg -> active key
	verify     map[string]*loadedKey // kid -> active or verify_only key
	pubSet     []json.RawMessage
	lastReload time.Time
}

// NewKeyManager constructs a KeyManager.
func NewKeyManager(store KeyStore, envelope *lockcrypto.Envelope, issuer string) *KeyManager {
	return &KeyManager{
		store:    store,
		envelope: envelope,
		issuer:   issuer,
		active:   make(map[string]*loadedKey),
		verify:   make(map[string]*loadedKey),
	}
}

// Reload loads and decrypts all active and non-expired verify_only signing keys.
// Fails closed if any key fails AES-256-GCM AAD verification.
func (m *KeyManager) Reload(ctx context.Context, now time.Time) error {
	keys, err := m.store.ListSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("list signing keys: %w", err)
	}
	active := make(map[string]*loadedKey)
	verify := make(map[string]*loadedKey)
	var pubSet []json.RawMessage

	for _, k := range keys {
		if k.Status == storage.KeyStatusRetired {
			continue
		}
		if k.Status == storage.KeyStatusVerifyOnly && k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
			continue
		}
		var pubJWK jose.JSONWebKey
		if err := json.Unmarshal([]byte(k.PublicJWKJSON), &pubJWK); err != nil {
			return fmt.Errorf("parse public JWK %s: %w", k.KID, err)
		}
		lk := &loadedKey{
			kid:       k.KID,
			alg:       k.Alg,
			status:    k.Status,
			publicJWK: pubJWK,
			pubRaw:    json.RawMessage(k.PublicJWKJSON),
			expiresAt: k.ExpiresAt,
		}
		if k.Status == storage.KeyStatusActive {
			pemBytes, err := m.envelope.DecryptJWK(k.KID, k.Alg, k.PrivateKeyCiphertext)
			if err != nil {
				return fmt.Errorf("decrypt active signing key %s (%s): %w", k.KID, k.Alg, err)
			}
			signer, _, err := lockcrypto.ParsePrivateKeyPEM(pemBytes)
			if err != nil {
				return fmt.Errorf("parse active signing key %s: %w", k.KID, err)
			}
			lk.signer = signer
			if _, exists := active[k.Alg]; !exists {
				active[k.Alg] = lk
			}
		}
		verify[k.KID] = lk
		pubSet = append(pubSet, lk.pubRaw)
	}

	m.mu.Lock()
	m.active = active
	m.verify = verify
	m.pubSet = pubSet
	m.lastReload = now
	m.mu.Unlock()
	return nil
}

// VerifyStartup reloads keys and verifies at least one active RS256 and one active EdDSA key exist.
func (m *KeyManager) VerifyStartup(ctx context.Context) error {
	if err := m.Reload(ctx, time.Now().UTC()); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active[string(lockcrypto.AlgRS256)] == nil {
		return errors.New("no active RS256 signing key available")
	}
	if m.active[string(lockcrypto.AlgEdDSA)] == nil {
		return errors.New("no active EdDSA signing key available")
	}
	return nil
}

// SignJWT signs claims as a compact JWS using the active key for alg (EdDSA, ES256, or RS256).
// Refuses to silently fall back to a different algorithm when alg has no active key.
func (m *KeyManager) SignJWT(alg string, claims map[string]any) (string, error) {
	if alg == "" {
		alg = string(lockcrypto.AlgEdDSA)
	}
	m.mu.RLock()
	lk := m.active[alg]
	stale := m.lastReload.IsZero() || time.Since(m.lastReload) >= 30*time.Second
	m.mu.RUnlock()
	if lk == nil || stale {
		_ = m.Reload(context.Background(), time.Now().UTC())
		m.mu.RLock()
		lk = m.active[alg]
		m.mu.RUnlock()
	}
	if lk == nil || lk.signer == nil {
		return "", fmt.Errorf("no active signing key for algorithm %q", alg)
	}

	var sigAlg jose.SignatureAlgorithm
	switch lk.alg {
	case string(lockcrypto.AlgRS256):
		sigAlg = jose.RS256
	case string(lockcrypto.AlgEdDSA):
		sigAlg = jose.EdDSA
	case string(lockcrypto.AlgES256):
		sigAlg = jose.ES256
	default:
		return "", fmt.Errorf("unsupported signing alg %q", lk.alg)
	}

	signerOpts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", lk.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: sigAlg, Key: lk.signer}, signerOpts)
	if err != nil {
		return "", fmt.Errorf("create jwt signer: %w", err)
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// VerifyJWT parses and verifies a compact JWT against active and verify_only keys,
// checking algorithm whitelist, key algorithm binding, signature, issuer, and expiration.
func (m *KeyManager) VerifyJWT(tokenStr string) (map[string]any, error) {
	parsed, err := jwt.ParseSigned(tokenStr, []jose.SignatureAlgorithm{jose.RS256, jose.EdDSA, jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("parse jwt: %w", err)
	}
	if len(parsed.Headers) == 0 {
		return nil, errors.New("jwt missing headers")
	}
	kid := parsed.Headers[0].KeyID

	m.mu.RLock()
	lk := m.verify[kid]
	canReload := m.lastReload.IsZero() || time.Since(m.lastReload) >= 2*time.Second
	m.mu.RUnlock()
	if lk == nil && canReload {
		_ = m.Reload(context.Background(), time.Now().UTC())
		m.mu.RLock()
		lk = m.verify[kid]
		m.mu.RUnlock()
	}
	if lk == nil {
		return nil, fmt.Errorf("unknown signing key kid %q", kid)
	}
	if parsed.Headers[0].Algorithm != lk.alg {
		return nil, fmt.Errorf("jwt algorithm %q does not match key algorithm %q", parsed.Headers[0].Algorithm, lk.alg)
	}

	var stdClaims jwt.Claims
	var allClaims map[string]any
	if err := parsed.Claims(lk.publicJWK.Key, &stdClaims, &allClaims); err != nil {
		return nil, fmt.Errorf("verify jwt signature: %w", err)
	}
	if err := stdClaims.Validate(jwt.Expected{
		Issuer: m.issuer,
		Time:   time.Now().UTC(),
	}); err != nil {
		return nil, fmt.Errorf("validate jwt claims: %w", err)
	}
	return allClaims, nil
}

// PublicJWKS returns the serialized public JWK set JSON entries.
func (m *KeyManager) PublicJWKS(ctx context.Context) ([]json.RawMessage, error) {
	if err := m.Reload(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]json.RawMessage, len(m.pubSet))
	copy(out, m.pubSet)
	return out, nil
}

// RotateKey generates a new signing key for alg, encrypts it with row-bound AAD,
// promotes it to active (demoting prior active keys to verify_only), and reloads cache.
func (m *KeyManager) RotateKey(ctx context.Context, alg string, verifyGrace time.Duration, actorID, clientIP string) (storage.SigningKey, error) {
	if verifyGrace <= 0 {
		verifyGrace = 7 * 24 * time.Hour
	}
	kp, err := lockcrypto.GenerateSigningKey(lockcrypto.SigningAlgorithm(alg))
	if err != nil {
		return storage.SigningKey{}, err
	}
	ct, err := m.envelope.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
	if err != nil {
		return storage.SigningKey{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	rec := storage.SigningKey{
		KID:                  kp.KID,
		Alg:                  string(kp.Alg),
		Status:               storage.KeyStatusActive,
		PublicJWKJSON:        kp.PublicJWKJSON,
		PrivateKeyCiphertext: ct,
		CreatedAt:            now,
	}
	if err := m.store.RotateSigningKey(ctx, string(kp.Alg), rec, now.Add(verifyGrace), now, actorID, clientIP); err != nil {
		return storage.SigningKey{}, err
	}
	if err := m.Reload(ctx, now); err != nil {
		return storage.SigningKey{}, err
	}
	return rec, nil
}
