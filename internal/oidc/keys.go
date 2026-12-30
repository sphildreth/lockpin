// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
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
	store             KeyStore
	envelope          *lockcrypto.Envelope
	issuer            string
	enableLegacyRS256 bool

	mu              sync.RWMutex
	active          map[string]*loadedKey // alg -> active key
	verify          map[string]*loadedKey // kid -> active or verify_only key
	pubSet          []json.RawMessage
	lastReload      time.Time
	evacuationEpoch atomic.Int64
}

// SetEvacuationEpoch records the latest committed Level 2 evacuation epoch so
// SignJWT stamps new tokens and VerifyJWT rejects pre-evacuation tokens.
func (m *KeyManager) SetEvacuationEpoch(epoch int64) {
	if epoch < 0 {
		epoch = 0
	}
	m.evacuationEpoch.Store(epoch)
}

// EvacuationEpoch returns the currently cached Level 2 evacuation epoch.
func (m *KeyManager) EvacuationEpoch() int64 {
	return m.evacuationEpoch.Load()
}

// SetLegacyRS256 controls whether legacy RS256 signing keys are loaded,
// served in JWKS, accepted for verification, or allowed to rotate.
func (m *KeyManager) SetLegacyRS256(enabled bool) {
	m.mu.Lock()
	m.enableLegacyRS256 = enabled
	m.mu.Unlock()
}

// ActiveAlgorithms returns the deterministically ordered list of asymmetric
// signing algorithms with active keys currently loaded in the key ring.
func (m *KeyManager) ActiveAlgorithms() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	preferred := []string{string(lockcrypto.AlgEdDSA), string(lockcrypto.AlgES256), string(lockcrypto.AlgRS256)}
	out := make([]string, 0, len(m.active))
	seen := make(map[string]struct{}, len(m.active))
	for _, alg := range preferred {
		if m.active[alg] != nil {
			out = append(out, alg)
			seen[alg] = struct{}{}
		}
	}
	var extras []string
	for alg, k := range m.active {
		if k == nil {
			continue
		}
		if _, ok := seen[alg]; !ok {
			extras = append(extras, alg)
		}
	}
	sort.Strings(extras)
	return append(out, extras...)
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

	m.mu.RLock()
	legacyRS256 := m.enableLegacyRS256
	m.mu.RUnlock()

	for _, k := range keys {
		if k.Status == storage.KeyStatusRetired {
			continue
		}
		if k.Alg == string(lockcrypto.AlgRS256) && !legacyRS256 {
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

// InvalidateKeys clears all cached signing and verification keys so token
// signing and verification fail closed until the next successful Reload.
func (m *KeyManager) InvalidateKeys() {
	m.mu.Lock()
	m.active = make(map[string]*loadedKey)
	m.verify = make(map[string]*loadedKey)
	m.pubSet = nil
	m.lastReload = time.Time{}
	m.mu.Unlock()
}

// VerifyStartup reloads keys and verifies an active EdDSA key exists (and an
// active RS256 key when legacy RS256 is explicitly enabled).
func (m *KeyManager) VerifyStartup(ctx context.Context) error {
	if err := m.Reload(ctx, time.Now().UTC()); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active[string(lockcrypto.AlgEdDSA)] == nil {
		return errors.New("no active EdDSA signing key available")
	}
	if m.enableLegacyRS256 && m.active[string(lockcrypto.AlgRS256)] == nil {
		return errors.New("no active RS256 signing key available (required when enable_legacy_rs256 is true)")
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

	signedClaims := make(map[string]any, len(claims)+1)
	for k, v := range claims {
		signedClaims[k] = v
	}
	// Always stamp the authoritative evacuation epoch; never trust a
	// caller-provided value (for example, a custom group/role claim name).
	signedClaims["le"] = m.evacuationEpoch.Load()

	signerOpts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", lk.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: sigAlg, Key: lk.signer}, signerOpts)
	if err != nil {
		return "", fmt.Errorf("create jwt signer: %w", err)
	}
	return jwt.Signed(signer).Claims(signedClaims).Serialize()
}

// VerifyJWT parses and verifies a compact JWT against active and verify_only keys,
// checking algorithm whitelist, key algorithm binding, signature, issuer, and expiration.
func (m *KeyManager) VerifyJWT(tokenStr string) (map[string]any, error) {
	m.mu.RLock()
	legacyRS256 := m.enableLegacyRS256
	m.mu.RUnlock()
	allowedAlgs := []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256}
	if legacyRS256 {
		allowedAlgs = append(allowedAlgs, jose.RS256)
	}
	parsed, err := jwt.ParseSigned(tokenStr, allowedAlgs)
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
	if curEpoch := m.evacuationEpoch.Load(); curEpoch > 0 {
		tokenEpoch := int64(-1)
		switch v := allClaims["le"].(type) {
		case float64:
			tokenEpoch = int64(v)
		case int64:
			tokenEpoch = v
		case int:
			tokenEpoch = int64(v)
		case json.Number:
			if n, nErr := v.Int64(); nErr == nil {
				tokenEpoch = n
			}
		}
		if tokenEpoch < curEpoch {
			return nil, errors.New("token invalidated by emergency evacuation epoch")
		}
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
	m.mu.RLock()
	legacyRS256 := m.enableLegacyRS256
	m.mu.RUnlock()
	if alg == string(lockcrypto.AlgRS256) && !legacyRS256 {
		return storage.SigningKey{}, errors.New("RS256 is disabled; enable security.enable_legacy_rs256 (ENABLE_LEGACY_RS256=true) to generate or rotate legacy RS256 keys")
	}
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
