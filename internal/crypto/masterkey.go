// SPDX-License-Identifier: Apache-2.0

// Package crypto provides LockPin's cryptographic primitives: master key
// envelope encryption (HKDF-SHA256 + AES-256-GCM with row-bound AAD), Argon2id
// password hashing, constant-time token hashing, signing key generation, and
// monotonic UUIDv7 identifiers.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	MasterKeySize        = 32
	envelopeVersion byte = 0x01
	envelopeNonce        = 12
	envelopeHeader       = 1 + envelopeNonce

	hkdfInfoJWK         = "lockpin-jwk-v1"
	hkdfInfoTOTP        = "lockpin-totp-v1"
	hkdfInfoOutbox      = "lockpin-outbox-v1"
	hkdfInfoCSRF        = "lockpin-csrf-v1"
	hkdfInfoRecovery    = "lockpin-recovery-v1"
	hkdfInfoDecentDBTDE = "lockpin-decentdb-tde-v1"

	// OutboxEncryptedPrefix marks an AES-256-GCM encrypted outbox payload.
	OutboxEncryptedPrefix = "enc:v1:"
	// PendingTOTPEncryptedPrefix marks an AES-256-GCM encrypted pending TOTP enrollment secret.
	PendingTOTPEncryptedPrefix = "enc:v1:"
)

var (
	// ErrInvalidMasterKey is returned when the master key cannot be decoded or has wrong length.
	ErrInvalidMasterKey = errors.New("master key must be 32 raw bytes or 64 hex characters")
	// ErrInsecureKeyFile is returned when the master key file has group or world permissions.
	ErrInsecureKeyFile = errors.New("master key file permissions are too permissive")
	// ErrDecryptionFailed is returned when envelope decryption or AAD verification fails.
	ErrDecryptionFailed = errors.New("envelope decryption failed")
)

// LoadMasterKey loads the 32-byte master key from envValue if non-empty,
// otherwise from filePath. Both raw 32-byte keys and 64-char hex encodings
// are accepted.
func LoadMasterKey(filePath, envValue string) ([]byte, error) {
	if envValue != "" {
		return parseMasterKey([]byte(envValue))
	}
	if filePath == "" {
		return nil, ErrInvalidMasterKey
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read master key file: %w", err)
	}
	return parseMasterKey(raw)
}

// CheckKeyFilePermissions fails if filePath grants any group or world permissions.
func CheckKeyFilePermissions(filePath string) error {
	info, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("stat master key file: %w", err)
	}
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return fmt.Errorf("%w: %04o (expected 0600 or 0400)", ErrInsecureKeyFile, mode)
	}
	return nil
}

func parseMasterKey(raw []byte) ([]byte, error) {
	if len(raw) == MasterKeySize {
		out := make([]byte, MasterKeySize)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == MasterKeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == MasterKeySize {
			return decoded, nil
		}
	}
	// Handle 32-byte raw key followed by single trailing newline.
	if len(raw) == MasterKeySize+1 && raw[MasterKeySize] == '\n' {
		out := make([]byte, MasterKeySize)
		copy(out, raw[:MasterKeySize])
		return out, nil
	}
	return nil, ErrInvalidMasterKey
}

// Envelope encrypts and decrypts sensitive database columns using domain-separated
// HKDF-SHA256 subkeys and AES-256-GCM with row-bound AAD.
type Envelope struct {
	jwkAEAD        cipher.AEAD
	totpAEAD       cipher.AEAD
	outboxAEAD     cipher.AEAD
	csrfKey        []byte
	recoveryKey    []byte
	decentdbTDEKey []byte
}

// NewEnvelope derives HKDF-SHA256 subkeys from masterKey and prepares AES-256-GCM ciphers.
func NewEnvelope(masterKey []byte) (*Envelope, error) {
	if len(masterKey) != MasterKeySize {
		return nil, ErrInvalidMasterKey
	}
	jwkKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoJWK, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive jwk subkey: %w", err)
	}
	totpKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoTOTP, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive totp subkey: %w", err)
	}
	outboxKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoOutbox, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive outbox subkey: %w", err)
	}
	csrfKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoCSRF, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive csrf subkey: %w", err)
	}
	recoveryKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoRecovery, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive recovery subkey: %w", err)
	}
	decentdbTDEKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfoDecentDBTDE, MasterKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive decentdb tde subkey: %w", err)
	}

	jwkAEAD, err := newGCM(jwkKey)
	if err != nil {
		return nil, err
	}
	totpAEAD, err := newGCM(totpKey)
	if err != nil {
		return nil, err
	}
	outboxAEAD, err := newGCM(outboxKey)
	if err != nil {
		return nil, err
	}
	return &Envelope{
		jwkAEAD:        jwkAEAD,
		totpAEAD:       totpAEAD,
		outboxAEAD:     outboxAEAD,
		csrfKey:        csrfKey,
		recoveryKey:    recoveryKey,
		decentdbTDEKey: decentdbTDEKey,
	}, nil
}

// DecentDBKeyHex returns the hex-encoded HKDF-derived 256-bit key for DecentDB TDE.
func (e *Envelope) DecentDBKeyHex() string {
	return hex.EncodeToString(e.decentdbTDEKey)
}

// HashRecoveryCode computes a keyed HMAC-SHA256 digest of a normalized recovery
// code bound to principalID using the HKDF-derived recovery subkey.
func (e *Envelope) HashRecoveryCode(principalID, code string) []byte {
	mac := hmac.New(sha256.New, e.recoveryKey)
	mac.Write([]byte("recovery-v2:" + principalID + ":" + NormalizeRecoveryCode(code)))
	return mac.Sum(nil)
}

// CSRFKey returns a copy of the HKDF-derived CSRF HMAC key so all replicas
// sharing the same master key validate each other's CSRF tokens.
func (e *Envelope) CSRFKey() []byte {
	out := make([]byte, len(e.csrfKey))
	copy(out, e.csrfKey)
	return out
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	return aead, nil
}

// EncryptJWK encrypts a signing key private payload bound to (kid, alg).
func (e *Envelope) EncryptJWK(kid, alg string, plaintext []byte) ([]byte, error) {
	return seal(e.jwkAEAD, jwkAAD(kid, alg), plaintext)
}

// DecryptJWK decrypts a signing key private payload and verifies its (kid, alg) AAD.
func (e *Envelope) DecryptJWK(kid, alg string, ciphertext []byte) ([]byte, error) {
	return open(e.jwkAEAD, jwkAAD(kid, alg), ciphertext)
}

// EncryptTOTP encrypts a principal's TOTP secret bound to principalID.
func (e *Envelope) EncryptTOTP(principalID string, plaintext []byte) ([]byte, error) {
	return seal(e.totpAEAD, totpAAD(principalID), plaintext)
}

// DecryptTOTP decrypts a principal's TOTP secret and verifies its principalID AAD.
func (e *Envelope) DecryptTOTP(principalID string, ciphertext []byte) ([]byte, error) {
	return open(e.totpAEAD, totpAAD(principalID), ciphertext)
}

// EncryptPendingTOTP encrypts an in-flight TOTP enrollment secret bound to (txID, principalID).
func (e *Envelope) EncryptPendingTOTP(txID, principalID string, plaintext []byte) (string, error) {
	ct, err := seal(e.totpAEAD, pendingTOTPAAD(txID, principalID), plaintext)
	if err != nil {
		return "", err
	}
	return PendingTOTPEncryptedPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptPendingTOTP decrypts an in-flight TOTP enrollment secret. Plaintext values
// without PendingTOTPEncryptedPrefix are rejected.
func (e *Envelope) DecryptPendingTOTP(txID, principalID, stored string) ([]byte, error) {
	if !strings.HasPrefix(stored, PendingTOTPEncryptedPrefix) {
		return nil, ErrDecryptionFailed
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, PendingTOTPEncryptedPrefix))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return open(e.totpAEAD, pendingTOTPAAD(txID, principalID), raw)
}

// EncryptOutboxPayload encrypts an outbox message payload bound to msgID.
func (e *Envelope) EncryptOutboxPayload(msgID string, plaintext []byte) (string, error) {
	ct, err := seal(e.outboxAEAD, outboxAAD(msgID), plaintext)
	if err != nil {
		return "", err
	}
	return OutboxEncryptedPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptOutboxPayload decrypts an outbox payload encrypted with EncryptOutboxPayload.
// Unprefixed plaintext payloads are returned unchanged for backward compatibility.
func (e *Envelope) DecryptOutboxPayload(msgID, stored string) ([]byte, error) {
	if !strings.HasPrefix(stored, OutboxEncryptedPrefix) {
		return []byte(stored), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, OutboxEncryptedPrefix))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return open(e.outboxAEAD, outboxAAD(msgID), raw)
}

func jwkAAD(kid, alg string) []byte {
	return []byte("signing_keys:private_key:" + kid + ":" + alg)
}

func totpAAD(principalID string) []byte {
	return []byte("credentials_totp:secret:" + principalID)
}

func pendingTOTPAAD(txID, principalID string) []byte {
	return []byte("pending_auth_transactions:totp_secret:" + txID + ":" + principalID)
}

func outboxAAD(msgID string) []byte {
	return []byte("outbox_messages:payload_json:" + msgID)
}

func seal(aead cipher.AEAD, aad, plaintext []byte) ([]byte, error) {
	out := make([]byte, envelopeHeader, envelopeHeader+len(plaintext)+aead.Overhead())
	out[0] = envelopeVersion
	if _, err := io.ReadFull(rand.Reader, out[1:envelopeHeader]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return aead.Seal(out, out[1:envelopeHeader], plaintext, aad), nil
}

func open(aead cipher.AEAD, aad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < envelopeHeader+aead.Overhead() {
		return nil, ErrDecryptionFailed
	}
	if ciphertext[0] != envelopeVersion {
		return nil, ErrDecryptionFailed
	}
	nonce := ciphertext[1:envelopeHeader]
	body := ciphertext[envelopeHeader:]
	plaintext, err := aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}
