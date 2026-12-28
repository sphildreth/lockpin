// SPDX-License-Identifier: Apache-2.0

package methods

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

const DefaultRecoveryCodeCount = 10

// ErrInvalidTOTPCode is returned when a TOTP verification code does not match.
var ErrInvalidTOTPCode = errors.New("invalid verification code")

// TOTPStore is the narrow persistence contract for TOTP and recovery codes.
type TOTPStore interface {
	SetTOTPCredential(ctx context.Context, cred storage.TOTPCredential, actorID, clientIP string) error
	GetTOTPCredential(ctx context.Context, principalID string) (storage.TOTPCredential, error)
	DeleteTOTPCredential(ctx context.Context, principalID, actorID, clientIP string) error
	ReplaceRecoveryCodes(ctx context.Context, principalID string, codes []storage.RecoveryCode, actorID, clientIP string) error
	ConsumeRecoveryCode(ctx context.Context, principalID string, codeSHA256 []byte, now time.Time, clientIP string) error
	CountUnusedRecoveryCodes(ctx context.Context, principalID string) (int, error)
}

// TOTPService handles RFC 6238 TOTP enrollment, verification, local QR rendering,
// master-key AAD encryption, and single-use recovery codes.
type TOTPService struct {
	store    TOTPStore
	envelope *crypto.Envelope
	issuer   string
}

// NewTOTPService constructs a TOTPService.
func NewTOTPService(store TOTPStore, envelope *crypto.Envelope, issuer string) *TOTPService {
	return &TOTPService{store: store, envelope: envelope, issuer: issuer}
}

// TOTPEnrollment holds newly generated TOTP setup material rendered locally.
type TOTPEnrollment struct {
	Secret     string
	OTPAuthURL string
	QRCodePNG  []byte
}

// BeginEnrollment generates a new TOTP secret and local PNG QR code with zero external calls.
func (s *TOTPService) BeginEnrollment(accountName string) (*TOTPEnrollment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, fmt.Errorf("generate totp key: %w", err)
	}
	img, err := key.Image(220, 220)
	if err != nil {
		return nil, fmt.Errorf("render totp qr image: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("encode totp qr png: %w", err)
	}
	return &TOTPEnrollment{
		Secret:     key.Secret(),
		OTPAuthURL: key.URL(),
		QRCodePNG:  buf.Bytes(),
	}, nil
}

// ConfirmEnrollment verifies a live TOTP code, encrypts the secret bound to principalID,
// stores it, and generates single-use recovery codes returned plaintext once.
func (s *TOTPService) ConfirmEnrollment(ctx context.Context, principalID, secret, code, actorID, clientIP string) ([]string, error) {
	cleanCode := strings.TrimSpace(code)
	if !totp.Validate(cleanCode, strings.TrimSpace(secret)) {
		return nil, ErrInvalidTOTPCode
	}
	ct, err := s.envelope.EncryptTOTP(principalID, []byte(strings.TrimSpace(secret)))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.store.SetTOTPCredential(ctx, storage.TOTPCredential{
		PrincipalID:      principalID,
		SecretCiphertext: ct,
		Digits:           6,
		Period:           30,
		VerifiedAt:       &now,
	}, actorID, clientIP); err != nil {
		return nil, err
	}
	return s.RegenerateRecoveryCodes(ctx, principalID, actorID, clientIP)
}

// VerifyCode decrypts the stored TOTP secret (verifying principalID AAD) and validates code.
func (s *TOTPService) VerifyCode(ctx context.Context, principalID, code string) (bool, error) {
	cred, err := s.store.GetTOTPCredential(ctx, principalID)
	if err != nil {
		return false, err
	}
	if cred.VerifiedAt == nil {
		return false, storage.ErrNotFound
	}
	secretBytes, err := s.envelope.DecryptTOTP(principalID, cred.SecretCiphertext)
	if err != nil {
		return false, err
	}
	return totp.Validate(strings.TrimSpace(code), string(secretBytes)), nil
}

// IsEnrolled reports whether the principal has a verified TOTP factor.
func (s *TOTPService) IsEnrolled(ctx context.Context, principalID string) (bool, error) {
	cred, err := s.store.GetTOTPCredential(ctx, principalID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return cred.VerifiedAt != nil, nil
}

// Delete removes the principal's TOTP credential.
func (s *TOTPService) Delete(ctx context.Context, principalID, actorID, clientIP string) error {
	return s.store.DeleteTOTPCredential(ctx, principalID, actorID, clientIP)
}

// RegenerateRecoveryCodes creates a fresh set of hashed single-use recovery codes.
func (s *TOTPService) RegenerateRecoveryCodes(ctx context.Context, principalID, actorID, clientIP string) ([]string, error) {
	plain, hashes, err := crypto.GenerateRecoveryCodes(DefaultRecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	rows := make([]storage.RecoveryCode, len(hashes))
	for i, h := range hashes {
		rows[i] = storage.RecoveryCode{
			ID:          crypto.NewUUIDv7(),
			PrincipalID: principalID,
			CodeSHA256:  h,
		}
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, principalID, rows, actorID, clientIP); err != nil {
		return nil, err
	}
	return plain, nil
}

// VerifyAndConsumeRecoveryCode atomically consumes a single-use recovery code.
func (s *TOTPService) VerifyAndConsumeRecoveryCode(ctx context.Context, principalID, code string, now time.Time, clientIP string) error {
	hash := crypto.HashRecoveryCode(code)
	return s.store.ConsumeRecoveryCode(ctx, principalID, hash, now, clientIP)
}

// CountUnusedRecoveryCodes returns how many unconsumed recovery codes remain.
func (s *TOTPService) CountUnusedRecoveryCodes(ctx context.Context, principalID string) (int, error) {
	return s.store.CountUnusedRecoveryCodes(ctx, principalID)
}
