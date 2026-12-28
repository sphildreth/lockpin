// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxPasswordLength = 1024
	argon2SaltBytes   = 16
	argon2KeyBytes    = 32
)

var (
	// ErrInvalidPasswordHash is returned when a PHC Argon2id hash string cannot be parsed.
	ErrInvalidPasswordHash = errors.New("invalid argon2id password hash")
	// ErrPasswordTooShort is returned when a password is shorter than the configured minimum.
	ErrPasswordTooShort = errors.New("password does not meet minimum length")
	// ErrPasswordTooLong is returned when a password exceeds the maximum allowed length.
	ErrPasswordTooLong = errors.New("password exceeds maximum length")
)

// Argon2Params configures Argon2id key derivation parameters.
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltBytes   uint32
	KeyBytes    uint32
}

// DefaultArgon2Params returns LockPin's default Argon2id parameters (64 MiB, t=3, p=2).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB:   65536,
		Iterations:  3,
		Parallelism: 2,
		SaltBytes:   argon2SaltBytes,
		KeyBytes:    argon2KeyBytes,
	}
}

// ValidatePasswordLength checks character count against minLen and MaxPasswordLength.
func ValidatePasswordLength(password string, minLen int) error {
	if minLen <= 0 {
		minLen = 12
	}
	n := utf8.RuneCountInString(password)
	if n < minLen {
		return fmt.Errorf("%w: minimum %d characters required", ErrPasswordTooShort, minLen)
	}
	if len(password) > MaxPasswordLength {
		return fmt.Errorf("%w: maximum %d bytes allowed", ErrPasswordTooLong, MaxPasswordLength)
	}
	return nil
}

// HashPassword computes an Argon2id hash encoded in standard PHC format.
func HashPassword(password string, params Argon2Params) (string, error) {
	if params.SaltBytes == 0 {
		params.SaltBytes = argon2SaltBytes
	}
	if params.KeyBytes == 0 {
		params.KeyBytes = argon2KeyBytes
	}
	if params.MemoryKiB == 0 || params.Iterations == 0 || params.Parallelism == 0 {
		return "", errors.New("invalid argon2id parameters")
	}

	salt := make([]byte, params.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2id salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, params.Iterations, params.MemoryKiB, params.Parallelism, params.KeyBytes)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.MemoryKiB,
		params.Iterations,
		params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a PHC Argon2id hash in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, ErrInvalidPasswordHash
	}

	var version int
	if !strings.HasPrefix(parts[2], "v=") {
		return false, ErrInvalidPasswordHash
	}
	v, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil {
		return false, ErrInvalidPasswordHash
	}
	version = v
	if version != argon2.Version {
		return false, ErrInvalidPasswordHash
	}

	var mem, iter uint64
	var par uint64
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, ErrInvalidPasswordHash
		}
		val, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, ErrInvalidPasswordHash
		}
		switch pair[0] {
		case "m":
			mem = val
		case "t":
			iter = val
		case "p":
			par = val
		default:
			return false, ErrInvalidPasswordHash
		}
	}
	if mem == 0 || iter == 0 || par == 0 || par > 255 {
		return false, ErrInvalidPasswordHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, ErrInvalidPasswordHash
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, ErrInvalidPasswordHash
	}

	actual := argon2.IDKey([]byte(password), salt, uint32(iter), uint32(mem), uint8(par), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}
