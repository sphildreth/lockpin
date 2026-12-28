// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

// Unambiguous base32-like alphabet (omits 0, O, 1, I, L) for human-typed recovery codes.
const recoveryAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// GenerateToken returns a cryptographically random URL-safe base64 token and its SHA-256 hash.
func GenerateToken(numBytes int) (raw string, sha256Hash []byte, err error) {
	if numBytes < 16 {
		return "", nil, fmt.Errorf("token entropy must be >= 16 bytes, got %d", numBytes)
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashTokenSHA256(raw), nil
}

// HashTokenSHA256 computes the SHA-256 digest of a raw bearer token.
func HashTokenSHA256(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// EqualHash compares two hash digests in constant time.
func EqualHash(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// GenerateRecoveryCodes generates count human-friendly single-use recovery codes
// formatted as XXXXX-XXXXX alongside their SHA-256 hashes.
func GenerateRecoveryCodes(count int) (plaintexts []string, hashes [][]byte, err error) {
	if count <= 0 {
		return nil, nil, fmt.Errorf("recovery code count must be positive, got %d", count)
	}
	plaintexts = make([]string, count)
	hashes = make([][]byte, count)

	buf := make([]byte, 10)
	alphaLen := byte(len(recoveryAlphabet))
	// Reject bytes >= maxUnbiased to avoid modulo bias.
	maxUnbiased := byte(256 - (256 % len(recoveryAlphabet)))

	for i := 0; i < count; i++ {
		for j := 0; j < len(buf); {
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, nil, fmt.Errorf("generate recovery code: %w", err)
			}
			if b[0] >= maxUnbiased {
				continue
			}
			buf[j] = recoveryAlphabet[b[0]%alphaLen]
			j++
		}
		code := string(buf[:5]) + "-" + string(buf[5:])
		plaintexts[i] = code
		hashes[i] = HashRecoveryCode(code)
	}
	return plaintexts, hashes, nil
}

// NormalizeRecoveryCode uppercases and strips hyphens and whitespace.
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for _, r := range strings.ToUpper(code) {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// HashRecoveryCode normalizes a recovery code and returns its SHA-256 digest.
func HashRecoveryCode(code string) []byte {
	return HashTokenSHA256("recovery:" + NormalizeRecoveryCode(code))
}
