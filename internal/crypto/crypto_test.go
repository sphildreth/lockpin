// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func randomMasterKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, MasterKeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

func TestLoadMasterKeyFormatsAndPermissions(t *testing.T) {
	key := randomMasterKey(t)
	hexKey := hex.EncodeToString(key)

	// Env hex
	got, err := LoadMasterKey("", hexKey)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("env hex failed: err=%v", err)
	}

	// File raw 32 bytes with 0600
	dir := t.TempDir()
	rawFile := filepath.Join(dir, "raw.key")
	if err := os.WriteFile(rawFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyFilePermissions(rawFile); err != nil {
		t.Fatalf("0600 should pass: %v", err)
	}
	got, err = LoadMasterKey(rawFile, "")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("raw file failed: err=%v", err)
	}

	// File hex with trailing newline and 0644 (permission check must fail)
	hexFile := filepath.Join(dir, "hex.key")
	if err := os.WriteFile(hexFile, []byte(hexKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyFilePermissions(hexFile); !errors.Is(err, ErrInsecureKeyFile) {
		t.Fatalf("0644 should fail with ErrInsecureKeyFile, got %v", err)
	}
	got, err = LoadMasterKey(hexFile, "")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("hex file failed: err=%v", err)
	}

	// Invalid length
	if _, err := LoadMasterKey("", "too-short"); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
	}
}

func TestEnvelopeAADTamperAndSwap_T11(t *testing.T) {
	key1 := randomMasterKey(t)
	key2 := randomMasterKey(t)

	env1, err := NewEnvelope(key1)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := NewEnvelope(key2)
	if err != nil {
		t.Fatal(err)
	}

	// JWK roundtrip
	ptJWK := []byte("-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n")
	ctJWK, err := env1.EncryptJWK("rsa-1", "RS256", ptJWK)
	if err != nil {
		t.Fatal(err)
	}
	got, err := env1.DecryptJWK("rsa-1", "RS256", ctJWK)
	if err != nil || !bytes.Equal(got, ptJWK) {
		t.Fatalf("jwk roundtrip failed: err=%v", err)
	}

	// Swap kid/alg AAD must fail
	if _, err := env1.DecryptJWK("rsa-2", "RS256", ctJWK); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on kid swap, got %v", err)
	}
	if _, err := env1.DecryptJWK("rsa-1", "EdDSA", ctJWK); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on alg swap, got %v", err)
	}

	// Wrong master key must fail
	if _, err := env2.DecryptJWK("rsa-1", "RS256", ctJWK); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong master key, got %v", err)
	}

	// Bit flip tampering must fail
	tampered := append([]byte(nil), ctJWK...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := env1.DecryptJWK("rsa-1", "RS256", tampered); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on tampered ciphertext, got %v", err)
	}

	// TOTP roundtrip & cross-principal swap
	ptTOTP := []byte("JBSWY3DPEHPK3PXP")
	ctTOTP, err := env1.EncryptTOTP("principal-a", ptTOTP)
	if err != nil {
		t.Fatal(err)
	}
	gotTOTP, err := env1.DecryptTOTP("principal-a", ctTOTP)
	if err != nil || !bytes.Equal(gotTOTP, ptTOTP) {
		t.Fatalf("totp roundtrip failed: err=%v", err)
	}
	if _, err := env1.DecryptTOTP("principal-b", ctTOTP); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on principal swap, got %v", err)
	}
	// Cross-domain JWK/TOTP subkey separation must also fail
	if _, err := env1.DecryptJWK("principal-a", "TOTP", ctTOTP); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed across HKDF domains, got %v", err)
	}
}

func TestArgon2Password_T03(t *testing.T) {
	if err := ValidatePasswordLength("short", 12); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("expected ErrPasswordTooShort, got %v", err)
	}
	if err := ValidatePasswordLength(strings.Repeat("a", MaxPasswordLength+1), 12); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong, got %v", err)
	}
	if err := ValidatePasswordLength("correct horse battery staple", 12); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}

	// Use RFC 9106 floor parameters in unit test for speed while keeping PHC format identical.
	params := Argon2Params{MemoryKiB: 19456, Iterations: 2, Parallelism: 1, SaltBytes: 16, KeyBytes: 32}
	hash, err := HashPassword("correct horse battery staple", params)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected PHC format: %q", hash)
	}

	ok, err := VerifyPassword("correct horse battery staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verify true, got ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong password value", hash)
	if err != nil || ok {
		t.Fatalf("expected password verify false, got ok=%v err=%v", ok, err)
	}
	if _, err := VerifyPassword("x", "$bcrypt$bad"); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("expected ErrInvalidPasswordHash, got %v", err)
	}
}

func TestTokensAndRecoveryCodes(t *testing.T) {
	raw, hash, err := GenerateToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if len(hash) != 32 || !EqualHash(hash, HashTokenSHA256(raw)) {
		t.Fatal("token hash mismatch")
	}
	if EqualHash(hash, HashTokenSHA256(raw+"x")) {
		t.Fatal("expected different token hashes")
	}

	codes, hashes, err := GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 || len(hashes) != 8 {
		t.Fatalf("expected 8 codes/hashes")
	}
	for i, c := range codes {
		if len(c) != 11 || c[5] != '-' {
			t.Fatalf("unexpected code format: %q", c)
		}
		lowerNoDash := strings.ToLower(strings.ReplaceAll(c, "-", ""))
		if !EqualHash(hashes[i], HashRecoveryCode("  "+lowerNoDash+" ")) {
			t.Fatalf("normalized recovery code did not match hash for %q", c)
		}
	}

	env, err := NewEnvelope(randomMasterKey(t))
	if err != nil {
		t.Fatal(err)
	}
	hmacA := env.HashRecoveryCode("principal-a", codes[0])
	hmacB := env.HashRecoveryCode("principal-b", codes[0])
	if EqualHash(hmacA, hmacB) {
		t.Fatal("expected keyed recovery code HMAC to be bound to principal ID")
	}
	if EqualHash(hmacA, hashes[0]) {
		t.Fatal("expected keyed recovery code HMAC to differ from legacy SHA-256")
	}
	lowerNoDash := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	if !EqualHash(hmacA, env.HashRecoveryCode("principal-a", " "+lowerNoDash+" ")) {
		t.Fatal("expected normalized keyed recovery code HMAC to match")
	}
}

func TestGenerateSigningKeysAndEnvelopeRoundtrip(t *testing.T) {
	env, err := NewEnvelope(randomMasterKey(t))
	if err != nil {
		t.Fatal(err)
	}

	for _, alg := range []SigningAlgorithm{AlgRS256, AlgEdDSA, AlgES256} {
		kp, err := GenerateSigningKey(alg)
		if err != nil {
			t.Fatalf("GenerateSigningKey(%s): %v", alg, err)
		}
		if kp.Alg != alg || kp.KID == "" || kp.Signer == nil {
			t.Fatalf("incomplete keypair for %s", alg)
		}
		var jwk map[string]any
		if err := json.Unmarshal([]byte(kp.PublicJWKJSON), &jwk); err != nil {
			t.Fatalf("invalid public JWK JSON: %v", err)
		}
		if jwk["alg"] != string(alg) || jwk["kid"] != kp.KID || jwk["use"] != "sig" {
			t.Fatalf("unexpected JWK fields: %v", jwk)
		}
		if _, hasPriv := jwk["d"]; hasPriv {
			t.Fatalf("public JWK must not contain private exponent 'd'")
		}
		if alg == AlgES256 {
			if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
				t.Fatalf("unexpected ES256 JWK curve/type: %v", jwk)
			}
			for _, coord := range []string{"x", "y"} {
				s, _ := jwk[coord].(string)
				b, err := base64.RawURLEncoding.DecodeString(s)
				if err != nil || len(b) != 32 {
					t.Fatalf("ES256 coordinate %q must decode to 32 bytes, got %d err=%v", coord, len(b), err)
				}
			}
		}

		ct, err := env.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := env.DecryptJWK(kp.KID, string(kp.Alg), ct)
		if err != nil {
			t.Fatal(err)
		}
		_, parsedAlg, err := ParsePrivateKeyPEM(pt)
		if err != nil || parsedAlg != alg {
			t.Fatalf("ParsePrivateKeyPEM mismatch: alg=%q err=%v", parsedAlg, err)
		}
	}
}

func TestUUIDv7MonotonicAndValid(t *testing.T) {
	prev := NewUUIDv7()
	if !IsValidUUID(prev) {
		t.Fatalf("invalid UUIDv7: %q", prev)
	}
	if prev[14] != '7' {
		t.Fatalf("expected version 7 nibble at index 14, got %q", prev)
	}
	for i := 0; i < 200; i++ {
		next := NewUUIDv7()
		if !IsValidUUID(next) {
			t.Fatalf("invalid UUIDv7: %q", next)
		}
		if next <= prev {
			t.Fatalf("UUIDv7 not strictly monotonic: prev=%q next=%q", prev, next)
		}
		prev = next
	}
	if IsValidUUID("not-a-uuid") {
		t.Fatal("expected invalid UUID to fail")
	}
}

func TestEnvelopeOutboxPayloadEncryption(t *testing.T) {
	mk := make([]byte, MasterKeySize)
	for i := range mk {
		mk[i] = byte(i + 1)
	}
	env, err := NewEnvelope(mk)
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte(`{"to":"alice@example.com","enroll_url":"https://auth.example.com/enroll?token=secret"}`)
	enc, err := env.EncryptOutboxPayload("msg-1", pt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, OutboxEncryptedPrefix) || strings.Contains(enc, "secret") {
		t.Fatalf("expected encrypted prefix without plaintext leak, got %q", enc)
	}
	dec, err := env.DecryptOutboxPayload("msg-1", enc)
	if err != nil || string(dec) != string(pt) {
		t.Fatalf("decrypt mismatch: got %q err=%v", dec, err)
	}
	// Wrong msgID AAD must fail closed.
	if _, err := env.DecryptOutboxPayload("msg-2", enc); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on swapped msgID, got %v", err)
	}
}

func TestDecentDBKeyHex(t *testing.T) {
	k1 := randomMasterKey(t)
	k2 := randomMasterKey(t)
	env1a, err := NewEnvelope(k1)
	if err != nil {
		t.Fatal(err)
	}
	env1b, err := NewEnvelope(k1)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := NewEnvelope(k2)
	if err != nil {
		t.Fatal(err)
	}
	h1a := env1a.DecentDBKeyHex()
	if len(h1a) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(h1a))
	}
	if _, err := hex.DecodeString(h1a); err != nil {
		t.Fatalf("invalid hex key: %v", err)
	}
	if h1a != env1b.DecentDBKeyHex() {
		t.Fatal("expected deterministic DecentDBKeyHex for same master key")
	}
	if h1a == env2.DecentDBKeyHex() {
		t.Fatal("expected distinct DecentDBKeyHex for different master keys")
	}
}
