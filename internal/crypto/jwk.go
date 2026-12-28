// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// SigningAlgorithm identifies a supported OIDC JWS signing algorithm.
type SigningAlgorithm string

const (
	AlgRS256 SigningAlgorithm = "RS256"
	AlgEdDSA SigningAlgorithm = "EdDSA"

	RSAModulusBits = 2048
)

// GeneratedKeyPair holds a newly generated signing key and its serialized representations.
type GeneratedKeyPair struct {
	KID           string
	Alg           SigningAlgorithm
	PublicJWKJSON string
	PrivateKeyPEM []byte
	Signer        crypto.Signer
}

// GenerateSigningKey generates a new RSA (RS256) or Ed25519 (EdDSA) signing key pair.
func GenerateSigningKey(alg SigningAlgorithm) (*GeneratedKeyPair, error) {
	switch alg {
	case AlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, RSAModulusBits)
		if err != nil {
			return nil, fmt.Errorf("generate rsa key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("marshal rsa private key: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("marshal rsa public key: %w", err)
		}
		kid := computeKID("rsa", pubDER)
		jwkMap := map[string]string{
			"kty": "RSA",
			"use": "sig",
			"alg": string(AlgRS256),
			"kid": kid,
			"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
		}
		jwkBytes, err := json.Marshal(jwkMap)
		if err != nil {
			return nil, fmt.Errorf("marshal rsa jwk: %w", err)
		}
		return &GeneratedKeyPair{
			KID:           kid,
			Alg:           AlgRS256,
			PublicJWKJSON: string(jwkBytes),
			PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
			Signer:        priv,
		}, nil

	case AlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("marshal ed25519 private key: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("marshal ed25519 public key: %w", err)
		}
		kid := computeKID("ed", pubDER)
		jwkMap := map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"use": "sig",
			"alg": string(AlgEdDSA),
			"kid": kid,
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}
		jwkBytes, err := json.Marshal(jwkMap)
		if err != nil {
			return nil, fmt.Errorf("marshal ed25519 jwk: %w", err)
		}
		return &GeneratedKeyPair{
			KID:           kid,
			Alg:           AlgEdDSA,
			PublicJWKJSON: string(jwkBytes),
			PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
			Signer:        priv,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
	}
}

func computeKID(prefix string, pubDER []byte) string {
	sum := sha256.Sum256(pubDER)
	return prefix + "-" + hex.EncodeToString(sum[:8])
}

// ParsePrivateKeyPEM parses a PKCS#8 PEM-encoded RSA or Ed25519 private key.
func ParsePrivateKeyPEM(pemBytes []byte) (crypto.Signer, SigningAlgorithm, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, "", errors.New("invalid PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("parse pkcs8 private key: %w", err)
	}
	switch k := parsed.(type) {
	case *rsa.PrivateKey:
		return k, AlgRS256, nil
	case ed25519.PrivateKey:
		return k, AlgEdDSA, nil
	default:
		return nil, "", fmt.Errorf("unsupported private key type %T", parsed)
	}
}
