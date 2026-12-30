// SPDX-License-Identifier: Apache-2.0

package access

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/storage"
)

// ClaimsMapping configures how LockPin shapes ID/access token claims per client.
type ClaimsMapping struct {
	IncludeGroups  bool     `json:"include_groups"`
	IncludeRoles   bool     `json:"include_roles"`
	EntraCompat    bool     `json:"entra_compat,omitempty"`
	EntraTenantID  string   `json:"entra_tenant_id,omitempty"`
	GroupClaimName string   `json:"group_claim_name,omitempty"`
	RoleClaimName  string   `json:"role_claim_name,omitempty"`
	DefaultScopes  []string `json:"default_scopes,omitempty"`
}

// ParseClaimsMapping decodes a client's claims_mapping JSON safely.
func ParseClaimsMapping(raw string) ClaimsMapping {
	if strings.TrimSpace(raw) == "" {
		return ClaimsMapping{IncludeGroups: true, IncludeRoles: true}
	}
	var m ClaimsMapping
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return ClaimsMapping{IncludeGroups: true, IncludeRoles: true}
	}
	return m
}

// DeterministicTenantID returns a stable RFC 4122-formatted UUID derived from
// SHA-256("lockpin-tid-v1:" + issuer) for Entra-compatible tid claims.
func DeterministicTenantID(issuer string) string {
	sum := sha256.Sum256([]byte("lockpin-tid-v1:" + strings.TrimRight(issuer, "/")))
	sum[6] = (sum[6] & 0x0f) | 0x50 // version 5 style
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// TokenClaimInput holds inputs for building shaped OIDC/JWT claims.
type TokenClaimInput struct {
	Issuer           string
	Principal        storage.Principal
	ActorPrincipalID string
	Groups           []string
	AppRoles         []string
	Scopes           []string
	AMR              []string
	AuthTime         time.Time
	Mapping          ClaimsMapping
}

func isReservedJWTClaim(name string) bool {
	switch name {
	case "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "nonce", "token_use", "scope", "le":
		return true
	default:
		return false
	}
}

// BuildTokenClaims shapes ID/access token claims according to the client preset
// and mapping rules, including Entra compatibility and RFC 8693 act claim.
func BuildTokenClaims(in TokenClaimInput) map[string]any {
	cleanAMR := make([]string, 0, len(in.AMR))
	for _, a := range in.AMR {
		if a == "be0" || a == "be1" {
			continue
		}
		cleanAMR = append(cleanAMR, a)
	}
	claims := map[string]any{
		"preferred_username": in.Principal.Username,
		"name":               in.Principal.DisplayName,
		"amr":                cleanAMR,
	}
	if !in.AuthTime.IsZero() {
		claims["auth_time"] = in.AuthTime.UTC().Unix()
	}
	if in.Principal.Email != "" {
		claims["email"] = in.Principal.Email
		claims["email_verified"] = in.Principal.EmailVerified
	}

	if in.Mapping.IncludeGroups {
		name := in.Mapping.GroupClaimName
		if name == "" || isReservedJWTClaim(name) {
			name = "groups"
		}
		groups := in.Groups
		if groups == nil {
			groups = []string{}
		}
		claims[name] = groups
	}

	if in.Mapping.IncludeRoles {
		name := in.Mapping.RoleClaimName
		if name == "" || isReservedJWTClaim(name) {
			name = "roles"
		}
		roles := in.AppRoles
		if roles == nil {
			roles = []string{}
		}
		claims[name] = roles
	}

	if in.Mapping.EntraCompat {
		tid := in.Mapping.EntraTenantID
		if tid == "" {
			tid = DeterministicTenantID(in.Issuer)
		}
		claims["oid"] = in.Principal.ID
		claims["tid"] = tid
		if in.Principal.Email != "" {
			claims["preferred_username"] = in.Principal.Email
		}
		roles := in.AppRoles
		if roles == nil {
			roles = []string{}
		}
		claims["roles"] = roles
		scp := in.Mapping.DefaultScopes
		if len(in.Scopes) > 0 {
			scp = filterAppScopes(in.Scopes)
		}
		if len(scp) > 0 {
			claims["scp"] = strings.Join(scp, " ")
		}
	}

	// v2 Persona Mode hook: emit RFC 8693 act claim when actor differs from subject.
	if in.ActorPrincipalID != "" && in.ActorPrincipalID != in.Principal.ID {
		claims["act"] = map[string]string{
			"sub": in.ActorPrincipalID,
		}
	}
	return claims
}

func filterAppScopes(scopes []string) []string {
	var out []string
	for _, s := range scopes {
		switch s {
		case "openid", "profile", "email", "offline_access":
			continue
		default:
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
