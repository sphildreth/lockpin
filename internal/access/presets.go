// SPDX-License-Identifier: Apache-2.0

package access

import (
	"encoding/json"

	"github.com/sphildreth/lockpin/internal/storage"
)

// PresetTemplate describes a validated application configuration preset.
type PresetTemplate struct {
	ID                     string        `json:"id"`
	Name                   string        `json:"name"`
	Description            string        `json:"description"`
	Mode                   string        `json:"mode"`
	AssurancePolicy        string        `json:"assurance_policy"`
	MaxAuthAgeSeconds      *int          `json:"max_auth_age_seconds,omitempty"`
	ClientType             string        `json:"client_type,omitempty"`
	RequirePKCE            bool          `json:"require_pkce"`
	SigningAlg             string        `json:"signing_alg,omitempty"`
	GrantTypes             []string      `json:"grant_types,omitempty"`
	AccessTokenTTLSeconds  int           `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSeconds int           `json:"refresh_token_ttl_seconds,omitempty"`
	ClaimsMapping          ClaimsMapping `json:"claims_mapping"`
	SetupNotes             []string      `json:"setup_notes"`
}

func intPtr(v int) *int { return &v }

// ListPresets returns all built-in application templates defined in SPEC.md Section 8.2.
func ListPresets() []PresetTemplate {
	return []PresetTemplate{
		{
			ID:                     "custom",
			Name:                   "Generic OIDC Application",
			Description:            "Standard Authorization Code + S256 PKCE relying party.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceStandard,
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "EdDSA",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 2592000,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, IncludeRoles: true, GroupClaimName: "groups", RoleClaimName: "roles"},
			SetupNotes: []string{
				"Configure exact redirect URI(s) without wildcards.",
				"Discovery URL: /.well-known/openid-configuration",
			},
		},
		{
			ID:                     "proxmox",
			Name:                   "Proxmox VE / Backup Server",
			Description:            "RS256 confidential client with optional PKCE for Proxmox Perl OIDC compatibility.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssurancePasskeyRequired,
			MaxAuthAgeSeconds:      intPtr(900),
			ClientType:             "confidential",
			RequirePKCE:            false,
			SigningAlg:             "RS256",
			GrantTypes:             []string{"authorization_code"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 3600,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, GroupClaimName: "groups"},
			SetupNotes: []string{
				"Username Claim: preferred_username",
				"Groups Claim: groups",
				"Enable Autocreate Users / Groups as desired.",
				"Keep independent root@pam break-glass credentials configured.",
			},
		},
		{
			ID:                     "vaultwarden",
			Name:                   "Vaultwarden",
			Description:            "RS256 confidential client with S256 PKCE and email/profile scopes.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceMFARequired,
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "RS256",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 2592000,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, GroupClaimName: "groups", DefaultScopes: []string{"openid", "profile", "email"}},
			SetupNotes: []string{
				"IMPORTANT: Retain SSO_ONLY=false so master-password break-glass vault decryption always works.",
				"Configure exact redirect URI: https://<vaultwarden>/identity/connect/oidc-signin",
			},
		},
		{
			ID:                     "jellyfin",
			Name:                   "Jellyfin (SSO Plugin)",
			Description:            "RS256 confidential client with groups claim for admin/user mapping.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceStandard,
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "RS256",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 2592000,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, GroupClaimName: "groups"},
			SetupNotes: []string{
				"Pair with Jellyfin Quick Connect for smart-TV logins.",
				"Map LockPin group slugs to Jellyfin admin/user roles in jellyfin-plugin-sso.",
			},
		},
		{
			ID:                     "grafana",
			Name:                   "Grafana",
			Description:            "EdDSA/ES256/RS256 confidential client with S256 PKCE and groups/roles mapping.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceStandard,
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "EdDSA",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 2592000,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, IncludeRoles: true, GroupClaimName: "groups", RoleClaimName: "roles"},
			SetupNotes: []string{
				"Scopes: openid profile email",
				"Configure role_attribute_path in Grafana to map groups or roles to Admin/Editor/Viewer.",
			},
		},
		{
			ID:                     "pgadmin",
			Name:                   "pgAdmin 4",
			Description:            "RS256 confidential client with S256 PKCE for database administration.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceMFARequired,
			MaxAuthAgeSeconds:      intPtr(3600),
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "RS256",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 86400,
			ClaimsMapping:          ClaimsMapping{IncludeGroups: true, GroupClaimName: "groups"},
			SetupNotes: []string{
				"Configure OAUTH2_CONFIG with /oidc/authorize, /oidc/token, and /oidc/userinfo endpoints.",
			},
		},
		{
			ID:                     "entra_compat",
			Name:                   "Entra-Compatible (ASP.NET Core)",
			Description:            "Emits oid, tid, roles, scp, and UPN preferred_username for Microsoft.Identity.Web compatibility.",
			Mode:                   storage.AppModeOIDC,
			AssurancePolicy:        storage.AssuranceMFARequired,
			ClientType:             "confidential",
			RequirePKCE:            true,
			SigningAlg:             "RS256",
			GrantTypes:             []string{"authorization_code", "refresh_token"},
			AccessTokenTTLSeconds:  900,
			RefreshTokenTTLSeconds: 2592000,
			ClaimsMapping: ClaimsMapping{
				IncludeGroups:  true,
				IncludeRoles:   true,
				EntraCompat:    true,
				GroupClaimName: "groups",
				RoleClaimName:  "roles",
				DefaultScopes:  []string{"access_as_user"},
			},
			SetupNotes: []string{
				"Emits oid (from sub), tid (deterministic installation UUID), roles (from application_grants.app_roles), and scp.",
				"Allows switching between LockPin (Dev/UAT) and Microsoft Entra ID (Prod) via configuration alone.",
			},
		},
	}
}

// GetPreset returns the preset template matching id, or false if unknown.
func GetPreset(id string) (PresetTemplate, bool) {
	for _, p := range ListPresets() {
		if p.ID == id {
			return p, true
		}
	}
	return PresetTemplate{}, false
}

// MarshalClaimsMapping encodes ClaimsMapping as JSON.
func MarshalClaimsMapping(m ClaimsMapping) string {
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}
