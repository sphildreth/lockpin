// SPDX-License-Identifier: Apache-2.0

package storage

import "sort"

// EvaluatePrincipalAccess applies LockPin's deny-by-default authorization rules
// consistently across all storage providers.
func EvaluatePrincipalAccess(p Principal, app Application, authSource string, groups []Group, grants []ApplicationGrant) AccessCheckResult {
	if p.Status != PrincipalStatusActive {
		return AccessCheckResult{Allowed: false, Reason: "principal_disabled"}
	}
	if !app.Enabled {
		return AccessCheckResult{Allowed: false, Reason: "application_disabled"}
	}
	if !containsString(app.AllowedPrincipalKinds, p.Kind) {
		return AccessCheckResult{Allowed: false, Reason: "principal_kind_denied"}
	}
	if authSource != "" && !containsString(app.AllowedAuthSources, authSource) {
		return AccessCheckResult{Allowed: false, Reason: "auth_source_denied"}
	}

	groupIDs := make(map[string]struct{}, len(groups))
	groupSlugs := make([]string, 0, len(groups))
	for _, g := range groups {
		groupIDs[g.ID] = struct{}{}
		groupSlugs = append(groupSlugs, g.Slug)
	}
	sort.Strings(groupSlugs)

	allowed := false
	roleSet := make(map[string]struct{})
	for _, gr := range grants {
		matched := false
		if gr.PrincipalID != "" && gr.PrincipalID == p.ID {
			matched = true
		}
		if gr.GroupID != "" {
			if _, ok := groupIDs[gr.GroupID]; ok {
				matched = true
			}
		}
		if matched {
			allowed = true
			for _, r := range gr.AppRoles {
				roleSet[r] = struct{}{}
			}
		}
	}
	if !allowed {
		return AccessCheckResult{Allowed: false, Reason: "no_matching_grant", Groups: groupSlugs}
	}
	roles := make([]string, 0, len(roleSet))
	for r := range roleSet {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return AccessCheckResult{Allowed: true, AppRoles: roles, Groups: groupSlugs}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
