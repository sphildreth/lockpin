// SPDX-License-Identifier: Apache-2.0

package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/storage"
)

const lockdownStepUpWindow = 5 * time.Minute

// requireLockdownStepUp enforces admin RBAC (via parent requireAdmin) plus a
// strict 5-minute step-up authentication window on lockdown transitions.
func (s *Server) requireLockdownStepUp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, p, ok := s.currentSession(r)
		if !ok {
			writeAPIError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		var latest *time.Time
		if s.cfg.Security.AdminMFARequired() {
			latest = sessionMFATime(sess)
		} else {
			latest = sessionAuthTime(sess)
		}
		if latest == nil || time.Now().UTC().Sub(*latest) > lockdownStepUpWindow {
			s.denyAdminAccess(w, r, sess, p, "mfa_step_up_required", http.StatusForbidden,
				"Fresh verification (within 5 minutes) is required before changing Emergency Lockdown mode",
				"admin_mfa_step_up_required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type adminLockdownStatusDTO struct {
	Mode                string     `json:"mode"`
	Reason              string     `json:"reason"`
	Actor               string     `json:"actor"`
	Source              string     `json:"source"`
	EngagedAt           *time.Time `json:"engaged_at,omitempty"`
	UpdatedAt           time.Time  `json:"updated_at"`
	BootOverrideActive  bool       `json:"boot_override_active"`
	ActiveSessions      int        `json:"active_sessions"`
	ActiveRefreshGrants int        `json:"active_refresh_grants"`
	ActiveKIDs          []string   `json:"active_kids"`
}

func (s *Server) handleAdminLockdownStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.lockdown != nil {
		_ = s.lockdown.Refresh(ctx)
	}
	st, err := s.store.GetLockdownState(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load lockdown state")
		return
	}
	stats, err := s.store.GetLockdownStats(ctx, time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load lockdown stats")
		return
	}
	keys, err := s.store.ListSigningKeys(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load signing keys")
		return
	}
	activeKIDs := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.Status == storage.KeyStatusActive {
			if k.Alg == "RS256" && !s.cfg.Security.EnableLegacyRS256 {
				continue
			}
			activeKIDs = append(activeKIDs, k.KID)
		}
	}
	bootOverride := false
	if s.lockdown != nil {
		bootOverride = s.lockdown.BootOverrideActive()
	}
	writeJSON(w, http.StatusOK, adminLockdownStatusDTO{
		Mode:                st.Mode,
		Reason:              st.Reason,
		Actor:               st.Actor,
		Source:              st.Source,
		EngagedAt:           st.EngagedAt,
		UpdatedAt:           st.UpdatedAt,
		BootOverrideActive:  bootOverride,
		ActiveSessions:      stats.ActiveSessions,
		ActiveRefreshGrants: stats.ActiveRefreshGrants,
		ActiveKIDs:          activeKIDs,
	})
}

func (s *Server) handleAdminLockdownFreeze(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason         string `json:"reason"`
		RevokeSessions bool   `json:"revoke_sessions"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	_, actor, ok := s.currentSession(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Engaged via Admin UI"
	}
	res, err := s.lockdown.Transition(r.Context(), LockdownTransitionRequest{
		Mode:             storage.LockdownFreeze,
		Reason:           reason,
		Actor:            "admin_user:" + actor.ID,
		ActorPrincipalID: actor.ID,
		Source:           ClientIP(r, s.cfg),
		RevokeSessions:   req.RevokeSessions,
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.RevokeSessions {
		ClearSessionCookie(w, s.cfg.IsHTTPS())
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminLockdownEvacuate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason  string `json:"reason"`
		Confirm string `json:"confirm"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.Confirm) != "EVACUATE" {
		writeAPIError(w, http.StatusBadRequest, `confirm must equal "EVACUATE"`)
		return
	}
	_, actor, ok := s.currentSession(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Emergency evacuation triggered via Admin UI"
	}
	res, err := s.lockdown.Transition(r.Context(), LockdownTransitionRequest{
		Mode:             storage.LockdownEvacuate,
		Reason:           reason,
		Actor:            "admin_user:" + actor.ID,
		ActorPrincipalID: actor.ID,
		Source:           ClientIP(r, s.cfg),
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ClearSessionCookie(w, s.cfg.IsHTTPS())
	ClearTxCookie(w, s.cfg.IsHTTPS())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminLockdownLift(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	_, actor, ok := s.currentSession(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Lockdown lifted via Admin UI"
	}
	res, err := s.lockdown.Transition(r.Context(), LockdownTransitionRequest{
		Mode:             storage.LockdownNormal,
		Reason:           reason,
		Actor:            "admin_user:" + actor.ID,
		ActorPrincipalID: actor.ID,
		Source:           ClientIP(r, s.cfg),
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
