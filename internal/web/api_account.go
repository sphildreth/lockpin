// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
)

func (s *Server) handleAccountOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	currentSess, p, _ := s.currentSession(r)
	currentIP := ClientIP(r, s.cfg)

	apps, err := s.access.ListPortalApplications(ctx, p.ID, currentSess.AuthSource)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load applications")
		return
	}
	sessions, err := s.store.ListPrincipalSessions(ctx, p.ID, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load sessions")
		return
	}
	passkeys, err := s.store.ListWebAuthnCredentials(ctx, p.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load passkeys")
		return
	}
	recoveryRemaining, err := s.store.CountUnusedRecoveryCodes(ctx, p.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load recovery codes")
		return
	}
	totpEnabled := false
	if totp, err := s.store.GetTOTPCredential(ctx, p.ID); err == nil && totp.VerifiedAt != nil {
		totpEnabled = true
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		writeAPIError(w, http.StatusInternalServerError, "failed to load TOTP state")
		return
	}

	auditRows, err := s.store.ListAuditEvents(ctx, storage.AuditFilter{SubjectID: p.ID, Limit: 50})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load recent activity")
		return
	}
	type activityDTO struct {
		ID         string    `json:"id"`
		OccurredAt time.Time `json:"occurred_at"`
		EventType  string    `json:"event_type"`
		Outcome    string    `json:"outcome"`
		IPAddr     string    `json:"ip_addr"`
		ReasonCode string    `json:"reason_code,omitempty"`
	}
	recentActivity := make([]activityDTO, 0, 10)
	var latestLoginAt, prevLoginAt *time.Time
	var prevLoginIP string
	loginCount := 0
	recentFailed7d := 0

	for _, ev := range auditRows {
		clean := events.SanitizeAuditEvent(ev)
		if len(recentActivity) < 10 {
			recentActivity = append(recentActivity, activityDTO{
				ID:         clean.ID,
				OccurredAt: clean.OccurredAt,
				EventType:  clean.EventType,
				Outcome:    clean.Outcome,
				IPAddr:     clean.IPAddr,
				ReasonCode: clean.ReasonCode,
			})
		}
		if clean.EventType == "auth.login_succeeded" && clean.Outcome == storage.AuditOutcomeSuccess {
			loginCount++
			t := clean.OccurredAt
			if loginCount == 1 {
				latestLoginAt = &t
			} else if loginCount == 2 {
				prevLoginAt = &t
				prevLoginIP = clean.IPAddr
			}
		}
		if !clean.OccurredAt.Before(cutoff7d) &&
			(clean.EventType == "auth.password_failed" || clean.EventType == "auth.totp_failed" || clean.EventType == "auth.webauthn_failed") {
			recentFailed7d++
		}
	}

	var lastAuthAt *time.Time
	for _, cand := range []*time.Time{currentSess.LastPasswordAt, currentSess.LastMFAAt, currentSess.LastWebAuthnAt, latestLoginAt} {
		if cand == nil {
			continue
		}
		if lastAuthAt == nil || cand.After(*lastAuthAt) {
			t := *cand
			lastAuthAt = &t
		}
	}

	ipChanged := false
	if currentIP != "" {
		if prevLoginIP != "" && prevLoginIP != currentIP {
			ipChanged = true
		} else if currentSess.IPAddr != "" && currentSess.IPAddr != currentIP {
			ipChanged = true
		}
	}

	type concernDTO struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
	}
	concerns := make([]concernDTO, 0)
	if ipChanged {
		fromIP := prevLoginIP
		if currentSess.IPAddr != "" && currentSess.IPAddr != currentIP {
			fromIP = currentSess.IPAddr
		}
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "ip_changed",
			Title:    "Sign-in IP differs from previous location",
			Detail:   "Current IP is " + currentIP + "; previous IP was " + fromIP + ". Revoke unfamiliar sessions if this wasn't you.",
		})
	}
	if !totpEnabled && len(passkeys) == 0 {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "no_mfa",
			Title:    "No MFA enrolled",
			Detail:   "Add a passkey or TOTP authenticator under Security & Sessions to protect your account.",
		})
	}
	if totpEnabled && recoveryRemaining <= 2 {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "low_recovery_codes",
			Title:    "Low recovery codes remaining",
			Detail:   "Only " + intToStr(recoveryRemaining) + " unused recovery code(s) remain. Regenerate codes under Security & Sessions.",
		})
	}
	if recentFailed7d > 0 {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "recent_failed_logins",
			Title:    intToStr(recentFailed7d) + " failed sign-in attempt(s) in the last 7 days",
			Detail:   "Review Recent Activity below for details.",
		})
	}
	if len(sessions) > 1 {
		concerns = append(concerns, concernDTO{
			Severity: "info",
			Code:     "multiple_sessions",
			Title:    intToStr(len(sessions)) + " active browser sessions",
			Detail:   "Check Security & Sessions to confirm every signed-in device is yours.",
		})
	}
	if p.Email == "" || !p.EmailVerified {
		concerns = append(concerns, concernDTO{
			Severity: "info",
			Code:     "email_unverified",
			Title:    "Email address missing or unverified",
			Detail:   "Some OIDC applications require a verified email address.",
		})
	}

	amr := currentSess.AMR
	if amr == nil {
		amr = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current_ip": currentIP,
		"current_session": map[string]any{
			"id":               currentSess.ID,
			"ip_addr":          currentSess.IPAddr,
			"user_agent":       currentSess.UserAgent,
			"amr":              amr,
			"last_seen_at":     currentSess.LastSeenAt,
			"expires_at":       currentSess.ExpiresAt,
			"last_password_at": currentSess.LastPasswordAt,
			"last_mfa_at":      currentSess.LastMFAAt,
			"last_webauthn_at": currentSess.LastWebAuthnAt,
		},
		"last_auth_at":      lastAuthAt,
		"previous_login_at": prevLoginAt,
		"previous_login_ip": prevLoginIP,
		"ip_changed":        ipChanged,
		"stats": map[string]any{
			"active_sessions_count":    len(sessions),
			"authorized_apps_count":    len(apps),
			"passkeys_count":           len(passkeys),
			"totp_enabled":             totpEnabled,
			"recovery_codes_remaining": recoveryRemaining,
			"recent_failed_logins_7d":  recentFailed7d,
		},
		"concerns":        concerns,
		"recent_activity": recentActivity,
	})
}

func intToStr(n int) string {
	return string(appendInt(nil, n))
}

func appendInt(dst []byte, n int) []byte {
	if n == 0 {
		return append(dst, '0')
	}
	if n < 0 {
		dst = append(dst, '-')
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return append(dst, buf[i:]...)
}

func (s *Server) handleAccountApps(w http.ResponseWriter, r *http.Request) {
	sess, p, _ := s.currentSession(r)
	apps, err := s.access.ListPortalApplications(r.Context(), p.ID, sess.AuthSource)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load applications")
		return
	}
	type appDTO struct {
		ID          string `json:"id"`
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
		Category    string `json:"category"`
		Icon        string `json:"icon"`
		LaunchURL   string `json:"launch_url"`
		Mode        string `json:"mode"`
	}
	out := make([]appDTO, len(apps))
	for i, a := range apps {
		out[i] = appDTO{
			ID: a.ID, Slug: a.Slug, DisplayName: a.DisplayName,
			Category: a.Category, Icon: a.Icon, LaunchURL: a.LaunchURL, Mode: a.Mode,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAccountCredentials(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	creds, err := s.webauthn.ListCredentials(r.Context(), p.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load credentials")
		return
	}
	type waDTO struct {
		ID         string     `json:"id"`
		Name       string     `json:"name"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}
	waList := make([]waDTO, len(creds))
	for i, c := range creds {
		waList[i] = waDTO{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt}
	}
	totpEnrolled, _ := s.totp.IsEnrolled(r.Context(), p.ID)
	remaining, _ := s.totp.CountUnusedRecoveryCodes(r.Context(), p.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"webauthn":                 waList,
		"totp_enrolled":            totpEnrolled,
		"recovery_codes_remaining": remaining,
	})
}

func (s *Server) handleAccountSessions(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	sessions, err := s.login.ListSessions(r.Context(), p.ID, time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load sessions")
		return
	}
	type sessDTO struct {
		ID         string    `json:"id"`
		AMR        []string  `json:"amr"`
		IPAddr     string    `json:"ip_addr"`
		UserAgent  string    `json:"user_agent"`
		LastSeenAt time.Time `json:"last_seen_at"`
		ExpiresAt  time.Time `json:"expires_at"`
	}
	out := make([]sessDTO, len(sessions))
	for i, bs := range sessions {
		out[i] = sessDTO{
			ID: bs.ID, AMR: bs.AMR, IPAddr: bs.IPAddr,
			UserAgent: bs.UserAgent, LastSeenAt: bs.LastSeenAt, ExpiresAt: bs.ExpiresAt,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAccountRevokeSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	_, p, _ := s.currentSession(r)
	sessions, err := s.login.ListSessions(r.Context(), p.ID, time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load sessions")
		return
	}
	owned := false
	for _, bs := range sessions {
		if bs.ID == id {
			owned = true
			break
		}
	}
	if !owned {
		writeAPIError(w, http.StatusNotFound, "session not found")
		return
	}
	if err := s.login.RevokeSession(r.Context(), id, time.Now().UTC()); err != nil {
		s.logger.Error("failed to revoke account session", "session_id", id, "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	currentSess, p, _ := s.currentSession(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pwLockKey := "pwchange:" + p.ID + ":ip:" + ClientIP(r, s.cfg)
	if _, err := s.store.GetPasswordCredential(ctx, p.ID); err == nil {
		if s.lockouts != nil {
			if locked, retryAfter := s.lockouts.Check(ctx, pwLockKey, now); locked {
				writeRateLimited(w, retryAfter, "too many failed password verification attempts; try again later")
				return
			}
		}
		if req.CurrentPassword == "" {
			writeAPIError(w, http.StatusBadRequest, "current password is required")
			return
		}
		ok, err := s.passwords.Verify(ctx, p.ID, req.CurrentPassword)
		if err != nil || !ok {
			if s.lockouts != nil {
				if lockedNow, retryAfter := s.lockouts.RecordFailure(ctx, pwLockKey, now); lockedNow {
					s.recordLockoutAudit(r, now, p.ID, "password_change", retryAfter)
					writeRateLimited(w, retryAfter, "too many failed password verification attempts; try again later")
					return
				}
			}
			writeAPIError(w, http.StatusUnauthorized, "current password is incorrect")
			return
		}
		if s.lockouts != nil {
			s.lockouts.Reset(ctx, pwLockKey)
		}
	} else if !errors.Is(err, storage.ErrNotFound) {
		writeAPIError(w, http.StatusInternalServerError, "failed to verify password state")
		return
	}
	// If the account has MFA enrolled, also require a fresh MFA session before changing the password.
	hasMFA, err := s.principalHasMFA(ctx, p.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to verify MFA state")
		return
	}
	if hasMFA {
		if !s.requireFreshAccountAuth(w, r, currentSess, p, now) {
			return
		}
	}
	ip := ClientIP(r, s.cfg)
	newHash, err := s.passwords.Hash(req.NewPassword)
	if err != nil {
		s.writePublicAuthError(w, r, http.StatusBadRequest, "invalid new password", err)
		return
	}
	newRaw, _, err := s.login.ChangePassword(ctx, currentSess, newHash, p.ID, ip, r.UserAgent(), now)
	if err != nil {
		s.logger.Error("failed to change password and revoke access", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	SetSessionCookie(w, s.cfg.IsHTTPS(), newRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	s.alerts.Notify(ctx, events.AlertPayload{
		Severity:   "warning",
		EventType:  "credential.changed",
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "Account password changed; other sessions and OIDC refresh grants revoked.",
		OccurredAt: now,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) principalHasMFA(ctx context.Context, principalID string) (bool, error) {
	if totp, err := s.store.GetTOTPCredential(ctx, principalID); err == nil && totp.VerifiedAt != nil {
		return true, nil
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return false, err
	}
	pks, err := s.store.ListWebAuthnCredentials(ctx, principalID)
	if err != nil {
		return false, err
	}
	return len(pks) > 0, nil
}

func (s *Server) revokeCredentialAccess(ctx context.Context, principalID, keepSessionID string, now time.Time) error {
	sessions, err := s.store.ListPrincipalSessions(ctx, principalID, now)
	if err != nil {
		return err
	}
	for _, sess := range sessions {
		if sess.ID == keepSessionID {
			continue
		}
		if err := s.store.RevokeSession(ctx, sess.ID, now); err != nil {
			return err
		}
	}
	_, err = s.store.RevokeAllPrincipalGrants(ctx, principalID, "credential_changed", now)
	return err
}

func (s *Server) requireFreshAccountAuth(w http.ResponseWriter, r *http.Request, sess storage.BrowserSession, p storage.Principal, now time.Time) bool {
	window := s.cfg.Security.AccountReauthWindow.Std()
	if window <= 0 {
		return true
	}
	hasMFA := false
	if totp, err := s.store.GetTOTPCredential(r.Context(), p.ID); err == nil && totp.VerifiedAt != nil {
		hasMFA = true
	}
	if !hasMFA {
		if pks, err := s.store.ListWebAuthnCredentials(r.Context(), p.ID); err == nil && len(pks) > 0 {
			hasMFA = true
		}
	}

	var latest *time.Time
	if hasMFA {
		latest = sessionMFATime(sess)
	} else {
		if sess.LastPasswordAt != nil {
			t := *sess.LastPasswordAt
			latest = &t
		}
		if sess.LastWebAuthnAt != nil && (latest == nil || sess.LastWebAuthnAt.After(*latest)) {
			t := *sess.LastWebAuthnAt
			latest = &t
		}
	}
	if latest == nil || now.Sub(*latest) > window {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "Recent authentication required before modifying security credentials",
			"code":  "reauth_required",
		})
		return false
	}
	return true
}

func (s *Server) handleAccountReauth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess, p, _ := s.currentSession(r)
	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)

	if strings.TrimSpace(req.Password) == "" && strings.TrimSpace(req.TOTPCode) == "" {
		writeAPIError(w, http.StatusBadRequest, "password or totp_code is required")
		return
	}

	reauthLockKey := "reauth:" + p.ID + ":ip:" + ip
	reauthAcctKey := "acct:reauth:" + p.ID
	if s.lockouts != nil {
		if locked, retryAfter := s.lockouts.Check(ctx, reauthLockKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
			return
		}
		if locked, retryAfter := s.lockouts.Check(ctx, reauthAcctKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
			return
		}
	}
	recordReauthFailure := func(reason string, status int, msg string) {
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID:                 crypto.NewUUIDv7(),
			OccurredAt:         now,
			EventType:          "account.reauth_failed",
			ActorPrincipalID:   p.ID,
			SubjectPrincipalID: p.ID,
			IPAddr:             ip,
			Outcome:            storage.AuditOutcomeDenied,
			ReasonCode:         reason,
		})
		if s.lockouts != nil {
			lockedIP, retryIP := s.lockouts.RecordFailure(ctx, reauthLockKey, now)
			lockedAcct, retryAcct := s.lockouts.RecordFailure(ctx, reauthAcctKey, now)
			if lockedIP || lockedAcct {
				retryAfter := retryIP
				if retryAcct > retryAfter {
					retryAfter = retryAcct
				}
				s.recordLockoutAudit(r, now, p.ID, "reauth", retryAfter)
				writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
				return
			}
		}
		writeAPIError(w, status, msg)
	}

	verifiedPwd := false
	verifiedMFA := false

	if req.Password != "" {
		ok, err := s.passwords.Verify(ctx, p.ID, req.Password)
		if err != nil || !ok {
			recordReauthFailure("bad_password", http.StatusUnauthorized, "invalid credentials")
			return
		}
		verifiedPwd = true
		sess.LastPasswordAt = &now
		if !sessionContainsAMR(sess.AMR, "pwd") {
			sess.AMR = append(sess.AMR, "pwd")
		}
	}

	hasTOTP := false
	if totp, err := s.store.GetTOTPCredential(ctx, p.ID); err == nil && totp.VerifiedAt != nil {
		hasTOTP = true
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		writeAPIError(w, http.StatusInternalServerError, "failed to load TOTP state")
		return
	}
	if req.TOTPCode != "" {
		if !hasTOTP {
			writeAPIError(w, http.StatusBadRequest, "TOTP is not enrolled on this account")
			return
		}
		ok, err := s.totp.VerifyCode(ctx, p.ID, req.TOTPCode)
		if err != nil || !ok {
			recordReauthFailure("bad_totp", http.StatusUnauthorized, "invalid TOTP code")
			return
		}
		verifiedMFA = true
		sess.LastMFAAt = &now
		if !sessionContainsAMR(sess.AMR, "otp") {
			sess.AMR = append(sess.AMR, "otp")
		}
	}

	hasHWK := sessionContainsAMR(sess.AMR, "hwk")

	// If TOTP is enrolled and only password was sent, require TOTP as well to refresh MFA.
	if hasTOTP && !verifiedMFA && verifiedPwd {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "TOTP code is required to complete re-authentication",
			"code":  "totp_required",
		})
		return
	}
	// If only TOTP was sent and session has neither a passkey nor a password factor, require password alongside TOTP.
	if verifiedMFA && !verifiedPwd && !hasHWK && !sessionContainsAMR(sess.AMR, "pwd") && sess.LastPasswordAt == nil {
		writeAPIError(w, http.StatusUnauthorized, "password is required alongside TOTP")
		return
	}
	if s.lockouts != nil {
		s.lockouts.Reset(ctx, reauthLockKey)
		s.lockouts.Reset(ctx, reauthAcctKey)
	}

	sess.LastSeenAt = now
	newRaw, _, err := s.login.RotateSession(ctx, sess, ip, r.UserAgent(), now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	SetSessionCookie(w, s.cfg.IsHTTPS(), newRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "account.reauth",
		ActorPrincipalID:   p.ID,
		SubjectPrincipalID: p.ID,
		IPAddr:             ip,
		Outcome:            storage.AuditOutcomeSuccess,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAccountReauthWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "passkey support is not configured")
		return
	}
	ctx := r.Context()
	_, p, _ := s.currentSession(r)
	assertion, sessJSON, err := s.webauthn.BeginLoginWithOptions(ctx, p, true)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now().UTC()
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil || rawTx == "" {
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize re-auth transaction")
		return
	}
	tx, err := s.store.GetPendingTxByRefHash(ctx, hashToken(rawTx), now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load re-auth transaction")
		return
	}
	tx.AuthenticatedPrincipalID = p.ID
	tx.WebAuthnSessionJSON = sessJSON
	if err := s.store.UpdatePendingTx(ctx, tx); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to save re-auth transaction")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleAccountReauthWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "passkey support is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	ctx := r.Context()
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)

	reauthLockKey := "reauth:" + p.ID + ":ip:" + ip
	reauthAcctKey := "acct:reauth:" + p.ID
	if s.lockouts != nil {
		if locked, retryAfter := s.lockouts.Check(ctx, reauthLockKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
			return
		}
		if locked, retryAfter := s.lockouts.Check(ctx, reauthAcctKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
			return
		}
	}

	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	if rawTx == "" {
		writeAPIError(w, http.StatusBadRequest, "missing re-auth transaction")
		return
	}
	tx, err := s.store.GetPendingTxByRefHash(ctx, hashToken(rawTx), now)
	if err != nil || tx.WebAuthnSessionJSON == "" || tx.AuthenticatedPrincipalID != p.ID {
		writeAPIError(w, http.StatusBadRequest, "re-auth transaction expired")
		return
	}
	cred, userVerified, err := s.webauthn.FinishLogin(ctx, p, tx.WebAuthnSessionJSON, r)
	if err != nil {
		reasonCode := "webauthn_failed"
		severity := "warning"
		detail := "Account WebAuthn re-authentication assertion failed."
		if errors.Is(err, methods.ErrAuthenticatorCloned) {
			reasonCode = "authenticator_cloned"
			severity = "critical"
			detail = "WebAuthn authenticator clone warning detected during re-authentication (signCount anomaly)."
		}
		s.logger.Warn("account webauthn reauth failed", "principal_id", p.ID, "reason_code", reasonCode, "error", err)
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "account.reauth_failed",
			ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, IPAddr: ip,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: reasonCode,
		})
		s.alerts.Notify(ctx, events.AlertPayload{
			Severity:   severity,
			EventType:  "account.reauth_failed",
			ReasonCode: reasonCode,
			Target:     p.Username,
			IPAddr:     ip,
			Detail:     detail,
			OccurredAt: now,
		})
		if s.lockouts != nil {
			lockedIP, retryIP := s.lockouts.RecordFailure(ctx, reauthLockKey, now)
			lockedAcct, retryAcct := s.lockouts.RecordFailure(ctx, reauthAcctKey, now)
			if lockedIP || lockedAcct {
				retryAfter := retryIP
				if retryAcct > retryAfter {
					retryAfter = retryAcct
				}
				s.recordLockoutAudit(r, now, p.ID, "reauth_webauthn", retryAfter)
				writeRateLimited(w, retryAfter, "too many failed re-authentication attempts; try again later")
				return
			}
		}
		writeAPIError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.lockouts != nil {
		s.lockouts.Reset(ctx, reauthLockKey)
		s.lockouts.Reset(ctx, reauthAcctKey)
	}
	if err := s.store.ConsumePendingTx(ctx, tx.ID, now); err != nil {
		writeAPIError(w, http.StatusBadRequest, "re-auth transaction already used or expired")
		return
	}
	ClearTxCookie(w, s.cfg.IsHTTPS())

	cleanedAMR := make([]string, 0, len(sess.AMR)+3)
	for _, a := range sess.AMR {
		if a != "be0" && a != "be1" {
			cleanedAMR = append(cleanedAMR, a)
		}
	}
	sess.AMR = cleanedAMR
	if cred.BackupEligible {
		if !sessionContainsAMR(sess.AMR, "swk") {
			sess.AMR = append(sess.AMR, "swk")
		}
		sess.AMR = append(sess.AMR, "be1")
	} else {
		if !sessionContainsAMR(sess.AMR, "hwk") {
			sess.AMR = append(sess.AMR, "hwk")
		}
		sess.AMR = append(sess.AMR, "be0")
	}
	if userVerified && !sessionContainsAMR(sess.AMR, "user") {
		sess.AMR = append(sess.AMR, "user")
	}
	sess.LastWebAuthnAt = &now
	if !userVerified {
		writeAPIError(w, http.StatusUnauthorized, methods.ErrUserVerificationRequired.Error())
		return
	}
	sess.LastMFAAt = &now
	sess.LastSeenAt = now
	newRaw, _, err := s.login.RotateSession(ctx, sess, ip, r.UserAgent(), now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	SetSessionCookie(w, s.cfg.IsHTTPS(), newRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "account.reauth",
		ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, IPAddr: ip,
		Outcome: storage.AuditOutcomeSuccess, ReasonCode: "webauthn",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user_verified": userVerified})
}

func (s *Server) handleAccountTOTPBegin(w http.ResponseWriter, r *http.Request) {
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	if !s.requireFreshAccountAuth(w, r, sess, p, now) {
		return
	}
	enroll, err := s.totp.BeginEnrollment(p.Username)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate TOTP setup")
		return
	}
	if s.envelope == nil {
		writeAPIError(w, http.StatusInternalServerError, "encryption envelope unavailable")
		return
	}
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil || rawTx == "" {
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize TOTP enrollment transaction")
		return
	}
	tx, gErr := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now)
	if gErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load TOTP enrollment transaction")
		return
	}
	encSecret, encErr := s.envelope.EncryptPendingTOTP(tx.ID, p.ID, []byte(enroll.Secret))
	if encErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to protect TOTP enrollment secret")
		return
	}
	var payload login.TxPayload
	if tx.OIDCParamsJSON != "" {
		_ = json.Unmarshal([]byte(tx.OIDCParamsJSON), &payload)
	}
	payload.PendingTOTPSecret = encSecret
	b, mErr := json.Marshal(payload)
	if mErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to save TOTP enrollment state")
		return
	}
	tx.AuthenticatedPrincipalID = p.ID
	tx.OIDCParamsJSON = string(b)
	if err := s.store.UpdatePendingTx(r.Context(), tx); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to persist TOTP enrollment state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":        enroll.Secret,
		"otpauth_url":   enroll.OTPAuthURL,
		"qr_png_base64": base64.StdEncoding.EncodeToString(enroll.QRCodePNG),
	})
}

func (s *Server) handleAccountTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	if !s.requireFreshAccountAuth(w, r, sess, p, now) {
		return
	}
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	secret := req.Secret
	if rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS())); rawTx != "" {
		tx, err := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now)
		if err != nil || tx.AuthenticatedPrincipalID != p.ID {
			writeAPIError(w, http.StatusBadRequest, "TOTP enrollment transaction expired")
			return
		}
		var payload login.TxPayload
		if tx.OIDCParamsJSON != "" {
			_ = json.Unmarshal([]byte(tx.OIDCParamsJSON), &payload)
		}
		if payload.PendingTOTPSecret != "" {
			if s.envelope == nil {
				writeAPIError(w, http.StatusInternalServerError, "encryption envelope unavailable")
				return
			}
			plainBytes, decErr := s.envelope.DecryptPendingTOTP(tx.ID, p.ID, payload.PendingTOTPSecret)
			if decErr != nil {
				writeAPIError(w, http.StatusBadRequest, "TOTP enrollment transaction invalid")
				return
			}
			plainSecret := string(plainBytes)
			if req.Secret != "" && subtle.ConstantTimeCompare([]byte(req.Secret), []byte(plainSecret)) != 1 {
				writeAPIError(w, http.StatusBadRequest, "TOTP secret does not match enrollment session")
				return
			}
			secret = plainSecret
			payload.PendingTOTPSecret = ""
			if b, mErr := json.Marshal(payload); mErr == nil {
				tx.OIDCParamsJSON = string(b)
				_ = s.store.UpdatePendingTx(r.Context(), tx)
			}
		}
		if err := s.store.ConsumePendingTx(r.Context(), tx.ID, now); err != nil {
			writeAPIError(w, http.StatusBadRequest, "TOTP enrollment transaction already used")
			return
		}
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	ip := ClientIP(r, s.cfg)
	codes, err := s.totp.ConfirmEnrollment(r.Context(), p.ID, secret, req.Code, p.ID, ip)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess.LastMFAAt = &now
	if !sessionContainsAMR(sess.AMR, "otp") {
		sess.AMR = append(sess.AMR, "otp")
	}
	newRaw, newSess, err := s.login.RotateSession(r.Context(), sess, ip, r.UserAgent(), now)
	if err != nil {
		s.logger.Error("failed to rotate session after TOTP confirmation", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	SetSessionCookie(w, s.cfg.IsHTTPS(), newRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	if err := s.revokeCredentialAccess(r.Context(), p.ID, newSess.ID, now); err != nil {
		s.logger.Error("failed to revoke existing sessions/grants after TOTP confirmation", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke existing sessions and grants")
		return
	}
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "credential.changed",
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "TOTP authenticator enrolled or replaced; other sessions and grants revoked.",
		OccurredAt: now,
	})
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAccountRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	if !s.requireFreshAccountAuth(w, r, sess, p, now) {
		return
	}
	ip := ClientIP(r, s.cfg)
	codes, err := s.totp.RegenerateRecoveryCodes(r.Context(), p.ID, p.ID, ip)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to regenerate recovery codes")
		return
	}
	if err := s.revokeCredentialAccess(r.Context(), p.ID, sess.ID, now); err != nil {
		s.logger.Error("failed to revoke existing sessions/grants after recovery code regeneration", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke existing sessions and grants")
		return
	}
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "credential.changed",
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "Recovery codes regenerated; other sessions and grants revoked.",
		OccurredAt: now,
	})
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAccountWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "passkey support is not configured")
		return
	}
	sess, p, _ := s.currentSession(r)
	if !s.requireFreshAccountAuth(w, r, sess, p, time.Now().UTC()) {
		return
	}
	var req struct {
		Discoverable bool `json:"discoverable"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	creation, sessJSON, err := s.webauthn.BeginRegistration(r.Context(), p, req.Discoverable)
	if err != nil {
		s.logger.Warn("webauthn begin registration failed", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to begin passkey registration")
		return
	}
	now := time.Now().UTC()
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil || rawTx == "" {
		s.logger.Error("webauthn registration tx cookie failed", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize passkey registration transaction")
		return
	}
	tx, err := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now)
	if err != nil {
		s.logger.Error("webauthn registration tx lookup failed", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to load passkey registration transaction")
		return
	}
	tx.AuthenticatedPrincipalID = p.ID
	tx.WebAuthnSessionJSON = sessJSON
	if err := s.store.UpdatePendingTx(r.Context(), tx); err != nil {
		s.logger.Error("webauthn registration tx update failed", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to save passkey registration state")
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

func (s *Server) handleAccountWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "passkey support is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	if !s.requireFreshAccountAuth(w, r, sess, p, now) {
		return
	}
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	if rawTx == "" {
		writeAPIError(w, http.StatusBadRequest, "missing registration transaction")
		return
	}
	tx, err := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now)
	if err != nil || tx.WebAuthnSessionJSON == "" {
		writeAPIError(w, http.StatusBadRequest, "registration transaction expired")
		return
	}
	name := r.URL.Query().Get("name")
	discoverable := r.URL.Query().Get("discoverable") == "true"
	ip := ClientIP(r, s.cfg)
	cred, err := s.webauthn.FinishRegistration(r.Context(), p, name, discoverable, tx.WebAuthnSessionJSON, r, p.ID, ip)
	if err != nil {
		s.logger.Warn("webauthn registration failed", "principal_id", p.ID, "error", err)
		_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
			ID:                 crypto.NewUUIDv7(),
			OccurredAt:         now,
			EventType:          "credential.webauthn_failed",
			ActorPrincipalID:   p.ID,
			SubjectPrincipalID: p.ID,
			IPAddr:             ip,
			Outcome:            storage.AuditOutcomeError,
			ReasonCode:         "registration_failed",
			MetadataJSON:       mustMarshal(map[string]string{"error": err.Error()}),
		})
		s.alerts.Notify(r.Context(), events.AlertPayload{
			Severity:   "warning",
			EventType:  "credential.webauthn_failed",
			ReasonCode: "registration_failed",
			Target:     p.Username,
			IPAddr:     ip,
			Detail:     "WebAuthn passkey registration failed.",
			OccurredAt: now,
		})
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.ConsumePendingTx(r.Context(), tx.ID, now); err != nil {
		writeAPIError(w, http.StatusBadRequest, "registration transaction already used or expired")
		return
	}
	ClearTxCookie(w, s.cfg.IsHTTPS())
	if err := s.revokeCredentialAccess(r.Context(), p.ID, sess.ID, now); err != nil {
		s.logger.Error("failed to revoke existing sessions/grants after passkey registration", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke existing sessions and grants")
		return
	}
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "credential.changed",
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "New passkey registered; other sessions and grants revoked.",
		OccurredAt: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         cred.ID,
		"name":       cred.Name,
		"created_at": cred.CreatedAt,
	})
}

func (s *Server) handleAccountWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	sess, p, _ := s.currentSession(r)
	now := time.Now().UTC()
	if !s.requireFreshAccountAuth(w, r, sess, p, now) {
		return
	}
	id := chi.URLParam(r, "id")
	ip := ClientIP(r, s.cfg)
	if err := s.webauthn.DeleteCredential(r.Context(), p.ID, id, p.ID, ip); err != nil {
		if err == storage.ErrNotFound {
			writeAPIError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to remove credential")
		return
	}
	if err := s.revokeCredentialAccess(r.Context(), p.ID, sess.ID, now); err != nil {
		s.logger.Error("failed to revoke existing sessions/grants after passkey removal", "principal_id", p.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke existing sessions and grants")
		return
	}
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "credential.changed",
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "Passkey removed; other sessions and grants revoked.",
		OccurredAt: now,
	})
	w.WriteHeader(http.StatusNoContent)
}
