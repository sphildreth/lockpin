// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/storage"
)

func (s *Server) handleAccountOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	currentSess, p, _ := s.currentSession(r)
	currentIP := ClientIP(r, s.cfg)

	apps, _ := s.access.ListPortalApplications(ctx, p.ID, currentSess.AuthSource)
	sessions, _ := s.store.ListPrincipalSessions(ctx, p.ID, now)
	passkeys, _ := s.store.ListWebAuthnCredentials(ctx, p.ID)
	recoveryRemaining, _ := s.store.CountUnusedRecoveryCodes(ctx, p.ID)
	totpEnabled := false
	if totp, err := s.store.GetTOTPCredential(ctx, p.ID); err == nil && totp.VerifiedAt != nil {
		totpEnabled = true
	}

	auditRows, _ := s.store.ListAuditEvents(ctx, storage.AuditFilter{SubjectID: p.ID, Limit: 50})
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
	_ = s.login.RevokeSession(r.Context(), id, time.Now().UTC())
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
	pwLockKey := "pwchange:" + p.ID
	if _, err := s.store.GetPasswordCredential(ctx, p.ID); err == nil {
		if s.lockouts != nil {
			if locked, retryAfter := s.lockouts.Check(pwLockKey, now); locked {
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
				if lockedNow, retryAfter := s.lockouts.RecordFailure(pwLockKey, now); lockedNow {
					s.recordLockoutAudit(r, now, p.ID, "password_change", retryAfter)
					writeRateLimited(w, retryAfter, "too many failed password verification attempts; try again later")
					return
				}
			}
			writeAPIError(w, http.StatusUnauthorized, "current password is incorrect")
			return
		}
		if s.lockouts != nil {
			s.lockouts.Reset(pwLockKey)
		}
	}
	if err := s.passwords.Set(ctx, p.ID, req.NewPassword, p.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sessions, err := s.store.ListPrincipalSessions(ctx, p.ID, now); err == nil {
		for _, sess := range sessions {
			if sess.ID != currentSess.ID {
				_ = s.store.RevokeSession(ctx, sess.ID, now)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAccountTOTPBegin(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	enroll, err := s.totp.BeginEnrollment(p.Username)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate TOTP setup")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":        enroll.Secret,
		"otpauth_url":   enroll.OTPAuthURL,
		"qr_png_base64": base64.StdEncoding.EncodeToString(enroll.QRCodePNG),
	})
}

func (s *Server) handleAccountTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	codes, err := s.totp.ConfirmEnrollment(r.Context(), p.ID, req.Secret, req.Code, p.ID, ClientIP(r, s.cfg))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAccountRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	codes, err := s.totp.RegenerateRecoveryCodes(r.Context(), p.ID, p.ID, ClientIP(r, s.cfg))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to regenerate recovery codes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAccountWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "passkey support is not configured")
		return
	}
	_, p, _ := s.currentSession(r)
	var req struct {
		Discoverable bool `json:"discoverable"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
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
	_, p, _ := s.currentSession(r)
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	if rawTx == "" {
		writeAPIError(w, http.StatusBadRequest, "missing registration transaction")
		return
	}
	tx, err := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), time.Now().UTC())
	if err != nil || tx.WebAuthnSessionJSON == "" {
		writeAPIError(w, http.StatusBadRequest, "registration transaction expired")
		return
	}
	name := r.URL.Query().Get("name")
	discoverable := r.URL.Query().Get("discoverable") == "true"
	cred, err := s.webauthn.FinishRegistration(r.Context(), p, name, discoverable, tx.WebAuthnSessionJSON, r, p.ID, ClientIP(r, s.cfg))
	if err != nil {
		now := time.Now().UTC()
		ip := ClientIP(r, s.cfg)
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
	_ = s.store.ConsumePendingTx(r.Context(), tx.ID, time.Now().UTC())
	ClearTxCookie(w, s.cfg.IsHTTPS())
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         cred.ID,
		"name":       cred.Name,
		"created_at": cred.CreatedAt,
	})
}

func (s *Server) handleAccountWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	_, p, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	if err := s.webauthn.DeleteCredential(r.Context(), p.ID, id, p.ID, ClientIP(r, s.cfg)); err != nil {
		if err == storage.ErrNotFound {
			writeAPIError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to remove credential")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
