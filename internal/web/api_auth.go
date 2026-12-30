// SPDX-License-Identifier: Apache-2.0

package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
)

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	csrfTok := s.issueCSRFToken(w, r)
	sess, p, ok := s.currentSession(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"csrf_token":    csrfTok,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    csrfTok,
		"amr":           sess.AMR,
		"principal": map[string]any{
			"id":              p.ID,
			"username":        p.Username,
			"display_name":    p.DisplayName,
			"email":           p.Email,
			"kind":            p.Kind,
			"is_system_admin": p.IsSystemAdmin,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, _, ok := s.currentSession(r); ok {
		_ = s.login.RevokeSession(r.Context(), sess.ID, time.Now().UTC())
	}
	ClearSessionCookie(w, s.cfg.IsHTTPS())
	ClearTxCookie(w, s.cfg.IsHTTPS())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) ensureTxCookie(w http.ResponseWriter, r *http.Request, now time.Time) (string, error) {
	raw := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	if raw != "" {
		if _, err := s.store.GetPendingTxByRefHash(r.Context(), crypto.HashTokenSHA256(raw), now); err == nil {
			return raw, nil
		}
	}
	raw, _, err := s.login.StartTransaction(r.Context(), "", login.TxPayload{Kind: login.TxKindPortal}, now)
	if err != nil {
		return "", err
	}
	SetTxCookie(w, s.cfg.IsHTTPS(), raw)
	return raw, nil
}

func (s *Server) handleAuthTx(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to create auth transaction")
		return
	}
	var activeSess *storage.BrowserSession
	if sess, _, ok := s.currentSession(r); ok {
		activeSess = &sess
	}
	state, err := s.login.InspectTransaction(r.Context(), rawTx, activeSess, now)
	if err != nil {
		if errors.Is(err, login.ErrAccessDenied) {
			writeAPIError(w, http.StatusForbidden, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) recordLockoutAudit(r *http.Request, now time.Time, subjectID, scope string, retryAfter time.Duration) {
	ip := ClientIP(r, s.cfg)
	_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "auth.rate_limited",
		SubjectPrincipalID: subjectID,
		IPAddr:             ip,
		Outcome:            storage.AuditOutcomeDenied,
		ReasonCode:         "account_locked",
		MetadataJSON:       mustMarshal(map[string]any{"scope": scope, "retry_after_seconds": int(retryAfter.Round(time.Second).Seconds())}),
	})
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "critical",
		EventType:  "auth.rate_limited",
		ReasonCode: "account_locked",
		Target:     scope,
		IPAddr:     ip,
		Detail:     "Account temporarily locked after repeated failed attempts.",
		OccurredAt: now,
	})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	lockKey := "user:" + storage.NormalizeUsername(req.Username) + ":ip:" + ip
	if s.lockouts != nil && req.Username != "" {
		if locked, retryAfter := s.lockouts.Check(r.Context(), lockKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed sign-in attempts; try again later")
			return
		}
	}
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize login")
		return
	}
	res, err := s.login.AuthenticatePassword(r.Context(), rawTx, req.Username, req.Password, ip, r.UserAgent(), now)
	if err != nil {
		switch {
		case errors.Is(err, login.ErrInvalidCredentials):
			if s.lockouts != nil && req.Username != "" {
				if lockedNow, retryAfter := s.lockouts.RecordFailure(r.Context(), lockKey, now); lockedNow {
					subjectID := ""
					if p, pErr := s.dir.GetPrincipalByUsername(r.Context(), req.Username); pErr == nil {
						subjectID = p.ID
					}
					s.recordLockoutAudit(r, now, subjectID, "password", retryAfter)
					writeRateLimited(w, retryAfter, "too many failed sign-in attempts; try again later")
					return
				}
			}
			writeAPIError(w, http.StatusUnauthorized, "invalid username or password")
		case errors.Is(err, storage.ErrPrincipalDisabled):
			writeAPIError(w, http.StatusUnauthorized, "invalid username or password")
		case errors.Is(err, login.ErrAccessDenied):
			writeAPIError(w, http.StatusForbidden, err.Error())
		default:
			writeAPIError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if s.lockouts != nil && req.Username != "" {
		s.lockouts.Reset(r.Context(), lockKey)
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	}
	if res.State.Step == login.StepComplete && res.State.Kind != login.TxKindOIDC {
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	writeJSON(w, http.StatusOK, res.State)
}

func (s *Server) handleAuthTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	var mfaKey, mfaSubject string
	if rawTx != "" {
		if tx, tErr := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now); tErr == nil && tx.AuthenticatedPrincipalID != "" {
			mfaSubject = tx.AuthenticatedPrincipalID
			mfaKey = "mfa:" + mfaSubject + ":ip:" + ip
		}
	}
	if s.lockouts != nil && mfaKey != "" {
		if locked, retryAfter := s.lockouts.Check(r.Context(), mfaKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed verification attempts; try again later")
			return
		}
	}
	res, err := s.login.VerifyTOTP(r.Context(), rawTx, req.Code, ip, r.UserAgent(), now)
	if err != nil {
		if errors.Is(err, methods.ErrInvalidTOTPCode) {
			if s.lockouts != nil && mfaKey != "" {
				if lockedNow, retryAfter := s.lockouts.RecordFailure(r.Context(), mfaKey, now); lockedNow {
					s.recordLockoutAudit(r, now, mfaSubject, "totp", retryAfter)
					writeRateLimited(w, retryAfter, "too many failed verification attempts; try again later")
					return
				}
			}
			writeAPIError(w, http.StatusUnauthorized, "invalid verification code")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.lockouts != nil && mfaKey != "" {
		s.lockouts.Reset(r.Context(), mfaKey)
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	}
	if res.State.Step == login.StepComplete && res.State.Kind != login.TxKindOIDC {
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	writeJSON(w, http.StatusOK, res.State)
}

func (s *Server) handleAuthRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	var mfaKey, mfaSubject string
	if rawTx != "" {
		if tx, tErr := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now); tErr == nil && tx.AuthenticatedPrincipalID != "" {
			mfaSubject = tx.AuthenticatedPrincipalID
			mfaKey = "mfa:" + mfaSubject + ":ip:" + ip
		}
	}
	if s.lockouts != nil && mfaKey != "" {
		if locked, retryAfter := s.lockouts.Check(r.Context(), mfaKey, now); locked {
			writeRateLimited(w, retryAfter, "too many failed recovery attempts; try again later")
			return
		}
	}
	res, err := s.login.VerifyRecoveryCode(r.Context(), rawTx, req.Code, ip, r.UserAgent(), now)
	if err != nil {
		if s.lockouts != nil && mfaKey != "" {
			if lockedNow, retryAfter := s.lockouts.RecordFailure(r.Context(), mfaKey, now); lockedNow {
				s.recordLockoutAudit(r, now, mfaSubject, "recovery", retryAfter)
				writeRateLimited(w, retryAfter, "too many failed recovery attempts; try again later")
				return
			}
		}
		writeAPIError(w, http.StatusUnauthorized, "invalid or already used recovery code")
		return
	}
	if s.lockouts != nil && mfaKey != "" {
		s.lockouts.Reset(r.Context(), mfaKey)
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	}
	if res.State.Step == login.StepComplete && res.State.Kind != login.TxKindOIDC {
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	writeJSON(w, http.StatusOK, res.State)
}

func (s *Server) handleAuthWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize login")
		return
	}
	var activeSess *storage.BrowserSession
	if sess, _, ok := s.currentSession(r); ok {
		activeSess = &sess
	}
	assertion, err := s.login.BeginWebAuthnLogin(r.Context(), rawTx, activeSess, now)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleAuthWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	var activeSess *storage.BrowserSession
	if sess, _, ok := s.currentSession(r); ok {
		activeSess = &sess
	}
	res, err := s.login.FinishWebAuthnLogin(r.Context(), rawTx, r, activeSess, ClientIP(r, s.cfg), r.UserAgent(), time.Now().UTC())
	if err != nil {
		now := time.Now().UTC()
		ip := ClientIP(r, s.cfg)
		s.logger.Warn("webauthn login failed", "error", err)
		_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
			ID:           crypto.NewUUIDv7(),
			OccurredAt:   now,
			EventType:    "auth.webauthn_failed",
			IPAddr:       ip,
			Outcome:      storage.AuditOutcomeDenied,
			ReasonCode:   "assertion_failed",
			MetadataJSON: mustMarshal(map[string]string{"error": err.Error()}),
		})
		s.alerts.Notify(r.Context(), events.AlertPayload{
			Severity:   "warning",
			EventType:  "auth.webauthn_failed",
			ReasonCode: "assertion_failed",
			IPAddr:     ip,
			Detail:     "WebAuthn login assertion failed.",
			OccurredAt: now,
		})
		writeAPIError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	}
	if res.State.Step == login.StepComplete && res.State.Kind != login.TxKindOIDC {
		ClearTxCookie(w, s.cfg.IsHTTPS())
	}
	writeJSON(w, http.StatusOK, res.State)
}

func (s *Server) handleAuthEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Token == "" {
		writeAPIError(w, http.StatusBadRequest, "invitation token is required")
		return
	}
	// Bootstrap invitations (created_by IS NULL) atomically grant system admin inside
	// ConsumeInvitation when no principals exist yet; normal invites never self-promote.
	res, err := s.login.EnrollWithInvitation(
		r.Context(), req.Token, req.Username, req.DisplayName, req.Email, req.Password,
		ClientIP(r, s.cfg), r.UserAgent(), false, time.Now().UTC(),
	)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrInvitationConsumed), errors.Is(err, storage.ErrInvitationExpired), errors.Is(err, storage.ErrNotFound):
			writeAPIError(w, http.StatusBadRequest, "invitation is invalid, expired, or already used")
		case errors.Is(err, storage.ErrUsernameTaken):
			writeAPIError(w, http.StatusConflict, "username is already taken")
		default:
			writeAPIError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionMaxLifetime.Std().Seconds()))
	writeJSON(w, http.StatusOK, res.State)
}
