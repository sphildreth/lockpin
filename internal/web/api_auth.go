// SPDX-License-Identifier: Apache-2.0

package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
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

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	rawTx, err := s.ensureTxCookie(w, r, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to initialize login")
		return
	}
	res, err := s.login.AuthenticatePassword(r.Context(), rawTx, req.Username, req.Password, ClientIP(r, s.cfg), r.UserAgent(), now)
	if err != nil {
		switch {
		case errors.Is(err, login.ErrInvalidCredentials):
			writeAPIError(w, http.StatusUnauthorized, "invalid username or password")
		case errors.Is(err, storage.ErrPrincipalDisabled), errors.Is(err, login.ErrAccessDenied):
			writeAPIError(w, http.StatusForbidden, err.Error())
		default:
			writeAPIError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionIdleTimeout.Std().Seconds()))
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
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	res, err := s.login.VerifyTOTP(r.Context(), rawTx, req.Code, ClientIP(r, s.cfg), r.UserAgent(), time.Now().UTC())
	if err != nil {
		if errors.Is(err, methods.ErrInvalidTOTPCode) {
			writeAPIError(w, http.StatusUnauthorized, "invalid verification code")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionIdleTimeout.Std().Seconds()))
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
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	res, err := s.login.VerifyRecoveryCode(r.Context(), rawTx, req.Code, ClientIP(r, s.cfg), r.UserAgent(), time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid or already used recovery code")
		return
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionIdleTimeout.Std().Seconds()))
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
	rawTx := ReadCookie(r, TxCookieName(s.cfg.IsHTTPS()))
	var activeSess *storage.BrowserSession
	if sess, _, ok := s.currentSession(r); ok {
		activeSess = &sess
	}
	res, err := s.login.FinishWebAuthnLogin(r.Context(), rawTx, r, activeSess, ClientIP(r, s.cfg), r.UserAgent(), time.Now().UTC())
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if res.SessionTokenRaw != "" {
		SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionIdleTimeout.Std().Seconds()))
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
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Token == "" {
		writeAPIError(w, http.StatusBadRequest, "invitation token is required")
		return
	}
	// First active user enrolled via bootstrap invitation becomes system admin if no admins exist yet.
	makeAdmin := false
	if principals, err := s.dir.ListPrincipals(r.Context()); err == nil && len(principals) == 0 {
		makeAdmin = true
	}
	res, err := s.login.EnrollWithInvitation(
		r.Context(), req.Token, req.Username, req.DisplayName, req.Email, req.Password,
		ClientIP(r, s.cfg), r.UserAgent(), makeAdmin, time.Now().UTC(),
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
	SetSessionCookie(w, s.cfg.IsHTTPS(), res.SessionTokenRaw, int(s.cfg.Security.SessionIdleTimeout.Std().Seconds()))
	writeJSON(w, http.StatusOK, res.State)
}
