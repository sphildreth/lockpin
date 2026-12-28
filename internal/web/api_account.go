// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/storage"
)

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
	currentSess, p, _ := s.currentSession(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if _, err := s.store.GetPasswordCredential(ctx, p.ID); err == nil {
		if req.CurrentPassword == "" {
			writeAPIError(w, http.StatusBadRequest, "current password is required")
			return
		}
		ok, err := s.passwords.Verify(ctx, p.ID, req.CurrentPassword)
		if err != nil || !ok {
			writeAPIError(w, http.StatusUnauthorized, "current password is incorrect")
			return
		}
	}
	if err := s.passwords.Set(ctx, p.ID, req.NewPassword, p.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now().UTC()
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
	_, p, _ := s.currentSession(r)
	var req struct {
		Discoverable bool `json:"discoverable"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	creation, sessJSON, err := s.webauthn.BeginRegistration(r.Context(), p, req.Discoverable)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to begin passkey registration")
		return
	}
	now := time.Now().UTC()
	rawTx, _ := s.ensureTxCookie(w, r, now)
	if rawTx != "" {
		if tx, err := s.store.GetPendingTxByRefHash(r.Context(), hashToken(rawTx), now); err == nil {
			tx.AuthenticatedPrincipalID = p.ID
			tx.WebAuthnSessionJSON = sessJSON
			_ = s.store.UpdatePendingTx(r.Context(), tx)
		}
	}
	writeJSON(w, http.StatusOK, creation)
}

func (s *Server) handleAccountWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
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
