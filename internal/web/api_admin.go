// SPDX-License-Identifier: Apache-2.0

package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/storage"
)

func (s *Server) handleAdminListPrincipals(w http.ResponseWriter, r *http.Request) {
	list, err := s.dir.ListPrincipals(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list principals")
		return
	}
	type dto struct {
		ID            string `json:"id"`
		Kind          string `json:"kind"`
		Username      string `json:"username"`
		DisplayName   string `json:"display_name"`
		Email         string `json:"email"`
		Status        string `json:"status"`
		IsSystemAdmin bool   `json:"is_system_admin"`
	}
	out := make([]dto, len(list))
	for i, p := range list {
		out[i] = dto{
			ID: p.ID, Kind: p.Kind, Username: p.Username, DisplayName: p.DisplayName,
			Email: p.Email, Status: p.Status, IsSystemAdmin: p.IsSystemAdmin,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminCreatePrincipal(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	var req struct {
		Kind          string `json:"kind"`
		Username      string `json:"username"`
		DisplayName   string `json:"display_name"`
		Email         string `json:"email"`
		IsSystemAdmin bool   `json:"is_system_admin"`
		Password      string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p, err := s.dir.CreatePrincipal(r.Context(), directory.CreatePrincipalInput{
		Kind: req.Kind, Username: req.Username, DisplayName: req.DisplayName,
		Email: req.Email, IsSystemAdmin: req.IsSystemAdmin, Password: req.Password,
		ActorID: actor.ID, ClientIP: ClientIP(r, s.cfg),
	})
	if err != nil {
		if errors.Is(err, storage.ErrUsernameTaken) {
			writeAPIError(w, http.StatusConflict, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": p.ID, "username": p.Username, "kind": p.Kind, "status": p.Status,
	})
}

func (s *Server) handleAdminDisablePrincipal(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	if err := s.dir.DisablePrincipal(r.Context(), id, actor.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminEnablePrincipal(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	if err := s.dir.EnablePrincipal(r.Context(), id, actor.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminCreateInvitation(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	var req struct {
		PresetGroups []string `json:"preset_groups"`
		EmailTo      string   `json:"email_to"`
		TTLHours     int      `json:"ttl_hours"`
	}
	_ = decodeJSON(r, &req)
	ttl := 24 * time.Hour
	if req.TTLHours > 0 && req.TTLHours <= 168 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	inv, err := s.dir.CreateInvitation(r.Context(), directory.CreateInvitationInput{
		PresetGroups: req.PresetGroups,
		EmailTo:      req.EmailTo,
		TTL:          ttl,
		CreatedBy:    actor.ID,
		ClientIP:     ClientIP(r, s.cfg),
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to create invitation")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         inv.Invitation.ID,
		"enroll_url": inv.EnrollURL,
		"expires_at": inv.Invitation.ExpiresAt,
	})
}

func (s *Server) handleAdminListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.dir.ListGroups(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list groups")
		return
	}
	type dto struct {
		ID          string `json:"id"`
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
	}
	out := make([]dto, len(groups))
	for i, g := range groups {
		out[i] = dto{ID: g.ID, Slug: g.Slug, DisplayName: g.DisplayName, Description: g.Description}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	var req struct {
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	g, err := s.dir.CreateGroup(r.Context(), req.Slug, req.DisplayName, req.Description, actor.ID, ClientIP(r, s.cfg))
	if err != nil {
		if errors.Is(err, storage.ErrSlugTaken) {
			writeAPIError(w, http.StatusConflict, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": g.ID, "slug": g.Slug, "display_name": g.DisplayName,
	})
}

func (s *Server) handleAdminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	groupID := chi.URLParam(r, "id")
	var req struct {
		PrincipalID string `json:"principal_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.PrincipalID == "" {
		writeAPIError(w, http.StatusBadRequest, "principal_id is required")
		return
	}
	if err := s.dir.AddGroupMember(r.Context(), groupID, req.PrincipalID, actor.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, access.ListPresets())
}

func (s *Server) handleAdminListApplications(w http.ResponseWriter, r *http.Request) {
	apps, err := s.access.ListApplications(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list applications")
		return
	}
	type dto struct {
		ID              string `json:"id"`
		Slug            string `json:"slug"`
		DisplayName     string `json:"display_name"`
		Category        string `json:"category"`
		LaunchURL       string `json:"launch_url"`
		Mode            string `json:"mode"`
		Preset          string `json:"preset"`
		AssurancePolicy string `json:"assurance_policy"`
		Enabled         bool   `json:"enabled"`
	}
	out := make([]dto, len(apps))
	for i, a := range apps {
		out[i] = dto{
			ID: a.ID, Slug: a.Slug, DisplayName: a.DisplayName, Category: a.Category,
			LaunchURL: a.LaunchURL, Mode: a.Mode, Preset: a.Preset,
			AssurancePolicy: a.AssurancePolicy, Enabled: a.Enabled,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminCreateApplication(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	var req struct {
		Slug              string   `json:"slug"`
		DisplayName       string   `json:"display_name"`
		Category          string   `json:"category"`
		Icon              string   `json:"icon"`
		LaunchURL         string   `json:"launch_url"`
		ShowInPortal      bool     `json:"show_in_portal"`
		Mode              string   `json:"mode"`
		Preset            string   `json:"preset"`
		AssurancePolicy   string   `json:"assurance_policy"`
		MaxAuthAgeSeconds *int     `json:"max_auth_age_seconds"`
		Enabled           bool     `json:"enabled"`
		ClientID          string   `json:"client_id"`
		ClientType        string   `json:"client_type"`
		RedirectURIs      []string `json:"redirect_uris"`
		PostLogoutURIs    []string `json:"post_logout_redirect_uris"`
		RequirePKCE       *bool    `json:"require_pkce"`
		SigningAlg        string   `json:"signing_alg"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := s.access.CreateApplication(r.Context(), access.CreateAppInput{
		Slug: req.Slug, DisplayName: req.DisplayName, Category: req.Category, Icon: req.Icon,
		LaunchURL: req.LaunchURL, ShowInPortal: req.ShowInPortal, Mode: req.Mode, Preset: req.Preset,
		AssurancePolicy: req.AssurancePolicy, MaxAuthAgeSeconds: req.MaxAuthAgeSeconds,
		Enabled: req.Enabled, ClientID: req.ClientID, ClientType: req.ClientType,
		RedirectURIs: req.RedirectURIs, PostLogoutRedirectURIs: req.PostLogoutURIs,
		RequirePKCE: req.RequirePKCE, SigningAlg: req.SigningAlg,
		ActorID: actor.ID, ClientIP: ClientIP(r, s.cfg),
	})
	if err != nil {
		if errors.Is(err, storage.ErrSlugTaken) || errors.Is(err, storage.ErrClientIDTaken) {
			writeAPIError(w, http.StatusConflict, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{
		"id":           res.Application.ID,
		"slug":         res.Application.Slug,
		"display_name": res.Application.DisplayName,
		"mode":         res.Application.Mode,
		"preset":       res.Application.Preset,
	}
	if res.OIDCClient != nil {
		resp["client_id"] = res.OIDCClient.ClientID
	}
	// One-time client secret returned solely on creation (never re-displayed).
	if res.ClientSecret != "" {
		resp["client_secret"] = res.ClientSecret
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAdminUpsertGrant(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	var req struct {
		GroupID     string   `json:"group_id"`
		PrincipalID string   `json:"principal_id"`
		AppRoles    []string `json:"app_roles"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.GroupID == "" && req.PrincipalID == "" {
		writeAPIError(w, http.StatusBadRequest, "group_id or principal_id is required")
		return
	}
	if err := s.access.UpsertGrant(r.Context(), storage.ApplicationGrant{
		ApplicationID: appID, GroupID: req.GroupID, PrincipalID: req.PrincipalID, AppRoles: req.AppRoles,
	}, actor.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (s *Server) handleAdminListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListSigningKeys(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list signing keys")
		return
	}
	type dto struct {
		KID       string     `json:"kid"`
		Alg       string     `json:"alg"`
		Status    string     `json:"status"`
		CreatedAt time.Time  `json:"created_at"`
		RotatedAt *time.Time `json:"rotated_at,omitempty"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}
	out := make([]dto, len(keys))
	for i, k := range keys {
		// Never return private_key_ciphertext in API responses.
		out[i] = dto{KID: k.KID, Alg: k.Alg, Status: k.Status, CreatedAt: k.CreatedAt, RotatedAt: k.RotatedAt, ExpiresAt: k.ExpiresAt}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminRotateKey(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	var req struct {
		Alg string `json:"alg"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rec, err := s.oidc.RotateSigningKey(r.Context(), req.Alg, 7*24*time.Hour, actor.ID, ClientIP(r, s.cfg))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"kid": rec.KID, "alg": rec.Alg, "status": rec.Status})
}

func (s *Server) handleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	rows, err := s.store.ListAuditEvents(r.Context(), storage.AuditFilter{
		EventType: q.Get("event_type"),
		Outcome:   q.Get("outcome"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load audit events")
		return
	}
	type dto struct {
		ID                 string    `json:"id"`
		OccurredAt         time.Time `json:"occurred_at"`
		EventType          string    `json:"event_type"`
		ActorPrincipalID   string    `json:"actor_principal_id,omitempty"`
		SubjectPrincipalID string    `json:"subject_principal_id,omitempty"`
		ApplicationID      string    `json:"application_id,omitempty"`
		IPAddr             string    `json:"ip_addr"`
		Outcome            string    `json:"outcome"`
		ReasonCode         string    `json:"reason_code,omitempty"`
		MetadataJSON       string    `json:"metadata_json"`
	}
	out := make([]dto, len(rows))
	for i, ev := range rows {
		clean := events.SanitizeAuditEvent(ev)
		out[i] = dto{
			ID: clean.ID, OccurredAt: clean.OccurredAt, EventType: clean.EventType,
			ActorPrincipalID: clean.ActorPrincipalID, SubjectPrincipalID: clean.SubjectPrincipalID,
			ApplicationID: clean.ApplicationID, IPAddr: clean.IPAddr,
			Outcome: clean.Outcome, ReasonCode: clean.ReasonCode, MetadataJSON: clean.MetadataJSON,
		}
	}
	writeJSON(w, http.StatusOK, out)
}
