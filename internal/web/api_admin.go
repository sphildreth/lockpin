// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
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
		EmailVerified bool   `json:"email_verified"`
		Status        string `json:"status"`
		IsSystemAdmin bool   `json:"is_system_admin"`
	}
	out := make([]dto, len(list))
	for i, p := range list {
		out[i] = dto{
			ID: p.ID, Kind: p.Kind, Username: p.Username, DisplayName: p.DisplayName,
			Email: p.Email, EmailVerified: p.EmailVerified, Status: p.Status, IsSystemAdmin: p.IsSystemAdmin,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminUpdatePrincipal(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	existing, err := s.dir.GetPrincipal(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "principal not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to load principal")
		return
	}
	var req struct {
		Username      *string `json:"username"`
		DisplayName   *string `json:"display_name"`
		Email         *string `json:"email"`
		EmailVerified *bool   `json:"email_verified"`
		IsSystemAdmin *bool   `json:"is_system_admin"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Username != nil {
		existing.Username = *req.Username
	}
	if req.DisplayName != nil {
		existing.DisplayName = *req.DisplayName
	}
	if req.Email != nil {
		existing.Email = *req.Email
	}
	if req.EmailVerified != nil {
		existing.EmailVerified = *req.EmailVerified
	}
	if req.IsSystemAdmin != nil {
		if id == actor.ID && !*req.IsSystemAdmin {
			writeAPIError(w, http.StatusBadRequest, "cannot remove system admin privileges from your own account")
			return
		}
		existing.IsSystemAdmin = *req.IsSystemAdmin
	}
	if err := s.dir.UpdatePrincipal(r.Context(), existing, actor.ID, ClientIP(r, s.cfg)); err != nil {
		if errors.Is(err, storage.ErrUsernameTaken) {
			writeAPIError(w, http.StatusConflict, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":              existing.ID,
		"username":        existing.Username,
		"display_name":    existing.DisplayName,
		"email":           existing.Email,
		"email_verified":  existing.EmailVerified,
		"is_system_admin": existing.IsSystemAdmin,
		"status":          existing.Status,
	})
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
	if err := decodeJSON(w, r, &req); err != nil {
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
	if id == actor.ID {
		writeAPIError(w, http.StatusBadRequest, "cannot disable your own account")
		return
	}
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
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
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
	if err := decodeJSON(w, r, &req); err != nil {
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

func (s *Server) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	if err := s.dir.DeleteGroup(r.Context(), id, actor.ID, ClientIP(r, s.cfg)); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "group not found")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListGroupMembers(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "id")
	members, err := s.dir.ListGroupMembers(r.Context(), groupID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list group members")
		return
	}
	type dto struct {
		ID          string `json:"id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Status      string `json:"status"`
	}
	out := make([]dto, len(members))
	for i, p := range members {
		out[i] = dto{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName, Email: p.Email, Status: p.Status}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	groupID := chi.URLParam(r, "id")
	var req struct {
		PrincipalID string `json:"principal_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil || req.PrincipalID == "" {
		writeAPIError(w, http.StatusBadRequest, "principal_id is required")
		return
	}
	if err := s.dir.AddGroupMember(r.Context(), groupID, req.PrincipalID, actor.ID, ClientIP(r, s.cfg)); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	groupID := chi.URLParam(r, "id")
	principalID := chi.URLParam(r, "principalId")
	if err := s.dir.RemoveGroupMember(r.Context(), groupID, principalID, actor.ID, ClientIP(r, s.cfg)); err != nil {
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
	clients, _ := s.access.ListOIDCClients(r.Context())
	clientByApp := make(map[string]storage.OIDCClient, len(clients))
	for _, c := range clients {
		clientByApp[c.ApplicationID] = c
	}
	type oidcDTO struct {
		ClientID               string   `json:"client_id"`
		ClientType             string   `json:"client_type"`
		RedirectURIs           []string `json:"redirect_uris"`
		PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
		RequirePKCE            bool     `json:"require_pkce"`
		SigningAlg             string   `json:"signing_alg"`
	}
	type dto struct {
		ID                string   `json:"id"`
		Slug              string   `json:"slug"`
		DisplayName       string   `json:"display_name"`
		Category          string   `json:"category"`
		Icon              string   `json:"icon"`
		LaunchURL         string   `json:"launch_url"`
		ShowInPortal      bool     `json:"show_in_portal"`
		Mode              string   `json:"mode"`
		Preset            string   `json:"preset"`
		AssurancePolicy   string   `json:"assurance_policy"`
		MaxAuthAgeSeconds *int     `json:"max_auth_age_seconds,omitempty"`
		Enabled           bool     `json:"enabled"`
		OIDC              *oidcDTO `json:"oidc,omitempty"`
	}
	out := make([]dto, len(apps))
	for i, a := range apps {
		row := dto{
			ID: a.ID, Slug: a.Slug, DisplayName: a.DisplayName, Category: a.Category, Icon: a.Icon,
			LaunchURL: a.LaunchURL, ShowInPortal: a.ShowInPortal, Mode: a.Mode, Preset: a.Preset,
			AssurancePolicy: a.AssurancePolicy, MaxAuthAgeSeconds: a.MaxAuthAgeSeconds, Enabled: a.Enabled,
		}
		if c, ok := clientByApp[a.ID]; ok {
			redir := c.RedirectURIs
			if redir == nil {
				redir = []string{}
			}
			postLogout := c.PostLogoutRedirectURIs
			if postLogout == nil {
				postLogout = []string{}
			}
			row.OIDC = &oidcDTO{
				ClientID:               c.ClientID,
				ClientType:             c.ClientType,
				RedirectURIs:           redir,
				PostLogoutRedirectURIs: postLogout,
				RequirePKCE:            c.RequirePKCE,
				SigningAlg:             c.SigningAlg,
			}
		}
		out[i] = row
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminUpdateApplication(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	app, err := s.access.GetApplicationByID(r.Context(), appID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "application not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to load application")
		return
	}
	var req struct {
		Slug              *string  `json:"slug"`
		DisplayName       *string  `json:"display_name"`
		Category          *string  `json:"category"`
		Icon              *string  `json:"icon"`
		LaunchURL         *string  `json:"launch_url"`
		ShowInPortal      *bool    `json:"show_in_portal"`
		AssurancePolicy   *string  `json:"assurance_policy"`
		MaxAuthAgeSeconds *int     `json:"max_auth_age_seconds"`
		ClearMaxAuthAge   bool     `json:"clear_max_auth_age"`
		Enabled           *bool    `json:"enabled"`
		RedirectURIs      []string `json:"redirect_uris"`
		PostLogoutURIs    []string `json:"post_logout_redirect_uris"`
		RequirePKCE       *bool    `json:"require_pkce"`
		SigningAlg        *string  `json:"signing_alg"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Slug != nil {
		app.Slug = *req.Slug
	}
	if req.DisplayName != nil {
		app.DisplayName = *req.DisplayName
	}
	if req.Category != nil {
		app.Category = *req.Category
	}
	if req.Icon != nil {
		app.Icon = *req.Icon
	}
	if req.LaunchURL != nil {
		app.LaunchURL = *req.LaunchURL
	}
	if req.ShowInPortal != nil {
		app.ShowInPortal = *req.ShowInPortal
	}
	if req.AssurancePolicy != nil {
		app.AssurancePolicy = *req.AssurancePolicy
	}
	if req.ClearMaxAuthAge {
		app.MaxAuthAgeSeconds = nil
	} else if req.MaxAuthAgeSeconds != nil {
		app.MaxAuthAgeSeconds = req.MaxAuthAgeSeconds
	}
	if req.Enabled != nil {
		app.Enabled = *req.Enabled
	}

	var clientPtr *storage.OIDCClient
	if app.Mode == storage.AppModeOIDC {
		clients, _ := s.access.ListOIDCClients(r.Context())
		for _, c := range clients {
			if c.ApplicationID == app.ID {
				cc := c
				// Preserve existing client secret hash by clearing it before UpdateApplication.
				cc.ClientSecretHash = ""
				if req.RedirectURIs != nil {
					cc.RedirectURIs = req.RedirectURIs
				}
				if req.PostLogoutURIs != nil {
					cc.PostLogoutRedirectURIs = req.PostLogoutURIs
				}
				if req.RequirePKCE != nil {
					cc.RequirePKCE = *req.RequirePKCE
				}
				if req.SigningAlg != nil && *req.SigningAlg != "" {
					cc.SigningAlg = *req.SigningAlg
				}
				clientPtr = &cc
				break
			}
		}
	}

	if err := s.access.UpdateApplication(r.Context(), app, clientPtr, actor.ID, ClientIP(r, s.cfg)); err != nil {
		if errors.Is(err, storage.ErrSlugTaken) || errors.Is(err, storage.ErrClientIDTaken) {
			writeAPIError(w, http.StatusConflict, err.Error())
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAdminDeleteApplication(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	if err := s.access.DeleteApplication(r.Context(), appID, actor.ID, ClientIP(r, s.cfg)); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "application not found")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminRotateAppSecret(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	clients, err := s.access.ListOIDCClients(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load oidc clients")
		return
	}
	var clientID string
	for _, c := range clients {
		if c.ApplicationID == appID {
			clientID = c.ClientID
			break
		}
	}
	if clientID == "" {
		writeAPIError(w, http.StatusNotFound, "oidc client not found for application")
		return
	}
	raw, err := s.access.RotateClientSecret(r.Context(), clientID, actor.ID, ClientIP(r, s.cfg))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"client_secret": raw})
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
	if err := decodeJSON(w, r, &req); err != nil {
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

func (s *Server) handleAdminListGrants(w http.ResponseWriter, r *http.Request) {
	appID := chi.URLParam(r, "id")
	grants, err := s.access.ListGrants(r.Context(), appID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list application grants")
		return
	}
	type dto struct {
		ID            string   `json:"id"`
		ApplicationID string   `json:"application_id"`
		GroupID       string   `json:"group_id,omitempty"`
		PrincipalID   string   `json:"principal_id,omitempty"`
		AppRoles      []string `json:"app_roles"`
	}
	out := make([]dto, len(grants))
	for i, g := range grants {
		roles := g.AppRoles
		if roles == nil {
			roles = []string{}
		}
		out[i] = dto{ID: g.ID, ApplicationID: g.ApplicationID, GroupID: g.GroupID, PrincipalID: g.PrincipalID, AppRoles: roles}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminUpsertGrant(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	var req struct {
		GroupID     string   `json:"group_id"`
		PrincipalID string   `json:"principal_id"`
		AppRoles    []string `json:"app_roles"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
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

func (s *Server) handleAdminDeleteGrant(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	appID := chi.URLParam(r, "id")
	grantID := chi.URLParam(r, "grantId")
	grants, err := s.access.ListGrants(r.Context(), appID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load application grants")
		return
	}
	found := false
	for _, g := range grants {
		if g.ID == grantID {
			found = true
			break
		}
	}
	if !found {
		writeAPIError(w, http.StatusNotFound, "grant not found for application")
		return
	}
	if err := s.access.DeleteGrant(r.Context(), grantID, actor.ID, ClientIP(r, s.cfg)); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "grant not found")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	if err := decodeJSON(w, r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ip := ClientIP(r, s.cfg)
	rec, err := s.oidc.RotateSigningKey(r.Context(), req.Alg, 7*24*time.Hour, actor.ID, ip)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "info",
		EventType:  "signing_key.rotated",
		Target:     rec.Alg,
		IPAddr:     ip,
		Detail:     "Active OIDC signing key rotated by " + actor.Username + " (kid=" + rec.KID + ").",
		OccurredAt: time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, map[string]string{"kid": rec.KID, "alg": rec.Alg, "status": rec.Status})
}

type auditEventDTO struct {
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

func sanitizeAuditEventDTO(ev storage.AuditEvent) auditEventDTO {
	clean := events.SanitizeAuditEvent(ev)
	return auditEventDTO{
		ID: clean.ID, OccurredAt: clean.OccurredAt, EventType: clean.EventType,
		ActorPrincipalID: clean.ActorPrincipalID, SubjectPrincipalID: clean.SubjectPrincipalID,
		ApplicationID: clean.ApplicationID, IPAddr: clean.IPAddr,
		Outcome: clean.Outcome, ReasonCode: clean.ReasonCode, MetadataJSON: clean.MetadataJSON,
	}
}

func (s *Server) handleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	search := strings.TrimSpace(q.Get("q"))
	rows, err := s.store.ListAuditEvents(r.Context(), storage.AuditFilter{
		EventType:     strings.TrimSpace(q.Get("event_type")),
		ActorID:       strings.TrimSpace(q.Get("actor_id")),
		SubjectID:     strings.TrimSpace(q.Get("subject_id")),
		ApplicationID: strings.TrimSpace(q.Get("application_id")),
		Outcome:       strings.TrimSpace(q.Get("outcome")),
		Query:         search,
		SortBy:        strings.TrimSpace(q.Get("sort_by")),
		SortDir:       strings.TrimSpace(q.Get("sort_dir")),
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load audit events")
		return
	}
	out := make([]auditEventDTO, 0, len(rows))
	for _, ev := range rows {
		out = append(out, sanitizeAuditEventDTO(ev))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminExportAudit(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ExportAuditEvents(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to export audit events")
		return
	}
	out := make([]auditEventDTO, 0, len(rows))
	for _, ev := range rows {
		out = append(out, sanitizeAuditEventDTO(ev))
	}
	now := time.Now().UTC()
	filename := "lockpin-audit-" + now.Format("20060102-150405Z") + ".json"
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"exported_at": now,
		"count":       len(out),
		"events":      out,
	})
}

func (s *Server) handleAdminPurgeAudit(w http.ResponseWriter, r *http.Request) {
	_, actor, _ := s.currentSession(r)
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	deleted, err := s.store.PurgeAuditEvents(r.Context(), actor.ID, ip, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to purge audit events")
		return
	}
	s.logger.Warn("admin purged audit log", "actor", actor.Username, "deleted", deleted, "ip", ip)
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "admin.audit_purged",
		Target:     actor.Username,
		IPAddr:     ip,
		Detail:     fmt.Sprintf("Audit log purged by %s (%d entries deleted).", actor.Username, deleted),
		OccurredAt: now,
	})
	writeJSON(w, http.StatusOK, map[string]int64{"deleted": deleted})
}

func (s *Server) handleAdminGetPrincipalDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	now := time.Now().UTC()

	p, err := s.store.GetPrincipalByID(ctx, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "principal not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to load principal")
		return
	}

	currentSess, _, _ := s.currentSession(r)

	identities, err := s.store.ListPrincipalIdentities(ctx, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load identities")
		return
	}
	groups, err := s.store.ListPrincipalGroups(ctx, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load groups")
		return
	}
	groupByID := make(map[string]storage.Group, len(groups))
	for _, g := range groups {
		groupByID[g.ID] = g
	}

	apps, err := s.store.ListApplications(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load applications")
		return
	}
	type grantDTO struct {
		ID                 string   `json:"id"`
		ApplicationID      string   `json:"application_id"`
		ApplicationSlug    string   `json:"application_slug"`
		ApplicationName    string   `json:"application_name"`
		ApplicationMode    string   `json:"application_mode"`
		ApplicationIcon    string   `json:"application_icon,omitempty"`
		ApplicationEnabled bool     `json:"application_enabled"`
		Source             string   `json:"source"`
		GroupID            string   `json:"group_id,omitempty"`
		GroupSlug          string   `json:"group_slug,omitempty"`
		GroupName          string   `json:"group_name,omitempty"`
		AppRoles           []string `json:"app_roles"`
	}
	grantRows := make([]grantDTO, 0)
	distinctApps := make(map[string]struct{})
	for _, app := range apps {
		appGrants, err := s.store.ListApplicationGrants(ctx, app.ID)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to load application grants")
			return
		}
		for _, g := range appGrants {
			roles := g.AppRoles
			if roles == nil {
				roles = []string{}
			}
			if g.PrincipalID == id {
				distinctApps[app.ID] = struct{}{}
				grantRows = append(grantRows, grantDTO{
					ID:                 g.ID,
					ApplicationID:      app.ID,
					ApplicationSlug:    app.Slug,
					ApplicationName:    app.DisplayName,
					ApplicationMode:    app.Mode,
					ApplicationIcon:    app.Icon,
					ApplicationEnabled: app.Enabled,
					Source:             "direct",
					AppRoles:           roles,
				})
			} else if grp, ok := groupByID[g.GroupID]; ok {
				distinctApps[app.ID] = struct{}{}
				grantRows = append(grantRows, grantDTO{
					ID:                 g.ID,
					ApplicationID:      app.ID,
					ApplicationSlug:    app.Slug,
					ApplicationName:    app.DisplayName,
					ApplicationMode:    app.Mode,
					ApplicationIcon:    app.Icon,
					ApplicationEnabled: app.Enabled,
					Source:             "group",
					GroupID:            grp.ID,
					GroupSlug:          grp.Slug,
					GroupName:          grp.DisplayName,
					AppRoles:           roles,
				})
			}
		}
	}

	var hasPassword bool
	var passwordUpdatedAt *time.Time
	if pw, err := s.store.GetPasswordCredential(ctx, id); err == nil {
		hasPassword = true
		t := pw.UpdatedAt
		passwordUpdatedAt = &t
	}
	var totpEnabled bool
	var totpVerifiedAt *time.Time
	if totp, err := s.store.GetTOTPCredential(ctx, id); err == nil && totp.VerifiedAt != nil {
		totpEnabled = true
		t := *totp.VerifiedAt
		totpVerifiedAt = &t
	}
	passkeys, err := s.store.ListWebAuthnCredentials(ctx, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load passkeys")
		return
	}
	recoveryRemaining, err := s.store.CountUnusedRecoveryCodes(ctx, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to count recovery codes")
		return
	}

	sessions, err := s.store.ListPrincipalSessions(ctx, id, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load sessions")
		return
	}
	var lastSeen *time.Time
	type sessionDTO struct {
		ID             string     `json:"id"`
		IPAddr         string     `json:"ip_addr"`
		UserAgent      string     `json:"user_agent"`
		AMR            []string   `json:"amr"`
		LastSeenAt     time.Time  `json:"last_seen_at"`
		ExpiresAt      time.Time  `json:"expires_at"`
		LastPasswordAt *time.Time `json:"last_password_at,omitempty"`
		LastMFAAt      *time.Time `json:"last_mfa_at,omitempty"`
		LastWebAuthnAt *time.Time `json:"last_webauthn_at,omitempty"`
		IsCurrent      bool       `json:"is_current"`
	}
	sessionRows := make([]sessionDTO, len(sessions))
	for i, sess := range sessions {
		if lastSeen == nil || sess.LastSeenAt.After(*lastSeen) {
			t := sess.LastSeenAt
			lastSeen = &t
		}
		amr := sess.AMR
		if amr == nil {
			amr = []string{}
		}
		sessionRows[i] = sessionDTO{
			ID:             sess.ID,
			IPAddr:         sess.IPAddr,
			UserAgent:      sess.UserAgent,
			AMR:            amr,
			LastSeenAt:     sess.LastSeenAt,
			ExpiresAt:      sess.ExpiresAt,
			LastPasswordAt: sess.LastPasswordAt,
			LastMFAAt:      sess.LastMFAAt,
			LastWebAuthnAt: sess.LastWebAuthnAt,
			IsCurrent:      currentSess.ID != "" && sess.ID == currentSess.ID,
		}
	}

	auditRows, err := s.store.ListAuditEvents(ctx, storage.AuditFilter{SubjectID: id, Limit: 25})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load audit events")
		return
	}
	type auditDTO struct {
		ID         string    `json:"id"`
		OccurredAt time.Time `json:"occurred_at"`
		EventType  string    `json:"event_type"`
		Outcome    string    `json:"outcome"`
		IPAddr     string    `json:"ip_addr"`
		ReasonCode string    `json:"reason_code,omitempty"`
	}
	recentAudit := make([]auditDTO, len(auditRows))
	for i, ev := range auditRows {
		clean := events.SanitizeAuditEvent(ev)
		recentAudit[i] = auditDTO{
			ID:         clean.ID,
			OccurredAt: clean.OccurredAt,
			EventType:  clean.EventType,
			Outcome:    clean.Outcome,
			IPAddr:     clean.IPAddr,
			ReasonCode: clean.ReasonCode,
		}
	}

	type identityDTO struct {
		ID              string    `json:"id"`
		Provider        string    `json:"provider"`
		ExternalSubject string    `json:"external_subject"`
		LinkedAt        time.Time `json:"linked_at"`
	}
	identOut := make([]identityDTO, len(identities))
	for i, ident := range identities {
		identOut[i] = identityDTO{
			ID:              ident.ID,
			Provider:        ident.Provider,
			ExternalSubject: ident.ExternalSubject,
			LinkedAt:        ident.LinkedAt,
		}
	}

	type groupDTO struct {
		ID          string `json:"id"`
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
	}
	groupOut := make([]groupDTO, len(groups))
	for i, g := range groups {
		groupOut[i] = groupDTO{ID: g.ID, Slug: g.Slug, DisplayName: g.DisplayName}
	}

	type passkeyDTO struct {
		ID          string     `json:"id"`
		Name        string     `json:"name"`
		CreatedAt   time.Time  `json:"created_at"`
		LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
		BackupState bool       `json:"backup_state"`
	}
	passkeyOut := make([]passkeyDTO, len(passkeys))
	for i, pk := range passkeys {
		passkeyOut[i] = passkeyDTO{
			ID:          pk.ID,
			Name:        pk.Name,
			CreatedAt:   pk.CreatedAt,
			LastUsedAt:  pk.LastUsedAt,
			BackupState: pk.BackupState,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"principal": map[string]any{
			"id":              p.ID,
			"kind":            p.Kind,
			"username":        p.Username,
			"display_name":    p.DisplayName,
			"email":           p.Email,
			"email_verified":  p.EmailVerified,
			"status":          p.Status,
			"is_system_admin": p.IsSystemAdmin,
			"created_at":      p.CreatedAt,
			"updated_at":      p.UpdatedAt,
			"disabled_at":     p.DisabledAt,
		},
		"identities": identOut,
		"groups":     groupOut,
		"grants":     grantRows,
		"security": map[string]any{
			"has_password":             hasPassword,
			"password_updated_at":      passwordUpdatedAt,
			"totp_enabled":             totpEnabled,
			"totp_verified_at":         totpVerifiedAt,
			"passkeys":                 passkeyOut,
			"recovery_codes_remaining": recoveryRemaining,
		},
		"sessions":     sessionRows,
		"recent_audit": recentAudit,
		"stats": map[string]any{
			"active_sessions_count":    len(sessionRows),
			"last_seen_at":             lastSeen,
			"groups_count":             len(groupOut),
			"grants_count":             len(grantRows),
			"authorized_apps_count":    len(distinctApps),
			"passkeys_count":           len(passkeyOut),
			"recovery_codes_remaining": recoveryRemaining,
			"recent_audit_count":       len(recentAudit),
		},
	})
}

func (s *Server) handleAdminRevokeAllPrincipalSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)

	sessionsRevoked, grantsRevoked, err := s.store.RevokeAllPrincipalAccess(ctx, id, now, actor.ID, ip)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "principal not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke sessions and grants")
		return
	}
	s.alerts.Notify(ctx, events.AlertPayload{
		Severity:   "warning",
		EventType:  "admin.sessions.revoke_all",
		Target:     id,
		IPAddr:     ip,
		Detail:     "Admin " + actor.Username + " revoked " + strconv.FormatInt(sessionsRevoked, 10) + " active session(s) and " + strconv.FormatInt(grantsRevoked, 10) + " refresh grant(s).",
		OccurredAt: now,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked_count":        sessionsRevoked,
		"grants_revoked_count": grantsRevoked,
		"self_revoked":         id == actor.ID,
	})
}

func (s *Server) handleAdminRevokePrincipalSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	currentSess, actor, _ := s.currentSession(r)
	id := chi.URLParam(r, "id")
	sessionID := chi.URLParam(r, "sessionId")
	now := time.Now().UTC()

	if _, err := s.store.GetPrincipalByID(ctx, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "principal not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to load principal")
		return
	}

	active, err := s.store.ListPrincipalSessions(ctx, id, now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list active sessions")
		return
	}
	found := false
	for _, sess := range active {
		if sess.ID == sessionID {
			found = true
			break
		}
	}
	if !found {
		writeAPIError(w, http.StatusNotFound, "session not found")
		return
	}

	if err := s.store.RevokeSession(ctx, sessionID, now); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "admin.session.revoke",
		ActorPrincipalID:   actor.ID,
		SubjectPrincipalID: id,
		IPAddr:             ClientIP(r, s.cfg),
		Outcome:            "success",
		MetadataJSON:       "{}",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":      true,
		"self_revoked": currentSess.ID != "" && sessionID == currentSess.ID,
	})
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	cutoff24h := now.Add(-24 * time.Hour)

	principals, err := s.dir.ListPrincipals(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load principals")
		return
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load groups")
		return
	}
	apps, err := s.store.ListApplications(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load applications")
		return
	}
	keys, err := s.store.ListSigningKeys(ctx)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load signing keys")
		return
	}
	auditRows, err := s.store.ListAuditEvents(ctx, storage.AuditFilter{Limit: 200})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to load audit events")
		return
	}

	var activePrincipals, disabledPrincipals, adminsCount, activeSessionsTotal, mfaEnrolledUsers int
	adminsWithoutMFA := make([]string, 0)
	for _, p := range principals {
		if p.Status == storage.PrincipalStatusActive {
			activePrincipals++
		} else {
			disabledPrincipals++
		}
		if p.IsSystemAdmin {
			adminsCount++
		}
		hasTOTP := false
		if totp, tErr := s.store.GetTOTPCredential(ctx, p.ID); tErr == nil && totp.VerifiedAt != nil {
			hasTOTP = true
		} else if tErr != nil && !errors.Is(tErr, storage.ErrNotFound) {
			writeAPIError(w, http.StatusInternalServerError, "failed to load principal MFA state")
			return
		}
		passkeys, pkErr := s.store.ListWebAuthnCredentials(ctx, p.ID)
		if pkErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to load principal passkeys")
			return
		}
		if hasTOTP || len(passkeys) > 0 {
			mfaEnrolledUsers++
		} else if p.IsSystemAdmin && p.Status == storage.PrincipalStatusActive {
			adminsWithoutMFA = append(adminsWithoutMFA, p.Username)
		}
		sessions, sErr := s.store.ListPrincipalSessions(ctx, p.ID, now)
		if sErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to load principal sessions")
			return
		}
		activeSessionsTotal += len(sessions)
	}

	var enabledApps, appsWithoutGrants int
	hasForwardAuthApps := false
	for _, app := range apps {
		if !app.Enabled {
			continue
		}
		enabledApps++
		if app.Mode == storage.AppModeForwardAuth {
			hasForwardAuthApps = true
		}
		if app.Mode == storage.AppModeOIDC || app.Mode == storage.AppModeForwardAuth {
			grants, gErr := s.store.ListApplicationGrants(ctx, app.ID)
			if gErr != nil {
				writeAPIError(w, http.StatusInternalServerError, "failed to load application grants")
				return
			}
			if len(grants) == 0 {
				appsWithoutGrants++
			}
		}
	}

	var activeKeys, verifyOnlyKeys int
	hasRS256, hasEdDSA := false, false
	for _, k := range keys {
		switch k.Status {
		case storage.KeyStatusActive:
			activeKeys++
			if k.Alg == "RS256" {
				hasRS256 = true
			} else if k.Alg == "EdDSA" {
				hasEdDSA = true
			}
		case storage.KeyStatusVerifyOnly:
			verifyOnlyKeys++
		}
	}

	type issueDTO struct {
		ID                 string    `json:"id"`
		OccurredAt         time.Time `json:"occurred_at"`
		EventType          string    `json:"event_type"`
		Outcome            string    `json:"outcome"`
		ReasonCode         string    `json:"reason_code,omitempty"`
		SubjectPrincipalID string    `json:"subject_principal_id,omitempty"`
		IPAddr             string    `json:"ip_addr"`
	}
	recentIssues := make([]issueDTO, 0)
	var recentErrors24h, recentDenied24h int
	for _, ev := range auditRows {
		if ev.Outcome != storage.AuditOutcomeError && ev.Outcome != storage.AuditOutcomeDenied {
			continue
		}
		clean := events.SanitizeAuditEvent(ev)
		if !clean.OccurredAt.Before(cutoff24h) {
			if clean.Outcome == storage.AuditOutcomeError {
				recentErrors24h++
			} else {
				recentDenied24h++
			}
		}
		if len(recentIssues) < 20 {
			recentIssues = append(recentIssues, issueDTO{
				ID:                 clean.ID,
				OccurredAt:         clean.OccurredAt,
				EventType:          clean.EventType,
				Outcome:            clean.Outcome,
				ReasonCode:         clean.ReasonCode,
				SubjectPrincipalID: clean.SubjectPrincipalID,
				IPAddr:             clean.IPAddr,
			})
		}
	}

	type concernDTO struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
	}
	concerns := make([]concernDTO, 0)
	if !s.cfg.IsHTTPS() || s.cfg.DevInsecureLocalhost {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "insecure_issuer",
			Title:    "Non-HTTPS issuer active",
			Detail:   "Server is running with an HTTP localhost development issuer. Use HTTPS behind TLS in production.",
		})
	}
	if len(s.cfg.TrustedProxyPrefixes) == 0 && (!s.cfg.DevInsecureLocalhost || hasForwardAuthApps) {
		concerns = append(concerns, concernDTO{
			Severity: "info",
			Code:     "no_trusted_proxies",
			Title:    "No trusted proxies configured",
			Detail:   "X-Forwarded-* headers are ignored and /auth/forward allows direct connections until trusted_proxies is configured with your reverse proxy IP/CIDR.",
		})
	}
	if len(adminsWithoutMFA) > 0 {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "admins_without_mfa",
			Title:    strconv.Itoa(len(adminsWithoutMFA)) + " active admin account(s) without MFA",
			Detail:   "Enroll TOTP or a passkey for: " + strings.Join(adminsWithoutMFA, ", ") + ".",
		})
	}
	if appsWithoutGrants > 0 {
		concerns = append(concerns, concernDTO{
			Severity: "info",
			Code:     "apps_without_grants",
			Title:    strconv.Itoa(appsWithoutGrants) + " enabled app(s) have no access grants",
			Detail:   "LockPin is deny-by-default; users cannot sign into OIDC or Forward Auth apps until granted access.",
		})
	}
	if !hasEdDSA || (s.cfg.Security.EnableLegacyRS256 && !hasRS256) {
		detail := "Expected at least one active EdDSA signing key."
		if s.cfg.Security.EnableLegacyRS256 {
			detail = "Expected at least one active EdDSA and one active RS256 signing key."
		}
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "signing_key_issue",
			Title:    "Missing active OIDC signing key",
			Detail:   detail,
		})
	}
	if recentErrors24h > 0 || recentDenied24h > 0 {
		concerns = append(concerns, concernDTO{
			Severity: "warning",
			Code:     "recent_failures",
			Title:    strconv.Itoa(recentErrors24h) + " error(s) and " + strconv.Itoa(recentDenied24h) + " denied event(s) in the last 24h",
			Detail:   "Review the Recent Errors & Denied Events table below or the Audit Log tab.",
		})
	}

	uptime := int64(now.Sub(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"system": map[string]any{
			"issuer":                 s.cfg.Issuer,
			"is_https":               s.cfg.IsHTTPS(),
			"dev_insecure_localhost": s.cfg.DevInsecureLocalhost,
			"storage_provider":       string(s.cfg.Storage.Provider),
			"personas_enabled":       s.cfg.Security.PersonasEnabled,
			"session_idle_timeout":   s.cfg.Security.SessionIdleTimeout.Std().String(),
			"session_max_lifetime":   s.cfg.Security.SessionMaxLifetime.Std().String(),
			"smtp_enabled":           s.cfg.SMTP.Enabled,
			"telegram_enabled":       s.cfg.Notifications.Telegram.Enabled,
			"trusted_proxies_count":  len(s.cfg.TrustedProxyPrefixes),
			"started_at":             s.startedAt,
			"uptime_seconds":         uptime,
		},
		"stats": map[string]any{
			"principals_total":         len(principals),
			"principals_active":        activePrincipals,
			"principals_disabled":      disabledPrincipals,
			"admins_count":             adminsCount,
			"groups_count":             len(groups),
			"applications_total":       len(apps),
			"applications_enabled":     enabledApps,
			"active_sessions_total":    activeSessionsTotal,
			"mfa_enrolled_users":       mfaEnrolledUsers,
			"signing_keys_active":      activeKeys,
			"signing_keys_verify_only": verifyOnlyKeys,
			"recent_errors_24h":        recentErrors24h,
			"recent_denied_24h":        recentDenied24h,
		},
		"concerns":      concerns,
		"recent_issues": recentIssues,
	})
}

func (s *Server) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, actor, _ := s.currentSession(r)
	if s.cfg.Storage.Provider != config.ProviderDecentDB {
		writeAPIError(w, http.StatusBadRequest, "online backup endpoint is only supported for decentdb; use pg_dump for postgres")
		return
	}
	// Extend write deadline beyond the global HTTP WriteTimeout so large snapshots stream cleanly.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))

	now := time.Now().UTC()
	tmpDir, err := os.MkdirTemp("", "lockpin-backup-*")
	if err != nil {
		s.logger.Error("create backup temp dir failed", "actor_id", actor.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to create backup")
		return
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		s.logger.Error("chmod backup temp dir failed", "actor_id", actor.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to create backup")
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpPath := filepath.Join(tmpDir, "lockpin-backup-"+crypto.NewUUIDv7()+".ddb")

	if err := s.store.Backup(ctx, tmpPath); err != nil {
		s.logger.Error("online decentdb backup failed", "actor_id", actor.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to create backup")
		return
	}
	f, err := os.Open(tmpPath)
	if err != nil {
		s.logger.Error("open backup temp file failed", "actor_id", actor.ID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "failed to read backup")
		return
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to stat backup")
		return
	}
	ip := ClientIP(r, s.cfg)
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "admin.backup.created",
		ActorPrincipalID:   actor.ID,
		SubjectPrincipalID: actor.ID,
		IPAddr:             ip,
		Outcome:            storage.AuditOutcomeSuccess,
		MetadataJSON:       mustMarshal(map[string]any{"size_bytes": stat.Size()}),
	})
	s.alerts.Notify(ctx, events.AlertPayload{
		Severity:   "info",
		EventType:  "admin.backup.created",
		Target:     actor.Username,
		IPAddr:     ip,
		Detail:     "Online DecentDB backup created (" + strconv.FormatInt(stat.Size(), 10) + " bytes).",
		OccurredAt: now,
	})

	filename := "lockpin-backup-" + now.Format("20060102T150405Z") + ".ddb"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleAdminTestNotification(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, actor, _ := s.currentSession(r)
	if !s.cfg.Notifications.Telegram.Enabled || s.telegram == nil || !s.telegram.Enabled() {
		writeAPIError(w, http.StatusBadRequest, "telegram notifications are not enabled")
		return
	}
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	err := s.telegram.SendDirect(ctx, events.AlertPayload{
		Severity:   "info",
		Issuer:     s.cfg.Issuer,
		EventType:  "alert.test",
		Target:     actor.Username,
		IPAddr:     ip,
		Detail:     "Test notification triggered from LockPin Admin Overview.",
		OccurredAt: now,
	})
	if err != nil {
		s.logger.Warn("telegram test notification failed", "actor_id", actor.ID, "error", err)
		_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
			ID:                 crypto.NewUUIDv7(),
			OccurredAt:         now,
			EventType:          "admin.notification.test",
			ActorPrincipalID:   actor.ID,
			SubjectPrincipalID: actor.ID,
			IPAddr:             ip,
			Outcome:            storage.AuditOutcomeError,
			ReasonCode:         "delivery_failed",
			MetadataJSON:       mustMarshal(map[string]string{"error": err.Error()}),
		})
		writeAPIError(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = s.store.WriteAuditEvent(ctx, storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "admin.notification.test",
		ActorPrincipalID:   actor.ID,
		SubjectPrincipalID: actor.ID,
		IPAddr:             ip,
		Outcome:            storage.AuditOutcomeSuccess,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}
