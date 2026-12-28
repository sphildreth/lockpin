// SPDX-License-Identifier: Apache-2.0

package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/storage"
)

// ForwardAuthHandler implements GET /auth/forward for Caddy, Traefik, and Nginx
// reverse-proxy forward authorization subrequests (SPEC.md Section 9).
func ForwardAuthHandler(
	cfg *config.Config,
	store storage.Provider,
	accessSvc *access.Service,
	loginSvc *login.Service,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Always strip any spoofed client X-LockPin-* headers before processing.
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-lockpin-") {
				r.Header.Del(k)
			}
		}

		// When trusted_proxies is configured, reject direct calls from untrusted peers.
		if len(cfg.TrustedProxyPrefixes) > 0 && !IsFromTrustedProxy(r, cfg) {
			http.Error(w, "untrusted proxy", http.StatusForbidden)
			return
		}

		slug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("app")))
		if slug == "" {
			http.Error(w, "missing app parameter", http.StatusForbidden)
			return
		}

		ctx := r.Context()
		app, err := accessSvc.GetApplicationBySlug(ctx, slug)
		if err != nil || !app.Enabled || app.Mode != storage.AppModeForwardAuth {
			http.Error(w, "application not found or disabled", http.StatusForbidden)
			return
		}

		now := time.Now().UTC()
		clientIP := ClientIP(r, cfg)
		sessToken := ReadCookie(r, SessionCookieName(cfg.IsHTTPS()))
		sess, principal, sessErr := loginSvc.ValidateSession(ctx, sessToken, now)

		needsAuth := sessErr != nil
		if !needsAuth {
			assur := access.EvaluateAssurance(app, sess, now)
			if !assur.Satisfied {
				needsAuth = true
			}
		}

		if needsAuth {
			method := r.Method
			if IsFromTrustedProxy(r, cfg) {
				if fm := strings.TrimSpace(r.Header.Get("X-Forwarded-Method")); fm != "" {
					method = strings.ToUpper(fm)
				}
			}
			accept := strings.ToLower(r.Header.Get("Accept"))
			if strings.Contains(accept, "text/html") && (method == http.MethodGet || method == http.MethodHead) {
				forwardURL := safeForwardReturnURL(app.LaunchURL, r, cfg)
				rawTx, tx, err := loginSvc.StartTransaction(ctx, app.ID, login.TxPayload{
					Kind:           login.TxKindForwardAuth,
					ForwardURL:     forwardURL,
					AppDisplayName: app.DisplayName,
					AppIconURL:     app.Icon,
				}, now)
				if err != nil {
					http.Error(w, "unable to start login transaction", http.StatusInternalServerError)
					return
				}
				SetTxCookie(w, cfg.IsHTTPS(), rawTx)
				http.Redirect(w, r, cfg.Issuer+"/login?tx="+url.QueryEscape(tx.ID), http.StatusFound)
				return
			}
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		check, err := accessSvc.CheckAccess(ctx, principal.ID, app.ID, sess.AuthSource)
		if err != nil {
			http.Error(w, "authorization error", http.StatusInternalServerError)
			return
		}
		if !check.Allowed {
			_ = store.WriteAuditEvent(ctx, storage.AuditEvent{
				ID:                 crypto.NewUUIDv7(),
				OccurredAt:         now,
				EventType:          "forward_auth.denied",
				ActorPrincipalID:   sess.ActorPrincipalID,
				SubjectPrincipalID: principal.ID,
				ApplicationID:      app.ID,
				IPAddr:             clientIP,
				Outcome:            storage.AuditOutcomeDenied,
				ReasonCode:         check.Reason,
				MetadataJSON:       "{}",
			})
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		w.Header().Set("X-LockPin-Sub", principal.ID)
		w.Header().Set("X-LockPin-User", principal.Username)
		w.Header().Set("X-LockPin-Email", principal.Email)
		w.Header().Set("X-LockPin-Groups", strings.Join(check.Groups, ","))
		w.WriteHeader(http.StatusOK)
	}
}

// safeForwardReturnURL binds the post-login redirect strictly to the registered
// application's LaunchURL scheme+host (preventing open redirects via spoofed X-Forwarded-Host).
func safeForwardReturnURL(launchURL string, r *http.Request, cfg *config.Config) string {
	base, err := url.Parse(launchURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return cfg.Issuer + "/account"
	}
	target := &url.URL{
		Scheme: base.Scheme,
		Host:   base.Host,
		Path:   base.Path,
	}
	if IsFromTrustedProxy(r, cfg) {
		rawURI := strings.TrimSpace(r.Header.Get("X-Forwarded-Uri"))
		if rawURI != "" && strings.HasPrefix(rawURI, "/") && !strings.HasPrefix(rawURI, "//") {
			if parsed, err := url.ParseRequestURI(rawURI); err == nil {
				target.Path = parsed.Path
				target.RawQuery = parsed.RawQuery
			}
		}
	}
	return target.String()
}
