// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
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

// ForwardAuthStore is the narrow persistence contract required by ForwardAuthHandler.
type ForwardAuthStore interface {
	WriteAuditEvent(ctx context.Context, ev storage.AuditEvent) error
	GetPendingTxByRefHash(ctx context.Context, refSHA256 []byte, now time.Time) (storage.PendingAuthTransaction, error)
	ConsumePendingTx(ctx context.Context, id string, now time.Time) error
}

// ForwardAuthHandler implements GET /auth/forward for Caddy, Traefik, and Nginx
// reverse-proxy forward authorization subrequests (SPEC.md Section 9).
// It supports cross-host authentication via a single-use, app-bound __lockpin_fa
// handoff token bound to an app-host pre-auth state cookie.
func ForwardAuthHandler(
	cfg *config.Config,
	store ForwardAuthStore,
	accessSvc *access.Service,
	loginSvc *login.Service,
) http.HandlerFunc {
	return forwardAuthHandler(cfg, store, accessSvc, loginSvc, nil, nil)
}

func stripInboundIdentityHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-lockpin-") ||
			strings.HasPrefix(lk, "remote-") ||
			strings.HasPrefix(lk, "x-remote-") ||
			strings.HasPrefix(lk, "x-auth-request-") ||
			lk == "x-forwarded-user" ||
			lk == "x-forwarded-email" ||
			lk == "x-forwarded-groups" ||
			lk == "x-forwarded-name" ||
			lk == "x-forwarded-preferred-username" ||
			lk == "x-forwarded-preferences" {
			h.Del(k)
		}
	}
}

func forwardAuthHandler(
	cfg *config.Config,
	store ForwardAuthStore,
	accessSvc *access.Service,
	loginSvc *login.Service,
	initIPRL *simpleRateLimiter,
	initAppRL *simpleRateLimiter,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Always strip spoofed client identity headers before processing.
		stripInboundIdentityHeaders(r.Header)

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
		if err := access.ValidateForwardAuthOrigin(cfg.Issuer, app.LaunchURL); err != nil {
			http.Error(w, "invalid forward_auth application origin", http.StatusForbidden)
			return
		}

		now := time.Now().UTC()
		clientIP := ClientIP(r, cfg)

		// Handle single-use cross-host handoff token (__lockpin_fa) on the app host.
		// Strictly accepts only TxKindForwardAuthHandoff (created after full auth + MFA)
		// and requires the matching app-host pre-auth state cookie to prevent login CSRF.
		if handoffTok := extractForwardAuthHandoff(r, cfg); handoffTok != "" {
			tx, err := store.GetPendingTxByRefHash(ctx, crypto.HashTokenSHA256(handoffTok), now)
			if err != nil || tx.ApplicationID != app.ID || tx.AuthenticatedPrincipalID == "" {
				http.Error(w, "invalid or expired handoff token", http.StatusUnauthorized)
				return
			}
			var payload login.TxPayload
			if err := json.Unmarshal([]byte(tx.OIDCParamsJSON), &payload); err != nil || payload.Kind != login.TxKindForwardAuthHandoff {
				http.Error(w, "invalid handoff payload", http.StatusUnauthorized)
				return
			}
			if payload.ForwardAuthStateSHA256 == "" {
				http.Error(w, "missing handoff state binding", http.StatusUnauthorized)
				return
			}
			rawState := ReadCookie(r, ForwardAuthStateCookieName(cfg.IsHTTPS(), app.Slug))
			if rawState == "" {
				http.Error(w, "missing pre-auth state cookie", http.StatusUnauthorized)
				return
			}
			presentedStateHash := base64.RawURLEncoding.EncodeToString(crypto.HashTokenSHA256(rawState))
			if subtle.ConstantTimeCompare([]byte(presentedStateHash), []byte(payload.ForwardAuthStateSHA256)) != 1 {
				http.Error(w, "handoff state mismatch", http.StatusUnauthorized)
				return
			}
			if err := store.ConsumePendingTx(ctx, tx.ID, now); err != nil {
				http.Error(w, "handoff token already used", http.StatusUnauthorized)
				return
			}
			// Mint an app-scoped Forward Auth session so it cannot be used against /api/v1/* or /oidc/*.
			rawSess, _, err := loginSvc.CreateSession(
				ctx, tx.AuthenticatedPrincipalID, login.ForwardAuthSourcePrefix+app.ID, tx.CompletedAMR,
				payload.PasswordAuthAt, payload.MFAAuthAt, payload.WebAuthnAuthAt,
				clientIP, r.UserAgent(), now,
			)
			if err != nil {
				http.Error(w, "unable to establish session", http.StatusInternalServerError)
				return
			}
			ClearForwardAuthStateCookie(w, app.Slug, cfg.IsHTTPS())
			SetNamedSessionCookie(w, ForwardAuthCookieName(cfg.IsHTTPS(), app.Slug), cfg.IsHTTPS(), rawSess, int(cfg.Security.SessionMaxLifetime.Std().Seconds()))
			cleanURL := stripHandoffQuery(payload.ForwardURL)
			http.Redirect(w, r, cleanURL, http.StatusFound)
			return
		}

		sessToken := ReadCookie(r, ForwardAuthCookieName(cfg.IsHTTPS(), app.Slug))
		sess, principal, effectiveAuthSource, sessErr := loginSvc.ValidateForwardAuthSession(ctx, sessToken, app.ID, now)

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
				if initIPRL != nil {
					if allowed, retryAfter, _ := initIPRL.allow(clientIP, now); !allowed {
						writeRateLimited(w, retryAfter, "rate limit exceeded; try again shortly")
						return
					}
				}
				if initAppRL != nil {
					if allowed, retryAfter, _ := initAppRL.allow("app:"+app.Slug, now); !allowed {
						writeRateLimited(w, retryAfter, "rate limit exceeded; try again shortly")
						return
					}
				}
				rawState, stateHash, err := crypto.GenerateToken(32)
				if err != nil {
					http.Error(w, "unable to start login transaction", http.StatusInternalServerError)
					return
				}
				forwardURL := safeForwardReturnURL(app.LaunchURL, r, cfg)
				rawTx, _, err := loginSvc.StartTransaction(ctx, app.ID, login.TxPayload{
					Kind:                   login.TxKindForwardAuth,
					ForwardURL:             forwardURL,
					ForwardAuthStateSHA256: base64.RawURLEncoding.EncodeToString(stateHash),
					AppDisplayName:         app.DisplayName,
					AppIconURL:             app.Icon,
				}, now)
				if err != nil {
					http.Error(w, "unable to start login transaction", http.StatusInternalServerError)
					return
				}
				SetForwardAuthStateCookie(w, app.Slug, cfg.IsHTTPS(), rawState)
				// Keep the raw transaction reference in the URL fragment so it is
				// not sent to the IdP server in request logs or Referer headers; the
				// login SPA exchanges it via X-LockPin-Tx for a host-only IdP cookie.
				http.Redirect(w, r, cfg.Issuer+"/login#tx="+url.QueryEscape(rawTx), http.StatusFound)
				return
			}
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		check, err := accessSvc.CheckAccess(ctx, principal.ID, app.ID, effectiveAuthSource)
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

func extractForwardAuthHandoff(r *http.Request, cfg *config.Config) string {
	if IsFromTrustedProxy(r, cfg) {
		if rawURI := strings.TrimSpace(r.Header.Get("X-Forwarded-Uri")); rawURI != "" {
			if parsed, err := url.ParseRequestURI(rawURI); err == nil {
				if tok := strings.TrimSpace(parsed.Query().Get("__lockpin_fa")); tok != "" {
					return tok
				}
			}
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("__lockpin_fa"))
}

func stripHandoffQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Del("__lockpin_fa")
	u.RawQuery = q.Encode()
	return u.String()
}
