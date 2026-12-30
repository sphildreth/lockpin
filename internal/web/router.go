// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/rand"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sphildreth/lockpin/internal/access"
	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/directory"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/login"
	"github.com/sphildreth/lockpin/internal/methods"
	"github.com/sphildreth/lockpin/internal/storage"
)

// Server wires all LockPin HTTP routes, API handlers, OIDC endpoints, Forward Auth,
// security middleware, and the embedded React + Mantine SPA.
type Server struct {
	cfg       *config.Config
	version   string
	store     storage.Provider
	dir       *directory.Service
	access    *access.Service
	login     *login.Service
	passwords *methods.PasswordVerifier
	totp      *methods.TOTPService
	webauthn  *methods.WebAuthnService
	oidc      OIDCAdapter
	envelope  *crypto.Envelope
	alerts    *events.AlertEnqueuer
	telegram  *events.TelegramDispatcher
	logger    *slog.Logger
	lockdown  *LockdownManager
	csrfKey   []byte
	distFS    fs.FS
	startedAt time.Time
	lockouts  *accountLockoutTracker
}

// OIDCAdapter exposes OIDC protocol handlers and key rotation cleanly without
// importing internal/oidc (preventing any third-party OIDC type leakage).
type OIDCAdapter interface {
	HandleDiscovery(w http.ResponseWriter, r *http.Request)
	HandleJWKS(w http.ResponseWriter, r *http.Request)
	HandleAuthorize(w http.ResponseWriter, r *http.Request)
	HandleAuthorizeResume(w http.ResponseWriter, r *http.Request)
	HandleToken(w http.ResponseWriter, r *http.Request)
	HandleUserInfo(w http.ResponseWriter, r *http.Request)
	HandleEndSession(w http.ResponseWriter, r *http.Request)
	RotateSigningKey(ctx context.Context, alg string, verifyGrace time.Duration, actorID, clientIP string) (storage.SigningKey, error)
	ActiveSigningAlgorithms() []string
	ReloadSigningKeys(ctx context.Context) error
	InvalidateKeys()
	SetEvacuationEpoch(epoch int64)
}

// ServerDeps holds explicit dependencies injected from cmd/lockpin.
type ServerDeps struct {
	Config    *config.Config
	Version   string
	Store     storage.Provider
	Directory *directory.Service
	Access    *access.Service
	Login     *login.Service
	Passwords *methods.PasswordVerifier
	TOTP      *methods.TOTPService
	WebAuthn  *methods.WebAuthnService
	OIDC      OIDCAdapter
	Envelope  *crypto.Envelope
	Alerts    *events.AlertEnqueuer
	Telegram  *events.TelegramDispatcher
	Logger    *slog.Logger
}

// NewServer constructs a configured LockPin HTTP Server.
func NewServer(deps ServerDeps) *Server {
	var csrfKey []byte
	if deps.Envelope != nil {
		csrfKey = deps.Envelope.CSRFKey()
	} else {
		csrfKey = make([]byte, 32)
		if _, err := rand.Read(csrfKey); err != nil {
			panic("lockpin: crypto/rand failed for CSRF key: " + err.Error())
		}
	}
	distSub, _ := fs.Sub(spaFS, "dist")
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	srv := &Server{
		cfg:       deps.Config,
		version:   deps.Version,
		store:     deps.Store,
		dir:       deps.Directory,
		access:    deps.Access,
		login:     deps.Login,
		passwords: deps.Passwords,
		totp:      deps.TOTP,
		webauthn:  deps.WebAuthn,
		oidc:      deps.OIDC,
		envelope:  deps.Envelope,
		alerts:    deps.Alerts,
		telegram:  deps.Telegram,
		logger:    logger,
		csrfKey:   csrfKey,
		distFS:    distSub,
		startedAt: time.Now().UTC(),
		lockouts:  newAccountLockoutTracker(deps.Config.Security.RateLimit, deps.Store),
	}
	srv.lockdown = NewLockdownManager(deps.Config, deps.Store, deps.Envelope, deps.OIDC, deps.Alerts, logger)
	return srv
}

// Lockdown returns the server's LockdownManager for boot failsafe, polling, and local IPC.
func (s *Server) Lockdown() *LockdownManager { return s.lockdown }

// StartJanitor periodically purges expired/consumed pending auth transactions and
// authorization codes in bounded batches until ctx is canceled.
func (s *Server) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				jctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				res, err := s.store.PurgeExpiredAuthArtifacts(jctx, time.Now().UTC(), 500)
				cancel()
				if err != nil && ctx.Err() == nil {
					s.logger.Warn("auth artifact janitor failed", "error", err)
				} else if res.PendingTxDeleted > 0 || res.AuthCodesDeleted > 0 {
					s.logger.Debug("auth artifact janitor purged expired rows",
						"pending_tx_deleted", res.PendingTxDeleted,
						"auth_codes_deleted", res.AuthCodesDeleted)
				}
			}
		}
	}()
}

// Handler builds the full chi HTTP handler enforcing route boundaries per SPEC.md Section 7.1.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(SecurityHeaders(s.cfg))
	r.Use(s.LockdownMiddleware)

	rlCfg := s.cfg.Security.RateLimit.WithDefaults()
	generalRL := newRateLimiter(rlCfg.GeneralRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)
	credRL := newRateLimiter(rlCfg.CredentialRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)
	tokenClientRL := newRateLimiter(rlCfg.GeneralRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)
	authorizeClientRL := newRateLimiter(rlCfg.GeneralRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)
	forwardInitIPRL := newRateLimiter(rlCfg.GeneralRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)
	forwardInitAppRL := newRateLimiter(rlCfg.GeneralRequestsPerWindow, rlCfg.Window.Std(), rlCfg.MaxTrackedKeys)

	// Health & readiness probes
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.store.Ping(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	// Embedded FOSS license attribution (T24)
	r.Get("/notices", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(NoticesText))
	})

	// OIDC Discovery & protocol endpoints (native 404 JSON on unknown /oidc/*)
	if s.oidc != nil {
		r.Get("/.well-known/openid-configuration", s.oidc.HandleDiscovery)
		r.Get("/.well-known/jwks.json", s.oidc.HandleJWKS)
		r.Route("/oidc", func(or chi.Router) {
			or.Get("/jwks", s.oidc.HandleJWKS)
			or.With(generalRL.middleware(s, "oidc_authorize"), s.oidcAuthorizeClientRateLimit(authorizeClientRL)).Get("/authorize", s.oidc.HandleAuthorize)
			or.Get("/authorize/resume", s.oidc.HandleAuthorizeResume)
			or.With(generalRL.middleware(s, "oidc_token"), s.oidcTokenClientRateLimit(tokenClientRL)).Post("/token", s.oidc.HandleToken)
			or.Get("/userinfo", s.oidc.HandleUserInfo)
			or.Post("/userinfo", s.oidc.HandleUserInfo)
			or.Get("/end_session", s.oidc.HandleEndSession)
			or.Post("/end_session", s.oidc.HandleEndSession)
			or.NotFound(func(w http.ResponseWriter, _ *http.Request) {
				writeAPIError(w, http.StatusNotFound, "unknown oidc endpoint")
			})
		})
	} else {
		r.Get("/.well-known/*", func(w http.ResponseWriter, _ *http.Request) {
			writeAPIError(w, http.StatusNotFound, "not found")
		})
		r.HandleFunc("/oidc/*", func(w http.ResponseWriter, _ *http.Request) {
			writeAPIError(w, http.StatusNotFound, "not found")
		})
	}

	// Reverse-proxy Forward Auth endpoint (T18)
	r.Get("/auth/forward", forwardAuthHandler(s.cfg, s.store, s.access, s.login, forwardInitIPRL, forwardInitAppRL))

	// Two-tier About & Security Posture APIs (Zero-Reconnaissance DTOs)
	r.Route("/api/about", func(ab chi.Router) {
		ab.With(generalRL.middleware(s, "about_public")).Get("/public", s.handleAboutPublic)
		ab.With(noStoreNoCache, s.requireSession).Get("/posture", s.handleAboutPosture)
		ab.NotFound(func(w http.ResponseWriter, _ *http.Request) {
			writeAPIError(w, http.StatusNotFound, "unknown api endpoint")
		})
	})

	// REST Management & Auth API (native 404 JSON on unknown /api/v1/*)
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(s.RequireCSRF)

		api.Get("/session", s.handleGetSession)
		api.Post("/logout", s.handleLogout)

		api.Route("/about", func(ab chi.Router) {
			ab.With(generalRL.middleware(s, "about_public")).Get("/public", s.handleAboutPublic)
			ab.With(noStoreNoCache, s.requireSession).Get("/posture", s.handleAboutPosture)
		})

		api.Route("/auth", func(ar chi.Router) {
			ar.With(generalRL.middleware(s, "auth_tx")).Get("/tx", s.handleAuthTx)
			ar.With(credRL.middleware(s, "auth_password")).Post("/password", s.handleAuthPassword)
			ar.With(credRL.middleware(s, "auth_totp")).Post("/totp", s.handleAuthTOTP)
			ar.With(credRL.middleware(s, "auth_recovery")).Post("/recovery", s.handleAuthRecovery)
			ar.With(generalRL.middleware(s, "auth_webauthn")).Post("/webauthn/begin", s.handleAuthWebAuthnBegin)
			ar.With(credRL.middleware(s, "auth_webauthn")).Post("/webauthn/finish", s.handleAuthWebAuthnFinish)
			ar.With(credRL.middleware(s, "auth_enroll")).Post("/enroll", s.handleAuthEnroll)
		})

		api.Route("/account", func(acc chi.Router) {
			acc.Use(s.requireSession)
			acc.Get("/overview", s.handleAccountOverview)
			acc.Get("/apps", s.handleAccountApps)
			acc.Get("/credentials", s.handleAccountCredentials)
			acc.Get("/sessions", s.handleAccountSessions)
			acc.Delete("/sessions/{id}", s.handleAccountRevokeSession)
			acc.With(credRL.middleware(s, "account_password")).Post("/password", s.handleAccountPassword)
			acc.With(credRL.middleware(s, "account_reauth")).Post("/reauth", s.handleAccountReauth)
			acc.With(generalRL.middleware(s, "account_reauth_webauthn")).Post("/reauth/webauthn/begin", s.handleAccountReauthWebAuthnBegin)
			acc.With(credRL.middleware(s, "account_reauth_webauthn")).Post("/reauth/webauthn/finish", s.handleAccountReauthWebAuthnFinish)
			acc.Post("/totp/begin", s.handleAccountTOTPBegin)
			acc.Post("/totp/confirm", s.handleAccountTOTPConfirm)
			acc.Post("/recovery-codes/regenerate", s.handleAccountRegenerateRecoveryCodes)
			acc.Post("/webauthn/begin", s.handleAccountWebAuthnBegin)
			acc.Post("/webauthn/finish", s.handleAccountWebAuthnFinish)
			acc.Delete("/webauthn/{id}", s.handleAccountWebAuthnDelete)
		})

		api.Route("/admin", func(adm chi.Router) {
			adm.Use(s.requireAdmin)
			adm.Get("/overview", s.handleAdminOverview)
			adm.Get("/principals", s.handleAdminListPrincipals)
			adm.Get("/principals/{id}", s.handleAdminGetPrincipalDetail)
			adm.Get("/groups", s.handleAdminListGroups)
			adm.Get("/groups/{id}/members", s.handleAdminListGroupMembers)
			adm.Get("/presets", s.handleAdminListPresets)
			adm.Get("/applications", s.handleAdminListApplications)
			adm.Get("/applications/{id}/grants", s.handleAdminListGrants)
			adm.Get("/keys", s.handleAdminListKeys)
			adm.Get("/audit", s.handleAdminListAudit)
			adm.Get("/audit/export", s.handleAdminExportAudit)
			adm.Get("/lockdown", s.handleAdminLockdownStatus)

			adm.Group(func(ld chi.Router) {
				ld.Use(s.requireLockdownStepUp)
				ld.Post("/lockdown/freeze", s.handleAdminLockdownFreeze)
				ld.Post("/lockdown/evacuate", s.handleAdminLockdownEvacuate)
				ld.Post("/lockdown/lift", s.handleAdminLockdownLift)
			})

			adm.Group(func(mut chi.Router) {
				mut.Use(s.requireSensitiveAdminMFA)
				mut.Post("/backup", s.handleAdminBackup)
				mut.With(credRL.middleware(s, "admin_notify_test")).Post("/notifications/test", s.handleAdminTestNotification)
				mut.Post("/principals", s.handleAdminCreatePrincipal)
				mut.Patch("/principals/{id}", s.handleAdminUpdatePrincipal)
				mut.Post("/principals/{id}/disable", s.handleAdminDisablePrincipal)
				mut.Post("/principals/{id}/enable", s.handleAdminEnablePrincipal)
				mut.Post("/principals/{id}/sessions/revoke-all", s.handleAdminRevokeAllPrincipalSessions)
				mut.Delete("/principals/{id}/sessions/{sessionId}", s.handleAdminRevokePrincipalSession)
				mut.Post("/invitations", s.handleAdminCreateInvitation)
				mut.Post("/groups", s.handleAdminCreateGroup)
				mut.Delete("/groups/{id}", s.handleAdminDeleteGroup)
				mut.Post("/groups/{id}/members", s.handleAdminAddGroupMember)
				mut.Delete("/groups/{id}/members/{principalId}", s.handleAdminRemoveGroupMember)
				mut.Post("/applications", s.handleAdminCreateApplication)
				mut.Put("/applications/{id}", s.handleAdminUpdateApplication)
				mut.Delete("/applications/{id}", s.handleAdminDeleteApplication)
				mut.Post("/applications/{id}/rotate-secret", s.handleAdminRotateAppSecret)
				mut.Post("/applications/{id}/grants", s.handleAdminUpsertGrant)
				mut.Delete("/applications/{id}/grants/{grantId}", s.handleAdminDeleteGrant)
				mut.Post("/keys/rotate", s.handleAdminRotateKey)
				mut.Delete("/audit", s.handleAdminPurgeAudit)
			})
		})

		api.NotFound(func(w http.ResponseWriter, _ *http.Request) {
			writeAPIError(w, http.StatusNotFound, "unknown api endpoint")
		})
	})

	// Static embedded assets — missing files MUST return native 404 text/plain, never SPA HTML (T19).
	r.Get("/assets/*", s.serveStaticAsset(true))
	for _, asset := range []string{
		"favicon.ico",
		"favicon.svg",
		"apple-touch-icon.png",
		"icon-192x192.png",
		"icon-512x512.png",
		"logo.svg",
		"logo-dark.svg",
		"logo.png",
		"logo-with-text.png",
		"site.webmanifest",
	} {
		r.Get("/"+asset, s.serveStaticFile(asset))
	}

	// Strict declared SPA routes ONLY.
	for _, route := range []string{"/", "/login", "/enroll", "/consent", "/recover", "/about", "/account", "/admin"} {
		r.Get(route, s.serveSPAIndex)
	}
	r.Get("/account/*", s.serveSPAIndex)
	r.Get("/admin/*", s.serveSPAIndex)

	// Any other path returns native 404 text/plain (never index.html).
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "404 page not found", http.StatusNotFound)
	})

	return r
}

func (s *Server) serveStaticAsset(immutable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		data, err := fs.ReadFile(s.distFS, name)
		if err != nil {
			http.Error(w, "404 asset not found", http.StatusNotFound)
			return
		}
		if immutable {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		w.Header().Set("Content-Type", contentTypeFor(name))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func (s *Server) serveStaticFile(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := fs.ReadFile(s.distFS, name)
		if err != nil {
			http.Error(w, "404 not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", contentTypeFor(name))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func (s *Server) serveSPAIndex(w http.ResponseWriter, _ *http.Request) {
	data, err := fs.ReadFile(s.distFS, "index.html")
	if err != nil {
		http.Error(w, "SPA shell missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func contentTypeFor(name string) string {
	switch {
	case strings.HasSuffix(name, ".js"):
		return "application/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".png"):
		return "image/png"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(name, ".ico"):
		return "image/x-icon"
	case strings.HasSuffix(name, ".webmanifest"):
		return "application/manifest+json"
	case strings.HasSuffix(name, ".woff2"):
		return "font/woff2"
	case strings.HasSuffix(name, ".json"):
		return "application/json"
	default:
		return "application/octet-stream"
	}
}

func (s *Server) oidcAuthorizeClientRateLimit(rl *simpleRateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
			if clientID != "" {
				now := time.Now().UTC()
				key := "auth_client:" + clientID
				allowed, retryAfter, firstBlock := rl.allow(key, now)
				if !allowed {
					if firstBlock {
						_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
							ID:           crypto.NewUUIDv7(),
							OccurredAt:   now,
							EventType:    "auth.rate_limited",
							IPAddr:       ClientIP(r, s.cfg),
							Outcome:      storage.AuditOutcomeDenied,
							ReasonCode:   "client_rate_limit",
							MetadataJSON: mustMarshal(map[string]string{"bucket": "oidc_authorize_client", "client_id": clientID}),
						})
						s.alerts.Notify(r.Context(), events.AlertPayload{
							Severity:   "warning",
							EventType:  "auth.rate_limited",
							ReasonCode: "client_rate_limit",
							Target:     clientID,
							IPAddr:     ClientIP(r, s.cfg),
							Detail:     "Per-client rate limit exceeded on /oidc/authorize",
							OccurredAt: now,
						})
					}
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Pragma", "no-cache")
					writeRateLimited(w, retryAfter, "rate limit exceeded; try again shortly")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) oidcTokenClientRateLimit(rl *simpleRateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientID := ""
			if u, _, ok := r.BasicAuth(); ok {
				clientID = strings.TrimSpace(u)
			} else {
				r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
				if err := r.ParseForm(); err == nil {
					clientID = strings.TrimSpace(r.Form.Get("client_id"))
				}
			}
			if clientID != "" {
				now := time.Now().UTC()
				key := "client:" + clientID
				allowed, retryAfter, firstBlock := rl.allow(key, now)
				if !allowed {
					if firstBlock {
						_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
							ID:           crypto.NewUUIDv7(),
							OccurredAt:   now,
							EventType:    "auth.rate_limited",
							IPAddr:       ClientIP(r, s.cfg),
							Outcome:      storage.AuditOutcomeDenied,
							ReasonCode:   "client_rate_limit",
							MetadataJSON: mustMarshal(map[string]string{"bucket": "oidc_token_client", "client_id": clientID}),
						})
						s.alerts.Notify(r.Context(), events.AlertPayload{
							Severity:   "warning",
							EventType:  "auth.rate_limited",
							ReasonCode: "client_rate_limit",
							Target:     clientID,
							IPAddr:     ClientIP(r, s.cfg),
							Detail:     "Per-client rate limit exceeded on /oidc/token",
							OccurredAt: now,
						})
					}
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Pragma", "no-cache")
					writeRateLimited(w, retryAfter, "rate limit exceeded; try again shortly")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hashToken(raw string) []byte {
	return crypto.HashTokenSHA256(raw)
}
