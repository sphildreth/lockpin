// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/storage"
)

const lockdownUnavailableMsg = "Authentication services are temporarily unavailable. Please try again later."

const lockdownUnavailableHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Service Temporarily Unavailable</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f8f9fa; color: #212529; }
    main { max-width: 440px; padding: 2rem; border: 1px solid #dee2e6; border-radius: 8px; background: #ffffff; text-align: center; }
    h1 { font-size: 1.25rem; margin: 0 0 0.75rem; }
    p { font-size: 0.95rem; line-height: 1.5; color: #495057; margin: 0; }
  </style>
</head>
<body>
  <main>
    <h1>Service Temporarily Unavailable</h1>
    <p>Authentication services are temporarily unavailable. Please try again later.</p>
  </main>
</body>
</html>`

// LockdownTransitionRequest describes a state change for auth_lockdown_mode.
type LockdownTransitionRequest struct {
	Mode             string
	Reason           string
	Actor            string
	ActorPrincipalID string
	Source           string
	RevokeSessions   bool
}

// LockdownManager maintains a durable, thread-safe view of auth_lockdown_mode
// backed by storage with an atomic in-memory cache refreshed immediately on
// local transitions and periodically via polling.
type LockdownManager struct {
	cfg                *config.Config
	store              storage.Provider
	envelope           *crypto.Envelope
	oidc               OIDCAdapter
	alerts             *events.AlertEnqueuer
	logger             *slog.Logger
	state              atomic.Pointer[storage.LockdownState]
	bootOverrideActive atomic.Bool
	keyringDirty       atomic.Bool
}

// NewLockdownManager constructs a LockdownManager initialized to normal mode.
func NewLockdownManager(
	cfg *config.Config,
	store storage.Provider,
	env *crypto.Envelope,
	oidcAdapter OIDCAdapter,
	alerts *events.AlertEnqueuer,
	logger *slog.Logger,
) *LockdownManager {
	if logger == nil {
		logger = slog.Default()
	}
	m := &LockdownManager{
		cfg:      cfg,
		store:    store,
		envelope: env,
		oidc:     oidcAdapter,
		alerts:   alerts,
		logger:   logger,
	}
	initial := &storage.LockdownState{Mode: storage.LockdownNormal}
	m.state.Store(initial)
	return m
}

// State returns the cached auth_lockdown_mode state without performing I/O.
func (m *LockdownManager) State() storage.LockdownState {
	if st := m.state.Load(); st != nil {
		return *st
	}
	return storage.LockdownState{Mode: storage.LockdownNormal}
}

// SetBootOverrideActive records whether LOCKPIN_EMERGENCY_LIFT_ON_BOOT /
// --lift-lockdown-on-boot was active when the process started.
func (m *LockdownManager) SetBootOverrideActive(active bool) {
	m.bootOverrideActive.Store(active)
}

// BootOverrideActive reports whether the boot failsafe override env/flag is set.
func (m *LockdownManager) BootOverrideActive() bool {
	return m.bootOverrideActive.Load()
}

// KeyringDirty reports whether the in-memory signing/verification keyring failed
// to reload after a lockdown/evacuation transition and has not yet recovered.
func (m *LockdownManager) KeyringDirty() bool {
	return m.keyringDirty.Load()
}

// Refresh loads the persisted lockdown state from storage and updates the cache.
// If signing keys changed externally (e.g., CLI evacuate on PostgreSQL), or if
// a previous reload failed (keyringDirty), Refresh reloads the OIDC key ring
// and fails closed (invalidating cached keys) on reload failure.
func (m *LockdownManager) Refresh(ctx context.Context) error {
	st, err := m.store.GetLockdownState(ctx)
	if err != nil {
		return err
	}
	if st.Mode == "" {
		st.Mode = storage.LockdownNormal
	}
	prev := m.State()
	m.state.Store(&st)
	needsReload := m.keyringDirty.Load() ||
		(prev.Mode != st.Mode && (st.Mode == storage.LockdownEvacuate || prev.Mode == storage.LockdownEvacuate)) ||
		(st.Mode == storage.LockdownEvacuate && !st.UpdatedAt.Equal(prev.UpdatedAt))
	if needsReload && m.oidc != nil {
		if err := m.oidc.ReloadSigningKeys(ctx); err != nil {
			m.keyringDirty.Store(true)
			m.oidc.InvalidateKeys()
			m.logger.Error("CRITICAL: failed to reload signing keys after external lockdown transition; verifier keys cleared",
				"severity", "CRITICAL", "from_mode", prev.Mode, "to_mode", st.Mode, "error", err)
			return fmt.Errorf("reload signing keys after lockdown state refresh: %w", err)
		}
		m.keyringDirty.Store(false)
	}
	return nil
}

// StartPoller refreshes lockdown state from storage at interval until ctx is done.
func (m *LockdownManager) StartPoller(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				if err := m.Refresh(rctx); err != nil && ctx.Err() == nil {
					m.logger.Warn("failed to poll auth_lockdown_mode", "error", err)
				}
				cancel()
			}
		}
	}()
}

// ApplyBootFailsafe lifts any active freeze/evacuate lockdown during startup
// when LOCKPIN_EMERGENCY_LIFT_ON_BOOT=true or --lift-lockdown-on-boot is set.
func (m *LockdownManager) ApplyBootFailsafe(ctx context.Context) error {
	if err := m.Refresh(ctx); err != nil {
		return err
	}
	if !m.cfg.EmergencyLiftOnBoot {
		return nil
	}
	m.bootOverrideActive.Store(true)
	cur := m.State()
	if cur.Mode == storage.LockdownNormal {
		m.logger.Warn("CRITICAL: LOCKPIN_EMERGENCY_LIFT_ON_BOOT is still set; unset this variable after recovery",
			"severity", "CRITICAL", "auth_lockdown_mode", cur.Mode)
		return nil
	}
	if _, err := m.Transition(ctx, LockdownTransitionRequest{
		Mode:   storage.LockdownNormal,
		Reason: "Lockdown lifted on boot via LOCKPIN_EMERGENCY_LIFT_ON_BOOT; unset this variable after recovery",
		Actor:  "cli_boot_override",
		Source: "boot_env",
	}); err != nil {
		return err
	}
	m.logger.Error("CRITICAL: Lockdown lifted on boot via LOCKPIN_EMERGENCY_LIFT_ON_BOOT; unset this variable after recovery",
		"severity", "CRITICAL", "from_mode", cur.Mode, "to_mode", storage.LockdownNormal)
	return nil
}

// Transition atomically updates auth_lockdown_mode in storage, performs any
// Level 2 destructive evacuation actions (generating replacement keys BEFORE
// starting the DB transaction), updates the atomic cache, reloads signing keys,
// and emits a CRITICAL structured log and optional alert.
func (m *LockdownManager) Transition(ctx context.Context, req LockdownTransitionRequest) (storage.SetLockdownResult, error) {
	switch req.Mode {
	case storage.LockdownNormal, storage.LockdownFreeze, storage.LockdownEvacuate:
	default:
		return storage.SetLockdownResult{}, fmt.Errorf("invalid lockdown mode %q", req.Mode)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	var replacementKeys []storage.SigningKey
	if req.Mode == storage.LockdownEvacuate {
		if m.envelope == nil {
			return storage.SetLockdownResult{}, fmt.Errorf("master key envelope required for emergency signing key rotation")
		}
		algs := []crypto.SigningAlgorithm{crypto.AlgEdDSA, crypto.AlgES256}
		if m.cfg != nil && m.cfg.Security.EnableLegacyRS256 {
			algs = append(algs, crypto.AlgRS256)
		}
		replacementKeys = make([]storage.SigningKey, 0, len(algs))
		for _, alg := range algs {
			kp, err := crypto.GenerateSigningKey(alg)
			if err != nil {
				return storage.SetLockdownResult{}, fmt.Errorf("generate emergency %s key: %w", alg, err)
			}
			ct, err := m.envelope.EncryptJWK(kp.KID, string(kp.Alg), kp.PrivateKeyPEM)
			if err != nil {
				return storage.SetLockdownResult{}, fmt.Errorf("encrypt emergency %s key: %w", alg, err)
			}
			replacementKeys = append(replacementKeys, storage.SigningKey{
				KID:                  kp.KID,
				Alg:                  string(kp.Alg),
				Status:               storage.KeyStatusActive,
				PublicJWKJSON:        kp.PublicJWKJSON,
				PrivateKeyCiphertext: ct,
				CreatedAt:            now,
			})
		}
	}

	res, err := m.store.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode:             req.Mode,
		Reason:           strings.TrimSpace(req.Reason),
		Actor:            req.Actor,
		ActorPrincipalID: req.ActorPrincipalID,
		Source:           req.Source,
		RevokeSessions:   req.RevokeSessions,
		ReplacementKeys:  replacementKeys,
		Now:              now,
	})
	if err != nil {
		return storage.SetLockdownResult{}, err
	}

	st := res.State
	m.state.Store(&st)

	needsReload := req.Mode == storage.LockdownEvacuate ||
		(req.Mode == storage.LockdownNormal && (res.FromMode == storage.LockdownEvacuate || m.keyringDirty.Load()))
	if needsReload && m.oidc != nil {
		if err := m.oidc.ReloadSigningKeys(ctx); err != nil {
			m.keyringDirty.Store(true)
			m.oidc.InvalidateKeys()
			m.logger.Error("CRITICAL: failed to reload signing keys after lockdown transition; verifier keys cleared",
				"severity", "CRITICAL", "from_mode", res.FromMode, "to_mode", req.Mode, "error", err)
			return res, fmt.Errorf("lockdown transition committed but signing key reload failed: %w", err)
		}
		m.keyringDirty.Store(false)
	}

	m.logger.Error("auth_lockdown_mode transition",
		"severity", "CRITICAL",
		"event_type", "security.lockdown_changed",
		"from_mode", res.FromMode,
		"to_mode", res.State.Mode,
		"actor", res.State.Actor,
		"source", res.State.Source,
		"reason", res.State.Reason,
		"sessions_revoked", res.SessionsRevoked,
		"grants_revoked", res.GrantsRevoked,
		"pending_tx_purged", res.PendingTxPurged,
		"auth_codes_purged", res.AuthCodesPurged,
		"signing_keys_retired", res.SigningKeysRetired,
		"signing_keys_installed", res.SigningKeysInstalled,
	)

	if m.alerts != nil {
		m.alerts.Notify(ctx, events.AlertPayload{
			Severity:   "critical",
			EventType:  "security.lockdown_changed",
			ReasonCode: res.State.Mode,
			Target:     res.FromMode + "->" + res.State.Mode,
			IPAddr:     res.State.Source,
			Detail:     fmt.Sprintf("Emergency lockdown changed %s -> %s by %s: %s", res.FromMode, res.State.Mode, res.State.Actor, res.State.Reason),
			OccurredAt: now,
		})
	}
	return res, nil
}

type noCacheJWKSWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *noCacheJWKSWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		w.Header().Set("Pragma", "no-cache")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *noCacheJWKSWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func writeLockdownHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Retry-After", "300")
}

func writeLockdownHTML(w http.ResponseWriter, status int) {
	writeLockdownHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(lockdownUnavailableHTML))
}

func writeLockdownOIDCError(w http.ResponseWriter, status int) {
	writeLockdownHeaders(w)
	writeJSON(w, status, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": lockdownUnavailableMsg,
	})
}

func writeLockdownAPIError(w http.ResponseWriter, status int) {
	writeLockdownHeaders(w)
	writeJSON(w, status, map[string]string{
		"error": lockdownUnavailableMsg,
		"code":  "temporarily_unavailable",
	})
}

func isLockdownStaticAsset(path string) bool {
	if strings.HasPrefix(path, "/assets/") {
		return true
	}
	switch path {
	case "/favicon.ico", "/favicon.svg", "/apple-touch-icon.png",
		"/icon-192x192.png", "/icon-512x512.png", "/logo.svg",
		"/logo-dark.svg", "/logo.png", "/logo-with-text.png",
		"/site.webmanifest":
		return true
	default:
		return false
	}
}

// LockdownMiddleware enforces Level 1 (freeze) and Level 2 (evacuate) rules
// BEFORE standard route handlers, credential parsing, or OIDC grant logic.
func (s *Server) LockdownMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.lockdown == nil {
			next.ServeHTTP(w, r)
			return
		}
		mode := s.lockdown.State().Mode
		if mode == storage.LockdownNormal || mode == "" {
			next.ServeHTTP(w, r)
			return
		}

		p := r.URL.Path

		// Always allow liveness, readiness, notices, OIDC discovery, logout/revocation, and static assets.
		switch p {
		case "/healthz", "/readyz", "/notices", "/.well-known/openid-configuration", "/oidc/end_session", "/api/v1/logout", "/api/v1/session":
			next.ServeHTTP(w, r)
			return
		case "/.well-known/jwks.json", "/oidc/jwks":
			// Serve current/evacuated public keys with Cache-Control: no-store, max-age=0.
			w.Header().Set("Cache-Control", "no-store, max-age=0")
			w.Header().Set("Pragma", "no-cache")
			next.ServeHTTP(&noCacheJWKSWriter{ResponseWriter: w}, r)
			return
		}
		if isLockdownStaticAsset(p) {
			next.ServeHTTP(w, r)
			return
		}

		// In freeze (Level 1), allow existing valid admin sessions to reach /admin, /api/v1/admin/*,
		// /about, and re-auth endpoints so operators can step-up and lift freeze or escalate.
		if mode == storage.LockdownFreeze {
			if p == "/admin" || strings.HasPrefix(p, "/admin/") ||
				strings.HasPrefix(p, "/api/v1/admin/") ||
				p == "/about" || p == "/api/about/posture" || p == "/api/v1/about/posture" ||
				strings.HasPrefix(p, "/api/v1/account/reauth") {
				next.ServeHTTP(w, r)
				return
			}
		}

		// Strip client identity headers on forward_auth and fail closed (503).
		if p == "/auth/forward" {
			for k := range r.Header {
				lk := strings.ToLower(k)
				if strings.HasPrefix(lk, "x-lockpin-") ||
					lk == "remote-user" || lk == "remote-email" || lk == "remote-name" || lk == "remote-groups" {
					r.Header.Del(k)
				}
			}
			writeLockdownAPIError(w, http.StatusServiceUnavailable)
			return
		}

		// OIDC back-channel endpoints return RFC 6749 temporarily_unavailable JSON.
		if p == "/oidc/token" || p == "/oidc/userinfo" || p == "/oidc/introspect" {
			writeLockdownOIDCError(w, http.StatusServiceUnavailable)
			return
		}

		// Front-channel OIDC authorize MUST return local 503 HTML (never redirect to redirect_uri).
		if p == "/oidc/authorize" || p == "/oidc/authorize/resume" {
			writeLockdownHTML(w, http.StatusServiceUnavailable)
			return
		}

		// In evacuate (Level 2), block admin API with 401/503 (all sessions destroyed).
		if strings.HasPrefix(p, "/api/v1/admin/") {
			writeLockdownAPIError(w, http.StatusUnauthorized)
			return
		}

		// All other API endpoints return neutral 503 JSON.
		if strings.HasPrefix(p, "/api/") {
			writeLockdownAPIError(w, http.StatusServiceUnavailable)
			return
		}

		// All UI auth/portal/admin routes return neutral static 503 HTML with zero recon leakage.
		writeLockdownHTML(w, http.StatusServiceUnavailable)
	})
}
