// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/events"
	"github.com/sphildreth/lockpin/internal/storage"
)

const csrfCookieName = "lockpin_csrf"

// SecurityHeaders attaches strict default HTTP response headers per SPEC.md Section 7.3.
func SecurityHeaders(cfg *config.Config) func(http.Handler) http.Handler {
	imgSrc := "img-src 'self' data: https:;"
	if !cfg.IsHTTPS() {
		imgSrc = "img-src 'self' data: https: http:;"
	}
	csp := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " + imgSrc + " font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", csp)
			if cfg.IsHTTPS() {
				w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) csrfCookieName() string {
	if s.cfg.IsHTTPS() {
		return "__Host-" + csrfCookieName
	}
	return csrfCookieName
}

// issueCSRFToken returns the existing CSRF token bound to the caller or creates a new signed one.
func (s *Server) issueCSRFToken(w http.ResponseWriter, r *http.Request) string {
	if existing := ReadCookie(r, s.csrfCookieName()); existing != "" && s.verifyCSRFCookie(existing) {
		return existing
	}
	raw, _, err := crypto.GenerateToken(24)
	if err != nil {
		s.logger.Error("failed to generate CSRF token", "error", err)
		return ""
	}
	tok := raw + "." + s.signCSRF(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     s.csrfCookieName(),
		Value:    tok,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   s.cfg.IsHTTPS(),
		SameSite: http.SameSiteStrictMode,
	})
	return tok
}

func (s *Server) signCSRF(nonce string) string {
	mac := hmac.New(sha256.New, s.csrfKey)
	mac.Write([]byte("lockpin-csrf-v1:" + nonce))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyCSRFCookie(tok string) bool {
	nonce, sig, ok := strings.Cut(tok, ".")
	if !ok || nonce == "" || sig == "" {
		return false
	}
	expected := s.signCSRF(nonce)
	return hmac.Equal([]byte(expected), []byte(sig))
}

// RequireCSRF enforces Sec-Fetch-Site (when sent) and matching X-LockPin-CSRF header
// on mutating /api/v1/* requests (T19).
func (s *Server) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" {
			writeAPIError(w, http.StatusForbidden, "cross-site request blocked")
			return
		}
		cookieTok := ReadCookie(r, s.csrfCookieName())
		headerTok := strings.TrimSpace(r.Header.Get("X-LockPin-CSRF"))
		if cookieTok == "" || headerTok == "" || !s.verifyCSRFCookie(cookieTok) || !hmac.Equal([]byte(cookieTok), []byte(headerTok)) {
			writeAPIError(w, http.StatusForbidden, "invalid or missing CSRF token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentSession(r *http.Request) (storage.BrowserSession, storage.Principal, bool) {
	raw := ReadCookie(r, SessionCookieName(s.cfg.IsHTTPS()))
	if raw == "" {
		return storage.BrowserSession{}, storage.Principal{}, false
	}
	sess, p, err := s.login.ValidateSession(r.Context(), raw, time.Now().UTC())
	if err != nil {
		return storage.BrowserSession{}, storage.Principal{}, false
	}
	return sess, p, true
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := s.currentSession(r); !ok {
			writeAPIError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdmin enforces is_system_admin and (when enabled) fresh MFA on every
// /api/v1/admin/* endpoint, recording 'denied' audit events for failures (T20).
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, p, ok := s.currentSession(r)
		if !ok {
			writeAPIError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !p.IsSystemAdmin {
			s.denyAdminAccess(w, r, sess, p, "not_system_admin", http.StatusForbidden, "administrator privileges required", "")
			return
		}
		if s.cfg.Security.AdminMFARequired() {
			now := time.Now().UTC()
			latest := sessionMFATime(sess)
			if latest == nil {
				if sess.LastWebAuthnAt != nil {
					s.denyAdminAccess(w, r, sess, p, "mfa_step_up_required", http.StatusForbidden,
						"Your passkey did not report user verification (UV); confirm your password or TOTP code to complete MFA for administrator access",
						"admin_mfa_step_up_required")
					return
				}
				s.denyAdminAccess(w, r, sess, p, "mfa_required", http.StatusForbidden,
					"MFA is required for administrator access; enroll TOTP or a passkey in Account Security",
					"admin_mfa_required")
				return
			}
			maxAge := s.cfg.Security.AdminMFAMaxAge.Std()
			if maxAge > 0 && now.Sub(*latest) > maxAge {
				s.denyAdminAccess(w, r, sess, p, "mfa_step_up_required", http.StatusForbidden,
					"Recent MFA verification is required for this admin action",
					"admin_mfa_step_up_required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requireSensitiveAdminMFA enforces the tighter admin_sensitive_mfa_max_age window
// (default 15m) on mutating admin routes (applied directly at route registration so
// it cannot drift). When admin_require_mfa is disabled, it still enforces step-up
// freshness against the session's most recent authentication timestamp so long-lived
// SSO sessions must re-authenticate before high-privilege mutations.
func (s *Server) requireSensitiveAdminMFA(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		maxAge := s.cfg.Security.AdminSensitiveMFAMaxAge.Std()
		if maxAge > 0 {
			sess, p, ok := s.currentSession(r)
			if !ok {
				writeAPIError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			var latest *time.Time
			if s.cfg.Security.AdminMFARequired() {
				latest = sessionMFATime(sess)
			} else {
				latest = sessionAuthTime(sess)
			}
			if latest == nil || time.Now().UTC().Sub(*latest) > maxAge {
				msg := "Recent authentication is required for this admin action"
				if s.cfg.Security.AdminMFARequired() {
					msg = "Recent MFA verification is required for this admin action"
				}
				s.denyAdminAccess(w, r, sess, p, "mfa_step_up_required", http.StatusForbidden,
					msg, "admin_mfa_step_up_required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func sessionAuthTime(sess storage.BrowserSession) *time.Time {
	var latest *time.Time
	for _, cand := range []*time.Time{sess.LastPasswordAt, sess.LastMFAAt, sess.LastWebAuthnAt} {
		if cand == nil {
			continue
		}
		if latest == nil || cand.After(*latest) {
			t := *cand
			latest = &t
		}
	}
	return latest
}

func (s *Server) denyAdminAccess(w http.ResponseWriter, r *http.Request, sess storage.BrowserSession, p storage.Principal, reason string, status int, msg, code string) {
	now := time.Now().UTC()
	ip := ClientIP(r, s.cfg)
	_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
		ID:                 crypto.NewUUIDv7(),
		OccurredAt:         now,
		EventType:          "admin.access_denied",
		ActorPrincipalID:   sess.ActorPrincipalID,
		SubjectPrincipalID: p.ID,
		IPAddr:             ip,
		Outcome:            storage.AuditOutcomeDenied,
		ReasonCode:         reason,
		MetadataJSON:       mustMarshal(map[string]string{"path": r.URL.Path}),
	})
	s.alerts.Notify(r.Context(), events.AlertPayload{
		Severity:   "warning",
		EventType:  "admin.access_denied",
		ReasonCode: reason,
		Target:     p.Username,
		IPAddr:     ip,
		Detail:     "Admin API denied (" + reason + ") on " + r.URL.Path,
		OccurredAt: now,
	})
	if code != "" {
		writeJSON(w, status, map[string]string{"error": msg, "code": code})
		return
	}
	writeAPIError(w, status, msg)
}

func sessionContainsAMR(amr []string, target string) bool {
	for _, a := range amr {
		if a == target {
			return true
		}
	}
	return false
}

func sessionMFATime(sess storage.BrowserSession) *time.Time {
	var latest *time.Time
	if sess.LastMFAAt != nil {
		t := *sess.LastMFAAt
		latest = &t
	}
	if sess.LastWebAuthnAt != nil && (sessionContainsAMR(sess.AMR, "user") || sessionContainsAMR(sess.AMR, "pwd")) {
		if latest == nil || sess.LastWebAuthnAt.After(*latest) {
			t := *sess.LastWebAuthnAt
			latest = &t
		}
	}
	return latest
}

// simpleRateLimiter provides lightweight, bounded per-IP fixed-window limiting.
type simpleRateLimiter struct {
	mu         sync.Mutex
	window     time.Duration
	limit      int
	maxEntries int
	entries    map[string]*rateEntry
}

type rateEntry struct {
	count   int
	resetAt time.Time
	logged  bool
}

func newRateLimiter(limit int, window time.Duration, maxEntries int) *simpleRateLimiter {
	if maxEntries <= 0 {
		maxEntries = config.DefaultRateLimitMaxTrackedKeys
	}
	return &simpleRateLimiter{
		window:     window,
		limit:      limit,
		maxEntries: maxEntries,
		entries:    make(map[string]*rateEntry),
	}
}

func (rl *simpleRateLimiter) allow(ip string, now time.Time) (allowed bool, retryAfter time.Duration, firstBlock bool) {
	if rl.limit <= 0 || rl.window <= 0 {
		return true, 0, false
	}
	if ip == "" {
		ip = "unknown"
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.entries) >= rl.maxEntries {
		for k, v := range rl.entries {
			if now.After(v.resetAt) {
				delete(rl.entries, k)
			}
		}
		if len(rl.entries) >= rl.maxEntries {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, v := range rl.entries {
				if first || v.resetAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.resetAt
					first = false
				}
			}
			if !first {
				delete(rl.entries, oldestKey)
			}
		}
	}
	e, ok := rl.entries[ip]
	if !ok || now.After(e.resetAt) {
		rl.entries[ip] = &rateEntry{count: 1, resetAt: now.Add(rl.window)}
		return true, 0, false
	}
	if e.count >= rl.limit {
		retry := e.resetAt.Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		firstBlock = !e.logged
		e.logged = true
		return false, retry, firstBlock
	}
	e.count++
	return true, 0, false
}

func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration, msg string) {
	secs := int(retryAfter.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeAPIError(w, http.StatusTooManyRequests, msg)
}

func (rl *simpleRateLimiter) middleware(s *Server, bucket string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now := time.Now().UTC()
			ip := ClientIP(r, s.cfg)
			allowed, retryAfter, firstBlock := rl.allow(ip, now)
			if !allowed {
				if firstBlock {
					_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
						ID:           crypto.NewUUIDv7(),
						OccurredAt:   now,
						EventType:    "auth.rate_limited",
						IPAddr:       ip,
						Outcome:      storage.AuditOutcomeDenied,
						ReasonCode:   "ip_rate_limit",
						MetadataJSON: mustMarshal(map[string]string{"bucket": bucket, "path": r.URL.Path}),
					})
					s.alerts.Notify(r.Context(), events.AlertPayload{
						Severity:   "warning",
						EventType:  "auth.rate_limited",
						ReasonCode: "ip_rate_limit",
						Target:     bucket,
						IPAddr:     ip,
						Detail:     "Per-IP rate limit exceeded on " + r.URL.Path,
						OccurredAt: now,
					})
				}
				writeRateLimited(w, retryAfter, "rate limit exceeded; try again shortly")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// accountLockoutTracker tracks consecutive credential failures per (account, IP)
// key and applies exponential cooldown lockouts. When store is non-nil, state
// is persisted in the database so lockouts survive restarts and share across
// PostgreSQL replicas.
type accountLockoutTracker struct {
	mu           sync.Mutex
	store        storage.Provider
	threshold    int
	window       time.Duration
	baseDuration time.Duration
	maxDuration  time.Duration
	maxEntries   int
	entries      map[string]*lockoutEntry
}

type lockoutEntry struct {
	failures     int
	windowEnd    time.Time
	lockedUntil  time.Time
	lockoutCount int
	lastSeen     time.Time
}

func newAccountLockoutTracker(cfg config.RateLimitConfig, store storage.Provider) *accountLockoutTracker {
	c := cfg.WithDefaults()
	return &accountLockoutTracker{
		store:        store,
		threshold:    c.AccountLockoutThreshold,
		window:       c.AccountLockoutWindow.Std(),
		baseDuration: c.AccountLockoutBaseDuration.Std(),
		maxDuration:  c.AccountLockoutMaxDuration.Std(),
		maxEntries:   c.MaxTrackedKeys,
		entries:      make(map[string]*lockoutEntry),
	}
}

func (lt *accountLockoutTracker) evictIfNeeded(now time.Time) {
	if len(lt.entries) < lt.maxEntries {
		return
	}
	for k, e := range lt.entries {
		if now.After(e.windowEnd) && now.After(e.lockedUntil) {
			delete(lt.entries, k)
		}
	}
	if len(lt.entries) >= lt.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, e := range lt.entries {
			if first || e.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.lastSeen
				first = false
			}
		}
		if !first {
			delete(lt.entries, oldestKey)
		}
	}
}

func (lt *accountLockoutTracker) Check(ctx context.Context, key string, now time.Time) (bool, time.Duration) {
	if lt.threshold <= 0 || key == "" {
		return false, 0
	}
	if lt.store != nil {
		locked, retry, err := lt.store.CheckAuthLockout(ctx, key, now)
		if err == nil {
			return locked, retry
		}
		slog.Warn("auth lockout check failed; falling back to in-memory tracker", "err", err)
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	e, ok := lt.entries[key]
	if !ok {
		return false, 0
	}
	if now.Before(e.lockedUntil) {
		retry := e.lockedUntil.Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return true, retry
	}
	return false, 0
}

func (lt *accountLockoutTracker) RecordFailure(ctx context.Context, key string, now time.Time) (bool, time.Duration) {
	if lt.threshold <= 0 || key == "" {
		return false, 0
	}
	if lt.store != nil {
		lockedNow, retry, err := lt.store.RecordAuthFailure(ctx, storage.AuthFailureParams{
			LockKey:      key,
			Now:          now,
			Threshold:    lt.threshold,
			Window:       lt.window,
			BaseDuration: lt.baseDuration,
			MaxDuration:  lt.maxDuration,
		})
		if err == nil {
			return lockedNow, retry
		}
		slog.Warn("auth lockout record failed; falling back to in-memory tracker", "err", err)
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	e, ok := lt.entries[key]
	if !ok {
		lt.evictIfNeeded(now)
		e = &lockoutEntry{windowEnd: now.Add(lt.window)}
		lt.entries[key] = e
	} else if now.After(e.windowEnd) && now.After(e.lockedUntil) {
		e.failures = 0
		e.windowEnd = now.Add(lt.window)
	}
	e.failures++
	e.lastSeen = now
	if e.failures >= lt.threshold {
		e.lockoutCount++
		e.failures = 0
		dur := lt.baseDuration
		for i := 1; i < e.lockoutCount && dur < lt.maxDuration; i++ {
			dur *= 2
		}
		if dur > lt.maxDuration {
			dur = lt.maxDuration
		}
		if dur < time.Second {
			dur = time.Second
		}
		e.lockedUntil = now.Add(dur)
		e.windowEnd = now.Add(lt.window + dur)
		return true, dur
	}
	return false, 0
}

func (lt *accountLockoutTracker) Reset(ctx context.Context, key string) {
	if key == "" {
		return
	}
	if lt.store != nil {
		if err := lt.store.ResetAuthLockout(ctx, key); err != nil {
			slog.Warn("auth lockout reset failed", "err", err)
		}
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	delete(lt.entries, key)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func mustMarshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
