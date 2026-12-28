// SPDX-License-Identifier: Apache-2.0

package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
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
		SameSite: http.SameSiteLaxMode,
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

// requireAdmin enforces is_system_admin on every /api/v1/admin/* endpoint and
// records a 'denied' audit event for non-admin callers (T20).
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, p, ok := s.currentSession(r)
		if !ok {
			writeAPIError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !p.IsSystemAdmin {
			_ = s.store.WriteAuditEvent(r.Context(), storage.AuditEvent{
				ID:                 crypto.NewUUIDv7(),
				OccurredAt:         time.Now().UTC(),
				EventType:          "admin.access_denied",
				ActorPrincipalID:   sess.ActorPrincipalID,
				SubjectPrincipalID: p.ID,
				IPAddr:             ClientIP(r, s.cfg),
				Outcome:            storage.AuditOutcomeDenied,
				ReasonCode:         "not_system_admin",
				MetadataJSON:       mustMarshal(map[string]string{"path": r.URL.Path}),
			})
			writeAPIError(w, http.StatusForbidden, "administrator privileges required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// simpleRateLimiter provides lightweight per-IP fixed-window limiting.
type simpleRateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	entries map[string]*rateEntry
}

type rateEntry struct {
	count   int
	resetAt time.Time
}

func newRateLimiter(limit int, window time.Duration) *simpleRateLimiter {
	return &simpleRateLimiter{
		window:  window,
		limit:   limit,
		entries: make(map[string]*rateEntry),
	}
}

func (rl *simpleRateLimiter) allow(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.entries) >= 4096 {
		for k, v := range rl.entries {
			if now.After(v.resetAt) {
				delete(rl.entries, k)
			}
		}
		if len(rl.entries) >= 4096 {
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
		return true
	}
	if e.count >= rl.limit {
		return false
	}
	e.count++
	return true
}

func (rl *simpleRateLimiter) middleware(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !rl.allow(ClientIP(r, cfg)) {
				writeAPIError(w, http.StatusTooManyRequests, "rate limit exceeded; try again shortly")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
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
