// SPDX-License-Identifier: Apache-2.0

package web

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/sphildreth/lockpin/internal/config"
)

const (
	sessionCookieHTTPS = "__Host-lockpin_session"
	sessionCookieDev   = "lockpin_session"
	txCookieHTTPS      = "__Host-lockpin_tx"
	txCookieDev        = "lockpin_tx"
)

// SessionCookieName returns the __Host- prefixed name on HTTPS issuers.
func SessionCookieName(isHTTPS bool) string {
	if isHTTPS {
		return sessionCookieHTTPS
	}
	return sessionCookieDev
}

// TxCookieName returns the __Host- prefixed name on HTTPS issuers.
func TxCookieName(isHTTPS bool) string {
	if isHTTPS {
		return txCookieHTTPS
	}
	return txCookieDev
}

// SetSessionCookie writes a Secure (on HTTPS), HttpOnly, SameSite=Lax session cookie.
func SetSessionCookie(w http.ResponseWriter, isHTTPS bool, rawToken string, maxAgeSeconds int) {
	SetNamedSessionCookie(w, SessionCookieName(isHTTPS), isHTTPS, rawToken, maxAgeSeconds)
}

// ForwardAuthCookieName returns the app-scoped Forward Auth cookie name.
func ForwardAuthCookieName(isHTTPS bool, appSlug string) string {
	slug := strings.ToLower(strings.TrimSpace(appSlug))
	if isHTTPS {
		return "__Host-lockpin_fa_" + slug
	}
	return "lockpin_fa_" + slug
}

// ForwardAuthStateCookieName returns the app-host pre-auth state cookie name
// used to bind cross-host Forward Auth handoffs to the initiating browser.
func ForwardAuthStateCookieName(isHTTPS bool, appSlug string) string {
	slug := strings.ToLower(strings.TrimSpace(appSlug))
	if isHTTPS {
		return "__Host-lockpin_fa_state_" + slug
	}
	return "lockpin_fa_state_" + slug
}

// SetForwardAuthStateCookie sets a short-lived HttpOnly pre-auth state cookie on the app host.
func SetForwardAuthStateCookie(w http.ResponseWriter, appSlug string, isHTTPS bool, rawState string) {
	http.SetCookie(w, &http.Cookie{
		Name:     ForwardAuthStateCookieName(isHTTPS, appSlug),
		Value:    rawState,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearForwardAuthStateCookie expires the app-host pre-auth state cookie.
func ClearForwardAuthStateCookie(w http.ResponseWriter, appSlug string, isHTTPS bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     ForwardAuthStateCookieName(isHTTPS, appSlug),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// SetNamedSessionCookie writes a Secure (on HTTPS), HttpOnly, SameSite=Lax cookie with name.
func SetNamedSessionCookie(w http.ResponseWriter, name string, isHTTPS bool, rawToken string, maxAgeSeconds int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   maxAgeSeconds,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie expires the session cookie.
func ClearSessionCookie(w http.ResponseWriter, isHTTPS bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName(isHTTPS),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// SetTxCookie writes a short-lived HttpOnly, SameSite=Lax transaction cookie.
func SetTxCookie(w http.ResponseWriter, isHTTPS bool, rawTxRef string) {
	http.SetCookie(w, &http.Cookie{
		Name:     TxCookieName(isHTTPS),
		Value:    rawTxRef,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearTxCookie expires the transaction cookie.
func ClearTxCookie(w http.ResponseWriter, isHTTPS bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     TxCookieName(isHTTPS),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

// ReadCookie returns the value of the named cookie or empty string if absent.
func ReadCookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// PeerIP parses r.RemoteAddr into a netip.Addr.
func PeerIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// IsFromTrustedProxy reports whether r.RemoteAddr falls in cfg.TrustedProxyPrefixes.
func IsFromTrustedProxy(r *http.Request, cfg *config.Config) bool {
	return cfg.IsTrustedProxy(PeerIP(r))
}

// ClientIP returns the audited client IP, honoring X-Forwarded-For / X-Real-IP
// ONLY when the immediate peer IP matches cfg.TrustedProxyPrefixes.
// X-Forwarded-For is parsed right-to-left skipping trusted proxy hops so a
// client-supplied leftmost address cannot spoof rate-limit buckets or audit IPs.
func ClientIP(r *http.Request, cfg *config.Config) string {
	peer := PeerIP(r)
	if cfg.IsTrustedProxy(peer) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			var lastValid netip.Addr
			for i := len(parts) - 1; i >= 0; i-- {
				entry := strings.TrimSpace(parts[i])
				if entry == "" {
					continue
				}
				addr, err := netip.ParseAddr(entry)
				if err != nil {
					break
				}
				addr = addr.Unmap()
				lastValid = addr
				if !cfg.IsTrustedProxy(addr) {
					return addr.String()
				}
			}
			if lastValid.IsValid() {
				return lastValid.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	if peer.IsValid() {
		return peer.String()
	}
	return ""
}
