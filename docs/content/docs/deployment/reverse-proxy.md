---
title: Reverse Proxy & Forward Auth
weight: 2
---

LockPin expects a TLS-terminating reverse proxy in front of `listen_addr` (`0.0.0.0:8080`). It also provides a built-in Forward Auth subrequest endpoint (`GET /auth/forward?app=<slug>`) to protect web applications that do not support OpenID Connect natively.

## Trusted Proxies & Forwarded Headers

Configure `trusted_proxies` (`LOCKPIN_TRUSTED_PROXIES`) with the exact IP addresses or a dedicated small CIDR range of your reverse proxy peers (IPv4 `/24`-`/32`, IPv6 `/64`-`/128`):

```yaml
trusted_proxies:
  - "127.0.0.1/32"
  - "10.10.0.0/24"
```

- LockPin parses `X-Forwarded-For` right-to-left, ignoring headers from peers outside `trusted_proxies`.
- On `GET /auth/forward`, requests from peers outside `trusted_proxies` are rejected with **`403 untrusted proxy`** whenever `trusted_proxies` is non-empty.
- Wildcard CIDRs (`0.0.0.0/0`, `::/0`) and overly broad prefixes (wider than IPv4 `/24` or IPv6 `/64`) are rejected by configuration validation. Leaving `trusted_proxies` empty marks proxy trust as **`Degraded: Permissive`** on `/about` and triggers a warning in `lockpin doctor`. Only actual reverse-proxy peers may be listed; never list client networks.
- `X-Real-IP` is ignored; only `X-Forwarded-For` from a trusted peer is parsed right-to-left. If every XFF hop is trusted, the TCP peer IP is used.

## TLS, Cookies, and Origin Requirements

When `issuer` uses `https://` (required in production):

- Session cookie: `__Host-lockpin_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`).
- Transaction cookie: `__Host-lockpin_tx` (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`).
- CSRF cookie: `__Host-lockpin_csrf` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`).
- App-scoped Forward Auth cookie: `__Host-lockpin_fa_<slug>` (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`).
- Response headers include `Strict-Transport-Security: max-age=63072000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and a strict `Content-Security-Policy` with `form-action 'self'` and `frame-ancestors 'none'`.
- WebAuthn/passkey operations validate exact `RPID` and `Origin` against the configured `issuer`.

## Reverse Proxy Examples

{{< tabs >}}

{{< tab name="Caddy" >}}
**1. Proxy LockPin itself (`auth.lab.example.com`):**

```caddyfile
auth.lab.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**2. Protect a non-OIDC app with Forward Auth:**

```caddyfile
dashboard.lab.example.com {
    forward_auth 127.0.0.1:8080 {
        uri /auth/forward?app=ai-dashboard
        copy_headers X-LockPin-Sub X-LockPin-User X-LockPin-Email X-LockPin-Groups
    }
    reverse_proxy 10.10.0.50:3000
}
```

You can also copy a pre-populated Caddy snippet for any forward-auth application directly from **Admin → Applications**.
{{< /tab >}}

{{< tab name="Nginx" >}}
**1. Proxy LockPin itself (`auth.lab.example.com`):**

```nginx
server {
    listen 443 ssl http2;
    server_name auth.lab.example.com;

    ssl_certificate     /etc/ssl/certs/auth.lab.example.com.pem;
    ssl_certificate_key /etc/ssl/private/auth.lab.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

**2. Protect a non-OIDC app with `auth_request`:**

```nginx
server {
    listen 443 ssl http2;
    server_name dashboard.lab.example.com;

    ssl_certificate     /etc/ssl/certs/dashboard.lab.example.com.pem;
    ssl_certificate_key /etc/ssl/private/dashboard.lab.example.com.key;

    location = /_lockpin_auth {
        internal;
        proxy_pass http://127.0.0.1:8080/auth/forward?app=ai-dashboard;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Method $request_method;
        proxy_set_header X-Forwarded-Uri $request_uri;
    }

    location / {
        auth_request /_lockpin_auth;
        auth_request_set $lp_sub    $upstream_http_x_lockpin_sub;
        auth_request_set $lp_user   $upstream_http_x_lockpin_user;
        auth_request_set $lp_email  $upstream_http_x_lockpin_email;
        auth_request_set $lp_groups $upstream_http_x_lockpin_groups;

        error_page 401 = @lockpin_signin;

        proxy_set_header X-LockPin-Sub    $lp_sub;
        proxy_set_header X-LockPin-User   $lp_user;
        proxy_set_header X-LockPin-Email  $lp_email;
        proxy_set_header X-LockPin-Groups $lp_groups;
        proxy_pass http://10.10.0.50:3000;
    }

    location @lockpin_signin {
        return 302 https://auth.lab.example.com/login;
    }
}
```

{{< callout type="info" >}}
When using Nginx `auth_request`, ensure `Accept: text/html` and `X-Forwarded-Method` / `X-Forwarded-Uri` are passed if you want LockPin to return a `302` redirect directly to `/login#tx=<raw_ref>` for browser requests.
{{< /callout >}}
{{< /tab >}}

{{< tab name="Traefik" >}}
Example Traefik v3 dynamic configuration (`forwardAuth` middleware):

```yaml
http:
  middlewares:
    lockpin-dashboard:
      forwardAuth:
        address: "http://lockpin:8080/auth/forward?app=ai-dashboard"
        trustForwardHeader: true
        authResponseHeaders:
          - "X-LockPin-Sub"
          - "X-LockPin-User"
          - "X-LockPin-Email"
          - "X-LockPin-Groups"
```
{{< /tab >}}

{{< /tabs >}}

## Forward Auth Security Behavior

- **Identity headers returned on `200 OK`:**
  - `X-LockPin-Sub` — Immutable UUIDv7 principal ID
  - `X-LockPin-User` — Canonical username
  - `X-LockPin-Email` — Principal email address
  - `X-LockPin-Groups` — Comma-separated group slugs
- **Spoofed header stripping:** LockPin unconditionally strips inbound `X-LockPin-*`, `Remote-*`, `X-Remote-*`, `X-Auth-Request-*`, and `X-Forwarded-User`/`Email`/`Groups`/`Name`/`Preferred-Username`/`Preferences` headers before evaluating policy (and during Emergency Lockdown). Reverse proxies must also strip identity headers before forwarding requests upstream.
- **Distinct origin requirement:** Forward Auth applications must use an absolute `launch_url` on an origin different from the issuer. Same-origin or relative Forward Auth applications are rejected so the browser IdP session cookie is never sent to the protected upstream app.
- **Cross-host handoff:** When a user authenticates on `auth.lab.example.com` for an app on a different host (`dashboard.lab.example.com`), LockPin redirects to `/login#tx=<raw_ref>`; the login SPA exchanges the fragment through the `X-LockPin-Tx` header so the IdP sets its own host-only transaction cookie. After login LockPin redirects back with a single-use `__lockpin_fa` handoff token (`forward_auth_handoff` transaction kind). `/auth/forward` consumes the token once, mints an app-scoped `__Host-lockpin_fa_<slug>` session cookie, and redirects to the clean URL with `__lockpin_fa` stripped. Existing IdP sessions also complete via a handoff when visiting a Forward Auth app, never via the raw IdP session cookie.
- **Session isolation:** `/auth/forward` accepts only app-scoped `__Host-lockpin_fa_<slug>` cookies (or a valid single-use handoff + pre-auth state cookie); the full IdP session cookie is rejected. App-scoped cookies cannot be used against IdP routes (`/oidc/*`), `/api/v1/*`, or other applications.
- **Open-redirect protection:** Post-login redirects are bound strictly to the scheme and host of the application's registered `LaunchURL`.
- **Upstream cookie hygiene:** Strip LockPin cookies before forwarding to upstream applications that do not need them.
