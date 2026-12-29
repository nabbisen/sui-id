# Reverse proxying, security headers and CORS

## Reverse proxying

sui-id binds plain HTTP and is intended to sit behind a reverse proxy that
terminates TLS. A minimal nginx fragment:

```nginx
server {
    listen 443 ssl http2;
    server_name idp.example.com;

    ssl_certificate     /etc/letsencrypt/live/idp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/idp.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8801;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

When proxying, set `cookie_secure = true` in `[server]` so the session
cookie is only ever sent over HTTPS.

### Cookies and form submissions

Console forms are accepted only from sui-id's own pages: a `POST` whose
`Sec-Fetch-Site` header says it came from another site is refused,
before it reaches anything that would act on it.

When `cookie_secure = true`, every cookie sui-id sets uses the
`__Host-` prefix (for example `__Host-sui_id_session`). This is a
browser-enforced name: it is only accepted over HTTPS, at `Path=/`,
with no `Domain` attribute, which also means no other host sharing
your domain can set it.

**Your reverse proxy must not rewrite sui-id's cookies.** Do not add a
`Domain` attribute, do not rewrite `Set-Cookie`'s `Path`, and do not
strip or rename the `__Host-` prefix. A proxy that does any of these
will make the browser refuse the cookie outright, and nobody will be
able to sign in. If you operate sui-id under more than one host name
(for example behind a second, internal name as well as its public
one), no host name is compared anywhere in this check — only the
`Sec-Fetch-Site` header and the cookie's own attributes matter.

## Security headers

sui-id sets a fixed set of security-relevant response headers on
every response. These are not configurable — they are part of the
program's defended posture, not policy you should tune.

| Header | Value | What it does |
|---|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'` | Restricts what the admin console can load; `frame-ancestors 'none'` denies framing of every endpoint, including `/oauth2/authorize`. |
| `X-Frame-Options` | `DENY` | Belt-and-braces alongside `frame-ancestors` for older browsers. |
| `X-Content-Type-Options` | `nosniff` | Stops MIME-sniffing. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Outbound navigation leaks only the origin, never the path/query. |
| `Permissions-Policy` | camera/geolocation/microphone/payment/USB all denied | Disables browser feature APIs sui-id has no use for. |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | **Only when `cookie_secure = true`**. Two years, no `preload` (operators opt in to preload separately if they want it). |

`form-action 'self'` stays on purpose. Forms whose next step is an
application end on a page that continues by itself, because browsers
apply `form-action` to the redirects after a form, rather than
widening the directive (RFC 153).

If your reverse proxy adds these headers too, sui-id's middleware
will *not* overwrite anything the inner handler already set, but a
proxy that overwrites the response from sui-id wins. That's fine
provided the proxy's policy is at least as strict.

### CSP and the static scripts

The CSP allows `script-src 'self'` so the four hand-written scripts under
`/static/` load: `theme-init.js`, `copy.js`, `webauthn.js` and
`step-up-webauthn.js`. There are no inline scripts and no remote scripts. If you
deploy a custom admin theme that injects external scripts, you'll
need to relax the policy in your proxy — sui-id itself does not
support this.

## CORS

sui-id emits CORS headers on the routes that legitimately want
cross-origin browser access:

| Route | Policy |
|---|---|
| `/.well-known/openid-configuration` | `Access-Control-Allow-Origin: *` |
| `/.well-known/jwks.json` | `Access-Control-Allow-Origin: *` |
| `/oauth2/userinfo` | `Access-Control-Allow-Origin: *` |
| `/oauth2/token` | Origin allowlist computed at request time from registered `redirect_uris` |
| `/oauth2/introspect`, `/oauth2/revoke` | none — server-to-server |
| `/oauth2/authorize`, `/oauth2/logout` | none — top-level navigation |
| `/admin/*` | none — same-origin |

The token-endpoint allowlist matters for SPA relying parties: a
browser-resident OIDC client running on `https://app.example.com`
exchanges its authorization code via `fetch` from that origin. The
fetch is allowed if and only if the origin matches the scheme +
host + port of some registered `redirect_uri` on some active
client. Two consequences:

- A new SPA RP that hasn't yet been registered will get a CORS
  failure on the token exchange. **Register the redirect_uri for
  the SPA before you deploy it.**
- A registered desktop/mobile client whose redirect_uri uses a
  custom scheme (e.g. `app://callback`) won't appear in the
  allowlist; that's correct, because non-browser clients don't
  send `Origin` and don't need CORS to begin with.

If your proxy already handles CORS for these routes, sui-id's
middleware adds no headers when there is no `Origin` request
header. Your proxy's policy then wins.
