# Roles, people and apps

## Roles

| Role | Admin console | Own account page |
|---|---|---|
| **Admin** | Reads and changes everything | Yes |
| **Auditor** | Reads the same pages. Every change is refused, and its button is not shown | Yes |
| **User** | None | Yes |

An admin changes somebody's role on that person's own page, under *Access
role*. The only admin who can sign in keeps the role: first
make somebody else an admin, or enable one who is disabled.

An admin or an auditor needs a second factor to use the console. Until they
have one, every console page sends them to their account page to set it up.

## Everybody can use every app

All people and all apps share one realm. There is no list of who may
use which app: anyone with an active account can sign in to any
enabled app. If only some people may use an application, that application has to
decide it, from the `sub` claim that identifies the person.

Separate namespaces for each customer are accepted as
[RFC 025](https://github.com/nabbisen/sui-id/blob/main/rfcs/accepted/025-multi-tenant-expansion.md),
and not built.

## What `allowed_scopes` controls

An app's **allowed scopes** limit what it can request. They do not limit who can
sign in to it.

| Scope | What the app gets | Starts ticked on a new app |
|---|---|---|
| `openid` | The sign-in itself, and the person's identifier (`sub`) | Always included |
| `profile` | `name`, `preferred_username` | Yes |
| `email` | `email`, `email_verified` | Yes |
| `offline_access` | Nothing more, for an app made in the console: it gets a refresh token either way. An app that [registers itself](#dynamic-client-registration) needs this scope to get one | No |

For your own API's scopes, use *Additional scopes*.

A scope that is not in the list is refused with `invalid_scope`: *"scope X is not
permitted for this client"*, with the app's name and its present list. To
allow it, open *Applications → Apps*, choose the app, and edit it. A change applies at once, to
the next sign-in and to the next refresh of a token.

### How a redirect URI is matched

A sign-in request's `redirect_uri` must match one you registered for that
app **exactly**: scheme, host, path and query string are compared as
written, and a fragment is refused. There is one exception. A **public** app's own loopback
redirect to `http://127.0.0.1` or `http://[::1]` may use a different **port**
each time, since native apps often pick one at the start (RFC 8252). The name `localhost`
does not count: with it, the port must match too. A
**confidential** app gets no such exception, even on loopback.

## Dynamic client registration

Instead of filling in the form yourself, you can let somebody else register their app
through `POST /oauth2/register` (RFC 7591). They need a token that you issue:

```sh
sui-id admin registration-token issue --config /etc/sui-id/sui-id.toml \
  --max-uses 1 --note "Acme Corp onboarding"
```

**An app registered this way starts disabled.** Nobody can sign in to it until
an admin has looked at it and enabled it, under *Applications → Apps*.

`sui-id admin registration-token list` shows the tokens you issued, and
`sui-id admin registration-token revoke` ends one. The request and the answer are in the
[OIDC API reference](../../reference/oidc-api.md#dynamic-client-registration-rfc-7591).
