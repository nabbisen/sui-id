# Integrator's guide

This guide is for someone integrating an application against a sui-id
instance that someone else is running. If you are operating sui-id itself,
see [operators.md](../guides/operators.md) for the reference and
[deployment.md](../guides/deployment.md) for the first-time install walkthrough.

## Discovering the provider

Every sui-id instance publishes an OIDC discovery document at:

```
GET <issuer>/.well-known/openid-configuration
```

The `issuer` is whatever the operator has set in their config. Most OIDC
client libraries can take that URL and configure themselves automatically.

The matching JWKS is at `<issuer>/.well-known/jwks.json` and contains one or
more Ed25519 (`OKP` / `EdDSA`) keys. **A rotated key is published here
immediately, but does not sign anything for five minutes** afterward —
the response's own `Cache-Control: public, max-age=300` names the same
number. The key it replaces keeps signing until then. This is why a
relying party that respects that header's freshness window, rather
than caching the document indefinitely, always has the key it needs
before anything is signed with it — no action is required on your
part.

## Registering a client

Clients are created by an administrator from the sui-id admin console,
under `/admin/clients`. The administrator gives:

- A human-readable name.
- One or more redirect URIs. They must be `https://...` URLs, except for
  loopback (`http://localhost:...`) which is permitted for development.
- Whether the client is **confidential** (server-side, gets a client
  secret) or **public** (browser-only or native, no secret).
- An **allowed scopes** list (default `openid profile email`). Any scope your
  application asks for at `/authorize` must appear in this list; a
  request that exceeds the policy is rejected with `invalid_scope`.
  An empty list means "permit any scope" — that's the legacy fallback
  for clients registered before the scope-policy feature shipped, but
  new registrations should always declare what they actually need.
- An optional **post-logout redirect URI** list. If provided, only
  these URIs may be used as `post_logout_redirect_uri` at
  `/oauth2/logout`. If empty, sui-id falls back to the authorization
  redirect URI list — this is convenient but not standards-blessed,
  and a deprecation warning will appear in the operator's log.

When the form is submitted, sui-id displays the new client id and — if
confidential — the client secret. **The secret is shown exactly once.** If
you lose it, the administrator must re-issue or replace the client.

The administrator can later edit the name, redirect URIs, allowed
scopes, and logout return URIs from `/admin/clients/{id}/edit`. The
client id, type (confidential vs public), and secret are immutable.

## Dynamic client registration (RFC 7591)

Third-party applications can self-register via `POST /oauth2/register` using
an initial-access token issued by an administrator.

### Obtaining an initial-access token

An administrator runs:

```sh
sui-id admin registration-token issue --config sui-id.toml \
  --max-uses 1 --note "MyApp onboarding"
```

The raw token is printed exactly once. It is SHA-256-hashed before
storage — if you lose it you must issue a new one.

### Registering

```http
POST /oauth2/register
Authorization: Bearer <initial-access-token>
Content-Type: application/json

{
  "client_name": "My Application",
  "redirect_uris": ["https://app.example.com/callback"],
  "token_endpoint_auth_method": "client_secret_post",
  "scope": "openid email profile",
  "logo_uri": "https://app.example.com/logo.png",
  "client_uri": "https://app.example.com"
}
```

Response (`201 Created`):

```json
{
  "client_id": "3f1b9c4e-0a7d-4f8e-9b21-6c5d8e7a2f40",
  "client_id_issued_at": 1794000000,
  "client_secret": "<shown once>",
  "client_secret_expires_at": 0,
  "client_name": "My Application",
  "redirect_uris": ["https://app.example.com/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_post",
  "scope": "email openid profile",
  "logo_uri": "https://app.example.com/logo.png",
  "client_uri": "https://app.example.com"
}
```

`client_secret_expires_at` is `0` whenever it appears — RFC 7591's own
meaning for `0` is "does not expire", not "already expired" — and it
appears only when a secret was issued (`token_endpoint_auth_method: "none"`
issues none, and the field is then absent, not `null`). `redirect_uris`,
`grant_types`, `response_types`, and `scope`'s token list are each echoed
in one sorted order regardless of what order the request used — note
`scope` above: the request sent `"openid email profile"`, the response
reads `"email openid profile"`.

> **Important.** Dynamically registered clients start **disabled**.
> An administrator must enable the client in the admin console before it can
> obtain tokens. This is a deliberate gate — operators review third-party
> registrations before granting access.

> **A dynamically registered `logo_uri` is never displayed.** It is stored
> and echoed back exactly as sent, for operator/protocol inspection only.
> The consent screen omits the element entirely, by design: RFC 095 forbids
> making a user's browser fetch an image a self-registered client supplied,
> and sui-id meets that by not emitting the `<img>` at all, rather than by
> relying on a response header to block the load. If your application
> relies on its logo appearing to the user during consent, it will not:
> there is no error, no rejection, and nothing to detect by testing the
> registration response alone.

Supported fields: `redirect_uris` (required), `client_name` (required),
`scope` (**required** — see below), `grant_types`, `response_types`,
`token_endpoint_auth_method`, `logo_uri`, `client_uri`, `policy_uri`,
`tos_uri`, `post_logout_redirect_uris`.

- **`token_endpoint_auth_method`** is `"none"`, `"client_secret_basic"`, or
  `"client_secret_post"`; absent defaults to `"client_secret_basic"` (RFC
  7591 §2's own default).
- **`grant_types`** is `["authorization_code"]`, optionally with
  `"refresh_token"` added; absent defaults to `["authorization_code"]`
  alone. Requesting `"refresh_token"` also requires `"offline_access"` in
  `scope`, and vice versa — one without the other is rejected.
- **`response_types`**, if sent, must be exactly `["code"]`; absent
  defaults to `["code"]`. No other response type is supported.

**`scope` is required, and this is a deliberate departure from RFC 7591
§2, where it is OPTIONAL.** A client library that omits it will be
refused with `invalid_client_metadata` — if you maintain one, send
`scope` explicitly rather than relying on a default this deployment does
not have. It must be 1–32 unique, space-separated tokens drawn from this
deployment's scope catalog (`openid`, plus whatever an administrator has
added), and **must include `openid`** — an OIDC client that does not
request `openid` can obtain no identity claims, so a registration that
omits it is refused rather than silently granted a scope it never asked
for.

**`redirect_uris` must form one closed profile** (RFC 095): every entry in
the list must be the same one of —

- **HTTPS**, with any `token_endpoint_auth_method` — `ConfidentialHttps`
  when confidential, `PublicHttps` (PKCE required) when `"none"`;
- **a numeric loopback address with an explicit port** —
  `http://127.0.0.1:PORT/...` or `http://[::1]:PORT/...`, only with
  `token_endpoint_auth_method: "none"` (`PublicNativeLoopback`, PKCE
  required). **`http://localhost/...` is rejected** — `localhost` is a
  name, resolved through DNS, not the numeric literal this profile
  requires.

A request mixing HTTPS and loopback entries, or using loopback with any
confidential auth method, is rejected. `logo_uri`, `client_uri`,
`policy_uri`, `tos_uri` and `post_logout_redirect_uris` must be HTTPS —
loopback, including numeric loopback, is not accepted for any of these.
`post_logout_redirect_uris`, if sent, is 1–16 unique canonical HTTPS URIs.

The request body itself is bounded (64 KiB, 16 levels deep, 128 top-level
members) and rejects a duplicate member, an RFC 7591/OIDC field this
deployment recognises but does not support, and `software_statement`
(`unapproved_software_statement`) before any of the above is checked. An
unrecognised extension member is accepted and silently ignored — it is
never persisted or echoed back.

Errors follow the RFC 7591 `{"error": ..., "error_description": ...}`
shape. A rejected field is named by field, and — for a list-shaped field
such as `redirect_uris` or `scope` — by the zero-based index of the
offending entry; the submitted value itself is never echoed back. Every
response from this endpoint, success or error, carries
`Cache-Control: no-store` and `Pragma: no-cache`. A missing token, a
malformed token, and (checked against the store) an unknown, expired, or
exhausted initial-access token all produce the identical
`401 Unauthorized` response, with a `WWW-Authenticate: Bearer` header —
the five states are indistinguishable by design.

---

## Federated sign-in (RFC 004)

When an upstream OIDC provider is configured **and enabled**, sui-id adds a
"Sign in with X" button to the login page. A configured but disabled
provider — every newly configured provider starts disabled, and so does one
whose trust policy changed in the config file — adds no button until an
administrator checks and enables it
(`/admin/federation-providers`).

The flow is fully server-side from the RP perspective:

1. User clicks the button → redirected to `GET /auth/federated/{slug}/start`
2. sui-id fetches the upstream's discovery document, generates PKCE S256 +
   nonce, seals state in a signed cookie, and redirects to the upstream
   `authorization_endpoint`.
3. After the user authenticates upstream, the browser returns to
   `GET /auth/federated/callback`.
4. sui-id claims the attempt — a durable, one-time row matched on the state
   digest, the provider, an unexpired window and a constant-time browser
   binding — then exchanges the code at the upstream `token_endpoint` (PKCE),
   **verifies the ID token's signature against the provider's JWKS** and
   validates its issuer, audience, time and nonce claims, maps
   `(provider_id, upstream_sub)` → local user (provisioning or link-only
   depending on `provision_mode`), enforces local two-factor authentication if enrolled, and issues
   a sui-id session. Under `link_only` an identity with no existing link is
   refused: see the operator guide for what that mode does and does not do in
   this release.

The upstream access token is used only during step 4 and is never persisted.
See `[[federation_providers]]` in the configuration reference for setup.

---

## The flow

sui-id supports exactly one OIDC flow: **Authorization Code with PKCE
(S256)**. Implicit, hybrid, and password-grant flows are not supported.

### 1. Send the user to /authorize

```
GET <issuer>/oauth2/authorize
    ?client_id=<your-client-id>
    &redirect_uri=<one of your registered URIs>
    &response_type=code
    &scope=openid profile email
    &state=<csrf-protected random>
    &nonce=<random per-request>
    &code_challenge=<base64url SHA-256 of your verifier>
    &code_challenge_method=S256
```

If the user is not signed in to sui-id, they will see a login form, then be
redirected back through `/authorize` automatically.

On success, the user is redirected to:

```
<your redirect_uri>?code=<one-time code>&state=<your state>
```

### Authorization request parameters

Every OpenID Connect parameter of `/oauth2/authorize`, and exactly how
it is handled: honoured, refused with an error, or ignored as a hint
(RFC 152 D1). A parameter sui-id does not recognise at all is ignored,
as OAuth requires.

| Parameter | Handling |
| --- | --- |
| `client_id` | Required. Unknown, disabled, or deleted → `invalid_client`/`unauthorized_client`, as an HTML error page, not a redirect — the `redirect_uri` cannot yet be trusted. |
| `redirect_uri` | Required; must exactly match one of the client's registered URIs → `invalid_request` (HTML error) otherwise. |
| `response_type` | Must be `code` → `unsupported_response_type` otherwise. |
| `scope` | Checked against the client's own allowed-scopes policy → `invalid_scope` for anything outside it. |
| `state` | Opaque; echoed back unchanged. |
| `nonce` | Opaque; echoed into the ID token's own `nonce` claim. |
| `code_challenge` | Required (PKCE) → `invalid_request` if missing. |
| `code_challenge_method` | Must be `S256` → `invalid_request` otherwise. |
| `prompt` | **Honoured.** `none`, `login`, `consent`, `select_account`, space-separated combinations of them. An unrecognised value, or `none` combined with any other, is `invalid_request`. See "`prompt` values" below. |
| `max_age` | **Honoured.** Forces a fresh sign-in once this many seconds have passed since the user's last one. A negative or non-numeric value is `invalid_request`. |
| `id_token_hint` | Checked against whoever actually signs in: a token that fails to verify is `invalid_request`; one naming a different user is `login_required`. Never itself used to sign anyone in. |
| `request` | Refused: `request_not_supported`. |
| `request_uri` | Refused: `request_uri_not_supported`. |
| `claims` | Refused: `invalid_request`, until a later RFC supports it. |
| `login_hint` | A hint. Ignored. |
| `ui_locales` | A hint. Ignored. |
| `display` | A hint. Ignored. |
| `acr_values` | A voluntary request, treated as a hint. Ignored: filter on the issued `acr` instead (see *ID token claims*). An *essential* `acr` needs the `claims` parameter, which is refused. |

#### `prompt` values

| Value | Effect |
| --- | --- |
| `none` | Never shows a page. No session → `login_required`. A fresh sign-in `login`/`max_age` needs but doesn't have → `login_required`. Consent the client's policy would otherwise show → `consent_required`. |
| `login` | Always sends the user through sign-in again, even if their session is already fresh. Signing in again in the same browser ends whatever session that browser held, under any account — one browser never holds two sessions. |
| `consent` | Shows the consent screen unconditionally, even under a client policy that would otherwise skip it. |
| `select_account` | Shows a choice between continuing with the signed-in account and signing in as someone else, before consent. Combined with `login`, *Continue* re-authenticates that same account; a different account signing in instead is shown the choice again, for the new account. |

#### `auth_time` and its sources

Every ID token carries `auth_time`: when the user last presented a
credential, at sign-in or at a step-up. An ID token issued via the
refresh-token flow repeats the *original* `auth_time`, never a later
one. Internally, four sources feed it, and only two can satisfy
`prompt=login`/`max_age`:

| Source | Satisfies `prompt=login`/`max_age`? |
| --- | --- |
| A password or directory credential sui-id itself checked | Yes |
| A federated sign-in whose provider confirmed it was fresh, on request | Yes |
| A federated sign-in whose provider sent its own `auth_time`, unasked | No |
| A federated sign-in whose provider sent no `auth_time` at all | No |

A relying party that needs to know *which* kind of sign-in satisfied
its freshness request cannot tell from the ID token alone — `auth_time`
reads the same either way. If this matters to you, raise an issue.

### 2. Exchange the code at /token

```
POST <issuer>/oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=<the code>
&redirect_uri=<same as in step 1>
&client_id=<your-client-id>
&client_secret=<your-client-secret>   # only for confidential clients
&code_verifier=<the original verifier you hashed in step 1>
```

Confidential clients may alternatively pass credentials via HTTP Basic
authentication (`Authorization: Basic <base64(client_id:client_secret)>`).

The response is a standard JSON token document:

```json
{
  "access_token": "<JWT signed by sui-id>",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "<opaque string>",
  "id_token": "<JWT signed by sui-id, present when scope contains openid>"
}
```

### 3. Use the access token

`access_token` is a JWT. Verify it against sui-id's JWKS:

- `alg`: `EdDSA`
- `kid`: matches a key in the JWKS document
- `iss`: the sui-id `issuer`
- `aud`: your `client_id`
- `exp`: not in the past

You can also call `<issuer>/oauth2/userinfo` with `Authorization: Bearer
<access_token>` to fetch the user's profile.

### 4. Refresh

When the access token expires:

```
POST <issuer>/oauth2/token

grant_type=refresh_token
&refresh_token=<the previous one>
&client_id=<your-client-id>
&client_secret=<your-client-secret>
```

sui-id **rotates** refresh tokens on every use: the response contains a
brand-new `refresh_token`, and the previous one is invalidated. Always
persist the new one.

## ID token claims

ID tokens carry the standard OIDC claim set:

| Claim   | Meaning                                         |
| ------- | ----------------------------------------------- |
| `iss`   | sui-id issuer URL                               |
| `sub`   | Stable, opaque user identifier (UUID)           |
| `aud`   | Your `client_id`                                |
| `iat`   | Issued at, unix seconds                         |
| `exp`   | Expires at, unix seconds                        |
| `nonce` | Echoed from your `/authorize` request, if given |
| `acr`   | Authentication Context Class Reference (see below) |
| `amr`   | Authentication Methods References (see below)   |
| `auth_time` | When the user last presented a credential, at sign-in or at a step-up. Always present; a refresh's ID token repeats the original value, never a later one. See "`auth_time` and its sources" above. |
| `email` | The user's email address. Present only when the granted scope includes `email` and the user has an address on record. |
| `email_verified` | Whether that address is verified. Present only alongside `email`. `true` only once the person has shown control of this exact address while signed in to their own account: by confirming a verification link, or a change of address, sent to it. `false` otherwise: for every address that existed before the upgrade to `0.97.1`, until it is verified, and always for a directory (LDAP) user. A pending change of address changes neither the address nor this claim until it is confirmed. |

The userinfo response carries `sub` unconditionally, and
`preferred_username` and `name` (when the user has a display name set)
**only when the granted scope includes `profile`** — a request that
omits `profile` gets neither, even from a client that previously
received them without asking.

### `acr` — assurance level

sui-id reports the level-of-assurance of the originating sign-in as
a numeric ISO/IEC 29115 LoA string in the ID token's `acr` claim.
Three levels are produced:

| `acr` | What it means                                                  |
| ----- | -------------------------------------------------------------- |
| `"1"` | Single-factor sign-in. Password only.                          |
| `"2"` | Multi-factor with a software second factor (TOTP, recovery code). |
| `"3"` | Multi-factor with a phishing-resistant hardware-bound key (WebAuthn). |

Numeric strings are the form Keycloak and most other off-the-shelf
IdPs produce; longer URI variants (NIST AAL,
`http://idmanagement.gov/ns/assurance/aal/2`; eIDAS LoA) target
specific national contexts and are not what a general-purpose IdP
should emit.

A relying party that needs a minimum assurance level should compare
the numeric value as a string-or-integer (`"2"` and `"3"` are both
acceptable when the requirement is "at least 2"). sui-id does not
yet support the `acr_values` request parameter that lets a client
*demand* a particular ACR up front; if you need that, raise an
issue.

### `amr` — which factors were used

Alongside `acr`, the `amr` claim is an array of RFC 8176 method
references describing the actual factors used:

| Token   | Meaning                                                |
| ------- | ------------------------------------------------------ |
| `pwd`   | Password.                                              |
| `otp`   | One-time code (TOTP authenticator app or recovery code). |
| `hwk`   | Hardware-bound key proof (WebAuthn).                   |
| `mfa`   | Umbrella signal: two or more distinct factor types were used. |
| `fed`   | Authenticated by an external party: an upstream OIDC provider (RFC 004) or an LDAP user source (RFC 005). |

Examples of what your RP will see:

| Sign-in path                | `acr` | `amr`                       |
| --------------------------- | ----- | --------------------------- |
| Password only               | `"1"` | `["pwd"]`                   |
| Password + TOTP             | `"2"` | `["pwd", "otp", "mfa"]`     |
| Password + recovery code    | `"2"` | `["pwd", "otp", "mfa"]`     |
| Password + WebAuthn passkey | `"3"` | `["pwd", "hwk", "mfa"]`     |
| Federated sign-in only      | `"1"` | `["fed"]`                   |
| Federated + local TOTP      | `"2"` | `["fed", "otp", "mfa"]`     |
| Federated + local WebAuthn  | `"3"` | `["fed", "hwk", "mfa"]`     |

`acr` and `amr` describe the *originating* sign-in. They do not
change as the user uses your application: a session that started
as password-only does not gain a second factor later just because the
user enrols TOTP afterwards. ID tokens issued via the refresh-token
flow echo the `acr` and `amr` of the original authorization,
verbatim.

## Two-factor authentication

Two-factor authentication is an *internal* concern of sui-id, not something the relying
party participates in. The user, on a per-account basis, opts into
TOTP (RFC 6238 authenticator app) or one or more WebAuthn passkeys —
or both — from their Account security page. After they do, the password
form at `/admin/login` redirects to a second-factor challenge before
issuing a session.

What this means for you:

- The `/authorize` flow is unchanged. Whether the user authenticated
  with one factor or two is visible only in `acr`/`amr` (see "ID token
  claims" above) — nothing else about the OIDC dance differs.
- If your application has its own additional step-up requirement
  (e.g. "require two-factor authentication only for the admin console"), ask for it with
  `prompt=login` or `max_age` (see "Authorization request parameters"
  below) and check the returned `auth_time`; sui-id has no way to
  demand a *specific* second factor (`acr_values`) up front.

## Logout

sui-id supports OpenID Connect RP-Initiated Logout 1.0 at
`GET /oauth2/logout`. The relying party sends the browser there with:

```
GET /oauth2/logout
    ?id_token_hint={id_token}
    &client_id={client_id}
    &post_logout_redirect_uri=https://your.app/signed-out
    &state={opaque}
```

sui-id ends **every session the person has, on every device, and
revokes every application's refresh tokens for them** — not just the
browser making this request — only when the request itself proves it
is theirs: either `id_token_hint` carries a valid token naming the
person this browser is signed in as (expired is fine; this is the
one place sui-id accepts an expired token), or the person presses the
confirmation page's own "Sign out" button. A missing, forged, or
`client_id`-mismatched token never ends anything by itself; it shows
the confirmation page instead (naming the browser's own person, not
any name the request claimed), and nothing changes until the person
acts on it.

`post_logout_redirect_uri`, when accepted, must match the client's
registered `post_logout_redirect_uris`. Which app it can be checked
against — and whether a bare `client_id` is enough to name it at
all — depends on how the client was registered:

- **Admin-added clients** may be named by `client_id` alone. If
  `post_logout_redirect_uris` is empty, sui-id falls back to the
  client's authorization `redirect_uris` (deprecated; register
  `post_logout_redirect_uris` instead).
- **Self-registered clients** (RFC 7591 dynamic registration) are
  never named by a bare `client_id` — only a verified `id_token_hint`
  establishes which one this is — and never fall back to
  `redirect_uris`, even once identified.
- A disabled client is never named at all: no return address, and its
  name is not shown on the confirmation page.

If no address resolves, or there is no session to end, sui-id renders
a localized "You are signed out" page instead of redirecting —
exactly the page every path through this endpoint ends on if it
doesn't redirect, whether or not anything actually changed.

The confirmation page's button posts to `POST /oauth2/logout/confirm`
(CSRF-protected, same-origin only); a relying party does not call it
directly. Every response from either endpoint carries
`Cache-Control: no-store`.

## Token introspection (RFC 7662)

Confidential clients can ask `POST /oauth2/introspect` whether a
token they hold is still valid:

```
POST /oauth2/introspect
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/x-www-form-urlencoded

token=eyJhbGc...&token_type_hint=access_token
```

`token_type_hint` is optional but speeds the lookup if you know
which kind of token you're asking about. The two accepted hints are
`access_token` and `refresh_token`.

The response is JSON. For an active token:

```json
{
  "active": true,
  "scope": "openid profile",
  "client_id": "...",
  "username": "alice",
  "token_type": "Bearer",
  "exp": 1735689600,
  "iat": 1735688700,
  "sub": "...",
  "aud": "...",
  "iss": "https://idp.example.com"
}
```

For an inactive (expired, revoked, malformed, or belonging to a
different client) token:

```json
{ "active": false }
```

A few sui-id-specific points:

- **Public clients cannot introspect.** Only confidential clients
  have a secret to authenticate with at this endpoint. Public
  clients should not need introspection — they hold the token
  themselves and can read its `exp` claim directly.
- **A client can only see its own tokens.** Submitting another
  client's token returns `{"active": false}` rather than its
  metadata. This avoids using introspection as an oracle to fish
  for valid tokens.
- The `Authorization: Basic` header is preferred per RFC 6749 §2.3.1
  but `client_id` + `client_secret` form fields also work.
- An access token whose user has been disabled or deleted is reported
  inactive, even before it expires — the same rule `/oauth2/userinfo`
  applies.

## Token revocation (RFC 7009)

Confidential clients can also revoke a refresh token at
`POST /oauth2/revoke`:

```
POST /oauth2/revoke
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/x-www-form-urlencoded

token=eyJhbGc...&token_type_hint=refresh_token
```

Per RFC 7009 §2.2, the response is **always** `200 OK` with an empty
body — even if the token was already revoked, expired, or never
existed. This is deliberate: the revocation endpoint must not be
usable as an oracle. The only error responses are
`invalid_request` (malformed body), `unsupported_token_type`, or
`invalid_client` (auth failure).

Effects:

- **Refresh token**: marked revoked at the storage layer. The next
  attempt to use it at `/oauth2/token` returns `invalid_grant`.
  Existing access tokens issued from the same authorization grant
  remain valid until they expire — sui-id's access tokens are
  stateless JWTs and cannot be revoked individually except via the
  small deny-list (see below).
- **Access token**: a `jti` deny-list entry is recorded so that
  subsequent `/oauth2/introspect` calls will report it inactive.
  Note that this does *not* prevent the access token from being
  accepted at relying-party APIs that don't introspect — those
  applications validate the JWT signature locally and have no
  signal of revocation. The deny-list entry is garbage-collected
  once the token's original `exp` passes.

For a complete logout, the relying party should call `/oauth2/revoke`
with the user's refresh token *and* call `/oauth2/logout` (RP-
Initiated Logout) to end the user's sui-id session. Doing only one
of the two leaves a path back: the refresh token can mint new
access tokens, or the sui-id session can be used to log straight
back into the application.

## Errors

Errors at `/token` follow RFC 6749 §5.2. Errors at `/authorize` follow RFC
6749 §4.1.2.1. sui-id additionally returns its own JSON envelope at the
admin/management endpoints:

```json
{
  "code": "invalid_state",
  "message": "This server has not been initialized yet.",
  "request_id": "8e6c3d27...",
  "protocol_code": "invalid_grant"
}
```

The `request_id` is the value to mention when filing an operator support
ticket: it is the value of the `X-Request-Id` header, and it is on every
log line of that request. The RFC 6749 errors at `/token` and
`/authorize` have no `request_id` field in their body — use the
`X-Request-Id` response header there instead.

## What sui-id does not do (yet)

- Front-channel or back-channel logout. (RP-initiated logout *is*
  supported; see above.)
- Custom claims beyond the OIDC standard set.
- The `acr_values` request parameter on `/oauth2/authorize`: sui-id
  *issues* `acr` and `amr` claims (see "ID token claims") but does
  not yet honour an RP's `acr_values` ask for a minimum assurance
  level up front. Filter on the issued `acr` at the relying party
  for now.
- The `claims` request parameter (RFC 6749 §5.5): refused with
  `invalid_request` rather than honoured or ignored.

If you need any of those today, you may need a different IdP. Several are on
the [roadmap](https://github.com/nabbisen/sui-id/blob/main/ROADMAP.md).

## What your relying party must do

sui-id cannot enforce any of these — each is a property of your
application's own session, which is outside sui-id's control.

| # | A relying party should | What breaks if it does not |
| --- | --- | --- |
| **R1** | Bound how long it trusts a sign-in: refresh at an interval it chooses, or keep sessions short | A user disabled at sui-id keeps access for the rest of the relying party's session. That session's lifetime is the revocation delay. |
| **R2** | Store `auth_time` as its own field, never inferred from its own session's issue time | The issue time stops meaning authentication when silent renewal is added, and `max_age` checks answer with the wrong fact, silently. |
| **R3** | Treat a re-authentication as true at that moment only, and ask again (`max_age`) when it needs recency later | A long-lived session minted from a `prompt=login` response voids the requirement it asked for. |
| **R4** | Key accounts on `(iss, sub)`, never on the email or the username | Accounts merge or split when either changes. |
| **R5** | Treat `email_verified = false` as unverified (false until the person verifies that address themselves; always false for a directory/LDAP user) | An unverified address is trusted as an identity. |
| **R6** | Keep only the newest refresh token | Presenting an old one is treated as theft: that grant's whole token family is revoked, and the user signs in again. |
| **R7** | Refresh the JWKS once on an unknown `kid`, bypassing caches | Still good practice, rarely needed: a rotated key is published five minutes before it signs anything, so an RP that respects the JWKS `Cache-Control` already has it. A sign-in can still fail around rotation for an RP that caches the document indefinitely, or far past its stated `max-age`. |

## Further reading

- [the deployment guide](../guides/deployment.md) — chronological install
  walkthrough for an operator deploying sui-id from scratch.
- [the operator guide](../guides/operators.md) — operational reference for
  someone running sui-id day to day.
- [`docs/threat-model.md`](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) describes the threats the
  protocol surface defends against and what assumptions you may safely
  make about a properly-configured sui-id deployment.
