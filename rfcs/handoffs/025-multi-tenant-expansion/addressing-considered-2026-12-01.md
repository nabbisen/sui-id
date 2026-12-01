# How a request finds its tenant: the options, considered

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request on RFC 025's refresh, question 1: *"It is just an option.
Consider carefully. Users, workflows, request pathways. It is very important design."*
**Measured at** `4297435`. Statements about sui-id cite the line they were read from. Statements about browsers and
standards name the specification. **Where behaviour varies by product, this record says so rather than generalising.**
**Status.** **Direction decided 2026-12-01**: see the revision below. Until then it was a proposal.

## Revision, 2026-12-01: the direction authorized

**Authorized** by `@nabbisen`: *"Yes. Authorized. Proceed."*, on the direction below. It came out of four exchanges after this
record's first version, and a [survey of how identity providers design multi-tenancy](survey-identity-provider-multitenancy-2026-12-01.md).
**It supersedes §8's recommendation (host names).** §1-§7 stay as the analysis, corrected where marked.

**The principle that decided it.** `@nabbisen`: *"When choosing a trust model, it is certainly desirable to have higher
security. … However, if this makes multi-tenancy less usable for small businesses and individual developers, then it is
partially putting the cart before the horse."* Security must not cost the simple case its simplicity.

### The direction

1. **Tenants are addressed by path, by default.**
   - One host name, one certificate, and no DNS work: a small deployment adds a tenant with one command.
   - The existing deployment stays at the root, unchanged (R1).
   - New tenants live under a reserved prefix, proposed as `/tenants/{slug}`, so a tenant's paths can never collide with
     the root tenant's. Keycloak reserves `/realms/`, and PingAM refuses realm names that collide with its own routes
     (survey, *Upgrading a bare-origin issuer*).
2. **Isolation is guaranteed by sui-id on the server, never by the address.**
   - Every request resolves to one tenant, from its path, before any handler runs.
   - Sessions, codes, tokens, CSRF tokens and signed state are bound to their tenant. A credential from one tenant
     presented to another is simply not found.
   - The data is isolated by construction (RFC 025 §R6, verified).
   - Each tenant has its own issuer, discovery document, JWKS and signing keys.
3. **No tenant can ever put script or HTML on sui-id's pages.** This is the invariant that removes the serious cost of a
   shared origin: one tenant's injected script reaching another (§5).
   - sui-id already holds it: its content security policy is `script-src 'self'`
     (`crates/sui-id/src/http/security_headers.rs:66-80`).
   - It becomes a requirement. Anything a tenant configures (names, text, branding) is data, rendered escaped, never
     markup or script.
4. **A tenant's own host name is optional, and later.**
   - It is for operators who need the browser's separation, or a customer's own domain.
   - It sits **beside** the main host name, never beneath it: a tenant at a subdomain could claim its parent's passkey
     domain and set cookies for it (survey).
   - It is recorded in the ROADMAP's register of deferred decisions, not built in T.

### What path addressing requires in T

From the survey, each with its reason:
- **Both metadata locations, for every tenant.** OIDC Discovery appends `/.well-known/openid-configuration` after the
  path. RFC 8414 §3 inserts `/.well-known/oauth-authorization-server` between the host and the path, and §5 tells clients
  to try that first. So the root's RFC 8414 handler dispatches on the suffix.
- **No tenant-independent endpoint that publishes a templated issuer.** That is how Microsoft Entra's shared endpoints led
  a quarter of the multi-tenant apps Wiz scanned in 2023 to accept tokens from any tenant (survey, *BingBang*). Every
  tenant's issuer is exact, and only its own.
- **The `iss` parameter in every authorization response** (RFC 9207).
  - Many issuers on one host is exactly the case it defends: the mix-up attack.
  - sui-id adds none today (`crates/sui-id/src/http/handlers/oidc.rs:605-609` appends `code` and `state` only).
- **Cookie names that carry the tenant.**
  - A root cookie with `Path=/`, a `__Host-` cookie included, is sent to every tenant's path. A path never separates
    cookies (RFC 6265bis §4.1.2.4).
  - So a tenant's cookies are told apart by name. The server's binding (item 2) makes a wrong cookie fail safely.
- **One URL builder.**
  - Today about 70 redirects and about 70 links and forms are root-relative literals.
  - Every one of them goes through one function that knows the request's tenant.
  - A test refuses a root-relative literal in pages and handlers, so a new one cannot send a tenant's user to the root
    tenant.
- **Per tenant, under its prefix:** the federation callback and its cookie, reset and recovery links, and the TOTP label
  (it carries the issuer, path included).
- **Passkeys.** Every path tenant shares the deployment host's relying-party ID. Credentials are looked up per tenant on
  the server, so a passkey from another tenant fails safely.

### What remains, stated

**A person who belongs to two tenants on one host is offered both tenants' saved passwords and passkeys together**:
- password managers match on the domain (Bitwarden and 1Password by default);
- a passkey's relying-party ID is the host name.

It is an inconvenience, not a breach: the server refuses another tenant's credential. It is the trade Keycloak's users
accept. An operator who must avoid it gives that tenant its own host name, once that option exists (item 4).

### Corrections to this record's first version

- **"A DNS name per tenant"** (§3) did not make clear that one process and one listener serve every name. A wildcard
  record is one record, but many host names. It matches one label only, it answers for names with no tenant, and some
  organisations forbid it.
- **The example `acme.id.example.com` beneath `id.example.com`** (§1, §3) was unsafe: a subdomain tenant can claim its
  parent's passkey domain and set cookies for it.
- **"The option where the browser itself keeps tenants apart"** (§8), and the same framing in RFC 025 §R4, treated the
  browser's separation as the guarantee. Isolation is sui-id's, on the server, under any addressing (item 2). The
  browser's separation is a second layer at most.
- **§8's recommendation** weighed the browser's separation without the survey's evidence, or the people it would cost.
- **§6 rejected letting a tenant choose either form.** The direction keeps one form now (path), and adds a tenant's own host
  name later only as an option for the operators who need it (item 4). That is §6's "later, by its own RFC, once the case
  is known", applied to the host name instead of the path.

## §1: the options

| | Option | A tenant is | Its issuer |
|---|---|---|---|
| **H** | by host | a host name: `acme.id.example.com` | `https://acme.id.example.com` |
| **P** | by path | a path prefix on one host: `id.example.com/acme` | `https://id.example.com/acme` |
| **HP** | either, per tenant | whatever the operator configures | either form |
| **U** | by issuer URL | a tenant's issuer is any URL, matched by host and path prefix | any |

**U is HP generalised.** Both offer two mechanisms where one could serve, and every property below would then hold only for
the tenants configured one way. They are considered at the end (§6) and set against H and P throughout.

## §2: what is fixed, whichever is chosen

- **R1.** The default tenant keeps the issuer it has today, byte for byte. That includes an issuer with a path, if a
  deployment has one behind a proxy that strips it.
- **R2.** With one tenant, nothing changes: any host and any path reach it, as today.
- **The embedded module is unaffected.** Its host application decides how requests reach a tenant, and passes the tenant
  in the request context (A3). **Addressing is the standalone server's concern only.**

## §3: the people who meet it

### End users: the people who sign in

| What they meet | H | P |
|---|---|---|
| **The address they sign in at** | each tenant its own name, which a person can learn and check | one name, with the tenant in the path. Easy to mistype, and a look-alike path is cheap to make |
| **Password managers** | entries are keyed at least by host, so each tenant's are apart. Some managers also offer an entry across sibling subdomains of one registrable domain; behaviour varies by product | **every tenant is one origin.** A manager offers tenant A's saved password on tenant B's sign-in page, and may fill it. A person in two tenants is offered the wrong account |
| **Passkeys** | the relying-party ID is the tenant's host (`crates/sui-id-core/src/authn/webauthn.rs:53-80`). Each tenant's passkeys are its own, and an authenticator lists them under the tenant's name | **one relying-party ID for every tenant.** A person's authenticator lists every tenant's passkey under one name, and the browser offers all of them on any tenant's page |
| **Authenticator app (TOTP)** | the label carries the tenant's issuer (`crates/sui-id-core/src/authn/totp.rs:104-107`) | the label carries the issuer, path included, so tenants remain distinguishable |

### Administrators of a tenant

- **H:** the console is at their tenant's host. Its session is a cookie on that host only. An administrator of two tenants
  holds two sessions, which cannot be confused.
- **P:** the console is under `/{slug}/admin`. Its session cookie must be scoped by path, beside the default tenant's
  `Path=/` cookie of the same name. That is R3's measured conflict, and it needs a naming scheme of its own (§4).

### Relying-party developers

- **The issuer.** Under H it is a bare origin, as every sui-id issuer is today. Under P it has a path.
- **Path issuers are a known interoperability hazard.**
  - OpenID Connect Discovery 1.0 §4 places the document at the issuer **plus** `/.well-known/openid-configuration`.
  - OAuth 2.0 Authorization Server Metadata (RFC 8414 §3) **inserts** `/.well-known/oauth-authorization-server` between
    the host and the path.
  - Libraries differ in which they try, and in how strictly they compare the issuer, trailing slash included.
  - A relying party that works against a bare-origin issuer can fail against a path issuer. Under H, every tenant's issuer
    is the shape planeter already tested.
- **Separate origins.** Under H, a relying party's CORS calls to the token endpoint are per tenant origin, which is what
  CORS is built for. Today the allowed origins are one process-wide cache (`crates/sui-id-core/src/cache.rs:161,174`).
  Under either option it becomes per tenant.

### Operators

| Workflow | H | P |
|---|---|---|
| **Names and certificates** | a DNS name per tenant. A wildcard name covers all; a wildcard certificate needs the ACME DNS-01 challenge, or one certificate per name | one name, one certificate |
| **A reverse proxy** | it must pass the original `Host`. Some proxies do not by default: nginx sends the upstream's name unless told `proxy_set_header Host $host`. sui-id must accept `X-Forwarded-Host` from `server.trusted_proxies` only, as it already does for `X-Forwarded-For` (`crates/sui-id/src/http/handlers.rs:360-410`) | proxies preserve the path by default |
| **Development on one machine** | `*.localhost` resolves to loopback (RFC 6761 §6.3), and major browsers treat it as a secure context. **sui-id would have to accept it**: today its passkey check allows plain HTTP only on exactly `localhost`, `127.0.0.1` and `::1` (`webauthn.rs:59-66`). Safari's treatment of `*.localhost` is not established here, and would be measured | `localhost:8801/acme` works today |
| **A tenant's own domain** (a SaaS customer's `id.customer.com`) | natural: the tenant's host is theirs, by a DNS alias | **impossible**: the tenant is a path on the operator's name |
| **Creating a tenant** | name the host, make DNS and the certificate reach it, then create it | choose a slug |
| **Health checks and metrics** | deployment endpoints (`/healthz`, `/metrics`, static files) must answer on any host, because load balancers probe by address. They are listed, and every other route is per tenant | trivial: they stay at the root |

## §4: the request pathways

| Pathway | H | P |
|---|---|---|
| **Routing** | the router stays flat, as today (`crates/sui-id/src/http/router.rs`, no `.nest`). A layer resolves the tenant from the host before any route runs | every tenant route moves under `/{slug}`: about 70 root-relative redirects in `crates/sui-id/src` and about 70 root-relative links and forms in `crates/sui-id-web/src` change, and the issuer-built URLs too. **Today an issuer with a path does not work without a proxy that strips it**, because the routes sit at the root |
| **Browser flows** (authorize, sign-in, MFA, consent, account choice, sign-out) | same-origin per tenant, unchanged | every cookie's path becomes per tenant: `sui_id_consent` (`Path=/oauth2/consent`), `sui_id_select_account`, the federation cookies, and the session cookie that conflicts with the default tenant's |
| **Sign-out** | `/oauth2/logout` reads the session by looping over the `Cookie` header (`crates/sui-id/src/http/handlers/oidc.rs:1154-1167`). Under H only one tenant's cookie arrives | two same-named cookies arrive, and the loop takes the first. **R3's conflict** |
| **Back channel** (token, introspection, revocation, userinfo, JWKS) | per tenant host, from that tenant's discovery document | per path, from that tenant's document |
| **Federation callbacks** | each tenant registers `https://{its host}/auth/federated/callback` with its provider. Today the URL is built from the one issuer (`crates/sui-id/src/http/handlers/federation.rs:548-551`) | `…/{slug}/auth/federated/callback`; the federation cookie's path (`/auth/federated`) must follow |
| **Links in emails** | built from the tenant's issuer, as today from the one issuer (`crates/sui-id-core/src/account/forgot_password.rs:216-218`; `recovery_link.rs:60-65`) | the same, path included |
| **The command line** | per-tenant commands take `--tenant`. Omitted, they mean the default tenant (R2) | the same |

## §5: security, by the browser's own boundaries

- **The blast radius of a web flaw.** The browser's isolation unit is the origin.
  - Under H, a script injected through one tenant's data runs in that tenant's origin only.
  - **Under P, every tenant is one origin.** An injected script on tenant A's page can send requests to tenant B's paths,
    and the browser attaches B's cookies, because a cookie's path is not a security boundary: RFC 6265 §4.1.2.4 says the `Path` attribute *"cannot be relied upon for security"*.
  - The content security policy is `'self'` (`crates/sui-id/src/http/security_headers.rs:66`), which under P means every
    tenant.
- **Cookie tossing.** Under H, another application on a sibling host of the same parent domain could set a cookie for the
  parent domain, and it would reach sui-id.
  - **Mitigation:** the `__Host-` cookie prefix (RFC 6265bis), which forbids `Domain` and requires `Secure` and `Path=/`.
    sui-id uses no prefix today.
  - It needs `Secure`. So where `server.cookie_secure` is off, as in local development, the cookies keep today's names.
- **The `Host` header becomes input.**
  - It is matched exactly, lowercased, port included, against the tenants' own hosts.
  - `X-Forwarded-Host` is honoured only from trusted proxies.
  - An unmatched host gets the same 404 as an unknown path, so no tenant's existence is revealed (RFC 025 P5).
  - Today nothing reads `Host` (measured), so this is new input to validate. It is small and in one place.

## §6: either, or any URL (HP, U)

- **What they buy:** an operator who cannot have more than one name could still run tenants.
- **What they cost:**
  - **two mechanisms, each with its own cookie scheme, passkey behaviour and tests**, and every guarantee in §3 and §5
    true only for the tenants configured by host;
  - an operator would have to know which tenants have which properties. That is the kind of understanding the second half
    of the philosophy says users should not need.
- **If one name is a real constraint for a real deployment, it is better met later**, by its own RFC, once the case is
  known, than designed in now for a case no one has.

## §7: the comparison against the philosophy

| | H | P |
|---|---|---|
| **Clean** | one mechanism; the router unchanged; cookies unchanged | a prefix through every route, link and cookie |
| **Safe and secure** | the browser separates tenants' cookies, passkeys, storage and scripts | one origin for all tenants; a path is not a security boundary |
| **Robust** | R3 holds by construction | R3 needs a naming scheme that every reader must follow |
| **Sophisticated** | uses the platform's own boundary | builds a boundary the platform does not enforce |
| **Users not misled** | each tenant has its own name, its own passkeys, its own saved passwords | one name; password managers and authenticators mix tenants |
| **What it asks of operators** | DNS, a certificate covering the names, and a proxy that passes `Host` | nothing new |

## §8: the first recommendation, superseded

> **Superseded 2026-12-01** by the revision at the head of this record. Kept as it was written.


**H, by host.** It is the option where the browser itself keeps tenants apart, and where people meet the fewest surprises.
Its cost falls on operators, once per tenant, and it is stated: names, a certificate, a proxy passing `Host`.

**What would change the recommendation.** A deployment that wants tenancy but can have only one name. That case is real for
some hosting arrangements. Nothing known today has it. If one arrives, it is its own RFC (§6). It is recorded in the
ROADMAP's register of deferred decisions, with that trigger.

**What H requires in T**, so that its costs are met and not left to discovery:
1. the tenant layer resolves by host, lowercased, port included, honouring `X-Forwarded-Host` only from trusted proxies;
2. deployment endpoints (health, metrics, static files) answer on any host. Every other route is per tenant, and a
   contract file lists the deployment endpoints;
3. cookies take the `__Host-` prefix where `cookie_secure` is on;
4. `*.localhost` is accepted where plain `localhost` is today, for passkeys and development;
5. the operator guide covers a proxy passing `Host`, a wildcard certificate, and the 404 an unmatched host gets;
6. **`sui-id tenant create` checks that its host reaches this sui-id before creating the tenant**, so that a DNS or proxy
   mistake is found then, not by the tenant's first user.
