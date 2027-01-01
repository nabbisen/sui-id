# RFC 025 — Multi-Tenant Expansion Path: Detailed Design

**Status.** Accepted
**Accepted on.** 2026-12-01
**Approved by.** `@nabbisen`, 2026-12-01: *"Accepted with you recommendation."*, on the refreshed RFC and its four answered
questions (§R7). **It does not grant cycle T's freeze exception** (the three-themes plan, §6, decision 3): nothing here is
built until that is granted.
**Scheduled.** **The freeze no longer holds it back** (`@nabbisen`, 2027-01-01: *"Authorized."*): [the plan](../handoffs/009-sql-backends/completion-schedule-2027-01-01.md) gives it `0.107.0` for the database, and `0.114.0` and `0.115.0`. Each release starts when its design is accepted. Where this RFC says that the exception is not granted, this line governs.
**Security review.** Required. It decides how tenants are isolated from one another.
**Independent design review.** [Design review record, 2026-12-01](../handoffs/025-multi-tenant-expansion/design-review-2026-12-01.md). By `@nabbisen`, who did not author the refresh.
**Refreshed.** 2026-12-01, against the code as built (`fc7ebd8`); see *Refresh* below. **Where the refresh and the original
text disagree, the refresh governs.**
**Direction.** `@nabbisen`, 2026-11-28: *"Yes. Multi-tenancy is required."* That makes tenancy required. It was not
this RFC's acceptance, which followed on 2026-12-01 (above). Nothing here may be built until cycle T's own freeze exception is
granted ([three-themes plan](../handoffs/009-sql-backends/three-themes-plan-2026-11-28.md), §6, decision 3).
**Was.** Proposed (longer-term, no scheduled delivery).
**Priority.** Required (direction, 2026-11-28). It is built as cycle T of the three-themes plan, after cycle S, once T's
freeze exception is granted. **Was:** Low. Detailed-design RFC for an expansion that is
realistically in scope but is not in a release queue. Its purpose is not
to schedule the work but to ensure that *if* the work happens, the design
is settled enough that an implementer is not building it from scratch, and
that present-day decisions (RFC 022's single-realm scope statement,
current schema choices) are made with full knowledge of the path forward.
A schedule requires explicit owner direction.
**Tracks.** v0.29.5 data-model review-2 §3, §4, §6 (case B). Supersedes
[RFC 007 (Multi-tenancy)](../archive/007-multi-tenancy.md), which had the
topic but not the detail.
**Touches.** Substantial. Schema changes propagate to nearly every table;
routing changes affect the issuer URL space; admin authorisation gains a
dimension (global admin vs tenant admin); audit logging gains tenant
scope; setup flow gains a "create first tenant" step.

## Refresh against the code as built (2026-12-01)

This is A1 of the [three-themes plan](../handoffs/009-sql-backends/three-themes-plan-2026-11-28.md). It refreshes this RFC
against the code as built, carries the plan's requirements **R1–R5** (its §7), and puts four questions (§R7).
**Measured at** `fc7ebd8`. Every statement about the code cites the line it was read from.

### §R1: why the original text is not enough any more

It was written at v0.29.5. Since then:
- the audit row commits with its effect (RFC 094);
- the master key has a sentinel and a rotation protocol (RFC 100);
- federation (RFC 096) and directory users (RFC 005) have shipped;
- signing keys derive their state from their age (RFC 152 D5);
- an embedding contract exists (RFC 119);
- RFC 009 is accepted, with a store boundary still to be designed.

**Four of its statements are now false, and one of its recommendations contradicts a requirement:**
1. **§3:** *"RPs never see `username`"*. Userinfo returns it as `preferred_username`, under `profile` since `0.96.0`
   (`crates/sui-id/src/http/handlers/oidc.rs:1082`). This is the same false premise RFC 150 carried, corrected there on
   2026-12-01.
2. **§5:** *"`UNIQUE (tenant_id, is_active) WHERE is_active = 1`"*. There is no `is_active` any more. Migration `0058`
   dropped it, and the signer is chosen by age (`crates/sui-id-store/src/repos/signing_keys.rs:22`, `:43-54`).
3. **§2:** `audit_log` is listed as one of three tenant-bearing tables, and everything else inherits through a foreign key.
   **Measured: 14 of the 31 tables have no foreign key to `users` or `clients` at all** (§R2). They cannot inherit
   anything.
4. **§2's background:** `server_settings(id = 'singleton')`. Its key is `CHECK (id = 'singleton')` (`0016_i18n.sql:41`),
   and it is one of four singletons, not two (§R2).
5. **§8 recommends a both-issuer transition**, which makes every relying party of every existing deployment change its
   configuration. **Requirement R1 forbids that**: upgrading into tenancy changes nothing a relying party sees.

### §R2: what exists, measured

**Everything is one per deployment.**

| What | Measured |
|---|---|
| Issuer | one string in the configuration file, `server.issuer` (`crates/sui-id/src/runtime/config.rs:39-40`), read through `AppState::issuer()` (`crates/sui-id/src/runtime/state.rs:115-117`). It is not stored in the database |
| Where the issuer reaches | the discovery document, every token's `iss`, reset and recovery links, the federation `redirect_uri`, **the passkey relying-party ID (the issuer's host)**, and the TOTP label (`crates/sui-id-core/src/authn/webauthn.rs:53-80`; `crates/sui-id-core/src/authn/totp.rs:104-107`) |
| A request's host | **never read**: no code reads `Host` or `X-Forwarded-Host`. The router is flat, with every route at the root (`crates/sui-id/src/http/router.rs`) |
| Cookies | every one is set without a `Domain`, so **each is bound to the exact host that set it**. The session cookie has `Path=/` (`crates/sui-id/src/http/handlers.rs:98-105`) |
| Master key | one: `SUI_ID_MASTER_KEY` or one key file. One sentinel row, one rotation row (`0052`, `0053`) |
| Signing keys | one table, no partition. One JWKS of every row; one signer (`crates/sui-id-core/src/oidc/jwks.rs:30-48`) |
| Audit chain | **one head**: each append reads the newest row of the whole table (`crates/sui-id-store/src/repos/audit.rs:267`) |
| Rate limits | process memory, keyed by IP (or a claimed `client_id`), seven limiters with fixed limits (`crates/sui-id/src/runtime/ratelimit.rs:126-148`) |
| Lockout | on the user's row (`users.failed_login_count`, `locked_until`) |
| Federation providers, directories | the configuration file (`[[federation_providers]]`, `[[user_sources]]`), reconciled into a table or held in memory at start |
| Settings | four singletons: `server_settings`, `smtp_config`, `master_key_sentinel`, `master_key_rotation`; plus `sui_meta` (`initialized`, the schema version) |

**The schema**: 31 tables, plus SQLite's own `sqlite_sequence`.
- **`users` and `clients` are the roots.**
- **15 tables reach them through a foreign key**: credentials, codes, sessions, refresh tokens, both consent tables,
  second factors, passkeys, pending ceremonies, reset tokens, revoked tokens, federation links and federated MFA. Two of
  those keys are nullable (`webauthn_pending.user_id`, and `revoked_access_tokens`' two).
- **14 have no foreign key to either**: `sui_meta`, `signing_keys`, `audit_log`, `smtp_config`, `server_settings`,
  `email_outbox`, `pending_settings_change`, `scope_definition`, `client_registration_token`, `federation_provider`,
  `forgot_password_requests`, `federation_login_attempt`, and the two master-key tables.
- **Unique across the whole deployment today:** `users.username`, `users.email_normalized`, `(users.source,
  external_stable_id)`, `scope_definition.name`, `federation_provider.slug`. `users.user_uuid`, `clients.id`,
  `user_webauthn_credentials.credential_id` and `client_registration_token.token_hash` are unique too, but they are random.

**The store is already the only path to the data.**
- Outside `sui-id-store`, production code runs one SQL statement: the health check's `SELECT 1`
  (`crates/sui-id/src/http/handlers/index.rs:29-30`).
- No other crate depends on `rusqlite` except as a test dependency.
- So a tenant scope required at the store's interface covers every path to the data. That is A2's job.

### §R3: the requirements, restated

From the plan's §7, proposed there and put to `@nabbisen` with this refresh:
- **R1. Upgrading into tenancy changes nothing a relying party sees.** The existing deployment becomes the default tenant,
  keeping its issuer byte for byte, and its keys, `sub` values and endpoints.
- **R2. A single-tenant deployment shows nothing of tenancy.** No tenant in its URLs, console, command line,
  configuration or guide, until a second tenant is created. Creating one changes nothing for the first.
- **R3. A request's tenant is never decided by the order a browser sends cookies in.** This was measured as a conflict in
  the original design (the plan's §7). §R4 resolves it.
- **R4. Each kind of isolation is stated as it is delivered**: data, signing keys, audit chain, rate limits, data at rest.
- **R5. Isolation by construction**, wherever every Supported engine can provide it.
- **R6. Isolation is enforced by sui-id on the server, for every request, independent of how tenants are addressed.** The
  browser's boundaries are a second layer, never relied on. Added 2026-12-01.
- **R7. No tenant can put script or HTML on sui-id's pages.** Anything a tenant configures is data, rendered escaped. Added
  2026-12-01.
- **R8. Security must not cost the simple case its simplicity.** A small deployment gets tenants without DNS work, and
  anything stronger is an option, not a precondition. Added 2026-12-01, from `@nabbisen`'s principle (§R4).

### §R4: how a request finds its tenant: by path, by default (question 1, decided 2026-12-01)

**Decided** by `@nabbisen`: *"Yes. Authorized. Proceed."*, on the direction in
[the addressing analysis](../handoffs/025-multi-tenant-expansion/addressing-considered-2026-12-01.md) (its revision). The
evidence is a [survey of 25 identity-provider designs](../handoffs/025-multi-tenant-expansion/survey-identity-provider-multitenancy-2026-12-01.md).
**This refresh first proposed tenants by host name.** That proposal, and the corrections to it, are kept in the analysis.

**The principle.** `@nabbisen`: *"if this makes multi-tenancy less usable for small businesses and individual developers,
then it is partially putting the cart before the horse."* That became R8.

**The design:**
1. **A tenant is a path under a reserved prefix**, proposed as `/tenants/{slug}`.
   - Its issuer is `https://{host}/tenants/{slug}`.
   - The default tenant stays at the root with today's issuer, byte for byte (R1).
   - One host name and one certificate serve every tenant.
2. **The tenant is resolved from the path, before any handler runs.** Every credential and every row is bound to it on the
   server (R6, §R6).
3. **R7 holds:** no tenant can put script or HTML on sui-id's pages. The content security policy stays `script-src 'self'`.
4. **Per tenant:**
   - its own discovery document, served at both the OIDC location (appended) and the RFC 8414 location (inserted);
   - its own JWKS and signing keys;
   - no tenant-independent endpoint that publishes a templated issuer;
   - `iss` in every authorization response (RFC 9207);
   - cookie names that carry the tenant;
   - links, redirects, federation callbacks and email links built by one tenant-aware function.
5. **A tenant's own host name is an option for later**, beside the main host name and never beneath it. It is recorded in
   the ROADMAP's register of deferred decisions.

**What remains, stated.** A person who belongs to two tenants on one host is offered both tenants' saved passwords and
passkeys together. The server refuses the other tenant's credential, so it is an inconvenience, not a breach. An operator
who must avoid it waits for item 5.

### §R5: what is per tenant, and what stays per deployment

| Per tenant | Per deployment |
|---|---|
| users, credentials, sessions, second factors, passkeys, recovery and reset tokens | the master key, its sentinel and rotation (question 3) |
| apps (clients), codes, tokens, consents, registration tokens | `sui_meta`: the schema version; initialized becomes per tenant |
| **signing keys**, their JWKS, their signer and their rotation | the configuration file's process settings: listen address, logging, metrics |
| **an audit chain each**, plus one deployment chain for tenant lifecycle events | the tenant list itself |
| settings (`server_settings`) and SMTP (`smtp_config`), as the original's open question 3 asked | the process-memory caches, keyed by tenant |
| scope definitions, federation providers, directories | — |

- **Uniqueness becomes per tenant** for `username`, `email_normalized`, `(source, external_stable_id)`, scope names and
  federation provider slugs. Two tenants may each have `alice`.
- **The random identifiers stay globally unique**: user IDs (and so `sub`), client IDs, passkey handles and credential IDs.
- **Lockout is already per user row**, so it is per tenant once users are.
- **Rate limits:**
  - keyed by tenant and address;
  - **plus a deployment-wide ceiling per address**, so that one address cannot take a full budget from every tenant.
- **Federation and directory configuration:** each `[[federation_providers]]` and `[[user_sources]]` block may name its
  tenant. Without the name, it belongs to the default tenant (R2).
- **The audit chain:**
  - one head per tenant, so that one tenant's volume cannot be inferred from another's sequence;
  - and the deployment's own chain;
  - each head serialised on its own (RFC 009 §2, row 2).

### §R6: isolation by construction (R5), and what is claimed when (R4)

- **Every table that holds a tenant's data carries `tenant_id`**, including the 15 that reach `users` or `clients` today.
  This replaces the original's *"inherit through the foreign key"*.
  - **Each foreign key includes the tenant**, against a `UNIQUE (tenant_id, id)` on its parent. So the database itself
    refuses a row that points at another tenant's user, app or provider.
  - SQLite and PostgreSQL both enforce composite foreign keys, so R5 holds on every engine RFC 009 plans.
  - **The cost:** a column and an index on each such table, and a rebuild of the tables whose inline `UNIQUE` becomes per
    tenant (`users`, `federation_provider`). That migration carries the generated constraint proof the plan requires
    (C1).
- **Question 4** asks whether to pay that cost, or to keep the original's inheritance.
- **What is claimed, and when** (the plan's C2):
  - stage 1 (cycle S) claims only that **every store operation requires a tenant scope, by type**;
  - tenancy (cycle T) claims isolation, **proved per operation with two tenants**, over a list generated from the
    operations themselves;
  - **no page, guide or message calls the tenants isolated at rest** while the master key is shared (R4, question 3).

### §R7: the deployment's administration, and the four questions

**Proposed: in cycle T, tenants are created, suspended and removed from the command line only**, by whoever holds the
configuration and the key: `sui-id tenant create --slug … --name …`, as `sui-id setup` creates the first administrator
today.
- Each tenant then has its own administrators, who are users of that tenant with the admin role. That is today's model,
  once per tenant.
- **So T adds no global administrator, no `_global` routes and no "assume a tenant" flow.**
  - The original's §4, P4 and §7, and most of its open question 6, are deferred, not designed now.
  - A web console for the deployment is a later RFC, if one is wanted.
- **R2 holds trivially:** a deployment that never runs `sui-id tenant create` never sees tenancy.
- **Open question 6's remaining parts, answered for T:**
  - **Which tenant am I acting in?** With more than one tenant, every console page names its tenant beside the product
    name. With one, nothing is shown.
  - **A rejected cross-tenant request** is the same 404 as an unknown path. A suspended tenant answers 503, as P5 says.
  - **Setup** is unchanged: it sets up the default tenant. Tenant creation sets up each further tenant's first
    administrator, as `setup` does.

**The questions for `@nabbisen`:**
1. **How a request finds its tenant**: by host, as this refresh first proposed, or by path as originally written? *(Decided
   below: by path, by default. §R4 now states it.)*
2. **The deployment's administration in T: the command line only** (§R7, proposed), or a web console for the
   deployment as the original's §4 designs?
3. **One master key per deployment in T**, with tenants never described as isolated at rest (proposed), or per-tenant
   master keys in T? Per-tenant keys multiply RFC 100's custody and rotation by the number of tenants. **Proposed: they
   become their own RFC, after T.**
4. **`tenant_id` on every tenant table, with tenant-inclusive foreign keys** (§R6, proposed), or the original's
   inheritance through foreign keys?

**Answered 2026-12-01** by `@nabbisen`, question by question:
1. *"It is just an option. Consider carefully. Users, workflows, request pathways. It is very important design."* Considered
   in [`addressing-considered-2026-12-01.md`](../handoffs/025-multi-tenant-expansion/addressing-considered-2026-12-01.md), with
   a survey. **Decided 2026-12-01**: tenants by path by default, with a tenant's own host name as a later option
   (*"Yes. Authorized. Proceed."*). §R4 states the design.
2. *"Accepted. However, the future plan should be recorded and controlled."* Recorded in the ROADMAP's register,
   *Deferred by decision*, with its trigger, its carrier and its control. The control is T's contract of deployment-level
   routes, and a test that refuses any other route not scoped to a tenant.
3. *"Almost accepted. However, consider in terms of thread modeling and also long-term management life cycle."* Considered
   in [`master-key-threats-and-lifecycle-2026-12-01.md`](../handoffs/025-multi-tenant-expansion/master-key-threats-and-lifecycle-2026-12-01.md),
   with five measures for T. **Accepted 2026-12-01**: *"Measurement first. Understood and accepted."* One master key per
   deployment in T, with the five measures. Each measure is measured before it is built: for example, rotation's length
   with many tenants, and the cost of recording the key and format in every sealed value.
4. *"Accepted. However, verify the design carefully."* Verified on a prototype in
   [`isolation-by-construction-verified-2026-12-01.md`](../handoffs/025-multi-tenant-expansion/isolation-by-construction-verified-2026-12-01.md).
   **Two rules were added**:
   - an optional reference carries its own tenant column, checked equal to the row's;
   - `tenant_id` never changes, guarded in the database. The guards are generated from the list of tenant tables.

### §R8: what this refresh does not decide

- **A2**: stage 1's interface, re-specified with this scope. A2 proposes how the tenant scope is carried by type.
- **A4**: the driver prototype. It decides whether a transaction body may be asynchronous, and so the interface's shape.
- **Multi-instance** (RFC 009 §7.1). A SaaS deployment with many tenants makes more than one process on one PostgreSQL
  more likely wanted. It is decided with RFC 009's PostgreSQL stages, not here.
- **The embeddable module.** A3, the store-boundary RFC, carries the tenant in its request context, so an embedded
  sui-id and a standalone one take the same path.

## The original text (2026-07), kept for its reasoning

## Summary

sui-id is single-realm by design and by RFC 022. There is a real,
articulated demand profile for a multi-tenant shape — small/medium SaaS
deployments that want an isolated IdP per customer without running N
processes, where Keycloak is too much machinery and Auth0 is too much SaaS
dependency.

This RFC describes what that expansion looks like inside sui-id's design
philosophy. It is a *detailed design*, not a schedule. Its job is to keep
the design on paper so that present-day decisions can account for the
eventual shape, so that RFC 022 can reference a real expansion path, and
so that an implementer reads one RFC instead of designing from scratch. If
the owner later decides not to pursue multi-tenancy, this RFC moves to
`archive/` with status `Withdrawn`.

## Motivation

A half-detailed multi-tenancy RFC invites premature compromise — a future
PR adds `tenant_id TEXT NULL DEFAULT 'default'` to `users` and calls it
tenancy, which is worse than no tenancy because it breaks invariants
without delivering isolation. Carrying enough detail (schema, routing,
admin authorisation, migration) lets a reader see the full shape and tell
when a partial change is moving toward it or away from it. The motivation
is therefore as much *defensive* (prevent piecemeal tenancy) as it is
forward-looking.

## Background: what's there today

The single-realm shape (RFC 022):

```
users(id, username, email, ...)              -- flat
clients(id, name, redirect_uris, ...)        -- flat
sessions(user_id, ...)
refresh_tokens(user_id, client_id, ...)
audit_log(actor, target, ...)                -- flat
server_settings(id = 'singleton', ...)       -- one config
smtp_config(id = 'singleton', ...)           -- one config
```

One issuer URL (the deployment URL), one JWKS, one admin role.

## Target code areas

- **Schema** — a `tenants` table; `tenant_id` on tenant-bearing tables
  (`users`, `clients`, `audit_log`); singleton config tables become
  per-tenant (`tenant_settings`) plus a new `global_settings` singleton;
  `signing_keys.tenant_id`; admin-role columns
  (`is_global_admin`, `is_tenant_admin`) replacing `is_admin`.
- **Routing** — slug-extraction middleware; tenant-prefixed URL space;
  `_global` reserved scope for global-admin routes.
- **`sui-id-core`** — tenant-scoped authorize/token/userinfo; per-tenant
  signing-key resolution; global-admin "assume tenant" flow.
- **`sui-id` handlers** — tenant admin pages under `/{slug}/admin/*`;
  global admin pages under `/_global/admin/*`; tenant CRUD.
- **Setup** — two-stage bootstrap (deployment, then first tenant).
- **Migration** — the single-realm → multi-tenant one-shot upgrade.

## Security properties / invariants

The fundamental concern is **cross-tenant data access**.

- **P1 (slug is strictly validated).** The routing middleware rejects any
  slug not matching `^[a-z0-9](-?[a-z0-9])*$`. A traversal slug like
  `../other` 404s before reaching tenant logic.
- **P2 (token confusion prevented).** A token issued for tenant A sent to
  a tenant B endpoint is rejected — per-tenant JWKS (design §5 option A)
  plus per-endpoint `iss`-claim verification.
- **P3 (cookie/CSRF tenant scoping).** Session cookies are tenant-scoped
  by path (`Path=/{slug}/`); the cookie name does not encode the tenant.
  CSRF tokens are session-bound and therefore tenant-bound.
- **P4 (global-admin assumption is audited).** A global admin has no
  tenant-data access without explicitly *assuming* a tenant; the
  assumption is logged, and the global-admin account is high-value
  (recommend mandatory MFA via global settings).
- **P5 (suspended tenant is privacy-preserving).** A suspended tenant
  returns 503 uniformly (indistinguishable from a real outage); a
  nonexistent slug returns 404 — neither leaks tenant existence by
  differential response.
- **P6 (tenant-creation race is DB-enforced).** Slug uniqueness is the
  unique index on `tenants.slug`; simultaneous creations on the same slug —
  one wins, one errors — with no reliance on application-layer
  serialisation.

## Non-goals

Explicitly deferred to subsequent RFCs even if multi-tenant ships:

- **Organisation hierarchies** (departments/business units within a
  tenant) — a separate model; tenants are flat here.
- **Group / role / permission systems** — the only roles are
  `is_tenant_admin` and `is_global_admin`; per-resource permissions are
  out of scope.
- **Custom claims / arbitrary user attributes** — userinfo stays minimal;
  per-tenant claim mapping is a follow-up.
- **Tenant marketplace / self-service tenant signup** — tenant creation is
  admin-only.
- **Cross-tenant federation** — a user in tenant A cannot log into a
  client in tenant B; inter-tenant federation would be its own design.

## Proposed design

Every section below specifies mechanism. **None specifies the
operator-facing or developer-facing surface** — what an admin sees and
understands in §4, §6 and §7, and what a rejected cross-tenant request
*tells* its caller as distinct from what P2 makes it *do*. That half of
the design is absent, not deferred by choice; see open question 6.

### §1 The `tenants` table

```sql
CREATE TABLE tenants (
    id TEXT PRIMARY KEY,             -- ulid or uuid
    slug TEXT NOT NULL UNIQUE,       -- url-safe, e.g. "acme"
    name TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
```

`slug` matches `^[a-z0-9](-?[a-z0-9])*$`, length 2..64, immutable after
creation (changing it would break already-issued issuer URLs). A reserved
slug `_global` represents "not bound to a tenant" (§4).

### §2 `tenant_id` propagation

**Single-source-of-truth principle.** A row that already joins to a
tenant-bearing table via FK does *not* also carry its own `tenant_id` —
this avoids tenant-id drift. **Tenant-bearing tables** (carry their own
`tenant_id`): `users`, `clients`, `audit_log`. Everything else
(`sessions`, `refresh_tokens`, `user_totp`, `user_webauthn_credentials`,
`password_reset_tokens`, `revoked_access_tokens`, consents) inherits
through FK. `audit_log` carries its own because audit rows need tenant
scope at write time even when actor/target no longer exist.

Singleton config becomes per-tenant:

```sql
CREATE TABLE tenant_settings (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    default_lang TEXT,
    hibp_mode TEXT NOT NULL,
    idle_session_timeout_secs INTEGER NOT NULL,
    max_concurrent_sessions INTEGER
    -- ...
);
```

A new `global_settings` singleton holds deployment-wide settings (cookie
prefix, listen address, feature flags, global-admin bootstrap state).

### §3 Login-identifier scoping

`username` and `email` are unique *within a tenant*: `(tenant_id,
username)` and `(tenant_id, email_normalized)` are the unique keys. Two
tenants can both have "alice". The OIDC `sub` is the user's row id
(opaque, globally unique); RPs never see `username`. The login form is
*always* tenant-scoped (`/{slug}/login`) — no tenant-selector dropdown,
which would enable tenant enumeration.

### §4 Admin scoping

Two roles, neither sharing a column:

- **Global admin** (`is_global_admin=1`, `tenant_id=_global`) — creates /
  suspends / deletes tenants, manages global settings. No direct
  tenant-data access without *assuming* a tenant.
- **Tenant admin** (`is_tenant_admin=1`, `tenant_id=<real tenant>`) —
  manages users / clients / settings within their tenant only.

A CHECK constraint forbids being both. A global admin *assumes* a tenant
via a session with `assumed_tenant_id`; the assumption is audited (P4).
`/{slug}/login` authenticates a tenant user; `/_global/login`
authenticates a global admin (reachable only by direct URL, bootstrapped
in setup).

### §5 Issuer / discovery / JWKS per tenant

Issuer `https://{host}/{slug}/`; discovery
`/{slug}/.well-known/openid-configuration`; JWKS
`/{slug}/.well-known/jwks.json`. **Per-tenant signing keys (recommended
option A)** over shared keys: isolation is the point of tenancy, RFC 021's
single-active invariant becomes per-tenant
(`UNIQUE (tenant_id, is_active) WHERE is_active = 1`), and rotation runs
per-tenant. A signing-key compromise then affects only one tenant.

### §6 Routing layer

Every URL gains a tenant prefix except truly global ones:

```
/{slug}/.well-known/openid-configuration   /{slug}/oauth2/authorize
/{slug}/oauth2/token                       /{slug}/oauth2/userinfo
/{slug}/admin/login   (tenant admin)       /_global/admin/login (global)
/{slug}/admin/users                        /_global/admin/tenants
/{slug}/me/security                        /setup (one-shot global)
```

Slug-extraction middleware validates against `tenants` (P1). Unknown slug
→ 404; suspended → 503 (P5).

### §7 Setup flow

Two stages: **bootstrap** (once per deployment — creates the `_global`
reserved tenant, the first global admin, `global_settings`, the master
key, global signing keys) and **tenant creation** (a global admin creates
the first real tenant via `/_global/admin/tenants`, which generates that
tenant's signing keys and first admin). The wizard is for the
*deployment*; tenants come after, matching RFC 012's one-shot-bootstrap
contract.

### §8 Migration (single-realm → multi-tenant)

A one-shot upgrade that creates one default tenant containing everything:
add `tenants`, insert the default tenant, add and backfill `tenant_id`
columns, copy singleton config into `tenant_settings`, promote the
existing admin (`is_tenant_admin = is_admin`, then drop `is_admin`), and
keep existing URLs working via redirects.

**The issuer-URL transition is the hard part** (RPs cache `iss`). Three
options: hard-cut (re-register; brutal); both-issuer transition (sign with
the new issuer, accept old issuers on verify endpoints for one release —
recommended); no-URL-change for the default tenant (backwards-compatible
at the cost of a routing special-case). Recommend **both-issuer, one-
version transition**, documented in the release notes.

### §9 Audit-log scoping

`audit_log` gets `tenant_id`. A tenant admin sees only their tenant's
rows; a global admin sees all with a tenant filter. The hash chain is
**per-tenant** (strong isolation — a tenant admin cannot infer another
tenant's audit volume by side channel), plus a separate `_global` chain
for global-admin and tenant-lifecycle events.

### §10 Rate limiting and lockout

Per-tenant: the rate-limit key derivation includes `tenant_id`. A lockout
of "alice" in one tenant does not lock out "alice" in another.

## Data model impact

Substantial. New `tenants` table; `tenant_id` on `users`, `clients`,
`audit_log`, `signing_keys`; singleton config replaced by
`tenant_settings` + `global_settings`; admin-role columns replaced. The
single-source-of-truth principle (§2) keeps FK-reachable tenancy off most
tables. This is a major-version migration, not a 0.x.y patch — one-shot at
a major boundary, no hard data loss, soft changes (issuer URLs, RP token
refresh) documented in upgrade notes.

## API impact

Every OIDC and admin endpoint gains a tenant prefix; new global-admin
endpoints under `/_global/`; per-tenant discovery/JWKS. The issuer URL in
issued tokens changes (handled by the both-issuer transition, §8). Setup
becomes two-stage.

## Testing strategy

- **Per-tenant isolation** — e2e: tenant A admin cannot read tenant B
  users.
- **Routing** — 404 on bogus slug (P1), 503 on suspended tenant (P5), 200
  on active.
- **Per-tenant signing-key isolation** — a tenant A token does not verify
  against tenant B JWKS (P2).
- **Login-identifier scoping** — same username legal in two tenants;
  cross-tenant login fails with `invalid_grant`.
- **Migration regression** — an upgraded single-realm DB produces correct
  multi-tenant invariants.
- **Global-admin assumption** — assumption is logged, scope limited (P4).

## Migration strategy

One-shot, at a major-version boundary, behind a documented upgrade
workflow with backup-before-upgrade discipline. The both-issuer transition
window (§8) gives RPs one release to re-issue tokens via refresh. No hard
data loss; soft changes are documented. Forward-only; no automated
downgrade.

## Rollout plan

This is a single major-version feature, not an incremental series. It is
not scheduled. A schedule forms only when (a) a real deployment surfaces a
need that "one process per tenant" cannot meet, or (b) the owner judges
the design stable enough in `proposed/` to begin. Until then the RFC's
role is to inform other RFCs and to prevent piecemeal tenancy. No version
designation without owner direction and soak.

## Risks and mitigations

- *Risk:* cross-tenant data access (the core concern). *Mitigation:*
  P1–P3 — strict slug validation, per-tenant JWKS + `iss` verification,
  path-scoped cookies/CSRF.
- *Risk:* global-admin over-reach. *Mitigation:* P4 — no tenant access
  without audited assumption; mandatory MFA recommended.
- *Risk:* tenant-existence leakage. *Mitigation:* P5 — uniform 503 for
  suspended, 404 for unknown.
- *Risk:* piecemeal tenancy sneaking in. *Mitigation:* this RFC's detail
  lets reviewers reject partial changes that break invariants without
  delivering isolation.
- *Risk:* issuer-URL transition breaks RPs. *Mitigation:* §8 both-issuer
  one-version window, documented.

## Acceptance criteria

- A tenant admin can never read another tenant's data through any path.
- Tokens issued for one tenant do not verify or introspect against
  another.
- Unknown slug → 404; suspended tenant → 503; both privacy-preserving.
- Global-admin tenant access requires an audited assumption.
- The single-realm → multi-tenant migration produces correct invariants
  with no hard data loss.
- Per-tenant signing keys, audit chains, and rate-limit/lockout scoping
  hold.
- 0 warnings; full suite green; all CI gates hold.

## Open questions

Questions 6 and 7 were written by the architect on 2026-10-14 and accepted
by `@nabbisen` the same day, in his word: *"Both accepted."* The architect
wrote both the finding and the record, so this is not an independent
review; `@nabbisen` is the approver, which is what RFC 000 requires when no
independent role exists. What was accepted is the **record** — that these
two questions are open and belong here. It is not agreement to
multi-tenancy, to any schedule, or to any particular answer. The freeze in
`ROADMAP.md` is unchanged and this RFC stays `Proposed`.

1. **Slug case-sensitivity** — lowercase per §1; confirm.
2. **`_global` literal vs an uncollidable path segment** (e.g.
   `/$global`) — reserved-literal is simpler and matches this design;
   decide at implementation.
3. **Per-tenant SMTP** — `tenant_settings` should include SMTP so each
   tenant sends from its own domain; confirmed in scope.
4. **Single-tenant deployments** — a one-tenant deployment should feel as
   light as single-realm; §8's no-slug-prefix-for-default option handles
   this if explicitly supported, else a reverse-proxy rewrite hides the
   slug.
5. **Future organisation-within-tenant** — out of scope, but the FK
   propagation and `tenant_settings` shape must not preclude adding an
   `organization_id` later; by construction they do not.

6. **The user-facing half of this design is missing.** §§1–10 settle
   schema, routing, authorisation, audit and limits; nothing settles what a
   human reads. Recorded here as questions, deliberately unanswered — an
   answer written now would be written against a tree that will have moved,
   and a stale UX design in an RFC is worse than a declared gap because an
   implementer trusts it. Unanswered:
   - **Realm identity.** How does an admin know, on every page, which tenant
     they are acting in? §6's slug is in the URL; a URL is not an answer.
   - **`/_global` vs `/{slug}`.** §4 gives a global admin two distinct
     authorities. What distinguishes the two surfaces so an operator cannot
     believe they are editing one tenant while editing the deployment?
   - **The assumption boundary.** P4 audits a global admin assuming a
     tenant. What does entering and leaving an assumed tenant *look* like,
     and can it be left by accident?
   - **Two-stage setup.** §7 splits bootstrap into deployment and first
     tenant. What does the wizard call these so an operator does not read
     stage 1 as the whole installation?
   - **Cross-tenant rejection copy.** P2, P5 and §3 reject by design. What
     does an integrating developer read — bearing in mind P5 requires a
     suspended tenant and a real outage to be indistinguishable, so the
     honest message and the safe message are in tension here.
   - **Single-tenant deployments.** Open question 4 wants a one-tenant
     deployment to "feel as light as single-realm". Nothing states what the
     operator of such a deployment should ever see of tenancy — ideally
     nothing, which is itself a design constraint on all of the above.

7. **Per-tenant *master* keys — a question this RFC lost in supersession.**
   §5 settles per-tenant *signing* keys; the **master key** that protects
   data at rest is not discussed anywhere in this RFC. [RFC
   007](../archive/007-multi-tenancy.md) carried it explicitly — *"Per-tenant
   master keys would isolate cryptographic blast radius across tenants but
   multiply the rotation story. Defer."* — and 007's archive note claims this
   RFC "explicitly absorbed this one's intent". For this question it did not.
   Restated so it is not lost twice: a shared master key means one
   compromised deployment key exposes every tenant's data at rest, which
   undercuts the isolation §5 buys on the signing side. Per-tenant master
   keys multiply the rotation and custody story that [RFC
   100](../done/100-master-key-rotation-recovery.md) is settling for a single key;
   RFC 100's Non-goals records that it assumes one key per deployment. This
   is a question for whoever schedules tenancy, and **not** a requirement on
   RFC 100.
