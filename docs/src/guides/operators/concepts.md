# Roles and the single-realm model

## Roles

sui-id has three human roles:

| Role | Admin UI | Mutations | Self-service (`/me/*`) |
|---|---|---|---|
| **admin** | Full read + write | Yes | Yes |
| **auditor** | Full read | No — every POST/DELETE returns 403 | Yes |
| **user** | None | — | Yes |

Admins change a user's role from the user-detail page ("Access role"
section). The last admin account cannot be demoted — the role-change
form refuses and shows an error.

An **auditor** sees users, clients, audit log, signing keys, and
settings in read-only form. All mutation controls (Add User, Edit,
Delete, Disable, Rotate, Save) are hidden. Auditors authenticate via
the same login flow as admins; they have their own `/me/*` self-service
pages.




This is a *reference* for the operational surface of sui-id —
configuration fields, the master key, the audit log, GC, and routine
tasks.

If you are setting sui-id up for the first time, read
[deployment.md](../deployment.md) first; that guide walks the
chronological "what do I run, in what order" path from a fresh
server to a working production install.

If you are looking for how to point an application at sui-id, see
[the OIDC API reference](../../reference/oidc-api.md).

## User–client relationship and the single-realm model

sui-id is a **single-realm IdP**: all users live in one namespace and all
clients share that namespace. There is no per-client user allowlist. When a
user authenticates with any client, they authenticate as themselves in the
one shared realm.

### What `allowed_scopes` controls

`allowed_scopes` is a space-separated list of OAuth scopes a client is
permitted to *request*. It does **not** restrict which users can authenticate
with a given client (all users can authenticate with any client by design).

| Scope | Claims returned | Typical use |
|---|---|---|
| `openid` | `sub`, `iss`, `aud`, `exp`, `iat` | Required for OIDC |
| `profile` | `name`, `preferred_username`, `locale` | User display name |
| `email` | `email`, `email_verified` | Email address |
| `offline_access` | (enables refresh tokens) | Long-lived access |

**New clients** default to `openid profile email`. Clients upgraded from
before v0.29.12 with an empty `allowed_scopes` retain "permit any" legacy
behaviour — review and restrict those clients. Such an app's edit page
says so above its scopes, and starts its boxes from the new-app default:
saving it sets exactly what is ticked.

### Common error: "scope X is not permitted for this client"

In the console, open **Applications → Apps**, select the app, and tick the
scope, or add it under *Additional scopes* if it is your own API's. The
error description includes the app's name and its current allowed list to
make this easy to find.

### How a redirect URI is matched

A sign-in request's `redirect_uri` must match one you registered for that
client, **exactly** — scheme, host, path, query string and the absence of a
fragment all compared as written. The one exception: a **public** client's
own loopback redirect (`http://localhost`, `127.0.0.1` or `::1`) may use a
different **port** each time, since native apps often pick an ephemeral one
(RFC 8252). A **confidential** client gets no such exception, even on
loopback.

For multi-tenant isolation (separate user namespaces per customer) see
RFC 025, which is the planned expansion path.

---

