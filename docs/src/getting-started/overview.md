# Overview

## What sui-id does

sui-id is an **OpenID Connect (OIDC) identity provider**. It lets your
applications sign people in without building a login system themselves:

1. Your application redirects the person to sui-id's `/oauth2/authorize`.
2. sui-id signs them in: a password, then a second factor if they have one.
3. sui-id sends them back to your application with an authorization code.
4. Your application exchanges the code for an ID token and an access token.
5. Your application checks the tokens against sui-id's published keys.

## What it is made of

| | sui-id |
|---|---|
| Programs to run | One binary. |
| Needed on the host | The system's CA certificates. A binary built from source also needs the system's OpenSSL 3. |
| Data | One SQLite file, and one master key file. |
| Backup | `sui-id backup create`: one file, made while the server runs. |
| Secrets in the database | Sealed with XChaCha20-Poly1305, under the master key. |
| Token signatures | Ed25519 (`EdDSA`) only. Check that your client library supports it. |

## Scope

### One realm

All users share one flat namespace. There is no tenant, organisation or group
in the schema, and every app is open to every user. This is a deliberate choice: it keeps the
schema and the console small. Separate namespaces for each customer are
accepted as [RFC 025](https://github.com/nabbisen/sui-id/blob/main/rfcs/accepted/025-multi-tenant-expansion.md)
and not built; the [roadmap](https://github.com/nabbisen/sui-id/blob/main/ROADMAP.md)
has the plan.

### Three roles

- **Admin:** reads and changes everything in the admin console.
- **Auditor:** reads the admin console, and can change nothing in it.
- **User:** has no console, only their own account page.

An admin or an auditor needs a second factor (an authenticator app or a
passkey) to use the console. Without one they can still sign in, and are sent
to their account page to set it up.

Everyone has an account page, *My account* (`/me/security`), for their own password, second
factors, passkeys, sessions, email address and language, and a list of the apps
they gave access to (`/me/apps`).

An account comes into being in one of these ways:

| How | Its first role |
|---|---|
| Setup: `sui-id setup`, or the `/setup` page | Admin |
| The console: *People → Users*, by an admin | User, or Admin if *Grant admin privileges* is ticked |
| First sign-in through an LDAP directory | User |
| First sign-in through another identity provider set to `provision_on_first_login` | User |

Only an admin can make somebody an auditor, by changing the role of an account
that exists. Signing in to an app creates no account.

### Sign-in flows for applications

| Flow | Supported |
|---|---|
| Authorization Code with PKCE (S256) | Yes. It is the only way to sign a person in. |
| Refresh tokens | Yes. A token changes at each use, and using an old one revokes the whole family. |
| Client Credentials (one server to another, with no person) | No |
| Implicit, Hybrid, Device | No |

### Also supported

- **LDAP directories** as a source of users, read-only.
- **Other OpenID Connect providers** as a way to sign in to sui-id. If the
  account has a second factor here, it is asked for after the provider's own sign-in.
- **Dynamic client registration** (RFC 7591), with a token you issue. An app registered this way
  starts disabled, until an admin enables it.
- **Prometheus metrics**, off by default.

### Not supported

- SAML.
- Any database other than SQLite. PostgreSQL and MariaDB/MySQL are accepted, and
  [not built yet](./faq.md#can-i-use-sui-id-with-postgresql).
- More than one server on one database ([why](./faq.md#can-i-run-multiple-instances)).
- Use as a library inside another application. A
  [contract for it](https://github.com/nabbisen/sui-id/blob/main/rfcs/accepted/119-embedding-contract.md)
  is accepted, and nothing is built or scheduled.

## Design principles

1. **Accessible by default.** Readable labels, full use by keyboard, and no
   meaning carried by colour alone.
2. **One screen, one task.** Dangerous actions have a page of their own, which
   says what will happen before it happens.
3. **Safe when something fails.** A failure refuses rather than allows, the
   audit log records the outcome, and secrets never appear in logs.
