# sui-id

> A self-hosted, single-binary OpenID Connect provider written in Rust.
> Quiet, careful, and small enough to read end to end.

Pre-1.0, under active development, not yet recommended for production — see
the [FAQ](docs/src/getting-started/faq.md#is-sui-id-production-ready) for
what that does and does not mean.

[![License](https://img.shields.io/github/license/nabbisen/sui-id)](LICENSE)

![logo](https://raw.githubusercontent.com/nabbisen/sui-id/main/docs/assets/logo.png)

---

## Overview

sui-id is an Identity-as-a-Service you run yourself. It speaks OpenID Connect
on the front end and ships as one binary, with no embedded JavaScript runtime
and no ambient cloud dependency.

Today it stores its data in SQLite: one file, and no database service to run.
PostgreSQL and MariaDB/MySQL, for services that already run a relational
database, are accepted and not built yet. See [Storage](#storage).

![The admin sign-in page](https://raw.githubusercontent.com/nabbisen/sui-id/main/docs/src/assets/screenshot-admin-login.png)

The name "sui" is "翠" in Japanese: the kingfisher,
their blue-green, and also jade in several colors. Purple among them.

sui-id is not aiming to replace large IDaaS products. It is built for the case
where you want an OIDC provider that one person can hold in their head and
one operator can keep healthy on a single VM.

## Scope

sui-id is a **single-realm, first-party IdP.** It manages one flat
namespace of users, one flat namespace of clients, and three human
roles: **administrator** (full control), **auditor** (read-only access to all
admin surfaces), and **user** (end-user self-service only). There is
no `tenant_id` column, no organisation table, no group table, and no
per-tenant scoping anywhere in the schema. This is a deliberate design
choice, not an oversight.

If your use-case is a **single organisation or product** where all
users belong to the same namespace and all clients are first-party
or trusted third-party apps, sui-id is built for you.

If you need **multi-tenant isolation** (separate user namespaces per
customer, per-tenant administrator roles, cross-tenant federation), sui-id
is not the right tool today. RFC 025 sketches the expansion path for
a future multi-tenant capability, but that work is explicitly
not-yet-scheduled.

## Storage

| Backend | Status | Suits |
|---|---|---|
| SQLite (bundled) | **Supported** | a minimal start: one file, nothing else to run |
| PostgreSQL | Accepted ([RFC 009](rfcs/accepted/009-sql-backends.md)), not built yet | a service that already runs PostgreSQL |
| MariaDB / MySQL | Accepted (RFC 009), after PostgreSQL | a service that already runs MariaDB or MySQL |

No release is set for PostgreSQL or MariaDB/MySQL yet. RFC 009 requires each
backend to pass the same conformance tests as SQLite before it is supported.

**One server per database, on every backend.** Rate limits, the
revoked-token cache and the signing-key cache live in process memory. A
second server on the same database would apply every rate limit again, and
could accept a token the first had revoked. Nothing refuses a second server
today, so run one. RFC 009 adds a lease that makes a second server refuse to
start, PostgreSQL included. Running several servers on one database needs
its own RFC, taken up when a deployment needs it.

## Why

Running an IDaaS in production usually means accepting one of two trade-offs:
delegate identity to a SaaS vendor (lose control, gain auditability), or stand
up Keycloak / Authelia / Authentik (gain control, gain a pile of moving
parts). sui-id picks a different point in the design space:

- **Single binary, few moving parts.** No JVM, no separate token database,
  no message bus. On SQLite the whole state is one file, and `sui-id backup`
  writes it to one tar file.
- **Encryption that doesn't depend on filesystem trust.** Sensitive columns
  are sealed with XChaCha20-Poly1305 using a master key kept *outside* the
  database file. What that does and does not protect is set out in the
  [threat model](docs/threat-model.md).
- **A protocol surface narrow enough to audit.** Authorization Code with
  mandatory PKCE, EdDSA-signed tokens, opaque rotating refresh tokens. No
  implicit flow, no hybrid flow, no RS256 by default.
- **A UI that wants to be quiet.** Server-rendered HTML, no client-side JS
  bundle, dark-mode aware.

If you want SAML, multi-tenant isolation, a plugin system, or a catalogue of
twenty pre-built IdP integrations out of the box: sui-id is not for you, and
that's a feature.

sui-id is also not an embeddable library today. A
[contract for embedding it](rfcs/accepted/119-embedding-contract.md) in another
application is accepted, but no embeddable module exists, and none is
scheduled.

## Quick start

Download a prebuilt binary (x86_64/aarch64 Linux, no toolchain) from the
[Releases page](https://github.com/nabbisen/sui-id/releases) — see the
[full Quick Start](docs/src/getting-started/quick-start.md) for the
checksum and provenance verification steps, which belong before the first
run, not after.

Or compile from source: you need Rust 1.95 (MSRV) — newer than most
distribution-packaged toolchains, so use
[`rustup`](https://rustup.rs/) rather than your distro's `rustc` — and the
build packages `build-essential pkg-config libssl-dev` (`libssl.so.3` is also
needed at runtime). See the
[Deployment guide](docs/src/guides/deployment.md) for the full package list.

```bash
# Install the binary from crates.io
cargo install sui-id

# Write a starter config
sui-id init

# Edit issuer / paths if needed, then start
sui-id --config sui-id.toml
```

Or build from source:

```bash
git clone https://github.com/nabbisen/sui-id && cd sui-id
cargo build --release
./target/release/sui-id init
./target/release/sui-id --config sui-id.toml
```

On first run sui-id will:

1. Create a fresh 32-byte master key at the path in `[storage].key_file` with
   permissions `0600`. **Back this file up.** Without it, the encrypted
   columns of the SQLite file are unreadable.
2. Print a one-time **setup token** to stderr.
3. Wait for you to open `/setup` in a browser and complete the wizard.

After setup, point your relying party at:

| Endpoint            | Path                                    |
| ------------------- | --------------------------------------- |
| Discovery           | `/.well-known/openid-configuration`     |
| JWKS                | `/.well-known/jwks.json`                |
| Authorization       | `/oauth2/authorize`                     |
| Token               | `/oauth2/token`                         |
| Userinfo            | `/oauth2/userinfo`                      |
| Admin console       | `/admin`                                |

## Features

- OpenID Connect Core 1.0 (Authorization Code + PKCE only)
- OAuth 2.0 Refresh Token grant with token rotation on each use
- EdDSA / Ed25519 token signing, advertised through JWKS
- Argon2id password hashing
- Field-level encryption of refresh tokens, credentials, and signing-key material
- Append-only audit log with SHA-256 hash-chain integrity, filter, and CSV export
- Two-factor authentication: TOTP (authenticator app) and WebAuthn passkeys
- Recovery codes (8 per TOTP enrollment), single-use
- Forgot-password and password-change email notifications via SMTP
- Have I Been Pwned breach-password checking (off / warn / block)
- Step-up authentication for sensitive admin operations
- Server-rendered confirmation screens for all destructive operations
- Session idle timeout and concurrent session cap (both opt-in, per server settings)
- Per-user and server-wide language preference (Japanese, English);
  Simplified Chinese is served to browsers that request it but is not yet
  a selectable option
- Dev mode (`sui-id dev`): one-command startup with seed data, no setup wizard
- Per-IP rate limiting on sign-in, token, and other sensitive endpoints
- Background garbage collection of expired authorization codes, sessions,
  and refresh tokens
- `/healthz` endpoint that does not leak system state
- Setup wizard with one-time token, no default credentials
- TOML configuration; master key resolved from env or file
- Single-process, single-binary, single-file deployment
- Built on Rust 1.95 (MSRV; install via `rustup` if your distro's Rust is
  older) with `unsafe_code = "forbid"` enforced workspace-wide
- **Three operator roles:** administrator (full control), auditor (read-only across
  all admin surfaces), user (self-service only); role-change UI with
  last-admin safeguard
- **Actionable dashboard:** Getting Started checklist for fresh instances;
  action items surface administrator or auditor accounts without two-factor
  authentication, ageing signing keys, stuck email outbox, and outstanding
  password resets
- **Self-service app-access review:** users can see which OAuth clients hold
  a consent grant, when each was last used, and revoke any grant with
  immediate refresh-token invalidation
- **Upstream OIDC federation:** authenticate users against an external
  provider and provision a local account from the federated identity — see
  [the OIDC API reference](docs/src/reference/oidc-api.md)
- **Dynamic client registration:** a third party holding a single-use
  registration token can register its own OIDC client — see
  [the OIDC API reference](docs/src/reference/oidc-api.md)
- **Read-only LDAP user sources:** users may originate from an external
  directory instead of the local store — see
  [the operator guide](docs/src/guides/operators.md)
- **Prometheus metrics endpoint:** `/metrics`, guarded by a bearer token that
  is stored hashed and rotated from the CLI — see
  [the operator guide](docs/src/guides/operators.md)

## Design notes

- **Storage:** SQLite via `rusqlite` with the bundled feature; one connection,
  WAL mode. The schema lives in `crates/sui-id-store/src/migrations/`. Other
  backends: see [Storage](#storage).
- **Crypto:** XChaCha20-Poly1305 for column encryption; Ed25519 for JWT
  signing; Argon2id for passwords. Implementations are pulled from the
  RustCrypto ecosystem.
- **HTTP:** Axum 0.8 over Tokio. The router is one file: `crates/sui-id/src/http/router.rs`.
- **UI:** Leptos 0.8 in SSR-only mode. No WASM is shipped; pages are rendered
  server-side and HTML POSTs handle state changes. JavaScript is confined to four
  small hand-written files — theme initialisation, copy-to-clipboard, and the
  WebAuthn ceremonies — with no bundle and no framework; all other
  interactions are pure HTML forms.
  Destructive operations route through server-rendered confirmation screens with
  step-up authentication (RFC 030).
- **Observability:** `tracing` + `tracing-subscriber`. Choose `fmt` or `json`
  output via config.

## Project layout

### Crates

| Crate | Purpose | Version | Docs | Dependencies |
|---|---|---|---|---|
| sui-id | Axum router, config loader, master-key resolution, embedded static assets, the `sui-id` binary | [![crates.io](https://img.shields.io/crates/v/sui-id?label=sui-id)](https://crates.io/crates/sui-id) | [![Rust Documentation](https://docs.rs/sui-id/badge.svg?version=latest)](https://docs.rs/sui-id) | [![Dependency Status](https://deps.rs/crate/sui-id/latest/status.svg)](https://deps.rs/crate/sui-id) |
| sui-id-core | Domain logic: passwords, JWT, OIDC, setup, sessions | [![crates.io](https://img.shields.io/crates/v/sui-id-core?label=core)](https://crates.io/crates/sui-id-core) | [![Rust Documentation](https://docs.rs/sui-id-core/badge.svg?version=latest)](https://docs.rs/sui-id-core) | [![Dependency Status](https://deps.rs/crate/sui-id-core/latest/status.svg)](https://deps.rs/crate/sui-id-core) |
| sui-id-i18n | Locale tables and Accept-Language negotiation | [![crates.io](https://img.shields.io/crates/v/sui-id-i18n?label=i18n)](https://crates.io/crates/sui-id-i18n) | [![Rust Documentation](https://docs.rs/sui-id-i18n/badge.svg?version=latest)](https://docs.rs/sui-id-i18n) | [![Dependency Status](https://deps.rs/crate/sui-id-i18n/latest/status.svg)](https://deps.rs/crate/sui-id-i18n) |
| sui-id-shared | DTOs, typed ids, public error type | [![crates.io](https://img.shields.io/crates/v/sui-id-shared?label=shared)](https://crates.io/crates/sui-id-shared) | [![Rust Documentation](https://docs.rs/sui-id-shared/badge.svg?version=latest)](https://docs.rs/sui-id-shared) | [![Dependency Status](https://deps.rs/crate/sui-id-shared/latest/status.svg)](https://deps.rs/crate/sui-id-shared) |
| sui-id-store | SQLite, migrations, column encryption, repositories | [![crates.io](https://img.shields.io/crates/v/sui-id-store?label=store)](https://crates.io/crates/sui-id-store) | [![Rust Documentation](https://docs.rs/sui-id-store/badge.svg?version=latest)](https://docs.rs/sui-id-store) | [![Dependency Status](https://deps.rs/crate/sui-id-store/latest/status.svg)](https://deps.rs/crate/sui-id-store) |
| sui-id-web | Leptos SSR pages (login, setup, admin console) | [![crates.io](https://img.shields.io/crates/v/sui-id-web?label=web)](https://crates.io/crates/sui-id-web) | [![Rust Documentation](https://docs.rs/sui-id-web/badge.svg?version=latest)](https://docs.rs/sui-id-web) | [![Dependency Status](https://deps.rs/crate/sui-id-web/latest/status.svg)](https://deps.rs/crate/sui-id-web) |

## Documentation

**These documents describe `main`**, which can be ahead of the latest release. A release's own
documents are at its tag: `https://github.com/nabbisen/sui-id/tree/<version>/docs`, for example
`<version>` = `0.95.0`.

- [the deployment guide](docs/src/guides/deployment.md) — chronological,
  opinionated walkthrough from a fresh Linux server to a hardened
  production install. Start here for a first-time deployment.
- [the operator guide](docs/src/guides/operators.md) — reference for
  configuration fields, the master key, GC, the audit log schema,
  and routine operational tasks.
- [the OIDC API reference](docs/src/reference/oidc-api.md) — pointing an
  application at a sui-id instance: discovery, registration, the OIDC
  flow, and the shape of the tokens.
- [`docs/threat-model.md`](docs/threat-model.md) — what sui-id defends
  against, what it does not, and what assumptions the operator must
  uphold for the design to work.
- [the release process](docs/src/contributing/release-process.md) — how the
  maintainers publish to crates.io. Not relevant to end users.

