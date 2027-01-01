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

sui-id is an identity provider you run yourself. Your applications send people
to it to sign in, over OpenID Connect. It ships as one binary, and keeps
everything in one SQLite file: there is no database service, message bus or
language runtime to look after.

![The admin sign-in page](https://raw.githubusercontent.com/nabbisen/sui-id/main/docs/src/assets/screenshot-admin-login.png)

It is built for the case where you want an OIDC provider that one person can
hold in their head and one operator can keep healthy on a single machine. It
does not aim to replace large IDaaS products.

The name "sui" is "翠" in Japanese: the kingfisher,
their blue-green, and also jade in several colors. Purple among them.

## Is it for you?

**Yes, if** one organisation or one product owns all the users, and your
applications are your own or trusted.

**No, if** you need:

- separate user namespaces for each customer (multi-tenancy is accepted as
  [RFC 025](rfcs/accepted/025-multi-tenant-expansion.md), and not built);
- PostgreSQL or MariaDB/MySQL (accepted as
  [RFC 009](rfcs/accepted/009-sql-backends.md), and not built);
- more than one server on the same database;
- SAML, a plugin system, or a library to embed in your own application.

[What sui-id covers](docs/src/getting-started/overview.md#scope) has the
details.

## What you get

- **Sign-in for your applications:** Authorization Code with mandatory PKCE,
  Ed25519-signed tokens, and refresh tokens that change at each use.
- **Second factors:** authenticator apps and passkeys, with recovery codes.
  Administrators and auditors must have one to use the console.
- **An admin console** for people, apps, sign-in rules and signing keys, with a
  read-only role for auditors. Dangerous actions ask who you are again, and
  explain what will happen first.
- **An account page** where people manage their own password, second factors,
  sessions and the apps they gave access to.
- **An audit log** you can search and export, chained by hash so that careless
  damage shows.
- **Encrypted secrets:** signing keys, second-factor secrets and the mail
  password are sealed with a master key kept outside the database.
- **Other sources of users:** LDAP directories, and other OpenID Connect
  providers.
- **English and Japanese**, chosen by each person.

The [threat model](docs/threat-model.md) says what sui-id defends against and
what it does not.

## Try it

With Rust 1.95 or newer, from [`rustup`](https://rustup.rs/), and the packages
`build-essential pkg-config libssl-dev`:

```bash
cargo install sui-id
sui-id dev
```

`sui-id dev` starts a throw-away server on `127.0.0.1:8801` with example users,
and prints how to sign in. **Never expose it, and never use it in production.**

## Install it

The [Quick start](docs/src/getting-started/quick-start.md) takes you from a
downloaded binary (x86_64 or aarch64 Linux, no toolchain) to a first sign-in,
and shows how to check the download **before** you run it. In short:

```bash
sui-id init                            # writes sui-id.toml
sui-id serve --config sui-id.toml      # prints a link to set up the first administrator
```

The first start creates the master key, `sui-id.key`. **Back that file up:**
without it, the encrypted parts of the database cannot be read again.

For a real server, follow the
[deployment guide](docs/src/guides/deployment.md).

## Documentation

**These documents describe `main`**, which can be ahead of the latest release. A release's own
documents are at its tag: `https://github.com/nabbisen/sui-id/tree/<version>/docs`, for example
`<version>` = `0.102.0`.

| You want to | Read |
|---|---|
| Try or install sui-id | [Quick start](docs/src/getting-started/quick-start.md) |
| Run it on a server | [Deployment guide](docs/src/guides/deployment.md) |
| Look after a running server | [Operator's guide](docs/src/guides/operators.md) |
| Connect your application | [OIDC API reference](docs/src/reference/oidc-api.md) |
| Upgrade | [Upgrade guide](docs/src/guides/upgrade.md) |
| Know what it defends against | [Threat model](docs/threat-model.md) |
| Report a security problem | [Security policy](.github/SECURITY.md) |
| Contribute | [Contributing](.github/CONTRIBUTING.md) |
| See what is planned | [Roadmap](ROADMAP.md) |

## Crates

`sui-id` is the one to install. The others are its parts, published because it
depends on them; their interfaces are not a public API.

| Crate | Purpose | Version | Docs | Dependencies |
|---|---|---|---|---|
| sui-id | The `sui-id` binary: HTTP server, command line, configuration | [![crates.io](https://img.shields.io/crates/v/sui-id?label=sui-id)](https://crates.io/crates/sui-id) | [![Rust Documentation](https://docs.rs/sui-id/badge.svg?version=latest)](https://docs.rs/sui-id) | [![Dependency Status](https://deps.rs/crate/sui-id/latest/status.svg)](https://deps.rs/crate/sui-id) |
| sui-id-core | Domain logic: passwords, tokens, OIDC, setup, sessions | [![crates.io](https://img.shields.io/crates/v/sui-id-core?label=core)](https://crates.io/crates/sui-id-core) | [![Rust Documentation](https://docs.rs/sui-id-core/badge.svg?version=latest)](https://docs.rs/sui-id-core) | [![Dependency Status](https://deps.rs/crate/sui-id-core/latest/status.svg)](https://deps.rs/crate/sui-id-core) |
| sui-id-i18n | Languages, and the choice between them | [![crates.io](https://img.shields.io/crates/v/sui-id-i18n?label=i18n)](https://crates.io/crates/sui-id-i18n) | [![Rust Documentation](https://docs.rs/sui-id-i18n/badge.svg?version=latest)](https://docs.rs/sui-id-i18n) | [![Dependency Status](https://deps.rs/crate/sui-id-i18n/latest/status.svg)](https://deps.rs/crate/sui-id-i18n) |
| sui-id-shared | Shared types and errors | [![crates.io](https://img.shields.io/crates/v/sui-id-shared?label=shared)](https://crates.io/crates/sui-id-shared) | [![Rust Documentation](https://docs.rs/sui-id-shared/badge.svg?version=latest)](https://docs.rs/sui-id-shared) | [![Dependency Status](https://deps.rs/crate/sui-id-shared/latest/status.svg)](https://deps.rs/crate/sui-id-shared) |
| sui-id-store | SQLite, migrations, column encryption | [![crates.io](https://img.shields.io/crates/v/sui-id-store?label=store)](https://crates.io/crates/sui-id-store) | [![Rust Documentation](https://docs.rs/sui-id-store/badge.svg?version=latest)](https://docs.rs/sui-id-store) | [![Dependency Status](https://deps.rs/crate/sui-id-store/latest/status.svg)](https://deps.rs/crate/sui-id-store) |
| sui-id-web | The pages, rendered on the server | [![crates.io](https://img.shields.io/crates/v/sui-id-web?label=web)](https://crates.io/crates/sui-id-web) | [![Rust Documentation](https://docs.rs/sui-id-web/badge.svg?version=latest)](https://docs.rs/sui-id-web) | [![Dependency Status](https://deps.rs/crate/sui-id-web/latest/status.svg)](https://deps.rs/crate/sui-id-web) |

How they fit together is in the
[architecture notes](docs/src/contributing/architecture.md).
