# sui-id

> A self-hosted, single-binary OpenID Connect provider written in Rust.

sui-id is an Identity-as-a-Service you run yourself. It speaks OpenID Connect
on the front end and ships as one binary, with no embedded JavaScript runtime
and no ambient cloud dependency.

Today it stores its data in SQLite: one file, and no database service to run.
PostgreSQL and MariaDB/MySQL, for services that already run a relational
database, are accepted and not built yet. See
[the FAQ](./getting-started/faq.md#can-i-use-sui-id-with-postgresql).

## Who is this for?

sui-id is built for **single-organisation or single-product deployments** where:

- All users share one namespace (no per-customer isolation needed).
- All clients are first-party or trusted third-party applications.
- The deployment team is small — one or two operators.
- Operational simplicity matters as much as feature count.

If you need multi-tenant isolation, SAML, a plugin system, or a catalogue of
pre-built IdP integrations, sui-id does not offer them; see the
[scope statement](./getting-started/overview.md#scope). LDAP user sources,
upstream OIDC federation and dynamic client registration are supported.

sui-id is also not an embeddable library today. A
[contract for embedding it](https://github.com/nabbisen/sui-id/blob/main/rfcs/accepted/119-embedding-contract.md) in another
application is accepted, but no embeddable module exists, and none is
scheduled.

## How to read this documentation

| You want to… | Start here |
|---|---|
| Run sui-id for the first time | [Quick start](./getting-started/quick-start.md) |
| Deploy and harden for production | [Deployment guide](./guides/deployment.md) |
| Configure running instance | [Operators reference](./guides/operators.md) |
| Point your application at sui-id | [OIDC API](./reference/oidc-api.md) |
| Understand the security model | [Threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) |
| Contribute code or translations | [Contributing](./contributing/architecture.md) |
