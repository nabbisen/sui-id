# sui-id

> A self-hosted, single-binary OpenID Connect provider written in Rust.

sui-id is an identity provider you run yourself. Your applications send people
to it to sign in, over OpenID Connect. It is one binary and one SQLite file.

**These pages describe `main`**, which can be ahead of the latest release. For the
release you run, read the copy at its tag:
`https://github.com/nabbisen/sui-id/tree/<version>/docs`.

## Who is this for?

sui-id is built for **one organisation or one product**, where:

- all users share one namespace, with no separation between customers;
- the applications are your own, or trusted;
- one or two people run it;
- being simple to operate matters as much as having many features.

[What sui-id covers](./getting-started/overview.md#scope) says what is
supported, what is planned, and what is not.

## Where to start

| You want to… | Start here |
|---|---|
| See it work in a minute | [Dev mode](./getting-started/dev-mode.md) |
| Install it and sign in | [Quick start](./getting-started/quick-start.md) |
| Run it on a server | [Deployment guide](./guides/deployment.md) |
| Do something on a running server | [Operator's guide](./guides/operators.md) |
| Connect your application | [OIDC API](./reference/oidc-api.md) |
| Know what it defends against | [Threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) |
| Contribute code or translations | [Local development](./contributing/local-dev.md) |
