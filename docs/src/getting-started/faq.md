# FAQ

## Is sui-id production-ready?

Not yet. sui-id is pre-1.0 and under active development. It has not completed its
security-assurance programme, so the project makes no "security-reviewed"
claim and no compatibility guarantee on any interface: not the HTTP API,
the admin console, the command line or the configuration file. The OIDC endpoints do
implement the standards listed in the [OIDC API reference](../reference/oidc-api.md);
what is not finished is the assurance around them. Run it in non-critical
environments, and read the CHANGELOG before upgrading. The
[roadmap](https://github.com/nabbisen/sui-id/blob/main/ROADMAP.md) lists what must be finished before
any claim that it is ready for production.

## What if I forget the admin password?

Somebody who can sign in to the server's host makes a recovery link:

```bash
sudo -u sui-id sui-id admin user recovery-link --config /etc/sui-id/sui-id.toml \
  --username admin --reason "forgot the password"
```

Open the link within 30 minutes and choose a new password. This works while the server
is running, and without mail. You still need your second factor after it. If that is lost too, see
[A sole administrator who lost every factor](../guides/operators/authentication-hardening.md#a-sole-administrator-who-lost-every-factor).

## A user forgot their password. What do I do?

If mail is set up and they have verified their address, they can use *Forgot your password?* on the
sign-in page. Otherwise, an administrator opens the person's page under *People → Users* and chooses
**Issue recovery link**. Nobody else ever sees or chooses their password. See
[Issuing a recovery link](../guides/dangerous-operations.md#issuing-a-recovery-link).

## A user lost their two-factor authentication device. What do I do?

1. If they still have a recovery code, they can sign in with it.
2. Otherwise, an administrator opens the person's page under *People → Users* and chooses
   **Reset two-factor**. This removes their authenticator app and all their passkeys.
3. They sign in with their password, and set up a new second factor on their account page.

Before you reset it, make sure that the person asking is the person who owns the account.

## How do I back up sui-id?

```bash
sudo -u sui-id sui-id backup create --config /etc/sui-id/sui-id.toml --to /var/backups/sui-id/sui-id.tar
```

`sui-id` after `-u` is the account the service runs as. The file can be read
only by the account that made it.

It writes one file with the database, the master key and a description, and it can run while
sui-id is serving. Do not back up with `cp`: a copy of the
`.sqlite` file can miss the latest changes.

The file contains the master key. If it will leave the host, add `--encrypt`. The
[deployment guide](../guides/deployment.md#9-backups) shows how to make one every night.

## How do I rotate the signing key?

In the console: *Security → Signing keys → Rotate signing key*.

The new key starts signing after five minutes, so that your applications have time to
fetch it. The old one stays published, and the tokens it signed stay valid until they expire. You
can delete it after that. See [Signing key rotation](../guides/operators/signing-key-rotation.md).

## What does the master key protect?

It seals the secrets in the database, such as signing keys, second-factor secrets and the mail
password. A person who gets only the database file cannot read them. Names, email addresses
and the audit log are not sealed. The
[threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) has the full list.

If the master key is lost and there is no backup, what it sealed cannot be recovered.

## How do I enable HTTPS?

sui-id does not do TLS itself. Put a reverse proxy such as Caddy or nginx in front, set
`cookie_secure = true` in `[server]`, and list the proxy's address in `trusted_proxies`. The
[deployment guide](../guides/deployment.md#5-https-termination) has a working example for both.

## Can I use sui-id with PostgreSQL?

Not yet. SQLite is the only database today. PostgreSQL, then MariaDB/MySQL,
are accepted in [RFC 009](https://github.com/nabbisen/sui-id/blob/main/rfcs/accepted/009-sql-backends.md) and not built yet;
the [roadmap](https://github.com/nabbisen/sui-id/blob/main/ROADMAP.md) names
their releases. Each must pass the same conformance tests as SQLite before
it is supported.

## Can I run multiple instances?

No. Run one sui-id server per database. Rate limits and the lists of revoked tokens
and signing keys are kept in the server's memory, so a second server would
count every rate limit again, and could accept a token the first had revoked.

**Nothing stops you from starting a second one today**, so take care not to. RFC 009 adds a check that makes a
second server refuse to start. Running
several servers on one database needs its own RFC, taken up when a deployment
needs it.
