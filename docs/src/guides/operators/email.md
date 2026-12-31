# Email

Mail is optional. Without it, people sign in as usual, and an administrator helps them
with a [recovery link](../dangerous-operations.md#issuing-a-recovery-link) when they forget a password.

## Email features

With mail set up, sui-id sends:

| Message | When |
|---|---|
| **A password-reset link** | Somebody uses *Forgot your password?* on the sign-in page. Only to an address that the account's owner has **verified** |
| **"Your password was changed"** | After somebody changes their own password, or uses a link from the line above. **Not** after a recovery link from an administrator or the host: their own account page [shows that](authentication-hardening.md#the-account-page-recovery-line) instead |
| **A link to verify an address** | Somebody asks for it on their account page |
| **A link to confirm a new address** | They, or an administrator for them, ask to change it. The old address gets a notice, then and when the change is confirmed |

**Ask people to verify their address** when mail starts to work: until they do, *Forgot your password?* sends
them nothing. The page does not say so, because its answer is the same for every address, so that nobody
can find out who has an account.

Accounts from a directory or an identity provider get no reset link. Their password is not
kept here.

While mail is off, the sign-in page says to ask an administrator instead, `/forgot-password` answers 404,
and nothing is sent. Recovery links go on working.

## Configuring SMTP

In the console, under *System → Email*:

| Field | What to enter |
|---|---|
| Host | Your mail server's name |
| Port and TLS | `465` with implicit TLS, or `587` with STARTTLS. Mail is never sent without TLS |
| Username, password | Leave empty if the server needs none. The password is sealed with the master key. Left empty later, it stays as it was |
| From address, from name | Whom the mail comes from |
| Base URL | No longer used. Links are made from `issuer` in `sui-id.toml` |

A change of the server, port, TLS mode, user name or password, or switching mail off, asks you to confirm
and to prove who you are. Everything else is saved at once.

Then press **Test connection**. It uses the saved settings: it connects, signs in to the mail server, and shows the server's own
answer if something is wrong. It sends no message.

The settings are in the database, so that a change works at once, without a restart, and
is in the audit log as `auth.smtp_config.changed` (saved at once) or `settings.pending_change.applied`
(confirmed).

## Operational model

Messages wait in the database, and a worker sends them. A failed one is tried again
after 2 minutes, 10 minutes, 1 hour and 6 hours. After the fifth failure it is given up.

To see whether mail gets through, look at two [metrics](monitoring.md):
`sui_id_email_outbox_enqueued_total`, and `sui_id_email_outbox_failed_total` with its `reason`:

- `transport`: one try failed, and another will follow;
- `permanent`: the message is given up.

A message that never gets through counts four times as `transport` and once as
`permanent`.

*Forgot your password?* writes down each address that somebody enters, looks the account up a moment later, and
deletes the row. This table, `forgot_password_requests`, therefore holds addresses in plain text for
a short time, also of people without an account. If rows stay in it, the worker is not running.

[Dev mode](../../getting-started/dev-mode.md) sends directly, and does not try again.

## What a reset link is

- It works once, for 30 minutes. An account can have three at a time; after that, no
  new one is sent.
- The database holds only its hash, so nobody can read a link there.
- The token is in the part of the address after `#`, which browsers do not send. So it is not in
  the logs of your proxy or of sui-id. If the part was lost, the message has the token as text, to paste on the page.

## Turning it off

Clear *Enable email* on the same page, save, and confirm. Links that people already have in their mailbox still work
until they expire.
