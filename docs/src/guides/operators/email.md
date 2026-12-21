# Email features

## Email features

Since v0.22.0, sui-id can send a small set of transactional
emails:

- a **password-reset link** when a user submits the
  `/forgot-password` form;
- a **password-change notification** when any user (including
  the admin) changes their password via the self-service
  `/me/security/password` page, or via a `/reset-password` flow
  **completed from that same forgot-password link** — an
  administrator- or operator-issued link sends none (RFC 103 D7,
  next paragraph);
- an **email-verification link** when a user asks to verify their own
  address from `/me/security`, and an **email-change confirmation
  link** when a user, or an administrator on a user's behalf, requests
  a new address from the same page or from `/admin/users/{id}`. An
  account that already had an address also gets a notice there when a
  change is requested, and again once it is confirmed, so a change
  made by an administrator is still visible to the account holder (RFC
  101).

Email is **opt-in**. Until it's configured, the endpoints that
depend on it (`/forgot-password`, `/admin/settings/email/test`, and the
inbound email-related admin pages) behave as if the feature doesn't
exist (404 or no notification mail). Existing functionality is
unaffected.

`/reset-password` does **not** need email. It is where a user opens a
recovery link an administrator or the operator issued for them (see
[Dangerous operations](../dangerous-operations.md#issuing-a-recovery-link) and
[Issuing a recovery link from the host](authentication-hardening.md#issuing-a-recovery-link-from-the-host)),
and that must work on an instance with no SMTP configured. With email off no
forgot-password link can exist, so the page only ever redeems those.

**No mail for an administrator- or operator-issued link, at either end.**
Neither issuing one nor completing one sends anything — not the
password-change notification above, and nothing at issuance either. This
is deliberate (RFC 103 D7): the notice can only go to a proven address,
and until RFC 101's verified addresses land, an admin- or operator-issued
link proves none. Don't expect mail either way for these two origins. The
signed-in user does see a line about it on their own
[`/me/security/overview`](authentication-hardening.md#the-account-page-recovery-line) once they sign
back in.

### Configuring SMTP

Configuration lives in the database, not in `sui-id.toml`. Sign
in as an admin and visit **System → Email**
(`/admin/settings/email`). The form asks for:

| Field          | Notes                                                                                  |
|----------------|----------------------------------------------------------------------------------------|
| `host`         | SMTP relay hostname.                                                                   |
| `port`         | 465 for implicit-TLS, 587 for STARTTLS. The two are the only modes we support.         |
| `tls_mode`     | `Implicit` (TLS from the start, port 465) or `STARTTLS` (plain greeting then upgrade). |
| `username`     | Optional; leave empty when the relay does not require authentication.                  |
| `password`     | Optional; sealed with the master key before storing. Empty value keeps the existing.   |
| `from_address` | The envelope and visible `From:` address.                                              |
| `from_name`    | Optional display name (e.g. "Acme Corp Identity").                                     |
| `base_url`     | Stored but no longer used for reset links (see below).                                 |

The reset link is built from the OIDC issuer URL (`server.issuer`), so
the issuer must be the origin users browse to. The link has the form
`<issuer>/reset-password#t=<token>`: the token is in the URL fragment,
which browsers never send, so it does not reach reverse-proxy access
logs or sui-id's own logs. A small same-origin script on
`/reset-password` moves the token into the form and removes it from the
address bar. The email also carries the token as text; without
JavaScript the page shows a field to paste it into. An old-style link
(`/reset-password?token=…`) is not processed; the page asks the user to
request a new link.

A reset only ever sets a password on a local account. A directory or
federated account whose address is submitted gets the same neutral
response as an unknown address, and no mail is sent.

Why DB-stored, not TOML? We picked the database so:

- Config changes apply without a restart.
- A `Test Connection` button can run a real EHLO/STARTTLS/AUTH
  dance against the relay and surface the result inline.
- Credentials live alongside the rest of the encrypted columns
  (sealed with the master key).
- Setting changes feed the audit chain (`auth.smtp_config.changed`).

The `Test Connection` button is your friend: SMTP delivery
problems are notoriously hard to debug post-hoc, and getting an
immediate `550 5.7.1 relay denied` or `auth failed` in the UI
saves a lot of time vs poring over logs.

### Operational model

Sends go through a **persistent outbox** (RFC 001, v0.33.0). When a
password change triggers a notification, the handler writes the
message to the `email_outbox` table and returns at once — the same
neutral 200 response whether or not delivery later succeeds, so the
endpoint reveals nothing about the account. A background worker
started with the server delivers queued mail over SMTP.

`/forgot-password` goes through one more hop first (RFC 124, v0.79.0):
the handler's only write is a durable record of the submitted address
in `forgot_password_requests`, unconditionally — it does not look the
address up before responding, so the response cannot leak whether an
account matched, by content or by timing. A second background worker,
`ForgotPasswordWorker`, claims each recorded request, does the actual
lookup and decides whether to mint a token, and — if it does — enqueues
the mail into the same `email_outbox` the paragraph above describes.

**`forgot_password_requests` holds, in plaintext, every address anyone
has submitted to the form — including addresses that match no
account.** That is a deliberate difference from the audit log, which
never records which address was tried for a non-match (`events.rs`'s
`PasswordResetRequested`, by design, so a probe can't derive
matched-vs-unmatched from the actor column): this table exists only to
make the request durable across a restart, not to retain it, and a row
is deleted the moment `ForgotPasswordWorker` finishes processing it.
**There is no pruning mechanism for this table.** If the worker is not
running — stopped, crashed, or never started — submitted addresses
accumulate here, in plaintext, instead of being deleted promptly. By
the time that matters, account recovery is already broken for every
caller, which is the larger problem; but an operator investigating a
table that is unexpectedly non-empty should read it as "the worker
isn't running," not as a leak in itself.

A failed delivery is retried after 30 seconds, 2 minutes, 10
minutes, 1 hour and 6 hours. After the fifth failed attempt the
message is marked `failed` and is not retried again.

To watch delivery, [Prometheus metrics](monitoring.md#prometheus-metrics)
exports `sui_id_email_outbox_enqueued_total` and
`sui_id_email_outbox_failed_total`, the latter labelled by `reason`.
`reason` is one of two values: `transport`, a delivery attempt that
failed and was scheduled for retry (one of the first four, above),
and `permanent`, a row that will not be retried again, either because
it just used its fifth and final attempt or because it could not even
be opened (for example, a payload that fails to decrypt). A single
mail that never gets through therefore counts four `transport`
failures, one for each of its first four attempts, and then exactly
one `permanent` failure for its fifth and last -- five failures in
all, not five `permanent` ones. There is no queue-depth gauge: a
rising failed count is the signal.

Dev mode (`sui-id dev`) does not use the outbox; it sends directly and
does not retry.

### Token model

Reset tokens are 32 bytes from `OsRng`, base64url-encoded for
the URL. Only the SHA-256 hash hits the database; the plaintext
exists in the user's email and on their machine, never on the
server after issue.

- Tokens expire 30 minutes after issue.
- They're single-use: redemption sets `consumed_at` and replays
  collapse to `InvalidCredentials` (same response shape as a
  bogus token, so a probe can't tell them apart).
- A user can have at most 3 outstanding (unconsumed,
  unexpired) tokens at a time. Above the ceiling we silently
  stop issuing new ones — the response remains 200 so the
  endpoint still doesn't reveal account state.

### Disabling the feature

Set `enabled = 0` (or remove the row) in the
`/admin/settings/email` page. The four feature-gated endpoints
return 404 immediately; in-flight sessions are unaffected.

