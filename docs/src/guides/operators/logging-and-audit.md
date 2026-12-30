# Logging and audit log integrity

## Logging

sui-id uses [`tracing`](https://docs.rs/tracing). Pick `format = "json"` if
you ship logs to a log aggregator that does its own structured-field
indexing; pick `format = "fmt"` for the development experience.

The log filter is a [`tracing-subscriber` env-filter expression](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html).
The defaults emit `info` for the project crates and stay quiet about
upstream chatter.

The setup token is **not** written through the tracing pipeline. It only
goes to stderr so it cannot accidentally land in your log aggregator.

### Request correlation

Every HTTP request gets an `X-Request-Id` header. If the caller supplies
one (and it's reasonable — alphanumeric, dash, dot, underscore, up to 64
chars) it is kept and echoed back on the response; otherwise sui-id
generates a fresh UUIDv4. The id is attached to the `tracing` span that
wraps handler execution, so every log line emitted while handling that
request — including ones from inside use cases, repos, and middleware —
carries it automatically.

In a JSON log line the request id appears under `spans[].request_id`,
alongside the `method` and `path` fields:

```json
{
  "timestamp": "2026-04-28T10:31:42.123456Z",
  "level": "INFO",
  "fields": { "message": "request completed", "status": 200, "latency_ms": 4 },
  "target": "sui_id::request_id",
  "spans": [
    { "method": "POST", "path": "/oauth2/token",
      "request_id": "0c58b960-f963-4427-86f0-d4e16938d8aa",
      "name": "request" }
  ]
}
```

Every request produces at least two of these: a `request received`
line on entry and a `request completed` line on exit (with `status`
and `latency_ms`). Anything that happens in between — security
events, internal warnings — picks up the same request_id from the
ambient span.

A person reporting an error can quote the ID shown on the error page;
it is this request's own ID, so it finds that request's lines in the
log.

To correlate across a reverse proxy, configure the proxy to
generate or forward an `X-Request-Id`. Caddy:

```
header_up X-Request-Id {http.request.uuid}
```

nginx:

```
proxy_set_header X-Request-Id $request_id;
```

### Security events

A small number of events are *security-relevant*. The `audit_log`
table is their record. Most of them are not written to the application
log at all; the account e-mail events (password reset, e-mail change
and verification) are the exception, each writing its own `tracing`
line too. Query the table rather than filtering log output.

Every canonical event name, what it means, and its note fields are in the
[audit event reference](../../reference/audit-events.md) — this page
doesn't keep its own copy, so it can't drift from it the way an earlier
version of this section once did. Alert on these in particular:

- [`auth.mfa.lockout`](../../reference/audit-events.md#authentication-events) — fifth consecutive wrong second factor; the account was locked.
- [`auth.lockout`](../../reference/audit-events.md#authentication-events) — bursts of these mean an account is under a password-guessing attempt.
- [`auth.refresh.theft_detected`](../../reference/audit-events.md#authentication-events) — a revoked refresh token was replayed; the whole rotation family was revoked.
- [`mfa.admin_reset`](../../reference/audit-events.md#user-management-events) — every one of a user's second factors was forcibly removed.
- [`user.recovery_link.issued`](../../reference/audit-events.md#user-management-events) — an account-recovery link was issued.
- [`auth.step_up.session_revoked`](../../reference/audit-events.md#self-service-two-factor-authentication-and-passkey-events) — five consecutive step-up failures on one session; the session was revoked.

To query one of them:

```sql
-- Every admin-initiated MFA reset, newest first.
SELECT at, actor, action, target, result, note
FROM audit_log
WHERE action = 'mfa.admin_reset'
ORDER BY seq DESC;
```

### Reading `step_up=`

Six administrator actions record what authorized them, as a `step_up=` field at
the end of the audit row's note: disabling, re-enabling and deleting a user,
resetting a user's MFA, rotating the signing key, and issuing a recovery link.
The value is one of:

| Value | Meaning |
|---|---|
| `fresh:<method>:<seconds>` | The administrator re-authenticated with `<method>` (`totp`, `webauthn`, `password` — RFC 154 D1, a not-federated administrator with no second factor, satisfied by the sign-in itself within the window — or `federated` — RFC 154 stage 2 D4, a federated administrator with no second factor, satisfied by a confirmed fresh upstream sign-in) `<seconds>` seconds before the action committed. A step-up made before the method was tracked reads `fresh:unknown:<seconds>`. |
| `not_applicable:system_principal` | The operator ran `sui-id admin user reset-mfa` or `sui-id admin user recovery-link` from the host. There is no session and no administrator; the row has no actor and `via=cli`. Only those two commands record this value. |

**Before RFC 154**, an administrator with no second factor recorded
`not_required:no_second_factor` here and passed the gate with no challenge
at all. That value no longer occurs for any administrator, federated or
not: one with no second factor now steps up with a first-factor proof
instead — a password for a local or directory administrator, or a
confirmed fresh upstream sign-in for a federated one (RFC 154 stage 2,
D4) — and records `fresh:password:<seconds>` or `fresh:federated:<seconds>`
like any other method. Issuing a recovery link still refuses an
administrator with no second factor outright rather than letting a
first-factor proof satisfy it — it never records `fresh:password:…` or
`fresh:federated:…`, before or after RFC 154. Rows written before RFC 154
still carry the old `not_required:no_second_factor` value and are not
rewritten.

The step-up is checked again as the action commits. If it lapsed between the
confirmation page and the commit, nothing is changed and the administrator is
sent back to re-authenticate.

To review these rows, and to find administrators acting with only a password
proof (no second factor):

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE action IN ('user.disable', 'user.enable', 'user.delete',
                 'mfa.admin_reset', 'signing_key.rotate',
                 'user.recovery_link.issued')
ORDER BY seq DESC;

-- Only the actions taken by an account with no second factor. Before RFC
-- 154 these read 'step_up=not_required%'; a current row reads
-- 'step_up=fresh:password:%' (not federated) or 'step_up=fresh:federated:%'
-- (RFC 154 stage 2) instead.
SELECT at, actor, action, target, note
FROM audit_log
WHERE note LIKE '%step_up=not_required%'
   OR note LIKE '%step_up=fresh:password:%'
   OR note LIKE '%step_up=fresh:federated:%'
ORDER BY seq DESC;
```

A reason is free text, and it is **encoded** when the note is written (RFC 105):
every space, `=`, `%` and control character in a value is written as `%XX`, so a
reason such as `x step_up=fresh:totp:1` is stored as `x%20step_up%3Dfresh:totp:1`
and can neither imitate a field nor match a `LIKE '%step_up=…%'` query. The
[note format](../../reference/audit-events.md#the-note-format) is described in the
event reference. To search for a reason, search for its encoded form, and use
`instr` rather than `LIKE`, because `%` is a wildcard in a `LIKE` pattern:

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE instr(note, 'reason=lost%20authenticator') > 0;
```

**Rows written before this change carry the old form**: values were not encoded,
so a reason could imitate a field. Those rows are not rewritten. In one of them
the real fields are the *last* occurrence of each key, because every command wrote
its free text first, so read a historical note from the end, and treat a
`LIKE '%step_up=…%'` match on an old row as possibly a false positive.

The other dangerous actions (client disable, delete and secret rotation,
signing-key deletion, and the self-service two-factor authentication, passkey and session actions)
still write their row after the action, without a `step_up=` field. See
[Dangerous operations](../dangerous-operations.md). What sui-id claims about all
of this is in the [threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md).

## Audit log integrity

Every audit row carries a `prev_hash` and a `hash`, where
`hash = SHA-256(prev_hash || canonical_bytes(row))` and
`prev_hash` is the previous row's `hash`. To rewrite or delete
row N you'd have to recompute every later row's hash.

**Corrected 2026-11-01. This passage used to say that recomputation
"never" avoids leaving a detectable mismatch, because the legitimate
code path was "the only thing that produces matching chains". That was
wrong, and it overstated your forensic position.** The hash is
`SHA-256(prev_hash || canonical_row_bytes)` — **no key, no secret, and
the algorithm is in the published source.** So the computation needs
nothing an attacker lacks: anyone who can write to the `audit_log`
table and bothers to run it can rewrite history and leave a chain that
verifies clean.

**What the chain really catches, which is still worth having.**
Tampering that does *not* recompute: a careless `UPDATE` or `DELETE`, a
partial restore, file-system corruption, a backup stitched from two
points in time. That is the overwhelming majority of real-world
database damage, and the chain turns it from invisible into loud. What
it does not do is resist someone who edits the table *and* reruns the
hash.

**So: a verified chain is evidence that nothing clumsy happened to this
database. It is not proof that nothing happened.** If you need the
stronger property, it has to be anchored somewhere the writer cannot
reach — an external append-only sink, or signing heads with a key the
database host does not hold. Neither exists today; external
timestamping remains a follow-up topic.

This is local tamper-evidence: it catches DB-only attackers (SQL
injection, misconfigured backups, file-system access) **who do not
recompute**, and not attackers who control the binary itself. For most
self-hosted IdP deployments that is the relevant attack model.

### What sui-id does on startup

On every startup sui-id walks the most recent 5,000 audit rows
newest-first and recomputes each row's hash. The result lands in
the structured log:

```json
{"level": "INFO", "fields": {"event": "audit-log hash chain verified", "checked": 5000, "legacy_unhashed": 0}}
```

If a row's stored hash disagrees with recomputation, the log
entry is at `ERROR` level with a `broken_at_seq` field:

```json
{"level": "ERROR", "fields": {"event": "audit-log hash-chain verification FAILED — tampering or DB corruption suspected", "broken_at_seq": 423}}
```

sui-id **does not refuse to start** on detection. Refusing would
turn a one-row corruption into a denial-of-service for the entire
IdP. The error is loud enough that an operator's monitoring
catches it; the action is for the operator to investigate.

### Setting up an alert

A SIEM or log shipper rule on the literal phrase "hash-chain
verification FAILED" (or the structured field
`broken_at_seq`) is the right place to fire. From the JSON log:

```bash
jq -c 'select(.fields.broken_at_seq) | {at: .timestamp, broken_at_seq: .fields.broken_at_seq}' \
   < /var/log/sui-id/sui-id.log.2026-12-26
```

In a Loki / Grafana setup:

```logql
{job="sui-id"} | json | fields_broken_at_seq != ""
```

### Rows from before v0.17.0

Rows that pre-date this feature have empty `hash` and `prev_hash`
columns. The verifier counts them as `legacy_unhashed` and does
**not** flag them as tampering — they were never hashed in the
first place. Once you upgrade and the next audit event lands,
the chain begins from there.

If you want a fully hashed audit log going forward and you don't
need the historical entries, you can re-bootstrap by truncating
`audit_log` and restarting; new rows will form a clean chain
from row 1. Be aware this destroys investigation evidence — only
do it on a fresh deployment.

## When the audit log cannot be written

Signing in, completing a second factor, and stepping up each write an audit
event as part of the same database transaction as the change they make. If
that event cannot be written, the change is not made. While the audit log is
unwritable, nobody can start a new session or step up an existing one.
Sessions that already exist keep working. The
[threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md)
states the property and its limits; this section is what you will observe.

**What users see.** Every refusal looks like the ordinary failure for that
step, so the screen does not reveal the cause:

| Step | What the user sees |
|---|---|
| Password sign-in (local or directory) | The usual "Sign-in failed" login page, HTTP 401. |
| TOTP or recovery code at the sign-in challenge | The challenge page with its usual "code rejected" message, HTTP 401. The pending sign-in is kept, so a retry works once the log is writable. |
| Passkey at the sign-in challenge | A redirect back to the sign-in page (a pending destination is kept). |
| Federated (upstream) sign-in | A redirect to `/admin/login?fed_error=signin_failed`. |
| Step-up with a TOTP code | The step-up page with its "invalid code" message, HTTP 400. |
| Step-up with a passkey | A JSON `400` with `{"error":"step_up_failed"}`, which the page script shows as a failure. |
| Adding a factor, or an administrator action whose event is recorded atomically (see [Reading `step_up=`](#reading-step_up)) | An error page carrying a request ID. Nothing is changed. |

**What is not counted.** A correct password, second-factor code or passkey that
fails only because the log cannot be written is not counted as a wrong one, and
a wrong password during the outage is not counted either. Failure counters and
lockouts do not move, so the outage cannot lock accounts by itself.

**What you will see in the server log.** Each refusal is logged at error level
with the underlying cause and never with a password, code or session ID. Look
for these messages:

- `sign-in failed for a reason other than invalid credentials; returning the uniform failure response`
- `second-factor sign-in failed for a reason other than a wrong code; returning the uniform failure response`
- `passkey sign-in failed for a reason other than a rejected assertion; returning the uniform failure response`
- `federation: sign-in transaction failed; sign-in refused`
- `step-up verification failed for a reason other than a wrong code`
- `WebAuthn step-up failed for a reason other than a failed assertion`

A burst of these with the same cause (for example a constraint error from the
audit log, or a full disk) is the outage. Check the audit chain first: the
startup check described above reports a broken chain, and the admin console shows
its status. Ordinary wrong passwords are *not* logged at error level, so these
lines are a reliable signal.

**Reading the last hash itself can fail**, separately from writing the new row
-- a corrupt `hash` column, for example. Before RFC 097 stage 3 this was
silently treated as an empty audit log, which could mint a row chained onto an
empty `prev_hash` as though nothing had come before it. It now refuses instead,
with its own message:

- `could not read the last audit record, so the change was not made` -- a
  Class-A command's own state change (user disable, client mutation, signing-key
  rollover, and the sign-in/step-up events above) and its audit record share one
  transaction; neither reaches the database.
- `could not read the last audit record, so this event was not recorded` -- a
  Class-B (fire-and-forget) event could not be recorded; whatever it was
  reporting on already happened and is not undone.

If you see either message: stop the server before anything else writes to the
database. Keep a copy of the database file exactly as it is -- do not run
`VACUUM`, a backup tool that rewrites the file, or anything else that touches
it -- so the corruption can be inspected rather than overwritten. Then restore
from your most recent known-good backup.

**Alert on.** In addition to the events above, alert on `auth.mfa.lockout` (a
fifth consecutive wrong second factor locked an account) and
`auth.step_up.session_revoked` (a session was signed out after five failed
step-ups). Both mean someone holding a password, or a session, is guessing.
