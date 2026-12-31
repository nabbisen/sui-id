# Logging and the audit log

## Logging

sui-id keeps two records. The **server log** is for finding out why something went
wrong. The **audit log** says who did what, and is a table in the database that you read under
*Security → Audit log*.

The server log goes to standard output, so under systemd it is in the journal
(`journalctl -u sui-id`). `format = "json"` is for a program that collects logs, and
`format = "fmt"` for reading. `file` writes it to a directory as well, one file a day; sui-id never
deletes old ones. The [configuration reference](../../reference/configuration.md#log) has every setting.

The setup link goes to standard error only, not through the log. Under systemd the
journal still receives it, until setup is done.

### Request correlation

Every request has an ID, and every log line written while answering it carries that ID. **The error page
shows it**, so somebody who reports an error can tell you, and you find the lines.

The ID is also in the response's `X-Request-Id` header. If the request already had one
(letters, digits, dash, dot and underscore, up to 64), that one is kept.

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

Every request writes at least two lines: `request received`, and `request completed` with `status`
and `latency_ms`.

To have the same ID in your proxy's log, let the proxy make it. Caddy:

```
header_up X-Request-Id {http.request.uuid}
```

nginx:

```
proxy_set_header X-Request-Id $request_id;
```

### Security events

They are in the audit log, and most of them only there. So **query the table, not the server
log**. Every event is in the [audit event reference](../../reference/audit-events.md). Alert on these:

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

Every dangerous action records in its note what authorized it:

| Value | Meaning |
|---|---|
| `fresh:<method>:<seconds>` | The person proved who they are, this many seconds before. `totp` is an authenticator app and `webauthn` a passkey. `password` and `federated` mean that the account had **no second factor**: the proof was its password, or a new sign-in at its identity provider |
| `not_required:strengthening` | A setting was made stricter, which needs no proof |
| `not_applicable:system_principal` | Done on the host with a `sui-id admin user` command. The row has no actor, and `via=cli` |

Older rows can have `not_required:no_second_factor` (before `0.98.0`), which means that nothing was
asked, or no `step_up` at all.

To see dangerous actions by accounts without a second factor:

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE note LIKE '%step_up=fresh:password:%'
   OR note LIKE '%step_up=fresh:federated:%'
   OR note LIKE '%step_up=not_required:no_second_factor%'
ORDER BY seq DESC;
```

### Searching for a reason

A reason is free text, and is stored **encoded**: a space becomes `%20`, and `=`
becomes `%3D`. So a reason cannot pretend to be another field. Search for the encoded
form with `instr`, because `%` has a meaning of its own in `LIKE`:

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE instr(note, 'reason=lost%20authenticator') > 0;
```

[The note format](../../reference/audit-events.md#the-note-format) has the rules, and says how to
read older rows, which were not encoded.

## Audit log integrity

Each row holds a hash of its own content and of the row before it. Changing or deleting a
row therefore breaks the chain, unless every later hash is computed again.

**A chain that verifies means that nothing careless happened. It does not prove that nothing
happened.** It catches a stray `UPDATE` or `DELETE`, a partial restore, and damage to the file. It does
not catch somebody who can write to the database and computes the hashes again: the
method is public and uses no key. If you need more than that, copy the log to a place where the server cannot
change it.

### What sui-id does on startup

It checks the newest 5,000 rows, and writes one line to the server log:

| Line | Level | Meaning |
|---|---|---|
| `audit-log hash chain verified` | `INFO` | The checked rows are in order |
| `audit-log hash-chain verification FAILED — tampering or DB corruption suspected` | `ERROR` | A row does not match. `broken_at_seq` says which |
| `audit-log chain verification could not run` | `ERROR` | The rows could not be read, so **nothing is known**. `detail` says why. Also recorded as `audit.chain.verification_failed` |

sui-id starts in every case: one damaged row should not stop everybody from signing
in. So **you** have to notice. *Security → Audit log* and *System → About this server* check the chain
as well, and show the result.

`legacy_unhashed` counts rows from before `0.17.0`, which had no hash. They are not an
error.

### Setting up an alert

Alert on both errors. In the JSON log they are the only lines at `ERROR` level from
`sui_id_core::audit_chain`:

```bash
jq -c 'select(.level == "ERROR" and .target == "sui_id_core::audit_chain")' \
   < /var/log/sui-id/sui-id.log.2026-12-26
```

In Loki:

```logql
{job="sui-id"} | json | level="ERROR" | target="sui_id_core::audit_chain"
```

### If the chain is broken

1. **Keep a copy of the database file** before you do anything else. It is the evidence.
2. Look at the row that `broken_at_seq` names, and at those around it. Was
   there a restore, a full disk, or somebody working in the database by hand?
3. Compare with a backup from before that row.

**Do not empty the table to make the error go away.** The error stops by itself
once 5,000 newer rows have been written, and the damaged row stays where it is.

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
console's audit log shows its state. Ordinary wrong passwords are *not* logged at error level, so these
lines are a reliable signal.

Two messages mean that sui-id could not read the audit log it already has:

- `could not read the last audit record, so the change was not made`: nothing was
  changed.
- `could not read the last audit record, so this event was not recorded`: what the
  event is about did happen. Only its record is missing.

The database file is probably damaged. Stop sui-id, and keep a copy of the file as
it is, with the `-wal` and `-shm` files beside it. Then
[restore the last good backup](backup-and-restore.md).
