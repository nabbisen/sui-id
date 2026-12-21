# Self-service security

## Self-service security (`/me/security`)

Every signed-in user — admin or not — has access to a self-service
security overview at `/me/security`. The page is intentionally
narrow in scope: it doesn't expose anything an admin couldn't
also see in `/admin/audit` or `/admin/users`, but it gives a user
the tools to notice unusual activity on their own account
without an operator having to be involved.

The page shows three sections:

- **Two-factor authentication summary.** Whether TOTP is on, how
  many passkeys are registered. Has a "Manage authenticators"
  button that goes to `/me/security/mfa` and
  `/me/security/passkeys`, where the actual enrollment / removal
  lives. (RFC 055 consolidated these onto `/me/security/*`;
  `/admin/profile` survives only as a GET redirect for old
  bookmarks and needs no admin privilege.)
- **Where you're signed in.** Every active session for this user,
  newest first, with the session that issued the request marked
  as "current". Every other row gets a "Revoke" button. Below
  the table, "Sign out everywhere else" sweeps every session
  except the current one.
- **Recent activity.** Up to 30 most recent audit events that
  either name this user as the actor (e.g. `auth.login.success`)
  or as the target (e.g. `mfa.admin_reset`, `auth.lockout`,
  `auth.refresh.theft_detected`). The user is told plainly: if
  you see something here you didn't do, change your password
  and sign out other sessions immediately.

### What ownership means here

The handler enforces ownership server-side: a user can only see
and revoke their *own* sessions. Attempting to revoke another
user's session — by guessing or scraping a session id — produces
the same redirect as revoking an unknown id, so there's no
oracle for distinguishing "session exists" from "session exists
but belongs to someone else". The e2e suite includes a regression
test (`me_security_cannot_revoke_someone_elses_session`) that
pins this behaviour.

### Self-service password change

Since v0.19.0, `/me/security/password` lets a signed-in user
change their own password without an admin reset. The form asks
for the current password, the new password, and a confirmation,
and offers a checkbox (default ON) to "sign out my other browsers
and apps" once the change is committed.

The flow is:

1. CSRF check.
2. Rate limit on the same `Login` bucket the sign-in form uses,
   keyed by client IP. Even though the caller already has a
   valid session, this prevents someone with a stolen cookie
   from grinding the `current_password` field at unbounded rate.
3. Confirmation match check.
4. Verify the supplied current password against the stored hash.
   On mismatch the change is refused with `InvalidCredentials` —
   the same error the regular login path raises.
5. Apply the new-password policy: at least the configured minimum
   (12 by default, raisable — see
   [Password minimum length](#password-minimum-length) — never below
   12, never above 128), at most 256. The current password is verified
   *before* the policy check, so the endpoint cannot be used to test
   whether a string would be an acceptable password through differing
   error messages.
6. Hash and persist.
7. If the "sign out other sessions" box is checked, revoke every
   other session for this user and revoke every active refresh
   token. The current session stays alive — otherwise the user
   would be bounced back to the login page the moment they save
   the form, which feels broken.
8. Append a `auth.password.changed_self` audit event recording
   how many sessions and refresh tokens were swept.
9. If the user has an email address on record, send a password-change
   notification to it (through the outbox; see
   [Operational model](email.md#operational-model)). This is best-effort: a
   failure is logged and does not roll the change back.

The wrong-current-password branch deliberately **does not**
trigger the account lockout that the public sign-in form does.
Brute-forcing the current-password field requires a valid cookie
to begin with; raising lockouts here would let a user lock
themselves out by typo. The IP-keyed rate limit still applies.

There is no "must change password" flag. An earlier version of the
product stored one and documented it, but nothing ever read it, so it
was removed (RFC 115). A password an administrator did not choose is
now the only kind: accounts are created without one, and their holder
sets it through a recovery link.

### Password minimum length

An administrator can raise the minimum password length from *Sign-in
settings*, under *Sign-in* in the console's sidebar, between 12 and
128 characters inclusive — it can never be set below 12, and an
auditor sees the current value but no form to change it. The default
is 12.

This minimum applies to every **new** password — a reset, a
self-service change, an admin-issued recovery link — in whichever
language the page is shown in. It does not apply retroactively: a
password that already satisfies a lower, earlier minimum keeps
working, and is only held to the new minimum the next time it's
changed. Dev mode (`--dev`) always uses 8 regardless of this setting.

Raising it is recorded as a `settings.password_min_len.changed`
audit event naming the old and new values.

### Audit trail

The bulk-revoke action emits an `auth.sessions.revoked` audit event
(`trigger=self_service`) recording how many sessions were swept. A
single-row revoke emits its own
[`auth.session.revoked`](../../reference/audit-events.md#authentication-events)
event, also `trigger=self_service`. If you need finer-grained
accounting beyond these, ship the `sessions` table to your SIEM
periodically alongside the audit log.

### What `/me/security` deliberately does **not** do

- Long-form session metadata (browser fingerprint, IP, user
  agent). The session table does not record IP or User-Agent
  today; we'd add it deliberately rather than as a side effect
  of building this page.
- Cross-account view. Admins do *not* get extra rows here — they
  see only their own sessions, like everyone else. The `/admin/`
  pages are the place for cross-account work.

### Things `/me/security/password` deliberately does **not** do

- Require a second factor again. Step-up authentication shipped in RFCs 058–060 and
  gates irreversible and system-wide actions; password change is
  deliberately exempt from it. The session is already elevated by a second
  factor if the account requires two-factor authentication at sign-in.
- Block re-using the same password. The check would be cheap to add
  (verify-against-old-hash before upsert), but a reuse policy belongs
  with password history, which sui-id does not keep.

