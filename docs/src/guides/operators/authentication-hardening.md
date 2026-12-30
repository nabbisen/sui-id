# Two-factor authentication and lockout

## Two-factor authentication

sui-id supports two second factors: TOTP (RFC 6238 authenticator
app) and WebAuthn (passkeys / hardware authenticators). Each person sets them up
on their own account page, and can have both. **An administrator or an auditor needs at
least one to use the console**; for everybody else it is their choice. There is no
setting that requires it of all users.

- **TOTP** is set up by scanning a QR code or pasting a Base32
  secret. On confirmation the user gets eight single-use recovery
  codes; they are shown once.
- **Passkeys** are registered via the browser's
  `navigator.credentials.create()` API. The user can have many — a
  YubiKey, a phone-based platform authenticator, and a backup
  device, for instance. Each is named by the user.

With a second factor set up, a password alone no longer signs the person in. If they have
both kinds, either one is enough.

Setting up or removing a second factor needs proof that it is really the account's owner,
unless they gave one in the last five minutes; signing in counts. Somebody who has a second factor
uses that. Somebody who has none uses their password, or signs in again at their
identity provider if they have no password here.

Five wrong proofs in a row end that sign-in. The page also takes at most ten tries a
minute from one client address, and then answers `429 Too Many Requests`. A recovery code
is for signing in only: it is not accepted as proof, and a sign-in with one does not count
as proof either.

The audit log records every relevant event: `auth.mfa.factor_added`,
`auth.mfa.factor_removed`, `auth.step_up.success`, `auth.step_up.failure`,
`auth.step_up.session_revoked`, `auth.mfa.success`, `auth.mfa.failure`,
`auth.login.password_ok_mfa_required`, `auth.federation.mfa_required` (the
same, after a sign-in through an identity provider). See the [audit event reference](../../reference/audit-events.md#self-service-two-factor-authentication-and-passkey-events)
for what each records.

### Admin-initiated MFA reset

Somebody who has lost every second factor, and has no recovery code left, cannot
sign in. **Before you help, make sure that the person asking owns the account**, for
example by calling back a number you already have.

Open the person's page under *People → Users* and choose **Reset two-factor**. This deletes the user's TOTP enrolment (if
any) and every registered passkey. The user can then sign in with
password alone and is free to re-enrol whichever factors they want.

The reset is recorded as `mfa.admin_reset` in the audit log, with
the actor (the admin who performed it), the target (the user reset),
and a note of what was removed. **Look at these records from time to time**: a
reset weakens an account, and should always have a known reason.

The reset does **not** revoke the user's existing sessions or
refresh tokens. To end those too, disable the account and enable it again,
on the same page.

### A sole administrator who lost every factor

The web reset needs an administrator who can still sign in and pass a
step-up. If the only administrator has lost every second factor, no one
can use it. Recover from the host instead, with the same access you use
for backups (the config file and the master key):

1. Confirm who is asking. The command trusts whoever can run it on the
   host; it does not verify the person behind the account.
2. Run:

   ```sh
   sui-id admin user reset-mfa --username alice \
       --reason "lost every factor; ticket OPS-42" \
       --config /etc/sui-id/sui-id.toml
   ```

   It removes the user's TOTP enrolment and every passkey, and prints
   what it removed. The reason is required and is stored in the audit
   note. It refuses an unknown or deleted user, and changes nothing if
   the audit record cannot be written.
3. The administrator signs in with their password, and sets up a new second factor
   straight away. The console stays closed until they have.
4. Check the audit log. The event is `mfa.admin_reset` with no actor
   and `via=cli` in the note:

   ```sql
   SELECT at, target, note FROM audit_log
   WHERE action = 'mfa.admin_reset' AND note LIKE '%via=cli%'
   ORDER BY seq DESC;
   ```

As with the web reset, existing sessions are not revoked.

### Issuing a recovery link from the host

A user who has forgotten their password and has no verified email address
cannot use `/forgot-password`. An administrator can issue them a recovery
link from the admin console (see
[Dangerous operations](../dangerous-operations.md#issuing-a-recovery-link)), but
**not** for another administrator whose account has been used, and not when the only administrator is the
one who is locked out. For those, and as the last resort in general, issue the
link from the host, with the same access you use for backups (the config file
and the master key). It works for any local account, including the sole
administrator, and while the server is running.

1. Confirm who is asking, through a channel that authenticates the person.
   The command trusts whoever can run it on the host.
2. Run:

   ```sh
   sui-id admin user recovery-link --username alice \
       --reason "caller verified by call-back to the number on record; ticket 4711" \
       --config /etc/sui-id/sui-id.toml
   ```

   It prints the link and the token text on **stdout**, once. What it did, and
   any refusal, go to stderr; neither carries the token. Capture stdout somewhere
   only you can read, and do not paste it into a ticket. The link is
   single-use, expires in 30 minutes, and invalidates every earlier link for
   that user.
3. Give the link to the person, immediately, by the channel you verified them
   on. **Never to an address or number the requester supplied in the same
   request.** The link is the only control against someone talking their way to
   another person's account: nothing in sui-id can tell who is on the other end.
   If the link's fragment (the part after `#`) is lost in transit, they can
   paste the token text into the reset page.
4. They open the link and **choose their own password**; you never see it. They
   still pass their second factor at the next sign-in. If they have lost that
   too, follow with `sui-id admin user reset-mfa` (above).

The reason is required (at most 200 characters, no control characters) and is
stored in the audit note. Only local accounts are eligible: an unknown, disabled,
deleted, directory or federated user is refused, with a message and a non-zero
exit, and nothing changes. At most five links an hour can be issued this way; the
count is read from the database, so it holds across separate runs. It needs no
SMTP.

Check the audit log. The issuance is `user.recovery_link.issued` with no actor
and `via=cli` in the note; when the user completes it, `auth.password.reset_completed`
carries `origin=cli`:

```sql
SELECT at, target, note FROM audit_log
WHERE action = 'user.recovery_link.issued' AND note LIKE '%via=cli%'
ORDER BY seq DESC;

SELECT at, target, note FROM audit_log
WHERE action = 'auth.password.reset_completed' AND note = 'origin=cli'
ORDER BY seq DESC;
```

An issuance with no completion after 30 minutes is a link that was never used.

### The account-page recovery line

Neither issuing nor completing an administrator- or operator-issued link
sends any mail (see [Email features](email.md#email-features)). So the user
learns about it, other than from the handover itself, through their own
`/me/security/overview` page, which shows one line about their own
most recent recovery-link event — that a link was issued
for them (and by whom, generically: "an administrator" or "the host
operator", never a name), or that their password was last reset through
one (and through which origin — an emailed link, an administrator's, or
the operator's). It never shows a token, a reason, or an actor's identity.
A user with no such event sees nothing there. This is the only place in
the product a user sees this on their own, so if they say "I don't
remember resetting my password", this is where to point them.

## WebAuthn / passkey requirements

WebAuthn imposes two requirements on the deployment:

- The browser must reach sui-id over **HTTPS**, except for
  `localhost` (which the spec excludes from the HTTPS rule for
  development convenience).
- The `server.issuer` URL's host part is the WebAuthn relying-party
  id. It must not change after users have registered passkeys; if
  it does, every passkey breaks. Treat the issuer URL as
  immutable from the moment the first user registers a passkey.

The proxy examples in the [deployment guide](../deployment.md#5-https-termination)
meet both.

## Account lockout

After several wrong passwords in a row, sui-id locks the account for a while, and
refuses even the correct password. This is separate from the
[rate limit](../../reference/configuration.md#rate-limits) for each client address: the lock protects one
account from many addresses, and the limit protects many accounts from one address.

### The backoff curve

The first two failures cost nothing. From the third on, the lock grows quickly:

| Consecutive failures | Lock window |
| -------------------- | ----------- |
| 1, 2                 | none        |
| 3                    | 30 seconds  |
| 4                    | 1 minute    |
| 5                    | 5 minutes   |
| 6                    | 30 minutes  |
| 7                    | 2 hours     |
| 8                    | 6 hours     |
| 9                    | 12 hours    |
| 10+                  | 24 hours    |

Each value is then capped by the `[security] max_lockout` setting.

A completed sign-in clears the counter and lifts any active lock. For an
account with a second factor, the sign-in completes when the second factor is
accepted, not when the password alone is verified.

**A credential change also clears the password lockout.** Completing a
password-reset link, or changing one's own password, clears the password
failure count and lifts the lock in the same transaction that writes the new
password — so a user is not refused, as "invalid credentials", for the
password they set seconds earlier. It clears **only the password lockout**: a
lock set by the second-factor lockout (below) is kept, and the second-factor
failure count is never touched, because a reset link proves nothing about the
second factor. The audit row (`auth.password.reset_completed` or
`auth.password.changed_self`) carries `lockout_cleared=<count>` when there was
something to clear, so an `auth.lockout` row followed by one of these reads as
what happened. Whoever completes the reset is told, in the response to that
completion and nowhere else, that the lock was cleared and, if a second-factor
lock is kept, the time it lifts; the sign-in form itself never says an account
is locked.

### Second-factor failures

Wrong TOTP codes, recovery codes and passkey assertions at the sign-in
challenge are counted separately, per user. Each is an `auth.mfa.failure` row
with the consecutive `count`. Because the count belongs to the user, starting a
new sign-in with the password does not reset it. The fifth consecutive wrong
second factor locks the account for the backoff window for five failures
(five minutes, subject to the cap below), removes every pending sign-in for that
user, and writes `auth.mfa.lockout` with `count` and `locked_for_secs`. A
completed sign-in clears the count.

### Configuring the cap

```toml
[security]
max_lockout = "24h"
```

Allowed values, picked from a fixed set so a typo can't put the
cap somewhere wild: `"15min"`, `"1h"`, `"4h"`, `"12h"`, `"24h"`,
`"48h"`. Default is `"24h"`. The 48-hour ceiling is deliberate —
locking past two days is more likely to lock out a real user
(post-vacation, post-weekend) than to deter an attacker, who has
long given up by then.

A lower cap lets a real user back in sooner, and gives an attacker more tries a day. A higher
one does the opposite, and means that somebody has to unlock the account now and then.

### Recovering a locked-out user

Clear the lock from the host. If they have forgotten the password, issue a
[recovery link](../dangerous-operations.md#issuing-a-recovery-link) instead; using it clears the lock too.

```bash
sui-id admin user unlock --username alice --config /etc/sui-id/sui-id.toml
```

This resets the password-failure count and the second-factor failure count
to 0 and removes any active lock. The account is immediately ready for
sign-in: a wrong second-factor code straight after an unlock counts as the
first, not the sixth. The action is recorded in the audit log as
`admin.user.unlock`.

### What this looks like in the audit log

The relevant events:

| Event                  | Meaning                                           |
| ---------------------- | ------------------------------------------------- |
| `auth.login.failure`   | Wrong password (or unknown user, or disabled, or locked). The audit row's `note` says which. |
| `auth.mfa.failure`, `auth.mfa.lockout` | A wrong second factor, and the lockout it triggered (see above). |
| `auth.lockout`    | A failed attempt that *just* triggered or extended a lock. Includes the consecutive-failure count and the new window length in the note. |
| `admin.user.unlock`    | An admin cleared the lock via the CLI.            |
| `auth.password.reset_completed`, `auth.password.changed_self` | A credential change. With `lockout_cleared=<count>`, it also cleared that many counted password failures and any live password lock. |

An alert on `auth.lockout` tells you that somebody is guessing an account's password.

### Nobody can tell from outside

The sign-in page never says that an account is locked, disabled, or does not exist.
The answer is the same as for a wrong password (`401 Unauthorized`), and it takes about the
same time, because sui-id checks a password in every case.

So when somebody says that their correct password is refused, look in the audit log: the note of
`auth.login.failure` has the reason.
