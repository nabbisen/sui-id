# Passwords and the account page

Everybody who can sign in has an account page, *My account* (`/me/security`),
whatever their role. There they can, without asking anybody:

- set up and remove an authenticator app and passkeys, and make new recovery codes;
- change their password;
- see where they are signed in, end one of those sign-ins, or all the others;
- see what happened to their account lately: the last ten events;
- verify or change their email address;
- choose their language;
- see which apps they gave access to, and take it back (`/me/apps`).

If they see something they did not do, they should change the password and sign out everywhere
else.

## Changing one's own password

It asks for the current password. *Sign out my other browsers and apps* is ticked
at the start: it ends every other sign-in and all refresh tokens, and keeps
this one.

Wrong tries are limited to ten a minute for each client address, together with sign-ins. They do
not lock the account, since only somebody already signed in can make them.

If the account has an email address, a notice goes there. If the notice cannot be sent, the change stays.

It does not ask for the second factor again, and does not stop anybody
from choosing an old password again: sui-id keeps no password history.

## Password minimum length

Under *Sign-in → Sign-in settings*, from 12 to 128 characters. It starts at 12, and can never be lower.

It counts for every **new** password, wherever it is set. A password that people already
have goes on working, until they change it. A higher minimum is saved at once. A lower one asks
you to confirm, and for proof that it is you.

No password can be longer than 256 characters. [Dev mode](../../getting-started/dev-mode.md) always uses 8.

## Checking passwords against known breaches

Also under *Sign-in settings*. New passwords are compared with the *Have I Been Pwned* list:

| Mode | What it does |
|---|---|
| **Off** | No check. No request leaves the server |
| **Warn** (at the start) | Accepts the password, and notes a match in the audit log. **The person is not told** |
| **Block** | Refuses a password that is on the list |

The password never leaves the server: only the first five characters of its SHA-1 hash are
sent, to `api.pwnedpasswords.com`. If the service cannot be reached, the
password is accepted, also under **Block**, and the audit log says `hibp=unavailable`.

## In the audit log

- `auth.password.changed_self`: somebody changed their own password. The note says how
  many sign-ins and refresh tokens it ended.
- `auth.session.revoked` and `auth.sessions.revoked`, with `trigger=self_service`:
  they ended one, or all the others.
- `settings.password_min_len.changed` and `settings.hibp_mode.changed`: you changed a rule.

## What `/me/security` deliberately does not do

- **It shows no IP address or browser** for a sign-in. sui-id does not
  record them with a session.
- **It shows nobody else's account**, not even to an administrator. The console is for that.
