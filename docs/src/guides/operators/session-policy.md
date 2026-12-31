# Session policy

A sign-in lasts **12 hours** at most, however the person signed in. Two settings can
make it shorter. They are in the console, under *Security → Sessions and
lockout*, and apply to everybody.

| Setting | What it does | Values |
|---|---|---|
| **Idle timeout** | Ends a sign-in that has not been used for this many seconds. Protects a shared machine that somebody walked away from | `1` to `2592000` (30 days). `0` turns it off |
| **Sessions per account** | When a new sign-in would exceed the number, the oldest one ends. Nobody sees an error | `1` to `1000`. `0` turns it off |

Changes work like this:

- **Stricter** (shorter, or fewer) is saved at once. **Weaker**, or off, shows
  what will change, and asks for proof that it is you.
- A new idle timeout applies to every sign-in, also to those already open.
- **Do not set it below 300 (5 minutes).** sui-id notes the use of a sign-in at most once a minute, so
  a very small value also ends sign-ins that are in use. Administrators are then signed out before they can
  change it back.
- A new number of sessions applies at each person's next sign-in. It ends nothing
  by itself.

These are about sign-ins at sui-id. An application has its own session, which goes
on until the application ends it or asks sui-id again.

**What counts as use:** opening a sui-id page, and going to an application through
sui-id. An application can also ask sui-id silently whether somebody is signed in
(`prompt=none`). That does not count, because nobody may be there. After the idle
timeout, the person signs in again and then arrives at the application.

## In the audit log

- `settings.idle_timeout.changed` and `settings.max_sessions.changed`: the
  setting, with `old`, `new` and `step_up`.
- `auth.session.revoked`: a sign-in ended. `trigger=idle_timeout` is this page's
  timeout.
- `evicted=N`: the new sign-in ended N older ones, because of the number of sessions. It is in the
  record of the sign-in: `auth.login.success`, `auth.mfa.success` after a second factor, or
  `auth.federation.signin.success` through an identity provider.
