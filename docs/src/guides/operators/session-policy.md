# Session policy

Two server-wide knobs govern how long a sign-in stays usable, set from the
admin console under **Security → Sessions and lockout** — not in
`sui-id.toml`, which only governs sign-in policy (see
[Configuration reference](../../reference/configuration.md)).

## Idle timeout

Ends a session after it sits unused for this many seconds. `0` disables
it — a session then lasts until its fixed lifetime, regardless of
activity: 12 hours for a local sign-in, or 24 hours for a directory or
federated one. Valid range: `0 < N ≤ 2,592,000` (30 days).

A session a person left signed in on a shared or unattended machine is the
risk this bounds: the shorter the timeout, the sooner that machine stops
being a usable session for anyone who finds it unlocked.

## Concurrent session cap

Caps how many sessions one account may hold open at once. `0` disables the
cap. Valid range: `1 ≤ N ≤ 1000`. Once exceeded, the oldest session is
auto-revoked (FIFO) the moment a new one would put the account over the
limit — no action needed from the person signing in, and no error shown to
them either.

This bounds how many stolen or forgotten sessions can accumulate per
account, not how many *people* can be signed in — there's no concept of a
shared account here.

## Changing either value

Lowering a value (a shorter timeout, a lower cap) or turning one on from off
is a **strengthening**: it saves immediately, no extra confirmation, and the
audit row records `step_up=not_required:strengthening`.

Raising a value, or turning one *off*, is a **weakening**: the settings page
asks for a fresh step-up (a code, a passkey, or your password if you signed
in more than five minutes ago) before showing a confirmation screen naming
the old and new value and what changes for every account. The step-up is
re-checked at the moment you confirm, not just when the page first loaded.

An unchanged value — confirming the form without actually changing the
number — writes nothing and records nothing.

Changing the idle timeout applies to every session from that point on,
including sessions already open: there's no grandfathering of a session
that started under a looser setting. Changing the concurrent session cap
applies to every account from that point on, but a session already open
is not retroactively counted against a lower cap — it takes effect at
that account's next sign-in.

## Audit trail

| Event | Written when |
|---|---|
| [`settings.idle_timeout.changed`](../../reference/audit-events.md#server-settings-events) | The idle timeout is saved, strengthened or weakened. Attributes: `old`, `new` (seconds), `step_up`. |
| [`settings.max_sessions.changed`](../../reference/audit-events.md#server-settings-events) | The concurrent-session cap is saved, strengthened or weakened. Attributes: `old`, `new`, `step_up`. |
| [`auth.session.revoked`](../../reference/audit-events.md#authentication-events) | A session ends, for most reasons. Note field `trigger`: `idle_timeout` for this page's own timeout firing, plus `self_signout`, `self_service` and `replaced_by_sign_in` for the other ways a session ends. A session ended by the concurrent cap is the exception: it is recorded as `evicted=1` on the new sign-in's own `auth.login.success` event, not as a separate `auth.session.revoked` row. |

A sweep of session rows revoked by the idle timeout or the concurrent cap
appears in the same `sessions` table your other session accounting already
reads — see
[Self-service security § What `/me/security` deliberately does not do](self-service-security.md#what-mesecurity-deliberately-does-not-do)
for what the table does and does not record (no IP, no User-Agent, by
design).
