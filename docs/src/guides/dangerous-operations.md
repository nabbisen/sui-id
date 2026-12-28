# Dangerous operations

> **Scope.** This guide covers the eleven operations sui-id classifies
> as **dangerous** — actions that meaningfully reduce the security or
> availability of a user, client, or signing key, or that hand someone
> the means to take over an account. Each one goes
> through the same four-step contract: a confirm screen, a step-up
> re-authentication, the action itself, and a populated audit-log row.

## The four-step contract (RFC 030 + RFC 058 + RFC 060)

Every dangerous action is gated by:

1. **Confirm screen.** All nine of the operations whose POST handler
   requires a `_confirmed=1` field — disable user, delete user, reset
   MFA, issue recovery link, disable client, delete client, rotate
   client secret, rotate signing key and delete signing key — show a
   separate page first, explaining what is about to happen and what is
   reversible. Those pages share one template (`ConfirmScreenData`)
   with the same affordances: identity-of-target line, blast-radius
   summary, reversibility badge, optional reason textarea, cancel
   button.

   Each of the nine POST handlers rejects a request without
   `_confirmed=1` with HTTP 400; the admin console's own Disable /
   Enable controls on the client list, and its Rotate secret / Delete
   controls on the client's edit page, all send it, via the same
   confirm-screen link every other dangerous operation uses (RFC 108
   commit 1).
2. **Step-up.** Immediately before the action runs, the server checks
   that the operator has completed a fresh re-authentication (within
   the last 5 minutes, a fixed constant). Stale sessions are redirected to
   `/me/security/step-up?return_to=…`
   and the action waits. An operator whose account has no second factor
   steps up with a first-factor proof there instead: a password (RFC 154
   D1) — the sign-in itself already counts for the first five minutes —
   or, for a **federated** administrator, a confirmed fresh sign-in at
   its upstream provider (RFC 154 stage 2, D4) — except when issuing a
   recovery link, which is refused outright for an administrator with no
   second factor, whatever kind of first-factor proof it could offer.
   For the five operations recorded atomically (disable user, delete
   user, reset MFA, rotate signing key, issue recovery link) the check is
   repeated inside the transaction that commits the action; if the step-up
   lapsed in between, nothing is changed and the operator is sent to step up
   again.
3. **The action.** Only after both gates pass does the use case
   function in `sui-id-core` execute.
4. **Audit row with note.** The action writes one row to the audit
   log, shown on the page as *Done*. For disable user, delete user, reset MFA,
   rotate signing key and issue recovery link, the row is committed in the same
   transaction as the action, and its note is a list of `key=value` fields: the
   operator-supplied reason as `reason=…` when one was given (always, for a
   recovery link), and `step_up=…`, which records what authorized the action
   (see below). For the other four operations the row is written after the
   action and its note is
   the operator-supplied reason alone; on the self-service routes it is the
   fixed notes listed below. The reason is your forensic signal when
   triaging "why did this happen at 03:00 UTC."

## Operation catalogue

The table below lists the eleven actions and what each gate does in
practice.

| Action | HTTP route | Reversible? | Audit action | What gets revoked along with the primary effect |
|--------|-----------|:-----------:|--------------|-----------------------------------------------|
| **Disable user** | `POST /admin/users/{id}/disabled` | yes | `user.disable` | All sessions, all refresh tokens, all in-flight authorisation codes for the target. |
| **Delete user** | `POST /admin/users/{id}/delete` | no | `user.delete` | Same as disable, plus the user row is soft-deleted (removed from listings, kept in audit trail). |
| **Reset another user's MFA** | `POST /admin/users/{id}/mfa-reset` | yes¹ | `mfa.admin_reset` | Both TOTP and every WebAuthn credential. Active sessions are **not** revoked; the operator is restoring login capability, not logging the user out. |
| **Disable client** | `POST /admin/clients/{id}/disabled` | yes | `client.disable` | All refresh tokens for the client. |
| **Delete client** | `POST /admin/clients/{id}/delete` | no | `client.delete` | All refresh tokens for the client; the client row is soft-deleted. Access and ID tokens already issued are not invalidated: relying parties validate them against JWKS, not the client row. |
| **Rotate client secret** | `POST /admin/clients/{id}/rotate-secret` | no² | `client.rotate_secret` | The old secret hash is replaced. Any application configured with the previous secret will fail authentication until reconfigured. The new plaintext secret is shown once on the response page. |
| **Issue a recovery link** | `POST /admin/users/{id}/recovery-link` | no⁴ | `user.recovery_link.issued` | Every earlier outstanding recovery or password-reset link for the target. Nothing else is revoked at issuance; when the user completes the link, their sessions, refresh tokens and authorisation codes are revoked, as for any password reset. |
| **Rotate signing key** | `POST /admin/signing-keys/rotate` | yes³ | `signing_key.rotate` | A new active key is generated; the previous key is retired but kept in JWKS so already-issued tokens remain valid until expiry. |
| **Delete signing key** | `POST /admin/signing-keys/{id}/delete` | no | `signing_key.delete` | The retired key row is permanently removed. **Will refuse** to delete the currently active key (rotate first). |
| **Rename a user** | `POST /admin/users/{id}/rename` | yes⁵ | `user.username_change` | Nothing is revoked: sessions are bound to the user's id, not their name, and keep working under the new name. The old name is **retired**, not freed — it stays reserved under *People → Retired names* until an administrator releases it (see below). |
| **Release a retired or deleted user's name** | `POST /admin/users/retired-names/{username}/release` | no⁶ | `user.username_release` | Nothing is revoked. A name retired by a rename simply stops being reserved. A name still held by a deleted user's row is reassigned off that row (to the row's own id) so the name itself becomes creatable again. |

¹ "Reversible" in the sense that the user can re-enrol; no permanent
data is lost. But once removed, the codes/passkeys can't be put back.

² "Reversibility" of secret rotation depends on whether the new
plaintext is captured at rotation time. The plaintext is shown once
on the success page and never stored.

³ Old key rows live until you delete them; "rotation" is reversible
to the extent that you can keep both keys published.

⁴ A link cannot be recalled once it has been handed over. Issuing another
link, or disabling or deleting the user, makes it stop working.

⁵ The rename itself can be undone by renaming back, which also takes back
the old (now retired) name — the one exception to "a retired name must be
released before it can be used again." Anything outside sui-id that still
refers to the old name (a note, a support ticket, another system keyed on
it) does not update itself.

⁶ Once released, the name is free for anyone to take, including a
federated or directory first sign-in — there is no way to reserve it again
for the person it used to belong to short of them (or an administrator)
re-taking it before someone else does.

## Issuing a recovery link

A user who has forgotten their password and has no verified email address
cannot use the forgot-password page. From the user's page in `/admin/users`, an
administrator can issue them a **recovery link**. It is a link, never a
password: it is single-use and expires in 30 minutes, the user opens it and
**chooses their own password**, and the administrator never sees or sets one. It
resets the password and nothing else: an account with a second factor still
needs it at the next sign-in, and issuing another link invalidates the earlier
ones. The link works on an instance with no SMTP configured.

**Who may issue one.** An administrator who holds a second factor and has just
stepped up. An administrator with no second factor is told so and refused; the
operation does not fall back to a password-only session.

**Who it may be issued for.** A local, active user who is not an administrator
and is not the person issuing it. Each of the other cases is refused with its
own message and nothing changes:

- **yourself** — change your password on your security page, or use forgot-password;
- **another administrator** — administrators are recovered only from the host,
  with [`sui-id admin user recovery-link`](operators/authentication-hardening.md#issuing-a-recovery-link-from-the-host);
- a **directory or federated** account, whose password is not managed here;
- a **disabled** or **deleted** user.

**What you fill in and what you see.** A reason is required: one line, at most
200 characters, recorded in the audit log. After you confirm, the response shows
the link and, separately, the token text, **once**. Copy it then: leaving the
page does not let you see it again. The token is never in a URL the server
receives, in a redirect, or in a log line. At most five links an hour can be
issued by one administrator; the sixth is refused, and the refusal is logged at
warn level.

**Handing the link over** is the part sui-id cannot do for you, and the only
control against someone talking their way into another person's account:

- deliver it through a channel that authenticates the person, such as a call-back
  to a number already on record, or in person;
- never to an address or number the requester supplies in the same request;
- deliver it immediately, because it expires in 30 minutes.

After the user completes it, `auth.password.reset_completed` carries `origin=web`,
which joins that completion to this issuance's `user.recovery_link.issued` row.

## Self-service dangerous actions

Three actions on `/me/security/*` reduce the user's own account
security. They follow the same step-up contract, and the audit action
name itself tells the self-service path apart from the admin-initiated
one — there is no separate "self" note:

| Action | HTTP route | Audit action | Distinguishing attribute |
|--------|-----------|--------------|--------------------------|
| **Disable own TOTP** | `POST /me/security/mfa/disable` | `auth.mfa.factor_removed` | `method=totp` |
| **Delete own passkey** | `POST /me/security/passkeys/{id}/delete` | `auth.mfa.factor_removed` | `method=webauthn` |
| **Revoke other sessions** | `POST /me/security/sessions/revoke-all-others` | `auth.sessions.revoked` | `trigger=self_service`, plus `count` |

Each also records `step_up`: these commands re-check step-up freshness
in the same transaction before acting. They don't prompt for a reason —
that would be friction on your own account.

## Triaging an unexpected dangerous-action row

When a dangerous row appears in `/admin/audit` and you don't know
why:

1. **Identify the actor.** The `actor` column is the user ID of
   whoever clicked the button. For self-service rows, actor and
   target are the same.
2. **Read the note.** If the operator typed a reason, it's there
   verbatim (as the `reason=` field for disable, delete, MFA reset, key
   rotation and recovery links, whose note also ends in `step_up=…`; as the whole
   note for the others). A recovery link's note reads
   `reason=… via=web expires_at=… invalidated=N step_up=…`. If `note: "self"`, the user did this on their own
   account. If empty (`null`), the operator left the reason textarea
   blank — chase them up.
3. **Look at the surrounding rows.** Dangerous actions usually come
   in clusters during planned maintenance (e.g. one operator
   disabled three users and rotated a key in a 90-second window
   during off-boarding). Isolated single rows at odd hours are the
   signal worth investigating.
4. **Check what authorized it.** Every successful step-up is recorded as
   `auth.step_up.success`, with the `method` (`totp`, `webauthn`, `password`
   — a not-federated account with no second factor, RFC 154 D1 — or
   `federated` — a federated account with no second factor, RFC 154 stage 2
   D4) and the `gate`, the page it was for. For disable user, delete user,
   reset MFA, rotate signing key and issue recovery link, the action's own
   row says what authorized it in a `step_up=` field: `fresh:<method>:
   <seconds>` (the operator stepped up that many seconds earlier, `<method>`
   including `password`/`federated`), or, for `sui-id admin user reset-mfa`
   run from the host, `not_applicable:system_principal` (no session, no actor).
   A row written before RFC 154 may instead read `not_required:
   no_second_factor` — that value no longer occurs for any administrator.
   A row whose value starts `fresh:password:` or `fresh:federated:` is an
   administrator acting with no second factor, and is worth a question.
   The other four
   operations, and the self-service
   actions, do not carry the field; to see whether a step-up preceded one,
   look for an `auth.step_up.success` row by the same actor just before it.
   See [Reading `step_up=`](operators/logging-and-audit.md#reading-step_up) for the queries.

## When a confirm screen is bypassed

The `_confirmed=1` requirement is server-side and cannot be turned
off. If you find a dangerous action that succeeded without going
through the confirm screen, it is a bug, not a configuration option:

1. Capture the request log (URL, headers, form body).
2. File a security issue with the captured details.

The four-step contract has no escape hatch. Operators who need to
script bulk operations should use the OIDC management endpoints (if
implemented for the action) or write a one-off script using the
internal use-case functions in `sui-id-core::admin`. The HTTP step-up gate is
not part of those functions, but each takes an administrator actor bound to a
session, the five operations recorded atomically re-check that session's
step-up inside their transaction, and every one of them still writes its
audit-log row.

## Related references

- RFC 030 — Dangerous-action confirmation gate
- RFC 045 — Operator-supplied reason on disable
- RFC 058 — Step-up enforcement on the four previously unguarded routes
- RFC 059 — `<ConfirmScreen>` template component
- RFC 060 — Audit-note rollout
- RFC 102 — Authentication that cannot be audited does not succeed (step-up
  completion and its evidence)
- [RFC 103](https://github.com/nabbisen/sui-id/blob/main/rfcs/done/103-administrator-issued-account-recovery.md) —
  Administrator-issued account recovery (the recovery link and its handover)
- [Audit event reference](../reference/audit-events.md) — the canonical
  list of action strings and what each one means.
