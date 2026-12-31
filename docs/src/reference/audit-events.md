# Audit event reference

Every action that sui-id records in the audit log uses a stable,
dot-separated lowercase event name. These names are safe to use in
log-search queries and SIEM rules — they will not change between releases.

The audit log is append-only and protected by a SHA-256 hash chain.
Use **Admin console → Audit log** to filter by event prefix or export to CSV.

**"Label" below is the event's English `audit_event_*` string**
(`crates/sui-id-i18n/src/strings.rs`), the same text a page renders once it
reads the recorded outcome through `registry::event_meaning` (RFC 104 D1-D5)
rather than the raw event name. A test binds every registered and retired
event to a label in every locale in `Locale::ALL`, and to this table, in
both directions — this column cannot drift from the English string, or
from the event list, without failing it.

**A note field named `evicted`**, wherever it appears below, counts
older sessions revoked at sign-in to stay within the concurrent-session
cap — never the session this sign-in itself just created.

## Authentication events

| Event name | Label | Description |
|---|---|---|
| `auth.login.success` | Sign-in | A sign-in that needs no second factor succeeded: a local password, or a user-source (LDAP) password. Note fields: `evicted`; for a user-source sign-in also `source` and `stable_id`. A user with a second factor completes with `auth.mfa.success` instead. |
| `auth.login.failure` | Sign-in | The password did not match (counted toward a lockout; note field `count`), or the attempt was refused before any credential check: unknown username, disabled or deleted account, locked account (the note says which). |
| `auth.lockout` | Sign-in; account now locked | A wrong-password attempt set a new progressive lockout: the third consecutive failure, or the first wrong password after an earlier lock has expired (the counter carries on from where it was, so the new window, `locked_for_secs`, is longer). A sign-in attempt while already locked is refused before the password is even checked and does not fire this event or touch the counter — it writes `auth.login.failure` with reason "account locked" instead. |
| `auth.login.password_ok_mfa_required` | Password accepted; second step asked for | Password was correct but the two-factor authentication challenge is pending. |
| `auth.mfa.success` | Second sign-in step | A second factor completed the sign-in: a TOTP code, a recovery code or a passkey assertion. Note fields: `method` (`totp`, `recovery_code`, `webauthn`) and `evicted`. |
| `auth.mfa.failure` | Second sign-in step | TOTP code, recovery code or passkey assertion failed verification at sign-in; the note carries the consecutive `count` for the user. |
| `auth.mfa.lockout` | Second sign-in step; account now locked | The fifth consecutive wrong second factor: pending sign-ins removed and the account locked. |
| `auth.password.changed_self` | Password changed | User changed their own password via `/me/security/password`. Note fields `sessions_revoked` and `refresh_tokens_revoked` count what the "revoke other sessions" checkbox on that form swept — both zero when it was left unchecked. When the new password appears in a known breach and the breach check is in `warn` mode, the change is allowed and the note also carries `hibp=warned`; when the breach check could not run at all and the password went through unchecked on the fail-open policy, the note carries `hibp=unavailable` instead (RFC 104 D9 — the same two values `auth.password.reset_completed` carries, from the same one definition). When the change cleared a non-zero password failure count or a live password lock, the note also carries `lockout_cleared=` with the count it cleared; it is absent otherwise. |
| `auth.password.reset_requested` | Password reset asked for | User submitted the forgot-password form. |
| `auth.password.reset_email_sent` | Sending a password reset email | A password-reset email was queued successfully. |
| `auth.password.reset_email_failed` | Sending a password reset email | The password-reset email could not be delivered. |
| `auth.password.reset_throttled` | Password reset asked for; too many already | The forgot-password rate limit was reached for this address. |
| `auth.password.reset_completed` | Password set through a reset or recovery link | Password was successfully changed via a reset link. The note records `origin=` — `email` (the forgot-password flow), `web` (issued by an administrator) or `cli` (issued by the operator). When the new password appears in a known breach and the breach check is in `warn` mode, the reset is allowed and the note also carries `hibp=warned`; when the breach check could not run at all and the password went through unchecked on the fail-open policy, the note carries `hibp=unavailable` instead. When the reset cleared a non-zero password failure count or a live password lock, the note carries `lockout_cleared=` with the count it cleared. |
| `auth.email.verification_requested` | Asking for an email verification link | User asked for a link to verify the email address on their account, from the account page. On success the note carries `token_id=` naming the issued link; on refusal it carries `reason=` (`directory`, `no_address`, `already_verified`, `smtp_unconfigured`) or, when the user already has three outstanding links, `outstanding=` with the count. |
| `auth.email.verification_email_sent` | Sending an email verification link | A verification-link email was queued successfully. Note field `token_id=`. |
| `auth.email.verification_email_failed` | Sending an email verification link | The verification-link email could not be delivered. Note field `token_id=`. |
| `auth.email.verified` | Email address verified | User confirmed a verification link while signed in as the account it was issued for. Note field `token_id=` naming the link that was consumed. From this release, a password-reset link is sent only to a verified address. |
| `auth.email.change_requested` | Asking to change the email address | User asked to change the email address on their account, from the account page. This always succeeds from the user's own point of view: when the new address already belongs to another account, the request is recorded but no confirmation link is issued to the user who asked — this is deliberate, so neither outcome reveals whether an address is registered. Requires a fresh step-up, re-checked in the same transaction. Note field `change_request_id=` naming the issued request, or `outcome=address_in_use` when no request was actually created, and `step_up`. |
| `auth.email.change_email_sent` | Sending a message to the new email address | The confirmation-link email for an address change was queued successfully, or the "this address is already in use" notice was, when the requested address belongs to another account. Note field `request_id=`, absent for the latter. |
| `auth.email.change_email_failed` | Sending a message to the new email address | The confirmation-link email for an address change could not be delivered. Note field `request_id=`. |
| `auth.email.change_notice_sent` | Sending a notice to the previous email address | A notice about the pending or completed address change was queued to the account's *previous* address, when it had one. Note field `request_id=`. |
| `auth.email.change_notice_failed` | Sending a notice to the previous email address | The notice to the account's previous address could not be delivered. Note field `request_id=`. |
| `auth.email.changed` | Email address changed | User confirmed a pending email change while signed in as the account it was issued for. Every outstanding password-reset and email-verification link for the account is revoked. Note field `change_request_id=` naming the request that was consumed. |
| `auth.email.change_cancelled` | Email address change cancelled | User cancelled their own pending email change. |
| `auth.refresh.rotated` | App stayed signed in | A refresh token was exchanged for a fresh access/refresh token pair (the normal, routine case). |
| `auth.refresh.theft_detected` | Reuse of an old app sign-in; app signed out | A refresh token was presented that had already been rotated, indicating a possible token theft. The entire token family is revoked. |
| `auth.session.revoked` | Signed out of one session | One session was revoked: by idle-timeout, the operator's own sign-out, the user's own self-service revoke, or a new sign-in replacing the one the browser already held. Note field `trigger` (`idle_timeout`, `self_signout`, `self_service`, `replaced_by_sign_in`). |
| `auth.sessions.revoked` | Signed out of several sessions | Every session for a user was revoked at once: an application's sign-out ([Logout](oidc-api.md#logout)), or the user's own "sign out other sessions" button. The actor is always the user. The self-service trigger requires a fresh step-up, re-checked in the same transaction, and records `step_up`; RP-initiated logout does not. Note fields `trigger` (`rp_initiated_logout`, `self_service`), `count`, `identified_by` (`session` for every row since `0.102.0`; rows from earlier versions may have `id_token_hint`, and then no actor) and, for the self-service trigger only, `step_up`. |
| `auth.smtp_config.changed` | Mail server settings changed | Administrator saved new SMTP settings on the direct (no-confirmation) path — only when server, port, TLS mode and user name all matched what was already stored, no password was typed, and mail was not being switched off. |
| `auth.consent.revoked` | App no longer allowed to use the account | A user revoked a client's access via `/me/apps`, deleting the grant and every refresh token it holds. No row if there was no grant to revoke. |
| `auth.consent.granted` | App allowed to use the account | A user approved a client's requested scopes. Note field `change` (`granted` for a first approval, `updated` when the user already had a grant for this client). |

## User management events

Every event below whose own row names a `step_up` attribute records what
authorized it, in a `step_up` note field, written in the same transaction as
the action: `user.disable`, `user.enable`, `user.delete`, `user.role_change`,
`user.username_change`, `user.username_release`, `mfa.admin_reset`,
`user.recovery_link.issued`, `signing_key.rotate`, `signing_key.delete`,
`client.create`, `client.update`, `client.update_form`,
`client.app_identity_changed`, `client.disable`, `client.enable`,
`client.delete`, `client.rotate_secret`, `federation.provider.enabled`,
`federation.provider.disabled`, `federation.provider.deleted`,
`federation.link.deleted`, `auth.email.change_requested`,
`user.email_change_requested`, `auth.mfa.factor_added`,
`auth.mfa.factor_removed`, `auth.sessions.revoked`,
`settings.pending_change.applied`, `settings.pending_change.binding_failed`,
`settings.hibp_mode.changed`, `settings.idle_timeout.changed`,
`settings.max_sessions.changed` and `settings.password_min_len.changed`
(`0.99.0` stage 1 §3.1/§3.3). Every gated command records it; the two
enrolment starts (two-factor authentication, passkey) and the two confirmation-screen-only
renders (an email change, for a user and for an administrator) write no
event at all (see the threat model).

- `fresh:<method>:<seconds>`: the actor stepped up with `method` (`totp`,
  `webauthn`, `password` — RFC 154 D1, a not-federated account with no
  second factor, satisfied by the sign-in itself within the window — or
  `federated` — RFC 154 stage 2 D4, a federated account with no second
  factor, satisfied by a confirmed fresh upstream sign-in) that many seconds
  earlier. Written by `client.create` and `client.update` (an administrator's
  console save) among others.
- `not_applicable:system_principal`: the caller took no session at all --
  `sui-id admin user reset-mfa` (`mfa.admin_reset`), `sui-id admin user
  recovery-link` (`user.recovery_link.issued`), or dev mode's own
  startup seeding of a client (`client.create`, RFC 156 fix round F5).
- `not_required:strengthening`: a change that only strengthens a security
  setting, never weakens it, needs no proof. Written by
  `settings.hibp_mode.changed` (RFC 156 D1/D2), and by
  `settings.idle_timeout.changed`, `settings.max_sessions.changed` and
  `settings.password_min_len.changed` (`0.99.0` stage 1 §3.3).
- `not_applicable:first_run`: historical. The setup wizard's own first-run
  window, not a signed-in administrator's session, was what the action was
  checked against; written only by `settings.hibp_mode.changed`, for the
  wizard's first-run choice (RFC 156 D1/D2). RFC 155's option C (`0.100.0`,
  2026-12-16) removed the wizard's HIBP-mode step and the window along with
  it -- an old row may still carry this value, but nothing writes it now.

Before RFC 154, an administrator with no second factor recorded
`not_required:no_second_factor` here and passed the gate with no challenge
at all. That value no longer occurs for any administrator, federated or
not — RFC 154 stage 2 closed the last case of it (see the threat model).

If the step-up has lapsed by the time the action commits, nothing is changed.
Most of these actions then ask the administrator to step up again; client
create and edit instead re-render the form with everything already typed,
so confirming identity never costs the admin that work (RFC 156 D5).

| Event name | Label | Description |
|---|---|---|
| `user.create` | User created | Administrator created a new user account. No password is set at creation: the user chooses their own through a recovery link the administrator issues next. |
| `user.disable` | User disabled | Administrator disabled a user account. All active sessions and refresh tokens are immediately revoked. |
| `user.enable` | User enabled | Administrator re-enabled a previously disabled user account. |
| `user.delete` | User deleted | Administrator deleted a user account. |
| `mfa.admin_reset` | User's second sign-in methods removed | An administrator (web), or the operator with `sui-id admin user reset-mfa` (no actor, `via=cli`), reset a user's second factors. Note fields `totp` (`removed` or `absent`), `passkeys` (count removed), the operator's `reason` when given, and `step_up` on both paths: how the administrator was authorized on the web, or `not_applicable:system_principal` from the CLI. |
| `user.recovery_link.issued` | Recovery link issued | An administrator (web), or the operator with `sui-id admin user recovery-link` (no actor, `via=cli`), issued a single-use account-recovery link for a user. The note records the `reason`, `via`, `expires_at`, how many of the user's earlier links this one `invalidated`, `provisioning=1` when the link was issued for a just-created account and counted against the provisioning ceiling rather than the ordinary five an hour (absent otherwise), and `step_up`. The link itself is never recorded. |
| `admin.user.unlock` | Account unlocked | The operator cleared a user's progressive lockout with `sui-id admin user unlock` (no actor; there is no web path for this). |
| `user.role_change` | User's role changed | Administrator changed a user's role (admin, auditor or user). Requires a fresh step-up, re-checked in the same transaction as the mutation and this row. The note records the old and new role, and `step_up`. |
| `user.display_name_change` | User's display name changed | Administrator changed a user's display name. Refused, inside the same transaction, for a directory (LDAP) user — their name is refreshed from the directory on every sign-in. The note records the old and new display name, each omitted when absent. |
| `user.language_change` | User's language changed | Administrator changed a user's preferred language. The note records the old and new language, each omitted when absent. |
| `user.username_change` | Username changed | Administrator renamed a user. Requires a fresh step-up. Refused, inside the same transaction, for a directory (LDAP) user, or a name already held or reserved by someone else. The old name is retired, not freed — see **Admin panel → People → Retired names**. The note records the old and new username, each omitted when absent. |
| `user.username_release` | Username made available again | Administrator released a name retired by a rename, or still held by a deleted user's row, making it available again. Requires a fresh step-up. Refused for a name still held by a live user. The note records the released username and its last holder's id, each omitted when absent. |
| `user.email_change_requested` | Asking to change a user's email address | Administrator requested an email change on a user's behalf. Like the self-service request, this always succeeds from the administrator's own point of view, so an address already belonging to another account cannot be distinguished from a fresh request; see `auth.email.change_requested` above. Requires a fresh step-up, re-checked in the same transaction. The note records the same fields, including `step_up`. |
| `user.email_change_cancelled` | User's email address change cancelled | Administrator cancelled a user's pending email change. |

## Client management events

| Event name | Label | Description |
|---|---|---|
| `client.create` | App created | Administrator created a client in the console. Requires a fresh step-up, re-checked in the same transaction, except for dev-mode's own startup seeding, which records `step_up=not_applicable:system_principal`. Attributes: `consent_policy` (the choice made at creation), `step_up`. |
| `client.update` | App's name or redirect URIs changed | Administrator updated an OIDC client's configuration (name and redirect URIs). Requires a fresh step-up, re-checked in the same transaction. Attributes: `step_up`. |
| `client.delete` | App deleted | Administrator deleted an OIDC client. All of its refresh tokens are revoked. Requires a fresh step-up, re-checked in the same transaction. The note carries the operator's `reason` when given, the count of refresh tokens revoked, and `step_up`. |
| `client.update_form` | App's scopes, sign-out URIs or consent setting changed | Administrator saved the client-update form: allowed scopes, the URIs a client may pass as `post_logout_redirect_uri` to `/oauth2/logout`, and the consent-screen policy. Requires a fresh step-up, re-checked in the same transaction. All three fields commit together; the note carries the scope count, the URI count, the new consent policy and `step_up`, never the lists themselves. |
| `client.disable` | App disabled | Administrator disabled an OIDC client. All of its refresh tokens are revoked. Requires a fresh step-up, re-checked in the same transaction. The note carries the reason, if one was given, the count of refresh tokens revoked, and `step_up`. |
| `client.enable` | App enabled | Administrator re-enabled a previously disabled OIDC client. Requires a fresh step-up, re-checked in the same transaction. Attributes: `step_up`. |
| `client.rotate_secret` | App's secret replaced | Administrator generated a new secret for a confidential client; the stored secret hash is replaced. Not available for public clients. Requires a fresh step-up, re-checked in the same transaction. The note carries the operator's `reason` when given, and `step_up`; never the new secret or its hash. |
| `client.dev_secret_set` | App's secret set by development mode | Dev-mode seeding patched a confidential client's secret hash to an operator-supplied, predictable value. Not an administrator action; the only caller is dev-mode startup. No note fields, and never the hash. |
| `client.app_identity_changed` | App's links changed | Administrator updated a client's `homepage_uri`, `privacy_policy_uri` and/or `tos_uri` (RFC 140 stage 1). Requires a fresh step-up, re-checked in the same transaction. `logo_uri` is not changed by this event — it is read fresh and carried through unchanged. The note carries three booleans, which fields actually changed, plus `step_up`, never the URLs themselves. |
| `client.scope_list.made_explicit` | App's empty scope list filled in by the upgrade | Migration `0056`'s own startup step gave an app whose stored scope list held no scope (empty, or whitespace only) an explicit one — `openid`, then every other scope this deployment defines (RFC 152 D9, command `C27`). No actor. Note field: `scopes`, the list given, space-separated. |

## Signing key events

| Event name | Label | Description |
|---|---|---|
| `signing_key.rotate` | New signing key created | Administrator triggered a key rotation. A new Ed25519 key was generated; which key signs, which are published but not yet signing, and which have retired is derived from each key's age, never stored (RFC 152 D5). Note fields: `algorithm`, `starts_signing_at` (when this key starts signing), the operator's `reason` when given, and `step_up` (see the user management events above). |
| `signing_key.delete` | Signing key deleted | Administrator permanently deleted a retired signing key. Refused with no record for the currently active key, or for one that does not exist. Requires a fresh step-up, re-checked in the same transaction. The note carries the operator's `reason` when given, and `step_up`. |

## Infrastructure events

| Event name | Label | Description |
|---|---|---|
| `admin.master_key.resealed` | Stored secrets sealed under a new master key | Every column-encrypted value was re-sealed under the new key, inside one transaction (command `K08`, RFC 100 `0.94.0` P1; `K07` before it, RFC 094 cycle J stage 4). Note fields: the per-table row counts (`signing_keys`, `refresh_tokens`, `user_totp_secrets`, `user_totp_recovery_codes`, `user_webauthn_credentials`, `smtp_config`, `email_outbox_rows`), and `rotation_id` (absent only on an event a retired `K07` wrote, before RFC 100). Since v0.87.2; see `admin.master_key.rotated` below for the pair. |
| `admin.master_key.rotated` | Master key rotation completed | The whole rotation protocol completed: the database was re-sealed, the new key is active, and the old key is in custody per the operator's disposition (RFC 100 `0.94.0`, command `K05`). This is a Class-A record — the protocol does not report completion until it is actually true, crash-safe across any interruption along the way. Note field: `rotation_id`, naming the completed rotation. **Before `0.94.0`** this was a best-effort report that a filesystem rename had happened, not a completion guarantee, and before v0.87.2 it was the only event for the whole rotation, with a re-sealed row count in its own note instead — a log spanning either upgrade will hold more than one shape of this event, by design, not because anything was skipped. See [`docs/src/guides/operators/master-key.md`](../guides/operators/master-key.md#rotating-the-master-key) for the current protocol. |
| `admin.master_key.backup_removed` | Old master key's backup removed | `sui-id admin master-key backup remove` unlinked a kept pre-rotation backup, once verified (RFC 100 `0.94.0` P3, command `K09`). Note fields: `rotation_id` (the rotation whose backup this retires), `verification_reference` (how it was confirmed safe to remove), and `os_user` (`uid[:name]`, read from the process and `/etc/passwd` — never authenticated by sui-id). |
| `admin.master_key.backup_renewed` | Old master key's backup kept longer | `sui-id admin master-key backup renew` moved a retained backup's review date forward (RFC 100 `0.94.0` P3, command `K10`). Note fields: `rotation_id`, `review_at` (the new review date, RFC 3339), and `custody_reference` (who is accountable for reviewing it by then). |
| `auth.tokens.ended_at_upgrade` | Older app sign-ins ended by the upgrade | Migration `0056`'s own startup step revoked every refresh token with no recorded sign-in time, and deleted every authorization code, used or not, once for the whole upgrade (RFC 152 D2, command `T10`). No actor. Note fields: `refresh_tokens_revoked`, `codes_deleted`. |
| `admin.setup.completed` | First administrator created | First-run setup completed: the first administrator account, its signing-key bootstrap, and the initialized flag all committed together. No actor — there is no authenticated session at first run. Note field `authorized_by` (`setup_token` for the web wizard, `filesystem` for the headless CLI). When the chosen password appears in a known breach and the breach check is in `warn` mode, the note also carries `hibp=warned`; when the breach check could not run at all and the password went through unchecked on the fail-open policy, the note carries `hibp=unavailable` instead (RFC 104 D9 — the same two values `auth.password.changed_self` and `auth.password.reset_completed` carry, from the same one definition). The headless CLI (`sui-id setup`) and dev mode run no breach check at all, so a row from either path never carries `hibp`. |
| `audit.chain.verification_failed` | Checking the audit log | The audit log's hash chain could not be checked at all (a read or data error, not a broken chain — see "Audit log integrity" below). Note fields: `limit`, `detail`. Best-effort: recorded when the write itself succeeds, which is not guaranteed if the same fault also affects writes. |

## Using audit events in filters

The audit log filter (Admin panel → Audit log) matches by event prefix:

- `auth.login` → all login-related events
- `user.` → all user management events
- `auth.password` → all password-related events

The CSV export respects the same filter.

## Audit log integrity

Each row in the audit log contains a SHA-256 hash of its own content
concatenated with the previous row's hash (a hash chain), and its `prev_hash`
must equal the previous row's own `hash`, with `seq` contiguous and legacy
rows forming a contiguous prefix (RFC 125). The Admin panel and the settings
logs page verify the same window on every load, with the same three possible
outcomes and the same words, because a verification failure that only one of
the two showed would be as misleading as one that showed on neither:

- **✓ Audit chain verified** — the most recent checked rows form an intact
  chain. This covers only that window, not rows older than it.
- **✗ Audit chain integrity check failed** — a row is wrong: its own hash, its
  link to the row before it, its position in the sequence, or a legacy row
  appearing after a hashed one. Investigate immediately.
- **⚠ Audit chain could not be verified** — the check itself did not
  complete (a read or data error), which is not the same as "no problem
  found" and is never shown as such. This is recorded
  (`audit.chain.verification_failed`, above, on a best-effort basis) and
  logged at the same severity as a failed check, because an unknown is not a
  lesser finding than a known break.

**What "verified" proves, and what it does not.** The hash is unkeyed
SHA-256 over a published algorithm, so recomputing it needs nothing an
attacker with database write access lacks — a verified chain is evidence
that nothing *clumsy* happened (a careless `UPDATE` or `DELETE`, a partial
restore, corruption, a backup stitched from two points in time), not proof
that nothing happened. This is tamper-evidence within sui-id's own trust
boundary; it is not external notarization, and there is no anchor outside
that boundary today. See [Audit log integrity](../guides/operators/logging-and-audit.md#audit-log-integrity)
in the operators guide for the full explanation.

## The note format

An event's `note` is its attributes as `key=value` pairs, joined by single ASCII
spaces, in the order the event declares them. **Values are percent-encoded**, so
a value can never introduce a pair (RFC 105):

- these are written as `%XX`, one per UTF-8 byte, uppercase hex: `%` (`%25`), `=`
  (`%3D`), the space (`%20`), and every other whitespace or control character (a
  newline is `%0A`, a no-break space `%C2%A0`);
- every other character, including all non-ASCII text, `:`, `,` and `-`, is
  written as it is;
- keys are fixed by the event and are never encoded.

The encoding is reversible: decode each value by replacing every `%XX` with its
byte. An ordinary value, such as `via=web` or `origin=cli`, is unchanged, and an
event with no attributes has no note. A note has at most one of each key.

The Admin panel's audit page shows no note. The **CSV export** and the operator's
own SQL show the stored, encoded form exactly; nothing decodes it for display, so
what you read is what was recorded. A handful of best-effort events (the ones the
coverage matrix marks as not atomic) still write hand-built plain text.

**Rows written before RFC 105 are not rewritten.** They carry unencoded values,
so a free-text value such as a recovery-link reason could contain text that looked
like a field. In such a row the real field is the *last* occurrence of its key.

## Events that can be missing from the log

Every event in this reference is one of two kinds, and the coverage matrix
(`contracts/audit-coverage-matrix.md`) marks each row with which: **Class A**
(sealed) commits its audit row in the same database transaction as the
change it records — if the row is missing, the change did not happen either,
because the transaction would have rolled back both together. **Class B**
(best-effort) writes its audit row *after* the real action already
succeeded or failed, over a second, separate database write. RFC 094's own
rule is that a denial, a detection, or a revocation must never wait on its
own audit write succeeding — so these stay Class B even though some of them
(`token.revoke`, a sign-in denial) are real actions in their own right, not
mere bookkeeping.

A Class-B row can therefore go missing even though the event it describes
really happened: the database could be briefly unreachable, full, or
locked at the moment of the *second* write, after the first one (the
revocation, the denial) already committed. **This is not silent.** Every
Class-B append that fails leaves one `ERROR`-level line in the service log,
naming the event:

```text
ERROR ...: sui_id_store::repos::audit: must-attempt emission: audit append failed event="token.revoke" error=...
```

or, for the small number of sites that cannot use this mechanism (below),
the same shape under a different message:

```text
ERROR ...: sui_id_core::authn::session: best-effort audit append failed event="auth.login.failure" error=...
```

So the question "why is there no `token.revoke` row for this request?" has
exactly two possible answers, and the service log — not the audit log —
is what tells them apart: an `ERROR` line naming `token.revoke` at the
right time means *it happened, but was not recorded*; no such line means
*it never happened*. Search the service log for the event name, not just
the word "error" — these lines always carry `event="<the exact action
string>"` so a search for the event name a reader already has (from an
alert, a ticket, or this reference) finds its own failures and no one
else's.

Two event names — `auth.login.failure` and
`auth.login.password_ok_mfa_required` — are each written by two different
code paths: a sealed Class-A path and a best-effort Class-B one (the
coverage matrix's own "two writers" note on both rows). A new, separately
named descriptor cannot be declared for the Class-B side of either without
colliding with the Class-A side's already-registered name, so these two
best-effort sites log their own failure directly (the second log shape
above) rather than through the shared mechanism the rest use; the
guarantee an operator gets — a named `ERROR` line on a failed write, never
a silent drop — is the same either way.

## Federation provider configuration events (RFC 094 M2b wave 3)

| Event name | Label | Description |
|---|---|---|
| `federation.provider.created` | Federation provider added from the configuration | A `[[federation_providers]]` config block absent from the database was created at startup. No actor — startup provisioning, not an administrator action. Note fields: `slug`, `issuer`; never the client secret. |
| `federation.provider.policy_updated` | Federation provider's settings replaced from the configuration; provider now off | A configured trust-policy field (issuer, client ID, client secret, scopes, ID-token algorithms, allowed origins, or provision mode) differs from the stored, decoded value at startup; the complete policy was replaced and the provider disabled until an administrator checks and re-enables it. No actor. Note fields: `old_config_version`, `new_config_version`, `old_activation_generation`, `new_activation_generation`, `changed_fields` (sorted, comma-separated field names — never the values themselves), `invalidated_login_attempts`, `invalidated_mfa_pending`, `invalidated_ceremonies`. |
| `federation.provider.removed_from_configuration` | Federation provider turned off; no longer in the configuration | A stored provider's `[[federation_providers]]` block was absent from this boot's configuration, and the provider was enabled; it was disabled and its pending flows invalidated, keeping its federation links. No actor. Note fields: `old_activation_generation`, `new_activation_generation`, `invalidated_login_attempts`, `invalidated_mfa_pending`, `invalidated_ceremonies`. |
| `federation.provider.display_name_changed` | Federation provider's name changed | A configured `display_name` that differs from the stored one was written over it at startup — applies without disabling the provider, since it is not trust policy. No actor, no note fields. |
| `federation.provider.enabled` | Federation provider turned on | An administrator enabled a disabled provider after a fresh check against the upstream (discovery and signing keys re-validated, consumed inside a `BEGIN IMMEDIATE` transaction), from **Federation providers** in the admin console. Note fields: `config_version`, `old_activation_generation`, `new_activation_generation`, `metadata_fingerprint`, `jwks_fingerprint` (both hex; never the trust-policy digest or the check's own timestamp), and `step_up` (see the user management events above). |
| `federation.provider.disabled` | Federation provider turned off | An administrator disabled a currently enabled provider, from the same page: its activation generation was incremented, its stored check evidence cleared, and its pending flows invalidated — the provider's review status is left exactly as it was, since disabling it is not itself a policy judgment. Note fields: `old_activation_generation`, `new_activation_generation`, `invalidated_login_attempts`, `invalidated_mfa_pending`, `invalidated_ceremonies`, and `step_up`. |
| `federation.provider.deleted` | Federation provider deleted | An administrator deleted a provider that was disabled and named by no `[[federation_providers]]` block (deleting one still named by a block is refused, since startup would recreate it on the next restart). Deletes the row and cascades its federation links, and through them their two-factor authentication continuations and ceremonies; linked users themselves are kept. Note fields: `old_activation_generation`, `new_activation_generation` (checked-incremented; never persisted, since the row is gone), `deleted_links` (the exact number of users whose federated sign-in through this provider ended), `invalidated_login_attempts`, `invalidated_mfa_pending`, `invalidated_ceremonies`, and `step_up`. Never the issuer, client ID, slug, or any other trust-policy value. |
| `federation.link.deleted` | User unlinked from an identity provider | An administrator unlinked one user from one federation provider, from that user's own admin page. The target is the **user**, not the provider. Does not end any session already open through that provider. Note fields: `provider_id`, `invalidated_continuations` (the number of `federation_mfa_pending` rows removed by the cascade, every status), and `step_up`. |

## Federation events (RFC 004)

| Event name | Label | Description |
|---|---|---|
| `auth.federation.signin.success` | Sign-in through an identity provider | User authenticated via an upstream OIDC provider and a local session was issued. Note fields: `provider` (the provider slug), `evicted`. |
| `auth.federation.provisioned` | First sign-in through an identity provider; account created | A new local user was created and linked on an upstream identity's first successful sign-in under `provision_on_first_login` — the user, the link, the `[Fed]` session and cap eviction all committed in one transaction. Note fields: `provider_id`, `mode` (always `provision_on_first_login`). |
| `auth.federation.mfa_required` | Identity provider accepted; second step asked for | An existing, already-linked federated user whose local account requires a second factor stopped here pending that factor. Replaces `auth.login.password_ok_mfa_required` on this path: no password was presented, and a provisioned user may have none at all. Note field: `provider_id`. |
| `auth.federation.mfa_rejected` | Second sign-in step, after an identity provider | A wrong, malformed, or unsupported proof against a still-pending federated two-factor authentication continuation. Counted toward the 5-attempt limit. Note field: `reason` (`totp`, `recovery`, `webauthn`, `malformed`, or `method_mismatch`). |
| `auth.federation.mfa_exhausted` | Second sign-in step, after an identity provider; too many tries | The fifth wrong proof against a federated two-factor authentication continuation; it is now terminal and must be restarted from sign-in. Note field: `reason` (same set as `mfa_rejected`). |
| `auth.federation.mfa_invalidated` | Second sign-in step, after an identity provider; no longer valid | A federated two-factor authentication continuation was terminalized for a reason other than a wrong proof — it expired, or something about its own authority (the provider, the user, the local factor, or the link) changed underneath it. Note field: `reason` (`expired`, `provider_changed`, `provider_disabled`, `link_changed`, `user_inactive`, `factor_changed`, or `ceremony_invalid`). |
| `auth.federation.mfa_success` | Second sign-in step, after an identity provider | A federated sign-in's second factor completed — the federated analogue of `auth.mfa.success`, distinct from `auth.federation.signin.success` (no second factor was needed there). Note fields: `method` (`totp`, `recovery_code`, or `webauthn`), `evicted`. |
| `auth.federation.signin.upstream_failure` | Reaching an identity provider for a sign-in | The upstream identity provider returned an error during code exchange or discovery. |
| `auth.federation.takeover_blocked` | Sign-in through an identity provider, with another account's email address | A federated sign-in was rejected because the upstream email matched an existing local user who is not linked to this provider (P2 — potential account takeover attempt). |
| `auth.federation.link_required` | Sign-in through an identity provider, by someone not linked to an account | An upstream identity with no existing link was refused under a provider configured for link-only sign-in; the user must link their account first. Recorded whether or not the identity's email would also have collided with a local account — the result is deliberately generic either way. |
| `auth.federation.signin.denied` | Sign-in through an identity provider | A federated sign-in was refused after the attempt was claimed, for a reason other than the three above: a token or signature check, a claims or mapping check, a disabled provider or account, or a failure committing the session. |

## Dynamic client registration events (RFC 008)

| Event name | Label | Description |
|---|---|---|
| `client.dynamic_register` | App registered itself | A third-party application self-registered via `POST /oauth2/register` using a valid initial-access token. The client starts disabled; an administrator must enable it before it can obtain tokens. |
| `client.registration_token.created` | App registration token issued | The operator issued a client-registration (initial-access) token via `sui-id admin registration-token issue`. No actor (CLI-only, the operator's authority is possession of the master key and filesystem access). |
| `client.registration_token.revoked` | App registration token revoked | The operator revoked a client-registration (initial-access) token via `sui-id admin registration-token revoke`, so it can no longer be redeemed. No actor (CLI-only, the operator's authority is possession of the master key and filesystem access). |

## External user-source events (RFC 005)

A sign-in through an external user source (LDAP) records `auth.login.success`,
with the source's slug in the `source` note field and the user's directory
stable id in `stable_id` (truncated to 255 bytes). A user with a second factor
completes with `auth.mfa.success`. Audit logs written before this change may
also hold rows of an older, separate user-source match event, which is no
longer written.

## Self-service two-factor authentication and passkey events

| Event name | Label | Description |
|---|---|---|
| `auth.mfa.factor_added` | Second sign-in method added | User added a second factor: TOTP enrolment, fresh recovery codes, or a passkey. Requires a fresh step-up, re-checked in the same transaction. The `method` attribute says which; `step_up` is also recorded. |
| `auth.mfa.factor_removed` | Second sign-in method removed | User removed a second factor: TOTP disabled, or a passkey deleted. Requires a fresh step-up, re-checked in the same transaction. The `method` attribute says which (`totp` or `webauthn`); `step_up` is also recorded. |
| `auth.mfa.factor_renamed` | Passkey renamed | User renamed a passkey's nickname. |
| `auth.step_up.success` | Confirming it's you | A step-up re-authentication succeeded on a signed-in session. `method` is `totp`, `webauthn`, `password` (RFC 154 D1/D2, an account with no second factor), or `federated` (RFC 154 stage 2, D4/D5, a federated account with no second factor); `gate` is the page the step-up was for (truncated to 256 bytes). Recorded in the same transaction as the session's new freshness. |
| `auth.step_up.failure` | Confirming it's you | A step-up re-authentication failed on a signed-in session (wrong code, failed passkey assertion, or — RFC 154 D1, any gated action for an account with no second factor, not only adding a first one — a wrong password). The `count` attribute is the run of consecutive failures on that session. |
| `auth.step_up.session_revoked` | Confirming it's you; signed out after too many tries | The fifth consecutive step-up failure on a session; that session was revoked. **Alert on this.** |
| `auth.step_up.federated_refused` | Confirming it's you through an identity provider | RFC 154 stage 2: a federated account's step-up re-authentication was refused. `reason` is `other_session` (the callback arrived in a different session than the one that started it), `other_identity` (the provider confirmed a different person), `not_confirmed_fresh` (the provider did not confirm a new sign-in), `provider_unavailable` (the provider is disabled or unreachable), or `not_completed` (review fix round F1: the provider returned an error response, or the callback's own attempt could not be claimed — expired, already used, or the wrong browser). Does not count towards `auth.step_up.session_revoked` — nothing here bounds guessing at a secret sui-id checks. |

## Token endpoint events

| Event name | Label | Description |
|---|---|---|
| `oauth2.exchange_code.user_revoked` | App sign-in for a disabled or deleted account | An authorization code was presented for a user who was disabled or deleted after authorizing; the token exchange was refused. |
| `token.introspect` | App asked whether a token is valid | A confidential client called `/oauth2/introspect` (RFC 7662). The row's result is `active` or `inactive`. |
| `token.revoke` | App ended a token | A confidential client called `/oauth2/revoke` (RFC 7009). |

## Server settings events

Settings an administrator changes directly. Each is written in the same
transaction as the change it records.

| Event name | Label | Description |
|---|---|---|
| `settings.hibp_mode.changed` | Breached-password check changed | An administrator set the breach-password (HIBP) check mode, from Sign-in settings. A weakening change requires a fresh step-up, re-checked in the same transaction. Attributes: `old`, `new`, `step_up`. Written with the change, in one transaction, and whether or not the value differs. |
| `settings.default_language.changed` | Default language changed | An administrator set the server default language, from the admin settings page. Attributes: `old`, `new`. Written with the change, in one transaction. |
| `settings.idle_timeout.changed` | Idle sign-out time changed | An administrator set the idle-session-timeout value from the admin settings page (`0` turns it off: idle sessions are no longer signed out, and a session then lasts until its fixed lifetime of `SESSION_LIFETIME_HOURS` hours). A strengthening (a shorter timeout, or turning it on from off) saves immediately and records `step_up=not_required:strengthening`; a weakening (a longer timeout, or turning it off) requires a fresh step-up, re-checked in the same transaction, and records `step_up=fresh:<method>:<seconds>` from the confirmation screen. Attributes: `old`, `new` (seconds) and `step_up`. Unlike before `0.99.0` stage 1, an unchanged value writes and records nothing. |
| `settings.max_sessions.changed` | Session limit changed | An administrator set the concurrent-session cap from the admin settings page (`0` turns the cap off: one account may keep more sessions open at once). A strengthening (a lower cap, or turning it on from off) saves immediately and records `step_up=not_required:strengthening`; a weakening (a higher cap, or turning it off) requires a fresh step-up, re-checked in the same transaction, and records `step_up=fresh:<method>:<seconds>` from the confirmation screen. Attributes: `old`, `new` and `step_up`. Unlike before `0.99.0` stage 1, an unchanged value writes and records nothing. |
| `settings.metrics_token.rotated` | Metrics token replaced | The `/metrics` endpoint's bearer token was rotated via the CLI (`sui-id admin metrics-token rotate`). No attributes — neither the new nor the old token hash is recorded. Written with the change, in one transaction. |
| `settings.password_min_len.changed` | Minimum password length changed | An administrator set the minimum new-password character count, from *Sign-in settings* (existing passwords are not affected). A strengthening (a higher minimum) saves immediately and records `step_up=not_required:strengthening`; a weakening (a lower minimum, down to the floor) requires a fresh step-up, re-checked in the same transaction, and records `step_up=fresh:<method>:<seconds>` from the confirmation screen. Attributes: `old`, `new` and `step_up`. Refused outside 12-128 before the transaction opens. Unlike before `0.99.0` stage 1, an unchanged value writes and records nothing. |

## Pending settings change events (RFC 090)

High-risk settings changes that include a secret, such as new SMTP credentials,
are stored encrypted and applied only after the administrator confirms them.

| Event name | Label | Description |
|---|---|---|
| `settings.pending_change.created` | Settings change waiting for confirmation | Administrator submitted a high-risk settings change; it was stored encrypted, awaiting confirmation. |
| `settings.pending_change.applied` | Settings change confirmed | Administrator confirmed a pending settings change and it was applied. Requires a fresh step-up, re-checked in the same transaction. Attributes: `intent` (the pending change's own intent string), `step_up`, `enabled`, `host`, `port` and `tls_mode` (the SMTP relay's resulting enabled state, host, port and TLS mode — never the password). |
| `settings.pending_change.cancelled` | Settings change cancelled | A pending settings change was cancelled before it was applied. |
| `settings.pending_change.binding_failed` | Confirming a settings change | A pending settings change was refused on confirmation because a binding check (session, actor, CSRF or expiry) failed. The step-up proof is re-checked, and the result recorded, before the binding check even though the change is refused. Attributes: `intent` and `step_up`. |

## Retired events

These events are no longer written. Rows recorded by an earlier version may still
appear in an existing audit log, and this section is where to look one up.

- `user.create_warned_hibp` — retired by RFC 115. An administrator created a user
  whose password appeared in a known breach, with the breach check in `warn` mode.
  Accounts are now created without a password, so the event cannot occur. The
  `warn`-mode outcome is recorded where the password is chosen:
  `auth.password.reset_completed` carries `hibp=warned`.
- `user.reset_password` — retired by RFC 103. An administrator set a user's
  password directly. That operation was removed: an administrator issues a
  recovery link (`user.recovery_link.issued`) and the user chooses their own
  password.
- `mfa.disable` — retired by cycle I stage 2 (2026-10-30). User turned off
  MFA from `/me/security/mfa`. Replaced by `auth.mfa.factor_removed`
  (`method=totp`), now recorded atomically with the removal rather than
  best-effort afterwards.
- `webauthn.credential.delete` — retired by cycle I stage 2 (2026-10-30).
  User deleted a passkey. Replaced by `auth.mfa.factor_removed`
  (`method=webauthn`), shared with `mfa.disable`'s replacement so the two
  factors' removal lines up in the log the way their addition already did.
- `setup.create_initial_admin` — retired by cycle I stage 4 (2026-10-31).
  The setup wizard or headless CLI completed first-run setup. Replaced by
  `admin.setup.completed`, now committed in the same transaction as the
  admin user, credential, signing-key bootstrap and initialized flag it
  records, rather than as a fifth, separately-committed write after them.
- `federation.provider.allowed_origins_changed` — retired by RFC 096-B2
  S2b (amendment A4, corrected 2026-11-11). A configured `allowed_origins`
  list differing from the stored one was reconciled on its own, at
  startup (C24). `allowed_origins` is trust policy like every other
  federation-provider field; C24 folded into `federation.provider.
  policy_updated` (C23), which replaces the complete policy and disables
  the provider, rather than quietly rewriting one column.
- `auth.sessions.bulk_revoke_self` — retired by cycle I stage 2 (2026-10-30).
  User revoked all sessions except the current one. Replaced by
  `auth.sessions.revoked`, which also covers the RP-initiated-logout surface
  this event never did.
- `settings.first_run.opened` — retired by RFC 155's option C (`0.100.0`,
  2026-12-16). The first-run window opened, immediately after the web setup
  wizard created the initial administrator, so that one session could reach
  `/setup/lang` and `/setup/hibp` outside the ordinary administrator step-up
  rule. Those two steps and the window are removed entirely: every console
  account must hold a second factor to use the admin console, and the
  wizard's administrator never has one yet. The two settings those steps
  used to ask for (server default language, HIBP check mode) are now set
  only in the admin console, after a factor is enrolled.
