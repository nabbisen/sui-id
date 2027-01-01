# `0.102.0`, stage 1: the audit log says what happened

**Written.** 2026-12-28, by the architect. **For** the implementation role.
**Status.** **Built, [accepted and landed](0.102.0-stage-1-accepted-2026-12-29.md) 2026-12-29.** [RFC 104](../../done/104-audit-event-labels.md) is the authority; this file says how to build it.
**Baseline.** `main` with this file. **Branch.** `0.102.0-stage-1`, pushed; not `main`.
**One series, one review.** Five commits, in this order, each green by itself. Return once, at the end.
**Returned and reviewed** 2026-12-28: [fix round 1](0.102.0-stage-1-fix-round-1-2026-12-28.md), then [fix round 2](0.102.0-stage-1-fix-round-2-2026-12-28.md). Round 1 corrects two things here: the labels that said *Client* where the console says *App*, and §5's rule for a directory sign-in.
**After it landed.** The [closure check](closure-check-2026-12-31.md) of 2026-12-31 found two rules not built and several without a test. The repairs are part 1 of the [last stage](0.102.0-last-stage-2026-12-31.md), with the release preparation. [Landed](0.102.0-last-stage-landing-2026-12-31.md) the same day, after one [fix round](0.102.0-last-stage-fix-round-1-2026-12-31.md). RFC 104 is closed; nothing here is waiting for the implementation role. [Released](0.102.0-released-2027-01-01.md) 2027-01-01 in `0.102.0`.
**Why the labels are shown at all.** They were once unused strings. Deleting them was the alternative, rejected on 2026-09-16; this file said so until its rewrite of 2026-12-28 (`0c15ecaa` has the text).

## 1. What an event means, in one place (D2, D3, D4, D5)

- One exhaustive `match` over `AuditEventKind`, in `sui-id-store`, gives each event its outcome declaration and its target kind. **A new event must fail to compile without one.** Add the kinds that are missing: ten events are written through `SecurityEvent` and have none.
- One lookup from the recorded action name to that meaning. Retired events are a second, closed list.
- A writer of an *always* event does not choose the outcome: take the parameter away where you can, rather than check it.
- The recorded values change as D4's table says. The spellings `fail` and `error` are no longer written.
- `terminalize_and_audit` writes `denied` for all its reasons today. `upstream_failure` becomes `failure`.

## 2. The breach check (D9)

`auth.password.changed_self` carries `hibp=warned` or `hibp=unavailable`, as `auth.password.reset_completed` does. Use one definition of the two values, not two.

## 3. The labels (D1)

The tables below are the source for the English text. Challenge a label that you find untrue, or unclear to the person who reads it. Write Japanese and Simplified Chinese as natural pairs with the outcome word, not word for word. Bind them as D1 says; `audit-events.md`'s *Label* column is generated from, or tested against, the English text.

**Some events come in pairs that share a label** (*Sign-in: Done*, *Sign-in: Refused*). That is meant: the outcome tells them apart.

## 4. The pages (D5 to D8)

- **Audit log and user detail:** label, code, then the note, in the *Action* cell. Five columns. Names beside identifiers, looked up once for the page, not once for each row.
- **A person's own page:** label and outcome. Remove `note` from `MeAuditEntry`, so that no later change can show it by mistake. Leave typed-text rows out in the query.
- **Dashboard card:** whom it concerns, and `auth.mfa.lockout`.
- One function maps an outcome to its word and its colour. Today three pages each have their own.
- Render each page in English and Japanese, at 1280 px and at a phone's width, and look at it.

## 5. Small truths (scope §4)

- The two refusals of an unusable database, their tests and `deployment.md` give `sui-id backup restore --config <config> --from <backup.tar> --force`.
- `audit.yml`'s comment: the sentence about build-time crates that nobody here can remove is no longer the whole truth. `chrono` is a direct dependency, and its replacement is in the ROADMAP's register. Leave the policy and its attribution as they are.
- Session lists (account overview, sessions, user detail) name the sign-in method in the reader's language. An account signed in with a directory password reads as a directory, and through an identity provider as that; [fix round 1, item 6](0.102.0-stage-1-fix-round-1-2026-12-28.md) gives the rule. The recorded method does not change. Check what `authenticated_by` holds in rows from before it existed, and say in the return what those show.

## Also change

`docs/ui-ux-contracts.md` §8 (D6); the event matrix's outcome rule and *Note fields*; `audit-events.md`; the operator's guide where it speaks of outcomes; the CHANGELOG and the upgrade notes, with D4's table.

## Evidence

Each of these faults must turn an intended test red, one at a time, and the return names the fault and the test:

| | Fault |
|---|---|
| 1 | an *always Refused* event shows the recorded `ok` of an old row |
| 2 | an old `failure` on `auth.email.change_requested` reads *Failed* |
| 3 | an e-mail change to a taken address is recorded, or shown on any page, as anything but *Done* |
| 4 | a label is missing; a label names an event in neither list; the *Label* column differs |
| 5 | an account's identifier typed as a user name shows that account's name on the audit log |
| 6 | the same row appears on that account's own page; and, with ten of them, pushes a real event off it |
| 7 | the note is rendered on a person's own page |
| 8 | a deleted account's name appears without the word *deleted* |
| 9 | the dashboard names only the actor; a lockout after wrong codes is not on the card |
| 10 | a self-service change to a breached password records nothing; the same when the check could not run |
| 11 | the filter, the copied row identifier or the CSV carries a label |

And: an audit log written by `0.101.0` still verifies after the upgrade, and reads as D3 says. The whole suite, on the full CI.

**Stop and report** if a rule cannot be built without changing a recorded row, or if a page needs a sixth column.

## Not in this stage

Routine `auth.refresh.rotated` events stay on a person's own page as they are. Whether they should is a separate question, not decided.

## The events

| Event | Label (English) | Outcome | Target |
|---|---|---|---|
| `auth.login.success` | Sign-in | Done | account |
| `auth.login.failure` | Sign-in | Refused | account, or typed text (D5) |
| `auth.lockout` | Sign-in; account now locked | Refused | account |
| `auth.login.password_ok_mfa_required` | Password accepted; second step asked for | Done | account |
| `auth.mfa.success` | Second sign-in step | Done | account |
| `auth.mfa.failure` | Second sign-in step | Refused | account |
| `auth.mfa.lockout` | Second sign-in step; account now locked | Refused | account |
| `auth.password.changed_self` | Password changed | Done | account |
| `auth.password.reset_requested` | Password reset asked for | Done | account |
| `auth.password.reset_email_sent` | Sending a password reset email | Done | account |
| `auth.password.reset_email_failed` | Sending a password reset email | Failed | account |
| `auth.password.reset_throttled` | Password reset asked for; too many already | Refused | account |
| `auth.password.reset_completed` | Password set through a reset or recovery link | Done | account |
| `auth.email.verification_requested` | Asking for an email verification link | Done or Refused | account |
| `auth.email.verification_email_sent` | Sending an email verification link | Done | account |
| `auth.email.verification_email_failed` | Sending an email verification link | Failed | account |
| `auth.email.verified` | Email address verified | Done | account |
| `auth.email.change_requested` | Asking to change the email address | Done or Refused | account |
| `auth.email.change_email_sent` | Sending a message to the new email address | Done | account |
| `auth.email.change_email_failed` | Sending a message to the new email address | Failed | account |
| `auth.email.change_notice_sent` | Sending a notice to the previous email address | Done | account |
| `auth.email.change_notice_failed` | Sending a notice to the previous email address | Failed | account |
| `auth.email.changed` | Email address changed | Done | account |
| `auth.email.change_cancelled` | Email address change cancelled | Done | account |
| `auth.refresh.rotated` | App stayed signed in | Done | account |
| `auth.refresh.theft_detected` | Reuse of an old app sign-in; app signed out | Refused | account |
| `auth.session.revoked` | Signed out of one session | Done | account |
| `auth.sessions.revoked` | Signed out of several sessions | Done | account |
| `auth.consent.granted` | App allowed to use the account | Done | app |
| `auth.consent.revoked` | App no longer allowed to use the account | Done | app |
| `auth.mfa.factor_added` | Second sign-in method added | Done | account |
| `auth.mfa.factor_removed` | Second sign-in method removed | Done | account |
| `auth.mfa.factor_renamed` | Passkey renamed | Done | account |
| `auth.step_up.success` | Confirming it's you | Done | account |
| `auth.step_up.failure` | Confirming it's you | Refused | account |
| `auth.step_up.session_revoked` | Confirming it's you; signed out after too many tries | Refused | account |
| `auth.step_up.federated_refused` | Confirming it's you through an identity provider | Refused | account |
| `auth.federation.signin.success` | Sign-in through an identity provider | Done | account |
| `auth.federation.provisioned` | First sign-in through an identity provider; account created | Done | account |
| `auth.federation.mfa_required` | Identity provider accepted; second step asked for | Done | account |
| `auth.federation.mfa_success` | Second sign-in step, after an identity provider | Done | account |
| `auth.federation.mfa_rejected` | Second sign-in step, after an identity provider | Refused | account |
| `auth.federation.mfa_exhausted` | Second sign-in step, after an identity provider; too many tries | Refused | account |
| `auth.federation.mfa_invalidated` | Second sign-in step, after an identity provider; no longer valid | Refused | account |
| `auth.federation.signin.denied` | Sign-in through an identity provider | Refused | account |
| `auth.federation.signin.upstream_failure` | Reaching an identity provider for a sign-in | Failed | none |
| `auth.federation.takeover_blocked` | Sign-in through an identity provider, with another account's email address | Refused | none |
| `auth.federation.link_required` | Sign-in through an identity provider, by someone not linked to an account | Refused | none |
| `auth.smtp_config.changed` | Mail server settings changed | Done | none |
| `auth.tokens.ended_at_upgrade` | Older app sign-ins ended by the upgrade | Done | none |
| `user.create` | User created | Done | account |
| `user.disable` | User disabled | Done | account |
| `user.enable` | User enabled | Done | account |
| `user.delete` | User deleted | Done | account |
| `user.role_change` | User's role changed | Done | account |
| `user.display_name_change` | User's display name changed | Done | account |
| `user.language_change` | User's language changed | Done | account |
| `user.username_change` | Username changed | Done | account |
| `user.username_release` | Username made available again | Done | none |
| `user.email_change_requested` | Asking to change a user's email address | Done or Refused | account |
| `user.email_change_cancelled` | User's email address change cancelled | Done | account |
| `user.recovery_link.issued` | Recovery link issued | Done | account |
| `mfa.admin_reset` | User's second sign-in methods removed | Done | account |
| `admin.user.unlock` | Account unlocked | Done | account |
| `client.create` | App created | Done | app |
| `client.update` | App's name or redirect URIs changed | Done | app |
| `client.update_form` | App's scopes, sign-out URIs or consent setting changed | Done | app |
| `client.disable` | App disabled | Done | app |
| `client.enable` | App enabled | Done | app |
| `client.delete` | App deleted | Done | app |
| `client.rotate_secret` | App's secret replaced | Done | app |
| `client.dev_secret_set` | App's secret set by development mode | Done | app |
| `client.app_identity_changed` | App's links changed | Done | app |
| `client.scope_list.made_explicit` | App's empty scope list filled in by the upgrade | Done | app |
| `client.dynamic_register` | App registered itself | Done | app |
| `client.registration_token.created` | App registration token issued | Done | other |
| `client.registration_token.revoked` | App registration token revoked | Done | other |
| `signing_key.rotate` | New signing key created | Done | signing key |
| `signing_key.delete` | Signing key deleted | Done | signing key |
| `admin.master_key.resealed` | Stored secrets sealed under a new master key | Done | none |
| `admin.master_key.rotated` | Master key rotation completed | Done | none |
| `admin.master_key.backup_removed` | Old master key's backup removed | Done | none |
| `admin.master_key.backup_renewed` | Old master key's backup kept longer | Done | none |
| `admin.setup.completed` | First administrator created | Done | account |
| `settings.pending_change.created` | Settings change waiting for confirmation | Done | other |
| `settings.pending_change.applied` | Settings change confirmed | Done | other |
| `settings.pending_change.cancelled` | Settings change cancelled | Done | other |
| `settings.pending_change.binding_failed` | Confirming a settings change | Refused | other |
| `settings.default_language.changed` | Default language changed | Done | none |
| `settings.hibp_mode.changed` | Breached-password check changed | Done | none |
| `settings.idle_timeout.changed` | Idle sign-out time changed | Done | none |
| `settings.max_sessions.changed` | Session limit changed | Done | none |
| `settings.metrics_token.rotated` | Metrics token replaced | Done | none |
| `settings.password_min_len.changed` | Minimum password length changed | Done | none |
| `federation.provider.created` | Federation provider added from the configuration | Done | provider |
| `federation.provider.policy_updated` | Federation provider's settings replaced from the configuration; provider now off | Done | provider |
| `federation.provider.removed_from_configuration` | Federation provider turned off; no longer in the configuration | Done | provider |
| `federation.provider.display_name_changed` | Federation provider's name changed | Done | provider |
| `federation.provider.enabled` | Federation provider turned on | Done | provider |
| `federation.provider.disabled` | Federation provider turned off | Done | provider |
| `federation.provider.deleted` | Federation provider deleted | Done | provider |
| `federation.link.deleted` | User unlinked from an identity provider | Done | account |
| `audit.chain.verification_failed` | Checking the audit log | Failed | none |
| `oauth2.exchange_code.user_revoked` | App sign-in for a disabled or deleted account | Refused | app |
| `token.introspect` | App asked whether a token is valid | its answer | app |
| `token.revoke` | App ended a token | Done | app |

**An e-mail change to a taken address** is recorded as done, and *Sending a message to the new email address* covers both messages that sui-id sends. Neither label may hint at which.

### Retired events

| Event | Label (English) | Outcome | Target |
|---|---|---|---|
| `user.create_warned_hibp` | User created; password found in a breach | Done | account |
| `user.reset_password` | Password set by an administrator | Done | account |
| `mfa.disable` | Authenticator app removed | Done | account |
| `webauthn.credential.delete` | Passkey removed | Done | account |
| `setup.create_initial_admin` | First administrator created | Done | account |
| `federation.provider.allowed_origins_changed` | Federation provider's allowed addresses changed | Done | provider |
| `auth.sessions.bulk_revoke_self` | Signed out of all other sessions | Done | account |
| `settings.first_run.opened` | First-run settings opened | Done | none |
