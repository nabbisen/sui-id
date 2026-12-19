# RFC 094 Stage-0 durable-write command inventory

**Snapshot:** v0.76.12 working tree, inspected 2026-07-17
**Governing RFC:** [RFC 094](../../done/094-transactional-audit-registry.md)
**Review state:** Base inventory independently design-approved on 2026-07-17;
the C17/C18/C23/F01–F06 RFC 096 amendment was independently reviewed and
approved by `@nabbisen` on 2026-07-21, durably returned to Proposed in commit
`43085e38219e5eb1bfe11cc698b18f1fa5f5e4d7`, and accepted as part of the
complete amended RFC; implementation reconciliation and entry gates remain pending

This is the closed Stage-0 classification of production durable-write entry
points. **The rows are no longer in this file.** They live in
[`contracts/write-commands.toml`](../../../contracts/write-commands.toml), the one copy
([RFC 116](../../done/116-gate-contracts.md) D1), which
`scripts/check-write-commands.py` (lane G17) checks against the code: every
sealed command has a row, every row that says it is sealed names a command,
every `files` path exists. A row cited elsewhere as "row U24" or "F04" is that
`id` in the TOML. This file keeps what a table cannot carry: the classes, the
closed event-branch rule, the reasoning, and the record of what was retired or
removed. Source changes discovered during implementation amend the TOML and
return through design review before they can enter the closure universe.

**Retired: `U06`, admin password reset.** It was retired by
[RFC 103](../../done/103-administrator-issued-account-recovery.md) D1 and replaced
by `U37` (issue a recovery link); no path may set a password on a user's behalf.
Its row was `A`, event `user.reset_password`, mutation surface
`credentials::upsert` plus token and session invalidation, test
`a_u06_password`. The TOML has no `U06` row; this paragraph is its record.

**Retired: `F01`, existing federation link, no local MFA.** It was folded
into RFC 102's L04 by the RFC 094 `:548` F01-class amendment
(design approved 2026-07-21/2026-10-11, text approved and RFC 094
re-accepted 2026-10-15) and built by RFC 096-B1 stage 6d: the guarded
`federation_login_attempt` `exchanging -> completed` transition and the
enabled-provider/same-active-link/user authority checks now run *inside*
L04's own `db.class_a` transaction (`commands::sign_in_federated`),
atomic with the session it authorises, rather than as a separate
Protocol-class transaction a legacy handler ran some of, stale, outside
any transaction at all. `auth.federation.signin.success` is unchanged --
same name, same Class A, same descriptor, same attributes -- the whole
point of the amendment was that this event must not be downgraded from
one already-atomic commit to two. Its row was `P`, `target-legacy`,
mutation surface "require enabled exact-version/generation provider +
same active link/user; guarded `federation_login_attempt exchanging ->
completed`; observe existing link last-seen/bounded verified email;
login bookkeeping; insert session with `[Fed]`; enforce session cap",
test `p_f01_linked_direct` (a planning-time placeholder, never a real
test name -- stage 6d's own tests are `l04_injected_failure_before_
append_rolls_back_everything`,
`l04_refuses_when_the_provider_is_disabled_at_commit_time`, and
`l04_refuses_when_the_link_no_longer_exists_at_commit_time`, all under
L04). The TOML has no `F01` row; this paragraph is its record.

**Retired: `C12`, create authorization-scope definition.** `scope_definition::create`
had no caller anywhere in `crates/` — not production, not a test fixture —
confirmed by a full-workspace grep before deleting it (cycle I stage 5,
2026-10-31). RFC 008 (Done) created and seeded the scope-catalog table
(`:155-156`, migration 0036) but built no administrative path for it, and
no proposed or accepted RFC covers scope-catalog administration — reserving
a row against an RFC that does not exist is the same fiction this cycle
measured elsewhere, one layer down. Its row was `A`, event
`scope_definition.created`, mutation surface `scope_definition::create`,
test `a_c12_scope_create` (a planning-time placeholder, never a real test
name). The TOML has no `C12` row; this paragraph is its record.

**Retired: `C13`, delete authorization-scope definition.** `scope_definition::delete`
had no caller anywhere in `crates/`, the same measurement as `C12`'s and
for the same reason — confirmed by a full-workspace grep before deleting
it (cycle I stage 5, 2026-10-31). Its row was `A`, event
`scope_definition.deleted`, mutation surface `scope_definition::delete`,
test `a_c13_scope_delete` (a planning-time placeholder). The TOML has no
`C13` row; this paragraph is its record.

**Retired: `C24`, federation-provider allowed-origins reconcile.** Folded
into `C23` (federation-provider trust-policy replacement) by RFC 096-B2
S2b (2026-11-11), RFC 096 amendment A4 (corrected 2026-11-11):
`allowed_origins` is one of the policy digest's nine trust-policy fields
(RFC 096 `:424-434`), like `issuer`, `client_id` or `scopes` — reconciling
it on its own, silently, while every other trust field was only warned
about, was the inconsistency A4's correction removed. `federation_
provider::update_allowed_origins`/`update_allowed_origins_within_tx` and
`commands::update_federation_provider_allowed_origins` are deleted, with
no caller left anywhere in `crates/` (confirmed by a full-workspace grep
before deleting them). Its row was `A`, event `federation.provider.
allowed_origins_changed` (now in `docs/src/reference/audit-events.md`'s
Retired events, replaced by `federation.provider.policy_updated`),
mutation surface `federation_provider::update_allowed_origins_within_tx`.
All four of its own tests are deleted, not moved — `a_c24_origins_change`,
`c24_injected_failure_before_append_rolls_back_the_change`,
`c24_against_a_nonexistent_provider_is_notfound_and_writes_no_record`,
and `origins_before_is_read_fresh_inside_the_transaction_not_stale` each
exercised the now-deleted primitive directly; `C23`'s own suite covers an
origins-only config change as one case of its general field-by-field
comparison, not as a dedicated corresponding test. The TOML has no `C24`
row; this paragraph is its record.

**Retired: `S12`, open the first-run window.** RFC 155's option C
(`0.100.0`, 2026-12-16) removed the setup wizard's `/setup/lang` and
`/setup/hibp` steps entirely, along with RFC 156 D1's first-run window
that gated them: every console account must hold a second factor to
use the admin console (RFC 155 D2/R2), and the administrator S10
creates never has one yet, so no command a factor-less session could
run belonged in the wizard any more. Both settings those steps used to
ask for (server default language, HIBP check mode) now live only in the
admin console, set after the administrator has enrolled a factor.
`server_settings::open_first_run_window_within_tx` and
`clear_first_run_session_id_within_tx`, `commands::
open_first_run_window`, `InitialAdminCreated` (the `pub(crate)`-
constructed proof S10 returned and S12 consumed), and the
`first_run_session_id` column are all deleted, with no caller left
anywhere in `crates/` (confirmed by a full-workspace grep before
deleting them). Its row was `A`, event `settings.first_run.opened` (now
in `docs/src/reference/audit-events.md`'s Retired events), mutation
surface `server_settings::open_first_run_window_within_tx`. All three
of its own tests are deleted, not moved --
`s12_opens_the_window_appends_exactly_one_audit_row`,
`s12_injected_failure_before_append_rolls_back_the_open`, and
`s12_a_second_open_is_refused_and_writes_no_record` each exercised the
now-deleted primitive directly, and there is no successor command for
them to guard in its place. S02's own two first-run tests
(`s02_first_run_authority_refuses_a_different_session_for_the_same_admin`,
`s02_first_run_authority_refuses_once_the_session_has_signed_out`) are
deleted for the same reason: `HibpModeAuthority::FirstRun` no longer
exists. The TOML has no `S12` row; this paragraph is its record.

## Classes

| Class | Meaning |
|---|---|
| **A** | Security/operator command: mutation and named typed audit event commit in one Class-A transaction. |
| **P** | High-frequency or short-lived protocol state: classified, capability-gated, and tested, but no per-write success audit because the corresponding protocol event/aggregate is the useful record. |
| **O** | Operational housekeeping/worker state: capability-gated and observable through operational telemetry, not a privileged audit success. |
| **I** | Internal mutation primitive: not a production entry point after conversion; callable only beneath the named A/P/O command capability. |
| **X** | Bootstrap/schema migration: restricted to the migration runner before service readiness; migration identity and result are release/upgrade evidence. |

P, O, I, and X are explicit exclusions from Class A, not bypasses. Every row is
compiler-registered under one of these capabilities. A new write with no class
does not compile and fails the structural negative fixture.

## Closed event-branch rule

Every A invocation commits exactly one event. Rows listing multiple event/test
IDs use a sealed result enum in one Class-A command declaration; the guarded
mutation returns one enum variant and exhaustive matching constructs the
corresponding typed payload. There is no successful variant without a payload.

- U01 branches on the HIBP policy outcome after one user-creation intent.
- U22 branches on whether the same failure-count update crosses the lockout
  threshold; both the non-threshold counter update and lockout are Class A.
- T04 branches on a normal refresh-rotation winner versus reuse-triggered
  family revocation; both outcomes are Class A.
- C17 branches on the requested provider enabled state; both branches have
  separate payload/test bindings. Its enable branch consumes a fresh sealed
  exact-policy/version/generation preflight capability, increments generation,
  and stores its evidence atomically; disable increments generation, clears
  evidence, and invalidates attempts.
- C19 branches on the transaction's authoritative insert-versus-update result.
- C23 has one provider-policy-replacement outcome; the old/new version/generation
  predicate and attempt invalidation are part of that outcome, not C17.
- F04 has one first-provision outcome. It is not a nested U01+C19+U30 command.

Client enable/disable and registration-authorization issue/revoke are distinct
operator intents and therefore use separate IDs (C05/C21 and C14/C22), even
though each pair shares one current repository function family.

## RFC 096 federation login commands (accepted amendment)

The F01–F06 rows of the TOML freeze the compound ownership boundary. F01–F03/F05/F06 are explicit
Protocol exclusions under the previously reviewed base-design U24/U30/U32 and Class-B
login-result policy; “P” does not mean separate best-effort writes. Each uses
one protocol transaction and the private subordinate primitives listed in
its row's `mutation_surface`.
F04 creates identity authority and is Class A.

F01/F03/F04 update link observation only for a successful session-producing
transaction. Observation cannot create, reassign, or delete a link and is an
internal primitive beneath those commands, not C19. Any observation/session/
cap/bookkeeping failure rolls back that protocol or Class-A transaction.

F02 creates no session, changes no link observation, and emits no success.
F03 starts from count zero and allows five wrong bound submissions total across
methods. Counts 1–4 commit `RejectedStillPending`; equality at 5 commits
`AttemptsExhausted`; no sixth transition exists. Correct promotion is allowed
only at 0–4. Invalid browser/CSRF binding touches no row. TOTP step, recovery
hash, or passkey counter cannot commit without the session. Wrong recovery/TOTP
consumes no anti-replay authority; wrong WebAuthn consumes only its failed F06
ceremony while incrementing the shared count. F04 has no MFA branch because its new passwordless user
cannot already own a local factor. Collision/disabled-user/link-only and all
post-claim validation failures go through F05 and never call F01–F04/F06.

F03 Class-B observations are exactly `auth.federation.signin.success` or:

- `auth.federation.mfa_rejected` with
  `totp|recovery|webauthn|malformed|method_mismatch`;
- `auth.federation.mfa_exhausted` with `attempt_limit`; or
- `auth.federation.mfa_invalidated` with
  `expired|provider_changed|provider_disabled|link_changed|user_inactive|factor_changed|ceremony_invalid`.

F05 Class-B observations are exactly:

- `auth.federation.signin.upstream_failure` with
  `upstream_error|transport|discovery|token_response|jose|claims|timeout|cancelled`;
- `auth.federation.takeover_blocked` with `email_collision`;
- `auth.federation.link_required` with `link_only`; or
- `auth.federation.signin.denied` with
  `attempt_expired|provider_changed|provider_disabled|user_inactive|link_changed|provision_policy|internal_failure`.

These are registry enums, not strings supplied by handlers. Payloads contain
internal IDs only and reject proof/counter/email/subject/endpoint/upstream text.

Compile-negative fixtures reject nested Class-A invocation; direct use of the
link-observation/user/link/session primitives; construction or substitution of
verified-attempt and federated-MFA capabilities; and event/session completion
from the wrong command. Fault tests inject every write/event/commit point and
reconcile attempt, pending-MFA, anti-replay, user, link, session, bookkeeping,
session-cap, event, and chain state.

## RFC 150 admin profile-edit commands

`U38` (`user.display_name_change`) and `U39` (`user.language_change`) are
Class A, added for RFC 150 §1 (an administrator can edit a user's display
name and preferred language from `/admin/users/{id}`). Both follow U05's own
shape: `system_principal: forbidden`, no step-up (neither field is a
credential), old and new value recorded as separate optional attributes so a
record with neither value stays distinguishable from one that changed
nothing.

U38 refuses a directory (LDAP) user's target inside its own transaction
(RFC 150 §1a): a directory account's display name is refreshed from the
directory on every sign-in, so an administrator's edit here would be
silently overwritten at the user's next sign-in. The refusal is defensive —
the handler's own form never offers the field for a directory user — and a
mutation test targets the command directly, bypassing the handler, to prove
it. U39 carries no such refusal: the directory does not supply a language,
so an administrator's choice there is never overwritten.

Each field submitted on the combined edit form runs as its own Class-A
transaction; an unchanged field runs neither command. The two are never
merged into one command (RFC 150 R1's own stop condition), so a partial
failure — the first field's command succeeds, the second's does not — is
possible and surfaced to the admin rather than hidden.

## RFC 150 rename/reserve/release commands

`U40` (`user.username_change`) and `U41` (`user.username_release`) are
Class A, added for RFC 150 §2 (rename, reserve, release). Both are gated
on a fresh step-up, carrying the `step_up` attribute every gated command's
descriptor declares (`STEP_UP_ATTRIBUTE`) — the freshness check itself
runs at the HTTP handler, same as `users_delete`/`users_mfa_reset`, but the
command still records the session's own evidence
(`session_step_up_evidence_within_tx`) in the audit row, exactly as
U02/U04/U07 already do.

A name is the input trimmed at both ends (`sui_id_shared::trim_username`),
then compared exactly — case still counts, unlike `normalize_email`'s
lowercasing. `username_state`/`username_state_within_tx`
(`sui-id-store/src/repos/users.rs`) is the one function that answers
*free*, *held by a live user*, *held by a deleted user*, or *retired from a
user*; both commands call it, and so does the merged federation/directory
first-sign-in resolver (`federation_identity::resolve_shadow_username`),
so a retired name is never handed to anyone by any path.

U40 refuses a directory (LDAP) user's target inside its own transaction,
same reasoning as U38. The new name must be free, with one exception:
taking back a name retired from this same target is allowed, and removes
that name's `retired_usernames` row in the same transaction (undoing a
mistaken rename). A name held by a live or deleted user, or retired from a
*different* user, is refused. The old name is written to
`retired_usernames`, not freed outright — a federated or directory first
sign-in must never be handed a name someone else used to hold.

U41 releases one name at a time. A name retired by a rename simply loses
its `retired_usernames` row. A name still held by a deleted user's row has
that row's own `username` set to its own `id` instead — the column is
`NOT NULL UNIQUE`, and a UUID is unique by construction and untypeable by a
person, so it can never collide and never itself needs releasing. A live
user's name is refused outright; U41 has no notion of an LDAP refusal,
since it never touches a live user's row.

Only `users::set_username_within_tx` and
`users::release_deleted_users_name_within_tx` ever write `users.username`;
only `retired_usernames::remove_within_tx` ever deletes from
`retired_usernames` (called by both U40's take-back and U41). A scan test
(`no_production_write_to_username_or_retired_usernames_outside_the_two_repo_functions`,
`sui-id`'s e2e suite) pins this, mirroring R1's own
`no_production_call_to_update_email`.

## RFC 101 R3 — self-service email verification

`U42` (`auth.email.verified`) is Class A, added for RFC 101 R3 (D5): "every
mutation here is Class-A" names three operations, and consuming a
verification token is one of them (the other two, setting a pending change
and changing the live address, are R4/R5's). `system_principal: forbidden`
— always a specific authenticated user acting on their own account, the
same shape U09 already has for self-service password change, not U01-U08's
admin-on-another-user shape.

No step-up (D4 puts it on the address *change*, not on confirming an
already-present one): consuming the link already needs both the session
and the mailbox. The command's own re-validation is one guarded statement
— `email_verification_tokens::mark_consumed_within_tx`'s `UPDATE ... WHERE`
checks `user_id` and a correlated `address_normalized = (SELECT email_
normalized FROM users WHERE id = ?)` in the same atomic step, the pattern
U10 already established for password-reset completion (D13): the caller's
own prior reads (token lookup, account match, address match) choose which
refusal page to render, but are not the authority. A token that is
unknown, consumed, revoked, expired, belongs to another account, or whose
address has since changed, rolls back the whole transaction as `NotFound`
and writes no event.

Revoking a token whose address no longer matches the account (RFC 101 R3's
dispatch §3.4 step 4) is deliberately *not* part of U42: D5 names only the
three operations above, and invalidating a now-irrelevant token is closer
to GC than to a security mutation. It is `U43`'s plain, unsealed write
(`email_verification_tokens::revoke_within_tx`), alongside the ordinary
token-issue write `U34` already models for password reset
(`email_verification_tokens::insert`). `U42` and `U43` only ever write
`email_verification_tokens` and (`U42` only) `users.email_verified_at` /
`users.email_verified_address` — the latter two set from `email_normalized`
itself inside the same transaction that proved them equal, not threaded
through as a second argument, so the two columns can never disagree by a
caller's mistake.

## RFC 101 series 2 — self-service and admin-initiated email change (R4/R5)

`U11` (reserved since cycle I stage 5 against RFC 101) is the other two of
D5's three Class-A operations: setting a pending change. `U44` is
consuming it and changing the live address, bundled into one transaction
(unlike verification, where consuming the token and setting
`email_verified_at` happen in the same statement but there is no separate
"pending" row to also resolve). `U45` is a fourth command, named by the
dispatch rather than by D5's list directly: cancelling a pending change
without confirming it.

`U11` and `U45` each cover two actors from one command: a `None`
`admin_id` writes the self-service event (`auth.email.change_requested`,
`auth.email.change_cancelled`); `Some(admin_id)` writes the admin one
(`user.email_change_requested`, `user.email_change_cancelled`) — the same
shape `auth.login.password_ok_mfa_required`'s directory/local-password
split already uses for "two writers, one command", except here both
writers are the same sealed command rather than two different call
sites. `system_principal: forbidden` on both — always a specific
authenticated actor, admin or self, never the operator CLI.

`U11`'s enumeration-safety requirement (the dispatch's own D2 reading:
the caller must not be able to tell "address already in use" apart from
an ordinary successful request) is met inside the command itself: the
guarded insert and the in-use check run in the same transaction, and the
event always commits either way, with `outcome=address_in_use` on the
note when no row was actually written. This is the same shape `U41`'s
"a name retired or not" ambiguity would have needed had retired names
been secret, but is load-bearing here because an email address is PII a
refusal must not confirm or deny.

`U44` reuses `U42`'s re-validation pattern for the request row (one
guarded `UPDATE ... WHERE id = ? AND user_id = ? AND <liveness>`,
RFC 103 D13: the handler's own prior lookup only chooses which refusal
page to show). The live address move itself is a second guarded
statement in the same transaction, `users::set_email_change_confirmed_
within_tx`, which can itself fail on a `UNIQUE` violation if the address
was taken by someone else between the request and the confirm — that
failure rolls the *entire* transaction back (including the request-row
consume), and is surfaced to the caller as a distinct error so the
command's own async wrapper can perform a second, unsealed write
(`email_change_requests::cancel`, `U46`) that actually marks the row
cancelled. This mirrors `U43`'s relationship to `U42` exactly: a plain
write beside the sealed command, not inside it, because invalidating a
now-unusable row is closer to GC than to a security mutation. `U44` also
revokes the account's outstanding password-reset tokens (D7) and
outstanding email-verification tokens (an address that just left the
account can no longer be the subject of a live verification link) in the
same transaction.

`U45`'s "cancelling nothing is not an error" (dispatch §3.5) is the same
shape `C17`'s "already disabled" uses: a `StoreError::NoChange` from the
repo layer, carried through `class_a`'s `E: From<StoreError>` boundary by
a `CancelEmailChangeOutcome` wrapper, converted to `Ok(None)` by the
public function rather than written as an event or propagated as an
error.

## Settings, setup, keys, and operational state

**Removed 2026-07-28 — master-key rotation.** `K04` (master-key database
reseal phase) and `K05` (master-key activation completion) were removed from
this inventory by the RFC 094 scope amendment and are owned by
[RFC 100](../../done/100-master-key-rotation-recovery.md). Their database
phases consume the Class-A seam established by RFC 094, which is why RFC 100
depends on M2a. `K06` was reworded accordingly: it is subordinate to `S10` or
`K01` only, and RFC 100 re-establishes its own subordination when its commands
land. No other row changed.

## Completeness reconciliation

The implementation-generated manifest expands every grouped mutation surface
above to exact function and SQL-write-site identifiers. Stage 0 is complete
only when:

1. every current public repository writer named by source inspection maps to
   exactly one row above or becomes private beneath one row;
2. every direct SQL `INSERT`, `UPDATE`, `DELETE`, schema DDL, and write pragma
   outside migrations maps to a registered capability;
3. setup, CLI, worker, startup/backfill, and dev-only direct writes map to A,
   P, O, X, or become impossible;
4. the independent reviewer compares the generated source-site list with this
   inventory and records every discrepancy before RFC acceptance.

Read-only repository functions and pure helpers are outside the durable-write
universe. `audit::append` is not a domain command: Class-A callers reach
`append_within_tx` only through the transaction runner; Class-B callers reach a
must-attempt emitter. Neither raw append API remains public to domain code.
