# RFC 102 implementation handoff

**Governing RFC.** [RFC 102](../../done/102-authentication-fails-closed-without-audit.md),
Accepted 2026-09-17. The RFC is the contract; this file sets the order and the
evidence. **Implementer.** Mid-capability model.
**Reviews.** [design review](102-103-design-review-2026-09-16.md),
[confirmation review](102-103-confirmation-review-2026-09-17.md); its §2.4 lists
the `*_within_tx` variants each command needs.

**2026-12-24:** [every sign-in lasts 12 hours](0.101.0-session-length-2026-12-24.md), for `0.101.0`. Landed 2026-12-26, with its stage 3.

## Order

Each stage is one review request. Stages 1–4 are dispatched in order. Stage 1 is
dispatched **now**.

| Stage | Content | Why here |
|---|---|---|
| **1** | **B7** (factor additions gated; first-factor re-authentication), **L06** (per-session step-up failure count, revocation at 5), the **step-up rate-limit bucket**, **B3** (recovery codes refused for step-up), `auth.mfa.factor_added` | Live defect: a stolen session can add a factor and pass step-up. Owner-authorized ahead of the rest, 2026-09-17 |
| 2 | **L01** with A7 (password path); A9 | R11's path |
| 3 | **L02** and **L07** (per-user second-factor count), N14's sign-in WebAuthn script | the replay races |
| 4 | **L03**, **L04** | external-source and federated paths |
| 5 | **A4** — `sessions::insert` crate-private; U30 retired | after every sign-in path is converted |
| 6 | **L05** — step-up success atomic; WebAuthn ceremony kind swap removed | |
| 7 | **B4** on the four sealed gated commands, including `not_applicable`; **B6** | |
| 8 | matrix classes and events; threat model; handoff closure | |

## Stage 1 — landed `04a5760`, 2026-09-17

Reviewed, and committed as one commit. Accepted in the review:
- **Event names.** U12, U14 and U15 now record `auth.mfa.factor_added` instead of
  the older names. The command inventory is updated.
- **Passkey registration route.** `webauthn.js` was posting to routes that no
  longer existed; that is fixed.
- **Step-up errors.** A store error during step-up now returns 400.

Carried forward:
- **LDAP re-bind username.** The re-bind uses the local username, which differs
  from the directory's when the shadow row was suffixed. This goes to
  `roadmap/ldap-returning-signin/`, which owns username mapping.
- **Federated users.** First-factor enrolment is refused until upstream
  re-authentication exists (RFC 096-B1).

## Stage 2 — landed `19344f4`, 2026-09-17

Reviewed, and committed as one commit. Refusing a user who was locked after the
password check (by a concurrent failure) is accepted: clearing that lock would
undo U22.

## Stage 3 — landed `b25929e`, 2026-09-17

Reviewed, and committed as one commit. Accepted:
- **L07 counts rejected ceremonies.** A missing or expired ceremony counts, as
  well as a bad signature. Only `Store` and `Internal` errors are excluded,
  which matches the step-up mapping.
- **The lock count stays after the lock.** A later wrong factor locks again, with
  a longer window.
- **A stricter `next` check on the passkey path.**
- **WebAuthn success is covered by reading only,** because no software
  authenticator is available. RFC 099's live-integration evidence must include
  a real passkey sign-in.

## Stage 4 — landed `3041d8a`, 2026-09-17

Reviewed, and committed as one commit. **Every sign-in path is now Class A.**

Accepted:
- **`auth.user_source.matched` is retired.** It had no other writer.
- **A7 is not applicable on the federated callback.** The callback has no
  post-authentication refusal, and `FedState.next` is stored but never read;
  recorded for RFC 096-B1.
- **A first directory sign-in resolves its id before the transaction.** A
  concurrent first sign-in loses as an ordinary 401.

Carried into stage 5 as follow-ups:
- **Evidence was lost.** L04 dropped the upstream `sub`, and retiring
  `auth.user_source.matched` dropped the directory `stable_id` from the audit
  trail. Both are needed to answer "which upstream identity signed in",
  especially after a link or shadow row changes. Neither is a secret.
- **`unwrap_or_default()` for a new `UserId`** is correct, because `Default` is a
  fresh v4, but it reads like a zero value in identity code.
- **Log-capture retries** in the append-failure tests work around tracing's
  callsite interest cache. That goes to `roadmap/request-id-span/`.

## Stage 5 — landed `0b03f3a`, 2026-09-17

Reviewed, and committed as one commit. **Part A is complete.** Every session is
created by L01–L04, and nothing outside the store can insert one; a
compile-negative fixture proves it. Accepted:
- `sessions::insert` is `#[cfg(test)] pub(crate)`.
- The runtime "no audit row" test for the Protocol runner moved to T09's test.

## Stage 6 — landed `742fe08`, 2026-09-17

Reviewed, and committed as one commit. Step-up success is atomic and recorded.
Accepted:
- **Ceremony guard.** `finish_authentication` now refuses a mismatched ceremony
  and leaves it for its owner.
- **Sign-in ceremony.** It is still consumed before L02, unchanged.
- **`touch_step_up` and `set_last_used_step` are removed.** B6's raw touch no
  longer exists.

Carried into stage 7: L05 and L06 read `chrono::Utc::now()` rather than the
injected `SharedClock`, which the sign-in commands L01–L04 use through their
session row.

## Stage 7 — landed `042b6dd`, 2026-09-17

Reviewed, and committed as one commit. **The code of Part B is complete.**
Accepted:
- **The Class-A runner enforces required attributes,** in general.
- **A session ended between gate and commit** is also `StepUpRequired`.
- **U07 has two event variants,** web and CLI, instead of a flag.
- **The K01 conversion** follows the ruling, with `reason` kept.

Carried into stage 8: the five gated commands read `chrono::Utc::now()` for
freshness, while L01–L07 take the caller's clock. One rule for every command is
cleaner. The lapse-after-gate test can use a clock that advances between reads.

## Stage 8 — landed `589a1d5`, 2026-09-22

Reviewed, and committed as one commit. The closure table is the input to the
closure assessment. Accepted:
- **The matrix mismatch on `auth.login.failure`** (Atomic from U22, best-effort
  from the refusal path) is corrected, and it predates RFC 102.
- **The threat model** gains a dated entry under RFC 097's banner, without
  rewriting the body.
- **The stepping-clock test**, calibrated by a dry run rather than a hard-coded
  read count.

Its three reported gaps are dispatched below as stage 9, and one item is an
owner ruling at closure (prerequisite 6's wording).

## Stage 9 — landed `4698af9`, 2026-09-22

Reviewed, and committed as one commit. **RFC 102's implementation is complete.**
- **B6 is compiler-enforced**, like A4: the raw step-up writes are `pub(crate)`,
  with a fixture pinned on stable and MSRV.
- **Every injected-failure gap is closed.** Each new test has a control, so none
  can pass because the call could never change anything.
- **`unlock-user` clears the second-factor count.** Without it an unlocked
  account locked again on the next wrong code. A successful password check still
  does not clear it, and a test pins that.

Reported and not changed, each acceptable: `users::admin_unlock` survives beside
U08 with one test caller; `ci/write-commands.toml`'s header counts are stale;
`configuration.md` documented `unlock-user` with the wrong flag form (RFC 103
stage 4 corrected the table).

## Closed — 2026-09-22

`@nabbisen` ruled prerequisite 6 as recommended (every action this RFC converts;
the eight unconverted ones are named in the closure metadata and belong to
RFC 094) and approved closure. RFC 102 is in `rfcs/done/` with its closure
metadata pointing here.

**2026-12-08: the conversion did not bring B4.** RFC 094 M2b sealed seven of the
eight (C05, C06, C07, U13, U16, U19, S08) and closed on 2026-11-08, but none of
them re-checks step-up in its transaction or records `step_up`, and neither does
signing-key deletion. Five other gated commands have the same gap: this RFC's own
three B7 sites (TOTP enrolment, recovery-code regeneration, passkey
registration), the address change (RFC 101 D4, reached from two handlers, the
person's own and an administrator's) and the HIBP mode.
[`0.99.0`'s scope](../154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md),
F1 and §8, lists all fourteen handlers and schedules them as its stage 1.

## Closure assessment — 2026-09-22: met, on one owner ruling

Measured against RFC 102's closure prerequisites, after stages 1–9.

| # | Prerequisite | State |
|---|---|---|
| 1 | Every production path that establishes a session commits it with exactly one registered event | **Met.** L01 `19344f4`, L02 `b25929e`, L03 and L04 `3041d8a`. Five paths, each with a happy-path test. |
| 2 | Every path that marks a session freshly stepped-up does the same | **Met.** L02 (by method) and L05 `742fe08`. |
| 3 | No production caller of the raw session insert or the raw step-up touch | **Met, compiler-enforced.** `0b03f3a` and `4698af9`, each with a compile-negative fixture pinned on stable and MSRV 1.95. |
| 4 | An injected audit-append failure on each path leaves nothing changed, and the user gets the uniform failure response | **Met.** Every sign-in path, both step-up factors, the gated actions and the factor additions. Two handler paths (passkey step-up, passkey registration) are covered at the command only, because no software authenticator exists in the test lanes; recorded for RFC 099's live evidence. |
| 5 | Step-up failures are counted and throttled | **Met.** L06, the per-address bucket, and B7's re-authentication counted the same way (`04a5760`). |
| 6 | Every step-up-gated action's own event records the step-up evidence | **Met for the five sealed commands** (`042b6dd`). The eight actions RFC 094 has yet to convert still append best-effort and carry no evidence. **This needs the owner's reading** — see below. |
| 7 | `docs/threat-model.md` states the resulting properties | **Met.** A dated entry under RFC 097's banner (`589a1d5`, tightened in `4698af9`), with the body left for RFC 097's re-baseline. |
| 8 | Independent closure review accepts the evidence | **Not available** — see below. |

**Prerequisite 6 — the owner's reading.** The sentence says *every* step-up-gated
action. RFC 102 B4 says it "applies only to sealed commands", and its Security
considerations say the other eight "still append best-effort until RFC 094
converts them. This RFC does not change that, and does not claim to." The two
sentences disagree, and the disagreement was in the RFC when it was accepted.
The eight are: client disable, delete and rotate-secret; signing-key delete;
self-service MFA disable and passkey delete; revoke-all-other-sessions; applying
a pending SMTP change.
- **Recommended:** read prerequisite 6 as *every action this RFC converts*,
  record the eight in the closure metadata, and leave them to RFC 094's
  conversion, which carries B4 with it (RFC 102 B4 says so).
- **The alternative** is to hold RFC 102 open until RFC 094 M2b converts the
  eight, which makes closure depend on another RFC's milestone.

**Prerequisite 8 — independence.** No independent closure reviewer exists, for
the same reason as RFC 098: the architect wrote the RFC and every dispatch, the
implementation role built it, and `@nabbisen` approved the design and the
acceptance. Per RFC 000 and the RFC 093 precedent, closure is recorded as an
**unreviewed judgment carried by the owner**, not as a completed independent
review. The evidence it rests on is unusually strong for that: every stage was
reviewed against hash-pinned diffs, and each carried mutation testing that was
shown to fail when a control was removed.

**To close:** the owner rules on prerequisite 6 and approves. The architect then
moves RFC 102 to `rfcs/done/` with the closure metadata pointing here.

## Stage 9 — as dispatched

**Baseline.** `93e4f50` or later.

**9a — B6 compiler-enforced, like A4.** `sessions::record_step_up_within_tx` and
`set_step_up_method_within_tx` are `pub`, so the "no production caller of the raw
step-up touch" prerequisite holds only by absence of callers. Make both
`pub(crate)` and add a compile-negative fixture beside
`session_insert_is_private.rs`. If a caller outside the store needs one, stop and
report.

**9b — the two missing injected-failure tests** (closure prerequisite 4).
- **L02 with the `Webauthn` proof.** Inject the `audit_log` trigger and call
  `verify_pending_webauthn`: no session, the pending row kept, nothing counted,
  and the ceremony untouched.
- **U14 and U15** (recovery-code regeneration, passkey registration): an injected
  append failure leaves the factor unchanged, as U12's test already shows.

**9c — `unlock-user` clears the second-factor count.** Measured in stage 8:
`users::admin_unlock` resets `failed_login_count` and `locked_until` only, so
after an `auth.mfa.lockout` the operator's unlock leaves `mfa_failure_count` at
five, and the next wrong code locks the account again with a longer window. That
is a defect: an operator who unlocks an account expects it usable. U08 clears
`mfa_failure_count` too. Update `operators.md`, which stage 8 made say the
opposite.

**Evidence.**
- 9a: the fixture, pinned on stable and MSRV, and a mutation (`pub` again) shown
  caught.
- 9b: the three tests.
- 9c: a test that an unlock after an MFA lockout leaves the next wrong code at
  count 1, and one mutation.
- **Build and gates:** fmt, both clippy scopes, the test count (default and all
  features), MSRV 1.95, G13, G15.

## Stage 8 — as dispatched

**Baseline.** The commit that adds this section, or later.

**8a — one clock for every command.** U02, U03, U04, U07 and K01 take `now` from
the caller's `SharedClock`, as L01–L07 do. Rewrite the lapse-after-gate test with
a clock that advances between the gate's read and the command's read, for
example a mock clock stepped by the test between two requests, or a stepping
clock. Say which.

**8b — documentation** (RFC 102 step 8, under RFC 098's rules).
- **`ci/audit-coverage-matrix.md`.** Every event this RFC touched states its final
  class and attributes. Check each row against its descriptor, and report any
  mismatch.
- **`docs/threat-model.md`.** State the resulting properties; the RFC's security
  considerations are the decision, and this document states the property
  (rule 7). The document carries a staleness banner owned by RFC 097: add a dated
  entry under that banner for the properties below, and do not rewrite the
  document.
  - **Fail closed.** A sign-in or step-up that cannot be audited does not take
    effect.
  - **Step-up failures.** They are counted per session, with revocation at 5, and
    throttled per address.
  - **Second-factor failures.** They are counted per user, with lockout at 5.
  - **Factor additions.** They require proof (B7).
  - **Gated actions.** They record their authorization (B4), for the sealed
    commands only. The eight B-F8 actions remain best-effort until RFC 094
    converts them; name them.
  - **Stated residuals.** A thief holding the session and the password can enrol
    a factor, and availability is lost during an audit outage.
- **`docs/src/guides/operators.md`.** Describe what an operator sees: the
  sign-in and step-up failure modes during an audit outage, the new lockout
  events to alert on, and how to read `step_up=` on a gated event. Point to the
  threat model for claims.
- **`docs/src/guides/dangerous-operations.md`.** Update the step-up paragraph
  added by RFC 098 dispatch 15 ("step-up completion is not recorded"). It is
  recorded now, and gated events carry their evidence.

**8c — closure evidence.** List each RFC 102 closure prerequisite, with the
commit and the test that meets it:
- **every session path atomic:** L01–L04;
- **raw inserts and touches gone:** A4 and B6;
- **injected failure on every path:** list the tests;
- **step-up throttled and counted:** L06 and the bucket;
- **gated evidence:** B4;
- **the threat model states it:** 8b.

Mark anything unmet as unmet. Changing no code beyond 8a.

**Evidence.**
- 8a: the test and one mutation (the gated commands back on `Utc::now()`),
  shown caught.
- 8b: G10a, G10b, G15 and G13 green.
- 8c: the closure table in the review package.

## Stage 7 — as dispatched

### Ruling on the stop of 2026-09-17 — read this first

The implementation role stopped and measured correctly.
- **K01 has no production caller.** The web rotation (`signing_keys_rotate` →
  `sui_id_core::admin::rotate_signing_key`) runs the raw
  `signing_keys::rotate_atomic`, then a best-effort `audit_with_note`
  (`signing_key.rotate`). That audit row **does** record the admin as actor, with
  the reason, but it is not atomic.
- **The records are wrong.** The matrix (class A) and the manifest (`implemented`)
  describe K01 as wired, and it is not. The earlier premise, "the administrator
  is not recorded", was the architect's error.

**Ruling: option A, with `reason` kept.**
1. **Convert the web rotation to K01 in this stage.**
   `sui_id_core::admin::rotate_signing_key` calls `commands::rotate_signing_key`
   with the admin actor and the session ID. `rotate_atomic` and `audit_with_note`
   leave that path.
   - The JWKS cache rebuild stays after commit, as today, and so does its
     warn-on-failure.
   - If `rotate_atomic` has no other caller afterwards, make it crate-private or
     remove it; say which.
2. **K01's declaration.** It becomes `system_principal: forbidden` with actor
   `Required`, and gains B4 like the other four.
3. **`reason`.** K01's descriptor gains an optional, bounded `reason` attribute,
   so the atomic row keeps what production records today. Nothing already
   recorded is dropped.
4. **Correct the matrix and manifest rows** to what is actually wired after this
   commit. Tick the RFC 094 migration checklist item "Convert `K01` signing-key
   rotation to the Class-A runner" with the commit.
5. **One signature pattern for all five commands.** A session-bound entry takes
   `SessionId` and computes `fresh` or `not_required`. A system entry takes no
   session and can only produce `not_applicable`. Today only U07 has a system
   entry (the CLI).
6. **The stage 6 clock follow-up** is folded in, as stated below.

Everything else in this stage stands.


**Baseline.** The commit that adds this section, or later.

~~**Found while scoping this stage — fix it here.** K01 … "the administrator who
rotated a signing key is not recorded as the actor."~~ **Withdrawn 2026-09-17: the
premise was wrong.** See *Ruling on the stop* below. The architect read K01's
context construction and assumed K01 was the live path. It is not.

**Scope — B4 on the sealed gated commands:**

| Command | Gated handler |
|---|---|
| U02 disable / U03 enable | `users_set_disabled` |
| U04 delete | `users_delete` |
| U07 MFA reset | `users_mfa_reset` (web); `operator_reset_mfa` (CLI) |
| K01 rotate | `signing_keys_rotate` |

- **Descriptors.** Each of these descriptors gains a **required** `step_up`
  attribute.
- **Computed by the command** (RFC 102 B4, M2). The command takes the session
  ID, re-reads the session row in its transaction, and derives:
  - `fresh:<method>:<seconds>` when `last_step_up_at` is within
    `STEP_UP_FRESHNESS_SECS`;
  - `not_required:no_second_factor` when the user has no second factor (read in
    the transaction);
  - `not_applicable:system_principal` **only** on a context built by
    `for_system_actor`. This is U07's CLI path. Make it unconstructible from a
    session-bound path: the session-bound entry takes a `SessionId`, and the
    system entry takes none.
- **Rollback when freshness lapsed.** If the user has a second factor and the
  session is no longer fresh at commit, the command rolls back with a dedicated
  error. The handler maps that error to the step-up redirect, as
  `require_fresh_step_up` does (N11).
- **The session ID is an input only.** It never enters the event.
- **The eight B-F8 actions are not converted here.** They gain B4 when RFC 094
  converts them. Leave them as they are, and name them in the matrix note.

**The stage 6 follow-up.** L05 and L06 take `now` from the caller's
`SharedClock`, as L01–L04 do. Test that a mocked clock controls
`last_step_up_at` and the expiry checks.

**Evidence.**
- **Per command:** the three forms, with the `not_applicable` form on U07's CLI
  path only. A compile-negative or structural test shows a session-bound entry
  cannot produce `not_applicable`.
- **Freshness lapse between gate and commit:** a rollback, the redirect, and no
  mutation.
- **K01:** the actor is the admin; the descriptor refuses a missing actor.
- **Mutation:** remove the in-transaction freshness check, the no-factor
  branch, and the actor on K01, one at a time; each is caught.
- **Build and gates:** fmt, both clippy scopes, the test count (default and all
  features), MSRV 1.95, G13, G15.

## Stage 6 — as dispatched

**Baseline.** The commit that adds this section, or later.

**Scope** — RFC 102 Part B, B1 and B-F5:
- **L05** (sealed Class A) replaces `touch_step_up` on both success paths
  (`verify_totp_code`, `finish_webauthn`). In one transaction:
  - re-read the session: it exists, belongs to the user, is unrevoked and
    unexpired, and the user is active;
  - consume the factor:
    - for TOTP, the guarded `last_used_step` advance (reuse L02's statement);
    - for WebAuthn, a guarded delete of this user's `StepUp`-kind ceremony row
      (zero rows → roll back);
  - set `last_step_up_at` and `last_step_up_method`;
  - reset `step_up_failure_count`;
  - write `auth.step_up.success` with attributes `method` and `gate`. `gate` is
    the sanitised `return_to`, truncated with `truncate_utf8`.
- **B-F5: no kind swap.** `webauthn::finish_authentication` takes the expected
  ceremony kind. `start_webauthn` creates the row as `StepUp` directly, and
  `finish_webauthn` no longer rewrites it to `Authenticate`. The sign-in path
  passes `Authenticate`. The ceremony row is consumed inside L05 for step-up;
  on the sign-in path, say where it is consumed today and leave it there.
- **Remove `touch_step_up`,** or make it crate-private if a store test needs it.
  The two e2e callers in `crates/sui-id/tests/e2e/mfa.rs` reach freshness by
  stepping up through the handler, or through L05. Do not add a raw test route.
- **A9.** A failed L05 runs no L06, and gets the existing uniform step-up
  response: the 400 page for TOTP, JSON 400 for WebAuthn. The cause is logged.

**Evidence.**
- **Happy path**, TOTP and WebAuthn (WebAuthn through the command, since no
  authenticator is available): one event, fresh, the method recorded, the count
  reset.
- **Injected append failure:** no freshness, step or ceremony unchanged, count
  unchanged, the uniform response, the log line.
- **Concurrency:** one TOTP code on two concurrent step-ups gives exactly one
  success event and one freshness change.
- **Revalidation:** a session revoked between verification and commit is rolled
  back.
- **The ceremony kind:** a sign-in `Authenticate` ceremony cannot complete a
  step-up, and a `StepUp` ceremony cannot complete a sign-in. Test both
  directions against the new `finish_authentication` parameter.
- **Mutation:** the session re-read, the TOTP guard, the ceremony guard and the
  kind check, one at a time; each is caught.
- **Build and gates:** fmt, both clippy scopes, the test count (default and all
  features), MSRV 1.95, G13, G15.

## Stage 5 — as dispatched

**Baseline.** The commit that adds this section, or later.

**5a — stage 4 follow-ups.**
- **L04:** `auth.federation.signin.success` gains a bounded `sub` attribute (the
  upstream subject, truncated to 255 bytes), next to `provider` and `evicted`.
- **L03:** `auth.login.success` gains a bounded `stable_id` attribute on the
  directory path (truncated to 255 bytes; a DN is allowed).
- **Explicit ids.** Replace `expected_id.unwrap_or_default()` with an explicit
  `UserId::new()`, and require `expected_id` where the caller always has one.
- **Docs.** Update the matrix and `docs/src/reference/audit-events.md`
  attribute lists. G15 must pass.

**5b — A4.**
- **`sessions::insert` becomes `pub(crate)`** in `sui-id-store`, and so does
  `insert_within_tx` if nothing outside needs it.
- **Retire `commands::insert_session`** (U30's Protocol runner, no production
  caller), and correct its manifest row.
- **Test callers outside the store** — `crates/sui-id-core/src/authn/step_up.rs`
  tests, `authn/session.rs` tests and `crates/sui-id/tests/e2e/me_security.rs`
  (the design review's §2.6):
  - they create sessions by signing in through the commands;
  - or they use a store-side test constructor that runs **L01's transaction**.

  **No `test-support` feature may re-export raw access** (RFC 094 migration
  checklist). If a caller cannot use either route, stop and report.
- **Structural check.** A test or gate that fails if a production module outside
  `sui-id-store` names `sessions::insert`. A `pub(crate)` compile error is the
  mechanism; show the compile-negative fixture, as RFC 094's fixtures do.

**Evidence.**
- 5a: attribute tests for both events, including truncation.
- 5b: the compile-negative fixture, and the list of every former caller with
  the route it now takes.
- **Build and gates:** fmt, both clippy scopes, the test count (default and all
  features), MSRV 1.95, G13, G15.

## Stage 4 — as dispatched

**Baseline.** The commit that adds this section, or later. It builds on the LDAP
returning-sign-in package (`478ec5b`), which moved the directory path's session
code into `directory_session`.

**Scope** — RFC 102 Part A, paths 4 and 5:
- **L03** (sealed Class A) replaces `directory_session`'s no-MFA branch. In one
  transaction:
  - upsert the shadow user (the manifest's U26 row is corrected: L03 subsumes it);
  - re-read the user as active and not locked;
  - reset the password counter and stale lock;
  - set `last_login_at`;
  - insert the session and evict over the cap (L01's helper);
  - write `auth.login.success` with a bounded `source` attribute (the source
    slug).

  The best-effort `auth.user_source.matched` append, `set_last_login` and
  `clear_lockout` are removed. Keep `auth.user_source.matched` as a registered
  event only if something else still writes it; otherwise retire its matrix
  row and say so.
- **The shadow upsert on the MFA branch.** It commits before the pending row is
  issued. Moving it into L02 is not required; state what is written before the
  second factor.
- **L04** (sealed Class A) replaces `complete_federated_signin`'s no-MFA branch.
  In one transaction:
  - re-read the user as active (the fail-closed checks from `b2ecc5c` stay in
    front);
  - set `last_login_at`;
  - insert the session and evict over the cap;
  - write `auth.federation.signin.success` with the provider slug.

  The best-effort append after the session is removed.
- **A7 on both paths**, before any write. Once L03 refuses an admin-only
  destination, the directory cascade no longer needs `login_post`'s
  post-session role check; remove that check.
- **A9 on both paths.** A failed L03 or L04 is never counted, and gets the
  uniform response: 401 for the directory, the `fed_error=signin_failed`
  redirect for federation. The cause is logged.

**Out of scope, recorded, not changed.** Both paths keep their 24-hour session
lifetime, and the directory path keeps `amr: [fed]`. Both are RFC 102 findings
that need their own decision; do not change them here.

**Evidence.**
- **Happy path**, for each: one session, one Atomic event with its attribute,
  bookkeeping applied.
- **Injected append failure**, for each: no session, no shadow change (L03), no
  event; the uniform response; the log line.
- **Cap:** eviction on each path.
- **A7:** a non-admin through the directory to `/admin` has no session row.
- **Mutation:** the re-read, the eviction and A7's ordering on each path; each
  is caught.
- **Build and gates:** fmt, both clippy scopes, the test count (default and all
  features), MSRV 1.95, G13.

## Stage 3 — as dispatched

**Baseline.** The commit that adds this section, or later.

**Ruling on stage 2's question.** L02 takes over the reset of the password
counter and stale lock. The MFA branch of `login_with_mfa` no longer calls
`clear_lockout`. The counter resets only when the whole sign-in commits, so the
reset belongs to A2's transaction. RFC 102's L02 row is read to include it.

**Scope** — RFC 102 Part A, paths 2 and 3:
- **L02** (sealed Class A), in one transaction:
  - consume the pending-MFA row with a guarded delete (the row exists, belongs to
    the user and is unexpired; zero rows → roll back);
  - for TOTP, the guarded `last_used_step` advance (`WHERE last_used_step < ?`);
  - for a recovery code, the compare-and-swap on `recovery_codes_enc`;
  - re-read the user as active and not locked;
  - reset the password counter and stale lock, and the user's second-factor
    failure count;
  - set `last_login_at`;
  - set freshness **by method**: TOTP and WebAuthn set `last_step_up_at` and
    `last_step_up_method`; a recovery code sets neither (RFC 102 N5 and open
    question 3, ruled);
  - insert the session and evict over-cap sessions (reuse L01's helper);
  - event `auth.mfa.success` (method, evicted), now Atomic.
- **L07** (sealed Class A). Add a per-user second-factor failure count; a
  migration adds `users.mfa_failure_count`. At 5, delete every pending-MFA row
  for the user and lock the account with U22's backoff. Events are
  `auth.mfa.failure` (count) or `auth.mfa.lockout` (count, locked_for_secs).
- **Wiring.** `mfa_challenge_post` and the sign-in WebAuthn completion call L02.
  A wrong factor runs L07; a failed L02 does not (A9). Remove the best-effort
  `auth.mfa.success` and `auth.mfa.failure` appends.
- **A7 on the MFA path.** An admin-only destination for a user who cannot read
  the admin panel is refused before any pending row is issued.
- **N14.** The sign-in WebAuthn script follows the completion response, and a
  pending `next` survives. Every error on that step maps to `Unauthenticated`
  (a redirect to `/admin/login`).

**Evidence.**
- **Concurrency**, on a multi-thread runtime and repeated. Each case failed in
  every iteration at the design review:
  - one TOTP code on two pending rows gives one session;
  - one recovery code on two pending rows gives one session, with one code
    removed;
  - two completions of one pending row give one session;
  - steps N+1 and N written concurrently leave the stored step at N+1.
- **Injected append failure:** nothing changes (no session, pending row kept,
  step and codes unchanged, counters unchanged), and the response is uniform.
- **L07:** four wrong codes then a right one signs in, and the count resets. Five
  wrong codes lock the account, remove the pending rows and refuse the right
  code. Minting new pending rows with the password does not reset the count.
- **Freshness:** a TOTP sign-in is fresh; a recovery-code sign-in is not.
- **A7** on the MFA path.
- **N14:** a WebAuthn sign-in failure keeps `next`, and success lands on `next`.
- **Mutation:** remove each guard, the per-user count, and the method rule for
  freshness, one at a time; each is caught.
- **Build and gates:** fmt, both clippy scopes, the test count, MSRV 1.95, G13.

**Baseline.** The commit that adds this section, or later.

**Scope** — RFC 102 Part A, applied to path 1 only:
- **L01** as a sealed Class-A command in `crates/sui-id-store/src/commands.rs`. In
  one transaction:
  - clear the failure counter and any stale lock;
  - set `last_login_at`;
  - insert the session;
  - evict over-cap sessions (move `server_settings`, count, oldest and single
    revoke reads into `*_within_tx`; see review §2.4);
  - re-read the user as active.

  Event `auth.login.success`, with the evicted count as a bounded attribute. Its
  registry class becomes Atomic.
- **`login_with_mfa`'s no-MFA branch** calls L01 instead of `sessions::insert`,
  `clear_lockout`, `enforce_concurrent_session_cap`, `record_login_success` and
  `set_last_login`. The MFA branch keeps `clear_lockout` for now; stage 3 owns
  it. Say whether leaving it there changes any stage 3 assumption.
- **A7.** The admin-only-`next` refusal in `login_post` runs before L01, from the
  role, so no session or event is committed for a refused sign-in.
- **A9.** A correct password whose L01 fails runs no U22 and gets the uniform 401
  (R11 1c). The cause is logged (R11 1b).

**Evidence.**
- **Happy path:** one session, one Atomic event, counter cleared, `last_login_at`
  set.
- **Injected append failure** (RFC 094's seam, or the R11 audit-trigger harness):
  no session, no event, counter and lock unchanged, no eviction. The response is
  byte-identical to the 401 after normalisation, and the log line is present.
- **Cap:** with the cap at N, the (N+1)th sign-in leaves exactly N sessions,
  committed with its event.
- **A7:** a non-admin with an admin-only `next`: no session row, no event.
- **R11:** extend `r11_login_failure.rs` 1a. With the audit log failing, a
  correct password no longer signs in.
- **Mutation:** remove the in-transaction re-read, the eviction, and A7's
  ordering, one at a time; each is caught.
- **Build and gates:** fmt, both clippy scopes, test count before and after,
  MSRV 1.95, G13.

**Baseline.** The commit that adds this file, or later.

**Scope.**
- **Migration.** Add `sessions.step_up_failure_count INTEGER NOT NULL DEFAULT 0`
  and `sessions.last_step_up_method TEXT` (nullable). Stage 6 uses the second
  column, and adding both now avoids a second migration of `sessions`.
- **L06** as a sealed Class-A command. Increment the count; at 5, revoke that one
  session. Branch events are `auth.step_up.failure` (count) or
  `auth.step_up.session_revoked` (count). It needs `sessions::revoke_within_tx`
  for a single row.
- **The step-up rate-limit bucket.** Add `RateLimitKey::StepUp`. It applies to
  `POST /me/security/step-up`, `step-up/webauthn/start`, `step-up/webauthn/finish`,
  and every B7 re-authentication form.
- **Wire the failures.** A wrong code on any step-up path runs L06. A9 holds: a
  store error on the success path does **not** run L06. Keep the existing
  responses (RFC 102's failure table, step-up rows).
- **B3.** `verify_totp_code` stops accepting recovery codes, and the doc comment
  at `step_up.rs:89-90` is corrected (first-review L1).
- **B7 gates.** When the user has any second factor,
  `passkey_register_start`/`complete`, `mfa_regenerate_recovery` and
  `mfa_enroll_start`/`confirm` require `require_fresh_step_up`. When the user has
  none:
  - a local user re-enters the password on the form; a wrong password runs L06
    and uses the step-up bucket;
  - an LDAP user re-binds against the user source, and a failure counts the same;
  - a federated user re-authenticates upstream with `prompt=login` and
    `max_age=0`, and the returned `auth_time` must be later than the enrolment
    request. **If this needs federation plumbing you cannot add without touching
    RFC 096-B1's files, stop and report.** Until then, refuse first-factor
    enrolment for federated users, and say so in the UI.
  - If re-authentication is unavailable, enrolment is refused.
- **`auth.mfa.factor_added`** (method) is a Class-A event with the enrolment write
  for all three factor kinds. If a factor's enrolment write is not yet on the
  seam, convert that write in this stage (U12, U14 or U15 per the inventory) and
  name it.
- **Registry and matrix.** Register the new events in `registry.rs` and
  `ci/audit-coverage-matrix.md`. G13 must pass.

**Evidence.**
- **Stolen-session tests** (RFC 102 test plan, B7): a second client holding the
  cookie cannot register a passkey, regenerate codes or enrol TOTP without a
  fresh step-up. A local user with no factor cannot enrol without the password.
- **L06 tests.** Four failures then a success: the count resets and the session
  is kept. Five failures: the session is revoked and the next request is
  unauthenticated. The bucket refuses a burst. A store error on L05's
  predecessor path runs no L06 (A9).
- **N1 test.** Wrong passwords on the enrolment form are counted, and the fifth
  revokes the session.
- **B3.** A valid recovery code on the step-up form is refused, not consumed, and
  freshness is unchanged.
- **Mutation.** Remove each gate and each count in turn; each removal is caught.
- **Build and gates.** fmt, both clippy scopes, `cargo test --workspace` count
  before and after, MSRV 1.95, G13, G12 (new UI strings in en, ja and zh_hans).
