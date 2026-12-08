# RFC 154 — Step-up asks every account for a proof

**Status.** Implemented (v0.98.0)
**Closure reviewed on.** 2026-12-08, on the architect's [closure assessment](../handoffs/154-step-up-asks-every-account-for-a-proof/closure-assessment-0.98.0-2026-12-08.md).
**Closure approved by.** `@nabbisen`, 2026-12-06, accepting this RFC with its closure prerequisites, each recommendation as
written (*Approved by*, below).
**Closure evidence.** The [closure assessment](../handoffs/154-step-up-asks-every-account-for-a-proof/closure-assessment-0.98.0-2026-12-08.md), condition by condition, each with the tests that hold it
and a mutation that makes them fail. Landed in stage 1 (`03693a2`) and stage 2 (`8aaac72`); released in `0.98.0`.
**Accepted on.** 2026-12-06
**Approved by.** `@nabbisen`, 2026-12-06, on the revised RFC (`194a5b0`), each recommendation as written:
- D1 to D3: *"Accept (Recommended)"*;
- D4 and D5: *"Accept both (Recommended)"*;
- D6: *"Fold into one gate (Recommended)"*;
- D7: *"0.98.0, two stages (Recommended)"*;
- §8's administrators' second factor: *"Next RFC, after 154 (Recommended)"*.

Before deciding, `@nabbisen` asked of D1 to D6: *"Review them carefully with my fundamental philosophy."* That review
produced the revision recorded below.
**Independent design review.** [Design review record](../handoffs/154-step-up-asks-every-account-for-a-proof/design-review-2026-12-06.md):
`@nabbisen`, who authored neither the RFC nor its revision, reviewed both and decided. The revision is the architect's own second review, made at that request, and is not independent of the
author. The implementation role has not seen the RFC.
**Implementation owner.** The implementation role, through the dispatches in the handoff.
**Security review.** Required. It changes what authorizes every step-up-gated action, for every account without a
second factor.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted (2026-12-06). Built as `0.98.0`'s two stages, stage 1 then stage 2 (D7).
**Closure prerequisites.** Each condition in §6 is held by a test that a named mutation makes fail, and the threat
model states the new property as a dated entry, correcting the FAQ answer that contradicts it (§5.6).
**Tracks.** The `0.97.1` [closure assessment](../handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md),
*What these RFCs leave*: *"Whether step-up should ask for the current password without a second factor, at every
site, is a proposal the architect owes."* Also `ROADMAP.md`'s follow-up row *A second factor for federated users*,
which D5 settles.
**Touches.** `crates/sui-id-core/src/authn/step_up.rs`, `crates/sui-id-store/src/commands.rs` (L01, L05, the
in-transaction re-check), `crates/sui-id-store/src/repos/sessions.rs`, `crates/sui-id/src/http/handlers.rs`,
`crates/sui-id/src/http/handlers/step_up.rs`, `crates/sui-id/src/http/handlers/federation.rs`,
`crates/sui-id/src/http/handlers/me_security/`, `crates/sui-id-web/src/pages/auth/step_up.rs`,
`crates/sui-id-i18n/src/locale/*.rs`, `docs/threat-model.md`, `docs/src/reference/audit-events.md`.
**Handoff.** [`../handoffs/154-step-up-asks-every-account-for-a-proof/README.md`](../handoffs/154-step-up-asks-every-account-for-a-proof/README.md)
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.
**Revised.** 2026-12-06, by the architect, before any decision. A second review against the project's two principles
(safe and secure; impossible to misunderstand) found:
- two defects on the step-up page (§2);
- a session-swapping case D4 had not closed;
- an L06 count in D4 that would punish a provider's limitation;
- a trade-off in D2 and D6 that the first draft did not state.

§3.7 is new. D1, D2, D4 and D6, §5, §6, §8 and §9 changed with it.

## §1: the problem

**A step-up gate asks nothing of an account without a second factor.** `policy_for_session`
(`crates/sui-id-core/src/authn/step_up.rs`) returns `Allow` at once when `user_has_mfa` is false. The in-transaction
re-check every gated command runs (`session_step_up_evidence_within_tx`, `crates/sui-id-store/src/commands.rs`)
returns `NotRequired` the same way. So for such an account, **a stolen session cookie alone** can:
- sign every other browser out (`/me/security`);
- for an administrator, disable, delete or rename users, reset their second factor, release reserved names, rotate
  the signing key, register or disable applications and federation providers, and change server settings.

The design's own reason, in `step_up.rs`'s header: a password re-prompt is *"same factor, same theft model, no
security gain"*. **That premise is wrong for the threat step-up exists for.** The header itself names that threat as
session theft: *"someone who has stolen a cookie"*. A cookie thief does not hold the password. A password re-prompt
is exactly what separates them from the account holder.

RFC 102 recorded the same design (*"Accounts with no second factor still pass step-up gates without a challenge"*)
and made each pass visible in the audit log (`step_up=not_required:no_second_factor`). It did not revisit the
premise. Two places have since been closed one by one, each with its own password field:
- **adding a first factor** (RFC 102 B7, `require_factor_addition_proof`);
- **changing the recovery address** (RFC 101 D4 as amended 2026-12-05, `0.97.1`'s R7,
  `require_first_factor_for_email_change`). That one was a held vulnerability until `0.97.1`
  ([finding](../handoffs/101-email-lifecycle-verification-and-change/email-change-without-a-second-factor-2026-12-04.md)).

Every other gate is still open. This RFC closes all of them with one rule, in the one place that decides it.

The threat model also contradicts the code. Its FAQ (`docs/threat-model.md`, *What auditors typically ask*) answers
*"Is MFA mandatory?"* with: step-up *"gates the most dangerous admin operations regardless of whether a user has
MFA enrolled"*. That is false today, and it overstates rather than understates. The document's banner calls its body
a lower bound.

## §2: what exists, measured on `main` at `52fea32`

- **The gate.** `require_fresh_step_up` (`crates/sui-id/src/http/handlers.rs`) has 37 handler call sites:
  `grep -rn "require_fresh_step_up(" crates/sui-id/src` gives 40 lines, three of them inside `handlers.rs` itself.
  Each delegates to `policy_for_session`.
- **The re-check.** Twelve gated Class-A command functions call `session_step_up_evidence_within_tx` inside their
  transaction: signing-key rotation, disabling, enabling and deleting a user, resetting a user's second factor, issuing
  a recovery link, renaming, releasing a name, and four federation-provider changes. A user with a second factor must have stepped up within `STEP_UP_FRESHNESS_SECS`
  (300). **The re-check accepts any recorded method**: it reads `last_step_up_method`, records it, and never
  compares it with the account's factors.
- **The session already records how it was made fresh.** `last_step_up_at` and `last_step_up_method` (migration
  `0039`) are written by L05, the step-up commit (`totp`, `webauthn`), and by L02, a second-factor sign-in (`totp`,
  `webauthn`; a recovery code makes the session not fresh). A sign-in without a second factor writes neither: L01
  (local password) and L03 (directory).
- **One command already demands more.** `issue_recovery_link_as_admin` (RFC 103 D6) refuses an administrator without a
  second factor by refusing anything but `SessionStepUpEvidence::Fresh { .. }`. It matches any method.
- **The step-up page** (`crates/sui-id/src/http/handlers/step_up.rs`) offers a TOTP field and, with a passkey, the
  passkey first (RFC 089). It is never shown to an account without a second factor, because the gate never sends
  one there.
- **A first-factor proof exists.** `first_factor_proof` classifies the account:
  - a local account: the current password;
  - a directory account: the directory password, by re-binding;
  - an account with any federation link: `Unavailable`. A federated account is recognised by its link, not its
    source, and password sign-in refuses it.

  `first_factor_proof_decision` (`handlers.rs`) checks the proof. It takes the `StepUp` rate-limit bucket, and on a
  wrong password runs L06 (counted on the session, revoked at five).
- **The step-up page misleads, in two ways** (read in `crates/sui-id/src/http/handlers/step_up.rs` and
  `crates/sui-id-i18n/src/locale/*.rs`):
  - **its hint offers a recovery code**: *"Six-digit code from your authenticator app, or a recovery code."*, in all
    three locales. A recovery code is refused for step-up (RFC 089; RFC 102 B3), and each refusal is counted by L06.
    A person who follows the hint five times has their session revoked;
  - **it sends seven gates to the wrong page afterwards.** `sanitise_return_to` admits a path that starts with an
    allowlisted prefix, and every prefix ends in `/`. Seven call sites pass a path without one: `/admin/users`,
    `/admin/clients` and `/admin/signing-keys`. Each falls back to `/me/security`, so an administrator who steps up
    lands on their own security page instead of the page they came from. No test asserts the redirect's target.

  Its lede names neither the action nor the reason: *"Before performing this security-sensitive action, please
  confirm your identity with a code from your authenticator app."*
- **Upstream re-authentication exists** since RFC 152 Q6b. Federated sign-in can send `prompt=login&max_age=0` and
  check the provider's `auth_time` (`crates/sui-id/src/http/handlers/federation.rs`, `reauth_state.rs`). It is used
  for sign-in only. That sign-in replaces the session.

## §3: requirements

1. **No step-up-gated action proceeds on a session alone.** Every account must prove a factor it holds within the
   freshness window.
2. **The proof is the strongest the account has.** An account with a second factor proves a second factor, exactly as
   today. A password never satisfies its gates, not even inside the window.
3. **One rule, decided in one place.** The HTTP gate and the in-transaction re-check apply the same rule. No handler
   carries its own variant.
4. **A wrong proof is throttled and counted** as a wrong second factor is today: the `StepUp` bucket and L06. It is
   never U22, so a thief cannot lock the real user out.
5. **No weaker fallback** (RFC 102 N10). If the proof cannot be checked (a directory or provider is unreachable), the
   action is refused.
6. **What authorized each action stays in its audit event.**
7. **A person always knows what they are confirming, and why.**
   - The step-up page names the action it unlocks.
   - It asks only for a proof this account holds, and never mentions one it lacks or one it refuses.
   - It returns the person to where they were.
   - Every refusal says what happened and what to do next.

## §4: decisions

Each decision has a recommendation. None is decided until the RFC is accepted.

**D1. An account without a second factor steps up with its first factor.** *(Recommended.)* `policy_for_session`
stops returning `Allow` for such an account. It challenges unless the session holds a fresh proof. The step-up page
shows that account a current-password field, using `first_factor_proof_decision` unchanged:
- a local account types its password;
- a directory account types its directory password, checked by re-binding;
- a federated account follows D4.

A correct password commits through L05 with a new `StepUpProof::Password`, recording method `password`. A wrong one
runs L06 and gets the uniform failure response.

The page reads, for example: *"To disable this user, enter your password. This makes sure the request comes from you,
and not from someone using this browser."* The action's name comes from the allowlist entry the return path matched
(§5.3). A path that matches none gets a generic name.

**D2. A sign-in is a proof.** *(Recommended.)* Within the window, a sign-in has just proved the same thing a step-up
would. A password sign-in to an account without a second factor (L01) records the session fresh, with method
`password`, as a second-factor sign-in (L02) does today. A directory sign-in (L03) does the same. A federated sign-in
(L04) does not: the provider may have answered from its own old session. Only D4's confirmed re-authentication
counts. Without D2, every person without a second factor would type their password twice within a minute: once to
sign in, and again at their first gated action.

**The trade-off, stated.** Adding a first factor (B7) and changing the address (R7) ask for the password **at the
action** today. With D2 and D6, a proof within the last five minutes suffices there too. A cookie stolen within five
minutes of the person's own sign-in would then reach them. That is the contract RFC 102 set for every other gate. It
is also what every account with a second factor has had since RFC 102: its TOTP sign-in counts as fresh. This RFC
recommends one contract everywhere. The alternative is to exempt those two actions from session freshness and ask at
the action for every account, including those with a second factor. That is coherent too, but it is a second rule.

**D3. Freshness counts only at the account's strength.** *(Required by §3.2, not optional.)* Whenever the account has a
second factor, a recorded method counts only if it is one: `totp` or `webauthn`. `password` and `federated` prove a
first factor only. The rule lives in one function, called by `policy_for_session` and by the
in-transaction re-check. Without it, D1 opens a downgrade:
1. sign in with a password;
2. add a second factor;
3. the session's `password` freshness then satisfies the new factor's gates for up to five minutes.

The re-check accepts any method today. That is harmless only because nothing writes a weaker one yet.

**D4. A federated account without a second factor proves itself at its provider.** *(Recommended.)* The step-up page
offers *"Sign in again with {provider}"*. It starts an upstream authorization with `prompt=login&max_age=0`, **bound
to the current session**. The callback must return:
- the same link (provider and subject) as the session's account;
- an `auth_time` at or after the start.

Then L05 commits method `federated` **on the existing session**; it does not replace it.
- **Only the browser that started it can finish it.** The callback is accepted only with the same session cookie that
  started the re-authentication, matched with the `state` the start recorded. Otherwise a thief could start one with a
  stolen cookie and lure the real person into finishing it at the provider. The person's own browser carries a
  different session, so the attempt fails.
- **Every linked provider is offered.** An account linked to two providers can use either.
- **A failure is recorded, not counted.** A different upstream identity, or an `auth_time` the provider did not
  confirm, is refused and written to the audit log. It is **not** counted by L06. L06 bounds guessing at a secret sui-id
  checks; here sui-id checks no secret, and the provider throttles its own sign-in. Counting would revoke the session
  of a person whose provider ignores `prompt=login`, and that person did nothing wrong.
- **Each refusal says what happened and names the provider.** For example: *"{provider} did not confirm a new sign-in,
  so this action can't be confirmed. Ask an administrator."* An unreachable or disabled provider refuses the same way
  (§3.5).
- *Why not reuse sign-in, which replaces the session?* Because a person who picks another account at the provider
  would find themselves signed in as someone else. A step-up that changes who you are is confusing, even though
  nothing is gained by it.
- *Why not refuse instead?* Because such an account could then never sign out its other browsers, and could never
  add a second factor (see D5). A federated administrator without a second factor could do nothing.

**D5. D4's proof also lets a federated account add a first factor and change its address.** *(Recommended.)* This
settles the open question RFC 152's closure recorded (*"Whether a federated user may enrol a second factor"*). It is
also what RFC 102 B7 specified at acceptance: *"a federated user: a fresh upstream authentication (`prompt=login`,
`max_age=0`), whose `auth_time` must be later than the enrolment request."* It was built as `Unavailable`, before upstream
re-authentication existed; RFC 152 Q6b added that later. With D6 it needs no code of its own.

**D6. The two per-site password fields fold into the one gate.** *(Recommended.)* With D1 and D5 in place, B7's
`require_factor_addition_proof` and R7's `require_first_factor_for_email_change` each reduce to
`require_fresh_step_up`. Their password fields, `FactorAddProof`, `EmailChangeFactorOutcome` and
`ConfirmFactorProof` go. The person meets the same step-up page before adding a factor or changing their address as
before any other gated action. The cost is one more page on those two paths, which is the same page everywhere else.
The alternative keeps three ways to ask one question.
Because the page names the action (§3.7), folding does not hide what the password is for. If the five minutes run out
while the person fills in a form, the submission returns them to the step-up page and then to that form. This is what
happens today for an account with a second factor.
Not yet measured: passkey registration starts from script, which receives the step-up redirect as a response. How it
already handles that for an account with a factor is the stage's first measurement.

**D7. When.** *(Recommended.)* `0.98.0`, as its own cycle. It comes before the three-themes plan's cycle S (RFC 009
stage 1), which waits on that plan's design work (A1, A2) and must not run beside store work like this RFC's. Two stages, reviewed one by one, because each builds on
security-relevant state the other has not shipped:
- **stage 1**: D1 to D3, D6 for local and directory accounts, the step-up page (§5.3), and the threat model;
- **stage 2**: D4, D5, and the federated half of D6.

They ship together: stage 1 alone would leave federated accounts on the old rule while every other account moves.

## §5: what changes

1. **`step_up.rs`.**
   - `StepUpDecision::Allow` no longer has a no-second-factor branch.
   - The header's *"What we don't do"* paragraph is rewritten to this RFC's reason.
   - `user_has_mfa` stays; it now chooses which proof is asked for, not whether one is.
2. **`commands.rs`.**
   - `SessionStepUpEvidence::NotRequired` is removed. A session-bound command can no longer record
     `not_required:no_second_factor`, so the type forbids it.
   - `StepUpProof` gains `Password` and `Federated`. Their guards are a first-factor proof checked before the
     transaction, plus a live, matching session.
   - L01 records method `password` (D2).
   - The re-check calls D3's rule.
   - **RFC 103 D6 keeps its meaning.** Today `issue_recovery_link_as_admin` refuses an administrator without a second
     factor by matching `Fresh { .. }`. Under D1 a password makes such a session `Fresh`, so that match would silently
     let them through. It becomes "fresh **with a second-factor method**", through D3's same function.
3. **The step-up page.**
   - The allowlist becomes a table of a path, how it matches, and the action's name, in each locale. A prefix matches
     at a `/` boundary or as the whole path, so `/admin/users` and `/admin/users/…` both match `/admin/users`.
   - The recovery-code hint goes, in all three locales.
   - The page shows one of three forms:
   - second factors, as today;
   - a current-password field;
   - *"Sign in again with {provider}"*.

   All three use the same uniform failure.
4. **`handlers.rs`.**
   - `require_factor_addition_proof`, `require_step_up_if_factor`, `require_first_factor_for_email_change` and their
     enums are removed (D6).
   - `first_factor_proof_decision` stays, called from the step-up page's POST.
5. **Code comments that state the old rule**, for example `me_security/sessions.rs`'s *"Users without MFA enrolled are
   passed through"*, are found with `grep -rn -i "without MFA\|no-op\|passed through" crates` and corrected.
6. **The threat model.**
   - A dated entry states the property.
   - The FAQ answer quoted in §1 is corrected in the body. It is an overstatement, so the banner's
     lower-bound caveat does not cover it.
   - The entry *"An account with no second factor passes a step-up gate without a challenge"* is withdrawn.
7. **The audit catalogue** (`docs/src/reference/audit-events.md`) and `STEP_UP_ATTRIBUTE`'s description:
   - `fresh:password:<seconds>` and `fresh:federated:<seconds>` are added;
   - `not_required:no_second_factor` is removed.
8. **No migration.** `last_step_up_method` is free text. No existing row needs a value.

## §6: tests (closure conditions)

Each is held by a test, and each test fails under the named mutation.

| Condition | Mutation it must catch |
|---|---|
| **The chooser**: `policy_for_session` challenges a no-second-factor account with no fresh proof, allows `password` within the window, and challenges it past the window | the no-factor `Allow` branch restored |
| **D3, both sides**: an account with a second factor and a fresh `password` method is challenged at the HTTP gate **and** rolled back by the re-check (`StepUpRequired`); the same account with fresh `totp` passes | D3's method comparison removed, at each of its two callers in turn |
| **The downgrade walk**: password sign-in, add a factor, then a gated action within five minutes is challenged | D3 removed |
| **D1 end to end**, at three sites of different kinds: `/me/security`'s sign-out-everywhere; a Class-A admin command (`users_set_disabled`, U02), asserting its `step_up` attribute is `fresh:password:<n>`; and a gated action outside §2's twelve commands | the gate call removed at each site |
| **RFC 103 D6 still refuses**: an administrator without a second factor, freshly stepped up by password, cannot issue a recovery link, and nothing is written | the D6 check left as `Fresh { .. }` |
| **A wrong password**: runs L06 (count asserted), revokes at the fifth, uses the `StepUp` bucket, never U22 (lockout count unchanged) | L06 skipped; U22 called instead |
| **D2**: a password sign-in to a no-factor account is fresh with method `password`; a password sign-in to an account with a factor is not fresh | L01 marking fresh always; L01 marking never |
| **A directory account**: rebind succeeds, then passes; unreachable directory refuses and records nothing | the `DirectoryUnavailable` arm allowing |
| **D4**: same link and fresh `auth_time` passes, on the same session id; another subject at the same provider is refused and counted; a stale `auth_time` is refused | the link comparison removed; the `auth_time` check removed; the session replaced instead of updated |
| **D5/D6**: a federated no-factor account can add TOTP after D4's proof, and can change its address; neither form has a password field any longer | the gate call removed from each |
| **The page tells the truth**: no locale's step-up page mentions a recovery code; for each allowlist entry, a step-up returns to the path it came from, including the seven bare paths of §2; the page names the action | the hint restored; the `/` boundary removed |
| **D4's binding**: a callback carrying another session's cookie, or none, is refused and commits nothing; a refused callback is audited and leaves L06's count unchanged | the session comparison removed; L06 called |
| **No handler carries its own rule**: a scan asserts that no handler outside `handlers.rs` and the step-up page calls `user_has_mfa` or `first_factor_proof` | a handler-local `user_has_mfa` check added |

## §7: alternatives, and why not

- **Keep the design; recommend a second factor.** Every account without one stays open to a stolen cookie, and the
  audit log keeps recording `not_required`. The premise that justified it is false (§1).
- **Make a second factor mandatory for everyone.** It closes more (a stolen password too), but it is a policy change
  for every deployment, it needs an enrolment path at first sign-in, and it does not remove the need for D1 during
  enrolment. Out of scope (§8).
- **Per-site password fields, as B7 and R7 did.** Three dozen forms asking one question in three dozen places is how
  the gap arose: each site had to remember. One gate cannot forget.
- **A per-action proof token** instead of session freshness. `step_up.rs` already rejected it for good reason: the
  session is the authorization context.

## §8: out of scope

- **A second factor required for administrators.** *Recommended as the next RFC.* This RFC stops a stolen cookie. It
  does not stop someone who holds an administrator's cookie **and** password. For the console of an identity provider,
  that is the stronger end state. RFC 103 D6 already requires a second factor of an administrator who issues a
  recovery link. It is a separate decision because it changes who can administer at all:
  - an upgrade must not lock out a sole administrator who has none;
  - the first run needs an enrolment path before the first gated action.

  Every account, by a setting, follows from it.
- **The freshness window's length.** It stays one number, 300 seconds.
- **Step-up through a recovery code.** It stays refused (RFC 089).

## §9: security considerations

- **What it closes.** A stolen session cookie on an account without a second factor no longer reaches any gated
  action. That includes an administrator's whole console.
- **What it leaves.** A thief who holds the cookie **and** the password still passes, as RFC 102 B7 already records
  for factor enrolment. That is the case a second factor exists for (§8).
- **Session swapping (D4).** A re-authentication started by one session can finish only in that session's browser.
- **The oracle.** The password field is a password oracle for the session's holder. It is bounded by the `StepUp`
  bucket and by L06's revocation at five, as B7's is today (RFC 102 N1).
- **Availability.**
  - An unreachable directory or provider now blocks gated actions for its accounts without a second factor.
  - That is §3.5, the rule B7 already applies.
  - Sign-in itself is unaffected.
- **Upgrade effect.**
  - Existing sessions of accounts without a second factor carry no fresh proof.
  - Their first gated action after the upgrade asks for the password once.
  - Nothing else changes for them, and nothing changes for accounts with a second factor.
