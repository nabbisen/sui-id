# A session alone could start an email change on an account without a second factor (fixed in `0.97.1`)

**Found.** 2026-12-04, by the architect, while matching RFC 101's closure conditions to their tests for `0.97.0`'s
closure assessment. The series 2 reviews had not found it.
**Status.** **Fixed in `0.97.1`, before any release carried it.** The code was on `main` from `d7c3f05` (series 2,
2026-12-04) until `deaaa61` (R7, 2026-12-05); no tag contains it. Held outside the repository under
`.github/SECURITY.md` until the fix was published, in `0.97.1` (the content first tagged as `0.97.0`, which was never
published), and published here with it.
**Decided.** `@nabbisen`, 2026-12-05: *"Same proof as adding a factor (Recommended)"* and *"R7, before 0.97.0
(Recommended)"*. Recorded in RFC 101's D4 amendment.

## What

RFC 101's closure condition: *"recovery cannot be redirected by session compromise alone"*. D4 gated a self-service
change of address on a fresh step-up (`require_fresh_step_up`). For an account **with no second factor**, step-up asks
nothing: `policy_for_session` (`crates/sui-id-core/src/authn/step_up.rs`) allows it at once, on the reasoning that a
password re-prompt is *"same factor, same theft model"*. That reasoning does not hold for a session cookie alone, which
does not carry the password.

So, on `main` between `d7c3f05` and `deaaa61`, whoever held only the session of a password-only account could:
1. request a change to an address they controlled, with nothing asked;
2. confirm it, since confirming needs a session signed in as the account (D1), which they held;
3. have the new address recorded as verified, since confirmation sets it so;
4. reset the password to it, since the forgot-password flow sends to a verified address.

The notice to the old address (D3) arrives only after the change is confirmed, when it can no longer be cancelled.

**Exposed:** every local account without a second factor. A federated account without one could have its address
moved the same way; whether a reset then reached it was not measured. **Not exposed:** accounts with
a second factor, for which step-up demands a fresh challenge; directory accounts, whose address cannot be changed; and an
administrator's request for another user, which that person must confirm in their own session.

**The miss was the architect's.** The series 2 dispatch carried D4's "step-up" without measuring what step-up does for
an account with no second factor. Its own test enrolled a second factor first, *"so the gate actually fires"*.

## The fix

R7 (`deaaa61`, after one fix round) gives the change request the proof RFC 102 B7 already required for adding a second
factor, from one shared decision (`first_factor_proof_decision`, `crates/sui-id/src/http/handlers.rs`):
- with a second factor: a fresh step-up, as before;
- without one, a local account: the current password, on the confirm screen. A wrong one counts as a step-up failure
  (L06), and nothing is recorded or sent;
- without one, an account with a federation link: refused, with one sentence instead of a form, saying that an
  administrator can start the change.

The administrator's route and the confirmation step are unchanged.

## Tests

In `crates/sui-id/tests/e2e/r101_series2.rs`: `r7_a_stolen_session_alone_cannot_move_the_address`, the finding as a
test; `r7_a_wrong_password_is_refused_and_records_nothing`, with L06's count; `r7_the_right_password_lets_the_request_through`;
`r7_a_federated_account_with_no_second_factor_is_refused_everywhere`;
`r7_confirm_screen_shows_the_password_field_only_without_a_second_factor`. With the gate reverted to step-up alone,
three of them fail. The mutation for each branch is in the [closure assessment](../149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md).

## What it leaves

Every other step-up site still asks nothing of an account without a second factor. Whether step-up should ask for the
current password in that case, at every site, is a proposal the architect owes after `0.97.0`. It is not decided.
