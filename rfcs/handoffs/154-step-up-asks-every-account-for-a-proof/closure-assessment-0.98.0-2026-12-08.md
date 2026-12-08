# RFC 154: closure at `0.98.0`

**Written.** 2026-12-08, by the architect, after stage 2 landed at `8aaac72` and its record at `83562d5`.
**Authority.** RFC 154's own §6, *tests (closure conditions)*, and D7: built as `0.98.0`, in two stages reviewed one by
one and released together. Stage 1 landed at `03693a2`, and stage 2 at `8aaac72`, each after one fix round.

**When.** RFC 154 moves to `done/` with `0.98.0`'s release records, as RFCs 150, 101 and 153 did at `0.97.1`.

**Not independent.** The architect wrote both dispatches and reviewed every return. This record matches each §6
condition to the test that holds it on `main`, and to the mutation that showed the test can fail. It decides nothing
beyond what the RFC accepted.

**Evidence.**
- The stage returns' mutation logs, as reviewed.
- Seven mutations the architect ran on `main`, each reverted:
  - six on the stage 2 fix round at `8aaac72`;
  - one for this record at `83562d5`, on the directory row, because stage 2 renamed and changed that row's test.

  The log is held outside git, with the reviews. CI on `8aaac72`: `47841883268`, 29 of 29.

## §6, condition by condition

| Condition (RFC 154 §6) | Held by | Mutation, caught | Landed |
|---|---|---|---|
| **The chooser**: no fresh proof is challenged; `password` within the window is allowed; past it, challenged | `sui_id_store::commands::tests`: `no_second_factor_no_proof_is_stale`, `no_second_factor_fresh_password_is_fresh`, `no_second_factor_stale_password_is_stale`, `unparseable_method_is_stale_whatever_its_age`; `sui_id_core::authn::step_up::tests`: `no_mfa_user_with_no_proof_at_all_must_challenge`, `no_mfa_user_with_stale_password_proof_must_challenge` | a missing proof mapped to `Fresh(Password)`; the window widened | stage 1 |
| **D3, both sides**: a second-factor account with fresh `password` is challenged at the HTTP gate and rolled back in the transaction; fresh `totp` passes | `second_factor_fresh_password_is_stale`, `second_factor_fresh_totp_is_fresh`, `second_factor_fresh_webauthn_is_fresh`; `mfa_user_with_fresh_password_proof_must_still_challenge` (HTTP gate); `u02_stale_password_proof_on_a_totp_admin_rolls_back_at_the_gate` and `l05_password_proof_rolls_back_once_a_second_factor_has_appeared` (in the transaction) | the method comparison removed (`strong_enough = true`; at stage 2, `Password`'s `&&` made `\|\|`), failing both callers' tests | stage 1; re-run at stage 2 |
| **The downgrade walk**: password sign-in, add a factor, a gated action within five minutes is challenged | `e2e::r102_stage1::r102_b7_passkey_holder_cannot_enrol_totp_without_step_up_even_with_password`, `r102_b7_stolen_session_with_a_factor_cannot_add_one_without_step_up` | D3 removed | stage 1 |
| **D1 end to end**, at three sites of different kinds | `e2e::r102_stage1::r102_b7_d1_end_to_end_at_three_sites`. The sites: `/me/security`'s sign-out-everywhere (U19), `users_set_disabled` (U02, asserting `step_up=fresh:password:`), and `clients_delete` (C06), the last outside §2's twelve commands | the gate call removed at each site. U19 and C06 fail; U02 still refuses through its own in-transaction re-check (see *What RFC 154 leaves*) | stage 1, after its fix round |
| **RFC 103 D6 still refuses** | `u37_web_needs_a_fresh_step_up` (a `password` proof); `u37_a_federated_fresh_proof_does_not_satisfy_d6` | the check widened to any `Fresh { .. }`, failing each test (stage 1 for `password`, stage 2 for `federated`) | stages 1 and 2 |
| **A wrong password**: L06 counted, revoked at the fifth, the `StepUp` bucket, never U22 | `e2e::r102_stage1::r102_n1_fifth_wrong_password_on_the_step_up_page_revokes_the_session`, `r102_step_up_bucket_refuses_a_burst` | the wrong-password branch calling U22 instead of L06 | stage 1 |
| **D2**: a password sign-in to a no-factor account is fresh with `password`; to an account with a factor, it is not | `e2e::r102_stage1::r102_b7_a_fresh_login_proof_satisfies_enrolment_immediately` (L01); `e2e::ldap_returning_signin::ldap_suffixed_shadow_user_signs_in_and_rebinds_by_stable_id` (L03). The second half: an account with any second factor never reaches L01, because `login_with_mfa` issues the challenge instead (`sui_id_core::mfa::is_mfa_enabled` counts TOTP and passkeys). A `password` marking on such an account would still be refused by D3, held by the downgrade-walk row. *(Corrected 2026-12-08: this first said a passkey holder reaches L01.)* | L01's marking removed (`303` vs `200`); L03's marking removed | stage 1 |
| **A directory account**: a rebind succeeds and passes; an unreachable directory refuses and records nothing | `e2e::r102_stage1::r102_b7_directory_user_rebinds_and_federated_user_is_challenged` (renamed at stage 2) | **run by the architect for this record**: `rebind_directory_user`'s unreachable arm made a counted failure (`handlers.rs:1109`, `Ok(false)`). `FAILED` at `r102_stage1.rs:818`, `400` vs `503`; green before and after | stage 1 |
| **D4**: the same link and a fresh `auth_time` pass, on the same session id; another subject is refused; a stale `auth_time` is refused | `e2e::r154_stage2_federated_step_up::the_walk_a_federated_account_steps_up_and_the_action_completes` (no session created or replaced; the redirect honours `next_path`), `a_gated_command_records_fresh_federated`, `other_identity_is_refused`, `not_confirmed_fresh_is_refused`, `disabled_provider_is_refused_at_every_stage`; `l05_federated_proof_rolls_back_once_a_second_factor_has_appeared`, `l05_federated_proof_rolls_back_once_the_link_has_been_removed`, `l05_guard_a_factor_added_between_start_and_callback_rolls_back` | a session cookie added before the redirect; the link comparison removed (caught one layer deeper, by L05's `still_linked`); the `auth_time` check short-circuited; each of the disabled-provider checks removed in turn; L05's two guards removed | stage 2 |
| **D5/D6**: a federated no-factor account adds TOTP and changes its address after D4's proof; neither form has a password field | `d5_after_the_walk_the_same_account_adds_totp_and_changes_its_address`, asserting the TOTP secret, the pending `user_totp` row and the pending email change; `the_page_shows_one_button_per_provider_no_password_or_code_field` | a bare HTML refusal at enrolment (it passed silently before the fix round; it fails now); a password `<input>` added to the provider arm | stage 2, after its fix round |
| **The page tells the truth**: no recovery code mentioned; each target returns to its path; the page names the action | `sui_id_i18n::tests::step_up_code_hint_never_names_a_recovery_code`; `step_up::tests::every_step_up_target_round_trips_through_its_own_path`, whose sample list is exhaustive by construction (§3.0), `an_id_carrying_return_to_names_its_action`, `an_invalid_return_to_collapsing_to_me_security_gets_the_generic_name`; for federated refusals, the `not_completed` sentence and `return_to`: `a_cancelled_sign_in_with_the_starting_session_says_not_completed` | the hint restored; the `/` boundary removed; a variant left out of the list (`E0004`); the pre-claim step-up branch removed | stages 1 and 2 |
| **D4's binding**: another session's cookie, or none, is refused and commits nothing; audited; L06 unchanged | `session_swap_is_refused` (both cases, asserting the attempt `failed`, `reason=other_session` and L06's count); `a_cancelled_sign_in_with_no_session_cookie_is_byte_for_byte_sign_ins_own_response`, `disabled_provider_pre_claim_with_no_session_cookie_gets_sign_ins_own_response` | **run by the architect**: the session comparison removed; the no-session branch unaudited (`"exchanging"` vs `"failed"`); each pre-claim site branching on `purpose` alone | stage 2, after its fix round |
| **No handler carries its own rule** | `step_up::tests::no_other_handler_reimplements_the_rule` | a handler-local `user_has_mfa` planted in `admin/clients.rs` | stage 1, after its fix round |

**One reading, recorded.** §6's D4 row says another subject is *"refused and counted"*. D4 itself says a refusal is
*"recorded, not counted"* by L06, and §6's binding row says *"leaves L06's count unchanged"*. The tests hold the RFC's
decision: audited, with L06 unchanged (`other_identity_is_refused`, `session_swap_is_refused`). "Counted" in that row
means recorded. No decision is changed.

## What §5 asked, checked on `main`

- **The interim is gone.** `FederatedInterimNotRequired`, `StepUpOrFederatedOutcome` and
  `SessionStepUpEvidence::NotRequired` appear nowhere, and re-adding the last fails to compile.
- **`not_required:no_second_factor` can no longer be written.** `audit-events.md` documents the `step_up` field as
  `fresh:<method>:<seconds>` with all four methods, `password` and `federated` included. It mentions
  `not_required:no_second_factor` only as what happened before RFC 154.
- **§5.5's comment search** (`grep -rn -i "without MFA\|no-op\|passed through" crates`, outside tests) leaves no
  comment stating the old rule.
  - `me_security/sessions.rs:96` and `me_security/overview.rs:213` now state the new one.
  - The remaining hits are about other things: a "no-op" elsewhere, and `commands.rs:7803`'s stored `logo_uri`.

## What RFC 154 leaves, recorded so it is not lost

- **A second factor required for administrators.** RFC 154 §8 recommends it as the next RFC (ROADMAP's follow-up
  table). It is the architect's next proposal.
- **`clients_delete` (C06) and sign-out-everywhere (U19) have no in-transaction re-check.** *(Corrected 2026-12-08: fourteen
  gated handlers, over thirteen commands, have neither the re-check nor B4's `step_up` attribute, not two. [`0.99.0`'s scope](cycle-and-0.99.0-scope-2026-12-08.md),
  F1 and §8, list them; stage 1 closes them.)* The HTTP gate is their
  only enforcement, and the D1 end-to-end test is what fails if it is dropped. RFC 102 B-F8 records the same gap. It
  is not a regression; it should be closed with the administrator-factor RFC, or before it.
- **Release preparation carries two nits** from the stage 2 fix round's review:
  - the CHANGELOG's downgrade sentence should state the rule itself (a proof counts only while the account can still
    produce it);
  - `an_expired_attempt_with_the_starting_session_says_not_completed` forces a wrong binding, not an expiry. Rename
    it, or add an expiry case.
- **A browser smoke job in CI** (RFC 153 §8) is still open. RFC 154's page is checked through rendered HTML in the
  e2e tests, not in a browser.

## Outcome

Every §6 condition is held by a test that a named mutation makes fail. RFC 154 moves to `done/` as **Implemented
(v0.98.0)** with the release records.
