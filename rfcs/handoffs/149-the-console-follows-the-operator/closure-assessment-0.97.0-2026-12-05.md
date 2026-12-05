# RFCs 150, 101 and 153: closure at `0.97.0`

**Written.** 2026-12-05, by the architect, after R7 landed at `deaaa61` and its record at `1bc052c`.
**Authority.**
- RFC 150 and RFC 101: cycle R's [scope](cycle-r-and-0.97.0-scope-2026-12-01.md), as authorized, closes both once
  their stages have landed: series 1 (R0, R1, R2), R3, series 2 (R4, R5), and R7, added 2026-12-05 by RFC 101's D4
  amendment.
- RFC 153: its own closure prerequisites, accepted 2026-12-04. It was built as R6.

**When.** The three RFCs move to `done/` with `0.97.0`'s release records, as RFC 152 did at `0.96.0`.

**Not independent.** The architect wrote every dispatch and reviewed every return. This record matches each closure
condition to the test that holds it on `main` at `1bc052c`, and to the mutation that showed the test can fail. It decides
nothing beyond what the scope and the RFCs authorized.

## RFC 150: an administrator can edit a user

| Condition (RFC 150 header) | Held by | Mutation, caught | Landed |
|---|---|---|---|
| **An administrator can change a user's display name and language from the user's own page** | `e2e::r150_r1_identity::display_name_only_change_writes_exactly_one_audit_row`; `unchanged_submission_writes_no_audit_row`; `auditor_sees_no_identity_form_and_a_post_is_refused` | the handler's unchanged-value guard removed | series 1 `b55c9ff` |
| **Each change is one Class-A command whose audit record names the old and new value** | `commands::tests::runner::user_admin::u38_display_name_change_updates_name_and_records_old_and_new`, `u39_language_change_updates_language_and_records_old_and_new`, each asserting the exact note and exactly one new row; `u38_…` and `u39_injected_failure_before_append_rolls_back_…` (the runner's fault injection); both commands in `contracts/write-commands.toml` (G23) | **run by the architect for this record**: the `old_display_name` and `old_language` attributes dropped from U38 and U39. Both tests `FAILED` (`3 passed; 2 failed`); green before and after | series 1 `b55c9ff` |
| **An email change goes through RFC 101's lifecycle, never a direct write** | `e2e::r150_r1_identity::no_production_call_to_update_email` (no production caller); the administrator's route is RFC 101's U11 (`r101_series2::admin_initiated_request_confirms_as_the_account_holder`) | a second production caller added | series 1 `b55c9ff`, series 2 `d7c3f05` |
| **A directory (LDAP) user's name and email are read-only** | `u38_refuses_a_directory_user_inside_the_command`; `u40_refuses_a_directory_user_inside_the_command`; `u11_refuses_a_directory_target_inside_its_own_transaction`; `e2e::r150_r1_identity::ldap_user_detail_page_offers_no_display_name_field`, `ldap_user_forged_display_name_post_is_refused`; `e2e::r150_r2_rename::ldap_user_offers_no_rename_link_and_a_forged_post_is_refused` | each command's `source == Ldap` check removed | series 1, series 2 |
| **A rename takes step-up and records the old and new name** | `u40_rename_updates_username_and_retires_the_old_one_recording_old_and_new`; `e2e::r150_r2_rename::rename_and_release_without_fresh_step_up_redirect_and_write_nothing`; `rename_updates_sign_in_and_keeps_the_existing_session` | the retire call removed; `require_fresh_step_up` removed from the rename and release handlers | series 1 `b55c9ff` |
| **An old or deleted user's name is reserved; only an administrator's own audited, step-up release of one name frees it; a test fails if any other path frees it** | `create_refuses_a_retired_username`; `u40_refuses_another_users_retired_name`; `u40_takes_back_its_own_retired_name_and_removes_the_retired_row`; `u41_releases_a_renamed_away_name_removing_its_retired_row`; `u41_releases_a_deleted_users_name_setting_its_username_to_its_own_id`; `u41_refuses_a_live_users_name`; `e2e::r150_r2_rename::federation_first_sign_in_resolver_skips_a_retired_name`; `no_production_write_to_username_or_retired_usernames_outside_the_two_repo_functions` | the retire call removed (two tests); the resolver checking `find_by_username`; the take-back case removed; the retired-name arm removed; the release a no-op; the deleted user's `UPDATE` unchanged; `HeldByLive` allowed; a stray writer injected into the scan | series 1 `b55c9ff` |

## RFC 101: email lifecycle, verification and change

| Condition (RFC 101 header) | Held by | Mutation, caught | Landed |
|---|---|---|---|
| **A user can verify an address** | `commands::tests::runner::email_verification::u42_verifies_the_current_address_and_records_the_token_id`; `u42_refuses_another_accounts_token_and_leaves_it_consumable`; `u42_refuses_a_replay`; `u42_guard_refuses_when_the_address_has_changed`; `u42_revokes_the_users_other_outstanding_links_on_success`; `e2e::r101_r3::verify_email_get_signed_out_shows_no_address_and_post_is_refused`, and its wrong-account walk (another account refused, then the right one succeeds); `tokens_are_not_accepted_across_the_two_tables` | the account clause dropped from the guarded `UPDATE`; the address clause dropped; replay (`consumed_at = NULL`); the revoke call removed; the POST made public | R3, after one fix round |
| **A user can change it** | `e2e::r101_series2::full_flow_self_service_request_confirm_changes_address_and_claims`; `confirm_wrong_account_refused_then_owner_still_succeeds`; `second_request_cancels_the_first_and_its_link_is_refused`; `in_use_address_is_indistinguishable_from_a_free_one`; `u11_*`, `u44_*`, `u45_*` in `commands::tests::runner::email_change` | U11 writing the address directly (caught by `email_change::tests::request_change_sends_confirmation_and_notice`); the handler's account check; the cancel skipped; the in-use branch made to differ; each revoke in U44 skipped; U45's event variants swapped | series 2 `d7c3f05`, after two fix rounds |
| **The OIDC `email_verified` claim reflects reality** | `models::tests::email_is_verified_is_false_after_an_address_change_that_leaves_verified_at_set`, on the one function every claim site delegates to; `e2e::r101_r3::verified_address_reaches_all_three_claim_sites_and_flips_false_after_a_change`, through the code exchange, a refresh, and userinfo; the series 2 full flow, `true` for the new address after a confirmed change | `email_is_verified` as `email_verified_at.is_some()`; each of the three claim sites reverted to it, one at a time | R3, series 2 |
| **Recovery cannot be redirected by session compromise alone** | The D4 amendment (2026-12-05): `e2e::r101_series2::r7_a_stolen_session_alone_cannot_move_the_address`; `r7_a_wrong_password_is_refused_and_records_nothing` (with L06's count); `r7_the_right_password_lets_the_request_through`; `r7_a_federated_account_with_no_second_factor_is_refused_everywhere`; `r7_confirm_screen_shows_the_password_field_only_without_a_second_factor`; `request_without_fresh_step_up_redirects_and_records_nothing_self_and_admin`. Also: confirming needs the account holder's own session (D1), and the forgot-password filter admits only a verified address (`e2e::r101_r3::forgot_password_confirmation_is_byte_identical_for_unknown_and_unverified`) | **run by the architect**: the gate reverted to step-up alone, failing three `r7_` tests; L06 bypassed; `user_has_mfa` ignored; `Unavailable` let through; the third filter dropped from forgot-password | R7 `deaaa61`, after one fix round |
| **Every mutation here is atomic with its audit event** | `u11_`, `u42_`, `u44_` and `u45_injected_failure_before_append_rolls_back_…` (the runner's fault injection); U11, U42, U44 and U45 in `contracts/write-commands.toml`, `contracts/audit-coverage-matrix.md` and the audit-event catalogue (G13, G23) | — (the runner's own pattern, as at every Class-A command) | R3, series 2 |

## RFC 153: the browser returns to the application

| Condition (RFC 153 header) | Held by | Mutation, caught | Landed |
|---|---|---|---|
| **Each of §3's eight exits ends in the continue page, tested by a walk of its redirect chain that fails under that exit's own mutation** | In `e2e::r153_r6_continue_page`: E1 `e1_login_post_to_an_oauth2_next_walks_to_the_client`; E2 `e2_local_mfa_challenge_to_an_oauth2_next_walks_to_the_client`; E3 `e3_federated_mfa_completion_to_an_oauth2_next_walks_to_the_client`; E4 `e4_passkey_sign_in_to_an_oauth2_next_walks_to_the_client` (a software authenticator, `e2e::webauthn_softauth`); E6 `e6_consent_approval_names_the_client_on_the_continue_page`; E6b `e6b_a_scope_narrowed_after_consent_is_shown_takes_the_continue_page`; E7 `e7_select_account_continue_walks_to_the_client`. E5: `e2e::r120::consent_denial_redirects_to_the_registered_target_with_access_denied`, a one-hop walk to the client's own address | each exit reverted to its 303, one at a time, each failing its own test | R6 `8fe2351`, after one fix round |
| **The chooser, both sides** | `continue_or_redirect::tests::an_oauth2_destination_gives_the_page`, `an_absolute_url_destination_gives_the_page`, `a_console_destination_keeps_the_303`; `e2e::r153_r6_continue_page::a_console_sign_in_keeps_its_303` | each side inverted | R6 |
| **`form-action 'self'` is unchanged and guarded by a test** | `security_headers::tests::form_action_is_exactly_self` | the directive deleted; widened | R6 |
| **Released** | `0.97.0` | — | at the publish |

## What these RFCs leave, recorded so it is not lost

- **Step-up asks nothing of an account without a second factor**, by `crates/sui-id-core/src/authn/step_up.rs`'s own
  design: *"a password re-prompt — same factor, same theft model"*. RFC 101's change of address no longer relies on
  it (D4, amended). RFC 150's rename and release, like every other step-up site, still do. Whether step-up should ask
  for the current password without a second factor, at every site, is **a proposal the architect owes after
  `0.97.0`**. It is not decided.
- **A browser smoke job in CI** (RFC 153 §8): accepted as a follow-up, recorded in `ROADMAP.md`'s follow-up table.
- **An account that signs in through an external provider and has no second factor** cannot change its own address,
  or add a second factor, until upstream re-authentication exists (`FirstFactorProof::Unavailable`). An administrator
  can start the change for it.

## Outcome

Every condition is held by a test that a named mutation makes fail, except RFC 153's *Released*, which the publish
meets. RFC 150, RFC 101 and RFC 153 move to `done/` as **Implemented (v0.97.0)** with the release records.

*Released as `0.97.1`, 2026-12-06: `0.97.0` was tagged at `9638b2d` and never published; its publish stopped at the
release check ([`release-0.97.1-instead-of-0.97.0-2026-12-05.md`](release-0.97.1-instead-of-0.97.0-2026-12-05.md)). The
RFCs read **Implemented (v0.97.1)**.*
