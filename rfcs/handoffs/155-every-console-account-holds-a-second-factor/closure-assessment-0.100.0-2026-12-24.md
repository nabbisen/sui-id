# RFC 155: closure, assessed after `0.100.0`

**Written.** 2026-12-24, by the architect, on `main` at `7ab424dd`.
**Outcome.** Every condition of §6 but one is held by a test that a named mutation makes fail; R3, for which §6 names no mutation, has its path test. **D7's is held only in part**, so RFC 155 stays in `accepted/` until
[stage 3's commit 4](0.101.0-one-definition-scan-2026-12-24.md) lands. The product is right today; the test that keeps it right is too narrow.
**Not independent.** The architect wrote the RFC and the dispatches, and reviewed every return.

**Evidence.** Two sources:
- **R**: a mutation in the returns or the checks of this folder;
- **A**: a mutation the architect ran for this record, in one throwaway build of `7ab424dd` with each mutation behind a switch. With every switch off, the same tests pass.

## §6, condition by condition

| Condition | Held by | Mutation, caught |
|---|---|---|
| **D1/D2, door** | `r155_console_checks::console_door_refuses_a_get_for_admin_and_auditor_without_a_factor`; `actor::tests::admin_without_factor_cannot_convert_to_admin_actor`, `…_to_read_admin_actor`, `auditor_without_factor_…` | **A**: the check removed (all four fail); auditors exempted: *"a factor-less auditor must not reach a console GET either"*, `200`, and the unit test |
| **D2, sign-in** | `r155_console_checks::d2_sign_in_lands_on_the_account_page_with_no_console_link_until_a_factor_exists` | **A**: a console account without a factor refused at sign-in; also fails the D3 and R3 path tests |
| **D2, nothing offered** | the same test; `layout::tests::for_person_without_a_factor_gets_account_even_for_admin_and_auditor` | **A**: `for_person` reading the role alone: *"no factor yet -- no console sidebar"* |
| **R2, commit** | `runner::recovery::u37_web_needs_a_fresh_step_up` (no token row, no audit row); `runner::user_admin::console_check_role_no_longer_admin_is_console_role_required_not_console_factor_required` (the target unchanged) | **A**: the runner's check removed; both fail |
| **R2, default** | the same two for the checked side; for the exempt side, every self-service command's own tests; `compile_fail_for_actor_on_requires_self_service_command` for the declaration | **A**: the default inverted, 86 of 431 runner tests fail; the exemption removed, 84 fail. **R**: the declaration's bound widened, and the fixture compiles |
| **R5** | `r101_series2::r7_the_right_password_lets_the_request_through` (an ordinary user's account pages); `r152_q6c_select_account::c4_switching_accounts_replaces_the_first_session_and_issues_a_code_for_the_new_user` (an ordinary user signs in to a relying party, and the token's `sub` is theirs) | **A**: the rule applied to ordinary users too. At the door, 14 of 155 tests fail, the first one among them; at the commit, 23 fail, with both |
| **D3, first run** | `setup_wizard::setup_done_renders_after_initialization`; `r155_d3_setup_deployment::sui_id_setup_then_sign_in_enroll_a_factor_and_reach_the_console`; the wizard's path in the D2 test | **A**: the button back to `/admin` |
| **§10, no first-run write** | the two `setup_wizard` tests of the [option C check](0.100.0-rfc-155-option-c-interim-check-2026-12-16.md) | **R**: the `POST` writes again; both fail |
| **§10, the done page shows no value** | `setup_wizard::setup_done_names_the_console_settings_but_shows_no_value` | **R**: a mode's label rendered |
| **R3, sole administrator** | `r103_reset_mfa::r103_after_cli_reset_the_sole_admin_signs_in_sets_up_a_factor_and_reaches_the_console` | none is asked (a path test); it does fail under D2's sign-in mutation |
| **D4** | `mfa::d4_passkey_half_sentence_and_row_continuation` and its authenticator-app twin | **R**: the removal refused; the sentence shown to users |
| **D5** | `ldap_returning_signin::d5_a_directory_console_account_is_refused_then_admitted_once_it_holds_a_factor`; `r154_stage2_federated_step_up::d5_a_federated_console_account_…` | **R**: the rule skipped for a non-local source; both fail |
| **D6** | `dev_mode::dev_mode_printed_secret_completes_sign_in_and_reaches_the_console` | **A**: the seeding removed. **R**: a wrong secret printed |
| **D7** | `r155_console_checks::no_factor_sql_outside_the_one_function` | **A: only in part; see below** |
| **D8** | `r155_console_checks::d8_promotion_confirm_notice_and_dashboard_count_include_an_auditor`; the account page's line in the D2 test | **R**: the promotion line removed. **A**: the dashboard counting administrators only |
| **RFC 103 D6** | `u37_web_needs_a_fresh_step_up` | **A**: the runner's check removed |

**One reading, recorded.** §6's *R2, commit* row says *"a factor removed after the door"*. The test calls the command with an account that holds none. The check reads the factor inside the command's own
transaction, so both are the same state to it.

## D7: the scan sees two of the five copies it was written for

The scan looks for one line of SQL, `FROM user_totp WHERE user_id = ?1 AND enabled = 1`, and skips `users.rs` whole. I applied its rule to the five copies RFC 155 §2 lists, as they were at `417ef7fc`:

| Copy | Its line rule | In the skipped file |
|---|---|---|
| `users::has_mfa` | matches | **yes, so missed there** |
| `session_step_up_evidence_within_tx` | matches | no |
| `users::count_admins_without_mfa` (`t.enabled = 1`) | **misses** | yes |
| `mfa::is_mfa_enabled` (Rust) | **misses** | no |
| `step_up::user_has_mfa` (Rust) | **misses** | no |

If each came back where it was, the scan would catch **one**. It would also miss the sixth copy, which the series itself wrote on the account page (`totp_enabled || passkey_count > 0`; F16) and a reader found.

**No such copy exists on `main`.** The wider scan finds the definition and nothing else.

## What §5 asked, and what remains

- **§5.9's threat-model entry** is in place (checked at the [landing](0.100.0-rfc-155-landing-2026-12-19.md), F30).
- **Security review: Required.** The review of the series, from the [series check](0.100.0-rfc-155-series-check-2026-12-17.md) to the landing, is its evidence.
- **Released** in `0.100.0`, 2026-12-22.
- **Commit 4 landed 2026-12-26** (`b541d105`). RFC 155 is in `done/`, Implemented (v0.100.0).
