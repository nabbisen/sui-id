# RFC 156: closure at `0.98.1`

**Written.** 2026-12-09, by the architect, after `0.98.1` was published (`017ba5c`) and its exposure note (`8aa87e7`).
**Authority.** RFC 156's own §6, *tests (closure conditions)*, and its *Closure prerequisites*: each §6 condition is
held by a test that a named mutation makes fail; the threat model's dated step-up entry states the new property; released
as `0.98.1`.

**Not independent.** The architect wrote the dispatch and reviewed every return. This record matches each §6 condition
to the test that holds it on `main`, reading the test bodies, and to the mutation that showed it can fail. It decides
nothing beyond what the RFC accepted.

**Evidence.**
- The returns' mutation logs, as reviewed: the [first review](0.98.1-review-2026-12-09.md) and the two fix rounds'.
- Three mutations the architect ran on the reviewed commits, each reverted:
  - the new-tab link's `target` removed;
  - the door gate restored to client creation;
  - step-up success made to set a new CSRF cookie.
- Each test named below was found on `main` at `8aa87e7` by name, and its assertions were read.
- No test was run for this record. The code has not changed since `017ba5c`, on which `CI` `48269502837` passed 29 of 29.

## Outcome

**RFC 156 does not close at `0.98.1`.** Eight of the eleven conditions are held in full. Three are held only in part:
the named mutations are caught, but the condition says more than the tests check. The security property holds in every
case. What is missing is the proof that it holds for every case the condition names. The missing tests are placed in
`0.99.0` stage 1, which changes these same commands, and RFC 156 closes with `0.99.0`.

## §6, condition by condition

| # | Condition (RFC 156 §6, shortened) | Held by | Mutation, caught | Holds |
|---|---|---|---|---|
| 1 | After `/setup/hibp`'s choice, a second `off` changes nothing, writes nothing, redirects to the console | `e2e::r120::setup_steps_once_the_window_closes_setup_hibp_moves_to_settings` (settings unchanged, audit unchanged); `s02_first_run_authority_refuses_a_different_session_for_the_same_admin` | the window check forced open (`409`); the column comparison skipped | **in full** |
| 2 | Another session, with the window still set, cannot use `FirstRun` | `s02_first_run_authority_refuses_a_different_session_for_the_same_admin` | any open window accepted (the schema has no actor column, so *"compare actor"* was taken as this) | **in full** |
| 3 | The window ends with setup's session | `s02_first_run_authority_refuses_once_the_session_has_signed_out` | the live-session check removed | **in full** |
| 4 | S12 refuses a second opening | `s12_a_second_open_is_refused_and_writes_no_record` | the *"already set"* condition dropped from the `UPDATE` | **in full** |
| 5 | The console's weakening: stale commits nothing and redirects; fresh records `fresh:…` | `s02_confirmed_refuses_a_stale_session_and_makes_no_change` (store); `e2e::q3b_hibp_mode::weakening_after_confirmation_and_fresh_step_up_saves_with_the_record`, which asserts `step_up=fresh:` (`q3b_hibp_mode.rs:319`) | the in-transaction re-check replaced by a constant; `Confirmed` sent down `StrengthenOnly`'s refusal | **in full** |
| 6 | A strengthening records `not_required:strengthening`; an unchanged mode records nothing | `s02_strengthen_only_records_not_required_and_an_unchanged_mode_writes_nothing` (asserts the note exactly) | the unchanged-mode return removed | **in full** |
| 7 | **Each** role direction (to administrator, to auditor, to user): stale commits nothing and redirects; fresh records `fresh:…`; the last-administrator refusal holds | `u05_refuses_a_stale_session_and_makes_no_change` (administrator to user, store); `e2e::r156_routes::role_change_with_a_stale_session_commits_nothing_fresh_it_records_fresh` (user to administrator); `role_change_last_admin_refusal_holds_even_with_a_stale_session`; `every_contract_route_classification_matches_its_handlers_body` for the door | U05's re-check removed; the handler's gate removed (caught by D6's structural test, not by behaviour) | **in part.** No test changes a role **to auditor**. Each layer is tested in one direction only, so a re-check made conditional on the direction (for example, only when demoting an administrator) is caught by no test. The code checks every direction today (`commands.rs`, `change_user_role`: the re-check precedes any branch) |
| 8 | The client view answers an administrator and an auditor with no step-up; `/edit` asks an administrator; an auditor is sent to the view | `every_gated_get_route_refuses_a_stale_step_up_and_the_view_route_does_not`; `client_view_answers_an_auditor_the_edit_page_redirects_one_to_it` | the view gated; `/edit` ungated | **in full** |
| 9 | A client save, stale, commits nothing and keeps the typed values; **fresh, C02, C03 and C10 each record `fresh:…`** | `c02_`, `c03_`, `c10_refuses_a_stale_session_and_makes_no_change` (store); `every_gated_post_route_refuses_a_stale_step_up_and_writes_nothing` (typed values kept, link present); `confirming_identity_in_the_new_tab_does_not_cost_the_typed_edit_form` | each command's re-check removed (three mutations); the typed values dropped from the re-render | **in part.** No test asserts the `step_up` field of C02's, C03's or C10's record. C01's is asserted (`client_metadata.rs:45`). Recording a constant in place of the evidence would pass every test |
| 10 | Creation, stale, commits nothing; dev mode's seeding records `not_applicable:system_principal` | `c01_refuses_a_stale_session_and_makes_no_change`; `c01_seeded_by_the_system_principal_records_not_applicable`; `every_gated_post_route_…` (the `409` re-render) | C01's re-check removed; the system principal's value replaced | **in full** |
| 11 | D6: an unlisted route fails; a gated entry without a gate fails; **every gated route answers a stale session with the step-up redirect** | `authenticated_post_routes_match_the_step_up_routes_contract`; `every_contract_route_classification_matches_its_handlers_body` (`door` needs the call, `command` needs the session and no door) | an unlisted route added; `users_set_role`'s gate deleted; `clients_create`'s session argument replaced; a door restored to `clients_create` | **in part.** The behavioural half covers this RFC's own routes: the two client pages, the two client POSTs (`command`) and the role change. Of the contract's 30 `door` POST routes, only the role change is sent a stale session. For the other 29, the structural test proves the gate is *called*, not that its refusal is *returned*: a `let _ = require_fresh_step_up(…)` passes it |

**The threat model** (`docs/threat-model.md`, the step-up entry, changed in `1a0cec6`) states the new property:
- it drops *"that the acting account has no second factor"* and the *"Eight other step-up-gated actions … best effort"*
  sentence;
- it names the first-run window and how it closes;
- it says that looking at a client never asks;
- it lists the twelve gated commands that still check only at the start, until `0.99.0`.

**Released as `0.98.1`:** tag at `017ba5c`; publish run `48280804500`, 8 of 8.

## Why these three were missed

The reviews checked each §6 row's **named mutation**. Each was caught. The condition's own sentence was wider than its
mutation in each of these three rows, and the reviews did not read the condition against the test bodies:
- row 7 names three directions, but its mutations need only one;
- row 9 names a record, but its mutations are all about refusal;
- row 11 says *"every gated route"*, but its mutations are structural.

## Placed in `0.99.0` stage 1

Stage 1 puts B4 on the fourteen gated handlers and merges C02, C03 and C10 into one transaction. It changes these same
commands and gives each of the fourteen a stale-session test. So the three gaps close there:
1. **Row 7.** U05 with a stale session refuses each of the three target roles, at the store layer. A fresh change to
   auditor records `fresh:…`. *Mutation:* make U05's re-check conditional on `old_role.is_admin()`.
2. **Row 9.** The merged C02, C03 and C10 command's record carries `step_up=fresh:…`, asserted exactly. *Mutation:*
   record a constant in place of the evidence.
3. **Row 11.** A behavioural sweep: for every `door` route in `contracts/step-up-routes.toml`, a valid request from a
   stale session answers with the step-up redirect and writes no audit row. Its fixture table is checked to be equal to
   the contract's `door` set, so a new door route without a fixture fails. *Mutation:* `let _ =` on one handler's gate.

RFC 156 moves to `done/` as **Implemented (v0.98.1, completed in v0.99.0)** when stage 1's review finds the three held.
