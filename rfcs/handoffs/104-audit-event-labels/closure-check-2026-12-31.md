# RFC 104: closure check, 2026-12-31

**Written.** By the architect, on `main` at `7fca6f46`. The architect wrote the RFC, so this is not independent.
**Outcome.** *After the repairs, the same day, the RFC is closed: see [the second check](#the-second-check-after-the-repairs).* The first check, which follows, left [RFC 104](../../done/104-audit-event-labels.md) open. **What an administrator sees is right, except in two places. But for several rules no test would notice if that changed.** The repair is part 1 of the [last stage](0.102.0-last-stage-2026-12-31.md).

This is the first check under RFC 000's rule that [every requirement names its code and its test](../../done/000-rfc-lifecycle-policy.md#every-requirement-names-its-code-and-its-test).

## How

- **The 114 events** (106 registered, 8 retired) were compared by a script with the [accepted table](README.md#the-events): the English label, the outcome and the target of each. There is no difference. The outcomes and targets of the 8 retired events were read, not compared by the script.
- **26 faults** were planted, one at a time, and run against the tests for their area. Nine turned a test red.
- **The other 17** then ran against every test of the five affected test programs, in two groups. No test noticed any of them.

One group also failed `metrics_listener::the_wiring_serves_each_router_on_its_own_address_and_stops_both_on_signal`. It binds real ports, and two copies of the suite were running at once. It passes alone, with the same faults planted.

## What is not built

| Rule | What happens | Repair |
|---|---|---|
| **D9**, the breach check is recorded wherever a password is chosen | In the setup wizard the check runs, but its result goes only to the server log. *Warn*, the default, says on the settings page that it "records a match in the audit log" | item 1 |
| **D5**, an identifier that finds nothing is shown as it is | On the dashboard's card the cell is empty. *Signing key deleted* does not say which key | item 2 |

The comment in the setup handler gives a reason: no actor, and no first row yet. That was true once. `admin.setup.completed` is now written in the transaction that creates the account.

**Outside this rule:** `sui-id setup` on the command line does not run the breach check at all, so there is no result to record. Whether it should is a question for `0.103.0`'s scope.

## Every rule

*Compared* is 2026-12-31 for every row. "By construction" means that the code does not compile, or cannot express, the opposite.

| Rule | Code | Test that fails without it |
|---|---|---|
| **D1** a label for every event, in every locale; the *Label* column agrees | `Strings::audit_event_label` | `r104_stage1_commit3_labels` |
| D1 an action in neither list shows its code alone | `audit_row_view` | **none:** the code can disappear from the page (item 3d) |
| **D2** three outcomes, and `token.introspect`'s two answers | `OutcomeDeclaration::displayed` | `registry::tests`, four tests |
| D2 the word is translated, and colour is never the only sign | `outcome_badge` | by construction: the badge has no form without its word, and every locale has every word |
| **D3** no default; a new event needs a declaration | `meaning_of` | by construction: the `match` is exhaustive |
| D3 **each event's own declaration** | `meaning_of` | **none for most:** a wrong second-factor code, a wrong step-up, a reused refresh token and an unsent reset email can each be declared *Done* (item 3a) |
| D3 a writer of an *always* event cannot record another outcome | `recorded_outcome_value`, and by name | `r11_login_failure`, `events::tests`, `repos::audit::tests` |
| D3 **the pages take the outcome from the declaration**, also for old rows | the audit log, user detail, the dashboard | **none:** the audit log and the dashboard can show the recorded `ok` of a refused sign-in (item 3b) |
| the same, on a person's own page | `render_me_overview` | `federation_mfa_history` |
| D3 an e-mail change to a taken address is recorded as `ok` | `request_email_change` | `email_change` runner tests; `r101_series2` |
| **D4** what new rows record | from the declaration | as D3; the refused requests, in the runner tests |
| D4 the CHANGELOG and the upgrade notes carry the table | both | read: all 13 events are in both |
| **D5** each event declares its target | `meaning_of` | in part: accounts and apps yes, **providers no** (item 3a) |
| D5 **the identifier stays on the page, and copyable** | `audit_row_view` | the target yes; **the actor no**, and **the copied value no** (items 3c, 3d) |
| D5 a deleted account shows its name and the word | `format_resolved_name` | `r104_stage1_fix_round1_evidence8_deleted_marks` |
| D5 typed text is never shown as an account | `target_is_nameable` | `admin_name_resolution_tests` |
| D5 such rows leave a person's page in the query, before the limit | `recent_for_user` | `recent_for_user_excludes_ten_typed_identifier_rows_but_keeps_the_one_real_refusal` |
| **D6** the note is on the audit log, in five columns | `audit_row_view` | `a_row_with_a_label_a_name_and_a_note_shows_all_three`; `repair_checks` |
| D6 the note is on **the user detail page** | `admin/users.rs` | **none** (item 3e) |
| D6 never on a person's own page | `MeAuditEntry` | by construction: it has no field for one |
| **D7** label and outcome, without the code | `render_me_overview` | `federation_mfa_history` |
| **D8** whom it concerns; the second-factor lockout joins the card | the dashboard handler; `DASHBOARD_IMPORTANT_PREFIXES` | `the_dashboard_marks_a_deleted_target`, `auth_mfa_lockout_is_on_the_important_events_card` |
| **D9** `auth.password.changed_self` carries both values | `change_password_self` | **in part:** the command is tested. That the page passes the result on to it is not (item 3f) |
| **Unchanged:** the copied identifier, the CSV | `audit_row_view`, `csv_line` | **none** (items 3c, 3g) |
| Unchanged: the filter, by code | `page_filtered` | `q5_lists`: the filter's own tests search by code |

**One existing test cannot fail.** `the_copied_row_identifier_carries_the_code_not_the_label` refuses a copied value that *starts* with the label. The value starts with the time.

## Why this was missed

Two earlier rounds planted faults and were satisfied with them. They were chosen from what had gone wrong until then, not from the RFC's list. The accepted table of 106 outcomes was read against the code once, and no test repeats that reading.

## The second check, after the repairs

**2026-12-31, by the architect,** on the last stage and its [fix round 1](0.102.0-last-stage-fix-round-1-2026-12-31.md). **Every rule above now has its code and a test that fails without it, or holds by construction. RFC 104 is closed.**

The two rules that were not built:

| Rule | Code | Test that fails without it |
|---|---|---|
| **D9** in the setup wizard | `http/handlers/setup.rs`, `S10Event::Completed` | `setup_wizard_records_warned_in_warn_mode`, `setup_wizard_records_unavailable_when_hibp_could_not_be_reached` |
| **D5** on the dashboard's card, target and actor | `dashboard_card_identity_cell` | `the_card_shows_the_raw_identifier_when_no_name_resolves` |

The rules that had no test, or had one in part:

| Rule | Test |
|---|---|
| D3 each event's own declaration; D5 each event's target, providers too | `every_registered_events_outcome_and_target_match_the_accepted_table`: all 106, written out |
| D3 an old row on the audit log, the user page and the dashboard | `an_old_auth_lockout_row_with_ok_reads_refused_everywhere` |
| D1 the code, and D5 the actor's identifier, are visible | `the_code_and_actor_are_visible_outside_the_copied_value` |
| D5 the copied value | `the_copied_value_is_exactly_time_actor_action_target`. The test that could not fail is gone |
| D6 the note on the user detail page | `the_user_detail_page_shows_the_note` |
| D9 a person changes their own password | `self_password_change_records_warned_in_warn_mode`, and `…_unavailable_when_hibp_could_not_be_reached` |
| Unchanged: the CSV | `the_csv_holds_the_recorded_code_and_result_not_the_displayed_words` |

**How.** 23 faults, each run alone by the architect: 19 on the last stage as returned, and 4 on the dashboard's own row after the fix round. Each one turned a test for its rule red. They include 13 of the 17 that no test had noticed. The other four are held by the same tests: they are values in the literal table, or the outcome on the dashboard, which is one of the 4.
