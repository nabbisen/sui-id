# RFC 156: closure completed (rows 7, 9 and 11)

**Written.** 2026-12-10, by the architect, after `0.99.0` stage 1 (`a4556799`) and its follow-up (`fb7c62ea`) landed on
`main`.
**Authority.** RFC 156's *Closure prerequisites* and the [closure assessment at `0.98.1`](closure-assessment-0.98.1-2026-12-09.md).
That assessment found eight of the eleven §6 conditions held in full, and placed tests for the other three in `0.99.0`
stage 1. This record checks those three. The other eight, the threat model and the release stand as recorded there.

**Not independent.** The architect wrote both dispatches and reviewed every return. Each test named below was read on
`main` at `fb7c62ea`, against the condition's own sentence, not only its mutation.

**Evidence.**
- The returns' mutation logs, as reviewed: stage 1, its two fix rounds, and the follow-up.
- One mutation the architect ran, on `82b9add1`: the recorded step-up age forced to `0`. It caught the sweep, and it
  found three door tests the sweep's check did not yet reach (fix round 2, F8).
- CI on `main`: `48526425026` on `a4556799` and `48556353445` on `fb7c62ea`, each 29 of 29.

## Outcome

**All three conditions are held in full. RFC 156 closes.**

The code these tests prove shipped in `0.98.1`; only the tests are new. They land on `main` after that release, and are
first published with `0.99.0`'s source.

## The three conditions

| # | Condition (RFC 156 §6, shortened) | Held by | Mutation, caught |
|---|---|---|---|
| 7 | **Each** role direction (to administrator, to auditor, to user): stale commits nothing and redirects; fresh records `fresh:…`; the last-administrator refusal holds | `u05_refuses_a_stale_session_for_every_target_role` (user→administrator, user→auditor, auditor→user, store); `u05_a_fresh_change_to_auditor_records_fresh_step_up`, asserting `fresh:password:7` exactly; `door_users_set_role` (stale and fresh, over HTTP); `role_change_last_admin_refusal_holds_even_with_a_stale_session` | the re-check made conditional on `old_role.is_admin()`: none of the three starting roles is administrator, so all three commit, and the test fails. The constant `fresh:password:0` recorded by U05 fails the auditor test |
| 9 | A client save, stale, commits nothing and keeps the typed values; **fresh, C02, C03 and C10 each record `fresh:…`** | `update_client_commits_all_three_events_together`, asserting each of the three notes exactly, with `step_up=fresh:password:7`; `c10_injected_failure_inside_update_client_rolls_back_c02_and_c03_too`; the stale tests named in the assessment | a constant recorded by C03 (`age_secs: 999`) fails; the constant `fresh:password:0` recorded by C10 fails (follow-up, item 1). An age that is not constant is possible only because the session is seeded at `t` and the command runs at `t + 7s` |
| 11 | D6: an unlisted route fails; a gated entry without a gate fails; **every gated route answers a stale session with the step-up redirect** | the two structural tests in the assessment, plus 33 `door_*` tests in `r156_routes.rs`, one per `door` route. Each sends a stale session (redirect, no audit row) and a fresh one (an event whose age is at least 7 seconds, through `assert_fresh_totp_note`, or no event, for the four listed). `every_door_route_has_its_own_behavioural_case` ties the 33 to the contract's `door` set | `let _ =` on `mfa_enroll_start`'s gate fails. On a route with B4 behind it, the in-transaction re-check still refuses: B4 is the second layer, and each command's own stale test holds it. B4 removed from U05 fails the sweep. The recorded age forced to `0` fails 29 of 34; the 5 that pass record no event, or are the meta test |

## What changed in the tests to get here

- **The fresh side records a real age.** A check that the note merely contains `step_up=fresh:` passes a constant. The
  sweep and the three hand-written door tests now parse the age, and require at least 7, from a seed backdated 7
  seconds.
- **The store tests assert `7`, not `0`.** 25 assertions in 9 files now seed the proof at a fixed `t` and act at
  `t + 7s`. Before, both sides read `Utc::now()`, so a constant `0` passed. The tests could also fail if a second
  passed between the two reads.
