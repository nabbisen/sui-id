# Closure tests for RFCs 106, 108 and 109

**Written.** 2026-12-27, by the architect. **For** the implementation role.
**Status.** **[Landed](closure-tests-accepted-2026-12-27.md) 2026-12-27.** Approved 2026-12-27, ahead of the next release's scope: `@nabbisen`, *"Yes."*
**Authority.** Tests for three Accepted RFCs, whose closure asks for them: [106](../106-backup-restore-hardening/closure-assessment-2026-12-27.md), [108](closure-assessment-2026-12-27.md), [109](../109-request-id-span/closure-assessment-2026-12-27.md).
**Baseline.** `main` with this file. **Branch.** `closure-tests-106-108-109`, pushed; not `main`.

**Tests only.** No file under a crate's `src/` changes, and the CHANGELOG gets no line. If a test needs the product changed, stop and return the finding: that would be a defect, and it changes the plan.

**The prototype** is [`closure-tests.patch.txt`](evidence-0.101.0/closure-tests.patch.txt). Every test in it passes on `c1a7d1cc`, and every fault below turns one red. It is rough: take its assertions, not its style, and put each test beside its neighbours. Challenge it before you copy it.
**The faults** are [`closure-faults.patch.txt`](evidence-0.101.0/closure-faults.patch.txt), for a throwaway clone only: it reads `SUI_MUT=<name>`. Never commit it.

## A. RFC 106

| Test | Fault it must catch |
|---|---|
| a restore with `--force`, refused by an archive check, leaves the database, its `-wal` and the key file byte for byte, and adds no file | `b_r2_key_first_force`, `b_r2_wal_first_force` |

## B. RFC 109

| Test | Fault it must catch |
|---|---|
| `r1_…` also asserts that each request's ID is on exactly one of the two lines | `i_r1_neighbour` (run it alone: the fault keeps one value for the whole process) |
| `r2_a_line_written_after_an_await_…` really waits: its barrier is for one, so it returns at once. Show that the handler was suspended | the guard held across the await, as before `0.101.0` |

## C. RFC 108

| Test | Fault it must catch |
|---|---|
| **R1** from the list's link, through the rendered page's own form, *Disable* and then *Enable* change the app and record `client.disable` and `client.enable` | `c_r1_direction`, `c_r1_enable_noop` |
| **R2** without `_confirmed`, each of the three routes answers 400, and neither the row nor the audit log changes. Cover both directions of the first | `c_r2_token_disable`, `c_r2_token_secret`, `c_r2_token_key` |
| **R4** an unknown `msg` shows nothing on the overview page | `c_r4_unknown_overview` |
| **R6** the 403 page's link, followed to its end, is a page that opens, for an ordinary user and for an auditor | `c_r6_link` |
| **R7** by IP address: no form, and the reason shown. By host name: the form, and no reason. **Replace** the assertion that cannot fail | `c_r7_always`, `c_r7_never`, `c_r7_no_warning` |
| **R8** each of the three endpoints, with a missing field and with a repeated one | `c_r8_422` |
| **R10** by directory; by password as an auditor; `/` and the sign-in page while signed in, for each role; a provider with a second factor, as an auditor | `c_r10_directory`, `c_r10_password_auditor`, `c_r10_root_auditor`, `c_r10_login_page_admin`, `c_r10_fed_mfa_console` |
| **R12** the words before and after a wrong password are the same, but for the error: with no destination, with one's own page, with an admin page, and with an app | `c_r12_wrong_generic`, `c_r12_wrong_self` |

Compare text with the translated string, not a copy of it. Where a test asserts that something is absent, the same test shows it present in the other case, so that a renamed id cannot make it pass.

## Return

To `.git-exclude/review-requests/closure-tests-106-108-109-<date>.md`, with the baseline and the real HEAD:
- for each fault, the test it turned red, and the line it failed on;
- with every fault off, the whole end-to-end suite and the unit tests;
- `cargo +stable fmt --all --check`, both clippy scopes, G21, and the test count before and after.
