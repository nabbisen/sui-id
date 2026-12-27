# Closure tests for RFCs 106, 108 and 109: accepted and landed

**Written.** 2026-12-27, by the architect. The [dispatch](closure-tests-2026-12-27.md), returned the same day on `closure-tests-106-108-109` at `adca9dd5`.
**Outcome.** Accepted in one round. On `main` at `65b1bb6c`. **RFCs 106, 108 and 109 meet their conditions, and close.**

**What landed.** Twelve new tests and three completed ones. No file under a crate's `src/` changed, so `0.101.0` is the release that carries what they hold. CI `52117041089`: 30 of 30, none skipped.

**What the architect ran**, on the returned branch in a throwaway build: every fault in [the list](evidence-0.101.0/closure-faults.patch.txt) that the old tests missed, one at a time. Each turned red the test meant for it. With every fault off, all 1,160 end-to-end tests pass.

| RFC | Conditions open on 2026-12-27 | Now held by |
|---|---|---|
| 106 | R2 | `r2_a_forced_refusal_leaves_every_file`: the database, its log and the key file, and no new file |
| 109 | R1 | `r1_requests_forced_to_overlap_…`: each request's ID is on exactly one line |
| 108 | R1, R2 | `r108_c1_c2_c3_confirm_actions` |
| 108 | R4 | `r108_c4_result_notices` |
| 108 | R6 | `r108_c6_true_refusal_link` |
| 108 | R7 | `r108_c7_passkey_origin`: both directions, and the assertion that could not fail is gone |
| 108 | R8 | `a_missing_or_repeated_field_to_each_oauth_wire_endpoint_…` |
| 108 | R10 | `r108_c10_root_landing`, `r108_c10_endings` |
| 108 | R12 | `the_same_words_before_and_after_a_wrong_password` |

**The dispatch named the wrong fault for one test.** It asked that RFC 109's *after an await* test fail with the old guard held across the await. It cannot: the test runs on one thread, where the guard stays entered. `r1_…` catches that fault.
The return showed the test failing with its own old barrier restored, which says nothing about the product. I planted another fault, a span that covers only what runs before the first wait, and the rewritten test fails with it in three runs of three. RFC 109's R2 is held.

**Changed at the landing:** four comments, one of which named another RFC's finding by mistake.
