# RFC 106: closure, assessed 2026-12-27

**Written.** By the architect, on `main` at `c1a7d1cc`, the released `0.101.0` code. The architect wrote the RFC, so this is not independent.
**Closed 2026-12-27.** The missing tests [landed](../108-client-confirm-screens/closure-tests-accepted-2026-12-27.md). The text below stands as it was assessed.
**Outcome.** RFC 106 stays in `accepted/`. Four of its five conditions are held. R2 is held in part: a test is missing. **The product passes the missing test.** The repair is [closure tests](../108-client-confirm-screens/closure-tests-2026-12-27.md), part A.

**Evidence.** **R**: a mutation in the stage's returns or checks. **A**: a fault the architect planted, in one throwaway build, each behind a switch. With every switch off, all 1,148 end-to-end tests pass.
[The faults](../108-client-confirm-screens/evidence-0.101.0/closure-faults.patch.txt) are named `b_…` for this RFC.

| Condition | Held by | Fault, and what it turned red |
|---|---|---|
| R1. Each check refuses in both commands, with the same message | the `r1_…` tests, and the store's unit tests for the database's own version | each check removed: its own test (R) |
| R2. A refused restore leaves every existing file as it was | **in part** | the live log removed before every check: two of R2's own tests and one of R4's (A). The database removed first, with `--force`: `g1_…` (A). **With `--force`, the live log or the key file removed first: nothing** (A) |
| R3. After a killed server, `restore --force` is sound | `r3_…` | the log not removed; the order swapped (R) |
| R4. A failed sync makes both commands exit non-zero | the `r4_…` tests | sync errors ignored: all seven (R) |
| R5. Each kind of archive still restores | the `r5_…`, `round_trip_…` and `r150_r0_…` tests | five faults: encrypted refused, no manifest refused, a wrong key written, half the database written, a key file written for a key from the environment. Each caught (A) |

**What R2 misses.** `--force` is the restore that has something to lose. The one test that refuses a forced restore compares only the database file. A change that removed the key file first would pass every test, and a refused restore would then leave a database nobody can open.

**What remains.** Part A lands and is reviewed. The missing test changes no shipped code, so I read *Released* as met by `0.101.0`, and the RFC can close then.
