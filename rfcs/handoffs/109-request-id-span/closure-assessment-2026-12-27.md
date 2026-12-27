# RFC 109: closure, assessed 2026-12-27

**Written.** By the architect, on `main` at `c1a7d1cc`, the released `0.101.0` code. The architect wrote the RFC, so this is not independent.
**Closed 2026-12-27.** The missing tests [landed](../108-client-confirm-screens/closure-tests-accepted-2026-12-27.md). The text below stands as it was assessed.
**Outcome.** RFC 109 stays in `accepted/`. Two of its three conditions are held. R1 is held in part: its test lacks one assertion. **The product passes it with the assertion added.** The repair is [closure tests](../108-client-confirm-screens/closure-tests-2026-12-27.md), part B.

**Evidence.** **R**: a mutation in the stage's returns or checks. **A**: a fault the architect planted, in one throwaway build, behind a switch. With every switch off, all 1,148 end-to-end tests pass.

| Condition | Held by | Fault, and what it turned red |
|---|---|---|
| R1. With requests overlapping, each line carries exactly one ID, **and it is its own** | **in part**: `r1_requests_forced_to_overlap_…` | the guard held across the await, as before `0.101.0`: caught (R). **Both requests' lines carry the first request's ID: the test passes** (A, `i_r1_neighbour`, run alone) |
| R2. A line written after an await carries the ID | `r1_…`, whose two requests really wait for each other, and `r2_a_line_written_from_inside_a_store_query_…` | the span dropped from each `spawn_blocking`, and from both transaction paths (R) |
| R3. Body, header and log agree | `r3_…`, with an incoming ID and without | both mutations (R) |

**What R1 misses.** The test asks of each line whether it names one request or the other, never whether the two lines name different ones. An operator would then follow someone else's request, which is the failure this RFC was written for.

**One test does not do what its name says.** `r2_a_line_written_after_an_await_carries_the_id` waits on a barrier for one. Read in `tokio` 1.52.1, that barrier returns at once, so the handler never waits. R2 is held by the other two. Part B makes this one wait too.

**What remains.** Part B lands and is reviewed. It changes no shipped code, so I read *Released* as met by `0.101.0`, and the RFC can close then.
