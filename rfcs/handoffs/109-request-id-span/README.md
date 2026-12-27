# Request logs keep their request ID across `.await`

> **Implemented (v0.101.0), closed 2026-12-27.** Accepted 2026-12-23, and re-specified. The specification is now [the RFC](../../done/109-request-id-span.md). Where the text below differs, the
> RFC holds; the text below is the package as written in September.
>
> **2026-12-26: built and landed** ([record](0.101.0-stage-3-accepted-2026-12-26.md)): [the dispatch](0.101.0-stage-3-dispatch-2026-12-24.md) and
> [fix round 1](0.101.0-stage-3-fix-round-1-dispatch-2026-12-26.md).
>
> **2026-12-27: [closure assessed](closure-assessment-2026-12-27.md).** It closed when [its test was completed](../108-client-confirm-screens/closure-tests-accepted-2026-12-27.md).

**Authorized by.** [`ROADMAP.md`](../../../ROADMAP.md) §Non-RFC work packages. Owner
authorization 2026-09-17. **Implementer.** Mid-capability model.
**Baseline.** The commit that adds this file, or later.
**Found by.** R11 Part 1 (`e39e18b`).

## The defect
`crates/sui-id/src/http/request_id.rs` enters the request span with
`let _enter = span.enter();` and holds the guard across `next.run(req).await`. A
synchronous guard does not follow a future across suspension, so events emitted
after the handler resumes can fall outside the span and lose `request_id`. The
R11 test that checked for the span failed in 1 of 3 runs.

## Required
- **Instrument the future.** Use `next.run(req).instrument(span).await`, or the
  equivalent that attaches the span to the future rather than entering it.
- **A deterministic test.** A handler that awaits (a multi-thread runtime, a yield
  before logging) emits an event, and a captured subscriber shows that event
  inside the request span with `request_id`, repeated enough to be meaningful (at
  least 100 iterations). Show the test failing against today's middleware.
- **Keep R11's field.** `login_post`'s explicit `request_id` field stays. Removing
  it is a separate decision.

**One log-capture helper for the tests** (added 2026-09-17). Several e2e tests
capture log lines with a scoped subscriber, and they work around tracing's
callsite interest cache ad hoc:
- `rebuild_interest_cache()` calls in `r103_stage1.rs`;
- retry loops in `r102_stage4.rs`;
- a current-thread runtime in the L04 test.

Provide one shared helper in `crates/sui-id/tests/e2e/common.rs` that captures
reliably across parallel tests, and move those tests onto it. A capture must
never need a retry.

## Evidence
- The test failing before the change and passing after.
- One captured log line, before and after.
- fmt, both clippy scopes, test count before and after, MSRV 1.95.
