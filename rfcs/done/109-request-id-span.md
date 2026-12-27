# RFC 109 — One request has one ID

**Status.** Implemented (v0.101.0)
**Closure reviewed on.** 2026-12-27, on the architect's [closure assessment](../handoffs/109-request-id-span/closure-assessment-2026-12-27.md) and the [tests that followed it](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md).
**Closure approved by.** `@nabbisen`, 2026-12-23, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [closure assessment](../handoffs/109-request-id-span/closure-assessment-2026-12-27.md), condition by condition, and the [record of the tests](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md), which shows each open condition held. Released in `0.101.0`; the tests came after it and change no shipped code.
**Accepted on.** 2026-12-23
**Approved by.** `@nabbisen`, 2026-12-23, on the [`0.101.0` scope](../handoffs/108-client-confirm-screens/cycle-and-0.101.0-scope-2026-12-23.md) §7: *"Accepted as recommended. Verify carefully it matches my fundamental philosophy."*
**Independent design review.** [Design review record](../handoffs/109-request-id-span/design-review-2026-12-23.md): `@nabbisen`, who authored none of it, decided on the scope. The corrections made after the decision are the architect's own check, and are not independent of the author.
**Implementation owner.** The implementation role, through a dispatch for each stage.
**Security review.** Required. An operator traces incidents by these IDs.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted (2026-12-23), and a stage dispatch.
**Closure prerequisites.** Each row of §4 is held by a test that a named mutation makes fail. Released.
**Tracks.** Diagnosability. Found by R11 Part 1 (`e39e18b`), and by the measurements of 2026-12-23. Until then titled *Request logs keep their request ID across `.await`*.
**Touches.** `crates/sui-id/src/http/request_id.rs`, `crates/sui-id/src/http/errors.rs`, `crates/sui-id/tests/e2e/`.
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** The architect role.
**Handoff.** [`../handoffs/109-request-id-span/README.md`](../handoffs/109-request-id-span/README.md)

**In one sentence:** the log, the response header and the error page give one request the same ID, and never another's.

This text replaces the outline that stood here while the RFC was Proposed.

## §2: what is wrong in `0.100.0`

- **Lines carry another request's ID.** The middleware enters the span with a guard and holds it while the request waits,
  so requests that overlap mix. Of 88 *"request completed"* lines from a short parallel run, 13 carried the IDs of two
  or three requests. The RFC as proposed knew only that an ID could go missing. A wrong ID is worse, because it leads
  the operator to someone else's request.
- **The error page shows an ID of its own.** `HttpError` makes a new one, while the header and the request's log line
  carry the middleware's.

## §3: the design

- **D1.** The span is attached to the request's future, not entered around it.
- **D2.** Error pages and JSON errors use the request's own ID. No second one is made.
- **D3.** The rule for accepting an incoming `X-Request-Id` does not change.
- **D4.** `login_post`'s explicit field stays, with the same value.
- **D5.** One shared helper captures log lines in the tests, and needs no retries.

## §4: what must be held

| | Condition |
|---|---|
| R1 | With requests forced to overlap, each line carries exactly one request ID, and it is its own |
| R2 | A line written after an await carries the ID |
| R3 | For an error page and for a JSON error, the body, the `X-Request-Id` header and the log line agree, with an incoming ID and without one |
