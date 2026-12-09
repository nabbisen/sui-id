# RFC 156 — handoff

**RFC.** [`../../accepted/156-every-dangerous-administrator-action-asks-for-a-proof.md`](../../accepted/156-every-dangerous-administrator-action-asks-for-a-proof.md)

**Status.**
- **Accepted 2026-12-08** (the RFC's *Approved by*); amended 2026-12-09 by the architect after the first review (the RFC's
  *Amended*).
- **Implemented and reviewed 2026-12-09.** Built in one commit by the implementation role, which went through two fix
  rounds after review. The fix, this RFC and this README land together, in the commit that carries `0.98.1`'s change.
- **Released and published 2026-12-09 as `0.98.1`.** The signed tag `0.98.1` is at `017ba5c`; publish run
  `48280804500`. Before the tag, on that commit: `CI` `48269502837` (29 of 29), `Security audit` `48269507640` (2 of 2),
  and the rehearsal `48269445779` (5 of 5), with its LDAP + SMTP check.

**Closure assessed 2026-12-09: not yet.** [Assessment](closure-assessment-0.98.1-2026-12-09.md): eight of §6's eleven
conditions are held in full. Rows 7, 9 and 11 are held only in part: each named mutation is caught, but the condition
names more than the tests check. The three missing tests are placed in `0.99.0` stage 1, and this RFC closes with
`0.99.0`.

**Whose turn it is:** the architect's, on `0.99.0` stage 1's dispatch, which carries those three tests and gates a
weakening of S03, S04 and S11 (RFC 156 §8).

**What the review measured, on the commit, by the architect:**
- the §6 rows' mutations the returns reported, and these, run again: the new-tab link's `target` removed; the door
  redirect restored to client creation; step-up success made to rotate the CSRF cookie. Each made a named test fail;
- the audit event reference's list of events that record `step_up`, compared with the descriptors: 18 and 18;
- the router has no `put`, `patch` or `delete` route that the POST-only contract could miss.

**Exposure note, published 2026-12-09:** [`exposure-2026-12-09.md`](exposure-2026-12-09.md). `0.98.0` and earlier are
affected, and `0.98.1` fixes it. Published with it, as written while held:
- the architect's [finding](finding-2026-12-08.md), with `@nabbisen`'s decisions (§3, §5);
- the [dispatch](0.98.1-dispatch-2026-12-08.md) and the [first review](0.98.1-review-2026-12-09.md), which RFC 156's
  *Amended* line cites;
- the [release preparation](release-0.98.1-preparation-2026-12-09.md).
