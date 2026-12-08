# RFC 156 — handoff

**RFC.** [`../../accepted/156-every-dangerous-administrator-action-asks-for-a-proof.md`](../../accepted/156-every-dangerous-administrator-action-asks-for-a-proof.md)

**Status.**
- **Accepted 2026-12-08** (the RFC's *Approved by*); amended 2026-12-09 by the architect after the first review (the RFC's
  *Amended*).
- **Implemented and reviewed 2026-12-09.** Built in one commit by the implementation role, which went through two fix
  rounds after review. The fix, this RFC and this README land together, in the commit that carries `0.98.1`'s change.
- **Release:** `0.98.1`, not yet published.

**Whose turn it is:** the implementation role's, on `0.98.1`'s release preparation, after the architect's landing commit
is on their disk.

**What the review measured, on the commit, by the architect:**
- the §6 rows' mutations the returns reported, and these, run again: the new-tab link's `target` removed; the door
  redirect restored to client creation; step-up success made to rotate the CSRF cookie. Each made a named test fail;
- the audit event reference's list of events that record `step_up`, compared with the descriptors: 18 and 18;
- the router has no `put`, `patch` or `delete` route that the POST-only contract could miss.

**After the release:** the architect's measurement that led to this RFC, the decisions on it and the reviews are
published here, with an exposure note, as for `serde_json` in `0.98.0`.
