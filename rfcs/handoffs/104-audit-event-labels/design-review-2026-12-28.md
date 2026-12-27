# RFC 104: design review record, 2026-12-28

**Reviewer and approver.** `@nabbisen`, who did not author the RFC.
**Reviewed.** RFC 104 as rewritten, pushed in `0d2a250c`.

**The answer, verbatim:** *"Yes. Accepted. Verify carefully it matches my fundamental philosophy."*

**What followed.** The architect checked each rule against the code, old rows and both principles. That check is the author's own, so it is not independent. D2, D4, D6, D7, D8 and D9 hold as accepted. Three rules needed a sentence to be true:

| Rule | What the check found | Now |
|---|---|---|
| D1 | the example "Reuse of an old refresh token" is read by ordinary people on their own page | worded for the person who sees it; console words where only administrators see it |
| D3 | an old refused e-mail change is recorded as `failure`, so it would read *Failed*, and a new one *Refused* | such events declare *Done or Refused* |
| D5 | filtering typed-text rows after the page's limit of ten would let a stranger push a person's real events off their page | left out in the query |

**Also confirmed.** In `0.60.0`, `0.70.0`, `0.76.0` and `0.77.0`, the target of a refused sign-in was always the typed text, so D5's `count=` rule is right for those rows too.

**Not reviewed by.** The implementation role. It is asked to challenge the design in its return.
