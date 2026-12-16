# RFC 155 — handoff

**RFC.** [`../../accepted/155-every-console-account-holds-a-second-factor.md`](../../accepted/155-every-console-account-holds-a-second-factor.md)

**Status.**
- **Proposed 2026-12-15**, by the architect, as RFC 154 §8 recommended and `@nabbisen` chose on 2026-12-06.
- **Revised 2026-12-15**, before any decision, after the architect's [second review](architect-second-review-2026-12-15.md)
  against both principles. It made ten changes, two of them defects.
- **Accepted 2026-12-15**, D1 to D9 as recommended ([design review record](design-review-2026-12-15.md)).
- **Dispatched 2026-12-15**: [the series](0.100.0-rfc-155-series-2026-12-15.md), two commits on `stage/0.100.0-rfc-155`, one review.
- **Stopped 2026-12-15**, by the implementation role, before any commit: the dispatch's fixture scope missed every
  administrator who acts through a shared helper, and five commands are run both on oneself and on others.
  [Answered](0.100.0-rfc-155-stop-report-answer-2026-12-15.md) the same day, except the first-run steps (below).
- **Stopped again 2026-12-15**: S12 runs at setup's step 2, so the check refuses every setup. [Answered](0.100.0-rfc-155-commit1-blocker-answer-2026-12-15.md):
  commit 1 goes first, on a tree without the check.
- **The `0.100.0` cut plan accepted 2026-12-16** (Q1 to Q4 as recommended): [plan](cycle-and-0.100.0-cut-plan-2026-12-16.md).
- **Commit 1 pushed 2026-12-16** (`7d4c9e82`, CI 30 of 30). [Interim check](0.100.0-rfc-155-commit1-interim-review-2026-12-16.md):
  it holds; four items are carried into commit 2. It lands with commit 2, after one review (D9).
- **F1, F3, P1 and H1 folded in 2026-12-16**, uncommitted. [Checked](0.100.0-rfc-155-f1-f3-p1-h1-check-2026-12-16.md):
  done, and both H1 mutations fail. H1's HTTP mapping is still open.
- **H1's HTTP mapping built 2026-12-16**, uncommitted. [Checked](0.100.0-rfc-155-h1-http-check-2026-12-16.md): right;
  M1 (a JSON path still gives 500) and M2 (deterministic mapping tests) open.

**Whose turn it is:**
- **The implementation role's**, on [the latest check](0.100.0-rfc-155-h1-http-check-2026-12-16.md) §4: M1, M2, then
  commit 2's remaining items. They can continue now. Commit 2 is not committed until the first-run question is
  answered.
- **The cut plan's housekeeping** ([plan](cycle-and-0.100.0-cut-plan-2026-12-16.md), accepted 2026-12-16):
  `CHANGELOG.md` and `ROADMAP.md` are done. [The documentation audit](0.100.0-documentation-audit-series-2026-12-16.md) is dispatched to the implementation
  role, to start **after RFC 155's series lands**.
- **`@nabbisen`'s**, on one confirmation: does *"The recommendations of yours are accepted"* (2026-12-16) also settle
  the first-run question below as option A? It was open when he replied, and answering it amends RFC 155 D2. So it
  is not recorded as decided until he says so by name.

## Documents

| Document | What it is |
|---|---|
| [`architect-second-review-2026-12-15.md`](architect-second-review-2026-12-15.md) | The architect's review of D1 to D9 against both principles (V1 to V10) |
| [`design-review-2026-12-15.md`](design-review-2026-12-15.md) | The approver's decision, verbatim |
| [`0.100.0-rfc-155-series-2026-12-15.md`](0.100.0-rfc-155-series-2026-12-15.md) | **The series dispatch**: commit 1, test fixtures; commit 2, the rule |
| [`0.100.0-documentation-audit-series-2026-12-16.md`](0.100.0-documentation-audit-series-2026-12-16.md) | **The documentation audit**, one series, after RFC 155: five commits by area, four questions per page |
| [`cycle-and-0.100.0-cut-plan-2026-12-16.md`](cycle-and-0.100.0-cut-plan-2026-12-16.md) | **The `0.100.0` cut plan**, accepted 2026-12-16: scope, and `ROADMAP.md`, `CHANGELOG.md` and documentation housekeeping |
| [`0.100.0-rfc-155-h1-http-check-2026-12-16.md`](0.100.0-rfc-155-h1-http-check-2026-12-16.md) | **Check of H1's HTTP mapping**: right; M1 and M2 open; the stale cache was the architect's |
| [`0.100.0-rfc-155-f1-f3-p1-h1-check-2026-12-16.md`](0.100.0-rfc-155-f1-f3-p1-h1-check-2026-12-16.md) | **Check of F1, F3, P1 and H1**: done; both refusal mutations fail; H1's HTTP mapping open |
| [`0.100.0-rfc-155-commit1-interim-review-2026-12-16.md`](0.100.0-rfc-155-commit1-interim-review-2026-12-16.md) | **Interim check of commit 1**: holds; F1 (TOTP step chooser), F2 (the 63 no-factor callers), F3, P1 |
| [`0.100.0-rfc-155-commit1-blocker-answer-2026-12-15.md`](0.100.0-rfc-155-commit1-blocker-answer-2026-12-15.md) | **The answer to the commit 1 blocker**: commit 1 verified without the check; refusals split by cause (H1) |
| [`0.100.0-rfc-155-stop-report-answer-2026-12-15.md`](0.100.0-rfc-155-stop-report-answer-2026-12-15.md) | **The answer to the stop report**: the fixture default flipped; self-service computed as actor = subject; the first-run question for the owner |

## The decisions

Each is argued in the RFC's §4, with its alternative. All nine were accepted as recommended on 2026-12-15.

| | Decision | Recommended | The alternative |
|---|---|---|---|
| D1 | Who | administrators **and** auditors | administrators only |
| D2 | Where | sign-in succeeds; the console's capability types, and every command not declared self-service, refuse without a factor; no console link is offered until then | refuse the sign-in (locks out a sole administrator) |
| D3 | The first factor | one path for first run, upgrade, promotion, reset and a removed factor: the account page's line; setup's done page points there | a setup-wizard step as well |
| D4 | The last factor | removal allowed (it is how a phone is replaced), with one sentence saying the admin console will ask again | refuse it (traps a TOTP-only administrator) |
| D5 | Directory and federated | a sui-id factor, like any account | trust a provider's `amr` (its own RFC) |
| D6 | Dev mode | seed a published TOTP secret, overridable, printed beside the published password | exempt dev mode; or a secret per run |
| D7 | One definition | one store function replaces five copies | keep the copies |
| D8 | The words | *two-factor authentication* and *admin console*, one line per reader (account holder, promoting administrator, dashboard) | — |
| D9 | Delivery | `0.100.0`, one series dispatch: test fixtures, then the rule, one review | two dispatches, two reviews |

## Open question: the setup wizard's first-run steps

Argued in [the answer](0.100.0-rfc-155-stop-report-answer-2026-12-15.md), §4. The wizard's language and breach-check
steps, and S12, which opens the first-run window at step 2, are taken by the new administrator before they can have a
factor. D2 says the only exception to the check is a
command declared self-service, meaning an account acting on itself. These steps are not that. RFC 155 did not consider
them, so any way through amends D2.

| | Option | What it means |
|---|---|---|
| **A** | **A second declared exception, `actor: first_run;` (recommended)** | Only S01, S02 and S12, and only inside RFC 156's first-run window. The window is checked in the command's own transaction against the one session it was opened for. The wizard's pages get their own extractor, which cannot open a console page. The administrator can do what that session already could before RFC 155, once, until the window closes. |
| B | A factor step in the wizard, before language and breach check | D3's rejected alternative: a second path to the same place. |
| C | Remove both steps from the wizard | Both settings stay on the console pages. The first administrator sees the default language until they set up a factor. |

## Questions recorded for later

- **A notice when a factor is added or removed** (RFC §8). No such notice exists for any account. It is not this RFC's
  question.
