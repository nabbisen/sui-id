# RFC 155 — handoff

**RFC.** [`../../accepted/155-every-console-account-holds-a-second-factor.md`](../../accepted/155-every-console-account-holds-a-second-factor.md)

**Status.**
- **Proposed 2026-12-15**, by the architect, as RFC 154 §8 recommended and `@nabbisen` chose on 2026-12-06.
- **Revised 2026-12-15**, before any decision, after the architect's [second review](architect-second-review-2026-12-15.md)
  against both principles. It made ten changes, two of them defects.
- **Accepted 2026-12-15**, D1 to D9 as recommended ([design review record](design-review-2026-12-15.md)).
- **Dispatched 2026-12-15**: [the series](0.100.0-rfc-155-series-2026-12-15.md), two commits on `stage/0.100.0-rfc-155`, one review.

**Whose turn it is:** the implementation role's, on [the series](0.100.0-rfc-155-series-2026-12-15.md). They can start now.

## Documents

| Document | What it is |
|---|---|
| [`architect-second-review-2026-12-15.md`](architect-second-review-2026-12-15.md) | The architect's review of D1 to D9 against both principles (V1 to V10) |
| [`design-review-2026-12-15.md`](design-review-2026-12-15.md) | The approver's decision, verbatim |
| [`0.100.0-rfc-155-series-2026-12-15.md`](0.100.0-rfc-155-series-2026-12-15.md) | **The series dispatch**: commit 1, test fixtures; commit 2, the rule |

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

## Questions recorded for later

- **A notice when a factor is added or removed** (RFC §8). No such notice exists for any account. It is not this RFC's
  question.
