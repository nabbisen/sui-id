# RFC 155 — handoff

**RFC.** [`../../proposed/155-every-console-account-holds-a-second-factor.md`](../../proposed/155-every-console-account-holds-a-second-factor.md)

**Status.**
- **Proposed 2026-12-15**, by the architect, as RFC 154 §8 recommended and `@nabbisen` chose on 2026-12-06. D1 to D9
  await a decision.
- Nothing is dispatched. Nothing may be built before the RFC is Accepted (RFC 000).

**Whose turn it is:** the approver's, to accept, amend or decline D1 to D9. The implementation role has nothing here yet.

## The decisions

Each is argued in the RFC's §4, with its alternative. Answer each as recommended, or name the one to change.

| | Decision | Recommended | The alternative |
|---|---|---|---|
| D1 | Who | administrators **and** auditors | administrators only |
| D2 | Where | sign-in succeeds; the console's door and every administrator command refuse without a factor | refuse the sign-in (locks out a sole administrator) |
| D3 | The first factor | one path for first run, upgrade, promotion and reset: the account page's line | a setup-wizard step as well |
| D4 | The last factor | a console account cannot remove its only factor; a reset still can | allow it |
| D5 | Directory and federated | a sui-id factor, like any account | trust a provider's `amr` (its own RFC) |
| D6 | Dev mode | seed a TOTP secret and print it beside the password | exempt dev mode; or enrol on every run |
| D7 | One definition | one store function replaces five copies | keep the copies |
| D8 | The words | *two-factor authentication*, one line per reader (account holder, promoting administrator, dashboard) | — |
| D9 | Delivery | `0.100.0`, two stages: the shared test helper, then the rule | one stage |

## Questions recorded for later

- **A notice when a factor is added or removed** (RFC §8). No such notice exists for any account. It is not this RFC's
  question.
