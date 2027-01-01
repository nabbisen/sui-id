# RFC 097 handoff — current threat model baseline

**Governing RFC:** [RFC 097](../../accepted/097-current-threat-model.md) — **Accepted 2026-11-23** (`@nabbisen`: *"Your recommendation is accepted."*), with the [method](./method-2026-11-23.md)
**Milestone:** M5
**Audience:** security reviewer and documentation owner
**Status:** Planning companion; inherits the governing RFC's current status —
**Accepted 2026-11-23.** Stage 1 (the contract and its gate, with the
inventory) is **dispatched 2026-11-25** as `0.94.0` P6:
[`0.94.0-p6-the-inventory-and-its-gate-2026-11-25.md`](0.94.0-p6-the-inventory-and-its-gate-2026-11-25.md).

**Stage 1 is built.** Returned to
`.git-exclude/review-requests/0.94.0-p6-the-inventory-and-its-gate-2026-11-26.md`
(gitignored), and **reviewed 2026-11-26: accepted, with two fold-ins**. The contract is
`contracts/threat-model.toml` (12 boundaries, one `analysed`); the gate is **G24**
(`scripts/check-threat-model.py`).

**Whose turn it is:** the architect's: `0.102.0`'s release preparation. Its stages 2 to 5 landed 2026-12-31. [Stage 3](0.102.0-stage-3-two-fixes-2026-12-29.md) was accepted 2026-12-30. [Part 5, the last three worksheets](0.102.0-m5-stage-2-part-5-the-last-three-2026-12-29.md) (stage 2) was accepted 2026-12-30 after one fix round, with small corrections that open stage 3 ([review](0.102.0-m5-stage-2-part-5-fix-round-review-2026-12-30.md)). The [conformance follow-up](0.100.0-mail-and-password-conformance-follow-up-2026-12-14.md) landed 2026-12-15 (`140d5274`),
after one fix round ([review](0.100.0-conformance-follow-up-fix-round-review-2026-12-15.md)). The [mail and password conformance fixes](0.100.0-mail-and-password-conformance-2026-12-14.md) landed 2026-12-14
(`d8eb0227`), after one fix round ([review](0.100.0-mail-and-password-conformance-fix-round-review-2026-12-14.md)).

**Part 4 landed 2026-12-14** (`3f113f3f`, by a rebase onto `main`), after three fix rounds
([review](0.100.0-m5-stage-2-part-4-fix-round-3-review-2026-12-14.md)). `smtp` and `hibp` are `analysed`, so nine
boundaries are: 68 controls and 19 pending residuals in all. The SMTP session bound landed with it.

**Stage 2's first seven boundaries are `analysed`** (2026-12-13). Part 3 (`ldap`, `dynamic-registration`) landed at
`0a39df9c` after one fix round ([review](0.100.0-m5-stage-2-part-3-fix-round-review-2026-12-13.md)). That review also
lists RFC 095's rules 7 to 12, which stay open until `browser-application`'s worksheet takes them. *Corrected
2026-12-14: this said stage 2 was complete and stage 3 was next. Five boundaries remain: `smtp` and `hibp` (part 4),
and `browser-application`, `database-writer` and `operator-cli`, which wait for RFC 155. Every composition stage 3
covers touches one of those three, so stage 3 follows them.*

**Part 2 landed 2026-12-13** (`4134f398`, by a rebase onto `main`), after two fix rounds
([review](0.99.0-m5-stage-2-part-2-fix-round-2-review-2026-12-13.md)). `master-key`, `oauth-token-endpoint`,
`filesystem-environment` and `federation-upstream` are `analysed`: 37 controls and 8 pending residuals in all.

**`0.102.0`, released 2027-01-01**, carries fixes for six defects that the architect found in shipped code. Three need action or attention first:
another website could sign a person in as somebody else, or sign them out everywhere, and the mail server could be changed without a
fresh proof. The [exposure note](exposure-0.102.0-2027-01-01.md) says which releases had each and what to do.

**`0.101.0`, released 2026-12-27**, carries fixes for three defects that the architect found in shipped code while preparing its stages:
a mail server's refusal could stop sui-id, the backup commands' temporary copies could be read by other local accounts, and
the access log recorded whole addresses. The [exposure note](exposure-0.101.0-2026-12-27.md) says which releases had each and
what to do, and links the findings.

**`0.100.0`, released 2026-12-22**, carries the fix for one defect found in shipped code while part 4 was measured: an
SMTP session had no time limit. The [exposure note](exposure-0.100.0-2026-12-23.md) says which releases had it and what it
affected, and links the [finding](finding-smtp-session-unbounded-2026-12-14.md).

**`0.99.0`, released 2026-12-13**, carries fixes for five defects that the stage 2 reviews found in shipped code: an empty
password at directory sign-in, the directory search timeout, a username timing difference, client registration's
hashing order, and `metrics_listen_addr`. They were held until the publish. The [exposure note](exposure-0.99.0-2026-12-12.md)
lists each, the first release that had it, and links the findings, dispatches and reviews.

**Part 1 landed 2026-12-12** (`eef1bf11`, by a rebase onto `main`; CI `48903886892`, 30 of 30, on the branch head `cc0b5e14`),
after one fix round. G24 checks what a worksheet claims, and each of its rules has a fixture that fails without it.
`metrics` is `analysed`: six controls and three pending residuals. Part 2 follows it, with three rules from the review:
- *never*, *only* and *no* are claims about every function the handler calls: follow the calls, and name them in the
  return;
- each clause of a claim is held by a test, or says that it is not;
- the owning RFC's numbered security properties are the minimum a worksheet covers.

**Stage 2 dispatched 2026-12-11** for seven boundaries, as [`0.99.0`'s scope](../154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md)
Q6 authorized: [`0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md`](0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md). Part 1 hardens G24, which then passed a worksheet made of filler, and analyses
`metrics` as the template. Part 2 analyses the other six. Stages 3–5 remain.

## Entry gate

RFC 093 (**M1a and M1b**), RFC 094 (**M2a and M2b**), RFC 095, and RFC 096
(**096-A and 096-B**) Implemented; RFC 098 authority decision Accepted.

Stage names are load-bearing. A partially converted M2a or a validation-only
096-A does **not** satisfy the gate: this RFC documents finished behaviour, and
a threat model written against half-implemented controls would be exactly the
kind of aspirational claim it exists to eliminate.

## Why this RFC exists

`docs/threat-model.md` is current only through v0.26.0. Its scope lists HIBP and
SMTP as the external services, and its six trust boundaries omit LDAP, upstream
OIDC federation, dynamic registration, and metrics. Its limitations section
still describes completed work as future.

The replacement must be built from **verified behaviour**, not from design
intent — every control claim cites observed evidence from the milestone that
delivered it.

## Documents

| Document | Contents |
|---|---|
| [`review-checklist.md`](./review-checklist.md) | Boundary inventory, STRIDE coverage, and the residual-risk contract |
| [`method-2026-11-23.md`](./method-2026-11-23.md) | **The method, drafted for acceptance (2026-11-23)**: the entry gate measured, the inventory contract and its gate, evidence-link syntax, the STRIDE worksheet, the 3 × 3 rubric, diagrams, and the five stages |
| [`0.94.0-p6-the-inventory-and-its-gate-2026-11-25.md`](./0.94.0-p6-the-inventory-and-its-gate-2026-11-25.md) | **Stage 1's dispatch**: the inventory contract, and G24, which keeps it complete against the routes, tables and CLI commands |
| [`0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md`](./0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md) | **Stage 2's dispatch**: G24 made to check a worksheet's claims, and the STRIDE worksheets for seven boundaries |
| [`0.100.0-m5-stage-2-part-4-smtp-and-hibp-2026-12-14.md`](./0.100.0-m5-stage-2-part-4-smtp-and-hibp-2026-12-14.md) | **Stage 2 part 4's dispatch**: the `smtp` and `hibp` worksheets |
| [`0.100.0-m5-stage-2-part-4-review-2026-12-14.md`](./0.100.0-m5-stage-2-part-4-review-2026-12-14.md) | **Part 4's review**: not accepted; one fix round, M1 to M9 |
| [`0.100.0-m5-stage-2-part-4-fix-round-review-2026-12-14.md`](./0.100.0-m5-stage-2-part-4-fix-round-review-2026-12-14.md) | **Part 4's fix-round review**: not accepted; a second round, N1 to N7 |
| [`0.100.0-m5-stage-2-part-4-fix-round-2-review-2026-12-14.md`](./0.100.0-m5-stage-2-part-4-fix-round-2-review-2026-12-14.md) | **Part 4's fix-round 2 review**: not accepted; a third round, P1 and P2 |
| [`0.100.0-m5-stage-2-part-4-fix-round-3-review-2026-12-14.md`](./0.100.0-m5-stage-2-part-4-fix-round-3-review-2026-12-14.md) | **Part 4's fix-round 3 review**: accepted; landed at `3f113f3f`, and what part 4 leaves |
| [`0.100.0-mail-and-password-conformance-2026-12-14.md`](./0.100.0-mail-and-password-conformance-2026-12-14.md) | **Mail and password conformance fixes**: `check_address` at user creation, one breached-password refusal, nothing queued with SMTP off, the outbox failure counter |
| [`0.100.0-mail-and-password-conformance-review-2026-12-14.md`](./0.100.0-mail-and-password-conformance-review-2026-12-14.md) | **The conformance fixes' review**: not accepted; one fix round, Q1 to Q3 |
| [`0.100.0-mail-and-password-conformance-fix-round-review-2026-12-14.md`](./0.100.0-mail-and-password-conformance-fix-round-review-2026-12-14.md) | **The conformance fixes' fix-round review**: accepted; landed at `d8eb0227` |
| [`0.100.0-mail-and-password-conformance-follow-up-2026-12-14.md`](./0.100.0-mail-and-password-conformance-follow-up-2026-12-14.md) | **The conformance follow-up**: what each reader sees (F1 to F4) |
| [`0.100.0-conformance-follow-up-review-2026-12-15.md`](./0.100.0-conformance-follow-up-review-2026-12-15.md) | **The follow-up's review**: not accepted; one item, G1 |
| [`0.100.0-conformance-follow-up-fix-round-review-2026-12-15.md`](./0.100.0-conformance-follow-up-fix-round-review-2026-12-15.md) | **The follow-up's fix-round review**: accepted; landed at `140d5274` |

## Known boundaries the current model omits

LDAP bind and shadow-user cascade; upstream OIDC discovery, token, userinfo and
JWKS; registration-token issuance and consumption; metrics authentication;
secret and environment boundaries; callback SSRF; and failure/rollback
behaviour.

## Master-key boundary — do not omit

Offline master-key rotation is designed in RFC 100, not RFC 094. If RFC 100 is
not Implemented when this baseline is drafted, record master-key rotation as a
**manual, not-crash-safe operator procedure** and carry its interruption modes
as explicit residual risk. Do not omit the boundary, and do not imply it is
covered.

## Stop and return to the architect if

- a shipped boundary has no identifiable owner;
- a control claim cannot be traced to observed evidence;
- residual risk would have to be accepted without a named accepter;
- the model would have to describe intended rather than implemented behaviour.
