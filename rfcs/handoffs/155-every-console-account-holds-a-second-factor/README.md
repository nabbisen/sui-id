# RFC 155 — handoff

**RFC.** [`../../done/155-every-console-account-holds-a-second-factor.md`](../../done/155-every-console-account-holds-a-second-factor.md)

**Status.**
- **Closed 2026-12-26**, Implemented (v0.100.0): [closure assessment](closure-assessment-0.100.0-2026-12-24.md).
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
- **Landed 2026-12-19** on `main`, after the [series check](0.100.0-rfc-155-series-check-2026-12-17.md) and the
  [fix-round check](0.100.0-rfc-155-fix-round-check-2026-12-18.md): commit 1 `4a415301`, commit 2 `a408c80e`, CI 30 of
  30 ([landing record](0.100.0-rfc-155-landing-2026-12-19.md)). The RFC closes at the `0.100.0` release.
- **The authorize language repair returned 2026-12-19** (`5610fe3f`, CI 30 of 30). [Checked](0.100.0-authorize-locale-check-2026-12-19.md):
  right; G1 to G3 before it lands. P1, error pages that ignore everyone's language, is open for scheduling.
- **P1 joins `0.100.0`, 2026-12-19.** Asked whether to add it, `@nabbisen` answered: *"Yes."* The architect prototyped
  the fix and [dispatched it](0.100.0-error-page-language-2026-12-19.md), to start after the authorize repair lands.
- **The authorize repair landed 2026-12-20** (`c1c61079`), after G1 to G3 were [checked](0.100.0-authorize-locale-landing-2026-12-20.md).
- **P1's fix returned 2026-12-20** (`346782c3`, CI 30 of 30). [Checked](0.100.0-error-page-language-check-2026-12-20.md):
  right; G1 and G2, two text corrections, before it lands.
- **G1 and G2 returned 2026-12-21** (`31afbaa2`). [Checked](0.100.0-error-page-language-g1-g2-check-2026-12-21.md):
  they hold. The landing is held for one decision: RFC 042 §2 leaves the account's own language out of error pages, and
  the dispatch asked for it without saying so.
- **B authorized 2026-12-21**: P1 keeps the full order, and RFC 042 §2 is amended. `@nabbisen`: *"Authorized. Verify
  carefully it matches my fundamental philosophy."* [Verified](0.100.0-error-page-language-philosophy-check-2026-12-21.md):
  it holds for the people who see the pages. For the developers who write handlers it is not clean: G3 (`.with_lang`
  is a second way to set the language, and gives the same result) and G4 (the mark is public). Both prototyped.
- **G3 and G4 fold into P1 before it lands**, 2026-12-21 (`@nabbisen`: *"Accepted."*). [Dispatched](0.100.0-error-page-language-g3-g4-2026-12-21.md).
- **P1 landed 2026-12-21** (`f19c1448`), after G3 and G4 were [checked](0.100.0-error-page-language-landing-2026-12-21.md);
  RFC 042 amended.
- **The documentation audit returned 2026-12-21** (six commits, `4577d509`). [Checked](0.100.0-documentation-audit-check-2026-12-21.md):
  most holds; G1 to G7 before it lands (G10b fails on the branch; retired audit events on five pages).
- **G1 to G7 returned 2026-12-21** (`bfceaf77`). [Checked](0.100.0-documentation-audit-g1-g7-check-2026-12-21.md): they hold; G8, four sentences, before the landing.
- **The documentation audit landed 2026-12-21** (`73557daf`), after G8 was [checked](0.100.0-documentation-audit-landing-2026-12-21.md); RFC 076's and RFC 100's
  record links repaired.
- **The code items before the preparation dispatched 2026-12-21** ([dispatch](0.100.0-before-the-preparation-2026-12-21.md)): the nine metrics wired as RFC 006
  defines them, one false comment, and the release check proving a session.
- **They returned 2026-12-21** (`59ead26a`). [Checked](0.100.0-before-the-preparation-check-2026-12-21.md): B holds, and most of A and C; G1 to G5 before they land
  (count after the commit; U09 and F03's passkey path; the guide names what is not counted). The return also found the
  dashboard's active-session count reading 0 since `0.36.0`, and fixed it.
- **They landed 2026-12-21** (`a7265f27`), after G1 to G5 were [checked](0.100.0-before-the-preparation-landing-2026-12-21.md).
- **`main` went red on that landing**: two tests that hold documents to the code had not run on the audit's docs-only push.
  `cli.md` was regenerated (`4d6a5f3b`). The admin console's links into the split guide are
  [dispatched](0.100.0-console-doc-links-2026-12-21.md) and [landed](0.100.0-console-doc-links-landing-2026-12-22.md).
- **`main` is green again** (`c6f9a68a`, 30 of 30). The preparation was [dispatched](0.100.0-preparation-2026-12-22.md) 2026-12-22.
- **The preparation returned 2026-12-22** (`0c523c90`). [Checked](0.100.0-preparation-check-2026-12-22.md): the version, the archive and packaging hold; H1 to H7,
  wording and one test, before it lands.
- **The preparation landed 2026-12-22**, after H1 to H7 were [checked](0.100.0-preparation-landing-2026-12-22.md).
- **`0.100.0` released and published 2026-12-22** ([record](0.100.0-released-2026-12-23.md)).

**Whose turn it is:**
- **The implementation role's:** [the wider scan for D7](0.101.0-one-definition-scan-2026-12-24.md), as commit 4 of `0.101.0`'s stage 3.
- **The architect's, after it lands:** moving RFC 155 to `done/`. [The closure assessment](closure-assessment-0.100.0-2026-12-24.md) finds every other condition held.

## Documents

| Document | What it is |
|---|---|
| [`closure-assessment-0.100.0-2026-12-24.md`](closure-assessment-0.100.0-2026-12-24.md) | **The closure assessment**: every condition of §6 held but D7's, held in part |
| [`0.101.0-one-definition-scan-2026-12-24.md`](0.101.0-one-definition-scan-2026-12-24.md) | **Due now**, with stage 3: the scan that closes D7 |
| [`0.100.0-released-2026-12-23.md`](0.100.0-released-2026-12-23.md) | **`0.100.0`'s release**: the runs, the checks after the publish, and what is left |
| [`architect-second-review-2026-12-15.md`](architect-second-review-2026-12-15.md) | The architect's review of D1 to D9 against both principles (V1 to V10) |
| [`design-review-2026-12-15.md`](design-review-2026-12-15.md) | The approver's decision, verbatim |
| [`0.100.0-rfc-155-series-2026-12-15.md`](0.100.0-rfc-155-series-2026-12-15.md) | **The series dispatch**: commit 1, test fixtures; commit 2, the rule |
| [`0.100.0-documentation-audit-series-2026-12-16.md`](0.100.0-documentation-audit-series-2026-12-16.md) | **The documentation audit**, one series, after RFC 155: five commits by area, four questions per page |
| [`cycle-and-0.100.0-cut-plan-2026-12-16.md`](cycle-and-0.100.0-cut-plan-2026-12-16.md) | **The `0.100.0` cut plan**, accepted 2026-12-16: scope, and `ROADMAP.md`, `CHANGELOG.md` and documentation housekeeping |
| [`0.100.0-rfc-155-h1-http-check-2026-12-16.md`](0.100.0-rfc-155-h1-http-check-2026-12-16.md) | **Check of H1's HTTP mapping**: right; M1 and M2 open; the stale cache was the architect's |
| [`0.100.0-rfc-155-f1-f3-p1-h1-check-2026-12-16.md`](0.100.0-rfc-155-f1-f3-p1-h1-check-2026-12-16.md) | **Check of F1, F3, P1 and H1**: done; both refusal mutations fail; H1's HTTP mapping open |
| [`0.100.0-rfc-155-commit1-interim-review-2026-12-16.md`](0.100.0-rfc-155-commit1-interim-review-2026-12-16.md) | **Interim check of commit 1**: holds; F1 (TOTP step chooser), F2 (the 63 no-factor callers), F3, P1 |
| [`0.100.0-rfc-155-commit1-blocker-answer-2026-12-15.md`](0.100.0-rfc-155-commit1-blocker-answer-2026-12-15.md) | **The answer to the commit 1 blocker**: commit 1 verified without the check; refusals split by cause (H1) |
| [`0.100.0-authorize-locale-landing-2026-12-20.md`](0.100.0-authorize-locale-landing-2026-12-20.md) | **The authorize repair's landing**: G1 to G3 hold; `c1c61079` on `main` |
| [`0.100.0-documentation-audit-check-2026-12-21.md`](0.100.0-documentation-audit-check-2026-12-21.md) | **The documentation audit's check**: the split is a move; G1 (the link checker), G2 to G7 |
| [`0.100.0-documentation-audit-g1-g7-check-2026-12-21.md`](0.100.0-documentation-audit-g1-g7-check-2026-12-21.md) | **G1 to G7's check**: they hold; G8 (four sentences); the RFC 076 record link repaired at the landing |
| [`0.100.0-documentation-audit-landing-2026-12-21.md`](0.100.0-documentation-audit-landing-2026-12-21.md) | **The documentation audit's landing**: G8 measured; what the landing adds to the reviewed tree |
| [`0.100.0-before-the-preparation-2026-12-21.md`](0.100.0-before-the-preparation-2026-12-21.md) | **The code items before the preparation**: nine metrics (RFC 006), one comment, the release check's session |
| [`0.100.0-before-the-preparation-check-2026-12-21.md`](0.100.0-before-the-preparation-check-2026-12-21.md) | **Their check**: G1 to G5; the dashboard's session count, a *Fixed* entry at the preparation |
| [`0.100.0-before-the-preparation-landing-2026-12-21.md`](0.100.0-before-the-preparation-landing-2026-12-21.md) | **Their landing**: G1 to G5 measured; the CHANGELOG items for the preparation |
| [`0.100.0-console-doc-links-2026-12-21.md`](0.100.0-console-doc-links-2026-12-21.md) | **The console's doc links**: fourteen links into the split guide; `main` red until it lands |
| [`0.100.0-console-doc-links-landing-2026-12-22.md`](0.100.0-console-doc-links-landing-2026-12-22.md) | **The console's doc links, landed**; no page documents the session limits (§2), to schedule |
| [`0.100.0-preparation-2026-12-22.md`](0.100.0-preparation-2026-12-22.md) | **The `0.100.0` preparation**: version, CHANGELOG and its archive, upgrade note, packaging |
| [`0.100.0-preparation-check-2026-12-22.md`](0.100.0-preparation-check-2026-12-22.md) | **The preparation's check**: H1 to H7; the upgrade note's advice missed auditors |
| [`0.100.0-preparation-landing-2026-12-22.md`](0.100.0-preparation-landing-2026-12-22.md) | **The preparation's landing**: H1 to H7 measured; what runs before the tag |
| [`0.100.0-error-page-language-landing-2026-12-21.md`](0.100.0-error-page-language-landing-2026-12-21.md) | **P1's landing**: G3 and G4 hold; `f19c1448` on `main`; RFC 042 amended |
| [`0.100.0-error-page-language-g3-g4-2026-12-21.md`](0.100.0-error-page-language-g3-g4-2026-12-21.md) | **G3 and G4's dispatch**: remove `.with_lang`; the mark crate-internal; one new e2e test at a former `.with_lang` site |
| [`0.100.0-error-page-language-philosophy-check-2026-12-21.md`](0.100.0-error-page-language-philosophy-check-2026-12-21.md) | **B against the philosophy**: holds for people; G3 (one way to set an error page's language) and G4 (the mark crate-internal), with a [reference diff](0.100.0-error-page-language-g3-g4-prototype-2026-12-21.diff) |
| [`0.100.0-error-page-language-g1-g2-check-2026-12-21.md`](0.100.0-error-page-language-g1-g2-check-2026-12-21.md) | **G1 and G2's check**: they hold; the landing is held: RFC 042 §2 leaves the account's language out of error pages (A, B or C); §4, reconsidered, recommends B and withdraws A |
| [`0.100.0-error-page-language-check-2026-12-20.md`](0.100.0-error-page-language-check-2026-12-20.md) | **P1's check**: right; the code is the prototype, M1 reproduced; G1 (a test header), G2 (the CHANGELOG says every error page; most is measured) |
| [`0.100.0-error-page-language-2026-12-19.md`](0.100.0-error-page-language-2026-12-19.md) | **P1's dispatch**: error pages follow the person's language, resolved once at the response edge; prototyped, with its [reference diff](0.100.0-error-page-language-prototype-2026-12-19.diff) |
| [`0.100.0-authorize-locale-check-2026-12-19.md`](0.100.0-authorize-locale-check-2026-12-19.md) | **The authorize repair check**: right; G1 to G3 (test precondition, assertions, CHANGELOG wording); P1, error pages ignore everyone's language (RFC 042 §2 never built) |
| [`0.100.0-rfc-155-landing-2026-12-19.md`](0.100.0-rfc-155-landing-2026-12-19.md) | **The landing**: the fix round holds; commits `4a415301` and `a408c80e` on `main`; items for the cut |
| [`0.100.0-rfc-155-fix-round-check-2026-12-18.md`](0.100.0-rfc-155-fix-round-check-2026-12-18.md) | **The fix-round check**: most holds; F23, the CSP blocks every inline confirmation dialog (D4's included, measured in Chromium); F24 to F30 |
| [`0.100.0-rfc-155-series-check-2026-12-17.md`](0.100.0-rfc-155-series-check-2026-12-17.md) | **The series check**: not ready to land; the branch is rebased onto main; D4 unbuilt, nine §6 rows untested, the trybuild fixture fails on 1.95, F14 to F22 |
| [`0.100.0-rfc-155-f11-check-2026-12-16.md`](0.100.0-rfc-155-f11-check-2026-12-16.md) | **The F11 check**: F11, F7 and the nits hold; F12, two test comments record mutations other than those run |
| [`0.100.0-rfc-155-f5-f10-check-2026-12-16.md`](0.100.0-rfc-155-f5-f10-check-2026-12-16.md) | **The F5 to F10 check**: five of six hold; F11 (the sentence copies the menu's grouping), the rest of F7, three nits |
| [`0.100.0-rfc-155-option-c-interim-check-2026-12-16.md`](0.100.0-rfc-155-option-c-interim-check-2026-12-16.md) | **The option C and D3 interim check**: the removals hold; F5 (the done page's target, from the architect's dispatch) to F10 |
| [`0.100.0-rfc-155-option-c-start-2026-12-16.md`](0.100.0-rfc-155-option-c-start-2026-12-16.md) | **Start note** for option C: what to do, and how to read the files that are only on `main` |
| [`0.100.0-rfc-155-follow-path-answer-2026-12-16.md`](0.100.0-rfc-155-follow-path-answer-2026-12-16.md) | **Answer to the "Follow" mix-up**: the audit dispatch was not due; do M1 and M2 |
| [`0.100.0-rfc-155-option-c-2026-12-16.md`](0.100.0-rfc-155-option-c-2026-12-16.md) | **Option C, decided 2026-12-16**: verified against both principles; commit 2's additions; R1, the release check; the authorize language repair |
| [`0.100.0-rfc-155-first-run-options-2026-12-16.md`](0.100.0-rfc-155-first-run-options-2026-12-16.md) | **The setup wizard's first-run steps**: A, B and C against both principles; re-examined, C recommended (§7); RFC 012 re-examined (§8) |
| [`0.100.0-rfc-155-m1-m2-check-2026-12-16.md`](0.100.0-rfc-155-m1-m2-check-2026-12-16.md) | **The M1/M2 check**: both hold; F4, the test that failed once, is to be reproduced and classified |
| [`0.100.0-rfc-155-stop-report-answer-2026-12-15.md`](0.100.0-rfc-155-stop-report-answer-2026-12-15.md) | **The answer to the stop report**: the fixture default flipped; self-service computed as actor = subject; the first-run question for the owner |
| [`0.100.0-rfc-155-f2-caller-record-2026-12-17.md`](0.100.0-rfc-155-f2-caller-record-2026-12-17.md) | **F2's per-site table**: every `complete_setup_and_login_without_second_factor` caller, measured — 57 sites in 28 files, not the cited 63/29 |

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

## Decided: the setup wizard's first-run steps

**C.** `@nabbisen`, 2026-12-16: *"C. Verify carefully it matches my fundamental philosophy."*
- The wizard asks only for the account. Both settings stay in the admin console.
- The verification against both principles, the corrections to the options paper, and the dispatch are in
  [option C](0.100.0-rfc-155-option-c-2026-12-16.md).
- RFC 155 is amended (§10), and RFC 012 is superseded.

## Questions recorded for later

- **A notice when a factor is added or removed** (RFC §8). No such notice exists for any account. It is not this RFC's
  question.
