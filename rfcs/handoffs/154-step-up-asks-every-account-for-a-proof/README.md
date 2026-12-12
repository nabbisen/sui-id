# RFC 154 — handoff

**RFC.** [`../../done/154-step-up-asks-every-account-for-a-proof.md`](../../done/154-step-up-asks-every-account-for-a-proof.md)

**Status.**
- **Implemented (v0.98.0), released and published 2026-12-08.** The signed tag `0.98.0` is at `d9cc7c4`. Publish run
  `48021525524` passed; the six crates are on crates.io, and the GitHub Release has its three assets.
- **Accepted 2026-12-06**, every recommendation as written (the RFC's *Approved by*). Built in two stages, reviewed one
  by one (D7).
- Proposed the same day, and revised before the decision, after a second review against the project's principles.

**Whose turn it is:** the architect's, on RFC 155 (a second factor for administrators), for `0.100.0`. **`0.99.0` was
released and published 2026-12-13** (`c2688277`). **Re-scoped 2026-12-12** (`@nabbisen`: *"Yes."*): `0.99.0` ships the finished work. RFC 155 (a second factor
for administrators) and the rest of M5 move to `0.100.0`. The browser smoke job landed 2026-12-11, and `/metrics` on its
own address on 2026-12-12 (`18d1c942`). This RFC is closed. [`0.99.0`'s scope](cycle-and-0.99.0-scope-2026-12-08.md)
is answered (§4, §8).

**Stage 1's [follow-up](0.99.0-stage-1-follow-up-a-real-age-and-a-port-each-2026-12-10.md) landed 2026-12-10**
(`main` at `fb7c62ea`, by fast-forward, first pass; CI `48556353445` on `main`, 29 of 29). It changed tests only:
- 25 store assertions now seed the proof at `t`, act at `t + 7s` and assert `fresh:password:7`, so a constant `0`
  fails;
- each e2e test has its own port, and `every_e2e_port_is_bound_by_at_most_one_test` fails on a repeat.

With it, RFC 156's row 9 holds, and [RFC 156](../../done/156-every-dangerous-administrator-action-asks-for-a-proof.md)
closed ([closure record](../156-every-dangerous-administrator-action-asks-for-a-proof/closure-completed-2026-12-10.md)).

**`0.99.0` stage 1 landed 2026-12-10** (`main` at `a4556799`, by fast-forward, after two fix rounds; CI
`48526425026`, 29 of 29). It delivered:
- B4 on thirteen commands;
- C02, C03 and C10 in one transaction;
- a confirmation screen, with a fresh proof, for a weakening of S03, S04 or S11;
- passkey completion outcomes;
- the step-up catalogue check;
- RFC 156's three closure tests.

Every `door` route is swept with a stale session and a fresh one. The fresh side asserts a recorded step-up age of at
least 7 seconds, so a constant `0` fails. **RFC 156 rows 7 and 11 hold from here.**

**`serde_json` exposure, published 2026-12-08:**
[`serde-json-rustsec-2026-0650-exposure-2026-12-08.md`](serde-json-rustsec-2026-0650-exposure-2026-12-08.md).
`0.98.0`'s Step 0 audit found RUSTSEC-2026-0650 on `main`; `0.97.1` and earlier are affected, and `0.98.0` fixes it.

**Release preparation returned and accepted 2026-12-08** (`d9cc7c4`). Level B on that commit: `CI` `48014824048`, 29 of
29, and `Security audit` `48014829227`, 2 of 2.

**Release preparation dispatched 2026-12-08:**
[`release-0.98.0-preparation-2026-12-08.md`](release-0.98.0-preparation-2026-12-08.md). Besides the version bump, the
CHANGELOG and the upgrade note, it fixes the rehearsal's release notes (§A2), so the rehearsal can run on the prepared
commit. The release also carries `serde_json` 1.0.157 (`c554751`), for RUSTSEC-2026-0650, which the Step 0 audit found
on `main`.

**Closure checked 2026-12-08:** [`closure-assessment-0.98.0-2026-12-08.md`](closure-assessment-0.98.0-2026-12-08.md).
Every §6 condition is held by a test that a named mutation fails. RFC 154 is in `done/`.

**Stage 2 landed 2026-12-08** (`8aaac72`, CI `47841883268`, 29 of 29), after one fix round. A step-up that fails
before the claim now returns the person to the step-up page with a true sentence (`not_completed`), but only when the
request carries the session that started it. Anyone else sees sign-in's response, unchanged. A callback with no
session is refused and audited. The architect re-ran the round's six mutations on `8aaac72`; each fails.

**Stage 2 returned 2026-12-07** (`main` at `d4b6050`, CI `47817870370`, 29 of 29). The architect's review asks for
one fix round, five items:
- a step-up that fails before the claim (a cancel at the provider, or an expired attempt) returns the person to the
  step-up page with a true sentence, only when the request carries the session that started it;
- a callback with no session cookie is refused and audited, as §4's binding row says;
- a test for a returning federated user's sign-in;
- the D5 test asserts what the actions did;
- one CHANGELOG bullet, without the stage narrative.

**Stage 2 dispatched 2026-12-07:**
[`0.98.0-stage-2-federated-accounts-2026-12-07.md`](0.98.0-stage-2-federated-accounts-2026-12-07.md). It covers
the carried-over `parse` guard first, then D4, D5 and the end of stage 1's interim.

The dispatch states D3's rule exactly: a first-factor proof counts only if the account can produce it now. So
`password` stops counting once the account is linked to a provider, and `federated` once it is unlinked. That
narrows D3 as accepted and decides nothing new.

**Stage 1 landed 2026-12-07** (`03693a2`), after one fix round. It was replayed onto `main` from `stage/0.98.0-stage-1`
at `e3efcd8` (branch CI `47722261251`, 29 of 29). The gates take a typed `StepUpTarget`. The step-up page:
- names the action and the reason;
- shows only the proofs the account holds;
- returns to the page it came from, for all seven paths that used to fall back.

**Carried into stage 2, as its first item.** `StepUpTarget::parse` and the round-trip test's list of variants are
both written by hand. A new variant that has its `path()` and `action()` arms, but is missing from `parse()` and from
the list, compiles, passes, and falls back at runtime. That is the defect class stage 1 fixed. Stage 2 adds targets,
so the guard comes first.

**Stage 1 returned 2026-12-07** (`stage/0.98.0-stage-1` at `fad06d8`, CI `47666822345`, 29 of 29). The architect's
review asks for one fix round, eight items:
- return targets that the type system enforces;
- the seven return paths, not five;
- the page offering only the proofs the account has;
- the reason, on the page;
- the CHANGELOG's trade-off;
- the FAQ's false claim;
- the guard's file exemption;
- two missing pieces of mutation evidence.

**A known limit, not this RFC's.** Some gated actions are not Class-A commands, so the HTTP gate is their only check:
`clients_delete` (C06) and signing out other sessions (U19), for example. RFC 102 B-F8 recorded them. The rule
RFC 154 sets applies at that gate. No in-transaction re-check backs it there until those actions become commands.

**Stage 1 dispatched 2026-12-06:**
[`0.98.0-stage-1-local-and-directory-2026-12-06.md`](0.98.0-stage-1-local-and-directory-2026-12-06.md). It covers
local and directory accounts, the step-up page, and the documents. A federated account without a second factor
keeps `0.97.1`'s behaviour until stage 2.
