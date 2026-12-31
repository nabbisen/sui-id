# Roadmap

What is happening now, what comes next, and the rules the plan works under. Each line links to the record that holds
the detail.
- **History:** [`docs/roadmap-history.md`](docs/roadmap-history.md) is this file as it stood on 2026-12-16, unchanged.
- **Releases:** [`CHANGELOG.md`](CHANGELOG.md).
- **RFCs:** [`rfcs/README.md`](rfcs/README.md).

The current tree is **not approved for a production release, a
"security-reviewed" claim, or a v1/rc/beta designation**. Continued
development is approved only for the remediation programme below. New feature
expansion, multi-tenancy (RFC 025), and alternative SQL backends (RFC 009)
remain frozen until every milestone in this programme has passed its exit
gate.

---

## Now, 2026-12-31

- **Released:** `0.101.0`, published 2026-12-27 ([record](rfcs/handoffs/108-client-confirm-screens/0.101.0-released-2026-12-27.md)). Its [scope](rfcs/handoffs/108-client-confirm-screens/cycle-and-0.101.0-scope-2026-12-23.md): every control sui-id offers works, a verified backup restores, and
  one request keeps one ID. It also fixes three defects described in an [exposure note](rfcs/handoffs/097-threat-model/exposure-0.101.0-2026-12-27.md).
- **Next:** `0.102.0`, [scope accepted](rfcs/handoffs/104-audit-event-labels/cycle-and-0.102.0-scope-2026-12-27.md) 2026-12-28. Stage 1 [landed](rfcs/handoffs/104-audit-event-labels/0.102.0-stage-1-accepted-2026-12-29.md) 2026-12-29; [stage 2](rfcs/handoffs/097-threat-model/0.102.0-m5-stage-2-part-5-the-last-three-2026-12-29.md), M5's last three worksheets, was returned 2026-12-29 and accepted 2026-12-30 ([review](rfcs/handoffs/097-threat-model/0.102.0-m5-stage-2-part-5-fix-round-review-2026-12-30.md)). [Stage 3](rfcs/handoffs/097-threat-model/0.102.0-stage-3-two-fixes-2026-12-29.md), two fixes that stage 2 found, with [the language lists](rfcs/handoffs/150-an-administrator-can-edit-a-user/0.102.0-stage-3-language-lists-2026-12-30.md), was returned and accepted 2026-12-30 ([review](rfcs/handoffs/097-threat-model/0.102.0-stage-3-review-2026-12-30.md)). Stage 4, on sign-out, and stage 5, two small fixes, were accepted 2026-12-31. Stages 2 to 5 landed together the same day. The [last stage](rfcs/handoffs/104-audit-event-labels/0.102.0-last-stage-2026-12-31.md) is dispatched: what [RFC 104's closure check](rfcs/handoffs/104-audit-event-labels/closure-check-2026-12-31.md) found, then the release preparation.

What `0.101.0` carried:

| `0.101.0` stage | State |
|---|---|
| **1. [RFC 108](rfcs/done/108-client-confirm-screens.md)**: what is offered, works | landed 2026-12-23 (`152b8e8a`), after [three fix rounds](rfcs/handoffs/108-client-confirm-screens/README.md) |
| **2. [RFC 106](rfcs/done/106-backup-restore-hardening.md)**: a verified backup restores | [landed](rfcs/handoffs/106-backup-restore-hardening/0.101.0-stage-2-accepted-2026-12-24.md) 2026-12-24, after two fix rounds |
| **3. [RFC 109](rfcs/done/109-request-id-span.md)**: one request, one ID | [landed](rfcs/handoffs/109-request-id-span/0.101.0-stage-3-accepted-2026-12-26.md) 2026-12-26 (`6e9f4752`), after one fix round. With it: every sign-in lasts 12 hours, and the "not saved" notice |
| **4. [Closure repairs](rfcs/handoffs/144-legible-to-older-eyes/0.101.0-closure-repairs-2026-12-24.md)**: two dead ends, two measured misses of RFC 144, the tests that missed them, and outdated words | [landed](rfcs/handoffs/144-legible-to-older-eyes/0.101.0-stage-4-accepted-2026-12-26.md) 2026-12-26 (`6d1b76b1`), after one fix round |

What `0.100.0` carried:

| Item | State | Record |
|---|---|---|
| **[RFC 155](rfcs/done/155-every-console-account-holds-a-second-factor.md)**: every administrator and auditor holds a second factor | landed 2026-12-19 (`4a415301`, `a408c80e`), with option C (decided 2026-12-16); released in `0.100.0`; [assessed](rfcs/handoffs/155-every-console-account-holds-a-second-factor/closure-assessment-0.100.0-2026-12-24.md) 2026-12-24, closed 2026-12-26 | [handoff](rfcs/handoffs/155-every-console-account-holds-a-second-factor/README.md) |
| **`CHANGELOG.md`** housekeeping | done 2026-12-16; the archive in tens, 2026-12-20 | [cut plan](rfcs/handoffs/155-every-console-account-holds-a-second-factor/cycle-and-0.100.0-cut-plan-2026-12-16.md) §7, §9 |
| **`ROADMAP.md`** housekeeping | done 2026-12-16: this file | [cut plan](rfcs/handoffs/155-every-console-account-holds-a-second-factor/cycle-and-0.100.0-cut-plan-2026-12-16.md) §3 |
| **The documentation audit** | landed 2026-12-21 (`73557daf`): the operator's guide by task; pages true to the code | [landing](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-documentation-audit-landing-2026-12-21.md) |
| **The authorize language repair**: the consent and choose-account pages follow the person's language, as the sign-in page does (a condition of option C) | landed 2026-12-20 (`c1c61079`) | [option C](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-rfc-155-option-c-2026-12-16.md) §4 |
| **P1: error pages follow the person's language** (RFC 042 §2, never built; found at the authorize check) | landed 2026-12-21 (`f19c1448`), with the full order (B) and one way to set it (G3, G4); RFC 042 amended | [landing](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-error-page-language-landing-2026-12-21.md) |
| **Preparation items**: the mechanism-only *Security* entry for the SMTP session bound; the release check's next/session assertion; the nine unwired metrics; two code comments; `0.90.0` to `0.99.0` move to `docs/changelog/v0.90-v0.99.md` | the metrics, the comment and the release check [landed](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-before-the-preparation-landing-2026-12-21.md) 2026-12-21 (`a7265f27`); the rest [landed](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-preparation-landing-2026-12-22.md) 2026-12-22 (`9e1915c1`) | [cut plan](rfcs/handoffs/155-every-console-account-holds-a-second-factor/cycle-and-0.100.0-cut-plan-2026-12-16.md) §2, §9 |

**Whose turn it is:**
- **The implementation role's:** [fix round 1](rfcs/handoffs/104-audit-event-labels/0.102.0-last-stage-fix-round-1-2026-12-31.md) of `0.102.0`'s last stage: the dashboard card, and four sentences. The rest of the stage is accepted. Stage 1, on [RFC 104](rfcs/accepted/104-audit-event-labels.md), [landed](rfcs/handoffs/104-audit-event-labels/0.102.0-stage-1-accepted-2026-12-29.md) 2026-12-29. RFCs 106, 108 and 109 [closed](rfcs/handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md) 2026-12-27; RFCs 139, 144 and 147 closed with `0.101.0`; [140](rfcs/handoffs/140-application-identity-the-operator-vouches-for/closure-assessment-2026-12-24.md) waits for its second stage.
- **Decided:** P1 joined `0.100.0` on 2026-12-19
  ([dispatch](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-error-page-language-2026-12-19.md)). The setup wizard's first-run steps were decided as C on 2026-12-16
  ([record](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-rfc-155-option-c-2026-12-16.md)).

## Next

Versions are given only to a release whose scope is decided. The order below is the plan's, not a promise.

| Step | What it is | Waiting on | Record |
|---|---|---|---|
| **`0.103.0`: what was decided is what sui-id does** | requirements from accepted RFCs and the specification that a review on 2026-12-30 found missing or different in the code, before anything new. Each one is checked again, and then built, or dropped with the reason written down | `0.102.0`'s release, and the detailed scope, which the architect writes | [RFC 000](rfcs/done/000-rfc-lifecycle-policy.md#every-requirement-names-its-code-and-its-test), the rule that came from it |
| **M5's remainder** | the `browser-application`, `database-writer` and `operator-cli` worksheets, then stage 3 (compositions, failure and rollback) | the worksheets are `0.102.0`'s stage 2, landed 2026-12-31; stage 3 follows in the next cycle | [RFC 097 handoff](rfcs/handoffs/097-threat-model/README.md) |
| **Phase A** | the design work before storage and tenancy are built: A2 (RFC 009 stage 1, re-specified for tenants), A3 (the store-boundary RFC), and A4 (the driver measurement). A1, RFC 025's refresh, is done | A4 part 4, by the architect; then A4's amendment, for the owner | [three-themes plan](rfcs/handoffs/009-sql-backends/three-themes-plan-2026-11-28.md) |
| **Cycle S** | RFC 009 stage 1: the database-neutral store, holding one tenant | Phase A | [three-themes plan](rfcs/handoffs/009-sql-backends/three-themes-plan-2026-11-28.md) §4 |
| **Cycle T** | tenancy's core (RFC 025) | S; its own freeze exception, not yet granted | [three-themes plan](rfcs/handoffs/009-sql-backends/three-themes-plan-2026-11-28.md) §4 |
| **Cycles U and V** | PostgreSQL (RFC 009 stage 3), then the operator's side (stage 4), in one release | T | [three-themes plan](rfcs/handoffs/009-sql-backends/three-themes-plan-2026-11-28.md) §4, §7 |
| **RFC 140 stage 2** | an app's logo, uploaded by an administrator | the feature freeze: it is a new capability, with no exception granted | [assessment](rfcs/handoffs/140-application-identity-the-operator-vouches-for/closure-assessment-2026-12-24.md) |
| **M6** | release-assurance closure and soak entry | M5 | [RFC 099](rfcs/proposed/099-operational-hardening-soak-readiness.md) |
| **M7** | the real-environment soak | M6 | [history](docs/roadmap-history.md), *M7 soak workload and reset rules* |

## The programme

The remediation programme has run since 2026-07-16, from a planning baseline of `v0.76.12`. Its full text, including
the execution order, the dependency rules and the traceability table, is in the
[history](docs/roadmap-history.md), *Active plan*.

### Programme outcomes

The programme is complete only when:

1. the declared MSRV, current-stable, default-feature, and all-feature build
   contracts are explicit and enforced by CI;
2. Class-A mutations and their audit events share one transaction, and the
   coverage gate verifies structure rather than string presence;
3. dynamic client registration validates before use consumption and commits
   token consumption, client creation, and audit atomically;
4. upstream OIDC federation verifies discovery, transport, signatures, and
   required ID-token claims, including a mandatory nonce;
5. the threat model covers every shipped external trust boundary and current
   failure/rollback behaviour;
6. public documentation, RFC state, source layout, and release claims agree;
7. fuzz, packaging, integration, and soak evidence is current and reviewable.


### Milestones

Each milestone closes on its RFC's *Closure prerequisites*.

| Milestone | Governing RFC | State |
|---|---|---|
| M0: plan, governance and design freeze | RFCs 093–099, design only | closed 2026-07-22 |
| M1a: a trustworthy build baseline | [RFC 093](rfcs/done/093-build-toolchain-release-gates.md) | closed 2026-07-30 |
| M1b: documentation and lifecycle gates | RFC 093 | closed 2026-08-03 |
| M2a: transactional security records, the foundation | [RFC 094](rfcs/done/094-transactional-audit-registry.md) | closed 2026-10-03 |
| M2b: the remaining conversions and the authority switch | RFC 094 | closed 2026-11-08 |
| M2c: master-key rotation recovery | [RFC 100](rfcs/done/100-master-key-rotation-recovery.md) | closed 2026-11-25 |
| M3: atomic dynamic registration | [RFC 095](rfcs/done/095-dynamic-client-registration-transaction.md) | closed 2026-10-25 |
| M4-A: federation validation and transport | [RFC 096](rfcs/done/096-upstream-oidc-federation-validation.md) | closed 2026-10-17 |
| M4-B: federation mutation and session integration | RFC 096 | closed 2026-11-23 |
| **M5: the threat model and the documentation** | [RFC 097](rfcs/accepted/097-current-threat-model.md); RFC 098 done | **open**: stage 2 has nine of twelve boundaries analysed; the last three and stage 3 remain |
| **M6: release-assurance closure and soak entry** | [RFC 099](rfcs/proposed/099-operational-hardening-soak-readiness.md) | **open** |
| **M7: the real-environment soak** | none: operational evidence | **open** |

Urgent security fixes, remediation-enabling refactors, dependency/security
maintenance, and repairs required to keep approved gates executable are
controlled exceptions to the feature freeze.

**The operator's experience** runs as a track beside the programme, authorized 2026-11-15. Repairs count under the
exception above, and each missing feature needs its own. Its decisions are in the history, *Milestone schedule*.

## Open RFCs

**Accepted, not yet done:**

| RFC | Title |
|---|---|
| [009](rfcs/accepted/009-sql-backends.md) | Pluggable SQL backends (PostgreSQL, MariaDB/MySQL) |
| [025](rfcs/accepted/025-multi-tenant-expansion.md) | Multi-tenant expansion path |
| [097](rfcs/accepted/097-current-threat-model.md) | Current threat model and security-assurance baseline |
| [104](rfcs/accepted/104-audit-event-labels.md) | Audit event labels shown, and bound to the registered events |
| [119](rfcs/accepted/119-embedding-contract.md) | What a host must promise before sui-id can be embedded in it |
| [140](rfcs/accepted/140-application-identity-the-operator-vouches-for.md) | Application identity the operator vouches for |
| [141](rfcs/accepted/141-publishing-is-a-workflow-not-a-credential.md) | Publishing is a workflow, not a credential |
| [145](rfcs/accepted/145-a-passkey-alone-can-sign-you-in.md) | A passkey alone can sign you in |
| [146](rfcs/accepted/146-totp-step-selection-is-proved.md) | TOTP step selection is proved, not only tested |

**Proposed:**

| RFC | Title |
|---|---|
| [099](rfcs/proposed/099-operational-hardening-soak-readiness.md) | Operational hardening and soak readiness |
| [111](rfcs/proposed/111-rfc-template-reconciliation.md) | Reconcile `rfcs/README.md`'s template with what G11 enforces |
| [113](rfcs/proposed/113-test-file-organization.md) | Test modules live in their own files |
| [114](rfcs/proposed/114-ui-contract-reconciliation.md) | Reconcile `docs/ui-ux-contracts.md` with the code |

### Deferred by decision: recorded and controlled

Opened 2026-12-01, at `@nabbisen`'s instruction on RFC 025's refresh: *"the future plan should be recorded and
controlled."* **A deferred item lives here, not only in the record that deferred it**, so that none is lost between
cycles.

Each row names:
- what was deferred, and on what record;
- **its trigger**: what makes it worth an RFC;
- **its carrier**: the RFC it becomes;
- **its control**: what stops it arriving without that RFC.

Taking an item up is a scheduling decision, recorded where it is taken. Removing a row needs the record that settles it.

| **A web console for the deployment** (creating, suspending and removing tenants; a deployment administrator; assuming a tenant) | RFC 025's refresh, question 2, 2026-12-01: tenants are managed from the command line only in cycle T | operators need tenant lifecycle on the web, or manage more tenants than the command line serves | its own RFC: the deployment administrator's authority, the assumption flow (the original's P4), and open question 6 | **T lists the deployment-level routes in a contract file, and a test fails on any route that is neither per tenant nor listed.** A deployment console cannot be added without changing that contract, in review |
| **A tenant's own host name** (browser-level separation; a customer's own domain) | RFC 025 §R4, decided 2026-12-01: tenants by path by default | an operator needs tenants kept apart by the browser (separate saved passwords and passkeys), or a customer's own domain | its own RFC | it sits **beside** the main host name, never beneath it. Until it exists, every tenant is a path under `/tenants/`, and the server's binding (R6) is the isolation |
| **Per-tenant master keys; a key hierarchy** | [master key: threats and lifecycle](rfcs/handoffs/025-multi-tenant-expansion/master-key-threats-and-lifecycle-2026-12-01.md), §5 | rotation too long with sui-id stopped; a tenant that must be erasable from backups, movable, or must hold its own key | its own RFC, after RFC 100 | **T records, in every sealed value, the key and the format that sealed it**, so the hierarchy needs no big-bang reseal. Tenants are never called isolated at rest while the key is shared (R4) |
| **More than one sui-id process on one database** | RFC 009 §7.1; the three-themes plan, §6 | a deployment that needs a second process | RFC 009's PostgreSQL stages (U) | U's instance lease refuses a second process, naming the reason |
| **The embeddable module** | the three-themes plan, *The series* | a scheduling decision | its own RFC, after V | contract V2's entry conditions (RFC 119's host setup design, §14) |
| **Registration metadata: `require_auth_time`, `default_max_age`** | `0.97.0`'s scope audit, F7, withdrawn 2026-12-01 (`@nabbisen`: *"Yes. Agreed."*) | a relying party asks, or the registration contract is next revisited | a registration RFC | RFC 095's refused-member list: a member leaves it only through an RFC |
| **What a sign-in name is**: its case, characters, length, and how local, federated and directory names coexist | [sign-in names: the requirement and the current state](rfcs/handoffs/150-an-administrator-can-edit-a-user/sign-in-names-requirement-and-current-state-2026-12-01.md), §3 | a scheduling decision | its own RFC | `0.97.0`'s rename stage builds one comparison, shared by sign-in, uniqueness and reservation, so any later rule changes all three at once |
| **`chrono` is unmaintained** (RUSTSEC-2026-0543) | `0.98.0`'s Step 0 audit, 2026-12-08: an allowed warning, not a denial | before it becomes a denial, or a vulnerability is filed against it | a replacement, chosen by measuring `chrono`'s uses in `crates/` (`audit.yml`'s comment now names it too, and says it is a direct dependency with a tracked replacement, not a build-time crate nobody can remove -- RFC 104 stage 1 small truth, 2026-12-28) | `cargo audit` reports it on every run; the advisory lane denies only vulnerabilities, unsound and yanked crates |
| **Telling a renamed person their new name, by email** | `0.97.0`'s scope audit, F3 | RFC 101 has shipped, so a verified address exists to send to | an amendment to RFC 150, or its own RFC | until then, the rename's confirmation tells the administrator to tell the person |
| **A verification prompt inside the sign-in flow** | `0.97.0`'s scope, F5 | after `0.97.0`, on how many people have verified | its own RFC | RFC 152's `prompt=none` rule: no page appears under it |
| **A directory user's `email_verified`** | `0.97.0`'s scope, §5 | a relying party needs directory users' addresses verified | an RFC 101 follow-up | it is `false`, as RFC 101 D1 requires |

**Closed or scheduled, so no longer listed here** (each row as it stood is in the [history](docs/roadmap-history.md)):
- *A second factor for federated users*: shipped in `0.98.0`;
- *Step-up for an account without a second factor*: shipped in `0.98.0`;
- *A rehearsal cannot render release notes on a release-prep branch*: closed in `0.98.0`;
- *A browser smoke job in CI*: G25, landed 2026-12-11 for `0.99.0`;
- *A second factor required for administrators*: RFC 155, shipped in `0.100.0`;
- *Ten published metrics are never updated*: all wired, shipped in `0.100.0` ([landing](rfcs/handoffs/155-every-console-account-holds-a-second-factor/0.100.0-before-the-preparation-landing-2026-12-21.md)).

## Rules the plan works under

### Where work is recorded

Not every piece of project work needs a *feature* RFC, but every piece of it
needs a decision record and a handoff, and both live in one place.
**Owner ruling, 2026-09-22: implementation handoffs live under
`rfcs/handoffs/`, now and in future.** RFC 000 requires every
`rfcs/handoffs/NNN-slug/` to correspond to an existing RFC number, and leaves
to each project what an RFC may cover — so operational and repair work gets an
RFC here on the same terms as a feature.


### No dated windows

`@nabbisen`, 2026-10-02: *"Why do you try to manage date window? It is useless in this project."* Work is gated on his
decisions and on prerequisites being met, never on elapsed time. The measurement behind this ruling is in the history.

### Release cycles

Proposed by the architect and authorized by `@nabbisen` on 2026-09-22, in his
word: "Authorized." Windows are planning aids under the 2026-07-16 rule: a
failed gate moves the window, and scope or evidence is never cut to hold a
date. The release treatment of each item follows the 2026-08-26 surface test.

### Risk register

Required format: description, likelihood, impact, detection, mitigation,
residual risk, decision owner. **Decision owner `@nabbisen` means the risk
cannot be closed by the architect alone.**

**Deployment status, confirmed by `@nabbisen` on 2026-08-18: sui-id is not in
production use, and no deployment by any third party is known.** This is a
material input to every impact rating below and to how the open security defects
should be described.

It means the unfixed defects — the federation ID-token signature bypass above all —
have **no known exposed users**. They are real defects in published code, not an
active compromise. The correct phrasing is "no known deployment", not "no
consequence": the repository is public and carries more than 150 signed release tags, so it
is distributed even though the owner runs nothing.

The practical effect is that **waiting for a properly independent reviewer costs
little**. Schedule pressure must not be used as an argument for accepting a
weaker review. If the deployment status changes, this paragraph must change with
it, and the impact ratings below should be re-read.

| ID | Risk | Likelihood | Impact | Detection | Mitigation | Residual | Owner |
|---|---|---|---|---|---|---|---|
| R1 | Review independence: authoring, implementation and review concentrate in few roles | Certain (structural) | High — the readiness claim rests on it | Review documents state which role reviewed and what it checked | Role-based routing per RFC 000: design reviewed by the implementation role, implementation by the specifying role, rules and scope decided by the owner; vendor is not a criterion | Design judgments no role but the author can assess, carried explicitly by the owner — RFC 094 `ReadConn` sufficiency, RFC 096 B1/B2, and, added 2026-10-01 under RFC 128 D4b, **RFC 124's security review**, **RFC 128's own**, **RFC 130's** and **RFC 132's**, each performed by the architect who authored them because no other role can, and each recorded as the author's judgement rather than as a completed independent review (RFC 130's returned two required changes against its own author's RFC, D7 and D8) | `@nabbisen` |
| R2 | Audit hash chain is unkeyed and unanchored — tamper-evident only within its trust boundary | Certain (by design) | High if misrepresented; low if stated | Documentation review | RFC 094 corrects the claims; RFC 125 corrected verification itself, which previously did not check chain linkage or `seq` continuity and so did not deliver tamper-evidence even within that boundary; no external anchor is introduced | Accepted permanently for this programme; revisit on a non-repudiation requirement or an untrusted-DB-writer deployment | `@nabbisen` |
| R3 | Source-size debt: **52** files over 500 lines (**re-measured 2026-10-07**, after RFC 137; was 54 on 2026-10-05 and 28 on 2026-09-16). Split: **28 production, 24 test**. Largest production: `commands.rs` 3046, `registry.rs` 1143, `repos/users.rs` 1047, `handlers.rs` 1003, `strings.rs` 979 | Certain (measured) | Medium — raises review cost and change-collision risk | `git ls-files '*.rs' \| xargs wc -l \| awk '$2 != "total" && $1 > 500' \| wc -l` | No new file over 500 ELOC; split-when-touched-if-it-helps; **M5 revisit** | **The "no new file over 500" mitigation was breached and the breach is recorded, not waived:** `runtime/resolver.rs` landed 2026-10-03 at 918 lines under RFC 134 D2 — 628 non-test, 119 of them comments, the bulk being the vendored IANA prefix table the RFC deliberately required to be vendored **with a citation per row**. The architect dispatched it without checking this rule. **The 096-A intersection recorded here on 2026-10-05 is now cleared:** the preparatory `federation.rs` split landed in `2f07862` and was reviewed (`.git-exclude/reviewed/rfc-096-a-prerequisite-federation-split-2026-10-05.md`); `federation.rs` is **771** lines, and 096-A is under way — stage 1 landed in `9baf106`, stage 2 is dispatched. **RFC 137 moved the number in R3's favour rather than against it:** relocating test modules out of production files cut `resolver.rs` from 918 to **632** production lines, `registry.rs` to 1143 and `repos/users.rs` to 1047, and took the whole count from 54 to 52 while *raising* the test-file share from 23 to 24. The debt that remains is production code, which is what R3 was always about | `@nabbisen` at M5 |
| R4 | MSRV 1.95 leaves **four** releases of headroom below current stable (**1.99.0, re-measured 2026-10-01**; was three against 1.98.1 on 2026-09-16) | Certain (measured) | Medium — operators need `rustup`, not distro Rust | Toolchain bisect (done) | README states the `rustup` expectation | Narrow support window accepted when the floor was approved | `@nabbisen` |
| R5 | **No hosted CI run has ever occurred.** All gate evidence to date is local | **Retired 2026-07-29** | — | — | First hosted run executed on `1e59e3d` | Superseded by R9 | — |
| R9 | A3.2's self-test harness passed vacuously in CI: `ci-gate.sh`'s HEAD/`GITHUB_SHA` assertion fired inside staged fixture repos | **Closed 2026-07-30** | — | First hosted run `1e59e3d`; caught at the first `expect_gate_passes` | `GITHUB_SHA` bound per staged fixture, and `expect_gate_fails` now requires `exit_status=` present and no `::error::ci-gate` | None — verified green hosted on `474d0f2`, 38 assertions, 0 precondition errors | closed |
| R6 | `[gates]` ↔ RFC 093 matrix correspondence is unenforced until A3.4 lands | **A3.4 landed** — `923d682`, 2026-07-29 | Medium — dispatcher could drift from the RFC undetected | Manual comparison only (done once, 2026-07-28) | A3.4 `check-gate-inputs.sh` condition 7 | Guarded by condition 7 since `923d682` | architect (tracked) |
| R7 | Pre-RFC-094 dynamic registrations are indistinguishable from admin-created clients | Certain (historical) | Medium — provenance cannot be proven | RFC 095 migration report | **DISCHARGED 2026-10-25, and not by a report of zero.** The disposition set is empty *by precondition*: the only production path to a dynamic registration required a `client_registration_token` at every one of the nine commits in the ambiguity window (`48946f6`–`930513b`), no open-registration knob has ever existed, there is no second writer of `RegistrationSource::Dynamic`, and no such token was ever minted on a surviving database. No step infers absence from a missing audit row, which is what the "zero candidates" prohibition forbids. Bounded to deployments `@nabbisen` controls; third-party operators are addressed by `docs/src/guides/upgrade.md`. Evidence: `rfcs/handoffs/095-dynamic-client-registration/m3-closure-assessment-2026-10-25.md` | Permanent data scar; requires manual adjudication | `@nabbisen` at M3 |
| R8 | Two-lane execution raises review load on a single reviewer | Likely once Lane B starts | Medium — review becomes the bottleneck, not implementation | Review turnaround time | Owner confirmed increased review capacity 2026-07-28 | Unproven until both lanes run concurrently | `@nabbisen` |
| R10 | Gate Matrix lane registry is single-source: `check-gate-inputs.sh` validates every lane against RFC 093's table alone, so a lane owned by any other RFC cannot be registered without amending RFC 093 | Certain (structural; reached now by RFC 094) | Medium — the mechanism built to guarantee registration starts discouraging it, and a closed RFC's implementation would change without that RFC being re-reviewed | `check-gate-inputs.sh` condition 7 fails on any `[gates]` key absent from RFC 093's table | RFC 094 delivers multi-source lane ownership: each lane validated against its owning RFC's table, every lane required to have exactly one owner | Between RFC 093 closure and that delivery there is no registered way to add a lane, so out-of-band is the only path. Revisit trigger: the next RFC needing a lane, or RFC 094 Stage 2, whichever is first | `@nabbisen` **Landed `153db49`, 2026-09-12** — [`r10-lane-registry.md`](rfcs/handoffs/094-transactional-audit/r10-lane-registry.md); R10-b landed `73df7ee`. **Closed** — a lane owned by any RFC can now be registered against that RFC's own table. |
| R11 | Login-path error propagation is asymmetric: since the U22 conversion (`251629a`) a wrong password for a **known** user propagates a database failure, while unknown-user / disabled / already-locked still swallow it and return 401 | Low likelihood (needs the attacker to induce DB failure at will); certain to exist while the asymmetry does | Medium — a username-enumeration oracle on a live unauthenticated endpoint, observable only during a database failure | Code review; `authn::session.rs:59` helper is `let _ = audit::append(...)` at lines 132/140/156 vs `?` on the converted branch | **Ruled (a), 2026-09-16:** one uniform response. *Corrected the same day on re-reading the code:* `login_post` already maps every login error to the same 401, so the oracle described here is not observable over HTTP. The real residual is different — the error is discarded unlogged, and an audit-write failure silently stops lockout counting while correct-password sign-in still succeeds. Part 1 (measure, log, lock the uniform response with tests) **landed `e39e18b`**; **R11 is closed 2026-09-22:** RFC 102 is Implemented, so a sign-in that cannot be audited does not happen, and the discarded error is logged. Part 2 **ruled 2026-09-16: fail closed** — a sign-in that cannot be audited does not succeed — carried by a new RFC rather than an in-place amendment of RFCs 094/096 (owner, option (b)): [RFC 102](rfcs/done/102-authentication-fails-closed-without-audit.md), **Implemented, closed 2026-09-22.** Every sign-in and step-up path commits its audit event in the same transaction, or does not happen. [`r11-login-failure-accounting.md`](rfcs/handoffs/094-transactional-audit/r11-login-failure-accounting.md) | Will not resolve itself — the three sibling paths are pure deny-and-audit with no mutation, so they stay best-effort by design and the divergence is structural, not transitional | `@nabbisen` |
| R12 | A transitive build dependency triggers a Rust future-incompatibility lint: `proc-macro-error2 v2.0.1` re-exports the private `proc_macro` crate (`E0365`), which *"will become a hard error in a future release"*. It arrives via `leptos 0.8.20` → `leptos_macro`, `reactive_stores_macro` and `syn_derive`, so it is not sui-id's code to fix | Certain (measured 2026-10-01 during the 0.79.0 publish) | Medium — a future `stable` upgrade fails the build until Leptos updates, and G05–G08 run on `stable`, so the break would land in CI rather than at a chosen moment | `cargo report future-incompatibilities` during `cargo publish`; **it does not fail any gate today**, which is why it went unnoticed until a publish surfaced it | Watch Leptos releases for a `proc-macro-error2` bump; `[patch]` is available if the Rust change lands first | Accepted: no sui-id change can resolve it, and pinning `stable` is not this project's practice. **Not a release blocker — 0.79.0 published with it** | `@nabbisen` |
| R13 | **A `+stable` gate is not locally reproducible.** `scripts/ci-gate.sh` runs each gate's exact command, which was the fix for the G08 incident — but `+stable` resolves to whatever `rustup` has locally, while CI resolves it fresh. On 2026-10-01 local stable was 1.98.1 and CI's was 1.99.0, and a lint that exists only in 1.99 turned `main` red on `579d27e` **after both the dev team and the architect ran G07/G07b locally and passed** | Certain (measured: it happened) | Medium — a red `main` arriving from a toolchain release rather than from a change, and a false sense that a local matrix run is equivalent to CI | Only CI. No local run detects it, by construction | **A local pass on a `+stable` lane is evidence only for the resolved local version, and a claim about one states that version.** RFC 131 D2 already makes CI on the exact commit the authority for Level B, which is the structural answer; keeping local stable current narrows the window but cannot close it | Accepted: `stable` is a moving target by design and pinning it would defeat the lane's purpose. The residual is that `stable` lanes can only be *confirmed* by CI | `@nabbisen` |

R4 re-measured on 2026-12-30: current stable is 1.101.0, so the headroom is six releases.


### Standing programme risks — detail for R1–R3

The register above is the index. This section holds the reasoning, the owner
rulings, and the revisit triggers for the three risks that are **not owned by
any RFC** and would otherwise be lost. `S1`/`S2`/`S3` below correspond to
`R1`/`R2`/`R3`. None blocks M1a.

#### S1 — Review independence, and how the rule about it was made

`codex-project-architect`, `codex-developer`, and
`codex-independent-architecture-security-reviewer` are agent identities from one
vendor, with `@nabbisen` as sole human owner and approver. RFC metadata labels
reviews "independent", and RFC 093's integrity contract requires an identifiable
independent reviewer for Accepted security-sensitive RFCs. The underlying risk is
real: for a product whose entire value is trust, a change authored, implemented
and approved by one party has had no review at all.

**Correction, 2026-08-26 — this entry was previously wrong about its own
provenance.** The version written on 2026-07-30 in `1e59e3d` recorded a two-tier
scheme — role independence everywhere, vendor independence required for RFCs 094,
096, 097 and M6 closure — and attributed it to an "Owner ruling, 2026-07-28".

That attribution cannot be evidenced. Every statement in this repository that the
owner made that ruling traces to documents written by the architect role that
proposed it: this section, the four RFC header clauses (all introduced in
`1e59e3d`), and `role-framework-alignment-assessment-2026-07-29.md`, which asserts
the ruling was "escalated and decided by you, not assumed" on no evidence beyond
its own author's word. The 2026-07-28 conversation is not available, so this is
not proof the owner never said it — but the owner does not recall it, and the
rule blocked seven RFCs and the milestones behind them for four weeks.

Two failures, recorded so they are not repeated:

1. **The architect legislated.** Rules, scope and schedule are proposed by the
   architect and decided by the owner. Recording a proposal as an owner ruling
   removes the owner's decision without their knowledge.
2. **Independence was defined as an identity, not a role.** Vendor is not a
   property that makes a review good. The reviews that actually found defects in
   this programme found them by checking claims against artifacts and executing
   evidence — a function of the reviewing role doing its job, not of which vendor
   performed it.

**Owner decision, 2026-08-26.** Review is not skipped. Independence means role
independence, defined and routed in RFC 000: a design is reviewed by the role
that must build against it; an implementation by the role that specified it;
rules, scope and schedule are proposed by the architect and decided by the owner.
Vendor is not a criterion — a reviewer sharing the author's vendor is valid, and
the author is not, whatever their vendor.

Where no role other than the author can perform a review, the gap is recorded as
unreviewed design judgment and the owner rules on it with the gap in view. It is
never labelled as a completed independent review; that misrecording is the defect
this section exists to prevent.

A second capable reviewer outside the authoring party remains valuable for hard
technical claims the implementation role cannot adjudicate, and is used when one
is available. It is not a precondition, and no work waits on it.

**Residual.** Design judgments only the author can currently assess are carried
explicitly by `@nabbisen` rather than by a reviewer who does not exist. RFC 094's
`ReadConn` sufficiency question and RFC 096's B1/B2 split inference are the two
live examples; both are named in their RFCs and in the amendment review request.

**Where this rule lives, from 2026-09-22.** In [RFC 000](rfcs/done/000-rfc-lifecycle-policy.md)
and in this section — nowhere else. Eleven RFCs (093–103) each carried a
`**Independent security and closure reviewer.**` header field restating the rule
in their own words, three of them routing it differently, two citing the
disposed RFC 018 as its authority, and all of them asserting a bar that RFC 000
does not contain: "the reviewer must not have authored, implemented, or
previously approved this RFC". None of those clauses was an owner decision. All
were removed on 2026-09-22, and no RFC states an independence rule again; RFC 000
is untouched by the removal. The two dated records that were embedded inside
those clauses are preserved here:

- **2026-08-27, RFC 093.** Its reviewer field had designated
  `codex-independent-architecture-security-reviewer` (OpenAI Codex) under the
  vendor-independence rule withdrawn on 2026-08-26. The completed 2026-07-17
  design review is unaffected and stands as a record of what happened.
- **2026-09-09, recorded in RFC 098 at its acceptance.** That RFC's clause
  states: "`@nabbisen` ruled on 2026-09-09 that the implementation role is not a
  reviewer", and that RFCs 094–096, reviewed by that role, "stand as performed
  and are not reopened."

  **This is recorded, not resolved.** It reads against the owner decision of
  2026-08-26 above, which routes a design to the role that must build against it
  — the implementation role. The two cannot both govern. The practice since has
  followed 2026-08-26: RFC 102's and RFC 103's design reviews were performed by
  the implementation role on 2026-09-16 and 2026-09-17, after the date of the
  ruling RFC 098 records. Like the withdrawn 2026-07-28 attribution above, the
  2026-09-09 ruling reaches this repository only through a document written by
  the architect role, so it is set down here as an open question for
  `@nabbisen` rather than applied. Until it is settled, 2026-08-26 governs,
  because it is the one recorded as a decision in this section.

  **It is settled:** §S1a and §S1c below, 2026-10-01.

#### S1a — The workflow, ruled by `@nabbisen` on 2026-10-01

His words: *"You make design. I accept it. Then you make handoff. Dev team
implements."* And: *"I will ask some external architect to help us as a temporary
act of exception if necessary."*

| Step | Role |
|---|---|
| Design | The architect |
| Acceptance | `@nabbisen` |
| Handoff | The architect |
| Implementation | The dev team |
| Design review | **`@nabbisen`, or an external architect he engages. Not the dev team.** |

#### S1c — Self-review, ruled by `@nabbisen` on 2026-10-01

Asked whether an author may review their own RFC — the question RFC 128 D4 was
blocked on — his words: *"Generally prohibitted. Review request flow = Dev team
-> Architect -> Owner. However, self-review is not necessarily forbidden
completely; Owner sometimes asks architect to review some part(s) of specific
design etc. beforehand."*

So it is a **prohibition with an owner-invoked exception**, not a ban and not a
permission:

| | |
|---|---|
| The normal route | Dev team → Architect → Owner |
| Self-review by default | **Prohibited** |
| Self-review when the owner asks for it | Permitted, and the record must say he asked |

**What this does not change.** G11 condition 9 keeps accepting a self-review
record, and the three acceptance tests added under RFC 128 D1/D3 stay as written.
They must: because owner-requested self-review is legitimate, a gate that rejected
every self-review would reject work this ruling permits. The ruling is enforced by
the record being honest about who reviewed and on whose request — RFC 127's
principle — not by the gate guessing. The tests' comment should now cite this
ruling instead of describing the question as open.

**What this does change.** The fifteen RFC headers recording a design review by
the implementation role (094, 095, 096, 110, 112, 115, 116, 117, 118, 120, 121,
122, 123, 125, 126) record a review by a role this ruling and S1a both place
outside design review. Correcting them is the deferred re-review, not a wording
pass — see RFC 128 D4.

**The architect's self-reviews to date**, each to be confirmed against this ruling
rather than assumed compliant: RFC 124 (`@nabbisen` assigned it, 2026-10-01),
RFC 128 (carried under R1's residual), RFC 130 (carried under R1's residual, but
**not individually asked for** — the architect reviewed it on his own initiative
and records that here rather than claiming the exception).

#### S1d — Disclosure for the 0.79.0 flaw classes, ruled by `@nabbisen` on 2026-10-01

Asked whether the two flaw classes fixed in 0.79.0 warranted a GitHub security
advisory now that a fixed release exists, his words: *"I don't think it is
necessary. Just record's existing in RFC(s) may be satisfying ?"*

**Ruled: no advisory.** Recorded with the architect's one reservation, so the
trade is visible rather than implied:

| Record | Who it reaches |
|---|---|
| RFCs 120 and 125 | Us. Internal design record; not where an operator looks |
| `CHANGELOG.md` 0.79.0 | **Users who read it** — states both classes, names the affected versions, says what to do |
| A GHSA advisory | Users who do **not** look, via `cargo audit` |

**His basis, stated 2026-10-01:** *"the app has never been used in production."*
That is the reason, and it is the right one — an advisory warns deployments, and
there are none to warn. The architect's framing of it as a trade "for a project of
this size" was weaker than his own reasoning and is corrected here.

Measured against crates.io the same day, and consistent with it: 2,075 downloads
in total but **11–29 per version** (0.77.0: 11; 0.76.9: 29) across roughly eighty
versions — the shape of CI, mirrors and curiosity, not of operators running it.

The architect's one remaining reservation, recorded because it is what would
change the answer: the third row is the only record that reaches someone
automatically, and this project runs `cargo audit` itself
(`.github/workflows/audit.yml`), so it already relies on that channel for *other*
people's crates. A published crate can also be installed without the maintainer
knowing, so "no production use" is a well-founded judgement rather than an
observable fact. **If a production deployment is ever known of, this ruling should
be revisited rather than inherited.**

**The RFCs are not the user-facing record and should not be relied on as one** —
`CHANGELOG.md` is, and it carries the disclosure. **Consequence to settle:**
`.github/SECURITY.md` currently promises a reporter *"credit in the changelog and
security advisory"*. Under this ruling the second half is not what the project
does, so that sentence is a promise the project does not keep — the architect's
proposed correction is in the 2026-10-01 governance-files audit and awaits
`@nabbisen`.

**The roles that exist.** Recorded here because twelve requirements across
`ROADMAP.md` and RFCs 094–096 named a role that did not, and survived three
months. `@nabbisen`, 2026-10-01, on whether a gate should check this: *"I don't
think it is a kind of what to be verified at regular release security gates. It
is about something fundamental about team or organization."* He is right — it is a
fact about the team, not a property of a release artefact, so it lives here and is
read by a person writing a requirement.

| Role | Who | May review a design? |
|---|---|---|
| Owner and approver | `@nabbisen` | **Yes** |
| Architect | high-capability model | **Generally no — self-review is prohibited** (S1c). Permitted only where the owner asks for it, including the standing R1 residual |
| Implementation | mid-capability model | **No** |
| External architect | **nobody, unless engaged** | Yes, when engaged — RFC 129 D2 |

**A requirement naming any other reviewing role is unsatisfiable.** That is the
check, and it is a reading check, not a gate.

**What this ends.** The dev team is not sent designs to review. Measured
2026-10-01, it had reviewed the architect's design **fifteen times** — RFCs 094,
095, 096, 102, 103, 110, 112, 115, 116, 117, 118, 121, 122, 123, 126 — eleven of
them dispatched by the current architect in the two weeks to that date, four
predating him. He identified this as *"serious bad directioning made by the
ex-architect"*, and the label those fifteen headers carry is corrected under
RFC 128 D4.

**What it does not end.** The dev team escalates and shares what it finds while
implementing, which is where every valuable finding actually came from: the
consent-flow bypass, the audit chain that never verified linkage, the six-rung
timing ladder, the unprotected `/oauth2/register` surface. **None of those
required a judgement about whether a design was right** — each was a measurement
or an enumeration. The architect continues to ask for measurement, enumeration
and feasibility, and stops asking for verdicts on design.

**And where no reviewer exists**, the judgement is carried by `@nabbisen` under
R1's residual rather than labelled a completed independent review — the mechanism
that already existed and already held two entries before this ruling.

#### S1b — The agents' credential, and the routing rule it reviews under

Two findings of 2026-09-24, recorded together because they are the same
weakness seen from two sides: **nothing in this repository can be trusted
further than the credential that writes it.**

**The credential.** Measured by RFC 117's design review and re-verified by the
architect: the token the agents hold carries `repo` and `workflow` scope and
**`admin: true`** on a personal-account repository with **no branch protection
and no `CODEOWNERS`**. An agent can therefore remove protection, rewrite a
workflow, and sign as the owner. This is not specific to RFC 117 — **it applies
to every gate in the programme, G01 through G16.** What RFC 117 did was claim
more than the others, and its text has been corrected.

**Re-measured 2026-09-26, and two things recorded above were wrong.**

- **`admin: true` is the repository permission, not a token scope.** Measured:
  the credential's scopes are `gist`, `read:org`, `repo`, `workflow`, and
  `repos/nabbisen/sui-id` reports `{"admin": true, "maintain": true, …}`
  **because `repo` scope on a repository its owner owns carries
  administration.** So item 1 below, "loses `admin`", **is not actionable as
  written**: a classic token has no `admin` scope to drop, and `repo` cannot be
  narrowed. The actionable form is a **fine-grained** personal access token
  scoped to this repository, with **Administration: no access** and
  **Workflows: no access**, and Contents write. The weakness is exactly as
  recorded; the remedy was misdescribed.
- **Branch protection on its own does not close it.** A credential with
  administration can edit or delete the protection rule, so protecting `main`
  while the same token can unprotect it is a control that does not control —
  the pattern item 3 already names, one level up. **The token change is the
  load-bearing one; protection and `CODEOWNERS` only mean something after it.**
- **The cost of dropping `workflow` is higher than measured.** Nine commits
  touched `.github/workflows/` in the three weeks to 2026-09-24; in the three
  weeks to **2026-09-26 it is 16**, because RFC 116 made `ci.yml` generated and
  added lanes. Nearer one every day and a half than every other day. Each is
  still a lane change worth a glance, and `ci.yml` is **generated**, so what
  `@nabbisen` would be applying is a regenerated file, not hand-edited YAML.
- **`ci/` is `contracts/` since 2026-09-25** (RFC 116 stage 7). Item 2 below is
  read with that substitution. This section is a `[[record]]` for G18, so the
  gate did not catch the stale path — the exemption is right and this is its
  price, paid here by hand.

**What it costs the architect, stated so the decision is not made blind.**
Dropping `workflow` means a lane change waits for `@nabbisen`. Adding
`CODEOWNERS` with required review on top means the agents **stop pushing to
`main`** and open pull requests he merges, which replaces the standing
commit-and-push authorization for anything the rule covers. That is a real
change in how this programme runs, and it is the reason to decide the token
first and the review requirement separately.

**Decided 2026-09-24, on the architect's recommendation:**

1. The agents' credential loses `admin` and `workflow`. Measured cost: nine
   commits touched `.github/workflows/` in the three weeks to 2026-09-24, so
   `@nabbisen` is in the loop about every other day, and each of those is a
   lane change worth a glance.
2. `CODEOWNERS` covers **`ci/` and `.github/workflows/`** — the verifier's
   *roots of trust* — and **not `scripts/`**. The first recommendation said
   `CODEOWNERS` was too expensive at "39 commits in three weeks"; that number
   was `ci/` and `scripts/` together and was the wrong thing to measure.
   Separately: `rfc-policy.toml` 0, `ui-invariants.toml` 0, `doc-authority.toml`
   2, `gate-inputs.toml` 7, `scripts/` 17. A weakened *script* is visible as
   code in review; a quietly edited *policy or baseline* is one data line. The
   leverage is in the data, and the data barely moves.
3. Neither takes effect until `@nabbisen` configures them: the token is his to
   reissue and branch protection is his to set. A `CODEOWNERS` file without
   protection enforcing it would be a control that does not control, which is
   the pattern this section exists to record.

**The routing rule — withdrawn by the architect, 2026-09-26.**

`@nabbisen` asked whether RFC 000 had not worked properly. Measured against
[RFC 000](rfcs/done/000-rfc-lifecycle-policy.md) rather than argued: **it
worked.** It already requires, for a security-sensitive RFC, a **named**
independent design reviewer and an `independent design-review
identity/reference` in the header, states that **the implementer cannot be the
sole approver** of a security-sensitive design or its closure evidence, and
makes `proposed/` **implementation-prohibited** with Accepted the only
implementation-eligible state.

**Every failure this programme has had was a breach of RFC 000, not a gap in
it:**

- **RFC 105 shipped with no independent design review** because the architect
  dispatched it for implementation **while it was Proposed**. RFC 000 prohibits
  that in as many words.
- The **eleven per-RFC reviewer-independence clauses** the architect wrote, and
  `@nabbisen` had removed, were restatements of a requirement RFC 000 already
  made — which is what "spoiling RFC 000" meant.
- **G11's refusal of RFC 119's move to `accepted/`** on 2026-09-26 was RFC 000's
  own header requirement, enforced mechanically for the first time.

What RFC 000 deliberately does **not** do — it is a portable lifecycle policy —
is say *which role* reviews what. It requires independence and a name, not a
routing table. **The practice this programme already follows satisfies it**: the
implementation role reviews designs, which RFC 000 permits, and `@nabbisen`
approves, so the implementer is never the sole approver.

So the proposed rule was **three restatements and a scheduling note**, and its
fourth clause — that where no role but the author can review something, the gap
is recorded as unreviewed judgment rather than labelled a completed independent
review — is RFC 000's "named independent design reviewer" read honestly: if one
cannot be named, there is not one. **The architect withdraws it.** Nothing is
lost, and `@nabbisen` may reinstate it if he disagrees.

**What is actually missing is a gate, not a rule.** G11 checks numbering,
folder/status agreement, the index, links, that a header does not legislate
(invariant 14), that no header cites an archived RFC (15), and the design-review
field. **Nothing checks that an implementation package was not dispatched
against a Proposed RFC** — the precise failure that produced RFC 105. That is
the recommendation that replaces the routing rule, and it is an ordinary gate
proposal, not governance text: the architect will bring it with a measured cost
rather than adding it here.

The 2026-08-26 routing text above stays labelled **unverifiable history** under
RFC 117 D6, alongside the other pre-adoption attributions. Nothing is built on
it now.

#### S2 — The audit hash chain has no external anchor, permanently for this programme

RFC 094 corrects the *claims* about the chain but explicitly introduces no
external anchoring or notarization service. The chain is therefore
tamper-evident **within its trust boundary only**: a writer with database
access who knows the public algorithm can rewrite the **current newest row**
with no trace at all — nothing yet points to its hash, which is inherent to
any forward hash chain, not a gap this programme can close — and a tail-only
verifier cannot detect an altered row entirely outside the window it was given
(older than that window's boundary). Any other row's tamper now requires also
fixing up its immediate successor's linkage to match, which verification
checks, including one row past its own window's edge, so it does not merely
assume that edge (RFC 125).

**A residual the architect demonstrated on 2026-09-30 against the RFC 125 fix
itself is closed the same day, by RFC 125 stage 2:** verification skips a row
whose `hash` column is empty, reading it as a pre-v0.17.0 legacy row, so
blanking a hashed row's `hash` and relinking its successor removed that row
from verification in **two** writes and raised only `legacy_unhashed`, which no
surface displayed. Measured:
`ChainVerifyReport { checked: 2, broken_at_seq: None, legacy_unhashed: 1 }`.
Stage 2's rule — legacy rows form a contiguous prefix, so a row with an empty
`hash` after a hashed row has already been seen is a break — closes it: "intact"
now covers a row whose `hash` is empty exactly as it does any other.

This is a deliberate scope decision, not an oversight. It becomes a defect only
if documentation implies otherwise — which RFC 098 must check and RFC 097 must
carry as residual risk with a named accepter.

**Revisit if** a compliance requirement demands non-repudiation, or a deployment
model appears in which the database writer is not already fully trusted. Either
would need its own RFC; neither is in this programme.

#### S3 — Source-size debt is deferred without a trigger

**26 files exceed 500 physical lines**, unchanged since 2026-07-16. The project
rule strongly recommends splitting above 500 ELOC. Several are legitimately large
translation tables (`sui-id-i18n` locale and string files, 890–910 lines), but the
rest are load-bearing security and handler modules: `handlers/oidc.rs` (886),
`oidc/authorize.rs` (817), `cli.rs` (787), `handlers/federation.rs` (790),
`authn/step_up.rs` (769), `handlers/settings.rs` (760), `repos/users.rs` (724),
`handlers.rs` (718), `authn/session.rs` (717), `store/models.rs` (708).

*Re-measured 2026-09-16: 28 files over 500 physical lines
(`git ls-files '*.rs' | xargs wc -l | awk '$2 != "total" && $1 > 500' | wc -l`).
The list above is the 2026-07-16 measurement.*

Large security modules raise review cost and change-collision risk — exactly the
risk that made the `federation.rs` split a prerequisite for two-lane work.

Standing rules, effective now:

1. **No new file over 500 ELOC** is introduced by any programme RFC.
2. RFCs 094–096 split an oversized module they touch **when that materially
   improves reviewability**, and not otherwise — no unrelated churn.
3. **Revisit point: M5.** At M5, review the remaining list and decide whether the
   residue needs its own RFC or is accepted with translation tables excluded.
   Deferral without a decision point is how this became debt in the first place.


## Constraints and non-goals (pre-1.0)

- **Single realm.** All users share one namespace. Per-tenant isolation is
  RFC 025, post-1.0. See [the operator guide](docs/src/guides/operators.md),
  "User–client relationship and the single-realm model".
- **SQLite only, today.** Alternative backends are RFC 009, refreshed 2026-11-25; building them waits on a freeze exception. For the
  readiness of the current implementation, see *Active plan* above: the tree is
  not approved for a production release.
- **No user-facing theming API.** CSS tokens are for the maintainer, not
  operators.
- **No plugin system.** RFC 005 shipped as pluggable user backends (LDAP user
  sources, v0.76.1); it is not a plugin system, and none is scheduled.
- **Chinese is not offered.** `zh_hans` is a complete translation and the
  compiler keeps it complete; `zh_hant` is a stub that delegates to it. Neither
  is in `Locale::ALL`, so neither is selectable, and no UI offers it. **Ruled
  2026-09-22 (`@nabbisen`):** Chinese is *necessary but not urgent* — it waits
  until the APIs are stable, and then a native-speaker review, before either
  locale joins `Locale::ALL`. Keeping the files compiling is the ongoing cost we
  accept; offering a locale no native speaker has read is the cost we do not.
  See [the translator guide](docs/src/contributing/translators.md).

## History

One line per release cycle since the programme began, newest first. Each release's notes are in
[`CHANGELOG.md`](CHANGELOG.md), and older ones in [`docs/changelog/`](docs/changelog/). The cycle rows as they stood,
with their run ids and fix rounds, are in the [history](docs/roadmap-history.md), *Release cycles*.

| Release | Date | Cycle |
|---|---|---|
| `0.101.0` | 2026-12-27 | Every control sui-id offers works; a verified backup restores (RFCs 108, 106, 109) |
| `0.100.0` | 2026-12-22 | Every administrator and auditor holds a second factor (RFC 155) |
| `0.99.0` | 2026-12-12 | Every gated action carries its authorization |
| `0.98.1` | 2026-12-09 | Every dangerous administrator action asks for a proof (RFC 156) |
| `0.98.0` | 2026-12-08 | Step-up asks every account for a proof (RFC 154) |
| `0.97.1` | 2026-12-06 | R: a user can be edited, and an address proven (`0.97.0` tagged, never published) |
| `0.96.0` | 2026-12-01 | Q, part 2: the console follows the operator (Q6–Q8) |
| `0.95.0` | 2026-11-28 | Q, part 1 (Q1–Q5) |
| `0.94.0` | 2026-11-26 | P: M2c closes |
| `0.93.1` | 2026-11-23 | O: M2c's core, and the command line (`0.93.0` superseded) |
| `0.92.0` | 2026-11-18 | N: M2c's harness, and what exists can be found |
| `0.91.1` | 2026-11-15 | M: the key file reaches the disk, and M4-B closes (`0.91.0` superseded) |
| `0.90.0` | 2026-11-14 | L: federation administration (RFC 096-B2) |
| `0.89.0` | 2026-11-11 | K: sui-id installs without a toolchain |
| `0.88.0` | 2026-11-08 | J: M2b closes, and RFC 142 closes |
| `0.87.0`, `0.87.1`, `0.87.2` | 2026-11-01, 11-03, 11-07 | I: every remaining Class-A row gets its record, and two patches |
| `0.86.0` | 2026-10-29 | H: the deferred work, and the machinery that keeps us honest |
| `0.85.0` | 2026-10-27 | G: the client writes stop losing their record |
| `0.84.0` | 2026-10-25 | F: the settings writes stop losing their record |
| `0.83.0` | 2026-10-22 | E: dynamic registration is finished |
| `0.82.0` | 2026-10-20 | D′: dependency and security maintenance |
| `0.81.0` | 2026-10-20 | D: the federated path becomes real (`0.80.0`, cycle C, superseded for a security reason) |
| `0.79.0` | 2026-10-01 | B: make the contracts true, a security release |
| `0.78.0` | 2026-09-24 | A: close what is open (abandoned; its content shipped in `0.79.0`) |
| `0.77.0` and earlier | to 2026-08-26 | before the release cycles: the history's *Completed arcs*, *Mockup Integration arc* and *Completed (recent)* |
