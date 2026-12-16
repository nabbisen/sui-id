# Roadmap history, to 2026-12-16

This is `ROADMAP.md` as it stood on 2026-12-16, frozen when the plan was split from its history
([cut plan](../rfcs/handoffs/155-every-console-account-holds-a-second-factor/cycle-and-0.100.0-cut-plan-2026-12-16.md) §3).
The words are unchanged. Only the repository-relative links changed, so that they resolve from `docs/`. The live plan is
[`ROADMAP.md`](../ROADMAP.md).

---

This file is a loose sketch of direction — nothing here is a promise.
Completed work is tracked in [CHANGELOG.md](../CHANGELOG.md) and the
[`rfcs/done/`](../rfcs/done/) directory.

---

## Active plan — security and release-assurance remediation

**Planning baseline:** v0.76.12, reviewed 2026-07-16.

The current tree is **not approved for a production release, a
"security-reviewed" claim, or a v1/rc/beta designation**. Continued
development is approved only for the remediation programme below. New feature
expansion, multi-tenancy (RFC 025), and alternative SQL backends (RFC 009)
remain frozen until every milestone in this programme has passed its exit
gate.

Milestone windows are set by the accountable owner and are planning aids, not
release promises. They must include design, review, correction, implementation,
and evidence time. A failed gate moves the affected milestone; scope or evidence
is never cut to preserve a date.

On 2026-07-28 the owner authorized the programme to run **two lanes**: a
second implementer was assigned and increased security-review capacity was
confirmed, so RFC 096 no longer has to wait behind RFCs 094–095. **That
authorization has not been exercised** (situation-fit audit, 2026-08-26): RFC
093's own M1a and M1b ran strictly sequentially, by one implementer, and Lane
B (RFC 096) has not started. The overlap conditions are in *Dependencies and
change control* below and remain binding — in particular, Lane B starts only
once its governing RFC is Accepted in its amended form and the preparatory
`handlers/federation.rs` split has landed; that split is itself withdrawn as
of 2026-08-12, pending RFC 096's correction review.

Before any remediation implementation begins, M0 adopts RFC 000's five-folder
variant: `rfcs/accepted/` is the repository-native design-approved and
implementation-eligible state, its files carry `Status: Accepted`, and the RFC
index and integrity checks
recognize it. `proposed/` continues to mean under review and not ready for
implementation. Chat, external boards, and roadmap wording are not approval
records. The identifiers 093–100 are permanently assigned; their proposal files
exist. RFCs 094, 095 and 096 were returned to `proposed/` on 2026-07-28 for
owner-approved material amendments, and were re-accepted on 2026-08-27.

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

### Milestone schedule

| Milestone | Closed | Theme | Planned RFCs | Exit gate |
|---|---|---|---|---|
| **M0 — Plan, governance, and design freeze** | complete | Approve the roadmap; adopt `accepted/`; assign RFC numbers and ownership | RFCs 093–099 (design only) | Met 2026-07-22 |
| **M1a — Trustworthy build baseline** | **closed 2026-07-30** | Raise MSRV to the verified 1.95 floor; repair `ldap3` rustls provider and mdBook icon; clippy cleanup; wire G01–G09 with negative self-tests; `ci-gate.sh`; complete and mechanically enforce `ci/gate-inputs.toml` | **RFC 093** | **Historical — milestone closed 2026-07-30.** RFC 093 is in `done/` and authoritative; this text is kept as the record of what was met and was **not** consolidated into the RFC, because editing a closed RFC's prerequisites is a material change under RFC 000. *(Met: G01–G09 on one clean hosted commit with recorded tool versions; the gate-input manifest enforced by a tracked check rather than an ad-hoc scan.)* |
| **M1b — Documentation and lifecycle gates** | **exit gate met 2026-08-03** | G10a/G10b/G11 with unittest fixtures; `ci/rfc-policy.toml`; repair RFC folder/status/index/link debt; retire the four legacy inline UI jobs | **RFC 093** | **Historical — exit gate met 2026-08-03.** RFC 093 is in `done/` and authoritative; kept as the record and **not** consolidated, for the same reason as M1a. *(Met: G10–G12 hosted; RFC integrity reporting no known debt and no permanent allowlist.)* |
| **prep — federation module split** | — | **Accountable owner for the split (RFC 096 finding B-096-3).** Split `handlers/federation.rs` into validation and mutation modules; zero behaviour change, evidenced by an observational-equivalence record **as defined in RFC 096 — which since 2026-08-27 requires a triggering case for every security check in the moved code, not outcome coverage alone** covering routing, every existing provider operation and every reachable callback outcome including denial paths; reviewed by the architect, who is not its implementer, before 096-A or any RFC 094 federation work begins **(re-scoped by RFC 129)** | none (preparatory) | Reviewed and committed; test count unchanged; diff is moves, not rewrites |
| **M2a — Transactional security records (foundation) — CLOSED 2026-10-03** | — | Typed registry; Class-A transaction seam; typed `ReadConn` with static denial; Class-B `emit_must_attempt`; failure injector; convert user administration, credential/consent/session, token/registration **including C15**, and signing keys | **RFC 094** | **All seven met. Closed 2026-10-03 on `@nabbisen`'s "Approved.", on the architect's [closure review](../rfcs/handoffs/094-transactional-audit/m2a-closure-review-2026-10-03.md). Level B: run `37106874150` on `9e387e3f` — 26 jobs, 0 skipped, all green. See RFC 094's `Closure prerequisites`, M2a — seven criteria.** This cell previously carried its own list, which had diverged from the RFC's in both directions; consolidated 2026-10-03 so the exit gate is stated once. A planning row is the wrong place for a normative gate, which is why the list lives in the RFC and this points at it |
| **M2b — Remaining conversion and authority switch — CLOSED 2026-11-08** | — | Convert settings, pending settings, federation configuration, client metadata; land the `syn` AST boundary gate; make the structural gate blocking; correct audit-chain claims | **RFC 094** | **Closed 2026-11-08** on `@nabbisen`'s *"Accepted."*, on the architect's [adversarial assessment and re-assessment](../rfcs/handoffs/094-transactional-audit/m2b-adversarial-assessment-2026-11-08.md) (Level B `42462622748` on `cbfb8f9`, 28/28, 0 skipped). With M2a, RFC 094 is **Implemented (v0.88.0)**. See RFC 094's `Closure prerequisites`, M2b. Consolidated 2026-10-06; the RFC 129 re-scoping is recorded there |
| **M2c — Master-key rotation recovery — CLOSED 2026-11-25** | — | Rotation journal, atomic key-file publication, startup crash recovery across every transition prefix, old-key custody and disposition | **RFC 100** | **Met. Closed 2026-11-25 on `@nabbisen`: *"Accepted. Verify carefully they match my fundamental philosophy."*, then *"Fix first; close M2c on that (Recommended)"*,** on the architect's [M2c closure assessment](../rfcs/handoffs/100-master-key-rotation/m2c-closure-assessment-2026-11-25.md), once its fix, P7, landed (`070e7f7`). **See RFC 100's `Closure prerequisites`.** Consolidated 2026-10-06; the mixed-ciphertext, missing-active-key and overstated-audit clauses moved there. *(Was: `@nabbisen` accepts the crash-injection evidence, on the architect's adversarial assessment of it **(re-scoped by RFC 129)** |
| **M3 — Atomic dynamic registration — CLOSED 2026-10-25** | — | Validate all metadata before consuming authorization; atomic use/client/audit transaction; race and retry semantics; owner disposition of legacy unstamped registrations | **RFC 095** | **See RFC 095's `Closure prerequisites`.** Consolidated 2026-10-06: this row's criteria are now stated once, in the RFC. The candidate-disposition requirement had been here and in the RFC's body but **not** in the RFC's own closure field |
| **M4-A — Federation validation and transport — CLOSED 2026-10-17** | — | Discovery and egress/SSRF policy; HTTPS and exact issuer binding; JWKS signature verification; required claim validation; mandatory one-time nonce; cache and key rotation. **No durable mutation.** | **RFC 096** | **Met. Closed 2026-10-17 on `@nabbisen`'s "096-A is accepted."**, on the architect's [completion assessment](../rfcs/handoffs/096-upstream-oidc-federation/096-a-completion-assessment-2026-10-09.md) of 2026-10-09, which recommended acceptance and did not grant it — `:23` reserved that to him. Level B: run `37911563157` on `56c91de`, 27 jobs, 0 skipped, all 24 `[gate_owners]` entries. The assessment is not independent and says so: the architect wrote the RFC, its dispatches and the assessment, which is what RFC 000 allows when no independent role exists. **See RFC 096's `Closure prerequisites`, 096-A.** Consolidated 2026-10-06; this row's attack list is now named there, where the category list alone did not say which attacks it must defeat |
| **M4-B — Federation mutation and session integration — CLOSED 2026-11-23** | — | Federation provider/link commands on the Class-A seam; session establishment from a verified assertion | **RFC 096** | **Met. Closed 2026-11-23 on `@nabbisen`'s *"Accept 096-B1 (Recommended)"*,** on the architect's [096-B1 completion assessment](../rfcs/handoffs/096-upstream-oidc-federation/096-b1-completion-assessment-2026-11-22.md); 096-B2 was accepted 2026-11-12. Live integration was proven against Google ([record](../rfcs/handoffs/096-upstream-oidc-federation/096-b1-m4b-google-run-record-2026-11-22.md)). **See RFC 096's `Closure prerequisites`, 096-B1 and 096-B2.** Consolidated 2026-10-06; the RFC 129 re-scoping is recorded there |
| **M5 — Threat-model and documentation reconciliation** | — | Settle authoritative-document structure; synthesize the current threat model; reconcile README/spec/operator/integrator claims and source paths | **RFCs 097–098** | **See RFC 097's `Closure prerequisites`**, which now also records M5's documentation half. **RFC 098 is closed and was not edited.** Consolidated 2026-10-06 |
| **M6 — Release-assurance closure and soak entry** | — | Runtime file modes; all fuzz targets; package automation and inspection; live LDAP/upstream integration; immutable build/configuration/evidence manifest | **RFC 099** | **See RFC 099's `Closure prerequisites`.** Consolidated 2026-10-06; the no-blocker clause and the soak-entry-only scope of the RFC 129 D2 review moved there. *(Was: this is the one point where an outside reviewer is engaged, because M6 is where a public readiness claim is first made |
| **M7 — Real-environment soak** | — | Exercise the exact M6 artifact under representative auth traffic, failure modes, operational cycles, and incident drills | Operational evidence, not a feature RFC | **Stays here deliberately — M7 has no governing RFC.** The RFC column reads "Operational evidence, not an RFC", so there is no closure field to point at and this row **is** the single statement of the gate. Reviewed 2026-10-06 against the other eleven; the divergence risk does not apply to a milestone with one source. *(At least four meaningfully exercised weeks and every workload criterion pass; `@nabbisen` and the RFC 129 D2 external reviewer accept the evidence; the earliest outcome is a readiness discussion, never automatic approval or tagging |

**RFC 131 D5 — recorded unenforceable, not approximated.** D5 would gate a
milestone's closure on every RFC it claims being in `done/`, mechanically.
The "Planned RFCs" column above cannot drive that check:

- **The column's meaning changes row to row.** M0 is already closed (`Met
  2026-07-22`) while its own cell, `RFCs 093–099 (design only)`, names five
  RFCs still in `proposed/`/`accepted/` today (094, 095, 096, 099, 100) and
  one in `done/` (098). That cell names RFCs *assigned during the design
  phase*, not RFCs required done before the milestone can close; a later
  row's cell (e.g. M2a: `RFC 094`) does read as a completion requirement.
  One column, two incompatible meanings, already contradicted by real data
  if read uniformly.
- **A single cell mixes completion states with no sub-scoping.** M5's cell,
  `RFCs 097–098`, pairs RFC 098 (`done/`) with RFC 097 (`proposed/` as of
  this writing), with nothing in the row saying which RFC gates which part
  of M5's exit criteria.
- **Not every cell names an RFC.** The `prep` row reads `none
  (preparatory)`; M7 reads `Operational evidence, not a feature RFC` — no
  RFC to check, in two different, non-parseable shapes.

A checker correct against all of the above would need a hand-written special
case per milestone — strip "(design only)" here, treat "none" as vacuously
true there, recognize M7's prose by name — which is a per-row lookup table
disguised as a parser, not a derivation from the table's structure: exactly
the guessed mapping RFC 131's handoff warns against ("a guessed
milestone-to-RFC mapping is worse than an absent one, because it would pass
a gate while meaning nothing"). No `[gates]`/A3.4 condition implements D5.
Enforcing it correctly would need this table restructured — e.g. a separate,
uniform "RFCs required done before close" column distinct from "Planned
RFCs" — which is a larger change than this dispatch asked for and is left to
a future RFC/handoff.

Logical review checkpoints may produce internal, versioned source archives,
but no checkpoint before M7 carries a production-ready or security-reviewed
designation. Version numbers for implementation checkpoints are assigned only
after every RFC governing that checkpoint is Accepted; the roadmap does not
reserve semantic versions in advance.

Urgent security fixes, remediation-enabling refactors, dependency/security
maintenance, and repairs required to keep approved gates executable are
controlled exceptions to the feature freeze.

**The operator's experience: a track before M6, authorized 2026-11-15.**
The admin console and the first run were measured on 2026-11-15, and four
decisions were put in that assessment's §6. They were answered as follows:
- **1 and 2**: *"On item 1 and 2, your recommendations are accepted."* So:
  - operator-experience work runs **before M6** as a track beside the
    remediation: repairs, legibility and structure first, and missing
    features chosen one at a time, each needing its own exception;
  - the repairs (Track A) count as **repairs under this freeze's
    exception**.
- **3**, on RFC 144: *"Seems the stricter are preferred, for easiness to
  view and read is very important. However, review them carefully with my
  fundamental philosophy."*
- **4**, on order: *"Any of them is accepted. However, the schedule and
  RFCs must be preapred on all of them first. Design-first."*

So nothing in the track is built until its schedule and every one of its
RFCs exist. **Both exist as of 2026-11-15**:
- **the RFCs:** 144 (refreshed), 147 (Track A), 148 and 149 (Track C), with
  Track D's candidates listed in cycle P's row;
- **the schedule:** cycles N, O and P in *Release cycles* below,
  authorized 2026-11-15.
- **Accepted 2026-11-15:** RFCs 144 (refreshed), 147, 148 and 149. Track D's
  two features, decided the same day (cycle P's row), add RFC 101 and two new
  RFCs, which are written before cycle N's track work starts.

The assessment is
[`rfcs/handoffs/147-what-exists-can-be-found/operator-experience-assessment-2026-11-15.md`](../rfcs/handoffs/147-what-exists-can-be-found/operator-experience-assessment-2026-11-15.md).

### Corrective releases during v0 — revised 2026-08-26

This paragraph previously read: *"A narrowly scoped corrective v0.x release may
be considered when operationally necessary."* **That test cannot be answered by
this project.** Nothing is *operationally* necessary while sui-id is not in
production and no third-party deployment is known (recorded under *Risk
register*), so the rule offered no route to shipping anything. A real
process-killing panic on every LDAPS and implicit-TLS SMTP path — fixed in the
tree on 2026-07-28 — consequently sat unreleased for **55 days**, and shipped only
because a release was raised for unrelated reasons.

The test is replaced with one that can be answered. **The question is surface, not
urgency:**

| Change | Release treatment |
|---|---|
| Fixes, dependency updates, gate repairs, documentation — **no new or changed public surface** | **Routine.** Bar: the full Gate Matrix green on one clean commit, and a `CHANGELOG` entry stating what changed *and what it does not claim*. No further justification. |
| Anything adding or changing a public surface | **Frozen** until the governing RFC is Accepted and implemented. Unchanged. |

`CONTRIBUTING.md` already carries the compatible rule — *"there is no release
cadence; we tag when the unreleased section has accumulated enough that an
operator would want it"* — and that remains the cadence. This paragraph now says
what the freeze does and does not block, rather than imposing a second,
unanswerable test on top of it.

**What a corrective release still does not mean**, unchanged: no production-ready
designation, no security-reviewed claim, and no inheritance of M7 confidence.
Internal archives and evidence identify the exact Git tree and artifact digest,
not only a human-friendly version label.

**The version-number rule above applies to implementation checkpoints, not to
corrective releases.** A corrective v0.x release does not reserve or imply a
milestone version.

**If the deployment status changes, this section must be re-read.** With real
operators, "operationally necessary" becomes answerable and a stricter bar may be
right again.

### M7 soak workload and reset rules

RFC 099 must turn the following minimum contract into exact event counts,
traffic volumes, thresholds, commands, and evidence formats before M6 closes:

- The soak baseline is one immutable M6 artifact digest plus a sanitized
  configuration/environment manifest. Changing that baseline requires review.
- The environment must sustain representative successful and rejected login,
  MFA, authorization-code, refresh-rotation/reuse, session, registration, and
  federation traffic. Quiet or unavailable periods pause elapsed soak time.
- At least one successful backup/restore, signing-key rotation, master-key
  rotation, restart/upgrade, LDAP outage/recovery, upstream JWKS
  rotation/failure, registration-concurrency exercise, dependency-alert
  handling drill, incident-response drill, and rollback drill is required
  where applicable.
- Exit requires zero unresolved blocker or high-severity defect and
  authentication/security error rates within the thresholds fixed by RFC 099.
- A security-sensitive behaviour change, data migration, authn/authz change,
  or fix for a blocker/high-severity defect restarts the relevant soak window.
  The owner and independent reviewer decide whether a narrower change resets a
  targeted exercise or the complete four-week window.
- Calendar completion never passes M7. The earliest post-soak event is a
  release-readiness discussion, not production approval or a version tag.

### Execution order

Numbered work items in dependency order. Each is one reviewable unit with its
own hash-pinned package. Items at the same number may run concurrently.

| # | Work item | Lane | Gate | Handoff |
|---|---|---|---|---|
| 1 | Corrective fixes: `ldap3` rustls provider, mdBook icon | A | none — owner-authorized | [093 M1a](../rfcs/handoffs/093-build-toolchain-release-gates/m1a-implementation.md) |
| 1 | clippy cleanup to zero on stable | A | none | 093 M1a |
| 1 | M1b tooling: G10a lane, G10b/G11 scripts, `ci/rfc-policy.toml`, fixtures, then the A3.4 lane-completeness rule (C2.1) | B | none | [093 M1b](../rfcs/handoffs/093-build-toolchain-release-gates/m1b-implementation.md) |
| 2 | MSRV raise to 1.95 | A | item 1 corrective fixes | 093 M1a |
| 3 | Gate lanes G01–G09 + negative fixtures + `ci-gate.sh` + manifest enforcement | A | items 1–2 | 093 M1a |
| 3 | M1b debt repair: RFC status and `rfcs/` broken links — **re-measured by G11, not by the 2026-07-28 counts** | B | item 1 tooling (G11 must exist first) | 093 M1b |
| 4 | **M1a closes** — G01–G09 hosted green on one clean commit | A | item 3 | — |
| 4 | **M1b closes** — G10–G12 hosted green, integrity debt zero | B | item 3 | — |
| 5 | `handlers/federation.rs` split, zero behaviour change — **withdrawn 2026-08-12, not ready to execute** | prep | M1a; clippy landed (both met at `0fcb423`); **module boundary confirmed by RFC 096's correction review — not yet** | withdrawn; see *Work packages* below |
| 6 | RFC 094 M2a: registry, seam, `ReadConn`, Class-B emitter, priority conversion incl. C15 | A | M1a; RFC 094 re-accepted | [094](../rfcs/handoffs/094-transactional-audit/README.md) |
| 6 | RFC 096-A: discovery, JWKS, claims, mandatory nonce — no durable mutation | B | M1a; item 5; RFC 096 re-accepted | [096](../rfcs/handoffs/096-upstream-oidc-federation/README.md) |
| 7 | RFC 095 (M3): validate-first dynamic registration | A | M2a incl. C15; RFC 095 re-accepted | [095](../rfcs/handoffs/095-dynamic-client-registration/README.md) |
| 7 | RFC 094 M2b: remaining conversion, AST gate, authority switch | A | M2a | 094 |
| 7 | RFC 100 (M2c): master-key rotation recovery | A/C | M2a; RFC 100 Accepted | [100](../rfcs/handoffs/100-master-key-rotation/README.md) |
| 7 | RFC 096-B: federation mutation and session integration | B | M2a seam; 096-A; F01 and F03 built to RFC 102 (Accepted 2026-09-17) | 096 |
| 8 | RFC 098: documentation authority and reconciliation — **Implemented, closed 2026-09-17** | — | M1b | [098](../rfcs/handoffs/098-documentation-authority/README.md) |
| 9 | RFC 097: current threat model baseline | — | items 6–8 complete; 098 authority decision | [097](../rfcs/handoffs/097-threat-model/README.md) |
| 10 | RFC 099 (M6): runtime modes, fuzz, packaging, live integration, evidence manifest | — | 097, 098, and **RFC 100 Implemented** | [099](../rfcs/handoffs/099-operational-hardening/m6-implementation.md) |
| 11 | M7 soak against the immutable M6 artifact | — | M6 closure | [099 soak](../rfcs/handoffs/099-operational-hardening/m7-soak-operations.md) |

Items 1 and 3 are the only places where Lane A and Lane B both have work with no
dependency between them; everything else in a lane is strictly ordered. Item 5
is deliberately sequenced after the clippy cleanup so a large file move does not
collide with workspace-wide lint churn.

### Re-review of the fifteen — complete 2026-10-02

The fifteen packages headed `Independent design review` that RFC 128 stage 0 found
had been performed by the implementation role, re-reviewed in three batches at
`@nabbisen`'s direction, every verdict, ordered by consequence.

**No design defect was found in any of the fifteen.** Every judgment the
implementation role made was right on the merits. That was not the expected
result.

What the exercise found is a **record** problem in two shapes:

| Shape | Count | RFCs |
|---|---|---|
| He ruled the judgment explicitly | 4 | 115, 102, 103, 116 |
| Approval named the deciding change | 1 | 118 |
| **Visibility gap** — judgment adopted into text, approval names no choice | 5 | 110, 112*, 121*, 122, 123 (*partial) |
| **Accepted before the design was reviewed** | 2 | 117, 126 |
| **Sound, but not yet before the owner** — governs work that has not started | **3** | 094, 095, 096 |

RFC 126 caught and disclosed its own; **RFC 117 did not, and is live and
unbuilt**. Batches and evidence under
[`rfcs/handoffs/128-g11-derives-from-rfc-000/`](../rfcs/handoffs/128-g11-derives-from-rfc-000/),
each with independent verification by the implementation role, which corrected
the architect twice.

### Closure backlog — triaged 2026-10-02

**23 RFCs sit in `accepted/` and not one has ever moved to `done/`.** The
RFC-completion stage `@nabbisen` identified on 2026-10-01 (RFC 131's owner review)
has never been performed, so work that shipped to users months ago is still
recorded as in flight. RFC 131 D2 now supplies the gate requirement that was
missing: **every gate green on the exact commit the closure evidence cites.**

Closing one requires, per RFC 000 and RFC 131 D2: its own `Closure prerequisites`
demonstrably met; `Closure reviewed on`, `Closure approved by` and a durable
`Closure evidence` reference; Level B on the cited commit; and **an approver who is
not the sole implementer** — which is why the architect prepares a batch and
`@nabbisen` approves it, never the reverse.

**Blocked — substantial work outstanding (4).** RFC 131, listed below as held, **closed 2026-10-02** once `@nabbisen` approved removing the D5 clause its own implementation had measured unbuildable. Not closure candidates; naming why
so the backlog is not mistaken for 23 items of paperwork.

| RFC | What is missing |
|---|---|
| 094 | M2a and M2b: the Class-A conversion, the AST boundary gate. Cycle C work |
| 095 | Validate-first single-transaction behaviour is not implemented |
| 096 | Stages 096-A, B1 and B2: discovery/JOSE/claims, durable attempt state, the Class-A seam for federation commands |
| 117 | Stages 1–3: the signed decision ledger does not exist. `scripts/check-owner-attributions.py`'s own comments say "ledger once one exists"; only stage 0/0b landed |
| 130 | **Nothing — resolved 2026-10-02, moved to batch 1.** Both halves are now observed in CI: `rust scope changed: true` with all 11 lanes running (run `36878881472`, 24/24), and `rust scope changed: false` with **exactly G01–G09b skipped** (run `36934836767`, 13 success / 11 skipped). **Measured wall clock: 2.2 minutes against 31.1 before** — a 93% reduction on a documentation-only push, against a predicted "about 2 minutes" |

**Closure candidates (18, one of them RFC 130), in three batches. All three are closed — eighteen RFCs moved to `done/` on 2026-10-02, the first closures this project has performed. `accepted/` fell from 23 to 5.** Grouped so each batch's verification
is one coherent kind of work rather than eighteen unrelated checks. Prerequisites
are verified **at closure**, not here — this triage establishes that the work
landed, not that every clause is met.

| Batch | RFCs | What verifying them means |
|---|---|---|
| 1 **closed** | 110, 128, 129, 130, 132 | Documentary and gate properties: run the gates, read the records. Narrowest, and all were reviewed within the last two days. **131 was withdrawn** (see the batch-1 closure review) and **130 joined** once its measurement landed |
| 2 **closed** | 120, 121, 122, 123, 124, 125, 126 | Behavioural security properties shipped in 0.79.0, each with tests to point at. **Evidence written 2026-10-02**, awaiting approval |
| 3 **closed** | 105, 112, 115, 116, 118, 127 | Mixed. **115's `must_change` question is settled — it is "gone", and the architect's flag was wrong.** Migration 0043 drops the column (D12); `r115_stage3.rs:167`'s `r115_s3_must_change_is_gone_from_production_code` is a grep-proof test asserting no production file mentions it, and `:146` plus `tests_rfc115.rs:139` assert a fresh database has no such column. The occurrences that prompted the flag are the migration that **removes** it and the historical migrations that necessarily still contain it — a grep read without opening the files, which is the error this project keeps catching |

One Level B run can serve a whole batch, since each RFC's evidence cites the same
commit. That is what makes 18 closures tractable rather than 18 separate release-
grade verifications.

### Planned RFC set and boundaries

| RFC | Working title | Owns | Explicitly does not own | Handoff expectation |
|---|---|---|---|---|
| **093** | Build, Toolchain, and Release-Gate Contract | LDAP crypto provider; MSRV/latest-stable matrix and lint-drift policy; all-feature CI; mdBook; narrow folder/status/index/link repair and gate; legacy audit diagnostic wiring with explicit limitation | Audit completeness/atomicity or broader documentation reconciliation | Versioned gate matrix is mandatory in the RFC; no separate large handoff |
| **094** | Transactional Audit Completeness and Typed Event Registry | Class-A transaction design; event vocabulary; structural coverage; injected-failure tests; audit-chain claim correction | External anchoring service implementation | **Required** multi-file developer handoff and migration checklist |
| **095** | Dynamic Client Registration Transaction and Validation | Validate-first flow; registration-use/client/audit transaction; metadata parity; concurrency/retry tests | Broad RFC 7591 management API expansion | **Required** focused implementation and QA handoff |
| **096** | Upstream OIDC Federation Validation | Discovery/egress/SSRF policy; JOSE/JWKS/signature/claim/nonce validation; cache/rotation; hostile-provider tests | New providers, account-link UX expansion, trusting upstream MFA as local MFA | **Required** security invariants, attack cases, and staged developer handoff |
| **097** | Current Threat Model and Security-Assurance Baseline | All shipped trust boundaries, STRIDE, cross-boundary attacks, SSRF, secret boundaries, rollback/failure analysis, residual risks | Implementation changes owned by RFCs 093–096 | Recommended security-review checklist |
| **098** | Documentation Authority and Reconciliation | Authoritative doc set; README/roadmap/spec/operator/integrator/public-claim and current-path reconciliation; lifecycle metadata/link corrections not completed mechanically in M1 | Rewriting historical RFC decisions | Optional mechanical task checklist |
| **099** | Operational Hardening and Soak Readiness | Runtime file modes; all fuzz targets; package automation/inspection; live integration evidence; soak entry criteria | Declaring production readiness or a v1 date | **Required** operator/tester handoff and evidence manifest |
| **100** | Master-Key Rotation Crash Recovery | Rotation journal; atomic key-file publication; startup crash recovery across every transition prefix; old-key custody and disposition | The Class-A transaction seam it consumes; signing-key rotation (`K01`, RFC 094); any KMS/HSM integration or online rotation | **Required** operator recovery procedure and crash-injection matrix |

### Dependencies and change control

Restructured 2026-07-28 to split M1/M2/M4 and to run federation as an
independent lane. Target windows are re-baselined by the owner; the structure
below fixes only contents and order.

```text
M0 approval mechanism + RFC files/ownership
  └──> RFC 093
         ├── M1a build baseline ──> prep: federation.rs split
         │     ├──> Lane A: RFC 094 M2a ──> RFC 095 (M3)
         │     │                        ├──> RFC 094 M2b
         │     │                        └──> RFC 100 (M2c)
         │     └──> Lane B: RFC 096-A ──> RFC 096-B (needs M2a)
         └── M1b documentation and lifecycle gates   (parallel; no code dependency)

RFC 094 M2b + RFC 095 + RFC 096-B + M1b
  + RFC 098 authority decision ──> RFC 097 final baseline

RFC 097 + RFC 098 reconciliation ──> RFC 099 ──> M6 ──> M7 soak

RFC 100 (M2c) is required before M6 entry: the M7 workload contract includes a
master-key rotation exercise, and RFC 099 requires zero blocker defects.
```

Lane B is authorized to run concurrently with Lane A once the overlap rule's
conditions are met: all designs are Accepted or in re-review after
owner-approved amendment, a second implementer is assigned, file ownership is
named, and the owner confirmed increased review capacity on 2026-07-28. As of
2026-08-26 that has not happened — Lane B has not started. `handlers/federation.rs`
would be split first, since it currently contains both Lane A and Lane B
territory, but that split is itself withdrawn pending RFC 096's correction
review (withdrawn 2026-08-12; see *Work packages*).

- RFC 093 lands first because later evidence is not trustworthy until the
  build and gate contract is reliable.
- The existing literal-presence audit script is diagnostic-only in M1 and
  carries an explicit statement that it proves neither completeness nor
  atomicity. RFC 094 owns and activates the authoritative structural gate.
- RFC 093 owns narrow mechanical RFC folder/status/index/link repair and gate
  activation. RFC 098 owns document authority, content reconciliation, public
  claims, and broader current-path cleanup; no indefinite baseline allowlist
  hides known lifecycle debt.
- RFC 095 depends on RFC 094 so dynamic registration uses the new atomic audit
  mechanism instead of introducing a second transaction pattern.
- RFC 097 requires RFCs 093–096 plus RFC 098's authority decision, then
  synthesizes verified current behaviour. Threat-model deltas remain acceptance
  criteria inside RFCs 093–096 and land with their behaviour changes.
- RFCs 094–096 require independent review of their security invariants before
  implementation and observed adversarial/rollback evidence before closure.
- Any newly discovered authentication bypass, privilege escalation, token
  forgery, secret exposure, or irreversible migration risk pauses the schedule
  and receives an explicit roadmap/RFC decision before work resumes.
- Milestone completion requires observed command output and review evidence;
  historical handoff logs do not satisfy a current gate.
- The existing source-size finding is deferred rather than expanded into a
  global refactor. RFCs 094–096 split touched oversized security modules only
  when that materially improves reviewability without unrelated churn.
- RFC 096 runs as an independent lane from RFCs 094–095, with a second
  implementer. Overlap is authorized once each lane's governing RFC is Accepted
  **in its amended form**, shared-file ownership is named — the preparatory
  `handlers/federation.rs` split — and reviewer capacity is confirmed. Capacity
  was confirmed by `@nabbisen` on 2026-07-28. RFCs 094, 095 and 096 were
  re-accepted on 2026-08-27 following their 2026-07-28 amendments, which meets
  the re-acceptance condition; **Lane B still waits on the other conditions
  above**. RFC 095 never precedes RFC 094 M2a;
  RFCs 097–099 wait for both lanes.

---

### Traceability

> **Superseded.** This table is a dated snapshot; the current state is each RFC's folder and metadata.

Required by the multi-agent framework (roadmap item → RFC → Handoff →
implementation → evidence). Status column is **verified fact** as of 2026-10-02,
re-measured from `rfcs/` on that date.

> **Corrected 2026-10-02.** This table had carried "verified fact as of
> 2026-07-29" for two months and called RFCs **094, 095 and 096 `Proposed`**
> when all three are `Accepted` — 094 and 096 re-accepted 2026-08-27. It also
> showed 093 and 098 as `Accepted` after both reached `done/`. The date was
> honest, but a stale table in the document the dev team reads to learn what is
> buildable is management debt, not a disclaimer. Re-measured by reading the
> directory each RFC sits in rather than by trusting this table.

| Milestone | RFC | Handoff | Implementation | Evidence |
|---|---|---|---|---|
| **M1a — CLOSED 2026-07-30** | 093 (**Done**) | `handoffs/093-…/m1a-implementation.md` | A0, A1, A2, A3.1–A3.5 and the C1/R9 corrections all landed | **Hosted run `30546346612` on commit `474d0f2`: 18/18 jobs success, zero skipped** |
| **M1b — EXIT GATE MET 2026-08-03** | 093 (**Done**) | `handoffs/093-…/m1b-implementation.md` | C0, C1, C2, C2.1, C3, C4, C5 all closed | **Run 30754447964 on `1d58da2`: 17/17 jobs success, four legacy UI jobs retired, G12 advisory counts unchanged (3 / 18), RFC integrity debt zero with no allowlist.** **RFC 093 remains Accepted** — closure needs independent closure review + closure metadata |
| prep | none (preparatory) | `m1a-implementation.md` §Theme B | Not started | — |
| M2a / M2b | 094 (**Accepted**, re-accepted 2026-08-27) | `handoffs/094-transactional-audit/` | **M2a CLOSED 2026-10-03** — all seven consolidated criteria met, four of them gate-asserted (seam, rollback, exactly-once, structural gate via G20). **M2b not started**: 43 Class-A commands remain unconverted, no AST boundary gate, no authority switch. RFC 094 stays in `accepted/` because its closure prerequisites are per-stage | Level B run `37106874150` on `9e387e3f`, 26 jobs, 0 skipped |
| M2c | 100 (**Accepted 2026-11-14**) | `handoffs/100-master-key-rotation/` | **Closed 2026-11-25** (see the M2c row). Built in cycles N, O and P; the harness was approved 2026-11-14. **Implemented in `0.94.0`**; the RFC is in `done/` | — |
| M3 | 095 (**Accepted**) | `handoffs/095-dynamic-client-registration/` | **Unblocked 2026-10-03** — M2a was its only blocker, and it is closed. Accepted, so implementable; no dispatch written yet | — |
| M4-A / M4-B | 096 (**Accepted**, re-accepted 2026-11-11 after the C17-seam amendment; before that 2026-10-14 and 2026-08-27) | `handoffs/096-upstream-oidc-federation/` | **096-A complete 2026-10-09** — fifteen stages, not the nine first planned; the architect's assessment is [`096-a-completion-assessment-2026-10-09.md`](../rfcs/handoffs/096-upstream-oidc-federation/096-a-completion-assessment-2026-10-09.md), which **recommends** acceptance and does not grant it, `:23` reserving that. **What 096-A was not, and no longer is**: when this cell was written, everything stages 6a–7 built had zero production callers, the claim validation was dormant, and the shipped defect stayed open until 096-B1 — `:70-71` forbids describing 096-A as closing it. **096-B1 stage 12a (`57b4ead`) closed it**: the verified pipeline, which already ran on every callback with its result discarded, is now the one that acts, the legacy unverified decode is deleted, and 12a/12c removed the trust-on-TLS and cookie-replay paths. 096-A is accepted as of 2026-10-17. Discovery alone is partly live, nine of eleven metadata rules. **096-B1 is unblocked**: RFC 094 M2a closed 2026-10-03, its only remaining prerequisite. **096-B2 still blocked** on M2b. *This cell twice said something a measurement later contradicted — "landed" on 2026-10-02 from the table's shape, then "closure is not near" on 2026-10-03, which stayed after the gap closed. Both were the architect's.* **Updated 2026-11-14:** 096-B2 was accepted 2026-11-12 and ships in `0.90.0`. **M4-B's closure now waits on 096-B1 stage 14, the live run, deferred to `0.91.0`'s cycle** (cycle L's row says how it is controlled). **Deferred again 2026-11-15**, before step 2, with its new slot not yet set. Until it runs, M4-B stays open, RFC 097 (M5) cannot start, and M6 cannot enter. **Closed 2026-11-23:** stage 14 ran against Duende on 2026-11-18, and account creation was proven against Google on `67f1140` on 2026-11-22. 096-B1 is accepted (`@nabbisen`: *"Accept 096-B1 (Recommended)"*), so **M4-B is closed** and RFC 097 (M5) starts. | Level B run `37911563157` on `56c91de`, 27 jobs, 0 skipped, covering all 24 `[gate_owners]` entries |
| M5 | 097 (**Accepted 2026-11-23**), **098 (Done)** | `handoffs/097-threat-model/`, `handoffs/098-documentation-authority/` | 098 closed. **097 accepted 2026-11-23** (`@nabbisen`: *"Your recommendation is accepted."*), with its [method](../rfcs/handoffs/097-threat-model/method-2026-11-23.md). Stage 1 (the inventory contract and its gate) shipped in `0.94.0`; stage 2 (the STRIDE worksheets) **dispatched 2026-12-11** for seven of the twelve boundaries ([dispatch](../rfcs/handoffs/097-threat-model/0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md)); part 1 (the gate, and `metrics`) **landed 2026-12-12** (`eef1bf11`); part 2 (the other six) was reviewed the same day and belongs to `0.100.0`: split to four boundaries, `ldap` and `dynamic-registration` following later; **landed 2026-12-13** (`4134f398`) after two fix rounds ([review](../rfcs/handoffs/097-threat-model/0.99.0-m5-stage-2-part-2-fix-round-2-review-2026-12-13.md)), with `master-key`, `oauth-token-endpoint`, `filesystem-environment` and `federation-upstream` analysed; part 3, `ldap` and `dynamic-registration` redone against `0.99.0`'s code, **dispatched 2026-12-13** ([dispatch](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-3-ldap-and-dynamic-registration-2026-12-13.md)), **landed 2026-12-13** (`0a39df9c`) after one fix round ([review](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-3-fix-round-review-2026-12-13.md)). stage 2's seven boundaries are analysed. Part 4, `smtp` and `hibp`, **dispatched 2026-12-14** ([dispatch](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-4-smtp-and-hibp-2026-12-14.md)), **landed 2026-12-14** (`3f113f3f`) after three fix rounds ([review](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-4-review-2026-12-14.md), [fix-round review](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-4-fix-round-review-2026-12-14.md), [fix-round 2 review](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-4-fix-round-2-review-2026-12-14.md), [fix-round 3 review](../rfcs/handoffs/097-threat-model/0.100.0-m5-stage-2-part-4-fix-round-3-review-2026-12-14.md)), so nine boundaries are analysed. `browser-application`, `database-writer` and `operator-cli` follow RFC 155, and stage 3 (compositions, failure and rollback) follows them | — |
| M6 / M7 | 099 (Proposed) | `handoffs/099-operational-hardening/` | Blocked on its own acceptance | — |

Every remediation RFC has a Handoff. No implementation task exists without a
governing RFC and Handoff.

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
consequence": the repository is public and carries 127 signed release tags, so it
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
| R10 | Gate Matrix lane registry is single-source: `check-gate-inputs.sh` validates every lane against RFC 093's table alone, so a lane owned by any other RFC cannot be registered without amending RFC 093 | Certain (structural; reached now by RFC 094) | Medium — the mechanism built to guarantee registration starts discouraging it, and a closed RFC's implementation would change without that RFC being re-reviewed | `check-gate-inputs.sh` condition 7 fails on any `[gates]` key absent from RFC 093's table | RFC 094 delivers multi-source lane ownership: each lane validated against its owning RFC's table, every lane required to have exactly one owner | Between RFC 093 closure and that delivery there is no registered way to add a lane, so out-of-band is the only path. Revisit trigger: the next RFC needing a lane, or RFC 094 Stage 2, whichever is first | `@nabbisen` **Landed `153db49`, 2026-09-12** — [`r10-lane-registry.md`](../rfcs/handoffs/094-transactional-audit/r10-lane-registry.md); R10-b landed `73df7ee`. **Closed** — a lane owned by any RFC can now be registered against that RFC's own table. |
| R11 | Login-path error propagation is asymmetric: since the U22 conversion (`251629a`) a wrong password for a **known** user propagates a database failure, while unknown-user / disabled / already-locked still swallow it and return 401 | Low likelihood (needs the attacker to induce DB failure at will); certain to exist while the asymmetry does | Medium — a username-enumeration oracle on a live unauthenticated endpoint, observable only during a database failure | Code review; `authn::session.rs:59` helper is `let _ = audit::append(...)` at lines 132/140/156 vs `?` on the converted branch | **Ruled (a), 2026-09-16:** one uniform response. *Corrected the same day on re-reading the code:* `login_post` already maps every login error to the same 401, so the oracle described here is not observable over HTTP. The real residual is different — the error is discarded unlogged, and an audit-write failure silently stops lockout counting while correct-password sign-in still succeeds. Part 1 (measure, log, lock the uniform response with tests) **landed `e39e18b`**; **R11 is closed 2026-09-22:** RFC 102 is Implemented, so a sign-in that cannot be audited does not happen, and the discarded error is logged. Part 2 **ruled 2026-09-16: fail closed** — a sign-in that cannot be audited does not succeed — carried by a new RFC rather than an in-place amendment of RFCs 094/096 (owner, option (b)): [RFC 102](../rfcs/done/102-authentication-fails-closed-without-audit.md), **Implemented, closed 2026-09-22.** Every sign-in and step-up path commits its audit event in the same transaction, or does not happen. [`r11-login-failure-accounting.md`](../rfcs/handoffs/094-transactional-audit/r11-login-failure-accounting.md) | Will not resolve itself — the three sibling paths are pure deny-and-audit with no mutation, so they stay best-effort by design and the divergence is structural, not transitional | `@nabbisen` |
| R12 | A transitive build dependency triggers a Rust future-incompatibility lint: `proc-macro-error2 v2.0.1` re-exports the private `proc_macro` crate (`E0365`), which *"will become a hard error in a future release"*. It arrives via `leptos 0.8.20` → `leptos_macro`, `reactive_stores_macro` and `syn_derive`, so it is not sui-id's code to fix | Certain (measured 2026-10-01 during the 0.79.0 publish) | Medium — a future `stable` upgrade fails the build until Leptos updates, and G05–G08 run on `stable`, so the break would land in CI rather than at a chosen moment | `cargo report future-incompatibilities` during `cargo publish`; **it does not fail any gate today**, which is why it went unnoticed until a publish surfaced it | Watch Leptos releases for a `proc-macro-error2` bump; `[patch]` is available if the Rust change lands first | Accepted: no sui-id change can resolve it, and pinning `stable` is not this project's practice. **Not a release blocker — 0.79.0 published with it** | `@nabbisen` |
| R13 | **A `+stable` gate is not locally reproducible.** `scripts/ci-gate.sh` runs each gate's exact command, which was the fix for the G08 incident — but `+stable` resolves to whatever `rustup` has locally, while CI resolves it fresh. On 2026-10-01 local stable was 1.98.1 and CI's was 1.99.0, and a lint that exists only in 1.99 turned `main` red on `579d27e` **after both the dev team and the architect ran G07/G07b locally and passed** | Certain (measured: it happened) | Medium — a red `main` arriving from a toolchain release rather than from a change, and a false sense that a local matrix run is equivalent to CI | Only CI. No local run detects it, by construction | **A local pass on a `+stable` lane is evidence only for the resolved local version, and a claim about one states that version.** RFC 131 D2 already makes CI on the exact commit the authority for Level B, which is the structural answer; keeping local stable current narrows the window but cannot close it | Accepted: `stable` is a moving target by design and pinning it would defeat the lane's purpose. The residual is that `stable` lanes can only be *confirmed* by CI | `@nabbisen` |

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

**Where this rule lives, from 2026-09-22.** In [RFC 000](../rfcs/done/000-rfc-lifecycle-policy.md)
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
[RFC 000](../rfcs/done/000-rfc-lifecycle-policy.md) rather than argued: **it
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

## Work packages

Not every piece of project work needs a *feature* RFC, but every piece of it
needs a decision record and a handoff, and both live in one place.
**Owner ruling, 2026-09-22: implementation handoffs live under
`rfcs/handoffs/`, now and in future.** RFC 000 requires every
`rfcs/handoffs/NNN-slug/` to correspond to an existing RFC number, and leaves
to each project what an RFC may cover — so operational and repair work gets an
RFC here on the same terms as a feature.

**What this replaced.** From 2026-09-10 to 2026-09-22 this work was carried in
a `roadmap/` directory created by `ee48257`, which justified itself as an
"Owner ruling, 2026-09-10". `@nabbisen` states he made no such ruling. The
directory is removed and its nineteen packages are resolved below; see §S1 for
why an attribution of this shape cannot be taken at face value.

### Dated windows are withdrawn — ruled by `@nabbisen`, 2026-10-02

*"Why do you try to manage date window? It is useless in this project."*

**He is right, and the table below convicts itself.** Measured 2026-10-02:

| Cycle | Window | What happened |
|---|---|---|
| A | 2026-09-23 → 10-10 | complete **09-24** — day two of eighteen |
| B | 2026-10-13 → 10-24 | released **10-01** — **twelve days before the window opened** |

A window that closes before it opens is not a prediction. Both were wrong, in the
same direction, and neither changed what anyone did.

**Why they were useless here, and not merely inaccurate.** A date window is a
coordination device for people who cannot talk to each other and must commit in
advance. This project is one owner and agents in one conversation, with no
external deadline and no third party waiting. Work is gated on `@nabbisen`'s
decisions and on prerequisites being met — never on elapsed time. A date adds a
number that will be wrong and that no one acts on.

**Where the habit came from, measured rather than guessed.** The dated milestone
schedule is `39d1591`, **2026-07-16** — the ex-architect's week, alongside RFC 000,
RFC 018 and RFC 093. The release-cycle windows are the architect's own, added
2026-09-22, built on that inherited framing rather than on anything this project
needed. **So: partly the July legacy, and propagated by the architect who should
have asked what the dates were for.**

**Audited for remaining dates, 2026-10-02, on `@nabbisen` asking whether the
Milestone schedule's dates were useful at any point.** The answer measured out
differently from what the architect had claimed:

- **The Milestone schedule carries no forward-looking dates and never did.** Its
  column held completion records for the three finished milestones (`complete`,
  `closed 2026-07-30`, `exit gate met 2026-08-03`) and *"owner to set"* for all ten
  open ones. **The architect's earlier statement that it "still carries July's
  dates" was wrong** — there was nothing to strip. Those completion records are
  load-bearing: closure and release claims cite when an exit gate was met.
- **What was wrong there was the column's name.** A column headed *"Target window"*
  whose every open row said *"owner to set"* invites someone to fill in a date the
  policy now forbids. Renamed to **Closed**, open rows now **—**.
- **The real debt was the architect's own, in Cycles C–E** — proposed windows
  running to **2027-01-30** for two RFCs whose numbers are not even assigned. That
  section was simultaneously *"not yet authorized"* and dated, and its C row
  contradicted the authorized C row above. **Windows stripped; the column is now
  "Ready when".**
- **Two forward dates are kept on purpose**: cycle B's `2026-10-13 → 10-24`, in its
  own row and in the evidence table above. They are the proof that a window closed
  before the work finished. Deleting them would destroy the measurement that
  justifies this whole section.

**What replaces them.** Ordering and readiness, which is what the triage tables and
the closure backlog already used and what actually worked: what must happen before
what, what is blocked on whom, and what is measurably done. A cycle ships when its
contents are ready.

**Still open, and `@nabbisen`'s:** the Milestone schedule above still carries
July's dates. The architect proposes removing them on the same reasoning, but has
not, because that table predates him and removing dates from a programme plan is
a larger act than withdrawing his own.

### Release cycles — authorized 2026-09-22

Proposed by the architect and authorized by `@nabbisen` on 2026-09-22, in his
word: "Authorized." Windows are planning aids under the 2026-07-16 rule: a
failed gate moves the window, and scope or evidence is never cut to hold a
date. The release treatment of each item follows the 2026-08-26 surface test.

| Cycle | Target | Window | Contents |
|---|---|---|---|
| **A — close what is open** | v0.78.0 | 2026-09-23 → 10-10 | **Complete 2026-09-24**, ahead of the window. RFC 115 Implemented; RFC 103 closed; RFC 110 Implemented; RFC 105 Implemented; RFC 117 stages 0/0b landed |
| **B — make the contracts true** | v0.79.0 | 2026-10-13 → 10-24 | **Released and published 2026-10-01, twelve days ahead of the window, as a security release** — cut early because fixes for two flaw classes affecting every published version were sitting unreleased (RFC 120, RFC 125). Carried cycle B's landed work with it: RFC 116 stages 1–7, RFC 112, RFC 118, plus RFCs 121–127. **RFC 106 did not make it** and moves to cycle C. Level B green on `756e9f9` (CI 23/23); all six crates verified on crates.io |
| **C — the main line resumes** | v0.80.0 | **No window. M2a closed 2026-10-03; the gate on this cycle is cleared** | RFC 094 M2a. **Re-read complete 2026-10-02** — [`m2a-re-read-2026-10-02.md`](../rfcs/handoffs/094-transactional-audit/m2a-re-read-2026-10-02.md). The condition this row previously set, "re-read against the eight commands RFCs 102 and 103 converted", **named a set of eight that does not exist** — the architect wrote it and cannot reconstruct the figure; 26 identifiers are mentioned by those RFCs and 11 are sealed. Read as intended — re-read against what changed — and discharged. Measured scope: **67 Class-A commands, 44 remaining**. **Two of the five clauses are now met** — C15 is atomic (validate-first, rollback proven by injected failure) and `rusqlite` is confined to `sui-id-store` and gate-asserted. **Three remain**, dispatched 2026-10-02 in [`m2a-rollback-coverage-2026-10-02.md`](../rfcs/handoffs/094-transactional-audit/m2a-rollback-coverage-2026-10-02.md): every sealed command reaches the Class-A seam **in fact but not in enforcement**; injected-failure rollback stands at **13 of 24** sealed commands, the eleven without one being U03, U05, U12, U22 and L01–L07; and the structural gate is not landed. The gate comes first, so a 25th command cannot be added without a rollback test while the eleven are being written |
| **P — M2c closes** | v0.94.0 | **RELEASED AND PUBLISHED 2026-11-26.** The signed tag `0.94.0` is at `74ff966`. Level B ran on that exact commit: CI `45754377904`, 29 jobs, all success; `Security audit` `45754380621` green. Published by `publish.yml` on the tag (run `45790618029`, all eight jobs green): six crates at `0.94.0`, each downloadable, and a GitHub Release titled `0.94.0` with three assets. RFC 100 and RFC 107 moved to `done/`; RFC 148 closes at `0.95.0` (Q's first item). **Authorized 2026-11-15**; re-scoped 2026-11-16, and **split 2026-11-24** on the [cycle plan](../rfcs/handoffs/100-master-key-rotation/cycle-p-and-0.94.0-2026-11-24.md) (`@nabbisen`: *"Two releases, M2c first (Recommended)"*). No window | **RFC 100 stages 5–7** (preparation through the journal, with the liveness lock; recovery rows 8–10, then K07, activation and K05, each durable; custody and the operator documentation), then **M2c's closure assessment and independent review** (the owner), with a **release-binary rotation drill** in its evidence. **RFC 151** (password policy). **RFC 097 stage 1** (the inventory contract and its gate). The RFC 148/107 closure assessment (the architect's). After P, **M6 can enter** once M5 is also closed |
| **Q — the console follows the operator** | v0.95.0 (Q1–Q5), v0.96.0 (Q6–Q8) | **`0.96.0` RELEASED AND PUBLISHED 2026-12-01.** The signed tag `0.96.0` is at `4ec647e`. Level B ran on that exact commit: CI `46535457224`, 29 jobs, all success; `Security audit` `46535460997` green. Published by `publish.yml` on the tag (run `46613633811`, all eight jobs green): six crates at `0.96.0`, each downloadable, and a GitHub Release titled `0.96.0` with three assets. It completes RFC 152, built in Q6a (`2790d98`), Q6 (`30d4654`), Q6b (`3662e7e`) and the Q6c–Q8 series (`0410934`), and carries RUSTSEC-2026-0620's fix (`f1a9ea4`). RFC 152 moved to `done/` ([closure assessment](../rfcs/handoffs/152-what-a-relying-party-can-rely-on/closure-assessment-0.96.0-2026-11-30.md)). **`0.95.0` RELEASED AND PUBLISHED 2026-11-28.** The signed tag `0.95.0` is at `93cc6a5`. Level B ran on that exact commit: CI `46131873100`, 29 jobs, all success; `Security audit` `46131874915` green. Published by `publish.yml` on the tag (run `46136922636`, all eight jobs green): six crates at `0.95.0`, each downloadable, and a GitHub Release titled `0.95.0` with three assets. It carries the audit CSV fix ([finding](../rfcs/handoffs/149-the-console-follows-the-operator/audit-csv-injection-2026-11-28.md)); `0.94.1` was prepared on a patch branch and never published ([why](../rfcs/handoffs/149-the-console-follows-the-operator/release-0.95.0-instead-of-0.94.1-2026-11-28.md)). RFC 148, RFC 149 and RFC 151 moved to `done/` ([closure assessment](../rfcs/handoffs/149-the-console-follows-the-operator/closure-assessment-0.95.0-2026-11-28.md)). Split from P 2026-11-24, as above, and **split again 2026-11-26** on the [cycle plan](../rfcs/handoffs/149-the-console-follows-the-operator/cycle-q-and-0.95.0-2026-11-26.md) (`@nabbisen`: *"Yes."*): RFC 101 and RFC 150 move to cycle R. **Released in two, decided 2026-11-28** (`@nabbisen`: *"0.95.0 now (Recommended)"*): `0.95.0` is cut after Q5, carrying RFC 149 and the audit CSV fix (CHANGELOG, *Security*), so the fix ships from `main` with no patch branch; RFC 152 follows as `0.96.0`. No window | **Q1 landed** (`5614f82`; CI on `ubuntu-24.04` green): the first run, tested through the binary in a real terminal, so **RFC 148 closed at this cut** ([closure assessment](../rfcs/handoffs/148-one-command-system/closure-assessment-2026-11-26.md)). **RFC 149** in four stages: **Q2** the chrome (**landed** `57c80d1`; it also meets RFC 151's last condition, so RFC 151 closes at this cut), **Q3** help and the dashboard (**landed** `420001b`, with the language made one chain for every page), **Q3b** the password-breach check made changeable (**landed** `18615bd`), **Q4** the app form (**landed** `14a0422`; RFC 149's four closure conditions are met), **Q5** the lists (**landed** `38f99f0`), with every carried item placed in one. **`0.95.0` is cut here.** **Beside it, RFC 152** (what a relying party asks for is honoured or refused; **accepted 2026-11-26**; its schedule here authorized 2026-11-25, `@nabbisen`: *"Authorized."*) in **`0.96.0`**: **Q6** the request (D1–D3, and D9: an empty scope list no longer means *"permit any"*), **Q6b** a federated sign-in proves its freshness upstream (D2), **Q7** the key (D5), **Q8** claims and the reference (D4, D6–D8). Its open questions were settled 2026-11-28 ([considered](../rfcs/handoffs/152-what-a-relying-party-can-rely-on/open-questions-considered-2026-11-28.md)) |
| **Every gated action carries its authorization; an administrator holds a second factor** | v0.99.0 (the next, `0.100.0`) | No window. Before cycle S, which still waits on Phase A | **Scoped and authorized 2026-12-08** ([scope](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md), §4 and §8, every answer as recommended). Stage 1: RFC 102 B4 on fourteen gated handlers, with B4 amended for S02 and the passkey page's silent refusal fixed. From [RFC 156](../rfcs/done/156-every-dangerous-administrator-action-asks-for-a-proof.md) §8, also in stage 1: C02, C03 and C10 in one transaction, and a weakening of S03, S04 and S11 asks for a proof (`@nabbisen`, 2026-12-09: *"Narrow wording; gate in 0.99.0"*). Also the three tests RFC 156's [closure assessment](../rfcs/handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-assessment-0.98.1-2026-12-09.md) found missing (§6 rows 7, 9 and 11); RFC 156 closes with `0.99.0`. **Stage 1 dispatched 2026-12-09** ([dispatch](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/0.99.0-stage-1-every-gated-action-records-its-proof-2026-12-09.md)): thirteen commands, not twelve (client enable, C21, was missed). **Stage 1 landed 2026-12-10** (`a4556799`, after two fix rounds); RFC 156 rows 7 and 11 now hold. A tests-only [follow-up](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/0.99.0-stage-1-follow-up-a-real-age-and-a-port-each-2026-12-10.md), dispatched 2026-12-10, completed row 9: **landed 2026-12-10** (`fb7c62ea`), and RFC 156 closed. Stage 2: RFC 155, after its acceptance. The browser smoke job, independent: **dispatched 2026-12-11** ([dispatch](../rfcs/handoffs/153-the-browser-returns-to-the-application/0.99.0-browser-smoke-job-2026-12-11.md)), a lane, G25, in three cases; **landed 2026-12-11** (`9dc30b15`, after one fix round). Beside it: M5 stage 2 on seven boundaries, **dispatched 2026-12-11** ([dispatch](../rfcs/handoffs/097-threat-model/0.99.0-m5-stage-2-seven-worksheets-2026-12-11.md)); part 1 (the gate, and `metrics`) **landed 2026-12-12** (`eef1bf11`). `/metrics` on its own address when `metrics_listen_addr` is set ([RFC 006](../rfcs/done/006-metrics.md)): **landed 2026-12-12** (`18d1c942`; CI `48955087469`, 30 of 30). **Re-scoped 2026-12-12** (`@nabbisen`: *"Yes."*): `0.99.0` ships the finished work; RFC 155 and the rest of M5 move to `0.100.0`. **Released and published 2026-12-13**: the signed tag `0.99.0` at `c2688277`, publish run `48990449892` (CI `48986125675`, 30 of 30). It also carries fixes for directory sign-in, client registration and `/metrics`, held until the publish: [exposure note](../rfcs/handoffs/097-threat-model/exposure-0.99.0-2026-12-12.md). Its notes say it is not a 1.0 candidate, and that `0.100.0` follows it |
| **Every dangerous administrator action asks for a proof** (RFC 156) | v0.98.1 | No window: a security release, cut from `main` | **CLOSED 2026-12-10**: the last three §6 conditions (rows 7, 9 and 11) are held by `0.99.0` stage 1 and its follow-up ([closure record](../rfcs/handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-completed-2026-12-10.md)). **`0.98.1` RELEASED AND PUBLISHED 2026-12-09.** The signed tag `0.98.1` is at `017ba5c`. Level B on that commit: `CI` `48269502837` (29 of 29) and `Security audit` `48269507640` (2 of 2). The rehearsal `48269445779` passed (5 of 5) before the tag. Publish run `48280804500`. **Accepted 2026-12-08** (`@nabbisen`: *"Accept as written (Recommended)"*), after choosing *"Security release 0.98.1 (Recommended)"*. [RFC 156](../rfcs/done/156-every-dangerous-administrator-action-asks-for-a-proof.md): a role change, and creating or editing a client, ask for a fresh proof; the setup wizard's breach-check step answers only the session that completed setup; every authenticated write route is classified in `contracts/step-up-routes.toml`. Landed `1a0cec6` after two fix rounds. **Exposure note published 2026-12-09** ([note](../rfcs/handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/exposure-2026-12-09.md)): `0.98.0` and earlier are affected. [Handoff](../rfcs/handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/README.md) |
| **Step-up asks every account for a proof** (RFC 154) | v0.98.0 | No window. Before the three-themes plan's cycle S, which waits on its design work (A1, A2) | **`0.98.0` RELEASED AND PUBLISHED 2026-12-08.** The signed tag `0.98.0` is at `d9cc7c4`. Level B on that commit: `CI` `48014824048` (29 of 29) and `Security audit` `48014829227` (2 of 2). The rehearsal `47955715052` passed (5 of 5) before the tag. Publish run `48021525524` passed every job, including the LDAP + SMTP check. All six crates are on crates.io at `0.98.0`, confirmed by `scripts/check-published-versions.py` (exit 0), and the GitHub Release has its three assets. **Accepted 2026-12-06** (`@nabbisen`: *"0.98.0, two stages (Recommended)"*). [RFC 154](../rfcs/done/154-step-up-asks-every-account-for-a-proof.md): every account proves a factor before a step-up-gated action. Stage 1: local and directory accounts, the step-up page, the threat model. Stage 2: federated accounts through their provider. Reviewed one by one, released together. **Stage 1 dispatched 2026-12-06** ([dispatch](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/0.98.0-stage-1-local-and-directory-2026-12-06.md)). **Stage 1 landed 2026-12-07** (`03693a2`), after one fix round. **Stage 2 dispatched 2026-12-07** ([dispatch](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/0.98.0-stage-2-federated-accounts-2026-12-07.md)). **Stage 2 landed 2026-12-08** (`8aaac72`, CI `47841883268`, 29 of 29), after one fix round. **Closure checked 2026-12-08** ([assessment](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/closure-assessment-0.98.0-2026-12-08.md)): every §6 condition held. Also carries `serde_json` 1.0.157 (`c554751`, RUSTSEC-2026-0650). **Release preparation dispatched 2026-12-08** ([dispatch](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/release-0.98.0-preparation-2026-12-08.md)). [Handoff](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/README.md) |
| **R — a user can be edited, and an address proven** | v0.97.1 (tagged first as v0.97.0, never published) | Split from Q 2026-11-26, as above; moved from v0.96.0 on 2026-11-28, when RFC 152 took it. No window | **`0.97.1` RELEASED AND PUBLISHED 2026-12-06.** The signed tag `0.97.1` is at `fc0f020`. Level B ran on that exact commit: CI `47569787482`, 29 jobs, all success; `Security audit` `47569789725` green. Published by `publish.yml` on the tag (run `47576201528`, all eight jobs green): six crates at `0.97.1`, each downloadable, and a GitHub Release with three assets. `0.97.0` was tagged at `9638b2d` and never published: its publish (run `47512561127`) stopped at the release check, before any crate ([why](../rfcs/handoffs/149-the-console-follows-the-operator/release-0.97.1-instead-of-0.97.0-2026-12-05.md)). RFC 150, RFC 101 and RFC 153 are in `done/` as Implemented (v0.97.1), on the [closure assessment](../rfcs/handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md). **Track D on the new console** ([plan](../rfcs/handoffs/149-the-console-follows-the-operator/cycle-q-and-0.95.0-2026-11-26.md), §3): **RFC 150** R1 (name and language; a directory user read-only), R2 (rename, with every retired name reserved until deliberately released), then **RFC 101** R3 (verifying an address; from then, password reset only to a verified one), R4 (a user changes their address), R5 (an administrator starts a change, through the same lifecycle). RFC 101's §6.2 event names for verification settled 2026-12-03. **Scoped 2026-12-01** ([scope](../rfcs/handoffs/149-the-console-follows-the-operator/cycle-r-and-0.97.0-scope-2026-12-01.md), [audit](../rfcs/handoffs/149-the-console-follows-the-operator/cycle-r-and-0.97.0-scope-audit-2026-12-01.md)); **series 1 (R0, R1, R2) dispatched 2026-12-01, landed 2026-12-02** (`b55c9ff`) ([dispatch](../rfcs/handoffs/150-an-administrator-can-edit-a-user/0.97.0-series-1-backup-edit-rename-2026-12-01.md)); **R3 dispatched 2026-12-03** ([dispatch](../rfcs/handoffs/101-email-lifecycle-verification-and-change/0.97.0-r3-verify-the-current-address-2026-12-03.md)), **landed 2026-12-03**; **series 2 (R4, R5) dispatched 2026-12-03** ([dispatch](../rfcs/handoffs/101-email-lifecycle-verification-and-change/0.97.0-series-2-change-an-address-2026-12-03.md)), **landed 2026-12-04** (`d7c3f05`), after two fix rounds; **R6 dispatched 2026-12-04** ([dispatch](../rfcs/handoffs/153-the-browser-returns-to-the-application/0.97.0-r6-the-browser-returns-2026-12-04.md)), **landed 2026-12-04** (`8fe2351`), after one fix round: [RFC 153](../rfcs/done/153-the-browser-returns-to-the-application.md), Accepted 2026-12-04 on planeter's report: since `0.17.0`, `form-action 'self'` has stopped a first sign-in from returning to the application in Chromium-based browsers. **R7 landed 2026-12-05** (`deaaa61`), after one fix round: RFC 101 D4, amended the same day, so a change of address without a second factor asks for the current password. **Closure assessed 2026-12-05** ([assessment](../rfcs/handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md)): RFC 150, 101 and 153 each held by a test with a failing mutation; **release preparation dispatched** the same day ([dispatch](../rfcs/handoffs/149-the-console-follows-the-operator/release-0.97.0-preparation-2026-12-05.md)). **`0.97.0` tagged at `9638b2d`, never published**: its publish stopped at the release check, before any crate. **`0.97.1` supersedes it** ([dispatch](../rfcs/handoffs/149-the-console-follows-the-operator/release-0.97.1-instead-of-0.97.0-2026-12-05.md)). Adding a federation provider from the console stays after M7 |
| **O — M2c's core, and the command line** | v0.93.1 (v0.93.0 superseded) | **RELEASED AND PUBLISHED 2026-11-23, as `0.93.1`.** The signed tag `0.93.1` is at `61a3133`. Level B ran on that exact commit: CI `45184605731`, 28 jobs, all success; `Security audit` `45184610984` green. Published by `publish.yml` on the tag (run `45192466473`, all eight jobs green): six crates at `0.93.1`, each downloadable, and a GitHub Release titled `0.93.1` with three assets. **`0.93.0` was tagged at `c2dd902`, but its publish (run `45104786378`) stopped after five library crates**: `sui-id` failed to package, because it embedded a file from outside the crate. `sui-id` 0.93.0 and its Release were never published. As with `0.91.0`, the same changes shipped as `0.93.1`, on the owner's choice (*"Ship as 0.93.1 (Recommended)"*). `0.93.1` also carries the packaging fix, a release-check LDAP readiness fix, `url` 2.5.9 (RUSTSEC-2026-0592) and `cookie` 0.18.3 (RUSTSEC-2026-0594); both advisories were caught by the security audit before a tag. **Authorized 2026-11-15**; **re-scoped 2026-11-16** (as N's row). No window | **RFC 100 stages 1–4**: the startup key check, with its upgrade rule confirmed 2026-11-16 (`implementation.md` stage 1); the preconditions and `--check`; the journal; recovery. **RFC 148**, with `clap`, which also closes **RFC 107**. **RFC 097 (M5) drafted alongside**, by the architect, once stage 14 has closed M4-B. **M4-B closed 2026-11-23**, so RFC 097's draft starts. The cycle also carries O6 and O7, found by the M4-B run against Google |
| **N — M2c's harness, and what exists can be found** | v0.92.0 | **RELEASED AND PUBLISHED 2026-11-18.** Tag `0.92.0` at `45cb6a4`, annotated and signed; Level B CI `44284589168` and `Security audit` `44284594093` green on it; publish run `44293024152`, 8 of 8 jobs green, six crates on crates.io and a Release with 3 assets. **096-B1 stage 14 ran 2026-11-18** on `c30056b` ([record](../rfcs/handoffs/096-upstream-oidc-federation/096-b1-stage14-live-run-record-2026-11-18.md)): the security path, refusal, disable and delete passed live; account creation was not provable with the demo, so **M4-B stays open** for a run early in cycle O. **Authorized 2026-11-15** (`@nabbisen`: *"Authorized."*); **re-scoped 2026-11-16** (`@nabbisen`: *"Yes to all."*, on [`cycle-n-and-0.92.0-2026-11-15.md`](../rfcs/handoffs/147-what-exists-can-be-found/cycle-n-and-0.92.0-2026-11-15.md)). No window | **RFC 147** (the repairs); **RFC 144**, built with **palette B's values** (RFC 149 §6), so the colours change once; **RFC 100 stage 0**, the harness alone (test-only; no behaviour changes). Then **096-B1 stage 14** on the prepared commit. **This cycle's tag waits for stage 14's record**, unless a further deferral is recorded. **Before RFCs 147 and 144 are built**, Track D's two RFCs must exist (the track's rule); RFC 100 stage 0 is not track work, and is dispatched at once |
| **M — the key file reaches the disk, and M4-B closes** | v0.91.1 (v0.91.0 superseded) | **RELEASED AND PUBLISHED 2026-11-15, as `0.91.1`.** Tag `0.91.1` at `d62424e`, annotated and signed, on `main`. Level B on that exact commit (`workflow_dispatch` `43713250548`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`43713252967`). Published by `publish.yml` dispatched on the tag (run `43716663715`, all eight jobs green): six crates at `0.91.1` (`check-published-versions` exit 0), and the GitHub Release with its three assets. **`0.91.0` was tagged at `c5b95ee` (Level B `43703960814`, audit `43703963154`), but its publish (run `43708004082`) stopped after `sui-id-shared` and `sui-id-i18n`**, on a cached 404 from crates.io's download CDN. The workflow cannot resume, so on the owner's choice the same changes shipped as `0.91.1`, through the workflow, which now waits after each crate until the CDN serves it. In `0.91.1`'s run all five waits answered on the first attempt: the guard was not needed that day. `0.91.0` is recorded in `CHANGELOG.md` as never published in full and superseded. **Stage 14 was deferred again**, to cycle N's prepared commit. **Authorized 2026-11-14** (`@nabbisen`: *"Accepted."*, on the scope and on the Kani harnesses' removal). No window. **Stage 14 deferred again 2026-11-15** (`@nabbisen`: *"Deferred, because we have a lot of work around fuctions and UI/UX."*), so the tag no longer waits for it: that was its condition | **Release:** RFC 100's two rotation fixes (dispatched), the write primitives with no direct test (dispatched), the Kani harnesses' disposition, then `0.91.0`'s preparation, then **096-B1 stage 14, the live run, on the prepared commit**, then the tag. **Design track, done 2026-11-14:** the RFC 100 crash-injection harness, **approved** (M2c's last implementation prerequisite), with a power-loss mode whose prototype found K07 not durable on return (stage 1 gains part A2); and RFC 100's handoff brought up to the refreshed design. **Not in it:** RFC 100's build, which waits for the harness approval and is planned for `0.92.0`. After the tag, 096-B1's assessment closes M4-B, and RFC 097 can start. Cycle record — [`cycle-m-and-0.91.0-2026-11-14.md`](../rfcs/handoffs/100-master-key-rotation/cycle-m-and-0.91.0-2026-11-14.md) |
| **L — federation administration (RFC 096-B2)** | v0.90.0 | **RELEASED AND PUBLISHED 2026-11-14.** Tag `0.90.0` at `44d442d`, annotated and signed, on `main`. Level B on that exact commit (`workflow_dispatch` `43539676127`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`43539678886`). Published by `publish.yml` dispatched **on the tag** (run `43545234825`, all eight jobs green): six crates at `0.90.0` on crates.io (`check-published-versions` exit 0), and the GitHub Release with its three assets, the static x86_64 and aarch64 binaries and `SHA256SUMS`. Operator-visible: federation providers administered from the admin UI, a "Sign in with …" button per enabled provider, every existing provider disabled on upgrade until checked and re-enabled, the corrected `provision_on_first_login` documentation, and `rustix` 1.1.6 (RUSTSEC-2026-0486). **Ships without 096-B1 stage 14**, deferred as described below. **Authorized 2026-11-11** (`@nabbisen`: *"All your recommendations and directions are accepted."*). No window. **096-B2 accepted 2026-11-12** (`@nabbisen`: *"Accepted."*), on the [completion assessment](../rfcs/handoffs/096-upstream-oidc-federation/096-b2-completion-assessment-2026-11-12.md). **Order to the tag, as amended 2026-11-14:** 0.90.0's preparation, then the tag. **096-B1 stage 14 (the live run against a real upstream) is deferred** (`@nabbisen`: *"Authorized. Defer it. However, it should be controlled properly in the schedule."*). It is controlled by four things: **(1) its slot**, `0.91.0`'s cycle, on `0.91.0`'s prepared commit; **(2) a gate on `0.91.0`'s tag**: it is not tagged until the run's record exists, unless the owner records a further deferral, as this one was; **(3) two hard backstops**: M4-B cannot close, and M6 (whose scope includes live upstream integration) cannot enter, without it; **(4) its preparation, listed in advance** in the [runbook](../rfcs/handoffs/096-upstream-oidc-federation/096-b1-stage14-live-run-runbook-2026-11-12.md): the Google OAuth client and the Chrome extension, so the run is not blocked on setup when its slot comes. **Changed 2026-11-15**: the upstream is Duende's public demo, a certified OpenID Provider with a published client, so there is no client to prepare (`@nabbisen`: *"Authorized. Take the way."*). Nothing in `0.90.0`'s notes or documents claims a live run, so nothing becomes false by deferring it. **Track 2**: the Verus scoping note is written (2026-11-14, [`verification/verus-scoping-note-2026-11-14.md`](../verification/verus-scoping-note-2026-11-14.md)); the RFC 100 refresh is written too (2026-11-14, its *Refresh against the code as built* section: three open crash prefixes measured, four design changes, and proposed answers to both open questions), and **it is accepted** (2026-11-14, `@nabbisen`: *"RFC 100 and 146 are accepted."*, after his own review). M2c's build now waits only for the crash-injection harness's approval. Its two small rotation fixes are dispatched as `0.91.0` stage 1, ahead of acceptance (*"You recommendation is accepted."*). The Verus note's recommendation is authorized (*"Authorized."*): [RFC 146](../rfcs/accepted/146-totp-step-selection-is-proved.md) is written and **accepted 2026-11-14**, and its build waits for the soak. Both are the architect's, design-only, and change nothing in the release binary. | **Track 1, built**: RFC 096-B2, M4-B's second half: C17 enable/disable through a preflight capability, C18 delete, C20 administrative unlink (C19, administrative link create, withdrawn by amendment A1), C23 configuration changes written and disabling, and the admin surface RFC 096 permits. RFC 096's upgrade design stands: every existing provider is disabled until re-enabled, with a start-up warning per provider, no disabled provider on the login screen, state and action together in the admin UI, and an upgrade note that leads with it. **Track 2, design only**: RFC 100 (M2c) refreshed against the as-built seam, toward acceptance; it is now accepted, as the status cell records. Also the Verus scoping note. Cycle record — [`cycle-l-and-0.90.0-2026-11-11.md`](../rfcs/handoffs/096-upstream-oidc-federation/cycle-l-and-0.90.0-2026-11-11.md) |
| **K — sui-id installs without a toolchain** | v0.89.0 | **RELEASED AND PUBLISHED 2026-11-11.** Tag `0.89.0` at `9ff8ddb`, annotated and signed, on `main`. Level B on that exact commit (`workflow_dispatch` `42851297216`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`42851303082`, and its new `openssl freshness` job: OpenSSL 3.5.9 current for 3.5). Published by `publish.yml` dispatched **on the tag** (run `42921837076`): verify, build-artifacts, six crates, and **the first GitHub Release**, with static x86_64 and aarch64 binaries, `SHA256SUMS` and build-provenance attestations. `check-published-versions` exit 0. Operator-visible: a verified static binary to download, with no toolchain; a host with no CA certificates starts with a warning instead of crashing; bundled SQLite 3.54.1 (RUSTSEC-2026-0459). On the way, the vendored OpenSSL was found out of support (3.6.3) and replaced by OpenSSL 3.5 LTS built from verified upstream source (`@nabbisen`: *"A"*). **RFC 143 closed 2026-11-11, Implemented (v0.89.0)** (`@nabbisen`: *"Close it when completed."*) — [`closure-assessment-2026-11-11.md`](../rfcs/handoffs/143-installation-without-a-toolchain/closure-assessment-2026-11-11.md). Cycle record — [`cycle-k-and-0.89.0-2026-11-08.md`](../rfcs/handoffs/143-installation-without-a-toolchain/cycle-k-and-0.89.0-2026-11-08.md) |
| **J — M2b closes, and RFC 142 closes** | v0.88.0 | **RELEASED AND PUBLISHED 2026-11-08.** Tag `0.88.0` at `3f21349`, annotated, on `main`. Level B on that exact commit (`workflow_dispatch` `42472382054`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`42472385866`, 1422 advisories against 457 dependencies, zero vulnerabilities, one allowed `unmaintained` warning for `paste` / RUSTSEC-2024-0436), and green at step 0 on `8621d08` (`42467163262`). Published by RFC 141's workflow (run `42478112789`, both jobs green, **without pausing for approval**: the `release` environment still has no required reviewer). Six crates at `0.88.0` on crates.io, confirmed by `scripts/check-published-versions.py` (exit 0). **RFC 094 closed** (M2b's evidence accepted 2026-11-08, after cycle J stage 10 made the structural gate check the write site, not only the module). **RFC 142 closed** (`preview-upgrade` and the automatic pre-migration snapshot). Both moved to `done/` as `Implemented (v0.88.0)`. Operator-visible: upgrades are previewable and backed up automatically; a failed best-effort audit write leaves an error line; expired reset tokens are purged. Cycle record — [`cycle-j-and-0.88.0-2026-11-01.md`](../rfcs/handoffs/094-transactional-audit/cycle-j-and-0.88.0-2026-11-01.md). *Naming:* the embeddable plan below (2026-11-01) also called its next cycle "J" (`v0.89.0`). Relabelled K, L and M on 2026-11-08 (`@nabbisen`: *"Approved."*), contents unchanged, so each letter means one cycle |
| **I — every remaining Class-A row gets its record** | v0.87.0 | **RELEASED AND PUBLISHED 2026-11-01.** Tag `0.87.0` at `cebb169`, annotated, on `main`. Level B on that exact commit (`workflow_dispatch` `41262339914`, 28 jobs, 28 success, 0 skipped); **`Security audit` green on the same commit** (`41294790173`). *Correction, 2026-11-03: this row previously said the lane was "read at step 0 as well", and it was not. Step 0 asks for a reading of `Security audit` **on `main`** before the preparation is written; this preparation was dispatched 2026-10-31 23:40 UTC, when the newest run was `40799157769` on `acd6a00` — the **previous** release's tag commit, three days stale — and the run on `cebb169` (`41259368188`) arrived 85 minutes after. The step-0 readings for `0.85.0` and `0.86.0` each cite a dispatched run id; this row cited none, which is what an unperformed step looks like. The cost was nil — the lane reported the same single allowed `unmaintained` warning for `paste` either way — but the claim was false and is withdrawn.* Six crates on crates.io, confirmed by `scripts/check-published-versions.py` and by a direct `max_version` query per crate. **RFC 141's workflow published it — its first real use** (run `41295070165`, six mints, six publishes, partial-publish reporter skipped): no registry token was held by anyone. *The `release` environment gates on a deployment-ref policy (`main`, and tags matching `N.N.N`) rather than an approval step; `@nabbisen`, 2026-11-01: *"I said no requirement. - currently... We are still in v0 development."* So RFC 141 §2 and `publish.yml`'s header now overstate the control, and an amendment is owed rather than a silent divergence.* **`0.87.2` — PATCH, RELEASED AND PUBLISHED 2026-11-07.** Tag `0.87.2` at `623ece8`, annotated, on `main`. Level B on that exact commit (`workflow_dispatch` `42363728891`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`42363730578`, 1422 advisories against 457 dependencies, zero vulnerabilities, one allowed `unmaintained` warning for `paste` / RUSTSEC-2024-0436), and green at step 0 on `8df3093` before the preparation began (`42356328349`). Published by RFC 141's workflow (run `42366830929`, both jobs green) **without pausing for approval**: the `release` environment still has no required reviewer, the open decision recorded above. Six crates at `0.87.2` on crates.io, confirmed by `scripts/check-published-versions.py` (exit 0). It carries a `Security` entry, *sign-in follows only a same-site return path* (`8df3093`), which is why it was cut ahead of cycle J stage 7d. It also carries cycle J stages 4–5's rotation records, whose docs said *"since v0.88.0"* and were corrected to `v0.87.2` in the preparation. **`0.87.1` — PATCH, RELEASED AND PUBLISHED 2026-11-03.** Tag `0.87.1` at `15dc973`, annotated, on `main`. Level B on that exact commit (`workflow_dispatch` `41627545905`, 28 jobs, 28 success, 0 failed, 0 skipped); **`Security audit` green on the same commit** (`41627488950`, 1403 advisories against 456 dependencies, zero vulnerabilities, one allowed `unmaintained` warning for `paste` 1.0.15 / RUSTSEC-2024-0436). Published by RFC 141's workflow (run `41634416117`, both jobs green); six crates at `0.87.1` on crates.io, confirmed twice from independent sources — the registry API's `max_version` and the sparse index, none yanked. It carries the `admin rotate-key` master-key loss window (every release since v0.26.0), the L08 seal, and the audit-chain claim correction. *Recorded against this cycle because it patches this cycle's release; the **work** belongs to cycle J, whose stage 2 measurement found the window while answering a question about atomicity.* **Step 0 was not performed for this release either** — the same lapse as above, now twice running, which is evidence the step needs a mechanism rather than more diligence; a proposal is with `@nabbisen`. **Authorized 2026-10-30** | RFC 094 M2b's remainder, **split into two cycles 2026-10-29** (*"Two."*): this cycle is **the census, the conversions and the dispositions**; `0.88.0` is **the authority switch alone, where M2b closes**. The census is complete and corrected the scope that proposed it — **eleven** of the nineteen rows have a live production caller, not five; four have none; four are already dispositioned. **Stage 1 landed** `ac268ba`, 2026-10-30, and converted nothing by design: it is a measurement, because the rows' declared event names and the code's emitted ones are **disjoint**, and no gate notices — G13 checks the matrix against names that exist in source, so a declared-but-unbuilt name is invisible to it. Ten rows' declared names exist nowhere in `crates/`; one is covered only on its failure path. Each row's `rationale` now records what it actually emits. **The conversions follow in four stages**, split by the question each family shares rather than by row count, with two cross-cutting decisions taken first: the naming scheme follows the precedent already sealed in the tree (`auth.mfa.factor_added` is one event shared by three commands, so its removal counterpart is one event, not the two the inventory declares), and S10 becomes a sealed command rather than choosing between an append that can fail after the work has committed and one that can lose the record of the most privileged operation the system performs. **Stage 2 landed** `2677e02`, 2026-10-31, with its amendment 2b (CI 28 success / 0 failed / 0 skipped): five rows sealed, **three** event names retired — all three named in the `CHANGELOG` with the consequence for an operator's own queries stated, since the reference doc promises these names do not change between releases — and G20's declared set 47 → 52. *2b corrected the actor on the bulk-revocation row: it is recorded only where a validated session proved who was there, with an `identified_by` field saying which of two things identified the user, because an audit row must not claim more than the request established. That choice is made by the handler rather than the command, and swapping the two constants that make it left the whole workspace suite green — so it is pinned by two end-to-end tests now. The standing lesson: where a sealed command splits on something the caller decides, the test belongs on the caller's side too.* **Stage 3 landed** `ca667c0`, 2026-10-31 (CI 28/28): three rows sealed, G20 52 → 55, and granting consent now distinguishes a first approval from a widening of an application's already-granted scopes. *C19 was measured rather than converted, and the measurement settles it: a link's creation is already sealed under its own event, `last_seen_at` is already written by a sealed command on the path that has one, and the only column the remaining write uniquely refreshes has no production reader at all — so it is a disposition for stage 5, not a conversion. Two things were added in review: a kept fixture helper meant the CLI had two functions it could call and only one recorded anything, which reverting left the whole suite green; and revoking an already-revoked grant was returning 404 to the user rather than redirecting as the equivalent session revoke already did.* **Stage 4 landed** `9a0709c`, 2026-10-31 (CI 28/28): first-run setup is one transaction, G20 55 → 56, and a first-run race closed with it — both entry wrappers checked whether the system was initialized outside the writes they guard. Its actor is **none**, because RFC 120 already ruled first-run setup a named exemption from requiring an authorized actor. *Which wrapper passed which authorization value was pinned by nothing: swapping the two constants left every test in the workspace green while inverting what the record claimed — the third round in this cycle where a value chosen one layer above the tests went unprotected.* **Stage 5 is dispatched and closes the cycle's scope**: no conversions, six rows with no live write given an accurate rationale in place of a bare event name, two dead functions and one dead reader deleted, and the four callerless rows moved from `implemented` to `target-absent` — a repo function existing is not the command existing. Each disposition is traced to the RFC that claims it: U11 reserves against RFC 101, C19 and C20 against RFC 096-B2, and C12/C13 are removed because nothing plans scope-catalog administration. **M2b still does not close here** — the authority switch is `0.88.0`, and RFC 094's closure criterion additionally requires the AST gate with a negative fixture, plus an acceptance of the adversarial assessment that the architect cannot give for its own work. **A separate pre-cut round** fixes two tests that failed under load during these reviews and pass alone, because Level B requires every lane green on the exact tagged commit with 0 skipped before the publish workflow mints a token. Each stage is written against the measured table, not against an estimate of it, which has now been wrong twice. The census detail and the stage 1 dispatch are **held outside git** under `.github/SECURITY.md`, because they describe operations in released versions that leave no audit record. **This is [RFC 141](../rfcs/accepted/141-publishing-is-a-workflow-not-a-credential.md)'s first use** — the first release published through the Trusted Publishing workflow rather than from a workstation. Three things land before the cut: `release-process.md` documents the workflow (done), the six per-crate Trusted Publishing configurations, and the `release` GitHub Environment with a required reviewer — the last two being `@nabbisen`'s own repository- and registry-side settings, which nothing here can perform. Trusted-Publishing-only mode and revoking the workstation token come only **after** the first successful workflow publish. See [`cycle-i-and-0.87.0-2026-10-29.md`](../rfcs/handoffs/094-transactional-audit/cycle-i-and-0.87.0-2026-10-29.md) |
| **H — the deferred work, and the machinery that keeps us honest** | v0.86.0 | **RELEASED AND PUBLISHED 2026-10-29.** Tag `0.86.0` at `acd6a00`; six crates on crates.io, confirmed by `scripts/check-published-versions.py` (exit 0) and by a direct `max_version` query per crate. Level B on that exact commit (`workflow_dispatch` `40799154973`, 27 jobs, 27 success, 0 skipped, 0 failed); **`Security audit` green on the same commit** (`40799157769`), **and read before the preparation was written** (`40793702457` on `b16e2f8`) — the second release to use checklist step 0. **Published by the existing path**: RFC 141's workflow is built but §7 settled `0.87.0` as the first release through it. **Scoped 2026-10-28**, authorized the same day — [`cycle-h-and-0.86.0-2026-10-28.md`](../rfcs/handoffs/094-transactional-audit/cycle-h-and-0.86.0-2026-10-28.md). Four items, each landed with Level B on its own commit | **M2b wave 3** `a105ae7` — the two live federation-provider config writes sealed; G20 44 → 46, and the round found a live Class-A-shaped write with **no inventory row at all** (now C24). **RFC 140 stage 1** `d5f033e` — administrator-settable homepage, privacy-policy and terms links, rendered on the consent screen for administrator-registered clients only; G20 → 47. **The local matrix became a script** `d6fc6f9` — derived from `ci.yml`, never hand-listed, after four stages reported "30/30" while missing fourteen `unittest` steps and the round that found them enumerated thirteen; it immediately found a fifteenth check nobody knew existed. **[RFC 141](../rfcs/accepted/141-publishing-is-a-workflow-not-a-credential.md)'s publish workflow** `81024ea` — Trusted Publishing with a Level-B gate in front of it; **built, not used**, since §7 settled `0.87.0` as the first release published through it. *Two RFC errors were corrected by measurement before they reached code: RFC 140 §1 claimed one validation rule where two existed, and RFC 141 §1 named an action tag that A3.4 forbids unpinned.* **`0.87.0` scoped 2026-10-29** — and it corrects this row's own earlier claim. *"Only the authority switch stands between M2b and closure" was wrong*: nineteen Class-A rows are `sealed = false` with no `sealed_by`. M2b's closure field requires **every remaining Class-A row converted**; the architect scoped M2b as its four named waves (RFC 094 `:1093-1098` item 5) and finished those instead, across four releases. M2a did **not** close improperly — its own criteria are about every *converted* path, not exhaustiveness. **Split into two cycles, authorized 2026-10-29**: `0.87.0` = the census, conversions and dispositions; **`0.88.0` = the authority switch alone, where M2b closes**. *The census is done and corrected the scope that proposed it: **eleven** of the nineteen have a live production caller, not five; four have none; four are already dispositioned. Its detail is held under `.github/SECURITY.md` until the gap it found is closed.* See [`cycle-i-and-0.87.0-2026-10-29.md`](../rfcs/handoffs/094-transactional-audit/cycle-i-and-0.87.0-2026-10-29.md) |
| **G — the client writes stop losing their record** | v0.85.0 | **RELEASED AND PUBLISHED.** Tag `0.85.0` at `a5ff2e3`, 2026-10-27 23:51 JST; six crates on crates.io just after midnight, 2026-10-28, confirmed by `scripts/check-published-versions.py` (exit 0) and by a direct `max_version` query per crate. Level B on that exact commit (`workflow_dispatch` `40518101943`, 27 jobs, 0 skipped, 0 failed); **`Security audit` green on the same commit** (`40518106582`), and read **before** the preparation as well (`40482260166`), which is checklist step 0's whole purpose. **Scoped 2026-10-25**, authorized the same day — [`cycle-g-and-0.85.0-2026-10-25.md`](../rfcs/handoffs/094-transactional-audit/cycle-g-and-0.85.0-2026-10-25.md). RFC 094 M2b **wave 4**, client administration and signing keys. Four stages — [`m2b-0.85.0-stage-plan-2026-10-25.md`](../rfcs/handoffs/094-transactional-audit/m2b-0.85.0-stage-plan-2026-10-25.md) | C05/C21/C06 `05e0050`, C03+C04+C09 `f03eabb`, C01/C02/C07/K03/C08 `403bbc2`, C22/K02 `24e2377`, each with Level B on its own commit (27 jobs, 0 skipped); G20's declared set moved 34 → 37 → 38 → 43 → 44. *The plan was wrong twice and corrected by measurement both times: nine was the count of `audit_ok`/`audit_with_note` call sites, not of commands with that shape — two rows emitted no record at all and three had no live write; and stage 2's three rows collapsed into one command, because `class_a` appends exactly one event per call. **G20 ends at 44, not the 48 the first plan assumed.*** **Two audit event names are retired** — `client.set_allowed_scopes` and `client.set_post_logout_redirect_uris`, replaced by `client.update_form`. **Three security gaps closed and one older defect fixed**: the CORS redirect-origin cache was never rebuilt on client creation, a defect `http/cors.rs`'s own comment denied. **The local matrix was never 30/30**: `gate-matrix-fixtures` runs fourteen `unittest` steps no bash fixture script wraps, found in stage 4; all pass, and the list must be derived from `ci.yml` rather than transcribed. **Wave 3 and the authority switch remain** — wave 3's dependency cycle was ruled 2026-10-25 and it is no longer blocked |
| **F — the settings writes stop losing their record** | v0.84.0 | **RELEASED AND PUBLISHED 2026-10-25.** Tag `0.84.0` at `0ecacf5`; Level B on that exact commit (`workflow_dispatch` `40145716840`, 27 jobs, 0 skipped, 0 failed); **`Security audit` green on the same commit** (`40145718700`, exit 0, one allowed `unmaintained` warning for `paste`); six crates on crates.io at `0.84.0`, confirmed by `scripts/check-published-versions.py` (exit 0) and by the registry API. **Scoped 2026-10-24**, authorized the same day — [`m2b-scope-and-0.84.0-2026-10-24.md`](../rfcs/handoffs/094-transactional-audit/m2b-scope-and-0.84.0-2026-10-24.md). RFC 094 M2b's settings area, **wave 2 before wave 1**, because the RFC's listed wave order is close to the reverse of the risk order. Three stages — [`m2b-0.84.0-stage-plan-2026-10-24.md`](../rfcs/handoffs/094-transactional-audit/m2b-0.84.0-stage-plan-2026-10-24.md) | S07/S09 `594c970`, S08 `b971955`, S01–S06 `f77c85b`, each with Level B on its own commit (27 jobs, 0 skipped); G20's declared command set moved 25 → 27 → 28 → 34. *The stage plan described wave 1 as already atomic; it is not — four of its six settings writes left **no audit record at all** on the production path, corrected in the scope document's §B′ before stage 3 was dispatched.* The cut also carries RFC 123 D4 (the token endpoint's pre-authentication timing-and-response oracle) and `ctutils` 0.4.3 → 0.4.5 closing RUSTSEC-2026-0385, found by reading the `Security audit` lane **before** the preparation rather than before the tag — the checklist now requires that reading as step 0. **Preparation dispatched 2026-10-25** — [`release-0.84.0-preparation-2026-10-25.md`](../rfcs/handoffs/094-transactional-audit/release-0.84.0-preparation-2026-10-25.md); returned and accepted the same day, all twelve declared hunk hashes recomputing and no undeclared hunk, with one correction made here: the release summary named only the settings work, leaving a reader unable to tell the cut also closes a timing oracle and a crypto advisory. **`0.84.0` does not close M2b**: wave 3 (federation configuration, C16–C18 and C23 — unbuilt rather than mis-built), wave 4 (client administration — nine best-effort appends through one helper), and the authority switch after them remain |
| **E — dynamic registration is finished** | v0.83.0 | **Scoped 2026-10-20**, on the accepted revision recorded in [`cycle-e-and-0.83-revised-2026-10-20.md`](../rfcs/handoffs/094-transactional-audit/cycle-e-and-0.83-revised-2026-10-20.md). RFC 095 M3's remaining implementation — [`m3-stage-plan-2026-10-20.md`](../rfcs/handoffs/095-dynamic-client-registration/m3-stage-plan-2026-10-20.md), **five stages** rather than the two an older label named, because the remainder spans four file sets and four kinds of verification. Stage 2 dispatched the same day | Stages 2–6: the field rules; the registration response surface; the authentication/grant matrix (**independent design review before dispatch** — it is client authentication, where a wrong accept is a bypass rather than a validation gap); browser presentation; and the read-only legacy-candidate report, unbuilt today — `legacy_unstamped_dynamic_candidate` appears only in the RFC. **RELEASED AND PUBLISHED 2026-10-22.** Tag `0.83.0` at `d84aa18`; Level B on that exact commit (`workflow_dispatch` `39716112819`, 27 jobs, 0 skipped); **`Security audit` green on the same commit** (`39716115103`); six crates on crates.io, confirmed by `scripts/check-published-versions.py` (exit 0) and by the registry API. All six stages landed — 2 `7cc1488`, 3 `2bdc6af`, 5 `a8583e4`, 6 `4549c3b`, 4a `d99b14a`, 4b `1f75013` — stage 4 having been split in two and stage 5 taken ahead of it while it waited on a ruling. **The audit step earned its place at this cut**: `tokio` 1.54.0 was yanked, which `cargo audit --deny yanked` makes a blocker here per `audit.yml`'s 2026-09-05 policy, and the bare `cargo audit` the preparation ran could not show it; bumped to 1.54.1 before the tag rather than discovered after the publish, which is what happened to `0.81.0`. *Stage 5's deliverable was described here as a browser-network test observing no request to a registrant-controlled logo origin; superseded 2026-10-21 before dispatch — RFC 095 `:269-270` places the obligation on what the server emits, so a rendered-HTML assertion tests the rule directly and no browser driver was added.* **`0.83.0` does not close M3**: closure additionally needs a durable disposition of every reported candidate and acceptance of the evidence, **neither of which is the architect's to give**, and *"no 'zero candidates' claim is allowed"*. **M3 closed 2026-10-25**, two releases later and not in this cut — see the M3 milestone row and R7 |
| **D′ — dependency and security maintenance** | v0.82.0 | **RELEASED AND PUBLISHED 2026-10-20.** Tag `0.82.0` at `78a32ee`; Level B on that exact commit (`workflow_dispatch` `39422507159`, 27 jobs, 0 skipped); **`Security audit` green on the same commit** — the pre-publish step added to the checklist the same day, and the first release held to it; six crates on crates.io, confirmed by `scripts/check-published-versions.py` (exit 0) and by the registry API. Not a cycle: a lockfile-only cut authorized under the freeze's *"dependency and security maintenance"* category, so it displaced nothing | `rustls` 0.23.45 → 0.23.46 closes four advisories reachable through `reqwest` → `sui-id-core`, this project's federation-egress TLS client: RUSTSEC-2026-0346 (Medium 4.0) and three Low. `quinn-proto` 0.11.15 → 0.11.19 closes five more, two rated High 7.5, **none ever reachable here** — `reqwest` declares `quinn` as an optional HTTP/3 dependency this workspace does not enable, and `cargo audit` reads `Cargo.lock`'s union of optional dependencies rather than the feature-resolved graph. The changelog entry says so explicitly, so no reader concludes from "two High advisories fixed" that this project was exposed. **The cut exists because `0.81.0` was published on a commit whose audit lane was red** and nothing in the release process required reading it |
| **D — the federated path becomes real** | v0.81.0 | **RELEASED AND PUBLISHED 2026-10-20.** Tag `0.81.0` at `ef52e4f`, Level B on that exact commit (`workflow_dispatch` run `39325299908`, 27 jobs, 0 skipped), all six crates on crates.io at `0.81.0`, confirmed by `scripts/check-published-versions.py` (exit 0) and by the registry API. **The publish gap is closed**: the registry went `0.79.0` → `0.81.0`, and `0.80.0` is recorded as *superseded*, not abandoned — it carries the **High**-severity flaw stage 12a fixed four days after its tag, so publishing it would have created the first installable copy of a known vulnerability. Cut authorized 2026-10-18 — `@nabbisen`: *"Authorized."* **`0.80.0` ruled on 2026-10-19:** publishing follows every tag, and the earlier unpublished tags were lapses rather than precedent. `0.80.0` is the one case with a good reason not to publish — it carries the **High**-severity flaw stage 12a (`57b4ead`, 2026-10-17) fixed four days after its tag — so it is recorded as **superseded, not abandoned**, and `0.81.0` publishes over the gap. The architect's contrary recommendation was withdrawn. **RFC 107 landed 2026-10-19** (`36c0a74`, Level B, 27 jobs 0 skipped) and is in the cycle, over two rounds — the fix round because its binding test asserted substring containment and passed with `backup` removed from the help entirely. **The preparation is dispatched** ([`release-0.81.0-preparation-2026-10-19.md`](../rfcs/handoffs/096-upstream-oidc-federation/release-0.81.0-preparation-2026-10-19.md)); after it returns the architect commits, obtains Level B on that commit and tags | 096-B1 stages 7–12 and RFC 139. **Stage 12 landed over three sub-stages**: 12a `57b4ead`, 12c `744e699`, 12b `09c1e04`, the last on Level B run `39123221966` (27 jobs, 0 skipped). The federated second factor now completes through the verifier and F03, carrying forward both protections the switch would otherwise have removed — the account lock and the generic row's own consumption. **Deliberately not cut at stage 10a**, 2026-10-15: of the four feature commits since v0.80.0, only stage 7 (F04) delivers anything an operator can use. The stage-10a verifier has zero callers; `federation_mfa_pending` is touched outside `sui-id-store` only by the handler that writes it and the GC that purges it, so every federated MFA sign-in writes a row and sets three cookies that nothing reads, while MFA still completes through the generic `login_pending_mfa` path. Worse than inert: stage 9 replaced `auth.login.password_ok_mfa_required` with `auth.federation.mfa_required` on the federated path, so an operator alerting on the old event loses their federated signal on upgrade and gets nothing back until stage 12. Stage 12 makes it one coherent change instead of a monitoring break followed later by a feature. **RFC 107 is Accepted (2026-10-18) and joins this cycle**, dispatched now that 12b has landed, under the one-open-dispatch rule. It still does not gate the cut: if its package is not back when 12b's is, v0.81.0 goes without it. It earns the slot on the half of this project's design philosophy that requires APIs and UI/UX users cannot misunderstand — `--help` that omits two subactions the binary accepts, and a dev-mode flag whose value is read as a subcommand, are exactly the confusion that half forbids — at the cost of a one-line `find_subcommand` fix, two entries, and the binding test that stops the three lists drifting again |

**Windows moved 2026-09-24, authorized the same day.** RFC 115's independent
design review returned a blocker — an administrator-typed email address reaches
the unauthenticated `/forgot-password` form, so removing the password field
alone would not have closed the hole — and the RFC grew by five decisions in
consequence. Cycles A, B and C each move one week. Scope was not cut to hold
the date, per the rule of 2026-07-16.

**Cycle D proposed by the architect and authorized by `@nabbisen` on
2026-10-15, in his words: *"Your recommendation is accepted."*** He also
restated the division it falls under — making the schedule and managing
release cycles is the architect's; authorizing them is his. The measurements
behind the row are in the architect's assessment of the same day; nothing in
these four stages is a security fix, and v0.80.0 shipped two days before, so
neither urgency test in the 2026-08-26 rule applies.

RFC 117 is not scheduled into a cycle: it cannot start until `@nabbisen` holds
a signing key no agent can use, which is its own prerequisite. It was accepted
on 2026-09-24 and carries an open objection the architect raised against his
own design — that the verifier lives in the same tree as the thing it verifies
— which its design review is asked to settle before anything is built.

Cycle A leads with RFC 115 because `docs/threat-model.md` states a property the
tree does not have: U01 still lets an administrator choose a password at user
creation. RFC 103 cannot close while that is true.

RFCs 104, 107, 108, 109, 111, 113 and 114 are small, touch unrelated files, and
are scheduled into slack by the architect, who reports where each went. RFCs
097, 099, 100 and 101 stay Proposed: each sits behind the M2–M4 line.

**RFCs 110, 115 and 116 are Accepted and implementation-eligible**, moved to
`accepted/` on 2026-09-24 once their independent design reviews had landed and
each RFC had been amended to answer them. All three reviews returned blockers
and none of the three was buildable as first written; the reviews are committed
beside their RFCs as the durable evidence each header cites. RFC 117 was accepted on
2026-09-24, its design review landed the same day, and it moved to `accepted/`
after a day's lag — the architect amended the RFC on the review's findings and
did not walk the folder.

| RFC | Accepted | Design review requested |
|---|---|---|
| 115 | 2026-09-24 | [`rfcs/handoffs/115-user-creation-without-a-password/design-review-request.md`](../rfcs/handoffs/115-user-creation-without-a-password/design-review-request.md) |
| 110 | 2026-09-24 | [`rfcs/handoffs/110-rfc-header-governance-guard/design-review-request.md`](../rfcs/handoffs/110-rfc-header-governance-guard/design-review-request.md) |
| 116 | 2026-09-22 | [`rfcs/handoffs/116-gate-contracts/design-review-request.md`](../rfcs/handoffs/116-gate-contracts/design-review-request.md) |
| 117 | 2026-09-24 | [`rfcs/handoffs/117-verifiable-owner-decisions/design-review-request.md`](../rfcs/handoffs/117-verifiable-owner-decisions/design-review-request.md) |
| 112 | 2026-09-25 | [`rfcs/handoffs/112-schema-version-fail-closed/design-review-request.md`](../rfcs/handoffs/112-schema-version-fail-closed/design-review-request.md) |
| 119 | **accepted by `@nabbisen` 2026-09-26; status held** — G11 refuses an Accepted RFC whose security review is Required and which cites no review | [`rfcs/handoffs/119-embedding-contract/design-review-request.md`](../rfcs/handoffs/119-embedding-contract/design-review-request.md) |

RFC 115's three open questions stay open: they are design forks for
`@nabbisen`, and the design review is asked for its view on each as an input,
not as the decision.

### The embeddable boundary, and installation — **re-proposed 2026-11-01**

> **The targets below replaced v0.80.0–v0.82.0 on 2026-11-01, and the old ones
> were a defect, not just stale.** This section proposed cycles C/D/E at
> v0.80.0, v0.81.0 and v0.82.0. All three shipped — with RFC 094's conversion
> waves — and `0.87.0` is cutting now, so the table read as a live forward plan
> while naming seven-release-old versions. **A stale plan is worse than no
> plan**: it answers "is this scheduled?" with a yes that is not true. Raised by
> `@nabbisen` on 2026-11-01, asking whether these two themes are *"properly
> controlled under the real schedule"*. They were not.
>
> **Nothing moved because of a capacity choice.** The chain is blocked on one
> thing: **RFC 119's status cannot change without an independent design
> review**, and its review request named the *dev team* as reviewer — routed on
> §S1 as it stood 2026-08-26, five days before **§S1a (2026-10-01)** ruled
> design review to be *"`@nabbisen`, or an external architect he engages. Not
> the dev team."* From that date the request named someone who may not perform
> it, so there was nobody to hand it to. Retargeted 2026-11-01 —
> [`rfcs/handoffs/119-embedding-contract/design-review-request.md`](../rfcs/handoffs/119-embedding-contract/design-review-request.md),
> which also states the three routes open and that **the quickest is a
> one-line answer from him**.
>
> **Installation is newly proposed and comes first.** It was not in this
> section, or any other, before 2026-11-01 — no RFC, no cycle, and zero
> GitHub Releases, so no prebuilt artifact has ever existed. It is now
> [RFC 143](../rfcs/done/143-installation-without-a-toolchain.md). **It is
> proposed ahead of the embeddable work deliberately**: it is small, it adds no
> product surface, it needs no prerequisite but RFC 141's first use, and it
> removes the condition that a prospective operator must own a Rust toolchain
> to run sui-id at all — while the embeddable chain is still blocked on a
> review that is not the architect's to give.

`@nabbisen` raised two themes on 2026-09-25 — an **embeddable (pluggable) auth
module**, and **ZKP as an optional feature** with the constraint that *"the core
must be kept as minimal, lightweight and clean."* He ruled that neither starts
before the governance work in flight closes, and that **embeddable is
relatively prioritized and is to be scheduled with concrete release timing**.
ZKP is a watching brief: WebAuthn already ships, and no ZKP work is scheduled.

**This schedule is the architect's proposal.** It is recorded here so it can be
argued with; it becomes a plan when `@nabbisen` authorizes it. Windows are
planning aids under the 2026-07-16 rule: **a failed gate moves the window, and
scope or evidence is never cut to hold a date.**

**Why three RFCs and not one.** (RFC 119 is written; the other two are unwritten and **reserve no numbers** — reserving numbers for unwritten RFCs is how 120 came to mean two different things for three days.) The measurement taken on 2026-09-25 is that the
web boundary largely exists already — `axum` appears outside `crates/sui-id/`
exactly once, in a doc comment at `crates/sui-id-core/src/authn/hibp.rs:241`,
and 11,347 of that crate's 14,878 lines are `src/http/`. What does not exist is
a boundary between `sui-id-core` and the concrete store: **269 references to
`sui_id_store::` and 22 public functions taking `db: &`**. So the work is a
contract, then a boundary, then a split — in that order, because a module that
compiles into any framework and guarantees nothing is worse than no module.

| Cycle | Target | Ready when | Embeddable contents |
|---|---|---|---|
| **K** | v0.89.0 | **Released and published 2026-11-11** (see the release-cycles table) | **[RFC 143](../rfcs/done/143-installation-without-a-toolchain.md) — installation without a toolchain.** Prebuilt artifacts attached to the release by `publish.yml` itself, with `SHA256SUMS` and build-provenance attestation, and a Quick Start that leads with download-verify-run. **No crate and no runtime code**, which is also the argument that it is an authorized freeze exception — his to grant. Two open questions in the RFC: the target set, and that exception. **Not blocked on RFC 119** |
| **—** | **unscheduled** | Needs your freeze exception (decision 1 below). RFC 119 is **Accepted** (2026-11-01). **Relabelled 2026-11-11**: cycle L is RFC 096-B2 (below) | **The store-boundary RFC** (number assigned when it is written; **120 is taken** — it is the consent and setup security fix of 2026-09-29, and **143 is now taken** by installation). `sui-id-core` written against a trait rather than `sui-id-store`: the 22 entry points and the 269 references measured 2026-09-25. With it, `contracts/embeddable-deps.toml` and a gate over the embeddable crate's resolved dependency set. **RFC 119 is its hard prerequisite** — that RFC's own header forbids writing this one until 119 is Accepted |
| **—** | **unscheduled** | Needs the store boundary landed | **The embeddable-module RFC** (number assigned when it is written). The split proper, plus a worked example embedding it in one host framework |
| **—** | **unscheduled; gated** | V1 has shipped; its own freeze exception; planeter's clause in it | **Embedding contract V2: an embedding that serves OpenID Connect.** Deferred from V1 by `@nabbisen`, 2026-11-26: *"Later - accepted. However, should be recorded and controlled on schedule."* Its clause, accepted in substance in the reply to planeter of 2026-11-25: an embedding's OpenID Connect surface passes the standalone's conformance suite, so a relying party cannot tell them apart. See the [host setup design](../rfcs/handoffs/119-embedding-contract/host-setup-design-2026-11-26.md), §14 |

**After K: a scoping note on formal verification, not a cycle.** Accepted
2026-11-09 (`@nabbisen`: *"Your recommendation is accepted."*). Verus is now
available on the owner's machine. Once `0.89.0` is released, the architect
writes a short note: candidate code paths, measured by `file:line`, where
security depends on one property holding for every input; the property each
would prove; and what it costs to keep a verified copy in step with the real
code. Verus checks its own dialect on its own pinned toolchain, not the crates
as they stand. **It starts from the smallest target**: `@nabbisen`,
2026-11-10: *"Too wide range will cost insanely. It should start from minimal
and be optimized every time."* So the note proposes one first target, with
what its proof covers and does not, and what each later change to that code
would cost. Any widening is judged one target at a time, after the first has
paid for itself. **The note is design work and changes nothing above.** Whether
any of it becomes an RFC, and whether that RFC is a freeze exception, is
decided on the note.
**Written 2026-11-14**: [`verification/verus-scoping-note-2026-11-14.md`](../verification/verus-scoping-note-2026-11-14.md).
One target, TOTP step selection, proved and run (0.56 s; three planted bugs
refused). **Decided 2026-11-14** (`@nabbisen`: *"Authorized."*): write the RFC now and
build after the soak, with no freeze exception. Written as [RFC 146](../rfcs/accepted/146-totp-step-selection-is-proved.md).
**The project's position on formal verification** (what it is for, what
qualifies a target, what each target must carry, when to widen, and the exit)
is in [`verification/README.md`](../verification/README.md), approved 2026-11-14
(`@nabbisen`: *"Approved."*).

**What is actually being decided — corrected 2026-09-25.** The architect first
put this to `@nabbisen` as three windows and a date. That was the wrong
framing, and he asked what there was to decide. The dates are planning aids
under the 2026-07-16 rule and move when a gate moves. **Two things are real
decisions, and neither is a date:**

1. **Whether embeddable is an authorized exception to the feature freeze.**
   The freeze above admits four kinds of work — urgent security fixes,
   remediation-enabling refactors, dependency and security maintenance, and
   repairs that keep approved gates executable. **An embeddable module is none
   of them.** The store boundary has a real claim to being a
   remediation-enabling refactor; RFC 119 ships no code at all; the embeddable
   module itself is a feature. Scheduling any of it is `@nabbisen`'s exception
   to make, and the architect's first proposal scheduled it without naming the
   freeze, which it should have.

   > **Numbering corrected 2026-10-20.** This paragraph and the constraints
   > below were written when the store boundary was expected to be RFC 120 and
   > the embeddable module RFC 121. **Both numbers were reassigned**: RFC 120
   > is `consent-and-setup-prove-the-caller` and RFC 121 is
   > `a-verification-failure-is-not-a-pass`, and both are **Implemented in
   > v0.79.0** as security fixes with nothing to do with either subject.
   > **The store boundary has no RFC and is not written** — RFC 119 `:90`
   > still calls it "RFC 120 (the store boundary; not yet written)" and is
   > wrong in the same way. The next free number is 140. Reserving one is
   > not done here, because whether this work is scheduled at all is
   > decision 1 above, which is not the architect's to make.
2. **Whether the store boundary comes before or after M2b.** Cycles D and E as
   proposed **displace M2b** and push M2c, M3 and everything to M7 by roughly
   two months. That is a trade on the critical path to production readiness,
   not an addition to it. It cuts both ways: **M2b converts settings, pending
   settings, federation configuration and client metadata onto the Class-A
   seam — all store code — so doing the 269-site store refactor first means
   M2b is written against the new boundary, and doing it second means
   refactoring M2b's work too.** The technical argument favours before; the
   programme argument favours after.

> **Cycle E proposed 2026-10-20** —
> [`cycle-e-proposal-2026-10-20.md`](../rfcs/handoffs/094-transactional-audit/cycle-e-proposal-2026-10-20.md).
> The recommendation below said to decide D and E *"at the end of cycle C"*.
> C closed 2026-10-03 and D shipped 2026-10-20, so that trigger is met and was
> missed for seventeen days. The proposal restates both decisions against the
> corrected numbering and recommends **holding the freeze and spending cycle E
> on RFC 094 M2b**, which is the only remaining work that unblocks anything —
> 096-B2, M4-B, RFC 097/M5, M6 and M7 all sit behind it.

**The architect's recommendation, revised:** take **RFC 119 now** — it ships no
code, breaks no freeze, and costs design capacity rather than implementation
capacity, so it answers "relatively prioritized" immediately. Then **decide D
and E at the end of cycle C**, when M2a's real cost is known, rather than
trading two months of the critical path against an estimate today. If they
proceed, **RFC 120 before M2b**, for the reason above. Cycle C's end date is
the only genuinely date-shaped item and is the smallest of the three.

**Ordering constraints, stated so they can be checked:**

- **The store boundary comes after RFCs 112 and 106, not beside them.** Both
  change the store — `migrations::run`, `Database::open`, restore — and the
  boundary is the largest single refactor since the programme began. Running
  them concurrently would put two lanes through the same files.
- **RFC 119 blocks the embeddable module, not the store boundary.** The
  boundary is worth having whether or not sui-id is ever embedded, so it does
  not wait on the contract.
- **Each is a minor bump in v0** under the 2026-08-26 surface test: each changes
  public surface.
- **Publishing an embeddable crate is an outward-facing act** and is not
  covered by any standing authorization. It needs `@nabbisen`'s decision
  separately, at cycle E, and is not assumed here.

### Open — each an RFC, all Proposed

The twelve live packages became RFCs 104–115 on 2026-09-22, with their
specifications moved unchanged into each RFC's handoff. **The move
manufactured no approval** — every one of the twelve was Proposed after it,
and each that has since changed status did so on its own acceptance or
closure. The paths below are current. The package text inside each handoff
still carries the authorization line it was written with; those lines are
historical record, not evidence.

| RFC | Work item |
|---|---|
| [104](../rfcs/proposed/104-audit-event-labels.md) | Audit event labels shown, and bound to the registered events |
| [105](../rfcs/done/105-audit-note-escaping.md) | Audit notes: escape attribute values |
| [106](../rfcs/proposed/106-backup-restore-hardening.md) | Backup restore fails closed |
| [107](../rfcs/done/107-cli-help-completeness.md) **(Accepted 2026-10-18)** | `sui-id --help` names every subcommand the binary accepts |
| [108](../rfcs/proposed/108-client-confirm-screens.md) | Confirm screens for client disable and secret rotation; the secret leaves the URL |
| [109](../rfcs/proposed/109-request-id-span.md) | Request logs keep their request ID across `.await` |
| [110](../rfcs/done/110-rfc-header-governance-guard.md) | An RFC header may not legislate |
| [111](../rfcs/proposed/111-rfc-template-reconciliation.md) | Reconcile `rfcs/README.md`'s template with what G11 enforces |
| [112](../rfcs/done/112-schema-version-fail-closed.md) | Refuse to run against a database this build does not understand |
| [113](../rfcs/proposed/113-test-file-organization.md) | Test modules live in their own files |
| [114](../rfcs/proposed/114-ui-contract-reconciliation.md) | Reconcile `docs/ui-ux-contracts.md` with the code |
| [115](../rfcs/done/115-user-creation-without-a-password.md) | Creating a user without choosing their password |
| [116](../rfcs/done/116-gate-contracts.md) | Gate contracts: one source, one gate each |
| [117](../rfcs/archive/117-verifiable-owner-decisions.md) | Owner decisions must be verifiable |
| [118](../rfcs/done/118-lockout-clears-on-credential-change.md) | A credential change clears the lockout, and the user is told |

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

| Item | Deferred on | Trigger | Carrier | Control |
|---|---|---|---|---|
| **A web console for the deployment** (creating, suspending and removing tenants; a deployment administrator; assuming a tenant) | RFC 025's refresh, question 2, 2026-12-01: tenants are managed from the command line only in cycle T | operators need tenant lifecycle on the web, or manage more tenants than the command line serves | its own RFC: the deployment administrator's authority, the assumption flow (the original's P4), and open question 6 | **T lists the deployment-level routes in a contract file, and a test fails on any route that is neither per tenant nor listed.** A deployment console cannot be added without changing that contract, in review |
| **A tenant's own host name** (browser-level separation; a customer's own domain) | RFC 025 §R4, decided 2026-12-01: tenants by path by default | an operator needs tenants kept apart by the browser (separate saved passwords and passkeys), or a customer's own domain | its own RFC | it sits **beside** the main host name, never beneath it. Until it exists, every tenant is a path under `/tenants/`, and the server's binding (R6) is the isolation |
| **Per-tenant master keys; a key hierarchy** | [master key: threats and lifecycle](../rfcs/handoffs/025-multi-tenant-expansion/master-key-threats-and-lifecycle-2026-12-01.md), §5 | rotation too long with sui-id stopped; a tenant that must be erasable from backups, movable, or must hold its own key | its own RFC, after RFC 100 | **T records, in every sealed value, the key and the format that sealed it**, so the hierarchy needs no big-bang reseal. Tenants are never called isolated at rest while the key is shared (R4) |
| **More than one sui-id process on one database** | RFC 009 §7.1; the three-themes plan, §6 | a deployment that needs a second process | RFC 009's PostgreSQL stages (U) | U's instance lease refuses a second process, naming the reason |
| **The embeddable module** | the three-themes plan, *The series* | a scheduling decision | its own RFC, after V | contract V2's entry conditions (RFC 119's host setup design, §14) |
| **Registration metadata: `require_auth_time`, `default_max_age`** | `0.97.0`'s scope audit, F7, withdrawn 2026-12-01 (`@nabbisen`: *"Yes. Agreed."*) | a relying party asks, or the registration contract is next revisited | a registration RFC | RFC 095's refused-member list: a member leaves it only through an RFC |
| **What a sign-in name is**: its case, characters, length, and how local, federated and directory names coexist | [sign-in names: the requirement and the current state](../rfcs/handoffs/150-an-administrator-can-edit-a-user/sign-in-names-requirement-and-current-state-2026-12-01.md), §3 | a scheduling decision | its own RFC | `0.97.0`'s rename stage builds one comparison, shared by sign-in, uniqueness and reservation, so any later rule changes all three at once |
| **A second factor for federated users** | RFC 152's closure assessment, *What RFC 152 leaves* | a scheduling decision | [RFC 154](../rfcs/done/154-step-up-asks-every-account-for-a-proof.md) D5, **Accepted 2026-12-06**; built in `0.98.0`'s stage 2 | **Closed: shipped in `0.98.0`** (D5: a federated account's step-up is a confirmed-fresh provider sign-in, or its local second factor) |
| **Step-up for an account without a second factor** | the `0.97.1` [closure assessment](../rfcs/handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md), *What these RFCs leave* | a stolen session alone passes every step-up gate of such an account | [RFC 154](../rfcs/done/154-step-up-asks-every-account-for-a-proof.md), **Accepted 2026-12-06**; built as `0.98.0` | **Closed: shipped in `0.98.0`**. Every gate asks every account for a proof. Fourteen gated handlers, over thirteen commands, still check it only at the door, not in their transaction: [`0.99.0`'s scope](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md), F1 |
| **A second factor required for administrators** | [RFC 154](../rfcs/done/154-step-up-asks-every-account-for-a-proof.md) §8, 2026-12-06 (`@nabbisen`: *"Next RFC, after 154 (Recommended)"*) | RFC 154 accepted: the architect writes it next | [RFC 155](../rfcs/accepted/155-every-console-account-holds-a-second-factor.md), Accepted 2026-12-15; built in `0.100.0` | RFC 103 D6 already requires one of an administrator who issues a recovery link; since `0.98.0`, every other gate accepts an administrator's password. Placed as stage 2 of [`0.99.0`'s scope](../rfcs/handoffs/154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md) (F2); moved to `0.100.0` on 2026-12-12. RFC 155 is not written yet |
| **`chrono` is unmaintained** (RUSTSEC-2026-0543) | `0.98.0`'s Step 0 audit, 2026-12-08: an allowed warning, not a denial | before it becomes a denial, or a vulnerability is filed against it | a replacement, chosen by measuring `chrono`'s uses in `crates/` | `cargo audit` reports it on every run; the advisory lane denies only vulnerabilities, unsound and yanked crates |
| **Telling a renamed person their new name, by email** | `0.97.0`'s scope audit, F3 | RFC 101 has shipped, so a verified address exists to send to | an amendment to RFC 150, or its own RFC | until then, the rename's confirmation tells the administrator to tell the person |
| **A browser smoke job in CI**: one headless-Chromium sign-in from a second origin | [RFC 153](../rfcs/done/153-the-browser-returns-to-the-application.md) §8, accepted as a follow-up 2026-12-04 (`@nabbisen`: *"All your recommendations are accepted."*) | after `0.97.0` | a CI change: **dispatched 2026-12-11** for `0.99.0` ([dispatch](../rfcs/handoffs/153-the-browser-returns-to-the-application/0.99.0-browser-smoke-job-2026-12-11.md)), a lane, G25; **landed 2026-12-11** (`9dc30b15`) | RFC 153 §6's chain-walk tests model the browser's rule without a browser |
| **A rehearsal cannot render release notes on a release-prep branch** | `0.97.1`'s preparation, 2026-12-05: a rehearsal renders `## [Unreleased]`, which a prep branch leaves empty, so `release-artifacts.yml`'s notes-and-attestation job fails there (run `47522666858`) | before the next release's rehearsal | a CI change: **dispatched in `0.98.0`'s preparation, §A2**, rendering `Unreleased` while it has content and otherwise the section of `Cargo.toml`'s version | **Closed in `0.98.0`**: its rehearsal (`47955715052`, on `d9cc7c4`) ran with the change, 5 of 5 green |
| **A verification prompt inside the sign-in flow** | `0.97.0`'s scope, F5 | after `0.97.0`, on how many people have verified | its own RFC | RFC 152's `prompt=none` rule: no page appears under it |
| **Ten published metrics are never updated** | M5 stage 2's review, 2026-12-12: ten of the fourteen helpers in `crates/sui-id-store/src/metrics.rs` have no caller outside tests | to be scheduled by the architect; proposed for `0.100.0`. `sui_id_email_outbox_failed_total` was wired by the [mail and password conformance dispatch](../rfcs/handoffs/097-threat-model/0.100.0-mail-and-password-conformance-2026-12-14.md), landed 2026-12-14 (`d8eb0227`); nine remain | a correction under [RFC 006](../rfcs/done/006-metrics.md): wire each metric, or remove it from the catalogue and the guide | a constant `0` reads as a measurement, and the operator guide names `sui_id_email_outbox_failed_total` as the signal for failing mail |
| **A directory user's `email_verified`** | `0.97.0`'s scope, §5 | a relying party needs directory users' addresses verified | an RFC 101 follow-up | it is `false`, as RFC 101 D1 requires |

### Completed and withdrawn before the move

Six shipped and one withdrawn. No RFC was created for them: a Done RFC would
need closure metadata naming a reviewer and a date, and inventing either is the
failure this section exists to record. Their packages were removed with the
directory; the work itself is in the commits named here, and the package text
remains in git history at `6b5307d`.

| Work item | Landed |
|---|---|
| Fuzz matrix widened to all six targets | `d5e5402` |
| Fuzz seed corpus and CI corpus persistence | `8d446b0` |
| Stable clippy drift, rustc 1.98.0 | `b343a06` |
| RUSTSEC-2026-0285: rustls 0.23.41 → 0.23.45 | `536ffd5` |
| Federation sign-in fails closed (live defect) | `b2ecc5c` |
| Returning LDAP sign-in (by stable id) | `478ec5b` |
| `handlers/federation.rs` split — **withdrawn 2026-08-12**, not ready to execute; *Execution order* item 5 above still describes it | — |

## Completed arcs before the remediation programme

**Security-assurance arc — RFCs 078–086 (v0.63.2).** Created by
the architect audit
(`docs/security-assurance-audit-v0.63.1.md`). Recommended
sequencing — each step independently shippable:

| Step | RFC | Theme | Suggested release |
|---|---|---|---|
| ✅ 1 | [078](../rfcs/done/078-security-type-modeling-baseline.md) | Type modeling baseline (newtypes, secret redaction) | v0.64.0 |
| ✅ 2 | [080](../rfcs/done/080-refresh-rotation-atomicity.md) | Refresh rotation atomicity + reuse detection | v0.66.0 |
| ✅ 3 | [079](../rfcs/done/079-authorization-code-lifecycle-assurance.md) | Auth-code single-use by statement | v0.66.0 |
| ✅ 4 | [081](../rfcs/done/081-actor-scope-boundary.md) | Actor scope boundary | v0.67.0 |
| ✅ 5 | [082](../rfcs/done/082-authorization-decision-core.md) | Pure authorization core | v0.67.0 |
| ✅ 6 | [083](../rfcs/done/083-security-state-machine-testing.md) | State-machine proptest harness | v0.68.0 |
| ✅ 7 | [085](../rfcs/done/085-audit-event-completeness.md) | Audit completeness + atomicity | v0.68.0 |
| ✅ 8 | [084](../rfcs/done/084-fuzzing-untrusted-input-boundaries.md) | Fuzzing harness | v0.69.0 |
| ✅ 9 | [086](../rfcs/done/086-formal-model-checking-pilot.md) | Kani / TLA+ / Flux pilots (time-boxed) | evaluation only |

**Auth-core assurance arc (RFCs 078–086): COMPLETE as of v0.69.0.**

**Note — v0.65.0 took the token-foundation slot.** v0.65.0 shipped the
UI-security handoff's Unit 1 (WCAG AA contrast + explicit disabled tokens
+ a contrast CI test; see CHANGELOG). The auth-core suggested releases
above therefore shift forward by one (079 / 080 → v0.66.0, 081 / 082 →
v0.67.0, 083 / 085 → v0.68.0, 084 → v0.69.0); 086 stays evaluation-only.
Targets remain indicative, not commitments.

**UI-security contract — handoff units 1–6. ✅ COMPLETE as of v0.74.0.** The approved v2.3 UI/UX
contract defines six units. Unit 1 shipped in v0.65.0; Units 2–6 shipped
as RFCs 088–092 through v0.74.0. They build on the completed auth-core
primitives: the actor-scope boundary (081), authorization-decision core
(082), and audit completeness work (085).

The `ThemeToggle` contract landed in RFC 092 (v0.74.0): blocking
`theme-init.js`, `no-js` / `js` root-class swap, and a `<noscript>`
fallback.

**Mockup Integration epic — sixteen RFCs, Phase 0 → Phase 8.**
Introduced in v0.49.0. The full epic table and reading order live
in [`rfcs/README.md`](../rfcs/README.md) ("Proposed — Mockup
Integration epic"); the supporting artifacts were
`docs/mockup-integration/` (retired to history 2026-09-12, RFC 098 step 5; `git show 600d184:<path>`).

| RFC | Title | Priority | Notes |
|---|---|---|---|
| [RFC 004](../rfcs/done/004-federation.md) | OIDC federation (upstream IdP) | Shipped | Upstream OIDC relying-party federation |
| [RFC 005](../rfcs/done/005-pluggable-user-backends.md) | Pluggable user backends | Shipped | LDAP directory integration |
| [RFC 006](../rfcs/done/006-metrics.md) | Metrics and observability | Shipped | Prometheus endpoint |
| [RFC 008](../rfcs/done/008-third-party-posture.md) | Third-party posture / consent screen | Shipped | Dynamic registration and explicit consent for external RPs |
| [RFC 009](../rfcs/accepted/009-sql-backends.md) | Alternative SQL backends | **Refreshed 2026-11-25**; frozen for building (needs a freeze exception) | PostgreSQL / MariaDB / MySQL support |
| [RFC 025](../rfcs/accepted/025-multi-tenant-expansion.md) | Multi-tenant expansion | Low | Per-tenant namespaces (post-1.0) |

---

## Historical UI/UX hardening plan

The v0.42 → v0.48 UI/UX hardening plan is complete. Six phases (A–F)
addressed correctness gaps surfaced during a v0.41.0 implementation
review: the rendered UI was not matching the design contract the v0.40
handoff claimed had been met.

| Phase | Version  | Theme                                              | RFCs (planned)       |
|-------|----------|----------------------------------------------------|----------------------|
| **A** | v0.42.0  | Stop the bleeding (this release)                   | 048, 049, 050        |
| **B** | v0.43.0  | i18n completeness sweep                            | 051, 052, 053, 054   |
| **C** | v0.44.0  | Self-service unification (`/me/security/*`)        | 055, 056, 057        |
| **D** | v0.45.0  | Dangerous operations contract                      | 058, 059, 060        |
| **E** | v0.46.0  | Visual hierarchy + palette extension               | 061, 062, 063, 064   |
| **F** | v0.47.0  | Code structure (split `pages.rs` and admin.rs)     | 065, 066, 067        |
| —     | v0.48.0  | Buffer + RFC index / docs reconciliation           | 068, 069             |

The plan was intentionally correctness-first: visible polish (Phase E)
landed fifth, only after the underlying i18n, navigation, and
dangerous-operation contracts were honest. See
[`docs/src/contributing/`](../docs/src/contributing/) and the individual
proposed RFCs once they enter the repository at each phase start.

---

## Mockup Integration arc (v0.49.0 → )

Following Phases A–F, the project enters the **Mockup Integration
("MI") arc**: a controlled migration that adopts the
`sui-id-web-mockup-v0.4.8` UI/UX language into the product. Eight
phases (0 → 8), each backed by one or more `RFC-MI-NNN` documents
in `rfcs/proposed/`. v0.49.0 opens the arc with the Phase 0 planning
artifacts only — **no runtime code changes** — so subsequent
implementation work has an auditable baseline. The migration plan,
codebase handoff and mockup handoff package were
`docs/mockup-integration/` (retired to history 2026-09-12, RFC 098 step 5; `git show 600d184:<path>`).

| Phase | Target version | Theme                                                   | RFCs                          |
|-------|----------------|---------------------------------------------------------|-------------------------------|
| **0** | v0.49.0–0.49.1 | Planning + baseline inventory                           | RFC-MI-000 → `done/`          |
| **1** | v0.50.0–0.50.1 | CSS sharding; token mapping; theme decision             | RFC-MI-010–012 → `done/`      |
| **2** | v0.51.0–0.51.1 | Shell decision; CSRF; route-based tabs                  | RFC-MI-020–022 → `done/`      |
| **3** | v0.52.0        | Dashboard + audit read-only screens                     | RFC-MI-030, 031 → `done/`     |
| **4** | v0.53.0–0.53.1 | Auth surfaces + setup wizard                            | RFC-MI-041, 040 → `done/`     |
| **5** | v0.54.0        | Form system + danger zone                               | RFC-MI-050, 051 → `done/`     |
| **6** | v0.55.0        | Self-service `/me/security/*`                           | RFC-MI-060 → `done/`          |
| **7** | **v0.56.0**    | **OIDC consent UX (this release; Phase 7 complete)**    | RFC-MI-070 → `done/`          |
| **8** | v0.57.0        | Responsive + a11y hardening (MI arc done)               | RFC-MI-080 → `done/`          |
| —     | v0.57.1        | Dependency refresh: rand 0.10 + reqwest                 | RFC 069, 070 → `done/`        |
| —     | v0.58.0        | Dashboard action items                                  | RFC 073 → `done/`             |
| —     | v0.59.0        | Auditor role                                            | RFC 071 → `done/`             |
| —     | v0.60.0        | End-user app-access surface| **End-user app-access surface (this release)**          | RFC 072 → `done/`             |

Phase-1 blockers (`D-01` / `D-02` / `D-03` in the migration plan)
must be resolved before any code-level visual replacement starts:
component CSS sharding, path-based-tab preservation, and CSRF
threaded through `Shell` server-side. Target versions above are
indicative — not commitments. v1.0 designation continues to be
deferred (verification phase, spec §22).

---

## Completed (recent)

| Version | What shipped |
|---|---|
| v0.76.8 | **Workspace dep consolidation.** Sibling crate deps moved to `[workspace.dependencies]` in root Cargo.toml; each crate now uses `{ workspace = true }`. Version bumps now require changing one file only. **141/141 tests; all crates at 0.76.8.** |
| v0.76.7 | **Doc verification pass.** Spec/impl divergences corrected: RFC 004 amr claim corrected to 'fed' (not 'fed:{slug}'), held-state note added; RFC 008 consent_policy values corrected ('none'/'first_time'/'always'), scope_definition future-work note added. oidc-api.md: federation amr rows, 'not yet' list updated. upgrade.md: v0.76.x migration table + new routes + new CLI. operators.md: LDAP/federation/metrics/dynamic-reg operator sections. overview.md: LDAP/dynamic-reg/federation moved from 'Not in scope' to 'Supported'. **141/141 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.6 | **Full security audit of all 104 done RFCs.** Flaw 1 (Med): RFC 004 federation state_param not verified in callback — CSRF gap; fixed by storing upstream_state in FedState + ct_eq check in callback. Flaw 2 (High): admin password reset could set local credential on LDAP shadow user, bypassing LDAP auth; fixed by source check in reset_user_password. Confirmed clean: RFCs 010/019/026/038/058/071/077/088/089/001/003/006/069/070/090/020/008/005. **141/141 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.5 | **Security audit + doc pass.** P3 email_verified guard logic clarified; state cookie cleared on error paths; audit-doc §7/§9 updated to ✅ Shipped for RFCs 079–086; audit-events.md: federation/dynamic-reg/user-source events; configuration.md: user_source/federation_provider/metrics/new CLI cmds; oidc-api.md: POST /oauth2/register + federation sections; 'not yet' list updated. **141/141 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.4 | **RFC 004 (federation — upstream OIDC RP).** FederationProviderId; migrations 0037 (federation_provider, encrypted secret) + 0038 (federation_link, UNIQUE (provider_id, upstream_sub) P1); ProvisionMode/FederationProviderRow/FederationLinkRow; federation_provider + federation_link repos (6 tests); MasterKey::as_bytes(); AppState.http_client; FederationProviderConfig (env-indirected secret); startup sync; handlers: /start (PKCE+state-cookie P5), /callback (code exchange, nonce P5, email-collision P2, provision P3, MFA P4, AuthMethod::Fed session), /link skeleton; audit-matrix 50×50. **141/141 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.3 | **RFC 008 (third-party-posture bundle).** Migration 0035 (clients app-identity cols), migration 0036 (scope_definition seeded + client_registration_token); RegistrationSource/RegistrationTokenId; scope_definition + client_registration_token repos (8 tests); POST /oauth2/register (RFC 7591, P4/P5/P6); CLI issue-registration-token; consent screen with logo/homepage (P6); 7 i18n strings ×3 locales; audit-matrix 46×46. **135/135 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.2 | **RFC 009 Step 1 — `Backend` trait + `SqliteBackend`.** `sui-id-store::backend` module; `Backend` trait (dyn-compatible via type erasure); `SqliteBackend` (`Arc<Mutex<Connection>>`); `Database` rewrapped as `Arc<dyn Backend>`; public API identical, zero call-site changes; 5 backend tests. **127/127 tests; 0 clippy; all 5 CI gates PASS.** |
| v0.76.1 | **RFC 005 (pluggable user backends — LDAP).** `UserSource` trait + `InMemoryUserSource` + `LdapUserSource` (ldap3, `ldap` feature flag); RFC 4515 `escape_filter_value` (P1); migration 0034 (`users.source` + `users.external_stable_id` + partial unique index); `upsert_ldap_shadow`; `AuthMethod::Fed`; `UserSourceConfig` (env-indirected bind secret, P2); `try_login_with_cascade` in `auth.rs`; 10 new store tests; 45×45 audit matrix. **122/122 tests; all 5 CI gates PASS.** |
| v0.76.0 | **RFC 006 (Prometheus metrics endpoint).** `sui_id_store::metrics` module with 10 counters, 3 gauges, 2 histograms; global handle; `AppState.metrics`; call-site hooks (audit::append, email_outbox::enqueue, login outcomes, token issuance); `GET /metrics` (auth-gated, disabled-by-default — P5); migration 0033 (`metrics_token_hash`); `admin rotate-metrics-token` CLI; `metrics_enabled` config. **112/112 tests; all 5 CI gates PASS.** |
| v0.75.1 | **Docs: detailed write-ups for the six proposed post-1.0 RFCs** (004 federation, 005 LDAP user-source, 006 metrics, 008 third-party posture, 009 SQL backends, 025 multi-tenant). Each expanded into the canonical 15-section structure. All remain `Proposed`, no schedule, require owner direction + soak. **No code change; 107/107 tests; all 5 CI gates PASS.** |
| v0.75.0 | **Codebase audit pass.** RFC 088 gap fixed: 403 page now uses `error_403_auditor_title/body` (was showing generic copy). Audit-matrix gate: `auth.login.password_ok_mfa_required` added to matrix doc (43×43 bidirectional). ROADMAP stale RFC 085 link fixed. 10 dead i18n keys removed (old `*_empty` names, old `error_4xx/5xx` names, `signing_keys_rotate_warning`). `table_empty_row` removed from public exports (zero call sites post-RFC-092). 3 `get_summary` tests added. **107/107 tests; all 5 CI gates PASS.** |
| v0.74.0 | **RFC 092 (UI component suite).** ThemeToggle: `no-js`→`js` class swap, blocking `theme-init.js`, noscript fallback. `EmptyState` wired into users/clients/signing-keys/audit. `CopyField` (`readonly` + `role="status"`). `error_summary` (`role="alert"`). 10 i18n keys. CSS token fixes. **UI-security arc (RFCs 087–092) COMPLETE.** **104/104 tests; all 5 CI gates PASS.** |
| v0.73.0 | **RFC 091 (LoginContext rendering).** `LoginContext` enum in `sui-id-web`; trusted-name `OidcAuthorize` derivation via DB lookup; context-aware copy on login page (`AdminPanel` / `OidcAuthorize` / `SelfService`); 5 i18n keys. **104/104 tests; all 5 CI gates PASS.** |
| v0.72.0 | **RFC 090 (signing-key rotation confirm + settings pending-change).** Migration 0032; `pending_settings_change` repo (8 tests); `PendingChangeId` newtype; `pending_change` core domain (create/apply/cancel/purge); `GET /admin/signing-keys/rotate-confirm` + step-up revalidation on POST; SMTP `email_post` → pending-change redirect when password provided; `GET|POST /admin/settings/email/confirm`; 7 i18n keys; 4 audit events. **104/104 tests; all 5 CI gates PASS.** |
| v0.71.0 | **RFC 089 (step-up contract).** `sanitise_return_to` gains `STEP_UP_RETURN_ALLOWLIST` — non-allowlisted `?return_to=` falls back to `/me/security`. 12 unit tests. Recovery-code exclusion documented in `policy_for_session`. RFCs 089–092 proposed (UI-security units 3–6). **96/96 tests; all 5 CI gates PASS.** |
| v0.70.0 | **RFC 088 (auditor authorization matrix + read-only rendering).** 6 mutation-only GET routes corrected: `users_new_get`, three user confirm-GETs, `clients_new_get`, `clients_delete_confirm_get`, `signing_keys_delete_confirm_get` — all now return HTTP 403 for auditors (not 401-redirect). `HttpError::html_403_auditor()` helper added. 3 i18n keys. `can_write: bool` plumbed through all settings data structs. **96/96 tests; all 5 CI gates PASS.** |
| v0.69.0 | **RFC 084 + RFC 086 (fuzzing + formal verification pilot).** Six cargo-fuzz targets; smoke runs clean (1 000 iter each on openssl-free targets); nightly toolchain pinned; scheduled weekly CI job. TLA+ spec for RFC 080 rotation protocol (guarded = Inv1 holds; guard-less = Inv1 violated). Five Kani proof harnesses for RFC 082 P1–P5 under #[cfg(kani)]. Pilot reports: Kani(authorize)=Adopt, TLA+(rotation)=Adopt(doc), Flux=Defer. **96/96 tests; all 5 CI invariants PASS.** |
| v0.68.0 | **RFC 083 + RFC 085 (state-machine testing + audit completeness).** Three proptest state-machine harnesses (auth-codes, refresh-tokens, sessions) — 256 cases each, named INV_* invariants, 27s total. `audit::append_within_tx` for Class-A atomicity. `AuditReceipt`/`Audited<T>` types in `sui-id-core`. Normative audit coverage matrix (39 events at time of ship; now 43 with pending_change events added in v0.72.0) + CI gate. Fixed stale dashboard prefix. **96/96 tests; all 5 CI invariants PASS.** |
| v0.67.0 | **RFC 081 + RFC 082 (actor scope boundary + authorization decision core).** `Actor`/`AdminActor`/`ReadOnlyAdminActor`/`SelfActor` capability types; pure `authorize(role, action) -> Decision` table with exhaustive tests (P1–P5). All admin mutations now require `&AdminActor`; self-service requires `&SelfActor`; a privileged call without proof of privilege is a compile error. Last-admin safeguard delegates to the authz table. `require_admin` deprecated. **90/90 tests; all CI invariants unchanged.** |
| v0.66.0 | **RFC 079 + RFC 080 (auth-code lifecycle assurance + refresh-token rotation atomicity).** `consume` enforced by SQL predicate + rows-affected guard. Typestate pipeline (`ConsumedCode`→`BoundCode`→`PkceVerifiedCode`→`IssuableGrant`) in `exchange_code`. `begin_rotation` closes the 3-closure TOCTOU race with a single-tx rows-affected arbitration; `RotationLookup` makes reuse-detection explicit. Migration 0031. **90/90 tests; all CI invariants unchanged.** |
| v0.65.1 | **RFC 087 (clippy/rustfmt baseline cleanup).** All four buildable crates clippy-clean (`--all-targets -D warnings`) and fmt-clean under Rust 1.96. Fixes across sui-id-web (16), sui-id-shared (2), sui-id-store (16 lib + test-target), sui-id-i18n (3). 31 files reformatted. No logic change. **78/78 tests; all CI invariants unchanged.** |
| v0.65.0 | **WCAG AA contrast correction — token foundation (UI/UX handoff unit 1).** Dark-mode AA defect fixed (all 5 colour pairs were failing, worst 1.5:1). Light-mode fills darkened to pass AA. Explicit `--fg-disabled`/`--bg-disabled` tokens; `button:disabled` wired to explicit tokens. Contrast CI test (`tokens/tests.rs`) validates all pairs in 3 modes. Dangling `--surface-overlay` reference fixed. **78/78 tests; all CI invariants unchanged.** |
| v0.62.0 | **RFC 075 + RFC 076 (soak cleanup).** Mechanical file splits: `admin.rs`→`admin/`, `backup.rs`→`backup/`, `main.rs`→`cli.rs`. Full `configuration.md` reference (10 fields, env vars, flags, examples). **175/175 tests; all CI invariants unchanged.** |
| v0.61.0 | **RFC 074 (Navigation + UX polish).** User-menu dropdown replaces flat Security link. "Apps" nav label. Settings: Basic→General, Other→Advanced. Migration 0030 (`last_login_at`); last-login anti-phishing line on `/me/security/overview`. 6 i18n keys. **175/175 tests PASS; all CI invariants unchanged.** |
| v0.60.1 | **v0.60.1 (Documentation).** CHANGELOG dated; README and docs updated for three-role model and UX-rethink arc; RFC 074 filed. No code changes. |
| v0.60.0 | **RFC 072 (End-user app-access surface).** Migration 0029 (`user_consent.last_used_at`). `list_for_user`, `revoke_with_tokens`, `touch_last_used` repo helpers. `TokenSet.user_id` for best-effort `last_used_at` update at token exchange. `MeTab::Apps` + `render_me_apps`. `GET /me/apps` + `POST /me/apps/{id}/revoke`. 9 i18n keys. **175/175 tests PASS; all CI invariants unchanged.** |
| v0.59.0 | **RFC 071 (Auditor role).** `users.role` column (migration 0027) + `audit_log.actor_role` (0028). `Role` enum with `is_admin()` / `can_read_admin()`. `CurrentAdminOrAuditor` extractor on all GET admin routes. `can_write: bool` in 5 render functions hides mutation controls from auditors. Role-change UI on user detail with last-admin safeguard. 7 new i18n keys. **175/175 tests PASS; all CI invariants unchanged.** |
| v0.58.0 | **RFC 073 (Dashboard action items).** Getting Started checklist (3 items, ☐/✓ ABDD-safe text indicators) + 4 new action items (admins without MFA, old signing key, stuck outbox, pending resets). 4 new read-only repo helpers. 8 i18n keys (×3 locales). `.action-items-list` and `.checklist` CSS. **228/228 tests PASS; all CI invariants unchanged.** |
| v0.57.1 | **Dependency refresh: RFC 069 (rand 0.10) + RFC 070 (ureq → reqwest).** rand 0.8→0.10 via getrandom; `OsRng.fill_bytes` (×10), `SaltString::generate`, `SigningKey::generate` (Option B: Zeroizing + from_bytes) all migrated. ureq removed; `HibpClient` trait made async via async-trait; `HttpHibpClient` rebuilt on reqwest 0.12. Bug fixed: enforce_hibp now properly awaits the check instead of blocking the tokio thread. **228/228 tests PASS; all CI invariants unchanged.** |
| v0.57.0 | **Phase 8 complete — MI arc fully closed: RFC-MI-080 (UI Regression + A11y Hardening).** Skip link added to Shell and AuthShell (WCAG 2.4.1). `<header role="banner">`, `<main id="main-content">`. `@media (max-width: 480px)` and `(max-width: 360px)` breakpoints added. New i18n key `a11y_skip_to_main`. Six verification matrices committed (`docs/src/mockup-integration/`). **16/16 MI RFCs in `done/`. `inline-style-bound` = 0. 228/228 tests PASS.** |
| v0.56.0 | **Phase 7 complete: RFC-MI-070 (OIDC Consent UX). `inline-style-bound` reaches 0.** Four inline styles in `pages/oidc.rs` eliminated via `.consent-card`, `.consent-intro`, `.consent-scope-list`, `.consent-scope-item` classes. Scope item structure improved. PKCE/redirect validation unchanged. 15/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.55.0 | **Phase 6 complete: RFC-MI-060 (Self-Service Security Tab Integration).** Password-change page (`render_password_change`) updated: `show_nav=true`, `current="me"`, tab strip added. All six `/me/security/*` routes now consistently render `.route-tabs` with `aria-current="page"`. MFA enable/disable decision documented (Option 2: self-service + admin reset). Cancel link updated to `/me/security/overview`. Form actions migrated to `.form-actions`. No i18n changes. `inline-style-bound` = 4 (unchanged). 14/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.54.0 | **Phase 5 complete: RFC-MI-050 (Form System) + RFC-MI-051 (Danger Zone).** Two new form CSS primitives (`.field--required`, `.review-summary`) added to `forms.rs`. User detail page restructured: action buttons moved from header into a `.danger-zone` section at the bottom. New i18n key `user_detail_danger_zone_body` (×3 locales). All confirmation routes unchanged. `inline-style-bound` **5 → 4**. 14/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.53.1 | **Phase 4 complete: RFC-MI-040 (Setup Wizard UX).** `StepState` enum + `SetupStep` struct added to `components/setup.rs` (re-exported from `components.rs`). `.setup-steps` nav container class and `.setup-step__label--{current,done,upcoming}` classes replace the two inline style= attributes in `setup_step_indicator()`. `inline-style-bound` **7 → 5**. 12/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.53.0 | **Phase 4 opens: RFC-MI-041 (Authentication Surfaces).** Ships ahead of MI-040 at user request. Three inline styles eliminated in `pages/auth.rs` (login forgot-password link, MFA QR code, password-change card). Three new CSS classes: `.auth-meta-link`, `.qr-display`, `.card--narrow`. ABDD: `FlashKind::aria_role()` added to `common.rs` — `Error` → `role="alert"`, `Info`/`Warn` → `role="status"`. **Zero copy / zero i18n changes** (security review confirms anti-enumeration wording byte-identical). `inline-style-bound` **10 → 7**. 10/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.52.0 | **Phase 3 complete: RFC-MI-030 (Dashboard) + RFC-MI-031 (Audit + Tables).** Dashboard: warning callout migrates to `.callout--warning`; 4 sparkline inline styles eliminated via `.sparkline-{container,header,title,legend}` classes. Audit: `.cell-id`, `.cell-nowrap`, `.cell-actions` added to `tables.rs`; applied to `audit_row_view`; filter row inline style eliminated via `.filter-bar` class. Total: **6 inline styles eliminated; `inline-style-bound` 16 → 10**. 9/16 MI RFCs in `done/`. **228/228 tests PASS.** |
| v0.51.1 | **Phase 2 complete: RFC-MI-022 (Route-Based Tab Component).** `.route-tabs` + `.route-tabs__link` CSS added. `RouteTab` + `route_tabs()` fn. `MeTab::Password` added. Both tab helpers migrated. `inline-style-bound` 17 → 16. **228/228 tests PASS.** |
| v0.51.0 | **Phase 2 opens: RFC-MI-020 (Shell Layout decision) + RFC-MI-021 (Server-Rendered CSRF).** Shell: keep top-nav decision recorded; no structural code change. CSRF: Shell now requires `csrf_token: String`; Nav renders token directly into sign-out form hidden field; `logout-csrf.js` removed. 27 Shell call sites updated; 5 render function signatures updated. Sign-out works with JS disabled. **228/228 tests PASS; 0 warnings; all 4 CI invariants unchanged.** |
| v0.50.1 | **Phase 1 complete: RFC-MI-011 (Token Mapping + Visual Primitives) + RFC-MI-012 (Theme Persistence).** Zero new CSS tokens (mockup vocabulary is a strict subset of the product's). Three CSS primitives adopted: `.callout` + tone variants (→ `cards.rs`), `.field__error` + `.field--invalid` (→ `forms.rs`), `.dl-grid` (→ `utilities.rs`). Theme persistence: **Option A chosen** (preserve `localStorage` model, no code change). Phase-1 blockers D-01/D-02/D-03 status: D-01 resolved (v0.50.0); D-02 and D-03 owned by Phase 2 (RFC-MI-022 and RFC-MI-021). **228/228 tests PASS; 0 warnings; all 4 CI invariants unchanged.** |
| v0.50.0 | **Phase 1 opens: RFC-MI-010 (Component CSS Sharding).** `components.rs` (1094 lines) split into 11 bounded shards under `components/` (badges, banners, buttons, cards, chrome, confirm, forms, setup, tables, tabs, utilities). `StatusKind` + `status_badge` moved to `badges.rs`; re-exported from `components.rs` for backward compatibility. `components_css()` fn (OnceLock-cached) replaces the former `COMPONENTS_CSS` const — produces a byte-identical CSS body to v0.49.x. Phase-1 blocker `D-01` (CSS sharding) resolved. **228/228 tests PASS; 0 warnings; all 4 CI invariants unchanged.** |
| v0.49.1 | **Phase 0 of the Mockup Integration arc completes.** The six baseline-inventory documents specified by `RFC-MI-000` (`screen-map.md`, `dangerous-action-map.md`, `tab-routing-delta.md`, `token-delta-draft.md`, `i18n-copy-delta-draft.md`, `route-render-handler-map.md` + a `README.md` index) ship under `docs/mockup-integration/inventory/`. Headline findings: zero new CSS tokens (mockup vocabulary is a strict subset of the product's), 18 dangerous-action values reduce to 9 link-rewrites + 5 do-not-implement + 3 step-up-policy-deltas + 1 inline-only, the 382 mockup-only i18n keys are mostly renames (~58 net-new keys × 3 locales = ~174 translation entries). `RFC-MI-000` moves to `rfcs/done/` with `Status = Implemented (v0.49.1)`. **No runtime code change**; CI invariants unchanged; 228/228 library tests PASS. |
| v0.49.0 | **Opens the Mockup Integration ("MI") arc.** Sixteen `RFC-MI-NNN` documents added to `rfcs/proposed/` (Phase 0 → Phase 8 plan); supporting planning artifacts placed under `docs/mockup-integration/` (migration plan, codebase handoff, mockup handoff package) and `docs/development-specification.md` (v3 spec). `rfcs/README.md` rewritten to surface the MI namespace and the eight-phase implementation order. Phase-1 blockers `D-01`/`D-02`/`D-03` restated. Workspace version → 0.49.0. **No runtime code changes**: CI invariants unchanged at their v0.48.4 values (228/228 floor unaffected; text-leaks 0; inline-style-bound 16; css-tokens green; semantic-palette-parity 12×3). |
| v0.48.4 | **Setup UX.** (1) Setup token moved from text-input to URL parameter: startup now prints a full URL (`/setup?token=xxx`), the welcome screen forwards it to `/setup/admin?token=xxx`, and the admin form holds it as `<input type="hidden">` — operators no longer copy-paste a raw token string. Token travels through language PRG redirects and error re-renders unchanged. (2) Chinese (`中文`) removed from setup wizard language picker — core i18n covers ja and en only; showing zh would be misleading. 228/228 PASS; 0 warnings. |
| v0.48.3 | **Verification-phase bug: `email` claim absent from ID token.** External RP reported `JSON error: missing field 'email'` at OIDC callback. `IdTokenClaims` had no `email`/`email_verified` fields; only the UserInfo endpoint returned them. OIDC Core §5.1: `email` scope SHOULD populate those claims in the ID token too. Fix: added `email: Option<String>` + `email_verified: Option<bool>` (both `skip_serializing_if = "Option::is_none"`) to `IdTokenClaims`; `issue_token_set` takes a new `user_email: Option<(&str, bool)>` param; `exchange_code` passes it from the already-fetched user row; `exchange_refresh` adds a conditional `users::get` only when scope includes `"email"`. Accounts without email → field omitted (not null). `email_verified` faithfully reflects `email_verified_at IS NULL`. 228/228 tests PASS; 0 warnings; CI PASS. |
| v0.48.2 | **Second verification-phase release (verification-pass buffer).** Six issues from the same real-environment round that produced v0.48.1. **Bug 1** (`::selection` invisible): `--accent-default` + `--fg-on-accent` replaces `--accent-subtle`. **Bug 5** (`/me/security/overview` i18n): 3 hardcoded/miskeyed strings replaced with 3 new keys (`me_overview_label_mfa_totp`, `me_overview_label_passkeys`, `me_overview_no_recent_events`) × en/ja/zh. **Issue 4** (setup wizard language): explicit 3-button picker on welcome screen, `?lang=xx` → LANG_COOKIE set (PRG) → all subsequent wizard steps auto-locale via existing RequestLocale. **Issue 6** (footer a11y labels): `<ul role="note">` / `<li class="app-footer__a11y-item">` with `cursor: default` and caption sizing — passive informational badges, not interactive. **Issue 7** (tagline prominence): caption-size + muted + opacity 0.75. **Bug 8** (mobile responsive): first `@media (max-width: 768px)` in codebase; `.app-nav__link { white-space: nowrap }` + `td/th { white-space: nowrap }` + `.cell-wrap` opt-out class; nav horizontal-scroll, main padding shrink, footer column stack. Tests stable at 228/228; 0 warnings; CI invariants PASS. |
| v0.48.1 | **First verification-phase hotfix.** Three lock-out / main-feature bugs surfaced during actual-environment testing of v0.48.0 at localhost:8801 — all CSP-related. **Bug 2** (CSP `script-src 'self'` blocking 3 inline `<script>` blocks + 3 inline `onclick=` handlers → theme toggle, clipboard copy, sign-out all silently failed): externalised the inline JS into `/static/theme-init.js`, `/static/copy.js`, `/static/logout-csrf.js`; theme buttons keep only `data-theme-value` attributes and `theme-init.js` attaches listeners on DOM-ready. **Bug 3** (sign-out → /admin redirect loop): subsumed by Bug 2 fix — CSRF token injection script now runs. **Bug 9** (401 lock-out after restart, "Back home" loops to /admin): `html_error_response` now redirects `CoreError::Unauthenticated`+HTML to `/admin/login` instead of rendering a 401 page; `pages/error.rs` "Back home" is context-aware (401 → /admin/login, else → /). Tests stable at 228/228; 0 workspace warnings; CI invariants all PASS. No new RFC consumed (hotfix scope). Six other v0.48.0 issues (`::selection` color, /me/security/overview i18n, mobile responsive on nav + tables, setup wizard language picker, footer a11y label intent, title tagline restraint) deferred to v0.48.2 — none of them lock operators out. |
| v0.48.0 | **Phase F (final buffer)** — RFC 068 (`handlers/me_security.rs` 1099 LOC → 7 sub-modules, Rust 2018+ style; all under 500 LOC) + RFC 067 (inline-style discipline: 119 → 16 with 40+ utility classes in `components.rs`; new CI bound `inline-style-bound` at 20). Pre-existing warning cleanup: 5 issues cleared (dead `mailer`/`title`, `_caches`/`_clock` rename for API symmetry, `decrypt_field` allow(dead_code)). 0 workspace warnings. Phase F closes; project enters verification phase. **No v1.0-rc/pre tag is scheduled from this release** — sufficient soak, external review, and integration verification precede any v1 designation. |
| v0.47.1 | **Phase F (continued)** of the UI/UX hardening plan — RFC 066 (`handlers/admin.rs` 1531 LOC → 8 sub-modules under `admin/`, Rust 2018+ module style; every file under spec's 500-LOC ceiling, umbrella 55 LOC; public route paths unchanged through `pub use {submodule}::*;` re-exports). Hygiene: 14 `#[derive(...)]` attributes lost during extraction were re-attached from the original; 85 unused-import warnings auto-pruned by `cargo fix`; `_silence_state*` dead-code suppressors removed (the split made them unnecessary). RFC 067 (inline-style discipline) + `handlers/me_security.rs` split deferred to v0.48.0, the final Phase F buffer release. |
| v0.47.0 | **Phase F (partial)** of the UI/UX hardening plan — RFC 065 (`pages.rs` 4170 LOC → 22 sub-modules under `pages/`, Rust 2018+ module style throughout; every file under spec's 500-LOC ceiling; sub-directory splits for `settings/` and `me_security/`; public API surface unchanged through `pub use {submodule}::*;` re-exports). Build hygiene: 22 unused-variable warnings cleared; 7 genuine dead code removals (`let csrf_*`/`let *_url` from pre-Phase-D row buttons). RFC 066 (admin.rs split) deferred to v0.47.1; RFC 067 (inline-style discipline) + `handlers/me_security.rs` split deferred to v0.48.0. |
| v0.46.0 | **Phase E** of the UI/UX hardening plan — RFC 061 (semantic palette extension: 12 new tokens completing `--{semantic}-subtle` + `--fg-on-{semantic}` triples for danger/warning/success/info × light/dark/auto-dark; closes v0.44.0 `.banner--success` regression where `--success-subtle` was used but undeclared; new CI job `semantic-palette-parity` enforces structural completeness), RFC 062 (card variants `.card--warn`, `.card--info`, `.card--success`, `.card--callout` over `.card` base; 2 inline `border-left` migrations), RFC 063 (dashboard signal/noise reorder: recent events promoted above stats with `.card--info`, sparkline demoted to h3+opacity), RFC 064 (`empty_state()` + `table_empty_row()` primitives replacing 5 ad-hoc `<p class="muted">No X yet.</p>` sites). |
| v0.45.0 | **Phase D** of the UI/UX hardening plan — RFC 058 (step-up enforcement on 4 dangerous routes: `users_set_disabled`, `clients_set_disabled`, `mfa_disable`, `passkey_delete`), RFC 059 (`<ConfirmScreen>` shared component; 5 `render_confirm_*` functions delegate to one template), RFC 060 (audit-note rollout: 7 use cases gain `reason` parameter, 8 handlers migrate to new `ConfirmedReasonForm`, self-service routes write canonical `"self"` note, reason textarea added to all 5 confirm screens). Latent bypass closed: 5 routes accepted POSTs without `_confirmed=1`; now enforced server-side. New docs page `guides/dangerous-operations.md`. |
| v0.44.0 | **Phase C** of the UI/UX hardening plan — RFC 055 (consolidate self-service onto `/me/security/*`: 9 handlers moved, `render_profile` removed, Nav "Profile" → "Security", 301 redirect for the GET endpoint, all old POST routes deleted), RFC 056 (recovery codes remaining: new `count_recovery_codes_remaining()` + i18n template replacing the hardcoded `0`), RFC 057 (language save confirmation banner via `?saved=1`), RFC 054 (aria-label sweep: 3 sites remaining after RFC 051's incidental fixes, now done). Bug fix: `.banner` CSS family was used in code but never declared — added in this release. |
| v0.43.0 | **Phase B** of the UI/UX hardening plan — RFC 051 (per-screen i18n completeness audit: 95 hardcoded JA strings → 0 across every render function in `pages.rs`; ~100 new typed Strings fields with ja/en/zh values), RFC 052 (status word + empty placeholder vocabulary unification, completing pre-existing partial work), RFC 053 (copy-button i18n contract, last call site `audit_row_view`). Bug fix: missing Chinese option on `/me/security/language`. Language self-name discipline (`locale_native_*`). RFC 048 grep widened to catch 28 additional brace-missing sites missed in v0.42.0. RFC 054 deferred to v0.44.0. |
| v0.42.0 | **Phase A** of the UI/UX hardening plan — RFC 048 (48 `t.xxx` literal-leak fixes), RFC 049 (CSS token freeze + 7 typo fixes), RFC 050 (admin chrome i18n: Nav, Footer, ThemeToggle). Plus the `/me/security/*` locale-resolution fix. Two new CI invariants (`text-leaks`, `css-tokens`). |
| v0.41.0 | RFC 040 completion (`/me/security/mfa`+`/sessions`), RFC 045 (user disable reason), RFC 046 (audit copy-ID), RFC 047 (dev summary + secret rotation) |
| v0.40.0 | RFC 040 (`/me/security` tabs initial), RFC 041 (HIBP consistency), RFC 042 (error i18n), RFC 043 (dashboard events), RFC 044 (state-word contract) |
| v0.39.0 | RFC 038 (consent screen), RFC 039 (settings i18n complete) |
| v0.38.0 | e2e coverage (RFC 030/033/035), audit-events doc, settings i18n section headers |
| v0.37.0 | RFC 029 pass 2 (dynamic locale), RFC 035 (user detail), RFC 036 (docs/Phase 5) |
| v0.36.0 | RFC 030 (dangerous ops confirm), RFC 031 (dashboard prompts), RFC 033 (audit), RFC 034 (passkey+empty) |
| v0.35.0 | RFC 032 (dev mode banner), RFC 029 first pass (admin i18n) |
| v0.34.0 | RFC 002 (i18n: zh locale, Formatters, audit labels, dir=, per-recipient locale) |
| v0.33.0 | RFC 001 (email outbox + retry worker) |
| v0.32.0 | RFC 017 (UI/UX contracts), RFC 023 (visual design system), RFC 024 (doc consolidation) |
| v0.31.0 | RFC 014 (hot-path caches), RFC 028 (copy buttons) |
| v0.30.0 | RFC 013 (async DB layer — full implementation + test fixes) |
| v0.29.13 | RFC 026 (admin logout), RFC 027 (client scope UX), dup-username bug fix |
| v0.29.12 | RFC 013 async DB layer initial |
| v0.29.10–11 | RFC 021/022 (schema invariants, boolean CHECKs, migration safety) |

Full history: [CHANGELOG.md](../CHANGELOG.md)

---

## Status

> **Stale as of 2026-09-16.** This section is historical: it predates the
> remediation programme and describes a phase the project has left. The present
> state is *Active plan — security and release-assurance remediation* at the top
> of this file. The text below is kept unedited.

**v0.60.0** completes the UX-rethink arc (RFCs 071, 072, 073) identified
in the post-MI-arc audit. All three targeted gaps are closed:

- RFC 073 (v0.58.0) — Dashboard action items
- RFC 071 (v0.59.0) — Auditor role (read-only admin access)
- RFC 072 (v0.60.0) — End-user app-access surface (`/me/apps`)

**v0.62.0** completes all verification-soak items identified during
the v0.61.0 audit (RFC 075: file-size refactor, RFC 076: configuration
reference). The project is now in **verification soak**.

The remaining open requirements for a v1.0 designation are external
to this repository:

1. **External OIDC integration verification** — run sui-id against a
   real relying party (e.g. a web app using `openid-client` or Passport).
2. **Optional second-party security review** — code review by a party
   other than the primary author.

All planned engineering work is complete. The remaining `rfcs/proposed/`
items (RFC 004, 005, 006, 008, 009, 025) are post-1.0 exploratory work;
none are scheduled.

All 16 MI RFCs across Phases 0–8 are implemented and in
`rfcs/done/`. The arc spanned v0.49.0 through v0.57.0.

Final metrics against v0.48.4 baseline:

| Metric | v0.48.4 baseline | v0.57.0 |
|---|---|---|
| `inline-style-bound` | 17 | **0** |
| MI RFCs completed | 0 | **16 / 16** |
| CSS shards | 1 monolith | **11 bounded shards** |
| Skip link | absent | **present (WCAG 2.4.1)** |
| No-JS sign-out | JS required | **server-rendered** |
| Responsive breakpoints | 768px only | **768 / 480 / 360px** |
| `inline-style-bound` ceiling | 119 (pre-v0.48.0) → 16 (v0.48.4) → 20 (MI arc limit) | **0** |

The project remains in **verification phase**. The MI arc
completion is a quality milestone, not a v1.0 gate.
**No release will start with v1 until sufficient soak, external
review, and integration verification have occurred.**

---

## Constraints and non-goals (pre-1.0)

- **Single realm.** All users share one namespace. Per-tenant isolation is
  RFC 025, post-1.0. See [the operator guide](../docs/src/guides/operators.md),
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
  See [the translator guide](../docs/src/contributing/translators.md).
