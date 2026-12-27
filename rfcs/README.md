# sui-id RFCs

Design notes for sui-id features and policies. Each RFC scopes
one piece of work in enough detail that it can be reviewed without a
second design pass — but no more than that.

These are not blanket commitments. The [ROADMAP](../ROADMAP.md)
sets which of these will actually ship and in what order. An RFC in
`proposed/` is still under review and must not be implemented. Only an
RFC in `accepted/`, with repository-visible approval metadata, is eligible
for implementation, but coding remains prohibited until every declared
implementation prerequisite has repository-visible passing evidence.

## How this directory works

The lifecycle is governed by
[RFC 000 — RFC lifecycle policy](./done/000-rfc-lifecycle-policy.md).
Briefly:

- **`proposed/`** — open for review and discussion. Implementer
  should not yet start work; the design may change.
- **`accepted/`** — design review is complete and approval is recorded
  in the RFC. This is the only implementation-eligible state, but it is not
  sufficient by itself: coding remains prohibited until its declared
  implementation prerequisites have repository-visible passing evidence.
- **`done/`** — implemented and shipped. The RFC is now a
  historical record of the design decisions.
- **`archive/`** — withdrawn or superseded. Preserved as
  evidence the design was considered.

Files do not move out of `done/` or `archive/` after they land
there. Numbering is permanent: a file's RFC number is assigned
at creation and never changes, even if the file moves between
folders.

## A note on namespaces

Most RFCs in this directory share a single sequential numbering line
(`001-…`, `002-…`, … `087-…` at the time of writing; the next free
slot is `104`). One **parallel namespace** also exists:

- **`RFC-MI-NNN-*`** — the **Mockup Integration epic**, introduced
  in v0.49.0. These RFCs cross-reference each other heavily by their
  `MI-NNN` identifiers (`RFC-MI-020` depends on `RFC-MI-010`,
  `RFC-MI-021`, `RFC-MI-012`, etc.); they were authored together as a
  coherent eight-phase plan and are introduced under their original
  numbering so the cross-reference graph stays intact. The supporting
  planning artifacts (migration plan, codebase handoff, mockup
  handoff package) were `docs/mockup-integration/`
  (retired to history 2026-09-12, RFC 098 step 5; `git show 600d184:<path>`).

  When a new MI RFC is created, take the next slot in the MI line
  (the existing set occupies `MI-000`, `010`–`012`, `020`–`022`,
  `030`–`031`, `040`–`041`, `050`–`051`, `060`, `070`, `080`; gaps
  are deliberate to leave room for siblings within each phase). When
  a new non-MI RFC is created, take the next slot in the main line
  (`069`, then `070`, …).

  Numbers in either namespace are permanent and never re-used, per
  RFC 000.

## Index

### Accepted — design-approved and implementation-eligible

| RFC | Title | Milestone | Implementation owner |
|---|---|---|---|
| 093 | [Build, Toolchain, and Release-Gate Contract](./done/093-build-toolchain-release-gates.md) | M1a, M1b | the mid-capability model |
| 094 | [Transactional Audit Completeness and Typed Event Registry](./done/094-transactional-audit-registry.md) | **Implemented (v0.88.0), closed 2026-11-08** — M2a, M2b ([M2b assessment](./handoffs/094-transactional-audit/m2b-adversarial-assessment-2026-11-08.md)) | the mid-capability model (implementation and testing agent) |
| 095 | [Dynamic Client Registration Transaction and Validation](./done/095-dynamic-client-registration-transaction.md) | **Implemented, M3 closed 2026-10-25** | the mid-capability model (implementation and testing agent) |
| 096 | [Upstream OIDC Federation Validation](./done/096-upstream-oidc-federation-validation.md) | **Implemented (v0.93.0)**; M4-A closed 2026-10-17, M4-B closed 2026-11-23 | the mid-capability model (implementation and testing agent) |
| 098 | [Documentation Authority and Reconciliation](./done/098-documentation-authority-reconciliation.md) | M5 | mid-capability model |
| 139 | [Getting Started leaves its warnings in other documents](./done/139-getting-started-leaves-its-warnings-elsewhere.md) | **Implemented (v0.101.0), closed 2026-12-27** — documentation only | the mid-capability model (implementation and testing agent) |
| 102 | [Authentication that cannot be audited does not succeed](./done/102-authentication-fails-closed-without-audit.md) | **Implemented, closed 2026-09-22** | mid-capability model |
| 103 | [Administrator-issued account recovery](./done/103-administrator-issued-account-recovery.md) | **Implemented, closed 2026-09-24** | mid-capability model |
| 110 | [An RFC header may not legislate](./done/110-rfc-header-governance-guard.md) | cycle A | mid-capability model |
| 115 | [Creating a user without choosing their password](./done/115-user-creation-without-a-password.md) | cycle A | mid-capability model |
| 116 | [Gate contracts: one source, one gate each](./done/116-gate-contracts.md) | cycle B | mid-capability model |
| 117 | [Owner decisions must be verifiable](./archive/117-verifiable-owner-decisions.md) | stages 0/0b landed; 1–3 need the key | mid-capability model |
| 118 | [A credential change clears the lockout, and the user is told](./done/118-lockout-clears-on-credential-change.md) | cycle B, head | mid-capability model |
| 105 | [Audit notes: escape attribute values](./done/105-audit-note-escaping.md) | cycle A; **no independent design review — see its header** | mid-capability model |

Acceptance makes an RFC implementation-eligible, but coding remains prohibited
until its declared implementation prerequisites have repository-visible
passing evidence.

On 2026-07-28 RFCs 094, 095 and 096 were returned to `proposed/` under RFC 000's
return-for-review rule, following owner-approved material amendments to their
scope and prerequisites. **That return closed on 2026-08-27**: each was reviewed
by the implementation role, which authored none of them, and re-accepted by
`@nabbisen`. Each RFC's `Independent design review` field records which role
reviewed it and what that role checked. Prior acceptances remain in history.
**That field's name overstates what those reviews were** — see
*Errata: the `Independent design review` field* below.

### Proposed — security and release-assurance remediation (097, 099–101)

These RFCs implement the active remediation programme in
[`ROADMAP.md`](../ROADMAP.md). Proposal status assigns their permanent numbers
and permits design review only; it does not authorize implementation.

| RFC | Title | Milestone |
|---|---|---|
| 097 | [Current Threat Model and Security-Assurance Baseline](./accepted/097-current-threat-model.md) **(Accepted 2026-11-23)** | M5 |
| 099 | [Operational Hardening and Soak Readiness](./proposed/099-operational-hardening-soak-readiness.md) | M6–M7 |
| 101 | [Email lifecycle: verification and change](./done/101-email-lifecycle-verification-and-change.md) **(Implemented, v0.97.1)** | Refreshed 2026-11-16 against the code, with its design unchanged: still nothing verifies an address, federated users included, and a directory user's email belongs to the directory. RFC 150 depends on it for an administrator's email change |
| 100 | [Master-Key Rotation Crash Recovery](./done/100-master-key-rotation-recovery.md) **(Implemented, v0.94.0)** | [design review](./handoffs/100-master-key-rotation/design-review-2026-11-14.md) · [100-master-key-rotation](./handoffs/100-master-key-rotation/README.md) — refreshed against the code as built on 2026-11-14 (K07 is the database phase; three open crash prefixes measured). Its build still waits for the crash-injection harness's approval. Two small rotation fixes ahead of it are `0.91.0` stage 1 |

### Proposed — operational and repair work (104–115)

Carried under a `roadmap/` directory from 2026-09-10 until 2026-09-22, when
`@nabbisen` ruled that implementation handoffs live under `rfcs/handoffs/`,
now and in future. RFC 000 requires every handoff directory to correspond to
an RFC number, and leaves to each project what an RFC may cover. **The move
approved nothing** — every one of the twelve was Proposed after it, and each
that has since changed status did so on its own acceptance or closure, not on
the move. The paths below are current.

| RFC | Title | Handoff |
|---|---|---|
| 104 | [Audit event labels shown, and bound to the registered events](./accepted/104-audit-event-labels.md) **(Accepted 2026-12-28)** | [104-audit-event-labels](./handoffs/104-audit-event-labels/README.md) |
| 106 | [Backup restore fails closed](./done/106-backup-restore-hardening.md) **(Implemented, v0.101.0)** | [106-backup-restore-hardening](./handoffs/106-backup-restore-hardening/README.md) |
| 107 | [`sui-id --help` names every subcommand the binary accepts](./done/107-cli-help-completeness.md) **(Implemented, v0.93.0)** | [107-cli-help-completeness](./handoffs/107-cli-help-completeness/README.md) |
| 108 | [Every control sui-id offers can succeed](./done/108-client-confirm-screens.md) **(Implemented, v0.101.0)** | [108-client-confirm-screens](./handoffs/108-client-confirm-screens/README.md) |
| 109 | [One request has one ID](./done/109-request-id-span.md) **(Implemented, v0.101.0)** | [109-request-id-span](./handoffs/109-request-id-span/README.md) |
| 111 | [Reconcile `rfcs/README.md`'s template with what G11 enforces](./proposed/111-rfc-template-reconciliation.md) | [111-rfc-template-reconciliation](./handoffs/111-rfc-template-reconciliation/README.md) |
| 112 | [Refuse to run against a database this build does not understand](./done/112-schema-version-fail-closed.md) | [112-schema-version-fail-closed](./handoffs/112-schema-version-fail-closed/README.md) |
| 113 | [Test modules live in their own files](./proposed/113-test-file-organization.md) | [113-test-file-organization](./handoffs/113-test-file-organization/README.md) |
| 114 | [Reconcile `docs/ui-ux-contracts.md` with the code](./proposed/114-ui-contract-reconciliation.md) | [114-ui-contract-reconciliation](./handoffs/114-ui-contract-reconciliation/README.md) |
| 119 | [What a host must promise before sui-id can be embedded in it](./accepted/119-embedding-contract.md) | [119-embedding-contract](./handoffs/119-embedding-contract/README.md) |
| 120 | [Consent and the setup wizard must prove who is asking](./done/120-consent-and-setup-prove-the-caller.md) | [120-consent-and-setup-prove-the-caller](./handoffs/120-consent-and-setup-prove-the-caller/README.md) |
| 121 | [A verification failure is not a pass](./done/121-a-verification-failure-is-not-a-pass.md) | [121-a-verification-failure-is-not-a-pass](./handoffs/121-a-verification-failure-is-not-a-pass/README.md) |
| 122 | [A one-time secret does not travel where it persists](./done/122-one-time-secrets-do-not-travel-where-they-persist.md) | [122-one-time-secrets-do-not-travel-where-they-persist](./handoffs/122-one-time-secrets-do-not-travel-where-they-persist/README.md) |
| 123 | [An endpoint that authenticates a client costs the caller something](./done/123-authenticating-a-client-costs-the-caller.md) | [123-authenticating-a-client-costs-the-caller](./handoffs/123-authenticating-a-client-costs-the-caller/README.md) |
| 124 | [The uniform response must be uniform, and must be shown to be](./done/124-the-uniform-response-is-uniform.md) | [124-the-uniform-response-is-uniform](./handoffs/124-the-uniform-response-is-uniform/README.md) |
| 125 | [The audit chain must be verified as a chain](./done/125-the-chain-must-be-verified-as-a-chain.md) | [125-the-chain-must-be-verified-as-a-chain](./handoffs/125-the-chain-must-be-verified-as-a-chain/README.md) |
| 126 | [Password hashing must not block the request runtime](./done/126-password-hashing-must-not-block-the-runtime.md) | [126-password-hashing-must-not-block-the-runtime](./handoffs/126-password-hashing-must-not-block-the-runtime/README.md) |
| 127 | [Documentation carries the truth; a test enforces it](./done/127-documentation-carries-the-truth.md) | [127-documentation-carries-the-truth](./handoffs/127-documentation-carries-the-truth/README.md) |
| 128 | [G11's conditions derive from RFC 000, not from a retired RFC](./done/128-g11-derives-from-rfc-000.md) | [128-g11-derives-from-rfc-000](./handoffs/128-g11-derives-from-rfc-000/README.md) |
| 129 | [Review is scoped to who exists, and an external reviewer is engaged once, deliberately](./done/129-review-scoped-to-who-exists.md) | [129-review-scoped-to-who-exists](./handoffs/129-review-scoped-to-who-exists/README.md) |
| 130 | [A gate declares the inputs it depends on, and runs when they change](./done/130-gates-declare-their-input-scope.md) | [130-gates-declare-their-input-scope](./handoffs/130-gates-declare-their-input-scope/README.md) |
| 131 | [Two gate levels, and one rule about claims](./done/131-two-gate-levels-and-one-rule.md) | [131-two-gate-levels-and-one-rule](./handoffs/131-two-gate-levels-and-one-rule/README.md) |
| 132 | [The files a stranger reads first](./done/132-the-files-a-stranger-reads-first.md) | [132-the-files-a-stranger-reads-first](./handoffs/132-the-files-a-stranger-reads-first/README.md) |
| 133 | [An approval names what it settles, and a design review is of the RFC that cites it](./done/133-an-approval-names-what-it-settles.md) | [133-an-approval-names-what-it-settles](./handoffs/133-an-approval-names-what-it-settles/README.md) |
| 134 | [Federation egress is a policy, not a client](./done/134-federation-egress-is-a-policy.md) | [134-federation-egress-is-a-policy](./handoffs/134-federation-egress-is-a-policy/README.md) |
| 135 | [Owner attributions are visible](./done/135-owner-attributions-are-visible.md) | [135-owner-attributions-are-visible](./handoffs/135-owner-attributions-are-visible/README.md) |
| 136 | [Dynamic client registration is legible](./done/136-dynamic-registration-is-legible.md) | [136-dynamic-registration-is-legible](./handoffs/136-dynamic-registration-is-legible/README.md) |
| 137 | [Tests live beside the module, not inside it](./done/137-tests-live-beside-not-inside.md) | [137-tests-live-beside-not-inside](./handoffs/137-tests-live-beside-not-inside/README.md) |
| 138 | [Per-hunk hashes are not reproducible](./done/138-per-hunk-hashes-are-not-reproducible.md) | [138-per-hunk-hashes-are-not-reproducible](./handoffs/138-per-hunk-hashes-are-not-reproducible/README.md) |
| 140 | [Application identity the operator vouches for](./accepted/140-application-identity-the-operator-vouches-for.md) **(Accepted 2026-10-27)** | [140-application-identity-the-operator-vouches-for](./handoffs/140-application-identity-the-operator-vouches-for/design-review-2026-10-27.md) |
| 141 | [Publishing is a workflow, not a credential](./accepted/141-publishing-is-a-workflow-not-a-credential.md) **(Accepted 2026-10-28)** | [141-publishing-is-a-workflow-not-a-credential](./handoffs/141-publishing-is-a-workflow-not-a-credential/design-review-2026-10-28.md) |
| 142 | [Upgrading is the operation we test least](./done/142-upgrading-is-the-least-tested-thing-we-do.md) | [stage 3](./handoffs/142-upgrading-is-the-least-tested-thing-we-do/stage3-state-the-range-2026-10-29.md) · [stage 2 corpus](./handoffs/142-upgrading-is-the-least-tested-thing-we-do/stage2-corpus-2026-10-29.md) · [stage 1 measurement](./handoffs/142-upgrading-is-the-least-tested-thing-we-do/stage1-measurement-2026-10-29.md) · [design review](./handoffs/142-upgrading-is-the-least-tested-thing-we-do/design-review-2026-10-29.md) — **Implemented (v0.88.0), closed 2026-11-08** ([closure assessment](./handoffs/142-upgrading-is-the-least-tested-thing-we-do/closure-assessment-2026-11-08.md)); all five stages landed |
| 143 | [Installing sui-id without a toolchain, and trusting what you installed](./done/143-installation-without-a-toolchain.md) | [design review](./handoffs/143-installation-without-a-toolchain/design-review-2026-11-01.md) — **Implemented (v0.89.0), closed 2026-11-11** ([closure assessment](./handoffs/143-installation-without-a-toolchain/closure-assessment-2026-11-11.md)); raised by `@nabbisen`. Prebuilt, attested release artifacts and a Quick Start that needs neither `cargo` nor `git` |
| 144 | [The interface is legible to older eyes](./done/144-legible-to-older-eyes.md) **(Implemented, v0.101.0)** | [144-legible-to-older-eyes](./handoffs/144-legible-to-older-eyes/README.md) — raised by `@nabbisen` 2026-11-04. Two measured AA failures (`--fg-subtle` as text at 2.71:1, including `input::placeholder`; control borders at 1.38:1), and the contrast gate excludes the token that fails. Plus a `rem` type scale, 44×44 targets and `prefers-contrast`. **Refreshed 2026-11-15 toward AAA (7:1)**, under the operator-experience track's decision 3 (ROADMAP, *Active plan*): five rules, placeholders replaced by visible hints, and the account menu on every page. Both of its earlier questions are answered, and the refresh was accepted 2026-11-15 |
| 145 | [A passkey alone can sign you in](./accepted/145-a-passkey-alone-can-sign-you-in.md) **(Accepted 2026-11-07)** | [design review](./handoffs/145-a-passkey-alone-can-sign-you-in/design-review-2026-11-07.md) · [145-a-passkey-alone-can-sign-you-in](./handoffs/145-a-passkey-alone-can-sign-you-in/README.md) — raised by `@nabbisen` 2026-11-07. Passkeys are a second factor only today; this adds a one-button, usernameless sign-in (modal, not autofill), local accounts only, behind a config-file switch that is off by default. No password is removed and recovery is unchanged. Q1–Q3 settled as recommended. Not scheduled: the build waits for M2b to close and for the owner's feature-freeze exception |
| 146 | [TOTP step selection is proved, not only tested](./accepted/146-totp-step-selection-is-proved.md) **(Accepted 2026-11-14)** | [design review](./handoffs/146-totp-step-selection-is-proved/design-review-2026-11-14.md) · [146-totp-step-selection-is-proved](./handoffs/146-totp-step-selection-is-proved/README.md) — the first formal-verification target, from the [Verus scoping note](../verification/verus-scoping-note-2026-11-14.md). A Verus proof (already run, 0.56 s) that the TOTP step accepted is newer than the last one used and within one step, for every input; production calls the same pure function, and a CI lane fails when the two copies differ. The build waits for the soak, with no freeze exception |
| 147 | [What already exists can be found, and says what to do next](./done/147-what-exists-can-be-found.md) **(Implemented, v0.101.0)** | [147-what-exists-can-be-found](./handoffs/147-what-exists-can-be-found/README.md): the operator-experience track's repairs (Track A), proposed 2026-11-15. Labelled primary actions, empty states that say what to do next, a missing-config message that says how to make one, a production template with every key, and app forms that match |
| 148 | [One command system a newcomer can find their way through](./done/148-one-command-system.md) **(Implemented, v0.95.0)** | [148-one-command-system](./handoffs/148-one-command-system/README.md): the operator-experience track's command line (Track C), proposed 2026-11-15. A grouped command tree, one registry generating dispatch, help and reference, every old form kept as an alias, and a first run that offers to create the configuration in a terminal and never waits without one. Its three questions answered as recommended (`clap`; aliases until `1.0`; no prompt for an explicit `--config`) |
| 149 | [The admin console is organised around what an operator does](./done/149-the-console-follows-the-operator.md) **(Implemented, v0.95.0)** | [149-the-console-follows-the-operator](./handoffs/149-the-console-follows-the-operator/README.md): the operator-experience track's console structure (Track C), proposed 2026-11-15, with three static mockups. Navigation in six task groups, a first-run path on the dashboard, help in three layers with no hover tooltips, scope checkboxes and a redirect-URI list, denser tables, and two palette directions within RFC 144's rules. The mockups' questions answered on review: the grouped sidebar, palette B, custom scopes kept |
| 150 | [An administrator can edit a user](./done/150-an-administrator-can-edit-a-user.md) **(Implemented, v0.97.1)** | [150-an-administrator-can-edit-a-user](./handoffs/150-an-administrator-can-edit-a-user/README.md): Track D, proposed 2026-11-16. Display name and language as audited commands; the email only through RFC 101; a directory user's name and email read-only; the username never editable. One question for the owner |
| 151 | [The password policy can be made stricter, never weaker](./done/151-password-policy-can-be-made-stricter.md) **(Implemented, v0.95.0)** | [151-password-policy-can-be-made-stricter](./handoffs/151-password-policy-can-be-made-stricter/README.md): Track D, proposed 2026-11-16. A minimum length from 12 to 128, stricter-only and enforced in two places, audited, and stated on every page that asks for a new password |
| 152 | [What a relying party asks for, sui-id honours or refuses](./done/152-what-a-relying-party-can-rely-on.md) **(Implemented, v0.96.0)** | [152-what-a-relying-party-can-rely-on](./handoffs/152-what-a-relying-party-can-rely-on/README.md): `prompt`, `max_age` and `auth_time`; userinfo's profile scope; a signing key published before it signs; discovery's claims. Cycle Q, beside RFC 149 |
| 153 | [The browser returns to the application after a form](./done/153-the-browser-returns-to-the-application.md) **(Implemented, v0.97.1)** | [153-the-browser-returns-to-the-application](./handoffs/153-the-browser-returns-to-the-application/README.md): `form-action 'self'` kept; forms whose next step is an application end on a page that continues by itself. `0.97.0`'s R6, on planeter's report |
| 154 | [Step-up asks every account for a proof](./done/154-step-up-asks-every-account-for-a-proof.md) **(Implemented, v0.98.0)** | [154-step-up-asks-every-account-for-a-proof](./handoffs/154-step-up-asks-every-account-for-a-proof/README.md) |
| 155 | [Every console account holds a second factor](./done/155-every-console-account-holds-a-second-factor.md) **(Implemented, v0.100.0)** | [155-every-console-account-holds-a-second-factor](./handoffs/155-every-console-account-holds-a-second-factor/README.md) |
| 156 | [Every dangerous administrator action asks for a proof](./done/156-every-dangerous-administrator-action-asks-for-a-proof.md) **(Implemented, v0.98.1; closed 2026-12-10)** | [156-every-dangerous-administrator-action-asks-for-a-proof](./handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/README.md) |

### Implemented — Mockup Integration epic (Phase 0 → Phase 8)

**The mockup integration arc is complete as of v0.57.0.**

All 16 MI RFCs have been implemented across Phases 0–8.
See the Implemented table below for the full list with release versions.

The migration plan (`docs/mockup-integration/migration-plan.md`) and
verification matrices (`docs/src/mockup-integration/`) document the
complete arc.

Phase-1 blockers resolved:

- **`D-01`** (RFC-MI-010 v0.50.0) — `components.rs` split into 11 bounded shards. ✅
- **`D-02`** (RFC-MI-022 v0.51.1) — Path-based route tabs; query-parameter model rejected. ✅
- **`D-03`** (RFC-MI-021 v0.51.0) — CSRF threaded through `Shell` server-side. ✅

### Implemented — maintenance / dependency refresh

| RFC | Title | Release |
|-----|-------|---------|
| 070 | [ureq → reqwest migration](./done/070-ureq-to-reqwest.md) | v0.57.1 |
| 069 | [rand 0.10 migration](./done/069-rand-0.10-migration.md) | v0.57.1 |

### Implemented — UX rethink + pre-1.0 polish

| RFC | Title | Release |
|-----|-------|---------|
| 073 | [Dashboard action items](./done/073-dashboard-action-items.md) | v0.58.0 |
| 071 | [Auditor role](./done/071-auditor-role.md) | v0.59.0 |
| 072 | [End-user app-access surface](./done/072-end-user-app-access.md) | v0.60.0 |
| 074 | [Navigation restructuring and UX polish](./done/074-nav-ux-polish.md) | v0.61.0 |

All pre-1.0 RFCs are now implemented. The remaining items in
`rfcs/proposed/` are all post-1.0 exploratory work.

### Implemented — verification-soak

| RFC | Title | Release |
|-----|-------|---------|
| 075 | [File-size refactor](./done/075-file-size-refactor.md) | v0.62.0 |
| 076 | [Configuration reference documentation](./done/076-configuration-reference.md) | v0.62.0 |



### Proposed — maintenance / dependency refresh

All maintenance RFCs from this category are implemented. See the
Implemented table above.

### Implemented — security-assurance arc (RFCs 078–086)

Created from the architect audit requested by
`security-critical-assurance-strategy-v0.63.1.md`. The audit
report (gaps G1–G9, Category A–D classification, sequencing) is
at [`docs/security-assurance-audit-v0.63.1.md`](../docs/security-assurance-audit-v0.63.1.md).
Recommended order: 078 → 080 → 079 → 081 → 082 → 083 / 085 →
084 → 086.

| ID  | Title | Release |
|-----|-------|---------|
| 078 | [Security-critical type modeling baseline](./done/078-security-type-modeling-baseline.md) | v0.64.0 |
| 079 | [Authorization code lifecycle assurance](./done/079-authorization-code-lifecycle-assurance.md) | v0.66.0 |
| 080 | [Refresh rotation atomicity & reuse detection](./done/080-refresh-rotation-atomicity.md) | v0.66.0 |
| 081 | [Actor scope boundary & scoped repository signatures](./done/081-actor-scope-boundary.md) | v0.67.0 |
| 082 | [Authorization decision core & property tests](./done/082-authorization-decision-core.md) | v0.67.0 |
| 083 | [Security state-machine testing with proptest](./done/083-security-state-machine-testing.md) | v0.68.0 |
| 084 | [Fuzzing for untrusted input boundaries](./done/084-fuzzing-untrusted-input-boundaries.md) | v0.69.0 |
| 085 | [Audit event completeness for privileged operations](./done/085-audit-event-completeness.md) | v0.68.0 |
| 086 | [Lightweight formal / model-checking pilot](./done/086-formal-model-checking-pilot.md) | v0.69.0 |

### Proposed — toolchain maintenance

| # | Title | Category |
|---|---|---|
| 087 | [Clippy and rustfmt baseline cleanup (Rust 1.96)](./done/087-clippy-rustfmt-baseline-cleanup.md) | D — shipped v0.65.1 |

### Proposed — post-1.0 candidates (open for review)

Each of these now carries a full detailed design (the standard
15-section RFC structure: Summary, Motivation, Background, Target code
areas, Security properties, Non-goals, Proposed design, Data model
impact, API impact, Testing strategy, Migration strategy, Rollout plan,
Risks, Acceptance criteria, Open questions). They remain `Proposed`
with no scheduled delivery; each requires explicit owner direction and
real-environment soak of the current core before any implementation.

| ID  | Title                                                          | Priority |
|-----|----------------------------------------------------------------|----------|
| 008 | [Third-party-posture bundle](./done/008-third-party-posture.md) | Shipped v0.76.3 |
| 025 | [Multi-tenant expansion path: detailed design](./accepted/025-multi-tenant-expansion.md) **(Accepted 2026-12-01)** | **Required** (`@nabbisen`, 2026-11-28). **Refreshed 2026-12-01** as A1 of the three-themes plan; all four questions answered. Tenants by path by default; isolation on the server (R6). [025-multi-tenant-expansion](./handoffs/025-multi-tenant-expansion/README.md). Cycle T's freeze exception is **not** granted |
| 004 | [Federation as upstream OIDC relying party](./done/004-federation.md) | Shipped v0.76.4 |
| 005 | [Pluggable user backends (LDAP)](./done/005-pluggable-user-backends.md) | Shipped v0.76.1 |
| 006 | [Prometheus metrics endpoint](./done/006-metrics.md) | Shipped v0.76.0 |
| 009 | [Pluggable SQL backends (PostgreSQL, MariaDB)](./accepted/009-sql-backends.md) **(Accepted 2026-11-28)** | Stage 1's freeze exception granted, for cycle S; [009-sql-backends](./handoffs/009-sql-backends/README.md), with the three-themes plan. Stage 1, the database-neutral store, is not built (the `Backend` trait of v0.76.2 is SQLite-shaped) |

### Implemented

| ID  | Title                                                          | Shipped in |
|-----|----------------------------------------------------------------|------------|
| MI-080 | [UI Regression and Accessibility Hardening](./done/RFC-MI-080-ui-regression-a11y-hardening.md) | v0.57.0 |
| MI-070 | [OIDC Consent UX Integration](./done/RFC-MI-070-oidc-consent-ux.md) | v0.56.0 |
| MI-060 | [Self-Service Security Tab Integration](./done/RFC-MI-060-self-service-security-tabs.md) | v0.55.0 |
| MI-051 | [Danger Zone and Confirmation Screen Integration](./done/RFC-MI-051-danger-confirmation.md) | v0.54.0 |
| MI-050 | [Form System and Validation Feedback](./done/RFC-MI-050-form-system-validation.md) | v0.54.0 |
| MI-040 | [Setup Wizard UX Integration](./done/RFC-MI-040-setup-wizard-ux.md) | v0.53.1 |
| MI-041 | [Authentication Surface Integration](./done/RFC-MI-041-authentication-surfaces.md) | v0.53.0 |
| MI-031 | [Audit Log and Read-Only Table Integration](./done/RFC-MI-031-audit-readonly-tables.md) | v0.52.0 |
| MI-030 | [Dashboard and Summary Surface Integration](./done/RFC-MI-030-dashboard-summary.md) | v0.52.0 |
| MI-022 | [Route-Based Tab Component](./done/RFC-MI-022-route-based-tab-component.md) | v0.51.1 |
| MI-021 | [Server-Rendered CSRF for Shell-Level Forms](./done/RFC-MI-021-server-rendered-csrf-shell.md) | v0.51.0 |
| MI-020 | [Shell Layout Integration](./done/RFC-MI-020-shell-layout-integration.md) | v0.51.0 |
| MI-012 | [Theme Persistence Decision](./done/RFC-MI-012-theme-persistence.md) | v0.50.1 |
| MI-011 | [Mockup Token Mapping and Visual Primitive Adoption](./done/RFC-MI-011-token-mapping-visual-primitives.md) | v0.50.1 |
| MI-010 | [Component CSS Sharding and Export Discipline](./done/RFC-MI-010-component-css-sharding.md) | v0.50.0 |
| MI-000 | [Baseline Delta Inventory and Integration Mapping Contract](./done/RFC-MI-000-baseline-delta-inventory.md) | v0.49.1 |
| 077 | [Headless setup (`sui-id setup` subcommand)](./done/077-headless-setup.md) | v0.63.0 |
| 068 | [`handlers/me_security.rs` split per tab domain](./done/068-me-security-handlers-split.md) | v0.48.0 |
| 067 | [Inline-style discipline + CI bound](./done/067-inline-style-discipline.md) | v0.48.0 |
| 066 | [`handlers/admin.rs` split per screen domain](./done/066-admin-handlers-split.md) | v0.47.1 |
| 065 | [`pages.rs` split per screen domain](./done/065-pages-split-per-screen.md) | v0.47.0 |
| 064 | [Empty / error state primitives](./done/064-empty-error-state-primitives.md) | v0.46.0 |
| 063 | [Dashboard signal vs. noise pass](./done/063-dashboard-signal-noise.md) | v0.46.0 |
| 062 | [Card variant primitives](./done/062-card-variant-primitives.md) | v0.46.0 |
| 061 | [Semantic palette extension](./done/061-semantic-palette-extension.md) | v0.46.0 |
| 060 | [Audit-note rollout](./done/060-audit-note-rollout.md) | v0.45.0 |
| 059 | [Confirm-screen template component](./done/059-confirm-screen-template-component.md) | v0.45.0 |
| 058 | [Dangerous-action step-up enforcement](./done/058-dangerous-action-step-up-enforcement.md) | v0.45.0 |
| 057 | [Language save confirmation](./done/057-language-save-confirmation.md) | v0.44.0 |
| 056 | [Recovery codes remaining count](./done/056-recovery-codes-remaining-count.md) | v0.44.0 |
| 055 | [Consolidate self-service onto `/me/security/*`](./done/055-self-service-unification.md) | v0.44.0 |
| 054 | [Aria-label / title attribute i18n audit](./done/054-aria-title-attribute-audit.md) | v0.44.0 |
| 053 | [Copy-button i18n contract](./done/053-copy-button-i18n.md) | v0.43.0 |
| 052 | [Status word vocabulary unification](./done/052-status-word-vocabulary.md) | v0.43.0 |
| 051 | [Per-screen i18n completeness audit](./done/051-per-screen-i18n-completeness.md) | v0.43.0 |
| 050 | [Admin chrome i18n (Nav, Footer, ThemeToggle)](./done/050-admin-chrome-i18n.md) | v0.42.0 |
| 049 | [CSS token vocabulary freeze](./done/049-css-token-vocabulary-freeze.md) | v0.42.0 |
| 048 | [Fix `t.xxx` brace-missing literals in `pages.rs`](./done/048-fix-i18n-brace-missing.md) | v0.42.0 |
| 047 | [Dev mode summary + client secret rotation audit](./done/047-dev-summary-and-secret-rotation.md) | v0.41.0 |
| 046 | [Audit log per-row copy ID](./done/046-audit-row-copy-id.md) | v0.41.0 |
| 045 | [User disable reason input](./done/045-user-disable-reason.md) | v0.41.0 |
| 044 | [UI state word contract](./done/044-state-word-contract.md) | v0.40.0 |
| 043 | [Dashboard recent important events](./done/043-dashboard-recent-events.md) | v0.40.0 |
| 042 | [Error / rate-limited page i18n](./done/042-error-pages-i18n.md) | v0.40.0 |
| 041 | [HIBP consistency in admin::create_user](./done/041-hibp-consistency.md) | v0.40.0 |
| 040 | [`/me/security` tabbed structure](./done/040-me-security-tabs.md) | v0.40.0–v0.41.0 |
| 039 | [Settings i18n completion](./done/039-settings-i18n-completion.md) | v0.39.0 |
| 038 | [OIDC consent screen](./done/038-consent-screen.md) | v0.39.0 |
| 036 | [Distribution readiness (docs Phase 5)](./done/036-distribution-readiness.md) | v0.37.0 |
| 035 | [User detail page](./done/035-user-detail-page.md) | v0.37.0 |
| 034 | [Login + passkey empty states](./done/034-login-passkey-empty-states.md) | v0.36.0 |
| 033 | [Audit log enhancements](./done/033-audit-log-enhancements.md) | v0.36.0 |
| 032 | [Dev mode browser banner](./done/032-dev-mode-browser-banner.md) | v0.35.0 |
| 031 | [Dashboard operator prompts](./done/031-dashboard-operator-prompts.md) | v0.36.0 |
| 030 | [Dangerous-operation confirmation screens](./done/030-dangerous-ops-confirmation.md) | v0.36.0 |
| 029 | [Admin i18n completion](./done/029-admin-i18n-completion.md) | v0.35.0 / v0.37.0 |
| 028 | [Copy-to-clipboard UX](./done/028-copy-to-clipboard-ux.md) | v0.31.0 |
| 027 | [Client scope configuration UX](./done/027-client-scope-configuration-ux.md) | v0.29.13 |
| 026 | [Admin logout + session self-management](./done/026-admin-logout-session-self-management.md) | v0.29.13 |
| 024 | [Documentation file consolidation](./done/024-doc-file-consolidation.md) | v0.32.0 |
| 023 | [Visual design system: tokens, components, motion](./done/023-visual-design-system.md) | v0.32.0 |
| 022 | [Single-realm scope statement](./done/022-single-realm-scope-statement.md) | (doc-only; folded into v0.30+ docs) |
| 021 | [Schema invariant CHECKs and migration safety](./done/021-schema-invariant-checks.md) | v0.29.10–11 |
| 020 | [User identity invariants and OIDC claim consistency](./done/020-user-identity-invariants.md) | v0.29.x |
| 019 | [Auth flow data integrity hardening](./done/019-auth-flow-data-integrity.md) | v0.29.x |
| 017 | [UI/UX design contracts](./done/017-ui-ux-design-contracts.md) | v0.32.0 |
| 016 | [Server logging completeness](./done/016-server-logging-completeness.md) | v0.29.4 |
| 015 | [Documentation consistency pass](./done/015-doc-consistency-pass.md) | v0.29.4 |
| 014 | [Hot-path caches and benchmark harness](./done/014-hot-path-caches-and-benchmarks.md) | v0.31.0 |
| 013 | [Reduce SQLite blocking on async handlers](./done/013-db-blocking-mitigation.md) | v0.30.0 |
| 011 | [Enforce WebAuthn transport at the server](./done/011-webauthn-transport-enforcement.md) | v0.29.4 |
| 010 | [Revoke sessions on forgot-password](./done/010-forgot-password-revoke.md) | v0.29.4 |
| 003 | [HIBP scope expansion](./done/003-hibp-expansion.md) | v0.29.4 |
| 002 | [i18n scope expansion: zh, formatters, audit labels](./done/002-i18n-expansion.md) | v0.34.0 |
| 001 | [Persistent email outbox + retry worker](./done/001-email-outbox.md) | v0.33.0 |
| 000 | [RFC lifecycle policy](./done/000-rfc-lifecycle-policy.md) | — |

### Archive

| ID  | Title          | Disposition                                                |
|-----|----------------|------------------------------------------------------------|
| 007 | [Multi-tenancy](./archive/007-multi-tenancy.md) | Superseded by [RFC 025](./accepted/025-multi-tenant-expansion.md) |
| 018 | [RFC lifecycle policy](./archive/018-rfc-lifecycle-policy.md) | Superseded by [RFC 000](./done/000-rfc-lifecycle-policy.md), 2026-09-10 — two documents defined one policy; RFC 000 is the shared source and carries everything 018 required |
| 012 | [Setup wizard scope reconciliation](./archive/012-setup-wizard-reconciliation.md) | Implemented in v0.29.4; superseded by [RFC 155](./done/155-every-console-account-holds-a-second-factor.md)'s amendment, 2026-12-16 — its two wizard steps are removed |

## Errata: the `Independent design review` field

**Recorded 2026-10-21.** Sixteen RFCs carry an `Independent design review`
field naming the implementation role as the reviewer: 094, 095, 096, 107,
110, 112, 115, 116, 117, 118, 120, 121, 122, 123, 125 and 126. Each now
carries a footer note; this is the single statement they point at.

**This is not a new finding.** [`ROADMAP.md`](../ROADMAP.md) §S1c already
records it, with the same list minus 107. The two governing questions were
settled on **2026-10-01** by `@nabbisen`:

- **§S1a — the workflow.** Design review belongs to `@nabbisen`, or an
  external architect he engages. **Not the dev team.**
- **§S1c — self-review.** Prohibited by default; permitted only where he
  asks for it, and the record must say he asked.

**What is accurate about the fields.** The reviews happened, the findings
were measured rather than asserted, and in every case the reviewer had
authored neither the RFC nor its handoff. Several overturned the RFC's own
premises. Nothing in them is withdrawn and no acceptance is reopened.

**What the name overstates.** "Independent" reads as *a third party*. These
reviews were independent of the **author** and not of the **implementer**,
because the implementation role performed them and then built the result.

**The written rule is met.** `docs/development-specification.md` requires
that *"The implementer cannot be the sole approver of a security-sensitive
design or its closure evidence"* — the operative word being **sole**.

On every one of these, the sign-off of record is `@nabbisen`'s. What failed
is who performed the review and what the field calls it, not the chain of
sign-off behind it.

**Fifteen predate the rulings. [RFC 107](done/107-cli-help-completeness.md)
does not.** Its review was dispatched to the dev team on 2026-10-14, two
weeks after §S1a and §S1c. That one is a breach of a standing ruling rather
than a header written before one, and it is named here rather than averaged
into the other fifteen.

**Why a note rather than sixteen re-openings.** §S1c says correcting these
headers properly is the deferred re-review of RFC 128 D4, *"not a wording
pass"*. These notes are not that re-review and do not stand in for it. They
exist because the owner directed a cheaper interim record, 2026-10-21:
*"It's true their process was wrong but also they should not affect our
project management cost forever."* Returning sixteen Accepted and
Implemented RFCs to `proposed/` would change nothing about what was built.

**Why it kept being re-litigated.** `scripts/check-rfc-integrity.py`'s
condition 9 still carries a comment saying the self-review question awaits a
ruling. It does not: §S1c answered it on 2026-10-01, and §S1c itself asks
for that comment to be updated. A reader of the gate source — including the
architect, on 2026-10-21 — concludes the question is open and escalates it
again. That comment is the reason this errata exists at all.

**The template below is corrected** so new RFCs state what a review was and
was not independent of, instead of naming a role and letting the word
"independent" imply a third party.
[RFC 124](done/124-the-uniform-response-is-uniform.md)'s own field is the
model.

## Historical implementation order

The v0.42 → v0.48 UI/UX hardening plan shipped in six phases
(A through F):

- **Phase A (v0.42.0, shipped):** RFCs 048, 049, 050 — stop the
  bleeding (rendered `t.xxx` literals, undefined CSS variables,
  non-i18n chrome).
- **Phase B (v0.43.0):** RFCs 051, 052, 053, 054 —
  i18n completeness sweep across every page body, status words,
  copy buttons, and ARIA attributes.
- **Phase C (v0.44.0):** Self-service unification onto `/me/security/*`.
- **Phase D (v0.45.0):** Dangerous-operations contract enforcement.
- **Phase E (v0.46.0):** Visual hierarchy + palette extension.
- **Phase F (v0.47.0):** Code structure (split `pages.rs` and
  `handlers/admin.rs`).
- **Buffer (v0.48.0):** RFC index reconciliation and per-screen
  verification doc.

After Phase F, the project entered verification soak rather than a
v1 designation. Current remaining proposed RFCs are owner-gated
follow-up work.

## Template

The standard shape is light:

```markdown
# RFC NNN — Title

**Status.** Proposed | Accepted | Implemented (vX.Y.Z) | Withdrawn | Superseded by RFC NNN
**Security review.** Required | Not required — reason approved by NAME

<!-- Add when returning to proposed/ after Accepted, or on any material amendment: -->
**Lifecycle history.** Prior acceptances and returns, each dated and reasoned, oldest first.
**Amended on.** YYYY-MM-DD — what changed and why. Repeatable: one line per amendment, most recent first.

**Design prerequisites.** RFCs or decisions required before acceptance, or None.
**Implementation prerequisites.** RFCs or gates required before coding, or None.
**Closure prerequisites.** Evidence or dependent work required before completion, or None.
**Tracks.** ROADMAP item or other context this addresses.
**Touches.** crates / modules the work lands in.
**Handoff.** Link to the implementation handoff (omit for RFCs too small to need one).
**Accountable owner and approver.** NAME — the human who approves this RFC and its closure.
**RFC author / architect.** NAME or role that wrote this RFC.

<!-- Add when moving to accepted/: -->
**Accepted on.** YYYY-MM-DD
**Approved by.** NAME — where the independent design review returned changes, name the decision it settles (by number, or by recording that it was decided directly); a plain acceptance with no returned changes needs neither (RFC 133 D1).
**Independent design review.** Reviewing role, **what it was and was not independent of**, what it checked, and durable review reference. Where the reviewer is also the implementer, say so in the field itself rather than leaving the word "independent" to imply a third party — see *Errata: the `Independent design review` field*.
**Implementation owner.** NAME

<!-- Required when a security-sensitive RFC moves to done/: -->
**Closure reviewed on.** YYYY-MM-DD
**Closure approved by.** Reviewing role, or the owner where no other role qualified
**Closure evidence.** Repository-relative durable evidence/review reference

## Summary

One paragraph. What changes for the user, why now, why this shape
over the alternatives.

## Background (optional)

Context the implementer needs that isn't on ROADMAP.md. Skip when
the title alone tells you what's going on.

## Design

What the implementer builds. Schemas, function signatures, state
machines, error paths. Treat this as the contract.

## Multiple implementation steps

If the work splits into stages that can ship separately, list them
here with rough scope.

## Tests (when non-trivial)

What the implementer should write to call it done.

## Security considerations (when applicable)

What an attacker might try, and what the design does about it.

## Open questions

Anything the implementer should bring back before merging.
```

### Gate levels (RFC 131 D1/D2)

Two levels, not a stage matrix. **Level A** is whatever a push's declared
scope touches (RFC 130) plus every always-on governance gate. **Level B** is
every gate in `contracts/gate-inputs.toml`'s `[gates]` table, green on one
exact named commit — not a separate list anywhere, so it cannot drift from
`[gates]`; `workflow_dispatch` obtains it reliably (RFC 130 D7 fails open).

**One rule: a claim about the shipped system requires Level B on the exact
commit it cites.** Three claims invoke it, and each keeps the evidence
requirement it already had — this adds no new field, only the gate
requirement they were all missing:

- **an RFC moving `accepted/` → `done/`** — this template's own `Closure
  evidence` field names the Level B run, alongside the closure review;
- **a release cut** — `docs/src/contributing/release-process.md`;
- **a milestone closing** — `ROADMAP.md`'s exit-gate criteria.

### When to add the heavier sections

The light template handles small, mechanical items. Anything
medium or larger — schema changes, new background workers,
cross-cutting policies, third-party integration shapes — earns
the heavier sections:

- **Requirements** — explicit list of what must be true after the
  change ships, separately from the design that delivers it.
- **Design** (replaces "Design" section title above) — same
  intent, but expected to be thorough rather than sketchy.
- **Test plan** — coverage map: what unit, integration, and
  regression tests get added; what existing tests might need to
  move.
- **Security considerations** — first-class section, not a footnote.

Each RFC declares which sections it carries by the headings it
uses. There's no separate section-profile metadata.

## Process

The full lifecycle is described in
[RFC 000](./done/000-rfc-lifecycle-policy.md). The short version:

1. New RFC: open a draft as `rfcs/proposed/NNN-slug.md` with
   Status `Proposed`. The number is the next unused integer,
   zero-padded to three digits, and never reused.
2. Iterate in review until the design is settled.
3. Accept the design by recording the acceptance date, approver,
   independent reviewer where required, and implementation owner in
   the RFC; then move it to `rfcs/accepted/` with Status `Accepted`.
   Only this state makes the RFC eligible for implementation; coding still
   waits for repository-visible passing evidence for every implementation
   prerequisite.
4. When the work ships, move the file to `rfcs/done/`, update
   Status to `Implemented (vX.Y.Z)`, record the required independent closure
   review and evidence for security-sensitive work, and update inbound
   references in this README and other RFCs.
5. RFCs that don't pan out move to `rfcs/archive/` with Status
   `Withdrawn` (and a one-line reason) or `Superseded by RFC NNN`.
   They stay there as a record.

An Accepted RFC whose security invariants, public behavior, scope, or
implementation prerequisites change materially moves back to `proposed/` for
review. Status, active acceptance metadata, folder, index, and inbound links
change together; the earlier decision remains only in version-control history
or an explicit superseded-review note. The RFC author or implementer cannot be
the sole approver of a security-sensitive RFC or its closure evidence. See RFC
000 for the approval, independence, dependency, and transition rules.

Every new RFC declares `Security review: Required` or `Not required — reason
approved by NAME`. Authentication, authorization, secrets, tokens, sessions,
audit guarantees, external trust boundaries, security-relevant
storage/transactions, and assurance controls require independent review.

Files are never deleted. The full reasoning is in RFC 000.


## UI-Security Contract (RFCs 088–092, v0.70.x–v0.74.x)

Units 2–6 of the v2.3 UI/UX contract. Each unit is one RFC, sequenced by
dependency.

| RFC | Title | Status |
|---|---|---|
| 088 | [Auditor authorization matrix and static read-only rendering](./done/088-auditor-matrix-read-only-rendering.md) | ✅ Shipped v0.70.0 |
| 089 | [Step-up authentication contract](./done/089-step-up-contract.md) | ✅ Shipped v0.71.0 |
| 090 | [Signing-key rotation confirm + settings pending-change](./done/090-signing-key-confirm-pending-change.md) | ✅ Shipped v0.72.0 |
| 091 | [LoginContext rendering and SelfServiceShell navigation](./done/091-login-context-self-service-shell.md) | ✅ Shipped v0.73.0 |
| 092 | [UI components: ThemeToggle, EmptyState, CopyField, Error summary](./done/092-ui-components.md) | ✅ Shipped v0.74.0 |
