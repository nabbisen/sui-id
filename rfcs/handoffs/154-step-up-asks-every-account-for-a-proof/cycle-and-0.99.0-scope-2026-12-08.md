# `0.99.0`: the scope, measured

> **Whose turn it is: `@nabbisen`'s**, on §4's four questions. Then the architect's: stage 1's dispatch, and RFC 155.

**Written.** 2026-12-08, by the architect, at `@nabbisen`'s request: *"Is it time for you to scope 0.99 carefully with my
fundamental philosophy ?"* The architect had started drafting the next RFC as if it were the whole release. This record
puts the scope first.
**Measured at** `4ffb194`, the tip of `main` after `0.98.0`'s release records.
**Authority.** None yet. This is a proposal, and nothing in it is scheduled until §4 is answered.

## §1: what `0.99.0` is, proposed

1. **Stage 1: every step-up-gated action carries its authorization** (RFC 102 B4, already accepted). §2, F1.
2. **Stage 2: an administrator holds a second factor** (RFC 155, to be written). §2, F2.
3. **Stage 3: a browser smoke job in CI** (RFC 153 §8's follow-up). §2, F4.

Beside the release: M5's stage 2 for the nine boundaries this release does not touch (§6).

## §2: what measurement found

### F1. B4 was promised with RFC 094's conversion, and the conversion did not bring it (half 1, and the record)

- **What RFC 102 B4 requires**: *"The event of every step-up-gated command carries a required `step_up` attribute"*.
  The command computes that attribute inside its own transaction, from the session row, so it is also the in-transaction
  re-check (`session_step_up_evidence_within_tx`, `crates/sui-id-store/src/commands.rs`).
- **What was recorded**: RFC 102 closed on 2026-09-22 with eight gated actions still unsealed. Its closure named them and
  left them to RFC 094. B4's own text says each *"gains the attribute when RFC 094 converts it"*.
- **What happened**: M2b sealed them, and closed on 2026-11-08, without B4. Of the eight, these seven are now sealed
  commands: C05, C06, C07, U13, U16, U19 and S08. Signing-key deletion is the eighth. **Twelve commands carry B4 today.**
  They are the ones that call `session_step_up_evidence_within_tx`: K01, U02, U03, U04, U07, the recovery link, the
  username change and release, and the four federation-provider commands.
- **The gated writes that do neither**, traced from each handler to the write it performs:

  | Handler | Calls | Named in RFC 102 B-F8 |
  |---|---|---|
  | `admin/clients.rs:375` `clients_set_disabled` | `admin_uc::set_client_disabled`, which takes no session | C05 |
  | `admin/clients.rs:419` `clients_delete` | `delete_client` | C06 |
  | `admin/clients.rs:710` `clients_rotate_secret_post` | `rotate_client_secret` | C07 |
  | `admin/signing_keys.rs:211` `signing_keys_delete` | `admin_uc::delete_signing_key`, which takes no session | signing-key delete |
  | `me_security/mfa.rs:167` `mfa_disable` | `sui_id_core::mfa::disable` → `disable_totp` | U13 |
  | `me_security/passkey.rs:203` `passkey_delete` | `sui_id_core::webauthn::delete` → `delete_passkey` | U16 |
  | `me_security/sessions.rs:85` `revoke_all_others` | `revoke_other_sessions_for_user` | U19 |
  | `settings.rs:900` `email_confirm_post` | `sui_id_core::pending_change::apply` | S08 |
  | `me_security/mfa.rs:122` `mfa_enroll_confirm` | `confirm_totp_enrollment` | no: an RFC 102 B7 site |
  | `me_security/mfa.rs:199` `mfa_regenerate_recovery` | `sui_id_core::mfa::regenerate_recovery_codes` | no: an RFC 102 B7 site |
  | `me_security/passkey.rs:150` `passkey_register_complete` | `sui_id_core::webauthn::finish_registration` | no: an RFC 102 B7 site |
  | `me_security/overview.rs:303` `email_change_post` | `sui_id_core::email_change::request_change` → `request_email_change` | no: an RFC 101 D4 site (`0.97.1`) |
  | `settings.rs:494` `hibp_mode_confirm_post` | `change_hibp_mode` | no |

- **What was measured, and what was not.** The handlers (`file:line`, all under `crates/sui-id/src/http/handlers/`) were
  traced by reading their calls. For each named store function, the architect checked its body for
  `session_step_up_evidence_within_tx` and for a `step_up` attribute; none had either:
  - `disable_client`;
  - `delete_client`;
  - `rotate_client_secret`;
  - `disable_totp`;
  - `delete_passkey`;
  - `revoke_other_sessions_for_user`;
  - `confirm_totp_enrollment`;
  - `change_hibp_mode`;
  - `request_email_change`;
  - `delete_signing_key`.

  **Not yet opened**: the three remaining writes, recovery-code regeneration, passkey registration and the pending SMTP
  apply. Stage 1's first item is to confirm every row of this table.
- **What the gap is, and what it is not.**
  - **What it is not.** Every one of these handlers calls `require_fresh_step_up` first, so no action is ungated.
  - **What it is: two things are missing.**
    - The check is made once, outside the transaction. A session revoked, or an account that gains a second factor
      (which stops a password proof counting, RFC 154 D3), between the gate and the commit does not stop the write.
    - The audit event does not say how the action was authorized. An auditor sees, for a user deletion, *"fresh by
      passkey, 40 seconds"*, and for a client deletion, nothing.
  - **Half 2.** Two kinds of record for the same kind of act is what a reader of the log cannot be expected to
    understand.
- **The closure record understated it.** RFC 154's closure assessment named only C06 and U19. That was the architect's
  measurement, by the D1 test's sites, and it was too narrow. Corrected with this record.
- **Proposed: stage 1 gives all thirteen B4.** Each takes the session, re-checks inside its transaction, and records
  `step_up`. The pattern exists twelve times already, so stage 1 brings no new design. It executes an accepted RFC, so no
  new RFC is needed. Each row needs a test that fails when the re-check is removed (mutation evidence, as in RFC 154's
  closure).

### F2. An administrator's password alone still runs the deployment (half 1). RFC 155, as you chose on 2026-12-06

- **What 0.98.0 does for an administrator without a second factor.** RFC 154 made a password count as step-up for
  them. So the password is all that stands between a stolen password, or a stolen session plus a guessed password,
  and every administrative action.
- **What exists today.** `count_admins_without_mfa` (`crates/sui-id-store/src/repos/users.rs:865`) already finds such
  administrators, and the dashboard warns about them. Nothing requires a factor.
- **Size.** It is large in the tests, not in the code:
  - 45 files under `crates/sui-id/tests/` create or sign in an administrator;
  - their helpers are copied per file (`admin()` in `r103_stage3.rs` and `r102_stage7.rs`; `log_in_as_admin_in_english`
    twice);
  - so stage 2 starts with one shared helper that gives a test administrator a factor.
- **Its decisions belong in RFC 155 itself**, put to you separately:
  - scope: administrators only, or auditors too;
  - where it is enforced (proposed: a console session without a factor reaches only enrolment and sign-out, never a
    refused sign-in, which would lock out a sole administrator);
  - setup's first run;
  - dev mode's administrator;
  - an upgraded deployment;
  - federated administrators;
  - recovery (`admin user reset-mfa`).
- **Why after stage 1.** RFC 155's guarantee must hold at commit, not only at the door. Stage 1 is what puts the
  account's factors inside every gated transaction.

### F3. The version after `0.99.0` (half 2)

- **The question.** `0.99.0` reads to many people as *"almost 1.0"*, a release candidate. It is not one. 1.0 waits on
  M6 and M7, the soak (*Milestone schedule*), and RFC 099 is still Proposed.
- **Proposed**:
  - the release after `0.99.0` is `0.100.0`;
  - `0.99.0`'s release notes say in one sentence that the number is not a 1.0 candidate, and what 1.0 waits on.

  A user who reads the version must not misread it.

### F4. The browser smoke job (half 1)

- **Why.** RFC 153's chain-walk tests model the browser's rule without a browser (`ROADMAP.md`, follow-up row). The
  properties a browser enforces (SameSite, CSP, a refresh) have broken before where no oneshot test could see them.
- **What it is.** One headless-Chromium sign-in from a second origin, in CI. It is a CI change, so it adds no heat on
  this machine.
- **It also covers stage 2.** It is the only test that would see stage 2's enrolment redirect the way a browser does.

### F5. Seven records disagree with the code or with each other (half 1's *"finally clean"*). Corrected in this commit

1. `ROADMAP.md`, follow-up *A second factor for federated users*: says *"open, not built"*. It shipped in `0.98.0`.
2. `ROADMAP.md`, follow-up *Step-up for an account without a second factor*: says *"every other gate is open"*. Closed in
   `0.98.0`.
3. `ROADMAP.md`, follow-up *A second factor required for administrators*: says *"once RFC 154 ships"*. It shipped.
4. `ROADMAP.md`, follow-up *A rehearsal cannot render release notes*: still open. `0.98.0`'s rehearsal
   (`47955715052`, on `d9cc7c4`) ran with §A2's change, 5 of 5 green.
5. RFC 097's handoff says stage 1's review is *"pending"*. It was reviewed on 2026-11-26 and accepted, with two fold-ins.
6. The three-themes plan's header says the turn is `@nabbisen`'s, on A4's amendment. The store-requirements record
   (§4) since then says part 4 is measured *"before A4's amendment is put up"*. So the turn is the architect's.
7. RFC 154's closure assessment names C06 and U19 only (F1).

RFC 102's handoff, prerequisite 6, gets a dated note: the conversion did not bring B4, and this record schedules it.

## §3: delivery

Three stages. Under the 2026-11-30 rule, stages that build on unreviewed security work go one by one.

| Stage | What | Dispatch | Review |
|---|---|---|---|
| 1 | B4 on the thirteen (F1) | **as soon as Q1 is answered.** The dev team can start then. | its own |
| 2 | RFC 155 (F2) | after RFC 155 is Accepted; the architect writes it while stage 1 is built | its own |
| 3 | the browser smoke job (F4) | with stage 2's dispatch, since it tests stage 2's redirect too | with stage 2 |

**If RFC 155's acceptance takes longer than stage 1**, stage 1 is not held back: it ships alone as `0.99.0`, and RFC 155
takes the next release. Q1 asks which you prefer.

## §4: the questions

1. **Q1, the release.**
   - **Recommended: one release**, stages 1 to 3. Stage 1 starts now, and ships alone if RFC 155 is late.
   - **The alternative: stage 1 alone as `0.99.0`.** Smaller, sooner. RFC 155 and the smoke job become the next release.
2. **Q2, M5 beside the release.** Dispatch the threat model's stage 2, the STRIDE worksheets, for the nine boundaries this
   release leaves unchanged, as a second series (§6).
   - **Recommended: yes.**
   - **The alternative: wait until `0.99.0` ships**, and do all twelve together.
3. **Q3, the smoke job in this release.**
   - **Recommended: yes.**
   - **The alternative: later**, as its own small release.
4. **Q4, the next version number.**
   - **Recommended: `0.100.0`**, and `0.99.0`'s notes say it is not a 1.0 candidate.
   - **The alternative: something else**, which you name.

## §5: not in `0.99.0`, and why

- **Replacing `chrono`** (RUSTSEC-2026-0543, *unmaintained*). It is used in 246 files, 767 times, in six crates.
  - **No vulnerability is reported.** `audit.yml` allows the warning.
  - **It would collide with cycle S.** S rewrites the store, where most of those uses are.
  - **It moves only if** the advisory becomes a denial or a vulnerability, or after S.
- **The rest of the follow-up table**: its triggers have not been met. For example, registration metadata, the
  verification prompt in sign-in, a directory user's `email_verified`, and the renamed-person email.

## §6: beside `0.99.0`

- **Phase A, A4 part 4** (the architect). The store-requirements record's §4 lists three measurements, on CI:
  - a large export by keyset paging;
  - a report beside sign-ins;
  - a SCIM-shaped filter through `sea-query` and through a builder of our own.

  Then A4's amendment is put to you, and after it A2 and A3. **Cycle S stays behind them**, as the three-themes plan says.
- **M5, stage 2** (the dev team, if Q2 is yes). Stage 1, the inventory and its gate G24, shipped in `0.94.0`. The method
  (`rfcs/handoffs/097-threat-model/method-2026-11-23.md` §6) sequences stages *"so that no stage rests on a boundary
  still changing"*. This release changes three of the twelve:
  - `browser-application` (B4's thirteen and RFC 155);
  - `database-writer` (B4 inside the sealed commands);
  - `operator-cli` (the reset path, if RFC 155 makes it the recovery).

  The other nine are unchanged by `0.99.0`: `oauth-token-endpoint`, `dynamic-registration`, `federation-upstream`,
  `ldap`, `smtp`, `hibp`, `metrics`, `filesystem-environment` and `master-key`. **M5 is the main line to 1.0, and it has
  not moved since `0.94.0`.**

## §7: the scope checked against the philosophy

- **Half 1.**
  - **Stage 1** removes the last gap between the door and the commit for step-up, everywhere, and makes an accepted
    RFC's sentence true again.
  - **Stage 2** ends *"a password alone runs the deployment"*.
  - **Stage 3** tests what only a browser enforces.
  - **F5** removes seven statements that were false.
- **Half 2.**
  - Every gated act gets the same kind of audit record (F1).
  - RFC 155's own decisions are where the administrator's experience is designed, and each will be checked against the
    four-point list (API, flow, refusal, precedent) before it reaches you.
  - The version number is chosen so it is not misread (F3).
- **What this scope does not do.**
  - It does not start any build that lacks an accepted RFC: stage 2 waits for RFC 155's acceptance.
  - It does not move cycle S.
  - It does not park a contradiction: F1 and F5 are scheduled first.
