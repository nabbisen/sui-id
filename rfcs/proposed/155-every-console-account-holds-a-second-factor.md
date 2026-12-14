# RFC 155 — Every console account holds a second factor

**Status.** Proposed
**Security review.** Required. It changes who can use the administration console at all: a console account with only a
password can no longer act there.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted.
**Closure prerequisites.** Each condition in §6 is held by a test that a named mutation makes fail. The threat model's
step-up entry states the new property as a dated entry (§5.6). Released in `0.100.0`.
**Tracks.** RFC 154 §8, *"A second factor required for administrators"*: `@nabbisen`, 2026-12-06, *"Next RFC, after 154
(Recommended)"*. Its decision list is `0.99.0`'s [scope record](../handoffs/154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md), F2.
Its release is that record's §9: `@nabbisen`, 2026-12-12, moved it to `0.100.0`. Also `ROADMAP.md`'s follow-up row
*A second factor required for administrators*.
**Touches.** `crates/sui-id/src/http/handlers.rs` (`CurrentAdmin`, `CurrentAdminOrAuditor`,
`administrator_has_second_factor`), `crates/sui-id-store/src/registry.rs` and `crates/sui-id-store/src/commands.rs`
(the in-transaction rule), `crates/sui-id-store/src/repos/users.rs` (one definition of a factor),
`crates/sui-id-core/src/authn/` (`mfa.rs`, `step_up.rs`), `crates/sui-id/src/http/handlers/me_security/`,
`crates/sui-id/src/http/handlers/admin/` (`dashboard.rs`, `users.rs`), `crates/sui-id/src/runtime/dev_mode.rs`,
`crates/sui-id-web/src/pages/`, `crates/sui-id-i18n/src/`, `contracts/write-commands.toml`, `crates/sui-id/tests/`,
`docs/threat-model.md`, `docs/src/guides/operators.md`, `docs/src/getting-started/`, `CHANGELOG.md`.
**Handoff.** [`../handoffs/155-every-console-account-holds-a-second-factor/README.md`](../handoffs/155-every-console-account-holds-a-second-factor/README.md)
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.

## §1: the problem

**An administrator's password alone runs the deployment.** Since `0.98.0`, RFC 154 counts a fresh password as step-up
for an account with no second factor. That closed the stolen-cookie case. It left this one: whoever holds an
administrator's password, by phishing, reuse or a guess, signs in and passes every gate:
- they change roles, disable accounts, delete clients;
- they rotate signing keys;
- they reset another account's second factor.

For the console of an identity provider, every relying party's users stand behind that one password.

**An auditor's password alone reads everything.** The auditor role reads every administration page:
- every account's personal data;
- the audit log;
- every client.

A stolen auditor password discloses all of it.

The dashboard counts administrators without a second factor and warns. Nothing else stops them.

## §2: what exists, measured on `main` at `417ef7fc`

- **The console's two doors.** `CurrentAdmin` and `CurrentAdminOrAuditor` (`crates/sui-id/src/http/handlers.rs`) are
  the console's extractors: 28 and 49 uses under `handlers/`. Each reads the account's role live, on every request.
  Neither reads its factors.
- **The commit.** 35 calls of `session_step_up_evidence_within_tx` in `crates/sui-id-store/src/commands.rs` re-check
  a session inside a gated command's transaction. They serve administrator commands (`change_user_role`,
  `rotate_signing_key`, and others) and self-service ones (`confirm_totp_enrollment`, `register_passkey`, `disable_totp`,
  `delete_passkey`). The registry (`contracts/write-commands.toml`) does not say which commands an administrator runs.
- **One fact, five definitions.** "This account holds a second factor" (an enabled TOTP secret, or any passkey) is
  written five times:
  - `mfa::is_mfa_enabled` (`sui-id-core/src/authn/mfa.rs:45`), which sign-in uses;
  - `step_up::user_has_mfa` (`step_up.rs:132`);
  - `users::has_mfa` (`sui-id-store/src/repos/users.rs:890`);
  - the SQL in `users::count_admins_without_mfa` (`:865`);
  - the SQL in `session_step_up_evidence_within_tx`.

  They agree today, and nothing keeps them agreeing.
- **Every sign-in path asks for a factor the account holds.**
  - Local sign-in: `session.rs:276`.
  - Directory sign-in: `admin/auth.rs:484`. Its comment says that skipping it would be a bypass.
  - Federated sign-in continues to the same challenge: `mfa_challenge_post_federated`.
- **Every account can enrol a factor.**
  - RFC 154 D1 lets a password-only account prove itself and add one.
  - D5 lets a federated account do the same through its provider.
- **Three ways to make the first administrator, none with a factor.**
  - The setup wizard (`/setup/admin`, which signs the administrator in: `setup.rs:319`).
  - `sui-id setup`.
  - `sui-id dev`, which seeds an administrator in an in-memory database and prints the password
    (`runtime/dev_mode.rs:299`).
- **The way back from a lost factor.** `sui-id admin user reset-mfa` (U07, system principal) removes an account's
  factors from the host. An administrator can do the same on the web.
- **RFC 103 D6** already requires a second factor of an administrator who issues a recovery link, through
  `administrator_has_second_factor`.
- **Promotion.** `change_user_role` (U05) makes any account an administrator or an auditor, whatever its source, with
  or without a factor.
- **The UI's words.** The account page's heading is *"Two-factor authentication"* (`me_security_mfa_section`). Elsewhere
  the English strings say *MFA* (70), *two-factor* (12), *second factor* (6), *two-step* (4) and *multi-factor* (1).
- **Tests.** 54 files under `crates/sui-id/tests/` match
  `grep -rl -E '/admin/login|create_initial_admin|Role::Admin|is_admin: true'`. Each creates or signs in a console
  account, none with a factor, and their helpers are copied per file.

## §3: requirements

- **R1.** No console action runs for an account without a second factor: no page, no read, no command.
- **R2.** It holds at the commit, not only at the door. A factor removed between the page and the commit refuses the
  command.
- **R3.** Nobody is locked out by it: not a sole administrator, a fresh deployment, an upgraded one, a promoted
  account, nor one whose factors were just reset.
- **R4.** The person it stops is told, in one place, what to do, in words they already see on the page that does it.
- **R5.** It asks nothing of an account that never uses the console.

## §4: decisions

**D1. It applies to every console account: administrators and auditors.** *(Recommended.)* Both roles enter the same
console. An auditor's password discloses what §1 lists. One rule for one door is also the one an operator can state
without a table.
- **The alternative: administrators only.** It leaves the read-everything role on a password, and lets the console's
  door ask two different things.

**D2. Sign-in always succeeds; the console waits for a factor.** *(Recommended.)* A console account without a factor
signs in as before, and uses its own account pages (`/me/*`) like any account. Every console page and every console
command sends it to its account page, which shows one line and the two ways to add a factor. Two checks enforce it:
- **at the door**, in `CurrentAdmin` and `CurrentAdminOrAuditor`;
- **at the commit** (R2), by the command runner, for every command an administrator runs (§5.2).

Once a factor is added, the next console request goes through.

**The alternative:** refuse the sign-in. It locks out a sole administrator who has no factor (R3). The only way back
would then be the host.

**D3. One path to the first factor, for every case.** *(Recommended.)* D2's line is the path in each of these cases:
- the first run (wizard or `sui-id setup`);
- an upgrade;
- a promotion;
- a reset.

It is the same line, on the same page, in every case. The setup wizard's last page already recommends a factor
(`setup_done_next_step_enable_mfa`). It now says the console needs one.
- **The alternative:** a wizard step that enrols a factor. `sui-id setup`, an upgrade and a reset would still need D2's
  path, so it would be a second path to the same place.

**D4. A console account cannot remove its last factor.** *(Recommended.)* Disabling TOTP or deleting a passkey that is
the account's only factor is refused, with one line: *"The console needs two-factor authentication on your account, and
this is its only method. Add another before removing it."* Without this, a button the page offers would silently take
the console away from the person pressing it.

Reset is unchanged: by another administrator (U07 on the web), or by `sui-id admin user reset-mfa` from the host. A
reset is recovery, and its target meets D2's line.

**D5. Directory and federated console accounts hold a sui-id factor, like any other.** *(Recommended.)* sui-id asks for
the factor at sign-in (§2) and can verify it. It cannot verify what a provider asked of its user. A provider's `amr` is
a claim, not a proof.
- **The alternative:** trust a provider's `amr` per provider. It is a separate decision about trusting upstream
  assertions, left to its own RFC (§8).

**D6. Dev mode seeds the factor with the password.** *(Recommended.)* `sui-id dev` gives its administrator a TOTP secret:
- taken from the seed file's `[admin] totp_secret`, if present;
- otherwise generated per run.

It prints the secret in its summary, beside the password, as an `otpauth://` URI and in base32. Nothing is written to
disk, so `filesystem-environment`'s worksheet is unchanged.
- **The alternative: exempt dev mode.** The console would then behave differently from production, which is what a
  developer runs dev mode to see.
- **The other alternative: the same rule with nothing seeded.** The database is in memory, so the developer enrols
  again on every run.

**D7. One definition of a second factor.** *(Recommended.)* There is one store function, with an in-transaction form and
a read form. The five copies of §2 call it, and a test fails if a sixth copy appears. D2's checks, D4's refusal, the
dashboard and sign-in then cannot disagree about what counts.

**D8. Each person who meets the rule is told, in the UI's own word.** *(Recommended.)* Every new string says
*two-factor authentication*, the heading of the page that does it (§2). Each string is addressed to its reader:
- **The console account without a factor**, on its account page: *"The console needs two-factor authentication on your
  account. Set it up below with an authenticator app or a passkey."*
- **The administrator promoting an account without a factor**, on the role change's confirm screen: *"{username} has no
  two-factor authentication yet. They can use the console once they set it up."* The promotion is not refused: the
  administrator cannot enrol a factor for someone else.
- **The dashboard** counts console accounts, auditors included, and drops *MFA*: *"{n} console account(s) without
  two-factor authentication. They can sign in, but cannot use the console until they set it up."*

The five words of §2 for one thing are a finding for the documentation audit the owner raised on 2026-12-14. This RFC
adds no sixth word.

**D9. Delivery: `0.100.0`, two stages.** *(Recommended.)* Stage 1: one shared test helper that gives a console account a
factor and signs it in, adopted by the 54 files. Tests then state what they mean. Stage 2: D1 to D8.
Stage 1 changes no behaviour and is reviewed on its own, because stage 2's diff should show the rule, not 54 fixtures.
- **The alternative: one stage.** It is smaller in count, but hides the rule in the fixtures.

## §5: what changes

1. **The door** (D2). `CurrentAdmin` and `CurrentAdminOrAuditor` read D7's function after the role. With no factor, the
   response is:
   - a redirect to `/me/security/overview` for a page;
   - a refusal with D8's line for a form.

   The account page shows D8's line above its two-factor section whenever the viewer's role is a console role and it
   holds no factor.
2. **The commit** (D2, R2). The command declaration gains `actor: console;`, as `system_principal: permitted;` is
   declared today.
   - The command runner checks two things in the same transaction, before the command's body runs: the actor is an
     administrator, and it holds a factor (D7's in-transaction form).
   - A new refusal, `StoreError::ConsoleFactorRequired`, maps to D8's line.
   - Every command the console's routes call is declared, as listed in `contracts/step-up-routes.toml` under
     `/admin/`.
   - A test generates the list from that contract and the registry, and fails on a console route whose command is not
     declared.
3. **The last factor** (D4). `disable_totp` and `delete_passkey` refuse, in their transaction, when the account holds a
   console role and this is its only factor.
4. **One definition** (D7). Add `users::holds_second_factor_within_tx` and `users::holds_second_factor`. The five copies
   call them. A source scan fails on factor SQL outside that function.
5. **Dev mode** (D6). Add `DevAdmin::totp_secret`, its seeding beside the administrator's in `apply_seed`
   (`runtime/dev_mode.rs`), and the summary line.
6. **Records.**
   - The threat model's step-up entry gains a dated property: a console action needs a second factor.
   - `operators.md` and the getting-started pages say the console needs two-factor authentication, and how to set it
     up.
   - CHANGELOG *Changed*, with the upgrade note (§9).
   - RFC 103 D6's check stays, now through D7's function.
7. **Registries.** The new refusal and the commands it adds to are entered in `write-commands.toml`,
   `audit-coverage-matrix.md` and `audit-events.md`, where they change.

## §6: tests (closure conditions). Each names the mutation that must make it fail

| Condition | Mutation |
|---|---|
| **D1/D2, door:** an administrator and an auditor without a factor are sent to the account page from a console page, and refused from a console form; with a factor, both pass | the door's factor check removed; auditors exempted |
| **D2, sign-in:** a console account without a factor signs in and reaches `/me/security/overview` with D8's line | the sign-in refused for a console account without a factor |
| **R2, commit:** a factor removed after the door, before the commit, refuses the command and changes nothing | the runner's check removed |
| **R2, chooser:** every console route's command is declared `actor: console`, generated from the contract | one declaration removed |
| **R5:** a user without a factor uses its account pages and signs in to relying parties unchanged | the door's role test widened to every role |
| **D4:** a console account's last factor cannot be removed, and the line names what to do; a user's can; a second factor's can | the last-factor check removed; applied to users |
| **R3, sole administrator:** after `reset-mfa`, the sole administrator signs in, sets up a factor, and uses the console | — (the path test) |
| **D3, first run:** a deployment set up by the wizard, and one by `sui-id setup`, each reaches the console after setting up a factor | — (the path test) |
| **D5:** a directory console account and a federated one are held to the rule and pass once they hold a factor | the rule skipped for a non-local source |
| **D6:** dev mode's administrator signs in with the printed secret's code and reaches the console | the seeding removed |
| **D7:** no factor SQL outside the one function | a sixth copy added |
| **D8:** each new string reaches its reader: the account holder, the promoting administrator, and the dashboard | the promotion line removed; the dashboard's count limited to administrators |

## §7: alternatives, and why not

- **Keep the dashboard warning only.** It is what exists. It asks every operator to notice, and the console stays one
  password deep (§1).
- **A setting, off by default.** A deployment that never turns it on keeps §1. The property belongs to the console, not
  to a deployment's choice. *Every account, by a setting* is a different question (§8).
- **Refuse sign-in (D2's alternative) or enrol in the wizard (D3's alternative).** Both are covered above.

## §8: out of scope

- **A second factor for every account, by a setting.** RFC 154 §8 named it as following from this RFC. It concerns
  relying parties' users, not the console.
- **Trusting a provider's `amr`** (D5's alternative).
- **A notice when a factor is added or removed.** No such notice exists (`notify_password_changed` is the only one).
  Its absence is the same for every account. It is recorded in the handoff as a question of its own.
- **The five words of §2** (D8): the documentation audit.

## §9: security considerations

- **The window before enrolment.** A console account without a factor is still one password deep until its owner adds a
  factor. Whoever holds that password first can add their own factor and keep the console. The actor and the gain are
  the same as today, and the window closes at enrolment instead of never.
  - The upgrade note asks operators to have every console account set up two-factor authentication before or right
    after upgrading.
  - The dashboard (D8) and the audit log show who has, and who has not.
- **Recovery.**
  - A lost factor: `reset-mfa` from the host, or another administrator. Then D2's path.
  - A lost password: RFC 103's recovery link. Its issuer must hold a factor, which D6 of RFC 103 already requires.

  The host stays the last resort, as today.
- **Dev mode's printed secret** is a credential in plain text, like the password printed beside it. Dev mode's banner
  already says so, and binding off loopback already asks for confirmation.
- **D4 and a lost device.** D4 refuses only the account's own removal. A person who has lost the device uses recovery
  codes or a reset, not removal.
