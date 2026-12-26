# RFC 155 — Every console account holds a second factor

**Status.** Implemented (v0.100.0)
**Closure reviewed on.** 2026-12-26, on the architect's [closure assessment](../handoffs/155-every-console-account-holds-a-second-factor/closure-assessment-0.100.0-2026-12-24.md).
**Closure approved by.** `@nabbisen`, 2026-12-15, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [closure assessment](../handoffs/155-every-console-account-holds-a-second-factor/closure-assessment-0.100.0-2026-12-24.md), condition by condition, each with the tests that hold it. Its one open
condition, D7's scan, is met by `b541d105`, on `main` since 2026-12-26. Released in `0.100.0`.
**Accepted on.** 2026-12-15
**Approved by.** `@nabbisen`, 2026-12-15, on the revised RFC (`b0a8d13a`): *"Accepted with the recommendations."* D1 to D9
are accepted, each as recommended.
**Independent design review.** [Design review record](../handoffs/155-every-console-account-holds-a-second-factor/design-review-2026-12-15.md):
`@nabbisen`, who authored neither the RFC nor its revision, reviewed both and decided. The revision is the architect's
own second review, and is not independent of the author. The implementation role has not seen the RFC.
**Implementation owner.** The implementation role, through the series dispatch in the handoff (D9).
**Security review.** Required. It changes who can use the administration console at all: a console account with only a
password can no longer act there.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted (2026-12-15). Built as one series in two commits (D9).
**Closure prerequisites.** Each condition in §6 is held by a test that a named mutation makes fail. The threat model's
step-up entry states the new property as a dated entry (§5.6). Released in `0.100.0`.
**Tracks.** RFC 154 §8, *"A second factor required for administrators"*: `@nabbisen`, 2026-12-06, *"Next RFC, after 154
(Recommended)"*. Its decision list is `0.99.0`'s [scope record](../handoffs/154-step-up-asks-every-account-for-a-proof/cycle-and-0.99.0-scope-2026-12-08.md), F2.
Its release is that record's §9: `@nabbisen`, 2026-12-12, moved it to `0.100.0`. Also `ROADMAP.md`'s follow-up row
*A second factor required for administrators*.
**Touches.** `crates/sui-id/src/http/handlers.rs` (`CurrentAdmin`, `CurrentAdminOrAuditor`,
`administrator_has_second_factor`), `crates/sui-id-store/src/registry.rs` and `crates/sui-id-store/src/commands.rs`
(the in-transaction rule), `crates/sui-id-store/src/repos/users.rs` (one definition of a factor),
`crates/sui-id-core/src/authn/` (`mfa.rs`, `step_up.rs`), `crates/sui-id-core/src/identity/actor.rs`,
`crates/sui-id-web/src/layout.rs`, `crates/sui-id/src/cli/handlers.rs`, `crates/sui-id/src/http/handlers/me_security/`,
`crates/sui-id/src/http/handlers/admin/` (`dashboard.rs`, `users.rs`), `crates/sui-id/src/runtime/dev_mode.rs`,
`crates/sui-id-web/src/pages/`, `crates/sui-id-i18n/src/`, `contracts/write-commands.toml`, `crates/sui-id/tests/`,
`docs/threat-model.md`, `docs/src/guides/operators.md`, `docs/src/getting-started/`, `CHANGELOG.md`.
**Handoff.** [`../handoffs/155-every-console-account-holds-a-second-factor/README.md`](../handoffs/155-every-console-account-holds-a-second-factor/README.md)
**Revised.** 2026-12-15, by the architect, before any decision, after reviewing D1 to D9 against the project's two
principles ([second review](../handoffs/155-every-console-account-holds-a-second-factor/architect-second-review-2026-12-15.md)). It found ten
changes, two of them defects:
- the account page would have offered every console link to someone the console refuses;
- D4 would have trapped an administrator who replaces their phone.

D2, D3, D4, D6, D8 and D9 changed, with §5, §6, §8 and §9.
**Amended.** 2026-12-16. Material, approved by `@nabbisen`, 2026-12-16: *"C. Verify carefully it matches my
fundamental philosophy."* This was his choice on [the first-run options](../handoffs/155-every-console-account-holds-a-second-factor/0.100.0-rfc-155-first-run-options-2026-12-16.md), whose §7 and §8 say what C entails.
The setup wizard's language and breach-check steps are removed. D3, §5 item 4 and §6 change, and §10 is new. D2 is
unchanged.
**Supersedes.** [RFC 012](../archive/012-setup-wizard-reconciliation.md)'s two wizard steps. Also, on the same
amendment, RFC 120 D5's first-run exemption, and RFC 156 D1 and D2's `FirstRun` authority (§10).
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
- **What a console account sees on its own pages.** `Chrome::for_person` (`sui-id-web/src/layout.rs`) gives a console account
  the console's whole sidebar, chosen by the console gate's own predicate, `Role::can_read_admin()`. The account page
  also offers *"Open admin console →"* (`me_security_admin_link`), and setup's done page offers one button, *"Go to
  admin console"* (`pages/setup/done.rs:25`).
- **The console's capability types.** `AdminActor` and `ReadOnlyAdminActor` (`sui-id-core/src/identity/actor.rs`) are
  made only by `Actor::into_admin` and `into_read_admin`, from the role alone.
- **Replacing an authenticator app.** TOTP cannot be enrolled again while it is enabled: *"disable it before
  re-enrolling"* (`sui-id-core/src/authn/mfa.rs:77-80`).
- **Promotion.** `change_user_role` (U05) makes any account an administrator or an auditor, whatever its source, with
  or without a factor.
- **The UI's words.** The console is the *"admin console"*. The account page's heading is *"Two-factor authentication"*
  (`me_security_mfa_section`). Elsewhere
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

*Console account*, below, means an account whose role passes `Role::can_read_admin()`: an administrator or an auditor. It is the predicate the console's
gate and its navigation already use. The strings never say it. They say *administrator*, *auditor* and *admin console*,
the UI's own words.

**D1. It applies to every console account: administrators and auditors.** *(Recommended.)* Both roles enter the same
console. An auditor's password discloses what §1 lists. One rule for one door is also the one an operator can state
without a table.
- **The alternative: administrators only.** It leaves the read-everything role on a password, and lets the console's
  door ask two different things.

**D2. Sign-in always succeeds; the admin console waits for a factor.** *(Recommended.)* An administrator or auditor
without a factor signs in as before, and uses their own account pages (`/me/*`) like any account. Three things enforce
and present it.

- **The door is the console's capability.**
  - `AdminActor` and `ReadOnlyAdminActor` are made only by `Actor::into_admin` and `into_read_admin`. These now refuse a
    console account without a factor. The extractor reads the factor and passes it in.
  - Every holder of either type has then passed the check, wherever it is used.
  - A console page or form reached without a factor redirects to `/me/security/overview`, which shows D8's line. One
    response, for a page and a form alike.
- **The commit.**
  - Every command with a session actor checks, in its own transaction, that an actor with a console account holds a factor
    and that the actor's role still allows the command.
  - The only exceptions are commands declared `actor: self_service;`: an account acting on itself, as on `/me` or in an
    OIDC flow.
  - The default is the check. A forgotten declaration refuses a user's own action, which tests catch, instead of
    passing an administrator through.
- **Nothing offered that would be refused.** `Chrome::for_person` reads the factor as well as the role. A console account
  without one gets the account menu alone, as a user does. The account page shows D8's line in place of *"Open admin
  console →"*.

Once a factor is added, the sidebar and the link return, and the next console request goes through.

**The alternative:** refuse the sign-in. It locks out a sole administrator who has no factor (R3). The only way back
would then be the host.

**D3. One path to the first factor, for every case.** *(Recommended.)* D2's line is the path in each of these cases:
- the first run (wizard or `sui-id setup`);
- an upgrade;
- a promotion;
- a reset;
- a removed last factor.

It is the same line, on the same page, in every case. The two first-run surfaces point to it:
- **Setup's done page.** Its one button, *"Go to admin console"*, becomes *"Set up two-factor authentication"*, which
  goes to the account page's two-factor section. Its list says the admin console needs it.
  - *Amended 2026-12-16 (§10):* the wizard is now welcome, account, done.
  - The list also names the two settings that setup no longer asks for, by their console headings: *Server default
    language* and *Password breach check*.
  - It shows neither setting's value, because the page needs no sign-in.
- **`sui-id setup`.** Its credential printout gains one line saying the same, and, since the amendment, one line naming
  the same two settings.

**The alternative:** a wizard step that enrols a factor. `sui-id setup`, an upgrade and a reset would still need D2's
path, so it would be a second path to the same place.

**D4. Removing the last factor is allowed, and says what follows.** *(Recommended.)* TOTP cannot be enrolled again while
it is enabled (`mfa.rs:77-80`), so removing it and adding it again is how a phone is replaced. Removal already needs a
fresh proof with the factor itself (RFC 154). For an administrator or auditor whose removal would leave no factor, the
removal's confirmation adds: *"The admin console will then ask you to set up two-factor authentication again."* The
account returns to D2's path, and is not locked out.
- **The alternative: refuse it.** An administrator whose only factor is an authenticator app could then neither replace
  it nor enrol it again. Without a passkey or a second administrator, only the host would get them back.

**D5. Directory and federated console accounts hold a sui-id factor, like any other.** *(Recommended.)* sui-id asks for the
factor at sign-in (§2) and can verify it. It cannot verify what a provider asked of its user. A provider's `amr` is a
claim, not a proof.
- **The alternative:** trust a provider's `amr` per provider. It is a separate decision about trusting upstream
  assertions, left to its own RFC (§8).

**D6. Dev mode seeds the factor with the password.** *(Recommended.)* `sui-id dev` gives its administrator a TOTP secret.
It is a published constant, as the default password is (`"admin-admin-admin"`, `runtime/dev_mode.rs:101`), and the seed
file's `[admin] totp_secret` overrides it. The summary prints it beside the password, as an `otpauth://` URI and in
base32. A developer adds it to an authenticator once. Nothing is written to disk, so `filesystem-environment`'s
worksheet is unchanged.
- **The alternative: exempt dev mode.** The console would then behave differently from production, which is what a
  developer runs dev mode to see.
- **The other alternative: a secret generated per run.** The database is in memory, so the developer would scan a new
  code on every run.

**D7. One definition of a second factor.** *(Recommended.)* There is one store function, with an in-transaction form and
a read form. The five copies of §2 call it, and a test fails if a sixth copy appears. D2's three checks, D4's sentence,
the dashboard and sign-in then cannot disagree about what counts.

**D8. Each person who meets the rule is told, in the UI's own words.** *(Recommended.)* Every new string says
*two-factor authentication*, the heading of the page that does it, and *admin console*, the UI's name for it (§2). Each
is addressed to its reader:
- **An administrator or auditor without a factor**, on their account page, where the console link was: *"The admin
  console needs two-factor authentication on your account. Set it up below with an authenticator app or a passkey."*
- **The administrator promoting an account without a factor**, on the role change's confirm screen: *"{username} has no
  two-factor authentication yet. They can use the admin console once they set it up."* The promotion is not refused:
  an administrator cannot enrol a factor for someone else.
- **The dashboard**, read by an administrator, counts auditors too, and drops *MFA*: *"{n} administrator or auditor
  account(s) without two-factor authentication. They can sign in, but cannot use the admin console until they set it
  up."*
- **D3's and D4's sentences**, above.

The five words of §2 for one thing are a finding for the documentation audit the owner raised on 2026-12-14. This RFC
adds no sixth word.

**D9. Delivery: `0.100.0`, one series in two commits.** *(Recommended.)* It is one dispatch with one review, as
`@nabbisen` chose on 2026-11-30 for stages that do not build on each other's unreviewed storage or security logic.
- **Commit 1, test fixtures only.** One shared helper gives a console account a factor and signs it in, and the 54 files
  adopt it. Each test of an administrator's password step-up (RFC 154 D1) moves to a user account, which keeps that
  path.
- **Commit 2.** D1 to D8.

The split keeps the rule's diff free of 54 fixtures.
- **The alternative: two dispatches, two reviews.** One more round trip, for a first commit that holds no security
  logic.

## §5: what changes

1. **The door** (D2).
   - `Actor::from_session` takes the factor.
   - `into_admin` and `into_read_admin` refuse a console account without one.
   - `CurrentAdmin` and `CurrentAdminOrAuditor` read D7's function and redirect on that refusal.
2. **The commit** (D2, R2).
   - The command declaration gains `actor: self_service;`, as `system_principal: permitted;` is declared today.
   - The command runner checks every other command with a session actor in the same transaction, before the body:
     - a console account must hold a factor (D7's in-transaction form);
     - the role must still allow the command.
   - A new refusal, `StoreError::ConsoleFactorRequired`, maps to D2's redirect.
3. **The chrome and the link** (D2). `Chrome::for_person` takes the factor. The account page's console link gives way to
   D8's line. The stale *"forced MFA-setup"* phrase in `Chrome::ConsolePersonal`'s doc is corrected: no such page exists.
4. **First run** (D3). The setup done page's button and list (`pages/setup/done.rs`), and `sui-id setup`'s printout
   (`cli/handlers.rs`). Since the amendment, also §10's removals.
5. **The removal sentence** (D4). `profile_mfa_disable_confirm` and `profile_passkeys_delete_confirm` gain their
   console-role variant, chosen when the removal would leave no factor.
6. **One definition** (D7). Add `users::holds_second_factor_within_tx` and `users::holds_second_factor`. The five
   copies call them. A source scan fails on factor SQL outside them.
7. **RFC 103 D6's check.** `administrator_has_second_factor` goes, since D2's commit check holds the same requirement
   for every administrator command. D6's tests run against the commit check.
8. **Dev mode** (D6).
   - `DevAdmin::totp_secret`, defaulting to the published constant.
   - Its seeding beside the administrator's, in `apply_seed` (`runtime/dev_mode.rs`).
   - The summary line.
9. **Records.**
   - The threat model's step-up entry gains a dated property: an admin console action needs a second factor.
   - `operators.md` and the getting-started pages say the admin console needs two-factor authentication, and how to
     set it up.
   - CHANGELOG *Changed*, with the upgrade note (§9).
   - The new refusal and the `self_service` declarations are entered in `write-commands.toml`,
     `audit-coverage-matrix.md` and `audit-events.md`, where they change.

## §6: tests (closure conditions). Each names the mutation that must make it fail

| Condition | Mutation |
|---|---|
| **D1/D2, door:** an administrator and an auditor without a factor are redirected to the account page from a console page and from a console form; with a factor, both pass | `into_admin`'s factor check removed; auditors exempted |
| **D2, sign-in:** a console account without a factor signs in and reaches `/me/security/overview` with D8's line | the sign-in refused for a console account without a factor |
| **D2, nothing offered:** without a factor, the account page shows no sidebar and no console link, and shows the line; with one, both return | `Chrome::for_person` reading the role alone |
| **R2, commit:** a factor removed after the door, before the commit, refuses the command and changes nothing | the runner's check removed |
| **R2, default:** a command with no `self_service` declaration is checked; a `self_service` one is not | the runner's default inverted |
| **R5:** a user without a factor uses their account pages and signs in to relying parties unchanged | the door's predicate widened to every role |
| **D3, first run:** setup's done page leads to the two-factor section; a deployment set up by the wizard, and one by `sui-id setup`, each reaches the admin console after setting up a factor | the done page's button restored to `/admin` |
| **§10, no first-run write:** after the account step the wizard goes to the done page. `GET` and `POST` on `/setup/lang` and `/setup/hibp` redirect to the console page that holds the setting, at every point in setup, and write nothing | the `POST` writing the setting again |
| **§10, the done page shows no value:** its body names both settings, and contains neither the server's default language nor its breach-check mode | the current mode rendered into the page |
| **R3, sole administrator:** after `reset-mfa`, the sole administrator signs in, sets up a factor, and uses the admin console | — (the path test) |
| **D4:** an administrator removes an only authenticator app, sees the sentence first, returns to D2's path, and enrols again; a user's confirmation has no such sentence | the removal refused; the sentence shown to users |
| **D5:** a directory console account and a federated one are held to the rule and pass once they hold a factor | the rule skipped for a non-local source |
| **D6:** dev mode's administrator signs in with a code from the printed secret and reaches the admin console | the seeding removed |
| **D7:** no factor SQL outside the one function | a sixth copy added |
| **D8:** each new string reaches its reader: the account holder, the promoting administrator, and the dashboard | the promotion line removed; the dashboard's count limited to administrators |
| **RFC 103 D6:** an administrator without a factor cannot issue a recovery link, refused at the commit | the runner's check removed |

## §7: alternatives, and why not

- **Keep the dashboard warning only.** It is what exists. It asks every operator to notice, and the console stays one
  password deep (§1).
- **A setting, off by default.** A deployment that never turns it on keeps §1. The property belongs to the console, not
  to a deployment's choice. *Every account, by a setting* is a different question (§8).
- **D2's, D3's, D4's, D6's and D9's alternatives** are argued with each decision.

## §8: out of scope

- **A second factor for every account, by a setting.** RFC 154 §8 named it as following from this RFC. It concerns
  relying parties' users, not the console.
- **Trusting a provider's `amr`** (D5's alternative).
- **Replacing an authenticator app in one step.** Today it is removal and then enrolment (D4). A one-step replacement
  is a usability improvement for every account, not this RFC's question.
- **A notice when a factor is added or removed.** No such notice exists (`notify_password_changed` is the only one).
  Its absence is the same for every account. It is recorded in the handoff as a question of its own.
- **The five words of §2** (D8): the documentation audit.

## §9: security considerations

- **The window before enrolment.** A console account without a factor is still one password deep until its owner adds a
  factor. Whoever holds that password first can add their own factor and keep the admin console. The actor and the gain
  are the same as today, and the window closes at enrolment instead of never.
  - The upgrade note asks operators to have every administrator and auditor set up two-factor authentication before
    or right after upgrading.
  - The dashboard (D8) and the audit log show who has, and who has not.
- **D4 reopens the same window, by the owner's own act.** Removing a last factor needs a fresh proof with that factor,
  so only its holder can open it. It closes at the next enrolment.
- **Recovery.**
  - A lost factor: `reset-mfa` from the host, or another administrator. Then D2's path.
  - A lost password: RFC 103's recovery link. Its issuer must hold a factor, which D2's commit check now enforces.

  The host stays the last resort, as today.
- **Dev mode's published secret** is a credential anyone can read, like the published default password beside it. Dev
  mode's banner already says so, and binding off loopback already asks for confirmation.

## §10: the amendment of 2026-12-16: the first run asks only for the account

**The problem.** The setup wizard asked for two server settings after creating the first administrator, and before
that administrator could hold a factor. D2 refuses that. RFC 155 had not considered these steps.

**The decision: C.** The wizard is welcome, account, done.
- *Server default language* and *Password breach check* are set in the admin console, under D2 like every other
  setting.
- The [options](../handoffs/155-every-console-account-holds-a-second-factor/0.100.0-rfc-155-first-run-options-2026-12-16.md) argue A, B and C against both principles (§3, §7), and re-examine RFC 012 (§8).

**Removed:**
- the steps `/setup/lang` and `/setup/hibp`;
- the first-run window (migration `0063`'s column, dropped by a new migration);
- S12 and the `InitialAdminCreated` type, whose only use it was;
- S01's first-run path;
- S02's `FirstRun` authority.

**After the removal:**
- **Breach checking has one rule everywhere:** weakening it needs a fresh proof (`Confirmed`), and strengthening needs
  none (`StrengthenOnly`).
- **The two old URLs keep the answer they already give** after setup completes on any deployment: a redirect to the
  console page, with its notice. Nothing is written.
- **No setting can be written by a console account without a factor**, during setup or after it.

**Kept:**
- the welcome page's language picker, which sets the language of this browser only;
- the `settings.first_run.opened` event, listed as retired in `audit-events.md`, so that older audit rows still read
  correctly;
- the `not_applicable:first_run` value of `step_up`, described as historical.

**Security.** The first administrator is one password deep until they add a factor (§9). Before this amendment, their
session could also change two server settings in that time, one of them a security posture. Now it changes none.

**Upgrade.** A deployment whose setup is complete is unaffected. One left part-way through setup, with the window still
open, loses the window. Its administrator follows D2's path, and finds both settings in the console.

