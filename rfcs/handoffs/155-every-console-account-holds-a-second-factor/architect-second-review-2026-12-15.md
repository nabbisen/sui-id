# RFC 155: the architect's second review, against both principles

Written 2026-12-15, at `@nabbisen`'s request of the same day: *"Review them carefully by yourself with my fundamental
philosophy."* It reviews the RFC as proposed in `125cf821`, before any decision. Every premise below was measured on
`main` at `bbd465a2`. The RFC is revised to match (its *Revised.* field). This review is the author's own, so it is not
independent.

The two principles:
- **Half 1.** Finally clean, safe and secure, robust and sophisticated design.
- **Half 2.** APIs and UI/UX that users cannot confuse or misunderstand.

**Result.** Ten changes, V1 to V10. Two are defects in the proposal as written:
- **V1.** The account page would offer every console link to someone the console refuses.
- **V5.** D4 would trap an administrator who replaces their phone.

D5 and D7 stand as written.

## Half 2: what each reader would see

### V1. The account page offered what the console would refuse (D2, D8)

- A console account's own pages render `Chrome::ConsolePersonal`: the console's whole sidebar (`sui-id-web/src/layout.rs`,
  `Chrome::for_person`, chosen by `Role::can_read_admin()`).
- The account page also offers *"Open admin console →"* (`me_security_admin_link`).

Under D2 as written, every one of those links sends a person without a factor straight back. The code's own doc comment
states the invariant this would break: *"the navigation offered and the access allowed cannot disagree"*. It is also
the rule the `0.100.0` follow-up applied: an action that cannot succeed is not offered.

**Change.** `Chrome::for_person` and the console link read the factor as well as the role. An administrator or auditor
without one gets `Chrome::Account`, and D8's line stands where the console link was.

### V2. Setup's last page sent the new administrator to a door that would turn them back (D3)

Setup's done page has one button, *"Go to admin console"* (`/admin`, `pages/setup/done.rs:25`). It shows right after an
administrator is created without a factor, so under D2 the button would bounce. `sui-id setup` prints the
administrator's credentials (`cli/handlers.rs:1015`), and says nothing about what the first sign-in will ask for.

**Change.**
- The done page's button becomes *"Set up two-factor authentication"*, to the account page's two-factor section. Its
  list says the admin console needs it.
- `sui-id setup`'s printout gains one line saying the same.

### V3. The RFC's word was not the UI's (D8)

The UI says *"admin console"* (`setup_done_enter_admin`, `me_security_admin_link`), not *"console"*. *"Console
account"* was a term the RFC invented, and no reader has seen it.

**Change.** The strings say *admin console*, and name the roles, *administrator* and *auditor*. The RFC's prose keeps
*console account*, now defined as an account whose role passes `Role::can_read_admin()`.

### V4. One condition had two responses (D2)

D2 redirected a page and refused a form. A person without a factor reaches a console form only if they lost their
factor after the page loaded.

**Change.** Both a page and a form redirect to the account page, with D8's line.

## Half 1: what would hold, and what would break

### V5. D4 trapped an administrator who replaces their phone

- TOTP cannot be enrolled again while it is enabled. `mfa::start_enrollment` refuses with *"MFA is already enabled;
  disable it before re-enrolling"* (`sui-id-core/src/authn/mfa.rs:77-80`).
- Under D4, an administrator whose only factor is an authenticator app could neither remove it nor enrol it again.
- Without a passkey and without a second administrator, only the host could get them back.

D4 protected nothing in exchange:
- Removing a factor already needs a fresh proof with that factor (RFC 154: a password does not count once a factor
  exists).
- A removed factor returns the account to D2's path, which is not a lockout.

**Change.** Removal is allowed. For an administrator or auditor whose removal would leave no factor, the removal's
confirmation (`profile_mfa_disable_confirm`, `profile_passkeys_delete_confirm`) adds one sentence: the admin console will
ask them to set up two-factor authentication again.

### V6. The commit check's chooser could not be built as written, and it failed open (D2)

The proposal declared `actor: console;` on each administrator command, with a test that would generate the list from
`contracts/step-up-routes.toml`. That contract maps routes to handlers, not to commands, so the test could not generate
the list. Worse, a forgotten declaration would silently skip the check.

**Change.** Invert the default:
- Every command with a session actor runs the console check, unless it is declared `actor: self_service;`: an account
  acting on itself, as on `/me` or in an OIDC flow.
- A forgotten declaration then refuses a user's own action, which the existing end-to-end tests catch at once, instead
  of passing an administrator through.
- Declaring `self_service` is an explicit act a reviewer can see.

### V7. The door belongs where the console's capability is made (D2)

`AdminActor` is *"only constructible via `Actor::into_admin`"*, so a function that takes it cannot be reached without
the check (`sui-id-core/src/identity/actor.rs:125-127`). `ReadOnlyAdminActor` is the same for auditors.

**Change.** Both carry the factor:
- The extractor reads the factor and passes it to `Actor::from_session`.
- `into_admin` and `into_read_admin` refuse without it.

Every holder of either type has then passed D2's door. That is a property of the type, not of 77 call sites.

### V8. Dev mode's generated secret made the developer scan a new code every run (D6)

Dev mode's database is in memory, so a secret generated per run means scanning a new QR code on every run. The default
password is a published constant (`"admin-admin-admin"`, `runtime/dev_mode.rs:101`).

**Change.** The secret is a published constant too. A seed file can override it. A developer adds it to an
authenticator once. It is the same class of value as the default password beside it.

### V9. Two stages, one review (D9)

`@nabbisen`, 2026-11-30, chose one series and one review for stages that do not build on each other's unreviewed storage
or security logic. Stage 1 is test fixtures only.

**Change.**
- One series dispatch: two commits on one branch, one return and one review.
- Stage 1 also moves each test of an administrator's password step-up (RFC 154 D1) to a user account, because after
  stage 2 an administrator without a factor no longer reaches a gated console action.

### V10. RFC 103 D6's own check becomes a second copy of the rule

After D2's commit check, `administrator_has_second_factor` cannot fail for any administrator command. Keeping it leaves
two checks of one rule, which is the kind of drift D7 removes.

**Change.** Remove it. RFC 103 D6's requirement is then held by D2's commit check, and D6's tests run against it.

## Also corrected

- **D1 is the existing predicate.** The scope is defined as `Role::can_read_admin()`: the predicate the console's gate
  and its navigation already use. It cannot drift from them.
- **A stale comment.** `Chrome::ConsolePersonal`'s doc names *"the forced MFA-setup … pages"*. No such page exists: the
  setup page's one caller is ordinary enrolment (`me_security/mfa.rs:103`). Corrected in the same change.

## What stands

- **D5.** A sui-id factor for directory and federated accounts. All three sign-in paths already ask for it.
- **D7.** One definition of a factor. All five copies were checked.
