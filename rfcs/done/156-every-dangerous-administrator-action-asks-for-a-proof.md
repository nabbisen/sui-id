# RFC 156 — Every dangerous administrator action asks for a proof

**Status.** Implemented (v0.98.1; its last three closure tests landed on `main` after that release)
**Closure reviewed on.** 2026-12-10, on the architect's [closure record](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-completed-2026-12-10.md), after the [assessment at `0.98.1`](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-assessment-0.98.1-2026-12-09.md).
**Closure approved by.** `@nabbisen`, 2026-12-08, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [assessment at `0.98.1`](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-assessment-0.98.1-2026-12-09.md) holds eight §6 conditions; the [closure record](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/closure-completed-2026-12-10.md) holds the other three (rows 7, 9 and 11), each with its tests and a mutation that makes them fail. Released in `0.98.1`; the three tests landed in `0.99.0` stage 1 (`a4556799`) and its follow-up (`fb7c62ea`).
**Accepted on.** 2026-12-08
**Approved by.** `@nabbisen`, 2026-12-08: *"Accept as written (Recommended)"*. The five points new in this RFC were put to
`@nabbisen` in the question (S12 and the migration; an unchanged mode records nothing; the system principal widened to dev
mode's seeding; the client view route; the interim three-transaction save). D1 to D7 otherwise carry out his decisions
of the same day (*Tracks*).
**Amended.** 2026-12-09, by the architect, after reviewing the implementation ([review](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/0.98.1-review-2026-12-09.md), held until `0.98.1` was published).
D5 left two gaps against its own R3 and R6, corrected here as the architect's own design fault:
- **Creation.** Client creation, like editing, has no door redirect on its POST. C01's in-transaction re-check is the
  check, and a lapse re-renders the form with the typed values.
- **The way to confirm.** Every lapse and partial-save notice carries a *"Confirm it's you"* link that opens the step-up
  page in a new tab, so the typed form survives. Before this, the notice told the administrator to confirm and gave no
  way to do it that kept the page.

D6's contract gains a third class, `command`, for routes whose only check is the command's in-transaction re-check.
**Superseded in part.** 2026-12-16, by RFC 155's amendment (§10): RFC 155's option C (`0.100.0`) removed D1's
first-run window entirely: every console account must hold a second factor to use the admin console, and the
wizard's administrator never has one yet, so no command a factor-less session could run belongs in the wizard any
more. `S12`, `InitialAdminCreated`, `server_settings.first_run_session_id` (migration `0064` drops what migration
`0063` added), and D2's `FirstRun` authority are all deleted; `/setup/lang` and `/setup/hibp` no longer gate on the
window at all. D1, and D2's `FirstRun` row, are superseded. D2's other two authorities, and D3 through D7, are
untouched.
**Independent design review.** [Design review record](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/design-review-2026-12-08.md):
`@nabbisen`, who did not author it, decided on it (ROADMAP §S1a). The architect checked it
against the project's two principles before putting it, and that check is not independent.
**Implementation owner.** The implementation role, through the held dispatch.
**Security review.** Required. It changes which administrator actions ask for a proof, the breach check's first-run
path, and the audit record of four commands. Design review: `@nabbisen` (ROADMAP §S1a). The architect wrote it and may
not review it (§S1c).
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted.
**Closure prerequisites.** Each condition in §6 is held by a test that a named mutation makes fail. The threat model's
dated step-up entry states the new property and drops what is no longer true (§5.7). Released as `0.98.1`.
**Tracks.** Four sources:
- The architect's [finding](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/finding-2026-12-08.md) of 2026-12-08 and `@nabbisen`'s decisions on it the same day
  (its §3 and §5), held outside the repository until `0.98.1` was published; see the
  [exposure note](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/exposure-2026-12-09.md).
- RFC 120 D5's *"narrow first-run exception"*, which this RFC bounds to one session.
- RFC 115's design review (2026-09-24), M2: the role change, named there and never scheduled.
- `0.99.0`'s scope, Q5 (B4's forms for S02), approved 2026-12-08.

**Touches.** The fix's files, and the documents that record it:
- `crates/sui-id-store/src/migrations/0063_*.sql`;
- `crates/sui-id-store/src/commands.rs`: S02, a new S12, U05, C01, C02, C03, C10;
- `crates/sui-id-store/src/repos/server_settings.rs`;
- `crates/sui-id-core/src/setup.rs` and `crates/sui-id-core/src/identity/admin/{clients,users}.rs`;
- `crates/sui-id/src/http/router.rs`;
- `crates/sui-id/src/http/handlers/{setup.rs,settings.rs,admin/users.rs,admin/clients.rs}`;
- `crates/sui-id/src/runtime/dev_mode.rs`;
- `crates/sui-id-web/src/pages/{users.rs,clients*}`;
- `crates/sui-id-i18n/src/locale/*.rs`;
- `contracts/write-commands.toml`, `contracts/audit-coverage-matrix.md`, a new `contracts/step-up-routes.toml`;
- `docs/src/reference/audit-events.md`, `docs/threat-model.md`;
- `rfcs/done/102-authentication-fails-closed-without-audit.md`, B4's list of forms (§4, D4).

**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.

## §1: the problem

RFC 102 and RFC 154 ask a dangerous administrator action for a fresh proof, re-checked inside the command's own
transaction, and record what satisfied it. This RFC applies that rule to three more places:
- changing a user's role, in every direction;
- creating and editing a client in the console;
- weakening the breach-password check from the setup wizard, which is bounded to the operator's own first run.

It also adds a guard: every authenticated write route is classified from the router itself, so a new one cannot be
added without saying how it is protected.

## §2: what exists

- **The rule.** `require_fresh_step_up` (`crates/sui-id/src/http/handlers.rs`) at the door. Inside the transaction,
  `session_step_up_evidence_within_tx` (`commands.rs`) re-checks and returns the `step_up` attribute value, and a refusal
  maps to a step-up redirect through `gated_command_error` (RFC 102 N11). `STEP_UP_FRESHNESS_SECS = 300`.
- **Setup.** `/setup/admin` creates the first administrator (`create_initial_admin`), signs them in (`session::login`)
  and redirects to `/setup/lang`, then `/setup/hibp` (RFC 120 D5). A session's ID is replaced only by the sign-in
  commands (`replace_session_within_tx`), never during setup.
- **S02** (`change_hibp_mode`) decides the direction of a change inside its transaction (`classify_hibp_mode_change`;
  RFC 058; `0.95.0` Q3b).
- **Clients.** A save runs three transactions in order: C02 `update_client_basic` (name, redirect URIs), C03
  `update_client_form` (scopes, post-logout URIs, consent policy, in one transaction), and C10
  `update_client_app_identity` (homepage, privacy and terms links). Creation is C01 `create_client`. Dev mode seeds
  clients through it with no session (`runtime/dev_mode.rs`).
- **Routes.** `crates/sui-id/tests/e2e/r120_routes.rs` derives every route from `router.rs` (`routes()`), and fails on a
  route shape it cannot parse.

## §3: requirements

- **R1.** No administrator action that changes who holds a role, where a client's codes or tokens go, whether a client
  shows a consent screen, or the breach check's strength downwards, commits without a fresh proof checked inside its
  transaction.
- **R2.** Every such action's audit event records how it was authorized (RFC 102 B4).
- **R3.** Viewing never asks for a proof. Where a proof is needed before typing, it is asked before the form, never after
  it, so nothing typed is lost to the round trip.
- **R4.** The setup wizard's first-run exception exists only for the operator's first run, in the session setup created,
  and closes itself.
- **R5.** Every authenticated write route is classified as gated or ungated with a stated reason, from a list generated
  from the router, so a new route cannot be added unclassified.
- **R6.** Every refusal says what happened and what to do next, in every locale.

## §4: decisions

**D1 — The first-run window (R4).**
- **Migration `0063`** adds `server_settings.first_run_session_id TEXT NULL`.
- **A new sealed command, S12 *open the first-run window*,** writes it. It records `settings.first_run.opened`, with the
  administrator as actor.
  - **One caller only.** `admin_post` calls it immediately after `session::login`, with that session's ID.
  - **Only after a real first run.** It takes a value only `create_initial_admin` returns (a new `InitialAdminCreated`
    type with a private constructor), so no other path can open the window.
  - **Once per deployment.** It refuses if the column is already set.
- **The setup steps.** `/setup/lang` and `/setup/hibp`, GET and POST, proceed only while `first_run_session_id` equals
  the request's session and that session is live.
  - **Otherwise** they redirect to the console page where the setting now lives: `/admin/settings/basic` or
    `/admin/settings/authentication`, with a notice: *"Setup is complete. This setting is changed here."*
  - **This check is a convenience.** The guarantee is D2's, inside S02's transaction.
- **The window closes** in the transaction of setup's breach-check choice (D2's `FirstRun`), which clears the column. It
  also ends with its session (sign-out, expiry), because D2 requires the session to be live.

**D2 — S02's three authorities (Q5).** `HibpModeAuthority` becomes:

| Authority | Who passes it | Inside the transaction | Records `step_up` |
|---|---|---|---|
| `StrengthenOnly` | the console's save (`hibp_mode_post`) | a weakening is refused (`Conflict`, as today); an unchanged mode writes and records nothing | `not_required:strengthening` |
| `Confirmed { session_id }` | the console's confirmation (`hibp_mode_confirm_post`) | `session_step_up_evidence_within_tx`; a lapse refuses (`StepUpRequired`); an unchanged mode writes and records nothing | `fresh:<method>:<seconds>` |
| `FirstRun { session_id }` | `/setup/hibp` only | the column equals `session_id`, and the session is live and belongs to the actor. Otherwise it refuses, and nothing is written. It then clears the column. It records even when the mode is unchanged, because it is the recorded first choice | `not_applicable:first_run` |

- **`MayWeaken` is removed.**
- **S02's descriptor** gains the required `step_up` attribute.
- **Its stale comment** about the console is corrected.

**D3 — Role changes (`@nabbisen`: *"Gate role changes only"*).**
- **The confirmation screen.** A new gated GET `/admin/users/{id}/role-confirm?role=<role>`, gated like
  `users_delete_confirm_get`, shows the current and the new role and what the new role can do. The user page's role
  form submits to it.
- **The change itself.** `POST /admin/users/{id}/role` is gated, and U05 takes the session, re-checks inside its
  transaction, and records `step_up`.
- **Every direction is gated**: administrator, auditor and user, grants and demotions alike.
- **RFC 071's last-administrator safeguard is unchanged**, and its refusal is shown on the confirmation screen before any
  proof is asked.

**D4 — B4's forms (RFC 102, amended; Q5).** RFC 102 B4's list gains:
- `not_required:strengthening`, written only by S02 under `StrengthenOnly`;
- `not_applicable:first_run`, written only by S02 under `FirstRun`.

**`not_applicable:system_principal`'s scope** grows from *the CLI only* to *the CLI and dev mode's seeding*.
- **Why.** C01 becomes gated (D5), and dev mode creates its clients with no session.
- **How it is constrained.** C01's descriptor allows the system principal, which only `for_system_actor` constructs.
- **New in this RFC.** This widening was not in Q5. It was one of the five points in the acceptance question.

**D5 — Clients (`@nabbisen`: *"Read-only until Edit"*).**
- **A new read-only view.** GET `/admin/clients/{id}` (`CurrentAdminOrAuditor`) shows the client read-only to everyone,
  through the existing read-only rendering, with an *Edit* button for administrators. Every link that shows a client
  goes here.
- **The edit page.** GET `/admin/clients/{id}/edit` becomes administrator-only and gated (`require_fresh_step_up`,
  returning to itself). An auditor who opens it is redirected to the view.
- **Saving.** `POST /admin/clients/{id}/edit` is gated. C02, C03 and C10 each take the session, re-check inside their
  transactions, and record `step_up`.
  - **On a lapse, nothing is lost.** The form is re-rendered with the typed values and the sentence: *"Your
    confirmation expired before saving. Confirm it's you, then save again."*
  - **If a lapse falls between C02's commit and C03's**, the sentence names what was saved, using the fields' own
    labels on the form, and says that the rest was not saved. Every part that commits was authorized at its commit. §8
    schedules merging the three into one transaction.
  - **After saving**, the administrator lands on the view.
- **Creation.** GET `/admin/clients/new` and `POST /admin/clients` are gated, and C01 records `step_up`.
  - The one-time display of a new client's secret keeps working, wherever creation lands.
  - Dev mode's seeding runs C01 as the system principal (D4).

**D6 — The guard (R5).**
- **A new contract, `contracts/step-up-routes.toml`,** lists every authenticated POST route as either `gated` or
  `ungated`. An `ungated` entry carries a `reason`.
- **A new e2e module, `r156_routes.rs`,** reuses `r120_routes::routes()`. It asserts that the set of authenticated POST
  routes equals the contract's, and that a route classified `gated` has a handler that calls `require_fresh_step_up`
  and one classified `ungated` does not.
- **A behavioural check.** Every `gated` route, sent a valid form from a session whose step-up is stale, answers with
  the step-up redirect and writes nothing.
- **Registration.** The contract is registered wherever `contracts/threat-model.toml` is (A3.4's inputs, if they list
  contract files).

**D7 — The release.** `0.98.1`, cut from `main`. It carries this RFC only. The fix, this RFC and its handoff land in one
commit, whose message describes the mechanism and the decision only. After the release is published, an exposure note is
published as the `serde_json` one was.

## §5: what changes

1. The migration and S12 (D1), with the four registries:
   - `contracts/write-commands.toml`;
   - `contracts/audit-coverage-matrix.md`;
   - `docs/src/reference/audit-events.md`;
   - the descriptor.
2. S02's authorities and descriptor (D2). Its three callers change: `setup.rs` `hibp_post`, and `settings.rs`'s two.
3. The setup steps' window check and redirect (D1).
4. U05, the role confirmation screen, and the user page's form (D3).
5. The client view route, the edit page's gate, and the C01, C02, C03 and C10 changes (D5). Dev mode's seeding moves to
   the system principal for C01.
6. `contracts/step-up-routes.toml` and `r156_routes.rs` (D6).
7. Documentation:
   - `audit-events.md`: S02, U05, C01, C02, C03, C10 and S12's `step_up`, and the two new values;
   - RFC 102 B4's list (D4);
   - the threat model's dated step-up entry. It drops *"that the acting account has no second factor"* and the *"Eight
     other step-up-gated actions … best effort"* sentence, both no longer true. It also names the first-run window, and
     says that viewing never asks.
8. Strings for every new screen and refusal, in every locale under `crates/sui-id-i18n/src/locale/`.
9. Existing tests that create or edit clients, or use the setup steps, step up first, through a shared helper. No test
   is weakened to pass.

## §6: tests (closure conditions). Each names the mutation that must make it fail

| # | Condition | Mutation |
|---|---|---|
| 1 | After `/setup/hibp` has made its choice, a second `POST /setup/hibp` `off` changes nothing, writes no event, and redirects to the console | drop D1's window check, **and** make `FirstRun` skip the column comparison: each alone must fail a test |
| 2 | A session other than setup's, with the column still set, cannot use `FirstRun` | compare actor instead of session |
| 3 | The window ends with setup's session (sign-out) | skip the live-session check |
| 4 | `S12` refuses a second opening | drop the "already set" check |
| 5 | The console's weakening with a stale session commits nothing and redirects to step up; fresh, it records `fresh:…` | pass `StrengthenOnly`'s path for `Confirmed`, or skip the in-transaction re-check |
| 6 | A strengthening records `not_required:strengthening`; an unchanged mode records nothing | always write |
| 7 | Each role direction (to administrator, to auditor, to user) with a stale session commits nothing and redirects; fresh, it records `fresh:…`; the last-administrator refusal still holds | remove U05's re-check; remove the handler gate |
| 8 | `GET /admin/clients/{id}` answers an administrator and an auditor with no step-up; `/edit` asks an administrator; an auditor is redirected to the view | gate the view; ungate `/edit` |
| 9 | A client save with a stale session commits nothing and keeps the typed values on the re-rendered page; fresh, C02, C03 and C10 each record `fresh:…` | remove any one command's re-check (three mutations); drop the values from the re-render |
| 10 | Client creation with a stale session commits nothing; dev mode's seeding records `not_applicable:system_principal` | remove C01's re-check |
| 11 | D6: an authenticated POST route added to the router without a contract entry fails; a `gated` entry whose handler has no gate fails; every gated route answers a stale session with the step-up redirect | add an unlisted route; delete one handler's gate |

## §7: alternatives, and why not

- **Gate user creation (RFC 115 M2's suggestion).** A created account cannot be activated without a gated recovery link
  that also needs a second factor. So a gate here protects nothing and adds a proof to every creation.
  `@nabbisen` chose *"Gate role changes only"*.
- **Gate the client page itself.** It is also the only view, so looking would need a password. D5 splits view and edit
  instead (*"Read-only until Edit"*).
- **Gate only edits that change a sensitive field.** The proof would come after the typing. Keeping the edit across the
  step-up needs a server-side pending change, which is new machinery in a security release.
- **Setup's breach-check choice goes through the console's confirmation and a fresh proof**, with no window. This is
  Q5's rejected alternative: an operator who pauses during the first run would be asked to step up mid-setup. RFC 120
  D5 asks for a named first-run exception.
- **Fold this into `0.99.0` stage 1.** `@nabbisen` chose a security release.

## §8: out of scope

- **B4 on the fourteen handlers.** `0.99.0` stage 1, rebased on this.
- **Merging C02, C03 and C10 into one transaction.** Added to `0.99.0` stage 1. This RFC states the interim sentence
  (D5).
- **A weakening of three session and password values** (S03 idle session timeout, S04 maximum concurrent sessions,
  S11 minimum password length). Found in D6's route contract on 2026-12-09. `@nabbisen` decided the same day
  (*"Narrow wording; gate in 0.99.0"*): `0.98.1`'s wording claims only what it gates, and gating a weakening of these
  three, in S02's pattern (a strengthening is free, a weakening asks for a proof), joins `0.99.0` stage 1.
- **A second factor for administrators.** RFC 155. A session together with the account's password can still do
  everything here, and that is RFC 155's subject.

## §9: security considerations

- **What this requires.** With this RFC, an administrator session alone, without a fresh proof, cannot change a role,
  a client's codes, tokens or consent, or weaken the breach check, outside the operator's own first run.
- **What the first-run window is.** It lasts the lifetime of the session setup created, and closes at the breach-check
  choice. During it, that session alone can set the breach check. That is RFC 120 D5's exception, bounded to one
  session.
- **An upgraded deployment** has no window, so its setup steps only redirect.
- **The guard (D6)** is what keeps R1 true as routes are added.

## §10: landing

Landed with the fix, in the commit that carries `0.98.1`'s change, with its handoff README. The architect's measurement
that led here, and the decisions on it, are published with the release's exposure note.

**Exposure note published 2026-12-09**, after `0.98.1`: [exposure note](../handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/exposure-2026-12-09.md).
