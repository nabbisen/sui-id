# Audit Coverage Matrix (RFC 085)

This document is the **normative requirement** for sui-id's audit event coverage:
every privileged operation that mutates state **must** have a row here specifying
its event name, required fields, and atomicity class.

**Bidirectional name coverage is mechanically enforced**, by G23
(`cargo xtask audit-structure`, RFC 094's structural gate, authoritative since
cycle J stage 7): it derives event names from the typed paths they travel
through -- `EventDescriptor` and `MustAttemptDescriptor` statics,
`declare_write_command!`'s mappings, and `AuditLogRow { action: … }`
construction sites -- rather than from string literals, and fails on either
direction of a mismatch against this document. See "CI gate" below.

That still does not, and cannot, establish that a privileged operation emits
an event at all, that the event is correctly typed, or that the mutation and
its audit append share a transaction.

> **Name coverage, both ways, is enforced by G23. It does not by itself
> prove emission completeness or mutation/audit atomicity --
> `declare_write_command!` and `WriteTx<AtomicAudit>` are what enforce
> those.**

Treat the rows below as the coverage this project *requires*: G23 fails the
build the moment a row and a source name disagree in either direction.

## Atomicity classes

| Class | Guarantee |
|---|---|
| **A — atomic** | State change and audit row commit in one SQLite transaction, or neither does. A crash between them is impossible by construction (`audit::append_within_tx`). |
| **B — best-effort** | Audit append is attempted; a failure is logged loudly but does not suppress the primary security response (revocation, denial). |

### Class corrections — 2026-09-24

**Twelve rows said `A` and were wrong.** RFC 116's independent design review ran
the check by hand against `crates/sui-id-store/src/commands.rs`: a row may claim
Class A only if a sealed `EventDescriptor { class: AuditClass::Atomic }` carries
its name. Twelve did not, and the code that writes each of them is
`let _ = audit::append(…)` **after** the state change, outside any transaction —
Class B in fact:

`client.create`, `client.update`, client.set_allowed_scopes (retired RFC 094
M2b wave 4 stage 2, see below),
client.set_post_logout_redirect_uris (retired the same stage), `client.disable`, `client.enable`,
`client.delete`, `client.rotate_secret`, `signing_key.delete`,
`admin.master_key.rotated`, `auth.federation.takeover_blocked`,
`auth.smtp_config.changed`.

Their cells now read **`B *(A required)*`**: Class B is what the code does
today, Class A is what this document requires, and **[RFC 094](../rfcs/done/094-transactional-audit-registry.md)
M2b converts them** — its scope is settings, pending settings, federation
configuration and client metadata. This is the same treatment the auth-flow
section already gives its own unconverted rows; these twelve simply never
received it. Ruled by `@nabbisen`, 2026-09-24.

**One of the twelve is carved out — `auth.federation.takeover_blocked`,
2026-10-12.** `@nabbisen` approved the architect's recommendation to amend the
ruling above for this row alone: "Approved." The other eleven each accompany a
real state change, so Class A has something to be atomic with; this one
accompanies none — the collision path mutates nothing, so a transaction would
be atomic with nothing, and RFC 094 `:120`'s A6 (*"failure to log a
denial/detection never"* prevents the denial) argues against making the denial
depend on the append. It is Class B **by design** rather than pending
conversion, emitted through RFC 094 `:292-298`'s `emit_must_attempt` since RFC
096-B1 stage 6b and owned by F05 since stage 6c, so a failed append is logged
rather than dropped. **M2b's scope is otherwise unchanged: eleven rows, not
twelve.** Reasoning in
[`five-open-decisions-reviewed-2026-10-12.md`](../rfcs/handoffs/096-upstream-oidc-federation/five-open-decisions-reviewed-2026-10-12.md),
item 2.

**One actor cell was also wrong.** `auth.refresh.theft_detected` said `user id`;
its descriptor is `ActorRequirement::None` and its command runs under
`for_system_actor(None)`. Corrected to `—`, matching `auth.refresh.rotated`.
That also falsifies the sentence in the auth-flow section claiming every row
there had been checked against its descriptor on 2026-09-22; one had not.

**Nothing about the code changed on this date.** These rows have described the
code inaccurately since they were written; what changed is that they were
checked.

**Three of the eleven pending-conversion rows were converted — `client.disable`,
`client.enable`, `client.delete`, RFC 094 M2b wave 4 stage 1, 2026-10-25.**
Their cells now read `A`; the remaining eight are still `B *(A required)*`.

**Two more of the eight were converted, and collapsed into a third row that
was never on this list — RFC 094 M2b wave 4 stage 2, 2026-10-25.** The old
set-allowed-scopes and set-post-logout-redirect-uris events are gone (neither
is emitted by anything after this stage) and the consent-policy-changed event
was never on this list at all, because it was never emitted by anything
before this stage either. All three fields now commit as one event,
`client.update_form`, Class A. The remaining six of the original twelve are
still `B *(A required)*`.

**Four more of the six were converted — `client.create`, `client.update`,
`client.rotate_secret`, `signing_key.delete`, RFC 094 M2b wave 4 stage 3,
2026-10-25.** Their cells now read `A`. C08's write —
`clients::set_dev_secret_hash`, emitted nothing before this stage — gets
its own new row, `client.dev_secret_set`, rather than sharing C07's name
(see the "Client management" section's own note on why).

**Corrected 2026-11-03 (cycle J stage 1).** This paragraph used to end
*"The remaining two of the original twelve, `admin.master_key.rotated`
and `auth.smtp_config.changed`, are still `B (A required)`"*, and it had
gone stale in opposite directions:

- **`auth.smtp_config.changed` is Class A**, and has been since S06
  converted it in an earlier M2b wave — read the live row, which this
  prose contradicted.
- **The re-seal half is sealed, cycle J stage 4, 2026-11-03.** The
  six-table re-seal `rotate_master_key` performed now commits inside
  its own sealed command (K07, `admin.master_key.resealed`, Class A —
  `contracts/write-commands.toml` carries the row this paragraph said
  was missing). `admin.master_key.rotated` itself is **unchanged**: it
  still fires after both key-file renames, best-effort, outside any
  transaction, and keeps its own row below. Whether that second record
  should itself become Class A, or is a deliberate second fact next to
  the first, is stage 5's question — not answered here.

**Answered, cycle J stage 5, 2026-11-04.** A deliberate second fact, not
a pending conversion: a filesystem rename cannot join a SQL transaction,
so requiring Class A of it is not a gap, it is incoherent. The row's
`(A required)` annotation is dropped below; see its own note.

## Coverage matrix

*RFC 102 B4 (stage 7, 2026-09-17): the five step-up-gated sealed commands —
`user.disable`, `user.enable`, `user.delete`, `mfa.admin_reset` and
`signing_key.rotate` — carry a required `step_up` attribute, computed by the
command from the acting session inside its transaction: `fresh:<method>:<seconds>`
(RFC 154 stage 2: `<method>` includes `federated`), or, on the operator CLI's
MFA reset only, `not_applicable:system_principal`. (A row written before RFC
154 may instead read `not_required:no_second_factor`; RFC 154 stage 2 closed
the last case that could still produce it.) Until stage 7, `signing_key.rotate` was written
best effort after a separate key rotation; its row claimed Class A for a command
that had no production caller. The eight other gated actions (RFC 102 B-F8) are
not converted and carry no `step_up` yet: client disable, delete and
rotate-secret; signing-key hard delete; self-service MFA disable and passkey
delete; revoke-all-other-sessions; and the SMTP pending-change apply. Each gains
it when RFC 094 converts it.*

### User management (`user.*`)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `user.create` | Create user (no credential is written: the holder sets a password through a recovery link, RFC 115) | admin user id | new user id | — | A |
| `user.disable` | Disable user account | admin user id | target user id | reason (optional), `step_up` (required) | A |
| `user.enable` | Re-enable user account | admin user id | target user id | `step_up` (required) | A |
| `user.delete` | Soft-delete user | admin user id | target user id | reason (optional), `step_up` (required) | A |
| `mfa.admin_reset` | Admin MFA reset (web), or operator MFA reset with `sui-id admin reset-mfa` (RFC 103 D12) | admin user id; none for the CLI | target user id | `totp=… passkeys=N reason=…`, plus `via=cli` for the CLI; `step_up` (required) | A |
| `user.recovery_link.issued` | Account-recovery link issued (RFC 103): by an administrator on the web, or by the operator with `sui-id admin issue-recovery-link` | admin user id; none for the CLI | target user id | `reason=… via=web\|cli expires_at=… invalidated=N step_up=…`; `step_up` (required). Never the token or its hash | A |
| `user.role_change` | Admin role change | admin user id | target user id | `old_role=… new_role=…`; `step_up` (required) | A |
| `user.display_name_change` | Admin edit a user's display name (RFC 150 §1); refused inside the transaction for a directory (LDAP) user's target | admin user id | target user id | `old_display_name=…` (optional), `new_display_name=…` (optional) | A |
| `user.language_change` | Admin edit a user's preferred language (RFC 150 §1) | admin user id | target user id | `old_language=…` (optional), `new_language=…` (optional) | A |
| `user.username_change` | Admin rename a user (RFC 150 §2); refused inside the transaction for a directory (LDAP) user's target, and for a name held by a live or deleted user, or retired from a different user | admin user id | target user id | `old_username=…` (optional), `new_username=…` (optional); `step_up` (required) | A |
| `user.username_release` | Admin release a name retired by a rename, or still held by a deleted user's row (RFC 150 §2, §5); refused for a live user's name | admin user id | none (the username is not necessarily a live user) | `username=…` (optional), `last_holder_id=…` (optional); `step_up` (required) | A |
| `user.email_change_requested` | `U11`: administrator requests an email change on another account's behalf (RFC 101 series 2 R5) | admin user id | target user id | `change_request_id=<id>` on success, `outcome=address_in_use` when the address is already taken (D2 enumeration safety; the row is not written); `step_up` (required) | A |
| `user.email_change_cancelled` | `U45`: administrator cancels a user's pending email change | admin user id | target user id | `change_request_id=<id>` | A |

> **`user.role_change` row added 2026-09-08, reviewed and settled.** RFC
> 094's U05 conversion (`sui-id-store::commands::change_user_role`) is the
> first code to emit this event; no production code emitted it before, and
> this document previously carried no row for it at all ("will be added
> when the role-change handler is converted"). The event name and actor/
> target shape come from `rfcs/handoffs/094-transactional-audit/
> command-inventory.md:64`; the `old_role`/`new_role` note fields were this
> implementation's own proposal — a role-change record naming neither role
> is not reconstructable from the rest of the audit log — approved
> 2026-09-08 (`.git-exclude/reviewed/
> 094-wave-a-user-admin-u01-u05-2026-09-08.md` §3).

### Client management (`client.*`)

RFC 094 M2b wave 4 stage 1 sealed three of these as Class A (commands
`C05`, `C21`, `C06`). Disable and delete now run the client-row mutation
and `refresh_tokens::revoke_all_for_client_within_tx` in the same
transaction as the audit append, atomic with each other and with it;
enable is the one-write case and revokes nothing.

**Stage 2 replaced two rows with one.** The old set-allowed-scopes and
set-post-logout-redirect-uris events named two of the client-update form's
three independently-committed fields (the third, a consent-policy-changed
event, was declared in the inventory and never had a row here — it was
emitted by nothing). `Database::class_a` appends exactly one event per call,
so the three fields collapse into one sealed command and one event,
`client.update_form` (C03; C04 and C09 are its sibling inventory rows, not
separate commands — see `contracts/write-commands.toml`'s note on C03).
Neither of the two old event-name strings is emitted by anything after this
stage.

**Stage 3 sealed C01, C02, C07, and gave C08 a name of its own.** C08's
write (`clients::set_dev_secret_hash`) emitted no event at all before this
stage — a wave-1 gap, not a best-effort append that could be lost — and its
only caller is dev-mode seeding, not an administrator action. It could not
share C07's `client.rotate_secret`: two sealed commands may not carry one
`EventDescriptor.name` (`scripts/rust_registry.py`'s `read_registry` fails
the gate the moment two different statics do), and overloading the name
would also mislead a reader into thinking an administrator rotated a
secret when nobody did. `client.dev_secret_set` is its own row, Class A,
no attributes, never the hash.

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `client.create` | Create OIDC client (command `C01`) | admin user id; none for dev-mode's system-principal seeding path | new client id | `consent_policy` (required); `step_up` (required) — `not_applicable:system_principal` on the system-principal path, same convention as `mfa.admin_reset`'s CLI path | A |
| `client.update` | Update client basic info — name and redirect URIs only (command `C02`) | admin user id | client id | `step_up` (required) | A |
| `client.update_form` | The client-update form: allowed scopes, post-logout redirect URIs and consent policy, one admin save (commands `C03`/`C04`/`C09`) | admin user id | client id | `allowed_scopes_count`, `post_logout_redirect_uris_count` (both required — counts, not the lists themselves: an unbounded caller-influenced list has no place in a hash-chained record), `consent_policy` (required); `step_up` (required) | A |
| `client.disable` | Disable client; also revokes its refresh tokens (command `C05`) | admin user id | client id | reason (optional), `refresh_tokens_revoked` (required); `step_up` (required) | A |
| `client.enable` | Re-enable client; revokes nothing (command `C21`) | admin user id | client id | `step_up` (required) | A |
| `client.delete` | Soft-delete client; also revokes its refresh tokens (command `C06`) | admin user id | client id | reason (optional), `refresh_tokens_revoked` (required); `step_up` (required) | A |
| `client.rotate_secret` | Rotate client secret (command `C07`) | admin user id | client id | reason (optional); never the new hash or the plaintext secret; `step_up` (required) | A |
| `client.dev_secret_set` | Dev-mode seeding patched a client's secret hash to an operator-supplied, predictable value (command `C08`) — not an administrator action | admin user id | client id | — ; never the hash | A |
| `client.app_identity_changed` | Update a client's `homepage_uri`, `privacy_policy_uri` and `tos_uri` (RFC 140 stage 1, command `C10`) — `logo_uri` is read fresh and passed through unchanged, not a parameter of this command | admin user id | client id | `homepage_uri_changed`, `privacy_policy_uri_changed`, `tos_uri_changed` (all required — booleans, never the URLs themselves); `step_up` (required) | A |
| `client.scope_list.made_explicit` | Migration `0056`'s own Rust step gives an app whose `allowed_scopes` held no scope (empty, or whitespace only) an explicit list — `openid`, then every other scope `scope_definition` defines (RFC 152 D9, command `C27`) | — | client id | `scopes` (required — the explicit list given, space-separated) | A |

**New row, RFC 140 stage 1.** This event was declared in
`contracts/write-commands.toml` and emitted by nothing before this
round — `update_app_identity`, the write it seals, had no caller
anywhere in `crates/`.

### Signing keys (`signing_key.*`)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `signing_key.rotate` | Issue new signing key (command `K01`, the administrator's web rotation; converted RFC 102 stage 7) | admin user id | new key id | `algorithm`, `starts_signing_at` (required, RFC 152 D5/Q7), `reason` (optional), `step_up` (required) | A |
| `signing_key.delete` | Delete signing key — refuses with `Conflict` for the derived signer or any key newer than it (RFC 152 D5, Q7), and `NotFound` for a missing one, before any write, so only a successful delete of an already-retired key ever reaches this event (command `K03`) | admin user id | key id | reason (optional); `step_up` (required) | A |

### Administrative (`admin.*`)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `admin.master_key.resealed` | Re-seal every column-encrypted value under a new master key, one transaction, plus the pending `master_key_rotation` row (command `K08`, RFC 100 `0.94.0` P1 §2, wired into the live rotation by P2). First written by `K07` (RFC 094 cycle J stage 4), which P2 retired once K08 became the only caller — one writer again | — | — | `signing_keys=N`, `refresh_tokens=N`, `user_totp_secrets=N`, `user_totp_recovery_codes=N`, `user_webauthn_credentials=N`, `smtp_config=N`, `email_outbox_rows=N`, `rotation_id` (optional; absent from an older `K07`-written event) | A |
| `admin.master_key.rotated` | Mark a `master_key_rotation` row complete and append this, idempotently (a second completion of the same `rotation_id` appends nothing) — command `K05` (RFC 100 `0.94.0` P1 §3, wired into the live rotation by P2, its only writer since). The live rotation's own best-effort append (`cli/handlers.rs`, outside any transaction) is removed by P2 | — *(system actor)* | — | `rotation_id` | A |
| `admin.master_key.backup_removed` | Unlink a pre-rotation backup once the operator has confirmed it is retired or re-encrypted (command `K09`, RFC 100 `0.94.0` P3 stage 7) | — *(system actor)* | — | `rotation_id`, `verification_reference`, `os_user` (uid[:name], read from the process and `/etc/passwd`, never authenticated) | A |
| `admin.master_key.backup_renewed` | Move a retained backup's `review_at` forward with a new custody reference (command `K10`, RFC 100 `0.94.0` P3 stage 7) | — *(system actor)* | — | `rotation_id`, `review_at`, `custody_reference` | A |
| `auth.tokens.ended_at_upgrade` | Migration `0056`'s own Rust step revokes every refresh token with no recorded sign-in time and deletes every authorization code, used or not, once, for the whole upgrade (RFC 152 D2, command `T10`) — `auth.`-prefixed, like the rest of this file's sign-in/token events, despite sitting beside the master-key rows above for its own shape (system actor, no single target) | — *(system actor)* | — | `refresh_tokens_revoked` (required), `codes_deleted` (required) | A |
| `admin.user.unlock` | Clear account lockout (CLI operator) | — *(see note)* | target user id | — | A |

> **`admin.master_key.rotated` is Class A again, RFC 100 `0.94.0` P2
> (2026-11-24) — one writer, `K05`.** From 2026-09-24 to 2026-11-24 this
> row carried a best-effort writer (two filesystem renames outside any
> transaction, which cannot be atomic with a SQL append — the `(A
> required)` annotation dropped 2026-11-04 said exactly that), and, for
> one stage in between (P1), *two* writers while `K05` existed built but
> unwired. P2 wires `K05` into the live rotation and removes the
> best-effort append (`cli/handlers.rs`) it replaces: the rotation's own
> completion now sits inside an already-open database, under the new
> key, and commits with `K05`'s own transaction — the same
> exactly-once idempotence a filesystem rename never had, and nothing
> left outside it to be best-effort about.

> **`admin.user.unlock` has no user actor, and that is correct.** Decided
> 2026-09-09. This row previously required `admin user id`. There is no HTTP admin
> unlock path — the only caller is `cli.rs`'s `run_admin_unlock_user`, which parses
> `--username`, loads the master key from disk and opens the database directly. Its
> authority is possession of the master key and filesystem access, which is a
> legitimate principal and exactly what RFC 094's sealed CLI/system authority
> adapter exists for — but it authenticates no user, so it cannot supply one. The
> requirement named an invocation path that was never built. If an HTTP admin
> unlock is added later, it needs its own command with `ActorRequirement::Required`,
> not a widening of this one.

### First-run setup (`setup.*`, `admin.setup.*`)

Registered 2026-09-13 under G13-b: the first run of the derived namespace
allowlist found it. Written since the setup wizard shipped, invisible until
then because `setup.` was not in the hand-written list.

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `admin.setup.completed` | Create the initial administrator (browser wizard or headless CLI setup), with the signing-key bootstrap and the initialized flag, all in one transaction (cycle I stage 4, command `S10`) | — *(see note)* | the new admin's user id | `authorized_by` (`setup_token` for the wizard, `filesystem` for the CLI); `hibp=warned` when the chosen password is in a known breach and the HIBP mode is `warn`, `hibp=unavailable` when the breach check could not run at all and the password went through unchecked (RFC 104 D9, the same one definition `auth.password.changed_self` and `auth.password.reset_completed` use) — absent for the headless CLI and for dev mode, which run no check at all | **A** |

> **`admin.setup.completed` has no actor, and that is correct.** RFC 120
> (Done) D5/D6 names first-run setup as the narrow, enumerated exception
> to requiring an authorized actor — there is no authenticated session at
> first run, by the project's own design, and the target (the new admin's
> user id) already carries what the actor column would otherwise
> duplicate.

*Changed 2026-10-31 (cycle I stage 4): setup.create_initial_admin is no
longer written. The admin/credential/signing-key/initialized-flag writes
that used to commit separately, with the append as a fifth, now commit
together with admin.setup.completed — a failure anywhere in that sequence
rolls the whole attempt back instead of leaving an operator told setup
failed when it had in fact already completed. If you query, filter or
alert on the retired name, that rule will stop matching after this
release.*

### Pending settings changes (`settings.pending_change.*`)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `settings.pending_change.created` | Pending change stored (command `S07`; converted RFC 094 M2b stage 1) | admin user id | pending change id | `intent` (required) | A |
| `settings.pending_change.applied` | Pending change applied (command `S08`; converted RFC 094 M2b stage 2, Decision A; `enabled`/`host`/`port`/`tls_mode` added at pre-release repair 3, matching `auth.smtp_config.changed`'s own shape) | admin user id | pending change id | `intent` (required); `step_up` (required); `enabled`, `host`, `port`, `tls_mode` (all required; never the password) | A |
| `settings.pending_change.cancelled` | Pending change cancelled (command `S09`; converted RFC 094 M2b stage 1) | admin user id | pending change id | — | A |
| `settings.pending_change.binding_failed` | Binding check failed on apply (command `S08`; Decision B — the row is **not** deleted on this branch) | admin user id | pending change id | `intent` (required); `step_up` (required) | A |

### Audit-chain integrity (`audit.chain.*`, RFC 121)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `audit.chain.verification_failed` | `verify_chain_tail` returned an error (RFC 121 D3); written best-effort, on the same connection that just failed to be read, and deliberately never Class A — see `sui_id_core::audit_chain`'s own doc for why | — | — | `limit=… detail=…` | B |

### Federation provider configuration (`federation.provider.*`, RFC 094 M2b wave 3 / RFC 096-B2)

The first four rows are startup provisioning, not an administrator
action: no session, `system_principal: permitted` — the same shape
`client.registration_token.revoked` (C22) uses. The last four
(RFC 096-B2 S4/S6, commands `C17`/`C18`) are the opposite shape: an
administrator action, a real session, `system_principal: forbidden`,
step-up evidence recorded like K01's. `federation.link.deleted` (C20)
is grouped here rather than under its own `federation.link.*` heading —
there is no other member yet, and it is this same stage's own other
half (C18 and C20 share the admin surface's one seam pattern).

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `federation.provider.created` | A `[[federation_providers]]` config block absent from the database is created at startup (command `C16`) | — | new provider id | `slug=…`, `issuer=…`; never the client secret or its ciphertext | A |
| `federation.provider.policy_updated` | A configured trust-policy field differs from the stored, decoded value at startup; the complete policy is replaced and the provider forced disabled/`requires_review` (RFC 096-B2 S2b, command `C23`) | — | provider id | `old_config_version=…`, `new_config_version=…`, `old_activation_generation=…`, `new_activation_generation=…`, `changed_fields=…` (sorted, comma-separated field names, never values), `invalidated_login_attempts=…`, `invalidated_mfa_pending=…`, `invalidated_ceremonies=…` | A |
| `federation.provider.removed_from_configuration` | A stored, enabled provider's config block is absent at startup; disabled, flows invalidated, links kept (RFC 096 amendment A2, command `C25`) | — | provider id | `old_activation_generation=…`, `new_activation_generation=…`, `invalidated_login_attempts=…`, `invalidated_mfa_pending=…`, `invalidated_ceremonies=…` | A |
| `federation.provider.display_name_changed` | A configured `display_name` that differs from the stored one is written over it at startup, without disabling (not trust policy — command `C26`) | — | provider id | none | A |
| `federation.provider.enabled` | An administrator enables a disabled provider after a fresh preflight check, consumed via `BEGIN IMMEDIATE` (RFC 096-B2 S4, command `C17`) | administrator | provider id | `config_version=…`, `old_activation_generation=…`, `new_activation_generation=…`, `metadata_fingerprint=…`, `jwks_fingerprint=…` (both hex; never the digest or `observed_at` — RFC 096 `:436-437`); `step_up` (required) | A |
| `federation.provider.disabled` | An administrator disables a currently enabled provider: generation incremented, evidence cleared, flows invalidated (`validation_status` untouched — RFC 096-B2 S4 §B, command `C17`) | administrator | provider id | `old_activation_generation=…`, `new_activation_generation=…`, `invalidated_login_attempts=…`, `invalidated_mfa_pending=…`, `invalidated_ceremonies=…`; `step_up` (required) | A |
| `federation.provider.deleted` | An administrator deletes a provider that is disabled and named by no `[[federation_providers]]` block (amendment A3 as narrowed 2026-11-12, command `C18`); cascades its links, and through them their MFA continuations and ceremonies | administrator | provider id | `old_activation_generation=…`, `new_activation_generation=…` (checked-incremented, never persisted), `deleted_links=…`, `invalidated_login_attempts=…`, `invalidated_mfa_pending=…`, `invalidated_ceremonies=…`; `step_up` (required) | A |
| `federation.link.deleted` | An administrator unlinks one user from one provider, from that user's own admin page (RFC 096 amendment A1, command `C20`); does not end any already-open session | administrator | **user id** (not the provider) | `provider_id=…`, `invalidated_continuations=…` (`federation_mfa_pending` rows cascaded away, every status); `step_up` (required) | A |

**`federation.provider.created` is RFC 094 M2b wave 3**, declared in
`contracts/write-commands.toml` and emitted by nothing before that wave
— `git grep federation.provider.created` found no append call anywhere
in `crates/`. **The next three rows are RFC 096-B2 S2b.**
`federation.provider.policy_updated` retires `federation.provider.
allowed_origins_changed` (RFC 096 amendment A4, corrected 2026-11-11):
`allowed_origins` is trust policy like every other field this event
now covers, not a write of its own (C24 folded into C23 — see `docs/src/
reference/audit-events.md`'s Retired events). `federation.provider.
removed_from_configuration` and `federation.provider.display_name_
changed` are both wholly new, naming behavior this stage builds for the
first time. **`federation.provider.enabled`/`.disabled` are RFC 096-B2
S4**, reachable by an operator since S5 built the admin surface
(`/admin/federation-providers`) — both are in `CHANGELOG.md`.
**`federation.provider.deleted`/`federation.link.deleted` are RFC
096-B2 S6**, reachable from the same page and, for the link, from a
linked user's own admin page.

### Federation sign-in (`auth.federation.*`, RFC 004)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `auth.federation.signin.success` | Federated sign-in completed for a user with no second factor (command `L04`, with the in-transaction re-read, `last_login_at`, the session and cap eviction) | user id | user id | `provider=… evicted=…` | **A** |
| `auth.federation.provisioned` | RFC 096-B1 stage 7, F04: a new local user created and linked on an upstream identity's first successful sign-in under `provision_on_first_login` — attempt completion, the passwordless user, the link, the `[Fed]` session and cap eviction, all in one transaction | user id (the new user) | user id (the new user) | `provider_id=… mode=…` (`mode` is always `provision_on_first_login`, the only mode F04 runs under) | **A** |
| `auth.federation.mfa_required` | RFC 096-B1 stage 9, F02: a federated sign-in for an existing, already-linked user whose local account requires a second factor — replaces the legacy `auth.login.password_ok_mfa_required` append this branch used to make (no password was presented; an F04-provisioned user has none at all) | user id | user id | `provider_id=…` | B |
| `auth.federation.mfa_rejected` | RFC 096-B1 stage 10b, F03: a wrong, malformed, or unsupported proof against a still-`pending` continuation, counted 1–4 | user id | user id | `reason=…` (`reason`'s bounded set is `MfaRejectionReason`: `totp`, `recovery`, `webauthn`, `malformed`, `method_mismatch` — the last two unreachable until F06, stage 11) | B |
| `auth.federation.mfa_exhausted` | RFC 096-B1 stage 10b, F03: the fifth wrong proof; the continuation terminalizes to `exhausted` in the same transaction | user id | user id | `reason=…` (same bounded set as `mfa_rejected`) | B |
| `auth.federation.mfa_invalidated` | RFC 096-B1 stage 10b, F03: authority drift or expiry terminalizes the continuation without counting a wrong proof | user id | user id | `reason=…` (`reason`'s bounded set is `InvalidatedReason`: `expired`, `provider_changed`, `provider_disabled`, `link_changed`, `user_inactive`, `factor_changed`, `ceremony_invalid` — `provider_changed` and `ceremony_invalid` unreachable this stage, named in `federation_mfa_pending.rs`'s own doc) | B |
| `auth.federation.mfa_success` | RFC 096-B1 stage 10b fix round, R1: a federated sign-in's second factor completed (F03's `Promoted` outcome) — its own name, not a reuse of `auth.federation.signin.success` (L04, no second factor needed — F01 folded into it, RFC 094 `:548`'s 2026-10-15 amendment), the same split the local path already has between `auth.login.success` and `auth.mfa.success` | user id | user id | `method=… evicted=…` (`method` is `totp` or `recovery_code`) | B |
| `auth.federation.signin.upstream_failure` | Upstream IdP returned an error, or (RFC 096-B1 stage 6c, F05) a post-claim transport/token failure — two call sites, one shared `AUDIT_SIGNIN_UPSTREAM_FAILURE_DESCRIPTOR`, one note shape: `federated_start`'s own pre-attempt failure (RFC 094 M2b criterion 2 R1, cycle J stage 10) and everything after an attempt is claimed (F05) both go through `emit_must_attempt` now | — | — | `provider_id=… reason=…` (pre-attempt `reason` is always `discovery_rejected`; post-claim `reason`'s bounded set is `federation_attempt_terminalize::UpstreamFailureDetail`) | B |
| `auth.federation.takeover_blocked` | Email collision rejected as potential takeover (RFC 096-B1 stage 6b: emitted via `emit_must_attempt`, RFC 094 `:292-298`, so a failed append is now logged rather than dropped — **Class B by design**, carved out of the 2026-09-24 ruling's twelve on 2026-10-12 (see the note above); RFC 096-B1 stage 6c: F05 subsumes this emission, replacing the 6b call site rather than sitting beside it) | — | — | `provider_id=… reason=…` (`reason` is always `email_collision` — the only value `TerminalFailureReason::TakeoverBlocked` can carry) | B |
| `auth.federation.link_required` | RFC 096-B1 stage 6c, F05: the generic `link_only` denial (RFC 096 `:699-701`) for any unlinked upstream identity, collision or not | — | — | `provider_id=… reason=…` (`reason` is always `unlinked_identity` — the only value `TerminalFailureReason::LinkRequired` can carry) | B |
| `auth.federation.signin.denied` | RFC 096-B1 stage 6c, F05: every other post-claim denial — validation, mapping, disabled provider/user, or sign-in commit failure | user id; none before a local account is resolved | user id; none before a local account is resolved | `provider_id=… reason=…` (`reason`'s bounded set is `federation_attempt_terminalize::DeniedDetail`) | B |

*Retired 2026-10-13 (RFC 096-B1 stage 7): the federation-link-created event is
no longer written. Its one call site was the legacy two-write provisioning
path's own best-effort append, replaced by F04's single transaction and its
`auth.federation.provisioned` event, above — the "known user" branch's link
upsert (returning users, unchanged by this stage) never wrote this event
either.*

### Dynamic client registration (`client.dynamic_register`, RFC 008)

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `client.dynamic_register` | RFC 7591 dynamic client registration | — | new client id | `client_name=…` | A |
| `client.registration_token.created` | CLI operator issues a client-registration token (`sui-id admin issue-registration-token`, command `C14`) | — | new token id | — | A |
| `client.registration_token.revoked` | CLI operator revokes a client-registration token (`sui-id admin revoke-registration-token`, command `C22`), so it can no longer be redeemed | — | token id | — | A |

**New row, RFC 094 M2b wave 4 stage 4.** `client.registration_token.revoked`
was declared in `contracts/write-commands.toml` and emitted by nothing
before this stage — `client_registration_token::revoke`, the write it
seals, had no caller anywhere in `crates/`. No row existed here either,
since nothing had ever emitted it.

**New row, cycle I stage 3 (2026-10-31).** `client.registration_token.created`
mirrors the revoke row above exactly — `client_registration_token::create`,
the write it seals, had no event at all before this stage.

### External user-source authentication (RFC 005)

*Retired 2026-09-17 (RFC 102 stage 4): the best-effort user-source match event
is no longer written, and nothing else wrote it. A directory sign-in without a
second factor now commits `auth.login.success` with a `source` attribute through
L03; one with a second factor completes through L02 as `auth.mfa.success`.*

### Self-service MFA (`mfa.*`)

Added 2026-09-09, backfilled because the gate's prefix filter did not include
`mfa.` and neither direction of `check-audit-matrix.sh` could see these three.
All three are now retired; this section is kept for the record, not because
anything still lives here.

*Changed 2026-09-17 (RFC 102 stage 1): mfa.enable and
mfa.recovery_codes_regenerate are no longer written. TOTP enrolment (U12) and
recovery-code regeneration (U14) now commit `auth.mfa.factor_added` atomically
with the write; see* Step-up and factor additions, removals and renames
*below.*

*Changed 2026-10-30 (cycle I stage 2): mfa.disable is no longer written. TOTP
disable (U13) now commits `auth.mfa.factor_removed` (method `totp`) atomically
with the removal, shared with passkey delete (U16); see* Step-up and factor
additions, removals and renames *below.*

### Self-service passkeys (`webauthn.*`)

Registered 2026-09-13 under G13-b, backfilled because the gate's namespace
allowlist did not include `webauthn.` — the blindness `mfa.` had until
2026-09-09. Both events are now retired; this section is kept for the record.

*Changed 2026-09-17 (RFC 102 stage 1): webauthn.credential.register is no
longer written. Passkey registration (U15) commits `auth.mfa.factor_added`
atomically with the credential.*

*Changed 2026-10-30 (cycle I stage 2): webauthn.credential.delete is no longer
written. Passkey delete (U16) now commits `auth.mfa.factor_removed` (method
`webauthn`) atomically with the removal, shared with TOTP disable (U13); see*
Step-up and factor additions, removals and renames *below.*

### Step-up and factor additions, removals and renames (RFC 102 / cycle I)

Added 2026-09-17, RFC 102 stage 1; `auth.step_up.success` added in stage 6;
the removal and rename rows added 2026-10-30, cycle I stage 2. All are Class
A, committed through RFC 094's runner with the mutation they record, except
`auth.step_up.federated_refused` (RFC 154 stage 2) — a Class B must-attempt
emission, the same shape the federation sign-in family's own refusals use:
a refused step-up commits no local mutation to be atomic *with*.

| Event name | Trigger | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `auth.step_up.success` | A step-up succeeded: a TOTP code, passkey assertion, current password (RFC 154 D1/D2, an account with no second factor) or federated re-authentication (RFC 154 stage 2, D4/D5) on a signed-in session. Committed with the consumed factor, `last_step_up_at`, `last_step_up_method` and the failure-count reset (command `L05`, added RFC 102 stage 6) | user id | user id | `method` (`totp`, `webauthn`, `password`, `federated`), `gate` (sanitised `return_to`, truncated to 256 bytes) | **A** |
| `auth.step_up.failure` | A wrong step-up code, failed WebAuthn step-up assertion, or wrong password when adding a first second factor; counted on the session (command `L06`) | user id | user id | `count` | **A** |
| `auth.step_up.session_revoked` | The fifth consecutive step-up failure on a session; that session is revoked in the same transaction (`L06`) | user id | user id | `count` | **A** |
| `auth.step_up.federated_refused` | RFC 154 stage 2 §3.2: a federated step-up re-authentication was refused — another session's attempt, a different upstream identity, no confirmed fresh sign-in, the provider unavailable/disabled, or (review fix round F1) the exchange never completing at all. Does not run `L06` (D4): nothing here bounds guessing at a secret sui-id itself checks | user id (`step_up_user_id`) | user id (same) | `provider_id=… reason=…` (`reason`'s bounded set is `federation_attempt_terminalize::StepUpRefusalDetail`) | B |
| `auth.mfa.factor_added` | A second factor was added: TOTP enrolment confirmed (`U12`), recovery codes regenerated (`U14`) or a passkey registered (`U15`) | user id | user id | `method` (`totp`, `recovery_codes`, `webauthn`); `step_up` (required) | **A** |
| `auth.mfa.factor_removed` | A second factor was removed: TOTP disabled (`U13`) or a passkey deleted (`U16`) — shared the same way `auth.mfa.factor_added` is, so the two halves of each factor's lifecycle line up in the log. Recovery codes have no removal counterpart (only regenerated, `U14`) | user id | user id | `method` (`totp`, `webauthn`); `step_up` (required) | **A** |
| `auth.mfa.factor_renamed` | A passkey's nickname was changed (`U17`). Previously emitted by nothing at all | user id | user id | `method` (always `webauthn` today) | **A** |

### Session revocation (cycle I stage 2)

Added 2026-10-30. Both are Class A, committed through RFC 094's runner with
the mutation they record. `auth.session.revoked` permits the system
principal (`system_principal: permitted`, like `U08`/`U22`) because one of
its three call sites — idle-timeout auto-revoke, inside session resolution —
has no human actor; the other two (self sign-out, self-service single-session
revoke) do.

| Event name | Trigger | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `auth.session.revoked` | One session revoked: by idle-timeout (`U18`), the operator's own sign-out, or the user's own self-service revoke | user id; none for idle-timeout | user id | `trigger` (`idle_timeout`, `self_signout`, `self_service`) | **A** |
| `auth.sessions.revoked` | Every session for a user revoked at once: RP-initiated OIDC logout (`U19`) or the user's own "sign out other sessions" button. Retires the best-effort auth.sessions.bulk_revoke_self, which covered only the self-service surface | user id (RFC 097 stage 4: always set — RP-initiated logout only ever ends a session the request's own browser presented, never a session identified by a bare token alone) | user id | `trigger` (`rp_initiated_logout`, `self_service`), `count`, `identified_by` (`session` for every row since `0.102.0`; `id_token_hint` is historical only, on rows written before then); `step_up` (optional — present only for the self-service trigger, which alone is step-up-gated) | **A** |

### Consent grants (`auth.consent.*`, RFC 038/072, cycle I stage 3)

Added 2026-10-31. Both Class A, both actor-required: `me_apps_revoke`
(U20) and `consent_post` (U21) each resolve a validated session before
reaching the sealed command, so neither permits the system principal.
`auth.consent.revoked` is `NotFound`, writing no row, when there was no
grant to revoke (U17's lesson). `auth.consent.granted` covers both a
first approval and a scope change to an existing grant — `change` says
which, from a cheap existence read the command does before its own
`INSERT ... ON CONFLICT DO UPDATE`.

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `auth.consent.revoked` | A user revokes a client's access and every refresh token it holds (`/me/apps/{client_id}/revoke`, command `U20`). Retires the best-effort `user_consent::revoke_with_tokens`, which had no event at all | user id | client id | — | **A** |
| `auth.consent.granted` | A user approves a client's requested scopes (`POST /oauth2/consent`, command `U21`) — a first grant or a change to an existing one | user id | client id | `change` (`granted`, `updated`) | **A** |

### Server settings (`settings.*`)

RFC 094 M2b stage 3 sealed all five of these as Class A (commands
`S01`–`S05`). The stage plan originally called this wave "sealing what
is already atomic" — wrong: production called a *bare* `update_*` with
no audit append at all, not the already-atomic `change_*` pair this
section used to describe; and `settings.idle_timeout.changed`,
`settings.max_sessions.changed` and `settings.metrics_token.rotated`
were named in `contracts/write-commands.toml` since M2a and never
emitted by anything before this stage. One sealed command per setting
now serves every caller (the admin settings page and, before RFC 155's
option C, the setup wizard too for S01/S02).

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `settings.default_language.changed` | The server default language was changed, from the admin settings page (command `S01`) | admin user id | — | `old`, `new` (both required) | A |
| `settings.hibp_mode.changed` | The breach-password (HIBP) check mode was changed, from Sign-in settings (command `S02`; no defect closed — already atomic before sealing; RFC 149 Q3b widened the caller) | admin user id | — | `old`, `new` (both required); `step_up` (required) | A |
| `settings.idle_timeout.changed` | The idle-session-timeout value was changed, from the admin settings page (command `S03`). `0.99.0` stage 1: a weakening (a longer timeout, or turning it off) now requires a fresh step-up, re-checked in the same transaction | admin user id | — | `old`, `new` (both required); `step_up` (required) | A |
| `settings.max_sessions.changed` | The concurrent-session cap was changed, from the admin settings page (command `S04`). `0.99.0` stage 1: a weakening (a higher cap, or turning it off) now requires a fresh step-up, re-checked in the same transaction | admin user id | — | `old`, `new` (both required); `step_up` (required) | A |
| `settings.metrics_token.rotated` | The `/metrics` endpoint's bearer token was rotated, from the CLI only (command `S05`) | — (no authenticated actor; CLI, master-key authority) | — | none — neither the new nor the old hash may be recorded | A |
| `settings.password_min_len.changed` | The minimum new-password character count was changed, from the *Authentication* settings tab (command `S11`, RFC 151). `0.99.0` stage 1: a weakening (a lower minimum) now requires a fresh step-up, re-checked in the same transaction | admin user id | — | `old`, `new` (both required); `step_up` (required) | A |

*Retired 2026-12-16 (RFC 155's option C, `0.100.0`): `settings.
first_run.opened` (command `S12`) is no longer written. The setup
wizard's language and HIBP-mode steps, and the first-run window that
gated them (RFC 156 D1), are removed entirely — every console account
must hold a second factor to use the admin console, and the wizard's
administrator never has one yet. See*
docs/src/reference/audit-events.md*'s Retired events.*

### Self-service settings (`auth.smtp_config.*`)

RFC 094 M2b stage 3 sealed the direct (no-pending-change) save path as
Class A (command `S06`). The password-change path, through a pending
settings change, is `S08`'s — sealed in stage 2 and unaffected here.

| Event name | Operation | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `auth.smtp_config.changed` | SMTP configuration change via the direct save path (command `S06`) | admin user id | — | `enabled`, `host`, `port`, `tls_mode` (all required; never the password) | A |

### Authentication flow (`auth.*`)

Most of these are informational trace events (Class B) recording the
authentication funnel, and do not guard state mutations.

**Five exceptions are Class A**, each committing atomically with the mutation it
records through RFC 094's Class-A runner: `auth.lockout` (command `U22`, with the
`locked_until` mutation), `auth.password.changed_self` (command `U09`, with the
credential swap and optional session/refresh-token sweep), `auth.password.
reset_completed` (command `U10`, with the credential swap, token consume, and
unconditional session/refresh-token revocation), and both branches of command
`T04`, `auth.refresh.rotated` and `auth.refresh.theft_detected` (with the guarded
old-row revoke and successor insert, or the family revoke). **A row in this
section is Class B only until its command is converted** — check
`command-inventory.md` before assuming the section header applies.

*Corrected 2026-09-08: this section previously classified `auth.lockout` as `B`,
and `auth.refresh.theft_detected` likewise, and
stated without qualification that these events guard no state mutation, while
`command-inventory.md` and `contracts/write-commands.toml` both classified `U22` as `A`.
Two normative documents disagreed about the same event and this one was wrong —
by understating, which is the same defect as overstating: the document not
matching the code.*

*Corrected 2026-09-09 (U09/U10 conversion): `auth.password.reset_completed`'s
actor was `user id`; the only caller is a one-time reset-token presenter, not an
authenticated session, so no `UserId` a verified authorization decision could
name exists — the same `ActorRequirement::None` shape as `auth.refresh.rotated`
above it, not `auth.password.changed_self`'s authenticated-actor shape below.*

*Changed 2026-09-17 (RFC 102 stage 2): the password-sign-in success event is
now Class A for a user with no second factor, committed by command L01. The
second-factor, directory and federation sign-ins still write their events best
effort until L02-L04. Superseded by the stage 3 and stage 4 notes below and the
final-state note that follows them: all four sign-in paths are Class A.*

*Changed 2026-09-17 (RFC 102 stage 4): the directory sign-in writes
`auth.login.success` through L03, and the federated sign-in writes
`auth.federation.signin.success` through L04, both Class A.*

*Changed 2026-09-17 (RFC 102 stage 3): the second-factor sign-in events are
Class A. `auth.mfa.success` commits with the session through L02; a wrong second
factor commits `auth.mfa.failure`, or `auth.mfa.lockout` at the fifth
consecutive one, through L07.*

*Final state, 2026-09-22 (RFC 102 stage 8).* Every path that establishes a
session or marks one freshly stepped-up commits that change with exactly one
event, in one transaction: `L01` and `L03` (`auth.login.success`), `L02`
(`auth.mfa.success`), `L04` (`auth.federation.signin.success`) and `L05`
(`auth.step_up.success`). Their failures are `L07` (`auth.mfa.failure`,
`auth.mfa.lockout`) and `L06` (`auth.step_up.failure`,
`auth.step_up.session_revoked`), also Class A. Two rows in this section are
split or stay Class B on purpose: `auth.login.password_ok_mfa_required` (two
writers, see its row — RFC 102 A6's "grants no session" reasoning still
holds for the local-password writer) and `auth.login.failure` (see its row).
Each row below was checked against its command's descriptor on this date.

| Event name | Trigger | Actor | Class |
|---|---|---|---|
| `auth.login.password_ok_mfa_required` | Two writers. The **directory** sign-in path commits this atomically with the shadow upsert and the pending-MFA insert, `L08` (cycle J stage 2). The **local-password** path still writes it best effort, by design (RFC 102 A6): it grants no session and no authority, Class B. RFC 096-B1 stage 9, F02: the federated sign-in path deliberately does not write this — no password was presented, and an F04-provisioned user may have none at all — and writes `auth.federation.mfa_required` instead (see that row) | user id | **A** (directory) / B (local password) |
| `auth.login.success` | Sign-in succeeded for a user with no second factor: a local password (command `L01`) or a user-source password (`L03`, which also upserts the shadow user), with the session, counter reset, `last_login_at` and cap eviction; note fields `evicted`, and for L03 `source` and `stable_id` (truncated to 255 bytes) | user id | **A** |
| `auth.login.failure` | Two writers. A known user's **wrong password** is counted with the lockout counter by `U22` (note field `count`), Class A. A refused attempt made **before any credential check** (unknown user, disabled or deleted user, locked account) is appended best effort with the reason as its note, Class B | — | **A** (wrong password) / B (refused before a credential check) |
| `auth.mfa.success` | Second-factor sign-in completed: TOTP, recovery code or passkey (command `L02`, with the pending-row consume, the factor's guard, counter resets, `last_login_at`, the session and cap eviction; note fields `method`, `evicted`) | user id | **A** |
| `auth.mfa.failure` | Wrong second factor at sign-in, counted on the user (`L07`; note field `count`) | user id | **A** |
| `auth.mfa.lockout` | Fifth consecutive wrong second factor: every pending-MFA row removed and the account locked with the password backoff (`L07`; note fields `count`, `locked_for_secs`) | user id | **A** |
| `auth.lockout` | Account locked after crossing the failure threshold (`U22`; note fields `count`, `locked_for_secs`) | — | **A** |
| `auth.password.changed_self` | Self-service password change; note field `hibp=warned` when the new password is in a known breach and the HIBP mode is `warn` (RFC 104 D9), `hibp=unavailable` when the breach check could not run at all and the password went through unchecked (RFC 104 D9), and `lockout_cleared=<count>` only when the change cleared a non-zero password failure count or a live password lock (RFC 118 D5; the second-factor lock and count are never cleared) | user id | **A** |
| `auth.password.reset_requested` | Forgot-password flow started | — | B |
| `auth.password.reset_email_sent` | Reset email dispatched | — | B |
| `auth.password.reset_email_failed` | Reset email failed to send | — | B |
| `auth.password.reset_throttled` | Reset request throttled | — | B |
| `auth.password.reset_completed` | Password reset completed; note field `hibp=warned` when the new password is in a known breach and the HIBP mode is `warn` (RFC 115 D9), `hibp=unavailable` when the breach check could not run at all and the password went through unchecked (RFC 108 commit 3), and `lockout_cleared=<count>` only when the reset cleared a non-zero password failure count or a live password lock (RFC 118 D5) | — | **A** |
| `auth.email.verification_requested` | `POST /me/security/email/verification` received, success or refusal (RFC 101 R3). Note field `token_id=<id>` on success; on refusal, `reason=<directory\|no_address\|already_verified\|smtp_unconfigured>` or, for the outstanding-link cap, `outstanding=<n>` | user id | B |
| `auth.email.verification_email_sent` | Verification-link mail dispatched; note field `token_id=<id>` | user id | B |
| `auth.email.verification_email_failed` | Verification-link mail failed to send; note field `token_id=<id>` | user id | B |
| `auth.email.verified` | `U42`: a verification link was consumed while signed in as the account it was issued for (RFC 101 D1/D5); note field `token_id=<id>` (required) | user id | **A** |
| `auth.email.change_requested` | `U11`: self-service email change requested, `POST /me/security/email/change` (RFC 101 series 2 R4). Always commits (D2 enumeration safety); note field `change_request_id=<id>` on a real request, or `outcome=address_in_use` when the address is already taken by another account (no row is written) | user id | **A** |
| `auth.email.change_email_sent` | Confirmation-link mail dispatched to the new address, or the "already in use" notice when `U11` found the address taken; note field `request_id=<id>`, or `outcome=address_in_use` for the latter (`request_id` is absent — there is no row) | user id | B |
| `auth.email.change_email_failed` | Confirmation-link mail failed to send; note field `request_id=<id>` | user id | B |
| `auth.email.change_notice_sent` | Request-time or confirm-time notice mailed to the account's *previous* address, when it had one; note field `request_id=<id>` | user id | B |
| `auth.email.change_notice_failed` | A notice to the previous address failed to send; note field `request_id=<id>` | user id | B |
| `auth.email.changed` | `U44`: a change request was confirmed while signed in as the account it was issued for (RFC 101 series 2 D1/D2/D7, `POST /confirm-email-change`); revokes the account's outstanding password-reset and email-verification tokens; note field `change_request_id=<id>` (required) | user id | **A** |
| `auth.email.change_cancelled` | `U45`: self-service cancellation of a pending email change | user id | **A** |
| `auth.refresh.rotated` | Refresh token rotated (the normal, routine case) | — | **A** |
| `auth.refresh.theft_detected` | Replay of a rotated refresh token (family revoked) | — | **A** |

*Changed 2026-10-30 (cycle I stage 2): auth.sessions.bulk_revoke_self (Class
B, self-service "sign out other sessions" only) is retired. Revoking all
sessions for a user — that surface and RP-initiated OIDC logout, which
appended nothing — now both commit the Class-A `auth.sessions.revoked`; see*
Session revocation *above.*

### Token introspection and revocation (`token.*`, RFC 7662 / RFC 7009)

Registered 2026-09-13 under G13-b, found by the same first run. Both are
client-authenticated endpoints with no user principal, and both are
fire-and-forget `let _ = audit::append(...)` in
`http/handlers/oauth_token.rs`, after the response has been decided.

| Event name | Trigger | Actor | Target | Note fields | Class |
|---|---|---|---|---|---|
| `token.introspect` | Confidential client calls `/oauth2/introspect` (`result` is `active` or `inactive`) | — | client id | token kind, when known | B |
| `token.revoke` | Confidential client calls `/oauth2/revoke` | — | client id | the client's `token_type_hint`, if sent | B |

### OAuth2 / OIDC (`oauth2.*`)

| Event name | Trigger | Actor | Class |
|---|---|---|---|
| `oauth2.exchange_code.user_revoked` | User disabled between authorization and token exchange | user id | B |

## Event name conventions

- Dot-delimited, lowercase: `<resource>.<verb>` or `<subsystem>.<event>`.
- `result` field (RFC 104 D2, D3, D4): `"ok"` for Done, `"denied"` for
  Refused, `"failure"` for Failed — never the retired spellings `fail` or
  `error`. Which of the three (or, for `token.introspect`, its own
  `active`/`inactive`) an event can ever record is declared once, in
  `registry::meaning_of` (D3), not decided by each writer. An event
  declared *always* one outcome ignores its own row's value when it is
  displayed, including an old row recorded before this rule; a *Done or
  Refused* event's row decides, with `"ok"` read as Done and anything
  else — any past or future spelling — read as Refused.
- `note` fields **must not** contain raw secrets. RFC 078 typed newtypes
  (e.g. `RawRefreshToken`) do not implement `Display`, so accidental
  interpolation is a compile error. Audit notes carry only non-secret
  summaries (counts, IDs, sanitised reasons).
- Class-A operations use `audit::append_within_tx` (RFC 085) so the state
  change and audit row are atomic. Class-B operations use `audit::append`
  (best-effort async).

## CI gate

**G23** is the authority for the comparison below; see the top of this
document. `scripts/check-audit-matrix.sh` (**G13**, registered for
vocabulary-drift diagnosis, not as the authority) compares the same two sets
of **event-name strings** instead:

1. Every event name in this matrix exists as a string literal in the codebase.
2. Every audit-namespaced string literal in the codebase has a row in this matrix.

A mismatch between those two sets fails G13's lane too.

**G23 also reads this file's `class`, `actor` and `step_up` columns**, not only
the Event name one. From 2026-09-25 (RFC 116 stage 2) to 2026-11-07 (cycle J
stage 7c) this was G13's own second step, `scripts/check-audit-matrix-columns.py`
-- reading the matrix's *table rows* (G13's own string comparison above takes
every backticked name from anywhere in the file, so a whole row could be
deleted while its name survived in prose) and holding three things to the
sealed descriptors in `crates/`. Stage 7c moved it onto `cargo xtask
audit-structure`, reading the same three things from the typed
`EventDescriptor`/`MustAttemptDescriptor` statics with `syn` instead of from
table-row text, and deleted the script:

- the **Class** column, both ways: a row claiming Class A names an event a sealed
  descriptor of class `Atomic` carries, a row claiming Class B names none, and
  every sealed `Atomic` event has a row that claims A;
- the **Actor** column, against the descriptor's `ActorRequirement`: none is a
  dash, optional names an actor and says `none`, required names an actor;
- the `step_up` (required) marker in the note column, exactly when the descriptor
  requires that attribute.

**Not checked, on purpose:** the Target column, which passes by construction, and
attribute *names* in the note column, which is free prose. A row whose event is
not sealed has no descriptor, so its Actor cell is not checked either. A table
whose header does not start with `Event name` may not hold event rows at all, so a
new table shape cannot drop its rows out of the check.

Together that is the whole of what the two gates check between them.

**What it therefore catches:** a newly introduced audit-namespaced event-name
literal with no matrix row, or a matrix row naming an event no longer present in
the code.

**What it does not catch**, and must not be described as catching:

- a privileged operation that emits **no** audit event — there is no literal to
  compare, so the gate passes;
- an operation emitting a literal that does not match the audit namespace;
- an event whose name matches but whose payload, fields or atomicity class are
  wrong;
- an audit append that happens **outside** its mutation's transaction.

A live example of the limits of name-based comparison: the admin-MFA-reset
naming mismatch, known and undecided from RFC 060 until 2026-09-09. The code
emitted one name; the planning documents specified another.

*Resolved in favour of the code.* `mfa.admin_reset` is what has shipped since RFC
060 and what four operator-facing alerting queries match on, one under an explicit
"Alert on this" callout. The documents' name existed only in planning material and
in `DASHBOARD_IMPORTANT_PREFIXES`, where it meant **the admin dashboard never
surfaced an MFA admin reset** — the same defect this constant carried for
`auth.lockout` until the U22 conversion. The example above stays because it
remains the clearest illustration of what a name-comparison gate cannot catch: a
consumer looking for a name nothing emits is invisible to it.

**Adding a new privileged operation without updating the matrix is now a CI
failure**, in the direction the typed descriptors reach: G23's backward check
fails the moment a sealed event name has no matching row. The one gap that
check does not close is a literal reached only through a named `const`/`static`
with no typed descriptor alongside it -- not a hole in principle, a limit of
what a single-file AST walk resolves without crate-wide constant propagation;
such a case is still a violation of the requirement stated at the top of this
document, caught by review rather than by G23.
