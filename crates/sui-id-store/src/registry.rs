//! RFC 094 typed write-command registry — foundation.
//!
//! **Stage 1 (registry foundation).** This module adds the sealed type
//! system RFC 094 specifies; it does not yet convert any production call
//! site. `events.rs` (`sui-id-core`) remains in place and in use, replaced
//! during the conversion waves, not here (RFC 094 §"Multiple implementation
//! steps"). `audit_guard.rs` (`sui-id-core`) is gone as of Stage 2 item 3 —
//! it was never wired to a production call site (zero callers of
//! `audit_and`/`audit_and_tx`/`Audited<T>` outside its own file, confirmed
//! by grep across the workspace before deletion), so removing it converted
//! nothing and broke nothing. Deleted rather than replaced with a
//! must-attempt Class-B API in `sui-id-core`; that API belongs in this
//! registry alongside the Class-A runner, when a real caller needs it.
//!
//! ## Why this lives in `sui-id-store`, not `sui-id-core`
//!
//! The legacy best-effort audit layer (`events.rs`) lives in `sui-id-core`,
//! which depends on `sui-id-store`. RFC 094's own sketch
//! puts the Class-A runner on `Database` itself
//! (`impl Database { pub async fn class_a<C: CommandSpec, ...> }`), and
//! `Database` is defined in this crate. `sui-id-store` cannot depend on
//! `sui-id-core` (that would be circular — `sui-id-core` already depends on
//! `sui-id-store`), so `CommandSpec` and everything built on it must live
//! wherever `Database` lives: here. This is a placement the RFC's own
//! sketch settles, not a preference.
//!
//! ## What's sealed, and why
//!
//! - [`Audited`] / [`AuditReceipt`] — no public constructor. The only path
//!   to one is [`Database::class_a`], and only after commit.
//! - [`AuthorizedCommandContext`] — no public constructor. Two paths: RFC
//!   094's own line 257-259 — [`AuthorizedCommandContext::for_system_actor`],
//!   gated to commands implementing [`SystemPrincipalPermitted`] (a
//!   compile-time bound, not a runtime check, so `system_principal:
//!   forbidden;` makes it uncallable rather than merely unenforced), and
//!   [`AuthorizedCommandContext::for_authorized_actor`], which structurally
//!   cannot omit the actor. A `Required`-actor command declared
//!   `forbidden` therefore has exactly one usable constructor and that
//!   constructor cannot produce a missing actor — enforced by which
//!   constructors exist, not by a check against the descriptor at
//!   commit time.
//! - [`WriteTx`] — wraps the raw `crate::sql::Transaction` behind a
//!   `pub(crate)` accessor. Only `sui-id-store::repos::*_within_tx`
//!   functions (same crate) can reach the connection; everything above this
//!   crate holds `WriteTx<P>` opaquely.
//! - `CommandSpec`/`SealedCommandEvent` — sealed via the private
//!   [`sealed::Sealed`] supertrait, so only [`declare_write_command!`] can
//!   produce an implementor.
//! - [`SystemPrincipalPermitted`] — sealed transitively through
//!   `CommandSpec`; see its own doc comment for why no separate seal is
//!   needed.
//! - [`SelfServiceCommand`] — sealed the same way, and RFC 155 D2/R2's
//!   gate on [`AuthorizedCommandContext::for_actor_on`].

use std::marker::PhantomData;

use crate::{Database, StoreError, StoreResult};

pub(crate) mod sealed {
    pub trait Sealed {}
}

// ── Policy markers ──────────────────────────────────────────────────────
//
// Uninhabited (no variants): these exist only as type-level tags for
// `WriteTx<P>`, never as values. RFC 094: "WriteTx<AtomicAudit> can commit
// only through the Class-A runner after typed append. WriteTx<Protocol>,
// <Operational>, and <Bootstrap> have distinct runners and cannot construct
// Audited<T>."

/// Policy marker: Class-A. The only policy [`Database::class_a`] accepts.
pub enum AtomicAudit {}
/// Policy marker: Class-P (protocol/high-frequency state).
pub enum Protocol {}
/// Policy marker: Class-O (operational/worker housekeeping).
pub enum Operational {}
/// Policy marker: Class-X (schema migrations, pre-readiness only).
pub enum Bootstrap {}

// ── The one sealed transaction capability ──────────────────────────────

/// The sealed write-transaction capability. Holding a `WriteTx<'_, P>`
/// proves the holder is inside an open transaction under policy `P` — it
/// does not, by itself, prove anything about `P`'s specific guarantees
/// (that's what [`ClassATx`] adds for `AtomicAudit`).
///
/// The raw transaction is reachable only via [`WriteTx::tx`], which is
/// `pub(crate)`: code outside this crate can hold, pass, and store a
/// `WriteTx<P>`, but cannot extract a `crate::sql::Transaction` from it.
/// Repository `*_within_tx` functions (this crate) are the only callers
/// that ever call `.tx()`.
pub struct WriteTx<'tx, P> {
    tx: &'tx crate::sql::Transaction<'tx>,
    _policy: PhantomData<P>,
}

impl<'tx, P> WriteTx<'tx, P> {
    fn new(tx: &'tx crate::sql::Transaction<'tx>) -> Self {
        Self {
            tx,
            _policy: PhantomData,
        }
    }

    /// The raw transaction. `pub(crate)`: only `sui-id-store`'s own
    /// `repos::*_within_tx` functions may call this.
    pub(crate) fn tx(&self) -> &'tx crate::sql::Transaction<'tx> {
        self.tx
    }
}

// ── Registry data model ─────────────────────────────────────────────────

/// Audit semantics for a [`CommandSpec`] event. Distinct from the command
/// inventory's A/P/O/I/X classification (which runner a command uses) —
/// this is about how the *event*, if any, is recorded. Only Class-A
/// commands have an `EventDescriptor` in this registry at all; Class-P/O
/// commands don't register one here (see module docs).
///
/// **One variant, deliberately — RFC 096-B1 stage 6b.** This used to carry
/// a second, `MustAttempt`, for a Class-B emission mechanism that did not
/// exist yet ("not implemented in this Stage-1 slice"). Now that
/// [`crate::repos::audit::emit_must_attempt`] exists, it has its own
/// descriptor type, [`MustAttemptDescriptor`], which has no `class` field
/// at all — the *type* says which kind of event it is, not a runtime enum
/// value living on a type ([`EventDescriptor`]) that only [`CommandSpec`]
/// uses. That is what makes "every `EventDescriptor` is Atomic" a
/// structural fact rather than a runtime-tested one now: there is no other
/// value this field could hold. See `tests/compile_fail/audit_class_must_
/// attempt_does_not_exist.rs` for the compile-time proof, and
/// `commands/tests.rs`'s own comment at the site the old runtime test
/// occupied for why that test is gone rather than weakened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditClass {
    /// Mutation and event commit in one transaction ([`Database::class_a`]).
    Atomic,
}

/// Whether an event variant's payload must, may, or must not carry an
/// actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRequirement {
    Required,
    Optional,
    None,
}

/// Whether an event variant's payload must, may, or must not carry a
/// target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRequirement {
    Required,
    Optional,
    None,
}

/// One declared attribute name a command's event payload may carry.
/// `descriptor()`-generated documentation lists these; the structural gate
/// checks that emitted attributes never exceed this set (registry test in
/// this module; the CI-facing tool is a later item).
#[derive(Debug, Clone, Copy)]
pub struct AttributeSpec {
    pub name: &'static str,
    pub description: &'static str,
    /// Whether every event of this descriptor must carry the attribute. The
    /// Class-A runner rolls back an event that omits a required attribute
    /// (RFC 102 B4's `step_up` is the first required attribute).
    pub required: bool,
    /// `Some((other_name, other_value))`: the attribute is required exactly
    /// when the event's `other_name` attribute equals `other_value` --
    /// checked by the same runner, alongside `required` (`0.99.0` stage 1
    /// fix round, F2). For a descriptor shared by more than one event shape
    /// (RFC 094's `client.dev_secret_set` row; `auth.sessions.revoked`'s
    /// `U19_SESSIONS_REVOKED`, shared by `Revoked` and
    /// `RevokedBySelfService`), this is how one attribute can be mandatory
    /// for one shape and absent for another without `required: true`
    /// rolling back the shape that never carries it.
    pub required_when: Option<(&'static str, &'static str)>,
}

/// Stable identifier for every distinct audit event name in the registry.
/// One variant per event, not per command — a command with closed result
/// branches (e.g. `U01`) owns more than one variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditEventKind {
    /// `signing_key.rotate` — K01.
    SigningKeyRotate,
    /// `auth.login.failure` — U22, below-threshold branch.
    AuthLoginFailure,
    /// `auth.lockout` — U22, threshold-crossing branch.
    AuthLockout,
    /// `user.create` — U01.
    UserCreate,
    /// `user.disable` — U02.
    UserDisable,
    /// `user.enable` — U03.
    UserEnable,
    /// `user.delete` — U04.
    UserDelete,
    /// `user.role_change` — U05.
    UserRoleChange,
    /// `mfa.admin_reset` — U07. Named `mfa.admin_reset`, not
    /// `user.reset_mfa`, per the 2026-09-09 review resolving the
    /// RFC 060 naming mismatch in favor of the shipped, documented,
    /// alerted-on production name (`.git-exclude/reviewed/
    /// 094-wave-b-u06-dispatch-u07-blocked-2026-09-09.md` §2).
    MfaAdminReset,
    /// `admin.user.unlock` — U08. `users::admin_unlock` only — the
    /// automatic reset on a successful sign-in is not this command
    /// (`clear_lockout`, which has since lost its last production caller);
    /// decided 2026-09-09 (`.git-exclude/reviewed/
    /// 094-wave-b-scoping-u08-blocked-2026-09-09.md`, applied in
    /// `migration-checklist.md`).
    AdminUserUnlock,
    /// `admin.setup.completed` — cycle I stage 4, S10 (first-run setup).
    /// Retires `setup.create_initial_admin`. RFC 120 D5/D6's own named
    /// first-run exemption from an authorized actor, applied here:
    /// `ActorRequirement::None`, `system_principal: permitted`, target =
    /// the created admin's user id.
    AdminSetupCompleted,
    /// `admin.master_key.resealed` — K07 (RFC 094 cycle J stage 4), and
    /// K08 (RFC 100 `0.94.0` P1 §2, a second sealed writer of this same
    /// event, for a journalled rotation's database phase — M4's own
    /// boundary, whichever command produced it).
    AdminMasterKeyResealed,
    /// `admin.master_key.rotated` — K05 (RFC 100 `0.94.0` P1 §3), built
    /// as a function the live rotation does not call yet. Today's
    /// production record of the same name is still the best-effort
    /// append after the key file is replaced (`sui-id/src/cli/
    /// handlers.rs`), unchanged by this stage — a sealed command for it
    /// is this stage's own job, finally, once P2 wires this in.
    AdminMasterKeyRotated,
    /// `admin.master_key.backup_removed` — K09 (RFC 100 `0.94.0` P3
    /// stage 7). The operator retires a pre-rotation backup's custody.
    AdminMasterKeyBackupRemoved,
    /// `admin.master_key.backup_renewed` — K10 (RFC 100 `0.94.0` P3
    /// stage 7). The operator moves a retained backup's review date
    /// forward.
    AdminMasterKeyBackupRenewed,
    /// `auth.password.changed_self` — U09.
    AuthPasswordChangedSelf,
    /// `auth.password.reset_completed` — U10.
    AuthPasswordResetCompleted,
    /// `auth.refresh.rotated` — T04, normal-winner branch.
    RefreshRotated,
    /// `auth.refresh.theft_detected` — T04, reuse/family-revocation branch.
    RefreshTheftDetected,
    /// `auth.step_up.success` — L05, a successful step-up (RFC 102).
    AuthStepUpSuccess,
    /// `auth.step_up.failure` — L06, below-threshold branch (RFC 102).
    AuthStepUpFailure,
    /// `auth.step_up.session_revoked` — L06, threshold-crossing branch.
    AuthStepUpSessionRevoked,
    /// `auth.step_up.federated_refused` — RFC 154 stage 2 §3.2: a federated
    /// step-up attempt was refused (another session, another identity, not
    /// confirmed fresh, or the provider unavailable/disabled).
    AuthStepUpFederatedRefused,
    /// `auth.mfa.factor_added` — U12, U14 and U15 (RFC 102 B7).
    AuthMfaFactorAdded,
    /// `auth.login.success` — L01, the password sign-in (RFC 102 Part A).
    AuthLoginSuccess,
    /// `auth.login.password_ok_mfa_required` — L08, the directory sign-in's
    /// MFA-required branch (RFC 102 Part A, cycle J stage 2). Commits the
    /// shadow upsert (subsumes the rest of U26) and the pending-MFA insert
    /// (U32's directory-branch instance) together. The local-password
    /// MFA-required branch still writes this same event name best effort,
    /// outside any transaction — see `contracts/audit-coverage-matrix.md`'s
    /// row, which now names two writers the way `AuthLoginFailure`'s does.
    AuthLoginPasswordOkMfaRequired,
    /// `auth.federation.signin.success` — L04, the federated sign-in.
    AuthFederationSigninSuccess,
    /// `user.recovery_link.issued` — U37, the administrator-issued recovery
    /// link (RFC 103).
    UserRecoveryLinkIssued,
    /// `user.display_name_change` — U38 (RFC 150 §1).
    UserDisplayNameChange,
    /// `user.language_change` — U39 (RFC 150 §1).
    UserLanguageChange,
    /// `user.username_change` — U40, an administrator's rename (RFC 150
    /// §2).
    UserUsernameChange,
    /// `user.username_release` — U41, releasing a retired or
    /// deleted-user's name (RFC 150 §2).
    UserUsernameRelease,
    /// `auth.mfa.success` — L02, the second-factor sign-in (RFC 102 Part A).
    AuthMfaSuccess,
    /// `auth.mfa.failure` — L07, below-threshold branch.
    AuthMfaFailure,
    /// `auth.mfa.lockout` — L07, threshold-crossing branch.
    AuthMfaLockout,
    /// `client.dynamic_register` — C15.
    ClientDynamicRegister,
    /// `client.create` — RFC 094 M2b wave 4 stage 3, C01. Target is the
    /// new client's id.
    ClientCreate,
    /// `client.update` — RFC 094 M2b wave 4 stage 3, C02. Name and
    /// redirect URIs only; the client-update form's other three fields
    /// are `ClientUpdateForm` (C03). `update_client`, the second,
    /// uncalled core-layer caller of `clients::update_basic`, is
    /// removed — confirmed by a full-workspace grep before deleting it.
    ClientUpdateBasic,
    /// `client.disable` — RFC 094 M2b wave 4 stage 1, C05. Two writes in
    /// one transaction: the client's `is_disabled` flag and
    /// `refresh_tokens::revoke_all_for_client_within_tx`, which this
    /// event's `refresh_tokens_revoked` attribute reports the count of.
    ClientDisable,
    /// `client.enable` — RFC 094 M2b wave 4 stage 1, C21. One write only
    /// — enabling revokes nothing, and must not start a revoke.
    ClientEnable,
    /// `client.delete` — RFC 094 M2b wave 4 stage 1, C06. Same two-write
    /// shape as `ClientDisable`: soft-delete plus
    /// `refresh_tokens_revoked`.
    ClientDelete,
    /// `client.update_form` — RFC 094 M2b wave 4 stage 2, C03. The
    /// client-update form's three coordinated fields (allowed scopes,
    /// post-logout redirect URIs, consent policy) in one transaction.
    /// C04 and C09 are this event's sibling inventory rows, not separate
    /// commands — see `contracts/write-commands.toml`'s note on C03.
    ClientUpdateForm,
    /// `client.rotate_secret` — RFC 094 M2b wave 4 stage 3, C07. Never
    /// carries the new secret or its hash; `reason` is the only
    /// attribute, optional, operator-supplied.
    ClientRotateSecret,
    /// `signing_key.delete` — RFC 094 M2b wave 4 stage 3, K03. `Conflict`
    /// (active key) and `NotFound` (missing key) both refuse before any
    /// write, so neither reaches `class_a` at all — this event only
    /// ever records a successful hard-delete of an already-retired key.
    SigningKeyDelete,
    /// `client.dev_secret_set` — RFC 094 M2b wave 4 stage 3, C08. A
    /// distinct name from `ClientRotateSecret`'s, deliberately: two
    /// sealed commands may not share one `EventDescriptor.name` (
    /// `scripts/rust_registry.py`'s `read_registry` fails the gate with
    /// "event … is declared by two descriptors" the moment two different
    /// statics carry the same name), and even if the gate tolerated it,
    /// an operator reading `client.rotate_secret` in the audit log would
    /// reasonably conclude an administrator rotated a secret — nobody
    /// did; dev-mode seeding patched a configured value in at startup.
    /// Never carries the secret or its hash.
    ClientDevSecretSet,
    /// `client.registration_token.revoked` — RFC 094 M2b wave 4 stage 4,
    /// C22. A wave-1 shape before this stage: the inventory declared it
    /// and nothing emitted it — `client_registration_token::revoke` (the
    /// write this seals) had no caller anywhere in `crates/`. CLI-only,
    /// no authenticated actor, `system_principal: permitted` — the
    /// operator's authority is possession of the master key and
    /// filesystem access, the same shape U08 and K01 use.
    ClientRegistrationTokenRevoked,
    /// `client.registration_token.created` — cycle I stage 3, C14. Mirrors
    /// `ClientRegistrationTokenRevoked`'s own shape exactly: CLI-only, no
    /// authenticated actor, `system_principal: permitted` — the
    /// operator's authority is possession of the master key and
    /// filesystem access, the create half of the same pair. Previously
    /// emitted by nothing: the CLI command printed the token and nothing
    /// else.
    ClientRegistrationTokenCreated,
    /// `client.app_identity_changed` — RFC 140 stage 1, C10. A wave-1
    /// shape before this round: the inventory declared it and nothing
    /// emitted it — `clients::update_app_identity` (the write this
    /// seals) had no caller anywhere in `crates/`. Administrator action
    /// through `&AdminActor`. Attributes are three booleans — which of
    /// `homepage_uri`, `privacy_policy_uri` and `tos_uri` changed — never
    /// the URLs themselves, same rule as `ClientUpdateForm`'s counts and
    /// `FederationProviderOriginsChanged`'s counts, for the same reason.
    /// `logo_uri` is not among the three: stage 2, RFC 140 §5 decided
    /// 2026-10-30 (by upload) but not yet built, and the sealed command
    /// preserves it unchanged.
    ClientAppIdentityChanged,
    /// `federation.provider.created` — RFC 094 M2b wave 3, C16. Startup
    /// provisioning creates a `[[federation_providers]]` config block
    /// absent from the database; no session, `system_principal:
    /// permitted`, the same shape `ClientRegistrationTokenRevoked` uses.
    /// Attributes are the provider's `slug` and `issuer` only — never the
    /// client secret, which `create_within_tx` does not even receive in
    /// plaintext (it is sealed by the caller before the transaction).
    /// Previously emitted by nothing: `git grep
    /// federation.provider.created` found no append call anywhere in
    /// `crates/` before this round.
    FederationProviderCreate,
    /// `federation.provider.policy_updated` — RFC 096-B2 S2b, C23. A
    /// configured trust-policy field (any of the policy digest's nine —
    /// RFC 096 `:424-434`) differs from the stored, decoded value at
    /// startup: the complete typed policy is replaced in one guarded
    /// transaction, the provider is forced disabled/`requires_review`,
    /// every pending flow for it is invalidated, and `config_version`/
    /// `activation_generation` are both checked-incremented. Retires
    /// `federation.provider.allowed_origins_changed` (C24 folds into
    /// C23 — RFC 096 amendment A4, corrected 2026-11-11): `allowed_
    /// origins` is trust policy like every other field here, not a
    /// write of its own. Attributes never carry a field's value, only
    /// which fields (by name) changed, and bounded invalidation counts.
    FederationProviderPolicyUpdated,
    /// `federation.provider.removed_from_configuration` — RFC 096-B2
    /// S2b, C25 (amendment A2). A stored provider whose slug no
    /// configured `[[federation_providers]]` block names, found still
    /// enabled: disabled the same way C17's disable would, generation
    /// checked-incremented, evidence cleared, pending flows invalidated.
    /// Links are kept — nothing is deleted implicitly. A provider
    /// already disabled when its block disappears writes no event at
    /// all (RFC 096 `:449-452`: a generation must never be burned for
    /// nothing).
    FederationProviderRemovedFromConfiguration,
    /// `federation.provider.display_name_changed` — RFC 096-B2 S2b, C26.
    /// `display_name` is not trust policy (RFC 096 `:434`) — the only
    /// federation-provider field a config edit can change without
    /// disabling the provider or touching its version/generation. No
    /// values in the event, the same rule row 7 of C23's own clause
    /// table states for the policy-update event.
    FederationProviderDisplayNameChanged,
    /// `federation.provider.enabled` — RFC 096-B2 S4, C17 enable. An
    /// administrator's action, consuming a `ValidatedProviderPreflight`
    /// capability (RFC 096 `:409-421`, `:440-446`): checked-increments
    /// `activation_generation`, stores evidence bound to it, enables.
    /// Attributes carry the policy version, old/new activation
    /// generation, and bounded hex fingerprint identifiers — never the
    /// digest, `observed_at`, or any metadata/JWKS body (RFC 096
    /// `:436-437`).
    FederationProviderEnabled,
    /// `federation.provider.disabled` — RFC 096-B2 S4, C17 disable. An
    /// administrator's action: checked-increments `activation_
    /// generation`, clears evidence, disables, invalidates pending
    /// flows through S2b's shared invalidation. `validation_status` is
    /// deliberately left unchanged (`federation_provider::disable_
    /// within_tx`'s own doc comment explains why this differs from
    /// C25's config-removal disable).
    FederationProviderDisabled,
    /// `federation.provider.deleted` — RFC 096-B2 S6, C18. An
    /// administrator's action, only against a disabled provider with no
    /// `[[federation_providers]]` block naming it (the config check lives
    /// in `sui-id`, not here — `federation_provider_admin::delete_
    /// provider`'s own doc explains why). Checked-increments
    /// `activation_generation` (never persisted — the row is gone),
    /// invalidates pending flows, deletes the row (cascading its links,
    /// and through them their MFA continuations and ceremonies). Carries
    /// old/new generation, the deleted-link count, and the invalidated
    /// flow counts — no issuer, client id, or slug, since the row itself
    /// is gone.
    FederationProviderDeleted,
    /// `federation.link.deleted` — RFC 096-B2 S6, C20. An administrator
    /// unlinks one user from one provider. The target is the user, not
    /// the provider; the note carries the provider's id and the number of
    /// `federation_mfa_pending` rows the delete's own `FOREIGN KEY ...
    /// ON DELETE CASCADE` (migration 0047 `:152-154`) removed. Does not
    /// end any already-open session — sessions do not record how they
    /// were opened.
    FederationLinkDeleted,
    /// Proof-only — see [`ProofOnlyForbiddenSystemPrincipalCommand`]. Never
    /// emitted; no command can construct this event because no command can
    /// construct a context for that command in the first place.
    ProofOnlySystemPrincipalForbidden,
    /// Proof-only — see [`ProofOnlyRequiredWhenCommand`] (`0.99.0` stage 1
    /// fix round, F2). Exists only so this module's own tests can drive
    /// `required_when` through the real `class_a_body` path; never emitted
    /// by production code.
    ProofOnlyRequiredWhen,
    /// `auth.federation.takeover_blocked` — RFC 096-B1 stage 6b, the one
    /// converted Class-B site: an upstream identity's email collides with
    /// a local account already linked to a different provider.
    AuthFederationTakeoverBlocked,
    /// `auth.federation.signin.upstream_failure` — RFC 096-B1 stage 6c, F05:
    /// a transport/token-level failure talking to the upstream IdP
    /// (discovery fetch, token exchange, or token response parsing).
    AuthFederationSigninUpstreamFailure,
    /// `auth.federation.link_required` — RFC 096-B1 stage 6c, F05: the
    /// generic `link_only` denial for any unlinked upstream identity
    /// (RFC 096 `:699-701`).
    AuthFederationLinkRequired,
    /// `auth.federation.signin.denied` — RFC 096-B1 stage 6c, F05: every
    /// other post-claim denial this attempt can reach — a validation,
    /// mapping, disabled-provider, disabled-user or commit failure that
    /// isn't one of the three more specific events above.
    AuthFederationSigninDenied,
    /// `auth.federation.provisioned` — RFC 096-B1 stage 7, F04: a brand new
    /// local user, created and linked on an upstream identity's first
    /// successful sign-in under `provision_on_first_login`.
    AuthFederationProvisioned,
    /// `auth.federation.mfa_required` — RFC 096-B1 stage 9, F02: a
    /// federated sign-in for an existing, already-linked user whose local
    /// account requires a second factor. Replaces the legacy
    /// `auth.login.password_ok_mfa_required` append on this branch, which
    /// asserted a password was presented when none was.
    AuthFederationMfaRequired,
    /// `auth.federation.mfa_rejected` — RFC 096-B1 stage 10b, F03: a
    /// wrong, malformed, or unsupported proof against a still-pending
    /// continuation, counted 1–4.
    AuthFederationMfaRejected,
    /// `auth.federation.mfa_exhausted` — RFC 096-B1 stage 10b, F03: the
    /// fifth wrong proof; the continuation terminalizes to `exhausted`.
    AuthFederationMfaExhausted,
    /// `auth.federation.mfa_invalidated` — RFC 096-B1 stage 10b, F03:
    /// authority drift or expiry terminalizes the continuation without
    /// counting a wrong proof.
    AuthFederationMfaInvalidated,
    /// `auth.federation.mfa_success` — RFC 096-B1 stage 10b fix round,
    /// R1: a federated sign-in's second factor completed. Distinct from
    /// `auth.federation.signin.success` (L04/F01, no second factor
    /// needed) the same way the local path's `auth.mfa.success` (L02)
    /// is distinct from `auth.login.success` (L01/L03) — one name per
    /// guarantee, not one name reused across a Class-A and a Class-B
    /// mechanism.
    AuthFederationMfaSuccess,
    /// `settings.pending_change.created` — RFC 094 M2b stage 1, S07. The
    /// name already in use before this stage sealed it; see
    /// `commands::S07Event`.
    SettingsPendingChangeCreated,
    /// `settings.pending_change.cancelled` — RFC 094 M2b stage 1, S09.
    /// Same naming-continuity reasoning as `SettingsPendingChangeCreated`.
    SettingsPendingChangeCancelled,
    /// `settings.pending_change.applied` — RFC 094 M2b stage 2, S08's
    /// success branch. The name already in use before this stage sealed
    /// it; see `commands::S08Event`.
    SettingsPendingChangeApplied,
    /// `settings.pending_change.binding_failed` — RFC 094 M2b stage 2,
    /// S08's denial branch (Decision B). `AuditResult::Failure`; the row
    /// is **not** deleted on this branch, unlike the success one.
    SettingsPendingChangeBindingFailed,
    /// `settings.default_language.changed` — RFC 094 M2b stage 3, S01.
    /// The name already in use (previously emitted only from the setup
    /// wizard's atomic `change_default_lang`, never from the admin
    /// settings page's bare `update_default_lang`); see `commands::S01Event`.
    SettingsDefaultLanguageChanged,
    /// `settings.hibp_mode.changed` — RFC 094 M2b stage 3, S02. Same
    /// naming-continuity reasoning as `SettingsDefaultLanguageChanged`.
    /// S02 had no defect to close (the setup wizard's `change_hibp_mode`
    /// was already atomic); sealed because M2b requires every Class-A
    /// inventory row converted, not because anything was broken.
    SettingsHibpModeChanged,
    /// `settings.idle_timeout.changed` — RFC 094 M2b stage 3, S03. Named
    /// in the inventory since M2a but **never emitted anywhere before
    /// this stage** — the admin settings page's `update_idle_session_timeout`
    /// wrote the value with no audit append at all.
    SettingsIdleTimeoutChanged,
    /// `settings.max_sessions.changed` — RFC 094 M2b stage 3, S04. Same
    /// "named but never emitted" shape as `SettingsIdleTimeoutChanged`.
    SettingsMaxSessionsChanged,
    /// `settings.password_min_len.changed` — RFC 151, S11. The minimum
    /// character count a new password must meet; stricter-only, never
    /// below `commands::PASSWORD_MIN_LEN_FLOOR`.
    SettingsPasswordMinLenChanged,
    /// `settings.metrics_token.rotated` — RFC 094 M2b stage 3, S05. Same
    /// "named but never emitted" shape; its only caller is the CLI
    /// (`sui-id admin rotate-metrics-token`), which has no authenticated
    /// actor — `ActorRequirement::None`, `system_principal: permitted`,
    /// the same shape U08 uses for its own CLI-only caller.
    SettingsMetricsTokenRotated,
    /// `auth.smtp_config.changed` — RFC 094 M2b stage 3, S06. The name
    /// already in use (the direct, no-pending-change settings-save path;
    /// the password-change path is S08's, converted in stage 2) — a
    /// best-effort append followed a separate `smtp_config::upsert`
    /// commit before this stage.
    AuthSmtpConfigChanged,
    /// `auth.mfa.factor_removed` — cycle I stage 2, U13 (TOTP disable)
    /// and U16 (passkey delete), shared. Retires the best-effort
    /// `mfa.disable` and `webauthn.credential.delete`, which each
    /// recorded only one of the two factors this event now covers both
    /// of, mirroring how `auth.mfa.factor_added` already covers three.
    AuthMfaFactorRemoved,
    /// `auth.mfa.factor_renamed` — cycle I stage 2, U17 (passkey
    /// nickname change). Previously emitted by nothing at all.
    AuthMfaFactorRenamed,
    /// `auth.session.revoked` — cycle I stage 2, U18 (revoke one
    /// session). Previously emitted by nothing at all, on any of its
    /// three call sites (idle-timeout, self sign-out, self-service).
    /// `system_principal: permitted` — the idle-timeout call site has no
    /// human actor.
    AuthSessionRevoked,
    /// `auth.sessions.revoked` — cycle I stage 2, U19 (revoke all
    /// sessions / force logout), both surfaces. Retires the best-effort
    /// `auth.sessions.bulk_revoke_self`, which covered only the
    /// self-service surface and not the RP-initiated-logout one.
    AuthSessionsRevoked,
    /// `auth.consent.revoked` — cycle I stage 3, U20 (revoke an
    /// authorization grant, `/me/apps/{client_id}/revoke`). Previously
    /// emitted by nothing at all: `user_consent::revoke_with_tokens` had
    /// no event. Zero `user_consent` rows is `NotFound`, not a silent
    /// no-op — U17's lesson.
    AuthConsentRevoked,
    /// `auth.consent.granted` — cycle I stage 3, U21 (grant or update
    /// consent, `POST /oauth2/consent`). One event for both a first
    /// approval and a scope change to an existing grant; the `change`
    /// attribute (`granted`/`updated`) says which, from a cheap
    /// existence read `upsert_within_tx` does before its own write —
    /// `INSERT ... ON CONFLICT DO UPDATE` cannot tell the two apart on
    /// its own. Previously emitted by nothing at all.
    AuthConsentGranted,
    /// `audit.chain.verification_failed` — cycle J stage 10, RFC 094 M2b
    /// criterion 2 R1: moved from a bare `audit::append` (which discarded
    /// its own failure to write) onto `emit_must_attempt`, so this
    /// already-best-effort event (RFC 121 D3: never on the critical path)
    /// now also reports when *it itself* could not be recorded.
    AuditChainVerificationFailed,
    /// `oauth2.exchange_code.user_revoked` — cycle J stage 10, RFC 094 M2b
    /// criterion 2 R1: a denial (the user behind an authorization code was
    /// disabled or deleted between issue and exchange), moved from a bare
    /// `audit::append` onto `emit_must_attempt` for the same reason.
    Oauth2ExchangeCodeUserRevoked,
    /// `token.introspect` — cycle J stage 10, RFC 094 M2b criterion 2 R1:
    /// a read, not a mutation, moved onto `emit_must_attempt` so its own
    /// best-effort record reports a failure to write rather than
    /// discarding it.
    TokenIntrospect,
    /// `token.revoke` — cycle J stage 10, RFC 094 M2b criterion 2 R1 and
    /// R2: RFC 7009's `/oauth2/revoke`, T05's event. A revocation, Class B
    /// by RFC 094 invariant 5's own rule — moved from a bare `audit::append`
    /// onto `emit_must_attempt`.
    TokenRevoke,
    /// `client.scope_list.made_explicit` — C27 (RFC 152 D9, Q6a). Migration
    /// `0056`'s Rust step gives an app whose `allowed_scopes` trimmed to
    /// empty an explicit list (`openid`, then every other defined scope),
    /// one record per converted app, naming the list it was given. `T05`
    /// was already taken (`TokenRevoke`, RFC 7009) when this stage's own
    /// dispatch named this command `T05` for a different reason — see
    /// `T10`, two entries below, for the correction.
    ClientScopeListMadeExplicit,
    /// `auth.tokens.ended_at_upgrade` — T10 (RFC 152 D2, Q6a; named `T10`
    /// here, not the `T05` the dispatch first wrote, because `T05` already
    /// names `TokenRevoke` above). Migration `0056`'s Rust step revokes
    /// every refresh token with `revoked_at IS NULL` and deletes every row
    /// of `auth_codes` — the rows from before this stage, which have no
    /// knowable sign-in time. One record for the whole migration, carrying
    /// both counts.
    AuthTokensEndedAtUpgrade,
    /// `auth.email.verified` — `U42` (RFC 101 R3, D5). The person's own
    /// action: consuming a verification link while signed in as the
    /// account it was issued for.
    AuthEmailVerified,
    /// `auth.email.change_requested` — `U11`, the person's own request
    /// (RFC 101 series 2, R4).
    AuthEmailChangeRequested,
    /// `user.email_change_requested` — `U11`, an administrator's request
    /// on the person's behalf (R5, RFC 150 §3).
    UserEmailChangeRequested,
    /// `auth.email.changed` — `U44`. Always the person's own act (D1's
    /// 2026-12-01 amendment), even when an administrator started the
    /// request being confirmed.
    AuthEmailChanged,
    /// `auth.email.change_cancelled` — `U45`, the person's own cancel.
    AuthEmailChangeCancelled,
    /// `user.email_change_cancelled` — `U45`, an administrator's cancel.
    UserEmailChangeCancelled,
    /// `auth.password.reset_requested` — RFC 104 stage 1. Not a sealed
    /// command: `sui_id_core::events::SecurityEvent` writes this and the
    /// other ten variants below it directly, user-enumeration neutral
    /// regardless of whether an account matched. This variant, and these
    /// ten, exist only so [`meaning_of`] can give every written event
    /// name a declared outcome and target kind (RFC 104 D1-D5) — they are
    /// never a `kind` field on a [`MustAttemptDescriptor`] or
    /// `declare_write_command!` command.
    AuthPasswordResetRequested,
    /// `auth.password.reset_throttled` — RFC 104 stage 1.
    AuthPasswordResetThrottled,
    /// `auth.password.reset_email_sent` — RFC 104 stage 1.
    AuthPasswordResetEmailSent,
    /// `auth.password.reset_email_failed` — RFC 104 stage 1.
    AuthPasswordResetEmailFailed,
    /// `auth.email.verification_requested` — RFC 104 stage 1. Shared by
    /// `SecurityEvent::EmailVerificationIssued` (Done) and
    /// `::EmailVerificationRefused` (Refused) — D1's "Done or Refused".
    AuthEmailVerificationRequested,
    /// `auth.email.verification_email_sent` — RFC 104 stage 1.
    AuthEmailVerificationEmailSent,
    /// `auth.email.verification_email_failed` — RFC 104 stage 1.
    AuthEmailVerificationEmailFailed,
    /// `auth.email.change_email_sent` — RFC 104 stage 1.
    AuthEmailChangeEmailSent,
    /// `auth.email.change_email_failed` — RFC 104 stage 1.
    AuthEmailChangeEmailFailed,
    /// `auth.email.change_notice_sent` — RFC 104 stage 1.
    AuthEmailChangeNoticeSent,
    /// `auth.email.change_notice_failed` — RFC 104 stage 1.
    AuthEmailChangeNoticeFailed,
    // `settings.first_run.opened` (S12, RFC 156 D1) was removed by RFC 155's
    // option C (`0.100.0`): the wizard's first-run window is gone, so
    // nothing constructs this kind anymore. Retired, following
    // `user.create_warned_hibp`'s (RFC 115 D9) precedent — documented in
    // `docs/src/reference/audit-events.md`'s "Retired events" section, not
    // kept here. An old row's own stored name is plain text already; it
    // renders with no dependency on this enum.
}

/// RFC 104 D1-D5: what a reader of this event's row should be told, and
/// where its target identifier lives. One declaration per event, read by
/// every page so none of them can disagree with another — the [`meaning_of`]
/// match is exhaustive over [`AuditEventKind`], so a new variant cannot be
/// added without one.
///
/// D2: the three outcomes a reader of the audit log sees, plus
/// `token.introspect`'s own two answers (D2: "keeps `active` and
/// `inactive`, which are answers and not failures").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayedOutcome {
    Done,
    Refused,
    Failed,
    Active,
    Inactive,
}

/// D3: what an event's own row is allowed to decide. `Always*` events
/// cannot record anything else: a writer with nothing to choose cannot
/// choose wrong. `DoneOrRefused` events decide from the row's own
/// `result` column — `"ok"` reads [`DisplayedOutcome::Done`], anything
/// else reads [`DisplayedOutcome::Refused`] — which is also how an old
/// row, written before `0.102.0` under one of the retired spellings
/// (`fail`, `failure`, `error`), still reads correctly without being
/// rewritten (D3: "No old row is changed: the chain covers it").
/// `Answers` is `token.introspect` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeDeclaration {
    AlwaysDone,
    AlwaysRefused,
    AlwaysFailed,
    DoneOrRefused,
    Answers,
}

impl OutcomeDeclaration {
    /// D3's display rule: an `Always*` event's own row is never
    /// consulted; a `DoneOrRefused` event's row decides by whether it
    /// reads exactly `"ok"`; `Answers` passes `"active"`/anything-else
    /// through as the two answers themselves, never as a failure.
    pub fn displayed(self, recorded: &str) -> DisplayedOutcome {
        match self {
            Self::AlwaysDone => DisplayedOutcome::Done,
            Self::AlwaysRefused => DisplayedOutcome::Refused,
            Self::AlwaysFailed => DisplayedOutcome::Failed,
            Self::DoneOrRefused => {
                if recorded == "ok" {
                    DisplayedOutcome::Done
                } else {
                    DisplayedOutcome::Refused
                }
            }
            Self::Answers => {
                if recorded == "active" {
                    DisplayedOutcome::Active
                } else {
                    DisplayedOutcome::Inactive
                }
            }
        }
    }

    /// D4: the one value an `Always*` event's own writer may record —
    /// `None` for `DoneOrRefused`/`Answers`, whose writer still decides.
    /// Used so a writer of an always-event takes this value rather than
    /// typing the literal out by hand (D1: "take the parameter away
    /// where you can, rather than check it").
    pub fn recorded_value(self) -> Option<&'static str> {
        match self {
            Self::AlwaysDone => Some("ok"),
            Self::AlwaysRefused => Some("denied"),
            Self::AlwaysFailed => Some("failure"),
            Self::DoneOrRefused | Self::Answers => None,
        }
    }
}

/// D5: what kind of thing an event's target identifies, so a page knows
/// which table to resolve an identifier in, and whether to resolve it at
/// all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Account,
    /// D5: `auth.login.failure` alone, the one event two writers share —
    /// one (a matched account, wrong password) whose target is a real
    /// account id, and one (no credential check reached: unknown,
    /// disabled, deleted or locked) whose target is the typed username
    /// itself. A page must not resolve the typed-text rows as if they
    /// named the account that happens to share that text.
    AccountOrTyped,
    App,
    Provider,
    SigningKey,
    Other,
    None,
}

/// RFC 104 D1-D5's declaration for one event: what its outcome can be,
/// and what its target identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventMeaning {
    pub outcome: OutcomeDeclaration,
    pub target: TargetKind,
}

/// D1-D5's declaration for a currently-written event. Exhaustive: a new
/// [`AuditEventKind`] variant cannot be added without one.
pub const fn meaning_of(kind: AuditEventKind) -> EventMeaning {
    match kind {
        AuditEventKind::AuthLoginSuccess => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthLoginFailure => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::AccountOrTyped,
        },
        AuditEventKind::AuthLockout => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthLoginPasswordOkMfaRequired => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthMfaSuccess => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthMfaFailure => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthMfaLockout => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordChangedSelf => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordResetRequested => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordResetEmailSent => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordResetEmailFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordResetThrottled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthPasswordResetCompleted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailVerificationRequested => EventMeaning {
            outcome: OutcomeDeclaration::DoneOrRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailVerificationEmailSent => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailVerificationEmailFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailVerified => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeRequested => EventMeaning {
            outcome: OutcomeDeclaration::DoneOrRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeEmailSent => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeEmailFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeNoticeSent => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeNoticeFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthEmailChangeCancelled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::RefreshRotated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::RefreshTheftDetected => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthSessionRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthSessionsRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthConsentGranted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::AuthConsentRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::AuthMfaFactorAdded => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthMfaFactorRemoved => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthMfaFactorRenamed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthStepUpSuccess => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthStepUpFailure => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthStepUpSessionRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthStepUpFederatedRefused => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationSigninSuccess => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationProvisioned => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationMfaRequired => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationMfaSuccess => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationMfaRejected => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationMfaExhausted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationMfaInvalidated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationSigninDenied => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::AuthFederationSigninUpstreamFailure => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::None,
        },
        AuditEventKind::AuthFederationTakeoverBlocked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::None,
        },
        AuditEventKind::AuthFederationLinkRequired => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::None,
        },
        AuditEventKind::AuthSmtpConfigChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::AuthTokensEndedAtUpgrade => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::UserCreate => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserDisable => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserEnable => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserDelete => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserRoleChange => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserDisplayNameChange => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserLanguageChange => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserUsernameChange => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserUsernameRelease => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::UserEmailChangeRequested => EventMeaning {
            outcome: OutcomeDeclaration::DoneOrRefused,
            target: TargetKind::Account,
        },
        AuditEventKind::UserEmailChangeCancelled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::UserRecoveryLinkIssued => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::MfaAdminReset => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AdminUserUnlock => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::ClientCreate => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientUpdateBasic => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientUpdateForm => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientDisable => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientEnable => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientDelete => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientRotateSecret => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientDevSecretSet => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientAppIdentityChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientScopeListMadeExplicit => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientDynamicRegister => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        AuditEventKind::ClientRegistrationTokenCreated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Other,
        },
        AuditEventKind::ClientRegistrationTokenRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Other,
        },
        AuditEventKind::SigningKeyRotate => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::SigningKey,
        },
        AuditEventKind::SigningKeyDelete => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::SigningKey,
        },
        AuditEventKind::AdminMasterKeyResealed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::AdminMasterKeyRotated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::AdminMasterKeyBackupRemoved => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::AdminMasterKeyBackupRenewed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::AdminSetupCompleted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::SettingsPendingChangeCreated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Other,
        },
        AuditEventKind::SettingsPendingChangeApplied => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Other,
        },
        AuditEventKind::SettingsPendingChangeCancelled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Other,
        },
        AuditEventKind::SettingsPendingChangeBindingFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::Other,
        },
        AuditEventKind::SettingsDefaultLanguageChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::SettingsHibpModeChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::SettingsIdleTimeoutChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::SettingsMaxSessionsChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::SettingsMetricsTokenRotated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::SettingsPasswordMinLenChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
        AuditEventKind::FederationProviderCreate => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderPolicyUpdated => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderRemovedFromConfiguration => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderDisplayNameChanged => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderEnabled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderDisabled => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationProviderDeleted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        },
        AuditEventKind::FederationLinkDeleted => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        },
        AuditEventKind::AuditChainVerificationFailed => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysFailed,
            target: TargetKind::None,
        },
        AuditEventKind::Oauth2ExchangeCodeUserRevoked => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysRefused,
            target: TargetKind::App,
        },
        AuditEventKind::TokenIntrospect => EventMeaning {
            outcome: OutcomeDeclaration::Answers,
            target: TargetKind::App,
        },
        AuditEventKind::TokenRevoke => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::App,
        },
        // Compile-fail fixtures only (`tests/compile_fail/`); never a real
        // event name, never written outside a trybuild test.
        AuditEventKind::ProofOnlySystemPrincipalForbidden
        | AuditEventKind::ProofOnlyRequiredWhen => EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        },
    }
}

/// The reverse of every `name: "…"` a [`MustAttemptDescriptor`],
/// [`EventDescriptor`], or `SecurityEvent::name()` declares — generated
/// from the same RFC 104 table [`meaning_of`] is, so the two cannot drift
/// apart. `None` for a name this build does not write: either retired
/// (see [`retired_event_meaning`]) or genuinely unregistered.
pub fn kind_for_name(name: &str) -> Option<AuditEventKind> {
    match name {
        "auth.login.success" => Some(AuditEventKind::AuthLoginSuccess),
        "auth.login.failure" => Some(AuditEventKind::AuthLoginFailure),
        "auth.lockout" => Some(AuditEventKind::AuthLockout),
        "auth.login.password_ok_mfa_required" => {
            Some(AuditEventKind::AuthLoginPasswordOkMfaRequired)
        }
        "auth.mfa.success" => Some(AuditEventKind::AuthMfaSuccess),
        "auth.mfa.failure" => Some(AuditEventKind::AuthMfaFailure),
        "auth.mfa.lockout" => Some(AuditEventKind::AuthMfaLockout),
        "auth.password.changed_self" => Some(AuditEventKind::AuthPasswordChangedSelf),
        "auth.password.reset_requested" => Some(AuditEventKind::AuthPasswordResetRequested),
        "auth.password.reset_email_sent" => Some(AuditEventKind::AuthPasswordResetEmailSent),
        "auth.password.reset_email_failed" => Some(AuditEventKind::AuthPasswordResetEmailFailed),
        "auth.password.reset_throttled" => Some(AuditEventKind::AuthPasswordResetThrottled),
        "auth.password.reset_completed" => Some(AuditEventKind::AuthPasswordResetCompleted),
        "auth.email.verification_requested" => Some(AuditEventKind::AuthEmailVerificationRequested),
        "auth.email.verification_email_sent" => {
            Some(AuditEventKind::AuthEmailVerificationEmailSent)
        }
        "auth.email.verification_email_failed" => {
            Some(AuditEventKind::AuthEmailVerificationEmailFailed)
        }
        "auth.email.verified" => Some(AuditEventKind::AuthEmailVerified),
        "auth.email.change_requested" => Some(AuditEventKind::AuthEmailChangeRequested),
        "auth.email.change_email_sent" => Some(AuditEventKind::AuthEmailChangeEmailSent),
        "auth.email.change_email_failed" => Some(AuditEventKind::AuthEmailChangeEmailFailed),
        "auth.email.change_notice_sent" => Some(AuditEventKind::AuthEmailChangeNoticeSent),
        "auth.email.change_notice_failed" => Some(AuditEventKind::AuthEmailChangeNoticeFailed),
        "auth.email.changed" => Some(AuditEventKind::AuthEmailChanged),
        "auth.email.change_cancelled" => Some(AuditEventKind::AuthEmailChangeCancelled),
        "auth.refresh.rotated" => Some(AuditEventKind::RefreshRotated),
        "auth.refresh.theft_detected" => Some(AuditEventKind::RefreshTheftDetected),
        "auth.session.revoked" => Some(AuditEventKind::AuthSessionRevoked),
        "auth.sessions.revoked" => Some(AuditEventKind::AuthSessionsRevoked),
        "auth.consent.granted" => Some(AuditEventKind::AuthConsentGranted),
        "auth.consent.revoked" => Some(AuditEventKind::AuthConsentRevoked),
        "auth.mfa.factor_added" => Some(AuditEventKind::AuthMfaFactorAdded),
        "auth.mfa.factor_removed" => Some(AuditEventKind::AuthMfaFactorRemoved),
        "auth.mfa.factor_renamed" => Some(AuditEventKind::AuthMfaFactorRenamed),
        "auth.step_up.success" => Some(AuditEventKind::AuthStepUpSuccess),
        "auth.step_up.failure" => Some(AuditEventKind::AuthStepUpFailure),
        "auth.step_up.session_revoked" => Some(AuditEventKind::AuthStepUpSessionRevoked),
        "auth.step_up.federated_refused" => Some(AuditEventKind::AuthStepUpFederatedRefused),
        "auth.federation.signin.success" => Some(AuditEventKind::AuthFederationSigninSuccess),
        "auth.federation.provisioned" => Some(AuditEventKind::AuthFederationProvisioned),
        "auth.federation.mfa_required" => Some(AuditEventKind::AuthFederationMfaRequired),
        "auth.federation.mfa_success" => Some(AuditEventKind::AuthFederationMfaSuccess),
        "auth.federation.mfa_rejected" => Some(AuditEventKind::AuthFederationMfaRejected),
        "auth.federation.mfa_exhausted" => Some(AuditEventKind::AuthFederationMfaExhausted),
        "auth.federation.mfa_invalidated" => Some(AuditEventKind::AuthFederationMfaInvalidated),
        "auth.federation.signin.denied" => Some(AuditEventKind::AuthFederationSigninDenied),
        "auth.federation.signin.upstream_failure" => {
            Some(AuditEventKind::AuthFederationSigninUpstreamFailure)
        }
        "auth.federation.takeover_blocked" => Some(AuditEventKind::AuthFederationTakeoverBlocked),
        "auth.federation.link_required" => Some(AuditEventKind::AuthFederationLinkRequired),
        "auth.smtp_config.changed" => Some(AuditEventKind::AuthSmtpConfigChanged),
        "auth.tokens.ended_at_upgrade" => Some(AuditEventKind::AuthTokensEndedAtUpgrade),
        "user.create" => Some(AuditEventKind::UserCreate),
        "user.disable" => Some(AuditEventKind::UserDisable),
        "user.enable" => Some(AuditEventKind::UserEnable),
        "user.delete" => Some(AuditEventKind::UserDelete),
        "user.role_change" => Some(AuditEventKind::UserRoleChange),
        "user.display_name_change" => Some(AuditEventKind::UserDisplayNameChange),
        "user.language_change" => Some(AuditEventKind::UserLanguageChange),
        "user.username_change" => Some(AuditEventKind::UserUsernameChange),
        "user.username_release" => Some(AuditEventKind::UserUsernameRelease),
        "user.email_change_requested" => Some(AuditEventKind::UserEmailChangeRequested),
        "user.email_change_cancelled" => Some(AuditEventKind::UserEmailChangeCancelled),
        "user.recovery_link.issued" => Some(AuditEventKind::UserRecoveryLinkIssued),
        "mfa.admin_reset" => Some(AuditEventKind::MfaAdminReset),
        "admin.user.unlock" => Some(AuditEventKind::AdminUserUnlock),
        "client.create" => Some(AuditEventKind::ClientCreate),
        "client.update" => Some(AuditEventKind::ClientUpdateBasic),
        "client.update_form" => Some(AuditEventKind::ClientUpdateForm),
        "client.disable" => Some(AuditEventKind::ClientDisable),
        "client.enable" => Some(AuditEventKind::ClientEnable),
        "client.delete" => Some(AuditEventKind::ClientDelete),
        "client.rotate_secret" => Some(AuditEventKind::ClientRotateSecret),
        "client.dev_secret_set" => Some(AuditEventKind::ClientDevSecretSet),
        "client.app_identity_changed" => Some(AuditEventKind::ClientAppIdentityChanged),
        "client.scope_list.made_explicit" => Some(AuditEventKind::ClientScopeListMadeExplicit),
        "client.dynamic_register" => Some(AuditEventKind::ClientDynamicRegister),
        "client.registration_token.created" => Some(AuditEventKind::ClientRegistrationTokenCreated),
        "client.registration_token.revoked" => Some(AuditEventKind::ClientRegistrationTokenRevoked),
        "signing_key.rotate" => Some(AuditEventKind::SigningKeyRotate),
        "signing_key.delete" => Some(AuditEventKind::SigningKeyDelete),
        "admin.master_key.resealed" => Some(AuditEventKind::AdminMasterKeyResealed),
        "admin.master_key.rotated" => Some(AuditEventKind::AdminMasterKeyRotated),
        "admin.master_key.backup_removed" => Some(AuditEventKind::AdminMasterKeyBackupRemoved),
        "admin.master_key.backup_renewed" => Some(AuditEventKind::AdminMasterKeyBackupRenewed),
        "admin.setup.completed" => Some(AuditEventKind::AdminSetupCompleted),
        "settings.pending_change.created" => Some(AuditEventKind::SettingsPendingChangeCreated),
        "settings.pending_change.applied" => Some(AuditEventKind::SettingsPendingChangeApplied),
        "settings.pending_change.cancelled" => Some(AuditEventKind::SettingsPendingChangeCancelled),
        "settings.pending_change.binding_failed" => {
            Some(AuditEventKind::SettingsPendingChangeBindingFailed)
        }
        "settings.default_language.changed" => Some(AuditEventKind::SettingsDefaultLanguageChanged),
        "settings.hibp_mode.changed" => Some(AuditEventKind::SettingsHibpModeChanged),
        "settings.idle_timeout.changed" => Some(AuditEventKind::SettingsIdleTimeoutChanged),
        "settings.max_sessions.changed" => Some(AuditEventKind::SettingsMaxSessionsChanged),
        "settings.metrics_token.rotated" => Some(AuditEventKind::SettingsMetricsTokenRotated),
        "settings.password_min_len.changed" => Some(AuditEventKind::SettingsPasswordMinLenChanged),
        "federation.provider.created" => Some(AuditEventKind::FederationProviderCreate),
        "federation.provider.policy_updated" => {
            Some(AuditEventKind::FederationProviderPolicyUpdated)
        }
        "federation.provider.removed_from_configuration" => {
            Some(AuditEventKind::FederationProviderRemovedFromConfiguration)
        }
        "federation.provider.display_name_changed" => {
            Some(AuditEventKind::FederationProviderDisplayNameChanged)
        }
        "federation.provider.enabled" => Some(AuditEventKind::FederationProviderEnabled),
        "federation.provider.disabled" => Some(AuditEventKind::FederationProviderDisabled),
        "federation.provider.deleted" => Some(AuditEventKind::FederationProviderDeleted),
        "federation.link.deleted" => Some(AuditEventKind::FederationLinkDeleted),
        "audit.chain.verification_failed" => Some(AuditEventKind::AuditChainVerificationFailed),
        "oauth2.exchange_code.user_revoked" => Some(AuditEventKind::Oauth2ExchangeCodeUserRevoked),
        "token.introspect" => Some(AuditEventKind::TokenIntrospect),
        "token.revoke" => Some(AuditEventKind::TokenRevoke),
        _ => None,
    }
}

/// D1: "every *retired* event listed in `audit-events.md`" also has a
/// declared meaning, read from this second, closed list rather than
/// [`meaning_of`] — a retired name owns no [`AuditEventKind`] variant,
/// since nothing writes it anymore. Upgraded installations still hold
/// these rows.
pub fn retired_event_meaning(name: &str) -> Option<EventMeaning> {
    match name {
        "user.create_warned_hibp" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "user.reset_password" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "mfa.disable" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "webauthn.credential.delete" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "setup.create_initial_admin" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "federation.provider.allowed_origins_changed" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Provider,
        }),
        "auth.sessions.bulk_revoke_self" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account,
        }),
        "settings.first_run.opened" => Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::None,
        }),
        _ => None,
    }
}

/// D1's one lookup from a recorded action name to its meaning, covering
/// both the currently-written events and the closed retired list. `None`
/// for a name in neither: shown as its code alone, per D1.
pub fn event_meaning(name: &str) -> Option<EventMeaning> {
    kind_for_name(name)
        .map(meaning_of)
        .or_else(|| retired_event_meaning(name))
}

/// RFC 104 D5, fix round 1 item 2: whether a row's own `target` may be
/// looked up as the name of the thing it names at all — never true for a
/// typed-text `auth.login.failure` row (`TargetKind::AccountOrTyped`
/// without a `count=` note attribute proving the matched-account shape).
///
/// **The one place this decision is made.** A lookup (batched by target
/// text, one query per page) and the per-row rendering that applies its
/// result must call this *same* function — a lookup keyed by text alone
/// would otherwise lend a genuine row's name to a different row that
/// merely shares that text, which is exactly evidence item 5's fault.
pub fn target_is_nameable(action: &str, note: Option<&str>) -> bool {
    match event_meaning(action) {
        Some(meaning) => match meaning.target {
            TargetKind::Account | TargetKind::App | TargetKind::Provider => true,
            TargetKind::AccountOrTyped => note.and_then(|n| note_field(n, "count")).is_some(),
            TargetKind::SigningKey | TargetKind::Other | TargetKind::None => false,
        },
        None => false,
    }
}

/// The registry entry for one [`AuditEventKind`]. `descriptor()` on a
/// command's event type maps every variant to exactly one of these by
/// exhaustive match — see [`CommandSpec::descriptor`].
#[derive(Debug, Clone, Copy)]
pub struct EventDescriptor {
    pub kind: AuditEventKind,
    pub name: &'static str,
    pub class: AuditClass,
    pub actor: ActorRequirement,
    pub target: TargetRequirement,
    pub attributes: &'static [AttributeSpec],
}

/// The registry entry for a [`crate::repos::audit::emit_must_attempt`]
/// emission — RFC 094 `:292-298`'s Class-B mechanism, RFC 096-B1 stage 6b.
///
/// **Not an `EventDescriptor`, deliberately — this is the design decision
/// stage 6b's dispatch asked to have named.** `declare_write_command!`'s
/// sealed shape (a zero-sized `CommandSpec` marker plus a closed event
/// enum) is built around [`Database::class_a`]'s own transaction: the
/// descriptor exists to tell the Class-A runner what to append *inside*
/// the mutation's own transaction, and sealing it matters because a
/// forged command type must not be able to claim atomicity it never ran
/// under. A Class-B emission runs *outside* any mutation's transaction —
/// it has no `WriteTx`, no `ClassATx`, nothing for a command marker to
/// prove membership in. Forcing it through `declare_write_command!` would
/// mean inventing a zero-sized command struct, a closed event enum, and a
/// context that no transaction ever consumes — ceremony with nothing
/// underneath it. A plain `&'static` struct, with no `class` field at all
/// (the type itself is the class), says exactly as much as is true and no
/// more. The cost of this choice: `MustAttemptDescriptor` and
/// `EventDescriptor` are two separate types a reader must learn, rather
/// than one type with a field that happens to vary — accepted because the
/// alternative (one type, two meanings) is exactly what made the old
/// runtime-tested invariant necessary in the first place (see
/// [`AuditClass`]'s own doc comment).
#[derive(Debug, Clone, Copy)]
pub struct MustAttemptDescriptor {
    pub kind: AuditEventKind,
    pub name: &'static str,
    pub actor: ActorRequirement,
    pub target: TargetRequirement,
    pub attributes: &'static [AttributeSpec],
}

/// Render a descriptor table as the markdown reference RFC 094 Stage 1
/// item 4 asks for ("generate or mechanically verify audit reference
/// documentation"). Deterministic: same input, same output, byte for byte
/// — a doc-drift check just re-renders and diffs.
///
/// Not yet wired to a tracked `docs/` file. Doing that now, against a
/// 5-command proving slice, would publish a reference document that reads
/// as authoritative while covering roughly 5% of the eventual registry —
/// exactly the kind of overclaim this RFC exists to prevent elsewhere. The
/// generator is proven here (`registry::tests::generated_reference_is_a_
/// well_formed_table`, plus `commands::tests`); wiring it to a real
/// `docs/` file is conversion-wave work, once there's a registry worth
/// documenting.
pub fn generate_reference_markdown(descriptors: &[&EventDescriptor]) -> String {
    let mut out = String::from("| Event | Class | Actor | Target | Attributes |\n");
    out.push_str("|---|---|---|---|---|\n");
    for d in descriptors {
        let class = match d.class {
            AuditClass::Atomic => "Atomic",
        };
        let actor = match d.actor {
            ActorRequirement::Required => "required",
            ActorRequirement::Optional => "optional",
            ActorRequirement::None => "none",
        };
        let target = match d.target {
            TargetRequirement::Required => "required",
            TargetRequirement::Optional => "optional",
            TargetRequirement::None => "none",
        };
        let attrs = if d.attributes.is_empty() {
            "—".to_string()
        } else {
            d.attributes
                .iter()
                .map(|a| format!("`{}` — {}", a.name, a.description))
                .collect::<Vec<_>>()
                .join("; ")
        };
        out.push_str(&format!(
            "| `{}` | {class} | {actor} | {target} | {attrs} |\n",
            d.name
        ));
    }
    out
}

/// Outcome recorded for an event. Narrow on purpose (mirrors
/// `events::Outcome`, redefined here rather than shared — this registry
/// does not depend on `sui-id-core`, and `Outcome` is small enough that
/// duplicating it costs less than an upward dependency would).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditResult {
    Ok,
    /// RFC 104 D2/D4: sui-id did not allow it. Added alongside `Ok` and
    /// `Failure` so an *always Refused* command's `result()` can say so
    /// directly, rather than `Ok` meaning "the record was made" the way
    /// it did before `0.102.0` (D2's own example: "A wrong password... a
    /// lockout read `ok`, in green").
    Denied,
    Failure,
}

impl AuditResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Failure => "failure",
        }
    }
}

/// A resolved, bounded set of attribute values for one event. Built only
/// through [`AuditAttributes::builder`]; every value is a plain `String`,
/// produced from a closed set of source types via the sealed
/// [`AttributeValue`] trait — nothing outside this crate can widen that
/// set, so a secret wrapper type (or any other third-party type) cannot
/// become an attribute regardless of what `From`/`Into` impls that type's
/// own crate happens to carry (proved by a compile-fail fixture, not this
/// comment — see `tests/compile_fail/`).
#[derive(Debug, Clone, Default)]
pub struct AuditAttributes {
    entries: Vec<(&'static str, String)>,
}

/// The closed set of types that may become an audit attribute value.
/// Sealed via [`sealed::Sealed`]: only this module can add an implementor.
///
/// This used to be `impl Into<String>`, which defined the accepted set as
/// "whatever implements `Into<String>` in scope" — a set owned by other
/// crates, not this one. That meant the guarantee "secrets cannot become
/// attributes" rested on `secrecy` continuing not to implement
/// `Into<String>`, and enabling unrelated Cargo features could silently
/// widen what the API accepted (observed: `url::Url` gained a path into
/// `Into<String>` under `--all-features`, changing the compile-fail
/// fixture's diagnostic without any change to this crate). Sealing closes
/// the set to types this crate has explicitly reviewed and added.
pub trait AttributeValue: sealed::Sealed {
    fn into_attribute(self) -> String;
}

impl sealed::Sealed for String {}
impl AttributeValue for String {
    fn into_attribute(self) -> String {
        self
    }
}

impl sealed::Sealed for &str {}
impl AttributeValue for &str {
    fn into_attribute(self) -> String {
        self.to_string()
    }
}

/// Maximum attribute entries per event and maximum bytes per value. Small,
/// deliberately: this is a typed audit record, not a debug dump.
const MAX_ATTRIBUTES: usize = 16;
pub(crate) const MAX_ATTRIBUTE_VALUE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditBuildError {
    #[error("attribute {0:?} exceeds the {MAX_ATTRIBUTE_VALUE_BYTES}-byte bound")]
    AttributeTooLong(&'static str),
    #[error("event carries more than {MAX_ATTRIBUTES} attributes")]
    TooManyAttributes,
    #[error("attribute {0:?} declared more than once")]
    DuplicateAttribute(&'static str),
    #[error("required attribute {0:?} is missing")]
    MissingRequiredAttribute(&'static str),
}

pub struct AuditAttributesBuilder {
    entries: Vec<(&'static str, String)>,
    error: Option<AuditBuildError>,
}

impl AuditAttributes {
    pub fn builder() -> AuditAttributesBuilder {
        AuditAttributesBuilder {
            entries: Vec::new(),
            error: None,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> + '_ {
        self.entries.iter().map(|(k, v)| (*k, v.as_str()))
    }
}

impl AuditAttributesBuilder {
    /// Add one attribute. `value` must be one of the closed
    /// [`AttributeValue`] implementors — secret wrapper types (and any
    /// other type this crate has not explicitly admitted) are rejected at
    /// compile time, not by a runtime check.
    pub fn attribute(mut self, name: &'static str, value: impl AttributeValue) -> Self {
        if self.error.is_some() {
            return self;
        }
        if self.entries.iter().any(|(k, _)| *k == name) {
            self.error = Some(AuditBuildError::DuplicateAttribute(name));
            return self;
        }
        if self.entries.len() >= MAX_ATTRIBUTES {
            self.error = Some(AuditBuildError::TooManyAttributes);
            return self;
        }
        let value = value.into_attribute();
        if value.len() > MAX_ATTRIBUTE_VALUE_BYTES {
            self.error = Some(AuditBuildError::AttributeTooLong(name));
            return self;
        }
        self.entries.push((name, value));
        self
    }

    pub fn build(self) -> Result<AuditAttributes, AuditBuildError> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(AuditAttributes {
                entries: self.entries,
            }),
        }
    }
}

// ── The audit note: encoding (RFC 105) ────────────────────────────────────
//
// An event's `note` is its attributes as `key=value` pairs joined by single
// ASCII spaces, in the descriptor's order. **Values are percent-encoded**, so
// a value can never introduce a pair boundary:
//
//   * every `%`, every `=`, and every character that is whitespace (the ASCII
//     space and tab, and every Unicode space, line and paragraph separator) or a
//     control character is written as `%XX` per UTF-8 byte, uppercase hex;
//   * every other character, including all non-ASCII text, is written as is.
//
// Keys are `&'static str` from the descriptors and are never encoded.
//
// Why percent-encoding, not quoting: a quoted value keeps the forged text
// *inside* the note verbatim, so `LIKE '%step_up=fresh%'` still matches a reason
// that imitates the field, which is the false positive the operator guide had to
// warn about. Here the imitation cannot contain `step_up=` at all (the `=` is
// `%3D`, the space `%20`), so substring queries are sound and no reader has to
// know a "last one wins" rule. The price is that a value with spaces reads as
// `caller%20verified` on the audit page; the audit page shows the stored form
// exactly, on purpose, so that what an operator sees is what was recorded.
//
// The encoding is reversible: [`decode_note_value`] is its exact inverse, and
// [`parse_note`] / [`note_field`] are the readers. Rows written **before**
// RFC 105 carry the old, unescaped form; they are not rewritten (RFC 098 rule
// 4), and for them `note_field` keeps the old convention of taking the *last*
// occurrence of a key, which is the recorded one because every command wrote
// its free text before its fixed fields.

/// Encode one attribute value for a note. See the section comment above.
pub fn encode_note_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c == '%' || c == '=' || c.is_whitespace() || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The exact inverse of [`encode_note_value`]. Lenient by design: a `%` that is
/// not followed by two hex digits is kept literally, and invalid UTF-8 produced
/// by decoding is replaced, so that a **historical** value (written before the
/// encoding existed, and free to contain a bare `%`) is still readable.
pub fn decode_note_value(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Render `attributes` as a note (`None` when there are none). The **only**
/// place a note is assembled from attributes.
pub fn render_note(attributes: &AuditAttributes) -> Option<String> {
    if attributes.entries.is_empty() {
        return None;
    }
    Some(
        attributes
            .iter()
            .map(|(k, v)| format!("{k}={}", encode_note_value(v)))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Every `key=value` pair in a note, in order, values decoded. A token with no
/// `=` (possible only in a historical row) is skipped. For a row written before
/// RFC 105 a forged pair inside a free-text value *is* returned as a pair; use
/// [`note_field`] to read one key from such a row.
pub fn parse_note(note: &str) -> Vec<(String, String)> {
    note.split(' ')
        .filter_map(|tok| tok.split_once('='))
        .map(|(k, v)| (k.to_owned(), decode_note_value(v)))
        .collect()
}

/// The value of `key` in a note, decoded: the **last** occurrence, which is the
/// recorded one in every row ever written. In a current row a key occurs at most
/// once, because a value cannot contain a pair; in a historical row a forged
/// pair can only precede the real one, since every command wrote free text
/// first.
pub fn note_field(note: &str, key: &str) -> Option<String> {
    parse_note(note)
        .into_iter()
        .rev()
        .find_map(|(k, v)| (k == key).then_some(v))
}

/// A resolved audit target — the thing the event is about. A thin
/// newtype rather than a bare `String` so a command's event `target()`
/// cannot be confused with an attribute value at a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTarget(pub String);

// ── Command / event sealing ─────────────────────────────────────────────

/// A Class-A command. Sealed: the only implementors are the types
/// [`declare_write_command!`] generates. `Send + Sync` because every real
/// implementor is a zero-sized marker struct (trivially both) and
/// [`AuthorizedCommandContext`] must cross the `with_tx` thread boundary.
pub trait CommandSpec: sealed::Sealed + Sized + Send + Sync + 'static {
    /// This command's closed event-result enum.
    type Event: SealedCommandEvent<Self>;

    /// Stable command identifier, matching `command-inventory.md` /
    /// `contracts/write-commands.toml` (e.g. `"K01"`).
    const ID: &'static str;

    /// Map an event variant to its registry descriptor. Implementations
    /// are an exhaustive match generated by [`declare_write_command!`];
    /// adding a variant without extending the match is a compile error.
    fn descriptor(event: &Self::Event) -> &'static EventDescriptor;
}

/// A command's closed event-result type. Sealed to `C`: an event type for
/// one command cannot satisfy another command's [`CommandSpec::Event`]
/// bound (a compile-fail fixture proves the attempt fails).
pub trait SealedCommandEvent<C: CommandSpec>: sealed::Sealed {
    fn target(&self) -> Option<AuditTarget>;
    fn result(&self) -> AuditResult;
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError>;
}

/// Marker: a sealed CLI/system authority adapter
/// ([`AuthorizedCommandContext::for_system_actor`]) may construct a
/// context for this command. RFC 094 §"Class-A transaction seam":
/// `AuthorizedCommandContext<C>` is created "only by consuming a
/// successful authorization decision for command type `C`, or by a sealed
/// CLI/system authority adapter for commands whose descriptor permits
/// that principal."
///
/// Sealed transitively, not via its own [`sealed::Sealed`] bound: to
/// implement this trait a type must first implement [`CommandSpec`],
/// which requires `sealed::Sealed`, `pub(crate)` to this crate — so only
/// [`declare_write_command!`]'s `system_principal: permitted;` clause can
/// produce an implementor.
///
/// A command declared `system_principal: forbidden;` does not implement
/// this trait, so `for_system_actor::<ThatCommand>()` fails to compile —
/// proved by `tests/compile_fail/system_principal_forbidden_cannot_use_
/// system_actor.rs`, matching the RFC's own compile-negative fixture list
/// ("invoke a system-principal adapter for a user-only command").
pub trait SystemPrincipalPermitted: CommandSpec {}

/// Marker: command `C` was declared `actor: self_service;` — "an account
/// acting on itself" (RFC 155 D2) — and so unlocks
/// [`AuthorizedCommandContext::for_actor_on`], the only constructor that
/// can ever make `class_a_body` exempt that command's console
/// factor/role check (and then only for the one call whose `subject`
/// equals its `actor`, never unconditionally). The default is the
/// check: a command never declared `self_service` cannot implement this
/// trait, so `for_actor_on::<ThatCommand>()` fails to compile, the same
/// way `for_system_actor` fails to compile for a command declared
/// `system_principal: forbidden;`.
///
/// Sealed transitively, the same way as [`SystemPrincipalPermitted`].
pub trait SelfServiceCommand: CommandSpec {}

// ── Authorization context ───────────────────────────────────────────────

/// Proof that command `C` was authorized. Private fields, no public
/// constructor — the only ways to obtain one are
/// [`AuthorizedCommandContext::for_system_actor`] (gated to commands
/// implementing [`SystemPrincipalPermitted`]) or
/// [`AuthorizedCommandContext::for_authorized_actor`] (RFC 094's other
/// path: "consuming a successful authorization decision for command type
/// `C`" — the two constructors together are what the RFC's line 257-259
/// describes as the only two ways in).
pub struct AuthorizedCommandContext<C: CommandSpec> {
    actor: Option<sui_id_shared::ids::UserId>,
    request_id: Option<String>,
    /// RFC 155 D2/R2: who the actor claims to be acting on. `None` for
    /// [`Self::for_authorized_actor`] and [`Self::for_system_actor`];
    /// `Some(subject)` only for [`Self::for_actor_on`], which exists only
    /// for `C: SelfServiceCommand`. `class_a_body` exempts the console
    /// factor/role check exactly when `subject == actor`, so the
    /// exemption is store-computed per call, not caller-asserted: an
    /// administrator using a self-service-declared command (U11, U45) on
    /// *someone else* still gets `subject != actor` and is checked.
    subject: Option<sui_id_shared::ids::UserId>,
    _command: PhantomData<C>,
}

impl<C: CommandSpec> AuthorizedCommandContext<C> {
    pub fn actor(&self) -> Option<sui_id_shared::ids::UserId> {
        self.actor
    }

    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    /// RFC 155 D2/R2: see [`Self::for_actor_on`].
    pub(crate) fn subject(&self) -> Option<sui_id_shared::ids::UserId> {
        self.subject
    }

    /// Construct a context from a successful authorization decision.
    /// Unlike [`for_system_actor`](Self::for_system_actor), this is not
    /// gated to specific commands — any command may be attributed to a
    /// real actor — but it structurally cannot produce `actor: None`
    /// the way `for_system_actor` structurally cannot produce anything
    /// else. A command declared `system_principal: forbidden;` (its
    /// descriptor's actor requirement is `Required`) therefore has
    /// exactly one usable constructor, and that constructor cannot omit
    /// the actor: "a descriptor declaring `Required` must make an absent
    /// actor a failure" holds by construction, not by a runtime check.
    ///
    /// `actor` is a bare `UserId`, not a capability type like
    /// `sui-id-core`'s `AdminActor` — `sui-id-store` cannot depend on
    /// `sui-id-core` (the dependency graph runs the other way; this is
    /// the same constraint that put this whole registry here rather
    /// than alongside the legacy audit layer). **Callers are
    /// responsible for supplying a `UserId` that genuinely comes from a
    /// verified authorization decision** — the same caller-discipline
    /// contract `sui-id-core`'s own `Actor::from_session` already
    /// relies on for the equivalent boundary one layer up (it is
    /// `pub(crate)`-documented as trusting its caller to have verified a
    /// non-expired session; this constructor is `pub`-documented the
    /// same way, one layer further from where the verification happens).
    pub fn for_authorized_actor(
        actor: sui_id_shared::ids::UserId,
        request_id: Option<String>,
    ) -> Self {
        Self {
            actor: Some(actor),
            request_id,
            subject: None,
            _command: PhantomData,
        }
    }
}

impl<C: SystemPrincipalPermitted> AuthorizedCommandContext<C> {
    /// Construct a context for a sealed system/CLI actor. Only callable
    /// for a command whose declaration says `system_principal: permitted;`
    /// — `C: SystemPrincipalPermitted` is a compile-time bound, not a
    /// runtime check, so calling this for a `forbidden` command is a
    /// compile error naming the missing bound, not a panic or an `Err`.
    pub fn for_system_actor(request_id: Option<String>) -> Self {
        Self {
            actor: None,
            request_id,
            subject: None,
            _command: PhantomData,
        }
    }
}

impl<C: SelfServiceCommand> AuthorizedCommandContext<C> {
    /// Construct a context for a command declared `actor: self_service;`,
    /// recording who `actor` claims to be acting *on* (RFC 155 D2/R2).
    /// `class_a_body` exempts the console factor/role check exactly when
    /// `subject == actor` — an account acting on itself. A self-service
    /// command used by an administrator on a *different* account (U11,
    /// U45) passes that account's id as `subject`, not the
    /// administrator's, so `subject != actor` and the check still runs.
    ///
    /// Only callable for `C: SelfServiceCommand` — the same compile-time
    /// gate [`AuthorizedCommandContext::for_system_actor`] uses for
    /// `SystemPrincipalPermitted`, so a command never declared
    /// `self_service` structurally cannot be constructed this way, no
    /// matter what `subject` a caller might otherwise have been tempted
    /// to assert.
    pub fn for_actor_on(
        actor: sui_id_shared::ids::UserId,
        subject: sui_id_shared::ids::UserId,
        request_id: Option<String>,
    ) -> Self {
        Self {
            actor: Some(actor),
            request_id,
            subject: Some(subject),
            _command: PhantomData,
        }
    }
}

// ── Audited<T> ───────────────────────────────────────────────────────────

/// Proof that an audit record was appended and committed. Constructible
/// only inside [`Database::class_a`], after commit — never by an append
/// call alone.
pub struct AuditReceipt {
    _private: (),
}

/// A successful Class-A result paired with its receipt.
pub struct Audited<T> {
    value: T,
    #[allow(dead_code)]
    receipt: AuditReceipt,
}

impl<T> Audited<T> {
    pub fn into_inner(self) -> T {
        self.value
    }

    pub fn value(&self) -> &T {
        &self.value
    }
}

// ── ClassATx and the runner ─────────────────────────────────────────────

/// The Class-A transaction context. Wraps the sealed [`WriteTx`] plus the
/// command's authorization context; this is what [`Database::class_a`]'s
/// closure receives.
pub struct ClassATx<'tx, C: CommandSpec> {
    write: WriteTx<'tx, AtomicAudit>,
    context: &'tx AuthorizedCommandContext<C>,
}

impl<'tx, C: CommandSpec> ClassATx<'tx, C> {
    /// The raw transaction, for repository `*_within_tx` functions.
    /// `pub(crate)`, same reasoning as [`WriteTx::tx`].
    pub(crate) fn tx(&self) -> &'tx crate::sql::Transaction<'tx> {
        self.write.tx()
    }

    pub fn context(&self) -> &AuthorizedCommandContext<C> {
        self.context
    }
}

impl Database {
    /// The Class-A runner. Implements RFC 094's non-negotiable sequence:
    /// open one immediate write transaction; run `build` (which mutates via
    /// `*_within_tx` functions using the private capability and returns the
    /// typed event); append and hash the event in the same transaction;
    /// commit; only then construct `Audited<T>`.
    ///
    /// **Stage 2 items 1-3 (receipt privacy/post-commit ordering, failure
    /// injection points, the atomic-rollback proof).** `Audited`/
    /// `AuditReceipt` privacy was already established in Stage 1; the
    /// post-commit ordering was already correct by construction (there is
    /// exactly one construction site in this file, reached only from
    /// `with_tx`'s `Ok` arm below) but was unverified against anything
    /// other than the happy path.
    ///
    /// Building the verification (Stage 2 item 2's injected failure
    /// points) found a real defect in this function as it stood before
    /// this change: on a domain error (`build` failing, event-attribute
    /// build failing), the closure returned `Ok(Err(e))` — a
    /// `StoreResult::Ok` as far as `with_tx`/`with_tx_erased` are
    /// concerned, wrapping a domain `Err` only *inside* that `Ok`. Neither
    /// `?` nor anything else in the commit path inspects what's inside an
    /// `Ok`, so `tx.commit()` ran regardless, persisting whatever the
    /// mutation had already done before `build` (or the event/attribute
    /// step) failed. The existing rollback test for U01 didn't catch
    /// this: it uses a duplicate-primary-key conflict, which fails at the
    /// SQL statement level under SQLite's default `ABORT` conflict
    /// resolution — the one failed statement writes nothing, so "nothing
    /// new persisted" held despite the commit still running, for a
    /// reason unrelated to `class_a` actually rolling back anything.
    ///
    /// Fixed by making the closure return `StoreResult<T>` — a genuine
    /// outer `Err` on every failure path, so `with_tx`'s own `?` rolls
    /// back for real — and carrying the original `E` back through a
    /// stashed side-channel rather than re-deriving one from the generic
    /// `StoreError` used to force the rollback.
    pub async fn class_a<C, T, E, F>(
        &self,
        context: AuthorizedCommandContext<C>,
        build: F,
    ) -> Result<Audited<T>, E>
    where
        C: CommandSpec,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E> + Send + 'static,
    {
        self.class_a_in(TxMode::Deferred, context, build).await
    }

    /// RFC 096-B2 S4: identical to [`Self::class_a`] in every respect
    /// except that the transaction opens `BEGIN IMMEDIATE`
    /// (`Database::with_tx_immediate`, not `with_tx`) -- one shared
    /// runner, [`Self::class_a_in`], with the mode as its only difference.
    /// (S4 first wrote it as a byte-for-byte copy; the review merged them,
    /// since the runner holds the commit-on-domain-error fix and two copies
    /// of it can drift.) C17
    /// enable is the one caller: RFC 096 `:440`'s `guard_at` must be read
    /// only after the write lock is actually held, which `DEFERRED`
    /// (`class_a`'s own default) does not guarantee -- a deferred
    /// transaction's first statement decides whether it reads or writes,
    /// and SQLite does not take the lock until then.
    pub async fn class_a_immediate<C, T, E, F>(
        &self,
        context: AuthorizedCommandContext<C>,
        build: F,
    ) -> Result<Audited<T>, E>
    where
        C: CommandSpec,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E> + Send + 'static,
    {
        self.class_a_in(TxMode::Immediate, context, build).await
    }

    /// The one Class-A runner. Every comment below is the history of a bug
    /// found here; it exists once so that fixing one copy can never leave
    /// another behind.
    async fn class_a_in<C, T, E, F>(
        &self,
        mode: TxMode,
        context: AuthorizedCommandContext<C>,
        build: F,
    ) -> Result<Audited<T>, E>
    where
        C: CommandSpec,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E> + Send + 'static,
    {
        let context = std::sync::Arc::new(context);
        let context_for_closure = context.clone();
        // RFC 094 Stage 2 item 2: test-only failure points bracketing
        // `append_within_tx`. `#[cfg(test)]`-gated end to end — zero cost
        // and zero behavior change in a normal build (see
        // `backend::FaultInjector`'s doc comment).
        #[cfg(test)]
        let fault_injector = self.fault_injector();

        // A domain error (`E`) can't cross `with_tx`'s `StoreResult<R>`
        // boundary directly — this closure used to return `Ok(Err(e))` on
        // a domain failure, which is a `StoreResult::Ok` as far as
        // `with_tx`/`with_tx_erased` are concerned, so `?` never fired and
        // `tx.commit()` ran regardless of `e`. Fixed here (RFC 094 Stage 2
        // items 2-3, found by the injected-failure tests these items
        // asked for): stash the real `E` and return a genuine
        // `StoreResult::Err` instead, so `with_tx`'s own `?` rolls back,
        // then recover the stashed `E` below rather than re-deriving one
        // from the generic `StoreError` that forced the rollback.
        let domain_error: std::sync::Arc<std::sync::Mutex<Option<E>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let domain_error_for_closure = domain_error.clone();

        // The event type is computed and consumed entirely inside the
        // closure (it feeds `append_within_tx` here, not the caller), so it
        // never has to cross the `with_tx` boundary and never needs `Send`.
        //
        // The body itself is factored into `class_a_body` below — RFC 152
        // Q6a's migration step calls that same function synchronously, on
        // a transaction it is given rather than one this runner opens. One
        // copy, never two: see `class_a_body`'s own doc comment.
        let work = move |tx: &crate::sql::Transaction<'_>| -> StoreResult<T> {
            class_a_body(
                tx,
                &context_for_closure,
                build,
                &domain_error_for_closure,
                #[cfg(test)]
                Some(&fault_injector),
            )
        };
        let result = match mode {
            TxMode::Deferred => self.with_tx(work).await,
            TxMode::Immediate => self.with_tx_immediate(work).await,
        };

        match result {
            Ok(value) => Ok(Audited {
                value,
                receipt: AuditReceipt { _private: () },
            }),
            Err(store_err) => {
                #[allow(clippy::expect_used)]
                let stashed = domain_error
                    .lock()
                    .expect("domain_error mutex poisoned")
                    .take();
                Err(stashed.unwrap_or_else(|| E::from(store_err)))
            }
        }
    }
}

/// Whether `spec` must be present on this event: unconditionally
/// (`required`), or because `required_when`'s named attribute carries the
/// value it names. A spec can be neither `required` nor matched by
/// `required_when` and still be present (an ordinary optional attribute);
/// this only decides whether its *absence* rolls the transaction back.
fn attribute_is_required(spec: &AttributeSpec, present: &AuditAttributes) -> bool {
    spec.required
        || spec.required_when.is_some_and(|(other_name, other_value)| {
            present
                .iter()
                .any(|(k, v)| k == other_name && v == other_value)
        })
}

/// The Class-A audit-and-append body. Shared by [`Database::class_a_in`]
/// (async, opens its own transaction) and [`run_sealed_command_in_tx`]
/// (sync, given a transaction already open — a migration's Rust step,
/// before a [`Database`] exists to open one). One copy, never two: this is
/// the history [`Database::class_a_in`]'s own doc comment names, so a bug
/// found and fixed here can never be left behind in a near-duplicate.
///
/// `fault_injector` is only ever `Some` from [`Database::class_a_in`]
/// itself, under `#[cfg(test)]` — the migration entry has no `Database` to
/// hold one, and passes `None`.
fn class_a_body<C, T, E, F>(
    tx: &crate::sql::Transaction<'_>,
    context: &AuthorizedCommandContext<C>,
    build: F,
    domain_error: &std::sync::Mutex<Option<E>>,
    #[cfg(test)] fault_injector: Option<&crate::backend::FaultInjector>,
) -> StoreResult<T>
where
    C: CommandSpec,
    E: From<StoreError>,
    F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E>,
{
    // RFC 155 D2/R2: before `build` runs, in this same transaction --
    // not only at the door (`Actor::into_admin`/`into_read_admin`), so a
    // factor removed between the page and the commit still refuses the
    // command. A command with no actor (a system/CLI principal) skips
    // this. So does a self-service command whose `subject` (settable
    // only via `for_actor_on`, only for `C: SelfServiceCommand`) equals
    // its `actor` -- an account acting on itself. Everything else,
    // including a self-service-declared command whose administrator
    // acted on a *different* account, is checked.
    //
    // Two distinct conditions, two distinct variants (the architect's
    // interim review, 2026-12-16, H1): the role check runs first and
    // alone decides `ConsoleRoleRequired` -- a factor is meaningless on
    // an account that is no longer `Admin` at all, so there is nothing
    // to gain by also reading it. Only once the role holds do we ask
    // whether it holds a factor, which is `ConsoleFactorRequired`'s own,
    // narrower question.
    if let Some(actor_id) = context.actor()
        && context.subject() != Some(actor_id)
    {
        let role = crate::repos::users::get_role_within_tx(tx, actor_id)?;
        if role != crate::models::Role::Admin {
            return Err(StoreError::ConsoleRoleRequired);
        }
        let holds_factor = crate::repos::users::holds_second_factor_within_tx(tx, actor_id)?;
        if !holds_factor {
            return Err(StoreError::ConsoleFactorRequired);
        }
    }

    let mut class_a_tx = ClassATx {
        write: WriteTx::new(tx),
        context,
    };
    let (value, event) = match build(&mut class_a_tx) {
        Ok(pair) => pair,
        Err(e) => {
            #[allow(clippy::expect_used)]
            domain_error
                .lock()
                .expect("domain_error mutex poisoned")
                .replace(e);
            return Err(StoreError::Integrity(
                "class_a: build failed, rolling back".into(),
            ));
        }
    };
    let descriptor = C::descriptor(&event);
    let target = event.target();
    let audit_result = event.result();
    let attributes =
        match event.attributes().and_then(|a| {
            match descriptor.attributes.iter().find(|spec| {
                attribute_is_required(spec, &a) && !a.iter().any(|(k, _)| k == spec.name)
            }) {
                Some(missing) => Err(AuditBuildError::MissingRequiredAttribute(missing.name)),
                None => Ok(a),
            }
        }) {
            Ok(a) => a,
            Err(build_err) => {
                #[allow(clippy::expect_used)]
                domain_error
                    .lock()
                    .expect("domain_error mutex poisoned")
                    .replace(E::from(StoreError::Integrity(build_err.to_string())));
                return Err(StoreError::Integrity(
                    "class_a: event-attribute build failed, rolling back".into(),
                ));
            }
        };
    let row = build_audit_row(descriptor, context, target, audit_result, &attributes);
    #[cfg(test)]
    if fault_injector.is_some_and(|f| f.take_before_append()) {
        return Err(StoreError::Integrity("injected: before append".into()));
    }
    crate::repos::audit::append_within_tx(tx, &row)?;
    #[cfg(test)]
    if fault_injector.is_some_and(|f| f.take_after_append()) {
        return Err(StoreError::Integrity("injected: after append".into()));
    }
    Ok(value)
}

/// Run a `system_principal: permitted` command synchronously, on a
/// transaction the caller already holds — a migration's Rust step
/// (RFC 152 Q6a), run by `migrations::apply_migration` before its SQL, in
/// the same transaction. There is no [`Database`] at that point to open one
/// with, so this cannot go through [`Database::class_a`]; it shares that
/// runner's own body ([`class_a_body`]) instead of re-implementing it.
///
/// The step and the migration's SQL share one transaction: a failure here
/// rolls both back, the same atomicity [`Database::class_a`] gives every
/// other sealed command.
///
/// No fault-injector coverage: see
/// [`run_sealed_command_in_tx_with_fault_injector`] for the one caller
/// ([`crate::commands::change_hibp_mode`], RFC 156 D2) that has a
/// [`Database`] in scope and needs it.
pub(crate) fn run_sealed_command_in_tx<C, T, E, F>(
    tx: &crate::sql::Transaction<'_>,
    context: &AuthorizedCommandContext<C>,
    build: F,
) -> Result<Audited<T>, E>
where
    C: CommandSpec,
    E: From<StoreError>,
    F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E>,
{
    run_sealed_command_in_tx_with_fault_injector(
        tx,
        context,
        build,
        #[cfg(test)]
        None,
    )
}

/// [`run_sealed_command_in_tx`], with `#[cfg(test)]` fault-injector
/// coverage over this append — for a caller that runs inside
/// [`crate::Database::with_tx`] rather than a migration step, and so has
/// a real [`Database`] (and its [`crate::backend::FaultInjector`]) in
/// scope. RFC 156 D2: [`crate::commands::change_hibp_mode`] is the first
/// such caller — its no-op branches skip this call entirely, so only the
/// branch that actually writes is covered, same as every `class_a`
/// command's own exactly-once/rollback pair.
pub(crate) fn run_sealed_command_in_tx_with_fault_injector<C, T, E, F>(
    tx: &crate::sql::Transaction<'_>,
    context: &AuthorizedCommandContext<C>,
    build: F,
    #[cfg(test)] fault_injector: Option<&crate::backend::FaultInjector>,
) -> Result<Audited<T>, E>
where
    C: CommandSpec,
    E: From<StoreError>,
    F: FnOnce(&mut ClassATx<'_, C>) -> Result<(T, C::Event), E>,
{
    let domain_error: std::sync::Mutex<Option<E>> = std::sync::Mutex::new(None);
    let result = class_a_body(
        tx,
        context,
        build,
        &domain_error,
        #[cfg(test)]
        fault_injector,
    );
    match result {
        Ok(value) => Ok(Audited {
            value,
            receipt: AuditReceipt { _private: () },
        }),
        Err(store_err) => {
            #[allow(clippy::expect_used)]
            let stashed = domain_error
                .lock()
                .expect("domain_error mutex poisoned")
                .take();
            Err(stashed.unwrap_or_else(|| E::from(store_err)))
        }
    }
}

/// Which `BEGIN` a Class-A transaction opens with. Only C17 enable needs
/// `Immediate` (RFC 096 `:440`): its `guard_at` must be read with the write
/// lock already held.
#[derive(Clone, Copy)]
enum TxMode {
    Deferred,
    Immediate,
}

fn build_audit_row<C: CommandSpec>(
    descriptor: &EventDescriptor,
    context: &AuthorizedCommandContext<C>,
    target: Option<AuditTarget>,
    result: AuditResult,
    attributes: &AuditAttributes,
) -> crate::models::AuditLogRow {
    let note = render_note(attributes);
    crate::models::AuditLogRow {
        at: chrono::Utc::now(),
        actor: context.actor(),
        action: descriptor.name.into(),
        target: target.map(|t| t.0),
        result: recorded_outcome_value(descriptor.kind, result.as_str()),
        note,
    }
}

/// RFC 104 D3/D4, fix round 1 item 8: an *always* event's own row is
/// never consulted at display time (`OutcomeDeclaration::displayed`
/// above never reads the row for `AlwaysDone`/`AlwaysRefused`/
/// `AlwaysFailed`) -- but before this, nothing stopped the row itself
/// from being written with a *different* value than its own
/// declaration, since every writer still typed its outcome out by
/// hand. `recorded_value()` existed and had no caller: planting a
/// wrong value in several writers reached a row of an always event
/// with no test noticing, because every displaying test reads through
/// `displayed()`, never the stored column directly.
///
/// This is the one place shared by every row-building path that knows
/// a declared [`AuditEventKind`] (a sealed Class-A command's
/// [`build_audit_row`], and a `MustAttempt` emission's
/// `emit_must_attempt`) — it takes the declaration's own value for an
/// always-outcome kind and ignores the writer's, so a wrong
/// writer-given value can no longer reach the column at all, only the
/// display path that already ignored it. [`append`] and
/// [`append_within_tx`] deliberately do not call this: tests write
/// pre-existing rows through them directly, including rows shaped
/// like a retired spelling this registry no longer declares at all.
pub(crate) fn recorded_outcome_value(kind: AuditEventKind, writer_given: &str) -> String {
    match meaning_of(kind).outcome.recorded_value() {
        Some(declared) => declared.into(),
        None => writer_given.into(),
    }
}

/// Same decision as [`recorded_outcome_value`], by event name rather
/// than typed kind — `sui_id_core::events::emit` has only the name
/// (its `SecurityEvent` is not an `EventDescriptor`-bearing sealed
/// command), the same reason [`event_meaning`] itself takes a name.
/// An unregistered name (should not happen; the whole point of the
/// closed live/retired lists) passes the writer's value through
/// unchanged rather than guessing.
pub fn recorded_outcome_value_by_name(name: &str, writer_given: &str) -> String {
    match event_meaning(name).and_then(|m| m.outcome.recorded_value()) {
        Some(declared) => declared.into(),
        None => writer_given.into(),
    }
}

// ── Non-atomic runners ──────────────────────────────────────────────────
//
// Protocol/Operational/Bootstrap commands get a sealed `WriteTx<P>` but no
// path to `Audited<T>` — there is no `Database::<method>` here that
// constructs one, and `WriteTx<P>` for P != AtomicAudit has no `class_a`-
// shaped method at all. That absence *is* the proof; see
// `tests/compile_fail/protocol_cannot_construct_audited.rs`.

impl Database {
    /// Run `build` inside a transaction under the `Protocol` policy. No
    /// event, no audit row, no `Audited<T>` — Class-P commands are not the
    /// tamper-evident chain (RFC 094 Requirements).
    ///
    /// RFC 096-B1 stage 9: a domain error (`E`) can't cross `with_tx`'s
    /// `StoreResult<R>` boundary directly — this closure used to return
    /// `Ok(build(&mut write))` unconditionally, which is a
    /// `StoreResult::Ok` as far as `with_tx`/`with_tx_erased` are
    /// concerned whether `build`'s own `Result` was `Ok` or `Err`, so `?`
    /// never fired and `tx.commit()` ran regardless — found by F02's own
    /// `f02_refuses_when_the_link_has_been_removed` (a two-write Protocol
    /// command whose second write fails: the first write committed
    /// anyway). [`Database::class_a`] carries an identical comment citing
    /// the same bug, fixed there in RFC 094 Stage 2 but never ported to
    /// this function or [`Database::operational`] below, which share its
    /// exact shape. Fixed the same way: stash the real `E` and return a
    /// genuine `StoreResult::Err` instead, so `with_tx`'s own `?` rolls
    /// back, then recover the stashed `E` below rather than re-deriving
    /// one from the generic `StoreError` that forced the rollback.
    pub async fn protocol<T, E, F>(&self, build: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&mut WriteTx<'_, Protocol>) -> Result<T, E> + Send + 'static,
    {
        let domain_error: std::sync::Arc<std::sync::Mutex<Option<E>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let domain_error_for_closure = domain_error.clone();
        let result = self
            .with_tx(move |tx| -> StoreResult<T> {
                let mut write = WriteTx::new(tx);
                match build(&mut write) {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        #[allow(clippy::expect_used)]
                        domain_error_for_closure
                            .lock()
                            .expect("domain_error mutex poisoned")
                            .replace(e);
                        Err(StoreError::Integrity(
                            "protocol: build failed, rolling back".into(),
                        ))
                    }
                }
            })
            .await;
        match result {
            Ok(v) => Ok(v),
            Err(store_err) => {
                #[allow(clippy::expect_used)]
                let stashed = domain_error
                    .lock()
                    .expect("domain_error mutex poisoned")
                    .take();
                Err(stashed.unwrap_or_else(|| E::from(store_err)))
            }
        }
    }

    /// Same shape as [`Database::protocol`], under the `Operational`
    /// policy — including the same RFC 096-B1 stage 9 fix, for the same
    /// reason: this function shared `protocol`'s original bug exactly.
    pub async fn operational<T, E, F>(&self, build: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&mut WriteTx<'_, Operational>) -> Result<T, E> + Send + 'static,
    {
        let domain_error: std::sync::Arc<std::sync::Mutex<Option<E>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let domain_error_for_closure = domain_error.clone();
        let result = self
            .with_tx(move |tx| -> StoreResult<T> {
                let mut write = WriteTx::new(tx);
                match build(&mut write) {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        #[allow(clippy::expect_used)]
                        domain_error_for_closure
                            .lock()
                            .expect("domain_error mutex poisoned")
                            .replace(e);
                        Err(StoreError::Integrity(
                            "operational: build failed, rolling back".into(),
                        ))
                    }
                }
            })
            .await;
        match result {
            Ok(v) => Ok(v),
            Err(store_err) => {
                #[allow(clippy::expect_used)]
                let stashed = domain_error
                    .lock()
                    .expect("domain_error mutex poisoned")
                    .take();
                Err(stashed.unwrap_or_else(|| E::from(store_err)))
            }
        }
    }
}

// ── declare_write_command! ──────────────────────────────────────────────

/// Rejects the field names RFC 094 §"Class-A transaction seam" reserves to
/// [`AuthorizedCommandContext`]/the runner: *"`C::Event` contains only
/// command-specific target, result variant, and bounded attributes; it has
/// no actor, command-ID, timestamp, or correlation fields."* Not something
/// [`CommandSpec::Event`]'s bound can express — nothing about the
/// associated-type relationship stops a variant from having a field named
/// `actor`, only a name-level check at declaration time can. Matched
/// per-field by [`declare_write_command!`]; the catch-all arm accepts
/// every other identifier.
///
/// This cannot be exercised by an external `compile_fail` fixture or
/// doctest — both compile as a separate crate depending on this one, and
/// `declare_write_command!`'s own expansion needs `$crate::registry::
/// sealed::Sealed`, `pub(crate)` to this crate, so the macro itself
/// cannot be invoked from outside it (checked directly for the Stage 2
/// item 1 gate, same reasoning applies here). Verified instead by
/// temporarily adding a reserved field to a real command declaration,
/// confirming `cargo check` fails with this message, and reverting — see
/// the Stage 2 item 2/3 review request for the transcript. Not a standing
/// automated regression test: none can exist for a property only this
/// crate's own source can attempt to violate.
#[doc(hidden)]
#[macro_export]
macro_rules! __declare_write_command_reject_reserved_field {
    (actor) => {
        compile_error!(
            "event variant fields cannot be named `actor` -- actor authority comes only from \
             `AuthorizedCommandContext::actor()`, never the event payload (RFC 094 \
             §\"Class-A transaction seam\")"
        );
    };
    (command_id) => {
        compile_error!(
            "event variant fields cannot be named `command_id` -- command identity comes only \
             from `CommandSpec::ID`/the type parameter, never the event payload (RFC 094 \
             §\"Class-A transaction seam\")"
        );
    };
    (correlation_id) => {
        compile_error!(
            "event variant fields cannot be named `correlation_id` -- use \
             `AuthorizedCommandContext::request_id()`, never the event payload (RFC 094 \
             §\"Class-A transaction seam\")"
        );
    };
    (request_id) => {
        compile_error!(
            "event variant fields cannot be named `request_id` -- it comes only from \
             `AuthorizedCommandContext::request_id()`, never the event payload (RFC 094 \
             §\"Class-A transaction seam\")"
        );
    };
    (timestamp) => {
        compile_error!(
            "event variant fields cannot be named `timestamp` -- the audit row's `at` comes \
             only from the runner's own clock read, never the event payload (RFC 094 \
             §\"Class-A transaction seam\")"
        );
    };
    ($other:ident) => {};
}

/// The sealed constructor for a Class-A [`CommandSpec`]. Declares a
/// zero-sized marker type, its closed event enum, and the exhaustive
/// `descriptor()` match, all in one place so a command's ID, class, and
/// event bindings cannot drift apart.
///
/// Every field of every variant is checked against a reserved-name list
/// (see [`__declare_write_command_reject_reserved_field`]) — `actor`,
/// `command_id`, `correlation_id`, `request_id`, `timestamp` fail to
/// compile with a message naming the real accessor to use instead.
///
/// `system_principal:` is required, not defaulted — whether a sealed
/// CLI/system authority adapter may invoke this command
/// ([`AuthorizedCommandContext::for_system_actor`]) is a reviewable
/// property of the command, per RFC 094 §"Class-A transaction seam", not
/// something safe to leave implicit. `permitted` generates an
/// [`SystemPrincipalPermitted`] impl; `forbidden` generates nothing, which
/// is what makes `for_system_actor` uncallable for that command.
///
/// `actor:` is optional, unlike `system_principal:` -- most commands take
/// it by omission. RFC 155 D2/R2: a command declared `actor: self_service;`
/// is one an account runs on itself (`/me/*`, the OIDC flow), and
/// generates a [`SelfServiceCommand`] impl, which is what makes
/// [`AuthorizedCommandContext::for_actor_on`] callable for it. Any other
/// spelling fails to compile.
///
/// ```ignore
/// declare_write_command! {
///     /// K01 — signing-key rotation.
///     command SigningKeyRotate = "K01" {
///         system_principal: permitted;
///         enum Event {
///             Rotated { new_key: SigningKeyId } => AuditEventKind::SigningKeyRotate,
///         }
///     }
/// }
/// ```
#[macro_export]
macro_rules! declare_write_command {
    (
        $(#[$command_meta:meta])*
        command $command_ty:ident = $id:literal {
            system_principal: $system_principal:ident;
            $(actor: $actor_kind:ident;)?
            enum $event_ty:ident {
                $(
                    $(#[$variant_meta:meta])*
                    $variant:ident $( { $($field:ident : $field_ty:ty),* $(,)? } )?
                        => $descriptor_expr:expr
                ),+ $(,)?
            }
        }
    ) => {
        $(#[$command_meta])*
        #[derive(Debug, Clone, Copy)]
        pub struct $command_ty;

        impl $crate::registry::sealed::Sealed for $command_ty {}

        $(#[$command_meta])*
        #[derive(Debug, Clone)]
        pub enum $event_ty {
            $(
                $(#[$variant_meta])*
                $variant $( { $($field: $field_ty),* } )?,
            )+
        }

        impl $crate::registry::sealed::Sealed for $event_ty {}

        $(
            $( $( $crate::__declare_write_command_reject_reserved_field!($field); )* )?
        )+

        impl $crate::registry::CommandSpec for $command_ty {
            type Event = $event_ty;
            const ID: &'static str = $id;

            fn descriptor(event: &Self::Event) -> &'static $crate::registry::EventDescriptor {
                #[allow(unused_variables)]
                match event {
                    $(
                        $event_ty::$variant $( { $($field: _),* } )? => $descriptor_expr,
                    )+
                }
            }
        }

        $crate::declare_write_command!(@system_principal $system_principal, $command_ty);
        $( $crate::declare_write_command!(@actor $actor_kind, $command_ty); )?
    };

    (@system_principal permitted, $command_ty:ident) => {
        impl $crate::registry::SystemPrincipalPermitted for $command_ty {}
    };

    (@system_principal forbidden, $command_ty:ident) => {};

    (@actor self_service, $command_ty:ident) => {
        impl $crate::registry::SelfServiceCommand for $command_ty {}
    };

    (@actor $other:ident, $command_ty:ident) => {
        compile_error!(concat!(
            "declare_write_command!: `actor:` accepts only `self_service;` (RFC 155 D2) -- got `",
            stringify!($other),
            "`"
        ));
    };
}

// ── Compile-fail proof scaffolding ──────────────────────────────────────

static PROOF_ONLY_FORBIDDEN_DESCRIPTOR: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ProofOnlySystemPrincipalForbidden,
    name: "proof_only.system_principal_forbidden",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[],
};

declare_write_command! {
    /// Exists solely to give
    /// `tests/compile_fail/system_principal_forbidden_cannot_use_system_actor.rs`
    /// a `system_principal: forbidden;` command to name from outside this
    /// crate. Not a real inventory row: `ID` is deliberately not a
    /// `command-inventory.md` code and deliberately avoids every real
    /// category prefix (`K`/`U`/`T`/`P`/`O`/`C`/`F`/`X`/`I` — `X` is
    /// bootstrap/migrations, reserved, not this), so it can never collide
    /// with one. This event is never emitted — nothing in this crate can
    /// construct
    /// `AuthorizedCommandContext<ProofOnlyForbiddenSystemPrincipalCommand>`,
    /// since `for_system_actor` is the only constructor Stage 2 adds and
    /// this command doesn't implement `SystemPrincipalPermitted`. The
    /// future decision-consuming constructor (RFC 094, not added in this
    /// slice) is what would make a real `forbidden` command usable.
    command ProofOnlyForbiddenSystemPrincipalCommand = "PROOFONLY-NOT-AN-INVENTORY-ROW" {
        system_principal: forbidden;
        enum ProofOnlyForbiddenSystemPrincipalEvent {
            Occurred => &PROOF_ONLY_FORBIDDEN_DESCRIPTOR,
        }
    }
}

impl SealedCommandEvent<ProofOnlyForbiddenSystemPrincipalCommand>
    for ProofOnlyForbiddenSystemPrincipalEvent
{
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

// ── F2 proof scaffolding (`0.99.0` stage 1 fix round) ───────────────────

static PROOF_ONLY_REQUIRED_WHEN_DESCRIPTOR: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ProofOnlyRequiredWhen,
    name: "proof_only.required_when",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "mode",
            description: "`strict` or `lenient`",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "proof",
            description: "required only when `mode` is `strict`",
            required: false,
            required_when: Some(("mode", "strict")),
        },
    ],
};

declare_write_command! {
    /// Exists solely so this module's own tests
    /// (`attribute_is_required_*` in `registry/tests.rs`) can drive
    /// `required_when` through the real `class_a_body` path, the same
    /// reason [`ProofOnlyForbiddenSystemPrincipalCommand`] exists for
    /// `system_principal: forbidden`. Not a real inventory row, for the
    /// same reason: `ID` avoids every real category prefix.
    command ProofOnlyRequiredWhenCommand = "PROOFONLY-NOT-AN-INVENTORY-ROW-2" {
        system_principal: permitted;
        enum ProofOnlyRequiredWhenEvent {
            Occurred { mode: &'static str, proof: Option<&'static str> } => &PROOF_ONLY_REQUIRED_WHEN_DESCRIPTOR,
        }
    }
}

impl SealedCommandEvent<ProofOnlyRequiredWhenCommand> for ProofOnlyRequiredWhenEvent {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Occurred { mode, proof } => {
                let mut builder = AuditAttributes::builder().attribute("mode", *mode);
                if let Some(proof) = proof {
                    builder = builder.attribute("proof", *proof);
                }
                builder.build()
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
