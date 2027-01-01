//! RFC 094 M2a Stage 1 — the proving slice.
//!
//! Five commands, chosen (per the Stage 1 scope review, 2026-08-28) to
//! cover every distinct shape the registry foundation must prove, not
//! picked by count:
//!
//! | Command | Proves |
//! |---|---|
//! | [`K01`] (`signing_keys::rotate_atomic_within_tx`) | Class-A runner, simple case: one command, one event |
//! | [`U22`] (`users::record_login_failure_within_tx`) | Conditional Class-A: `auth.login.failure` **or** `auth.lockout`, exhaustively |
//! | [`U01`] (`users::create_within_tx`) | Class-A, one event: `user.create` (it once branched on input into `user.create_warned_hibp`, retired by RFC 115 D9) |
//! | `u30_protocol_insert` | `Database::protocol` — proves it **cannot** construct `Audited<T>` |
//! | `o01_operational_enqueue` | `Database::operational` — the fourth runner exists and is distinct from `protocol` |
//!
//! Not in the slice, per the same review: `X` (bootstrap/migrations) and
//! `I` (internal primitives) — different lifecycle and not a top-level
//! capability, respectively.
//!
//! None of this was wired into a production call site as of Stage 1. RFC
//! 094 §"Multiple implementation steps" separates the registry foundation
//! from the conversion waves; this module was foundation-only through
//! Stage 2. **U22 is the first exception**: the conversion waves' first
//! item wires `record_login_failure` into `authn::session::
//! login_with_mfa`'s wrong-password branch (`sui-id-core`), replacing the
//! two-call, non-atomic pattern that command exists to fix. K01, U01, and
//! the Protocol/Operational proofs remain unwired.

use crate::StoreResult;
use crate::errors::StoreError;
use crate::registry::{
    ActorRequirement, AttributeSpec, AuditAttributes, AuditAttributesBuilder, AuditBuildError,
    AuditClass, AuditEventKind, AuditResult, AuditTarget, AuthorizedCommandContext, ClassATx,
    EventDescriptor, SealedCommandEvent, TargetRequirement,
};
use chrono::{DateTime, Utc};
use sui_id_shared::{
    FamilyId, RefreshTokenHash,
    ids::{
        ClientId, FederationLoginAttemptId, FederationProviderId, PendingChangeId,
        RegistrationTokenId, SessionId, SigningKeyId, UserId,
    },
};

// ── RFC 102 B4 — the gated action carries its authorization ─────────────

/// How recently a step-up counts as fresh (RFC 102 B4). The same window
/// the HTTP gate uses; `sui-id-core` re-exports it.
pub const STEP_UP_FRESHNESS_SECS: i64 = 300;

/// The `step_up` attribute every gated command's descriptor requires.
const STEP_UP_ATTRIBUTE: AttributeSpec = AttributeSpec {
    name: "step_up",
    description: "what authorized the action: \"fresh:<method>:<seconds>\" (method totp, webauthn, or -- RFC 154 D1/D2, an account with no second factor -- password or federated, so never a console command, since RFC 155), written by a session-bound caller, or \"not_applicable:system_principal\", written by a caller that took no session at all -- the CLI, or dev mode's own seeding (RFC 156 fix round F5). A row written before RFC 154 stage 2 may instead read \"not_required:no_second_factor\" (stage 1's federated interim); that value no longer occurs for any administrator",
    required: true,
    required_when: None,
};

/// The only `step_up` value a system-principal entry records.
const STEP_UP_NOT_APPLICABLE: &str = "not_applicable:system_principal";

/// What a session-bound gated command found about its acting session, read
/// inside its own transaction (RFC 102 B4, M2). It has no
/// `not_applicable` form: only an entry that takes no session, and runs as
/// the system principal, records that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStepUpEvidence {
    /// The session stepped up with `method` `age_secs` seconds ago, within
    /// [`STEP_UP_FRESHNESS_SECS`].
    Fresh { method: String, age_secs: i64 },
}

impl SessionStepUpEvidence {
    /// The attribute value.
    pub fn as_attribute(&self) -> String {
        match self {
            Self::Fresh { method, age_secs } => format!("fresh:{method}:{age_secs}"),
        }
    }
}

/// RFC 154 §3.1: which proof a recorded `last_step_up_method` represents,
/// compared against what an account's strength requires. A value that
/// doesn't parse (unknown legacy text, or none) satisfies nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedStepUpMethod {
    Totp,
    Webauthn,
    /// RFC 154 D1/D2: a first-factor proof — a current password, or the
    /// sign-in that just checked one. Satisfies a not-federated account
    /// with no second factor; never one that has one (D3), and never one
    /// that is federated (RFC 154 stage 2 §3.1: it stops counting the
    /// moment the account links a provider).
    Password,
    /// RFC 154 stage 2 (D4), stored as `"federated"`: a confirmed fresh
    /// upstream sign-in. Satisfies a federated account with no second
    /// factor; never one that has one, and never one that is unlinked
    /// (it stops counting the moment the account is unlinked).
    Federated,
}

impl RecordedStepUpMethod {
    pub fn parse(method: &str) -> Option<Self> {
        match method {
            "totp" => Some(Self::Totp),
            "webauthn" => Some(Self::Webauthn),
            "password" => Some(Self::Password),
            "federated" => Some(Self::Federated),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Webauthn => "webauthn",
            Self::Password => "password",
            Self::Federated => "federated",
        }
    }

    /// RFC 154 D3: whether this method satisfies a step-up gate for an
    /// account that has a second factor. Only a second factor does —
    /// `password`/`federated` prove a first factor only, even within the
    /// window, so neither can ever be the thing that lets a downgrade
    /// walk (prove a first factor, add a factor, then act within five
    /// minutes) through.
    pub fn satisfies_second_factor(self) -> bool {
        matches!(self, Self::Totp | Self::Webauthn)
    }

    /// RFC 154 stage 2 §3.1's table: whether this method counts right
    /// now, given what the account can currently prove. `totp`/
    /// `webauthn` always count; `password` only for a not-federated
    /// account with no second factor; `federated` only for a federated
    /// account with no second factor.
    pub fn counts_now(self, has_second_factor: bool, is_federated: bool) -> bool {
        match self {
            Self::Totp | Self::Webauthn => true,
            Self::Password => !has_second_factor && !is_federated,
            Self::Federated => !has_second_factor && is_federated,
        }
    }
}

/// RFC 154 §3.1: the one rule deciding whether a session's recorded
/// step-up counts as fresh, given what the account can prove. Read by
/// both [`session_step_up_evidence_within_tx`] (the in-transaction
/// re-check) and `sui-id-core`'s `policy_for_session` (the HTTP gate) —
/// "one rule, decided in one place" (RFC 154 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpRuleOutcome {
    /// The session is fresh, with this method.
    Fresh(RecordedStepUpMethod),
    /// The session is not fresh; the caller must challenge or refuse.
    Stale,
}

/// Evaluate RFC 154 §3.1's rule from the account's strength and the
/// session's recorded freshness. Pure — every caller supplies its own
/// reads so this has nothing to say about *how* `has_second_factor` or
/// `is_federated` were determined, live or otherwise.
pub fn step_up_rule(
    has_second_factor: bool,
    is_federated: bool,
    last_step_up_at: Option<chrono::DateTime<chrono::Utc>>,
    last_step_up_method: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
    freshness_secs: i64,
) -> StepUpRuleOutcome {
    let (Some(at), Some(method)) = (
        last_step_up_at,
        last_step_up_method.and_then(RecordedStepUpMethod::parse),
    ) else {
        return StepUpRuleOutcome::Stale;
    };
    if !method.counts_now(has_second_factor, is_federated) {
        return StepUpRuleOutcome::Stale;
    }
    if at <= now && (now - at).num_seconds() <= freshness_secs {
        StepUpRuleOutcome::Fresh(method)
    } else {
        StepUpRuleOutcome::Stale
    }
}

/// Re-read the acting session inside a gated command's transaction and
/// derive its step-up evidence. The session must be live and the actor's
/// (otherwise `StepUpRequired`). RFC 154 stage 2 §3.1: every account must
/// have stepped up, at its own current strength, within
/// [`STEP_UP_FRESHNESS_SECS`] of `now`, or the command rolls back with
/// `StepUpRequired` (freshness lapsed, or never existed, between the gate
/// and the commit).
fn session_step_up_evidence_within_tx(
    conn: &crate::sql::Connection,
    session_id: sui_id_shared::ids::SessionId,
    actor: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<SessionStepUpEvidence> {
    crate::repos::sessions::require_live_session_within_tx(conn, session_id, actor, now).map_err(
        |e| match e {
            crate::StoreError::NotFound => crate::StoreError::StepUpRequired,
            other => other,
        },
    )?;
    let has_second_factor = crate::repos::users::holds_second_factor_within_tx(conn, actor)?;
    let is_federated: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM federation_link WHERE user_id = ?1)",
        [actor.to_string()],
        |r| r.get(0),
    )?;
    let (last, method): (Option<chrono::DateTime<chrono::Utc>>, Option<String>) = conn.query_row(
        "SELECT last_step_up_at, last_step_up_method FROM sessions WHERE id = ?1",
        [session_id.to_string()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    match step_up_rule(
        has_second_factor,
        is_federated,
        last,
        method.as_deref(),
        now,
        STEP_UP_FRESHNESS_SECS,
    ) {
        StepUpRuleOutcome::Fresh(m) => Ok(SessionStepUpEvidence::Fresh {
            method: m.as_str().to_owned(),
            #[allow(clippy::expect_used)]
            age_secs: (now
                - last.expect("step_up_rule only returns Fresh when last_step_up_at is Some"))
            .num_seconds(),
        }),
        StepUpRuleOutcome::Stale => Err(crate::StoreError::StepUpRequired),
    }
}

// ── K01 — signing-key rotation ──────────────────────────────────────────

static K01_ROTATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SigningKeyRotate,
    name: "signing_key.rotate",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "algorithm",
            description: "the new key's signing algorithm",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "starts_signing_at",
            description: "RFC 152 D5 (Q7): when this key starts signing — \
                `created_at` plus `JWKS_MAX_AGE_SECS`, since it is newer \
                than every prior key the moment it is inserted",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the rotation, if given",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// K01 — signing-key rotation. Its caller is the administrator's web
    /// rotation (`signing_keys_rotate`, gated by an admin session and a
    /// step-up), so the administrator is the actor; no CLI or scheduled
    /// rotation exists (RFC 102 stage 7).
    command K01 = "K01" {
        system_principal: forbidden;
        enum K01Event {
            Rotated {
                new_key: SigningKeyId,
                algorithm: String,
                starts_signing_at: chrono::DateTime<chrono::Utc>,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &K01_ROTATED,
        }
    }
}

impl SealedCommandEvent<K01> for K01Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Rotated { new_key, .. } = self;
        Some(AuditTarget(new_key.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Rotated {
            algorithm,
            starts_signing_at,
            reason,
            step_up,
            ..
        } = self;
        let mut builder = AuditAttributes::builder()
            .attribute("algorithm", algorithm.clone())
            .attribute("starts_signing_at", starts_signing_at.to_rfc3339());
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run K01 (signing-key rotation) through the Class-A runner, as the
/// administrator `admin` acting on `session_id` (RFC 102 B4: the step-up
/// evidence is computed from that session inside the transaction, judged
/// at the caller's `now`; RFC 102 stage 8: one clock for every command).
///
/// `private_key_sealed` is sealed by the caller *before* this is called
/// (RFC 094: crypto work stays outside the transaction).
#[allow(clippy::too_many_arguments)]
pub async fn rotate_signing_key(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    new_id: SigningKeyId,
    algorithm: String,
    private_key_sealed: Vec<u8>,
    public_key: Vec<u8>,
    reason: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<K01>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, K01>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::signing_keys::rotate_atomic_within_tx(
            tx.tx(),
            new_id,
            &algorithm,
            &private_key_sealed,
            &public_key,
            now,
        )?;
        // This key is the newest the instant it is inserted, so its own
        // `starts_signing_at` is simply its `created_at` (= `now`) plus
        // the publication delay.
        let starts_signing_at =
            now + chrono::Duration::seconds(crate::repos::signing_keys::JWKS_MAX_AGE_SECS);
        Ok((
            (),
            K01Event::Rotated {
                new_key: new_id,
                algorithm,
                starts_signing_at,
                reason,
                step_up,
            },
        ))
    })
    .await
}

// ── U22 — login failure / lockout (closed branches) ─────────────────────

static U22_FAILURE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthLoginFailure,
    name: "auth.login.failure",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "count",
        description: "failed-login counter value after this attempt",
        required: false,
        required_when: None,
    }],
};

static U22_LOCKOUT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthLockout,
    name: "auth.lockout",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "count",
            description: "failed-login counter value that crossed the threshold",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "locked_for_secs",
            description: "the lock window's length in seconds, as computed by the caller's \
                backoff policy",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U22 — record login failure, with the threshold-crossing branch.
    command U22 = "U22" {
        // Recording a login failure runs in response to an unauthenticated
        // request; there is no authorizing human actor to consume a
        // decision from (U22_FAILURE/U22_LOCKOUT's `actor: None` says the
        // same thing about the event payload — the target user is not the
        // authority for their own failure being recorded).
        system_principal: permitted;
        enum U22Event {
            Failure { user_id: UserId, count: i64 } => &U22_FAILURE,
            Lockout { user_id: UserId, count: i64, locked_for_secs: i64 } => &U22_LOCKOUT,
        }
    }
}

impl SealedCommandEvent<U22> for U22Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Failure { user_id, .. } | Self::Lockout { user_id, .. } => {
                Some(AuditTarget(user_id.to_string()))
            }
        }
    }

    fn result(&self) -> AuditResult {
        // RFC 104 D4: both branches are a sign-in sui-id refused, not one
        // it allowed — `AuditResult::Denied`, not `Ok`. (`Ok` recorded
        // here, before `0.102.0`, meant only that the audit write itself
        // succeeded; D2's own example names this exact row.)
        AuditResult::Denied
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Failure { count, .. } => AuditAttributes::builder()
                .attribute("count", count.to_string())
                .build(),
            Self::Lockout {
                count,
                locked_for_secs,
                ..
            } => AuditAttributes::builder()
                .attribute("count", count.to_string())
                .attribute("locked_for_secs", locked_for_secs.to_string())
                .build(),
        }
    }
}

/// Run U22 (record login failure, closed branch on threshold) through the
/// Class-A runner.
///
/// `lock_window_for_count` is the caller's lockout-backoff policy (e.g.
/// `authn::session::lockout_backoff`, which stays in `sui-id-core` — this
/// module doesn't reimplement domain policy). Called *inside* the
/// transaction with the freshly-incremented count, so the branch is
/// decided from the same guarded read the counter update used — this is
/// the atomic replacement for the current two-call, non-atomic pattern in
/// `authn::session::verify_password_login` (bump, then a second
/// best-effort call to stamp the lock if crossed).
pub async fn record_login_failure(
    db: &crate::Database,
    user_id: UserId,
    lock_window_for_count: impl Fn(i64) -> Option<chrono::TimeDelta> + Send + 'static,
) -> StoreResult<crate::registry::Audited<i64>> {
    let context = AuthorizedCommandContext::<U22>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U22>| {
        let new_count =
            crate::repos::users::record_login_failure_within_tx(tx.tx(), user_id, None)?;
        let event = match lock_window_for_count(new_count) {
            Some(window) => {
                let lock_until = chrono::Utc::now() + window;
                tx.tx().execute(
                    "UPDATE users SET locked_until = ?1 WHERE id = ?2",
                    crate::sql::params![lock_until, user_id.to_string()],
                )?;
                U22Event::Lockout {
                    user_id,
                    count: new_count,
                    locked_for_secs: window.num_seconds(),
                }
            }
            None => U22Event::Failure {
                user_id,
                count: new_count,
            },
        };
        Ok((new_count, event))
    })
    .await
}

// ── U01 — create user ───────────────────────────────────────────────────

static U01_CREATE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserCreate,
    name: "user.create",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// U01 — admin create user. **It creates no credential** (RFC 115 D4):
    /// nobody but the account holder ever chooses a password, so this
    /// command has no parameter that could carry one. The account is
    /// activated through an administrator-issued recovery link (U37).
    command U01 = "U01" {
        // Settled 2026-09-08, not provisional: this is "admin create
        // user", the coverage matrix requires `admin user id` as its
        // actor, and the descriptors above say `Required`. Forbidding
        // the system-principal adapter is what makes an admin-attributed
        // audit row for this command enforced rather than merely
        // documented — `for_system_actor::<U01>()` is now a compile
        // error (see `tests/compile_fail/
        // admin_command_forbidden_cannot_use_system_actor.rs`), and
        // `create_user` below uses `for_authorized_actor` instead.
        system_principal: forbidden;
        enum U01Event {
            Created { user_id: UserId } => &U01_CREATE,
        }
    }
}

impl SealedCommandEvent<U01> for U01Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Created { user_id } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run U01 (admin create user) through the Class-A runner. The user is
/// created **without a credential**: there is no parameter for one (RFC 115
/// D4), so a password at creation is a compile error, not a review finding.
/// `admin` is the authorizing actor's `UserId` — the caller is
/// responsible for it genuinely coming from a verified authorization
/// decision (RFC 094 §"Class-A transaction seam"; see
/// `AuthorizedCommandContext::for_authorized_actor`'s own doc comment
/// for the full caller-discipline contract).
pub async fn create_user(
    db: &crate::Database,
    admin: UserId,
    user: crate::models::UserRow,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U01>::for_authorized_actor(admin, None);
    let user_id = user.id;
    db.class_a(context, move |tx: &mut ClassATx<'_, U01>| {
        crate::repos::users::create_within_tx(tx.tx(), &user)?;
        Ok(((), U01Event::Created { user_id }))
    })
    .await
}

// ── U02 — disable user ───────────────────────────────────────────────

static U02_DISABLE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserDisable,
    name: "user.disable",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the disable, if given",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U02 — admin disable user. Same `forbidden` reasoning as U01: the
    /// coverage matrix requires `admin user id` as the actor.
    command U02 = "U02" {
        system_principal: forbidden;
        enum U02Event {
            Disabled {
                user_id: UserId,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &U02_DISABLE,
        }
    }
}

impl SealedCommandEvent<U02> for U02Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Disabled { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Disabled {
            reason, step_up, ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run U02 (admin disable user) through the Class-A runner. Revokes the
/// target's sessions, refresh tokens, and in-flight auth codes in the
/// same transaction as the `is_disabled` flip and the audit append —
/// previously three separate best-effort calls after an unguarded
/// mutation (RFC 094's motivating pattern).
pub async fn disable_user(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    reason: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let context = AuthorizedCommandContext::<U02>::for_authorized_actor(admin, None);
    let outcome: StoreResult<crate::registry::Audited<i64>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, U02>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::users::set_disabled_within_tx(tx.tx(), target, true)?;
            crate::repos::sessions::revoke_all_for_user_within_tx(tx.tx(), target, now)?;
            let refresh_tokens_revoked =
                crate::repos::refresh_tokens::revoke_all_for_user_within_tx(tx.tx(), target, now)?;
            crate::repos::auth_codes::invalidate_all_for_user_within_tx(tx.tx(), target)?;
            // RFC 103 D3: a disabled user's recovery links stop working.
            crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
                tx.tx(),
                target,
                None,
                now,
            )?;
            Ok((
                refresh_tokens_revoked as i64,
                U02Event::Disabled {
                    user_id: target,
                    reason,
                    step_up,
                },
            ))
        })
        .await;
    let audited = outcome?;
    // RFC 006: an administrator's action revoked these tokens -- counted
    // only once the transaction above has actually committed (a rollback
    // must not have already moved the counter).
    let refresh_tokens_revoked = *audited.value();
    if refresh_tokens_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(crate::metrics::revoke_reason::ADMIN, refresh_tokens_revoked);
    }
    Ok(audited)
}

// ── U03 — enable user ────────────────────────────────────────────────

static U03_ENABLE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserEnable,
    name: "user.enable",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[STEP_UP_ATTRIBUTE],
};

crate::declare_write_command! {
    /// U03 — admin re-enable user.
    command U03 = "U03" {
        system_principal: forbidden;
        enum U03Event {
            Enabled { user_id: UserId, step_up: SessionStepUpEvidence } => &U03_ENABLE,
        }
    }
}

impl SealedCommandEvent<U03> for U03Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Enabled { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Enabled { step_up, .. } = self;
        AuditAttributes::builder()
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run U03 (admin re-enable user) through the Class-A runner. Unlike
/// U02, re-enabling does not revoke anything — the coverage matrix
/// carries no note field for this row, matching the pre-conversion
/// behavior of `set_user_disabled(disabled: false)`.
pub async fn enable_user(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U03>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U03>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::users::set_disabled_within_tx(tx.tx(), target, false)?;
        Ok((
            (),
            U03Event::Enabled {
                user_id: target,
                step_up,
            },
        ))
    })
    .await
}

// ── U04 — soft-delete user ───────────────────────────────────────────

static U04_DELETE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserDelete,
    name: "user.delete",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the deletion, if given",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U04 — admin soft-delete user.
    command U04 = "U04" {
        system_principal: forbidden;
        enum U04Event {
            Deleted {
                user_id: UserId,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &U04_DELETE,
        }
    }
}

impl SealedCommandEvent<U04> for U04Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Deleted { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Deleted {
            reason, step_up, ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run U04 (admin soft-delete user) through the Class-A runner. Same
/// revocation-bundling reasoning as U02.
pub async fn delete_user(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    reason: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let context = AuthorizedCommandContext::<U04>::for_authorized_actor(admin, None);
    let outcome: StoreResult<crate::registry::Audited<i64>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, U04>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::users::soft_delete_within_tx(tx.tx(), target)?;
            crate::repos::sessions::revoke_all_for_user_within_tx(tx.tx(), target, now)?;
            let refresh_tokens_revoked =
                crate::repos::refresh_tokens::revoke_all_for_user_within_tx(tx.tx(), target, now)?;
            crate::repos::auth_codes::invalidate_all_for_user_within_tx(tx.tx(), target)?;
            // RFC 103 D3: a deleted user's recovery links stop working.
            crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
                tx.tx(),
                target,
                None,
                now,
            )?;
            Ok((
                refresh_tokens_revoked as i64,
                U04Event::Deleted {
                    user_id: target,
                    reason,
                    step_up,
                },
            ))
        })
        .await;
    let audited = outcome?;
    // RFC 006: an administrator's action revoked these tokens -- counted
    // only once the transaction above has actually committed.
    let refresh_tokens_revoked = *audited.value();
    if refresh_tokens_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(crate::metrics::revoke_reason::ADMIN, refresh_tokens_revoked);
    }
    Ok(audited)
}

// ── U05 — admin role change ──────────────────────────────────────────
//
// The matrix row for `user.role_change` and this descriptor agree: admin user
// id as actor, target user id as target, `old_role` and `new_role` as
// attributes, Class A. `users_set_role` (`sui-id/src/http/handlers/admin/users.rs`)
// runs this command through `commands::change_user_role`, so the mutation and
// its audit row commit in one transaction. The attribute pair was this
// implementation's proposal: a role-change record with neither value is not
// reconstructable from the rest of the audit log.
static U05_ROLE_CHANGE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserRoleChange,
    name: "user.role_change",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_role",
            description: "the user's role before the change",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "new_role",
            description: "the user's role after the change",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U05 — admin role change.
    command U05 = "U05" {
        system_principal: forbidden;
        enum U05Event {
            RoleChanged {
                user_id: UserId,
                old_role: crate::models::Role,
                new_role: crate::models::Role,
                step_up: SessionStepUpEvidence,
            } => &U05_ROLE_CHANGE,
        }
    }
}

impl SealedCommandEvent<U05> for U05Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::RoleChanged { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::RoleChanged {
            old_role,
            new_role,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("old_role", old_role.as_str())
            .attribute("new_role", new_role.as_str())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run U05 (admin role change) through the Class-A runner.
///
/// The last-admin guard is split per RFC 094's own vocabulary
/// (`migration-checklist.md`'s per-command checklist): the *authorization*
/// check ("is the caller allowed to change roles at all") is non-racy and
/// stays in `sui-id-core`, before this is called. Whether *another*
/// admin can still sign in is racy state — concurrent role changes can
/// both observe one and both demote — so it is re-read and re-checked
/// here, inside
/// the same transaction that performs the demotion, using `old_role` read
/// from this transaction rather than a value the caller resolved earlier.
/// This function does not call `sui-id-core`'s `authz` module directly:
/// `sui-id-store` cannot depend on `sui-id-core` (RFC 094's standing
/// constraint), so the specific invariant ("would this demotion leave
/// no admin who can still sign in") is inlined here rather than routed
/// through the general decision table. `StoreError::Conflict` on the
/// guard failing is
/// intentionally generic — the friendly, localized error message is
/// still produced by the pre-check in `sui-id-core`; this is the rare
/// race the pre-check cannot close.
///
/// RFC 156 D3: `session_id` is re-checked for freshness inside this same
/// transaction, before the last-admin guard or the write — a stale
/// session rolls back with [`StoreError::StepUpRequired`]. The ordering
/// still has the last-admin refusal happen first, in `sui-id-core`,
/// before this is even called, so a demotion that would leave zero
/// admins is refused on its own terms, not folded into a step-up
/// redirect.
pub async fn change_user_role(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    new_role: crate::models::Role,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U05>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U05>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        let old_role = crate::repos::users::get_role_within_tx(tx.tx(), target)?;
        if old_role.is_admin() && !new_role.is_admin() {
            let can_still_sign_in =
                crate::repos::users::another_admin_can_sign_in_within_tx(tx.tx(), target)?;
            if !can_still_sign_in {
                return Err(crate::StoreError::Conflict);
            }
        }
        crate::repos::users::set_role_within_tx(tx.tx(), target, new_role)?;
        Ok((
            (),
            U05Event::RoleChanged {
                user_id: target,
                old_role,
                new_role,
                step_up,
            },
        ))
    })
    .await
}

// ── U07 — admin MFA reset ────────────────────────────────────────────
//
// Event name settled 2026-09-09 (`.git-exclude/reviewed/
// 094-wave-b-u06-dispatch-u07-blocked-2026-09-09.md` §2): keep
// `mfa.admin_reset`, the name production has emitted since RFC 060, over
// `command-inventory.md`'s original `user.reset_mfa` — four deployed
// operator alerting queries (one under an explicit "Alert on this"
// callout) depend on the shipped name; nothing depended on the other one,
// because nothing ever emitted it.

static U07_ADMIN_RESET: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::MfaAdminReset,
    name: "mfa.admin_reset",
    class: AuditClass::Atomic,
    // Required on the web path; absent when the operator CLI resets a user
    // who has no administrator left to act (RFC 103 D12).
    actor: ActorRequirement::Optional,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "totp",
            description: "whether a TOTP enrollment was removed (\"removed\" or \"absent\")",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "passkeys",
            description: "number of WebAuthn credentials removed",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the reset, if given",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "via",
            description: "\"cli\" when `sui-id admin reset-mfa` issued the reset; absent for the web path",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U07 — MFA reset. The web path runs as the signed-in administrator
    /// (`admin_reset_mfa`). RFC 103 D12 adds the operator CLI
    /// (`operator_reset_mfa`), whose authority is the host's master key,
    /// not a session: it has no actor, so U07 permits the system principal.
    command U07 = "U07" {
        system_principal: permitted;
        enum U07Event {
            /// The web reset: an administrator's session, with its step-up
            /// evidence.
            Reset {
                user_id: UserId,
                totp_removed: bool,
                passkeys_removed: usize,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &U07_ADMIN_RESET,
            /// The operator CLI: no session, the system principal. The only
            /// event in this crate that records `not_applicable`.
            OperatorReset {
                user_id: UserId,
                totp_removed: bool,
                passkeys_removed: usize,
                reason: String,
            } => &U07_ADMIN_RESET,
        }
    }
}

impl SealedCommandEvent<U07> for U07Event {
    fn target(&self) -> Option<AuditTarget> {
        let (Self::Reset { user_id, .. } | Self::OperatorReset { user_id, .. }) = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let removed = |totp: bool, passkeys: usize| {
            AuditAttributes::builder()
                .attribute("totp", if totp { "removed" } else { "absent" })
                .attribute("passkeys", passkeys.to_string())
        };
        match self {
            Self::Reset {
                totp_removed,
                passkeys_removed,
                reason,
                step_up,
                ..
            } => {
                let mut builder = removed(*totp_removed, *passkeys_removed);
                if let Some(r) = reason {
                    builder = builder.attribute("reason", r.clone());
                }
                builder.attribute("step_up", step_up.as_attribute()).build()
            }
            Self::OperatorReset {
                totp_removed,
                passkeys_removed,
                reason,
                ..
            } => removed(*totp_removed, *passkeys_removed)
                .attribute("reason", reason.clone())
                .attribute("via", "cli")
                .attribute("step_up", STEP_UP_NOT_APPLICABLE)
                .build(),
        }
    }
}

/// Run U07 (admin MFA reset) through the Class-A runner: reads the
/// target's current MFA factors, removes all of them, and appends
/// `mfa.admin_reset` in one transaction — replacing the previous
/// unguarded delete-then-delete-then-fire-and-forget-append sequence
/// (which also bypassed this crate's own `AuthorizedCommandContext`
/// entirely, appending via a raw `AuditLogRow` with no descriptor
/// backing it at all).
///
/// The existence check the caller used to do outside any transaction
/// (`users::get(db, target)`, discarding the row, purely to distinguish
/// "no such user" from "user with nothing to reset") is folded into the
/// transaction via `get_role_within_tx` — reused here only as a cheap
/// existence probe, its returned role is not otherwise used.
///
/// **Behavior change, deliberate, not inherited from the helper's other
/// caller.** `users::get` (the pre-conversion check) does not filter on
/// `is_deleted`, so a reset against a soft-deleted user used to succeed.
/// `get_role_within_tx` (U05's helper, reused here) does filter on
/// `is_deleted = 0`, so the same call now returns `NotFound`. Found in
/// review (2026-09-09) — the query shapes are not equivalent, and this
/// candidate had described them as if they were. Keeping the stricter
/// behavior: resetting MFA on a deleted account is meaningless, and
/// rejecting it is more defensible than silently proceeding. See
/// `u07_reset_of_soft_deleted_user_returns_not_found` for the proof.
///
/// Sessions are deliberately **not** revoked (matches the pre-conversion
/// behavior): an MFA reset restores login capability rather than forcing
/// a logout, so an operator who wants both runs `user.disable` /
/// `user.enable` as well, same as before this conversion.
pub async fn admin_reset_mfa(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    reason: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<(bool, usize)>> {
    let context = AuthorizedCommandContext::<U07>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U07>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        let (totp_removed, passkeys_removed) = remove_mfa_within_tx(tx, target)?;
        Ok((
            (totp_removed, passkeys_removed),
            U07Event::Reset {
                user_id: target,
                totp_removed,
                passkeys_removed,
                reason,
                step_up,
            },
        ))
    })
    .await
}

/// Run U07 for the operator CLI, `sui-id admin reset-mfa` (RFC 103 D12):
/// the same removal as [`admin_reset_mfa`], with no actor, `via = cli` and
/// `step_up = not_applicable:system_principal`. It takes no session, so no
/// step-up evidence exists to compute; only the CLI adapter calls it, and
/// the web path must never reach the system principal.
pub async fn operator_reset_mfa(
    db: &crate::Database,
    target: UserId,
    reason: String,
) -> StoreResult<crate::registry::Audited<(bool, usize)>> {
    let context = AuthorizedCommandContext::<U07>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U07>| {
        let (totp_removed, passkeys_removed) = remove_mfa_within_tx(tx, target)?;
        Ok((
            (totp_removed, passkeys_removed),
            U07Event::OperatorReset {
                user_id: target,
                totp_removed,
                passkeys_removed,
                reason,
            },
        ))
    })
    .await
}

fn remove_mfa_within_tx(tx: &mut ClassATx<'_, U07>, target: UserId) -> StoreResult<(bool, usize)> {
    // Existence probe only -- the role itself is unused here. Also
    // deliberately excludes soft-deleted users (`is_deleted = 0` in
    // get_role_within_tx's WHERE clause): resetting MFA on a deleted
    // account is meaningless, so a soft-deleted target now returns
    // NotFound where the pre-conversion `users::get`-based check
    // would have let it through. See `admin_reset_mfa`'s doc comment.
    crate::repos::users::get_role_within_tx(tx.tx(), target)?;

    let totp_removed = crate::repos::user_totp::delete_within_tx(tx.tx(), target)?;

    let creds = crate::repos::user_webauthn_credentials::list_for_user_within_tx(tx.tx(), target)?;
    let passkeys_removed = creds.len();
    for c in &creds {
        crate::repos::user_webauthn_credentials::delete_within_tx(tx.tx(), c.id, target)?;
    }

    Ok((totp_removed, passkeys_removed))
}

// ── U08 — CLI operator unlock ────────────────────────────────────────
//
// `system_principal: permitted`, `ActorRequirement::None` — decided
// 2026-09-09 (`.git-exclude/reviewed/
// 094-wave-b-scoping-u08-blocked-2026-09-09.md` §4(a), applied in
// `migration-checklist.md`). The only caller is `sui-id admin
// unlock-user` (`cli.rs::run_admin_unlock_user`), whose authority is
// possession of the master key and filesystem access, not an
// authenticated user — it cannot supply an actor, so unlike U01-U07 this
// command uses the sealed system-authority adapter (`for_system_actor`),
// the same mechanism T04 uses for its own non-human caller. (Cycle K
// stage 2, part E: this comment named K01 here too, but K01's own
// `system_principal: forbidden` requires a real administrator actor --
// `for_authorized_actor(admin, None)`, not `for_system_actor` -- so it
// was never this shape.)
//
// U08 covers `users::admin_unlock` only. The automatic counter reset on a
// successful sign-in is a distinct thing, not an alternate branch of this
// command; the two share near-identical SQL but opposite security meanings,
// and conflating them was the second half of the blocking finding. (Written
// when that reset was `users::clear_lockout`; that function now has no
// production caller. The resets that run are L01, L02 and L03, and U09 and
// U10 clear the password lockout only, RFC 118.)

static U08_UNLOCK: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminUserUnlock,
    name: "admin.user.unlock",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// U08 — CLI operator unlock.
    command U08 = "U08" {
        system_principal: permitted;
        enum U08Event {
            Unlocked { user_id: UserId } => &U08_UNLOCK,
        }
    }
}

impl SealedCommandEvent<U08> for U08Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Unlocked { user_id } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run U08 (CLI operator unlock) through the Class-A runner: the failure
/// counter and lock timestamp reset, and the `admin.user.unlock` audit
/// append, now commit in one transaction — replacing the previous
/// unguarded `users::admin_unlock` followed by a fire-and-forget raw
/// `audit::append` call in `cli.rs` that bypassed this crate's registry
/// entirely (no descriptor, no `AuthorizedCommandContext`).
///
/// The coverage matrix's declared note fields for this row are empty —
/// the pre-conversion CLI code embedded the looked-up username in a
/// free-text note (`"unlocked via command line for username={username}"`),
/// which this drops: the target column already records the unlocked
/// user's id, and the matrix specifies no note field for this event.
/// Disclosed rather than silently kept or silently dropped.
pub async fn admin_unlock_user(
    db: &crate::Database,
    target: UserId,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U08>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U08>| {
        crate::repos::users::admin_unlock_within_tx(tx.tx(), target)?;
        Ok(((), U08Event::Unlocked { user_id: target }))
    })
    .await
}

// ── U09 — self password change ───────────────────────────────────────

/// RFC 104 D9: one description of the `hibp` attribute, shared by
/// `auth.password.changed_self` (U09) and `auth.password.reset_completed`
/// (U10) — the two events that carry it.
const HIBP_ATTRIBUTE_DESCRIPTION: &str = "\"warned\" when the new password appears in a known breach and the deployment's HIBP mode is `warn` (RFC 115 D9); \"unavailable\" when the breach check could not run and the password went through unchecked on the fail-open policy (RFC 108 commit 3); absent when the password was actually checked and is not breached";

/// RFC 104 D9: one definition of the two `hibp` attribute values, shared by
/// U09 and U10's `attributes()` — rather than each writer matching the two
/// booleans on its own.
fn hibp_attribute(
    builder: AuditAttributesBuilder,
    hibp_warned: bool,
    hibp_unavailable: bool,
) -> AuditAttributesBuilder {
    if hibp_warned {
        builder.attribute("hibp", "warned")
    } else if hibp_unavailable {
        builder.attribute("hibp", "unavailable")
    } else {
        builder
    }
}

static U09_CHANGED_SELF: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthPasswordChangedSelf,
    name: "auth.password.changed_self",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "sessions_revoked",
            description: "count of other sessions revoked by this change",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "refresh_tokens_revoked",
            description: "count of refresh tokens revoked by this change",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "lockout_cleared",
            description: "the password failure count this change cleared, present only when a counter was non-zero or a lock was live (RFC 118 D5); the second-factor lock and count are never cleared",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "hibp",
            description: HIBP_ATTRIBUTE_DESCRIPTION,
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U09 — self-service password change. `forbidden`: this is always a
    /// specific authenticated user acting on their own account, never a
    /// system/CLI caller — same reasoning as U01-U08, just a self-service
    /// actor rather than an admin one. `for_authorized_actor` doesn't
    /// distinguish the two; both are "a verified authorization decision
    /// for this `UserId`" (see its own doc comment).
    command U09 = "U09" {
        system_principal: forbidden;
        actor: self_service;
        enum U09Event {
            Changed {
                user_id: UserId,
                sessions_revoked: usize,
                refresh_tokens_revoked: usize,
                lockout_cleared: Option<i64>,
                hibp_warned: bool,
                hibp_unavailable: bool,
            } => &U09_CHANGED_SELF,
        }
    }
}

impl SealedCommandEvent<U09> for U09Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Changed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed {
            sessions_revoked,
            refresh_tokens_revoked,
            lockout_cleared,
            hibp_warned,
            hibp_unavailable,
            ..
        } = self;
        let mut builder = AuditAttributes::builder()
            .attribute("sessions_revoked", sessions_revoked.to_string())
            .attribute("refresh_tokens_revoked", refresh_tokens_revoked.to_string());
        if let Some(count) = lockout_cleared {
            builder = builder.attribute("lockout_cleared", count.to_string());
        }
        builder = hibp_attribute(builder, *hibp_warned, *hibp_unavailable);
        builder.build()
    }
}

/// Run U09 (self-service password change) through the Class-A runner.
/// `credential` is the already-hashed replacement row — same
/// outside-the-transaction contract as U01. When `revoke_others` is
/// false, the sweep counts are always `(0, 0)`: this mirrors the
/// pre-conversion behavior exactly rather than emitting a zero-effort
/// audit note that implies a sweep was attempted and found nothing.
#[allow(clippy::too_many_arguments)]
pub async fn change_password_self(
    db: &crate::Database,
    user_id: UserId,
    credential: crate::models::CredentialRow,
    keep_current_session: Option<sui_id_shared::ids::SessionId>,
    revoke_others: bool,
    hibp_warned: bool,
    hibp_unavailable: bool,
) -> StoreResult<crate::registry::Audited<(usize, usize)>> {
    let context = AuthorizedCommandContext::<U09>::for_actor_on(user_id, user_id, None);
    let outcome: StoreResult<crate::registry::Audited<(usize, usize)>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, U09>| {
            crate::repos::credentials::upsert_within_tx(tx.tx(), &credential)?;
            let now = chrono::Utc::now();
            // RFC 118 D1, D3: the password lockout does not outlive the credential
            // change that made it moot; the second-factor lock is not touched.
            let lockout =
                crate::repos::users::clear_password_lockout_within_tx(tx.tx(), user_id, now)?;
            // RFC 103 D3: a password change invalidates outstanding reset links,
            // whether or not the other sessions are being swept.
            crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
                tx.tx(),
                user_id,
                None,
                now,
            )?;
            let (sessions_revoked, refresh_tokens_revoked) = if revoke_others {
                let sessions_revoked = match keep_current_session {
                    Some(keep) => crate::repos::sessions::revoke_all_for_user_except_within_tx(
                        tx.tx(),
                        user_id,
                        keep,
                        now,
                    )?,
                    None => crate::repos::sessions::revoke_all_for_user_within_tx(
                        tx.tx(),
                        user_id,
                        now,
                    )?,
                };
                let refresh_tokens_revoked =
                    crate::repos::refresh_tokens::revoke_all_for_user_within_tx(
                        tx.tx(),
                        user_id,
                        now,
                    )?;
                (sessions_revoked, refresh_tokens_revoked)
            } else {
                (0, 0)
            };
            Ok((
                (sessions_revoked, refresh_tokens_revoked),
                U09Event::Changed {
                    user_id,
                    sessions_revoked,
                    refresh_tokens_revoked,
                    lockout_cleared: lockout.attribute(),
                    hibp_warned,
                    hibp_unavailable,
                },
            ))
        })
        .await;
    let audited = outcome?;
    // RFC 006: the person chose to sign out their other sessions, so
    // this is a self-service logout -- counted only once the
    // transaction above has actually committed.
    let (_sessions_revoked, refresh_tokens_revoked) = *audited.value();
    if refresh_tokens_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(
            crate::metrics::revoke_reason::LOGOUT,
            refresh_tokens_revoked as i64,
        );
    }
    Ok(audited)
}

// ── U10 — forgot-password completion ─────────────────────────────────

static U10_RESET_COMPLETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthPasswordResetCompleted,
    name: "auth.password.reset_completed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "origin",
            description: "where the consumed token came from: \"email\" (forgot-password), \"web\" (an administrator) or \"cli\" (the operator)",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "hibp",
            description: HIBP_ATTRIBUTE_DESCRIPTION,
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "lockout_cleared",
            description: "the password failure count this change cleared, present only when a counter was non-zero or a lock was live (RFC 118 D5); the second-factor lock and count are never cleared",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U10 — forgot-password (token-based) completion. `permitted`,
    /// `ActorRequirement::None`: the presenter is authorized by
    /// possession of the one-time reset token, not by an authenticated
    /// session — there is no `UserId` a verified authorization decision
    /// could name, the same shape as T04's refresh-token presenter, not
    /// U01-U09's authenticated actor.
    command U10 = "U10" {
        system_principal: permitted;
        enum U10Event {
            Completed {
                user_id: UserId,
                origin: crate::models::ResetTokenOrigin,
                hibp_warned: bool,
                hibp_unavailable: bool,
                lockout_cleared: Option<i64>,
            } => &U10_RESET_COMPLETED,
        }
    }
}

impl SealedCommandEvent<U10> for U10Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Completed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Completed {
            origin,
            hibp_warned,
            hibp_unavailable,
            lockout_cleared,
            ..
        } = self;
        let mut builder = AuditAttributes::builder().attribute("origin", origin.as_str());
        builder = hibp_attribute(builder, *hibp_warned, *hibp_unavailable);
        if let Some(count) = lockout_cleared {
            builder = builder.attribute("lockout_cleared", count.to_string());
        }
        builder.build()
    }
}

/// Run U10 (forgot-password completion) through the Class-A runner.
/// `hibp_warned` is the caller's already-decided outcome of the breach check
/// on the new password in `warn` mode (RFC 115 D9): the event records it, so
/// a breached password the deployment chose to allow is no longer silent.
/// `hibp_unavailable` is the same idea for the check never having run at all
/// (RFC 108 commit 3): kept apart from `hibp_warned` so the audit note never
/// reads as "checked, not breached" for a password HIBP was never asked about.
///
/// The credential swap, token consume, and session/refresh-token revocation
/// were already atomic before this candidate (a raw `db.with_tx` block
/// in `forgot_password.rs`) — RFC 094's actual gap here was the audit
/// event, appended separately and afterward via `events::emit`, whose
/// own doc comment says failure "does not propagate." This folds that
/// append into the same transaction as everything else, using the
/// registry's sealed capability instead of a raw `with_tx` closure.
pub async fn consume_and_reset_password(
    db: &crate::Database,
    user_id: UserId,
    token_id: sui_id_shared::ids::PasswordResetTokenId,
    credential: crate::models::CredentialRow,
    consumed_at: chrono::DateTime<chrono::Utc>,
    hibp_warned: bool,
    hibp_unavailable: bool,
) -> StoreResult<crate::registry::Audited<crate::repos::users::PasswordLockoutCleared>> {
    let context = AuthorizedCommandContext::<U10>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U10>| {
        // RFC 103 D13: consume the token once (guarded), and re-read the
        // user inside this transaction. Anything that made the token
        // ineligible since it was read — consumed, expired, the user
        // disabled, deleted or not a local account — rolls back with
        // `NotFound` and writes no credential.
        crate::repos::password_reset_tokens::mark_consumed_within_tx(
            tx.tx(),
            token_id,
            consumed_at,
        )?;
        if !crate::repos::users::is_active_local_within_tx(tx.tx(), user_id)? {
            return Err(crate::StoreError::NotFound);
        }
        // RFC 103 U10 `origin`: read from the token this completion consumed.
        let origin = crate::repos::password_reset_tokens::origin_within_tx(tx.tx(), token_id)?;
        crate::repos::credentials::upsert_within_tx(tx.tx(), &credential)?;
        // RFC 118 D1, D3, D4: clear the password lockout in this transaction,
        // and keep what was found, read before the clear, for the completion
        // response. A lock the second-factor lockout may have set stays.
        let lockout =
            crate::repos::users::clear_password_lockout_within_tx(tx.tx(), user_id, consumed_at)?;
        crate::repos::sessions::revoke_all_for_user_within_tx(tx.tx(), user_id, consumed_at)?;
        crate::repos::refresh_tokens::revoke_all_for_user_within_tx(tx.tx(), user_id, consumed_at)?;
        // RFC 103 D3: completing one link invalidates the user's other
        // outstanding links.
        crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
            tx.tx(),
            user_id,
            Some(token_id),
            consumed_at,
        )?;
        Ok((
            lockout,
            U10Event::Completed {
                user_id,
                origin,
                hibp_warned,
                hibp_unavailable,
                lockout_cleared: lockout.attribute(),
            },
        ))
    })
    .await
}

// ── U37 — issue a recovery link (RFC 103 D2, D3, D5, D6, D8, D9) ────────

static U37_ISSUED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserRecoveryLinkIssued,
    name: "user.recovery_link.issued",
    class: AuditClass::Atomic,
    // The issuing administrator on the web; none for the operator CLI.
    actor: ActorRequirement::Optional,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "the operator's recorded reason for issuing the link",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "via",
            description: "\"web\" (an administrator) or \"cli\" (the operator)",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "expires_at",
            description: "when the link stops working (RFC 3339, UTC)",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated",
            description: "how many of the target's outstanding links this issuance invalidated",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "provisioning",
            description: "\"1\" when the link was issued for a just-created account and counted against the provisioning ceiling (RFC 115 D11); absent otherwise",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

/// Most recovery links one administrator, or the operator CLI, may issue in
/// a rolling hour (RFC 103 D8).
pub const RECOVERY_LINKS_PER_HOUR: i64 = 5;

/// Most *provisioning* links one administrator, or the operator CLI, may
/// issue in a rolling hour (RFC 115 D11). A link is provisioning when U37
/// reads its target, inside its own transaction, as a local non-administrator
/// account that has never held a credential, never signed in and never had a
/// token of any kind. Provisioning is not free: a bulk import is possible and
/// a runaway is not. The number is an implementer's choice, larger than
/// [`RECOVERY_LINKS_PER_HOUR`] and small enough that an unattended loop is
/// stopped within minutes; the architect may set it.
pub const PROVISIONING_LINKS_PER_HOUR: i64 = 50;

// "Its own, larger ceiling" (RFC 115 D11), enforced at compile time: a ceiling
// that fell back to the ordinary five would make bulk provisioning impossible
// again, and this fails the build instead of a test.
const _: () = assert!(PROVISIONING_LINKS_PER_HOUR > RECOVERY_LINKS_PER_HOUR);

crate::declare_write_command! {
    /// U37 — issue a recovery link. Two entries: the administrator's web
    /// operation (`issue_recovery_link_as_admin`, an actor and a session)
    /// and the operator CLI (`issue_recovery_link_as_operator`, the system
    /// principal, no session), so U37 permits the system principal, as U07
    /// does. The event never carries the token or its hash.
    command U37 = "U37" {
        system_principal: permitted;
        enum U37Event {
            /// Issued by an administrator on the web, with the session's
            /// step-up evidence.
            Issued {
                target: UserId,
                reason: String,
                expires_at: chrono::DateTime<chrono::Utc>,
                invalidated: usize,
                provisioning: bool,
                step_up: SessionStepUpEvidence,
            } => &U37_ISSUED,
            /// Issued by the operator CLI: no session, the system
            /// principal. The only U37 event that records `not_applicable`.
            OperatorIssued {
                target: UserId,
                reason: String,
                expires_at: chrono::DateTime<chrono::Utc>,
                invalidated: usize,
                provisioning: bool,
            } => &U37_ISSUED,
        }
    }
}

impl SealedCommandEvent<U37> for U37Event {
    fn target(&self) -> Option<AuditTarget> {
        let (Self::Issued { target, .. } | Self::OperatorIssued { target, .. }) = self;
        Some(AuditTarget(target.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let expires = |at: &chrono::DateTime<chrono::Utc>| {
            at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        };
        match self {
            Self::Issued {
                reason,
                expires_at,
                invalidated,
                provisioning,
                step_up,
                ..
            } => {
                let builder = AuditAttributes::builder()
                    .attribute("reason", reason.clone())
                    .attribute("via", "web")
                    .attribute("expires_at", expires(expires_at))
                    .attribute("invalidated", invalidated.to_string());
                let builder = if *provisioning {
                    builder.attribute("provisioning", "1")
                } else {
                    builder
                };
                builder.attribute("step_up", step_up.as_attribute()).build()
            }
            Self::OperatorIssued {
                reason,
                expires_at,
                invalidated,
                provisioning,
                ..
            } => {
                let builder = AuditAttributes::builder()
                    .attribute("reason", reason.clone())
                    .attribute("via", "cli")
                    .attribute("expires_at", expires(expires_at))
                    .attribute("invalidated", invalidated.to_string());
                let builder = if *provisioning {
                    builder.attribute("provisioning", "1")
                } else {
                    builder
                };
                builder.attribute("step_up", STEP_UP_NOT_APPLICABLE).build()
            }
        }
    }
}

/// What U37 issued. The plaintext token is not here: it never reaches the
/// store, only its hash does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryLinkGrant {
    pub token_id: sui_id_shared::ids::PasswordResetTokenId,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// How many of the target's outstanding links this issuance invalidated.
    pub invalidated: usize,
}

fn refuse(why: crate::errors::RecoveryRefusal) -> crate::StoreError {
    crate::StoreError::RecoveryRefused(why)
}

/// The longest recovery reason U37 accepts, in characters, after trimming.
/// The confirm screen's field carries the same bound. It is not the only
/// bound: the reason is also capped at the audit attribute's byte limit
/// (`registry::MAX_ATTRIBUTE_VALUE_BYTES`, 512), because 200 characters of a
/// script with three-byte characters (Japanese, Chinese) is 600 bytes and
/// would otherwise reach that limit and fail as a generic storage error.
pub const RECOVERY_REASON_MAX_CHARS: usize = 200;

/// RFC 103 stage 3 ruling 3: the reason is free text written into a
/// `key=value` audit note whose values are not escaped, and attribute values
/// are bounded at 512 bytes. So it is trimmed, must not be empty, must not
/// exceed [`RECOVERY_REASON_MAX_CHARS`] characters or the attribute byte
/// bound (whichever is reached first), and must not contain an
/// ASCII control character (a newline, tab or escape). Each is a typed
/// refusal, raised before any write, so an over-long reason never reaches the
/// attribute bound and fails as a generic storage error. Both U37 entries
/// call this, so every caller gets the same rule.
fn validated_recovery_reason(reason: &str) -> StoreResult<String> {
    use crate::errors::RecoveryRefusal as Why;
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(refuse(Why::ReasonRequired));
    }
    if reason.chars().count() > RECOVERY_REASON_MAX_CHARS
        || reason.len() > crate::registry::MAX_ATTRIBUTE_VALUE_BYTES
    {
        return Err(refuse(Why::ReasonTooLong));
    }
    if reason.chars().any(|c| c.is_ascii_control()) {
        return Err(refuse(Why::ReasonHasControlCharacters));
    }
    Ok(reason.to_owned())
}

/// RFC 103 D5, read inside U37's transaction: who a recovery link may be
/// issued for. `admin_issuer` is `Some` on the web (which also refuses the
/// issuer and any administrator) and `None` on the CLI (whose authority is
/// not an administrator session).
fn check_recovery_target(
    conn: &crate::sql::Connection,
    target: UserId,
    admin_issuer: Option<UserId>,
) -> StoreResult<crate::repos::users::RecoveryTarget> {
    use crate::errors::RecoveryRefusal as Why;
    let t = crate::repos::users::recovery_target_within_tx(conn, target).map_err(|e| match e {
        crate::StoreError::NotFound => refuse(Why::TargetUnknown),
        other => other,
    })?;
    if let Some(admin) = admin_issuer {
        if admin == target {
            return Err(refuse(Why::TargetIsSelf));
        }
        // RFC 115 D10: an administrator target is refused only when it is a
        // live account. One that has never held a credential and never
        // signed in is being activated, not captured.
        if t.role.is_admin() && !t.never_activated {
            return Err(refuse(Why::TargetIsAdmin));
        }
    }
    if t.is_deleted {
        return Err(refuse(Why::TargetDeleted));
    }
    if t.is_disabled {
        return Err(refuse(Why::TargetDisabled));
    }
    if !t.source.is_local() {
        return Err(refuse(Why::TargetNonLocal));
    }
    // RFC 103 T10 (`0.93.0` O7 §0): a user with a `federation_link` is
    // federated, whatever `source` says -- F04 stores such a user with
    // `source = local` (`handlers/federation.rs`), so the check above
    // alone lets them through. Read the link, never `source`, for this.
    if t.has_federation_link {
        return Err(refuse(Why::TargetFederated));
    }
    Ok(t)
}

/// RFC 115 D11: is a link for `t` a *provisioning* link? Decided from the
/// target's state read in this same transaction, never from anything the
/// caller says: a local, **non-administrator** account that has never held a
/// credential, never signed in, and has never had a token of any kind. A live
/// account can therefore never qualify (it has a credential), an account that
/// already had a link can never qualify a second time, and an administrator
/// is never exempt: an unthrottled stream of new administrator accounts is the
/// persistence primitive a stolen session with a fresh step-up would want.
/// Creating a user to obtain an unthrottled issuance yields a link only to the
/// account just created.
fn is_provisioning(t: &crate::repos::users::RecoveryTarget) -> bool {
    t.source.is_local() && !t.role.is_admin() && t.never_activated && !t.has_any_token
}

/// Revoke the target's outstanding links and insert the new one: the shared
/// tail of both U37 entries.
#[allow(clippy::too_many_arguments)]
fn revoke_and_insert_recovery_token(
    conn: &crate::sql::Connection,
    target: UserId,
    token_hash: Vec<u8>,
    via: crate::models::ResetTokenOrigin,
    issued_by: Option<UserId>,
    provisioning: bool,
    expires_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<RecoveryLinkGrant> {
    let invalidated = crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
        conn, target, None, now,
    )?;
    let token_id = sui_id_shared::ids::PasswordResetTokenId::new();
    crate::repos::password_reset_tokens::insert_with_within_tx(
        conn,
        &crate::models::PasswordResetTokenRow {
            id: token_id,
            user_id: target,
            token_hash,
            issued_at: now,
            expires_at,
            consumed_at: None,
            requester_ip: None,
            issued_via: via,
            issued_by,
            revoked_at: None,
        },
        provisioning,
    )?;
    Ok(RecoveryLinkGrant {
        token_id,
        expires_at,
        invalidated,
    })
}

/// Run U37 for an administrator on the web (RFC 103 D5, D6, D8, D9). In one
/// transaction: the acting session's step-up evidence is computed and must
/// be `fresh` (D6: an administrator with no second factor is refused with
/// `StepUpRequired`, as is a lapsed step-up); the target is re-read and
/// refused if it is the issuer, an administrator, deleted, disabled or not
/// local (D5); the issuer's hourly limit is counted from the database (D8);
/// then every outstanding link of the target is revoked (D3), the new
/// token's hash is inserted, and `user.recovery_link.issued` is written.
/// Every refusal writes nothing.
///
/// `token_hash` is the SHA-256 of a token generated outside the transaction;
/// the plaintext never reaches this function.
#[allow(clippy::too_many_arguments)]
pub async fn issue_recovery_link_as_admin(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    token_hash: Vec<u8>,
    reason: String,
    expires_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<RecoveryLinkGrant>> {
    use crate::errors::RecoveryRefusal as Why;
    let context = AuthorizedCommandContext::<U37>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U37>| {
        let reason = validated_recovery_reason(&reason)?;
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        // RFC 103 D6, kept under RFC 154 stage 2: this operation demands a
        // genuine *second*-factor proof, specifically -- not merely
        // `Fresh`. An administrator with no second factor can now reach
        // `Fresh { method: "password", .. }` (D1) or, if federated,
        // `Fresh { method: "federated", .. }` (D4) on a plain step-up;
        // neither is a stronger proof for this than a password re-prompt
        // ever was, so both are refused here, same as any other first-
        // factor-only proof.
        let satisfies_second_factor = matches!(&step_up, SessionStepUpEvidence::Fresh { method, .. }
            if RecordedStepUpMethod::parse(method).is_some_and(RecordedStepUpMethod::satisfies_second_factor));
        if !satisfies_second_factor {
            return Err(crate::StoreError::StepUpRequired);
        }
        let t = check_recovery_target(tx.tx(), target, Some(admin))?;
        // RFC 115 D11: which throttle applies is decided here, from `t`.
        let provisioning = is_provisioning(&t);
        let (ceiling, since) = (
            if provisioning {
                PROVISIONING_LINKS_PER_HOUR
            } else {
                RECOVERY_LINKS_PER_HOUR
            },
            now - chrono::TimeDelta::hours(1),
        );
        let issued = crate::repos::password_reset_tokens::count_issued_by_within_tx(
            tx.tx(),
            admin,
            since,
            provisioning,
        )?;
        if issued >= ceiling {
            return Err(refuse(Why::Throttled));
        }
        let grant = revoke_and_insert_recovery_token(
            tx.tx(),
            target,
            token_hash,
            crate::models::ResetTokenOrigin::Web,
            Some(admin),
            provisioning,
            expires_at,
            now,
        )?;
        Ok((
            grant,
            U37Event::Issued {
                target,
                reason,
                expires_at,
                invalidated: grant.invalidated,
                provisioning,
                step_up,
            },
        ))
    })
    .await
}

/// Run U37 for the operator CLI (`sui-id admin issue-recovery-link`, RFC 103
/// D12 precedent): the system principal, no session, no actor, and
/// `step_up = not_applicable:system_principal`. The same target refusals as
/// the web entry **except** the administrator and self refusals, because its
/// authority is not an administrator session (D5). D8's CLI limit is counted
/// from the database (`issued_via = 'cli'` in the last hour), because the CLI
/// is a separate process.
pub async fn issue_recovery_link_as_operator(
    db: &crate::Database,
    target: UserId,
    token_hash: Vec<u8>,
    reason: String,
    expires_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<RecoveryLinkGrant>> {
    use crate::errors::RecoveryRefusal as Why;
    let context = AuthorizedCommandContext::<U37>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U37>| {
        let reason = validated_recovery_reason(&reason)?;
        let t = check_recovery_target(tx.tx(), target, None)?;
        let provisioning = is_provisioning(&t);
        let ceiling = if provisioning {
            PROVISIONING_LINKS_PER_HOUR
        } else {
            RECOVERY_LINKS_PER_HOUR
        };
        let issued = crate::repos::password_reset_tokens::count_issued_via_cli_within_tx(
            tx.tx(),
            now - chrono::TimeDelta::hours(1),
            provisioning,
        )?;
        if issued >= ceiling {
            return Err(refuse(Why::Throttled));
        }
        let grant = revoke_and_insert_recovery_token(
            tx.tx(),
            target,
            token_hash,
            crate::models::ResetTokenOrigin::Cli,
            None,
            provisioning,
            expires_at,
            now,
        )?;
        Ok((
            grant,
            U37Event::OperatorIssued {
                target,
                reason,
                expires_at,
                invalidated: grant.invalidated,
                provisioning,
            },
        ))
    })
    .await
}

// ── U38 — admin display-name change (RFC 150 §1, §1a) ───────────────────
//
// Old and new as separate optional attributes, U05's own choice (a
// record with neither value is not reconstructable from the rest of the
// audit log). No step-up: a display name is not a credential (RFC 150
// §1). Refuses a directory (LDAP) user's target inside the transaction
// (RFC 150 §1a) — the user's page does not offer the field for one, but
// that is the handler's convenience, not this command's authority.

static U38_DISPLAY_NAME_CHANGE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserDisplayNameChange,
    name: "user.display_name_change",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_display_name",
            description: "the user's display name before the change",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "new_display_name",
            description: "the user's display name after the change",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U38 — admin display-name change.
    command U38 = "U38" {
        system_principal: forbidden;
        enum U38Event {
            DisplayNameChanged {
                user_id: UserId,
                old_display_name: Option<String>,
                new_display_name: Option<String>,
            } => &U38_DISPLAY_NAME_CHANGE,
        }
    }
}

impl SealedCommandEvent<U38> for U38Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::DisplayNameChanged { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::DisplayNameChanged {
            old_display_name,
            new_display_name,
            ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(v) = old_display_name {
            builder = builder.attribute("old_display_name", v.clone());
        }
        if let Some(v) = new_display_name {
            builder = builder.attribute("new_display_name", v.clone());
        }
        builder.build()
    }
}

/// Run U38 (admin display-name change) through the Class-A runner.
/// `new_display_name` is already trimmed, empty collapsed to `None`
/// (RFC 150 §1, "as at creation" — `CreateUserSpec`'s own contract) by
/// the caller; this takes it as given.
pub async fn change_user_display_name(
    db: &crate::Database,
    admin: UserId,
    target: UserId,
    new_display_name: Option<String>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U38>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U38>| {
        let (old_display_name, source) =
            crate::repos::users::get_display_name_and_source_within_tx(tx.tx(), target)?;
        if source == crate::models::UserSource::Ldap {
            return Err(crate::StoreError::Conflict);
        }
        crate::repos::users::set_display_name_within_tx(
            tx.tx(),
            target,
            new_display_name.as_deref(),
        )?;
        Ok((
            (),
            U38Event::DisplayNameChanged {
                user_id: target,
                old_display_name,
                new_display_name,
            },
        ))
    })
    .await
}

// ── U39 — admin language change (RFC 150 §1) ────────────────────────────
//
// Same shape as U38. Over `users::set_preferred_lang`'s own
// within-transaction form — this becomes the only *administrator* write
// path; the user's own `/me/security/language` page is unchanged and
// keeps calling `set_preferred_lang` directly (RFC 150's own "what is
// there" note: that page is left as it is). Not refused for a directory
// user: the directory does not supply a language (RFC 150 §1a).

static U39_LANGUAGE_CHANGE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserLanguageChange,
    name: "user.language_change",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_language",
            description: "the user's preferred language before the change",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "new_language",
            description: "the user's preferred language after the change",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U39 — admin language change.
    command U39 = "U39" {
        system_principal: forbidden;
        enum U39Event {
            LanguageChanged {
                user_id: UserId,
                old_language: Option<String>,
                new_language: Option<String>,
            } => &U39_LANGUAGE_CHANGE,
        }
    }
}

impl SealedCommandEvent<U39> for U39Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::LanguageChanged { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::LanguageChanged {
            old_language,
            new_language,
            ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(v) = old_language {
            builder = builder.attribute("old_language", v.clone());
        }
        if let Some(v) = new_language {
            builder = builder.attribute("new_language", v.clone());
        }
        builder.build()
    }
}

/// Run U39 (admin language change) through the Class-A runner.
/// `new_language` is already validated as one of `Locale::ALL`'s tags,
/// or `None`, by the caller (`sui-id-store` cannot depend on
/// `sui-id-i18n`'s `Locale`, RFC 094's standing layering constraint).
pub async fn change_user_language(
    db: &crate::Database,
    admin: UserId,
    target: UserId,
    new_language: Option<String>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U39>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U39>| {
        let old_language = crate::repos::users::get_preferred_lang_within_tx(tx.tx(), target)?;
        crate::repos::users::set_preferred_lang_within_tx(
            tx.tx(),
            target,
            new_language.as_deref(),
        )?;
        Ok((
            (),
            U39Event::LanguageChanged {
                user_id: target,
                old_language,
                new_language,
            },
        ))
    })
    .await
}

// ── U40 — admin username change / rename (RFC 150 R2) ───────────────────
//
// Old and new attributes, always populated in practice (unlike U38/
// U39's genuinely-optional pair) but declared `required: false` like
// every other non-`step_up` attribute in this file (B4's own
// invariant: nothing else is ever schema-required). Refuses a
// directory user's target inside
// the transaction, same reasoning as U38. The new name must be free,
// or retired from this same target (taking back one's own old name
// removes it from `retired_usernames` in the same transaction); held
// by anyone else, live or deleted, or retired from someone else, is
// refused. The old name is retired, not freed, so a federated or
// directory first sign-in can never be handed it next. Step-up is the
// handler's own gate (RFC 058), same as `users_delete`/`users_mfa_
// reset` -- this command has no notion of it.

static U40_USERNAME_CHANGE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserUsernameChange,
    name: "user.username_change",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_username",
            description: "the user's username before the rename",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "new_username",
            description: "the user's username after the rename",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U40 — admin username change (rename).
    command U40 = "U40" {
        system_principal: forbidden;
        enum U40Event {
            UsernameChanged {
                user_id: UserId,
                old_username: String,
                new_username: String,
                step_up: SessionStepUpEvidence,
            } => &U40_USERNAME_CHANGE,
        }
    }
}

impl SealedCommandEvent<U40> for U40Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::UsernameChanged { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::UsernameChanged {
            old_username,
            new_username,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("old_username", old_username.clone())
            .attribute("new_username", new_username.clone())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run U40 (admin username rename) through the Class-A runner.
/// `new_username` is already trimmed by the caller
/// (`sui_id_shared::trim_username`); this takes it as given and is the
/// defensive backstop for everything else: the directory refusal and
/// the free/retired-by-self decision both run inside this same
/// transaction, not just in the handler that offers the page.
pub async fn change_username(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: UserId,
    new_username: String,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U40>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U40>| {
        let conn = tx.tx();
        let step_up = session_step_up_evidence_within_tx(conn, session_id, admin, now)?;
        // RFC 150 R2 review, D1: refused here too, not just by the
        // HTTP handler that pre-empties it -- an empty name trims to
        // `""`, which `username_state_within_tx` would find free.
        if new_username.is_empty() {
            return Err(crate::StoreError::InvalidData(
                "username must not be empty".into(),
            ));
        }
        let (old_username, source) =
            crate::repos::users::get_username_and_source_within_tx(conn, target)?;
        if source == crate::models::UserSource::Ldap {
            return Err(crate::StoreError::Conflict);
        }
        match crate::repos::users::username_state_within_tx(conn, &new_username)? {
            crate::repos::users::UsernameState::Free => {}
            crate::repos::users::UsernameState::Retired { last_holder_id, .. }
                if last_holder_id == target =>
            {
                crate::repos::retired_usernames::remove_within_tx(conn, &new_username)?;
            }
            crate::repos::users::UsernameState::Retired { .. } => {
                return Err(crate::StoreError::UsernameReserved);
            }
            crate::repos::users::UsernameState::HeldByLive(_)
            | crate::repos::users::UsernameState::HeldByDeleted(_) => {
                return Err(crate::StoreError::Conflict);
            }
        }
        crate::repos::users::set_username_within_tx(conn, target, &new_username)?;
        crate::repos::retired_usernames::insert_within_tx(
            conn,
            &old_username,
            target,
            chrono::Utc::now(),
        )?;
        Ok((
            (),
            U40Event::UsernameChanged {
                user_id: target,
                old_username,
                new_username,
                step_up,
            },
        ))
    })
    .await
}

// ── U41 — admin username release (RFC 150 R2) ────────────────────────────
//
// One name at a time. A name retired by a rename loses its
// `retired_usernames` row; a name still held by a deleted user's row
// has that row's own username set to its own id instead (`NOT NULL
// UNIQUE`, and a UUID is unique by construction and untypeable by a
// person, so it can never collide and never needs releasing itself).
// A live user's name is refused outright. Step-up is the handler's
// gate, same as U40.

static U41_USERNAME_RELEASE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserUsernameRelease,
    name: "user.username_release",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "username",
            description: "the released username",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "last_holder_id",
            description: "the id of the user who last held it",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// U41 — admin username release.
    command U41 = "U41" {
        system_principal: forbidden;
        enum U41Event {
            Released {
                username: String,
                last_holder_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &U41_USERNAME_RELEASE,
        }
    }
}

impl SealedCommandEvent<U41> for U41Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Released {
            username,
            last_holder_id,
            step_up,
        } = self;
        AuditAttributes::builder()
            .attribute("username", username.clone())
            .attribute("last_holder_id", last_holder_id.to_string())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run U41 (admin username release) through the Class-A runner.
pub async fn release_username(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    username: String,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U41>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U41>| {
        let conn = tx.tx();
        let step_up = session_step_up_evidence_within_tx(conn, session_id, admin, now)?;
        let last_holder_id = match crate::repos::users::username_state_within_tx(conn, &username)? {
            crate::repos::users::UsernameState::Free => return Err(crate::StoreError::NotFound),
            crate::repos::users::UsernameState::HeldByLive(_) => {
                return Err(crate::StoreError::Conflict);
            }
            crate::repos::users::UsernameState::HeldByDeleted(id) => {
                crate::repos::users::release_deleted_users_name_within_tx(conn, id)?;
                id
            }
            crate::repos::users::UsernameState::Retired { last_holder_id, .. } => {
                crate::repos::retired_usernames::remove_within_tx(conn, &username)?;
                last_holder_id
            }
        };
        Ok((
            (),
            U41Event::Released {
                username: username.clone(),
                last_holder_id,
                step_up,
            },
        ))
    })
    .await
}

// ── U42 — self-service email verification (RFC 101 R3, D1/D5) ──────────
//
// Consuming a link is the person's own action, proving control of the
// address *currently* on the account (D1's 2026-12-01 amendment): the
// link takes effect only in a session signed in as the account it was
// issued for. `system_principal: forbidden` — same reasoning as U09:
// always a specific authenticated user acting on their own account,
// never a system/CLI caller.
//
// The handler's own prior reads (token lookup, account match, address
// match) are a fast path for choosing which refusal page to render —
// not the authority. `mark_consumed_within_tx`'s guarded UPDATE, with
// `user_id` and a correlated `address_normalized = email_normalized`
// check baked into its own WHERE clause, is the one atomic re-validation
// (RFC 103 D13's pattern for U10): a token that has since been consumed,
// revoked, expired, reassigned to someone else's account, or whose
// address has since changed, rolls back the whole transaction as
// `NotFound` and writes no event — this command is never the one that
// revokes a stale, address-mismatched token (the handler does that as
// its own plain write; see RFC 101 R3's dispatch §3.4 step 4 and D5's
// scope, which names only setting a pending change, consuming a
// verification token, and changing the live address as Class-A).
//
// No step-up (RFC 101 D4 puts it on the *change*, not on confirming an
// already-present address): consuming the link already needs both the
// session and the mailbox.

static U42_VERIFIED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthEmailVerified,
    name: "auth.email.verified",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "token_id",
        description: "the id of the verification token that was consumed",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// U42 — self-service email verification.
    command U42 = "U42" {
        system_principal: forbidden;
        actor: self_service;
        enum U42Event {
            Verified {
                user_id: UserId,
                token_id: sui_id_shared::ids::EmailVerificationTokenId,
            } => &U42_VERIFIED,
        }
    }
}

impl SealedCommandEvent<U42> for U42Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Verified { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Verified { token_id, .. } = self;
        AuditAttributes::builder()
            .attribute("token_id", token_id.to_string())
            .build()
    }
}

/// Run U42 (self-service email verification) through the Class-A runner.
/// `token_id` is read by the caller's own prior `find_by_hash` lookup; see
/// this section's own doc comment for why the re-validation that matters
/// is inside this transaction, not that earlier read.
pub async fn verify_email(
    db: &crate::Database,
    user_id: UserId,
    token_id: sui_id_shared::ids::EmailVerificationTokenId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U42>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U42>| {
        crate::repos::email_verification_tokens::mark_consumed_within_tx(
            tx.tx(),
            token_id,
            user_id,
            now,
        )?;
        crate::repos::users::set_email_verified_within_tx(tx.tx(), user_id, now)?;
        // RFC 101 R3's dispatch §3.4 step 5: completing one link
        // invalidates the user's other outstanding links, the same way
        // U10 invalidates the user's other outstanding reset links.
        crate::repos::email_verification_tokens::revoke_outstanding_for_user_within_tx(
            tx.tx(),
            user_id,
            Some(token_id),
            now,
        )?;
        Ok(((), U42Event::Verified { user_id, token_id }))
    })
    .await
}

// ── U11 — email change: request (RFC 101 series 2, R4/R5) ───────────────
//
// D2: a change is a new address in a pending state, not a mutation of
// the live one -- this command's own write is `email_change_requests`,
// never `users.email`. D6: cancels any earlier live request for the same
// user before inserting the new one, in the same transaction (at most
// one live request per user). `system_principal: forbidden` -- always a
// specific authenticated actor: the account holder (R4) or an
// administrator (R5, RFC 150 §3), never a system/CLI caller.
//
// The new address already being in use (dispatch §3.3) is this
// command's own authority, not a caller pre-check (the same "ask the
// database" instinct `U44`'s own in-transaction `UNIQUE` check follows
// for the symmetric case at confirm time): checked here, inside the
// same transaction as the cancel-and-insert, against `users.email_
// normalized` directly (`email_normalized_in_use_within_tx`, which
// finds a deleted user's row too -- RFC 101's reuse threat). When it is
// in use, no row is written and no earlier live request is disturbed;
// the event still commits, with `change_request_id: None` and an `outcome=
// address_in_use` note instead -- the caller cannot tell this apart
// from an ordinary successful request (enumeration safety), and the
// person's own next request (to a different address) still finds no
// competing live row in its way.

static U11_SELF: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthEmailChangeRequested,
    name: "auth.email.change_requested",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "request_id",
            description: "the id of the pending change that was created",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "outcome",
            description: "`address_in_use` when the target address already belongs to another \
                account and no request was created; `directory` when the target is a directory \
                (LDAP) user; `own_account` when an administrator named their own account",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

static U11_ADMIN: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserEmailChangeRequested,
    name: "user.email_change_requested",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "request_id",
            description: "the id of the pending change that was created",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "outcome",
            description: "`address_in_use` when the target address already belongs to another \
                account and no request was created; `directory` when the target is a directory \
                (LDAP) user; `own_account` when an administrator named their own account",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

/// What `U11`'s own transaction decided, read back by
/// [`request_email_change`]'s caller (`Audited<T>`, same pattern the
/// command used before fix round F2 with a plain `bool`) to choose
/// which mail to send, and carried by the event itself for the
/// `outcome`/`request_id` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestEmailChangeOutcome {
    /// A row was inserted; names its id.
    Created(sui_id_shared::ids::EmailChangeRequestId),
    /// The target address already belongs to another account (live or
    /// deleted). No row was written; the caller cannot tell this apart
    /// from [`Self::Created`] from the outside (dispatch §3.3).
    AddressInUse,
    /// The target is a directory (LDAP) user. Fix round F2: this is
    /// `U11`'s own authority now, not only the caller's early check.
    RefusedDirectory,
    /// `admin_id` named the target's own account. Fix round F2: the
    /// administrator's `GET` already redirects to the person's own
    /// page before reaching here; this is the `POST`'s defence,
    /// inside the same transaction as the directory check.
    RefusedOwnAccount,
}

crate::declare_write_command! {
    /// U11 — email change request, self or administrator (RFC 101
    /// §6.3, RFC 150 §3).
    command U11 = "U11" {
        system_principal: forbidden;
        actor: self_service;
        enum U11Event {
            RequestedBySelf {
                user_id: UserId,
                outcome: RequestEmailChangeOutcome,
                step_up: SessionStepUpEvidence,
            } => &U11_SELF,
            RequestedByAdmin {
                user_id: UserId,
                admin_id: UserId,
                outcome: RequestEmailChangeOutcome,
                step_up: SessionStepUpEvidence,
            } => &U11_ADMIN,
        }
    }
}

impl SealedCommandEvent<U11> for U11Event {
    fn target(&self) -> Option<AuditTarget> {
        let user_id = match self {
            Self::RequestedBySelf { user_id, .. } | Self::RequestedByAdmin { user_id, .. } => {
                *user_id
            }
        };
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        let outcome = match self {
            Self::RequestedBySelf { outcome, .. } | Self::RequestedByAdmin { outcome, .. } => {
                *outcome
            }
        };
        match outcome {
            // Fix round G2: `address_in_use` stays `Ok` -- that is F1's
            // whole point, the requester sees the result and cannot
            // tell it apart from a real request. The other two are not
            // enumeration questions; an audit row must say what
            // actually happened.
            RequestEmailChangeOutcome::Created(_) | RequestEmailChangeOutcome::AddressInUse => {
                AuditResult::Ok
            }
            // RFC 104 D4: sui-id refused the request; it tried nothing
            // that could fail.
            RequestEmailChangeOutcome::RefusedDirectory
            | RequestEmailChangeOutcome::RefusedOwnAccount => AuditResult::Denied,
        }
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let (outcome, step_up) = match self {
            Self::RequestedBySelf {
                outcome, step_up, ..
            }
            | Self::RequestedByAdmin {
                outcome, step_up, ..
            } => (*outcome, step_up),
        };
        let builder = match outcome {
            RequestEmailChangeOutcome::Created(id) => {
                AuditAttributes::builder().attribute("request_id", id.to_string())
            }
            RequestEmailChangeOutcome::AddressInUse => {
                AuditAttributes::builder().attribute("outcome", "address_in_use")
            }
            RequestEmailChangeOutcome::RefusedDirectory => {
                AuditAttributes::builder().attribute("outcome", "directory")
            }
            RequestEmailChangeOutcome::RefusedOwnAccount => {
                AuditAttributes::builder().attribute("outcome", "own_account")
            }
        };
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run U11. `admin_id` is `None` for the person's own request (R4);
/// `Some` names the administrator who started it on the person's
/// behalf (R5), in which case `actor` is the administrator's id, not
/// the target's.
///
/// Fix round F2: the directory refusal, and the administrator's own
/// account refusal, are this transaction's own authority now, not
/// only the caller's early check (the same "ask the database, inside
/// the transaction" instinct the in-use check already followed). Both
/// are re-checked here, from a fresh read, never from a value the
/// caller computed earlier. When either refuses, or the address is
/// already in use, no row is written and no earlier live request is
/// disturbed; the event still commits, carrying which of the four
/// outcomes happened.
///
/// Returns that outcome, as the sealed command's own `T` (not
/// reconstructed from the audit event — the caller needs this to
/// decide which mail to send and which page to show, and `Audited<T>`
/// already exists for exactly this: letting the caller read back one
/// value the transaction itself computed).
pub async fn request_email_change(
    db: &crate::Database,
    actor: UserId,
    session_id: sui_id_shared::ids::SessionId,
    admin_id: Option<UserId>,
    row: crate::models::EmailChangeRequestRow,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<RequestEmailChangeOutcome>> {
    let target_user_id = row.user_id;
    // RFC 155 D2/R2: U11 is declared `self_service`, and `subject` is
    // always the real target -- the account requesting its own email
    // change (`admin_id: None`, where `actor == target_user_id`) and an
    // administrator requesting it for someone else (`admin_id: Some`,
    // where `actor` is the administrator, `!= target_user_id`) both
    // construct the context the same way. `class_a_body` exempts the
    // former (`subject == actor`) and checks the latter.
    let context = AuthorizedCommandContext::<U11>::for_actor_on(actor, target_user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U11>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, actor, now)?;
        let outcome = if admin_id == Some(target_user_id) {
            RequestEmailChangeOutcome::RefusedOwnAccount
        } else if crate::repos::users::source_within_tx(tx.tx(), target_user_id)?
            == crate::models::UserSource::Ldap
        {
            RequestEmailChangeOutcome::RefusedDirectory
        } else if crate::repos::users::email_normalized_in_use_within_tx(
            tx.tx(),
            &row.new_address_normalized,
        )? {
            // Fix round F1: insert a row here too, exactly like the
            // free path below, except born already cancelled -- it
            // can never be confirmed (`mark_consumed_within_tx`'s own
            // guard excludes a cancelled row), but it still counts
            // against the daily cap (`count_started_since` counts
            // every row by `issued_at`, any state) and still gives
            // the caller a `request_id` to attach to its own events.
            // The earlier live request, if any, is left undisturbed --
            // an in-use attempt must not cost the account its real
            // pending change.
            let mut in_use_row = row.clone();
            in_use_row.cancelled_at = Some(in_use_row.issued_at);
            crate::repos::email_change_requests::insert_within_tx(tx.tx(), &in_use_row)?;
            RequestEmailChangeOutcome::AddressInUse
        } else {
            crate::repos::email_change_requests::cancel_live_for_user_within_tx(
                tx.tx(),
                target_user_id,
                now,
            )?;
            crate::repos::email_change_requests::insert_within_tx(tx.tx(), &row)?;
            RequestEmailChangeOutcome::Created(row.id)
        };
        let event = match admin_id {
            None => U11Event::RequestedBySelf {
                user_id: target_user_id,
                outcome,
                step_up,
            },
            Some(admin_id) => U11Event::RequestedByAdmin {
                user_id: target_user_id,
                admin_id,
                outcome,
                step_up,
            },
        };
        Ok((outcome, event))
    })
    .await
}

// ── U44 — email change: confirm (RFC 101 series 2, R4/R5) ────────────────
//
// D1's amendment, same as U42: no step-up on confirmation -- the request
// had it (RFC 058), and confirming already needs both the session and
// the new mailbox. One guarded transaction (RFC 103 D13's pattern, same
// split as U42: the handler's own prior `find_by_hash` lookup chooses
// which refusal page to render, and is never the authority):
//
// 1. `email_change_requests::mark_consumed_within_tx`'s guarded `UPDATE`
//    re-validates `id`, `user_id` and liveness in one atomic step. A
//    token that is unknown, consumed, cancelled, expired, or belongs to
//    another account rolls back as `NotFound` -- this command does not
//    distinguish "wrong account" from "expired", the same conflation
//    U42 already accepts for the same reason: the caller's own
//    `WrongAccount` page (dispatch §3.4 step 2) is chosen before this
//    command is even called.
// 2. `users::set_email_change_confirmed_within_tx` writes the new
//    address and verifies it in the same statement. A `UNIQUE` violation
//    here -- the address was taken by another account since the request
//    was issued (dispatch §3.4 step 3) -- surfaces as
//    [`ConfirmEmailChangeErrorOrAddressTaken::AddressTaken`], which
//    rolls the whole transaction back (so step 1's consume is undone
//    too) rather than committing a half-finished change. The caller,
//    [`confirm_email_change`], then cancels the request with its own
//    plain write -- not Class-A, mirroring `email_verification_tokens::
//    revoke`'s relationship to `U42`/`U43`: detecting the conflict is
//    this transaction's job; tidying up the now-unusable request is not
//    a second security mutation.
// 3. On success: revoke every outstanding password-reset token (D7) and
//    every outstanding email-verification token (R3's review, so an
//    address no longer on the account stops counting against R3's own
//    outstanding-link cap), cancel any other live request for this user
//    (defence in depth -- D6 already keeps at most one), and append
//    `auth.email.changed`.

static U44_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthEmailChanged,
    name: "auth.email.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "request_id",
            description: "the id of the change request that was confirmed",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "initiated_by",
            description: "the administrator's user id, when the request was started from the \
                user's page rather than by the account holder",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// U44 — email change confirmation. Always the person's own act
    /// (RFC 101 D1's 2026-12-01 amendment), even when an administrator
    /// started the request.
    command U44 = "U44" {
        system_principal: forbidden;
        actor: self_service;
        enum U44Event {
            Changed {
                user_id: UserId,
                change_request_id: sui_id_shared::ids::EmailChangeRequestId,
                initiated_by: Option<UserId>,
            } => &U44_CHANGED,
        }
    }
}

impl SealedCommandEvent<U44> for U44Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Changed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed {
            change_request_id,
            initiated_by,
            ..
        } = self;
        let builder =
            AuditAttributes::builder().attribute("request_id", change_request_id.to_string());
        let builder = match initiated_by {
            Some(admin_id) => builder.attribute("initiated_by", admin_id.to_string()),
            None => builder,
        };
        builder.build()
    }
}

/// Refused ways to confirm, surfaced to [`confirm_email_change`]'s
/// caller. `InvalidOrExpired` conflates unknown/consumed/cancelled/
/// expired/wrong-account, the same way U42 does; the handler's own
/// `WrongAccount` and `AddressChanged`-shaped pages come from its prior
/// read, not from this command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmEmailChangeError {
    InvalidOrExpired,
    /// The target address was taken by another account between the
    /// request and this confirmation (dispatch §3.4 step 3). The
    /// request has already been cancelled by the time this is returned.
    AddressTaken,
    Storage,
}

impl std::fmt::Display for ConfirmEmailChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::InvalidOrExpired => "this link has expired or was already used",
            Self::AddressTaken => "this address can no longer be used",
            Self::Storage => "the change could not be completed; try again",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for ConfirmEmailChangeError {}

/// `confirm_email_change`'s own closure needs a third outcome that is
/// not one of [`ConfirmEmailChangeError`]'s own callers-facing variants:
/// it must still carry the request id so the plain cancel-write below
/// knows which row to cancel, and the `From<StoreError>` boundary
/// `class_a` requires has nowhere else to put it.
enum ConfirmEmailChangeErrorOrAddressTaken {
    AddressTaken,
    Err(ConfirmEmailChangeError),
}

impl From<StoreError> for ConfirmEmailChangeErrorOrAddressTaken {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict => Self::AddressTaken,
            StoreError::NotFound => Self::Err(ConfirmEmailChangeError::InvalidOrExpired),
            other => {
                tracing::error!(error = %other, "U44: storage failure, rolled back");
                Self::Err(ConfirmEmailChangeError::Storage)
            }
        }
    }
}

/// Run U44. The written address, and the event's `initiated_by`, are
/// read back from the row this command's own guarded statement
/// consumes (fix round F3) -- never values a caller read earlier and
/// could pass mismatched with the row it names.
pub async fn confirm_email_change(
    db: &crate::Database,
    user_id: UserId,
    change_request_id: sui_id_shared::ids::EmailChangeRequestId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<crate::registry::Audited<()>, ConfirmEmailChangeError> {
    let context = AuthorizedCommandContext::<U44>::for_actor_on(user_id, user_id, None);
    let result = db
        .class_a(context, move |tx: &mut ClassATx<'_, U44>| {
            let consumed = crate::repos::email_change_requests::mark_consumed_within_tx(
                tx.tx(),
                change_request_id,
                user_id,
                now,
            )?;
            crate::repos::users::set_email_change_confirmed_within_tx(
                tx.tx(),
                user_id,
                &consumed.new_address,
                &consumed.new_address_normalized,
                now,
            )?;
            crate::repos::password_reset_tokens::revoke_outstanding_for_user_within_tx(
                tx.tx(),
                user_id,
                None,
                now,
            )?;
            crate::repos::email_verification_tokens::revoke_outstanding_for_user_within_tx(
                tx.tx(),
                user_id,
                None,
                now,
            )?;
            crate::repos::email_change_requests::cancel_live_for_user_within_tx(
                tx.tx(),
                user_id,
                now,
            )?;
            Ok((
                (),
                U44Event::Changed {
                    user_id,
                    change_request_id,
                    initiated_by: consumed.initiated_by,
                },
            ))
        })
        .await;
    match result {
        Ok(audited) => Ok(audited),
        Err(ConfirmEmailChangeErrorOrAddressTaken::AddressTaken) => {
            // Plain write, deliberately outside U44's own transaction
            // (which already rolled back) -- see this section's own
            // doc comment for why cancelling a now-unusable request is
            // not a second Class-A mutation.
            let _ =
                crate::repos::email_change_requests::cancel(db, change_request_id, user_id, now)
                    .await;
            Err(ConfirmEmailChangeError::AddressTaken)
        }
        Err(ConfirmEmailChangeErrorOrAddressTaken::Err(e)) => Err(e),
    }
}

// ── U45 — email change: cancel (RFC 101 series 2, R4/R5) ─────────────────
//
// "Cancelling nothing is not an error: nothing is written" (dispatch
// §3.5) -- the same shape `disable_federation_provider`'s own `C17`
// uses for "already disabled": a local wrapper carries a `NoChange`
// outcome through `class_a`'s `E: From<StoreError>` boundary, and the
// public function converts it to `Ok(None)` rather than propagating it.
// No step-up: cancelling only removes a pending change, it does not by
// itself move anything (RFC 101 D4's step-up concern is about the
// change taking effect, not about retracting one).

static U45_SELF: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthEmailChangeCancelled,
    name: "auth.email.change_cancelled",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "request_id",
        description: "the id of the change request that was cancelled",
        required: true,
        required_when: None,
    }],
};

static U45_ADMIN: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::UserEmailChangeCancelled,
    name: "user.email_change_cancelled",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "request_id",
        description: "the id of the change request that was cancelled",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// U45 — cancel a pending email change, self or administrator.
    command U45 = "U45" {
        system_principal: forbidden;
        actor: self_service;
        enum U45Event {
            CancelledBySelf {
                user_id: UserId,
                change_request_id: sui_id_shared::ids::EmailChangeRequestId,
            } => &U45_SELF,
            CancelledByAdmin {
                user_id: UserId,
                admin_id: UserId,
                change_request_id: sui_id_shared::ids::EmailChangeRequestId,
            } => &U45_ADMIN,
        }
    }
}

impl SealedCommandEvent<U45> for U45Event {
    fn target(&self) -> Option<AuditTarget> {
        let user_id = match self {
            Self::CancelledBySelf { user_id, .. } | Self::CancelledByAdmin { user_id, .. } => {
                *user_id
            }
        };
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let change_request_id = match self {
            Self::CancelledBySelf {
                change_request_id, ..
            }
            | Self::CancelledByAdmin {
                change_request_id, ..
            } => *change_request_id,
        };
        AuditAttributes::builder()
            .attribute("request_id", change_request_id.to_string())
            .build()
    }
}

/// `cancel_email_change`'s own closure needs a third outcome (benign
/// no-op) that is not one of [`StoreError`]'s own meanings here -- the
/// same pattern `DisableFederationProviderErrorOrNoChange` uses for
/// C17's "already disabled".
enum CancelEmailChangeOutcome {
    NoChange,
    Err(StoreError),
}

impl From<StoreError> for CancelEmailChangeOutcome {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NoChange => Self::NoChange,
            other => Self::Err(other),
        }
    }
}

/// Run U45. `admin_id` is `None` for the person cancelling their own
/// pending change; `Some` names the administrator cancelling it from
/// the user's page. `target_user_id` is whose request is cancelled --
/// always `actor` itself for the self case. Returns `Ok(None)` when
/// there was nothing live to cancel: not an error (dispatch §3.5).
pub async fn cancel_email_change(
    db: &crate::Database,
    actor: UserId,
    admin_id: Option<UserId>,
    target_user_id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<Option<crate::registry::Audited<()>>> {
    // RFC 155 D2/R2: same shape as U11 above -- declared `self_service`,
    // `subject` is always `target_user_id`, exempt only when that's who
    // `actor` is too.
    let context = AuthorizedCommandContext::<U45>::for_actor_on(actor, target_user_id, None);
    let result = db
        .class_a(context, move |tx: &mut ClassATx<'_, U45>| {
            let change_request_id =
                crate::repos::email_change_requests::cancel_live_request_for_user_within_tx(
                    tx.tx(),
                    target_user_id,
                    now,
                )?;
            let event = match admin_id {
                None => U45Event::CancelledBySelf {
                    user_id: target_user_id,
                    change_request_id,
                },
                Some(admin_id) => U45Event::CancelledByAdmin {
                    user_id: target_user_id,
                    admin_id,
                    change_request_id,
                },
            };
            Ok(((), event))
        })
        .await;
    match result {
        Ok(audited) => Ok(Some(audited)),
        Err(CancelEmailChangeOutcome::NoChange) => Ok(None),
        Err(CancelEmailChangeOutcome::Err(e)) => Err(e),
    }
}

// ── T04 — refresh-token rotation / reuse revocation (closed branches) ───

static T04_ROTATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::RefreshRotated,
    name: "auth.refresh.rotated",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "family_id",
        description: "the rotation family the presented token belonged to",
        required: false,
        required_when: None,
    }],
};

static T04_THEFT_DETECTED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::RefreshTheftDetected,
    name: "auth.refresh.theft_detected",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "family_id",
            description: "the rotation family that was revoked",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "family_revoked_count",
            description: "how many still-active family members were revoked in this sweep",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// T04 — refresh-token rotation, with the reuse/theft branch.
    command T04 = "T04" {
        // A refresh-token presenter is not an authorizing human actor for
        // this command any more than a login attempt is for U22 — the
        // token's own validity is the authority, checked inside the
        // transaction (T04_ROTATED/T04_THEFT_DETECTED's `actor: None`
        // says the same thing about the event payload).
        system_principal: permitted;
        enum T04Event {
            Rotated { user_id: UserId, family_id: FamilyId } => &T04_ROTATED,
            TheftDetected { user_id: UserId, family_id: FamilyId, family_revoked: i64 } => &T04_THEFT_DETECTED,
        }
    }
}

impl SealedCommandEvent<T04> for T04Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Rotated { user_id, .. } | Self::TheftDetected { user_id, .. } => {
                Some(AuditTarget(user_id.to_string()))
            }
        }
    }

    fn result(&self) -> AuditResult {
        // RFC 104 D4: a normal rotation is `Done`; reuse of an old token
        // is refused, and the family revoked as a result — `Denied`, not
        // the `Ok` both branches shared before `0.102.0`.
        match self {
            Self::Rotated { .. } => AuditResult::Ok,
            Self::TheftDetected { .. } => AuditResult::Denied,
        }
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Rotated { family_id, .. } => AuditAttributes::builder()
                .attribute("family_id", family_id.as_str().to_string())
                .build(),
            Self::TheftDetected {
                family_id,
                family_revoked,
                ..
            } => AuditAttributes::builder()
                .attribute("family_id", family_id.as_str().to_string())
                .attribute("family_revoked_count", family_revoked.to_string())
                .build(),
        }
    }
}

/// What T04 committed, for the caller to act on. Both variants are a
/// *successful* command execution (both commit); which one occurred is
/// the caller's business, not an error — matching how `begin_rotation`'s
/// `RotationLookup` already drew this line before RFC 094.
pub enum T04Outcome {
    /// The presented token was the family's active one; it is now
    /// revoked and `successor` (already inserted, in the same family) is
    /// this call's replacement. `raw_token` is the successor's plaintext
    /// — safe to expose to the caller now, and only now, because this
    /// variant is only ever constructed after commit.
    Rotated {
        successor: crate::models::RefreshTokenRow,
        raw_token: sui_id_shared::RawRefreshToken,
    },
    /// The presented token was already revoked (a prior rotation, or a
    /// concurrent winner). The whole family is now revoked, including
    /// `prepared`'s never-used successor (dropped here, zeroizing its raw
    /// token — see `PreparedRefreshToken`'s doc comment).
    TheftDetected { family_revoked: i64 },
}

/// Run T04 (refresh-token rotation, closed branch on reuse) through the
/// Class-A runner.
///
/// `prepared` must already hold the successor to use on the `Rotated`
/// branch — RFC 094 requires the raw token, its hash, and its sealed
/// ciphertext to be computed *before* this transaction opens (`repos::
/// refresh_tokens::prepare_refresh_token`), so the only fallible work
/// inside the transaction is database work. On the `TheftDetected`
/// branch, `prepared` is dropped whole without ever being inserted —
/// its raw token zeroizes via `RawRefreshToken`'s own `Drop`.
pub async fn rotate_refresh_token(
    db: &crate::Database,
    presented_hash: RefreshTokenHash,
    expected_client: ClientId,
    now: DateTime<Utc>,
    prepared: crate::repos::refresh_tokens::PreparedRefreshToken,
) -> StoreResult<crate::registry::Audited<T04Outcome>> {
    let context = AuthorizedCommandContext::<T04>::for_system_actor(None);
    let audited = db
        .class_a(context, move |tx: &mut ClassATx<'_, T04>| {
            let rotation = crate::repos::refresh_tokens::begin_rotation_within_tx(
                tx.tx(),
                &presented_hash,
                &expected_client,
                now,
            )?;
            match rotation {
                crate::repos::refresh_tokens::RotationLookup::RotatedHere(row) => {
                    crate::repos::refresh_tokens::insert_prepared_within_tx(tx.tx(), &prepared)?;
                    let event = T04Event::Rotated {
                        user_id: row.user_id,
                        family_id: row.family_id,
                    };
                    Ok((
                        T04Outcome::Rotated {
                            successor: prepared.row,
                            raw_token: prepared.raw_token,
                        },
                        event,
                    ))
                }
                crate::repos::refresh_tokens::RotationLookup::ReuseDetected {
                    row,
                    family_revoked,
                } => {
                    // `prepared` is dropped here, unused — its raw token
                    // zeroizes via `Drop`, not returned to any caller.
                    let family_revoked = family_revoked as i64;
                    let event = T04Event::TheftDetected {
                        user_id: row.user_id,
                        family_id: row.family_id,
                        family_revoked,
                    };
                    Ok((T04Outcome::TheftDetected { family_revoked }, event))
                }
                crate::repos::refresh_tokens::RotationLookup::Expired(_)
                | crate::repos::refresh_tokens::RotationLookup::Unknown => {
                    Err(crate::StoreError::NotFound)
                }
            }
        })
        .await?;
    // RFC 006: a refresh-token replay revoked the whole family -- counted
    // only once the transaction above has actually committed (the
    // revocation happened, even though this command reports a replay).
    if let T04Outcome::TheftDetected { family_revoked } = audited.value()
        && *family_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(
            crate::metrics::revoke_reason::THEFT_DETECTED,
            *family_revoked,
        );
    }
    Ok(audited)
}

// ── T09 — initial root-family refresh-token issuance (Protocol) ────────

/// Run T09 (initial refresh-token issuance) through the `Protocol`
/// runner. No event, no audit row is possible here by construction —
/// same reasoning as U30/O01: initial issuance is high-frequency protocol
/// state, and `T04` (this module) is the only path to `Audited<T>` for
/// refresh tokens. See `tests/compile_fail/` for the crate-wide version
/// of this claim; this command's own share of it is that nothing in this
/// function's body can reach `Database::class_a`.
pub async fn insert_initial_refresh_token(
    db: &crate::Database,
    prepared: crate::repos::refresh_tokens::PreparedRefreshToken,
) -> StoreResult<()> {
    db.protocol(move |write| {
        crate::repos::refresh_tokens::insert_prepared_within_tx(write.tx(), &prepared)
    })
    .await
}

// ── L01 — password sign-in (RFC 102 Part A) ─────────────────────────────

static L01_SUCCESS: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthLoginSuccess,
    name: "auth.login.success",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "evicted",
            description: "older sessions revoked to keep the user within the concurrent-session cap",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "source",
            description: "slug of the user source that authenticated a directory sign-in (L03); absent for a local password (L01)",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "stable_id",
            description: "the directory stable id of a directory sign-in (L03), truncated to 255 bytes; absent for L01",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// L01 — a successful password sign-in for a user with no second
    /// factor. The actor is the user whose password was just verified,
    /// outside this transaction, by `sui-id-core`.
    command L01 = "L01" {
        system_principal: forbidden;
        actor: self_service;
        enum L01Event {
            Success { user_id: UserId, evicted: i64 } => &L01_SUCCESS,
        }
    }
}

impl SealedCommandEvent<L01> for L01Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Success { user_id, .. } => Some(AuditTarget(user_id.to_string())),
        }
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Success { evicted, .. } => AuditAttributes::builder()
                .attribute("evicted", evicted.to_string())
                .build(),
        }
    }
}

/// Run L01: in one transaction, re-read the user as active and unlocked,
/// clear the failure counter and any stale lock, set `last_login_at`,
/// insert `session`, and revoke the oldest sessions over the
/// concurrent-session cap. Returns how many sessions were evicted. A user
/// who is no longer active rolls back with `NotFound`.
/// `replaces`, if given, is the session the browser already held when
/// this sign-in happened — revoked in this same transaction as the new
/// one is inserted (RFC 152 D2, Q6): "one browser never holds two
/// sessions."
pub async fn sign_in_with_password(
    db: &crate::Database,
    session: crate::models::SessionRow,
    replaces: Option<SessionId>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let user_id = session.user_id;
    let context = AuthorizedCommandContext::<L01>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L01>| {
        let now = session.created_at;
        crate::repos::users::record_password_login_within_tx(tx.tx(), user_id, now)?;
        crate::repos::sessions::insert_within_tx(tx.tx(), &session)?;
        if let Some(old) = replaces {
            replace_session_within_tx(tx.tx(), old, now)?;
        }
        let evicted = evict_over_cap_within_tx(tx.tx(), user_id, now)?;
        Ok((evicted, L01Event::Success { user_id, evicted }))
    })
    .await
}

// ── L03 — directory sign-in (RFC 102 Part A) ────────────────────────────

crate::declare_write_command! {
    /// L03 — a successful sign-in through an external user source, for a
    /// user with no second factor. It shares `auth.login.success` with L01
    /// and adds the `source` attribute. The actor is the shadow user whose
    /// directory password a user source just verified.
    command L03 = "L03" {
        system_principal: forbidden;
        actor: self_service;
        enum L03Event {
            Success { user_id: UserId, source: String, stable_id: String, evicted: i64 } => &L01_SUCCESS,
        }
    }
}

impl SealedCommandEvent<L03> for L03Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Success { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Success {
            source,
            stable_id,
            evicted,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("evicted", evicted.to_string())
            .attribute("source", source.clone())
            .attribute(
                "stable_id",
                truncate_utf8(stable_id, EXTERNAL_ID_ATTRIBUTE_BYTES),
            )
            .build()
    }
}

/// Run L03. In one transaction: upsert the shadow row (creating it with
/// `user_id`, or refreshing the display fields of the row that already has
/// that id), re-read the user as active and unlocked, reset the password
/// counter and stale lock, set `last_login_at`, insert the session and evict
/// over-cap sessions. `session.user_id` must be `user_id`. Any refusal rolls
/// back with `NotFound`.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment.
pub async fn sign_in_from_directory(
    db: &crate::Database,
    shadow: crate::repos::users::LdapShadowData,
    source_slug: String,
    session: crate::models::SessionRow,
    replaces: Option<SessionId>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let user_id = session.user_id;
    let context = AuthorizedCommandContext::<L03>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L03>| {
        let now = session.created_at;
        crate::repos::users::upsert_ldap_shadow_within_tx(tx.tx(), &shadow, user_id, now)?;
        crate::repos::users::record_password_login_within_tx(tx.tx(), user_id, now)?;
        crate::repos::sessions::insert_within_tx(tx.tx(), &session)?;
        if let Some(old) = replaces {
            replace_session_within_tx(tx.tx(), old, now)?;
        }
        let evicted = evict_over_cap_within_tx(tx.tx(), user_id, now)?;
        Ok((
            evicted,
            L03Event::Success {
                user_id,
                source: source_slug,
                stable_id: shadow.external_stable_id.clone(),
                evicted,
            },
        ))
    })
    .await
}

/// Byte bound for an upstream identifier recorded as an audit attribute: a
/// directory stable id (a DN is allowed) or a federation `sub`. Well under
/// the registry's per-value limit, so an unusually long identifier is
/// recorded truncated rather than failing the sign-in.
pub const EXTERNAL_ID_ATTRIBUTE_BYTES: usize = 255;

/// `value` cut to at most `max` bytes, on a character boundary.
pub fn truncate_utf8(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

// ── L08 — directory sign-in, MFA required (RFC 102 Part A; cycle J stage 2,
// subsumes the rest of U26 and the directory branch of U32) ─────────────
//
// The asymmetry L03 did not fix: a returning directory user with a second
// factor had the shadow upsert run bare (`users::upsert_ldap_shadow`,
// outside any transaction), then a separate pending-MFA insert, then a
// best-effort append -- three writes, no atomicity, for the one directory
// sign-in shape L03 does not cover. This command is L03's counterpart: the
// pending-MFA outcome in place of the session.

static L08_PENDING_MFA: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthLoginPasswordOkMfaRequired,
    name: "auth.login.password_ok_mfa_required",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// L08 — a directory sign-in whose password checked out and whose user
    /// has a second factor enrolled. Shares `auth.login.password_ok_mfa_
    /// required` with the local-password branch (`contracts/audit-
    /// coverage-matrix.md`'s row names both writers). The actor is the
    /// shadow user whose directory password a user source just verified
    /// -- the same reasoning L03's doc comment gives.
    command L08 = "L08" {
        system_principal: forbidden;
        actor: self_service;
        enum L08Event {
            PendingMfaIssued { user_id: UserId } => &L08_PENDING_MFA,
        }
    }
}

impl SealedCommandEvent<L08> for L08Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::PendingMfaIssued { user_id } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run L08. In one transaction: upsert the shadow row (same semantics as
/// L03's), then insert the pending-MFA row, then the event. `pending.
/// user_id` must be the same id the caller resolved and put in `shadow`'s
/// upsert target. Any refusal rolls back with `NotFound`.
pub async fn sign_in_from_directory_mfa_required(
    db: &crate::Database,
    shadow: crate::repos::users::LdapShadowData,
    pending: crate::models::LoginPendingMfaRow,
) -> StoreResult<crate::registry::Audited<crate::models::LoginPendingMfaRow>> {
    let user_id = pending.user_id;
    let context = AuthorizedCommandContext::<L08>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L08>| {
        let now = pending.created_at;
        crate::repos::users::upsert_ldap_shadow_within_tx(tx.tx(), &shadow, user_id, now)?;
        crate::repos::login_pending_mfa::insert_within_tx(tx.tx(), &pending)?;
        Ok((pending.clone(), L08Event::PendingMfaIssued { user_id }))
    })
    .await
}

// ── L04 — federated sign-in (RFC 102 Part A) ────────────────────────────

static L04_SUCCESS: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthFederationSigninSuccess,
    name: "auth.federation.signin.success",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "provider",
            description: "slug of the upstream federation provider",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "evicted",
            description: "older sessions revoked to keep the user within the concurrent-session cap",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// L04 — a successful federated sign-in (the shipped path), for a user
    /// with no second factor. The actor is the user linked to the upstream
    /// identity the callback just verified.
    command L04 = "L04" {
        system_principal: forbidden;
        actor: self_service;
        enum L04Event {
            Success { user_id: UserId, provider: String, evicted: i64 } => &L04_SUCCESS,
        }
    }
}

impl SealedCommandEvent<L04> for L04Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Success { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Success {
            provider, evicted, ..
        } = self;
        AuditAttributes::builder()
            .attribute("provider", provider.clone())
            .attribute("evicted", evicted.to_string())
            .build()
    }
}

/// Run L04. In one transaction (RFC 094 `:548`, amended 2026-10-15 — F01
/// folded in, not a separate Protocol transaction): the guarded
/// `federation_login_attempt` `exchanging -> completed` transition, the
/// enabled-provider and same-active-link/user authority checks F01 named
/// but the legacy handler never ran at commit time, re-read the user as
/// active (not disabled, not deleted), set `last_login_at`, insert the
/// session, and evict over-cap sessions — all or nothing. Before this
/// amendment a crash between the attempt's own completion and the
/// session insert could leave an attempt `completed` with no session, or
/// a session with the attempt still `exchanging`; one transaction now
/// either commits every one of these writes or none of them.
///
/// **Authority, re-read here rather than trusted from the caller's own,
/// now-stale read**: `authority_drift_within_tx` (shared with F03/F06) —
/// provider still enabled, the link still exists for this exact
/// `(user_id, provider_id)` pair — is the fresh recheck the legacy
/// handler's own `provider.enabled` check could not be, since that
/// variable is read once, long before the upstream round trip, and never
/// re-fetched before this commit. Its third check (`users::
/// is_active_within_tx`) duplicates this function's own guarded
/// `record_federated_login_within_tx`, deliberately: the handler's own
/// early user-disabled/deleted check (`complete_federated_signin`) is a
/// cheap UX filter *before* the OIDC exchange even starts, not a
/// substitute for the durable, atomic recheck this transaction performs
/// at the only point that actually matters — immediately before the
/// session it would authorise commits. Any drift found here rolls back
/// the whole transaction as `StoreError::Conflict`, the same outcome
/// shape the attempt-completion guard already uses.
///
/// **This changes which error a disabled/deleted user rolls back with**,
/// stated here rather than left for a reader to assume "unchanged":
/// before this amendment, `record_federated_login_within_tx`'s own
/// guarded `UPDATE` (`WHERE is_disabled = 0 AND is_deleted = 0`) was the
/// only place that caught it, and a zero-rows-affected result there is
/// `NotFound`. Now `authority_drift_within_tx` runs first and reaches
/// the identical user row with `users::is_active_within_tx` — a plain
/// `SELECT`, not a guarded `UPDATE` — which returns `Ok(false)` for a
/// disabled/deleted *flag*, turned into `Err(Conflict)` here, the same
/// outcome every other authority-drift case and the attempt-completion
/// guard already produce. Only a user row absent from the table
/// entirely (not merely flagged — `is_active_within_tx`'s own `Err(
/// NotFound)` for that case) still reaches this function as `NotFound`,
/// propagated untouched before `Conflict` is ever considered. The
/// handler's own caller already treats every non-`NotFound` error here
/// identically (the same redirect; only the log level differs) and
/// needed no change to keep doing so — but a caller that specifically
/// branches on `NotFound` to mean "disabled or deleted" would now be
/// wrong, which is exactly the distinction worth stating rather than
/// letting the type alone imply.
///
/// No `upstream_sub` parameter: RFC 096 `:714-715`'s review (stage 7's own
/// carried-in item) removed the `sub` audit attribute this event used to
/// carry truncated — the upstream subject already lives durably on the
/// `federation_link` row, so the audit trail stays reconstructible from
/// internal ids alone without it here either, and there is nothing left
/// for a caller to pass.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment.
pub async fn sign_in_federated(
    db: &crate::Database,
    attempt_id: FederationLoginAttemptId,
    provider_id: FederationProviderId,
    provider_slug: String,
    session: crate::models::SessionRow,
    replaces: Option<SessionId>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let user_id = session.user_id;
    let context = AuthorizedCommandContext::<L04>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L04>| {
        let now = session.created_at;
        crate::repos::federation_login_attempt::complete_within_tx(tx.tx(), attempt_id)?;
        if authority_drift_within_tx(tx.tx(), provider_id, user_id)?.is_some() {
            return Err(StoreError::Conflict);
        }
        crate::repos::users::record_federated_login_within_tx(tx.tx(), user_id, now)?;
        crate::repos::sessions::insert_within_tx(tx.tx(), &session)?;
        if let Some(old) = replaces {
            replace_session_within_tx(tx.tx(), old, now)?;
        }
        let evicted = evict_over_cap_within_tx(tx.tx(), user_id, now)?;
        Ok((
            evicted,
            L04Event::Success {
                user_id,
                provider: provider_slug,
                evicted,
            },
        ))
    })
    .await
}

// ── F04 — first federated provisioning (RFC 096-B1 stage 7) ────────────

static F04_PROVISIONED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthFederationProvisioned,
    name: "auth.federation.provisioned",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "provider_id",
            description: "internal id of the upstream federation provider",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "mode",
            description: "the provision mode that ran this command -- always \"provision_on_first_login\", the only mode F04 ever runs under",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// F04 — first federated provisioning (RFC 096 `:706-711`, amended RFC
    /// 094). The actor is the newly created user; `:714-715` is why its
    /// attributes carry only internal ids and the fixed mode literal,
    /// never the upstream `sub` or email that identified them.
    command F04 = "F04" {
        system_principal: forbidden;
        actor: self_service;
        enum F04Event {
            Provisioned { user_id: UserId, provider_id: FederationProviderId } => &F04_PROVISIONED,
        }
    }
}

impl SealedCommandEvent<F04> for F04Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Provisioned { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Provisioned { provider_id, .. } = self;
        AuditAttributes::builder()
            .attribute("provider_id", provider_id.to_string())
            .attribute("mode", "provision_on_first_login")
            .build()
    }
}

/// Run F04. In one transaction: complete the attempt (guarded `exchanging
/// -> completed`), create the passwordless non-admin user, create exactly
/// one provider/sub link, insert the `[Fed]` session and evict over-cap
/// sessions. Every write re-asks, inside this transaction, the question
/// the handler already asked outside it:
///
/// - **the attempt is still `exchanging`** — [`crate::repos::
///   federation_login_attempt::complete_within_tx`]; a lost race (F05 beat
///   this transaction to `failed`, or a concurrent commit already reached
///   `completed`) is `StoreError::Conflict`.
/// - **the username and the normalized email are each still free** —
///   [`crate::repos::users::create_within_tx`]'s own `UNIQUE` constraints
///   on `username` and `email_normalized` (migrations 0001, 0020/0022).
///   Enforced by the insert itself, not a duplicate `SELECT` the insert
///   could still race past — a constraint violation is `StoreError::
///   Conflict`.
/// - **no link to this upstream identity exists yet** —
///   [`crate::repos::federation_link::insert_within_tx`]'s own `UNIQUE
///   (provider_id, upstream_sub)` (migration for `federation_link`). Also
///   a plain insert, never an upsert, for the same reason: an upsert would
///   absorb the exact race this recheck exists to catch. A constraint
///   violation is `StoreError::Conflict`.
///
/// `user`, `link` and `session` must already agree on the same freshly
/// generated `UserId` — the caller resolves that id, the username, and
/// the link's upstream identity before opening this transaction; nothing
/// in here invents or overrides any of them.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment. Rare
/// here (this is the user's *first* sign-in), but not impossible: the
/// browser may already hold a session from signing in as someone else.
pub async fn provision_federated_user(
    db: &crate::Database,
    attempt_id: FederationLoginAttemptId,
    provider_id: FederationProviderId,
    user: crate::models::UserRow,
    link: crate::models::FederationLinkRow,
    session: crate::models::SessionRow,
    replaces: Option<SessionId>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let user_id = session.user_id;
    let context = AuthorizedCommandContext::<F04>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, F04>| {
        let now = session.created_at;
        crate::repos::federation_login_attempt::complete_within_tx(tx.tx(), attempt_id)?;
        crate::repos::users::create_within_tx(tx.tx(), &user)?;
        crate::repos::federation_link::insert_within_tx(tx.tx(), &link)?;
        crate::repos::sessions::insert_within_tx(tx.tx(), &session)?;
        if let Some(old) = replaces {
            replace_session_within_tx(tx.tx(), old, now)?;
        }
        let evicted = evict_over_cap_within_tx(tx.tx(), user_id, now)?;
        Ok((
            evicted,
            F04Event::Provisioned {
                user_id,
                provider_id,
            },
        ))
    })
    .await
}

// ── F02 — existing federated link, local MFA required (Protocol) ───────

/// Run F02 (RFC 094 `:549`, RFC 096 `:719-722`) through the `Protocol`
/// runner. No event, no audit row is possible here by construction — the
/// same reasoning as T09 (`insert_initial_refresh_token`, above): F02 is
/// Class P (`contracts/write-commands.toml`), and a Class-P command has no
/// path to `Audited<T>` by construction (`registry.rs`'s own
/// "Non-atomic runners" section). The Class-B observation that replaces
/// the legacy `auth.login.password_ok_mfa_required` append on this branch
/// (RFC 096-B1 stage 9, item 7) is emitted by the caller, through
/// `repos::audit::emit_must_attempt` and
/// `repos::federation_mfa_pending::AUDIT_MFA_REQUIRED_DESCRIPTOR` — outside
/// this transaction, the same way every other `emit_must_attempt` call
/// site in this codebase sits outside its own Class-A/Class-P boundary
/// (RFC 094 A6: a failure to log never blocks the write this stage's own
/// two writes already committed).
///
/// Exactly two writes, both or neither: the guarded attempt completion
/// (`federation_login_attempt::complete_within_tx`, the same function F04
/// already uses) and exactly one `federation_mfa_pending` row
/// (`federation_mfa_pending::insert_within_tx`). `pending.user_id` and
/// `pending.provider_id` must already agree with `attempt_id`'s own
/// resolved identity — the caller resolves all three before opening this
/// transaction, the same division `provision_federated_user` (F04) already
/// uses for `attempt_id`/`provider_id`/`user`/`link`/`session`.
///
/// **The "active link" recheck is the row's own `FOREIGN KEY`,** atomic
/// with the insert (migration 0047's fix round: `FOREIGN KEY (user_id,
/// provider_id) REFERENCES federation_link`) — not a separate `SELECT`
/// this write could race past. A lost race on either write (the attempt
/// no longer `exchanging`, or the link gone) is `StoreError::Conflict`.
///
/// **The provider-enabled/version/generation recheck and the "active
/// user" recheck are not repeated here.** Both already run, fresh, in the
/// caller's own request before this function is reached:
/// `federated_callback`'s single `provider.enabled` check plus `claim`'s
/// own provider-triple match (RFC 096 `:597-598`) cover the provider;
/// `complete_federated_signin`'s own re-read of the user
/// (`!is_disabled && !is_deleted`) covers the user, a few lines before the
/// branch that calls this function. Neither is this stage's own new
/// mechanism — both are named here, not reimplemented, so the recheck
/// this stage *does* add (the link `FOREIGN KEY`) is not mistaken for
/// covering all three.
///
/// Builds and seals the row itself from its raw pieces, rather than
/// taking a pre-built `FederationMfaPendingRow` — the same "crypto is
/// sync, seal before entering `with_conn`" shape
/// `federation_login_attempt::insert` already uses, and it keeps
/// `continuation_sealed`'s AAD construction (`build_aad`, five columns,
/// all resolved here) out of the caller's crate entirely: the HTTP
/// handler never needs to know the sealed column exists, only that this
/// function returns the row's id and its own `expires_at` for the cookie
/// it does need to set. RFC 096-B1 stage 12b: `expires_at` is returned
/// alongside the id — not read a second time by the caller — because a
/// restart reuses the *existing* row's own value (the next paragraph's
/// own point), and the cookie's `max_age` must reflect that, not a fresh
/// `PENDING_LIFETIME_SECS` the row itself was never granted.
/// `now` is sampled once by the caller and used for both `created_at` and
/// `expires_at` here, not read twice — the schema's own `expires_at =
/// created_at + 300s` `CHECK` would refuse a row straddling a clock tick
/// between two reads.
/// RFC 096-B1 stage 11b, RFC 096 `:756`: "a restart preserves count/
/// status; it grants no reset." Before this stage, every call inserted
/// a brand-new row unconditionally — a federated sign-in restarted
/// while an existing continuation sat at `failure_count = 4` produced a
/// *second* row at `0`, with its own independent five-guess budget, as
/// many times as the upstream round trip was repeated. This function
/// now durably re-reads whatever "active" row already exists for
/// `user_id` (`federation_mfa_pending::find_active_by_user_id_within_tx`,
/// `status IN ('pending', 'exhausted')`) before deciding whether to
/// insert at all.
///
/// Three outcomes, in order of how "sticky" the existing row is:
///
/// 1. **`Exhausted`** — the cap the row already names. Returned
///    unchanged; nothing is written at all. This is the case the
///    dispatch asks to be most careful with, and it is the only one
///    with zero write path: there is no `UPDATE` for a sixth restart to
///    race, because none runs.
/// 2. **`Pending`, still live** (`expires_at > now`) — the restart case
///    the dispatch's own example describes. Reused:
///    `refresh_for_restart_within_tx` updates the three per-attempt
///    artifacts a new upstream round trip actually produces (bindings,
///    next target, re-sealed continuation) and nothing else —
///    `failure_count`/`status`/`created_at`/`expires_at` are not in its
///    own `SET` list, so this stage does not widen the 300-second
///    lifetime to compensate either, as the dispatch asked. A live
///    `federation_webauthn_ceremony` row, if one exists, is deleted
///    first (fix round, R1): its own composite foreign key binds
///    `provider_id`/`provider_config_version`/
///    `provider_activation_generation` to this row's *current* values
///    with `NO ACTION` on update, and `refresh_for_restart_within_tx`
///    is about to change exactly those three — "retry requires F06" is
///    this design's existing answer to an in-flight ceremony that
///    cannot survive what happens next, applied here unconditionally
///    rather than only when the triple actually changes.
/// 3. **`Pending`, but already expired by wall clock** — not a budget
///    worth protecting (F03's own expiry check already refuses to
///    count a proof against a row in this state, the same way it would
///    a fresh one), and *not* reusable either: handing back a
///    continuation that is already dead would make every restart after
///    a plain 300-second timeout permanently useless, not safe. Durably
///    invalidated here (`invalidate_within_tx`, the same guarded
///    transition F03 already uses for the identical reason), then
///    treated as if no active row existed.
///
/// **Why `completed`/`invalidated` rows are invisible to this check
/// entirely**, rather than also staying sticky: `:756`'s own sentence
/// sits in a paragraph about the row's *brute-force*-relevant state —
/// the five-guess cap and what restarting it should not be able to do.
/// A `completed` row already granted its session; nothing is left to
/// protect by refusing the same user a fresh continuation on their
/// next, unrelated federated sign-in. An `invalidated` row ended for a
/// reason that is not a wrong guess at all (authority drift, or this
/// same wall-clock expiry) — treating *that* as permanently sticky
/// would turn an ordinary timeout into a de-facto lockout no RFC text
/// asks for. Only `pending` (mid-budget) and `exhausted` (budget spent)
/// are the states a restart must not be able to escape, and migration
/// `0048`'s own partial index enforces exactly that pair, not all four
/// statuses — see its own header for the reasoning restated against the
/// schema.
#[allow(clippy::too_many_arguments)]
pub async fn issue_federated_mfa_pending(
    db: &crate::Database,
    attempt_id: FederationLoginAttemptId,
    provider_id: FederationProviderId,
    provider_config_version: i64,
    provider_activation_generation: i64,
    user_id: UserId,
    next_path: Option<String>,
    browser_binding_sha256: [u8; 32],
    csrf_binding_sha256: [u8; 32],
    now: DateTime<Utc>,
) -> StoreResult<(sui_id_shared::ids::FederationMfaPendingId, DateTime<Utc>)> {
    // `Database` is a cheap `Clone` handle (unlike `MasterKey`): the
    // closure below must be `'static`, and which row gets sealed (the
    // existing one, on reuse, or a freshly generated one) is not known
    // until the durable read inside the transaction runs — so unlike
    // this function's own pre-stage-11b shape, sealing cannot happen
    // before `db.protocol` is entered at all.
    let db_for_tx = db.clone();
    db.protocol(
        move |write| -> StoreResult<(sui_id_shared::ids::FederationMfaPendingId, DateTime<Utc>)> {
            let tx = write.tx();
            crate::repos::federation_login_attempt::complete_within_tx(tx, attempt_id)?;

            if let Some(existing) =
                crate::repos::federation_mfa_pending::find_active_by_user_id_within_tx(tx, user_id)?
            {
                if existing.status == crate::models::FederationMfaPendingStatus::Exhausted {
                    return Ok((existing.id, existing.expires_at));
                }
                if existing.expires_at > now {
                    // RFC 096-B1 stage 11b fix round, R1: the ceremony
                    // table's own composite `FOREIGN KEY` has `ON
                    // DELETE CASCADE` and no `ON UPDATE` clause (0047
                    // `:240-249`), so `NO ACTION` governs the three
                    // columns `refresh_for_restart_within_tx` is about
                    // to change (`provider_id`, `provider_config_version`,
                    // `provider_activation_generation`) — a live
                    // ceremony still referencing this row's *old*
                    // identity triple refuses that `UPDATE` outright,
                    // measured directly: `FOREIGN KEY constraint
                    // failed`, extended code 787, not a clean outcome.
                    // A restart re-issuing the continuation is the same
                    // "retry requires F06" rule this design already
                    // applies to a wrong WebAuthn completion
                    // (`reject_or_exhaust`) and to F06 itself replacing
                    // its own prior ceremony — an in-flight challenge
                    // bound to the *previous* round has no claim on
                    // surviving this one, so it is consumed
                    // unconditionally here too, not only when the
                    // identity triple actually changes: `provider_
                    // config_version`/`provider_activation_generation`
                    // are fixed at `(0, 0)` today (stage 10a's own
                    // measurement) and would otherwise make this fix
                    // invisible until RFC 096-B2/M2b makes them real.
                    // `ON UPDATE CASCADE` was considered and rejected:
                    // the copied triple exists so a ceremony cannot
                    // outlive the authority it was issued under, and
                    // cascading would let it silently follow a changed
                    // one instead of being invalidated by it.
                    crate::repos::federation_webauthn_ceremony::delete_by_pending_id_within_tx(
                        tx,
                        existing.id,
                    )?;
                    let aad = crate::repos::federation_mfa_pending::build_aad(
                        existing.id,
                        provider_id,
                        provider_config_version,
                        provider_activation_generation,
                        user_id,
                    );
                    let continuation_sealed = crate::crypto::seal(db_for_tx.key(), &[], &aad)?;
                    let refreshed =
                        crate::repos::federation_mfa_pending::refresh_for_restart_within_tx(
                            tx,
                            existing.id,
                            provider_id,
                            provider_config_version,
                            provider_activation_generation,
                            user_id,
                            &continuation_sealed,
                            next_path.as_deref(),
                            browser_binding_sha256,
                            csrf_binding_sha256,
                        )?;
                    if !refreshed {
                        return Err(StoreError::Conflict);
                    }
                    return Ok((existing.id, existing.expires_at));
                }
                // Expired by wall clock, still `pending` in the database:
                // dead, not reusable, and must not go on blocking the fresh
                // row below (migration 0048's own partial index would
                // refuse a second `pending`/`exhausted` row for this
                // `user_id` otherwise).
                let invalidated =
                    crate::repos::federation_mfa_pending::invalidate_within_tx(tx, existing.id)?;
                if !invalidated {
                    return Err(StoreError::Conflict);
                }
            }

            let id = sui_id_shared::ids::FederationMfaPendingId::new();
            let aad = crate::repos::federation_mfa_pending::build_aad(
                id,
                provider_id,
                provider_config_version,
                provider_activation_generation,
                user_id,
            );
            let continuation_sealed = crate::crypto::seal(db_for_tx.key(), &[], &aad)?;
            let pending = crate::models::FederationMfaPendingRow {
                id,
                provider_id,
                provider_config_version,
                provider_activation_generation,
                user_id,
                continuation_sealed: Some(continuation_sealed),
                next_path,
                browser_binding_sha256,
                csrf_binding_sha256,
                failure_count: 0,
                status: crate::models::FederationMfaPendingStatus::Pending,
                created_at: now,
                expires_at: now
                    + chrono::Duration::seconds(
                        crate::repos::federation_mfa_pending::PENDING_LIFETIME_SECS,
                    ),
            };
            crate::repos::federation_mfa_pending::insert_within_tx(tx, &pending)?;
            Ok((id, pending.expires_at))
        },
    )
    .await
}

// ── F03 — submit/complete federated local MFA (Protocol) ───────────────

use crate::repos::federation_mfa_pending::{
    FailureIncrement, InvalidatedReason, MfaRejectionReason,
};

/// What stage 10a's `FederatedMfaVerifier` already checked, reduced to
/// the plain primitives F03 needs — RFC 096 `:784-789`'s F03 seam:
/// `sui-id-store` cannot name `sui_id_core::federated_mfa`'s own
/// candidate types, so the promotion logic (also `sui-id-core`, beside
/// the verifier) converts its sealed `ValidTotp`/`ValidRecovery`/
/// `BoundRejected` into exactly this before calling F03. `None` is for
/// the one case the verifier itself already decided without a proof at
/// all: `FederatedMfaOutcome::Expired`. F03 re-derives expiry durably on
/// every call regardless of which variant is passed (RFC 096 `:792-793`:
/// "authoritative consumption remains inside F03"), so `None` reaches
/// exactly the same `Invalidated` outcome the verifier's own read-only
/// check already anticipated — there is no proof to launder into one of
/// the other three outcomes in this case, and inventing one would be
/// pretending a submission was evaluated when it was not.
#[derive(Debug)]
pub enum F03Proof {
    /// A TOTP code the verifier already matched to `step`, strictly
    /// after the row's own `last_used_step` at verification time —
    /// re-checked here against the *current* durable value, inside the
    /// same transaction that then advances it, so there is no gap for a
    /// concurrent consumer of the same step.
    Totp { step: i64 },
    /// A recovery code the verifier already matched; `expected_sealed`
    /// is the blob it matched against and `new_sealed` is that blob
    /// with the matched hash removed — re-checked that `expected_sealed`
    /// is still the row's current blob before swapping it in, same
    /// reason as `Totp`.
    Recovery {
        expected_sealed: Vec<u8>,
        new_sealed: Vec<u8>,
    },
    /// RFC 096-B1 stage 11: a WebAuthn assertion the verifier's own
    /// `verify_webauthn` entry point already matched to a live
    /// ceremony and credential — `ceremony_id`/`credential_id` are
    /// what F03 durably re-checks still identify the *same* ceremony/
    /// credential (RFC 096 `:794-798`'s own binding, re-derived rather
    /// than trusted from the verifier's earlier, non-authoritative
    /// read); `expected_sealed`/`new_sealed` are the credential's own
    /// passkey blob before/after `Passkey::update_credential` advanced
    /// its signature counter — the same compare-and-swap pair
    /// `Recovery` already commits for the recovery-code blob, applied
    /// here to `user_webauthn_credentials.passkey_enc` instead.
    Webauthn {
        ceremony_id: sui_id_shared::ids::FederationWebauthnCeremonyId,
        credential_id: sui_id_shared::ids::WebauthnCredentialId,
        expected_sealed: Vec<u8>,
        new_sealed: Vec<u8>,
    },
    /// The verifier bound the submission to the row but the proof itself
    /// was wrong, malformed, unsupported, or substituted a different
    /// method/ceremony — RFC 096 `:741-743`. `reason` is the verifier's
    /// own closed selection, already converted to this crate's plain
    /// enum by the caller.
    Rejected { reason: MfaRejectionReason },
}

/// F03's own four guarded outcomes, RFC 096 `:812-818`.
#[derive(Debug)]
pub enum F03Outcome {
    /// Method-specific anti-replay/pending consumption, link
    /// observation/bookkeeping, and `[Fed, local_method]` session/cap
    /// already committed. `session` is the row as inserted;
    /// `evicted` is how many older sessions the cap eviction revoked.
    Promoted {
        session: crate::models::SessionRow,
        evicted: i64,
        /// `"totp"`, `"recovery_code"`, or (RFC 096-B1 stage 11)
        /// `"webauthn"` — the same vocabulary L02's own
        /// `auth.mfa.success` attribute uses, not the RFC 8176 `amr` token.
        method: &'static str,
    },
    /// A wrong/unsupported proof, counted to 1–4. The row is still
    /// `pending`.
    RejectedStillPending {
        user_id: UserId,
        failure_count: i64,
        reason: MfaRejectionReason,
    },
    /// The fifth wrong/unsupported proof. The row is now `exhausted`.
    AttemptsExhausted {
        user_id: UserId,
        reason: MfaRejectionReason,
    },
    /// Authority drift or expiry, found by F03's own durable recheck —
    /// independent of whatever proof (if any) was submitted. The row is
    /// now `invalidated`.
    Invalidated {
        user_id: UserId,
        reason: InvalidatedReason,
    },
}

/// F03 itself. One Protocol transaction: durably re-reads the row,
/// opens `continuation_sealed` with the row's own current values as AAD
/// (stage 9's tamper check, exercised here for the first time — RFC
/// 096-B1 stage 10b dispatch `:64-70`), re-checks authority (provider
/// enabled, link still exists, user active, factor enabled) and expiry
/// independently of
/// whatever the verifier found earlier, then evaluates `proof` only if
/// every one of those holds. Each binding (browser/CSRF cookie) is
/// **not** re-compared here — that is the verifier's own job, done once,
/// already (RFC 096-B1 stage 10b dispatch `:72-74`); F03 trusts its
/// caller reached it only through a successful `verify()`, exactly the
/// way the source-scope test (`r096_b1_stage10b_f03_scope.rs`) is the
/// only thing that makes that true, the type system cannot (RFC 096
/// `:784-789`).
///
/// Returns `Err(StoreError::NotFound)`, with no audit emission at all,
/// if the row cannot be durably re-read (an unknown id, or one whose
/// parent link was removed and cascaded it away) — there is no actor or
/// target to attribute an event to once the row itself is gone, so this
/// is folded into the same indistinguishable-failure shape the verifier
/// already uses for "no such row," not one of the four tracked outcomes.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment. Only
/// used on the `Promoted` outcome — every other outcome issues no
/// session, so there is nothing to replace anything with.
pub async fn complete_federated_mfa(
    db: &crate::Database,
    pending_id: sui_id_shared::ids::FederationMfaPendingId,
    proof: Option<F03Proof>,
    now: DateTime<Utc>,
    replaces: Option<SessionId>,
) -> StoreResult<F03Outcome> {
    // `Database` is a cheap `Clone` handle (unlike `MasterKey`, which
    // deliberately is not): the closure below must be `'static`, so it
    // owns its own handle rather than borrowing `db`, and reads the key
    // back off it once the row's own current AAD is known durably,
    // inside the same transaction that read it.
    let db_for_tx = db.clone();
    let outcome = db
        .protocol(move |write| -> StoreResult<F03Outcome> {
            let tx = write.tx();
            let row = crate::repos::federation_mfa_pending::get_within_tx(tx, pending_id)?
                .ok_or(StoreError::NotFound)?;

            // The tamper check stage 9 sealed for: a row edited in place
            // out of band (e.g. `user_id` repointed by a direct `UPDATE`
            // bypassing this crate's own write paths) fails to open.
            // Only meaningful while the row is still `pending` — a
            // terminal row's own `continuation_sealed` is `None` by the
            // table's own `CHECK` (stage 10a's R1), and this function
            // only reaches a terminal row via the early-return branches
            // below, before this open would run.
            if row.status == crate::models::FederationMfaPendingStatus::Pending {
                let sealed = row.continuation_sealed.as_deref().ok_or_else(|| {
                    StoreError::Integrity("pending row has no continuation".into())
                })?;
                let aad = crate::repos::federation_mfa_pending::build_aad(
                    row.id,
                    row.provider_id,
                    row.provider_config_version,
                    row.provider_activation_generation,
                    row.user_id,
                );
                crate::crypto::open(db_for_tx.key(), sealed, &aad)
                    .map_err(|_| StoreError::Integrity("continuation failed to open".into()))?;
            }

            if row.status != crate::models::FederationMfaPendingStatus::Pending {
                return Err(StoreError::Conflict);
            }
            if row.expires_at <= now {
                let invalidated =
                    crate::repos::federation_mfa_pending::invalidate_within_tx(tx, pending_id)?;
                if !invalidated {
                    return Err(StoreError::Conflict);
                }
                return Ok(F03Outcome::Invalidated {
                    user_id: row.user_id,
                    reason: InvalidatedReason::Expired,
                });
            }
            if let Some(reason) = authority_drift_within_tx(tx, row.provider_id, row.user_id)? {
                let invalidated =
                    crate::repos::federation_mfa_pending::invalidate_within_tx(tx, pending_id)?;
                if !invalidated {
                    return Err(StoreError::Conflict);
                }
                return Ok(F03Outcome::Invalidated {
                    user_id: row.user_id,
                    reason,
                });
            }
            // Resolved once, used only by the Totp/Recovery/Rejected(
            // Totp|Recovery|Malformed) arms below — RFC 096-B1 stage 11
            // narrows what was, through stage 10b, an unconditional
            // requirement for *every* submission (there was no other
            // method to require it for). A `Webauthn`/`MethodMismatch`
            // submission needs no TOTP row at all; requiring one would
            // wrongly invalidate a user whose only enrolled second
            // factor is a passkey.
            let totp_row =
                crate::repos::user_totp::get_within_tx(tx, row.user_id)?.filter(|t| t.enabled);

            match proof {
                None => {
                    // The verifier already found this expired; the
                    // durable recheck above did not (a clock cannot run
                    // backward), so there is nothing left to do but
                    // report the same mismatch as a store-level
                    // integrity problem rather than silently no-op.
                    Err(StoreError::Integrity(
                        "F03 called with no proof on a row the durable recheck still finds pending"
                            .into(),
                    ))
                }
                Some(F03Proof::Rejected { reason }) => {
                    if matches!(
                        reason,
                        MfaRejectionReason::Totp
                            | MfaRejectionReason::Recovery
                            | MfaRejectionReason::Malformed
                    ) && totp_row.is_none()
                    {
                        let invalidated =
                            crate::repos::federation_mfa_pending::invalidate_within_tx(
                                tx, pending_id,
                            )?;
                        if !invalidated {
                            return Err(StoreError::Conflict);
                        }
                        return Ok(F03Outcome::Invalidated {
                            user_id: row.user_id,
                            reason: InvalidatedReason::FactorChanged,
                        });
                    }
                    reject_or_exhaust(tx, pending_id, row.user_id, reason)
                }
                Some(F03Proof::Totp { step }) => {
                    let Some(totp_row) = totp_row else {
                        let invalidated =
                            crate::repos::federation_mfa_pending::invalidate_within_tx(
                                tx, pending_id,
                            )?;
                        if !invalidated {
                            return Err(StoreError::Conflict);
                        }
                        return Ok(F03Outcome::Invalidated {
                            user_id: row.user_id,
                            reason: InvalidatedReason::FactorChanged,
                        });
                    };
                    if step <= totp_row.last_used_step {
                        // Stale/replayed: functionally a wrong proof.
                        reject_or_exhaust(tx, pending_id, row.user_id, MfaRejectionReason::Totp)
                    } else if crate::repos::federation_mfa_pending::complete_within_tx(
                        tx, pending_id,
                    )? {
                        crate::repos::user_totp::advance_last_used_step_within_tx(
                            tx,
                            row.user_id,
                            step,
                        )?;
                        promote(tx, &row, now, sui_id_shared::AuthMethod::Totp, replaces)
                    } else {
                        Err(StoreError::Conflict)
                    }
                }
                Some(F03Proof::Recovery {
                    expected_sealed,
                    new_sealed,
                }) => {
                    let Some(totp_row) = totp_row else {
                        let invalidated =
                            crate::repos::federation_mfa_pending::invalidate_within_tx(
                                tx, pending_id,
                            )?;
                        if !invalidated {
                            return Err(StoreError::Conflict);
                        }
                        return Ok(F03Outcome::Invalidated {
                            user_id: row.user_id,
                            reason: InvalidatedReason::FactorChanged,
                        });
                    };
                    if totp_row.recovery_codes_enc.as_deref() != Some(expected_sealed.as_slice()) {
                        // Stale/already consumed: functionally wrong.
                        reject_or_exhaust(tx, pending_id, row.user_id, MfaRejectionReason::Recovery)
                    } else if crate::repos::federation_mfa_pending::complete_within_tx(
                        tx, pending_id,
                    )? {
                        crate::repos::user_totp::swap_recovery_codes_within_tx(
                            tx,
                            row.user_id,
                            &expected_sealed,
                            &new_sealed,
                        )?;
                        promote(
                            tx,
                            &row,
                            now,
                            sui_id_shared::AuthMethod::RecoveryCode,
                            replaces,
                        )
                    } else {
                        Err(StoreError::Conflict)
                    }
                }
                Some(F03Proof::Webauthn {
                    ceremony_id,
                    credential_id,
                    expected_sealed,
                    new_sealed,
                }) => {
                    // RFC 096 `:798-801`'s own re-check, durable: the
                    // ceremony the candidate was built against must
                    // still be *the* ceremony bound to this row, and
                    // still unexpired by its own, narrower expiry — not
                    // the verifier's earlier, non-authoritative read.
                    // A concurrent F06 call that replaced or outlived
                    // it since `verify_webauthn` ran is this, not a
                    // wrong proof: the dispatch's own `CeremonyInvalid`
                    // description, "bound to something other than
                    // what was presented."
                    let ceremony =
                        crate::repos::federation_webauthn_ceremony::find_by_pending_id_within_tx(
                            tx, pending_id,
                        )?;
                    let ceremony_ok = ceremony
                        .as_ref()
                        .is_some_and(|c| c.id == ceremony_id && c.expires_at > now);
                    if !ceremony_ok {
                        let invalidated =
                            crate::repos::federation_mfa_pending::invalidate_within_tx(
                                tx, pending_id,
                            )?;
                        if !invalidated {
                            return Err(StoreError::Conflict);
                        }
                        return Ok(F03Outcome::Invalidated {
                            user_id: row.user_id,
                            reason: InvalidatedReason::CeremonyInvalid,
                        });
                    }
                    // The credential itself (not merely its blob) must
                    // still exist — the WebAuthn analogue of the
                    // TOTP-row-must-exist check above, for the one
                    // credential this candidate names. Read before
                    // `complete_within_tx` runs, same as TOTP's own
                    // `last_used_step`/Recovery's own blob check: a
                    // mismatched-but-present blob below is a wrong
                    // proof (counted), decided *before* the row's
                    // status flips, not after.
                    let current =
                        crate::repos::user_webauthn_credentials::current_passkey_enc_within_tx(
                            tx,
                            credential_id,
                        )?;
                    let Some(current) = current else {
                        let invalidated =
                            crate::repos::federation_mfa_pending::invalidate_within_tx(
                                tx, pending_id,
                            )?;
                        if !invalidated {
                            return Err(StoreError::Conflict);
                        }
                        return Ok(F03Outcome::Invalidated {
                            user_id: row.user_id,
                            reason: InvalidatedReason::FactorChanged,
                        });
                    };
                    if current != expected_sealed {
                        // Stale/already consumed: functionally wrong,
                        // the same treatment Recovery's own blob
                        // mismatch already gets.
                        reject_or_exhaust(tx, pending_id, row.user_id, MfaRejectionReason::Webauthn)
                    } else if crate::repos::federation_mfa_pending::complete_within_tx(
                        tx, pending_id,
                    )? {
                        crate::repos::user_webauthn_credentials::swap_passkey_within_tx(
                            tx,
                            credential_id,
                            &expected_sealed,
                            &new_sealed,
                            now,
                        )?;
                        crate::repos::federation_webauthn_ceremony::consume_within_tx(
                            tx,
                            ceremony_id,
                        )?;
                        promote(tx, &row, now, sui_id_shared::AuthMethod::Webauthn, replaces)
                    } else {
                        Err(StoreError::Conflict)
                    }
                }
            }
        })
        .await?;

    // RFC 006: a federated sign-in promoted by a passkey assertion, or
    // one that consumed a recovery code -- counted only once the
    // transaction above has actually committed (the `.await?` above
    // already resolved, so it has).
    if let F03Outcome::Promoted { method, .. } = &outcome
        && let Some(m) = crate::global_metrics()
    {
        match *method {
            "webauthn" => m.signin_passkey(),
            "recovery_code" => m.mfa_recovery_consumed(),
            _ => {}
        }
    }

    emit_f03_event(db, &outcome, now).await;
    Ok(outcome)
}

/// Shared between F03 (above) and F06 (below): RFC 096 `:740-741`'s
/// three authority-drift checks that neither command's own identity
/// columns durably re-prove on their own — provider enabled, link still
/// exists, user active. Expiry is the fourth RFC 096 names in the same
/// breath but is deliberately not here: both callers already hold
/// `now` and the row's own `expires_at` from their own read, so
/// checking it here would mean threading one more parameter for a
/// comparison the caller can already make directly.
///
/// `Ok(None)` is authority intact. `Ok(Some(reason))` is for the
/// caller to decide what drift means for its own outcome type: F03
/// terminalizes the row to `invalidated` with it; F06 (RFC 096 `:822-
/// 824`, "grants no authentication authority by itself") has no
/// `Invalidated` outcome of its own to report one through, and simply
/// refuses the write.
fn authority_drift_within_tx(
    tx: &crate::sql::Transaction<'_>,
    provider_id: sui_id_shared::ids::FederationProviderId,
    user_id: UserId,
) -> StoreResult<Option<InvalidatedReason>> {
    if !crate::repos::federation_provider::is_enabled_within_tx(tx, provider_id)? {
        return Ok(Some(InvalidatedReason::ProviderDisabled));
    }
    if !crate::repos::federation_link::exists_within_tx(tx, user_id, provider_id)? {
        return Ok(Some(InvalidatedReason::LinkChanged));
    }
    if !crate::repos::users::is_active_within_tx(tx, user_id)? {
        return Ok(Some(InvalidatedReason::UserInactive));
    }
    Ok(None)
}

// ── F06 — begin/replace the federated WebAuthn ceremony (Protocol) ─────

/// How long a federated WebAuthn ceremony outlives its own creation,
/// before `:794-798`'s "expiry no later than the pending row" caps it
/// down further. 60 seconds — the typical browser-side WebAuthn
/// ceremony timeout, not the parent row's own 300-second budget
/// (`federation_mfa_pending::PENDING_LIFETIME_SECS`): in practice the
/// pending row is already partway through its own 300 seconds by the
/// time F06 runs (F02 created it first), so this is almost always the
/// tighter of the two caps — stated here rather than left for a reader
/// to notice only the `expires_at <= pending_expires_at` `CHECK` ever
/// binds.
const FEDERATED_WEBAUTHN_CEREMONY_LIFETIME_SECS: i64 = 60;

/// F06 itself, RFC 096 `:822-824` plus `contracts/write-commands.toml`'s
/// own row: "require pending F02 row count 0–4 and exact unexpired
/// provider/version/generation/link/user; atomically replace at most
/// one `FederatedLogin` ceremony bound to parent/RP/origin/challenge
/// and capped expiry." Class P: grants no authentication/session
/// authority by itself, and — unlike F03 — has no `Invalidated`
/// outcome to report a guard failure through, since it never
/// terminalizes the pending row; every guard failure is simply
/// `Err(StoreError::Conflict)`, the refusal shape every other guarded
/// write in this crate's federation tables already uses.
///
/// `ceremony_state_sealed` arrives already sealed — this function's
/// caller is `sui-id-core` (RFC 096-B1 stage 11 dispatch: "webauthn-rs
/// is a `sui-id-core` dependency, not `sui-id-store`'s"), which builds
/// the `webauthn_rs::prelude::PasskeyAuthentication` state and seals it
/// with `sui_id_store::crypto::seal`/`db.key()` directly (both already
/// `pub`, the same route `communication::mail::outbox` uses from the
/// same crate) before calling this. This function never opens it: F06
/// only needs to *store* the bytes, and the one thing that would ever
/// need to open them durably — F03's own tamper/freshness recheck — is
/// F03's job, not this one's.
///
/// The durably re-read pending row's own
/// `provider_id`/`provider_config_version`/`provider_activation_generation`/
/// `user_id`/`expires_at` are what get written into the new ceremony
/// row's composite-FK columns — not whatever the caller assumed when it
/// built `ceremony_state_sealed`'s AAD. RFC 096-B2/M2b's own durable
/// provider version/generation columns do not exist yet (stage 10a's
/// own verifier doc states this directly: every provider's version/
/// generation is fixed at `(0, 0)` today), so there is currently no way
/// for those two values to actually drift between the caller's own
/// read and this transaction; `user_id`/`provider_id` are immutable for
/// a given pending row's lifetime. The caller/durable-read mismatch
/// this would otherwise create is therefore a latent gap, not a live
/// one — named here rather than silently assumed away, the same
/// position stage 10a already took on the identical limitation.
pub async fn begin_federation_webauthn_ceremony(
    db: &crate::Database,
    pending_id: sui_id_shared::ids::FederationMfaPendingId,
    ceremony_state_sealed: Vec<u8>,
    rp_id: String,
    origin: String,
    now: DateTime<Utc>,
) -> StoreResult<sui_id_shared::ids::FederationWebauthnCeremonyId> {
    db.protocol(move |write| {
        let tx = write.tx();
        let row = crate::repos::federation_mfa_pending::get_within_tx(tx, pending_id)?
            .ok_or(StoreError::NotFound)?;
        if row.status != crate::models::FederationMfaPendingStatus::Pending {
            return Err(StoreError::Conflict);
        }
        if row.expires_at <= now {
            return Err(StoreError::Conflict);
        }
        if authority_drift_within_tx(tx, row.provider_id, row.user_id)?.is_some() {
            return Err(StoreError::Conflict);
        }
        if !crate::repos::user_webauthn_credentials::has_any_within_tx(tx, row.user_id)? {
            return Err(StoreError::Conflict);
        }
        let id = sui_id_shared::ids::FederationWebauthnCeremonyId::new();
        let expires_at = std::cmp::min(
            now + chrono::Duration::seconds(FEDERATED_WEBAUTHN_CEREMONY_LIFETIME_SECS),
            row.expires_at,
        );
        let ceremony = crate::models::FederationWebauthnCeremonyRow {
            id,
            pending_id: row.id,
            provider_id: row.provider_id,
            provider_config_version: row.provider_config_version,
            provider_activation_generation: row.provider_activation_generation,
            user_id: row.user_id,
            ceremony_state_sealed,
            rp_id,
            origin,
            created_at: now,
            pending_expires_at: row.expires_at,
            expires_at,
        };
        crate::repos::federation_webauthn_ceremony::insert_or_replace_within_tx(tx, &ceremony)?;
        Ok(id)
    })
    .await
}

/// The shared tail of [`complete_federated_mfa`]'s `Promoted` branch —
/// link observation/bookkeeping, session insert, cap eviction — common
/// to both methods once the row's own guarded `status -> completed`
/// write and the method-specific anti-replay consumption have both
/// already succeeded.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment.
fn promote(
    tx: &crate::sql::Transaction<'_>,
    row: &crate::models::FederationMfaPendingRow,
    now: DateTime<Utc>,
    method: sui_id_shared::AuthMethod,
    replaces: Option<SessionId>,
) -> StoreResult<F03Outcome> {
    crate::repos::federation_link::touch_last_seen_within_tx(
        tx,
        row.user_id,
        row.provider_id,
        now,
    )?;
    crate::repos::users::record_federated_login_within_tx(tx, row.user_id, now)?;
    let session = crate::models::SessionRow {
        id: sui_id_shared::ids::SessionId::new(),
        user_id: row.user_id,
        expires_at: now + chrono::Duration::hours(crate::models::SESSION_LIFETIME_HOURS),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Fed, method],
        last_step_up_at: (method != sui_id_shared::AuthMethod::RecoveryCode).then_some(now),
        last_step_up_method: None,
        last_used_at: None,
        authenticated_at: now,
        // RFC 152 D2 (Q6b) §2: a local second factor was just checked,
        // here, regardless of whether a fresh federated sign-in was
        // ever asked for -- `promote` only runs once one succeeds.
        authenticated_by: crate::models::SignInTimeSource::Credential,
    };
    crate::repos::sessions::insert_within_tx(tx, &session)?;
    if let Some(old) = replaces {
        replace_session_within_tx(tx, old, now)?;
    }
    // The same vocabulary `SecondFactorProof::method()` (L02) already
    // writes here — "totp"/"recovery_code", not the RFC 8176 `amr`
    // token (`as_amr()` gives "otp" for both, which would collapse
    // the distinction this column exists to keep).
    let method_str = match method {
        sui_id_shared::AuthMethod::Totp => "totp",
        sui_id_shared::AuthMethod::RecoveryCode => "recovery_code",
        sui_id_shared::AuthMethod::Webauthn => "webauthn",
        _ => unreachable!("promote is only called with Totp, RecoveryCode, or Webauthn"),
    };
    if method != sui_id_shared::AuthMethod::RecoveryCode {
        crate::repos::sessions::set_step_up_method_within_tx(tx, session.id, method_str)?;
    }
    let evicted = evict_over_cap_within_tx(tx, row.user_id, now)?;
    Ok(F03Outcome::Promoted {
        session,
        evicted,
        method: method_str,
    })
}

/// The shared guarded-increment step for a wrong/unsupported proof,
/// whichever method it came from.
///
/// RFC 096 `:767-768`/`:798-801`: a ceremony bound to this row is
/// deleted here in two cases — a wrong WebAuthn completion "consumes
/// only that failed ceremony" regardless of whether this attempt also
/// exhausts the row, and reaching exactly the fifth failure (by *any*
/// reason) "deletes bound method ceremonies" outright, since
/// exhaustion ends every retry path at once, not just WebAuthn's.
/// [`federation_webauthn_ceremony::delete_by_pending_id_within_tx`]'s
/// own doc is why one unconditional, idempotent call covers both:
/// there is at most one ceremony per row, so neither case can
/// over-reach by deleting one that was not theirs.
fn reject_or_exhaust(
    tx: &crate::sql::Transaction<'_>,
    pending_id: sui_id_shared::ids::FederationMfaPendingId,
    user_id: UserId,
    reason: MfaRejectionReason,
) -> StoreResult<F03Outcome> {
    let outcome =
        match crate::repos::federation_mfa_pending::increment_failure_within_tx(tx, pending_id)? {
            Some(FailureIncrement::StillPending { failure_count }) => {
                F03Outcome::RejectedStillPending {
                    user_id,
                    failure_count,
                    reason,
                }
            }
            Some(FailureIncrement::Exhausted) => F03Outcome::AttemptsExhausted { user_id, reason },
            None => return Err(StoreError::Conflict),
        };
    if reason == MfaRejectionReason::Webauthn
        || matches!(outcome, F03Outcome::AttemptsExhausted { .. })
    {
        crate::repos::federation_webauthn_ceremony::delete_by_pending_id_within_tx(tx, pending_id)?;
    }
    Ok(outcome)
}

async fn emit_f03_event(db: &crate::Database, outcome: &F03Outcome, at: DateTime<Utc>) {
    use crate::repos::audit::emit_must_attempt;
    use crate::repos::federation_mfa_pending::{
        AUDIT_MFA_EXHAUSTED_DESCRIPTOR, AUDIT_MFA_INVALIDATED_DESCRIPTOR,
        AUDIT_MFA_REJECTED_DESCRIPTOR, AUDIT_MFA_SUCCESS_DESCRIPTOR,
    };
    match outcome {
        F03Outcome::Promoted {
            session,
            evicted,
            method,
        } => {
            let attributes = AuditAttributes::builder()
                .attribute("method", *method)
                .attribute("evicted", evicted.to_string())
                .build();
            let _ = emit_must_attempt(
                db,
                &AUDIT_MFA_SUCCESS_DESCRIPTOR,
                at,
                Some(session.user_id),
                Some(AuditTarget(session.user_id.to_string())),
                "ok",
                attributes,
            )
            .await;
        }
        F03Outcome::RejectedStillPending {
            user_id, reason, ..
        } => {
            let attributes = AuditAttributes::builder()
                .attribute("reason", reason.as_str())
                .build();
            let _ = emit_must_attempt(
                db,
                &AUDIT_MFA_REJECTED_DESCRIPTOR,
                at,
                Some(*user_id),
                Some(AuditTarget(user_id.to_string())),
                "denied",
                attributes,
            )
            .await;
        }
        F03Outcome::AttemptsExhausted { user_id, reason } => {
            let attributes = AuditAttributes::builder()
                .attribute("reason", reason.as_str())
                .build();
            let _ = emit_must_attempt(
                db,
                &AUDIT_MFA_EXHAUSTED_DESCRIPTOR,
                at,
                Some(*user_id),
                Some(AuditTarget(user_id.to_string())),
                "denied",
                attributes,
            )
            .await;
        }
        F03Outcome::Invalidated { user_id, reason } => {
            let attributes = AuditAttributes::builder()
                .attribute("reason", reason.as_str())
                .build();
            let _ = emit_must_attempt(
                db,
                &AUDIT_MFA_INVALIDATED_DESCRIPTOR,
                at,
                Some(*user_id),
                Some(AuditTarget(user_id.to_string())),
                "denied",
                attributes,
            )
            .await;
        }
    }
}

// ── L02 — second-factor sign-in (RFC 102 Part A) ────────────────────────

static L02_SUCCESS: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaSuccess,
    name: "auth.mfa.success",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "method",
            description: "the second factor: \"totp\", \"recovery_code\" or \"webauthn\"",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "evicted",
            description: "older sessions revoked to keep the user within the concurrent-session cap",
            required: false,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// L02 — a completed second-factor sign-in. The actor is the user whose
    /// password produced the pending row and whose factor `sui-id-core`
    /// verified outside this transaction.
    command L02 = "L02" {
        system_principal: forbidden;
        actor: self_service;
        enum L02Event {
            Success { user_id: UserId, method: &'static str, evicted: i64 } => &L02_SUCCESS,
        }
    }
}

impl SealedCommandEvent<L02> for L02Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Success { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Success {
            method, evicted, ..
        } = self;
        AuditAttributes::builder()
            .attribute("method", *method)
            .attribute("evicted", evicted.to_string())
            .build()
    }
}

/// The second factor L02 commits, with what its guard compares.
pub enum SecondFactorProof {
    /// A TOTP code matched `step`; the stored step must still be below it.
    Totp { step: i64 },
    /// A recovery code matched in the blob `expected_sealed`; the blob is
    /// replaced by `new_sealed` (the same codes without that one) only if
    /// it is unchanged.
    RecoveryCode {
        expected_sealed: Vec<u8>,
        new_sealed: Vec<u8>,
    },
    /// A WebAuthn assertion was verified (its counter update is U29's).
    Webauthn,
}

impl SecondFactorProof {
    fn method(&self) -> &'static str {
        match self {
            Self::Totp { .. } => "totp",
            Self::RecoveryCode { .. } => "recovery_code",
            Self::Webauthn => "webauthn",
        }
    }
}

/// Run L02. In one transaction: consume the pending row (it must exist,
/// belong to the session's user and be unexpired), apply the factor's
/// guard, re-read the user as active and unlocked, reset the password
/// counter, stale lock and second-factor failure count, set
/// `last_login_at`, insert `session` with freshness decided **by method**
/// (TOTP and WebAuthn are fresh; a recovery code is not, RFC 102 N5), and
/// evict over-cap sessions. Any guard that loses rolls back with
/// `NotFound`.
/// `replaces`: see [`sign_in_with_password`]'s own doc comment.
pub async fn complete_second_factor(
    db: &crate::Database,
    pending_id: sui_id_shared::ids::PendingMfaId,
    mut session: crate::models::SessionRow,
    proof: SecondFactorProof,
    replaces: Option<SessionId>,
) -> StoreResult<crate::registry::Audited<crate::models::SessionRow>> {
    let user_id = session.user_id;
    let is_webauthn = matches!(proof, SecondFactorProof::Webauthn);
    let is_recovery_code = matches!(proof, SecondFactorProof::RecoveryCode { .. });
    let context = AuthorizedCommandContext::<L02>::for_actor_on(user_id, user_id, None);
    let outcome: StoreResult<crate::registry::Audited<crate::models::SessionRow>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, L02>| {
            let now = session.created_at;
            crate::repos::login_pending_mfa::consume_within_tx(tx.tx(), pending_id, user_id, now)?;
            match &proof {
                SecondFactorProof::Totp { step } => {
                    crate::repos::user_totp::advance_last_used_step_within_tx(
                        tx.tx(),
                        user_id,
                        *step,
                    )?
                }
                SecondFactorProof::RecoveryCode {
                    expected_sealed,
                    new_sealed,
                } => crate::repos::user_totp::swap_recovery_codes_within_tx(
                    tx.tx(),
                    user_id,
                    expected_sealed,
                    new_sealed,
                )?,
                SecondFactorProof::Webauthn => {}
            }
            crate::repos::users::record_second_factor_login_within_tx(tx.tx(), user_id, now)?;
            let method = proof.method();
            let fresh = !matches!(proof, SecondFactorProof::RecoveryCode { .. });
            session.last_step_up_at = fresh.then_some(now);
            crate::repos::sessions::insert_within_tx(tx.tx(), &session)?;
            if fresh {
                crate::repos::sessions::set_step_up_method_within_tx(tx.tx(), session.id, method)?;
            }
            if let Some(old) = replaces {
                replace_session_within_tx(tx.tx(), old, now)?;
            }
            let evicted = evict_over_cap_within_tx(tx.tx(), user_id, now)?;
            Ok((
                session,
                L02Event::Success {
                    user_id,
                    method,
                    evicted,
                },
            ))
        })
        .await;
    let result = outcome?;
    // RFC 006: both counted only once the transaction above has
    // actually committed.
    if let Some(m) = crate::global_metrics() {
        if is_webauthn {
            // a sign-in completed by a passkey assertion.
            m.signin_passkey();
        }
        if is_recovery_code {
            // a recovery code was consumed to complete this sign-in.
            m.mfa_recovery_consumed();
        }
    }
    Ok(result)
}

// ── L07 — second-factor failure (RFC 102 A8) ────────────────────────────

static L07_FAILURE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaFailure,
    name: "auth.mfa.failure",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "count",
        description: "consecutive wrong second factors for this user, after this one",
        required: false,
        required_when: None,
    }],
};

static L07_LOCKOUT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaLockout,
    name: "auth.mfa.lockout",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "count",
            description: "consecutive wrong second factors that reached the lockout threshold",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "locked_for_secs",
            description: "length of the account lock, from U22's backoff",
            required: false,
            required_when: None,
        },
    ],
};

/// Consecutive wrong second factors at which every pending-MFA row for the
/// user is deleted and the account is locked (RFC 102 A8).
pub const MFA_FAILURE_LOCKOUT_THRESHOLD: i64 = 5;

crate::declare_write_command! {
    /// L07 — a wrong second factor at sign-in, counted on the user. The
    /// actor is the user whose password produced the pending row.
    command L07 = "L07" {
        system_principal: forbidden;
        actor: self_service;
        enum L07Event {
            Failure { user_id: UserId, count: i64 } => &L07_FAILURE,
            Lockout { user_id: UserId, count: i64, locked_for_secs: i64 } => &L07_LOCKOUT,
        }
    }
}

impl SealedCommandEvent<L07> for L07Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Failure { user_id, .. } | Self::Lockout { user_id, .. } => {
                Some(AuditTarget(user_id.to_string()))
            }
        }
    }

    fn result(&self) -> AuditResult {
        // RFC 104 D4: a wrong second factor is refused, not recorded ok.
        AuditResult::Denied
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Failure { count, .. } => AuditAttributes::builder()
                .attribute("count", count.to_string())
                .build(),
            Self::Lockout {
                count,
                locked_for_secs,
                ..
            } => AuditAttributes::builder()
                .attribute("count", count.to_string())
                .attribute("locked_for_secs", locked_for_secs.to_string())
                .build(),
        }
    }
}

/// What L07 did: the new count, and whether the account was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondFactorFailureOutcome {
    pub count: i64,
    pub locked: bool,
}

/// Run L07: count one wrong second factor on `user_id`. From
/// [`MFA_FAILURE_LOCKOUT_THRESHOLD`] on, delete every pending-MFA row for
/// the user and lock the account for `lock_window_for_count(count)`
/// (U22's backoff, supplied by `sui-id-core`).
pub async fn record_second_factor_failure(
    db: &crate::Database,
    user_id: UserId,
    lock_window_for_count: impl Fn(i64) -> Option<chrono::TimeDelta> + Send + 'static,
) -> StoreResult<crate::registry::Audited<SecondFactorFailureOutcome>> {
    let context = AuthorizedCommandContext::<L07>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L07>| {
        let count = crate::repos::users::increment_mfa_failure_within_tx(tx.tx(), user_id)?;
        if count >= MFA_FAILURE_LOCKOUT_THRESHOLD {
            crate::repos::login_pending_mfa::delete_all_for_user_within_tx(tx.tx(), user_id)?;
            // The threshold always locks, even where the backoff curve
            // would not yet (it starts at 3 password failures).
            let window = lock_window_for_count(count).unwrap_or(chrono::TimeDelta::seconds(30));
            tx.tx().execute(
                "UPDATE users SET locked_until = ?1 WHERE id = ?2",
                crate::sql::params![chrono::Utc::now() + window, user_id.to_string()],
            )?;
            Ok((
                SecondFactorFailureOutcome {
                    count,
                    locked: true,
                },
                L07Event::Lockout {
                    user_id,
                    count,
                    locked_for_secs: window.num_seconds(),
                },
            ))
        } else {
            Ok((
                SecondFactorFailureOutcome {
                    count,
                    locked: false,
                },
                L07Event::Failure { user_id, count },
            ))
        }
    })
    .await
}

/// Revoke the user's oldest active sessions until the count is within
/// `server_settings.max_concurrent_sessions` (0 means no cap). Runs on the
/// caller's transaction, after the new session is inserted, so a committed
/// sign-in never leaves the user over the cap.
fn evict_over_cap_within_tx(
    tx: &crate::sql::Transaction<'_>,
    user_id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<i64> {
    let cap = match crate::repos::server_settings::get_within_tx(tx) {
        Ok(settings) => settings.max_concurrent_sessions,
        // No settings row yet (before setup has written one): no cap.
        Err(crate::StoreError::NotFound) => 0,
        Err(other) => return Err(other),
    };
    if cap <= 0 {
        return Ok(0);
    }
    let count = crate::repos::sessions::count_active_for_user_within_tx(tx, user_id, now)?;
    if count <= cap {
        return Ok(0);
    }
    let oldest =
        crate::repos::sessions::oldest_active_for_user_within_tx(tx, user_id, now, count - cap)?;
    let mut evicted = 0;
    for old in oldest {
        evicted += crate::repos::sessions::revoke_within_tx(tx, old.id, now)? as i64;
    }
    Ok(evicted)
}

// ── L05 — step-up success (RFC 102 Part B) ──────────────────────────────

static L05_SUCCESS: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthStepUpSuccess,
    name: "auth.step_up.success",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "method",
            description: "the factor that satisfied the step-up: \"totp\", \"webauthn\", \"password\" (RFC 154 D1/D2), or \"federated\" (RFC 154 stage 2, D4/D5)",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "gate",
            description: "the sanitised return_to path the step-up was for, truncated to 256 bytes",
            required: false,
            required_when: None,
        },
    ],
};

/// Byte bound for L05's `gate` attribute (RFC 102's L05 row).
pub const STEP_UP_GATE_ATTRIBUTE_BYTES: usize = 256;

crate::declare_write_command! {
    /// L05 — a successful step-up on a signed-in session. The actor is the
    /// session's user, whose factor `sui-id-core` verified outside this
    /// transaction.
    command L05 = "L05" {
        system_principal: forbidden;
        actor: self_service;
        enum L05Event {
            Success { user_id: UserId, method: &'static str, gate: String } => &L05_SUCCESS,
        }
    }
}

impl SealedCommandEvent<L05> for L05Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Success { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Success { method, gate, .. } = self;
        AuditAttributes::builder()
            .attribute("method", *method)
            .attribute("gate", truncate_utf8(gate, STEP_UP_GATE_ATTRIBUTE_BYTES))
            .build()
    }
}

/// The factor L05 consumes, with what its guard compares.
pub enum StepUpProof {
    /// A TOTP code matched `step`; the stored step must still be below it.
    Totp { step: i64 },
    /// A WebAuthn assertion was verified against the `StepUp` ceremony
    /// `pending_id`, which L05 deletes.
    Webauthn {
        pending_id: sui_id_shared::ids::WebauthnPendingId,
    },
    /// RFC 154 D1/D2: a first-factor proof, for the account `policy_for_session`
    /// found to have no second factor when it issued this challenge. L05
    /// re-checks that inside this transaction (below) -- a second factor or
    /// a federation link that appeared since means this proof no longer
    /// applies, and the step-up rolls back with `NotFound` like any other
    /// guard this command loses.
    Password,
    /// RFC 154 stage 2 §3.2, D4/D5: a federated account with no second
    /// factor re-authenticated at its upstream provider. `attempt_id` names
    /// the `federation_login_attempt` row the callback already resolved —
    /// same session, same upstream identity, confirmed-fresh sign-in time
    /// (all checked by the callback before this is ever constructed; see
    /// `federation.rs`'s `complete_federated_step_up`). L05 re-checks, in
    /// its own transaction, exactly what the callback could not have
    /// frozen: the account still has no second factor, the attempt still
    /// names this exact `(session_id, user_id)` pair, and the attempt is
    /// still `exchanging` -- any of those having changed since means this
    /// proof no longer applies, same `NotFound` rollback as every other
    /// guard here.
    Federated {
        attempt_id: FederationLoginAttemptId,
    },
}

/// Run L05. In one transaction: re-read the session (exists, belongs to
/// `user_id`, unrevoked, unexpired, user active); consume the factor (the
/// guarded TOTP step advance, or the guarded delete of this user's `StepUp`
/// ceremony); set `last_step_up_at` and `last_step_up_method`; reset the
/// session's step-up failure count; and write `auth.step_up.success`. Any
/// guard that loses rolls back with `NotFound`.
pub async fn complete_step_up(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    proof: StepUpProof,
    gate: String,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<L05>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L05>| {
        crate::repos::sessions::require_live_session_within_tx(tx.tx(), session_id, user_id, now)?;
        let method = match proof {
            StepUpProof::Totp { step } => {
                crate::repos::user_totp::advance_last_used_step_within_tx(tx.tx(), user_id, step)?;
                "totp"
            }
            StepUpProof::Webauthn { pending_id } => {
                crate::repos::webauthn_pending::consume_step_up_within_tx(
                    tx.tx(),
                    pending_id,
                    user_id,
                    now,
                )?;
                "webauthn"
            }
            StepUpProof::Password => {
                let has_second_factor =
                    crate::repos::users::holds_second_factor_within_tx(tx.tx(), user_id)?;
                let is_federated: bool = tx.tx().query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_link WHERE user_id = ?1)",
                    [user_id.to_string()],
                    |r| r.get(0),
                )?;
                if has_second_factor || is_federated {
                    return Err(crate::StoreError::NotFound);
                }
                "password"
            }
            StepUpProof::Federated { attempt_id } => {
                let has_second_factor =
                    crate::repos::users::holds_second_factor_within_tx(tx.tx(), user_id)?;
                if has_second_factor {
                    return Err(crate::StoreError::NotFound);
                }
                let attempt =
                    crate::repos::federation_login_attempt::require_step_up_attempt_within_tx(
                        tx.tx(),
                        attempt_id,
                        session_id,
                        user_id,
                    )?;
                let still_linked: bool = tx.tx().query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_link \
                     WHERE user_id = ?1 AND provider_id = ?2)",
                    [user_id.to_string(), attempt.provider_id.to_string()],
                    |r| r.get(0),
                )?;
                if !still_linked {
                    return Err(crate::StoreError::NotFound);
                }
                "federated"
            }
        };
        crate::repos::sessions::record_step_up_within_tx(tx.tx(), session_id, method, now)?;
        Ok((
            (),
            L05Event::Success {
                user_id,
                method,
                gate,
            },
        ))
    })
    .await
}

// ── L06 — step-up failure (RFC 102 Part B) ──────────────────────────────

static L06_FAILURE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthStepUpFailure,
    name: "auth.step_up.failure",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "count",
        description: "consecutive failed step-up attempts on this session, after this one",
        required: false,
        required_when: None,
    }],
};

static L06_SESSION_REVOKED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthStepUpSessionRevoked,
    name: "auth.step_up.session_revoked",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "count",
        description: "consecutive failed step-up attempts that reached the revocation threshold",
        required: false,
        required_when: None,
    }],
};

/// Consecutive step-up failures on one session at which the session is
/// revoked (RFC 102 B2).
pub const STEP_UP_FAILURE_REVOCATION_THRESHOLD: i64 = 5;

crate::declare_write_command! {
    /// L06 — a failed step-up re-authentication, counted on the session;
    /// the threshold-crossing branch revokes that session. The actor is the
    /// signed-in user whose session made the attempt.
    command L06 = "L06" {
        system_principal: forbidden;
        actor: self_service;
        enum L06Event {
            Failure { user_id: UserId, count: i64 } => &L06_FAILURE,
            SessionRevoked { user_id: UserId, count: i64 } => &L06_SESSION_REVOKED,
        }
    }
}

impl SealedCommandEvent<L06> for L06Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Failure { user_id, .. } | Self::SessionRevoked { user_id, .. } => {
                Some(AuditTarget(user_id.to_string()))
            }
        }
    }

    fn result(&self) -> AuditResult {
        // RFC 104 D4: a failed step-up confirmation is refused, not ok.
        AuditResult::Denied
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Failure { count, .. } | Self::SessionRevoked { count, .. } => {
                AuditAttributes::builder()
                    .attribute("count", count.to_string())
                    .build()
            }
        }
    }
}

/// What L06 did: the new count, and whether the session was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpFailureOutcome {
    pub count: i64,
    pub session_revoked: bool,
}

/// Run L06: count one failed step-up on `session_id`, and revoke that
/// session when the count reaches [`STEP_UP_FAILURE_REVOCATION_THRESHOLD`].
/// The session must be unrevoked and belong to `user_id`; otherwise the
/// transaction rolls back with `NotFound`.
pub async fn record_step_up_failure(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<StepUpFailureOutcome>> {
    let context = AuthorizedCommandContext::<L06>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, L06>| {
        let count = crate::repos::sessions::increment_step_up_failure_within_tx(
            tx.tx(),
            session_id,
            user_id,
        )?;
        if count >= STEP_UP_FAILURE_REVOCATION_THRESHOLD {
            crate::repos::sessions::revoke_within_tx(tx.tx(), session_id, now)?;
            Ok((
                StepUpFailureOutcome {
                    count,
                    session_revoked: true,
                },
                L06Event::SessionRevoked { user_id, count },
            ))
        } else {
            Ok((
                StepUpFailureOutcome {
                    count,
                    session_revoked: false,
                },
                L06Event::Failure { user_id, count },
            ))
        }
    })
    .await
}

// ── U12, U14, U15 — adding a second factor (RFC 102 B7) ─────────────────

/// One event for every factor addition; the three commands share it and
/// the `method` attribute says which factor.
static MFA_FACTOR_ADDED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaFactorAdded,
    name: "auth.mfa.factor_added",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "method",
            description: "the factor added: `totp`, `recovery_codes` or `webauthn`",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

/// The factor an [`MFA_FACTOR_ADDED`] event records. A closed set, so the
/// attribute is bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedFactor {
    Totp,
    RecoveryCodes,
    Webauthn,
}

impl AddedFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCodes => "recovery_codes",
            Self::Webauthn => "webauthn",
        }
    }
}

fn factor_added_attributes(
    method: AddedFactor,
    step_up: &SessionStepUpEvidence,
) -> Result<AuditAttributes, AuditBuildError> {
    AuditAttributes::builder()
        .attribute("method", method.as_str())
        .attribute("step_up", step_up.as_attribute())
        .build()
}

crate::declare_write_command! {
    /// U12 — confirm TOTP enrolment: enable it, store the sealed recovery
    /// codes and advance the replay cursor, with `auth.mfa.factor_added`.
    /// `0.99.0` stage 1: now re-checks step-up freshness.
    command U12 = "U12" {
        system_principal: forbidden;
        actor: self_service;
        enum U12Event {
            Added {
                user_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &MFA_FACTOR_ADDED,
        }
    }
}

impl SealedCommandEvent<U12> for U12Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Added { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Added { step_up, .. } = self;
        factor_added_attributes(AddedFactor::Totp, step_up)
    }
}

/// Run U12. `sealed_recovery_codes` comes from
/// `repos::user_totp::seal_recovery_codes`; `last_used_step` is the step
/// the confirmation code verified against. `0.99.0` stage 1:
/// `session_id` is re-checked for freshness inside this same
/// transaction, before the write.
pub async fn confirm_totp_enrollment(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    sealed_recovery_codes: Vec<u8>,
    last_used_step: i64,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U12>::for_actor_on(user_id, user_id, None);
    let outcome: StoreResult<crate::registry::Audited<()>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, U12>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, user_id, now)?;
            crate::repos::user_totp::confirm_with_recovery_within_tx(
                tx.tx(),
                user_id,
                &sealed_recovery_codes,
                last_used_step,
            )?;
            Ok(((), U12Event::Added { user_id, step_up }))
        })
        .await;
    let audited = outcome?;
    // RFC 006: a TOTP factor was enrolled -- counted only once the
    // transaction above has actually committed.
    if let Some(m) = crate::global_metrics() {
        m.mfa_enrolled(crate::metrics::mfa_kind::TOTP);
    }
    Ok(audited)
}

crate::declare_write_command! {
    /// U14 — regenerate recovery codes, with `auth.mfa.factor_added`.
    /// `0.99.0` stage 1: now re-checks step-up freshness.
    command U14 = "U14" {
        system_principal: forbidden;
        actor: self_service;
        enum U14Event {
            Added {
                user_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &MFA_FACTOR_ADDED,
        }
    }
}

impl SealedCommandEvent<U14> for U14Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Added { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Added { step_up, .. } = self;
        factor_added_attributes(AddedFactor::RecoveryCodes, step_up)
    }
}

/// Run U14 with an already-sealed blob. `0.99.0` stage 1: `session_id`
/// is re-checked for freshness inside this same transaction, before the
/// write.
pub async fn regenerate_recovery_codes(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    sealed_recovery_codes: Vec<u8>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U14>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U14>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, user_id, now)?;
        crate::repos::user_totp::set_recovery_codes_within_tx(
            tx.tx(),
            user_id,
            &sealed_recovery_codes,
        )?;
        Ok(((), U14Event::Added { user_id, step_up }))
    })
    .await
}

crate::declare_write_command! {
    /// U15 — register a passkey, with `auth.mfa.factor_added`.
    /// `0.99.0` stage 1: now re-checks step-up freshness.
    command U15 = "U15" {
        system_principal: forbidden;
        actor: self_service;
        enum U15Event {
            Added {
                user_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &MFA_FACTOR_ADDED,
        }
    }
}

impl SealedCommandEvent<U15> for U15Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Added { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Added { step_up, .. } = self;
        factor_added_attributes(AddedFactor::Webauthn, step_up)
    }
}

/// Run U15. `row.passkey_enc` must already hold the sealed passkey
/// (`repos::user_webauthn_credentials::seal_passkey`). `0.99.0` stage 1:
/// `session_id` is re-checked for freshness inside this same
/// transaction, before the write.
pub async fn register_passkey(
    db: &crate::Database,
    session_id: sui_id_shared::ids::SessionId,
    row: crate::models::UserWebauthnCredentialRow,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let user_id = row.user_id;
    let context = AuthorizedCommandContext::<U15>::for_actor_on(user_id, user_id, None);
    let outcome: StoreResult<crate::registry::Audited<()>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, U15>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, user_id, now)?;
            crate::repos::user_webauthn_credentials::create_within_tx(tx.tx(), &row)?;
            Ok(((), U15Event::Added { user_id, step_up }))
        })
        .await;
    let audited = outcome?;
    // RFC 006: a passkey factor was enrolled -- counted only once the
    // transaction above has actually committed.
    if let Some(m) = crate::global_metrics() {
        m.mfa_enrolled(crate::metrics::mfa_kind::WEBAUTHN);
    }
    Ok(audited)
}

// ── U13, U16 — removing a second factor (cycle I stage 2) ───────────────
//
// `auth.mfa.factor_removed` is one event shared by the two commands, the
// same shape `auth.mfa.factor_added` already uses for U12/U14/U15
// (stage plan §A1): the addition side treats TOTP and passkey additions
// as one event with a `method` attribute, so the removal side must too,
// or the two halves of the same fact stop lining up in the log.
// `RecoveryCodes` has no removal counterpart — nothing removes recovery
// codes, only regenerates them (U14) — so the enum is narrower than
// `AddedFactor`.
//
// Measured 2026-10-30 (cycle I stage 1): before this stage, U13 and U16
// each had exactly one caller, a self-service HTTP handler, which
// appended a best-effort `mfa.disable` / `webauthn.credential.delete`
// row *after* a silent core-layer call. Both are retired; see the
// `CHANGELOG`.

static MFA_FACTOR_REMOVED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaFactorRemoved,
    name: "auth.mfa.factor_removed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "method",
            description: "the factor removed: `totp` or `webauthn`",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

/// The factor an [`MFA_FACTOR_REMOVED`] event records. Narrower than
/// [`AddedFactor`]: recovery codes are regenerated (U14), never removed
/// on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedFactor {
    Totp,
    Webauthn,
}

impl RemovedFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Webauthn => "webauthn",
        }
    }
}

fn factor_removed_attributes(
    method: RemovedFactor,
    step_up: &SessionStepUpEvidence,
) -> Result<AuditAttributes, AuditBuildError> {
    AuditAttributes::builder()
        .attribute("method", method.as_str())
        .attribute("step_up", step_up.as_attribute())
        .build()
}

crate::declare_write_command! {
    /// U13 — disable TOTP (self-service), with `auth.mfa.factor_removed`.
    /// `0.99.0` stage 1: now re-checks step-up freshness.
    command U13 = "U13" {
        system_principal: forbidden;
        actor: self_service;
        enum U13Event {
            Removed {
                user_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &MFA_FACTOR_REMOVED,
        }
    }
}

impl SealedCommandEvent<U13> for U13Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Removed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Removed { step_up, .. } = self;
        factor_removed_attributes(RemovedFactor::Totp, step_up)
    }
}

/// Run U13 (disable TOTP). `user_totp::delete_within_tx` does not error
/// when there is nothing to remove (RFC 094 U07's own precedent: absence
/// is routine for an MFA reset) — this command's own caller always has
/// an enabled factor to remove (the self-service page only shows the
/// "disable" action when one exists), so that absence is reported as
/// `NotFound` here instead, matching the pre-conversion
/// `user_totp::delete`'s own behaviour exactly. `0.99.0` stage 1:
/// `session_id` is re-checked for freshness inside this same
/// transaction, before the removal.
pub async fn disable_totp(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U13>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U13>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, user_id, now)?;
        let removed = crate::repos::user_totp::delete_within_tx(tx.tx(), user_id)?;
        if !removed {
            return Err(StoreError::NotFound);
        }
        Ok(((), U13Event::Removed { user_id, step_up }))
    })
    .await
}

crate::declare_write_command! {
    /// U16 — delete a passkey (self-service), with `auth.mfa.factor_removed`.
    /// `0.99.0` stage 1: now re-checks step-up freshness.
    command U16 = "U16" {
        system_principal: forbidden;
        actor: self_service;
        enum U16Event {
            Removed {
                user_id: UserId,
                step_up: SessionStepUpEvidence,
            } => &MFA_FACTOR_REMOVED,
        }
    }
}

impl SealedCommandEvent<U16> for U16Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Removed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Removed { step_up, .. } = self;
        factor_removed_attributes(RemovedFactor::Webauthn, step_up)
    }
}

/// Run U16 (delete a passkey). `user_webauthn_credentials::delete_within_tx`
/// already errors `NotFound` on nothing removed, matching the
/// pre-conversion `user_webauthn_credentials::delete`'s own behaviour.
/// `0.99.0` stage 1: `session_id` is re-checked for freshness inside
/// this same transaction, before the removal.
pub async fn delete_passkey(
    db: &crate::Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    credential_id: sui_id_shared::ids::WebauthnCredentialId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U16>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U16>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, user_id, now)?;
        crate::repos::user_webauthn_credentials::delete_within_tx(tx.tx(), credential_id, user_id)?;
        Ok(((), U16Event::Removed { user_id, step_up }))
    })
    .await
}

// ── U17 — renaming a passkey (cycle I stage 2) ───────────────────────────
//
// Measured 2026-10-30: no event existed under any name before this
// stage — the handler called the repo's bare `UPDATE` directly, with no
// core-layer function and no append anywhere.

static MFA_FACTOR_RENAMED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthMfaFactorRenamed,
    name: "auth.mfa.factor_renamed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "method",
        description: "the factor renamed — always `webauthn` today; only passkeys carry a nickname",
        required: false,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// U17 — rename a passkey (self-service), with `auth.mfa.factor_renamed`.
    command U17 = "U17" {
        system_principal: forbidden;
        actor: self_service;
        enum U17Event {
            Renamed { user_id: UserId } => &MFA_FACTOR_RENAMED,
        }
    }
}

impl SealedCommandEvent<U17> for U17Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Renamed { user_id } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder()
            .attribute("method", RemovedFactor::Webauthn.as_str())
            .build()
    }
}

/// Run U17 (rename a passkey). `update_nickname_within_tx` errors
/// `NotFound` on nothing renamed — the pre-conversion `update_nickname`
/// did not (a bare `UPDATE`, row count discarded); sealing adds the
/// check rather than silently succeeding against a nonexistent or
/// foreign credential id.
pub async fn rename_passkey(
    db: &crate::Database,
    user_id: UserId,
    credential_id: String,
    new_nickname: String,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U17>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U17>| {
        crate::repos::user_webauthn_credentials::update_nickname_within_tx(
            tx.tx(),
            &credential_id,
            user_id,
            &new_nickname,
        )?;
        Ok(((), U17Event::Renamed { user_id }))
    })
    .await
}

// ── U18 — revoke one session (cycle I stage 2) ───────────────────────────
//
// Measured 2026-10-30: all three call sites were silent. One has no
// human actor (idle-timeout auto-revoke, inside session resolution),
// which is why this command permits the system principal, like U08/U22 —
// but unlike those, the *other* two call sites do have one, so the
// system path is reached only from the one caller that truly has none,
// not from every caller (stage plan §A2 names the same shape for S10's
// own decision, resolved there, not here).

static U18_SESSION_REVOKED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthSessionRevoked,
    name: "auth.session.revoked",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Optional,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "trigger",
        description: "why the session was revoked: `idle_timeout`, `self_signout`, `self_service` or `replaced_by_sign_in`",
        required: true,
        required_when: None,
    }],
};

/// Which of [`U18_SESSION_REVOKED`]'s call sites revoked the session. A
/// closed set, so the attribute is bounded — the same shape
/// [`RemovedFactor`] gives `method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRevokeTrigger {
    /// `sui-id-core/src/authn/session.rs`'s idle-timeout enforcement,
    /// inside session resolution. No human actor.
    IdleTimeout,
    /// The operator's own `/admin/logout`.
    SelfSignout,
    /// The user's own `/me/security/sessions/{id}/revoke`.
    SelfService,
    /// RFC 152 D2 (Q6): a new sign-in replaced the session the browser
    /// already held, inside the new sign-in's own transaction (one of
    /// the six sign-in commands, via `run_sealed_command_in_tx`). No
    /// separate actor: the new sign-in has not finished authenticating
    /// anyone with a provable identity distinct from the one signing in.
    ReplacedBySignIn,
}

impl SessionRevokeTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleTimeout => "idle_timeout",
            Self::SelfSignout => "self_signout",
            Self::SelfService => "self_service",
            Self::ReplacedBySignIn => "replaced_by_sign_in",
        }
    }
}

crate::declare_write_command! {
    /// U18 — revoke one session, with `auth.session.revoked`.
    command U18 = "U18" {
        system_principal: permitted;
        actor: self_service;
        enum U18Event {
            Revoked { user_id: UserId, trigger: SessionRevokeTrigger } => &U18_SESSION_REVOKED,
        }
    }
}

impl SealedCommandEvent<U18> for U18Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Revoked { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Revoked { trigger, .. } = self;
        AuditAttributes::builder()
            .attribute("trigger", trigger.as_str())
            .build()
    }
}

/// Run U18 for a caller with a human actor — self sign-out
/// (`trigger: SelfSignout`) or self-service single-session revoke
/// (`trigger: SelfService`). `sessions::revoke_within_tx` is silently
/// idempotent (0 rows changed if already revoked) rather than erroring,
/// matching the pre-conversion best-effort callers' own tolerance of a
/// session that is already gone.
pub async fn revoke_session(
    db: &crate::Database,
    actor: UserId,
    user_id: UserId,
    session_id: SessionId,
    trigger: SessionRevokeTrigger,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U18>::for_actor_on(actor, actor, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U18>| {
        let _ = crate::repos::sessions::revoke_within_tx(tx.tx(), session_id, now)?;
        Ok(((), U18Event::Revoked { user_id, trigger }))
    })
    .await
}

/// Run U18 for the one caller with no human actor: idle-timeout
/// auto-revocation during session resolution. `trigger` is always
/// [`SessionRevokeTrigger::IdleTimeout`] — fixed here, not a parameter,
/// so no other caller can reach the system principal through this
/// function (the same discipline U07's `operator_reset_mfa` uses).
pub async fn revoke_session_idle_timeout(
    db: &crate::Database,
    user_id: UserId,
    session_id: SessionId,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U18>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U18>| {
        let _ = crate::repos::sessions::revoke_within_tx(tx.tx(), session_id, now)?;
        Ok((
            (),
            U18Event::Revoked {
                user_id,
                trigger: SessionRevokeTrigger::IdleTimeout,
            },
        ))
    })
    .await
}

/// Run U18 inside a sign-in command's own transaction, revoking
/// `old_session` because a new sign-in is replacing it (RFC 152 D2,
/// Q6): "one browser never holds two sessions." Called from each of the
/// six sign-in commands after their own new session row is inserted, so
/// the old session ends atomically with the new one — never in a
/// separate transaction, which would leave a window with both live.
///
/// A no-op, and no audit event, if `old_session` is already not live:
/// revoking it again would be silent noise, not a second replacement.
/// System actor, like [`revoke_session_idle_timeout`]: the sign-in
/// completing is what proves the identity here, not a separate
/// authorization check on the session being replaced.
fn replace_session_within_tx(
    tx: &crate::sql::Transaction<'_>,
    old_session: SessionId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    use crate::sql::OptionalExtension;
    // The old session's own owner, read from its row: on an account switch
    // the signing-in user is someone else, and U18's record must name the
    // person whose session ended.
    let row: Option<(String, Option<DateTime<Utc>>, DateTime<Utc>)> = tx
        .query_row(
            "SELECT user_id, revoked_at, expires_at FROM sessions WHERE id = ?1",
            crate::sql::params![old_session.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    // Live: not revoked and not expired. Anything else has already ended,
    // so nothing is run and nothing is recorded.
    let Some((owner, None, expires_at)) = row else {
        return Ok(());
    };
    if expires_at <= now {
        return Ok(());
    }
    let user_id: UserId = owner.parse().map_err(|_| {
        StoreError::Integrity(format!(
            "session {old_session}: user_id {owner:?} is not an id"
        ))
    })?;
    let context = AuthorizedCommandContext::<U18>::for_system_actor(None);
    crate::registry::run_sealed_command_in_tx(tx, &context, move |tx: &mut ClassATx<'_, U18>| {
        let _ = crate::repos::sessions::revoke_within_tx(tx.tx(), old_session, now)?;
        Ok((
            (),
            U18Event::Revoked {
                user_id,
                trigger: SessionRevokeTrigger::ReplacedBySignIn,
            },
        ))
    })
    .map(|_| ())
}

// ── U19 — revoke all sessions / force logout (cycle I stage 2, amended
//    stage 2b) ───────────────────────────────────────────────────────────
//
// Measured 2026-10-30: `revoke_all_for_user` (RP-initiated logout) was
// silent; `revoke_all_for_user_except` (self-service "sign out other
// sessions") appended the best-effort `auth.sessions.bulk_revoke_self`.
// One event covers both surfaces now; that name is retired (`CHANGELOG`).
//
// RFC 097 stage 4 §1: RP-initiated logout now only ever ends a session
// this browser's own cookie named -- never one identified by
// `id_token_hint` alone -- so both surfaces have a provable actor, the
// session's own user. The system principal is never this command's
// caller any more; `revoke_all_sessions_for_user_unattributed` (the one
// caller that was) is removed.

static U19_SESSIONS_REVOKED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthSessionsRevoked,
    name: "auth.sessions.revoked",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "trigger",
            description: "`rp_initiated_logout` or `self_service`",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "count",
            description: "number of sessions revoked",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "identified_by",
            description: "how the user was identified: `session` for every row since \
                `0.102.0`; `id_token_hint` is a historical value still readable on rows \
                written before then",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "step_up",
            description: "what authorized a self-service revoke (same shape as \
                STEP_UP_ATTRIBUTE); required when `trigger` is `self_service`, absent for \
                RP-initiated logout, which this descriptor also covers and which is never \
                gated by a step-up proof",
            required: false,
            required_when: Some(("trigger", "self_service")),
        },
    ],
};

/// Which of [`U19_SESSIONS_REVOKED`]'s two surfaces revoked the sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionsRevokeTrigger {
    /// RP-initiated OIDC logout (`GET /oidc/logout`), via
    /// `sui_id_core::session::logout_user`.
    RpInitiatedLogout,
    /// The user's own "sign out other sessions" button.
    SelfService,
}

impl SessionsRevokeTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RpInitiatedLogout => "rp_initiated_logout",
            Self::SelfService => "self_service",
        }
    }
}

/// How the identity behind a U19 revocation was established. A closed
/// set, the same shape [`SessionsRevokeTrigger`] already gives `trigger` —
/// so the distinction is in the row, not only in the actor column being
/// empty.
///
/// RFC 097 stage 4 §1: a request with no validated browser session now
/// only ever asks or does nothing — `/oauth2/logout` never revokes by
/// `id_token_hint` alone — so the one remaining variant is also the
/// only one new rows ever write. Kept, rather than removed outright,
/// because an *old* row's `identified_by` column can still read
/// `id_token_hint`; `docs/src/reference/audit-events.md` explains that
/// value for a reader of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionsIdentifiedBy {
    /// A validated session: self-service, or RP-initiated logout.
    Session,
}

impl SessionsIdentifiedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
        }
    }
}

// `0.99.0` stage 1 (B4): only the self-service surface is gated by a
// step-up proof — RP-initiated logout (`revoke_all_sessions_for_user_as_user`)
// ends a session on OIDC logout, never behind `require_fresh_step_up`.
// `RevokedBySelfService`
// re-checks freshness and maps to the same `U19_SESSIONS_REVOKED`
// descriptor as `Revoked`: an earlier draft gave it its own descriptor,
// with `STEP_UP_ATTRIBUTE` (`required: true`), so the one event name
// would not roll back a `Revoked` row missing the field (every row a
// Class-A runner commits through a descriptor carrying a required
// attribute must have it, or the append rolls back —
// `registry.rs`'s check) -- but `cargo xtask audit-structure` (G23)
// refuses two descriptors declaring the same event name (the rule
// `client.dev_secret_set`'s own row documents, for the same reason in
// reverse: one name, one descriptor). A first fix gave `step_up` a plain
// `required: false` on the one shared descriptor instead — but that gives
// up B4's own guarantee: a later regression dropping `step_up` from
// `RevokedBySelfService`'s own rendered attributes would commit silently,
// with no roll-back. Fixed round 2 (F2): `step_up`'s `required_when` names
// the condition (`trigger` = `self_service`), and the runner
// (`attribute_is_required`, `registry.rs`) rolls the transaction back when
// that condition holds and the attribute is still missing — the same
// fail-closed guarantee `required: true` gives an unconditionally-required
// attribute, scoped to the one event shape that actually needs it.
crate::declare_write_command! {
    /// U19 — revoke all sessions for a user, with `auth.sessions.revoked`.
    /// `0.99.0` stage 1: the self-service surface's own variant,
    /// `RevokedBySelfService`, now re-checks step-up freshness.
    command U19 = "U19" {
        system_principal: forbidden;
        actor: self_service;
        enum U19Event {
            Revoked { user_id: UserId, trigger: SessionsRevokeTrigger, count: usize, identified_by: SessionsIdentifiedBy } => &U19_SESSIONS_REVOKED,
            RevokedBySelfService { user_id: UserId, count: usize, step_up: SessionStepUpEvidence } => &U19_SESSIONS_REVOKED,
        }
    }
}

impl SealedCommandEvent<U19> for U19Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Revoked { user_id, .. } | Self::RevokedBySelfService { user_id, .. } => {
                Some(AuditTarget(user_id.to_string()))
            }
        }
    }
    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }
    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Revoked {
                trigger,
                count,
                identified_by,
                ..
            } => AuditAttributes::builder()
                .attribute("trigger", trigger.as_str())
                .attribute("count", count.to_string())
                .attribute("identified_by", identified_by.as_str())
                .build(),
            Self::RevokedBySelfService { count, step_up, .. } => AuditAttributes::builder()
                .attribute("trigger", SessionsRevokeTrigger::SelfService.as_str())
                .attribute("count", count.to_string())
                .attribute("identified_by", SessionsIdentifiedBy::Session.as_str())
                .attribute("step_up", step_up.as_attribute())
                .build(),
        }
    }
}

/// Run U19 for RP-initiated logout when identity was established by a
/// validated session (the session-cookie fallback). The actor is
/// `user_id`.
pub async fn revoke_all_sessions_for_user_as_user(
    db: &crate::Database,
    user_id: UserId,
    trigger: SessionsRevokeTrigger,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<usize>> {
    let context = AuthorizedCommandContext::<U19>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U19>| {
        let count = crate::repos::sessions::revoke_all_for_user_within_tx(tx.tx(), user_id, now)?;
        Ok((
            count,
            U19Event::Revoked {
                user_id,
                trigger,
                count,
                identified_by: SessionsIdentifiedBy::Session,
            },
        ))
    })
    .await
}

/// Run U19 for the self-service "sign out other sessions" surface:
/// revoke every session for `user_id` except `keep`. This caller always
/// holds a validated `SessionContext`, so the actor is proven and
/// `identified_by` is fixed to [`SessionsIdentifiedBy::Session`].
/// `0.99.0` stage 1 (B4): `session_id` — `keep`, the session making the
/// request — is re-checked for freshness inside this same transaction,
/// before the revoke, and the evidence is recorded as `step_up` (see
/// [`U19Event::RevokedBySelfService`]).
pub async fn revoke_other_sessions_for_user(
    db: &crate::Database,
    user_id: UserId,
    keep: SessionId,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<usize>> {
    let context = AuthorizedCommandContext::<U19>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U19>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), keep, user_id, now)?;
        let count = crate::repos::sessions::revoke_all_for_user_except_within_tx(
            tx.tx(),
            user_id,
            keep,
            now,
        )?;
        Ok((
            count,
            U19Event::RevokedBySelfService {
                user_id,
                count,
                step_up,
            },
        ))
    })
    .await
}

// ── U20 — revoke an authorization grant (cycle I stage 3) ────────────────
//
// `me_apps_revoke` (`/me/apps/{client_id}/revoke`) takes `CurrentUser`,
// which resolves the session cookie through `session::resolve` and
// enforces CSRF -- a validated session. The actor is that resolved
// `user_id`; `system_principal: forbidden`, unlike U18/U19, since this
// command has no caller without one.

static CONSENT_REVOKED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthConsentRevoked,
    name: "auth.consent.revoked",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// U20 — revoke a consent grant and its refresh tokens, with
    /// `auth.consent.revoked`.
    command U20 = "U20" {
        system_principal: forbidden;
        actor: self_service;
        enum U20Event {
            Revoked { user_id: UserId, client_id: ClientId } => &CONSENT_REVOKED,
        }
    }
}

impl SealedCommandEvent<U20> for U20Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Revoked { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run U20: revoke the consent grant and every refresh token for
/// `(user_id, client_id)`. `NotFound` if there was no grant to revoke
/// (`revoke_with_tokens_within_tx`'s own rule) — no audit row is written
/// in that case, since nothing was revoked.
pub async fn revoke_consent(
    db: &crate::Database,
    user_id: UserId,
    client_id: ClientId,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<U20>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U20>| {
        crate::repos::user_consent::revoke_with_tokens_within_tx(tx.tx(), user_id, client_id)?;
        Ok(((), U20Event::Revoked { user_id, client_id }))
    })
    .await
}

// ── U21 — grant/update consent (cycle I stage 3) ──────────────────────────
//
// `consent_post` (`POST /oauth2/consent`) takes a `SessionContext`,
// enforces CSRF, and opens a sealed consent-state cookie bound to that
// `session_id` -- the strongest of the three rows this stage converts.
// The actor is `user_id`; `system_principal: forbidden`.

static CONSENT_GRANTED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthConsentGranted,
    name: "auth.consent.granted",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "change",
        description: "`granted` for a first approval, `updated` when the user already had a grant for this client",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// U21 — grant or update a consent grant, with `auth.consent.granted`.
    command U21 = "U21" {
        system_principal: forbidden;
        actor: self_service;
        enum U21Event {
            Granted {
                user_id: UserId,
                client_id: ClientId,
                change: crate::repos::user_consent::ConsentGrantOutcome,
            } => &CONSENT_GRANTED,
        }
    }
}

impl SealedCommandEvent<U21> for U21Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Granted { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Granted { change, .. } = self;
        AuditAttributes::builder()
            .attribute("change", change.as_str())
            .build()
    }
}

/// Run U21: store the consent grant, recording whether this was a first
/// approval or a change to an existing one (`upsert_within_tx`'s own
/// cheap existence read).
pub async fn grant_consent(
    db: &crate::Database,
    user_id: UserId,
    client_id: ClientId,
    granted_scopes: String,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<crate::repos::user_consent::ConsentGrantOutcome>> {
    let context = AuthorizedCommandContext::<U21>::for_actor_on(user_id, user_id, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, U21>| {
        let change = crate::repos::user_consent::upsert_within_tx(
            tx.tx(),
            user_id,
            client_id,
            &granted_scopes,
            now,
        )?;
        Ok((
            change,
            U21Event::Granted {
                user_id,
                client_id,
                change,
            },
        ))
    })
    .await
}

// ── C15 — dynamic client registration ────────────────────────────────────

static C15_DYNAMIC_REGISTER: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientDynamicRegister,
    name: "client.dynamic_register",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "client_name",
        description: "the registered client's self-reported name",
        // Always populated in practice (the handler validates a non-empty
        // `client_name` before calling this command), but `required` here
        // is RFC 102 stage 7's step-up invariant's vocabulary (B4: every
        // step-up-gated descriptor's `step_up` attribute, and no other
        // descriptor requires anything else) -- not a general-purpose
        // presence guarantee `AuditAttributesBuilder::build` enforces.
        required: false,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// C15 — RFC 7591 dynamic client registration. `permitted`,
    /// `ActorRequirement::None`: the caller is authorized by possession of
    /// the registration token consumed inside this same transaction, not
    /// by an authenticated session — the same shape as U10's reset-token
    /// presenter, not U01-U15's authenticated actor.
    command C15 = "C15" {
        system_principal: permitted;
        enum C15Event {
            Registered { client_id: ClientId, client_name: String } => &C15_DYNAMIC_REGISTER,
        }
    }
}

impl SealedCommandEvent<C15> for C15Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Registered { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Registered { client_name, .. } = self;
        AuditAttributes::builder()
            .attribute("client_name", client_name.clone())
            .build()
    }
}

/// Run C15 (dynamic client registration) through the Class-A runner.
///
/// **The caller must validate the request body before calling this.** The
/// token consumption inside this transaction is guarded against reuse, but
/// it is not guarded against a body that turns out malformed — that
/// ordering (validate first, consume second) is the handler's
/// responsibility, not this function's, because validation needs no
/// database access and holding a write transaction open across it would
/// only widen the lock window for no benefit (RFC 094 M2a, 2026-10-02).
///
/// Returns `Err(StoreError::NotFound)` when the token is invalid, expired,
/// revoked, or exhausted — nothing is written, and the caller maps this to
/// its own "invalid token" response, the same convention
/// `consume_and_reset_password` (U10) already established for its
/// token-presenter shape.
///
/// On success: consumes the token, creates the client row, and stamps its
/// `registered_via`, all in one transaction. `clients::create_within_tx`
/// leaves `registered_via` at its table default (RFC 094 C11's own reason
/// to exist as a command distinct from C15's `create` write), so the
/// `set_registered_via_within_tx` call below is not redundant with the row
/// just inserted — it is the only place that column is ever actually set
/// for this path.
///
/// **Two statements, one transaction, and that is the registered shape.**
/// `contracts/write-commands.toml` declares C15's mutation surface as
/// *"guarded `client_registration_token::consume`, `clients::create`,
/// `set_registered_via` in one RFC 094 transaction"*, and G17 checks it.
/// RFC 095 `:362-366` reads differently — it says the insert writes the
/// source *"in one statement"* and that separate `set_registered_via`
/// writes are *"forbidden in the dynamic path"*. **The code is not being
/// changed to match that sentence**; the two-call shape is the RFC 094
/// Stage-0 classification, atomicity is preserved by the transaction, and
/// `create_leaves_registered_via_at_the_table_default` exists to stop
/// exactly that "fix". The RFC sentence is what is out of step, and
/// correcting an Accepted RFC's text is not the implementation's call.
pub async fn register_client_dynamically(
    db: &crate::Database,
    token_hash: String,
    row: crate::models::ClientRow,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C15>::for_system_actor(None);
    let client_id = row.id;
    let client_name = row.name.clone();
    let via = row.registered_via.clone();
    db.class_a(context, move |tx: &mut ClassATx<'_, C15>| {
        let consumed =
            crate::repos::client_registration_token::consume_within_tx(tx.tx(), &token_hash, now)?;
        if !consumed {
            return Err(crate::StoreError::NotFound);
        }
        crate::repos::clients::create_within_tx(tx.tx(), &row)?;
        crate::repos::clients::set_registered_via_within_tx(tx.tx(), client_id, via, now)?;
        Ok((
            (),
            C15Event::Registered {
                client_id,
                client_name,
            },
        ))
    })
    .await
}

// ── O01 — enqueue email (Operational) ────────────────────────────────────

/// Run O01 (enqueue email) through the `Operational` runner. Same
/// no-`Audited<T>`-path property as `Protocol`.
pub async fn enqueue_email(
    db: &crate::Database,
    row: crate::models::EmailOutboxRow,
) -> StoreResult<()> {
    db.operational(move |write| crate::repos::email_outbox::enqueue_within_tx(write.tx(), &row))
        .await
}

// ── S07 — create pending settings change ─────────────────────────────────
//
// RFC 094 M2b stage 1. Before this stage, `sui_id_core::settings::
// pending_change::create` called `pending_settings_change::insert` (which
// commits on its own) and then a best-effort `let _ = audit::append(...)`
// -- a sensitive settings change could be stored with no record of it if
// the append failed. The mutation and the audit lived in different
// crates with nothing between them; this command is the seam that joins
// them, which the three remaining M2b waves copy.

static S07_CREATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsPendingChangeCreated,
    name: "settings.pending_change.created",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "intent",
        description: "the caller-supplied intent string naming what kind of \
            settings change this is (e.g. \"smtp_password_change\")",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// S07 — create a pending settings change (RFC 090, RFC 094 M2b stage
    /// 1). Its only caller, `pending_change::create`, requires
    /// `&AdminActor` -- only an administrator reaches this, so the actor
    /// is required, matching `K01`'s reasoning for the same shape.
    command S07 = "S07" {
        system_principal: forbidden;
        enum S07Event {
            Created {
                id: PendingChangeId,
                intent: String,
            } => &S07_CREATED,
        }
    }
}

impl SealedCommandEvent<S07> for S07Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Created { id, .. } = self;
        Some(AuditTarget(id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Created { intent, .. } = self;
        AuditAttributes::builder()
            .attribute("intent", intent.clone())
            .build()
    }
}

/// Run S07 (create a pending settings change) through the Class-A runner.
///
/// `row` is built by the caller before this is called: its payload is
/// already AES-GCM-sealed (RFC 094 keeps crypto outside the transaction),
/// and `row.id`/`row.intent`/`row.summary`/`row.expires_at` are already
/// everything `PendingChange` (the core-level return type) needs -- none
/// of it depends on the insert having committed. So this command returns
/// `()`, not a value: the K01 template's `(value, event)` shape did not
/// force a change here, and the caller already has what it needs from
/// the `row` it built.
///
/// Only `intent` becomes an attribute, not `summary`: `summary` is
/// caller-supplied free text meant for the confirm page, and `AuditAttributes`
/// is a closed, bounded vocabulary, not a place for arbitrary text to
/// accumulate (dispatch §2). The row's id is already the event's target,
/// so it is not duplicated into an attribute.
pub async fn create_pending_settings_change(
    db: &crate::Database,
    admin: UserId,
    row: crate::repos::pending_settings_change::PendingSettingsChangeRow,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<S07>::for_authorized_actor(admin, None);
    let id = row.id;
    let intent = row.intent.clone();
    db.class_a(context, move |tx: &mut ClassATx<'_, S07>| {
        crate::repos::pending_settings_change::insert_within_tx(tx.tx(), &row)?;
        Ok(((), S07Event::Created { id, intent }))
    })
    .await
}

// ── S09 — cancel pending settings change ──────────────────────────────────

static S09_CANCELLED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsPendingChangeCancelled,
    name: "settings.pending_change.cancelled",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// S09 — cancel a pending settings change (RFC 090, RFC 094 M2b
    /// stage 1). Same actor shape as S07 -- `pending_change::cancel`
    /// also requires `&AdminActor`. Unlike S07, measured: no HTTP route
    /// calls `pending_change::cancel` today (there is no
    /// `/admin/settings/*/cancel` handler). `Required` still matches who
    /// *can* reach the call, which is what the type signature commits
    /// to regardless of whether a route exists yet -- the same
    /// foundation-before-wiring shape this module's own header describes
    /// for K01/U01 at M2a.
    command S09 = "S09" {
        system_principal: forbidden;
        enum S09Event {
            Cancelled {
                id: PendingChangeId,
            } => &S09_CANCELLED,
        }
    }
}

impl SealedCommandEvent<S09> for S09Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Cancelled { id } = self;
        Some(AuditTarget(id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run S09 (cancel a pending settings change) through the Class-A runner.
///
/// No `intent` attribute, unlike S07: cancel does not read the row before
/// deleting it (the pre-stage `cancel` never did either), so intent is
/// not known without an extra lookup this stage does not add. Idempotent,
/// like the pre-stage `cancel`: a missing row (already applied,
/// cancelled, expired, or purged) is a correct outcome, not an error, and
/// still emits the cancellation event -- no behaviour change for a
/// caller that succeeds (dispatch §4).
pub async fn cancel_pending_settings_change(
    db: &crate::Database,
    admin: UserId,
    id: PendingChangeId,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<S09>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S09>| {
        crate::repos::pending_settings_change::cancel_within_tx(tx.tx(), id)?;
        Ok(((), S09Event::Cancelled { id }))
    })
    .await
}

// ── S08 — apply pending settings change ──────────────────────────────────
//
// RFC 094 M2b stage 2. Before this stage, `apply` consumed the pending
// row (committing), then appended a best-effort audit row, then returned
// the decrypted payload for the caller to write `smtp_config` itself --
// three commits for one logical operation, and a failure after the first
// left the row consumed with nothing changed (stage plan §A). This
// command is the restructure: the caller validates and seals the payload
// *before* calling in (RFC 094 keeps crypto outside the transaction),
// and this one transaction re-reads the row, checks the binding, deletes
// it only if the binding matches, writes `smtp_config`, and emits the
// event -- success and denial alike.

static S08_APPLIED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsPendingChangeApplied,
    name: "settings.pending_change.applied",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "intent",
            description: "the pending change's own intent string",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
        // Pre-release repair 3: matching `auth.smtp_config.changed`'s
        // shape (S06, below) -- the applied note now names the server
        // exactly, where before it did not.
        AttributeSpec {
            name: "enabled",
            description: "whether the SMTP relay is enabled",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "host",
            description: "the SMTP relay host",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "port",
            description: "the SMTP relay port",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "tls_mode",
            description: "the SMTP relay's TLS mode",
            required: true,
            required_when: None,
        },
    ],
};

static S08_BINDING_FAILED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsPendingChangeBindingFailed,
    name: "settings.pending_change.binding_failed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "intent",
            description: "the pending change's own intent string",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// S08 — apply a pending settings change (RFC 090, RFC 094 M2b stage
    /// 2). Same actor shape as S07/S09: `pending_change::apply` requires
    /// `&AdminActor`.
    ///
    /// Two event variants, not one, per Decision B (stage plan §3): a
    /// binding failure must commit a denial, not roll back as a
    /// transaction error, so it cannot share `Applied`'s arm.
    command S08 = "S08" {
        system_principal: forbidden;
        enum S08Event {
            Applied {
                id: PendingChangeId,
                intent: String,
                step_up: SessionStepUpEvidence,
                enabled: bool,
                host: String,
                port: u16,
                tls_mode: crate::models::SmtpTlsMode,
            } => &S08_APPLIED,
            BindingFailed {
                id: PendingChangeId,
                intent: String,
                step_up: SessionStepUpEvidence,
            } => &S08_BINDING_FAILED,
        }
    }
}

impl SealedCommandEvent<S08> for S08Event {
    fn target(&self) -> Option<AuditTarget> {
        let (Self::Applied { id, .. } | Self::BindingFailed { id, .. }) = self;
        Some(AuditTarget(id.to_string()))
    }

    fn result(&self) -> AuditResult {
        // RFC 104 D4: a binding mismatch is refused, not a failure --
        // sui-id did not apply the change, which is not the same as a
        // mail server or a database refusing to cooperate.
        match self {
            Self::Applied { .. } => AuditResult::Ok,
            Self::BindingFailed { .. } => AuditResult::Denied,
        }
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Applied {
                intent,
                step_up,
                enabled,
                host,
                port,
                tls_mode,
                ..
            } => AuditAttributes::builder()
                .attribute("intent", intent.clone())
                .attribute("step_up", step_up.as_attribute())
                .attribute("enabled", enabled.to_string())
                .attribute("host", host.clone())
                .attribute("port", port.to_string())
                .attribute("tls_mode", tls_mode.as_str())
                .build(),
            Self::BindingFailed {
                intent, step_up, ..
            } => AuditAttributes::builder()
                .attribute("intent", intent.clone())
                .attribute("step_up", step_up.as_attribute())
                .build(),
        }
    }
}

/// What the caller learns from S08: whether the pending change was
/// actually applied, or refused on a binding mismatch. The caller maps
/// `BindingFailed` to the same neutral "expired or no longer valid"
/// message absence already uses (stage plan §3: non-disclosure, for
/// binding failure and for absence alike) -- this type exists so that
/// mapping happens once, at the one call site, rather than the command
/// returning an `Err` that would be indistinguishable from a real
/// transaction failure.
pub enum ApplyPendingSettingsChangeOutcome {
    Applied,
    BindingFailed,
}

/// Run S08 (apply a pending settings change) through the Class-A runner.
///
/// `new_smtp_config` is built by the caller *before* this is called: the
/// payload has already been decrypted, validated (`tls_mode`), and its
/// password re-sealed under `smtp_config`'s own AAD -- none of that is
/// crypto or validation this command repeats or re-checks. This
/// transaction's only job is the part that must be atomic: re-read the
/// pending row, decide `Applied` vs `BindingFailed`, and -- on
/// `Applied` only -- delete the row and write `smtp_config`, together.
#[allow(clippy::too_many_arguments)]
pub async fn apply_pending_settings_change(
    db: &crate::Database,
    admin: UserId,
    id: PendingChangeId,
    session_id: sui_id_shared::ids::SessionId,
    csrf_token: String,
    now: DateTime<Utc>,
    new_smtp_config: crate::models::SmtpConfigRow,
) -> StoreResult<crate::registry::Audited<ApplyPendingSettingsChangeOutcome>> {
    let context = AuthorizedCommandContext::<S08>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S08>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        let attempt = crate::repos::pending_settings_change::apply_within_tx(
            tx.tx(),
            id,
            session_id,
            admin,
            &csrf_token,
            now,
        )?;
        match attempt {
            crate::repos::pending_settings_change::ApplyAttempt::Applied { intent } => {
                crate::repos::smtp_config::upsert_within_tx(tx.tx(), &new_smtp_config)?;
                Ok((
                    ApplyPendingSettingsChangeOutcome::Applied,
                    S08Event::Applied {
                        id,
                        intent,
                        step_up,
                        enabled: new_smtp_config.enabled,
                        host: new_smtp_config.host.clone(),
                        port: new_smtp_config.port,
                        tls_mode: new_smtp_config.tls_mode,
                    },
                ))
            }
            crate::repos::pending_settings_change::ApplyAttempt::BindingFailed { intent } => Ok((
                ApplyPendingSettingsChangeOutcome::BindingFailed,
                S08Event::BindingFailed {
                    id,
                    intent,
                    step_up,
                },
            )),
        }
    })
    .await
}

// ── S01 — change default language ────────────────────────────────────────
//
// RFC 094 M2b stage 3. The stage plan originally called this wave "sealing
// what is already atomic" -- wrong (dispatch §0): production calls the
// *bare* `update_default_lang` (no audit at all), not the already-atomic
// `change_default_lang` the plan traced. This command now serves both the
// admin settings page and the setup wizard, which turned out to need the
// same `ActorRequirement` -- the wizard's `CurrentAdmin` extractor is the
// same one the settings page uses, so by the time either calls in, a real
// admin session already exists. The old bare/atomic pair in
// `server_settings.rs` is deleted; this is the one path now.

static S01_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsDefaultLanguageChanged,
    name: "settings.default_language.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "old",
            description: "the previous BCP-47 language tag",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new",
            description: "the new BCP-47 language tag",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S01 — change the server default UI language. Administrator
    /// action through `&AdminActor`, from either the settings page or
    /// the setup wizard.
    command S01 = "S01" {
        system_principal: forbidden;
        enum S01Event {
            Changed { old: String, new: String } => &S01_CHANGED,
        }
    }
}

impl SealedCommandEvent<S01> for S01Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed { old, new } = self;
        AuditAttributes::builder()
            .attribute("old", old.clone())
            .attribute("new", new.clone())
            .build()
    }
}

/// Run S01 (change default language) through the Class-A runner.
pub async fn change_default_lang(
    db: &crate::Database,
    admin: UserId,
    lang: String,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<(String, String)>> {
    // RFC 155's option C (`0.100.0`) resolved the gap this comment used to
    // describe (the setup wizard's `/setup/lang` step calling this with a
    // factor-less administrator) by removing that step entirely -- the
    // wizard no longer calls this at all, only the admin console does,
    // always with a console account the door and this check both cover.
    let context = AuthorizedCommandContext::<S01>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S01>| {
        let old =
            crate::repos::server_settings::update_default_lang_within_tx(tx.tx(), &lang, now)?;
        Ok((
            (old.clone(), lang.clone()),
            S01Event::Changed { old, new: lang },
        ))
    })
    .await
}

// ── S02 — change HIBP mode ───────────────────────────────────────────────
//
// RFC 094 M2b stage 3. **No defect closed**: the setup wizard's
// `change_hibp_mode` was already atomic, and the admin settings page has
// no HIBP control at all -- `update_hibp_mode`, the row's named
// mutation surface, had zero production callers (measured). Sealed
// anyway because the inventory lists it and M2b requires every Class-A
// row converted (dispatch §1); the old bare/atomic pair is deleted and
// the setup wizard now calls this command, for the same reason S01's
// does.

static S02_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsHibpModeChanged,
    name: "settings.hibp_mode.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "old",
            description: "the previous HIBP mode",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new",
            description: "the new HIBP mode",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "step_up",
            description: "what authorized the change: \"not_required:strengthening\" \
                (StrengthenOnly, never a weakening) or \"fresh:<method>:<seconds>\" (the \
                console's confirmed, stepped-up save). \"not_applicable:first_run\" is a \
                retired value (RFC 155's option C, `0.100.0`, removed the setup wizard's \
                first-run exception); an old row may still carry it",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S02 — change the server-wide HIBP check mode. Callers: the admin
    /// settings page's direct save (`StrengthenOnly`) and its
    /// confirmation (`Confirmed`) (RFC 156 D2). RFC 155's option C
    /// (`0.100.0`) removed the setup wizard's first-run exception --
    /// the wizard no longer sets this at all.
    command S02 = "S02" {
        system_principal: forbidden;
        enum S02Event {
            Changed {
                old: crate::models::HibpMode,
                new: crate::models::HibpMode,
                step_up: String,
            } => &S02_CHANGED,
        }
    }
}

impl SealedCommandEvent<S02> for S02Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed { old, new, step_up } = self;
        AuditAttributes::builder()
            .attribute("old", old.as_str())
            .attribute("new", new.as_str())
            .attribute("step_up", step_up.clone())
            .build()
    }
}

/// What a caller of [`change_hibp_mode`] has established before asking
/// (RFC 156 D2, replacing the earlier `MayWeaken`). Which way a change
/// goes, and whether it is actually authorized, is decided **inside the
/// command's transaction**, never against a value a caller read earlier:
/// a second administrator's change in between could otherwise turn a
/// "strengthening" save into an unconfirmed weakening (Q3b's review), and
/// a session's freshness could otherwise lapse between the HTTP gate and
/// the commit.
///
/// RFC 155's option C (`0.100.0`) removed the third case this type used
/// to carry, `FirstRun` (the setup wizard's first-run exception, RFC 156
/// D1) -- the wizard no longer sets this at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HibpModeAuthority {
    /// The caller did not confirm or step up: a change that would weaken
    /// the stored mode is refused with [`StoreError::Conflict`], and
    /// nothing is written or recorded. An unchanged mode writes and
    /// records nothing either ([`HibpModeOutcome::Unchanged`]).
    StrengthenOnly,
    /// The console's confirmation screen: re-checked against `session_id`
    /// inside the transaction. A lapsed step-up refuses with
    /// [`StoreError::StepUpRequired`] and writes nothing. An unchanged
    /// mode writes and records nothing, like `StrengthenOnly`.
    Confirmed {
        session_id: sui_id_shared::ids::SessionId,
    },
}

/// What [`change_hibp_mode`] actually did. The "writes and records
/// nothing" outcome (RFC 156 D2) is not an error, so it cannot be folded
/// into `StoreResult<Audited<_>>` alone: only [`crate::Database::class_a`]'s
/// sealed-append path can ever construct an `Audited<_>`, and that path
/// is exactly what a no-op skips.
pub enum HibpModeOutcome {
    /// The requested mode already matched the stored one, under an
    /// authority that records nothing for that case. Nothing was
    /// written, nothing was recorded.
    Unchanged(crate::models::HibpMode),
    /// A real change, written and audited together.
    Written(crate::registry::Audited<(crate::models::HibpMode, crate::models::HibpMode)>),
}

/// Run S02 (change HIBP mode). Not [`crate::Database::class_a`] directly:
/// the "unchanged, records nothing" branches need the write (a no-op
/// update, skipped entirely rather than run redundantly) and the audit
/// append to both be skippable, which only a plain transaction plus
/// [`crate::registry::run_sealed_command_in_tx`] — called conditionally —
/// can do; `class_a` always appends on every `Ok` return. The transaction
/// is still exactly one, so every security property (`StrengthenOnly`'s
/// refusal, `Confirmed`'s freshness re-check, `FirstRun`'s window match)
/// is decided and acted on atomically, same as `class_a` would give.
pub async fn change_hibp_mode(
    db: &crate::Database,
    admin: UserId,
    mode: crate::models::HibpMode,
    authority: HibpModeAuthority,
    now: DateTime<Utc>,
) -> StoreResult<HibpModeOutcome> {
    let context = AuthorizedCommandContext::<S02>::for_authorized_actor(admin, None);
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        let current = crate::repos::server_settings::get_within_tx(tx)?.hibp_mode;
        let step_up: String = match authority {
            HibpModeAuthority::StrengthenOnly => {
                if crate::models::classify_hibp_mode_change(current, mode)
                    == crate::models::SettingChange::Weakened
                {
                    return Err(StoreError::Conflict);
                }
                if current == mode {
                    return Ok(HibpModeOutcome::Unchanged(current));
                }
                "not_required:strengthening".to_owned()
            }
            HibpModeAuthority::Confirmed { session_id } => {
                let evidence = session_step_up_evidence_within_tx(tx, session_id, admin, now)?;
                if current == mode {
                    return Ok(HibpModeOutcome::Unchanged(current));
                }
                evidence.as_attribute()
            }
        };
        let audited = crate::registry::run_sealed_command_in_tx_with_fault_injector(
            tx,
            &context,
            move |tx: &mut ClassATx<'_, S02>| -> StoreResult<_> {
                let old =
                    crate::repos::server_settings::update_hibp_mode_within_tx(tx.tx(), mode, now)?;
                Ok((
                    (old, mode),
                    S02Event::Changed {
                        old,
                        new: mode,
                        step_up,
                    },
                ))
            },
            #[cfg(test)]
            Some(&fault_injector),
        )?;
        Ok(HibpModeOutcome::Written(audited))
    })
    .await
}

/// `0.99.0` stage 1 §3.3: shared by S03, S04 and S11 (idle-session
/// timeout, the concurrent-session cap, and the password minimum
/// length) — the same two-case shape [`HibpModeAuthority`] gives S02.
#[derive(Debug, Clone, Copy)]
pub enum SettingAuthority {
    /// The direct save: refuses a weakening with [`StoreError::Conflict`],
    /// and records `not_required:strengthening` on a strengthening. An
    /// unchanged value writes and records nothing.
    StrengthenOnly,
    /// The confirmation screen's save, after a fresh step-up proof:
    /// re-checks freshness against `session_id` inside this
    /// transaction and records `fresh:<method>:<seconds>`. A lapsed
    /// step-up refuses with [`StoreError::StepUpRequired`] and writes
    /// nothing. An unchanged value writes and records nothing, like
    /// `StrengthenOnly`.
    Confirmed {
        session_id: sui_id_shared::ids::SessionId,
    },
}

/// `0.99.0` stage 1 §3.3: shared by S03, S04 and S11 — the same
/// "unchanged writes and records nothing" shape [`HibpModeOutcome`]
/// gives S02. All three settings' values are `i64`, so one type
/// serves all three; nothing here is specific to any one of them.
pub enum SettingValueOutcome {
    Unchanged(i64),
    Written(crate::registry::Audited<(i64, i64)>),
}

// ── S03 — change idle session timeout ────────────────────────────────────
//
// RFC 094 M2b stage 3. Named in the inventory since M2a; measured, never
// emitted anywhere before this stage -- the admin settings page's
// `update_idle_session_timeout` wrote the value with no audit append at
// all (dispatch §0). `0.99.0` stage 1 §3.3: a weakening (RFC 149 Q3b
// §2's reasoning, applied here: `classify_idle_timeout_change`) now
// asks for a fresh step-up proof, the same authority S02 already has.
// Before this stage, every save recorded a row, including a no-op
// resubmission of the current value; now, like S02, an unchanged value
// writes and records nothing.

static S03_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsIdleTimeoutChanged,
    name: "settings.idle_timeout.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "old",
            description: "the previous idle-session-timeout value, in seconds",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new",
            description: "the new idle-session-timeout value, in seconds",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "step_up",
            description: "what authorized the change: \"not_required:strengthening\" \
                (StrengthenOnly, never a weakening) or \"fresh:<method>:<seconds>\" (the \
                console's confirmed, stepped-up save)",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S03 — change the idle-session-timeout value. Administrator
    /// action through `&AdminActor`. `0.99.0` stage 1 §3.3: now
    /// re-checks step-up freshness on a weakening.
    command S03 = "S03" {
        system_principal: forbidden;
        enum S03Event {
            Changed { old: i64, new: i64, step_up: String } => &S03_CHANGED,
        }
    }
}

impl SealedCommandEvent<S03> for S03Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed { old, new, step_up } = self;
        AuditAttributes::builder()
            .attribute("old", old.to_string())
            .attribute("new", new.to_string())
            .attribute("step_up", step_up.clone())
            .build()
    }
}

/// Run S03 (change idle session timeout). Not `Database::class_a`
/// directly, for the same reason `change_hibp_mode` is not: the
/// "unchanged, records nothing" branch needs the write and the audit
/// append to both be skippable, which only a plain transaction plus
/// [`crate::registry::run_sealed_command_in_tx_with_fault_injector`]
/// — called conditionally — can do.
pub async fn change_idle_session_timeout(
    db: &crate::Database,
    admin: UserId,
    secs: i64,
    authority: SettingAuthority,
    now: DateTime<Utc>,
) -> StoreResult<SettingValueOutcome> {
    let context = AuthorizedCommandContext::<S03>::for_authorized_actor(admin, None);
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        let current = crate::repos::server_settings::get_within_tx(tx)?.idle_session_timeout_secs;
        let step_up: String = match authority {
            SettingAuthority::StrengthenOnly => {
                if crate::models::classify_idle_timeout_change(current, secs)
                    == crate::models::SettingChange::Weakened
                {
                    return Err(StoreError::Conflict);
                }
                if current == secs {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                "not_required:strengthening".to_owned()
            }
            SettingAuthority::Confirmed { session_id } => {
                let evidence = session_step_up_evidence_within_tx(tx, session_id, admin, now)?;
                if current == secs {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                evidence.as_attribute()
            }
        };
        let audited = crate::registry::run_sealed_command_in_tx_with_fault_injector(
            tx,
            &context,
            move |tx: &mut ClassATx<'_, S03>| -> StoreResult<_> {
                let old = crate::repos::server_settings::update_idle_session_timeout_within_tx(
                    tx.tx(),
                    secs,
                    now,
                )?;
                Ok((
                    (old, secs),
                    S03Event::Changed {
                        old,
                        new: secs,
                        step_up,
                    },
                ))
            },
            #[cfg(test)]
            Some(&fault_injector),
        )?;
        Ok(SettingValueOutcome::Written(audited))
    })
    .await
}

// ── S04 — change max concurrent sessions ─────────────────────────────────
//
// RFC 094 M2b stage 3. Same "named but never emitted" shape as S03
// (dispatch §0). `0.99.0` stage 1 §3.3: the same weakening-asks-for-a-
// proof treatment as S03 (`classify_max_sessions_change`); an
// unchanged value now writes and records nothing, where every save
// used to record a row regardless.

static S04_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsMaxSessionsChanged,
    name: "settings.max_sessions.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "old",
            description: "the previous concurrent-session cap",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new",
            description: "the new concurrent-session cap",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "step_up",
            description: "what authorized the change: \"not_required:strengthening\" \
                (StrengthenOnly, never a weakening) or \"fresh:<method>:<seconds>\" (the \
                console's confirmed, stepped-up save)",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S04 — change the concurrent-session cap. Administrator action
    /// through `&AdminActor`. `0.99.0` stage 1 §3.3: now re-checks
    /// step-up freshness on a weakening.
    command S04 = "S04" {
        system_principal: forbidden;
        enum S04Event {
            Changed { old: i64, new: i64, step_up: String } => &S04_CHANGED,
        }
    }
}

impl SealedCommandEvent<S04> for S04Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed { old, new, step_up } = self;
        AuditAttributes::builder()
            .attribute("old", old.to_string())
            .attribute("new", new.to_string())
            .attribute("step_up", step_up.clone())
            .build()
    }
}

/// Run S04 (change max concurrent sessions). Not `Database::class_a`
/// directly, same reason as [`change_idle_session_timeout`]: the
/// "unchanged, records nothing" branch must skip the write and the
/// audit append both.
pub async fn change_max_concurrent_sessions(
    db: &crate::Database,
    admin: UserId,
    cap: i64,
    authority: SettingAuthority,
    now: DateTime<Utc>,
) -> StoreResult<SettingValueOutcome> {
    let context = AuthorizedCommandContext::<S04>::for_authorized_actor(admin, None);
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        let current = crate::repos::server_settings::get_within_tx(tx)?.max_concurrent_sessions;
        let step_up: String = match authority {
            SettingAuthority::StrengthenOnly => {
                if crate::models::classify_max_sessions_change(current, cap)
                    == crate::models::SettingChange::Weakened
                {
                    return Err(StoreError::Conflict);
                }
                if current == cap {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                "not_required:strengthening".to_owned()
            }
            SettingAuthority::Confirmed { session_id } => {
                let evidence = session_step_up_evidence_within_tx(tx, session_id, admin, now)?;
                if current == cap {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                evidence.as_attribute()
            }
        };
        let audited = crate::registry::run_sealed_command_in_tx_with_fault_injector(
            tx,
            &context,
            move |tx: &mut ClassATx<'_, S04>| -> StoreResult<_> {
                let old = crate::repos::server_settings::update_max_concurrent_sessions_within_tx(
                    tx.tx(),
                    cap,
                    now,
                )?;
                Ok((
                    (old, cap),
                    S04Event::Changed {
                        old,
                        new: cap,
                        step_up,
                    },
                ))
            },
            #[cfg(test)]
            Some(&fault_injector),
        )?;
        Ok(SettingValueOutcome::Written(audited))
    })
    .await
}

// ── S05 — rotate metrics token ───────────────────────────────────────────
//
// RFC 094 M2b stage 3. Same "named but never emitted" shape as S03/S04,
// plus a different actor shape: the only caller is `sui-id admin
// rotate-metrics-token`, which opens the database directly with the
// master key and has no authenticated `UserId` at all -- the same
// non-human-caller shape U08 uses (`for_system_actor`,
// `ActorRequirement::None`, `system_principal: permitted`). **No
// attributes at all**: the dispatch is explicit that neither the new nor
// the old hash may become an audit attribute, and there is nothing else
// non-secret left to record about a token rotation.

static S05_ROTATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsMetricsTokenRotated,
    name: "settings.metrics_token.rotated",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[],
};

crate::declare_write_command! {
    /// S05 — rotate the `/metrics` endpoint's bearer token. CLI-only; no
    /// authenticated actor exists for this call.
    command S05 = "S05" {
        system_principal: permitted;
        enum S05Event {
            Rotated => &S05_ROTATED,
        }
    }
}

impl SealedCommandEvent<S05> for S05Event {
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

/// Run S05 (rotate metrics token) through the Class-A runner. `hash` is
/// `None` to clear the token (disables bearer-token auth on `/metrics`).
pub async fn rotate_metrics_token(
    db: &crate::Database,
    hash: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<S05>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S05>| {
        crate::repos::server_settings::update_metrics_token_hash_within_tx(
            tx.tx(),
            hash.as_deref(),
            now,
        )?;
        Ok(((), S05Event::Rotated))
    })
    .await
}

// ── S06 — change SMTP configuration (direct save) ────────────────────────
//
// RFC 094 M2b stage 3. The direct (no-pending-change) settings-save path
// -- the password-change path through a pending change is S08's,
// converted in stage 2, and untouched here. Before this stage,
// `smtp_config::upsert` committed and a separate best-effort
// `audit::append` followed; this reuses `upsert_within_tx`, which stage
// 2 already added for S08's own use. Attributes mirror the pre-stage
// best-effort note's fields exactly (`enabled`, `host`, `port`,
// `tls_mode`) -- never the password, which this path's caller never
// reads back out of the row it just built, let alone hands to this
// command.

static S06_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthSmtpConfigChanged,
    name: "auth.smtp_config.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "enabled",
            description: "whether the SMTP relay is enabled",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "host",
            description: "the SMTP relay host",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "port",
            description: "the SMTP relay port",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "tls_mode",
            description: "the SMTP relay's TLS mode",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S06 — change the SMTP configuration via the direct (no secret
    /// change) save path. Administrator action through `&AdminActor`.
    command S06 = "S06" {
        system_principal: forbidden;
        enum S06Event {
            Changed {
                enabled: bool,
                host: String,
                port: u16,
                tls_mode: crate::models::SmtpTlsMode,
            } => &S06_CHANGED,
        }
    }
}

impl SealedCommandEvent<S06> for S06Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed {
            enabled,
            host,
            port,
            tls_mode,
        } = self;
        AuditAttributes::builder()
            .attribute("enabled", enabled.to_string())
            .attribute("host", host.clone())
            .attribute("port", port.to_string())
            .attribute("tls_mode", tls_mode.as_str())
            .build()
    }
}

/// Run S06 (change SMTP configuration, direct save) through the Class-A
/// runner. `new_smtp_config` is built by the caller before this is
/// called, same discipline as S08's own `new_smtp_config` parameter.
pub async fn change_smtp_config(
    db: &crate::Database,
    admin: UserId,
    new_smtp_config: crate::models::SmtpConfigRow,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<S06>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S06>| {
        crate::repos::smtp_config::upsert_within_tx(tx.tx(), &new_smtp_config)?;
        Ok((
            (),
            S06Event::Changed {
                enabled: new_smtp_config.enabled,
                host: new_smtp_config.host.clone(),
                port: new_smtp_config.port,
                tls_mode: new_smtp_config.tls_mode,
            },
        ))
    })
    .await
}

// ── S10 — first-run setup (cycle I stage 4) ──────────────────────────────
//
// Measured 2026-10-31: the append already existed and propagated
// (`setup.rs`'s own `.await?`), but as a separate, fifth write after four
// others each committed on their own — an append failure left an
// operator told setup failed when it had not. One transaction now: user,
// credential, the conditional signing-key bootstrap, and the initialized
// flag commit together with the event, or none of them do.
//
// RFC 120 (Done) D5/D6: first-run setup is a named exemption from
// requiring an authorized actor. `ActorRequirement::None`,
// `system_principal: permitted` -- there is no actor to invent, and the
// target (the created admin's user id) already carries what the actor
// column would otherwise be duplicating.

static S10_COMPLETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminSetupCompleted,
    name: "admin.setup.completed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "authorized_by",
            description: "what authorized the setup: `setup_token` (web wizard) or `filesystem` (CLI, key-file access)",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "hibp",
            description: HIBP_ATTRIBUTE_DESCRIPTION,
            required: false,
            required_when: None,
        },
    ],
};

/// What authorized a first-run setup. A closed set, the same shape
/// [`SessionsRevokeTrigger`] already gives `trigger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAuthorizedBy {
    /// The web wizard, gated on the setup-token comparison.
    SetupToken,
    /// The CLI, gated on being able to read the master-key file.
    Filesystem,
}

impl SetupAuthorizedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SetupToken => "setup_token",
            Self::Filesystem => "filesystem",
        }
    }
}

crate::declare_write_command! {
    /// S10 — complete first-run setup, with `admin.setup.completed`.
    command S10 = "S10" {
        system_principal: permitted;
        enum S10Event {
            Completed {
                user_id: UserId,
                authorized_by: SetupAuthorizedBy,
                hibp_warned: bool,
                hibp_unavailable: bool,
            } => &S10_COMPLETED,
        }
    }
}

impl SealedCommandEvent<S10> for S10Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Completed { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Completed {
            authorized_by,
            hibp_warned,
            hibp_unavailable,
            ..
        } = self;
        let builder = AuditAttributes::builder().attribute("authorized_by", authorized_by.as_str());
        hibp_attribute(builder, *hibp_warned, *hibp_unavailable).build()
    }
}

/// Already-sealed signing-key material for [`complete_initial_setup`]'s
/// conditional bootstrap, prepared by the caller before the transaction
/// opens (RFC 094: crypto work stays outside the write lock) and used
/// only if the in-transaction check finds no signing key at all.
pub struct InitialSigningKeyMaterial {
    pub id: SigningKeyId,
    pub algorithm: &'static str,
    pub private_key_sealed: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// Run S10: user, credential, the conditional signing-key bootstrap, the
/// initialized flag, and the event, all in one transaction.
///
/// `user` and `cred` are built by the caller; `cred.password_hash` must
/// already be the Argon2 hash (`hash_password` is deliberately slow and
/// must not run inside a write transaction). `signing_key` is likewise
/// already-sealed material the caller generated unconditionally before
/// this call — cheap to generate, so generating it speculatively and
/// discarding it when unused costs less than a second trip through the
/// transaction to decide.
///
/// Re-checks `is_initialized` durably, inside the transaction, before
/// writing anything — the real guard against two concurrent first-run
/// submissions both passing the callers' own early, cheap checks.
/// Returns `StoreError::AlreadyInitialized` (nothing written) if the
/// check loses; `StoreError::Conflict` (from `users::create_within_tx`,
/// unchanged) if the username collides instead.
///
/// Every caller (both the web wizard and the CLI) calls this same
/// function. Previously returned a proof (`InitialAdminCreated`) that
/// only the web wizard threaded further, to open RFC 156's first-run
/// window (S12). RFC 155's option C (`0.100.0`) removed that window
/// entirely -- the wizard asks only for the account now -- so this
/// returns a plain `Audited<()>`.
#[allow(clippy::too_many_arguments)]
pub async fn complete_initial_setup(
    db: &crate::Database,
    user: crate::models::UserRow,
    cred: crate::models::CredentialRow,
    signing_key: InitialSigningKeyMaterial,
    authorized_by: SetupAuthorizedBy,
    hibp_warned: bool,
    hibp_unavailable: bool,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let user_id = user.id;
    let context = AuthorizedCommandContext::<S10>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, S10>| {
        if crate::repos::state::is_initialized_within_tx(tx.tx())? {
            return Err(StoreError::AlreadyInitialized);
        }
        crate::repos::users::create_within_tx(tx.tx(), &user)?;
        crate::repos::credentials::upsert_within_tx(tx.tx(), &cred)?;
        if !crate::repos::signing_keys::has_any_within_tx(tx.tx())? {
            crate::repos::signing_keys::insert_sealed_on_conn(
                tx.tx(),
                signing_key.id,
                signing_key.algorithm,
                &signing_key.private_key_sealed,
                &signing_key.public_key,
                now,
            )?;
        }
        crate::repos::state::mark_initialized_within_tx(tx.tx())?;
        Ok((
            (),
            S10Event::Completed {
                user_id,
                authorized_by,
                hibp_warned,
                hibp_unavailable,
            },
        ))
    })
    .await
}

// RFC 155's option C (`0.100.0`) removed S12 (`open_first_run_window`)
// and its window entirely -- the wizard no longer has steps after the
// account that need one. `AuditEventKind::SettingsFirstRunOpened` and the
// `settings.first_run.opened` name stay documented as retired
// (`docs/src/reference/audit-events.md`) so a row an earlier version
// wrote is still explained; nothing in this crate writes one anymore.

// ── S11 — change the minimum password length ────────────────────────────
//
// RFC 151. In S03/S04's own shape. Administrator-only, so a weaker
// minimum can never come from an actor with no accountable identity.

/// RFC 151 Decision 1: today's shipped minimum, and the floor this
/// setting can never go below -- the point of the RFC is that sui-id
/// must never become weaker than it ships. The HTTP handler, the
/// settings page's own `min`/`max` attributes, and every sentence that
/// states the range derive from this and [`PASSWORD_MIN_LEN_CEILING`];
/// migration 0055's own `CHECK` cannot derive from a Rust constant, so
/// a store test pins its two literals against these instead.
pub const PASSWORD_MIN_LEN_FLOOR: i64 = 12;

/// RFC 151 Decision 1: a ceiling against a mistyped value that would
/// lock every user out of ever choosing a password that meets it.
pub const PASSWORD_MIN_LEN_CEILING: i64 = 128;

static S11_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SettingsPasswordMinLenChanged,
    name: "settings.password_min_len.changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "old",
            description: "the previous minimum password length",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new",
            description: "the new minimum password length",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "step_up",
            description: "what authorized the change: \"not_required:strengthening\" \
                (StrengthenOnly, never a weakening) or \"fresh:<method>:<seconds>\" (the \
                console's confirmed, stepped-up save)",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// S11 — change the minimum new-password character count.
    /// Administrator action through `&AdminActor`. `0.99.0` stage 1
    /// §3.3: now re-checks step-up freshness on a weakening.
    command S11 = "S11" {
        system_principal: forbidden;
        enum S11Event {
            Changed { old: i64, new: i64, step_up: String } => &S11_CHANGED,
        }
    }
}

impl SealedCommandEvent<S11> for S11Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed { old, new, step_up } = self;
        AuditAttributes::builder()
            .attribute("old", old.to_string())
            .attribute("new", new.to_string())
            .attribute("step_up", step_up.clone())
            .build()
    }
}

/// Run S11 (change the minimum password length). Refuses outside
/// `[PASSWORD_MIN_LEN_FLOOR, PASSWORD_MIN_LEN_CEILING]` *before* the
/// transaction opens, so the floor holds even if migration 0055's own
/// `CHECK` were somehow missing (RFC 151 Decision 1: "enforced in two
/// places"). `0.99.0` stage 1 §3.3: a weakening (lower is weaker,
/// `classify_password_min_len_change`) now asks for a fresh step-up
/// proof, the same authority S02, S03 and S04 have; an unchanged
/// value now writes and records nothing, where every save used to
/// record a row regardless (there was "no short-circuit for a no-op
/// submission in this seam").
pub async fn change_password_min_len(
    db: &crate::Database,
    admin: UserId,
    min_len: i64,
    authority: SettingAuthority,
    now: DateTime<Utc>,
) -> StoreResult<SettingValueOutcome> {
    if !(PASSWORD_MIN_LEN_FLOOR..=PASSWORD_MIN_LEN_CEILING).contains(&min_len) {
        return Err(StoreError::PasswordMinLenOutOfRange {
            floor: PASSWORD_MIN_LEN_FLOOR,
            ceiling: PASSWORD_MIN_LEN_CEILING,
        });
    }
    let context = AuthorizedCommandContext::<S11>::for_authorized_actor(admin, None);
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        let current = crate::repos::server_settings::get_within_tx(tx)?.password_min_len;
        let step_up: String = match authority {
            SettingAuthority::StrengthenOnly => {
                if crate::models::classify_password_min_len_change(current, min_len)
                    == crate::models::SettingChange::Weakened
                {
                    return Err(StoreError::Conflict);
                }
                if current == min_len {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                "not_required:strengthening".to_owned()
            }
            SettingAuthority::Confirmed { session_id } => {
                let evidence = session_step_up_evidence_within_tx(tx, session_id, admin, now)?;
                if current == min_len {
                    return Ok(SettingValueOutcome::Unchanged(current));
                }
                evidence.as_attribute()
            }
        };
        let audited = crate::registry::run_sealed_command_in_tx_with_fault_injector(
            tx,
            &context,
            move |tx: &mut ClassATx<'_, S11>| -> StoreResult<_> {
                let old = crate::repos::server_settings::update_password_min_len_within_tx(
                    tx.tx(),
                    min_len,
                    now,
                )?;
                Ok((
                    (old, min_len),
                    S11Event::Changed {
                        old,
                        new: min_len,
                        step_up,
                    },
                ))
            },
            #[cfg(test)]
            Some(&fault_injector),
        )?;
        Ok(SettingValueOutcome::Written(audited))
    })
    .await
}

// ── C05 — disable client ─────────────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 1. Two writes, one transaction: the client's
// `is_disabled` flag and `refresh_tokens::revoke_all_for_client_within_tx`
// -- the count it returns becomes this event's `refresh_tokens_revoked`
// attribute, which an incident reconstruction wants and which is only
// knowable inside the transaction that did the revoking.

static C05_DISABLED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientDisable,
    name: "client.disable",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the disable, if given",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "refresh_tokens_revoked",
            description: "count of refresh tokens revoked as part of the disable",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C05 — disable a client. Administrator action through
    /// `&AdminActor`. `0.99.0` stage 1: now re-checks step-up freshness.
    command C05 = "C05" {
        system_principal: forbidden;
        enum C05Event {
            Disabled {
                client_id: ClientId,
                reason: Option<String>,
                refresh_tokens_revoked: usize,
                step_up: SessionStepUpEvidence,
            } => &C05_DISABLED,
        }
    }
}

impl SealedCommandEvent<C05> for C05Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Disabled { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Disabled {
            reason,
            refresh_tokens_revoked,
            step_up,
            ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder
            .attribute("refresh_tokens_revoked", refresh_tokens_revoked.to_string())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run C05 (disable a client) through the Class-A runner: the
/// `is_disabled` flag and the refresh-token revoke now commit together,
/// with the audit event. `0.99.0` stage 1: `session_id` is re-checked for
/// freshness inside this same transaction, before either write — a stale
/// session rolls back with `StoreError::StepUpRequired`.
pub async fn disable_client(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let context = AuthorizedCommandContext::<C05>::for_authorized_actor(admin, None);
    let outcome: StoreResult<crate::registry::Audited<i64>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, C05>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::clients::set_disabled_within_tx(tx.tx(), target, true, now)?;
            let refresh_tokens_revoked =
                crate::repos::refresh_tokens::revoke_all_for_client_within_tx(
                    tx.tx(),
                    target,
                    now,
                )?;
            Ok((
                refresh_tokens_revoked as i64,
                C05Event::Disabled {
                    client_id: target,
                    reason,
                    refresh_tokens_revoked,
                    step_up,
                },
            ))
        })
        .await;
    let audited = outcome?;
    // RFC 006: an administrator's action revoked these tokens -- counted
    // only once the transaction above has actually committed.
    let refresh_tokens_revoked = *audited.value();
    if refresh_tokens_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(crate::metrics::revoke_reason::ADMIN, refresh_tokens_revoked);
    }
    Ok(audited)
}

// ── C21 — enable client ──────────────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 1. One write only -- enabling revokes nothing,
// and must not start a revoke call the way disable and delete do.

static C21_ENABLED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientEnable,
    name: "client.enable",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[STEP_UP_ATTRIBUTE],
};

crate::declare_write_command! {
    /// C21 — enable a client. Administrator action through
    /// `&AdminActor`. `0.99.0` stage 1: now re-checks step-up freshness.
    command C21 = "C21" {
        system_principal: forbidden;
        enum C21Event {
            Enabled {
                client_id: ClientId,
                step_up: SessionStepUpEvidence,
            } => &C21_ENABLED,
        }
    }
}

impl SealedCommandEvent<C21> for C21Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Enabled { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Enabled { step_up, .. } = self;
        AuditAttributes::builder()
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run C21 (enable a client) through the Class-A runner. `0.99.0` stage
/// 1: `session_id` is re-checked for freshness inside this same
/// transaction, before the write.
pub async fn enable_client(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C21>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C21>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::clients::set_disabled_within_tx(tx.tx(), target, false, now)?;
        Ok((
            (),
            C21Event::Enabled {
                client_id: target,
                step_up,
            },
        ))
    })
    .await
}

// ── C06 — delete client (soft) ───────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 1. Same two-write shape as C05: the soft
// delete and the refresh-token revoke, one transaction, with the revoked
// count as this event's attribute.

static C06_DELETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientDelete,
    name: "client.delete",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the delete, if given",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "refresh_tokens_revoked",
            description: "count of refresh tokens revoked as part of the delete",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C06 — soft-delete a client. Administrator action through
    /// `&AdminActor`. `0.99.0` stage 1: now re-checks step-up freshness.
    command C06 = "C06" {
        system_principal: forbidden;
        enum C06Event {
            Deleted {
                client_id: ClientId,
                reason: Option<String>,
                refresh_tokens_revoked: usize,
                step_up: SessionStepUpEvidence,
            } => &C06_DELETED,
        }
    }
}

impl SealedCommandEvent<C06> for C06Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Deleted { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Deleted {
            reason,
            refresh_tokens_revoked,
            step_up,
            ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder
            .attribute("refresh_tokens_revoked", refresh_tokens_revoked.to_string())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// Run C06 (soft-delete a client) through the Class-A runner: the
/// soft-delete flags and the refresh-token revoke now commit together,
/// with the audit event. `0.99.0` stage 1: `session_id` is re-checked
/// for freshness inside this same transaction, before either write.
pub async fn delete_client(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<i64>> {
    let context = AuthorizedCommandContext::<C06>::for_authorized_actor(admin, None);
    let outcome: StoreResult<crate::registry::Audited<i64>> = db
        .class_a(context, move |tx: &mut ClassATx<'_, C06>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::clients::soft_delete_within_tx(tx.tx(), target, now)?;
            let refresh_tokens_revoked =
                crate::repos::refresh_tokens::revoke_all_for_client_within_tx(
                    tx.tx(),
                    target,
                    now,
                )?;
            Ok((
                refresh_tokens_revoked as i64,
                C06Event::Deleted {
                    client_id: target,
                    reason,
                    refresh_tokens_revoked,
                    step_up,
                },
            ))
        })
        .await;
    let audited = outcome?;
    // RFC 006: an administrator's action revoked these tokens -- counted
    // only once the transaction above has actually committed.
    let refresh_tokens_revoked = *audited.value();
    if refresh_tokens_revoked > 0
        && let Some(m) = crate::global_metrics()
    {
        m.token_revoked(crate::metrics::revoke_reason::ADMIN, refresh_tokens_revoked);
    }
    Ok(audited)
}

// ── C03 — the client-update form (C03, C04, C09) ─────────────────────────
//
// RFC 094 M2b wave 4 stage 2. One admin form submits three fields --
// allowed scopes, post-logout redirect URIs, and consent policy -- that
// were three independent commits before this stage: a failure partway
// through left some fields changed and others not, with no single
// record of what the form actually did. `Database::class_a` is generic
// over exactly one `CommandSpec` and its closure returns exactly one
// `(T, C::Event)` -- confirmed by reading its body (one `append_within_tx`
// call, fed by one `C::descriptor(&event)`) -- so three separate sealed
// commands (three separate `class_a` calls) cannot share one transaction;
// each opens and commits its own. The three writes and one audit record
// below are therefore one sealed command, carrying the inventory's first
// id, C03. C04 and C09 are this event's sibling rows, not separate
// commands -- see `contracts/write-commands.toml`'s note on C03, C04 and
// C09.

static C03_FORM_UPDATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientUpdateForm,
    name: "client.update_form",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "allowed_scopes_count",
            description: "count of scope tokens in the new allowed_scopes value",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "post_logout_redirect_uris_count",
            description: "count of URIs in the new post_logout_redirect_uris value",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "consent_policy",
            description: "the new consent policy value",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C03 — the client-update form's three coordinated fields.
    /// Administrator action through `&AdminActor`. RFC 156 D5: now
    /// re-checks step-up freshness. C04 and C09 are this command's
    /// sibling inventory rows (see the module-level comment above this
    /// block), not separate `declare_write_command!` invocations.
    command C03 = "C03" {
        system_principal: forbidden;
        enum C03Event {
            FormUpdated {
                client_id: ClientId,
                allowed_scopes_count: usize,
                post_logout_redirect_uris_count: usize,
                consent_policy: crate::models::ConsentPolicy,
                step_up: SessionStepUpEvidence,
            } => &C03_FORM_UPDATED,
        }
    }
}

impl SealedCommandEvent<C03> for C03Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::FormUpdated { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::FormUpdated {
            allowed_scopes_count,
            post_logout_redirect_uris_count,
            consent_policy,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("allowed_scopes_count", allowed_scopes_count.to_string())
            .attribute(
                "post_logout_redirect_uris_count",
                post_logout_redirect_uris_count.to_string(),
            )
            .attribute("consent_policy", consent_policy.as_str())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// C03's write and event, on a transaction the caller already holds —
/// shared by [`update_client_form`]'s own `db.with_tx` and
/// [`update_client`]'s merged one (`0.99.0` stage 1 §3.2). `allowed_scopes`
/// and `post_logout_redirect_uris` are validated by the caller
/// (`sui-id-core`'s `update_client_form`) before this runs -- this
/// function trusts its input, the same division stage 2's S08
/// established for a sealed command's own validation boundary.
#[allow(clippy::too_many_arguments)]
fn update_client_form_within_tx(
    tx: &crate::sql::Transaction<'_>,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    allowed_scopes: String,
    post_logout_redirect_uris: Vec<String>,
    consent_policy: crate::models::ConsentPolicy,
    now: DateTime<Utc>,
    #[cfg(test)] fault_injector: Option<&crate::backend::FaultInjector>,
) -> StoreResult<crate::registry::Audited<()>> {
    let allowed_scopes_count = allowed_scopes.split_whitespace().count();
    let post_logout_redirect_uris_count = post_logout_redirect_uris.len();
    let context = AuthorizedCommandContext::<C03>::for_authorized_actor(admin, None);
    crate::registry::run_sealed_command_in_tx_with_fault_injector(
        tx,
        &context,
        move |tx: &mut ClassATx<'_, C03>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::clients::set_allowed_scopes_within_tx(
                tx.tx(),
                target,
                &allowed_scopes,
                now,
            )?;
            crate::repos::clients::set_post_logout_redirect_uris_within_tx(
                tx.tx(),
                target,
                &post_logout_redirect_uris,
                now,
            )?;
            crate::repos::clients::update_consent_policy_within_tx(
                tx.tx(),
                target,
                consent_policy.clone(),
                now,
            )?;
            Ok((
                (),
                C03Event::FormUpdated {
                    client_id: target,
                    allowed_scopes_count,
                    post_logout_redirect_uris_count,
                    consent_policy,
                    step_up,
                },
            ))
        },
        #[cfg(test)]
        fault_injector,
    )
}

/// Run C03 (the client-update form) alone, in its own transaction: the
/// three field writes and the audit event commit together, after
/// re-checking `session_id`'s step-up freshness inside this same
/// transaction (RFC 156 D5). The store-level test suite's own entry
/// point for C03 in isolation; [`update_client`] is the one caller that
/// runs it alongside C02 and C10.
#[allow(clippy::too_many_arguments)]
pub async fn update_client_form(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    allowed_scopes: String,
    post_logout_redirect_uris: Vec<String>,
    consent_policy: crate::models::ConsentPolicy,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        update_client_form_within_tx(
            tx,
            admin,
            session_id,
            target,
            allowed_scopes,
            post_logout_redirect_uris,
            consent_policy,
            now,
            #[cfg(test)]
            Some(&fault_injector),
        )
    })
    .await
}

// ── C10 — client application-identity ────────────────────────────────────
//
// RFC 140 stage 1. Administrator action through `&AdminActor`. A wave-1
// shape before this round: the inventory declared `client.
// app_identity_changed` and nothing emitted it -- `update_app_identity`
// (the write this seals) had no caller anywhere in `crates/`. `logo_uri`
// is not a parameter here -- stage 2, RFC 140 §5 decided 2026-10-30 (by
// upload, not yet built) -- and the existing stored value is read fresh
// inside this transaction and passed through unchanged.

static C10_APP_IDENTITY_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientAppIdentityChanged,
    name: "client.app_identity_changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "homepage_uri_changed",
            description: "whether homepage_uri differs from its prior stored value",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "privacy_policy_uri_changed",
            description: "whether privacy_policy_uri differs from its prior stored value",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "tos_uri_changed",
            description: "whether tos_uri differs from its prior stored value",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C10 — update a client's application-identity links. Administrator
    /// action through `&AdminActor`. RFC 156 D5: now re-checks step-up
    /// freshness.
    command C10 = "C10" {
        system_principal: forbidden;
        enum C10Event {
            Changed {
                client_id: ClientId,
                homepage_uri_changed: bool,
                privacy_policy_uri_changed: bool,
                tos_uri_changed: bool,
                step_up: SessionStepUpEvidence,
            } => &C10_APP_IDENTITY_CHANGED,
        }
    }
}

impl SealedCommandEvent<C10> for C10Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Changed { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Changed {
            homepage_uri_changed,
            privacy_policy_uri_changed,
            tos_uri_changed,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("homepage_uri_changed", homepage_uri_changed.to_string())
            .attribute(
                "privacy_policy_uri_changed",
                privacy_policy_uri_changed.to_string(),
            )
            .attribute("tos_uri_changed", tos_uri_changed.to_string())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// C10's write and event, on a transaction the caller already holds —
/// shared by [`update_client_app_identity`]'s own `db.with_tx` and
/// [`update_client`]'s merged one (`0.99.0` stage 1 §3.2). Reads the
/// client's current `logo_uri` and the three managed fields inside this
/// same transaction — never from a value the caller fetched earlier —
/// both to preserve `logo_uri` unchanged (stage 1 does not manage it)
/// and to compute which of the three managed fields actually changed,
/// the same freshness discipline RFC 140 stage 1 §1 just applied to
/// wave 3's `origins_before`.
#[allow(clippy::too_many_arguments)]
fn update_client_app_identity_within_tx(
    tx: &crate::sql::Transaction<'_>,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    homepage_uri: Option<String>,
    privacy_policy_uri: Option<String>,
    tos_uri: Option<String>,
    now: DateTime<Utc>,
    #[cfg(test)] fault_injector: Option<&crate::backend::FaultInjector>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C10>::for_authorized_actor(admin, None);
    crate::registry::run_sealed_command_in_tx_with_fault_injector(
        tx,
        &context,
        move |tx: &mut ClassATx<'_, C10>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            let existing = crate::repos::clients::get_app_identity_within_tx(tx.tx(), target)?;
            let homepage_uri_changed = homepage_uri != existing.homepage_uri;
            let privacy_policy_uri_changed = privacy_policy_uri != existing.privacy_policy_uri;
            let tos_uri_changed = tos_uri != existing.tos_uri;
            crate::repos::clients::update_app_identity_within_tx(
                tx.tx(),
                target,
                existing.logo_uri,
                homepage_uri,
                privacy_policy_uri,
                tos_uri,
                now,
            )?;
            Ok((
                (),
                C10Event::Changed {
                    client_id: target,
                    homepage_uri_changed,
                    privacy_policy_uri_changed,
                    tos_uri_changed,
                    step_up,
                },
            ))
        },
        #[cfg(test)]
        fault_injector,
    )
}

/// Run C10 (update a client's application-identity links) alone, in its
/// own transaction, after re-checking `session_id`'s step-up freshness
/// inside this same transaction (RFC 156 D5). The store-level test
/// suite's own entry point for C10 in isolation; [`update_client`] is
/// the one caller that runs it alongside C02 and C03.
#[allow(clippy::too_many_arguments)]
pub async fn update_client_app_identity(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    homepage_uri: Option<String>,
    privacy_policy_uri: Option<String>,
    tos_uri: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        update_client_app_identity_within_tx(
            tx,
            admin,
            session_id,
            target,
            homepage_uri,
            privacy_policy_uri,
            tos_uri,
            now,
            #[cfg(test)]
            Some(&fault_injector),
        )
    })
    .await
}

// ── C01 — create client ──────────────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 3. One write, target is the new client's id.
// RFC 149 Q4 §4: `consent_policy` added — the choice an administrator makes
// at creation, which until this stage went unrecorded (only a later change
// to it did, via C09).

static C01_CREATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientCreate,
    name: "client.create",
    class: AuditClass::Atomic,
    // RFC 156 D4: dev-mode's own seed data creates clients too, with no
    // administrator session to step up — the same `Optional`/system-
    // principal shape U07's `OperatorReset` already established.
    actor: ActorRequirement::Optional,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "consent_policy",
            description: "the consent policy chosen at creation",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C01 — create a client. The web path runs as the signed-in
    /// administrator (`create_client`, RFC 156 D5: now re-checks
    /// step-up freshness). RFC 156 D4 adds the seed path
    /// (`create_client_as_system_principal`), whose authority is the
    /// operator's own seed configuration, not a session.
    command C01 = "C01" {
        system_principal: permitted;
        enum C01Event {
            Created {
                client_id: ClientId,
                consent_policy: crate::models::ConsentPolicy,
                step_up: SessionStepUpEvidence,
            } => &C01_CREATED,
            /// Seed data (dev mode / `sui-id seed`): no session, the
            /// system principal.
            CreatedBySystem {
                client_id: ClientId,
                consent_policy: crate::models::ConsentPolicy,
            } => &C01_CREATED,
        }
    }
}

impl SealedCommandEvent<C01> for C01Event {
    fn target(&self) -> Option<AuditTarget> {
        let (Self::Created { client_id, .. } | Self::CreatedBySystem { client_id, .. }) = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Created {
                consent_policy,
                step_up,
                ..
            } => AuditAttributes::builder()
                .attribute("consent_policy", consent_policy.as_str())
                .attribute("step_up", step_up.as_attribute())
                .build(),
            Self::CreatedBySystem { consent_policy, .. } => AuditAttributes::builder()
                .attribute("consent_policy", consent_policy.as_str())
                .attribute("step_up", STEP_UP_NOT_APPLICABLE)
                .build(),
        }
    }
}

/// Run C01 (create a client) through the Class-A runner, as the signed-in
/// administrator whose session is re-checked for step-up freshness inside
/// this same transaction. `row` is already fully built by the caller
/// (`sui-id-core`'s `create_client`, which also generates and hashes the
/// secret before this runs — the same validate/hash-outside-the-
/// transaction boundary stage 2's S08 established).
pub async fn create_client(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    row: crate::models::ClientRow,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let client_id = row.id;
    let consent_policy = row.consent_policy.clone();
    let context = AuthorizedCommandContext::<C01>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C01>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::clients::create_within_tx(tx.tx(), &row)?;
        Ok((
            (),
            C01Event::Created {
                client_id,
                consent_policy,
                step_up,
            },
        ))
    })
    .await
}

/// Run C01 (create a client) through the Class-A runner, as the system
/// principal (RFC 156 D4): seed data (dev mode, `sui-id seed`) has no
/// session to step up, the same footing `operator_reset_mfa` already has.
/// The web path must never reach this entry.
pub async fn create_client_as_system_principal(
    db: &crate::Database,
    row: crate::models::ClientRow,
) -> StoreResult<crate::registry::Audited<()>> {
    let client_id = row.id;
    let consent_policy = row.consent_policy.clone();
    let context = AuthorizedCommandContext::<C01>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C01>| {
        crate::repos::clients::create_within_tx(tx.tx(), &row)?;
        Ok((
            (),
            C01Event::CreatedBySystem {
                client_id,
                consent_policy,
            },
        ))
    })
    .await
}

// ── C02 — update client basic info ───────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 3. Name and redirect URIs only; the
// client-update form's other three fields are C03 (stage 2).

static C02_UPDATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientUpdateBasic,
    name: "client.update",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[STEP_UP_ATTRIBUTE],
};

crate::declare_write_command! {
    /// C02 — update a client's name and redirect URIs. Administrator
    /// action through `&AdminActor`. RFC 156 D5: now re-checks step-up
    /// freshness.
    command C02 = "C02" {
        system_principal: forbidden;
        enum C02Event {
            Updated {
                client_id: ClientId,
                step_up: SessionStepUpEvidence,
            } => &C02_UPDATED,
        }
    }
}

impl SealedCommandEvent<C02> for C02Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Updated { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Updated { step_up, .. } = self;
        AuditAttributes::builder()
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// C02's write and event, on a transaction the caller already holds —
/// shared by [`update_client_basic`]'s own `db.with_tx` and
/// [`update_client`]'s merged one (`0.99.0` stage 1 §3.2).
#[allow(clippy::too_many_arguments)]
fn update_client_basic_within_tx(
    tx: &crate::sql::Transaction<'_>,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    name: String,
    redirect_uris: Vec<String>,
    now: DateTime<Utc>,
    #[cfg(test)] fault_injector: Option<&crate::backend::FaultInjector>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C02>::for_authorized_actor(admin, None);
    crate::registry::run_sealed_command_in_tx_with_fault_injector(
        tx,
        &context,
        move |tx: &mut ClassATx<'_, C02>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
            crate::repos::clients::update_basic_within_tx(
                tx.tx(),
                target,
                Some(&name),
                Some(&redirect_uris),
                now,
            )?;
            Ok((
                (),
                C02Event::Updated {
                    client_id: target,
                    step_up,
                },
            ))
        },
        #[cfg(test)]
        fault_injector,
    )
}

/// Run C02 (update a client's basic info) alone, in its own
/// transaction, re-checking `session_id`'s step-up freshness inside
/// this same transaction (RFC 156 D5). The store-level test suite's
/// own entry point for C02 in isolation; [`update_client`] is the one
/// caller that runs it alongside C03 and C10.
pub async fn update_client_basic(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    name: String,
    redirect_uris: Vec<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        update_client_basic_within_tx(
            tx,
            admin,
            session_id,
            target,
            name,
            redirect_uris,
            now,
            #[cfg(test)]
            Some(&fault_injector),
        )
    })
    .await
}

/// `0.99.0` stage 1 §3.2: C02, C03 and C10 (name/redirect URIs, the
/// three-field form, and the three application-identity links) in one
/// transaction. Before this, `clients_edit_post` ran the three as
/// separate `db.class_a` calls — a failure partway through left some
/// fields saved and others not, with `partial_save_response` naming
/// which. Now a single `db.with_tx` runs all three through
/// [`crate::registry::run_sealed_command_in_tx_with_fault_injector`]: a
/// failure in any one (most commonly C02 or C03's own step-up
/// re-check, since C10 runs last) rolls back every write and every
/// event from this call — nothing commits unless all three do. Each
/// command still records its own event, with its own `step_up`
/// attribute; there is no fourth, merged event.
///
/// The fault injector is wired to C10's call only, not C02's or C03's —
/// its one-shot "fail the next append" flag is consumed by whichever
/// sealed command checks it first, so wiring all three would make it
/// impossible to ever reach C10's checkpoint. This is the one caller
/// `0.99.0` stage 1 §4's atomicity test needs: arming the flag before
/// calling this function lets C02 and C03 commit for real, then fails
/// C10's append, proving the whole transaction — not just C10's own
/// write — rolls back.
#[allow(clippy::too_many_arguments)]
pub async fn update_client(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    name: String,
    redirect_uris: Vec<String>,
    allowed_scopes: String,
    post_logout_redirect_uris: Vec<String>,
    consent_policy: crate::models::ConsentPolicy,
    homepage_uri: Option<String>,
    privacy_policy_uri: Option<String>,
    tos_uri: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    #[cfg(test)]
    let fault_injector = db.fault_injector();
    db.with_tx(move |tx| {
        update_client_basic_within_tx(
            tx,
            admin,
            session_id,
            target,
            name,
            redirect_uris,
            now,
            #[cfg(test)]
            None,
        )?;
        update_client_form_within_tx(
            tx,
            admin,
            session_id,
            target,
            allowed_scopes,
            post_logout_redirect_uris,
            consent_policy,
            now,
            #[cfg(test)]
            None,
        )?;
        update_client_app_identity_within_tx(
            tx,
            admin,
            session_id,
            target,
            homepage_uri,
            privacy_policy_uri,
            tos_uri,
            now,
            #[cfg(test)]
            Some(&fault_injector),
        )?;
        Ok(())
    })
    .await
}

// ── C07 — rotate client secret ───────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 3. Never carries the new secret or its hash.

static C07_ROTATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientRotateSecret,
    name: "client.rotate_secret",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the rotation, if given",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C07 — rotate a confidential client's secret. Administrator
    /// action through `&AdminActor`. `0.99.0` stage 1: now re-checks
    /// step-up freshness.
    command C07 = "C07" {
        system_principal: forbidden;
        enum C07Event {
            Rotated {
                client_id: ClientId,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &C07_ROTATED,
        }
    }
}

impl SealedCommandEvent<C07> for C07Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Rotated { client_id, .. } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Rotated {
            reason, step_up, ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run C07 (rotate a client secret) through the Class-A runner.
/// `new_hash` is already computed by the caller (`sui-id-core`'s
/// `rotate_client_secret`, which generates and hashes the new secret
/// before this runs) — never the plaintext secret, and never recorded
/// as an attribute. `0.99.0` stage 1: `session_id` is re-checked for
/// freshness inside this same transaction, before the write.
pub async fn rotate_client_secret(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: ClientId,
    new_hash: String,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C07>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C07>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::clients::set_secret_hash_within_tx(tx.tx(), target, Some(&new_hash), now)?;
        Ok((
            (),
            C07Event::Rotated {
                client_id: target,
                reason,
                step_up,
            },
        ))
    })
    .await
}

// ── K03 — delete signing key ─────────────────────────────────────────────
//
// RFC 094 M2b wave 4 stage 3. `Conflict` (the signer, or any key newer
// than it, per RFC 152 D5's derived state) and `NotFound` (missing
// key) both refuse before any write; neither reaches `class_a`, so
// this event only ever records a successful delete.

static K03_DELETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::SigningKeyDelete,
    name: "signing_key.delete",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "reason",
            description: "operator-supplied reason for the deletion, if given",
            required: false,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// K03 — hard-delete a retired signing key. Administrator action
    /// through `&AdminActor`. `0.99.0` stage 1: now re-checks step-up
    /// freshness.
    command K03 = "K03" {
        system_principal: forbidden;
        enum K03Event {
            Deleted {
                key_id: SigningKeyId,
                reason: Option<String>,
                step_up: SessionStepUpEvidence,
            } => &K03_DELETED,
        }
    }
}

impl SealedCommandEvent<K03> for K03Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Deleted { key_id, .. } = self;
        Some(AuditTarget(key_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Deleted {
            reason, step_up, ..
        } = self;
        let mut builder = AuditAttributes::builder();
        if let Some(r) = reason {
            builder = builder.attribute("reason", r.clone());
        }
        builder.attribute("step_up", step_up.as_attribute()).build()
    }
}

/// Run K03 (hard-delete a retired signing key) through the Class-A
/// runner. RFC 094 M2b wave 4 stage 4 removed this command's own `now`
/// parameter as unused; RFC 152 D5 (Q7) brings it back — the guard
/// that was once "refuse an `is_active` row" is now "refuse the
/// derived signer, or anything newer," which needs the moment asked to
/// compute at all. `0.99.0` stage 1: `session_id` is re-checked for
/// freshness inside this same transaction, before the delete.
pub async fn delete_signing_key(
    db: &crate::Database,
    admin: UserId,
    session_id: sui_id_shared::ids::SessionId,
    target: SigningKeyId,
    reason: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<K03>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, K03>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;
        crate::repos::signing_keys::delete_within_tx(tx.tx(), target, now)?;
        Ok((
            (),
            K03Event::Deleted {
                key_id: target,
                reason,
                step_up,
            },
        ))
    })
    .await
}

// ── the database re-seal's own event ──────────────────────────────────────
//
// RFC 094 cycle J stage 4 built this as K07, "CLI operator re-seals every
// column-encrypted value under a new master key" -- its own command,
// CLI-only, no authenticated actor (the operator's authority is
// possession of the master key and filesystem access, the same
// non-human-caller shape U08, C22 and S05 use: `for_system_actor`,
// `ActorRequirement::None`, `system_principal: permitted`).
//
// RFC 100 `0.94.0` P2 §3: K07 lost its last production caller (the old,
// pre-journal `rotate_key_files`, removed with the sequence it staged)
// once the live rotation moved onto K08 -- the newer command, built
// beside K07 in P1 §2, that does everything K07 did and more. Measured:
// no production call site named `reseal_master_key` remains anywhere in
// this workspace. K07 itself (the command, its event enum, and the
// orchestration function) is retired here; this static, the event
// K08 (and K07 before it) both wrote, is not -- K08 still needs it,
// `admin.master_key.resealed` being the one fact both ever asserted
// (M4: "the database phase committed", never completion).

static RESEALED_EVENT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminMasterKeyResealed,
    name: "admin.master_key.resealed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "signing_keys",
            description: "rows re-sealed in `signing_keys`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "refresh_tokens",
            description: "rows re-sealed in `refresh_tokens`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "user_totp_secrets",
            description: "TOTP secrets re-sealed in `user_totp`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "user_totp_recovery_codes",
            description: "TOTP recovery codes re-sealed in `user_totp`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "user_webauthn_credentials",
            description: "rows re-sealed in `user_webauthn_credentials`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "smtp_config",
            description: "rows re-sealed in `smtp_config`",
            required: false,
            required_when: None,
        },
        AttributeSpec {
            name: "email_outbox_rows",
            description: "rows re-sealed in `email_outbox`",
            required: false,
            required_when: None,
        },
        // Held finding R: every other registered sealed column that
        // gets resealed (`pending_settings_change`, `federation_login_
        // attempt`, `federation_mfa_pending`, `federation_webauthn_
        // ceremony` at the time of this fix -- see `sealed_columns::
        // SEALED_COLUMNS` for the live list). Reported as one sum, not
        // named individually, so a column added to the registry later
        // needs no new attribute here.
        AttributeSpec {
            name: "other_sealed_rows",
            description: "rows re-sealed across every other registered sealed column",
            required: false,
            required_when: None,
        },
        // Review fix round 1 (H1): a row one of the columns above
        // could not open under the old key -- left over from a
        // rotation before `0.97.0`, which never registered it -- is
        // deleted instead of aborting the rotation.
        AttributeSpec {
            name: "rows_deleted_as_unopenable",
            description: "rows deleted because the old key could not open them",
            required: false,
            required_when: None,
        },
        // Review fix round 1 (H1): `federation_provider.client_secret_
        // enc` is never opened here at all; C23 re-seals it from its
        // environment variable at the next start. This is only a count
        // of rows still carrying one, for the audit note.
        AttributeSpec {
            name: "federation_provider_secrets_left",
            description: "federation_provider rows with a client secret, left for C23 to re-seal at the next start",
            required: false,
            required_when: None,
        },
        // RFC 100 `0.94.0` P1 §2, retired P2: named for K08
        // (`reseal_master_key_for_rotation`), the event's only writer
        // since K07's own retirement -- optional because an older,
        // already-written K07 event never set it.
        AttributeSpec {
            name: "rotation_id",
            description: "the pending rotation this re-seal belongs to (absent from an event a retired K07 wrote)",
            required: false,
            required_when: None,
        },
    ],
};

/// Counts of rows re-sealed in each table by the master-key re-seal (K07,
/// retired RFC 100 `0.94.0` P2; K08 now). Moved from
/// `sui-id-core::oidc::key_rotation` with the orchestration itself (RFC
/// 094 cycle J stage 4) -- useful for the CLI to print and for tests to
/// assert on.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RotationReport {
    pub signing_keys: u64,
    pub refresh_tokens: u64,
    pub user_totp_secrets: u64,
    pub user_totp_recovery_codes: u64,
    pub user_webauthn_credentials: u64,
    pub smtp_config: u64,
    /// Rows resealed in `email_outbox` (RFC 001).
    pub email_outbox_rows: u64,
    /// Held finding R: rows resealed across every other registered
    /// sealed column (`pending_settings_change`, `federation_login_
    /// attempt`, `federation_mfa_pending`, `federation_webauthn_
    /// ceremony` at the time of this fix) -- summed, not broken out, so
    /// a column the registry gains later needs no new field here. See
    /// `sealed_columns::SEALED_COLUMNS`. Excludes `federation_provider`,
    /// which this report never resealed (see `federation_provider_
    /// secrets_left`), and excludes a row deleted instead of resealed
    /// (see `rows_deleted_as_unopenable`).
    pub other_sealed_rows: u64,
    /// Review fix round 1 (H1): rows deleted, across every column whose
    /// `reseal_all` deletes rather than refuses a row the old key could
    /// not open -- a pending settings change, or one of the three
    /// federation sign-in tables, left over from a rotation before
    /// `0.97.0` registered them. Summed the same way `other_sealed_
    /// rows` is, for the same reason.
    pub rows_deleted_as_unopenable: u64,
    /// Review fix round 1 (H1): `federation_provider` rows still
    /// carrying a `client_secret_enc`, left exactly as stored -- this
    /// report never opens or reseals them. `reconcile_federation_
    /// provider` (C23, `sui-id`'s own startup) re-seals each one from
    /// its configured environment variable at the server's next start.
    pub federation_provider_secrets_left: u64,
}

impl RotationReport {
    /// Rows actually resealed under the new key. Deliberately excludes
    /// `rows_deleted_as_unopenable` (never resealed, no longer exist)
    /// and `federation_provider_secrets_left` (never opened at all).
    pub fn total(&self) -> u64 {
        self.signing_keys
            + self.refresh_tokens
            + self.user_totp_secrets
            + self.user_totp_recovery_codes
            + self.user_webauthn_credentials
            + self.smtp_config
            + self.email_outbox_rows
            + self.other_sealed_rows
    }
}

// ── K08 — master-key re-seal, for a journalled rotation ─────────────────
//
// RFC 100 `0.94.0` P1 §2. Built beside the then-still-live K07 (today's
// re-seal command at the time), as a function the live rotation did not
// call yet -- P2 wired it in, once the journal and activation it
// depends on were themselves live, and retired K07 in the same stage
// (K08 does everything K07 did, plus writes the `master_key_rotation`
// row pending activation -- RFC 100's own `K04`, under a fresh
// inventory id; `K04`'s own stays retired, per the RFC's refresh:
// "Extend K07's transaction... K04's inventory id stays retired").

crate::declare_write_command! {
    /// K08 — re-seal every column-encrypted value under a new master
    /// key, for a journalled rotation, plus the pending
    /// `master_key_rotation` row, in one transaction. The database half
    /// of RFC 100's rotation protocol; `admin master-key rotate`'s own
    /// call, since P2.
    command K08 = "K08" {
        system_principal: permitted;
        enum K08Event {
            Resealed {
                rotation_id: String,
                signing_keys: u64,
                refresh_tokens: u64,
                user_totp_secrets: u64,
                user_totp_recovery_codes: u64,
                user_webauthn_credentials: u64,
                smtp_config: u64,
                email_outbox_rows: u64,
                other_sealed_rows: u64,
                rows_deleted_as_unopenable: u64,
                federation_provider_secrets_left: u64,
            } => &RESEALED_EVENT,
        }
    }
}

impl SealedCommandEvent<K08> for K08Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Resealed {
            rotation_id,
            signing_keys,
            refresh_tokens,
            user_totp_secrets,
            user_totp_recovery_codes,
            user_webauthn_credentials,
            smtp_config,
            email_outbox_rows,
            other_sealed_rows,
            rows_deleted_as_unopenable,
            federation_provider_secrets_left,
        } = self;
        AuditAttributes::builder()
            .attribute("rotation_id", rotation_id.clone())
            .attribute("signing_keys", signing_keys.to_string())
            .attribute("refresh_tokens", refresh_tokens.to_string())
            .attribute("user_totp_secrets", user_totp_secrets.to_string())
            .attribute(
                "user_totp_recovery_codes",
                user_totp_recovery_codes.to_string(),
            )
            .attribute(
                "user_webauthn_credentials",
                user_webauthn_credentials.to_string(),
            )
            .attribute("smtp_config", smtp_config.to_string())
            .attribute("email_outbox_rows", email_outbox_rows.to_string())
            .attribute("other_sealed_rows", other_sealed_rows.to_string())
            .attribute(
                "rows_deleted_as_unopenable",
                rows_deleted_as_unopenable.to_string(),
            )
            .attribute(
                "federation_provider_secrets_left",
                federation_provider_secrets_left.to_string(),
            )
            .build()
    }
}

/// Run K08: the same six-table-plus-sentinel re-seal `reseal_master_key`
/// (K07) performs, plus writing the `master_key_rotation` row
/// `db_committed_pending_activation`, all in one Class-A transaction,
/// made durable before this returns -- exactly K07's own contract
/// (`0.91.0` A2). Refuses before writing anything (RFC 100 `0.94.0` P1
/// §2): a row already pending, or `record.old_fingerprint` not the
/// database's current key.
pub async fn reseal_master_key_for_rotation(
    db: &crate::Database,
    new_key: &crate::crypto::MasterKey,
    record: crate::master_key_rotation::RotationRecord,
) -> StoreResult<crate::registry::Audited<RotationReport>> {
    use zeroize::Zeroize;
    let mut old_key_bytes = *db.key().as_bytes();
    let old_key = crate::crypto::MasterKey::from_bytes(old_key_bytes);
    old_key_bytes.zeroize();
    let mut new_key_bytes = *new_key.as_bytes();
    let new_key = crate::crypto::MasterKey::from_bytes(new_key_bytes);
    new_key_bytes.zeroize();

    let context = AuthorizedCommandContext::<K08>::for_system_actor(None);
    let audited = db
        .class_a(
            context,
            move |tx: &mut ClassATx<'_, K08>| -> StoreResult<(RotationReport, K08Event)> {
                // Reseal first, the row insert after (RFC 100 `0.94.0`
                // P1 §5's own test shape names a failpoint "between the
                // reseal and the row insert"): both are inside this one
                // transaction, so a failure at either point --
                // including the row insert's own refusals, already
                // pending or a fingerprint mismatch -- rolls the reseal
                // back too. Nothing commits until both have succeeded.
                //
                // Held finding R: every registered column is resealed
                // here, from `sealed_columns::SEALED_COLUMNS` -- nothing
                // is listed by hand beyond that one array. The six
                // legacy named fields below are read back out of this
                // map purely for the report/audit shape existing callers
                // already depend on; a column the registry gains later
                // needs no new line here, only `other_sealed_rows`.
                let mut counts: std::collections::HashMap<
                    (&'static str, &'static str),
                    crate::sealed_columns::ResealCounts,
                > = std::collections::HashMap::new();
                for col in crate::sealed_columns::SEALED_COLUMNS {
                    let n = (col.reseal_all)(tx.tx(), &old_key, &new_key)?;
                    counts.insert((col.table, col.column), n);
                }
                let get = |table: &str, column: &str| -> u64 {
                    counts
                        .get(&(table, column))
                        .map(|c| c.resealed)
                        .unwrap_or(0)
                };
                let signing_keys = get("signing_keys", "private_key_enc");
                let refresh_tokens = get("refresh_tokens", "token_enc");
                let user_totp_secrets = get("user_totp", "secret_enc");
                let user_totp_recovery_codes = get("user_totp", "recovery_codes_enc");
                let user_webauthn_credentials = get("user_webauthn_credentials", "passkey_enc");
                let smtp_config = get("smtp_config", "password_enc");
                // A row count, not a column count: `recipient_enc` and
                // `payload_enc` are both `NOT NULL` on every row, so
                // either one's count is the table's row count (summing
                // both would double-count it).
                let email_outbox_rows = get("email_outbox", "recipient_enc");
                let legacy: std::collections::HashSet<(&'static str, &'static str)> = [
                    ("signing_keys", "private_key_enc"),
                    ("refresh_tokens", "token_enc"),
                    ("user_totp", "secret_enc"),
                    ("user_totp", "recovery_codes_enc"),
                    ("user_webauthn_credentials", "passkey_enc"),
                    ("smtp_config", "password_enc"),
                    ("email_outbox", "recipient_enc"),
                    ("email_outbox", "payload_enc"),
                ]
                .into_iter()
                .collect();
                let other_sealed_rows: u64 = counts
                    .iter()
                    .filter(|(key, _)| !legacy.contains(*key))
                    .map(|(_, c)| c.resealed)
                    .sum();
                // Review fix round 1 (H1): summed the same way, across
                // every registered column -- a legacy column's own
                // `reseal_all` always leaves these at zero, so summing
                // over all of them (not just the held-finding-R ones)
                // needs no extra filtering as the registry grows.
                let rows_deleted_as_unopenable: u64 = counts.values().map(|c| c.deleted).sum();
                let federation_provider_secrets_left: u64 = counts.values().map(|c| c.left).sum();
                crate::master_key_check::reseal_sentinel_within_tx(tx.tx(), &old_key, &new_key)?;
                crate::master_key_rotation::insert_pending_within_tx(
                    tx.tx(),
                    &record,
                    &old_key,
                    &new_key,
                    chrono::Utc::now(),
                )?;
                let report = RotationReport {
                    signing_keys,
                    refresh_tokens,
                    user_totp_secrets,
                    user_totp_recovery_codes,
                    user_webauthn_credentials,
                    smtp_config,
                    email_outbox_rows,
                    other_sealed_rows,
                    rows_deleted_as_unopenable,
                    federation_provider_secrets_left,
                };
                let event = K08Event::Resealed {
                    rotation_id: record.rotation_id.clone(),
                    signing_keys: report.signing_keys,
                    refresh_tokens: report.refresh_tokens,
                    user_totp_secrets: report.user_totp_secrets,
                    user_totp_recovery_codes: report.user_totp_recovery_codes,
                    user_webauthn_credentials: report.user_webauthn_credentials,
                    smtp_config: report.smtp_config,
                    email_outbox_rows: report.email_outbox_rows,
                    other_sealed_rows: report.other_sealed_rows,
                    rows_deleted_as_unopenable: report.rows_deleted_as_unopenable,
                    federation_provider_secrets_left: report.federation_provider_secrets_left,
                };
                Ok((report, event))
            },
        )
        .await?;

    // `0.91.0` A2's own contract, restated for K08: durable before this
    // returns, the same checkpoint K07 runs.
    db.with_conn(|conn| {
        let (busy, _log, _checkpointed): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 {
            return Err(StoreError::RotationNotDurable);
        }
        Ok(())
    })
    .await?;

    Ok(audited)
}

// ── K05 — master-key rotation completion ─────────────────────────────────
//
// RFC 100 `0.94.0` P1 §3, wired into the live rotation by P2. Before P2,
// completion was a best-effort append outside any transaction
// (`sui-id/src/cli/handlers.rs`); P2 calls this after activation instead
// and removes that append -- this event's only writer since.

static K05_ROTATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminMasterKeyRotated,
    name: "admin.master_key.rotated",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[AttributeSpec {
        name: "rotation_id",
        description: "the rotation this completes",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// K05 — mark a master-key rotation complete: the database phase
    /// (K08) already committed; this records that activation (the key
    /// file replacement) happened too.
    command K05 = "K05" {
        system_principal: permitted;
        enum K05Event {
            Rotated { rotation_id: String } => &K05_ROTATED,
        }
    }
}

impl SealedCommandEvent<K05> for K05Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Rotated { rotation_id } = self;
        AuditAttributes::builder()
            .attribute("rotation_id", rotation_id.clone())
            .build()
    }
}

/// Run K05: mark the `master_key_rotation` row `complete` and append
/// `admin.master_key.rotated`, in one Class-A transaction, made durable
/// before this returns. Opened **with the new key** -- the caller must
/// already have it active (RFC 100 `0.94.0` P1 §3: "K05 needs an open
/// database").
///
/// **Idempotent** (crash-matrix row 9, "K05 run twice"): a row already
/// `complete` with this exact `rotation_id` returns success and appends
/// nothing, so a crash between this commit and the caller observing
/// success, followed by a retry, never writes a second
/// `admin.master_key.rotated`. Refuses, not succeeds, for no row or a
/// different `rotation_id` -- those are not "already done", they are
/// wrong.
pub async fn complete_master_key_rotation(
    db: &crate::Database,
    rotation_id: String,
) -> StoreResult<Option<crate::registry::Audited<()>>> {
    let context = AuthorizedCommandContext::<K05>::for_system_actor(None);
    let result = db
        .class_a(
            context,
            move |tx: &mut ClassATx<'_, K05>| -> StoreResult<((), K05Event)> {
                let wrote = crate::master_key_rotation::mark_complete_within_tx(
                    tx.tx(),
                    &rotation_id,
                    chrono::Utc::now(),
                )?;
                if !wrote {
                    // Already complete with this exact rotation_id:
                    // RFC 100's own "no duplicate event" (crash-matrix
                    // row 9, "K05 run twice") requires this call append
                    // nothing. `NoChange` is this registry's own seam
                    // for exactly that -- an opened transaction that
                    // commits no write and appends no event, the same
                    // way C23/C25 use it for "found nothing to
                    // change."
                    return Err(StoreError::NoChange);
                }
                Ok(((), K05Event::Rotated { rotation_id }))
            },
        )
        .await;
    let audited = match result {
        Ok(audited) => audited,
        Err(StoreError::NoChange) => return Ok(None),
        Err(e) => return Err(e),
    };

    // `0.91.0` A2's own contract, restated for K05: durable before
    // this returns.
    db.with_conn(|conn| {
        let (busy, _log, _checkpointed): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 {
            return Err(StoreError::RotationNotDurable);
        }
        Ok(())
    })
    .await?;

    Ok(Some(audited))
}

// ── K09 — remove a pre-rotation backup's custody ──────────────────────────
//
// RFC 100 `0.94.0` P3 (stage 7). `admin master-key backup remove`'s own
// call: CLI-only, offline, the same non-human-caller shape K05/K08 use.

static BACKUP_REMOVED_EVENT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminMasterKeyBackupRemoved,
    name: "admin.master_key.backup_removed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "rotation_id",
            description: "the rotation whose pre-rotation backup this retires",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "verification_reference",
            description: "how the backup was confirmed retired or re-encrypted, before removal",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "os_user",
            description: "the OS account that ran the command (uid[:name]) -- sui-id does not \
                          authenticate this; it is read from the process and /etc/passwd",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// K09 — unlink a pre-rotation backup, once the operator has
    /// confirmed it is retired or re-encrypted, and record who and
    /// when.
    command K09 = "K09" {
        system_principal: permitted;
        enum K09Event {
            BackupRemoved {
                rotation_id: String,
                verification_reference: String,
                os_user: String,
            } => &BACKUP_REMOVED_EVENT,
        }
    }
}

impl SealedCommandEvent<K09> for K09Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::BackupRemoved {
            rotation_id,
            verification_reference,
            os_user,
        } = self;
        AuditAttributes::builder()
            .attribute("rotation_id", rotation_id.clone())
            .attribute("verification_reference", verification_reference.clone())
            .attribute("os_user", os_user.clone())
            .build()
    }
}

/// Run K09. The caller (`sui-id`'s `rotate::backup::remove`) has
/// already resolved `verification_reference` (`master_key_rotation::
/// resolve_removal_verification_reference`) and already unlinked the
/// backup file and synced its directory -- this call only ever records
/// that the removal happened, never performs it.
pub async fn remove_master_key_backup(
    db: &crate::Database,
    verification_reference: String,
    os_user: String,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<K09>::for_system_actor(None);
    db.class_a(
        context,
        move |tx: &mut ClassATx<'_, K09>| -> StoreResult<((), K09Event)> {
            let removal = crate::master_key_rotation::mark_backup_removed_within_tx(
                tx.tx(),
                chrono::Utc::now(),
            )?;
            let event = K09Event::BackupRemoved {
                rotation_id: removal.rotation_id,
                verification_reference,
                os_user,
            };
            Ok(((), event))
        },
    )
    .await
}

// ── K10 — renew a retained backup's review date ───────────────────────────
//
// RFC 100 `0.94.0` P3 (stage 7). `admin master-key backup renew`'s own
// call.

static BACKUP_RENEWED_EVENT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AdminMasterKeyBackupRenewed,
    name: "admin.master_key.backup_renewed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "rotation_id",
            description: "the rotation whose pre-rotation backup's review date moves forward",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "review_at",
            description: "the new review date (RFC 3339)",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "custody_reference",
            description: "who is accountable for reviewing it by then",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// K10 — move a retained pre-rotation backup's `review_at` forward,
    /// with a new custody reference.
    command K10 = "K10" {
        system_principal: permitted;
        enum K10Event {
            BackupRenewed {
                rotation_id: String,
                review_at: chrono::DateTime<chrono::Utc>,
                custody_reference: String,
            } => &BACKUP_RENEWED_EVENT,
        }
    }
}

impl SealedCommandEvent<K10> for K10Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::BackupRenewed {
            rotation_id,
            review_at,
            custody_reference,
        } = self;
        AuditAttributes::builder()
            .attribute("rotation_id", rotation_id.clone())
            .attribute("review_at", review_at.to_rfc3339())
            .attribute("custody_reference", custody_reference.clone())
            .build()
    }
}

/// Run K10: refuses a row that is not `RetainUntil`, or a
/// `new_review_at` that is not after now.
pub async fn renew_master_key_backup(
    db: &crate::Database,
    new_review_at: chrono::DateTime<chrono::Utc>,
    new_custody_reference: String,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<K10>::for_system_actor(None);
    db.class_a(
        context,
        move |tx: &mut ClassATx<'_, K10>| -> StoreResult<((), K10Event)> {
            let now = chrono::Utc::now();
            let renewal = crate::master_key_rotation::renew_backup_within_tx(
                tx.tx(),
                new_review_at,
                &new_custody_reference,
                now,
            )?;
            let event = K10Event::BackupRenewed {
                rotation_id: renewal.rotation_id,
                review_at: new_review_at,
                custody_reference: new_custody_reference,
            };
            Ok(((), event))
        },
    )
    .await
}

// ── C08 — set a dev-mode client's secret hash ────────────────────────────
//
// RFC 094 M2b wave 4 stage 3. A wave-1 shape, not a wave-4 one: the
// bare write emitted no event at all before this stage, and its only
// caller is dev-mode seeding, not an administrator action. A distinct
// event name from C07's `client.rotate_secret` — see `registry.rs`'s
// `ClientDevSecretSet` doc comment for why two sealed commands may not
// share one name, measured against `scripts/rust_registry.py`.

static C08_DEV_SECRET_SET: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientDevSecretSet,
    name: "client.dev_secret_set",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// C08 — patch a dev-mode-seeded client's secret hash to an
    /// operator-supplied, predictable value. Runs under the synthetic
    /// admin actor dev-mode seeding already constructs for C01.
    command C08 = "C08" {
        system_principal: forbidden;
        enum C08Event {
            Set { client_id: ClientId } => &C08_DEV_SECRET_SET,
        }
    }
}

impl SealedCommandEvent<C08> for C08Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Set { client_id } = self;
        Some(AuditTarget(client_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run C08 (patch a dev-mode client's secret hash) through the Class-A
/// runner. `new_hash` is already computed by the caller (dev-mode
/// seeding hashes the operator-supplied secret before this runs) —
/// never the plaintext secret, and never recorded as an attribute.
pub async fn set_dev_client_secret(
    db: &crate::Database,
    admin: UserId,
    target: ClientId,
    new_hash: String,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C08>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C08>| {
        crate::repos::clients::set_dev_secret_hash_within_tx(tx.tx(), target, Some(&new_hash))?;
        Ok(((), C08Event::Set { client_id: target }))
    })
    .await
}

// ── C14 — issue a registration token (cycle I stage 3) ───────────────────
//
// CLI-only (`sui-id admin issue-registration-token`). No authenticated
// actor exists. Mirrors C22 exactly, the create half of the same pair --
// the operator's authority is possession of the master key and
// filesystem access, the same shape U08 uses. (Cycle K stage 2, part E:
// K01 was named here too, but K01 requires a real administrator actor
// and was never this shape -- see U08's own comment above.)

static C14_CREATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientRegistrationTokenCreated,
    name: "client.registration_token.created",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// C14 — CLI operator issues a client-registration token.
    command C14 = "C14" {
        system_principal: permitted;
        enum C14Event {
            Created { token_id: RegistrationTokenId } => &C14_CREATED,
        }
    }
}

impl SealedCommandEvent<C14> for C14Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Created { token_id } = self;
        Some(AuditTarget(token_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run C14 (issue a registration token) through the Class-A runner: the
/// insert and the `client.registration_token.created` audit append now
/// commit in one transaction, replacing a bare
/// `client_registration_token::create` that had no event at all.
pub async fn issue_registration_token(
    db: &crate::Database,
    row: crate::repos::client_registration_token::RegistrationTokenRow,
) -> StoreResult<crate::registry::Audited<()>> {
    let token_id = row.id;
    let context = AuthorizedCommandContext::<C14>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C14>| {
        crate::repos::client_registration_token::create_within_tx(tx.tx(), &row)?;
        Ok(((), C14Event::Created { token_id }))
    })
    .await
}

// ── C22 — revoke a client-registration token ─────────────────────────────
//
// RFC 094 M2b wave 4 stage 4. CLI-only, no authenticated actor -- the
// operator's authority is possession of the master key and filesystem
// access, the same shape U08 uses. (Cycle K stage 2, part E: K01 was
// named here too, but K01 requires a real administrator actor and was
// never this shape -- see U08's own comment above.)

static C22_REVOKED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientRegistrationTokenRevoked,
    name: "client.registration_token.revoked",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// C22 — CLI operator revokes a client-registration token.
    command C22 = "C22" {
        system_principal: permitted;
        enum C22Event {
            Revoked { token_id: RegistrationTokenId } => &C22_REVOKED,
        }
    }
}

impl SealedCommandEvent<C22> for C22Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Revoked { token_id } = self;
        Some(AuditTarget(token_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run C22 (revoke a client-registration token) through the Class-A
/// runner: the `revoked_at` write and the `client.registration_token.revoked`
/// audit append now commit in one transaction, replacing a bare
/// `client_registration_token::revoke` that had no caller and no event
/// at all.
pub async fn revoke_registration_token(
    db: &crate::Database,
    target: RegistrationTokenId,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C22>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C22>| {
        crate::repos::client_registration_token::revoke_within_tx(tx.tx(), target, now)?;
        Ok(((), C22Event::Revoked { token_id: target }))
    })
    .await
}

// ── C16 — federation provider create ─────────────────────────────────────
//
// RFC 094 M2b wave 3. Startup provisioning (`runtime/startup.rs`), not an
// administrator action: a `[[federation_providers]]` config block absent
// from the database is created. No session -- `system_principal:
// permitted`, the same shape C22 uses, since the operator's authority is
// the config file and the master key, not an authenticated actor. Ruled
// 2026-10-25: RFC 096-B2's `activation_generation`/review-required
// semantics are not implemented by this seal -- it seals `create` as it
// stands today, and 096-B2 extends this sealed command rather than
// converting a bare one.

static C16_CREATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderCreate,
    name: "federation.provider.created",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "slug",
            description: "the provider's configured slug",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "issuer",
            description: "the provider's configured issuer URL",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// C16 — startup provisioning creates a federation provider absent
    /// from the database.
    command C16 = "C16" {
        system_principal: permitted;
        enum C16Event {
            Created {
                provider_id: FederationProviderId,
                slug: String,
                issuer: String,
            } => &C16_CREATED,
        }
    }
}

impl SealedCommandEvent<C16> for C16Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Created { provider_id, .. } = self;
        Some(AuditTarget(provider_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Created { slug, issuer, .. } = self;
        AuditAttributes::builder()
            .attribute("slug", slug.clone())
            .attribute("issuer", issuer.clone())
            .build()
    }
}

/// Run C16 (create a federation provider) through the Class-A runner.
/// `client_secret_plain` is sealed here, inside the command, before the
/// row reaches [`crate::repos::federation_provider::create_within_tx`] —
/// never passed to that function in plaintext, and never recorded as an
/// attribute (only `slug` and `issuer` are). Callers must leave
/// `row.client_secret_enc` as `None`; this command fills it.
pub async fn create_federation_provider(
    db: &crate::Database,
    mut row: crate::repos::federation_provider::NewFederationProvider,
    client_secret_plain: Option<String>,
) -> StoreResult<crate::registry::Audited<()>> {
    let db_for_tx = db.clone();
    let context = AuthorizedCommandContext::<C16>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C16>| {
        row.client_secret_enc = match &client_secret_plain {
            Some(s) => Some(crate::crypto::seal(
                db_for_tx.key(),
                s.as_bytes(),
                crate::repos::federation_provider::AAD,
            )?),
            None => None,
        };
        crate::repos::federation_provider::create_within_tx(tx.tx(), &row)?;
        Ok((
            (),
            C16Event::Created {
                provider_id: row.id,
                slug: row.slug.clone(),
                issuer: row.issuer.clone(),
            },
        ))
    })
    .await
}

// ── RFC 096-B2 S2b §B — shared per-provider flow invalidation ─────────────
//
// Mirrors migration 0050's own upgrade SQL (`:184-224`), scoped to one
// provider instead of every row in the database. Built once, here,
// because every one of its callers -- C23 and C25 below, and later C17's
// disable and C18's delete -- needs exactly these three invalidations and
// nothing else ("cross-repo orchestration is commands.rs's job
// throughout this crate" -- `federation_mfa_pending.rs`'s own words).

/// The three bounded counts RFC 094 `:547-575` asks every caller's event
/// to carry.
#[derive(Debug, Clone, Copy, Default)]
pub struct InvalidatedFlowCounts {
    pub login_attempts: usize,
    pub mfa_pending: usize,
    pub ceremonies: usize,
}

fn invalidate_provider_flows_within_tx(
    tx: &crate::sql::Transaction<'_>,
    provider_id: FederationProviderId,
    now: DateTime<Utc>,
) -> StoreResult<InvalidatedFlowCounts> {
    let login_attempts =
        crate::repos::federation_login_attempt::terminalize_failed_for_provider_within_tx(
            tx,
            provider_id,
            now,
        )?;
    let mfa_pending =
        crate::repos::federation_mfa_pending::invalidate_for_provider_within_tx(tx, provider_id)?;
    let ceremonies =
        crate::repos::federation_webauthn_ceremony::delete_for_provider_within_tx(tx, provider_id)?;
    Ok(InvalidatedFlowCounts {
        login_attempts,
        mfa_pending,
        ceremonies,
    })
}

// ── C17 — federation provider enable (from a preflight) / disable ────────
//
// RFC 096-B2 S4. RFC 096 `:438-452`, RFC 094 `:506-543`. An administrator
// action (`system_principal: forbidden`, unlike C16/C23/C25/C26's startup
// shape): the actor is the administrator who ran the check (enable) or
// chose to turn a provider off (disable), with RFC 102 B4 step-up
// evidence, the same shape K01 uses.
//
// **Enable's own transaction mode.** `Database::class_a_immediate`, not
// `class_a` -- the one caller anywhere in this crate. RFC 096 `:440`'s
// `guard_at` must be read only after the write lock is actually held
// (`BEGIN IMMEDIATE`), never under `DEFERRED`'s weaker guarantee.
//
// **"Still configured" (RFC 096 `:440`).** Held by construction, not
// built here: the preflight that produced this evidence already required
// the provider's `[[federation_providers]]` block to exist, and
// configuration is fixed for the life of the process, so nothing between
// that check and this transaction could have removed it.

/// RFC 096-B2 S4 §C (approved design item 3): the store's enable command
/// takes one struct of distinct types, not six positional values a
/// caller could silently transpose. Built only by
/// `sui-id::federation_preflight::check_and_enable`, from a
/// `ValidatedProviderPreflight`'s own accessors, and moved straight into
/// [`enable_federation_provider_from_preflight`] -- nothing holds one
/// between requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigVersion(pub i64);

/// See [`ConfigVersion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationGeneration(pub i64);

/// See [`ConfigVersion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataFingerprint(pub [u8; 32]);

/// See [`ConfigVersion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwksFingerprint(pub [u8; 32]);

/// The capability's own contents, carried into
/// [`enable_federation_provider_from_preflight`] as one value. Every
/// field is a distinct type (RFC 096-B2 S4 §C): swapping
/// `config_version` and `activation_generation`, or the two
/// fingerprints, fails to compile instead of being silently stored
/// wrong.
// Deliberately no `Debug` derive: `policy_digest`'s own type (RFC 096
// `:437`, dispatch row 10) forbids it, and a derive here would print it
// the first time anyone wrote `{:?}` on this struct in a log statement.
#[derive(Clone, Copy)]
pub struct PreflightEvidence {
    pub provider_id: FederationProviderId,
    pub config_version: ConfigVersion,
    pub activation_generation: ActivationGeneration,
    pub policy_digest: crate::federation_policy::PolicyDigest,
    pub observed_at: DateTime<Utc>,
    pub metadata_fingerprint: MetadataFingerprint,
    pub jwks_fingerprint: JwksFingerprint,
}

/// RFC 096-B2 S4 §A row 3: `guard_at` is the store's own clock, read
/// once, inside the transaction. The `#[cfg(any(test, feature =
/// "test-support"))]` arm is the only way anything can make this
/// function return anything other than the real clock -- and that arm
/// does not exist at all in a normal build, so there is no override for
/// production code to reach even if it tried.
#[cfg(any(test, feature = "test-support"))]
fn c17_guard_at(db: &crate::Database) -> DateTime<Utc> {
    db.guard_clock().now()
}

#[cfg(not(any(test, feature = "test-support")))]
fn c17_guard_at(_db: &crate::Database) -> DateTime<Utc> {
    chrono::Utc::now()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

static C17_ENABLED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderEnabled,
    name: "federation.provider.enabled",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "config_version",
            description: "the policy version the enabled evidence is bound to (unchanged by enable)",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "old_activation_generation",
            description: "activation_generation before the enable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_activation_generation",
            description: "activation_generation after the enable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "metadata_fingerprint",
            description: "hex SHA-256 of the exact discovery-document bytes the preflight validated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "jwks_fingerprint",
            description: "hex SHA-256 of the exact JWKS bytes the preflight validated",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

static C17_DISABLED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderDisabled,
    name: "federation.provider.disabled",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_activation_generation",
            description: "activation_generation before the disable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_activation_generation",
            description: "activation_generation after the disable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_login_attempts",
            description: "count of pending/exchanging login attempts invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_mfa_pending",
            description: "count of pending federated-MFA continuations invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_ceremonies",
            description: "count of bound WebAuthn ceremonies deleted",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C17 — an administrator enables a federation provider from a
    /// completed preflight, or disables one.
    command C17 = "C17" {
        system_principal: forbidden;
        enum C17Event {
            Enabled {
                provider_id: FederationProviderId,
                config_version: i64,
                old_activation_generation: i64,
                new_activation_generation: i64,
                metadata_fingerprint: [u8; 32],
                jwks_fingerprint: [u8; 32],
                step_up: SessionStepUpEvidence,
            } => &C17_ENABLED,
            Disabled {
                provider_id: FederationProviderId,
                old_activation_generation: i64,
                new_activation_generation: i64,
                invalidated: InvalidatedFlowCounts,
                step_up: SessionStepUpEvidence,
            } => &C17_DISABLED,
        }
    }
}

impl SealedCommandEvent<C17> for C17Event {
    fn target(&self) -> Option<AuditTarget> {
        match self {
            Self::Enabled { provider_id, .. } | Self::Disabled { provider_id, .. } => {
                Some(AuditTarget(provider_id.to_string()))
            }
        }
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        match self {
            Self::Enabled {
                config_version,
                old_activation_generation,
                new_activation_generation,
                metadata_fingerprint,
                jwks_fingerprint,
                step_up,
                ..
            } => AuditAttributes::builder()
                .attribute("config_version", config_version.to_string())
                .attribute(
                    "old_activation_generation",
                    old_activation_generation.to_string(),
                )
                .attribute(
                    "new_activation_generation",
                    new_activation_generation.to_string(),
                )
                .attribute("metadata_fingerprint", hex_encode(metadata_fingerprint))
                .attribute("jwks_fingerprint", hex_encode(jwks_fingerprint))
                .attribute("step_up", step_up.as_attribute())
                .build(),
            Self::Disabled {
                old_activation_generation,
                new_activation_generation,
                invalidated,
                step_up,
                ..
            } => AuditAttributes::builder()
                .attribute(
                    "old_activation_generation",
                    old_activation_generation.to_string(),
                )
                .attribute(
                    "new_activation_generation",
                    new_activation_generation.to_string(),
                )
                .attribute(
                    "invalidated_login_attempts",
                    invalidated.login_attempts.to_string(),
                )
                .attribute(
                    "invalidated_mfa_pending",
                    invalidated.mfa_pending.to_string(),
                )
                .attribute("invalidated_ceremonies", invalidated.ceremonies.to_string())
                .attribute("step_up", step_up.as_attribute())
                .build(),
        }
    }
}

/// RFC 096-B2 S4 §D: every way [`enable_federation_provider_from_
/// preflight`] can refuse. No fingerprint, digest, URL, or upstream body
/// in any variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnableFromPreflightError {
    /// The provider's version, generation, enabled state, or trust
    /// policy digest no longer match the preflight's own evidence.
    ChangedSinceCheck,
    /// `guard_at - observed_at` is negative or `>= 600` seconds.
    CheckTooOld,
    /// The provider is already enabled.
    AlreadyEnabled,
    /// The provider no longer exists.
    NotFound,
    /// A step-up was required and is missing or stale.
    StepUpRequired,
    /// Any other storage failure; rolled back.
    Storage,
}

impl std::fmt::Display for EnableFromPreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::ChangedSinceCheck => "the provider changed since the check; run it again",
            Self::CheckTooOld => "the check is more than 10 minutes old; run it again",
            Self::AlreadyEnabled => {
                "the provider is already enabled; disable it first to check it again"
            }
            Self::NotFound => "the provider no longer exists; reload the provider list",
            Self::StepUpRequired => {
                "your identity confirmation has expired; confirm it again, then retry"
            }
            Self::Storage => {
                "the provider could not be updated; try again, and see the server log if it \
                 persists"
            }
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for EnableFromPreflightError {}

impl From<StoreError> for EnableFromPreflightError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            StoreError::StepUpRequired => Self::StepUpRequired,
            // The message points to the server log, so the log must say
            // what happened.
            other => {
                tracing::error!(error = %other, "C17: storage failure, rolled back");
                Self::Storage
            }
        }
    }
}

/// Run C17 enable. `evidence` is a [`ValidatedProviderPreflight`]'s own
/// contents, moved here by its one legitimate caller
/// (`sui-id::federation_preflight::check_and_enable`) immediately after
/// a successful preflight -- see the source-scope test
/// (`crates/sui-id/tests/e2e/r096_b2_stage4_c17_scope.rs`) for what makes
/// that "one legitimate caller" more than a comment.
///
/// RFC 096 `:440-446`, built clause by clause
/// (`096-b2-stage4-c17-enable-and-disable-2026-11-12.md` §A):
/// 1. `guard_at` is read once, inside the transaction, after `BEGIN
///    IMMEDIATE` (`class_a_immediate`).
/// 2. `0 <= guard_at - observed_at < 600s`; refuses otherwise.
/// 3. Re-reads the row; refuses unless it is still disabled, at the
///    evidence's exact `config_version`/`activation_generation`, and its
///    freshly recomputed policy digest matches the evidence's, in
///    constant time.
/// 4. Checked-increments `activation_generation`.
/// 5. One guarded `UPDATE`: enables, `validated`, every evidence column
///    bound to the new generation.
/// 6. Appends `federation.provider.enabled`.
pub async fn enable_federation_provider_from_preflight(
    db: &crate::Database,
    admin: UserId,
    session_id: SessionId,
    evidence: PreflightEvidence,
    now: DateTime<Utc>,
) -> Result<crate::registry::Audited<()>, EnableFromPreflightError> {
    let db_for_clock = db.clone();
    let context = AuthorizedCommandContext::<C17>::for_authorized_actor(admin, None);
    db.class_a_immediate(context, move |tx: &mut ClassATx<'_, C17>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;

        // Clause 1: the store's own clock, inside the transaction, after
        // `BEGIN IMMEDIATE`.
        let guard_at = c17_guard_at(&db_for_clock);

        // Clause 2: the 600-second window. `0 <= age < 600`; `age == 600`
        // is stale (RFC 096 `:440`'s own wording), and so is a negative
        // age (an `observed_at` the preflight could not actually have
        // produced, e.g. a clock regression).
        let age = (guard_at - evidence.observed_at).num_seconds();
        if !(0..600).contains(&age) {
            return Err(EnableFromPreflightError::CheckTooOld);
        }

        // Clause 3: re-read and re-validate everything, never trusting
        // the capability's own digest alone.
        let current =
            crate::repos::federation_provider::get_within_tx(tx.tx(), evidence.provider_id)?;
        if current.enabled {
            return Err(EnableFromPreflightError::AlreadyEnabled);
        }
        if current.config_version != evidence.config_version.0
            || current.activation_generation != evidence.activation_generation.0
        {
            return Err(EnableFromPreflightError::ChangedSinceCheck);
        }
        let Ok(policy) = crate::federation_policy::from_stored(&current) else {
            return Err(EnableFromPreflightError::ChangedSinceCheck);
        };
        let fresh_digest = crate::federation_policy::compute_policy_digest(
            &policy,
            current.client_secret_enc.as_deref(),
        );
        if !fresh_digest.ct_eq(&evidence.policy_digest) {
            return Err(EnableFromPreflightError::ChangedSinceCheck);
        }

        // Clause 4: checked-increment.
        let old_activation_generation = current.activation_generation;
        let new_activation_generation = old_activation_generation
            .checked_add(1)
            .ok_or(EnableFromPreflightError::Storage)?;

        // Clause 5: the guarded write.
        let affected = crate::repos::federation_provider::enable_from_preflight_within_tx(
            tx.tx(),
            evidence.provider_id,
            old_activation_generation,
            new_activation_generation,
            evidence.config_version.0,
            evidence.policy_digest.as_bytes(),
            evidence.observed_at,
            &evidence.metadata_fingerprint.0,
            &evidence.jwks_fingerprint.0,
            now,
        )?;
        if affected != 1 {
            return Err(EnableFromPreflightError::ChangedSinceCheck);
        }

        Ok((
            (),
            C17Event::Enabled {
                provider_id: evidence.provider_id,
                config_version: evidence.config_version.0,
                old_activation_generation,
                new_activation_generation,
                metadata_fingerprint: evidence.metadata_fingerprint.0,
                jwks_fingerprint: evidence.jwks_fingerprint.0,
                step_up,
            },
        ))
    })
    .await
}

/// RFC 096-B2 S4 §D: every way [`disable_federation_provider`] can
/// refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisableFederationProviderError {
    /// The provider no longer exists.
    NotFound,
    /// A step-up was required and is missing or stale.
    StepUpRequired,
    /// Any other storage failure; rolled back.
    Storage,
}

impl std::fmt::Display for DisableFederationProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotFound => "the provider no longer exists; reload the provider list",
            Self::StepUpRequired => {
                "your identity confirmation has expired; confirm it again, then retry"
            }
            Self::Storage => {
                "the provider could not be updated; try again, and see the server log if it \
                 persists"
            }
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for DisableFederationProviderError {}

impl From<StoreError> for DisableFederationProviderError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            StoreError::StepUpRequired => Self::StepUpRequired,
            // The message points to the server log, so the log must say
            // what happened.
            other => {
                tracing::error!(error = %other, "C17: storage failure, rolled back");
                Self::Storage
            }
        }
    }
}

/// Run C17 disable, or do nothing if the provider is already disabled
/// (`Ok(None)`, caught the same way C23/C25's own `StoreError::NoChange`
/// early exit is -- RFC 096 `:449-450`, "a generation must never be
/// burned for nothing"). `validation_status` is left exactly as it is
/// (see `federation_provider::disable_within_tx`'s own doc comment for
/// why that differs from C25's `disable_removed_within_tx`).
pub async fn disable_federation_provider(
    db: &crate::Database,
    admin: UserId,
    session_id: SessionId,
    provider_id: FederationProviderId,
    now: DateTime<Utc>,
) -> Result<Option<crate::registry::Audited<()>>, DisableFederationProviderError> {
    let context = AuthorizedCommandContext::<C17>::for_authorized_actor(admin, None);
    let result = db
        .class_a(context, move |tx: &mut ClassATx<'_, C17>| {
            let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;

            let current = crate::repos::federation_provider::get_within_tx(tx.tx(), provider_id)?;
            if !current.enabled {
                return Err(DisableFederationProviderErrorOrNoChange::NoChange);
            }
            let old_activation_generation = current.activation_generation;
            let new_activation_generation = old_activation_generation.checked_add(1).ok_or(
                DisableFederationProviderErrorOrNoChange::Err(
                    DisableFederationProviderError::Storage,
                ),
            )?;

            let affected = crate::repos::federation_provider::disable_within_tx(
                tx.tx(),
                provider_id,
                old_activation_generation,
                new_activation_generation,
                now,
            )?;
            if affected != 1 {
                return Err(DisableFederationProviderErrorOrNoChange::Err(
                    DisableFederationProviderError::Storage,
                ));
            }

            let invalidated = invalidate_provider_flows_within_tx(tx.tx(), provider_id, now)?;

            Ok((
                (),
                C17Event::Disabled {
                    provider_id,
                    old_activation_generation,
                    new_activation_generation,
                    invalidated,
                    step_up,
                },
            ))
        })
        .await;

    match result {
        Ok(audited) => Ok(Some(audited)),
        Err(DisableFederationProviderErrorOrNoChange::NoChange) => Ok(None),
        Err(DisableFederationProviderErrorOrNoChange::Err(e)) => Err(e),
    }
}

/// `disable_federation_provider`'s own closure needs a third outcome
/// (benign no-op) that is not one of [`DisableFederationProviderError`]'s
/// own operator-facing refusals -- this exists only to carry it through
/// `class_a`'s generic `E: From<StoreError>` boundary, and is never
/// returned to a caller of `disable_federation_provider` itself.
enum DisableFederationProviderErrorOrNoChange {
    NoChange,
    Err(DisableFederationProviderError),
}

impl From<StoreError> for DisableFederationProviderErrorOrNoChange {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NoChange => Self::NoChange,
            other => Self::Err(DisableFederationProviderError::from(other)),
        }
    }
}

// ── C18 — federation provider delete ──────────────────────────────────────

static C18_DELETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderDeleted,
    name: "federation.provider.deleted",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_activation_generation",
            description: "the deleted provider's generation just before this delete",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_activation_generation",
            description: "the checked-incremented generation, never persisted (RFC 094 `:536`)",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "deleted_links",
            description: "federation_link rows deleted by the cascade (RFC 096 `:452-454`)",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_login_attempts",
            description: "pending/exchanging federation_login_attempt rows terminalized",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_mfa_pending",
            description: "pending federation_mfa_pending rows invalidated before the delete",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_ceremonies",
            description: "federation_webauthn_ceremony rows removed before the delete",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C18 — federation-provider delete (RFC 096-B2 S6, amendment A3 as
    /// narrowed 2026-11-12). Its caller is the administrator's web
    /// delete action (`sui_id::federation_provider_admin::delete_
    /// provider`, the one legitimate caller — a source-scope test pins
    /// that), behind a fresh step-up, so the administrator is the
    /// actor; no CLI or scheduled delete exists.
    command C18 = "C18" {
        system_principal: forbidden;
        enum C18Event {
            Deleted {
                provider_id: FederationProviderId,
                old_activation_generation: i64,
                new_activation_generation: i64,
                deleted_links: i64,
                invalidated: InvalidatedFlowCounts,
                step_up: SessionStepUpEvidence,
            } => &C18_DELETED,
        }
    }
}

impl SealedCommandEvent<C18> for C18Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Deleted { provider_id, .. } = self;
        Some(AuditTarget(provider_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Deleted {
            old_activation_generation,
            new_activation_generation,
            deleted_links,
            invalidated,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute(
                "old_activation_generation",
                old_activation_generation.to_string(),
            )
            .attribute(
                "new_activation_generation",
                new_activation_generation.to_string(),
            )
            .attribute("deleted_links", deleted_links.to_string())
            .attribute(
                "invalidated_login_attempts",
                invalidated.login_attempts.to_string(),
            )
            .attribute(
                "invalidated_mfa_pending",
                invalidated.mfa_pending.to_string(),
            )
            .attribute("invalidated_ceremonies", invalidated.ceremonies.to_string())
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// RFC 096-B2 S6 §A/§D: every way [`delete_federation_provider`] can
/// refuse. No issuer, client id, slug, or any trust-policy value in any
/// variant — the row itself is gone by the time this would be reported,
/// and it carried none of that to begin with (RFC 096 `:452-454`:
/// "events contain only old/new version or generation and bounded
/// internal counts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteFederationProviderError {
    /// The provider no longer exists.
    NotFound,
    /// Precondition 2 (A3): delete is refused for an enabled provider.
    StillEnabled,
    /// A step-up was required and is missing or stale.
    StepUpRequired,
    /// Any other storage failure; rolled back.
    Storage,
}

impl std::fmt::Display for DeleteFederationProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotFound => "the provider no longer exists; reload the provider list",
            Self::StillEnabled => "this provider is still enabled; disable it first",
            Self::StepUpRequired => {
                "your identity confirmation has expired; confirm it again, then retry"
            }
            Self::Storage => {
                "the provider could not be deleted; try again, and see the server log if it \
                 persists"
            }
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for DeleteFederationProviderError {}

impl From<StoreError> for DeleteFederationProviderError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            StoreError::StepUpRequired => Self::StepUpRequired,
            other => {
                tracing::error!(error = %other, "C18: storage failure, rolled back");
                Self::Storage
            }
        }
    }
}

/// Run C18 (federation-provider delete), RFC 096 `:452-454` built clause
/// by clause:
/// 1. re-reads the row; refuses `NotFound` if missing, `StillEnabled` if
///    enabled (precondition 2 — precondition 3, "no configuration block
///    names it," is checked by the caller before this is ever reached,
///    since the store cannot see the configuration);
/// 2. checked-increments `activation_generation` (never persisted —
///    there is no row left to hold it; it exists only for the event's
///    old/new pair);
/// 3. invalidates pending flows through S2b's shared
///    `invalidate_provider_flows_within_tx` (needed independently of the
///    delete's own cascade: `federation_login_attempt` has no `FOREIGN
///    KEY` to `federation_provider` at all, by design — migration 0046's
///    own comment — so it would not cascade away on its own);
/// 4. counts the links the delete is about to cascade away, **before**
///    deleting, since they would not be countable afterward;
/// 5. deletes the row, guarded on the exact (pre-increment) generation
///    and `enabled = 0`;
/// 6. appends `federation.provider.deleted`.
pub async fn delete_federation_provider(
    db: &crate::Database,
    admin: UserId,
    session_id: SessionId,
    provider_id: FederationProviderId,
    now: DateTime<Utc>,
) -> Result<crate::registry::Audited<()>, DeleteFederationProviderError> {
    let context = AuthorizedCommandContext::<C18>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C18>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;

        let current = crate::repos::federation_provider::get_within_tx(tx.tx(), provider_id)?;
        if current.enabled {
            return Err(DeleteFederationProviderError::StillEnabled);
        }
        let old_activation_generation = current.activation_generation;
        let new_activation_generation = old_activation_generation
            .checked_add(1)
            .ok_or(DeleteFederationProviderError::Storage)?;

        let invalidated = invalidate_provider_flows_within_tx(tx.tx(), provider_id, now)?;
        let deleted_links =
            crate::repos::federation_link::count_for_provider_within_tx(tx.tx(), provider_id)?;

        let affected = crate::repos::federation_provider::delete_within_tx(
            tx.tx(),
            provider_id,
            old_activation_generation,
        )?;
        if affected != 1 {
            return Err(DeleteFederationProviderError::Storage);
        }

        Ok((
            (),
            C18Event::Deleted {
                provider_id,
                old_activation_generation,
                new_activation_generation,
                deleted_links,
                invalidated,
                step_up,
            },
        ))
    })
    .await
}

// ── C20 — federation link delete (unlink) ─────────────────────────────────

static C20_DELETED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationLinkDeleted,
    name: "federation.link.deleted",
    class: AuditClass::Atomic,
    actor: ActorRequirement::Required,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "provider_id",
            description: "the provider the deleted link was to",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_continuations",
            description: "federation_mfa_pending rows removed by the cascade (0047 `:152-154`)",
            required: true,
            required_when: None,
        },
        STEP_UP_ATTRIBUTE,
    ],
};

crate::declare_write_command! {
    /// C20 — federation-link delete, i.e. unlink one user from one
    /// provider (RFC 096 amendment A1: link create is withdrawn; only
    /// delete remains). Its caller is the administrator's web unlink
    /// action (`sui_id::federation_provider_admin::unlink_user_from_
    /// provider`, the one legitimate caller — a source-scope test pins
    /// that, the same seam rule as C18), behind a fresh step-up, so the
    /// administrator is the actor. The target is the user, not the
    /// provider.
    command C20 = "C20" {
        system_principal: forbidden;
        enum C20Event {
            Deleted {
                user_id: UserId,
                provider_id: FederationProviderId,
                invalidated_continuations: i64,
                step_up: SessionStepUpEvidence,
            } => &C20_DELETED,
        }
    }
}

impl SealedCommandEvent<C20> for C20Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Deleted { user_id, .. } = self;
        Some(AuditTarget(user_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Deleted {
            provider_id,
            invalidated_continuations,
            step_up,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("provider_id", provider_id.to_string())
            .attribute(
                "invalidated_continuations",
                invalidated_continuations.to_string(),
            )
            .attribute("step_up", step_up.as_attribute())
            .build()
    }
}

/// RFC 096-B2 S6 §C: every way [`unlink_federation_provider`] can
/// refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlinkFederationProviderError {
    /// No link exists for this `(user_id, provider_id)` pair.
    NotFound,
    /// A step-up was required and is missing or stale.
    StepUpRequired,
    /// Any other storage failure; rolled back.
    Storage,
}

impl std::fmt::Display for UnlinkFederationProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotFound => "this link no longer exists; reload the page",
            Self::StepUpRequired => {
                "your identity confirmation has expired; confirm it again, then retry"
            }
            Self::Storage => {
                "the link could not be removed; try again, and see the server log if it persists"
            }
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for UnlinkFederationProviderError {}

impl From<StoreError> for UnlinkFederationProviderError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::StepUpRequired => Self::StepUpRequired,
            other => {
                tracing::error!(error = %other, "C20: storage failure, rolled back");
                Self::Storage
            }
        }
    }
}

/// Run C20 (unlink). Counts the pair's `federation_mfa_pending` rows
/// before deleting the link, since migration 0047's own composite
/// `FOREIGN KEY ... ON DELETE CASCADE` (`:152-154`) removes them in the
/// same statement and they would not be countable afterward. Deletes
/// nothing else: sessions do not record how they were opened, so an
/// unlink cannot find, let alone end, one opened through this provider
/// (the admin UI says so explicitly, and links to the user's sessions
/// instead).
pub async fn unlink_federation_provider(
    db: &crate::Database,
    admin: UserId,
    session_id: SessionId,
    user_id: UserId,
    provider_id: FederationProviderId,
    now: DateTime<Utc>,
) -> Result<crate::registry::Audited<()>, UnlinkFederationProviderError> {
    let context = AuthorizedCommandContext::<C20>::for_authorized_actor(admin, None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C20>| {
        let step_up = session_step_up_evidence_within_tx(tx.tx(), session_id, admin, now)?;

        let invalidated_continuations =
            crate::repos::federation_mfa_pending::count_for_pair_within_tx(
                tx.tx(),
                user_id,
                provider_id,
            )?;
        let affected =
            crate::repos::federation_link::delete_within_tx(tx.tx(), user_id, provider_id)?;
        if affected != 1 {
            return Err(UnlinkFederationProviderError::NotFound);
        }

        Ok((
            (),
            C20Event::Deleted {
                user_id,
                provider_id,
                invalidated_continuations,
                step_up,
            },
        ))
    })
    .await
}

// ── C23 — federation provider trust-policy replacement ───────────────────
//
// RFC 096-B2 S2b. RFC 094 `:547-575`'s own text, built clause by clause
// (the dispatch's own table, `096-b2-stage2b-c23-at-startup-2026-11-11.
// md` §A, is this function's real spec). Startup provisioning: no
// session, `system_principal: permitted`, the same shape C16 uses --
// "sealed system actor is `StartupConfiguration`" (RFC 094 `:563`) names
// no Rust type anywhere in this codebase (a repo-wide grep for
// `StartupConfiguration` found it only in prose: RFCs, this file's own
// predecessor rationale, and the dispatch itself); it is prose for
// exactly the no-session shape `for_system_actor(None)` already gives
// C16, not a type to construct. Retires C24: `allowed_origins` is trust
// policy like every other field here (RFC 096 amendment A4, corrected
// 2026-11-11), not a write of its own.

static C23_POLICY_UPDATED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderPolicyUpdated,
    name: "federation.provider.policy_updated",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_config_version",
            description: "config_version before the replacement",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_config_version",
            description: "config_version after the replacement",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "old_activation_generation",
            description: "activation_generation before the replacement",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_activation_generation",
            description: "activation_generation after the replacement",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "changed_fields",
            description: "sorted, comma-separated policy-digest field names that changed",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_login_attempts",
            description: "count of pending/exchanging login attempts invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_mfa_pending",
            description: "count of pending federated-MFA continuations invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_ceremonies",
            description: "count of bound WebAuthn ceremonies deleted",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// C23 — startup provisioning replaces a federation provider's
    /// complete trust policy when a configured field no longer matches
    /// the stored, decoded value.
    command C23 = "C23" {
        system_principal: permitted;
        enum C23Event {
            Updated {
                provider_id: FederationProviderId,
                old_config_version: i64,
                new_config_version: i64,
                old_activation_generation: i64,
                new_activation_generation: i64,
                changed_fields: Vec<&'static str>,
                invalidated: InvalidatedFlowCounts,
            } => &C23_POLICY_UPDATED,
        }
    }
}

impl SealedCommandEvent<C23> for C23Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Updated { provider_id, .. } = self;
        Some(AuditTarget(provider_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Updated {
            old_config_version,
            new_config_version,
            old_activation_generation,
            new_activation_generation,
            changed_fields,
            invalidated,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute("old_config_version", old_config_version.to_string())
            .attribute("new_config_version", new_config_version.to_string())
            .attribute(
                "old_activation_generation",
                old_activation_generation.to_string(),
            )
            .attribute(
                "new_activation_generation",
                new_activation_generation.to_string(),
            )
            .attribute("changed_fields", changed_fields.join(","))
            .attribute(
                "invalidated_login_attempts",
                invalidated.login_attempts.to_string(),
            )
            .attribute(
                "invalidated_mfa_pending",
                invalidated.mfa_pending.to_string(),
            )
            .attribute("invalidated_ceremonies", invalidated.ceremonies.to_string())
            .build()
    }
}

/// RFC 096-B2 S2b §A, the secret's four cases. Returns the exact bytes
/// to write to `client_secret_enc` (identical to the stored bytes when
/// nothing changed -- never a fresh seal of an unchanged plaintext,
/// since RFC 096 `:426` puts the envelope's own hash in the policy
/// digest, and a needless reseal would invalidate evidence for nothing),
/// plus whether the secret and/or `token_auth_method` changed.
fn compute_secret_change(
    key: &crate::crypto::MasterKey,
    stored_enc: &Option<Vec<u8>>,
    configured_plain: Option<&str>,
) -> StoreResult<(Option<Vec<u8>>, bool, bool)> {
    use subtle::ConstantTimeEq;
    match (stored_enc, configured_plain) {
        (None, None) => Ok((None, false, false)),
        (None, Some(plain)) => {
            let sealed = crate::crypto::seal(
                key,
                plain.as_bytes(),
                crate::repos::federation_provider::AAD,
            )?;
            Ok((Some(sealed), true, true))
        }
        (Some(_), None) => Ok((None, true, true)),
        (Some(enc), Some(plain)) => {
            // RFC 096 `:403-405`: compared only inside zeroizing types. The
            // opened plaintext is wiped when this arm ends, whichever way.
            match crate::crypto::open(key, enc, crate::repos::federation_provider::AAD)
                .map(zeroize::Zeroizing::new)
            {
                Ok(opened) => {
                    let equal: bool = opened.as_slice().ct_eq(plain.as_bytes()).into();
                    if equal {
                        Ok((stored_enc.clone(), false, false))
                    } else {
                        let sealed = crate::crypto::seal(
                            key,
                            plain.as_bytes(),
                            crate::repos::federation_provider::AAD,
                        )?;
                        Ok((Some(sealed), true, false))
                    }
                }
                Err(_) => {
                    let sealed = crate::crypto::seal(
                        key,
                        plain.as_bytes(),
                        crate::repos::federation_provider::AAD,
                    )?;
                    Ok((Some(sealed), true, false))
                }
            }
        }
    }
}

/// Run C23 (replace a federation provider's complete trust policy)
/// through the Class-A runner, or do nothing if `proposed`/
/// `configured_secret_plain`/`allowed_origins_storage` already match the
/// stored, decoded policy exactly (RFC 096-B2 S2b §A: "C23 runs exactly
/// when the [changed-field] set is non-empty"). Everything -- the fresh
/// read, the field-by-field comparison against the decoded stored value,
/// the secret's own constant-time comparison, the checked-increment, the
/// guarded write, the flow invalidation, and the event -- runs inside
/// one transaction; a `StoreError::NoChange` from the closure (nothing
/// differed) is caught here and reported as `Ok(None)`, never
/// propagated to the caller as an error.
///
/// `allowed_origins_storage` is the column's own 0045 encoding (the
/// operator's raw list, or `""` for "the issuer's origin alone") --
/// `proposed.allowed_origins()` is already resolved to the *effective*
/// set for comparison, which is not what gets written (S2a fold-in 1).
pub async fn replace_federation_provider_policy(
    db: &crate::Database,
    provider_id: FederationProviderId,
    proposed: crate::federation_policy::FederationTrustPolicy,
    allowed_origins_storage: String,
    configured_secret_plain: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<Option<crate::registry::Audited<Vec<&'static str>>>> {
    // RFC 096 `:403-405`: the configured plaintext is wiped when this
    // command is done with it.
    let configured_secret_plain = configured_secret_plain.map(zeroize::Zeroizing::new);
    let db_for_tx = db.clone();
    let context = AuthorizedCommandContext::<C23>::for_system_actor(None);
    let result = db
        .class_a(context, move |tx: &mut ClassATx<'_, C23>| {
            let current = crate::repos::federation_provider::get_within_tx(tx.tx(), provider_id)?;

            let (new_secret_enc, secret_changed, token_auth_method_changed) =
                compute_secret_change(
                    db_for_tx.key(),
                    &current.client_secret_enc,
                    configured_secret_plain.as_ref().map(|s| s.as_str()),
                )?;

            let mut changed: std::collections::BTreeSet<&'static str> =
                std::collections::BTreeSet::new();
            if secret_changed {
                changed.insert("client_secret");
            }
            if token_auth_method_changed {
                changed.insert("token_auth_method");
            }
            // Each stored field decoded on its own (`changed_fields`), so a
            // row 0051 copied, with only `id_token_algs` unrecorded, records
            // only that field in the hash-chained event.
            changed.extend(crate::federation_policy::changed_fields(
                &current, &proposed,
            ));

            if changed.is_empty() {
                return Err(StoreError::NoChange);
            }

            let old_config_version = current.config_version;
            let old_activation_generation = current.activation_generation;
            let new_config_version = old_config_version
                .checked_add(1)
                .ok_or_else(|| StoreError::Integrity("config_version overflow".into()))?;
            let new_activation_generation = old_activation_generation
                .checked_add(1)
                .ok_or_else(|| StoreError::Integrity("activation_generation overflow".into()))?;

            let affected = crate::repos::federation_provider::replace_policy_within_tx(
                tx.tx(),
                provider_id,
                proposed.issuer(),
                proposed.client_id(),
                new_secret_enc.as_deref(),
                &proposed.scopes_canonical(),
                proposed.provision_mode(),
                &allowed_origins_storage,
                &proposed.id_token_algs_canonical(),
                old_config_version,
                new_config_version,
                old_activation_generation,
                new_activation_generation,
                now,
            )?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }

            let invalidated = invalidate_provider_flows_within_tx(tx.tx(), provider_id, now)?;
            let changed_fields: Vec<&'static str> = changed.into_iter().collect();

            Ok((
                changed_fields.clone(),
                C23Event::Updated {
                    provider_id,
                    old_config_version,
                    new_config_version,
                    old_activation_generation,
                    new_activation_generation,
                    changed_fields,
                    invalidated,
                },
            ))
        })
        .await;

    match result {
        Ok(audited) => Ok(Some(audited)),
        Err(StoreError::NoChange) => Ok(None),
        Err(e) => Err(e),
    }
}

// ── C25 — federation provider removed from configuration ─────────────────
//
// RFC 096-B2 S2b (amendment A2). Startup provisioning: a stored provider
// whose slug no configured `[[federation_providers]]` block names,
// found still enabled, is disabled the same way C17's own disable (S4)
// will be: generation checked-incremented, evidence cleared, pending
// flows invalidated through §B, `enabled = 0`. Links are kept -- nothing
// is deleted implicitly. A provider already disabled when its block
// disappears commits nothing and writes no event (RFC 096 `:449-452`:
// "a generation must never be burned for nothing").

static C25_REMOVED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderRemovedFromConfiguration,
    name: "federation.provider.removed_from_configuration",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[
        AttributeSpec {
            name: "old_activation_generation",
            description: "activation_generation before the disable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "new_activation_generation",
            description: "activation_generation after the disable",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_login_attempts",
            description: "count of pending/exchanging login attempts invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_mfa_pending",
            description: "count of pending federated-MFA continuations invalidated",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "invalidated_ceremonies",
            description: "count of bound WebAuthn ceremonies deleted",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// C25 — startup provisioning disables a federation provider whose
    /// `[[federation_providers]]` block was removed from config.
    command C25 = "C25" {
        system_principal: permitted;
        enum C25Event {
            Removed {
                provider_id: FederationProviderId,
                old_activation_generation: i64,
                new_activation_generation: i64,
                invalidated: InvalidatedFlowCounts,
            } => &C25_REMOVED,
        }
    }
}

impl SealedCommandEvent<C25> for C25Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Removed { provider_id, .. } = self;
        Some(AuditTarget(provider_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::Removed {
            old_activation_generation,
            new_activation_generation,
            invalidated,
            ..
        } = self;
        AuditAttributes::builder()
            .attribute(
                "old_activation_generation",
                old_activation_generation.to_string(),
            )
            .attribute(
                "new_activation_generation",
                new_activation_generation.to_string(),
            )
            .attribute(
                "invalidated_login_attempts",
                invalidated.login_attempts.to_string(),
            )
            .attribute(
                "invalidated_mfa_pending",
                invalidated.mfa_pending.to_string(),
            )
            .attribute("invalidated_ceremonies", invalidated.ceremonies.to_string())
            .build()
    }
}

/// Run C25 (disable a federation provider removed from configuration)
/// through the Class-A runner, or do nothing if the provider is already
/// disabled -- caught the same `StoreError::NoChange` way C23's own
/// early exit is, for the same reason: a generation must never be
/// burned for nothing.
pub async fn remove_federation_provider_from_configuration(
    db: &crate::Database,
    provider_id: FederationProviderId,
    now: DateTime<Utc>,
) -> StoreResult<Option<crate::registry::Audited<()>>> {
    let context = AuthorizedCommandContext::<C25>::for_system_actor(None);
    let result = db
        .class_a(context, move |tx: &mut ClassATx<'_, C25>| {
            let current = crate::repos::federation_provider::get_within_tx(tx.tx(), provider_id)?;
            if !current.enabled {
                return Err(StoreError::NoChange);
            }
            let old_activation_generation = current.activation_generation;
            let new_activation_generation = old_activation_generation
                .checked_add(1)
                .ok_or_else(|| StoreError::Integrity("activation_generation overflow".into()))?;

            let affected = crate::repos::federation_provider::disable_removed_within_tx(
                tx.tx(),
                provider_id,
                old_activation_generation,
                new_activation_generation,
                now,
            )?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }

            let invalidated = invalidate_provider_flows_within_tx(tx.tx(), provider_id, now)?;

            Ok((
                (),
                C25Event::Removed {
                    provider_id,
                    old_activation_generation,
                    new_activation_generation,
                    invalidated,
                },
            ))
        })
        .await;

    match result {
        Ok(audited) => Ok(Some(audited)),
        Err(StoreError::NoChange) => Ok(None),
        Err(e) => Err(e),
    }
}

// ── C26 — federation provider display-name update ────────────────────────
//
// RFC 096-B2 S2b Part D. `display_name` is not trust policy (RFC 096
// `:434`) -- a config edit to it updates the stored row without
// disabling, checked-incrementing nothing, invalidating nothing. No
// values in the event, the same rule row 7 of C23's own clause table
// states for its event.

static C26_DISPLAY_NAME_CHANGED: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::FederationProviderDisplayNameChanged,
    name: "federation.provider.display_name_changed",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[],
};

crate::declare_write_command! {
    /// C26 — startup provisioning updates a federation provider's
    /// display label without disabling it.
    command C26 = "C26" {
        system_principal: permitted;
        enum C26Event {
            Changed {
                provider_id: FederationProviderId,
            } => &C26_DISPLAY_NAME_CHANGED,
        }
    }
}

impl SealedCommandEvent<C26> for C26Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::Changed { provider_id } = self;
        Some(AuditTarget(provider_id.to_string()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        AuditAttributes::builder().build()
    }
}

/// Run C26 (update a federation provider's display label) through the
/// Class-A runner.
pub async fn update_federation_provider_display_name(
    db: &crate::Database,
    provider_id: FederationProviderId,
    display_name: String,
    now: DateTime<Utc>,
) -> StoreResult<crate::registry::Audited<()>> {
    let context = AuthorizedCommandContext::<C26>::for_system_actor(None);
    db.class_a(context, move |tx: &mut ClassATx<'_, C26>| {
        crate::repos::federation_provider::update_display_name_within_tx(
            tx.tx(),
            provider_id,
            &display_name,
            now,
        )?;
        Ok(((), C26Event::Changed { provider_id }))
    })
    .await
}

// ── C27 — an app's empty scope list made explicit (RFC 152 D9, Q6a) ──────
//
// Migration 0056's own Rust step (`migration_0056_before_sql`, below),
// run before the migration's SQL rebuilds `clients` with the `CHECK` that
// refuses an empty list from then on. Each app whose `allowed_scopes`
// trims to empty is given `openid`, then every other scope `scope_
// definition` defines, by name.

static C27_MADE_EXPLICIT: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::ClientScopeListMadeExplicit,
    name: "client.scope_list.made_explicit",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "scopes",
        description: "the explicit scope list this app was given, space-separated",
        required: true,
        required_when: None,
    }],
};

crate::declare_write_command! {
    /// C27 — migration 0056's Rust step gives an app whose
    /// `allowed_scopes` trimmed to empty an explicit list.
    command C27 = "C27" {
        system_principal: permitted;
        enum C27Event {
            MadeExplicit {
                // A bare `TEXT PRIMARY KEY`, not a parsed `ClientId`: a
                // migration's own fixtures (this crate's own RFC 142
                // corpus among them) are free to give `clients.id` any
                // string, and the SQL this step runs needs nothing more
                // than that string back.
                client_id: String,
                scopes: String,
            } => &C27_MADE_EXPLICIT,
        }
    }
}

impl SealedCommandEvent<C27> for C27Event {
    fn target(&self) -> Option<AuditTarget> {
        let Self::MadeExplicit { client_id, .. } = self;
        Some(AuditTarget(client_id.clone()))
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::MadeExplicit { scopes, .. } = self;
        AuditAttributes::builder()
            .attribute("scopes", scopes.clone())
            .build()
    }
}

/// Run C27 on the migration's own transaction (`migrations::
/// apply_migration` opens it; this never opens one of its own — there is
/// no `Database` yet for `Database::class_a` to use).
fn explicit_scope_list_at_migration(
    tx: &crate::sql::Transaction<'_>,
    client_id: String,
    scopes: String,
) -> StoreResult<()> {
    let context = AuthorizedCommandContext::<C27>::for_system_actor(None);
    crate::registry::run_sealed_command_in_tx(tx, &context, move |tx: &mut ClassATx<'_, C27>| {
        let n = tx.tx().execute(
            "UPDATE clients SET allowed_scopes = ?1 WHERE id = ?2",
            crate::sql::params![scopes, client_id],
        )?;
        if n != 1 {
            return Err(StoreError::Integrity(format!(
                "migration 0056: expected exactly one client at id {client_id:?}, affected {n}"
            )));
        }
        Ok(((), C27Event::MadeExplicit { client_id, scopes }))
    })
    .map(crate::registry::Audited::into_inner)
}

// ── T10 — tokens with no sign-in time ended at upgrade (RFC 152 D2, Q6a) ─
//
// Migration 0056's own Rust step. **Named `T10`, not the `T05` this
// stage's own dispatch first asked for**: `T05` already names `T04`'s
// sibling `TokenRevoke` (RFC 7009's `/oauth2/revoke`,
// `contracts/write-commands.toml`'s own row), measured before building
// this, not assumed from the dispatch. `T10` is the next free id.
//
// RFC 152 Q6a's dispatch settles this stage's rows with no knowable
// sign-in time (every row from before this migration): every refresh
// token is revoked, and every authorization code, used or not, is deleted
// outright. A code is valid for 60 seconds (`AUTH_CODE_LIFETIME_SECS`), so
// deleting the unused ones costs at most a sign-in that was in progress
// during the upgrade, which the user starts again.

static T10_ENDED_AT_UPGRADE: EventDescriptor = EventDescriptor {
    kind: AuditEventKind::AuthTokensEndedAtUpgrade,
    name: "auth.tokens.ended_at_upgrade",
    class: AuditClass::Atomic,
    actor: ActorRequirement::None,
    target: TargetRequirement::None,
    attributes: &[
        AttributeSpec {
            name: "refresh_tokens_revoked",
            description: "refresh tokens revoked for having no recorded sign-in time",
            required: true,
            required_when: None,
        },
        AttributeSpec {
            name: "codes_deleted",
            description: "authorization codes deleted, used or not, for the same reason",
            required: true,
            required_when: None,
        },
    ],
};

crate::declare_write_command! {
    /// T10 — migration 0056's Rust step ends every refresh token and
    /// authorization code that predates a stored sign-in time.
    command T10 = "T10" {
        system_principal: permitted;
        enum T10Event {
            EndedAtUpgrade {
                refresh_tokens_revoked: usize,
                codes_deleted: usize,
            } => &T10_ENDED_AT_UPGRADE,
        }
    }
}

impl SealedCommandEvent<T10> for T10Event {
    fn target(&self) -> Option<AuditTarget> {
        None
    }

    fn result(&self) -> AuditResult {
        AuditResult::Ok
    }

    fn attributes(&self) -> Result<AuditAttributes, AuditBuildError> {
        let Self::EndedAtUpgrade {
            refresh_tokens_revoked,
            codes_deleted,
        } = self;
        AuditAttributes::builder()
            .attribute("refresh_tokens_revoked", refresh_tokens_revoked.to_string())
            .attribute("codes_deleted", codes_deleted.to_string())
            .build()
    }
}

/// Run T10 on the migration's own transaction, for the same reason
/// [`explicit_scope_list_at_migration`] does. Writes no record at all
/// when there is nothing to report (`StoreError::NoChange`, the same
/// non-committing-guarded-result shape C25's own early exit uses) — a
/// database that reaches `0056` with no refresh token and no code
/// outstanding (every fresh database, and this crate's own migration
/// corpus) must not gain an audit row for ending nothing.
fn end_tokens_without_a_sign_in_time_at_migration(
    tx: &crate::sql::Transaction<'_>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let context = AuthorizedCommandContext::<T10>::for_system_actor(None);
    let result = crate::registry::run_sealed_command_in_tx(
        tx,
        &context,
        move |tx: &mut ClassATx<'_, T10>| {
            let refresh_tokens_revoked = tx.tx().execute(
                "UPDATE refresh_tokens SET revoked_at = ?1 WHERE revoked_at IS NULL",
                crate::sql::params![now],
            )?;
            let codes_deleted = tx.tx().execute("DELETE FROM auth_codes", [])?;
            if refresh_tokens_revoked == 0 && codes_deleted == 0 {
                return Err(StoreError::NoChange);
            }
            Ok((
                (),
                T10Event::EndedAtUpgrade {
                    refresh_tokens_revoked,
                    codes_deleted,
                },
            ))
        },
    );
    match result {
        Ok(_) | Err(StoreError::NoChange) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Migration `0056`'s Rust step (RFC 152 D2/D9, Q6a): run inside the
/// migration's own transaction, **before** its SQL (`migrations::
/// apply_migration`). C27 first, for each client whose `allowed_scopes`
/// trims to empty; then T10, once, for every refresh token and
/// authorization code the migration is about to make unreadable by
/// adding a column neither ever received a value for. Both write their
/// audit records through this file's own sealed commands, never by
/// calling `repos::audit::append_within_tx` directly, per the dispatch's
/// own rule for this step.
pub(crate) fn migration_0056_before_sql(tx: &crate::sql::Transaction<'_>) -> StoreResult<()> {
    let now = chrono::Utc::now();

    let defined_scopes: Vec<String> = {
        let mut stmt = tx.prepare("SELECT name FROM scope_definition ORDER BY name ASC")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<crate::sql::Result<Vec<_>>>()?
    };
    let explicit_list = {
        let mut scopes: Vec<String> = vec!["openid".to_string()];
        scopes.extend(defined_scopes.into_iter().filter(|s| s != "openid"));
        scopes.join(" ")
    };

    // "Empty" is the meaning `enforce_scope_policy` gave the list before
    // this migration: no whitespace-separated token at all. SQLite's own
    // `trim()` strips only spaces, so a list holding just a tab or a
    // newline would otherwise stay unconverted and, with the empty branch
    // gone, refuse every scope. So the rows are read here and judged by
    // Rust's rule, the one the old branch used.
    let empty_clients: Vec<String> = {
        let mut stmt = tx.prepare("SELECT id, allowed_scopes FROM clients")?;
        stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<crate::sql::Result<Vec<(String, String)>>>()?
            .into_iter()
            .filter(|(_, scopes)| scopes.split_whitespace().next().is_none())
            .map(|(id, _)| id)
            .collect()
    };
    for client_id in empty_clients {
        explicit_scope_list_at_migration(tx, client_id, explicit_list.clone())?;
    }

    end_tokens_without_a_sign_in_time_at_migration(tx, now)?;
    Ok(())
}

// `pub(crate)`, not plain `mod`: RFC 152 Q6a's own migration-step tests
// (`crate::tests_rfc152_q6a`, outside this module's subtree — they open a
// raw connection at a prior schema version, which no `Database`
// constructor can do) need `tests::runner::record_rollback_coverage` and
// `record_exactly_once_coverage` to register C27's and T10's evidence;
// those two commands cannot be exercised through `fresh_db()` at all,
// since the live schema's own `CHECK` forbids the empty `allowed_scopes`
// row C27 looks for.
#[cfg(test)]
pub(crate) mod tests;
