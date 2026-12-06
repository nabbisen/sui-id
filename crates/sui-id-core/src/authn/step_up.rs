//! Step-up authentication: requiring a fresh proof of a strong factor
//! before a sensitive action.
//!
//! ## What "step-up" means here
//!
//! A regular session is fine for routine reads (the dashboard, your
//! own profile, the audit log) but should not, on its own, be enough
//! to authorise a destructive or security-relevant action — change a
//! password, revoke every other session at once, delete a client,
//! force-reset another user's MFA, rotate a signing key. The
//! prevailing risk is **session theft**: someone who has stolen a
//! cookie can navigate the UI, but should not be able to immediately
//! ratchet that into permanent damage.
//!
//! Step-up auth closes that gap by requiring a fresh MFA challenge
//! shortly before the sensitive action, regardless of how the
//! session was originally established. The freshness window is
//! short — five minutes by default — so a stolen cookie is useful
//! for almost no destructive purpose.
//!
//! ## What we *don't* do here
//!
//! - **Force step-up on a federated account that has no second
//!   factor.** Stage 1 of RFC 154 (D1-D3) closed this gap for local
//!   and directory accounts: they now step up with their first
//!   factor (the password) when they have no second one. A
//!   federated account still gets a free pass here until stage 2
//!   (D4) gives it an equivalent upstream-reauthentication proof.
//! - **Per-action policy customisation.** The freshness window is
//!   one number. If you need different windows for different
//!   actions, the better answer is to require MFA for the user
//!   instead of building a fine-grained policy DSL.
//! - **Storing per-action proof tokens.** Some systems mint a
//!   short-lived "this user proved MFA at 14:07; the action
//!   submitted at 14:09 carries the proof token". We instead just
//!   compare `now - session.last_step_up_at` because the session
//!   is the action's authorisation context already, and an extra
//!   token is one more piece of state to lose.

use crate::errors::{CoreError, CoreResult};
use crate::time::SharedClock;
use crate::webauthn;
use chrono::DateTime;
use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::Database;
use sui_id_store::commands::StepUpProof;
use sui_id_store::repos::user_totp;

/// Default freshness window: a session whose last step-up
/// happened within this many seconds is treated as fresh. Long
/// enough to avoid retyping a TOTP code three times in one
/// admin-cleanup pass, short enough that a session stolen
/// hours after a previous step-up gets re-challenged.
/// 5 minutes. Defined with the gated commands in `sui-id-store`, which
/// re-check it inside their transactions (RFC 102 B4).
pub use sui_id_store::commands::STEP_UP_FRESHNESS_SECS;

/// Outcome of `policy_for_session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpDecision {
    /// The session is allowed through without a challenge — either
    /// because `last_step_up_at`/`last_step_up_method` names a proof
    /// that satisfies the account's current strength within the
    /// freshness window (RFC 154 D1/D3: a password proof counts for
    /// an account with no second factor, never one that has since
    /// gained one), or because the user is federated with no second
    /// factor (stage 1's interim; RFC 154 D4 closes this in stage 2).
    Allow,
    /// The session must complete a step-up challenge before the
    /// caller proceeds. The handler typically responds with a
    /// redirect to `/me/security/step-up?return_to=...`.
    Challenge,
}

/// Decide whether a session can perform a sensitive action right
/// now, or must first complete a step-up challenge.
///
/// The rule (RFC 154 §3.1's `step_up_rule`, re-exported from
/// `sui-id-store` so the HTTP gate and the in-transaction re-check in
/// every gated command decide this one way):
///
/// - A federated account with no second factor is allowed through
///   (the stage-1 interim; RFC 154 D4 gives it an equivalent proof in
///   stage 2).
/// - Otherwise, `last_step_up_at`/`last_step_up_method` must name a
///   method that satisfies the account's *current* strength (D3: a
///   password proof only satisfies an account with no second
///   factor, even within the window — never one that has since
///   gained one), within `freshness_secs` of now.
///
/// # Factor eligibility (RFC 089, RFC 154 D1)
///
/// TOTP codes and WebAuthn assertions satisfy step-up for any
/// account. A password additionally satisfies an account with no
/// second factor (D1) — but never one that has one (D3). **Recovery
/// codes are never eligible** — they are for account recovery, not
/// for routine step-up re-authentication — and [`verify_totp_code`]
/// refuses them (RFC 102 B3).
///
/// Three paths set `last_step_up_at`/`last_step_up_method`: the
/// step-up challenge handlers (`/me/security/step-up` POST and the
/// WebAuthn finish endpoint, method `totp`/`webauthn`/`password`);
/// the sign-in second factor (RFC 102 L02: `totp`/`webauthn` fresh, a
/// recovery code not); and, since RFC 154 D2, a password or directory
/// sign-in for an account with no second factor (L01/L03, method
/// `password`).
pub async fn policy_for_session(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    last_step_up_at: Option<DateTime<chrono::Utc>>,
    last_step_up_method: Option<&str>,
    freshness_secs: i64,
) -> CoreResult<StepUpDecision> {
    let has_second_factor = user_has_mfa(db, user_id).await?;
    let is_federated = !sui_id_store::repos::federation_link::list_for_user(db, user_id)
        .await?
        .is_empty();
    let now = clock.now();
    use sui_id_store::commands::StepUpRuleOutcome as Outcome;
    match sui_id_store::commands::step_up_rule(
        has_second_factor,
        is_federated,
        last_step_up_at,
        last_step_up_method,
        now,
        freshness_secs,
    ) {
        Outcome::Fresh(_) | Outcome::FederatedInterimNotRequired => Ok(StepUpDecision::Allow),
        Outcome::Stale => Ok(StepUpDecision::Challenge),
    }
}

/// Whether the user has any MFA factor enrolled (TOTP enabled
/// *or* at least one WebAuthn credential).
pub async fn user_has_mfa(db: &Database, user_id: UserId) -> CoreResult<bool> {
    let totp = user_totp::get(db, user_id)
        .await?
        .map(|r| r.enabled)
        .unwrap_or(false);
    if totp {
        return Ok(true);
    }
    let has_passkey = webauthn::has_credentials(db, user_id).await?;
    Ok(has_passkey)
}

/// Verify a TOTP code entered into a step-up form by an already-signed-in
/// user.
///
/// Unlike [`crate::mfa::verify_pending`], this does **not** create
/// a new session — the user already has one. On success it updates
/// `last_step_up_at` on the supplied session and returns
/// `Ok(())`. On failure it returns `Err(CoreError::InvalidCredentials)`
/// without revealing whether the code was wrong, expired, or never
/// configured: a step-up form should look the same to a user with
/// a typo as to an attacker probing whether MFA is enabled.
///
/// Recovery codes are **not** accepted (RFC 089; RFC 102 B3). Anything
/// that does not parse as a TOTP code is `InvalidCredentials`, and no
/// recovery code is looked at or consumed.
///
/// Error contract, which the handler relies on for RFC 102 A9:
/// `InvalidCredentials` means a wrong factor and is counted (L06); any
/// other error is a storage or internal failure and is not.
pub async fn verify_totp_code(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    session_id: SessionId,
    code_input: &str,
    gate: &str,
) -> CoreResult<()> {
    use crate::totp;
    use zeroize::Zeroize;

    let totp_row = user_totp::get(db, user_id)
        .await?
        .ok_or(CoreError::InvalidCredentials)?;
    if !totp_row.enabled {
        return Err(CoreError::InvalidCredentials);
    }

    let trimmed = code_input.trim();
    let step = if let Ok(digits) = trimmed.parse::<u32>() {
        let mut secret = user_totp::decrypt_secret(db, &totp_row).await?;
        let now = clock.now().timestamp();
        let result = totp::verify(&secret, now, digits, totp_row.last_used_step).await;
        secret.zeroize();
        result
    } else {
        // Not a TOTP code. Recovery codes are refused for step-up.
        None
    };
    let Some(step) = step else {
        return Err(CoreError::InvalidCredentials);
    };

    complete(
        db,
        clock,
        user_id,
        session_id,
        StepUpProof::Totp { step },
        gate,
    )
    .await
}

/// RFC 102 L05: commit a verified step-up. A guard that loses (the session
/// revoked or expired meanwhile, the TOTP step already used, the ceremony
/// already consumed) is `Unauthenticated`; any failure here is not a wrong
/// factor, so the caller must not run L06 for it (A9).
async fn complete(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    session_id: SessionId,
    proof: StepUpProof,
    gate: &str,
) -> CoreResult<()> {
    sui_id_store::commands::complete_step_up(
        db,
        user_id,
        session_id,
        proof,
        gate.to_owned(),
        clock.now(),
    )
    .await
    .map_err(|e| match e {
        sui_id_store::StoreError::NotFound => CoreError::Unauthenticated,
        other => other.into(),
    })?;
    Ok(())
}

/// Commit a step-up challenge satisfied by the account's first factor
/// (RFC 154 D1): the password has already been verified by the caller
/// (`first_factor_proof_decision`, which also runs L06 on a wrong one),
/// so this only records the proof — no credential check here, unlike
/// [`verify_totp_code`]/[`finish_webauthn`], which verify and commit in
/// one call because their credential check *is* their job.
pub async fn complete_password_step_up(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    session_id: SessionId,
    gate: &str,
) -> CoreResult<()> {
    complete(db, clock, user_id, session_id, StepUpProof::Password, gate).await
}

// ---------- WebAuthn-driven step-up ----------
//
// The TOTP path above covers users with an
// authenticator app. Users whose only second factor is a passkey
// also need a way to satisfy a step-up gate. The webauthn-rs
// assertion flow is already split into pure start / finish halves
// (see `webauthn::start_authentication` / `finish_authentication`),
// so the step-up versions are thin wrappers: same low-level
// ceremony, different bookkeeping. The ceremony-state row is tagged
// with `WebauthnPendingKind::StepUp` so a pending login-MFA row
// can never satisfy a step-up gate (and vice versa) even if a
// pending_id ever leaked across contexts.
//
// The handler-side flow is:
//
//   1. POST /me/security/step-up/webauthn/start
//      → step_up::start_webauthn(...).await → returns (challenge_json, pending_id)
//      → handler streams challenge_json to JS, sets pending_id in
//        a short-lived cookie
//   2. JS calls navigator.credentials.get(...) and POSTs the
//      assertion back to
//      POST /me/security/step-up/webauthn/finish
//      → step_up::finish_webauthn(...).await → on success, last_step_up_at
//        is set
//      → handler clears the pending_id cookie and 303s back to
//        return_to

/// Output of [`start_webauthn`].
pub struct WebauthnStepUpStart {
    /// JSON the browser hands to navigator.credentials.get().
    pub challenge_json: String,
    /// Opaque id of the pending row that holds the auth state.
    /// The handler stuffs this into a short-lived cookie.
    pub pending_id: sui_id_shared::ids::WebauthnPendingId,
}

/// Begin a WebAuthn step-up ceremony for an already-signed-in user.
///
/// Wraps [`crate::webauthn::start_authentication`] with the
/// step-up-specific bookkeeping: the resulting pending row is tagged
/// `kind = StepUp`. The user must already have at least one
/// passkey enrolled; an empty credential list returns
/// `BadRequest` with the same message the login flow uses.
pub async fn start_webauthn(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    user_id: UserId,
) -> CoreResult<WebauthnStepUpStart> {
    use crate::webauthn;
    use sui_id_store::models::WebauthnPendingKind;

    // The ceremony row is created as `StepUp` directly (RFC 102 B-F5).
    let started =
        webauthn::start_authentication(db, clock, issuer_url, user_id, WebauthnPendingKind::StepUp)
            .await?;

    Ok(WebauthnStepUpStart {
        challenge_json: started.challenge_json,
        pending_id: started.pending_id,
    })
}

/// Finish a WebAuthn step-up ceremony.
///
/// [`crate::webauthn::finish_authentication`] verifies the assertion against
/// a ceremony that must be of kind `StepUp` (a sign-in ceremony can never
/// satisfy a step-up gate, RFC 102 B-F5) and this user's. On success L05
/// consumes the ceremony and commits the freshness with its event.
///
/// Failures collapse to `InvalidCredentials` for the same
/// information-hiding reason the TOTP path does — a step-up form
/// must look the same to a typo as to an attacker probing. A storage or
/// internal failure, or a failed L05, is not a wrong factor and is returned
/// as itself (A9).
#[allow(clippy::too_many_arguments)]
pub async fn finish_webauthn(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    user_id: UserId,
    session_id: SessionId,
    pending_id: sui_id_shared::ids::WebauthnPendingId,
    credential_json: &str,
    gate: &str,
) -> CoreResult<()> {
    use crate::webauthn;
    use sui_id_store::models::WebauthnPendingKind;
    use webauthn_rs::prelude::PublicKeyCredential;

    let credential: PublicKeyCredential =
        serde_json::from_str(credential_json).map_err(|_| CoreError::InvalidCredentials)?;

    match webauthn::finish_authentication(
        db,
        clock,
        issuer_url,
        pending_id,
        user_id,
        WebauthnPendingKind::StepUp,
        &credential,
    )
    .await
    {
        Ok(()) => {
            complete(
                db,
                clock,
                user_id,
                session_id,
                StepUpProof::Webauthn { pending_id },
                gate,
            )
            .await
        }
        // A storage or internal failure is not a wrong factor and must not
        // be counted as one (RFC 102 A9); everything else — a failed
        // assertion, an expired, foreign or wrong-kind ceremony — is.
        Err(e @ (CoreError::Store(_) | CoreError::Internal)) => Err(e),
        Err(_) => Err(CoreError::InvalidCredentials),
    }
}

// ---------- step-up failure accounting (RFC 102 L06) ----------

pub use sui_id_store::commands::{STEP_UP_FAILURE_REVOCATION_THRESHOLD, StepUpFailureOutcome};

/// Count one failed step-up re-authentication on `session_id`, revoking
/// the session at [`STEP_UP_FAILURE_REVOCATION_THRESHOLD`]. Call it only
/// for a wrong factor or password (`InvalidCredentials`), never for a
/// storage failure on the success path (RFC 102 A9).
pub async fn record_step_up_failure(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    session_id: SessionId,
) -> CoreResult<StepUpFailureOutcome> {
    let audited =
        sui_id_store::commands::record_step_up_failure(db, user_id, session_id, clock.now())
            .await?;
    Ok(audited.into_inner())
}

// ---------- adding a factor (RFC 102 B7) ----------

/// How a user with **no** second factor proves themselves before adding
/// their first one (RFC 102 B7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstFactorProof {
    /// A local account: the current password, re-entered.
    LocalPassword,
    /// An account from a directory user source: the directory password,
    /// verified by re-binding.
    DirectoryPassword,
    /// A federated account. Upstream re-authentication (`prompt=login`,
    /// `max_age=0`) exists since RFC 152 Q6b, but whether a federated
    /// user may enrol a first factor through it is a separate decision,
    /// not yet made — enrolment stays refused here until it is.
    Unavailable,
}

/// Decide which [`FirstFactorProof`] applies to `user_id`. A user with a
/// federation link is federated, **whatever `source` says** — which is why
/// this reads the link first. RFC 096-B1 stage 7's F04 stores a provisioned
/// federated user with `source = local` (the legacy path it replaced used
/// `ldap`, borrowing the directory-shadow writer), so `source` has named two
/// different things for the same kind of user and is not the thing to key on.
pub async fn first_factor_proof(db: &Database, user_id: UserId) -> CoreResult<FirstFactorProof> {
    use sui_id_store::models::UserSource;
    use sui_id_store::repos::{federation_link, users};
    if !federation_link::list_for_user(db, user_id)
        .await?
        .is_empty()
    {
        return Ok(FirstFactorProof::Unavailable);
    }
    let user = users::get(db, user_id).await?;
    Ok(match user.source {
        UserSource::Local => FirstFactorProof::LocalPassword,
        UserSource::Ldap => FirstFactorProof::DirectoryPassword,
    })
}

/// Check a local user's current password for B7. `Ok(false)` for a wrong
/// password or a user without a local credential.
pub async fn verify_current_password(
    db: &Database,
    user_id: UserId,
    password: &str,
) -> CoreResult<bool> {
    use sui_id_store::repos::credentials;
    let cred = match credentials::get(db, user_id).await {
        Ok(c) => c,
        Err(sui_id_store::StoreError::NotFound) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    Ok(
        crate::password::verify_password(password, &cred.password_hash)
            .await
            .is_ok(),
    )
}

#[cfg(test)]
#[path = "step_up/tests.rs"]
mod tests;
