//! Structured security events: the password-reset flow's log-and-audit path.
//!
//! [`emit`] writes a structured `tracing` line and a best-effort `audit_log`
//! row for a typed [`SecurityEvent`]. Its users are the five
//! `auth.password.reset_*` events emitted by `account/forgot_password.rs`
//! and the three `auth.email.verification_*` Class-B events emitted by
//! `account/email_verification.rs` (RFC 101 R3; the fourth, `auth.email.
//! verified`, is Class-A — U42, `sui-id-store/src/commands.rs`). Every other
//! audit event is written directly, and privileged mutations belong to RFC
//! 094's transactional write commands (`sui-id-store/src/commands.rs`),
//! which commit the audit row together with the mutation.

use crate::time::SharedClock;
use sui_id_shared::ids::{EmailChangeRequestId, EmailVerificationTokenId, UserId};
use sui_id_store::Database;
use sui_id_store::repos::audit;

/// Outcome flag — kept narrow on purpose so SIEM queries can pivot
/// reliably.
#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Ok,
    /// RFC 104 D2/D4: sui-id did not allow it (a throttle, a refusal).
    /// Distinct from `Failure`, which is sui-id trying and being unable
    /// to (a mail send).
    Denied,
    Failure,
    Skipped,
    /// Used by introspection: the token is recognised and currently active.
    Active,
    /// Used by introspection: the token is unknown, expired, or not
    /// for this client.
    Inactive,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Failure => "failure",
            Self::Skipped => "skipped",
            Self::Active => "active",
            Self::Inactive => "inactive",
        }
    }
}

/// Typed security event. Construct one of these and pass it to
/// [`emit`]; the function writes the structured log line and the
/// audit-log row in one go.
///
/// Each variant carries the fields specific to that event. Fields
/// shared across all variants — `actor`, `client_ip` — are not on the
/// variant; they go in [`Context`] which the caller wraps around the
/// event.
#[derive(Debug, Clone)]
pub enum SecurityEvent {
    /// `POST /forgot-password` was received and processed. Emitted
    /// regardless of whether an account was matched (user-enumeration
    /// neutral); the `note` field carries the internal disposition
    /// (matched=true / matched=false / etc).
    PasswordResetRequested {
        /// `Some(uid)` when the email matched a user; `None` for
        /// non-matches (so an attacker probing the endpoint cannot
        /// derive matched-vs-unmatched from the actor column).
        user_id: Option<UserId>,
    },
    /// A reset request landed on a user that already has the
    /// configured ceiling of outstanding tokens. We silently
    /// stop issuing new ones; this event records that.
    PasswordResetThrottled { user_id: UserId, outstanding: i64 },
    /// The reset-link mail dispatched successfully (SMTP relay
    /// accepted it). Subsequent delivery is the relay's problem.
    PasswordResetEmailSent { user_id: UserId },
    /// The reset-link mail could not be dispatched (SMTP
    /// connect / auth / send failed, or SMTP is unconfigured).
    /// `reason` carries a short tag so the audit log distinguishes
    /// `reason=smtp_unconfigured` from `reason=connect_refused`.
    PasswordResetEmailFailed { user_id: UserId, reason: String },
    /// User redeemed a reset token and a new password is in place.
    PasswordResetCompleted { user_id: UserId },
    /// `POST /me/security/email/verification` succeeded (RFC 101 R3): a
    /// token was issued. Shares its event name with
    /// [`Self::EmailVerificationRefused`] — `result` (Ok vs. Failure)
    /// distinguishes them, as it always has.
    EmailVerificationIssued {
        user_id: UserId,
        token_id: EmailVerificationTokenId,
    },
    /// `POST /me/security/email/verification` was refused (RFC 101 R3).
    /// Review fix round 1 (E6): a typed `reason`, not a free-text
    /// `Option<String>` paired with an `Option<token_id>` — the old
    /// shape admitted `(None, None)` (RFC 058 requires a note) and
    /// `(Some, Some)` (meaningless), and the reason was matched by
    /// `starts_with("outstanding=")` rather than its own type.
    EmailVerificationRefused {
        user_id: UserId,
        reason: EmailVerificationRefusalReason,
    },
    /// The verification-link mail dispatched successfully.
    EmailVerificationEmailSent {
        user_id: UserId,
        token_id: EmailVerificationTokenId,
    },
    /// The verification-link mail could not be dispatched.
    EmailVerificationEmailFailed {
        user_id: UserId,
        token_id: EmailVerificationTokenId,
    },
    /// The confirmation mail, to an email change's *new* address,
    /// dispatched successfully (RFC 101 series 2, dispatch §3.3/§3.6).
    /// `request_id` is `None` in the enumeration-safe "address already
    /// in use" branch — no row was ever written, the same shape `U11`'s
    /// own event uses for the same case.
    EmailChangeEmailSent {
        user_id: UserId,
        request_id: Option<EmailChangeRequestId>,
    },
    /// The confirmation mail to the new address could not be
    /// dispatched. The caller cancels the request as a result (R3's E2
    /// precedent: no one holds a link whose confirmation mail never
    /// arrived, so it must not count against the outstanding-request
    /// ceiling). Always `Some` — the in-use branch never reaches this
    /// variant (dispatch: a failed send there is still `Sent`, since
    /// the page must not vary).
    EmailChangeEmailFailed {
        user_id: UserId,
        request_id: EmailChangeRequestId,
    },
    /// A notice to the *previous* address dispatched successfully.
    /// Reused for both notices the dispatch describes (§3.3, when the
    /// change is requested; §3.4, when it is confirmed) — same event
    /// name either time, distinguished only by when it fires. Never
    /// carries the old or new address, only the request's id (RFC 101
    /// `:223`: "Never an address").
    EmailChangeNoticeSent {
        user_id: UserId,
        request_id: EmailChangeRequestId,
    },
    /// A notice to the previous address could not be dispatched.
    EmailChangeNoticeFailed {
        user_id: UserId,
        request_id: EmailChangeRequestId,
    },
    /// RFC 104 fix round 2, item 3: test-only. No production code
    /// constructs this -- it exists so a test can give [`emit`]'s own
    /// `recorded_outcome_value_by_name` call a wrong value through
    /// `emit`'s real path (every real variant's `outcome()` already
    /// matches its registry declaration, so none can demonstrate the
    /// override by itself). Shares `auth.password.reset_completed`'s
    /// name (`AlwaysDone`, declared `ok`) but claims `Denied`.
    #[cfg(test)]
    TestAlwaysDoneClaimingDenied { user_id: UserId },
}

/// Why `POST /me/security/email/verification` was refused (RFC 101 R3,
/// review fix round 1 E6). Each variant has exactly one note — there is
/// no state for which [`SecurityEvent::note`] has nothing to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailVerificationRefusalReason {
    /// The account is a directory (LDAP) user.
    Directory,
    /// The account has no email address on record.
    NoAddress,
    /// The address is already verified.
    AlreadyVerified,
    /// SMTP is unconfigured or disabled.
    SmtpOff,
    /// The user already has the maximum number of outstanding links.
    Outstanding(i64),
}

impl EmailVerificationRefusalReason {
    fn note(self) -> String {
        match self {
            Self::Directory => "reason=directory".to_string(),
            Self::NoAddress => "reason=no_address".to_string(),
            Self::AlreadyVerified => "reason=already_verified".to_string(),
            Self::SmtpOff => "reason=smtp_unconfigured".to_string(),
            Self::Outstanding(n) => format!("outstanding={n}"),
        }
    }
}

impl SecurityEvent {
    /// Stable event name. Operators set up SIEM queries and audit-log
    /// alerts against these strings — do not rename one without
    /// running a deprecation cycle.
    pub fn name(&self) -> &'static str {
        match self {
            Self::PasswordResetRequested { .. } => "auth.password.reset_requested",
            Self::PasswordResetThrottled { .. } => "auth.password.reset_throttled",
            Self::PasswordResetEmailSent { .. } => "auth.password.reset_email_sent",
            Self::PasswordResetEmailFailed { .. } => "auth.password.reset_email_failed",
            Self::PasswordResetCompleted { .. } => "auth.password.reset_completed",
            Self::EmailVerificationIssued { .. } => "auth.email.verification_requested",
            Self::EmailVerificationRefused { .. } => "auth.email.verification_requested",
            Self::EmailVerificationEmailSent { .. } => "auth.email.verification_email_sent",
            Self::EmailVerificationEmailFailed { .. } => "auth.email.verification_email_failed",
            Self::EmailChangeEmailSent { .. } => "auth.email.change_email_sent",
            Self::EmailChangeEmailFailed { .. } => "auth.email.change_email_failed",
            Self::EmailChangeNoticeSent { .. } => "auth.email.change_notice_sent",
            Self::EmailChangeNoticeFailed { .. } => "auth.email.change_notice_failed",
            #[cfg(test)]
            Self::TestAlwaysDoneClaimingDenied { .. } => "auth.password.reset_completed",
        }
    }

    /// Whom the action targets, if anyone. Used as the audit-log
    /// `target` column.
    fn target(&self) -> Option<String> {
        match self {
            Self::PasswordResetRequested { user_id } => user_id.map(|u| u.to_string()),
            Self::PasswordResetThrottled { user_id, .. }
            | Self::PasswordResetEmailSent { user_id }
            | Self::PasswordResetEmailFailed { user_id, .. }
            | Self::PasswordResetCompleted { user_id } => Some(user_id.to_string()),
            Self::EmailVerificationIssued { user_id, .. }
            | Self::EmailVerificationRefused { user_id, .. }
            | Self::EmailVerificationEmailSent { user_id, .. }
            | Self::EmailVerificationEmailFailed { user_id, .. }
            | Self::EmailChangeEmailSent { user_id, .. }
            | Self::EmailChangeEmailFailed { user_id, .. }
            | Self::EmailChangeNoticeSent { user_id, .. }
            | Self::EmailChangeNoticeFailed { user_id, .. } => Some(user_id.to_string()),
            #[cfg(test)]
            Self::TestAlwaysDoneClaimingDenied { user_id } => Some(user_id.to_string()),
        }
    }

    /// RFC 104 D2/D4: each variant is one event name, and every one of
    /// these event names is declared `Always*` in `sui_id_store::
    /// registry::meaning_of` except `auth.email.verification_requested`
    /// (`DoneOrRefused`), where the variant itself — `Issued` vs.
    /// `Refused` — is the only remaining choice. A throttle or a refusal
    /// is sui-id not allowing something, not sui-id trying and failing:
    /// `Denied`, not `Failure`, for `PasswordResetThrottled` and
    /// `EmailVerificationRefused`.
    fn outcome(&self) -> Outcome {
        match self {
            Self::PasswordResetRequested { .. }
            | Self::PasswordResetEmailSent { .. }
            | Self::PasswordResetCompleted { .. } => Outcome::Ok,
            Self::PasswordResetThrottled { .. } => Outcome::Denied,
            Self::PasswordResetEmailFailed { .. } => Outcome::Failure,
            Self::EmailVerificationIssued { .. } => Outcome::Ok,
            Self::EmailVerificationRefused { .. } => Outcome::Denied,
            Self::EmailVerificationEmailSent { .. } => Outcome::Ok,
            Self::EmailVerificationEmailFailed { .. } => Outcome::Failure,
            Self::EmailChangeEmailSent { .. } | Self::EmailChangeNoticeSent { .. } => Outcome::Ok,
            Self::EmailChangeEmailFailed { .. } | Self::EmailChangeNoticeFailed { .. } => {
                Outcome::Failure
            }
            #[cfg(test)]
            Self::TestAlwaysDoneClaimingDenied { .. } => Outcome::Denied,
        }
    }

    /// A short note describing the event, suitable for the audit log
    /// `note` column. Free text is fine here because operators read
    /// it; SIEM queries should pivot on the event `name` instead.
    fn note(&self) -> Option<String> {
        match self {
            Self::PasswordResetRequested { user_id } => {
                Some(format!("matched={}", user_id.is_some()))
            }
            Self::PasswordResetThrottled { outstanding, .. } => {
                Some(format!("outstanding={outstanding}"))
            }
            Self::PasswordResetEmailFailed { reason, .. } => Some(format!("reason={reason}")),
            Self::EmailVerificationIssued { token_id, .. } => Some(format!("token_id={token_id}")),
            Self::EmailVerificationRefused { reason, .. } => Some(reason.note()),
            Self::EmailVerificationEmailSent { token_id, .. }
            | Self::EmailVerificationEmailFailed { token_id, .. } => {
                Some(format!("token_id={token_id}"))
            }
            Self::EmailChangeEmailSent { request_id, .. } => match request_id {
                Some(id) => Some(format!("request_id={id}")),
                None => Some("outcome=address_in_use".to_string()),
            },
            Self::EmailChangeEmailFailed { request_id, .. } => {
                Some(format!("request_id={request_id}"))
            }
            Self::EmailChangeNoticeSent { request_id, .. }
            | Self::EmailChangeNoticeFailed { request_id, .. } => {
                Some(format!("request_id={request_id}"))
            }
            _ => None,
        }
    }
}

/// Per-request context. The HTTP layer fills this in once at the
/// start of a request; handler code passes it (along with the event)
/// to [`emit`]. Cloneable on purpose so a handler can keep one
/// `Context` and emit several events from it.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// Whoever performed the action, if known. For unauthenticated
    /// flows (e.g. failed login attempts), this is None.
    pub actor: Option<UserId>,
    /// Best-effort client IP, post-`trusted_proxies` resolution.
    pub client_ip: Option<String>,
}

impl Context {
    pub fn anonymous() -> Self {
        Self::default()
    }
    pub fn with_actor(mut self, actor: UserId) -> Self {
        self.actor = Some(actor);
        self
    }
    pub fn with_client_ip(mut self, ip: impl Into<String>) -> Self {
        self.client_ip = Some(ip.into());
        self
    }
}

/// Emit a security event.
///
/// Writes:
/// 1. A structured `tracing::info!` (or `warn!` for failures) at
///    the call site, with the event name as the `event` field and
///    the variant's data as additional fields.
/// 2. An `audit_log` row with `actor`, `action` (=event name),
///    `target`, `result`, and `note`.
///
/// Either side of (1) and (2) failing logs a warning but does not
/// propagate — observability work must never break the request.
pub async fn emit(db: &Database, clock: &SharedClock, ctx: &Context, event: SecurityEvent) {
    let name = event.name();
    let outcome = event.outcome();
    let target = event.target();
    let note = event.note();
    let actor = ctx.actor;

    // Structured tracing line. Fields beyond actor/target/result/note
    // are pulled from the variant by string-formatting — kept simple
    // because the audit-log row is the canonical record; the tracing
    // line is for live consumption.
    let actor_str = actor.map(|a| a.to_string()).unwrap_or_else(|| "-".into());
    let target_str = target.clone().unwrap_or_else(|| "-".into());
    let note_str = note.clone().unwrap_or_default();
    let client_ip = ctx.client_ip.clone().unwrap_or_default();
    match outcome {
        Outcome::Failure => {
            tracing::warn!(
                event = name,
                actor = %actor_str,
                target = %target_str,
                result = outcome.as_str(),
                note = %note_str,
                client_ip = %client_ip,
                "security event"
            );
        }
        _ => {
            tracing::info!(
                event = name,
                actor = %actor_str,
                target = %target_str,
                result = outcome.as_str(),
                note = %note_str,
                client_ip = %client_ip,
                "security event"
            );
        }
    }

    // Audit-log row. RFC 104 fix round 1 item 8: an always-outcome
    // event's row takes its declaration's own value, the same
    // decision `Database::class_a`'s `build_audit_row` and
    // `emit_must_attempt` make.
    let recorded_result =
        sui_id_store::registry::recorded_outcome_value_by_name(name, outcome.as_str());
    if let Err(e) = audit::append(
        db,
        &sui_id_store::models::AuditLogRow {
            at: clock.now(),
            actor,
            action: name.into(),
            target,
            result: recorded_result,
            note,
        },
    )
    .await
    {
        // Don't fail the caller; the tracing line above is still
        // there as a fallback record.
        tracing::warn!(
            error = %e,
            event = name,
            "failed to append audit-log row for security event"
        );
    }
}

#[cfg(test)]
#[path = "events/tests.rs"]
mod tests;
