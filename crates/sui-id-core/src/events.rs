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
use sui_id_shared::ids::{EmailVerificationTokenId, UserId};
use sui_id_store::Database;
use sui_id_store::repos::audit;

/// Outcome flag — kept narrow on purpose so SIEM queries can pivot
/// reliably.
#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Ok,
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
/// shared across all variants — `actor`, `request_id`, `client_ip` —
/// are not on the variant; they go in [`Context`] which the caller
/// wraps around the event.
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
            Self::EmailVerificationIssued { .. } | Self::EmailVerificationRefused { .. } => {
                "auth.email.verification_requested"
            }
            Self::EmailVerificationEmailSent { .. } => "auth.email.verification_email_sent",
            Self::EmailVerificationEmailFailed { .. } => "auth.email.verification_email_failed",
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
            | Self::EmailVerificationEmailFailed { user_id, .. } => Some(user_id.to_string()),
        }
    }

    fn outcome(&self) -> Outcome {
        match self {
            Self::PasswordResetRequested { .. }
            | Self::PasswordResetEmailSent { .. }
            | Self::PasswordResetCompleted { .. } => Outcome::Ok,
            Self::PasswordResetThrottled { .. } | Self::PasswordResetEmailFailed { .. } => {
                Outcome::Failure
            }
            Self::EmailVerificationIssued { .. } => Outcome::Ok,
            Self::EmailVerificationRefused { .. } => Outcome::Failure,
            Self::EmailVerificationEmailSent { .. } => Outcome::Ok,
            Self::EmailVerificationEmailFailed { .. } => Outcome::Failure,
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
    /// X-Request-Id, propagated from middleware.
    pub request_id: Option<String>,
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
    let request_id = ctx.request_id.clone().unwrap_or_default();
    let client_ip = ctx.client_ip.clone().unwrap_or_default();
    match outcome {
        Outcome::Failure => {
            tracing::warn!(
                event = name,
                actor = %actor_str,
                target = %target_str,
                result = outcome.as_str(),
                note = %note_str,
                request_id = %request_id,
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
                request_id = %request_id,
                client_ip = %client_ip,
                "security event"
            );
        }
    }

    // Audit-log row.
    if let Err(e) = audit::append(
        db,
        &sui_id_store::models::AuditLogRow {
            at: clock.now(),
            actor,
            action: name.into(),
            target,
            result: outcome.as_str().into(),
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
mod tests {
    use super::*;

    /// Review fix round 1, E6: every `EmailVerificationRefusalReason`
    /// has exactly one note -- there is no state, as the old
    /// `Option<token_id>` / `Option<String>` pair admitted, for which
    /// `SecurityEvent::note` has nothing (or two things) to say. No
    /// mutation is attached: the type itself removes the impossible
    /// states, so there is nothing a one-line edit could still reach.
    #[test]
    fn email_verification_refused_note_is_exact_per_reason() {
        let user_id = UserId::new();
        let cases = [
            (
                EmailVerificationRefusalReason::Directory,
                "reason=directory",
            ),
            (
                EmailVerificationRefusalReason::NoAddress,
                "reason=no_address",
            ),
            (
                EmailVerificationRefusalReason::AlreadyVerified,
                "reason=already_verified",
            ),
            (
                EmailVerificationRefusalReason::SmtpOff,
                "reason=smtp_unconfigured",
            ),
            (
                EmailVerificationRefusalReason::Outstanding(3),
                "outstanding=3",
            ),
        ];
        for (reason, expected) in cases {
            let ev = SecurityEvent::EmailVerificationRefused { user_id, reason };
            assert_eq!(ev.note().as_deref(), Some(expected));
            assert!(matches!(ev.outcome(), Outcome::Failure));
        }
    }

    #[test]
    fn email_verification_issued_note_names_the_token() {
        let user_id = UserId::new();
        let token_id = EmailVerificationTokenId::new();
        let ev = SecurityEvent::EmailVerificationIssued { user_id, token_id };
        assert_eq!(ev.note(), Some(format!("token_id={token_id}")));
        assert!(matches!(ev.outcome(), Outcome::Ok));
    }
}
