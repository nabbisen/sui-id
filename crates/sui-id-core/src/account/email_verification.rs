//! Email verification: a signed-in person asks for, and confirms, a link
//! proving control of the address currently on their account (RFC 101 R3).
//!
//! Two pure functions:
//!
//! - [`request_verification`] — issued from `POST /me/security/email/
//!   verification`. Always authenticated (the caller already knows which
//!   user), so unlike [`crate::forgot_password::request_reset`] there is
//!   nothing to enumerate: the outcome is returned, not hidden behind a
//!   constant response, so the handler can render the right page text.
//! - consuming a link is `U42`, a Class-A sealed command
//!   (`sui-id-store/src/commands.rs`), not a function here — RFC 101 D5
//!   requires it to commit atomically with its audit event.
//!
//! ## Token shape
//!
//! Same as `password_reset_tokens` (RFC 101 D6): 32 random bytes from
//! `OsRng`, URL-safe base64 for the mailed link, SHA-256 at rest. 24-hour
//! TTL, not 30 minutes — the link alone does nothing without the account
//! holder's own session (RFC 101 D1's amendment), so it is not an attack
//! window the way a reset link is.

use crate::errors::CoreResult;
use crate::events::{self, Context, EmailVerificationRefusalReason, SecurityEvent};
use crate::forgot_password::{html_escape, mint_random_token};
use crate::mail::{MailSender, OutgoingMail};
use crate::time::SharedClock;
use chrono::Duration;
use sha2::{Digest, Sha256};
use sui_id_shared::ids::{EmailVerificationTokenId, UserId};
use sui_id_store::Database;
use sui_id_store::models::{EmailVerificationTokenRow, UserSource};
use sui_id_store::repos::{email_verification_tokens, smtp_config, users};

#[cfg(test)]
#[path = "email_verification/tests.rs"]
mod tests;

/// 24 hours (RFC 101 R3's dispatch §3.3): longer than reset's 30 minutes
/// because the link needs the account holder's own session to take effect.
pub const DEFAULT_TOKEN_TTL: Duration = Duration::hours(24);

/// Outstanding-link ceiling per user (same cap as password reset).
const MAX_OUTSTANDING_TOKENS_PER_USER: i64 = 3;

/// Hash `plaintext` the same way a stored token's hash was computed, for
/// the handler to look it up.
pub fn hash_token(plaintext: &str) -> Vec<u8> {
    Sha256::digest(plaintext.as_bytes()).to_vec()
}

/// What happened when a signed-in person asked for a verification link.
/// The handler maps each to its own page text (RFC 101 R3's dispatch §3.3);
/// unlike `forgot_password::request_reset`'s constant-shape contract, there
/// is no enumeration concern here, so the real outcome is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRequestOutcome {
    /// A link was minted and the mail dispatched successfully.
    Sent,
    /// A link was minted but the mail could not be dispatched.
    MailFailed,
    /// The account is a directory (LDAP) user; the address is the
    /// directory's, not something sui-id can verify.
    RefusedDirectory,
    /// The account has no email address on record.
    RefusedNoAddress,
    /// The address is already verified.
    RefusedAlreadyVerified,
    /// SMTP is unconfigured or disabled.
    RefusedSmtpOff,
    /// The user already has the maximum number of outstanding links.
    RefusedOutstanding,
}

/// Issue a verification token for `user_id`'s current address, send the
/// link mail, and emit the Class-B audit events (RFC 101 R3's dispatch
/// §3.3). Never returns `Err` for an ordinary refusal — only for a real
/// storage/internal failure; refusals are a variant of
/// [`VerificationRequestOutcome`], exactly like a success.
pub async fn request_verification(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    issuer: &str,
    user_id: UserId,
    requester_ip: Option<&str>,
) -> CoreResult<VerificationRequestOutcome> {
    let now = clock.now();
    let mut ctx = Context::default().with_actor(user_id);
    if let Some(ip) = requester_ip {
        ctx = ctx.with_client_ip(ip);
    }

    let user_row = users::get(db, user_id).await?;

    let refuse = async |reason: EmailVerificationRefusalReason| {
        events::emit(
            db,
            clock,
            &ctx,
            SecurityEvent::EmailVerificationRefused { user_id, reason },
        )
        .await;
    };

    // RFC 101's 2026-11-16 refresh: a directory user's address is the
    // directory's, not something sui-id can verify.
    if user_row.source == UserSource::Ldap {
        refuse(EmailVerificationRefusalReason::Directory).await;
        return Ok(VerificationRequestOutcome::RefusedDirectory);
    }
    let Some(email_normalized) = user_row.email_normalized.clone() else {
        refuse(EmailVerificationRefusalReason::NoAddress).await;
        return Ok(VerificationRequestOutcome::RefusedNoAddress);
    };
    if user_row.email_is_verified() {
        refuse(EmailVerificationRefusalReason::AlreadyVerified).await;
        return Ok(VerificationRequestOutcome::RefusedAlreadyVerified);
    }
    match smtp_config::get(db).await? {
        Some(c) if c.enabled => {}
        _ => {
            refuse(EmailVerificationRefusalReason::SmtpOff).await;
            return Ok(VerificationRequestOutcome::RefusedSmtpOff);
        }
    }
    let outstanding = email_verification_tokens::count_active_for_user(db, user_id, now).await?;
    if outstanding >= MAX_OUTSTANDING_TOKENS_PER_USER {
        refuse(EmailVerificationRefusalReason::Outstanding(outstanding)).await;
        return Ok(VerificationRequestOutcome::RefusedOutstanding);
    }

    // Mint a token, persist its hash.
    let (plaintext, hash) = mint_random_token()?;
    let token_id = EmailVerificationTokenId::new();
    let row = EmailVerificationTokenRow {
        id: token_id,
        user_id,
        token_hash: hash,
        address_normalized: email_normalized,
        issued_at: now,
        expires_at: now + DEFAULT_TOKEN_TTL,
        consumed_at: None,
        revoked_at: None,
        requester_ip: requester_ip.map(str::to_owned),
    };
    email_verification_tokens::insert(db, &row).await?;
    events::emit(
        db,
        clock,
        &ctx,
        SecurityEvent::EmailVerificationIssued { user_id, token_id },
    )
    .await;

    // RFC 103 D10's pattern: the token travels in the URL fragment, which
    // the browser never sends, so it reaches no proxy log, trace span or
    // server log. The confirmation page's script moves it into the POSTed
    // form.
    let base = issuer.trim_end_matches('/');
    let link = format!("{base}/verify-email#t={plaintext}");
    let paste_page = format!("{base}/verify-email");

    let default_locale = sui_id_store::repos::server_settings::get(db)
        .await
        .ok()
        .and_then(|s| sui_id_i18n::Locale::parse(&s.default_lang))
        .unwrap_or_default();
    let recipient_locale = user_row
        .preferred_lang
        .as_deref()
        .and_then(sui_id_i18n::Locale::parse)
        .unwrap_or(default_locale);
    let t = recipient_locale.strings();
    let display = user_row
        .display_name
        .as_deref()
        .unwrap_or(&user_row.username);
    let greeting = if t.email_greeting_suffix.is_empty() {
        display.to_string()
    } else {
        format!("{} {}", display, t.email_greeting_suffix)
    };
    let mail = OutgoingMail {
        to: user_row
            .email
            .clone()
            .unwrap_or_else(|| row.address_normalized.clone()),
        subject: t.email_subject_verify_email.to_string(),
        text_body: format!(
            "{greeting}\n\
             \n\
             {intro}\n\
             \n\
             {link}\n\
             \n\
             {token_hint}\n\
             {token}\n\
             \n\
             {disregard}\n\
             ",
            greeting = greeting,
            intro = (t.email_verify_email_intro)(&user_row.username),
            link = link,
            token_hint = (t.email_verify_email_token_hint)(&paste_page),
            token = plaintext,
            disregard = t.email_verify_email_disregard,
        ),
        html_body: Some(format!(
            "<p>{greeting_esc}</p>\
             <p>{intro}</p>\
             <p><a href=\"{link_esc}\">{link_label}</a></p>\
             <p>{token_hint}</p>\
             <p><code>{token_esc}</code></p>\
             <p>{disregard}</p>",
            greeting_esc = html_escape(&greeting),
            intro = html_escape(&(t.email_verify_email_intro)(&user_row.username)),
            link_esc = html_escape(&link),
            link_label = t.email_verify_email_link_label,
            token_hint = html_escape(&(t.email_verify_email_token_hint)(&paste_page)),
            token_esc = html_escape(&plaintext),
            disregard = t.email_verify_email_disregard,
        )),
        locale: None,
    };

    match mailer.send(mail).await {
        Ok(_outcome) => {
            events::emit(
                db,
                clock,
                &ctx,
                SecurityEvent::EmailVerificationEmailSent { user_id, token_id },
            )
            .await;
            Ok(VerificationRequestOutcome::Sent)
        }
        Err(_e) => {
            // Review fix round 1 (E2): no one holds this link, so it
            // cannot be used, yet an unrevoked token still counts
            // against the outstanding-link cap for the rest of its
            // 24-hour life. Revoke it; keep the `failed` event and its
            // `token_id` note (RFC 101 R3's dispatch, unchanged).
            email_verification_tokens::revoke(db, token_id, now).await?;
            events::emit(
                db,
                clock,
                &ctx,
                SecurityEvent::EmailVerificationEmailFailed { user_id, token_id },
            )
            .await;
            Ok(VerificationRequestOutcome::MailFailed)
        }
    }
}
