//! Email change: a signed-in person, or an administrator on their behalf,
//! asks for a new address, and the person proves control of it by opening
//! a link while signed in to that account (RFC 101 series 2, R4/R5).
//!
//! Two pure functions, mirroring `email_verification`:
//!
//! - [`request_change`] -- `U11`'s own caller, issued from `POST
//!   /me/security/email/change` (self, R4) or `POST /admin/users/{id}/
//!   email-change` (R5). The address check (`sui_id_shared::check_address`),
//!   the same-address refusal, and the 24h relay bound are all checked
//!   here, before `U11` is even called; `U11` itself only re-checks the
//!   target address is still free, inside its own transaction -- the
//!   same "ask the database" split `confirm_email_change` (`U44`) uses
//!   for the symmetric case.
//! - [`send_changed_notice`] -- the *second* notice to the previous
//!   address (dispatch §3.4), sent by the confirm handler after `U44`
//!   commits. Class B, and deliberately not part of `U44`'s own
//!   transaction: a mail failure here must never roll back a change
//!   that already took effect.
//!
//! Consuming a link is `U44`, a Class-A sealed command
//! (`sui-id-store/src/commands.rs`), not a function here -- RFC 101 D5
//! requires it to commit atomically with its audit event, same as `U42`.

use crate::errors::CoreResult;
use crate::events::{self, Context, SecurityEvent};
use crate::forgot_password::{html_escape, mint_random_token};
use crate::mail::{MailSender, OutgoingMail};
use crate::time::SharedClock;
use chrono::Duration;
use sha2::{Digest, Sha256};
use sui_id_shared::ids::{EmailChangeRequestId, UserId};
use sui_id_store::Database;
use sui_id_store::models::{EmailChangeRequestRow, UserSource};
use sui_id_store::repos::{email_change_requests, users};

#[cfg(test)]
#[path = "email_change/tests.rs"]
mod tests;

/// 24 hours -- same TTL and reasoning as `email_verification`'s own link:
/// the link alone does nothing without the account's own session (RFC
/// 101 D1's amendment).
pub const DEFAULT_TOKEN_TTL: Duration = Duration::hours(24);

/// The relay bound (dispatch §3.3): "each request sends two mails" --
/// counts every request issued in the last 24 hours, in any state, not
/// just the live one.
const MAX_REQUESTS_PER_DAY: i64 = 3;

/// Hash `plaintext` the same way a stored request's hash was computed,
/// for the handler to look it up.
pub fn hash_token(plaintext: &str) -> Vec<u8> {
    Sha256::digest(plaintext.as_bytes()).to_vec()
}

/// What happened when a change was requested. The handler maps each to
/// its own page text; unlike `forgot_password::request_reset`'s
/// constant-shape contract, [`Self::Sent`] already covers the
/// enumeration-safe "address in use" branch (dispatch §3.3: the caller
/// cannot and must not tell the two apart), so there is no separate
/// `InUse` variant to leak through the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestChangeOutcome {
    /// A request was recorded and its confirmation mail dispatched, or
    /// -- enumeration-safely -- the address was already in use, nothing
    /// was recorded, and a different mail went to the same address
    /// instead. The page is identical either way.
    Sent,
    /// A request was recorded but the confirmation mail could not be
    /// dispatched; the request was cancelled (RFC 101 R3's E2
    /// precedent: no one holds a link that never arrived).
    MailFailed,
    /// The account is a directory (LDAP) user; its address is the
    /// directory's, not something sui-id can change.
    RefusedDirectory,
    /// An administrator named their own account (fix round F2): that
    /// goes through R4, signed in as themselves, not R5.
    RefusedOwnAccount,
    /// The new address fails `sui_id_shared::check_address`.
    RefusedInvalidAddress,
    /// The new address is already the account's current one.
    RefusedSameAddress,
    /// Three requests already started in the last 24 hours.
    RefusedTooManyRequests,
    /// SMTP is unconfigured or disabled (RFC 001 requirement 6,
    /// 0.100.0 fix round) -- checked before the new address is looked
    /// at, so it cannot be used to learn anything about that address.
    RefusedSmtpOff,
}

/// Ask for an email change. `admin_id` is `None` for the person's own
/// request (R4); `Some` names the administrator starting it on the
/// person's behalf (R5) -- in which case `actor` is the administrator's
/// id and `target_user_id` is whose address changes. Never returns
/// `Err` for an ordinary refusal, exactly like `email_verification::
/// request_verification` -- except `0.99.0` stage 1 (B4): `session_id`
/// is re-checked for freshness inside `U11`'s own transaction, and a
/// lapsed session surfaces as `Err`.
#[allow(clippy::too_many_arguments)]
pub async fn request_change(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    issuer: &str,
    actor: UserId,
    target_user_id: UserId,
    admin_id: Option<UserId>,
    new_address_input: &str,
    requester_ip: Option<&str>,
    session_id: sui_id_shared::ids::SessionId,
) -> CoreResult<RequestChangeOutcome> {
    let now = clock.now();
    let mut ctx = Context::default().with_actor(actor);
    if let Some(ip) = requester_ip {
        ctx = ctx.with_client_ip(ip);
    }

    // Fix round F2: an administrator naming their own account goes
    // through R4, not R5 -- checked here (no row to fetch for it) only
    // to choose page text; `U11`'s own transaction refuses it too,
    // the real authority, the same split the directory check below
    // already used.
    if admin_id == Some(target_user_id) {
        return Ok(RequestChangeOutcome::RefusedOwnAccount);
    }

    let user_row = users::get(db, target_user_id).await?;

    if user_row.source == UserSource::Ldap {
        return Ok(RequestChangeOutcome::RefusedDirectory);
    }
    // RFC 001 requirement 6 (0.100.0 fix round): refused before any
    // row is written, and before the new address is looked at at all,
    // so it cannot become an oracle for whether that address is in use.
    match sui_id_store::repos::smtp_config::get(db).await? {
        Some(c) if c.enabled => {}
        _ => return Ok(RequestChangeOutcome::RefusedSmtpOff),
    }
    let new_address_trimmed = new_address_input.trim();
    if sui_id_shared::check_address(new_address_trimmed).is_err() {
        return Ok(RequestChangeOutcome::RefusedInvalidAddress);
    }
    let new_normalized = sui_id_shared::normalize_email(new_address_trimmed);
    if user_row.email_normalized.as_deref() == Some(new_normalized.as_str()) {
        return Ok(RequestChangeOutcome::RefusedSameAddress);
    }
    let since = now - Duration::hours(24);
    let recent = email_change_requests::count_started_since(db, target_user_id, since).await?;
    if recent >= MAX_REQUESTS_PER_DAY {
        return Ok(RequestChangeOutcome::RefusedTooManyRequests);
    }

    let (plaintext, hash) = mint_random_token()?;
    let request_id = EmailChangeRequestId::new();
    let row = EmailChangeRequestRow {
        id: request_id,
        user_id: target_user_id,
        new_address: new_address_trimmed.to_string(),
        new_address_normalized: new_normalized,
        previous_address: user_row.email.clone(),
        token_hash: hash,
        initiated_by: admin_id,
        issued_at: now,
        expires_at: now + DEFAULT_TOKEN_TTL,
        consumed_at: None,
        cancelled_at: None,
        requester_ip: requester_ip.map(str::to_owned),
    };

    let audited = sui_id_store::commands::request_email_change(
        db,
        actor,
        session_id,
        admin_id,
        row.clone(),
        now,
    )
    .await?;
    // Fix round F2: `U11`'s own transaction refuses these too, from a
    // fresh read, never trusting the early checks above alone. Honor
    // its refusal if it ever disagrees with them (it shouldn't, in
    // the one caller that exists today, but it is the authority).
    let in_use = match *audited.value() {
        sui_id_store::commands::RequestEmailChangeOutcome::RefusedDirectory => {
            return Ok(RequestChangeOutcome::RefusedDirectory);
        }
        sui_id_store::commands::RequestEmailChangeOutcome::RefusedOwnAccount => {
            return Ok(RequestChangeOutcome::RefusedOwnAccount);
        }
        sui_id_store::commands::RequestEmailChangeOutcome::AddressInUse => true,
        sui_id_store::commands::RequestEmailChangeOutcome::Created(_) => false,
    };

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

    // Fix round F1: an in-use request takes exactly the free path's
    // shape from here on. `U11` already inserted a row either way --
    // born cancelled when the address was in use, so it can never be
    // confirmed, but still counting against the daily cap and still
    // carrying a `request_id` for the events below. Only the mail
    // sent to the new address differs; the request-time notice, the
    // failed-send handling, and the returned outcome are the same
    // code for both (dispatch §3.3's "the person's own event list" is
    // identical this way, by construction, not by a separate branch
    // that has to be kept in sync with the free path by hand).
    let new_address_mail = if in_use {
        // The requester cannot tell this apart from the free path's
        // own mail below: same subject-line shape, same events. Only
        // an administrator reading `U11`'s own `outcome=address_in_use`
        // note can tell.
        OutgoingMail {
            to: row.new_address.clone(),
            subject: t.email_change_in_use_subject.to_string(),
            text_body: format!(
                "{greeting}\n\n{body}\n",
                greeting = greeting,
                body = (t.email_change_in_use_body)(&user_row.username),
            ),
            html_body: Some(format!(
                "<p>{greeting_esc}</p><p>{body}</p>",
                greeting_esc = html_escape(&greeting),
                body = html_escape(&(t.email_change_in_use_body)(&user_row.username)),
            )),
            locale: None,
        }
    } else {
        // RFC 103 D10's pattern, same as `email_verification`: the
        // token travels in the URL fragment, never sent to the
        // server, so the confirmation page's own script must move it
        // into the POSTed form.
        let base = issuer.trim_end_matches('/');
        let link = format!("{base}/confirm-email-change#t={plaintext}");
        let paste_page = format!("{base}/confirm-email-change");
        OutgoingMail {
            to: row.new_address.clone(),
            subject: t.email_change_subject_confirm.to_string(),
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
                intro = (t.email_change_confirm_intro)(&user_row.username),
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
                intro = html_escape(&(t.email_change_confirm_intro)(&user_row.username)),
                link_esc = html_escape(&link),
                link_label = t.email_change_confirm_link_label,
                token_hint = html_escape(&(t.email_verify_email_token_hint)(&paste_page)),
                token_esc = html_escape(&plaintext),
                disregard = t.email_verify_email_disregard,
            )),
            locale: None,
        }
    };

    let send_result = mailer.send(new_address_mail).await;
    match &send_result {
        Ok(_outcome) => {
            events::emit(
                db,
                clock,
                &ctx,
                SecurityEvent::EmailChangeEmailSent {
                    user_id: target_user_id,
                    request_id: Some(request_id),
                },
            )
            .await;
        }
        Err(_e) => {
            // RFC 101 R3's E2 precedent: no one holds this link, so it
            // cannot be used; cancel it rather than let it sit, live
            // and counted, for the rest of its 24-hour life.
            let _ = email_change_requests::cancel(db, request_id, target_user_id, now).await;
            events::emit(
                db,
                clock,
                &ctx,
                SecurityEvent::EmailChangeEmailFailed {
                    user_id: target_user_id,
                    request_id,
                },
            )
            .await;
        }
    }

    // The request-time notice to the previous address (dispatch §3.3):
    // sent whenever there was a previous address, regardless of whether
    // the confirmation mail above succeeded -- the account holder
    // deserves to know a change was asked for either way.
    if let Some(previous) = row.previous_address.clone() {
        let stage = if admin_id.is_some() {
            NoticeStage::RequestedByAdmin
        } else {
            NoticeStage::RequestedBySelf
        };
        send_notice(
            db,
            clock,
            mailer,
            &ctx,
            t,
            stage,
            previous,
            target_user_id,
            request_id,
            &user_row.username,
        )
        .await;
    }

    match send_result {
        Ok(_) => Ok(RequestChangeOutcome::Sent),
        Err(_) => Ok(RequestChangeOutcome::MailFailed),
    }
}

/// The confirm-time notice to the previous address (dispatch §3.4):
/// "The email address on your account was changed." Called by the
/// confirm handler *after* `U44` commits -- Class B, deliberately
/// outside `U44`'s own transaction, so a mail failure here can never
/// roll back a change that already took effect.
#[allow(clippy::too_many_arguments)]
pub async fn send_changed_notice(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    actor: UserId,
    previous_address: String,
    target_user_id: UserId,
    request_id: EmailChangeRequestId,
    username: &str,
    preferred_lang: Option<&str>,
) -> CoreResult<()> {
    let ctx = Context::default().with_actor(actor);
    let default_locale = sui_id_store::repos::server_settings::get(db)
        .await
        .ok()
        .and_then(|s| sui_id_i18n::Locale::parse(&s.default_lang))
        .unwrap_or_default();
    let recipient_locale = preferred_lang
        .and_then(sui_id_i18n::Locale::parse)
        .unwrap_or(default_locale);
    let t = recipient_locale.strings();
    send_notice(
        db,
        clock,
        mailer,
        &ctx,
        t,
        NoticeStage::Changed,
        previous_address,
        target_user_id,
        request_id,
        username,
    )
    .await;
    Ok(())
}

/// Which of the three body sentences a notice to the previous address
/// carries (dispatch §3.3 and §3.4) -- same subject and recovery
/// sentence throughout; never names either address (RFC 101 `:223`:
/// "Never an address" -- see `events::SecurityEvent::
/// EmailChangeNoticeSent`'s own doc comment for the reuse threat this
/// guards against).
enum NoticeStage {
    RequestedBySelf,
    RequestedByAdmin,
    Changed,
}

/// Shared body for both notices to the previous address.
#[allow(clippy::too_many_arguments)]
async fn send_notice(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    ctx: &Context,
    t: &'static sui_id_i18n::Strings,
    stage: NoticeStage,
    previous_address: String,
    target_user_id: UserId,
    request_id: EmailChangeRequestId,
    username: &str,
) {
    let body_sentence = match stage {
        NoticeStage::RequestedBySelf => (t.email_change_notice_requested_body_self)(username),
        NoticeStage::RequestedByAdmin => (t.email_change_notice_requested_body_admin)(username),
        NoticeStage::Changed => (t.email_change_notice_changed_body)(username),
    };
    let mail = OutgoingMail {
        to: previous_address,
        subject: t.email_change_notice_subject.to_string(),
        text_body: format!(
            "{body}\n\n{recovery}\n",
            body = body_sentence,
            recovery = t.email_change_notice_recovery_sentence,
        ),
        html_body: Some(format!(
            "<p>{body}</p><p>{recovery}</p>",
            body = html_escape(&body_sentence),
            recovery = html_escape(t.email_change_notice_recovery_sentence),
        )),
        locale: None,
    };
    match mailer.send(mail).await {
        Ok(_outcome) => {
            events::emit(
                db,
                clock,
                ctx,
                SecurityEvent::EmailChangeNoticeSent {
                    user_id: target_user_id,
                    request_id,
                },
            )
            .await;
        }
        Err(_e) => {
            events::emit(
                db,
                clock,
                ctx,
                SecurityEvent::EmailChangeNoticeFailed {
                    user_id: target_user_id,
                    request_id,
                },
            )
            .await;
        }
    }
}
