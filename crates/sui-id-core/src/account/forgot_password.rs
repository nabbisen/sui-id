//! Forgot-password / password-reset flow.
//!
//! Three pure functions:
//!
//! - [`request_reset`] — issued from `POST /forgot-password`. Looks
//!   up a user by email, generates a token, persists its hash,
//!   sends the reset link mail, returns. Always returns `Ok(())`
//!   externally (user-enumeration protection); failures are
//!   audit-logged.
//! - [`consume_and_reset_password`] — issued from
//!   `POST /reset-password`. Verifies the token, replaces the user's
//!   password, marks the token consumed, all in one logical step.
//!
//! ## Token shape
//!
//! - 32 random bytes from `OsRng` → URL-safe base64 (no padding).
//!   The plaintext only ever exists in the user's email and the
//!   user's clipboard / browser.
//! - SHA-256 of the plaintext is stored in
//!   `password_reset_tokens.token_hash`. A backup leak does not
//!   yield live tokens. SHA-256 is sufficient: the underlying
//!   token is 32 bytes of CSPRNG output, so we only need preimage
//!   resistance, not a slow KDF.
//! - 30-minute TTL by default.
//! - Single-use: `consumed_at` set on redemption; replays land on
//!   a "consumed" check that returns `InvalidCredentials`.
//!
//! ## User enumeration
//!
//! `request_reset` returns `Ok(())` whether the email matched a
//! user or not (and, since RFC 115 D1, whether the matching local
//! account has ever held a password or not), and emits a
//! `auth.password.reset_requested` event in either case.
//!
//! **This function's own branches do not cost the same amount of work**, and
//! RFC 124 no longer claims they do — six branches, not two, measured in
//! RFC 124's stage 1
//! (`rfcs/handoffs/124-the-uniform-response-is-uniform/d1b-measurement.md`):
//! a known, active, under-cap address costs roughly an order of magnitude
//! more than any branch that returns early. **That is no longer something a
//! caller can observe.** `POST /forgot-password`
//! (`crates/sui-id/src/http/handlers/forgot_password.rs`) does not call this
//! function before responding at all: RFC 124 D1's stage 2 decision made the
//! request path's only write a durable, unconditional record of the
//! request (`sui_id_store::repos::forgot_password_requests::record`) — no
//! lookup, no branch on the address — and moved this entire function
//! behind [`ForgotPasswordWorker`], which claims that record afterward. A
//! process restart between the response and the worker draining the record
//! does not lose the request (unlike a detached `tokio::spawn`, which the
//! architect considered and rejected for exactly that reason). No branch
//! here, however costly, reaches the caller as a timing signal, and none of
//! them can be lost to an ordinary restart either.

use crate::errors::{CoreError, CoreResult};
use crate::events::{self, Context, SecurityEvent};
use crate::hibp::{self, HibpClient, HibpEnforcement};
use crate::mail::{MailSender, OutgoingMail};
use crate::password;
use crate::time::SharedClock;
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::Duration;
use getrandom;
use sha2::{Digest, Sha256};
use sui_id_shared::ids::PasswordResetTokenId;
use sui_id_store::Database;
use sui_id_store::models::{CredentialRow, HibpMode, PasswordResetTokenRow, ResetTokenOrigin};
use sui_id_store::repos::{credentials, password_reset_tokens, smtp_config, users};

/// 30 minutes — a balance between user-friendly delivery delays
/// and a reasonably tight attack window.
pub const DEFAULT_TOKEN_TTL: Duration = Duration::minutes(30);

/// Outstanding-token ceiling per user. Above this, we silently
/// stop issuing new tokens (the response is still 200 so a probe
/// can't tell). Prevents a single user's inbox from being spammed.
const MAX_OUTSTANDING_TOKENS_PER_USER: i64 = 3;

pub(crate) fn mint_random_token() -> CoreResult<(String, Vec<u8>)> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| CoreError::Internal)?;
    let plaintext = Base64UrlUnpadded::encode_string(&bytes);
    let hash = Sha256::digest(plaintext.as_bytes()).to_vec();
    Ok((plaintext, hash))
}

fn hash_token(plaintext: &str) -> Vec<u8> {
    Sha256::digest(plaintext.as_bytes()).to_vec()
}

/// Issue a password-reset token for the given email, send the
/// reset-link mail, and emit an audit event.
///
/// The exterior contract is **unconditional success**: even when
/// the email doesn't match a user, or the user has no email, or
/// SMTP is unconfigured, this returns `Ok(())`. Internal failures
/// are recorded as audit events but never surfaced. The handler
/// maps every internal outcome to the same neutral 200-response
/// page so `POST /forgot-password` cannot be a user-enumeration
/// oracle.
pub async fn request_reset(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    issuer: &str,
    email: &str,
    requester_ip: Option<&str>,
) -> CoreResult<()> {
    let normalized_email = sui_id_shared::normalize_email(email);
    let now = clock.now();

    let mut ctx = Context::default();
    if let Some(ip) = requester_ip {
        ctx = ctx.with_client_ip(ip);
    }

    // Look up by email.
    let user_row = users::find_by_email_normalized(db, &normalized_email).await?;
    // RFC 103 D13: an account from a directory or an upstream provider never
    // receives a local password. It gets exactly what an unknown address
    // gets: the same Class-B event with no user, no token and no mail.
    let user_row = user_row.filter(|u| u.source == sui_id_store::models::UserSource::Local);
    // RFC 115 D1: a local account that has never held a password is
    // activated only by an administrator-issued link (audited, step-up
    // gated, second-factor gated and throttled), never by this
    // unauthenticated form: the address on such an account was typed by the
    // administrator who created it and nothing has verified it. It gets
    // exactly what an unknown address gets. Credential rows are never
    // deleted, so no account that has ever held a password is affected.
    let user_row = match user_row {
        Some(u) => match credentials::get(db, u.id).await {
            Ok(_) => Some(u),
            Err(sui_id_store::StoreError::NotFound) => None,
            Err(e) => return Err(e.into()),
        },
        None => None,
    };
    // RFC 101 §6.5 / R3's dispatch §3.5: from the day 0.97.0 ships, a
    // password-reset link is sent only to a verified address — no
    // transition period. An unverified local account gets exactly what
    // an unknown address gets: the same Class-B event, no token, no mail.
    let user_row = user_row.filter(|u| u.email_is_verified());
    let Some(user_row) = user_row else {
        events::emit(
            db,
            clock,
            &ctx,
            SecurityEvent::PasswordResetRequested { user_id: None },
        )
        .await;
        return Ok(());
    };

    if user_row.is_disabled || user_row.is_deleted {
        events::emit(
            db,
            clock,
            &ctx.clone().with_actor(user_row.id),
            SecurityEvent::PasswordResetRequested {
                user_id: Some(user_row.id),
            },
        )
        .await;
        return Ok(());
    }

    // Outstanding-token throttle.
    let outstanding = password_reset_tokens::count_active_for_user(db, user_row.id, now).await?;
    if outstanding >= MAX_OUTSTANDING_TOKENS_PER_USER {
        events::emit(
            db,
            clock,
            &ctx.clone().with_actor(user_row.id),
            SecurityEvent::PasswordResetThrottled {
                user_id: user_row.id,
                outstanding,
            },
        )
        .await;
        return Ok(());
    }

    // Mint a token, persist its hash.
    let (plaintext, hash) = mint_random_token()?;
    let row = PasswordResetTokenRow {
        id: PasswordResetTokenId::new(),
        user_id: user_row.id,
        token_hash: hash,
        issued_at: now,
        expires_at: now + DEFAULT_TOKEN_TTL,
        consumed_at: None,
        requester_ip: requester_ip.map(str::to_owned),
        issued_via: ResetTokenOrigin::Email,
        issued_by: None,
        revoked_at: None,
    };
    password_reset_tokens::insert(db, &row).await?;

    // Mail cannot be sent without SMTP. The link itself is built from the
    // issuer (RFC 103 D2): one completion URL, one origin.
    match smtp_config::get(db).await? {
        Some(c) if c.enabled => {}
        _ => {
            // SMTP disabled / unconfigured. Still return Ok so the
            // exterior shape is constant; record the actual outcome.
            events::emit(
                db,
                clock,
                &ctx.clone().with_actor(user_row.id),
                SecurityEvent::PasswordResetEmailFailed {
                    user_id: user_row.id,
                    reason: "smtp_unconfigured".into(),
                },
            )
            .await;
            return Ok(());
        }
    };
    // RFC 103 D10: the token travels in the URL fragment, which the browser
    // never sends, so it reaches no proxy log, trace span or server log. The
    // completion page's script moves it into the POSTed form.
    let base = issuer.trim_end_matches('/');
    let link = format!("{base}/reset-password#t={plaintext}");
    let paste_page = format!("{base}/reset-password");

    // Compose and dispatch the mail. The recipient's locale is
    // their `preferred_lang` if set, otherwise the server default
    // — we don't have a per-request browser context here (this
    // runs inline with the POST handler but the recipient may not
    // be the requester). Falling through to server default if the
    // user has expressed no preference matches the resolution
    // chain in `core::i18n::resolve`.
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
        // Deliver to the original-case address the user registered with;
        // the normalised form was only needed for the lookup.
        to: user_row
            .email
            .clone()
            .unwrap_or_else(|| normalized_email.clone()),
        subject: t.email_subject_password_reset.to_string(),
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
            intro = t.email_password_reset_intro,
            link = link,
            token_hint = (t.email_password_reset_token_hint)(&paste_page),
            token = plaintext,
            disregard = t.email_password_reset_disregard,
        ),
        html_body: Some(format!(
            "<p>{greeting_esc}</p>\
             <p>{intro}</p>\
             <p><a href=\"{link_esc}\">{link_label}</a></p>\
             <p>{token_hint}</p>\
             <p><code>{token_esc}</code></p>\
             <p>{disregard}</p>",
            greeting_esc = html_escape(&greeting),
            intro = t.email_password_reset_intro,
            link_esc = html_escape(&link),
            link_label = t.email_password_reset_link_label,
            token_hint = html_escape(&(t.email_password_reset_token_hint)(&paste_page)),
            token_esc = html_escape(&plaintext),
            disregard = t.email_password_reset_disregard,
        )),
        locale: None,
    };

    match mailer.send(mail).await {
        Ok(_outcome) => {
            events::emit(
                db,
                clock,
                &ctx.clone().with_actor(user_row.id),
                SecurityEvent::PasswordResetEmailSent {
                    user_id: user_row.id,
                },
            )
            .await;
        }
        Err(e) => {
            events::emit(
                db,
                clock,
                &ctx.clone().with_actor(user_row.id),
                SecurityEvent::PasswordResetEmailFailed {
                    user_id: user_row.id,
                    reason: e.to_string(),
                },
            )
            .await;
        }
    }
    Ok(())
}

/// What a completed reset may tell the person who completed it (RFC 118 D4).
///
/// **There is deliberately no count and no source here.** The store hands back
/// how many failures it cleared (that reaches the audit row); this type
/// carries only what a page may say, so a page cannot say more by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetCompletion {
    /// Sign-in had been refused after repeated failures, and that is cleared:
    /// a non-zero counter or a live lock existed before this completion.
    pub lockout_cleared: bool,
    /// A lock the second-factor lockout may have set was live and was
    /// **kept**; this is when it lifts.
    pub second_factor_lock_until: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<sui_id_store::repos::users::PasswordLockoutCleared> for ResetCompletion {
    fn from(found: sui_id_store::repos::users::PasswordLockoutCleared) -> Self {
        Self {
            lockout_cleared: found.cleared(),
            second_factor_lock_until: found.second_factor_lock_until,
        }
    }
}

/// Verify the token, set the user's new password, mark the token consumed,
/// and revoke all existing sessions and refresh tokens for the user — all
/// in a single atomic transaction.
///
/// The same transaction clears the user's *password* lockout (RFC 118 D1) and
/// the returned [`ResetCompletion`] is the snapshot it took before clearing.
/// It exists only on `Ok`, that is, only after this call consumed the token.
///
/// Revoking prior sessions is essential: the user completed this flow
/// precisely because they lost control of their credentials. An attacker
/// who holds a stolen session cookie or refresh token must not retain
/// access after the legitimate user has recovered the account.
///
/// The revoke matches the behaviour of the admin-driven and self-service
/// password-change paths, which both revoke on write.
#[allow(clippy::too_many_arguments)]
pub async fn consume_and_reset_password(
    db: &Database,
    clock: &SharedClock,
    mailer: &dyn MailSender,
    hibp_client: Option<&dyn HibpClient>,
    hibp_mode: HibpMode,
    plaintext_token: &str,
    new_password: &str,
    // Unused since the RFC 094 U10 conversion: this only ever fed the
    // removed `events::emit` call's tracing-line enrichment
    // (`ctx.with_client_ip`), never an audit-row field — see the comment
    // above the conversion call below. Kept in the signature to avoid an
    // unrelated public-API change.
    _requester_ip: Option<&str>,
    min_password_len: usize,
) -> CoreResult<ResetCompletion> {
    password::check_password_policy(new_password, min_password_len)?;

    // RFC 003: HIBP breach check on token-based password reset.
    // Fail-open: network failures let the reset through. A `warn`-mode hit is
    // allowed, and is recorded on the completion event (RFC 115 D9): it used
    // to be discarded here. RFC 108 commit 3: a check that never ran because
    // HIBP was unreachable is recorded as such too, not silently folded into
    // "checked, not breached" — `hibp_unavailable` keeps the two apart.
    let (hibp_warned, hibp_unavailable) =
        match hibp::enforce_hibp(hibp_mode, hibp_client, new_password).await {
            HibpEnforcement::Blocked { .. } => {
                return Err(CoreError::PasswordBreached);
            }
            HibpEnforcement::AllowedWithWarning { .. } => (true, false),
            HibpEnforcement::AllowedUnavailable => (false, true),
            HibpEnforcement::Allowed => (false, false),
        };
    let hash = hash_token(plaintext_token);
    let row = password_reset_tokens::find_by_hash(db, &hash)
        .await?
        .ok_or(CoreError::InvalidCredentials)?;
    let now = clock.now();
    // A revoked link (RFC 103 D3: a newer link was issued, the password
    // changed, or the user was disabled or deleted) is refused like a used one.
    if row.consumed_at.is_some() || row.revoked_at.is_some() || row.expires_at < now {
        return Err(CoreError::InvalidCredentials);
    }

    // Hash the new password before entering the transaction so a slow
    // Argon2id derivation doesn't hold the DB mutex longer than necessary.
    let new_hash = password::hash_password(new_password).await?;

    // RFC 094 U10: credential swap, token consume, session/refresh-token
    // revocation, and the `auth.password.reset_completed` audit append
    // now commit in one Class-A transaction via the registry, replacing
    // the raw `db.with_tx` block this function used to build directly
    // (already atomic for the mutation) plus a separate, non-transactional
    // `events::emit` call afterward for the audit event — whose own doc
    // comment says a failure there "does not propagate." Dropped that
    // `events::emit` call entirely rather than keep it alongside the new
    // atomic append: `SecurityEvent::PasswordResetCompleted`'s event name
    // is the same `auth.password.reset_completed` string, so keeping both
    // would double-append one audit row per completed reset. Its
    // structured tracing line is lost with it — no other converted
    // command in this wave has preserved a parallel tracing emission for
    // its Class-A event, so this doesn't introduce a new inconsistency,
    // but it's a real, disclosed behavior change.
    let credential = CredentialRow {
        user_id: row.user_id,
        password_hash: new_hash,
        updated_at: now,
    };
    // RFC 103 D13: the command consumes the token once and re-reads the
    // user inside its transaction; an ineligible token or user rolls back
    // as `NotFound`, which is the ordinary invalid-link outcome.
    let completion: ResetCompletion = sui_id_store::commands::consume_and_reset_password(
        db,
        row.user_id,
        row.id,
        credential,
        now,
        hibp_warned,
        hibp_unavailable,
    )
    .await
    .map_err(|e| match e {
        sui_id_store::StoreError::NotFound => CoreError::InvalidCredentials,
        other => other.into(),
    })?
    .into_inner()
    .into();

    // Best-effort post-reset notification mail. Failures here do
    // not affect the password change itself. The recipient's
    // locale comes from their `preferred_lang` if set, falling
    // through to the server default.
    //
    // RFC 103 D7: only the email origin sends this notice. It goes to the
    // address that received the link — the only one that has been proven at
    // this point. A web- or CLI-issued link proves no address at all (RFC
    // 101 introduces verified addresses; until then there is nothing safe
    // to notify).
    if row.issued_via == sui_id_store::models::ResetTokenOrigin::Email
        && let Ok(Some(user_row)) = users::find_by_id_opt(db, row.user_id).await
        && let Some(email) = user_row.email.as_deref()
    {
        let default_locale_pw = sui_id_store::repos::server_settings::get(db)
            .await
            .ok()
            .and_then(|s| sui_id_i18n::Locale::parse(&s.default_lang))
            .unwrap_or_default();
        let recipient_locale = user_row
            .preferred_lang
            .as_deref()
            .and_then(sui_id_i18n::Locale::parse)
            .unwrap_or(default_locale_pw);
        let _ =
            notify_password_changed(mailer, email, &user_row.display_name, recipient_locale).await;
    }

    Ok(completion)
}

/// Send the "your password has just been changed" notification.
///
/// Best-effort: callers swallow errors and proceed. The audit
/// chain records the underlying password-change action separately.
///
/// `locale` is the recipient's preferred locale — typically
/// resolved from `user.preferred_lang` falling through to the
/// server default. The caller is responsible for that resolution
/// (passing in the locale rather than re-querying here keeps the
/// function pure, testable, and free of DB access).
pub async fn notify_password_changed(
    mailer: &dyn MailSender,
    to_email: &str,
    display_name: &Option<String>,
    locale: sui_id_i18n::Locale,
) -> CoreResult<()> {
    let t = locale.strings();
    let display = display_name.as_deref().unwrap_or("");
    let greeting = if t.email_greeting_suffix.is_empty() {
        display.to_string()
    } else {
        format!("{} {}", display, t.email_greeting_suffix)
    };
    let mail = OutgoingMail {
        to: to_email.to_owned(),
        subject: t.email_subject_password_changed.to_string(),
        text_body: format!(
            "{greeting}\n\
             \n\
             {intro}\n\
             {warning}\n\
             ",
            greeting = greeting,
            intro = t.email_password_changed_intro,
            warning = t.email_password_changed_security_warning,
        ),
        html_body: Some(format!(
            "<p>{greeting_esc}</p>\
             <p>{intro}</p>\
             <p>{warning} <a href=\"/me/security\">{link_label}</a></p>",
            greeting_esc = html_escape(&greeting),
            intro = t.email_password_changed_intro,
            warning = t.email_password_changed_security_warning,
            link_label = t.email_password_changed_link_security,
        )),
        locale: None,
    };
    mailer.send(mail).await.map(|_| ())
}

pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Background worker that claims `forgot_password_requests` rows and runs
/// [`request_reset`] for each one (RFC 124 D1's stage 2). Mirrors
/// `mail::outbox::OutboxWorker`'s shape: claim one, process, continue
/// immediately if there's more, otherwise sleep a short idle tick.
pub struct ForgotPasswordWorker {
    db: Database,
    clock: SharedClock,
    mailer: std::sync::Arc<dyn MailSender>,
    issuer: String,
    idle_tick: std::time::Duration,
}

impl ForgotPasswordWorker {
    /// `idle_tick` (not whole seconds, unlike `OutboxWorker`): this queue
    /// has no backoff schedule to respect — a row is either claimable now
    /// or the queue is empty — so how fast it reacts is purely an idle-poll
    /// cadence, and tests want that much shorter than production does.
    pub fn new(
        db: Database,
        clock: SharedClock,
        mailer: std::sync::Arc<dyn MailSender>,
        issuer: String,
        idle_tick: std::time::Duration,
    ) -> Self {
        Self {
            db,
            clock,
            mailer,
            issuer,
            idle_tick,
        }
    }

    /// Spawn the worker as a Tokio background task. Returns a `JoinHandle`;
    /// callers typically drop it (fire-and-forget) — the durability this
    /// worker depends on lives in the `forgot_password_requests` table, not
    /// in this task surviving.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            self.run().await;
        })
    }

    async fn run(self) {
        // A row left `processing` means the previous process died
        // mid-work, not that the work happened — reset it so it is
        // claimable again (mirrors `requeue_stuck_sending`'s reasoning).
        if let Err(e) = sui_id_store::repos::forgot_password_requests::requeue_stuck_processing(
            &self.db,
            self.clock.now(),
        )
        .await
        {
            tracing::warn!(
                error = %e,
                "forgot-password worker: could not reset stuck rows at startup"
            );
        }

        loop {
            match sui_id_store::repos::forgot_password_requests::claim_one(
                &self.db,
                self.clock.now(),
            )
            .await
            {
                Ok(Some(row)) => {
                    self.process_row(row).await;
                    // Continue immediately — there may be more.
                }
                Ok(None) => tokio::time::sleep(self.idle_tick).await,
                Err(e) => {
                    tracing::error!(error = %e, "forgot-password worker: claim_one failed");
                    tokio::time::sleep(self.idle_tick).await;
                }
            }
        }
    }

    /// Process every currently-claimable row, then return — instead of
    /// `run`'s infinite loop. Public so integration tests can drive exactly
    /// one drain deterministically, the same idiom `gc::run_once` uses.
    pub async fn drain_once(&self) {
        loop {
            match sui_id_store::repos::forgot_password_requests::claim_one(
                &self.db,
                self.clock.now(),
            )
            .await
            {
                Ok(Some(row)) => self.process_row(row).await,
                Ok(None) => return,
                Err(e) => {
                    tracing::error!(error = %e, "forgot-password worker: claim_one failed");
                    return;
                }
            }
        }
    }

    async fn process_row(
        &self,
        row: sui_id_store::repos::forgot_password_requests::ForgotPasswordRequestRow,
    ) {
        if let Err(e) = request_reset(
            &self.db,
            &self.clock,
            self.mailer.as_ref(),
            &self.issuer,
            &row.email,
            row.requester_ip.as_deref(),
        )
        .await
        {
            // Matches the pre-RFC-124 handler's own `let _ = request_reset(...)`:
            // best-effort, no retry. The row is still deleted below — a
            // request that fails here failed the same way, and as
            // unretried, as it always has; what changed is that it can no
            // longer be lost to a restart *before* this point is reached.
            tracing::warn!(
                error = %e,
                "forgot-password worker: request_reset failed for a queued request"
            );
        }
        if let Err(e) =
            sui_id_store::repos::forgot_password_requests::delete(&self.db, row.id).await
        {
            tracing::error!(
                error = %e,
                id = %row.id,
                "forgot-password worker: could not delete a processed row"
            );
        }
    }
}

#[cfg(test)]
#[path = "forgot_password/tests.rs"]
mod tests;
