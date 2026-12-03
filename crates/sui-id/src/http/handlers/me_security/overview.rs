//! /me/security overview tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use sui_id_core::errors::CoreError;
use sui_id_store::repos::{audit, sessions, user_totp};

use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser};
use sui_id_store::models::UserSource;
use sui_id_web::pages::{
    EmailVerificationDisplay, MeOverviewData, MeRecoveryEvent, MeShellData, MeTab,
};

/// RFC 101 R3 (F5): how the account's address and its verification state
/// should be shown, from the user's row and whether the server can send
/// mail. Never reads `email_verified_at` directly — `email_is_verified`
/// is the one rule.
pub(crate) async fn email_verification_display(
    db: &sui_id_store::Database,
    user: &sui_id_store::models::UserRow,
) -> EmailVerificationDisplay {
    if user.source == UserSource::Ldap {
        return EmailVerificationDisplay::Directory;
    }
    if user.email_normalized.is_none() {
        return EmailVerificationDisplay::NoAddress;
    }
    if user.email_is_verified() {
        return EmailVerificationDisplay::Verified;
    }
    let smtp_enabled = sui_id_store::repos::smtp_config::get(db)
        .await
        .ok()
        .flatten()
        .map(|c| c.enabled)
        .unwrap_or(false);
    EmailVerificationDisplay::NotVerified { smtp_enabled }
}

/// `GET /me/security` — the account overview page.
pub async fn overview_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    render_overview_with_flash(&app, user_id, jar, req_locale, None).await
}

/// `POST /me/security/email/verification` (RFC 101 R3's dispatch §3.3):
/// ask for a link to verify the address currently on the account. Rate
/// limited per IP, like `ForgotPassword`. Re-renders this same overview
/// page with a flash naming the real outcome — unlike `/forgot-password`,
/// there is nothing to enumerate here (the caller already knows which
/// user they are), so the outcome is not hidden behind a constant
/// response.
#[derive(Debug, serde::Deserialize)]
pub struct EmailVerificationRequestForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn email_verification_request(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<EmailVerificationRequestForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::EmailVerification,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    let ip_str = ip.to_string();
    let outcome = sui_id_core::email_verification::request_verification(
        &app.db,
        &app.clock,
        app.mailer.as_ref(),
        app.issuer(),
        user_id,
        Some(&ip_str),
    )
    .await
    .map_err(|e| HttpError::html(e).with_lang(lang))?;

    let t = lang.strings();
    let flash = match outcome {
        sui_id_core::email_verification::VerificationRequestOutcome::Sent => {
            let user = sui_id_store::repos::users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
            let addr = user.email.as_deref().unwrap_or("");
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Info,
                text: (t.me_overview_email_sent_flash)(addr),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::MailFailed => {
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Error,
                text: t.me_overview_email_send_failed_flash.to_string(),
            }
        }
        // Review fix round 1 (E1): each refusal says what is true. A
        // send failure and a refusal are different things -- the
        // outstanding-link cap in particular is an ordinary path (three
        // clicks in a day), not an edge, and "the send failed, try
        // again later" is false for it: three links are on their way
        // and each still works.
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedDirectory => {
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Warn,
                text: t.me_overview_email_refused_directory_flash.to_string(),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedNoAddress => {
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Warn,
                text: t.me_overview_email_state_no_address.to_string(),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedAlreadyVerified => {
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Info,
                text: t.me_overview_email_already_verified_flash.to_string(),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedSmtpOff => {
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Warn,
                text: t.me_overview_email_not_verified_smtp_off.to_string(),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedOutstanding => {
            let user = sui_id_store::repos::users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
            let addr = user.email.as_deref().unwrap_or("");
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Info,
                text: (t.me_overview_email_refused_outstanding_flash)(addr),
            }
        }
    };

    render_overview_with_flash(&app, user_id, jar, lang, Some(flash)).await
}

/// Shared render used by [`overview_get`] (with `flash: None`) and
/// [`email_verification_request`] (with the request's own outcome).
async fn render_overview_with_flash(
    app: &crate::AppState,
    user_id: sui_id_shared::ids::UserId,
    jar: CookieJar,
    lang: sui_id_i18n::Locale,
    flash: Option<sui_id_web::Flash>,
) -> Result<Response, HttpError> {
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let email_verification = email_verification_display(&app.db, &user).await;
    let shell = MeShellData {
        username: user.username.clone(),
        role: user.role,
        active_tab: MeTab::Overview,
    };
    let totp_enabled = user_totp::get(&app.db, user_id)
        .await
        .ok()
        .flatten()
        .map(|r| r.enabled)
        .unwrap_or(false);
    let passkey_count =
        sui_id_store::repos::user_webauthn_credentials::count_for_user(&app.db, user_id)
            .await
            .unwrap_or(0);
    let active_session_count = sessions::list_active_for_user(&app.db, user_id)
        .await
        .map(|v| v.len())
        .unwrap_or(0);
    let recent_events: Vec<sui_id_web::MeAuditEntry> = audit::recent_for_user(&app.db, user_id, 10)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| sui_id_web::MeAuditEntry {
            at: r.at,
            action: r.action,
            result: r.result,
            note: r.note,
        })
        .collect();
    let recovery_event = audit::most_recent_recovery_event_for_user(&app.db, user_id)
        .await
        .ok()
        .flatten()
        .and_then(|row| sui_id_core::recovery_link::summarize_recent_event(&row))
        .map(|summary| match summary {
            sui_id_core::recovery_link::RecoveryEventSummary::Issued { by_admin: true, at } => {
                MeRecoveryEvent::IssuedByAdmin(at)
            }
            sui_id_core::recovery_link::RecoveryEventSummary::Issued {
                by_admin: false,
                at,
            } => MeRecoveryEvent::IssuedByOperator(at),
            sui_id_core::recovery_link::RecoveryEventSummary::Completed {
                origin: sui_id_store::models::ResetTokenOrigin::Email,
                at,
            } => MeRecoveryEvent::CompletedSelfService(at),
            sui_id_core::recovery_link::RecoveryEventSummary::Completed {
                origin: sui_id_store::models::ResetTokenOrigin::Web,
                at,
            } => MeRecoveryEvent::CompletedByAdmin(at),
            sui_id_core::recovery_link::RecoveryEventSummary::Completed {
                origin: sui_id_store::models::ResetTokenOrigin::Cli,
                at,
            } => MeRecoveryEvent::CompletedByOperator(at),
        });
    let csrf_tok = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_overview(
        MeOverviewData {
            shell,
            totp_enabled,
            passkey_count,
            active_session_count,
            recent_events,
            csrf_token: csrf_tok.clone(),
            last_login_at: user.last_login_at,
            recovery_event,
            email: user.email,
            email_verification,
            flash,
        },
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, app, &csrf_tok))
}
