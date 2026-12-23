//! /me/security overview tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use sui_id_core::errors::CoreError;
use sui_id_store::repos::{audit, sessions, user_totp};

use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser};
use sui_id_store::models::UserSource;
use sui_id_web::pages::{
    EmailVerificationDisplay, MeEmailChangeConfirmData, MeEmailChangeFormData, MeOverviewData,
    MeRecoveryEvent, MeShellData, MeTab, PendingEmailChangeDisplay,
};

/// `0.100.0` conformance follow-up (F2): whether the server can send
/// mail at all, read once and shared by the self-service overview page
/// and the administrator's user-detail page, so neither offers a
/// "Change email" button that `request_change`'s own `RefusedSmtpOff`
/// would immediately refuse.
pub(crate) async fn smtp_enabled(db: &sui_id_store::Database) -> bool {
    sui_id_store::repos::smtp_config::get(db)
        .await
        .ok()
        .flatten()
        .map(|c| c.enabled)
        .unwrap_or(false)
}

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
    EmailVerificationDisplay::NotVerified {
        smtp_enabled: smtp_enabled(db).await,
    }
}

/// RFC 101 series 2 (R4/R5): the account's pending email change, as the
/// overview page and the admin user page both show it. Shared by both,
/// so the two pages cannot drift on what counts as "live".
pub(crate) async fn pending_email_change_display(
    db: &sui_id_store::Database,
    user_id: sui_id_shared::ids::UserId,
    app: &crate::AppState,
) -> Option<PendingEmailChangeDisplay> {
    sui_id_store::repos::email_change_requests::find_live_for_user(db, user_id, app.clock.now())
        .await
        .ok()
        .flatten()
        .map(|row| PendingEmailChangeDisplay {
            new_address: row.new_address,
            expires_at: row.expires_at,
        })
}

/// `?msg=` on `GET /me/security/overview` (RFC 108 C4): set by
/// `password_change_post`'s own redirect, following the
/// `?passkey_notice=` pattern (`me_security/passkey.rs`).
#[derive(Debug, serde::Deserialize, Default)]
pub struct OverviewNoticeQuery {
    #[serde(default)]
    pub msg: Option<String>,
}

/// `password_changed` is the only value `password_change_post` ever
/// sends; a hand-typed or bookmarked value is not otherwise
/// protected against, same as `?passkey_notice=` — an unrecognised
/// one shows no flash at all.
fn overview_notice_flash(
    notice: &OverviewNoticeQuery,
    t: &'static sui_id_i18n::Strings,
) -> Option<sui_id_web::Flash> {
    match notice.msg.as_deref() {
        Some("password_changed") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: t.me_overview_password_changed_notice.to_owned(),
        }),
        _ => None,
    }
}

/// `GET /me/security` — the account overview page.
pub async fn overview_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
    axum::extract::Query(notice): axum::extract::Query<OverviewNoticeQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let flash = overview_notice_flash(&notice, req_locale.strings());
    render_overview_with_flash(&app, user_id, jar, req_locale, flash).await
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
    .map_err(HttpError::html)?;

    let t = lang.strings();
    let flash = match outcome {
        sui_id_core::email_verification::VerificationRequestOutcome::Sent => {
            let user = sui_id_store::repos::users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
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
            // G1: the same fault as the button-replacing line below --
            // an administrator reading this is the one reader who can
            // fix it, so they get the setting, not "ask an
            // administrator". Reachable only by a crafted POST, since
            // the button this form needs is itself not offered with
            // SMTP off, but the same rule still applies to it.
            let user = sui_id_store::repos::users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let text = if user.role == sui_id_store::models::Role::Admin {
                t.me_overview_email_not_verified_smtp_off_admin
            } else {
                t.me_overview_email_not_verified_smtp_off
            };
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Warn,
                text: text.to_string(),
            }
        }
        sui_id_core::email_verification::VerificationRequestOutcome::RefusedOutstanding => {
            let user = sui_id_store::repos::users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let addr = user.email.as_deref().unwrap_or("");
            sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Info,
                text: (t.me_overview_email_refused_outstanding_flash)(addr),
            }
        }
    };

    render_overview_with_flash(&app, user_id, jar, lang, Some(flash)).await
}

/// Renders `GET /me/security/email/change`'s own page (0.97.0 R7):
/// shared by the GET handler itself and the existing refusals that
/// write nothing (RFC 101 series 2: invalid address, same as current,
/// too many requests).
async fn render_email_change_form_page(
    app: &crate::state::AppState,
    jar: &CookieJar,
    user_id: sui_id_shared::ids::UserId,
    lang: sui_id_i18n::Locale,
    flash: Option<sui_id_web::Flash>,
) -> Result<Response, HttpError> {
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let shell = MeShellData {
        username: user.username,
        role: user.role,
        active_tab: MeTab::Overview,
        holds_second_factor,
    };
    let token = csrf::ensure_token(jar);
    let resp = axum::response::Html(sui_id_web::render_me_email_change_form(
        MeEmailChangeFormData {
            shell,
            csrf_token: token.clone(),
            flash,
        },
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, app, &token))
}

/// `GET /me/security/email/change` (RFC 101 series 2, R4, dispatch
/// §3.3): behind a fresh step-up (RFC 154 D1: now a real gate for a
/// no-factor local or directory account too, not a no-op; RFC 154 stage
/// 2 D4: a federated account with no second factor proves itself
/// through the step-up page's own `Provider` view, through this same
/// gate).
pub async fn email_change_form_get(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // F2: checked before the step-up, not after -- a bookmarked or
    // typed URL must not send the account holder through a step-up
    // for a change `request_change` would refuse regardless. The
    // overview page already carries the explanatory line in place of
    // the button that would otherwise have led here.
    if !smtp_enabled(&app.db).await {
        return Ok(Redirect::to("/me/security/overview").into_response());
    }
    if let Err(redirect) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ChangeOwnEmail,
    )
    .await
    {
        return Ok(redirect);
    }
    render_email_change_form_page(&app, &jar, ctx.user_id, lang, None).await
}

#[derive(Debug, serde::Deserialize)]
pub struct EmailChangeConfirmScreenForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub new_address: String,
}

/// `POST /me/security/email/change/confirm` (dispatch §3.3): writes
/// nothing. The real submit is this screen's own form action,
/// `POST /me/security/email/change` below. Every account proved itself
/// (second factor, first-factor password, or RFC 154 stage 2's
/// federated proof) on the shared step-up page already, so this screen
/// carries no password field of its own.
pub async fn email_change_confirm_screen_post(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<EmailChangeConfirmScreenForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    if let Err(redirect) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ChangeOwnEmail,
    )
    .await
    {
        return Ok(redirect);
    }
    let user = sui_id_store::repos::users::get(&app.db, ctx.user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, ctx.user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let shell = MeShellData {
        username: user.username.clone(),
        role: user.role,
        active_tab: MeTab::Overview,
        holds_second_factor,
    };
    let token = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_email_change_confirm(
        MeEmailChangeConfirmData {
            shell,
            new_address: form.new_address,
            current_address: user.email,
            csrf_token: token.clone(),
        },
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Debug, serde::Deserialize)]
pub struct EmailChangeSubmitForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub new_address: String,
}

/// `POST /me/security/email/change` (dispatch §3.3; RFC 154 D1/D6).
/// Behind CSRF, `RateLimitKey::EmailChange`, and the shared step-up
/// gate: a fresh step-up proves it now for every account, with or
/// without a second factor (D1), federated or not (RFC 154 stage 2,
/// D4) — this handler no longer checks a credential itself. A request
/// that commits -- `Sent` or `MailFailed` -- re-renders the overview
/// page, the same shape `email_verification_request` above uses.
pub async fn email_change_post(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<EmailChangeSubmitForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    if let Err(resp) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ChangeOwnEmail,
    )
    .await
    {
        return Ok(resp);
    }
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::EmailChange,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    let ip_str = ip.to_string();
    let outcome = match sui_id_core::email_change::request_change(
        &app.db,
        &app.clock,
        app.mailer.as_ref(),
        app.issuer(),
        ctx.user_id,
        ctx.user_id,
        None,
        &form.new_address,
        Some(&ip_str),
        ctx.session_id,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            return crate::handlers::gated_command_error(
                e,
                &crate::handlers::StepUpTarget::ChangeOwnEmail,
            );
        }
    };

    let t = lang.strings();
    let refusal_text = match outcome {
        sui_id_core::email_change::RequestChangeOutcome::RefusedDirectory => {
            Some(t.me_overview_email_refused_directory_flash)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedInvalidAddress => {
            // F3: one wording for this refusal everywhere, not a second
            // English literal for the same `check_address` failure.
            Some(t.invalid_email_address_flash)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedSameAddress => {
            Some(t.me_email_change_refused_same_address)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedTooManyRequests => {
            Some(t.me_email_change_refused_too_many)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedSmtpOff => {
            // G1: an administrator reading this on their own account is
            // the one reader who can fix it -- point them at the
            // setting rather than telling them to ask themselves.
            let user = sui_id_store::repos::users::get(&app.db, ctx.user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            Some(if user.role == sui_id_store::models::Role::Admin {
                t.me_email_change_refused_smtp_off_admin
            } else {
                t.me_email_change_refused_smtp_off
            })
        }
        sui_id_core::email_change::RequestChangeOutcome::Sent
        | sui_id_core::email_change::RequestChangeOutcome::MailFailed => None,
        sui_id_core::email_change::RequestChangeOutcome::RefusedOwnAccount => {
            unreachable!("this handler always passes admin_id: None to request_change")
        }
    };
    if let Some(text) = refusal_text {
        return render_email_change_form_page(
            &app,
            &jar,
            ctx.user_id,
            lang,
            Some(sui_id_web::Flash {
                kind: sui_id_web::FlashKind::Warn,
                text: text.to_string(),
            }),
        )
        .await;
    }

    let flash = match outcome {
        sui_id_core::email_change::RequestChangeOutcome::Sent => sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: (t.me_overview_email_change_sent_flash)(&form.new_address),
        },
        sui_id_core::email_change::RequestChangeOutcome::MailFailed => sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Error,
            text: t.me_overview_email_send_failed_flash.to_string(),
        },
        _ => unreachable!("refusals handled above"),
    };
    render_overview_with_flash(&app, ctx.user_id, jar, lang, Some(flash)).await
}

#[derive(Debug, serde::Deserialize)]
pub struct EmailChangeCancelForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

/// `POST /me/security/email/change/cancel` (dispatch §3.5): CSRF only,
/// no step-up -- cancelling only removes a pending change. Cancelling
/// nothing is not an error (`cancel_email_change` returns `Ok(None)`);
/// the page shows no flash in that case.
pub async fn email_change_cancel_post(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<EmailChangeCancelForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let cancelled = sui_id_store::commands::cancel_email_change(
        &app.db,
        user_id,
        None,
        user_id,
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?;

    let t = lang.strings();
    let flash = cancelled.map(|_| sui_id_web::Flash {
        kind: sui_id_web::FlashKind::Info,
        text: t.me_overview_email_change_cancelled_flash.to_string(),
    });

    render_overview_with_flash(&app, user_id, jar, lang, flash).await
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
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let email_verification = email_verification_display(&app.db, &user).await;
    let pending_email_change = pending_email_change_display(&app.db, user_id, app).await;
    let smtp_is_enabled = smtp_enabled(&app.db).await;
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
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let shell = MeShellData {
        username: user.username.clone(),
        role: user.role,
        active_tab: MeTab::Overview,
        holds_second_factor,
    };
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
            pending_email_change,
            flash,
            smtp_enabled: smtp_is_enabled,
        },
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, app, &csrf_tok))
}
