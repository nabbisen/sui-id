//! /me/security overview tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::{ExposeSecret, SecretString};
use sui_id_core::errors::CoreError;
use sui_id_store::repos::{audit, sessions, user_totp};

use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser};
use sui_id_store::models::UserSource;
use sui_id_web::pages::{
    EmailVerificationDisplay, MeEmailChangeConfirmData, MeEmailChangeFormData, MeOverviewData,
    MeRecoveryEvent, MeShellData, MeTab, PendingEmailChangeDisplay,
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

/// Renders `GET /me/security/email/change`'s own page (0.97.0 R7):
/// shared by the GET handler itself, a forged confirm-screen POST from
/// an account this gate finds `Unavailable` for (dispatch §3.2), and the
/// existing refusals that write nothing (RFC 101 series 2: invalid
/// address, same as current, too many requests; 0.97.0 R7:
/// `Unavailable`). `factor_add_proof_for_page` decides whether the page
/// shows the form or, for a federated account with no second factor,
/// one sentence instead.
async fn render_email_change_form_page(
    app: &crate::state::AppState,
    jar: &CookieJar,
    user_id: sui_id_shared::ids::UserId,
    lang: sui_id_i18n::Locale,
    flash: Option<sui_id_web::Flash>,
) -> Result<Response, HttpError> {
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let proof = crate::handlers::factor_add_proof_for_page(app, user_id).await;
    let shell = MeShellData {
        username: user.username,
        role: user.role,
        active_tab: MeTab::Overview,
    };
    let token = csrf::ensure_token(jar);
    let resp = axum::response::Html(sui_id_web::render_me_email_change_form(
        MeEmailChangeFormData {
            shell,
            csrf_token: token.clone(),
            flash,
            proof,
        },
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, app, &token))
}

/// `GET /me/security/email/change` (RFC 101 series 2, R4, dispatch
/// §3.3): behind a fresh step-up, same gate as the rename form. A
/// stale session for an account with a second factor is challenged as
/// before; an account with none is never challenged here (0.97.0 R7
/// gates the real submit, not this read-only page) and instead sees the
/// form, or, if federated, one sentence instead of it.
pub async fn email_change_form_get(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    if let Err(redirect) =
        crate::handlers::require_fresh_step_up(&app, &ctx, "/me/security/email/change").await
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
/// `POST /me/security/email/change` below. 0.97.0 R7: a federated
/// account with no second factor is refused here too (the same
/// sentence as the GET), so a forged POST gets nowhere; a local or
/// directory account with none sees the current-password field on this
/// screen, carried by `proof`.
pub async fn email_change_confirm_screen_post(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<EmailChangeConfirmScreenForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    if let Err(redirect) =
        crate::handlers::require_fresh_step_up(&app, &ctx, "/me/security/email/change").await
    {
        return Ok(redirect);
    }
    let proof = crate::handlers::factor_add_proof_for_page(&app, ctx.user_id).await;
    if proof == sui_id_web::FactorAddProof::Unavailable {
        return render_email_change_form_page(&app, &jar, ctx.user_id, lang, None).await;
    }
    let user = sui_id_store::repos::users::get(&app.db, ctx.user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let shell = MeShellData {
        username: user.username.clone(),
        role: user.role,
        active_tab: MeTab::Overview,
    };
    let token = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_email_change_confirm(
        MeEmailChangeConfirmData {
            shell,
            new_address: form.new_address,
            current_address: user.email,
            csrf_token: token.clone(),
            proof,
            wrong_password: false,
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
    /// 0.97.0 R7: required when the account has no second factor yet —
    /// a fresh step-up is a no-op for such an account, so this is what
    /// proves the request isn't a stolen session alone (RFC 102 B7's
    /// own proof for adding a factor, reused here for changing the
    /// recovery address).
    #[serde(default)]
    pub current_password: Option<SecretString>,
}

/// `POST /me/security/email/change` (dispatch §3.3; 0.97.0 R7). Behind
/// CSRF, `RateLimitKey::EmailChange`, and the first-factor gate: a
/// fresh step-up for an account with a second factor, `current_password`
/// otherwise (the same proof RFC 102 B7 asks for when adding one — R7's
/// own reason: step-up alone is a no-op for such an account, so a
/// stolen session alone used to be sufficient). A wrong password
/// re-renders the *confirm screen*, with the address and one sentence,
/// and records nothing. A refusal that writes nothing for another
/// reason (federated with no second factor, directory, invalid address,
/// same as current, too many requests) re-renders the *form*, or, for a
/// federated account with none, the sentence instead of it. A request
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
    let factor_outcome = match crate::handlers::require_first_factor_for_email_change(
        &app,
        &ctx,
        ip,
        lang,
        "/me/security/email/change",
        form.current_password.as_ref().map(|s| s.expose_secret()),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(resp) => return Ok(resp),
    };
    match factor_outcome {
        crate::handlers::EmailChangeFactorOutcome::Verified => {}
        crate::handlers::EmailChangeFactorOutcome::Unavailable => {
            return render_email_change_form_page(&app, &jar, ctx.user_id, lang, None).await;
        }
        crate::handlers::EmailChangeFactorOutcome::WrongPassword => {
            let user = sui_id_store::repos::users::get(&app.db, ctx.user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
            let shell = MeShellData {
                username: user.username.clone(),
                role: user.role,
                active_tab: MeTab::Overview,
            };
            let token = csrf::ensure_token(&jar);
            let resp = axum::response::Html(sui_id_web::render_me_email_change_confirm(
                MeEmailChangeConfirmData {
                    shell,
                    new_address: form.new_address,
                    current_address: user.email,
                    csrf_token: token.clone(),
                    proof: sui_id_web::FactorAddProof::Password,
                    wrong_password: true,
                },
                lang,
            ))
            .into_response();
            return Ok(with_csrf_cookie(resp, &app, &token));
        }
    }
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::EmailChange,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    let ip_str = ip.to_string();
    let outcome = sui_id_core::email_change::request_change(
        &app.db,
        &app.clock,
        app.mailer.as_ref(),
        app.issuer(),
        ctx.user_id,
        ctx.user_id,
        None,
        &form.new_address,
        Some(&ip_str),
    )
    .await
    .map_err(|e| HttpError::html(e).with_lang(lang))?;

    let t = lang.strings();
    let refusal_text = match outcome {
        sui_id_core::email_change::RequestChangeOutcome::RefusedDirectory => {
            Some(t.me_overview_email_refused_directory_flash)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedInvalidAddress => {
            Some(t.me_email_change_refused_invalid_address)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedSameAddress => {
            Some(t.me_email_change_refused_same_address)
        }
        sui_id_core::email_change::RequestChangeOutcome::RefusedTooManyRequests => {
            Some(t.me_email_change_refused_too_many)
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
    .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;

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
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let email_verification = email_verification_display(&app.db, &user).await;
    let pending_email_change = pending_email_change_display(&app.db, user_id, app).await;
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
            pending_email_change,
            flash,
        },
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, app, &csrf_tok))
}
