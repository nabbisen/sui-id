//! Forgot-password / reset-password endpoints.
//!
//! User-facing flow:
//!
//!   GET  /forgot-password           — render request form
//!   POST /forgot-password           — accepts, hands the per-address work
//!                                       off to a detached task, and
//!                                       responds immediately with a fixed
//!                                       200 + neutral message (RFC 124 D1:
//!                                       no classification on the request
//!                                       path, so there is nothing here for
//!                                       a caller to measure)
//!   GET  /reset-password            — render new-password form; the token
//!                                       arrives in the link's fragment
//!                                       (`#t=<token>`) or is pasted
//!   POST /reset-password            — verify token, set new password, redirect
//!
//! RFC 103 D10: the token never travels in a URL the server sees. A
//! `GET /reset-password?token=…` (an old-format link) is not processed; it
//! renders the "request a new link" page.
//!
//! All four are unauthenticated (no session required); the second
//! pair is gated by token possession.
//!
//! ## Feature gating
//!
//! When SMTP is unconfigured / disabled, all four endpoints return
//! 404. The forgot-password form simply does not exist in that
//! deployment. This avoids the awkward mid-state where the form
//! renders but submitting it silently no-ops.

use crate::errors::HttpError;
use crate::handlers::{AppStateExt, ClientIp};
use crate::{csrf, handlers::admin::with_csrf_cookie};
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sui_id_core::errors::CoreError;
use sui_id_web::{Flash, FlashKind};

async fn smtp_active(db: &sui_id_store::Database) -> Result<bool, HttpError> {
    let cfg = sui_id_store::repos::smtp_config::get(db)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    Ok(cfg.map(|c| c.enabled).unwrap_or(false))
}

fn smtp_required_or_404(active: bool) -> Result<(), HttpError> {
    if !active {
        Err(HttpError::not_found_html())
    } else {
        Ok(())
    }
}

/// For the sign-in page: a failed read shows no link, and never stops
/// the sign-in page itself.
pub(crate) async fn reset_by_mail(db: &sui_id_store::Database) -> bool {
    smtp_active(db).await.unwrap_or(false)
}

// ---------- GET /forgot-password ----------

pub async fn forgot_password_get(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    smtp_required_or_404(smtp_active(&app.db).await?)?;
    let token = csrf::ensure_token(&jar);
    let html = sui_id_web::render_forgot_password(token.clone(), None, lang);
    Ok(with_csrf_cookie(Html(html).into_response(), &app, &token))
}

// ---------- POST /forgot-password ----------

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub email: String,
}

pub async fn forgot_password_post(
    state_ext: AppStateExt,
    ClientIp(ip): ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<ForgotPasswordForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    smtp_required_or_404(smtp_active(&app.db).await?)?;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::ForgotPassword,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    // RFC 124 D1 (stage 2): the request path performs no classification.
    // It durably records that a recovery was requested for the submitted
    // address — unconditionally, with no lookup and no branch on whether
    // the address belongs to an account — then responds.
    // `ForgotPasswordWorker` claims this row afterward and does everything
    // that used to run inline: the source and credential checks, the
    // outstanding-token throttle, the token, the mail. Recording here,
    // synchronously, rather than spawning a detached task (considered and
    // rejected — see the handoff) means a process restart between this
    // response and the worker draining the row does not lose the request:
    // the row is still there, `pending`, to claim.
    let ip_str = ip.to_string();
    sui_id_store::repos::forgot_password_requests::record(
        &app.db,
        sui_id_shared::ids::ForgotPasswordRequestId::new(),
        form.email.clone(),
        Some(ip_str),
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?;

    // Always return the same neutral acknowledgement.
    let token = csrf::ensure_token(&jar);
    let html = sui_id_web::render_forgot_password_sent(lang);
    Ok(with_csrf_cookie(Html(html).into_response(), &app, &token))
}

// ---------- GET /reset-password ----------

#[derive(Debug, Deserialize)]
pub struct ResetTokenQuery {
    #[serde(default)]
    pub token: SecretString,
}

pub async fn reset_password_get(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Query(q): Query<ResetTokenQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // RFC 103: completion needs no mail. An administrator- or operator-issued
    // link must be redeemable on an instance with no SMTP configured, and
    // with SMTP off no email-origin token can exist (`/forgot-password` keeps
    // its gate, because it sends mail).
    let token = csrf::ensure_token(&jar);
    // RFC 103 D10: a token in the query string has already reached every
    // access log on the way here. Do not process it; ask for a new link.
    if !q.token.expose_secret().is_empty() {
        let html = sui_id_web::render_reset_password_invalid(lang);
        return Ok(with_csrf_cookie(Html(html).into_response(), &app, &token));
    }
    let min_len = crate::handlers::password_min_len(&app)
        .await
        .map_err(HttpError::html)?;
    let html = sui_id_web::render_reset_password(String::new(), token.clone(), None, lang, min_len);
    Ok(with_csrf_cookie(Html(html).into_response(), &app, &token))
}

// ---------- POST /reset-password ----------

#[derive(Debug, Deserialize)]
pub struct ResetPasswordForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub token: SecretString,
    pub password: SecretString,
    pub confirm_password: SecretString,
}

pub async fn reset_password_post(
    state_ext: AppStateExt,
    ClientIp(ip): ClientIp,
    request_id: Option<axum::Extension<crate::request_id::RequestId>>,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<ResetPasswordForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // No SMTP requirement here either: see `reset_password_get`.
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    let t = lang.strings();
    let min_len = crate::handlers::password_min_len(&app)
        .await
        .map_err(HttpError::html)?;

    if form.password.expose_secret() != form.confirm_password.expose_secret() {
        let token = csrf::ensure_token(&jar);
        let flash = Flash {
            kind: FlashKind::Warn,
            text: t.password_mismatch_flash.into(),
        };
        let html = sui_id_web::render_reset_password(
            form.token.expose_secret().to_owned(),
            token.clone(),
            Some(flash),
            lang,
            min_len,
        );
        return Ok(with_csrf_cookie(
            (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response(),
            &app,
            &token,
        ));
    }

    // RFC 003: load HIBP settings for this request.
    let hibp_mode = sui_id_store::repos::server_settings::get(&app.db)
        .await
        .map(|s| s.hibp_mode)
        .unwrap_or_default();

    let ip_str = ip.to_string();
    match sui_id_core::forgot_password::consume_and_reset_password(
        &app.db,
        &app.clock,
        app.mailer.as_ref(),
        Some(app.hibp_client.as_ref()),
        hibp_mode,
        form.token.expose_secret(),
        form.password.expose_secret(),
        Some(&ip_str),
        min_len,
    )
    .await
    {
        // RFC 118 D4: the confirmation is the response itself, not a redirect
        // (nothing read `?reset=ok`, so this flow had none). It is built only
        // here, after the completion consumed the token, from a snapshot the
        // completion's own transaction took; no other response can carry it.
        // `no-store` comes from the route layer; the referrer policy is added
        // here because this page states something about the account.
        Ok(done) => {
            let html = sui_id_web::render_reset_password_done(
                sui_id_web::ResetDoneData {
                    lockout_cleared: done.lockout_cleared,
                    second_factor_lock_until: done.second_factor_lock_until,
                },
                lang,
            );
            let mut resp = Html(html).into_response();
            resp.headers_mut().insert(
                axum::http::header::REFERRER_POLICY,
                axum::http::HeaderValue::from_static("no-referrer"),
            );
            Ok(resp)
        }
        // Password-policy and breach refusals happen before the token is
        // looked up, so the link is still good: re-show the form with the
        // reason and let the user choose another password.
        Err(
            other @ (CoreError::BadRequest(_)
            | CoreError::PasswordTooShort { .. }
            | CoreError::PasswordTooLong { .. }
            | CoreError::PasswordBreached),
        ) => {
            let token = csrf::ensure_token(&jar);
            let flash = Flash {
                kind: FlashKind::Warn,
                text: friendly(&other, lang),
            };
            let html = sui_id_web::render_reset_password(
                form.token.expose_secret().to_owned(),
                token.clone(),
                Some(flash),
                lang,
                min_len,
            );
            Ok(with_csrf_cookie(
                (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response(),
                &app,
                &token,
            ))
        }
        // RFC 103 D13: every other completion failure — unknown, used or
        // expired token, ineligible user, storage error — gets the same
        // invalid-link response. The cause is logged; the token is not.
        // An unusable link is an ordinary outcome anyone can trigger and
        // repeat, so it is logged at info; a storage or internal failure
        // stays at error.
        Err(err) => {
            let request_id = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
            if matches!(err, CoreError::InvalidCredentials) {
                tracing::info!(
                    request_id,
                    "password reset completion refused: the link is unknown, used or expired"
                );
            } else {
                tracing::error!(
                    request_id,
                    error = %err,
                    detail = ?err,
                    "password reset completion refused"
                );
            }
            let html = sui_id_web::render_reset_password_invalid(lang);
            Ok((axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response())
        }
    }
}

fn friendly(e: &CoreError, lang: sui_id_i18n::Locale) -> String {
    // RFC 151 §3: localized, naming the bound that was checked against.
    if let Some(text) = crate::handlers::password_length_refusal(e, lang) {
        return text;
    }
    // RFC 003 requirement 3: the same localized breach-refusal text
    // every other entry point renders, not an echoed English literal.
    if let Some(text) = crate::handlers::password_breach_refusal(e, lang) {
        return text;
    }
    let t = lang.strings();
    match e {
        CoreError::BadRequest(msg) => msg.clone(),
        _ => t.reset_password_failed_flash.into(),
    }
}
