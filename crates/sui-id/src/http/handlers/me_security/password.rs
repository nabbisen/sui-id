//! /me/security password tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::{Form, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret;
use std::str::FromStr;
use sui_id_core::errors::CoreError;
use sui_id_shared::ids::SessionId;
use sui_id_store::repos::users;

const SESSION_COOKIE: &str = "sui_id_session";

use super::forms::*;
use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser, SessionContext};

pub async fn password_change_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let user = users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let min_len = crate::handlers::password_min_len(&app)
        .await
        .map_err(HttpError::html)?;
    let token = csrf::ensure_token(&jar);
    let html = sui_id_web::render_password_change(
        sui_id_web::PasswordChangeData {
            username: user.username,
            role: user.role,
            holds_second_factor,
            revoke_others_default: true,
            password_min_length: min_len,
        },
        None,
        token.clone(),
        lang,
    );
    let resp = Html(html).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn password_change_post(
    state_ext: AppStateExt,
    SessionContext {
        user_id,
        session_id: _session_id,
    }: SessionContext,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Form(form): Form<PasswordChangeForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let min_len = crate::handlers::password_min_len(&app)
        .await
        .map_err(HttpError::html)?;

    // Order of checks:
    //
    // 1. CSRF first — cheap and protects every other check from
    //    being driven from a hostile origin.
    // 2. Rate limit second, sharing the Login bucket. Even though
    //    the caller already has a valid session, we don't want
    //    someone with a stolen cookie to grind the
    //    `current_password` field at unbounded rate.
    // 3. UI-level mismatch check (new vs confirm) before we go to
    //    the database — pure form ergonomics.
    // 4. The actual password change in `core::me_security`, which
    //    verifies `current_password` against the stored hash and
    //    enforces the policy on the new one.
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::Login,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    if form.new_password.expose_secret() != form.confirm_password.expose_secret() {
        return Err(HttpError::html(CoreError::BadRequest(
            "new password and confirmation do not match".into(),
        )));
    }

    let revoke_others = form.revoke_others.is_some();

    // Pull the current session id from the cookie so we can keep
    // it alive across the sweep. If the cookie isn't there we'd
    // have failed `CurrentUser` already, but be explicit.
    let raw_session = jar
        .get(SESSION_COOKIE)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| HttpError::html(CoreError::Unauthenticated))?;
    let keep = SessionId::from_str(&raw_session)
        .map_err(|_| HttpError::html(CoreError::Unauthenticated))?;

    // RFC 003: load HIBP settings from the DB for this request.
    let hibp_mode = sui_id_store::repos::server_settings::get(&app.db)
        .await
        .map(|s| s.hibp_mode)
        .unwrap_or_default();

    // RFC 081: SelfActor scopes the call to this user only.
    let self_actor = sui_id_core::actor::Actor::from_session(
        user_id,
        // Role doesn't matter for SelfActor; User is a safe floor.
        sui_id_store::models::Role::User,
        keep,
        // RFC 155 D7: irrelevant to SelfActor, same as the role above.
        false,
    )
    .into_self();

    let change_result = sui_id_core::me_security::change_password_self(
        &app.db,
        &app.clock,
        Some(app.hibp_client.as_ref()),
        hibp_mode,
        &self_actor,
        form.current_password.expose_secret(),
        form.new_password.expose_secret(),
        Some(keep),
        revoke_others,
        min_len,
    )
    .await;
    let report = match change_result {
        Ok(report) => report,
        // RFC 151 §3 / RFC 003 requirement 3: re-show the form naming
        // the actual refusal, the same as the password-reset page does
        // for the same two refusal shapes — not a generic error page,
        // which told nothing about what to do differently.
        Err(e) => {
            let flash_text = crate::handlers::password_length_refusal(&e, lang)
                .or_else(|| crate::handlers::password_breach_refusal(&e, lang));
            let Some(flash_text) = flash_text else {
                return Err(HttpError::html(e));
            };
            let user = users::get(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let holds_second_factor = users::holds_second_factor(&app.db, user_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let token = csrf::ensure_token(&jar);
            let html = sui_id_web::render_password_change(
                sui_id_web::PasswordChangeData {
                    username: user.username,
                    role: user.role,
                    holds_second_factor,
                    revoke_others_default: revoke_others,
                    password_min_length: min_len,
                },
                Some(sui_id_web::Flash {
                    kind: sui_id_web::FlashKind::Warn,
                    text: flash_text,
                }),
                token.clone(),
                lang,
            );
            return Ok(with_csrf_cookie(
                (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response(),
                &app,
                &token,
            ));
        }
    };

    let _ = report; // counts are in the audit event already; nothing to surface

    // Post-change notification mail (best-effort). The user just
    // changed their password from a known-authenticated session;
    // sending a confirmation to their email is the standard
    // self-defence against an attacker who silently cycled
    // someone else's password. Failures here do not roll the
    // change back — the change itself is audited; a notice that
    // fails to enqueue is only logged as a warning below, not
    // audited.
    //
    // The call below enqueues through `app.mailer`
    // (`AppState::mailer`, `OutboxMailSender` in production); it
    // does not dial out itself. The actual send happens later,
    // inside `OutboxWorker`'s own session-timeout bound, not here.
    if let Ok(Some(user_row)) = sui_id_store::repos::users::find_by_id_opt(&app.db, user_id).await
        && let Some(email) = user_row.email.as_deref()
    {
        // Recipient's preferred locale, falling through to
        // the server default if unset. Resolved here rather
        // than inside `notify_password_changed` so that
        // function stays a pure builder.
        let recipient_locale = user_row
            .preferred_lang
            .as_deref()
            .and_then(sui_id_i18n::Locale::parse)
            .unwrap_or_default();
        if let Err(e) = sui_id_core::forgot_password::notify_password_changed(
            app.mailer.as_ref(),
            email,
            &user_row.display_name,
            recipient_locale,
        )
        .await
        {
            tracing::warn!(
                error = %e,
                "failed to send password-change notification"
            );
        }
    }
    Ok(Redirect::to("/me/security?msg=password_changed").into_response())
}

// =====================================================================
// RFC 040 — /me/security tabbed pages
// =====================================================================
