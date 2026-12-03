//! `GET`/`POST /verify-email` (RFC 101 R3's dispatch §3.4, F1).
//!
//! Public route: the server never requires a session to *reach* this
//! page (D1's 2026-12-01 amendment puts the account check on the
//! page's content, not on routing), but confirming needs one — a
//! verification link proves the account holder, not only the
//! address. The token travels in the link's fragment
//! (`/verify-email#t=<token>`), which the server never sees on `GET`;
//! `verify-email.js` moves it into the `POST` form field.

use crate::errors::HttpError;
use crate::handlers::AppStateExt;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret;
use serde::Deserialize;
use sui_id_core::errors::CoreError;
use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::repos::{email_verification_tokens, users};
use sui_id_web::VerifyEmailOutcome;

/// Like `CurrentUser`, but tolerates an absent or unusable session
/// instead of refusing the request — this page's `GET` renders
/// different, equally valid content either way (RFC 101 R3's dispatch
/// §3.4: signed in shows the confirm form, signed out asks for a
/// sign-in first).
async fn optional_current_user(app: &crate::state::AppState, jar: &CookieJar) -> Option<UserId> {
    let raw = jar.get(crate::handlers::SESSION_COOKIE)?;
    let id: SessionId = raw.value().parse().ok()?;
    sui_id_core::session::resolve(&app.db, &app.clock, id)
        .await
        .ok()
}

// ---------- GET /verify-email ----------

pub async fn verify_email_get(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let Some(user_id) = optional_current_user(&app, &jar).await else {
        let html = sui_id_web::render_verify_email_signed_out(lang);
        return Ok(Html(html).into_response());
    };
    let user = users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let display =
        crate::handlers::me_security::overview::email_verification_display(&app.db, &user).await;
    let current_address = user.email.unwrap_or_default();
    let csrf_tok = crate::csrf::ensure_token(&jar);
    let html = sui_id_web::render_verify_email_signed_in(
        display,
        current_address,
        String::new(),
        csrf_tok.clone(),
        lang,
    );
    Ok(crate::handlers::admin::with_csrf_cookie(
        Html(html).into_response(),
        &app,
        &csrf_tok,
    ))
}

// ---------- POST /verify-email ----------

#[derive(Debug, Deserialize)]
pub struct VerifyEmailForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub token: secrecy::SecretString,
}

pub async fn verify_email_post(
    state_ext: AppStateExt,
    crate::handlers::CurrentUser(user_id): crate::handlers::CurrentUser,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<VerifyEmailForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let result = |outcome: VerifyEmailOutcome| {
        Ok(Html(sui_id_web::render_verify_email_result(outcome, lang)).into_response())
    };

    // A plain, unguarded lookup: a fast-path classifier for which
    // refusal page to show, never the authority for whether the
    // confirmation takes effect. `U42::verify_email`'s own guarded
    // `UPDATE` (RFC 103 D13's pattern) re-checks ownership, validity
    // and the address match atomically; this lookup can race it
    // harmlessly in either direction.
    let token_hash = sui_id_core::email_verification::hash_token(form.token.expose_secret());
    let row = email_verification_tokens::find_by_hash(&app.db, &token_hash)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let Some(row) = row else {
        return result(VerifyEmailOutcome::InvalidOrExpired);
    };
    let now = app.clock.now();
    if row.consumed_at.is_some() || row.revoked_at.is_some() || row.expires_at <= now {
        return result(VerifyEmailOutcome::InvalidOrExpired);
    }
    // Step 3 (§3.4): issued for another account. Refuse without
    // consuming — the token stays usable by the account it was
    // actually issued for. Names no account or address.
    if row.user_id != user_id {
        return result(VerifyEmailOutcome::WrongAccount);
    }
    // Step 4: the account's address has moved on since the link was
    // issued. Refuse AND revoke — this link must never be
    // presentable again, even though this request didn't consume it.
    let user = users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    if Some(&row.address_normalized) != user.email_normalized.as_ref() {
        email_verification_tokens::revoke(&app.db, row.id, now)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
        return result(VerifyEmailOutcome::AddressChanged);
    }

    match sui_id_store::commands::verify_email(&app.db, user_id, row.id, now).await {
        Ok(_) => result(VerifyEmailOutcome::Verified),
        // The guarded UPDATE lost a race (replay, concurrent revoke,
        // or the account/address changed between the reads above and
        // the transaction): the same page as an ordinary invalid link.
        Err(_) => result(VerifyEmailOutcome::InvalidOrExpired),
    }
}
