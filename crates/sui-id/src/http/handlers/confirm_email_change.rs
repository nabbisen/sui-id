//! `GET`/`POST /confirm-email-change` (RFC 101 series 2, R4/R5, dispatch
//! §3.4).
//!
//! Public route, mirroring `verify_email.rs` exactly: the server never
//! requires a session to *reach* this page (D1's 2026-12-01 amendment
//! puts the account check on the page's content, not on routing), but
//! confirming needs one. The token travels in the link's fragment
//! (`/confirm-email-change#t=<token>`), which the server never sees on
//! `GET`; `confirm-email-change.js` moves it into the `POST` form field.

use crate::errors::HttpError;
use crate::handlers::AppStateExt;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret;
use serde::Deserialize;
use sui_id_core::errors::CoreError;
use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::repos::{email_change_requests, users};
use sui_id_web::ConfirmEmailChangeOutcome;

/// Like `verify_email`'s own helper: tolerates an absent or unusable
/// session instead of refusing the request.
async fn optional_current_user(app: &crate::state::AppState, jar: &CookieJar) -> Option<UserId> {
    let raw = jar.get(crate::handlers::SESSION_COOKIE)?;
    let id: SessionId = raw.value().parse().ok()?;
    sui_id_core::session::resolve(&app.db, &app.clock, id)
        .await
        .ok()
}

// ---------- GET /confirm-email-change ----------

pub async fn confirm_email_change_get(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let Some(user_id) = optional_current_user(&app, &jar).await else {
        let html = sui_id_web::render_verify_email_signed_out(lang);
        return Ok(Html(html).into_response());
    };
    let live = email_change_requests::find_live_for_user(&app.db, user_id, app.clock.now())
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let user = users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let live_pair = live.map(|row| (user.email.clone().unwrap_or_default(), row.new_address));
    let csrf_tok = crate::csrf::ensure_token(&jar);
    let html = sui_id_web::render_confirm_email_change_signed_in(
        live_pair,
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

// ---------- POST /confirm-email-change ----------

#[derive(Debug, Deserialize)]
pub struct ConfirmEmailChangeForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub token: secrecy::SecretString,
}

pub async fn confirm_email_change_post(
    state_ext: AppStateExt,
    crate::handlers::CurrentUser(user_id): crate::handlers::CurrentUser,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<ConfirmEmailChangeForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let result = |outcome: ConfirmEmailChangeOutcome, new_address: Option<String>| {
        Ok(Html(sui_id_web::render_confirm_email_change_result(
            outcome,
            new_address,
            lang,
        ))
        .into_response())
    };

    // A plain, unguarded lookup: a fast-path classifier for which
    // refusal page to show, never the authority for whether the
    // confirmation takes effect -- `U44`'s own guarded `UPDATE` (RFC
    // 103 D13's pattern, same as `U42`) re-checks ownership and
    // liveness atomically; this lookup can race it harmlessly.
    let token_hash = sui_id_core::email_change::hash_token(form.token.expose_secret());
    let row = email_change_requests::find_by_hash(&app.db, &token_hash)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let Some(row) = row else {
        return result(ConfirmEmailChangeOutcome::InvalidOrExpired, None);
    };
    let now = app.clock.now();
    if row.consumed_at.is_some() || row.cancelled_at.is_some() || row.expires_at <= now {
        return result(ConfirmEmailChangeOutcome::InvalidOrExpired, None);
    }
    // Step 2 (§3.4): issued for another account. Refuse without
    // consuming -- the token stays usable by the account it was
    // actually issued for.
    if row.user_id != user_id {
        return result(ConfirmEmailChangeOutcome::WrongAccount, None);
    }

    match sui_id_store::commands::confirm_email_change(
        &app.db,
        user_id,
        row.id,
        row.new_address.clone(),
        row.new_address_normalized.clone(),
        row.initiated_by,
        now,
    )
    .await
    {
        Ok(_audited) => {
            // The second notice to the previous address (dispatch
            // §3.4): Class B, sent after `U44` commits, never part of
            // its own transaction.
            if let Some(previous) = row.previous_address.clone() {
                let user = users::get(&app.db, user_id)
                    .await
                    .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
                let _ = sui_id_core::email_change::send_changed_notice(
                    &app.db,
                    &app.clock,
                    app.mailer.as_ref(),
                    user_id,
                    previous,
                    user_id,
                    row.id,
                    &user.username,
                    user.preferred_lang.as_deref(),
                )
                .await;
            }
            result(
                ConfirmEmailChangeOutcome::Changed,
                Some(row.new_address.clone()),
            )
        }
        Err(sui_id_store::commands::ConfirmEmailChangeError::AddressTaken) => {
            result(ConfirmEmailChangeOutcome::AddressTaken, None)
        }
        Err(
            sui_id_store::commands::ConfirmEmailChangeError::InvalidOrExpired
            | sui_id_store::commands::ConfirmEmailChangeError::Storage,
        ) => result(ConfirmEmailChangeOutcome::InvalidOrExpired, None),
    }
}
