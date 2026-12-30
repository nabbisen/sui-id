//! /me/security language tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::{Form, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use sui_id_core::errors::CoreError;

use super::forms::*;
use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser, enforce_csrf};
use sui_id_web::pages::{MeLanguageData, MeShellData, MeTab};

pub async fn language_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
    axum::extract::Query(q): axum::extract::Query<LanguageGetQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let lang = req_locale;
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let shell = MeShellData {
        username: user.username.clone(),
        role: user.role,
        active_tab: MeTab::Language,
        holds_second_factor,
    };
    let just_saved = q.saved == Some(1);
    let flash: Option<sui_id_web::Flash> = None;
    let csrf_tok = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_language(
        MeLanguageData {
            shell,
            current_preferred_lang: user.preferred_lang.clone(),
            csrf_token: csrf_tok.clone(),
            just_saved,
        },
        flash,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &csrf_tok))
}

pub async fn language_post(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    Form(form): Form<LanguageForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let submitted = form.locale.trim();
    let new_lang = if submitted.is_empty() {
        None
    } else {
        // RFC 150 stage 3 (language-lists addition): accept only what
        // the page itself could have rendered -- a tag in `Locale::ALL`,
        // or the value already on record -- and store exactly what was
        // submitted. A stored legacy tag (`"zh"`, say) is never
        // rewritten to its parsed/normalized form here: that would
        // itself record a change on a page visit that touches nothing
        // else.
        let user = sui_id_store::repos::users::get(&app.db, user_id)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;
        let already_stored = user.preferred_lang.as_deref() == Some(submitted);
        let is_offered = sui_id_i18n::Locale::ALL
            .iter()
            .any(|l| l.tag() == submitted);
        if !already_stored && !is_offered {
            return Err(HttpError::html(CoreError::BadRequest(
                "unsupported locale".into(),
            )));
        }
        Some(submitted.to_string())
    };
    sui_id_store::repos::users::set_preferred_lang(
        &app.db,
        user_id,
        new_lang.as_deref(),
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?;
    Ok(Redirect::to("/me/security/language?saved=1").into_response())
}
