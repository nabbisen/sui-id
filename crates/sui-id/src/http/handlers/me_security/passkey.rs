//! /me/security passkey tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::ExposeSecret;
use sui_id_core::errors::CoreError;

use super::forms::*;
use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser, enforce_csrf};
use sui_id_web::pages::{MePasskeyData, MeShellData, MeTab};

pub async fn passkeys_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let lang = req_locale;
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let shell = MeShellData {
        username: user.username,
        role: user.role,
        active_tab: MeTab::Passkey,
    };
    let federated_mfa_unavailable =
        crate::handlers::federated_mfa_unavailable_for_page(&app, user_id).await;
    let passkeys = sui_id_store::repos::user_webauthn_credentials::list_for_user(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)).with_lang(lang))?;
    let descriptors = passkeys
        .into_iter()
        .map(|p| sui_id_web::PasskeyDescriptor {
            id: p.id.to_string(),
            nickname: p.nickname,
            created_at: p.created_at,
            last_used_at: None,
        })
        .collect();
    // Check if issuer is HTTPS or localhost
    let origin_eligible = {
        let issuer = app.issuer();
        issuer.starts_with("https://")
            || issuer.starts_with("http://localhost")
            || issuer.starts_with("http://127.0.0.1")
    };
    let flash: Option<sui_id_web::Flash> = None;
    let csrf_tok = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_passkey(
        MePasskeyData {
            shell,
            federated_mfa_unavailable,
            passkeys: descriptors,
            origin_eligible,
            csrf_token: csrf_tok.clone(),
        },
        flash,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &csrf_tok))
}

pub async fn passkey_rename_post(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    Path(cred_id): Path<String>,
    Form(form): Form<PasskeyRenameForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let new_name = form.nickname.trim();
    if new_name.is_empty() || new_name.len() > 64 {
        return Err(HttpError::html(CoreError::BadRequest(
            "nickname must be 1–64 characters".into(),
        )));
    }
    // Cycle I stage 2, U17: the sealed `auth.mfa.factor_renamed` command
    // — previously nothing appended here under any name.
    sui_id_core::webauthn::rename(&app.db, user_id, cred_id, new_name.to_owned())
        .await
        .map_err(HttpError::html)?;
    Ok(Redirect::to("/me/security/passkeys").into_response())
}

/// Query parameters for `GET /me/security/language` (RFC 057).
///
/// `saved=1` means the user just successfully saved their preference
/// and should see a confirmation banner. Other values (typo, stale
/// link) are ignored — we never falsely tell the user their save
/// succeeded.
pub async fn passkey_register_start(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    ctx: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Form(form): Form<PasskeyRegisterStartForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    // RFC 154 D1/D6: adding a factor requires a fresh step-up -- a password
    // proof for a user with no factor yet, same as any other gated action.
    // This endpoint is called by `static/webauthn.js` with
    // `redirect: "manual"`; a redirect response (`Err`, from
    // `require_fresh_step_up`) arrives there as an opaque redirect, which
    // the script already navigates to unconditionally -- identical
    // handling for an account that has a factor and one that doesn't
    // (RFC 154 dispatch §3.5's "measure first": the script never inspects
    // the response body or Location, it just follows any opaque redirect
    // to the step-up page). A federated account with no factor is refused
    // outright, in JSON, as before (D4, stage 2, is not built yet).
    match crate::handlers::require_fresh_step_up_or_refuse_federated(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ManagePasskeys,
    )
    .await
    {
        Ok(crate::handlers::StepUpOrFederatedOutcome::Proceed) => {}
        Ok(crate::handlers::StepUpOrFederatedOutcome::FederatedUnavailable) => {
            let mut e = HttpError::api(CoreError::BadRequest(
                lang.strings().factor_add_federated_unavailable.into(),
            ));
            e.force_status(axum::http::StatusCode::BAD_REQUEST);
            return Ok(e.into_response());
        }
        Err(resp) => return Ok(resp),
    }
    let started =
        sui_id_core::webauthn::start_registration(&app.db, &app.clock, app.issuer(), user_id)
            .await
            .map_err(HttpError::html)?;
    let nickname_cookie = {
        use axum_extra::extract::cookie::{Cookie, SameSite};
        let mut c = Cookie::new("sui_id_webauthn_nickname", form.nickname);
        c.set_path("/");
        c.set_http_only(true);
        c.set_same_site(SameSite::Lax);
        c.set_secure(app.config.server.cookie_secure);
        c.set_max_age(cookie::time::Duration::minutes(5));
        c
    };
    let pending_cookie = crate::handlers::webauthn_pending_cookie(
        started.pending_id.to_string(),
        app.config.server.cookie_secure,
    );
    let jar = jar.add(pending_cookie).add(nickname_cookie);
    let challenge_value: serde_json::Value = serde_json::from_str(&started.challenge_json)
        .map_err(|_| HttpError::html(CoreError::Internal))?;
    Ok((jar, axum::Json(challenge_value)).into_response())
}

pub async fn passkey_register_complete(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Form(form): Form<PasskeyRegisterCompleteForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    // RFC 154 D1/D6: see `passkey_register_start`.
    if let Err(resp) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ManagePasskeys,
    )
    .await
    {
        return Ok(resp);
    }
    let pending_value = jar
        .get(crate::handlers::WEBAUTHN_PENDING_COOKIE)
        .ok_or_else(|| HttpError::html(CoreError::BadRequest("no pending ceremony".into())))?
        .value()
        .to_owned();
    let pending_id: sui_id_shared::ids::WebauthnPendingId = pending_value
        .parse()
        .map_err(|_| HttpError::html(CoreError::BadRequest("malformed pending id".into())))?;
    let nickname = jar
        .get("sui_id_webauthn_nickname")
        .map(|c| c.value().to_owned())
        .unwrap_or_default();
    let credential: webauthn_rs::prelude::RegisterPublicKeyCredential =
        serde_json::from_str(form.credential.expose_secret()).map_err(|_| {
            HttpError::html(CoreError::BadRequest("malformed credential JSON".into()))
        })?;
    sui_id_core::webauthn::finish_registration(
        &app.db,
        &app.clock,
        app.issuer(),
        pending_id,
        user_id,
        &nickname,
        &credential,
    )
    .await
    .map_err(HttpError::html)?;
    // U15 recorded `auth.mfa.factor_added` atomically with the credential.
    let jar = jar.add(crate::handlers::clear_webauthn_pending_cookie(
        app.config.server.cookie_secure,
    ));
    Ok((jar, Redirect::to("/me/security/passkeys")).into_response())
}

pub async fn passkey_delete(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(cred_id): Path<String>,
    Form(form): Form<PasskeyDeleteForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    // RFC 058: dangerous self-service action — deleting a passkey
    // removes one factor; pre-phishing-the-survivor is a known
    // attacker pattern. Step-up gates the action.
    if let Err(redirect) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ManagePasskeys,
    )
    .await
    {
        return Ok(redirect);
    }
    let id = cred_id
        .parse::<sui_id_shared::ids::WebauthnCredentialId>()
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid credential id".into())))?;
    // Cycle I stage 2, U16: `sui_id_core::webauthn::delete` now commits
    // the sealed `auth.mfa.factor_removed` command atomically with the
    // removal; the best-effort `webauthn.credential.delete` append this
    // handler used to make afterwards is gone.
    sui_id_core::webauthn::delete(&app.db, user_id, id)
        .await
        .map_err(HttpError::html)?;
    Ok(Redirect::to("/me/security/passkeys").into_response())
}
