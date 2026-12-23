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

/// `?passkey_notice=` on `GET /me/security/passkeys` (`0.99.0` stage 1
/// §3.4): set by `passkey_register_complete`'s own redirect path, in
/// every one of its three outcomes.
#[derive(Debug, serde::Deserialize, Default)]
pub struct PasskeyNoticeQuery {
    #[serde(default)]
    pub passkey_notice: Option<String>,
}

/// `added`, `lapsed` and `refused` are the only values this handler's own
/// redirect ever sends in `path`, chosen by `passkey_register_complete`'s
/// own answer, never typed by a person. The query string itself is not
/// protected from a hand-typed or bookmarked value, though — fix round F3
/// corrects an earlier claim here that it was: a hand-typed
/// `?passkey_notice=added` shows the "added" flash exactly as if it had
/// really happened. An unrecognised value (anything but the three above)
/// shows no flash at all.
fn passkey_notice_flash(
    notice: &PasskeyNoticeQuery,
    t: &'static sui_id_i18n::Strings,
) -> Option<sui_id_web::Flash> {
    match notice.passkey_notice.as_deref() {
        Some("added") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: t.me_passkey_added_notice.to_owned(),
        }),
        // Fix round F3: these two used to share one sentence promising
        // "adding it again now will work" -- true after a lapse (the
        // person has just stepped up to reach this page), not
        // necessarily true after a refusal (a failing authenticator
        // fails again). The dispatch's "the same sentence about the
        // authenticator" meant that one sentence alone, not the whole
        // notice.
        Some("lapsed") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Warn,
            text: t.me_passkey_not_added_notice.to_owned(),
        }),
        Some("refused") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Warn,
            text: t.me_passkey_refused_notice.to_owned(),
        }),
        _ => None,
    }
}

pub async fn passkeys_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
    axum::extract::Query(notice): axum::extract::Query<PasskeyNoticeQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let lang = req_locale;
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let totp_enabled = sui_id_store::repos::user_totp::get(&app.db, user_id)
        .await
        .ok()
        .flatten()
        .map(|r| r.enabled)
        .unwrap_or(false);
    let shell = MeShellData {
        username: user.username,
        role: user.role,
        active_tab: MeTab::Passkey,
        holds_second_factor,
    };
    let passkeys = sui_id_store::repos::user_webauthn_credentials::list_for_user(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let descriptors = passkeys
        .into_iter()
        .map(|p| sui_id_web::PasskeyDescriptor {
            id: p.id.to_string(),
            nickname: p.nickname,
            created_at: p.created_at,
            last_used_at: None,
        })
        .collect();
    // RFC 108 C7: the same check `webauthn::build` itself applies, so
    // this banner can never say "eligible" for an issuer the start
    // route will then refuse.
    let origin_eligible = sui_id_core::webauthn::origin_eligible(app.issuer());
    let flash = passkey_notice_flash(&notice, lang.strings());
    let csrf_tok = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_passkey(
        MePasskeyData {
            shell,
            passkeys: descriptors,
            origin_eligible,
            totp_enabled,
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
    // to the step-up page). RFC 154 stage 2 (D4): a federated account with
    // no factor proves itself through the step-up page's own `Provider`
    // view instead, through this same gate.
    if let Err(resp) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ManagePasskeys,
    )
    .await
    {
        return Ok(resp);
    }
    // RFC 108 C7: the page itself hides this route's button on an
    // ineligible origin, but a hand-sent request must still be refused
    // with a reason -- never let it reach `start_registration`, where
    // the same ineligibility surfaces as an opaque internal error.
    if !sui_id_core::webauthn::origin_eligible(app.issuer()) {
        return Err(HttpError::html(CoreError::BadRequest(
            "passkey registration is not available on this server's configured origin".into(),
        )));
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

/// `0.99.0` stage 1 §3.4: the completion's own answer -- a same-origin
/// path for the script to navigate to, in every outcome, never an
/// opaque redirect (`static/webauthn.js` follows only a path starting
/// with one `/`, read from this body, not from `fetch`'s own
/// `redirect: "manual"` handling).
#[derive(Debug, serde::Serialize)]
pub struct PasskeyRegisterCompleteAnswer {
    pub path: String,
}

/// `/me/security/passkeys?passkey_notice=refused` -- the ceremony
/// fails, or its pending row is missing or expired. Not a
/// `StepUpTarget`: unlike [`crate::handlers::StepUpTarget::PasskeyRegistrationLapsed`],
/// this outcome never visits the step-up page.
const PASSKEY_REFUSED_PATH: &str = "/me/security/passkeys?passkey_notice=refused";

pub async fn passkey_register_complete(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Form(form): Form<PasskeyRegisterCompleteForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let lapsed_path = crate::handlers::step_up_confirm_url(
        &crate::handlers::StepUpTarget::PasskeyRegistrationLapsed,
    );
    let clear_pending =
        crate::handlers::clear_webauthn_pending_cookie(app.config.server.cookie_secure);

    // RFC 154 D1/D6: see `passkey_register_start`. The door is one of
    // the two "proof lapsed" sources the dispatch names; the command's
    // own re-check below (B4) is the other.
    if crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::ManagePasskeys,
    )
    .await
    .is_err()
    {
        let jar = jar.add(clear_pending);
        return Ok((
            jar,
            axum::Json(PasskeyRegisterCompleteAnswer { path: lapsed_path }),
        )
            .into_response());
    }

    // A missing or malformed pending cookie, or malformed credential
    // JSON, is the same "refused" outcome as a ceremony the WebAuthn
    // library itself refuses below -- none of these ever happen from
    // the script's own request, only from a replayed or hand-crafted
    // one, so there is no finer distinction worth telling the person.
    let parsed = jar
        .get(crate::handlers::WEBAUTHN_PENDING_COOKIE)
        .and_then(|c| {
            c.value()
                .parse::<sui_id_shared::ids::WebauthnPendingId>()
                .ok()
        })
        .zip(
            serde_json::from_str::<webauthn_rs::prelude::RegisterPublicKeyCredential>(
                form.credential.expose_secret(),
            )
            .ok(),
        );
    let Some((pending_id, credential)) = parsed else {
        let jar = jar.add(clear_pending);
        return Ok((
            jar,
            axum::Json(PasskeyRegisterCompleteAnswer {
                path: PASSKEY_REFUSED_PATH.to_owned(),
            }),
        )
            .into_response());
    };
    let nickname = jar
        .get("sui_id_webauthn_nickname")
        .map(|c| c.value().to_owned())
        .unwrap_or_default();

    // `0.99.0` stage 1 (B4): the command re-checks `ctx.session_id`'s
    // freshness inside its own transaction. U15 records
    // `auth.mfa.factor_added` atomically with the credential.
    let path = match sui_id_core::webauthn::finish_registration(
        &app.db,
        &app.clock,
        app.issuer(),
        pending_id,
        user_id,
        ctx.session_id,
        &nickname,
        &credential,
    )
    .await
    {
        Ok(_row) => "/me/security/passkeys?passkey_notice=added".to_owned(),
        Err(CoreError::Store(sui_id_store::StoreError::StepUpRequired)) => lapsed_path,
        Err(e) => {
            // Fix round F3: "refused" previously swallowed this error
            // with no record at all -- including a database failure,
            // which is not the person's authenticator refusing anything.
            tracing::warn!(error = %e, "passkey registration completion refused");
            PASSKEY_REFUSED_PATH.to_owned()
        }
    };
    let jar = jar.add(clear_pending);
    Ok((jar, axum::Json(PasskeyRegisterCompleteAnswer { path })).into_response())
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
    // handler used to make afterwards is gone. `0.99.0` stage 1 (B4):
    // the command re-checks `ctx.session_id`'s freshness inside its own
    // transaction.
    if let Err(e) =
        sui_id_core::webauthn::delete(&app.db, &app.clock, user_id, ctx.session_id, id).await
    {
        return crate::handlers::gated_command_error(
            e,
            &crate::handlers::StepUpTarget::ManagePasskeys,
        );
    }
    Ok(Redirect::to("/me/security/passkeys").into_response())
}
