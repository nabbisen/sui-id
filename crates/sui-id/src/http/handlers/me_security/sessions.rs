//! /me/security sessions tab handlers (RFC 068).

use crate::{csrf, errors::HttpError};
use axum::extract::{Form, Path, State};
use axum::http::header::LOCATION;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use std::str::FromStr;
use sui_id_core::errors::CoreError;
use sui_id_shared::ids::SessionId;
use sui_id_store::repos::sessions;

const SESSION_COOKIE: &str = "sui_id_session";

use super::forms::*;
use crate::handlers::admin::with_csrf_cookie;
use crate::handlers::{AppStateExt, CurrentUser, describe_auth_methods, enforce_csrf};
use sui_id_web::pages::{MeShellData, MeTab};

pub async fn revoke_one(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    Path(id): Path<String>,
    jar: CookieJar,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;

    let target_id = SessionId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid session id".into())))?;

    // Ownership check: pulling the session row and comparing user_id
    // is the simplest correct way. Skipping this would let a user
    // revoke another user's session by guessing the id.
    let row = match sessions::get(&app.db, target_id).await {
        Ok(r) => r,
        Err(sui_id_store::StoreError::NotFound) => {
            // Treat unknown ids the same as foreign ids — both
            // produce a redirect back to the page, no leak.
            return Ok(Redirect::to("/me/security/sessions?msg=unknown").into_response());
        }
        Err(e) => return Err(HttpError::html(e.into())),
    };
    if row.user_id != user_id {
        return Ok(Redirect::to("/me/security/sessions?msg=unknown").into_response());
    }

    // Cycle I stage 2, U18: the sealed `auth.session.revoked` command,
    // `trigger = self_service` — previously silent on this path.
    sui_id_store::commands::revoke_session(
        &app.db,
        user_id,
        user_id,
        target_id,
        sui_id_store::commands::SessionRevokeTrigger::SelfService,
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(e.into()))?;

    // If the user just revoked their *own* current session, clear
    // the cookie so the next request is clean. They'll bounce to
    // the login page on the redirect target.
    let raw_session = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned());
    if raw_session.as_deref() == Some(target_id.to_string().as_str()) {
        let mut clear = axum_extra::extract::cookie::Cookie::from(SESSION_COOKIE);
        clear.set_path("/");
        clear.make_removal();
        return Ok((
            jar.remove(clear),
            Redirect::to("/admin/login?msg=session_revoked"),
        )
            .into_response());
    }

    Ok(Redirect::to("/me/security/sessions?msg=session_revoked").into_response())
}

/// Revoke every session for the current user *except* the one
/// issuing the request. The "keep" id comes from the cookie
/// (`ctx.session_id`) alone, never from a form field.
pub async fn revoke_all_others(
    state_ext: AppStateExt,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Form(form): Form<RevokeAllOthersForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;

    // Step-up gate: signing every other browser out at once is a
    // significant action; require a fresh strong-factor proof. A user
    // without MFA enrolled steps up with their password instead (RFC
    // 154 D1) — the free pass this comment once described is gone.
    // After step-up the operator is bounced back to /me/security/sessions
    // and can click the form again.
    if let Err(redirect) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::SignOutEverywhere,
    )
    .await
    {
        return Ok(redirect);
    }

    let user_id = ctx.user_id;
    let keep = ctx.session_id;

    // Cycle I stage 2, U19: the sealed `auth.sessions.revoked` command,
    // `trigger = self_service`. Retires the best-effort
    // `auth.sessions.bulk_revoke_self` this handler used to append
    // separately after an unsealed store write. `0.99.0` stage 1 (B4):
    // the command re-checks `keep`'s freshness inside its own
    // transaction; a lapse between the gate above and the commit rolls
    // back with `StepUpRequired`, mapped the same way as every other
    // gated command.
    let n = match sui_id_store::commands::revoke_other_sessions_for_user(
        &app.db,
        user_id,
        keep,
        app.clock.now(),
    )
    .await
    {
        Ok(audited) => audited.into_inner(),
        Err(e) => {
            return crate::handlers::gated_command_error(
                CoreError::from(e),
                &crate::handlers::StepUpTarget::SignOutEverywhere,
            );
        }
    };

    let target = if n == 0 {
        "/me/security/sessions?msg=no_other_sessions"
    } else {
        "/me/security/sessions?msg=others_revoked"
    };
    let mut resp = Response::default();
    *resp.status_mut() = axum::http::StatusCode::SEE_OTHER;
    // `target` is always one of the two hardcoded ASCII literals above.
    #[allow(clippy::expect_used)]
    resp.headers_mut()
        .insert(LOCATION, target.parse().expect("static header value"));
    Ok(resp)
}

// ---------- helpers ----------

/// `?msg=` on `GET /me/security/sessions` (RFC 108 C4/C3): set by
/// `revoke_one` and `revoke_all_others`'s own redirects, following
/// the `?passkey_notice=` pattern (`me_security/passkey.rs`).
#[derive(Debug, serde::Deserialize, Default)]
pub struct SessionsNoticeQuery {
    #[serde(default)]
    pub msg: Option<String>,
}

/// These four are the only values this page's own handlers ever send;
/// a hand-typed or bookmarked value is not otherwise protected
/// against, same as `?passkey_notice=` — an unrecognised one shows no
/// flash at all.
fn sessions_notice_flash(
    notice: &SessionsNoticeQuery,
    t: &'static sui_id_i18n::Strings,
) -> Option<sui_id_web::Flash> {
    match notice.msg.as_deref() {
        Some("session_revoked") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: t.me_sessions_revoked_one_notice.to_owned(),
        }),
        Some("others_revoked") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: t.me_sessions_revoked_others_notice.to_owned(),
        }),
        Some("no_other_sessions") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Info,
            text: t.me_sessions_no_other_sessions_notice.to_owned(),
        }),
        Some("unknown") => Some(sui_id_web::Flash {
            kind: sui_id_web::FlashKind::Warn,
            text: t.me_sessions_unknown_notice.to_owned(),
        }),
        _ => None,
    }
}

pub async fn sessions_tab_get(
    state_ext: AppStateExt,
    CurrentUser(user_id): CurrentUser,
    jar: CookieJar,
    crate::handlers::RequestLocale(req_locale): crate::handlers::RequestLocale,
    axum::extract::Query(notice): axum::extract::Query<SessionsNoticeQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let lang = req_locale;
    let flash = sessions_notice_flash(&notice, lang.strings());
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let holds_second_factor = sui_id_store::repos::users::holds_second_factor(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let source = user.source.clone();
    let shell = MeShellData {
        username: user.username,
        role: user.role,
        active_tab: MeTab::Sessions,
        holds_second_factor,
    };

    let raw_session = jar
        .get(SESSION_COOKIE)
        .map(|c| c.value().to_owned())
        .unwrap_or_default();
    let current_session_id = raw_session;

    let session_rows = sessions::list_active_for_user(&app.db, user_id)
        .await
        .map_err(|e| HttpError::html(e.into()))?;

    let t = lang.strings();
    let sessions_view: Vec<sui_id_web::MeSessionDescriptor> = session_rows
        .into_iter()
        .map(|s| {
            let auth_methods = if s.auth_methods.is_empty() {
                t.empty_dash.to_owned()
            } else {
                describe_auth_methods(t, &s.auth_methods, s.authenticated_by, &source)
            };
            let is_current = s.id.to_string() == current_session_id;
            sui_id_web::MeSessionDescriptor {
                id: s.id.to_string(),
                created_at: s.created_at,
                expires_at: s.expires_at,
                auth_methods,
                is_current,
            }
        })
        .collect();

    let csrf_tok = csrf::ensure_token(&jar);
    let resp = axum::response::Html(sui_id_web::render_me_sessions(
        sui_id_web::MeSessionsData {
            shell,
            current_session_id,
            sessions: sessions_view,
            csrf_token: csrf_tok.clone(),
        },
        flash,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &csrf_tok))
}
