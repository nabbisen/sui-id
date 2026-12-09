//! Admin handlers for signing_keys (RFC 066).

use super::forms::ConfirmedReasonForm;
use super::with_csrf_cookie;
use crate::errors::HttpError;
use crate::handlers::{AppStateExt, CurrentAdmin, CurrentAdminOrAuditor};
use axum::Form;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use std::str::FromStr;
use sui_id_core::admin::{self as admin_uc};
use sui_id_core::errors::CoreError;
use sui_id_web::{
    pages::{ConfirmDeleteSigningKeyData, ConfirmRotateSigningKeyData},
    render_confirm_delete_signing_key, render_confirm_rotate_signing_key, render_signing_keys,
};

pub async fn signing_keys_delete_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let key_id_for_gate = sui_id_shared::ids::SigningKeyId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid signing key id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::DeleteSigningKey(key_id_for_gate);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    // RFC 152 D5 (Q7): if this key has actually retired, the longer of
    // the two configured token lifetimes after it stopped signing is
    // the last moment a token it signed could still be unexpired.
    let valid_until = match sui_id_shared::ids::SigningKeyId::from_str(&id) {
        Ok(key_id) => {
            let keys = admin_uc::list_signing_keys(&app.db)
                .await
                .unwrap_or_default();
            let now = app.clock.now();
            if keys.iter().any(|k| k.id == key_id) {
                match sui_id_store::repos::signing_keys::derive_state(&keys, key_id, now) {
                    sui_id_shared::api::SigningKeyState::Retired { retired_at } => {
                        let max_lifetime_secs = app
                            .config
                            .tokens
                            .access_lifetime_secs
                            .max(app.config.tokens.refresh_lifetime_secs);
                        Some(
                            (retired_at + chrono::Duration::seconds(max_lifetime_secs))
                                .format("%Y-%m-%d %H:%M UTC")
                                .to_string(),
                        )
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        Err(_) => None,
    };
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmDeleteSigningKeyData {
        key_id: id,
        algorithm: "Ed25519".to_string(),
        csrf_token: token.clone(),
        admin_username: username,
        valid_until,
    };
    let resp = Html(render_confirm_delete_signing_key(
        data,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

// ---------- clients ----------

/// `GET /admin/signing-keys/rotate-confirm` — step-up-gated confirm page
/// before issuing a new signing key (RFC 090).
///
/// P4 (auditor 403): RFC 088 already gates this route via can_write().
/// P5 (no auto-execute): after step-up the user lands here; the rotation
/// only happens when the user submits the confirm POST.
pub async fn signing_keys_rotate_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    // RFC 089: /admin/signing-keys/ is in the step-up allowlist.
    if let Err(redirect) = crate::handlers::require_fresh_step_up(
        &app,
        &ctx,
        &crate::handlers::StepUpTarget::RotateSigningKey,
    )
    .await
    {
        return Ok(redirect);
    }
    // Count currently-signing keys for the impact message. Exactly one
    // key is ever `Signing` (RFC 152 D5, Q7), but this page counts
    // rather than assumes.
    let keys = sui_id_core::admin::list_signing_keys(&app.db)
        .await
        .unwrap_or_default();
    let now = app.clock.now();
    let active_key_count = keys
        .iter()
        .filter(|k| {
            matches!(
                sui_id_store::repos::signing_keys::derive_state(&keys, k.id, now),
                sui_id_shared::api::SigningKeyState::Signing
            )
        })
        .count();
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmRotateSigningKeyData {
        csrf_token: token.clone(),
        active_key_count,
        admin_username: username,
    };
    let resp = Html(render_confirm_rotate_signing_key(
        data,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn signing_keys_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, role, _, username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let rows = admin_uc::list_signing_keys(&app.db)
        .await
        .map_err(HttpError::html)?;
    let now = app.clock.now();
    let summaries: Vec<sui_id_shared::api::SigningKeySummary> = rows
        .iter()
        .map(|r| sui_id_shared::api::SigningKeySummary {
            id: r.id,
            algorithm: r.algorithm.clone(),
            state: sui_id_store::repos::signing_keys::derive_state(&rows, r.id, now),
            created_at: r.created_at,
        })
        .collect();
    let token = crate::csrf::ensure_token(&jar);
    let resp = Html(render_signing_keys(
        role.is_admin(),
        summaries,
        None,
        token.clone(),
        app.is_dev_mode,
        lang,
        username,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn signing_keys_rotate(
    state_ext: AppStateExt,
    CurrentAdmin(_, ref admin_actor, _): CurrentAdmin,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Form(form): Form<ConfirmedReasonForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::require_confirmed(&form.confirmed)?;
    // RFC 090: revalidate step-up on the final confirm POST.
    let step_up_target = crate::handlers::StepUpTarget::RotateSigningKey;
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    if let Err(e) = admin_uc::rotate_signing_key(
        &app.db,
        &app.clock,
        app.config.storage.key_file.to_str().unwrap_or_default(),
        admin_actor,
        form.reason_opt(),
        &app.caches,
    )
    .await
    {
        return crate::handlers::gated_command_error(e, &step_up_target);
    }
    Ok(Redirect::to("/admin/signing-keys").into_response())
}

pub async fn signing_keys_delete(
    state_ext: AppStateExt,
    CurrentAdmin(_, ref admin_actor, _): CurrentAdmin,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<ConfirmedReasonForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::require_confirmed(&form.confirmed)?;
    // RFC 154 §3.6: back to this action's own confirm page -- not
    // literally named in §2's shared-path table (only one handler ever
    // used `/admin/signing-keys` for this), but the identical bug as
    // `users_set_disabled`/`clients_delete`.
    let target = sui_id_shared::ids::SigningKeyId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid signing key id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::DeleteSigningKey(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    // `0.99.0` stage 1 (B4): the command re-checks the actor's session
    // freshness inside its own transaction.
    if let Err(e) = admin_uc::delete_signing_key(
        &app.db,
        &app.clock,
        admin_actor,
        target,
        form.reason_opt(),
        &app.caches,
    )
    .await
    {
        return crate::handlers::gated_command_error(e, &step_up_target);
    }
    Ok(Redirect::to("/admin/signing-keys").into_response())
}
