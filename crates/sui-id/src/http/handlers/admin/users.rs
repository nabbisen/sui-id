//! Admin handlers for users (RFC 066).

use super::forms::{ConfirmedForm, ConfirmedReasonForm, DisableForm};
use super::with_csrf_cookie;
use crate::errors::HttpError;
use crate::federation_provider_admin;
use crate::handlers::{AppStateExt, CurrentAdmin, CurrentAdminOrAuditor};
use axum::Form;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use std::str::FromStr;
use sui_id_core::admin::{self as admin_uc, CreateUserSpec};
use sui_id_core::errors::CoreError;
use sui_id_shared::api::{AuditLogEntryDto, UserSummary};
use sui_id_shared::ids::{FederationProviderId, UserId};
use sui_id_store::commands::UnlinkFederationProviderError;
use sui_id_store::repos::{federation_link, federation_provider, users};
use sui_id_web::{
    Flash, FlashKind,
    pages::{
        AdminEmailChangeConfirmData, AdminEmailChangeFormData, ConfirmDeleteUserData,
        ConfirmDisableData, ConfirmRecoveryLinkData, ConfirmResetMfaData, ConfirmRoleChangeData,
        ConfirmUnlinkFederationData, RecoveryLinkIssuedData, RecoveryLinkRefusedData,
        RecoveryRefusedKind, ReleaseUsernameConfirmData, RenameUserData, RetiredNameRow,
        RetiredNamesData, UserDetailData, UserDetailFederatedLink, UserDetailSession,
    },
    render_admin_email_change_confirm, render_admin_email_change_form, render_confirm_delete_user,
    render_confirm_disable_user, render_confirm_recovery_link, render_confirm_reset_mfa,
    render_confirm_role_change, render_confirm_unlink_federation, render_recovery_link_issued,
    render_recovery_link_refused, render_release_username_confirm, render_rename_user,
    render_retired_names, render_user_detail, render_users, render_users_new,
};

/// RFC 149 Q5 §2: users and apps page 50 at a time.
pub const LIST_PAGE_SIZE: u32 = 50;

#[derive(Debug, serde::Deserialize, Default)]
pub struct PageQuery {
    pub page: Option<u32>,
}

pub async fn users_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, role, ref read_actor, username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::extract::Query(query): axum::extract::Query<PageQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let (rows, total, page) =
        admin_uc::list_users_page(&app.db, read_actor, query.page.unwrap_or(1), LIST_PAGE_SIZE)
            .await
            .map_err(HttpError::html)?;
    let mut summaries = Vec::with_capacity(rows.len());
    for r in rows {
        let mfa_enabled = sui_id_core::mfa::is_mfa_enabled(&app.db, r.id)
            .await
            .unwrap_or(false);
        summaries.push(UserSummary {
            id: r.id,
            username: r.username,
            display_name: r.display_name,
            is_admin: r.is_admin,
            is_disabled: r.is_disabled,
            is_deleted: r.is_deleted,
            mfa_enabled,
            created_at: r.created_at,
        });
    }
    // summaries already collected in for loop above
    let token = crate::csrf::ensure_token(&jar);
    let page_info = sui_id_web::components::pager::OffsetPageInfo {
        page,
        per_page: LIST_PAGE_SIZE,
        total,
    };
    let resp = Html(render_users(
        role.is_admin(),
        summaries,
        page_info,
        None,
        username,
        token.clone(),
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

/// `GET /admin/users/new` — isolated create-user form.
pub async fn users_new_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    // RFC 088: auditors reach a 403 page, not a login redirect.
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let token = crate::csrf::ensure_token(&jar);
    // RFC 103 D6's own warning here is gone (RFC 155 D2/item 8): the
    // door already refused this actor if it held no second factor, long
    // before this handler could run, so issuing a recovery link below
    // is never blocked by a factor this page could have warned about.
    let resp = Html(render_users_new(
        None,
        token.clone(),
        app.is_dev_mode,
        lang,
        username,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Debug, Deserialize)]

pub struct CreateUserForm {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub is_admin: Option<String>,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn users_create(
    state_ext: AppStateExt,
    CurrentAdmin(_admin_id, ref admin_actor, username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Form(form): Form<CreateUserForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    let display = if form.display_name.trim().is_empty() {
        None
    } else {
        Some(form.display_name.as_str())
    };
    let email = if form.email.trim().is_empty() {
        None
    } else {
        Some(form.email.as_str())
    };
    let is_admin = form
        .is_admin
        .as_deref()
        .map(|v| matches!(v, "true" | "on" | "1"))
        .unwrap_or(false);
    // RFC 115 D2/D3: the account is created with no password, and the
    // administrator goes straight to issuing the recovery link that lets its
    // holder choose one. Two commands in sequence (U01, then U37 on the next
    // request), never one transaction: U37 keeps its own step-up, target and
    // throttle checks, and there is one copy of them. If the second never
    // happens there is a user with no credential and nothing that can sign
    // in; the administrator issues the link from the user's page.
    let create_result = admin_uc::create_user(
        &app.db,
        &app.clock,
        admin_actor,
        CreateUserSpec {
            username: &sui_id_shared::trim_username(&form.username),
            display_name: display,
            email,
            is_admin,
        },
    )
    .await;

    match create_result {
        Ok(created) => Ok(Redirect::to(&format!(
            "/admin/users/{}/recovery-link-confirm",
            created.id
        ))
        .into_response()),
        Err(e @ (CoreError::UsernameInUse | CoreError::UsernameReserved)) => {
            // Duplicate or reserved username: re-render the create form
            // with the translated reason so the admin can correct it
            // without re-entering everything (RFC 150 R2 review, D6).
            let text = crate::handlers::username_conflict_refusal(&e, lang)
                .unwrap_or_else(|| lang.strings().username_in_use_error.to_owned());
            let token = crate::csrf::ensure_token(&jar);
            let flash = Flash {
                kind: FlashKind::Error,
                text,
            };
            let resp = Html(render_users_new(
                Some(flash),
                token.clone(),
                app.is_dev_mode,
                lang,
                username,
            ))
            .into_response();
            Ok((
                axum::http::StatusCode::CONFLICT,
                with_csrf_cookie(resp, &app, &token),
            )
                .into_response())
        }
        Err(e @ CoreError::InvalidEmailAddress) => {
            // RFC 097 M5 stage 2 part 4 fix dispatch item 1: not shaped
            // like an address -- re-render the create form with the
            // translated reason, the same shape as a username conflict.
            let text = crate::handlers::invalid_email_address_refusal(&e, lang)
                .unwrap_or_else(|| lang.strings().invalid_email_address_flash.to_owned());
            let token = crate::csrf::ensure_token(&jar);
            let flash = Flash {
                kind: FlashKind::Error,
                text,
            };
            let resp = Html(render_users_new(
                Some(flash),
                token.clone(),
                app.is_dev_mode,
                lang,
                username,
            ))
            .into_response();
            Ok((
                axum::http::StatusCode::BAD_REQUEST,
                with_csrf_cookie(resp, &app, &token),
            )
                .into_response())
        }
        Err(e) => Err(HttpError::html(e)),
    }
}

pub async fn users_set_disabled(
    state_ext: AppStateExt,
    CurrentAdmin(_, ref admin_actor, _): CurrentAdmin,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<DisableForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    // RFC 060 bug fix: this handler previously accepted POSTs that
    // skipped the confirm screen. The confirm screen at
    // `users_disable_confirm_get` emits `_confirmed=1`; we now reject
    // direct POSTs without it.
    crate::handlers::require_confirmed(&form.confirmed)?;
    // RFC 058: step-up immediately after CSRF + confirm gate. RFC 154
    // §3.6: back to this same action's own confirm page, like every
    // other confirm-gated admin action, not the flat list.
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::DisableUser(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let value = matches!(form.disabled.as_str(), "true" | "on" | "1");
    let reason_opt = if form.reason.trim().is_empty() {
        None
    } else {
        Some(form.reason.trim().to_string())
    };
    if let Err(e) =
        admin_uc::set_user_disabled(&app.db, &app.clock, admin_actor, target, value, reason_opt)
            .await
    {
        return crate::handlers::gated_command_error(e, &step_up_target);
    }
    Ok(Redirect::to("/admin/users").into_response())
}

pub async fn users_delete(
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
    // RFC 154 §3.6: back to this action's own confirm page.
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::DeleteUser(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    if let Err(e) =
        admin_uc::delete_user(&app.db, &app.clock, admin_actor, target, form.reason_opt()).await
    {
        return crate::handlers::gated_command_error(e, &step_up_target);
    }
    Ok(Redirect::to("/admin/users").into_response())
}

/// Forcibly remove every MFA factor for a target user. Recovery path
/// for users who lost their second factor entirely.
pub async fn users_mfa_reset(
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
    // RFC 154 §3.6: back to this action's own confirm page.
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::ResetUserMfa(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    if let Err(e) =
        admin_uc::admin_reset_mfa(&app.db, &app.clock, admin_actor, target, form.reason_opt()).await
    {
        return crate::handlers::gated_command_error(e, &step_up_target);
    }
    Ok(Redirect::to("/admin/users").into_response())
}

/// Fix round F4: the admin's `email-change`/`email-change/cancel`
/// `POST` handlers carry their outcome across the redirect as a plain
/// query value, the same `?flash=` pattern `federation_providers.rs`'s
/// own `FederationProvidersListQuery`/`list_flash` already use.
///
/// Fix round G1: carries no address. An earlier version of this fix
/// added `&address=<the new address>` for `flash=sent`'s message to
/// name -- putting a person's address in access logs, proxy logs and
/// browser history, and, since this value is read back from the
/// query string rather than the database, letting a crafted link put
/// arbitrary (Leptos-escaped, so not markup, but still misleading)
/// text on a real administrator page. The sent message now names no
/// address at all; the pending-change row on the same page already
/// shows it, read from the database.
#[derive(Debug, Deserialize, Default)]
pub struct UserDetailQuery {
    #[serde(default)]
    flash: String,
}

fn user_detail_flash(q: &UserDetailQuery, t: &'static sui_id_i18n::Strings) -> Option<Flash> {
    let (kind, text) = match q.flash.as_str() {
        "sent" => (FlashKind::Info, t.user_detail_email_change_sent_flash),
        "mail_failed" => (
            FlashKind::Error,
            t.user_detail_email_change_mail_failed_flash,
        ),
        "cancelled" => (FlashKind::Info, t.user_detail_email_change_cancelled_flash),
        _ => return None,
    };
    Some(Flash {
        kind,
        text: text.to_string(),
    })
}

pub async fn users_detail_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, role, _, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<UserDetailQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let token = crate::csrf::ensure_token(&jar);
    let flash = user_detail_flash(&q, lang.strings());
    let data = build_user_detail_data(
        &app,
        &id,
        target,
        role,
        admin_username,
        token.clone(),
        flash,
        lang,
    )
    .await?;
    let resp = Html(render_user_detail(role.is_admin(), data, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

/// Shared by [`users_detail_get`] and the identity-edit POST handler's own
/// error path (RFC 150 §1): a partial-failure re-render needs the exact
/// same page the GET handler builds, plus a [`Flash`] the GET path never
/// has.
#[allow(clippy::too_many_arguments)]
async fn build_user_detail_data(
    app: &crate::state::AppState,
    id: &str,
    target: UserId,
    role: sui_id_store::models::Role,
    admin_username: String,
    csrf_token: String,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
) -> Result<UserDetailData, HttpError> {
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;

    // MFA state
    let totp = sui_id_store::repos::user_totp::get(&app.db, target)
        .await
        .unwrap_or(None);
    let totp_enabled = totp.map(|r| r.enabled).unwrap_or(false);
    let passkey_count =
        sui_id_store::repos::user_webauthn_credentials::count_for_user(&app.db, target)
            .await
            .unwrap_or(0);

    // Active sessions
    let sessions_raw = sui_id_store::repos::sessions::list_active_for_user(&app.db, target)
        .await
        .unwrap_or_default();

    let t = lang.strings();
    let sessions: Vec<UserDetailSession> = sessions_raw
        .into_iter()
        .map(|s| {
            // RFC 104 §5c: pre-migration semantics unchanged (an empty
            // list still reads as a single base credential), routed
            // through the same directory-aware describe_auth_methods as
            // a non-empty list — an empty list on a directory account
            // must read as a directory sign-in too, not unconditionally
            // as a password one.
            let methods: &[sui_id_shared::AuthMethod] = if s.auth_methods.is_empty() {
                &[sui_id_shared::AuthMethod::Pwd]
            } else {
                &s.auth_methods
            };
            let factors = crate::handlers::describe_auth_methods(
                t,
                methods,
                s.authenticated_by,
                &user.source,
            );
            UserDetailSession {
                started: s.created_at,
                expires: s.expires_at,
                factors,
            }
        })
        .collect();

    // Recent audit events (actor or target)
    let audit_rows = sui_id_store::repos::audit::recent_for_user(&app.db, target, 20)
        .await
        .unwrap_or_default();

    // RFC 104 D5: one lookup for this page's targets, not one per row.
    let target_names =
        sui_id_store::repos::audit_target_names::resolve_target_names(&app.db, &audit_rows)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let recent_audit: Vec<AuditLogEntryDto> = audit_rows
        .into_iter()
        .map(|r| {
            let status_deleted = lang.strings().status_deleted;
            let target_name = super::resolved_target_name(
                &target_names,
                &r.action,
                r.target.as_deref(),
                r.note.as_deref(),
                status_deleted,
            );
            let actor_name = super::resolved_actor_name(&target_names, r.actor, status_deleted);
            AuditLogEntryDto {
                at: r.at,
                actor: r.actor,
                actor_name,
                action: r.action,
                target: r.target,
                result: r.result,
                note: r.note,
                target_name,
            }
        })
        .collect();

    // RFC 096-B2 S6 §B: this user's federation links, for the
    // "Federated sign-in" section — the provider's own display name,
    // not just its id, so the row names what a human reads.
    let federation_links = federation_link::list_for_user(&app.db, target)
        .await
        .unwrap_or_default();
    let mut federated_links = Vec::with_capacity(federation_links.len());
    for link in federation_links {
        let provider_display_name = federation_provider::get(&app.db, link.provider_id)
            .await
            .map(|p| p.display_name)
            .unwrap_or_default();
        federated_links.push(UserDetailFederatedLink {
            provider_id: link.provider_id.to_string(),
            provider_display_name,
            linked_at: link.linked_at,
            last_seen_at: link.last_seen_at,
        });
    }

    // RFC 115 D10, display only: an administrator who has never held a
    // credential and never signed in is being activated, not captured, so the
    // button is offered for them. U37 re-reads and decides in its transaction.
    let never_activated_admin = if user.role.is_admin() && user.last_login_at.is_none() {
        match sui_id_store::repos::credentials::get(&app.db, user.id).await {
            Ok(_) => false,
            Err(sui_id_store::StoreError::NotFound) => true,
            Err(e) => return Err(HttpError::html(CoreError::from(e))),
        }
    } else {
        false
    };

    // Stage 5 fix 2: the role-change section shows the explanation
    // instead of the form when this administrator is the only one who
    // can still sign in -- the form could only ever be refused.
    let is_only_signinable_admin = user.role.is_admin()
        && !sui_id_store::repos::users::another_admin_can_sign_in(&app.db, user.id)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;

    // RFC 150 §3 / RFC 101 series 2 (R5): same display the person's own
    // overview page uses, shared so the two pages cannot drift.
    let email_verification =
        crate::handlers::me_security::overview::email_verification_display(&app.db, &user).await;
    let pending_email_change =
        crate::handlers::me_security::overview::pending_email_change_display(&app.db, target, app)
            .await;
    let smtp_enabled = crate::handlers::me_security::overview::smtp_enabled(&app.db).await;

    Ok(UserDetailData {
        user_id: id.to_owned(),
        username: user.username,
        display_name: user.display_name,
        email: user.email,
        email_verification,
        pending_email_change,
        is_admin: user.is_admin,
        role: user.role, // RFC 071
        is_only_signinable_admin,
        is_disabled: user.is_disabled,
        // Display only (RFC 103 D5): U37 enforces every rule in its transaction.
        // The viewer is an administrator here. An administrator target is
        // refused unless it has never been activated (RFC 115 D10), which the
        // viewer's own account never satisfies (they are signed in), so D5's
        // "not the issuer" rule needs no separate condition.
        can_issue_recovery: role.is_admin()
            && user.source.is_local()
            && !user.is_disabled
            && !user.is_deleted
            && (!user.role.is_admin() || never_activated_admin),
        // RFC 150 §1a: the identity-edit form's own gate for whether to
        // offer the display-name field at all.
        is_local: user.source.is_local(),
        preferred_lang: user.preferred_lang,
        totp_enabled,
        passkey_count,
        sessions,
        recent_audit,
        federated_links,
        dev_mode: app.is_dev_mode,
        csrf_token,
        admin_username,
        flash,
        smtp_enabled,
    })
}

// ---------- dangerous-op confirmation GET handlers (RFC 030) ----------

pub async fn users_disable_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(sui_id_core::errors::CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmDisableData {
        user_id: id,
        username: user.username,
        is_disabled: user.is_disabled,
        csrf_token: token.clone(),
        admin_username,
    };
    let resp = Html(render_confirm_disable_user(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn users_delete_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::DeleteUser(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(sui_id_core::errors::CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmDeleteUserData {
        user_id: id,
        username: user.username,
        csrf_token: token.clone(),
        admin_username,
    };
    let resp = Html(render_confirm_delete_user(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn users_mfa_reset_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::ResetUserMfa(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(sui_id_core::errors::CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmResetMfaData {
        user_id: id,
        username: user.username,
        csrf_token: token.clone(),
        admin_username,
    };
    let resp = Html(render_confirm_reset_mfa(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

// ---------- administrator-issued account recovery (RFC 103) ----------

/// The page a refusal renders: its own message, the given status, and nothing
/// changed. Used for every `RecoveryRefusal` and for D6's no-second-factor
/// case.
async fn recovery_refused_page(
    app: &crate::AppState,
    lang: sui_id_i18n::Locale,
    admin_username: String,
    jar: &CookieJar,
    target_id: &str,
    kind: RecoveryRefusedKind,
) -> Response {
    let token = crate::csrf::ensure_token(jar);
    let status = match kind {
        RecoveryRefusedKind::ReasonRequired
        | RecoveryRefusedKind::ReasonTooLong
        | RecoveryRefusedKind::ReasonHasControlCharacters => StatusCode::BAD_REQUEST,
        RecoveryRefusedKind::TargetUnknown => StatusCode::NOT_FOUND,
        RecoveryRefusedKind::TargetIsSelf | RecoveryRefusedKind::TargetIsAdmin => {
            StatusCode::FORBIDDEN
        }
        RecoveryRefusedKind::TargetNonLocal
        | RecoveryRefusedKind::TargetFederated
        | RecoveryRefusedKind::TargetDisabled
        | RecoveryRefusedKind::TargetDeleted => StatusCode::CONFLICT,
        RecoveryRefusedKind::Throttled => StatusCode::TOO_MANY_REQUESTS,
    };
    let html = render_recovery_link_refused(
        RecoveryLinkRefusedData {
            user_id: target_id.to_owned(),
            kind,
            csrf_token: token.clone(),
            admin_username,
        },
        app.is_dev_mode,
        lang,
    );
    with_csrf_cookie((status, Html(html)).into_response(), app, &token)
}

fn refused_kind(why: sui_id_store::errors::RecoveryRefusal) -> RecoveryRefusedKind {
    use sui_id_store::errors::RecoveryRefusal as Why;
    match why {
        Why::ReasonRequired => RecoveryRefusedKind::ReasonRequired,
        Why::ReasonTooLong => RecoveryRefusedKind::ReasonTooLong,
        Why::ReasonHasControlCharacters => RecoveryRefusedKind::ReasonHasControlCharacters,
        Why::TargetUnknown => RecoveryRefusedKind::TargetUnknown,
        Why::TargetIsSelf => RecoveryRefusedKind::TargetIsSelf,
        Why::TargetIsAdmin => RecoveryRefusedKind::TargetIsAdmin,
        Why::TargetNonLocal => RecoveryRefusedKind::TargetNonLocal,
        Why::TargetFederated => RecoveryRefusedKind::TargetFederated,
        Why::TargetDisabled => RecoveryRefusedKind::TargetDisabled,
        Why::TargetDeleted => RecoveryRefusedKind::TargetDeleted,
        Why::Throttled => RecoveryRefusedKind::Throttled,
    }
}

/// GET /admin/users/{id}/recovery-link-confirm: the confirm screen for
/// issuing a recovery link (RFC 103 D6). It needs a fresh step-up like
/// the other dangerous operations; D6's own "the viewing administrator
/// holds no second factor" warning is gone (RFC 155 D2/item 8) -- the
/// door already refused this actor if that were so. U37 re-checks the
/// step-up in its transaction.
pub async fn users_recovery_link_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::IssueRecoveryLink(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmRecoveryLinkData {
        user_id: id,
        username: user.username,
        csrf_token: token.clone(),
        admin_username,
    };
    let resp = Html(render_confirm_recovery_link(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

/// POST /admin/users/{id}/recovery-link: issue the link (RFC 103 D5, D6, D8,
/// D10). The gates run in the order the other dangerous operations use: CSRF,
/// `_confirmed=1`, fresh step-up. Then `recovery_link::issue_as_admin`, which
/// re-checks the step-up, the target and the throttle in its own transaction.
///
/// **The link and the token are rendered directly in this response**, with
/// `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and are never
/// placed in a redirect, a URL, a cookie or a log line.
#[allow(clippy::too_many_arguments)]
pub async fn users_recovery_link(
    state_ext: AppStateExt,
    CurrentAdmin(admin_id, ref admin_actor, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    request_id: Option<axum::Extension<crate::request_id::RequestId>>,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<ConfirmedReasonForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::require_confirmed(&form.confirmed)?;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::IssueRecoveryLink(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    // The page needs the username, so read it before issuing: a lookup that
    // fails after issuing would leave a live link nobody could be shown.
    let user = match users::get(&app.db, target).await {
        Ok(u) => u,
        Err(sui_id_store::StoreError::NotFound) => {
            return Ok(recovery_refused_page(
                &app,
                lang,
                admin_username,
                &jar,
                &id,
                RecoveryRefusedKind::TargetUnknown,
            )
            .await);
        }
        Err(e) => return Err(HttpError::html(CoreError::from(e))),
    };

    let request_id = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
    let link = match sui_id_core::recovery_link::issue_as_admin(
        &app.db,
        &app.clock,
        admin_actor,
        target,
        &form.reason,
    )
    .await
    {
        Ok(link) => link,
        Err(CoreError::Store(sui_id_store::StoreError::StepUpRequired)) => {
            // The step-up lapsed between the gate and the commit. RFC
            // 155 D2/item 8: it can no longer mean "no second factor to
            // step up with" -- the door already refused this actor if
            // that were so, and the one way it could still become true
            // mid-flight (removed in a parallel request) surfaces as
            // `ConsoleFactorRequired` below, through the generic `Err`
            // arm's redirect, not as `StepUpRequired`.
            return Ok(crate::handlers::step_up_redirect(&step_up_target));
        }
        Err(CoreError::Store(sui_id_store::StoreError::RecoveryRefused(why))) => {
            if matches!(why, sui_id_store::errors::RecoveryRefusal::Throttled) {
                // RFC 103 D8, RFC 102 C1 form: request id, command, acting
                // user and method. Never the target's link or any credential.
                tracing::warn!(
                    request_id,
                    command = "U37",
                    user = %admin_id,
                    via = "web",
                    "recovery link refused: the hourly limit was reached"
                );
            }
            return Ok(recovery_refused_page(
                &app,
                lang,
                admin_username,
                &jar,
                &id,
                refused_kind(why),
            )
            .await);
        }
        Err(e) => {
            tracing::error!(
                request_id,
                command = "U37",
                user = %admin_id,
                via = "web",
                error = %e,
                "recovery link issuance failed; nothing was changed"
            );
            return Err(HttpError::html(e));
        }
    };

    let token = crate::csrf::ensure_token(&jar);
    let html = render_recovery_link_issued(
        RecoveryLinkIssuedData {
            user_id: id,
            username: user.username,
            url: sui_id_core::recovery_link::completion_url(app.issuer(), &link.token),
            token: link.token.expose().to_owned(),
            expires_at: link.expires_at,
            invalidated: link.invalidated,
            csrf_token: token.clone(),
            admin_username,
        },
        app.is_dev_mode,
        lang,
    );
    let mut resp = Html(html).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(with_csrf_cookie(resp, &app, &token))
}

/// The last-admin decision, shared by [`users_role_confirm_get`] (shown
/// before any proof is asked) and [`users_set_role`] (the non-racy,
/// pre-transaction half of the same check — see `change_user_role`'s own
/// doc comment for the racy half it cannot close).
async fn role_change_authorized(
    app: &crate::AppState,
    admin_actor: &sui_id_core::actor::AdminActor,
    target: UserId,
    new_role: sui_id_store::models::Role,
    lang: sui_id_i18n::Locale,
) -> Result<(), HttpError> {
    let target_user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let target_is_last_admin = if target_user.role.is_admin() && !new_role.is_admin() {
        !sui_id_store::repos::users::another_admin_can_sign_in(&app.db, target)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?
    } else {
        false
    };
    if sui_id_core::authz::authorize(
        admin_actor.actor().role(),
        sui_id_core::authz::Action::AdminChangeUserRole {
            target_is_last_admin,
        },
    ) == sui_id_core::authz::Decision::Deny
    {
        return Err(HttpError::html(CoreError::BadRequest(
            lang.strings().user_detail_role_last_admin.to_owned(),
        )));
    }
    Ok(())
}

/// GET /admin/users/{id}/role-confirm?role=<role> — the role-change
/// confirmation screen (RFC 156 D3). RFC 071's last-administrator
/// safeguard is checked **before** the step-up gate, so a demotion that
/// would leave zero administrators is refused here, without ever asking
/// for a proof.
pub async fn users_role_confirm_get(
    state_ext: AppStateExt,
    CurrentAdmin(_admin_id, ref admin_actor, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let new_role = q
        .get("role")
        .and_then(|r| sui_id_store::models::Role::from_db_str(r))
        .ok_or_else(|| HttpError::html(CoreError::BadRequest("invalid role value".into())))?;

    role_change_authorized(&app, admin_actor, target, new_role, lang).await?;

    let step_up_target = crate::handlers::StepUpTarget::ChangeUserRole(target, new_role);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }

    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    // RFC 155 D8: read once, for the confirm screen's own notice.
    let target_holds_factor = users::holds_second_factor(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmRoleChangeData {
        user_id: id,
        username: user.username,
        current_role: user.role,
        new_role,
        csrf_token: token.clone(),
        admin_username,
        target_holds_factor,
    };
    let resp = Html(render_confirm_role_change(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

/// POST /admin/users/{id}/role — change a user's access role (RFC 071,
/// gated RFC 156 D3). Admin-only; the confirmation screen above already
/// enforces the last-admin safeguard before this is ever reached, but it
/// is re-checked here (and again, racy-safe, inside the transaction) —
/// a direct POST, replayed or crafted, must be refused on its own.
pub async fn users_set_role(
    State(app): AppStateExt,
    CurrentAdmin(admin_id, ref admin_actor, _): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<CsrfRoleForm>,
) -> Result<Response, HttpError> {
    crate::handlers::enforce_csrf(&jar, Some(form._csrf.as_str()))?;
    crate::handlers::require_confirmed(&form.confirmed)?;

    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;

    let new_role = sui_id_store::models::Role::from_db_str(form.role.as_str())
        .ok_or_else(|| HttpError::html(CoreError::BadRequest("invalid role value".into())))?;

    // Last-admin safeguard, before the step-up gate — same ordering as
    // the confirmation screen, and the same reasoning: a refusal here is
    // not a proof the actor lacks, so it must never look like one.
    role_change_authorized(&app, admin_actor, target, new_role, lang).await?;

    let step_up_target = crate::handlers::StepUpTarget::ChangeUserRole(target, new_role);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }

    // RFC 094/RFC 156 U05: the mutation and the `user.role_change` audit
    // event (with `step_up`) commit in one Class-A transaction. The
    // last-admin decision above stays here (non-racy: it decides whether
    // *this actor* may attempt the change and produces the localized
    // rejection message); the guard inside `change_user_role` re-reads
    // whether another admin can still sign in, and re-checks the
    // session's freshness, from the same transaction that performs the
    // demotion — see its own doc comment. A `StoreError::Conflict` here
    // means that guard fired: the rare case where a concurrent change
    // made this request's own pre-check stale.
    if let Err(e) = sui_id_store::commands::change_user_role(
        &app.db,
        admin_id,
        ctx.session_id,
        target,
        new_role,
        app.clock.now(),
    )
    .await
    {
        return crate::handlers::gated_command_error(CoreError::from(e), &step_up_target);
    }

    Ok(Redirect::to(&format!("/admin/users/{id}")).into_response())
}

#[derive(serde::Deserialize)]
pub struct CsrfRoleForm {
    pub _csrf: String,
    pub role: String,
    #[serde(rename = "_confirmed", default)]
    pub confirmed: String,
}

// Satisfy enforce_csrf which takes Option<&str>
impl CsrfRoleForm {
    pub fn csrf_str(&self) -> &str {
        &self._csrf
    }
}

/// POST /admin/users/{id}/identity — edit a user's display name and
/// preferred language (RFC 150 §1). Admin-only. Each changed field runs
/// as its own Class-A transaction (U38, U39) -- RFC 150 R1's own stop
/// condition forbids merging them into one -- so an unchanged field
/// runs neither, and a failure after the first field's command already
/// committed is shown as a partial-failure banner rather than hidden
/// behind a generic error page: the admin needs to know which field
/// actually changed.
pub async fn users_update_identity(
    State(app): AppStateExt,
    CurrentAdmin(admin_id, _, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<CsrfIdentityForm>,
) -> Result<Response, HttpError> {
    crate::handlers::enforce_csrf(&jar, Some(form._csrf.as_str()))?;

    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;

    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;

    // `None` here means the field was absent from the POST body -- the
    // form never offers it for a directory user -- not "clear it";
    // `Some(None)` is the real clear-it request. RFC 150 §1, "trimmed,
    // empty means none, as at creation": trimmed only to decide
    // emptiness, the untrimmed string is what gets stored, matching
    // `CreateUserSpec`'s own contract.
    let requested_display_name: Option<Option<String>> = form.display_name.as_ref().map(|raw| {
        if raw.trim().is_empty() {
            None
        } else {
            Some(raw.clone())
        }
    });
    let new_language = form
        .language
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // RFC 150 stage 3 (language-lists addition): accept only what the
    // page itself could have rendered -- empty, a tag in `Locale::ALL`,
    // or the value already on record -- and refuse, changing nothing,
    // before the display name below is written, so a bad `language`
    // field on a forged or malformed POST cannot let a display-name
    // change through alongside it.
    if let Some(lang_value) = new_language.as_deref()
        && new_language != user.preferred_lang
        && !sui_id_i18n::Locale::ALL
            .iter()
            .any(|l| l.tag() == lang_value)
    {
        return Err(HttpError::html(CoreError::BadRequest(
            "unsupported language".into(),
        )));
    }

    if let Some(new_display_name) = requested_display_name
        && new_display_name != user.display_name
    {
        // RFC 150 §1a: the form never offers this field for a
        // directory user, so reaching here with a real change means
        // the POST was forged or replayed. U38 refuses it again,
        // inside its own transaction; this pre-check only turns that
        // into a clean, localized refusal instead of a generic one.
        if !user.source.is_local() {
            return Err(HttpError::html(CoreError::BadRequest(
                lang.strings().user_detail_display_name_ldap_note.to_owned(),
            )));
        }
        sui_id_store::commands::change_user_display_name(
            &app.db,
            admin_id,
            target,
            new_display_name,
        )
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    }

    if new_language != user.preferred_lang
        && sui_id_store::commands::change_user_language(&app.db, admin_id, target, new_language)
            .await
            .is_err()
    {
        let token = crate::csrf::ensure_token(&jar);
        let data = build_user_detail_data(
            &app,
            &id,
            target,
            sui_id_store::models::Role::Admin,
            admin_username,
            token.clone(),
            Some(Flash {
                kind: FlashKind::Error,
                text: lang
                    .strings()
                    .user_detail_identity_partial_failure
                    .to_owned(),
            }),
            lang,
        )
        .await?;
        let resp = Html(render_user_detail(true, data, lang)).into_response();
        return Ok(with_csrf_cookie(resp, &app, &token));
    }

    Ok(Redirect::to(&format!("/admin/users/{id}")).into_response())
}

#[derive(serde::Deserialize)]
pub struct CsrfIdentityForm {
    pub _csrf: String,
    pub display_name: Option<String>,
    pub language: Option<String>,
}

// ── RFC 150 §2: rename ──────────────────────────────────────────────────

pub async fn users_rename_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::RenameUser(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    // RFC 150 §2: never offered for a directory user -- a directory
    // rename would be silently overwritten at the user's next sign-in.
    if !user.source.is_local() {
        return Err(HttpError::html(CoreError::BadRequest(
            lang.strings().user_detail_display_name_ldap_note.to_owned(),
        )));
    }
    let token = crate::csrf::ensure_token(&jar);
    let data = RenameUserData {
        user_id: id,
        username: user.username,
        csrf_token: token.clone(),
        admin_username,
        flash: None,
    };
    let resp = Html(render_rename_user(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(serde::Deserialize)]
pub struct RenameForm {
    pub _csrf: String,
    pub new_username: String,
}

pub async fn users_rename(
    state_ext: AppStateExt,
    CurrentAdmin(admin_id, _, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<RenameForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form._csrf))?;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::RenameUser(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    // RFC 150 §2: never offered for a directory user -- a directory
    // rename would be silently overwritten at the user's next
    // sign-in. Pre-checked here, same as the GET handler, so a forged
    // POST stays a clean client-error refusal; U40 refuses it again
    // inside its own transaction regardless (RFC 150 R2 review, D4's
    // note on why this pre-check matters: without it, an LDAP user's
    // forged POST and a real name collision would both surface as the
    // same `Conflict`, and the fix below would have to tell them apart
    // after the fact).
    if !user.source.is_local() {
        return Err(HttpError::html(CoreError::BadRequest(
            lang.strings().user_detail_display_name_ldap_note.to_owned(),
        )));
    }
    let new_username = sui_id_shared::trim_username(&form.new_username);

    // RFC 150 R2 review, D5: unchanged, same as R1 treats an
    // unchanged field -- nothing to write, nothing to say.
    if new_username == user.username {
        return Ok(Redirect::to(&format!("/admin/users/{id}")).into_response());
    }

    let rerender = |app: &crate::state::AppState, jar: &CookieJar, text: &'static str| {
        let token = crate::csrf::ensure_token(jar);
        let data = RenameUserData {
            user_id: id.clone(),
            username: user.username.clone(),
            csrf_token: token.clone(),
            admin_username: admin_username.clone(),
            flash: Some(Flash {
                kind: FlashKind::Error,
                text: text.to_owned(),
            }),
        };
        let resp = Html(render_rename_user(data, app.is_dev_mode, lang)).into_response();
        with_csrf_cookie(resp, app, &token)
    };

    // RFC 150 R2 review, D1: refused here too (not just by the form),
    // so a crafted or replayed POST can't write an empty name.
    if new_username.is_empty() {
        return Ok(rerender(&app, &jar, lang.strings().rename_empty_error));
    }

    match sui_id_store::commands::change_username(
        &app.db,
        admin_id,
        ctx.session_id,
        target,
        new_username,
        app.clock.now(),
    )
    .await
    {
        Ok(audited) => {
            audited.into_inner();
            Ok(Redirect::to(&format!("/admin/users/{id}")).into_response())
        }
        // RFC 150 R2 review, D4: held by a live or deleted user --
        // distinct from "reserved" (retired by an earlier rename).
        Err(sui_id_store::StoreError::Conflict) => {
            Ok(rerender(&app, &jar, lang.strings().username_in_use_error))
        }
        Err(sui_id_store::StoreError::UsernameReserved) => {
            Ok(rerender(&app, &jar, lang.strings().rename_reserved_error))
        }
        Err(e) => Err(HttpError::html(CoreError::from(e))),
    }
}

// ── RFC 101 series 2 (R5): admin email change, RFC 150 §3 ───────────────

/// `GET /admin/users/{id}/email-change` (dispatch §3.6): behind a
/// fresh step-up, same pattern as the rename form. Refused for a
/// directory user and for the administrator's own account (their own
/// change goes through R4, `/me/security/email/change`) -- both
/// re-checked by `U11` itself; here only to avoid offering a page that
/// cannot succeed.
pub async fn users_email_change_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    if target == admin_id {
        return Ok(Redirect::to("/me/security/email/change").into_response());
    }
    // F2: checked before the step-up, not after -- a bookmarked or
    // typed URL must not send the administrator through a step-up for
    // a change `request_change` would refuse regardless. The user's
    // own page already carries the explanatory line in place of the
    // link that would otherwise have led here.
    if !crate::handlers::me_security::overview::smtp_enabled(&app.db).await {
        return Ok(Redirect::to(&format!("/admin/users/{id}")).into_response());
    }
    let step_up_target = crate::handlers::StepUpTarget::ChangeUserEmail(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    if !user.source.is_local() {
        return Err(HttpError::html(CoreError::BadRequest(
            lang.strings().user_detail_display_name_ldap_note.to_owned(),
        )));
    }
    let token = crate::csrf::ensure_token(&jar);
    let data = AdminEmailChangeFormData {
        user_id: id,
        username: user.username,
        csrf_token: token.clone(),
        admin_username,
        flash: None,
    };
    let resp = Html(render_admin_email_change_form(data, app.is_dev_mode, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Deserialize)]
pub struct AdminEmailChangeConfirmScreenForm {
    pub _csrf: String,
    pub new_address: String,
}

/// `POST /admin/users/{id}/email-change/confirm` (dispatch §3.6):
/// writes nothing. The real submit is this screen's own form action,
/// `POST /admin/users/{id}/email-change` below.
pub async fn users_email_change_confirm_screen(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<AdminEmailChangeConfirmScreenForm>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form._csrf))?;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::ChangeUserEmail(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = AdminEmailChangeConfirmData {
        user_id: id,
        username: user.username,
        new_address: form.new_address,
        current_address: user.email,
        csrf_token: token.clone(),
        admin_username,
    };
    let resp = Html(render_admin_email_change_confirm(
        data,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Deserialize)]
pub struct AdminEmailChangeForm {
    pub _csrf: String,
    pub new_address: String,
}

/// `POST /admin/users/{id}/email-change` (dispatch §3.6): the real
/// submit. A refusal that writes nothing re-renders the *form* with
/// the reason, the same split `email_change_post` (R4) uses.
#[allow(clippy::too_many_arguments)]
pub async fn users_email_change(
    state_ext: AppStateExt,
    CurrentAdmin(admin_id, _, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<AdminEmailChangeForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form._csrf))?;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let step_up_target = crate::handlers::StepUpTarget::ChangeUserEmail(target);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::EmailChange,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;

    let ip_str = ip.to_string();
    let outcome = match sui_id_core::email_change::request_change(
        &app.db,
        &app.clock,
        app.mailer.as_ref(),
        app.issuer(),
        admin_id,
        target,
        Some(admin_id),
        &form.new_address,
        Some(&ip_str),
        ctx.session_id,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => return crate::handlers::gated_command_error(e, &step_up_target),
    };

    if !matches!(
        outcome,
        sui_id_core::email_change::RequestChangeOutcome::Sent
            | sui_id_core::email_change::RequestChangeOutcome::MailFailed
    ) {
        let t = lang.strings();
        let user = users::get(&app.db, target)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;
        // F1: every refusal shown on this administrator-facing form is
        // administrator-addressed, naming the account being acted on --
        // never the account holder's own "your address" wording.
        let text = match outcome {
            sui_id_core::email_change::RequestChangeOutcome::RefusedDirectory => {
                (t.admin_email_change_refused_directory)(&user.username)
            }
            sui_id_core::email_change::RequestChangeOutcome::RefusedInvalidAddress => {
                // F3: one wording for this refusal everywhere, not a
                // second English literal for the same `check_address`
                // failure. No pronoun, so it reads correctly here too.
                t.invalid_email_address_flash.to_string()
            }
            sui_id_core::email_change::RequestChangeOutcome::RefusedSameAddress => {
                (t.admin_email_change_refused_same_address)(&user.username)
            }
            sui_id_core::email_change::RequestChangeOutcome::RefusedTooManyRequests => {
                // No pronoun, so it reads correctly on this page unchanged.
                t.me_email_change_refused_too_many.to_string()
            }
            sui_id_core::email_change::RequestChangeOutcome::RefusedOwnAccount => {
                // Already administrator-addressed ("You can't start an
                // administrator-initiated change on your own account"):
                // the reader here is the administrator attempting this
                // on their own account, not the account holder.
                t.me_overview_email_refused_own_account_flash.to_string()
            }
            sui_id_core::email_change::RequestChangeOutcome::RefusedSmtpOff => {
                (t.admin_email_change_refused_smtp_off)(&user.username)
            }
            sui_id_core::email_change::RequestChangeOutcome::Sent
            | sui_id_core::email_change::RequestChangeOutcome::MailFailed => {
                unreachable!("excluded by the outer match above")
            }
        };
        let token = crate::csrf::ensure_token(&jar);
        let data = AdminEmailChangeFormData {
            user_id: id.clone(),
            username: user.username,
            csrf_token: token.clone(),
            admin_username,
            flash: Some(Flash {
                kind: FlashKind::Warn,
                text,
            }),
        };
        let resp =
            Html(render_admin_email_change_form(data, app.is_dev_mode, lang)).into_response();
        return Ok(with_csrf_cookie(resp, &app, &token));
    }

    // Fix round F4: before this fix, the redirect carried no flash at
    // all for `Sent`/`MailFailed`, so the administrator had no way to
    // tell whether the confirmation link actually went out. Fix round
    // G1: the redirect carries no address -- see `UserDetailQuery`'s
    // own doc comment for why.
    let redirect = match outcome {
        sui_id_core::email_change::RequestChangeOutcome::Sent => {
            format!("/admin/users/{id}?flash=sent")
        }
        sui_id_core::email_change::RequestChangeOutcome::MailFailed => {
            format!("/admin/users/{id}?flash=mail_failed")
        }
        _ => unreachable!("refusals handled above"),
    };
    Ok(Redirect::to(&redirect).into_response())
}

#[derive(Deserialize)]
pub struct AdminEmailChangeCancelForm {
    pub _csrf: String,
}

/// `POST /admin/users/{id}/email-change/cancel` (dispatch §3.5): CSRF
/// only, no step-up. Cancelling nothing is not an error.
pub async fn users_email_change_cancel(
    state_ext: AppStateExt,
    CurrentAdmin(admin_id, _, _admin_username): CurrentAdmin,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<AdminEmailChangeCancelForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form._csrf))?;
    let target = UserId::from_str(&id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;

    let cancelled = sui_id_store::commands::cancel_email_change(
        &app.db,
        admin_id,
        Some(admin_id),
        target,
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?;

    // Fix round F4: same as `email_change_cancel_post`'s own choice --
    // cancelling nothing is not an error, and the page shows no flash
    // for it either.
    let redirect = if cancelled.is_some() {
        format!("/admin/users/{id}?flash=cancelled")
    } else {
        format!("/admin/users/{id}")
    };
    Ok(Redirect::to(&redirect).into_response())
}

// ── RFC 150 §2: retired names ────────────────────────────────────────────

pub async fn users_retired_names_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let mut rows: Vec<RetiredNameRow> = sui_id_store::repos::retired_usernames::list(&app.db)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?
        .into_iter()
        .map(|r| RetiredNameRow {
            username: r.username,
            last_holder_id: r.last_holder_id.to_string(),
            retired_at: r.retired_at,
        })
        .collect();
    rows.extend(
        users::list_deleted(&app.db)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?
            .into_iter()
            .map(|u| RetiredNameRow {
                username: u.username,
                last_holder_id: u.id.to_string(),
                retired_at: u.updated_at,
            }),
    );
    rows.sort_by_key(|r| std::cmp::Reverse(r.retired_at));
    let token = crate::csrf::ensure_token(&jar);
    let data = RetiredNamesData {
        rows,
        can_write: actor.can_write(),
        csrf_token: token.clone(),
        admin_username,
        dev_mode: app.is_dev_mode,
    };
    let resp = Html(render_retired_names(data, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn users_release_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(username): Path<String>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(crate::errors::HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    let step_up_target =
        crate::handlers::StepUpTarget::ReleaseUsername(urlencoding_path_segment(&username));
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let (last_holder_id, retired_at) = lookup_retired_or_deleted(&app, &username)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ReleaseUsernameConfirmData {
        username,
        last_holder_id: last_holder_id.to_string(),
        retired_at,
        csrf_token: token.clone(),
        admin_username,
        dev_mode: app.is_dev_mode,
    };
    let resp = Html(render_release_username_confirm(data, lang)).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn users_release(
    state_ext: AppStateExt,
    CurrentAdmin(admin_id, _, _): CurrentAdmin,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path(username): Path<String>,
    Form(form): Form<ConfirmedForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::require_confirmed(&form.confirmed)?;
    let step_up_target =
        crate::handlers::StepUpTarget::ReleaseUsername(urlencoding_path_segment(&username));
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    sui_id_store::commands::release_username(
        &app.db,
        admin_id,
        ctx.session_id,
        username,
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?
    .into_inner();
    Ok(Redirect::to("/admin/users/retired-names").into_response())
}

/// The confirm page's own small, local percent-encoder for a username
/// segment -- the same byte set the list page's own link already
/// encodes with, so round-tripping through a redirect never changes
/// the target.
fn urlencoding_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Either source the Retired-Names listing draws from (RFC 150 §2):
/// retired by a rename, or still held by a deleted user's row.
async fn lookup_retired_or_deleted(
    app: &crate::state::AppState,
    username: &str,
) -> sui_id_store::StoreResult<(UserId, chrono::DateTime<chrono::Utc>)> {
    match sui_id_store::repos::users::username_state(&app.db, username).await? {
        sui_id_store::repos::users::UsernameState::Retired {
            last_holder_id,
            retired_at,
        } => Ok((last_holder_id, retired_at)),
        sui_id_store::repos::users::UsernameState::HeldByDeleted(id) => {
            let row = sui_id_store::repos::users::get(&app.db, id).await?;
            Ok((id, row.updated_at))
        }
        _ => Err(sui_id_store::StoreError::NotFound),
    }
}

// ── C20 — unlink a federation provider (RFC 096-B2 S6 §B) ──────────────────

/// RFC 096-B2 S6 §C: one i18n key per [`UnlinkFederationProviderError`]
/// variant.
fn unlink_error_text(
    e: UnlinkFederationProviderError,
    t: &'static sui_id_i18n::Strings,
) -> &'static str {
    match e {
        UnlinkFederationProviderError::NotFound => t.fed_err_link_not_found,
        UnlinkFederationProviderError::StepUpRequired => t.fed_err_step_up_lapsed,
        UnlinkFederationProviderError::Storage => t.fed_err_storage,
    }
}

async fn provider_display_name_or_default(
    app: &crate::state::AppState,
    provider_id: FederationProviderId,
) -> String {
    federation_provider::get(&app.db, provider_id)
        .await
        .map(|p| p.display_name)
        .unwrap_or_default()
}

pub async fn users_unlink_federation_confirm_get(
    state_ext: AppStateExt,
    CurrentAdminOrAuditor(_admin_id, _role, ref actor, admin_username): CurrentAdminOrAuditor,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path((user_id, provider_id)): Path<(String, String)>,
) -> Result<Response, HttpError> {
    if !actor.can_write() {
        return Err(HttpError::html_403_auditor());
    }
    let State(app) = state_ext;
    // Parsed before anything uses it, so `return_to` and the page carry
    // the canonical ids, never the raw path segments (the same fix S5's
    // own review made for the federation-providers confirm pages).
    let target = UserId::from_str(&user_id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let provider = FederationProviderId::from_str(&provider_id).map_err(|_| {
        HttpError::html(CoreError::BadRequest(
            "invalid federation provider id".into(),
        ))
    })?;
    let user_id = target.to_string();
    let provider_id = provider.to_string();
    let step_up_target = crate::handlers::StepUpTarget::UnlinkFederation(target, provider);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    let user = users::get(&app.db, target)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let provider_display_name = provider_display_name_or_default(&app, provider).await;
    // `0.93.0` O7 §1: every other way this user can sign in, besides the
    // link about to be removed, decides what the page says.
    let methods = sui_id_store::repos::users::other_sign_in_methods(&app.db, target, provider)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let token = crate::csrf::ensure_token(&jar);
    let data = ConfirmUnlinkFederationData {
        user_id,
        username: user.username,
        provider_id,
        provider_display_name,
        csrf_token: token.clone(),
        flash: None,
        admin_username,
        methods,
    };
    let resp = Html(render_confirm_unlink_federation(
        data,
        app.is_dev_mode,
        lang,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

pub async fn users_unlink_federation_post(
    state_ext: AppStateExt,
    CurrentAdmin(_admin_id, ref admin_actor, admin_username): CurrentAdmin,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    ctx: crate::handlers::SessionContext,
    jar: CookieJar,
    Path((user_id, provider_id)): Path<(String, String)>,
    Form(form): Form<ConfirmedForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;
    crate::handlers::require_confirmed(&form.confirmed)?;
    let target = UserId::from_str(&user_id)
        .map_err(|_| HttpError::html(CoreError::BadRequest("invalid user id".into())))?;
    let provider = FederationProviderId::from_str(&provider_id).map_err(|_| {
        HttpError::html(CoreError::BadRequest(
            "invalid federation provider id".into(),
        ))
    })?;
    let user_id = target.to_string();
    let provider_id = provider.to_string();
    let step_up_target = crate::handlers::StepUpTarget::UnlinkFederation(target, provider);
    if let Err(redirect) = crate::handlers::require_fresh_step_up(&app, &ctx, &step_up_target).await
    {
        return Ok(redirect);
    }
    match federation_provider_admin::unlink_user_from_provider(&app, admin_actor, target, provider)
        .await
    {
        Ok(()) => Ok(Redirect::to(&format!("/admin/users/{user_id}")).into_response()),
        Err(UnlinkFederationProviderError::StepUpRequired) => {
            Ok(crate::handlers::step_up_redirect(&step_up_target))
        }
        Err(e) => {
            let user = users::get(&app.db, target)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let provider_display_name = provider_display_name_or_default(&app, provider).await;
            let methods =
                sui_id_store::repos::users::other_sign_in_methods(&app.db, target, provider)
                    .await
                    .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let token = crate::csrf::ensure_token(&jar);
            let data = ConfirmUnlinkFederationData {
                user_id,
                username: user.username,
                provider_id,
                provider_display_name,
                csrf_token: token.clone(),
                flash: Some(Flash {
                    kind: FlashKind::Error,
                    text: unlink_error_text(e, lang.strings()).into(),
                }),
                methods,
                admin_username,
            };
            let resp = Html(render_confirm_unlink_federation(
                data,
                app.is_dev_mode,
                lang,
            ))
            .into_response();
            Ok(with_csrf_cookie(resp, &app, &token))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "users/tests.rs"]
mod tests;
