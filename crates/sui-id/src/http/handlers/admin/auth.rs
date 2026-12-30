//! Admin handlers for auth (RFC 066).

use super::forms::CsrfOnlyForm;
use super::with_csrf_cookie;
use crate::errors::HttpError;
use crate::handlers::federation::{
    FED_MFA_BROWSER_BINDING_COOKIE, FED_MFA_CSRF_COOKIE, FED_MFA_PENDING_COOKIE,
    clear_fed_mfa_browser_binding_cookie, clear_fed_mfa_csrf_cookie, clear_fed_mfa_pending_cookie,
};
use crate::handlers::{
    AppStateExt, PENDING_MFA_COOKIE, PENDING_MFA_NEXT_COOKIE, SESSION_COOKIE,
    clear_pending_mfa_cookie, clear_pending_mfa_next_cookie, clear_session_cookie,
    pending_mfa_cookie, pending_mfa_next_cookie, session_cookie,
};
use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::str::FromStr;
use sui_id_core::errors::CoreError;
use sui_id_core::session;
use sui_id_shared::ids::SessionId;
use sui_id_web::{Flash, FlashKind, LoginContext, LoginFederationProvider, render_login};

#[derive(Debug, Deserialize)]

pub struct LoginForm {
    pub username: String,
    pub password: SecretString,
    #[serde(default)]
    pub next: String,
    /// RFC 152 D3 (Q6c) item 6: round-tripped so a failed attempt's own
    /// retry page still shows the account fixed, rather than reverting
    /// to an editable field. Never itself checked against `username` —
    /// `/oauth2/authorize` is what enforces the binding.
    #[serde(default)]
    pub fixed_username: Option<String>,
}

/// Query parameters accepted by `GET /admin/login`.
/// The `next` value is URL-encoded by the `/oauth2/authorize` endpoint
/// so the login form can redirect back after a successful sign-in.
///
/// `fed_error` (RFC 096-B1 stage 6e) is caller-supplied, exactly like
/// `next` already is -- anyone can visit `/admin/login?fed_error=anything`.
/// It is never rendered itself; `login_get` passes it through
/// `crate::handlers::federation::fed_error_message`'s bounded map, which
/// is the only thing that reaches the page.
#[derive(Debug, Deserialize, Default)]
pub struct LoginGetQuery {
    #[serde(default)]
    pub next: String,
    #[serde(default)]
    pub fed_error: Option<String>,
    /// Caller-supplied like `fed_error`, and never rendered itself: only
    /// the values `login_get` names show a sentence.
    #[serde(default)]
    pub msg: Option<String>,
    /// RFC 152 D2 (Q6): set by `/oauth2/authorize`'s own `send_to_login`
    /// when this exact request needs a sign-in newer than any the
    /// browser's current session (if any) has proven. Only honoured
    /// when `next` is same-site and points back at
    /// `/oauth2/authorize` — an attacker setting `reauth=1` on a login
    /// page bound for anywhere else changes nothing.
    #[serde(default)]
    pub reauth: Option<String>,
    /// RFC 152 D3 (Q6c) item 6: the account `select_account login`'s
    /// own *Continue* set out to re-authenticate, shown as fixed text.
    /// Honoured only under the same gate as `reauth` — see `login_get`.
    #[serde(default)]
    pub fixed_username: Option<String>,
}

/// RFC 096-B2 S5b §A: every enabled federation provider, for the login
/// page's own "Sign in with …" buttons, ordered by `display_name` (the
/// dispatch's own wording -- `list_enabled`'s SQL orders by `slug`,
/// which is an internal routing detail, not what an end user reads).
/// Migration 0051's `CHECK` guarantees an enabled row is `validated`
/// with current evidence, so nothing more needs filtering here.
async fn enabled_federation_providers_for_login(
    db: &sui_id_store::Database,
) -> Vec<LoginFederationProvider> {
    let mut rows = sui_id_store::repos::federation_provider::list_enabled(db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not list enabled federation providers for login");
            Vec::new()
        });
    rows.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    rows.into_iter()
        .map(|r| LoginFederationProvider {
            slug: r.slug,
            display_name: r.display_name,
        })
        .collect()
}

/// Look up a registered client's name from a `next` path under
/// `/oauth2/...`'s `client_id` query parameter.
///
/// `None` covers every case that must fall back to the unnamed
/// heading/title: `next` not under `/oauth2/`, unparseable as a URL,
/// no `client_id`, an unparseable client id, or no such client
/// registered. Shared by `derive_login_context` (the sign-in page's
/// own copy) and, since RFC 153 R6, E1-E4's continue page -- the one
/// place either needs this lookup.
pub(crate) async fn client_name_for_oauth_next(
    db: &sui_id_store::Database,
    next: &str,
) -> Option<String> {
    if !next.starts_with("/oauth2/") {
        return None;
    }
    let cid = url::Url::parse(&format!("https://localhost{next}"))
        .ok()
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "client_id")
                .map(|(_, v)| v.into_owned())
        })
        .and_then(|cid| cid.parse::<sui_id_shared::ids::ClientId>().ok())?;
    sui_id_store::repos::clients::get(db, cid)
        .await
        .ok()
        .map(|r| r.name)
}

/// Derive the `LoginContext` from the `?next=` parameter (RFC 091).
///
/// Trusted-name invariant: `OidcAuthorize` is only produced after a
/// successful synchronous lookup of the client record by UUID.
/// A malformed or unknown client_id falls back to `AdminPanel`.
///
/// RFC 108 C10/R12: an empty `next` asked for no particular page, so it
/// is `Generic`, not `AdminPanel` -- the admin-panel wording is only
/// correct once a destination under it was actually named.
async fn derive_login_context(db: &sui_id_store::Database, next: &str) -> LoginContext {
    if next.is_empty() {
        return LoginContext::Generic;
    }
    if next.starts_with("/oauth2/") {
        if let Some(name) = client_name_for_oauth_next(db, next).await {
            return LoginContext::OidcAuthorize { client_name: name };
        }
    } else if next.starts_with("/me/") {
        return LoginContext::SelfService;
    }
    LoginContext::AdminPanel
}

pub async fn login_get(
    jar: CookieJar,
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    Query(q): Query<LoginGetQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // RFC 152 D2 (Q6): `reauth=1` means `/oauth2/authorize` specifically
    // needs a sign-in newer than any this browser's session has proven
    // -- forwarding a pre-existing session straight through, as the
    // ordinary case below does, would be exactly the loop that marker
    // exists to avoid. Only honoured for a `next` this handler can
    // itself confirm points back at `/oauth2/authorize`: the raw query
    // parameter is caller-supplied and unauthenticated, the same
    // caution `fed_error` already needs, so it cannot by itself change
    // what happens for a `next` bound anywhere else.
    let same_site_next = crate::same_site_return_path::same_site_return_path(&q.next);
    let skip_forward = q.reauth.as_deref() == Some("1")
        && same_site_next.is_some_and(|n| n.starts_with("/oauth2/authorize"));
    // Already logged in? Forward to `next` if present, otherwise home by
    // role (RFC 108 C10/C5: this is also where `/` lands a signed-in
    // visitor of the sign-in page, never through a second hop).
    if !skip_forward
        && let Some(cookie) = jar.get(SESSION_COOKIE)
        && let Ok(sid) = SessionId::from_str(cookie.value())
        && let Ok(uid) = session::resolve(&app.db, &app.clock, sid).await
    {
        let role = sui_id_store::repos::users::get(&app.db, uid)
            .await
            .map(|u| u.role)
            .unwrap_or(sui_id_store::models::Role::User);
        let dest = crate::handlers::federation::post_signin_target(same_site_next, role);
        return Ok(Redirect::to(&dest).into_response());
    }
    // Thread `next` into the form so login_post can redirect to it.
    let next = if q.next.is_empty() {
        None
    } else {
        Some(q.next.clone())
    };
    // RFC 091: derive LoginContext from `next` for context-aware copy.
    // Stage 1 check fix round F3: the same `same_site_next` already
    // computed above, not the raw query value -- an address the check
    // refuses is no page asked for, the same as an empty one.
    let login_ctx = derive_login_context(&app.db, same_site_next.unwrap_or("")).await;
    // RFC 096-B1 stage 6e: `fed_error`, mapped to one of four bounded
    // messages -- never the raw value itself (see `LoginGetQuery`'s own
    // doc comment and `fed_error_message`'s).
    let flash = if skip_forward {
        match &login_ctx {
            LoginContext::OidcAuthorize { client_name } => Some(Flash {
                kind: FlashKind::Info,
                text: lang
                    .strings()
                    .login_reauth_notice
                    .replace("{name}", client_name),
            }),
            _ => None,
        }
    } else {
        q.fed_error
            .as_deref()
            .map(|v| crate::handlers::federation::fed_error_message(v, lang.strings()))
            .or_else(|| {
                let text = match q.msg.as_deref()? {
                    "not_saved" => lang.strings().login_not_saved_notice,
                    "session_revoked" => lang.strings().signed_out_flash,
                    _ => return None,
                };
                Some(Flash {
                    kind: FlashKind::Info,
                    text: text.into(),
                })
            })
    };
    let providers = enabled_federation_providers_for_login(&app.db).await;
    // RFC 152 D3 (Q6c) item 6: only honoured alongside `reauth=1` for a
    // same-site `next` — the same gate `skip_forward` already applies,
    // so a bare `?fixed_username=` on its own changes nothing.
    let fixed_username = skip_forward.then(|| q.fixed_username.clone()).flatten();
    Ok(Html(render_login(
        flash,
        next,
        lang,
        false,
        login_ctx,
        providers,
        fixed_username,
        false,
        crate::handlers::forgot_password::reset_by_mail(&app.db).await,
    ))
    .into_response())
}

/// Attempt to sign in, trying the local credential store first, then any
/// configured external user-sources (RFC 005 cascade).
///
/// The username is looked up first. Only `NotFound` means "unknown
/// locally"; any other lookup error is returned (the uniform 401, logged
/// by `login_post`), and no directory is asked (roadmap
/// `ldap-returning-signin`, L4).
///
/// - A local row whose `source` is `ldap` is a returning directory user:
///   it authenticates against the user sources by its stable id, never
///   against a local credential ([`directory_sign_in`]).
/// - Any other known user takes the local path (`session::login_with_mfa`),
///   which covers lockout, disabled users and MFA.
/// - An unknown user takes the local path (for its timing-equivalent
///   refusal) and then the cascade; a cascade hit upserts a password-less
///   shadow row.
///
/// This preserves the **local-first** invariant (P4): a local user's
/// decision is final and never falls through to a directory.
/// `existing_session`: the session the browser already presented, if
/// any — threaded to whichever sign-in command actually issues a new
/// one, which replaces it atomically (RFC 152 D2, Q6).
pub async fn try_login_with_cascade(
    app: &crate::handlers::AppState,
    username: &str,
    password: &str,
    audience: sui_id_core::session::SessionAudience,
    existing_session: Option<sui_id_shared::ids::SessionId>,
) -> sui_id_core::errors::CoreResult<sui_id_core::session::LoginOutcome> {
    use sui_id_core::errors::CoreError;
    use sui_id_store::user_source::{CascadeOutcome, cascade_sources};

    let max_lockout = app.config.security.max_lockout.as_secs();

    let local_user = match sui_id_store::repos::users::find_by_username(&app.db, username).await {
        Ok(user) => Some(user),
        Err(sui_id_store::StoreError::NotFound) => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(user) = local_user
        .as_ref()
        .filter(|u| u.source == sui_id_store::models::UserSource::Ldap)
    {
        return directory_sign_in(app, user, password, audience, existing_session).await;
    }

    // 1. Local path (always first — P4).
    let local_result = sui_id_core::session::login_with_mfa(
        &app.db,
        &app.clock,
        username,
        password,
        max_lockout,
        audience,
        existing_session,
    )
    .await;

    match local_result {
        // Local success or MFA-required: return directly.
        Ok(outcome) => Ok(outcome),
        Err(CoreError::InvalidCredentials) => {
            if local_user.is_some() || app.user_sources.is_empty() {
                // Known locally but wrong password, OR no external sources
                // configured — return the original error.
                return Err(CoreError::InvalidCredentials);
            }

            if password.is_empty() {
                // An empty password is LDAP's "unauthenticated bind" (RFC
                // 4513 §5.1.2); many directories (a default Active
                // Directory among them) answer it with success without
                // checking anything. Refuse it here, before any source is
                // asked -- no local row exists yet for this username, so
                // there is nothing to count a failure against.
                return Err(CoreError::InvalidCredentials);
            }

            // Unknown locally: try the external cascade.
            match cascade_sources(&app.user_sources, username, password).await {
                CascadeOutcome::Matched(record) => {
                    // Resolve (or create) the local shadow row.
                    let shadow_data = sui_id_store::repos::users::LdapShadowData {
                        username: crate::federation_identity::resolve_shadow_username(
                            &app.db,
                            &record.display_username,
                        )
                        .await,
                        display_name: record.display_name.clone(),
                        email: record.email.clone(),
                        external_stable_id: record.stable_id.clone(),
                    };
                    directory_session(app, None, shadow_data, &record, audience, existing_session)
                        .await
                }
                CascadeOutcome::NotFound => {
                    // All external sources returned None or errored.
                    // Emit a transport-failure audit event if at least one
                    // source errored (the cascade already logged the individual
                    // errors at WARN level).
                    Err(CoreError::InvalidCredentials)
                }
            }
        }
        Err(other) => Err(other),
    }
}

/// A returning directory user: a local row with `source = ldap`. Refused
/// without asking any directory when disabled, deleted, locked or linked to
/// a federation provider. Otherwise each user source authenticates the
/// row's stable id; a wrong password is counted on the shadow row (U22),
/// exactly as a local wrong password is.
async fn directory_sign_in(
    app: &crate::handlers::AppState,
    user: &sui_id_store::models::UserRow,
    password: &str,
    audience: sui_id_core::session::SessionAudience,
    existing_session: Option<sui_id_shared::ids::SessionId>,
) -> sui_id_core::errors::CoreResult<sui_id_core::session::LoginOutcome> {
    use sui_id_core::errors::CoreError;

    let refused = |reason: &'static str| async move {
        sui_id_core::session::record_refused_login(&app.db, &app.clock, &user.username, reason)
            .await;
        Err(CoreError::InvalidCredentials)
    };
    if user.is_disabled || user.is_deleted {
        return refused("user disabled or deleted").await;
    }
    if user
        .locked_until
        .is_some_and(|until| until > app.clock.now())
    {
        return refused("account locked").await;
    }
    // A federated user has no directory password to check.
    if !sui_id_store::repos::federation_link::list_for_user(&app.db, user.id)
        .await?
        .is_empty()
    {
        return refused("federated user has no directory password").await;
    }
    let Some(stable_id) = user.external_stable_id.as_deref() else {
        return refused("directory user without a stable id").await;
    };

    // A counted failure (U22): shared by the empty-password refusal below
    // and the loop's tail, once every source has answered and at least one
    // said the password was wrong -- not the loop's "no source could check
    // the password" refusal below, which stays uncounted.
    let counted_failure = || async {
        let max_lockout = app.config.security.max_lockout.as_secs();
        sui_id_store::commands::record_login_failure(&app.db, user.id, move |count| {
            sui_id_core::session::lockout_backoff(count, max_lockout)
        })
        .await?;
        Err(CoreError::InvalidCredentials)
    };

    if password.is_empty() {
        // An empty password is LDAP's "unauthenticated bind" (RFC 4513
        // §5.1.2); many directories answer it with success without
        // checking anything. Refuse it here, before any source is asked --
        // counted exactly as a wrong password is (U22), not the uncounted
        // "no source could answer" path below.
        return counted_failure().await;
    }

    let mut answered = false;
    for source in &app.user_sources {
        match source.authenticate_stable_id(stable_id, password).await {
            Ok(Some(record)) if record.stable_id == stable_id => {
                // The upsert refreshes the display fields; the existing row
                // keeps its username.
                let shadow = sui_id_store::repos::users::LdapShadowData {
                    username: user.username.clone(),
                    display_name: record.display_name.clone(),
                    email: record.email.clone(),
                    external_stable_id: record.stable_id.clone(),
                };
                return directory_session(
                    app,
                    Some(user.id),
                    shadow,
                    &record,
                    audience,
                    existing_session,
                )
                .await;
            }
            Ok(Some(_)) => {
                // The source authenticated a different identity for this
                // id. Refuse uniformly, and do not count it: the password
                // was not wrong for the person who typed it.
                tracing::warn!(
                    source = source.slug(),
                    user_id = %user.id,
                    "user source returned a different stable id for a returning directory user; \
                     sign-in refused"
                );
                return Err(CoreError::InvalidCredentials);
            }
            Ok(None) => answered = true,
            Err(e) => tracing::warn!(
                source = source.slug(),
                error = %e,
                "user source unavailable for a returning directory user"
            ),
        }
    }
    if !answered {
        // No source could check the password: not a wrong password, so not
        // counted. `login_post` logs this error and returns the uniform 401.
        return Err(CoreError::BadRequest(
            "no user source could authenticate a returning directory user".into(),
        ));
    }
    counted_failure().await
}

/// The end of a directory sign-in (first or returning), after a user source
/// verified the password. `known_user` is the shadow row a returning user
/// was found by; for a first sign-in the row is looked up by stable id.
///
/// - **MFA branch:** A7, then **L08** commits the shadow upsert and the
///   pending-MFA row together with `auth.login.password_ok_mfa_required`
///   (RFC 102, cycle J stage 2). L02 commits the rest once the second
///   factor is presented.
/// - **No MFA:** A7 from the role (a new shadow user is always `user`),
///   before any write; then **L03** commits the upsert, the bookkeeping,
///   the session, eviction and `auth.login.success` together (RFC 102).
async fn directory_session(
    app: &crate::handlers::AppState,
    known_user: Option<sui_id_shared::ids::UserId>,
    shadow: sui_id_store::repos::users::LdapShadowData,
    record: &sui_id_store::user_source::ExternalUserRecord,
    audience: sui_id_core::session::SessionAudience,
    existing_session: Option<sui_id_shared::ids::SessionId>,
) -> sui_id_core::errors::CoreResult<sui_id_core::session::LoginOutcome> {
    use sui_id_core::errors::CoreError;
    use sui_id_core::session::{LoginOutcome, SessionAudience};

    let existing = match known_user {
        Some(id) => Some(sui_id_store::repos::users::get(&app.db, id).await?),
        None => match sui_id_store::repos::users::find_by_external_stable_id(
            &app.db,
            &sui_id_store::models::UserSource::Ldap,
            &record.stable_id,
        )
        .await
        {
            Ok(user) => Some(user),
            Err(sui_id_store::StoreError::NotFound) => None,
            Err(e) => return Err(e.into()),
        },
    };
    // RFC 102 A7, before any write.
    let can_read_admin = existing
        .as_ref()
        .is_some_and(|user| user.role.can_read_admin());
    if audience == SessionAudience::AdminReaders && !can_read_admin {
        return Ok(LoginOutcome::AudienceRefused);
    }

    // A factor enrolled through RFC 102 B7's re-bind must be asked for here;
    // skipping it would be an MFA bypass.
    if let Some(user) = &existing
        && sui_id_core::mfa::is_mfa_enabled(&app.db, user.id).await?
    {
        let pending_row = sui_id_core::mfa::build_pending_mfa_row(&app.clock, user.id);
        let audited = sui_id_store::commands::sign_in_from_directory_mfa_required(
            &app.db,
            shadow,
            pending_row,
        )
        .await
        .map_err(|e| match e {
            sui_id_store::StoreError::NotFound => CoreError::InvalidCredentials,
            other => other.into(),
        })?;
        return Ok(LoginOutcome::MfaRequired {
            pending: audited.into_inner(),
        });
    }

    let now = app.clock.now();
    let session_row = sui_id_store::models::SessionRow {
        id: sui_id_shared::ids::SessionId::new(),
        user_id: existing.as_ref().map(|u| u.id).unwrap_or_default(),
        expires_at: now + chrono::Duration::hours(sui_id_core::session::SESSION_LIFETIME_HOURS),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Fed],
        // RFC 154 D2: a directory sign-in is itself a proof, for the
        // no-second-factor account L03 is always for.
        last_step_up_at: Some(now),
        last_step_up_method: Some("password".to_owned()),
        last_used_at: None,
        authenticated_at: now,
        // A directory password was just checked, at `now` (RFC 152 D2,
        // Q6b) -- `Fed` above names the directory as the auth source,
        // never a federation provider; this is still a credential sui-id
        // itself verified.
        authenticated_by: sui_id_store::models::SignInTimeSource::Credential,
    };
    // RFC 102 L03. A failure is never counted (A9); `login_post` logs it and
    // returns the uniform 401. A lost re-read (the user was disabled,
    // deleted or locked meanwhile, or another sign-in created the row
    // first) is an ordinary refusal.
    sui_id_store::commands::sign_in_from_directory(
        &app.db,
        shadow,
        record.source_slug.clone(),
        session_row.clone(),
        existing_session,
    )
    .await
    .map_err(|e| match e {
        sui_id_store::StoreError::NotFound => CoreError::InvalidCredentials,
        other => other.into(),
    })?;
    Ok(LoginOutcome::SessionEstablished(session_row))
}

pub async fn login_post(
    state_ext: AppStateExt,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    request_id: Option<axum::Extension<crate::request_id::RequestId>>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::Login,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;
    // Stage 1 check fix round F3: run the same-site check once, and
    // treat a refused address the same as an empty one everywhere below
    // -- an off-site `next` is no page asked for, not a (refused)
    // admin-panel destination.
    let same_site_next =
        crate::same_site_return_path::same_site_return_path(&form.next).map(str::to_owned);
    let next_is_empty = same_site_next.is_none();
    // RFC 102 A7: an admin-panel destination is decided before the sign-in
    // writes anything, so a refused sign-in commits no session and no
    // success event. RFC 108 C10: an *empty* `next` -- or one the
    // same-site check refuses -- asks for no particular destination at
    // all, so it no longer defaults to `/admin` here; `post_signin_target`
    // decides where an ordinary sign-in with no destination lands, by
    // role, once the session actually exists. A present, same-site `next`
    // is unchanged: still bound for the admin panel unless it plainly
    // names `/oauth2/` or `/me/`.
    let audience = if next_is_empty {
        session::SessionAudience::Any
    } else {
        match same_site_next.as_deref() {
            Some(n) if n.starts_with("/oauth2/") || n.starts_with("/me/") => {
                session::SessionAudience::Any
            }
            _ => session::SessionAudience::AdminReaders,
        }
    };
    let providers = enabled_federation_providers_for_login(&app.db).await;
    let fixed_username_for_retry = form.fixed_username.clone();
    let reset_by_mail = crate::handlers::forgot_password::reset_by_mail(&app.db).await;
    let no_admin_access = |next: String| {
        let t = lang.strings();
        let flash = Flash {
            kind: FlashKind::Error,
            text: t.login_no_admin_access.into(),
        };
        let next = if next.is_empty() { None } else { Some(next) };
        // RFC 108 C10: this refusal only ever happens for an explicit
        // admin-panel-bound destination (RFC 102 A7) -- that is always
        // the right context to show the retry page in.
        Html(render_login(
            Some(flash),
            next,
            lang,
            false,
            LoginContext::AdminPanel,
            providers.clone(),
            fixed_username_for_retry.clone(),
            // Stage 1 check fix round F4: this refusal's own way out --
            // sign in for no particular destination instead, landing
            // on the account's own page (RFC 108 §3, C10).
            true,
            reset_by_mail,
        ))
        .into_response()
    };
    // RFC 005: local-first cascade; falls back to external user-sources
    // when the username is not found locally.
    let username = sui_id_shared::trim_username(&form.username);
    match try_login_with_cascade(
        &app,
        &username,
        form.password.expose_secret(),
        audience,
        crate::handlers::presented_session_id(&jar),
    )
    .await
    {
        Ok(session::LoginOutcome::AudienceRefused) => Ok(no_admin_access(form.next)),
        Ok(session::LoginOutcome::SessionEstablished(row)) => {
            // RFC 006: record successful sign-in.
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::SUCCESS);
            }

            // The admin panel needs a role that can read it. Every sign-in
            // path (L01, L02's password step, L03) refuses a non-reader
            // bound for an *explicit* admin-panel destination before
            // writing anything (`AudienceRefused` above); a session
            // reaching here either held that role already or asked for
            // no particular destination at all (RFC 108 C10).
            let target = if next_is_empty {
                crate::handlers::federation::home_for_signed_in_user(&app.db, row.user_id).await
            } else {
                same_site_next.clone().unwrap_or_else(|| "/admin".into())
            };

            let cookie = session_cookie(row.id.to_string(), app.config.server.cookie_secure);
            let jar = jar.add(cookie);
            // RFC 153 R6, E1: `target` can be an `/oauth2/...` path
            // that will go on to the client's origin -- the chooser
            // decides, this exit builds no redirect of its own.
            let client_name = client_name_for_oauth_next(&app.db, &target).await;
            Ok((
                jar,
                crate::continue_or_redirect::continue_or_redirect(
                    &target,
                    client_name.as_deref(),
                    lang,
                ),
            )
                .into_response())
        }
        Ok(session::LoginOutcome::MfaRequired { pending }) => {
            // RFC 006: password correct but MFA still required.
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::MFA_FAILED);
            }
            // Drop the user a short-lived cookie pointing at the
            // pending row, and bounce them into the MFA challenge page.
            let cookie =
                pending_mfa_cookie(pending.id.to_string(), app.config.server.cookie_secure);
            let next_cookie =
                crate::same_site_return_path::same_site_return_path(&form.next).map(|path| {
                    pending_mfa_next_cookie(path.to_owned(), app.config.server.cookie_secure)
                });
            let jar = jar.add(cookie);
            let jar = match next_cookie {
                Some(c) => jar.add(c),
                None => jar,
            };
            Ok((jar, Redirect::to("/admin/login/mfa")).into_response())
        }
        Err(err) => {
            // R11 1b: every failure gets the same response below, so the
            // cause of a non-credential failure (a store error from U22,
            // for instance) would otherwise be lost. Log it; never the
            // submitted password. The request id is recorded explicitly:
            // the request span is not reliably entered once the handler
            // has been resumed after an await.
            if !matches!(err, CoreError::InvalidCredentials) {
                let request_id = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
                tracing::error!(
                    request_id,
                    error = %err,
                    detail = ?err,
                    "sign-in failed for a reason other than invalid credentials; \
                     returning the uniform failure response"
                );
            }
            // RFC 006: failed sign-in (wrong password, locked, or disabled).
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::WRONG_PASSWORD);
            }
            // RFC 108 C10 ("the words"): this literal was fixed English on
            // a translated page; `login_invalid_credentials` already said
            // the same thing in all three languages with no caller at all.
            let flash = Flash {
                kind: FlashKind::Error,
                text: lang.strings().login_invalid_credentials.into(),
            };
            let fixed_username = form.fixed_username.clone();
            // RFC 108 C10: keep the same context the page was reached
            // with -- a failed OIDC or self-service sign-in retries in
            // that same context, not a generic admin-panel one. Stage 1
            // check fix round F3: the `same_site_next` already computed
            // above, not the raw form value.
            let login_ctx =
                derive_login_context(&app.db, same_site_next.as_deref().unwrap_or("")).await;
            let next = if form.next.is_empty() {
                None
            } else {
                Some(form.next)
            };
            Ok((
                StatusCode::UNAUTHORIZED,
                Html(render_login(
                    Some(flash),
                    next,
                    lang,
                    false,
                    login_ctx,
                    providers,
                    fixed_username,
                    false,
                    crate::handlers::forgot_password::reset_by_mail(&app.db).await,
                )),
            )
                .into_response())
        }
    }
}

pub async fn mfa_challenge_get(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // Best-effort: if we can resolve the pending-MFA row, look up
    // whether the user has any passkeys so the page can offer that
    // path. If we can't (cookie missing or row gone), default to
    // hiding the passkey button — the user can still type a TOTP code.
    let has_passkey = {
        let pid_opt = jar
            .get(crate::handlers::PENDING_MFA_COOKIE)
            .and_then(|c| c.value().parse::<sui_id_shared::ids::PendingMfaId>().ok());
        if let Some(pid) = pid_opt {
            let row_opt = sui_id_store::repos::login_pending_mfa::get(&app.db, pid)
                .await
                .ok()
                .flatten();
            if let Some(row) = row_opt {
                sui_id_core::webauthn::has_credentials(&app.db, row.user_id)
                    .await
                    .unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        }
    };
    // RFC 096-B1 stage 12b: a federated continuation's own CSRF-binding
    // value, read back here so the POST form can carry it in a hidden
    // field -- `None` for the local path, unchanged. `has_passkey`, above,
    // needs no federated branch of its own: the generic `login_pending_mfa`
    // row is still issued alongside the federated one (this stage's own
    // "leave the dual-row emission in place"), so it already answers
    // correctly either way.
    let fed_csrf = jar.get(FED_MFA_CSRF_COOKIE).map(|c| c.value().to_owned());
    let token = crate::csrf::ensure_token(&jar);
    let resp = Html(sui_id_web::render_mfa_challenge(
        None,
        token.clone(),
        has_passkey,
        lang,
        fed_csrf,
    ))
    .into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Debug, Deserialize)]

pub struct MfaChallengeForm {
    pub code: SecretString,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    /// RFC 096-B1 stage 12b: a federated continuation's own CSRF-binding
    /// value, echoed back from the hidden field `render_mfa_challenge`
    /// renders it into. Empty, and never read, on the local path.
    #[serde(default)]
    pub fed_csrf: String,
}

pub async fn mfa_challenge_post(
    state_ext: AppStateExt,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    request_id: Option<axum::Extension<crate::request_id::RequestId>>,
    jar: CookieJar,
    Form(form): Form<MfaChallengeForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // Same rate-limit bucket as password attempts: a user who is past
    // the password step still uses a single login budget.
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::Login,
        ip,
        crate::handlers::ErrorAs::Html,
    )?;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    // RFC 096-B1 stage 12b: branch on `FED_MFA_PENDING_COOKIE` being
    // present. Present -> the federated path, switched this stage onto
    // `FederatedMfaVerifier`. Absent -> the existing local path below,
    // unchanged. Not also "and parsing" as a precondition of the branch
    // itself: `federated_mfa::promote` parses `presented_pending_id`
    // internally and folds an unparseable value into the same
    // `BindingFailure` every other binding refusal already is, so
    // re-validating the shape here first would just be a second,
    // redundant gate in front of a check that already exists and already
    // produces the uniform response this handler needs either way.
    if let Some(fed_pending_raw) = jar
        .get(FED_MFA_PENDING_COOKIE)
        .map(|c| c.value().to_owned())
    {
        return mfa_challenge_post_federated(app, request_id, lang, jar, form, fed_pending_raw)
            .await;
    }

    let pending_value = match jar.get(PENDING_MFA_COOKIE) {
        Some(c) => c.value().to_owned(),
        None => {
            return Ok(Redirect::to("/admin/login").into_response());
        }
    };
    let pending_id = match pending_value.parse::<sui_id_shared::ids::PendingMfaId>() {
        Ok(id) => id,
        Err(_) => return Ok(Redirect::to("/admin/login").into_response()),
    };
    let max_lockout = app.config.security.max_lockout.as_secs();
    match sui_id_core::mfa::verify_pending(
        &app.db,
        &app.clock,
        pending_id,
        form.code.expose_secret(),
        max_lockout,
        crate::handlers::presented_session_id(&jar),
    )
    .await
    {
        Ok(session) => {
            let cookie = session_cookie(session.id.to_string(), app.config.server.cookie_secure);
            // Compose the redirect target from the optional next cookie.
            // RFC 108 C10: no cookie at all means the original sign-in
            // asked for no particular destination -- decide by role
            // (`post_signin_target`), the same as every other ending.
            let next_target = match jar
                .get(PENDING_MFA_NEXT_COOKIE)
                .map(|c| c.value().to_owned())
                .filter(|s| crate::same_site_return_path::same_site_return_path(s).is_some())
            {
                Some(next) => next,
                None => {
                    crate::handlers::federation::home_for_signed_in_user(&app.db, session.user_id)
                        .await
                }
            };
            // `auth.mfa.success` was committed by L02 with the session.
            // RFC 006: MFA verified → full sign-in success.
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::SUCCESS);
            }
            let jar = jar
                .add(cookie)
                .add(clear_pending_mfa_cookie(app.config.server.cookie_secure))
                .add(clear_pending_mfa_next_cookie(
                    app.config.server.cookie_secure,
                ));
            // RFC 153 R6, E2: same chooser as E1.
            let client_name = client_name_for_oauth_next(&app.db, &next_target).await;
            Ok((
                jar,
                crate::continue_or_redirect::continue_or_redirect(
                    &next_target,
                    client_name.as_deref(),
                    lang,
                ),
            )
                .into_response())
        }
        Err(err) => {
            // A wrong code was counted by L07 inside `verify_pending`; a
            // lost guard is `Unauthenticated`. Anything else is a storage
            // or internal failure: the same response, with the cause
            // logged (RFC 102 C1, R11 1b).
            if !matches!(
                err,
                CoreError::InvalidCredentials | CoreError::Unauthenticated
            ) {
                let request_id = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
                tracing::error!(
                    request_id,
                    error = %err,
                    detail = ?err,
                    "second-factor sign-in failed for a reason other than a wrong code; \
                     returning the uniform failure response"
                );
            }
            let t = lang.strings();
            let flash = Flash {
                kind: FlashKind::Error,
                text: t.mfa_challenge_failed_flash.into(),
            };
            // RFC 006: MFA code rejected.
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::MFA_FAILED);
            }
            let has_passkey = {
                let pid_opt2 = jar
                    .get(crate::handlers::PENDING_MFA_COOKIE)
                    .and_then(|c| c.value().parse::<sui_id_shared::ids::PendingMfaId>().ok());
                if let Some(pid) = pid_opt2 {
                    let row_opt2 = sui_id_store::repos::login_pending_mfa::get(&app.db, pid)
                        .await
                        .ok()
                        .flatten();
                    if let Some(row) = row_opt2 {
                        sui_id_core::webauthn::has_credentials(&app.db, row.user_id)
                            .await
                            .unwrap_or(false)
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            let token = crate::csrf::ensure_token(&jar);
            let resp = (
                StatusCode::UNAUTHORIZED,
                Html(sui_id_web::render_mfa_challenge(
                    Some(flash),
                    token.clone(),
                    has_passkey,
                    lang,
                    None,
                )),
            )
                .into_response();
            Ok(with_csrf_cookie(resp, &app, &token))
        }
    }
}

/// RFC 096-B1 stage 12b: the federated half of [`mfa_challenge_post`],
/// switched onto `sui_id_core::federated_mfa::promote` rather than the
/// generic `login_pending_mfa` row `FederatedMfaVerifier` (stages 10a,
/// 11) was built to replace. The generic row is still issued alongside
/// the federated one (`complete_federated_signin`'s own "leave the
/// dual-row emission in place") and is what the webauthn-passkey path
/// (`/admin/login/webauthn/*`, untouched this stage) still completes
/// through; this function only switches the *code* submission.
///
/// `presented_pending_id` goes to `promote` as the raw cookie value,
/// unparsed by this function first (see the caller's own comment on
/// why). A separate, best-effort row read happens only in the two arms
/// that actually need a field no `F03Outcome` variant carries:
/// `Promoted`'s own `next_path`, and the rejection arms' own `user_id`
/// for the account-lock hook (§3).
async fn mfa_challenge_post_federated(
    app: crate::handlers::AppState,
    request_id: Option<axum::Extension<crate::request_id::RequestId>>,
    lang: sui_id_i18n::Locale,
    jar: CookieJar,
    form: MfaChallengeForm,
    fed_pending_raw: String,
) -> Result<Response, HttpError> {
    let browser_binding_raw = jar
        .get(FED_MFA_BROWSER_BINDING_COOKIE)
        .map(|c| c.value().to_owned())
        .unwrap_or_default();

    let outcome = sui_id_core::federated_mfa::promote(
        &app.db,
        &app.clock,
        &fed_pending_raw,
        &browser_binding_raw,
        &form.fed_csrf,
        form.code.expose_secret(),
        crate::handlers::presented_session_id(&jar),
    )
    .await;

    match outcome {
        Ok(sui_id_store::commands::F03Outcome::Promoted { session, .. }) => {
            let next_target = find_fed_pending_row(&app, &fed_pending_raw)
                .await
                .and_then(|row| row.next_path);
            // RFC 096-B2 release prep §A: same best-effort role read as the
            // other two success paths -- `session` carries only `user_id`,
            // not the role, and a failed read defaults to `Role::User`.
            let role = sui_id_store::repos::users::get(&app.db, session.user_id)
                .await
                .map(|u| u.role)
                .unwrap_or(sui_id_store::models::Role::User);
            let next_target =
                crate::handlers::federation::post_signin_target(next_target.as_deref(), role);
            // RFC 096-B1 stage 12b fix round, item 1: the generic
            // `login_pending_mfa` row dual-issued alongside the federated
            // one (stage 9) is never reached by L02 on this path --
            // `verify_pending`'s own `consume_within_tx` only runs from
            // the local branch. Best-effort, same shape as the §3 lockout
            // hook below: a different crate, a different lifetime, no
            // business inside F03's own guarded transaction.
            if let Some(pending_id) = jar
                .get(PENDING_MFA_COOKIE)
                .and_then(|c| c.value().parse::<sui_id_shared::ids::PendingMfaId>().ok())
                && let Err(e) =
                    sui_id_store::repos::login_pending_mfa::delete(&app.db, pending_id).await
            {
                let rid = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
                tracing::error!(
                    request_id = rid,
                    error = %e,
                    "federated promotion: consuming the generic pending-MFA row failed"
                );
            }
            // `auth.mfa.success` was committed by F03 with the session
            // (RFC 096 `:812-818`). RFC 006: MFA verified -> full
            // sign-in success, the same metric the local path emits.
            if let Some(m) = app.metric() {
                m.signin(sui_id_store::metrics::signin_result::SUCCESS);
            }
            let cookie = session_cookie(session.id.to_string(), app.config.server.cookie_secure);
            // Dispatch item 3: clear all four federated cookies *and*
            // the generic pending-MFA pair -- the generic row's own job
            // ends here too, even though this path never consumed it.
            let jar = jar
                .add(cookie)
                .add(clear_fed_mfa_pending_cookie(
                    app.config.server.cookie_secure,
                ))
                .add(clear_fed_mfa_csrf_cookie(app.config.server.cookie_secure))
                .add(clear_fed_mfa_browser_binding_cookie(
                    app.config.server.cookie_secure,
                ))
                .add(clear_pending_mfa_cookie(app.config.server.cookie_secure))
                .add(clear_pending_mfa_next_cookie(
                    app.config.server.cookie_secure,
                ));
            // RFC 153 R6, E3: same chooser as E1/E2.
            let client_name = client_name_for_oauth_next(&app.db, &next_target).await;
            Ok((
                jar,
                crate::continue_or_redirect::continue_or_redirect(
                    &next_target,
                    client_name.as_deref(),
                    lang,
                ),
            )
                .into_response())
        }
        Ok(
            sui_id_store::commands::F03Outcome::RejectedStillPending { reason, .. }
            | sui_id_store::commands::F03Outcome::AttemptsExhausted { reason, .. },
        ) => {
            // RFC 096-B1 stage 12b §3: the account lock. F03 counts the
            // *row's* own `failure_count` (the per-continuation cap of
            // five, unchanged); this feeds the *user's* own
            // `mfa_failure_count` (L07), the separate, escalating bound
            // the local path already enforces -- so both doors to an
            // account share one lock, which is the whole reason this
            // call exists rather than a federated-only backoff.
            match find_fed_pending_row(&app, &fed_pending_raw).await {
                Some(row) => {
                    let max_lockout = app.config.security.max_lockout.as_secs();
                    if let Err(e) = sui_id_core::mfa::record_second_factor_failure(
                        &app.db,
                        row.user_id,
                        max_lockout,
                    )
                    .await
                    {
                        let rid = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
                        tracing::error!(
                            request_id = rid,
                            error = %e,
                            "federated second-factor lockout bookkeeping failed"
                        );
                    }
                }
                // `promote` only reaches this arm after its own
                // `bind_pending` found a real row, so this is not
                // expected -- logged as the anomaly it would be, not
                // silently skipped, rather than failing the response.
                None => {
                    tracing::error!(
                        "federated second-factor rejected but its pending row could not be \
                         re-read for the account-lock hook"
                    );
                }
            }
            mfa_challenge_federated_failure(&app, jar, lang, Some(reason)).await
        }
        Ok(sui_id_store::commands::F03Outcome::Invalidated { .. }) => {
            // Terminal; no retry against this row can succeed. Clear
            // only the federated cookies (dispatch item 3) -- the
            // generic pending-MFA pair is this stage's own declared
            // scope boundary ("leave the dual-row emission in place"),
            // so its own lifecycle is untouched here.
            let jar = jar
                .add(clear_fed_mfa_pending_cookie(
                    app.config.server.cookie_secure,
                ))
                .add(clear_fed_mfa_csrf_cookie(app.config.server.cookie_secure))
                .add(clear_fed_mfa_browser_binding_cookie(
                    app.config.server.cookie_secure,
                ));
            mfa_challenge_federated_failure(&app, jar, lang, None).await
        }
        Err(sui_id_core::federated_mfa::VerifyError::Binding(_)) => {
            mfa_challenge_federated_failure(&app, jar, lang, None).await
        }
        Err(sui_id_core::federated_mfa::VerifyError::Internal(e)) => {
            // Not a verdict on the presented proof (RFC 102 C1, R11 1b) --
            // the same shape the local path's own non-credential-error
            // branch already logs with.
            let rid = request_id.as_ref().map(|e| e.0.0.as_str()).unwrap_or("-");
            tracing::error!(
                request_id = rid,
                error = %e,
                detail = ?e,
                "federated second-factor sign-in failed for a reason other than a wrong proof; \
                 returning the uniform failure response"
            );
            mfa_challenge_federated_failure(&app, jar, lang, None).await
        }
    }
}

async fn find_fed_pending_row(
    app: &crate::handlers::AppState,
    fed_pending_raw: &str,
) -> Option<sui_id_store::models::FederationMfaPendingRow> {
    let id = fed_pending_raw
        .parse::<sui_id_shared::ids::FederationMfaPendingId>()
        .ok()?;
    sui_id_store::repos::federation_mfa_pending::find_by_id(&app.db, id)
        .await
        .ok()
        .flatten()
}

/// The federated path's own uniform failure response -- the local path's
/// (above) stays untouched rather than sharing this, since nothing about
/// it needed to change. `reason` selects the one copy RFC 096-B1 stage
/// 12b §5 allows to be specific (`MethodMismatch`, direction 2 only --
/// the only direction `promote`/`verify` can ever produce, since this
/// handler never calls `verify_webauthn`); every other reason, and every
/// `None` (a binding failure or a terminal row), gets the same generic
/// flash the local path's own wrong-code case does.
async fn mfa_challenge_federated_failure(
    app: &crate::handlers::AppState,
    jar: CookieJar,
    lang: sui_id_i18n::Locale,
    reason: Option<sui_id_store::repos::federation_mfa_pending::MfaRejectionReason>,
) -> Result<Response, HttpError> {
    if let Some(m) = app.metric() {
        m.signin(sui_id_store::metrics::signin_result::MFA_FAILED);
    }
    let t = lang.strings();
    let text = if reason
        == Some(sui_id_store::repos::federation_mfa_pending::MfaRejectionReason::MethodMismatch)
    {
        t.mfa_challenge_method_mismatch_flash
    } else {
        t.mfa_challenge_failed_flash
    };
    let flash = Flash {
        kind: FlashKind::Error,
        text: text.into(),
    };
    // has_passkey: the same `PENDING_MFA_COOKIE`-keyed check the local
    // path's own failure branch uses -- the generic row still exists
    // (dispatch's own "leave the dual-row emission in place"), so it
    // already answers correctly for a federated continuation too.
    let has_passkey = {
        let pid_opt = jar
            .get(PENDING_MFA_COOKIE)
            .and_then(|c| c.value().parse::<sui_id_shared::ids::PendingMfaId>().ok());
        if let Some(pid) = pid_opt {
            let row_opt = sui_id_store::repos::login_pending_mfa::get(&app.db, pid)
                .await
                .ok()
                .flatten();
            if let Some(row) = row_opt {
                sui_id_core::webauthn::has_credentials(&app.db, row.user_id)
                    .await
                    .unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        }
    };
    let fed_csrf = jar.get(FED_MFA_CSRF_COOKIE).map(|c| c.value().to_owned());
    let token = crate::csrf::ensure_token(&jar);
    let inner = (
        StatusCode::UNAUTHORIZED,
        Html(sui_id_web::render_mfa_challenge(
            Some(flash),
            token.clone(),
            has_passkey,
            lang,
            fed_csrf,
        )),
    )
        .into_response();
    let resp = (jar, inner).into_response();
    Ok(with_csrf_cookie(resp, app, &token))
}

pub async fn logout(
    jar: CookieJar,
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    axum::Form(form): axum::Form<CsrfOnlyForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    // Validate CSRF to prevent logout-CSRF attacks.
    // On failure, redirect to login rather than returning 403 —
    // a stale CSRF token (e.g. after a previous logout) should not
    // leave the operator staring at an error page.
    if crate::handlers::enforce_csrf(&jar, Some(&form.csrf)).is_err() {
        return Ok(Redirect::to("/admin/login").into_response());
    }
    if let Some(c) = jar.get(SESSION_COOKIE)
        && let Ok(sid) = SessionId::from_str(c.value())
    {
        let _ = session::logout(&app.db, sid).await;
    }
    let jar = jar.add(clear_session_cookie(app.config.server.cookie_secure));
    Ok((jar, render_signed_out_page(&app, lang).await).into_response())
}

/// The ordinary console page this project calls *"you are signed
/// out"* (RFC 097 stage 4 §2). Shared by the admin console's own
/// sign-out, above, and `/oauth2/logout`'s *end and go* and *nothing
/// to end* outcomes when no return address resolved -- one page,
/// true in every case that reaches it, in the person's language,
/// rather than each caller rendering its own.
pub(crate) async fn render_signed_out_page(
    app: &crate::handlers::AppState,
    lang: sui_id_i18n::Locale,
) -> Html<String> {
    // RFC 108 C10/R12: a sign-out names no role, whatever role the
    // session that just ended (or never existed) held.
    let flash = Flash {
        kind: FlashKind::Info,
        text: lang.strings().signed_out_flash.into(),
    };
    let providers = enabled_federation_providers_for_login(&app.db).await;
    Html(render_login(
        Some(flash),
        None,
        lang,
        false,
        LoginContext::Generic,
        providers,
        None,
        false,
        crate::handlers::forgot_password::reset_by_mail(&app.db).await,
    ))
}
