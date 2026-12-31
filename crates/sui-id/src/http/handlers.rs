//! HTTP handlers.
//!
//! Each submodule covers one logical area. Helpers shared across them live
//! in this file directly.

use crate::errors::HttpError;
use crate::state::AppState;
use axum::extract::{FromRef, FromRequestParts, State};
use axum::http::request::Parts;
use axum::response::IntoResponse;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use std::str::FromStr;
use sui_id_core::actor::{Actor, AdminActor, ReadOnlyAdminActor};
use sui_id_core::errors::CoreError;
use sui_id_core::session;
use sui_id_shared::ids::{
    ClientId, FederationProviderId, PendingChangeId, SessionId, SigningKeyId, UserId,
};
use sui_id_store::repos::users;

#[path = "handlers/admin.rs"]
pub mod admin;
#[path = "handlers/confirm_email_change.rs"]
pub mod confirm_email_change;
#[path = "handlers/dynamic_register.rs"]
pub mod dynamic_register;
#[path = "handlers/federation.rs"]
pub mod federation;
#[path = "handlers/forgot_password.rs"]
pub mod forgot_password;
#[path = "handlers/index.rs"]
pub mod index;
#[path = "handlers/me_security.rs"]
pub mod me_security;
#[path = "handlers/metrics.rs"]
pub mod metrics;
#[path = "handlers/oauth_token.rs"]
pub mod oauth_token;
#[path = "handlers/oidc.rs"]
pub mod oidc;
#[path = "handlers/settings.rs"]
pub mod settings;
#[path = "handlers/setup.rs"]
pub mod setup;
#[path = "handlers/step_up.rs"]
pub mod step_up;
#[path = "handlers/verify_email.rs"]
pub mod verify_email;

#[cfg(test)]
#[path = "handlers/secret_forms_tests.rs"]
mod secret_forms_tests;

#[cfg(test)]
#[path = "handlers/describe_auth_methods_tests.rs"]
mod describe_auth_methods_tests;

#[cfg(test)]
#[path = "handlers/admin_name_resolution_tests.rs"]
mod admin_name_resolution_tests;

/// Cookie name for the in-flight WebAuthn ceremony id (used by both
/// registration and authentication challenges). HttpOnly because the
/// browser-side JS only needs the JSON challenge body, not the id.
pub const WEBAUTHN_PENDING_COOKIE: &str = "sui_id_webauthn_pending";

pub fn webauthn_pending_cookie<'a>(value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(WEBAUTHN_PENDING_COOKIE, value);
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::minutes(5));
    c
}

pub fn clear_webauthn_pending_cookie<'a>(secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(WEBAUTHN_PENDING_COOKIE, "");
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::seconds(0));
    c
}

/// Cookie name for the admin / user session id.
pub const SESSION_COOKIE: &str = "sui_id_session";

/// Cookie name for the short-lived "password OK, awaiting MFA" handle.
/// Set when login_post issues a `LoginOutcome::MfaRequired`; cleared when
/// the MFA challenge succeeds, fails terminally, or expires.
pub const PENDING_MFA_COOKIE: &str = "sui_id_pending_mfa";

/// Cookie name for the post-MFA redirect target. Carries the `next`
/// parameter the user supplied to the original login page across the
/// password → MFA challenge gap.
pub const PENDING_MFA_NEXT_COOKIE: &str = "sui_id_pending_mfa_next";

/// The session the browser already presented, if its cookie parses as
/// one -- not validated as live (RFC 152 D2, Q6): a sign-in command's
/// own `replaces` parameter only ever revokes a session found live
/// inside its transaction, so presenting a stale, forged, or already-
/// revoked id here is simply a no-op there, never a reason to reject
/// the sign-in itself.
pub fn presented_session_id(jar: &CookieJar) -> Option<SessionId> {
    jar.get(SESSION_COOKIE)
        .and_then(|c| SessionId::from_str(c.value()).ok())
}

/// Build a session cookie. `secure` is configured by the operator.
pub fn session_cookie<'a>(value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(SESSION_COOKIE, value);
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c
}

pub fn clear_session_cookie<'a>(secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(SESSION_COOKIE, "");
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::seconds(0));
    c
}

/// Build the pending-MFA cookie. HttpOnly because, like the session
/// cookie, the page never needs to read it from JavaScript.
pub fn pending_mfa_cookie<'a>(value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(PENDING_MFA_COOKIE, value);
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    // Same TTL as the underlying pending-mfa row.
    c.set_max_age(cookie_time::Duration::minutes(5));
    c
}

pub fn clear_pending_mfa_cookie<'a>(secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(PENDING_MFA_COOKIE, "");
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::seconds(0));
    c
}

pub fn pending_mfa_next_cookie<'a>(value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(PENDING_MFA_NEXT_COOKIE, value);
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::minutes(5));
    c
}

pub fn clear_pending_mfa_next_cookie<'a>(secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(PENDING_MFA_NEXT_COOKIE, "");
    c.set_path("/");
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie_time::Duration::seconds(0));
    c
}

/// Extracted authenticated user. Pulls the session cookie, resolves it via
/// the core layer, and returns the user id.
pub struct CurrentUser(pub UserId);

impl<S> FromRequestParts<S> for CurrentUser
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app: AppState = AppState::from_ref(state);
        let jar = CookieJar::from_headers(&parts.headers);
        let raw = jar
            .get(SESSION_COOKIE)
            .ok_or_else(|| HttpError::html(CoreError::Unauthenticated))?;
        let id = SessionId::from_str(raw.value())
            .map_err(|_| HttpError::html(CoreError::Unauthenticated))?;
        let user_id = session::resolve(&app.db, &app.clock, id)
            .await
            .map_err(HttpError::html)?;
        // Refresh the session's `last_used_at` so the v0.25.0
        // idle-timeout check has an accurate reference. Throttled
        // by the core layer (~one DB write per minute per
        // session); failures here do not affect auth — at worst
        // the row stays at its previous value and the next
        // request retries.
        let _ = session::touch_last_used(&app.db, &app.clock, id).await;
        Ok(CurrentUser(user_id))
    }
}

/// Like `CurrentUser` but also exposes the session id, so handlers
/// that need to operate on the session itself (revoke, step-up
/// touch) don't have to re-parse the cookie. Both fields are
/// validated through `session::resolve`, so by the time you have a
/// `SessionContext` the session is known to be live and to belong
/// to a real user.
pub struct SessionContext {
    pub user_id: UserId,
    pub session_id: SessionId,
}

impl<S> FromRequestParts<S> for SessionContext
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app: AppState = AppState::from_ref(state);
        let jar = CookieJar::from_headers(&parts.headers);
        let raw = jar
            .get(SESSION_COOKIE)
            .ok_or_else(|| HttpError::html(CoreError::Unauthenticated))?;
        let id = SessionId::from_str(raw.value())
            .map_err(|_| HttpError::html(CoreError::Unauthenticated))?;
        let user_id = session::resolve(&app.db, &app.clock, id)
            .await
            .map_err(HttpError::html)?;
        let _ = session::touch_last_used(&app.db, &app.clock, id).await;
        Ok(SessionContext {
            user_id,
            session_id: id,
        })
    }
}

/// Like [`CurrentUser`] but additionally enforces administrator privilege
/// (write access). Returns 403 for auditors and plain users.
/// Used on all POST / DELETE / PUT admin routes.
/// RFC 081: produces an [`AdminActor`] alongside the raw `UserId`.
/// RFC 144 (*Refresh*, §4): carries `username` too — the row is already
/// fetched to check role/disabled/deleted, so this is the one place
/// that resolves the name the console's account menu shows, rather
/// than each of 38 page handlers querying it again.
pub struct CurrentAdmin(pub UserId, pub AdminActor, pub String);

impl<S> FromRequestParts<S> for CurrentAdmin
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let SessionContext {
            user_id: uid,
            session_id,
        } = SessionContext::from_request_parts(parts, state).await?;
        let app: AppState = AppState::from_ref(state);
        let user = users::get(&app.db, uid)
            .await
            .map_err(|_| HttpError::html(CoreError::Forbidden))?;
        // RFC 071: admins only for mutation surfaces.
        if !user.role.is_admin() || user.is_disabled || user.is_deleted {
            return Err(HttpError::html(CoreError::Forbidden));
        }
        // RFC 155 D2: the door's own read of D7's one definition.
        let holds_factor = users::holds_second_factor(&app.db, uid)
            .await
            .map_err(|_| HttpError::html(CoreError::Forbidden))?;
        // RFC 081: construct typed AdminActor. The role check just above
        // already passed, so a refusal here is the factor (RFC 155 D2) --
        // mapped to `ConsoleFactorRequired` so the HTML path redirects to
        // the account's two-factor section, the same as `class_a_body`'s
        // in-transaction form of the same rule.
        let actor = Actor::from_session(uid, user.role, session_id, holds_factor)
            .into_admin()
            .map_err(|_| {
                HttpError::html(CoreError::Store(
                    sui_id_store::StoreError::ConsoleFactorRequired,
                ))
            })?;
        Ok(CurrentAdmin(uid, actor, user.username))
    }
}

/// Admin OR auditor — passes for `role ∈ {admin, auditor}`.
/// Used on all GET admin routes so auditors can view without mutating.
/// Returns `(UserId, Role)` so handlers can pass role to render fns.
/// RFC 081: also produces a [`ReadOnlyAdminActor`] for domain read functions.
/// RFC 144 (*Refresh*, §4): carries `username` too — see `CurrentAdmin`.
pub struct CurrentAdminOrAuditor(
    pub UserId,
    pub sui_id_store::models::Role,
    pub ReadOnlyAdminActor,
    pub String,
);

impl<S> FromRequestParts<S> for CurrentAdminOrAuditor
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let SessionContext {
            user_id: uid,
            session_id,
        } = SessionContext::from_request_parts(parts, state).await?;
        let app: AppState = AppState::from_ref(state);
        let user = users::get(&app.db, uid)
            .await
            .map_err(|_| HttpError::html(CoreError::Forbidden))?;
        if !user.role.can_read_admin() || user.is_disabled || user.is_deleted {
            return Err(HttpError::html(CoreError::Forbidden));
        }
        // RFC 155 D2: the door's own read of D7's one definition.
        let holds_factor = users::holds_second_factor(&app.db, uid)
            .await
            .map_err(|_| HttpError::html(CoreError::Forbidden))?;
        // RFC 081: construct typed ReadOnlyAdminActor. See `CurrentAdmin`
        // above for why a refusal here maps to `ConsoleFactorRequired`.
        let actor = Actor::from_session(uid, user.role, session_id, holds_factor)
            .into_read_admin()
            .map_err(|_| {
                HttpError::html(CoreError::Store(
                    sui_id_store::StoreError::ConsoleFactorRequired,
                ))
            })?;
        Ok(CurrentAdminOrAuditor(uid, user.role, actor, user.username))
    }
}

/// Same as [`CurrentAdmin`] but mapped to JSON-style errors. Used by the
/// JSON management API endpoints (currently none, but a useful seam if we
/// add one).
#[allow(dead_code)]
pub struct CurrentAdminJson(pub UserId);

impl<S> FromRequestParts<S> for CurrentAdminJson
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app: AppState = AppState::from_ref(state);
        let jar = CookieJar::from_headers(&parts.headers);
        let raw = jar
            .get(SESSION_COOKIE)
            .ok_or_else(|| HttpError::api(CoreError::Unauthenticated))?;
        let id = SessionId::from_str(raw.value())
            .map_err(|_| HttpError::api(CoreError::Unauthenticated))?;
        let uid = session::resolve(&app.db, &app.clock, id)
            .await
            .map_err(HttpError::api)?;
        let _ = session::touch_last_used(&app.db, &app.clock, id).await;
        let user = users::get(&app.db, uid)
            .await
            .map_err(|_| HttpError::api(CoreError::Forbidden))?;
        if !user.is_admin || user.is_disabled || user.is_deleted {
            return Err(HttpError::api(CoreError::Forbidden));
        }
        Ok(CurrentAdminJson(uid))
    }
}

/// Convenience for handlers that need the app state shorthand.
pub type AppStateExt = State<AppState>;

/// Client IP address extractor.
///
/// Resolution order:
///
/// 1. Start with the socket peer (`ConnectInfo<SocketAddr>` extension).
/// 2. If `server.trusted_proxies` is non-empty *and* the peer is in that
///    set, walk `X-Forwarded-For` from rightmost to leftmost, dropping
///    every entry that is itself a trusted proxy. The first untrusted
///    address is the real client.
/// 3. Falls back to `127.0.0.1` only when the `ConnectInfo` extension is
///    missing entirely (e.g. tests using `oneshot`).
///
/// We deliberately do **not** read `X-Forwarded-For` when no proxies are
/// trusted: doing so would let any caller bypass per-IP rate limits by
/// supplying the header.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub std::net::IpAddr);

impl<S> axum::extract::FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
    AppState: axum::extract::FromRef<S>,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let app: AppState = AppState::from_ref(state);
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|axum::extract::ConnectInfo(s)| s.ip());
        let peer = match peer {
            Some(ip) => ip,
            // Hardcoded ASCII literal, a valid IpAddr by construction.
            #[allow(clippy::expect_used)]
            None => return Ok(Self("127.0.0.1".parse().expect("static"))),
        };
        if app.trusted_proxies.is_empty()
            || !crate::ipnet::any_contains(&app.trusted_proxies, &peer)
        {
            return Ok(Self(peer));
        }
        let xff = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        // Walk from rightmost to leftmost; the first entry that isn't a
        // trusted proxy is the client.
        for candidate in xff.iter().rev() {
            if let Ok(ip) = candidate.parse::<std::net::IpAddr>()
                && !crate::ipnet::any_contains(&app.trusted_proxies, &ip)
            {
                return Ok(Self(ip));
            }
        }
        // The whole chain was trusted (unusual but legal); fall back to peer.
        Ok(Self(peer))
    }
}

/// Cookie name for the per-browser language preference. Set by
/// the profile handler when a signed-in user changes their
/// language; respected by the locale resolver as tier 2 of the
/// chain (between user.preferred_lang and Accept-Language).
pub const LANG_COOKIE: &str = "sui_id_lang";

/// Extractor that resolves the request's UI [`sui_id_i18n::Locale`]
/// using the four-tier chain in [`sui_id_core::i18n::resolve`]:
/// user preference → cookie → Accept-Language → server default.
///
/// The extractor reads the session cookie to determine the
/// signed-in user (if any); otherwise the user-tier is skipped
/// and the chain proceeds with cookie/header/default. It never
/// fails — on any DB error or missing input, it falls back to the
/// hard-coded default ([`sui_id_i18n::Locale::default`]).
#[derive(Debug, Clone, Copy)]
pub struct RequestLocale(pub sui_id_i18n::Locale);

impl<S> axum::extract::FromRequestParts<S> for RequestLocale
where
    S: Send + Sync,
    AppState: axum::extract::FromRef<S>,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let app: AppState = AppState::from_ref(state);
        Ok(RequestLocale(
            resolve_request_locale(&app, &parts.headers).await,
        ))
    }
}

/// The one language order every page and every error page follows:
/// account preference, then the language cookie, then `Accept-Language`,
/// then the server default. Never fails: on any error it falls back to
/// [`sui_id_i18n::Locale::default`].
pub async fn resolve_request_locale(
    app: &AppState,
    headers: &axum::http::HeaderMap,
) -> sui_id_i18n::Locale {
    // Pull the cookie jar manually so this can be called both from the
    // extractor (composed alongside other cookie-using extractors
    // without moving the request body) and from the response-edge layer
    // (which only ever holds headers).
    let jar = axum_extra::extract::cookie::CookieJar::from_headers(headers);

    // Tier 1: signed-in user's preference. Best-effort —
    // we don't validate session expiry here (the locale path
    // is read-only and a stale session-id pointing at a real
    // user is fine). Auth gating happens in dedicated
    // extractors elsewhere.
    let user_id = {
        let sid_opt = jar
            .get(crate::handlers::SESSION_COOKIE)
            .and_then(|c| c.value().parse().ok());
        if let Some(sid) = sid_opt {
            sui_id_store::repos::sessions::get(&app.db, sid)
                .await
                .ok()
                .map(|row| row.user_id)
        } else {
            None
        }
    };

    // Tier 2: cookie.
    let cookie_lang = jar.get(LANG_COOKIE).map(|c| c.value().to_owned());

    // Tier 3: Accept-Language header.
    let accept_language = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let inputs = sui_id_core::i18n::LocaleInputs {
        user_id,
        cookie: cookie_lang.as_deref(),
        accept_language: accept_language.as_deref(),
    };
    sui_id_core::i18n::resolve(&app.db, &inputs)
        .await
        .unwrap_or_default()
}

/// Enforce CSRF on a state-changing admin POST. Returns Err(403) when the
/// cookie is missing or does not match the form's `_csrf` field.
///
/// `form_token` is whatever the form-decoded body produced for the
/// `_csrf` field; the caller pulls this out of its own `Form<T>` struct
/// (each admin POST struct now carries a `csrf: String` field renamed
/// from the wire name `_csrf`).
pub fn enforce_csrf(
    jar: &axum_extra::extract::cookie::CookieJar,
    form_token: Option<&str>,
) -> Result<(), HttpError> {
    if crate::csrf::check_token(jar, form_token).is_some() {
        return Ok(());
    }
    tracing::warn!("CSRF token missing or mismatched on admin POST");
    let mut err = HttpError::html(sui_id_core::CoreError::Forbidden);
    err.force_status(axum::http::StatusCode::FORBIDDEN);
    Err(err)
}

/// Apply a rate-limit decision to a request. Returns `Err` (mapped to 429
/// with a `Retry-After` header) when the bucket is exhausted.
///
/// Pulls the client IP from the socket address; we deliberately do not trust
/// `X-Forwarded-For` here without an explicit configuration option — using a
/// header you do not control would let any caller bypass the limit by lying.
pub fn enforce_rate_limit(
    limiters: &crate::ratelimit::Limiters,
    clock: &SharedClock,
    key: RateLimitKey,
    ip: std::net::IpAddr,
    representation: ErrorAs,
) -> Result<(), HttpError> {
    let limiter = match key {
        RateLimitKey::Login => &limiters.login,
        RateLimitKey::Token => &limiters.token,
        RateLimitKey::Setup => &limiters.setup,
        RateLimitKey::ForgotPassword => &limiters.forgot_password,
        RateLimitKey::EmailVerification => &limiters.email_verification,
        RateLimitKey::EmailChange => &limiters.email_change,
        RateLimitKey::StepUp => &limiters.step_up,
        RateLimitKey::IntrospectRevoke => &limiters.introspect_revoke_ip,
        RateLimitKey::DynamicRegister => &limiters.dynamic_register,
    };
    let decision = limiter.check(key.as_str(), ip, clock.now());
    if decision.allowed {
        return Ok(());
    }
    tracing::warn!(
        ?key,
        %ip,
        retry_after = decision.retry_after_secs,
        "rate limit exceeded"
    );
    Err(rate_limit_error(representation, decision.retry_after_secs))
}

/// RFC 123 D1: like [`enforce_rate_limit`], but keyed on a **claimed**
/// `client_id` rather than a source IP — checked before that claim is
/// authenticated, since here it is a rate-limiting key, not an identity
/// assertion (the same trust level an unauthenticated source IP already
/// has). Always represented in the RFC 6749 §5.2 wire format: both callers
/// (`/oauth2/introspect`, `/oauth2/revoke`) are OAuth protocol endpoints.
pub fn enforce_client_rate_limit(
    limiter: &crate::ratelimit::Limiter<String>,
    clock: &SharedClock,
    route_key: &str,
    client_id: &str,
) -> Result<(), HttpError> {
    let decision = limiter.check(route_key, client_id.to_owned(), clock.now());
    if decision.allowed {
        return Ok(());
    }
    tracing::warn!(
        route_key,
        client_id,
        retry_after = decision.retry_after_secs,
        "rate limit exceeded (per claimed client id)"
    );
    Err(rate_limit_error(ErrorAs::OAuth, decision.retry_after_secs))
}

fn rate_limit_error(representation: ErrorAs, retry_after_secs: i64) -> HttpError {
    let core_err = sui_id_core::CoreError::Protocol {
        code: match representation {
            // For OAuth protocol endpoints, use the registered error code.
            ErrorAs::OAuth => sui_id_core::errors::ProtocolError::TemporarilyUnavailable,
            // For admin/UI endpoints, BadRequest is fine (humans see the message).
            _ => {
                let err = sui_id_core::CoreError::BadRequest(format!(
                    "Too many requests. Try again in {retry_after_secs} seconds."
                ));
                let mut e = match representation {
                    ErrorAs::Json => HttpError::api(err),
                    ErrorAs::Html => HttpError::html(err),
                    ErrorAs::OAuth => unreachable!(),
                };
                e.set_retry_after_secs(retry_after_secs);
                e.force_status(StatusCode::TOO_MANY_REQUESTS);
                return e;
            }
        },
        description: format!("Too many requests. Try again in {retry_after_secs} seconds."),
    };
    let mut err = HttpError::oauth(core_err);
    err.set_retry_after_secs(retry_after_secs);
    err
}

#[derive(Debug, Clone, Copy)]
pub enum RateLimitKey {
    Login,
    Token,
    Setup,
    ForgotPassword,
    EmailVerification,
    /// `POST /me/security/email/change` and
    /// `POST /admin/users/{id}/email-change` (RFC 101 series 2, R4/R5).
    EmailChange,
    StepUp,
    /// RFC 123 D1: per-IP half of `/oauth2/introspect` and `/oauth2/revoke`'s
    /// two buckets. The per-claimed-client-id half is a different `Limiter<Id>`
    /// type ([`enforce_client_rate_limit`]) and has no `RateLimitKey` variant.
    IntrospectRevoke,
    /// Per-IP throttle on `POST /oauth2/register`.
    DynamicRegister,
}

impl RateLimitKey {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Token => "token",
            Self::Setup => "setup",
            Self::ForgotPassword => "forgot_password",
            Self::EmailVerification => "email_verification",
            Self::EmailChange => "email_change",
            Self::StepUp => "step_up",
            Self::IntrospectRevoke => "introspect_revoke",
            Self::DynamicRegister => "dynamic_register",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ErrorAs {
    Json,
    Html,
    /// RFC 6749 wire format: `{"error":"...","error_description":"..."}`.
    /// Use this for OAuth/OIDC protocol endpoints (token, introspect, revoke).
    /// Rate-limit errors become `{"error":"temporarily_unavailable",...}` with
    /// HTTP 429 and a `Retry-After` header.
    OAuth,
}

use axum::http::StatusCode;
use sui_id_core::time::SharedClock;

// `cookie::time` is re-exported by the `cookie` crate which axum-extra
// depends on. We bring it in via the public path.
use cookie::time as cookie_time;

// ---------- Step-up gate (v0.21.0) ----------
//
// `require_fresh_step_up` is the entry point handlers call right
// after extracting `SessionContext` and before doing the sensitive
// thing. It looks up the session's `last_step_up_at` and asks the
// core policy whether it's fresh. On Allow, it returns Ok and the
// caller proceeds. On Challenge, it returns an `Err(HttpError)`
// whose response is a 303 redirect to `/me/security/step-up?
// return_to=<current path>` — the user lands on the challenge form,
// completes a TOTP / passkey verify, and is bounced back to the
// original action.
//
// The freshness window default lives in `step_up::STEP_UP_FRESHNESS_SECS`
// (5 minutes). We expose it as a function rather than a const here so
// that an operator-controlled override can be wired in via Config
// later without touching every call site.

/// Every `return_to` a step-up gate may send the user back to (RFC 154
/// fix round F1). A gate takes this, never a free string: a path this
/// type has no variant for cannot be constructed by a caller, so it
/// cannot reach [`step_up_redirect`] or [`gated_command_error`] — the
/// defect class this stage fixed seven instances of (a return path shared
/// by more than one action, silently falling back to the wrong name)
/// cannot recur by construction, not merely by this file's own discipline.
///
/// [`Self::path`] and [`Self::action`] are exhaustive matches over every
/// variant — the "one list" RFC 154 §3.6 asked for: a variant added to
/// one without the other is a compile error. [`Self::parse`] is the one
/// place an incoming, untrusted `?return_to=` string becomes this type
/// (only the step-up page itself needs that direction); every other
/// caller constructs a variant directly, from ids it already has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpTarget {
    SignOutEverywhere,
    ManageMfa,
    ManagePasskeys,
    ChangeOwnEmail,
    DisableUser(UserId),
    DeleteUser(UserId),
    /// RFC 156 D3: the role-change confirmation screen. Carries the role
    /// the form submitted, so the return trip lands back on the same
    /// confirmation rather than a generic one.
    ChangeUserRole(UserId, sui_id_store::models::Role),
    ResetUserMfa(UserId),
    IssueRecoveryLink(UserId),
    RenameUser(UserId),
    ChangeUserEmail(UserId),
    /// The retired username's path segment, already percent-encoded by the
    /// caller (`admin::users::urlencoding_path_segment`) — carried opaque,
    /// the same way the id-carrying variants above never interpret their
    /// id, just echo it back.
    ReleaseUsername(String),
    UnlinkFederation(UserId, FederationProviderId),
    DeleteClient(ClientId),
    /// RFC 156 D5: the client-edit page itself. Unlike every other
    /// gated target, a lapsed step-up here returns to this same edit
    /// page, not to the list — the person was already mid-edit.
    EditClient(ClientId),
    ManageClient,
    /// RFC 108 C1, "the return": one target per confirmation page, so
    /// a lapsed step-up returns to the page the person was actually
    /// on, not the list `ManageClient` still serves for
    /// `clients_new_get` (which has no existing client to key a
    /// per-id target on).
    DisableClient(ClientId),
    EnableClient(ClientId),
    RotateClientSecret(ClientId),
    DeleteSigningKey(SigningKeyId),
    RotateSigningKey,
    EnableFederationProvider(FederationProviderId),
    DisableFederationProvider(FederationProviderId),
    DeleteFederationProvider(FederationProviderId),
    ChangeHibpMode(sui_id_store::models::HibpMode),
    /// `0.99.0` stage 1 §3.3: carries the new value, the same shape as
    /// `ChangeHibpMode`'s mode.
    ChangeIdleTimeout(i64),
    ChangeMaxSessions(i64),
    ChangePasswordMinLen(i64),
    /// `0.99.0` stage 1 §3.4: the return-to target for a passkey
    /// registration completion that found the proof had lapsed — its
    /// own `path()` carries `?passkey_notice=lapsed` so the round trip
    /// through the step-up page lands back on the list with the
    /// "not added" notice, unlike [`Self::ManagePasskeys`]'s plain
    /// path (used by the door gate before a ceremony, and by delete).
    PasskeyRegistrationLapsed,
    /// Pre-release repair, fix round 1: carries the pending change's id,
    /// the same way every other id-carrying variant above never
    /// interprets its id, just echoes it back -- so a lapsed step-up on
    /// the final confirm POST returns to the same pending change, not a
    /// generic one with no id to act on.
    ConfirmEmailSettings(PendingChangeId),
}

impl StepUpTarget {
    /// The path to redirect back to, once this gate is satisfied.
    pub fn path(&self) -> String {
        match self {
            Self::SignOutEverywhere => "/me/security/sessions".to_owned(),
            Self::ManageMfa => "/me/security/mfa".to_owned(),
            Self::ManagePasskeys => "/me/security/passkeys".to_owned(),
            Self::ChangeOwnEmail => "/me/security/email/change".to_owned(),
            Self::DisableUser(id) => format!("/admin/users/{id}/disable-confirm"),
            Self::DeleteUser(id) => format!("/admin/users/{id}/delete-confirm"),
            Self::ChangeUserRole(id, role) => {
                format!("/admin/users/{id}/role-confirm?role={}", role.as_str())
            }
            Self::ResetUserMfa(id) => format!("/admin/users/{id}/mfa-reset-confirm"),
            Self::IssueRecoveryLink(id) => format!("/admin/users/{id}/recovery-link-confirm"),
            Self::RenameUser(id) => format!("/admin/users/{id}/rename"),
            Self::ChangeUserEmail(id) => format!("/admin/users/{id}/email-change"),
            Self::ReleaseUsername(seg) => {
                format!("/admin/users/retired-names/{seg}/release-confirm")
            }
            Self::UnlinkFederation(uid, pid) => {
                format!("/admin/users/{uid}/federation/{pid}/unlink-confirm")
            }
            Self::DeleteClient(id) => format!("/admin/clients/{id}/delete-confirm"),
            Self::EditClient(id) => format!("/admin/clients/{id}/edit"),
            Self::ManageClient => "/admin/clients".to_owned(),
            Self::DisableClient(id) => format!("/admin/clients/{id}/disable-confirm"),
            Self::EnableClient(id) => format!("/admin/clients/{id}/enable-confirm"),
            Self::RotateClientSecret(id) => format!("/admin/clients/{id}/rotate-secret-confirm"),
            Self::DeleteSigningKey(id) => format!("/admin/signing-keys/{id}/delete-confirm"),
            Self::RotateSigningKey => "/admin/signing-keys/rotate-confirm".to_owned(),
            Self::EnableFederationProvider(id) => {
                format!("/admin/federation-providers/{id}/enable-confirm")
            }
            Self::DisableFederationProvider(id) => {
                format!("/admin/federation-providers/{id}/disable-confirm")
            }
            Self::DeleteFederationProvider(id) => {
                format!("/admin/federation-providers/{id}/delete-confirm")
            }
            Self::ChangeHibpMode(mode) => format!(
                "/admin/settings/authentication/hibp-mode-confirm?mode={}",
                mode.as_str()
            ),
            Self::ChangeIdleTimeout(secs) => {
                format!("/admin/settings/security/idle-timeout-confirm?secs={secs}")
            }
            Self::ChangeMaxSessions(cap) => {
                format!("/admin/settings/security/max-sessions-confirm?cap={cap}")
            }
            Self::ChangePasswordMinLen(len) => {
                format!("/admin/settings/authentication/password-min-len-confirm?len={len}")
            }
            Self::PasskeyRegistrationLapsed => {
                "/me/security/passkeys?passkey_notice=lapsed".to_owned()
            }
            Self::ConfirmEmailSettings(id) => {
                format!("/admin/settings/email/confirm?pending_change_id={id}")
            }
        }
    }

    /// The localized name of the action this target returns to.
    pub fn action(&self, t: &'static sui_id_i18n::Strings) -> &'static str {
        match self {
            Self::SignOutEverywhere => t.step_up_action_sign_out_everywhere,
            Self::ManageMfa => t.step_up_action_manage_mfa,
            Self::ManagePasskeys => t.step_up_action_manage_passkeys,
            Self::ChangeOwnEmail => t.step_up_action_change_own_email,
            Self::DisableUser(_) => t.step_up_action_disable_user,
            Self::DeleteUser(_) => t.step_up_action_delete_user,
            Self::ChangeUserRole(_, _) => t.step_up_action_change_user_role,
            Self::ResetUserMfa(_) => t.step_up_action_reset_user_mfa,
            Self::IssueRecoveryLink(_) => t.step_up_action_issue_recovery_link,
            Self::RenameUser(_) => t.step_up_action_rename_user,
            Self::ChangeUserEmail(_) => t.step_up_action_change_user_email,
            Self::ReleaseUsername(_) => t.step_up_action_release_username,
            Self::UnlinkFederation(_, _) => t.step_up_action_unlink_federation,
            Self::DeleteClient(_) => t.step_up_action_delete_client,
            Self::EditClient(_) => t.step_up_action_manage_client,
            Self::ManageClient => t.step_up_action_manage_client,
            Self::DisableClient(_) => t.step_up_action_disable_client,
            Self::EnableClient(_) => t.step_up_action_enable_client,
            Self::RotateClientSecret(_) => t.step_up_action_rotate_client_secret,
            Self::DeleteSigningKey(_) => t.step_up_action_delete_signing_key,
            Self::RotateSigningKey => t.step_up_action_rotate_signing_key,
            Self::EnableFederationProvider(_) => t.step_up_action_enable_federation_provider,
            Self::DisableFederationProvider(_) => t.step_up_action_disable_federation_provider,
            Self::DeleteFederationProvider(_) => t.step_up_action_delete_federation_provider,
            Self::ChangeHibpMode(_) => t.step_up_action_change_hibp_mode,
            Self::ChangeIdleTimeout(_) => t.step_up_action_change_idle_timeout,
            Self::ChangeMaxSessions(_) => t.step_up_action_change_max_sessions,
            Self::ChangePasswordMinLen(_) => t.step_up_action_change_password_min_len,
            Self::PasskeyRegistrationLapsed => t.step_up_action_manage_passkeys,
            Self::ConfirmEmailSettings(_) => t.step_up_action_confirm_email_settings,
        }
    }

    /// Recognise an incoming `?return_to=` value as one of this type's
    /// variants, the one place a string becomes a [`StepUpTarget`]. `None`
    /// for anything off-site, malformed, or not a path this file knows —
    /// the caller falls back to a generic target, never borrowing a real
    /// action's name for a path that isn't it.
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = crate::same_site_return_path::same_site_return_path(raw)?;
        if raw == "/me/security/sessions" {
            return Some(Self::SignOutEverywhere);
        }
        if raw == "/me/security/mfa" {
            return Some(Self::ManageMfa);
        }
        if raw == "/me/security/passkeys" {
            return Some(Self::ManagePasskeys);
        }
        if raw == "/me/security/passkeys?passkey_notice=lapsed" {
            return Some(Self::PasskeyRegistrationLapsed);
        }
        if raw == "/me/security/email/change" {
            return Some(Self::ChangeOwnEmail);
        }
        if raw == "/admin/clients" {
            return Some(Self::ManageClient);
        }
        if raw == "/admin/signing-keys/rotate-confirm" {
            return Some(Self::RotateSigningKey);
        }
        if let Some(rest) = raw.strip_prefix("/admin/settings/email/confirm") {
            let id_str = rest.strip_prefix("?pending_change_id=")?;
            return Some(Self::ConfirmEmailSettings(id_str.parse().ok()?));
        }
        if let Some(rest) = raw.strip_prefix("/admin/users/") {
            if let Some(seg) = rest.strip_suffix("/disable-confirm") {
                return Some(Self::DisableUser(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/delete-confirm") {
                return Some(Self::DeleteUser(seg.parse().ok()?));
            }
            if let Some(i) = rest.find("/role-confirm?role=") {
                let seg = &rest[..i];
                let role_str = &rest[i + "/role-confirm?role=".len()..];
                return Some(Self::ChangeUserRole(
                    seg.parse().ok()?,
                    sui_id_store::models::Role::from_db_str(role_str)?,
                ));
            }
            if let Some(seg) = rest.strip_suffix("/mfa-reset-confirm") {
                return Some(Self::ResetUserMfa(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/recovery-link-confirm") {
                return Some(Self::IssueRecoveryLink(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/rename") {
                return Some(Self::RenameUser(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/email-change") {
                return Some(Self::ChangeUserEmail(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/unlink-confirm") {
                let (uid, pid) = seg.split_once("/federation/")?;
                return Some(Self::UnlinkFederation(uid.parse().ok()?, pid.parse().ok()?));
            }
            if let Some(seg) = rest
                .strip_prefix("retired-names/")
                .and_then(|s| s.strip_suffix("/release-confirm"))
            {
                return Some(Self::ReleaseUsername(seg.to_owned()));
            }
            return None;
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/clients/")
            .and_then(|s| s.strip_suffix("/delete-confirm"))
        {
            return Some(Self::DeleteClient(seg.parse().ok()?));
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/clients/")
            .and_then(|s| s.strip_suffix("/edit"))
        {
            return Some(Self::EditClient(seg.parse().ok()?));
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/clients/")
            .and_then(|s| s.strip_suffix("/disable-confirm"))
        {
            return Some(Self::DisableClient(seg.parse().ok()?));
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/clients/")
            .and_then(|s| s.strip_suffix("/enable-confirm"))
        {
            return Some(Self::EnableClient(seg.parse().ok()?));
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/clients/")
            .and_then(|s| s.strip_suffix("/rotate-secret-confirm"))
        {
            return Some(Self::RotateClientSecret(seg.parse().ok()?));
        }
        if let Some(seg) = raw
            .strip_prefix("/admin/signing-keys/")
            .and_then(|s| s.strip_suffix("/delete-confirm"))
        {
            return Some(Self::DeleteSigningKey(seg.parse().ok()?));
        }
        if let Some(rest) = raw.strip_prefix("/admin/federation-providers/") {
            if let Some(seg) = rest.strip_suffix("/enable-confirm") {
                return Some(Self::EnableFederationProvider(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/disable-confirm") {
                return Some(Self::DisableFederationProvider(seg.parse().ok()?));
            }
            if let Some(seg) = rest.strip_suffix("/delete-confirm") {
                return Some(Self::DeleteFederationProvider(seg.parse().ok()?));
            }
            return None;
        }
        if let Some(rest) = raw.strip_prefix("/admin/settings/authentication/hibp-mode-confirm") {
            let mode_str = rest.strip_prefix("?mode=")?;
            return Some(Self::ChangeHibpMode(sui_id_store::models::HibpMode::parse(
                mode_str,
            )?));
        }
        if let Some(rest) = raw.strip_prefix("/admin/settings/security/idle-timeout-confirm") {
            let secs_str = rest.strip_prefix("?secs=")?;
            return Some(Self::ChangeIdleTimeout(secs_str.parse().ok()?));
        }
        if let Some(rest) = raw.strip_prefix("/admin/settings/security/max-sessions-confirm") {
            let cap_str = rest.strip_prefix("?cap=")?;
            return Some(Self::ChangeMaxSessions(cap_str.parse().ok()?));
        }
        if let Some(rest) =
            raw.strip_prefix("/admin/settings/authentication/password-min-len-confirm")
        {
            let len_str = rest.strip_prefix("?len=")?;
            return Some(Self::ChangePasswordMinLen(len_str.parse().ok()?));
        }
        None
    }
}

/// Gate the next action on a fresh step-up. Returns `Ok(())` if
/// the session has a proof that satisfies the account's current
/// strength within the freshness window — a password proof counts
/// for a not-federated account with no second factor (RFC 154 D1),
/// a confirmed fresh upstream sign-in counts for a federated account
/// with no second factor (RFC 154 stage 2, D4), and neither ever
/// counts for an account that has since gained a second factor (D3)
/// or crossed to the other case (see `step_up::policy_for_session`).
/// Returns `Err(Response)` carrying a 303 redirect to the
/// challenge page otherwise — the caller's idiom is:
///
/// ```ignore
/// if let Err(redirect) = require_fresh_step_up(&app, &ctx, &StepUpTarget::SignOutEverywhere) {
///     return Ok(redirect);
/// }
/// // ...do the sensitive thing...
/// ```
///
/// We don't try to use `?` for this because the redirect isn't an
/// error in the application sense (the handler is doing exactly
/// what it should); it's just an alternative response.
// clippy::result_large_err: the Err variant is an axum Response by design --
// see the doc comment above. Boxing it would add an allocation on the
// redirect path and churn 18 call sites to satisfy a stack-size lint about
// a Result that is consumed immediately.
#[allow(clippy::result_large_err)]
pub async fn require_fresh_step_up(
    app: &AppState,
    ctx: &SessionContext,
    target: &StepUpTarget,
) -> Result<(), axum::response::Response> {
    let session_row = match sui_id_store::repos::sessions::get(&app.db, ctx.session_id).await {
        Ok(r) => r,
        Err(e) => {
            // Genuine DB error or the session vanished. Punt to
            // the auth-failed page rather than the step-up page —
            // it would be confusing to offer "verify yourself"
            // when we can't even read your session.
            return Err(HttpError::html(CoreError::from(e)).into_response());
        }
    };
    let decision = match sui_id_core::step_up::policy_for_session(
        &app.db,
        &app.clock,
        ctx.user_id,
        session_row.last_step_up_at,
        session_row.last_step_up_method.as_deref(),
        sui_id_core::step_up::STEP_UP_FRESHNESS_SECS,
    )
    .await
    {
        Ok(d) => d,
        Err(e) => return Err(HttpError::html(e).into_response()),
    };
    match decision {
        sui_id_core::step_up::StepUpDecision::Allow => Ok(()),
        sui_id_core::step_up::StepUpDecision::Challenge => {
            // We URL-encode the return path. `return_to` is a path
            // relative to our own origin; the step-up handler
            // validates that on the way out so a malicious
            // `?return_to=https://attacker.example/...` can't be
            // used to bounce a user off-site after a successful
            // challenge.
            Err(step_up_redirect(target))
        }
    }
}

/// The step-up page's URL, back to `target` afterwards.
pub fn step_up_confirm_url(target: &StepUpTarget) -> String {
    let path = target.path();
    let encoded: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
    format!("/me/security/step-up?return_to={encoded}")
}

/// The redirect to the step-up page, back to `target` afterwards.
pub fn step_up_redirect(target: &StepUpTarget) -> axum::response::Response {
    axum::response::Redirect::to(&step_up_confirm_url(target)).into_response()
}

/// Map a gated command's error to a response (RFC 102 B4, N11): a command
/// that found, inside its transaction, that the session's step-up had
/// lapsed since the gate rolled back with `StepUpRequired`, and the user
/// is sent to step up again, as `require_fresh_step_up` does. Every other
/// error is the ordinary HTML error.
pub fn gated_command_error(
    err: CoreError,
    target: &StepUpTarget,
) -> Result<axum::response::Response, HttpError> {
    match err {
        CoreError::Store(sui_id_store::StoreError::StepUpRequired) => Ok(step_up_redirect(target)),
        other => Err(HttpError::html(other)),
    }
}

/// What proving the first factor, for a user with **no** second factor,
/// decided (RFC 102 B7, RFC 154 D1 widened it from "adding a second
/// factor" and "changing the recovery address" to the step-up page's
/// password branch generally — its one remaining caller is
/// `step_up::post_password`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstFactorProofDecision {
    /// The password (or, for a directory account, the rebind) matched.
    Verified,
    /// A federated account: upstream re-authentication is not built yet.
    Unavailable,
    /// A directory account whose source(s) could not be reached to check
    /// the password at all — refused without counting.
    DirectoryUnavailable,
    /// The password (or rebind) did not match. L06 has already run on
    /// this session (and revoked it at the fifth failure).
    WrongPassword,
}

/// The shared half of RFC 102 B7's gate: for a user already known to have
/// **no** second factor, decide whether `current_password` (the step-up
/// page's password field; or, for a directory account, a rebind) proves
/// the first factor. Takes the `StepUp` rate-limit bucket. Callers with a
/// second factor never reach this — they use [`require_fresh_step_up`]
/// instead.
#[allow(clippy::result_large_err)]
async fn first_factor_proof_decision(
    app: &AppState,
    ctx: &SessionContext,
    ip: std::net::IpAddr,
    representation: ErrorAs,
    current_password: Option<&str>,
) -> Result<FirstFactorProofDecision, axum::response::Response> {
    use sui_id_core::step_up::FirstFactorProof;

    enforce_rate_limit(
        &app.limiters,
        &app.clock,
        RateLimitKey::StepUp,
        ip,
        representation,
    )
    .map_err(IntoResponse::into_response)?;

    let proof = sui_id_core::step_up::first_factor_proof(&app.db, ctx.user_id)
        .await
        .map_err(|e| HttpError::html(e).into_response())?;
    let password = current_password.unwrap_or("");

    let verified = match proof {
        FirstFactorProof::Unavailable => return Ok(FirstFactorProofDecision::Unavailable),
        FirstFactorProof::LocalPassword => {
            if password.is_empty() {
                false
            } else {
                sui_id_core::step_up::verify_current_password(&app.db, ctx.user_id, password)
                    .await
                    .map_err(|e| HttpError::html(e).into_response())?
            }
        }
        FirstFactorProof::DirectoryPassword => {
            match rebind_directory_user(app, ctx.user_id, password).await {
                Ok(v) => v,
                Err(()) => return Ok(FirstFactorProofDecision::DirectoryUnavailable),
            }
        }
    };
    if verified {
        return Ok(FirstFactorProofDecision::Verified);
    }

    match sui_id_core::step_up::record_step_up_failure(
        &app.db,
        &app.clock,
        ctx.user_id,
        ctx.session_id,
    )
    .await
    {
        Ok(outcome) if outcome.session_revoked => tracing::warn!(
            user_id = %ctx.user_id,
            count = outcome.count,
            "step-up failure threshold reached while adding a factor; session revoked"
        ),
        Ok(_) => {}
        Err(e) => tracing::error!(
            user_id = %ctx.user_id,
            error = %e,
            detail = ?e,
            "could not record a failed re-authentication for adding a factor"
        ),
    }
    Ok(FirstFactorProofDecision::WrongPassword)
}

/// Re-bind a directory user with `password` against every configured user
/// source, by the user's stable id (roadmap `ldap-returning-signin`): the
/// local username may carry a collision suffix the directory does not
/// know. `Ok(true)` when a source authenticates a record with this
/// user's stable id; `Ok(false)` when every reachable source rejects it;
/// `Err(())` when no source could answer (none configured, or all failed
/// to connect), so the password was never checked.
async fn rebind_directory_user(
    app: &AppState,
    user_id: UserId,
    password: &str,
) -> Result<bool, ()> {
    let user = sui_id_store::repos::users::get(&app.db, user_id)
        .await
        .map_err(|_| ())?;
    let Some(stable_id) = user.external_stable_id.as_deref() else {
        return Err(());
    };
    if password.is_empty() {
        return Ok(false);
    }
    let mut answered = false;
    for source in &app.user_sources {
        match source.authenticate_stable_id(stable_id, password).await {
            Ok(Some(record)) if record.stable_id == stable_id => return Ok(true),
            Ok(_) => answered = true,
            Err(e) => tracing::warn!(
                source = source.slug(),
                error = ?e,
                "user source unavailable while re-authenticating a factor addition"
            ),
        }
    }
    if answered { Ok(false) } else { Err(()) }
}

/// Require that the request body contained `_confirmed=1` (RFC 030).
///
/// Prevents direct-POST bypass of the confirmation screen. The confirmation
/// page supplies `_confirmed=1`; raw form submissions without it are rejected
/// with a 400 Bad Request.
pub fn require_confirmed(confirmed: &str) -> Result<(), HttpError> {
    if confirmed == "1" {
        Ok(())
    } else {
        Err(HttpError::html(CoreError::BadRequest(
            "missing confirmation; use the confirmation screen".into(),
        )))
    }
}

/// Effective minimum password length for the current run mode.
///
/// RFC 151: in dev mode, always 8 (`SecurityLevel::Development`,
/// unchanged). Otherwise reads `server_settings.password_min_len` --
/// the value an administrator can raise from the *Authentication*
/// settings tab. **A read failure refuses the password change; it
/// never falls back to the Standard default (12)**, which would be
/// weaker than a minimum an administrator had already raised, and a
/// fallback silently lowering it is exactly what this RFC exists to
/// rule out.
pub async fn password_min_len(
    app: &crate::state::AppState,
) -> sui_id_core::errors::CoreResult<usize> {
    if app.is_dev_mode {
        return Ok(sui_id_core::security::SecurityLevel::Development.password_min_len());
    }
    let settings = sui_id_store::repos::server_settings::get(&app.db)
        .await
        .map_err(sui_id_core::errors::CoreError::from)?;
    Ok(settings.password_min_len as usize)
}

/// RFC 151: the length refusal a page shows, in the page's language and
/// naming the bound it was checked against, or `None` if `e` is not a
/// length refusal. **The one mapping** the reset page, the self-service
/// change and setup all use (P5 review: setup had none, and its first
/// administrator's creator was told only that setup failed).
pub fn password_length_refusal(
    e: &sui_id_core::errors::CoreError,
    lang: sui_id_i18n::Locale,
) -> Option<String> {
    let t = lang.strings();
    match e {
        sui_id_core::errors::CoreError::PasswordTooShort { min_len } => {
            Some((t.password_too_short_flash)(*min_len))
        }
        sui_id_core::errors::CoreError::PasswordTooLong { max_len } => {
            Some((t.password_too_long_flash)(*max_len))
        }
        _ => None,
    }
}

/// RFC 003 requirement 3 (0.100.0 fix round): the one breach-refusal
/// flash text, in the page's language, or `None` if `e` is not one.
/// The same `t.password_breach_blocked` string the setup wizard,
/// self-service change, and forgot-password/admin-link completion
/// all render now, rather than two of the three echoing an
/// un-localized English literal and the third rendering a different
/// sentence.
pub fn password_breach_refusal(
    e: &sui_id_core::errors::CoreError,
    lang: sui_id_i18n::Locale,
) -> Option<String> {
    match e {
        sui_id_core::errors::CoreError::PasswordBreached => {
            Some(lang.strings().password_breach_blocked.to_owned())
        }
        _ => None,
    }
}

/// RFC 097 M5 stage 2 part 4 fix dispatch item 1: the one invalid-email
/// flash text, in the page's language, or `None` if `e` is not one.
/// Used by the admin create-user form and the setup wizard, the two
/// sites that write an email address with no earlier shape check.
pub fn invalid_email_address_refusal(
    e: &sui_id_core::errors::CoreError,
    lang: sui_id_i18n::Locale,
) -> Option<String> {
    match e {
        sui_id_core::errors::CoreError::InvalidEmailAddress => {
            Some(lang.strings().invalid_email_address_flash.to_owned())
        }
        _ => None,
    }
}

/// RFC 150 R2 review, D6: the one mapping from a chosen-username
/// refusal to the page's own language, used by both the create-user
/// page and the rename page, so the two reasons a name can be
/// refused ("in use" vs "reserved") are never echoed as the English
/// literal a lower layer happened to build.
pub fn username_conflict_refusal(
    e: &sui_id_core::errors::CoreError,
    lang: sui_id_i18n::Locale,
) -> Option<String> {
    let t = lang.strings();
    match e {
        sui_id_core::errors::CoreError::UsernameInUse => Some(t.username_in_use_error.to_owned()),
        sui_id_core::errors::CoreError::UsernameReserved => {
            Some(t.rename_reserved_error.to_owned())
        }
        _ => None,
    }
}

/// A session's auth factors, named in the reader's language (RFC 104
/// §5c; RFC 104 fix round 1 item 6). Both `AuthMethod::Pwd` and
/// `AuthMethod::Fed` are set the same way whether the account's
/// password (or, for `Fed`, its one sign-in method) was checked
/// against this account's own directory bind or against an upstream
/// identity provider — `authenticated_by` alone cannot tell them
/// apart, because a local second factor sets it to `Credential` on
/// *every* session, directory or not. The account's own `source` is
/// what actually decides:
///
/// - `Pwd` on a directory (`UserSource::Ldap`) account reads as the
///   directory, unconditionally — a password check against a
///   directory bind is a directory sign-in whether or not a second
///   factor follows it.
/// - `Fed` reads as the directory only when it is the session's one
///   method (no local second factor added), the account is a
///   directory account, and `authenticated_by` is `Credential` — the
///   shape a directory sign-in with nothing else recorded leaves.
///   Any other combination (a local second factor present, a
///   non-directory account, or `authenticated_by` reporting a
///   provider) means a real upstream identity provider was involved.
///
/// Used by the sessions tab and the admin user-detail page; callers
/// decide what an empty list (a pre-migration session) shows, since
/// the two pages chose different fallbacks before this was shared and
/// neither choice is this function's to make.
pub(crate) fn describe_auth_methods(
    t: &'static sui_id_i18n::Strings,
    methods: &[sui_id_shared::AuthMethod],
    authenticated_by: sui_id_store::models::SignInTimeSource,
    source: &sui_id_store::models::UserSource,
) -> String {
    use sui_id_shared::AuthMethod;
    use sui_id_store::models::{SignInTimeSource, UserSource};
    let is_directory_account = matches!(source, UserSource::Ldap);
    let fed_is_the_one_method = methods.len() == 1;
    methods
        .iter()
        .map(|m| match m {
            AuthMethod::Pwd if is_directory_account => t.auth_method_directory,
            AuthMethod::Pwd => t.auth_method_password,
            AuthMethod::Totp => t.auth_method_totp,
            AuthMethod::RecoveryCode => t.auth_method_recovery_code,
            AuthMethod::Webauthn => t.auth_method_passkey,
            AuthMethod::Fed
                if is_directory_account
                    && fed_is_the_one_method
                    && matches!(authenticated_by, SignInTimeSource::Credential) =>
            {
                t.auth_method_directory
            }
            AuthMethod::Fed => t.auth_method_identity_provider,
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

/// Verify the audit-log chain's most recent `limit` rows and return the
/// result in the shape both pages that show it render (RFC 121). The one
/// call every consumer goes through: `sui_id_core::audit_chain::check`
/// decides the outcome and records a failure to verify; this only converts
/// its answer into `sui-id-web`'s boundary type, since neither crate depends
/// on the other and the conversion has to live somewhere that depends on
/// both.
pub async fn chain_status(app: &crate::state::AppState, limit: i64) -> sui_id_web::ChainStatus {
    match sui_id_core::audit_chain::check(&app.db, &app.clock, limit).await {
        sui_id_core::audit_chain::ChainCheck::Intact {
            checked,
            legacy_unhashed,
            ..
        } => sui_id_web::ChainStatus::Intact {
            checked,
            legacy_unhashed,
        },
        sui_id_core::audit_chain::ChainCheck::Broken {
            at_seq,
            checked,
            legacy_unhashed,
            ..
        } => sui_id_web::ChainStatus::Broken {
            at_seq,
            checked,
            legacy_unhashed,
        },
        sui_id_core::audit_chain::ChainCheck::CouldNotVerify { detail, .. } => {
            sui_id_web::ChainStatus::CouldNotVerify { detail }
        }
    }
}
