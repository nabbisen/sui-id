//! HTTP error response helpers.
//!
//! The pattern: handlers return `Result<R, HttpError>`. `HttpError` carries a
//! [`CoreError`]; the request's own ID is read when the response is built. On `IntoResponse`, we map to either a
//! JSON body (for API endpoints), a rendered HTML error page (for browser
//! endpoints), or an RFC 6749 wire-format body (for OAuth protocol endpoints).
//!
//! - [`HttpError::api`] — internal JSON envelope (`{"code":...,"protocol_code":...}`)
//!   for admin API and UI handlers.
//! - [`HttpError::html`] — HTML error page for browser-facing handlers.
//! - [`HttpError::oauth`] — **RFC 6749 §5.2** JSON body
//!   (`{"error":...,"error_description":...}`) for the token, introspect, and
//!   revoke endpoints. Integrators depend on this exact wire format.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Serialize;
use sui_id_core::errors::{CoreError, ProtocolError};
use sui_id_shared::errors::{ApiError, ApiErrorCode};

#[derive(Debug)]
pub struct HttpError {
    inner: CoreError,
    representation: ErrorRepresentation,
    forced_status: Option<StatusCode>,
    retry_after_secs: Option<i64>,
    forbidden_reason: sui_id_web::ForbiddenReason,
}

/// Marks every HTML error page, so the response edge renders it again in
/// the person's own language (RFC 042 §2). Crate-internal: only
/// `html_error_response` inserts it, and only [`crate::error_locale`]
/// reads it.
#[derive(Debug, Clone)]
pub(crate) struct ErrorPageToLocalize {
    pub(crate) status: u16,
    pub(crate) request_id: String,
    pub(crate) forbidden_reason: sui_id_web::ForbiddenReason,
}

/// RFC 108 C5: marks the sign-in redirect built for an unauthenticated
/// protected `GET`, so the response edge ([`crate::error_locale`]) can
/// carry the *original* request as `?next=` -- it still holds the request
/// this error was built from, which `html_error_response` never sees.
/// Crate-internal for the same reason as [`ErrorPageToLocalize`].
#[derive(Debug, Clone)]
pub(crate) struct UnauthenticatedRedirectToLogin;

#[derive(Debug, Clone, Copy)]
enum ErrorRepresentation {
    Json,
    Html,
    /// RFC 6749 §5.2 wire format: `{"error":"...","error_description":"..."}`
    OAuth,
}

/// RFC 6749 §5.2 / RFC 7009 / RFC 7662 error response body.
///
/// The `error` field contains a registered error code (e.g. `"invalid_grant"`).
/// The `error_description` field SHOULD contain a human-readable explanation
/// in ASCII. It is `skip_serializing_if = "Option::is_none"` because some error
/// paths do not have a natural description.
#[derive(Debug, Serialize)]
pub struct OAuthErrorBody {
    pub error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

impl HttpError {
    pub fn api(err: CoreError) -> Self {
        Self {
            inner: err,
            representation: ErrorRepresentation::Json,
            forced_status: None,
            retry_after_secs: None,
            forbidden_reason: sui_id_web::ForbiddenReason::Generic,
        }
    }

    pub fn html(err: CoreError) -> Self {
        Self {
            inner: err,
            representation: ErrorRepresentation::Html,
            forced_status: None,
            retry_after_secs: None,
            forbidden_reason: sui_id_web::ForbiddenReason::Generic,
        }
    }

    /// Build a 403 response with auditor-specific copy (RFC 088).
    ///
    /// Auditors reaching a mutation-only route receive this instead of a
    /// login redirect (401). The distinction matters: 403 means the
    /// session is valid but the role is insufficient, not that
    /// re-authentication would help.
    ///
    /// RFC 108 C6: this is the *only* path that may truthfully say
    /// "read-only (auditor) access" -- every other 403 (a plain user or a
    /// disabled account reaching an admin route at all) uses `html`'s
    /// generic copy instead.
    pub fn html_403_auditor() -> Self {
        Self {
            inner: CoreError::Forbidden,
            representation: ErrorRepresentation::Html,
            forced_status: Some(StatusCode::FORBIDDEN),
            retry_after_secs: None,
            forbidden_reason: sui_id_web::ForbiddenReason::AuditorReadOnly,
        }
    }

    /// RFC 097 stage 2 held fix §2.A: a `POST` the browser's own
    /// `Sec-Fetch-Site` header says came from another website, refused
    /// before any handler runs.
    pub fn html_403_cross_site_form() -> Self {
        Self {
            inner: CoreError::Forbidden,
            representation: ErrorRepresentation::Html,
            forced_status: Some(StatusCode::FORBIDDEN),
            retry_after_secs: None,
            forbidden_reason: sui_id_web::ForbiddenReason::CrossSiteForm,
        }
    }

    /// Build an error response in RFC 6749 §5.2 wire format.
    ///
    /// Use this for all OAuth/OIDC **protocol endpoints** (token, introspect,
    /// revoke). OIDC integrators expect `{"error":"...","error_description":"..."}`
    /// here; the internal API envelope is inappropriate for these endpoints.
    ///
    /// Status codes per RFC 6749:
    /// - `invalid_client` authentication failures → **401 Unauthorized** with
    ///   a `WWW-Authenticate: Basic realm="sui-id"` header.
    /// - All other protocol errors → **400 Bad Request**.
    /// - Non-protocol internal errors → **500** (opaque, no `error_description`).
    ///
    /// The `WWW-Authenticate` header is attached in [`IntoResponse`] when the
    /// error resolves to `invalid_client`.
    pub fn oauth(err: CoreError) -> Self {
        Self {
            inner: err,
            representation: ErrorRepresentation::OAuth,
            forced_status: None,
            retry_after_secs: None,
            forbidden_reason: sui_id_web::ForbiddenReason::Generic,
        }
    }

    /// Convenience for handlers that want to render a 404 inside
    /// the HTML chrome (used by feature-gated routes like the
    /// forgot-password endpoints when SMTP is unconfigured).
    pub fn not_found_html() -> Self {
        let mut e = Self::html(CoreError::NotFound);
        e.force_status(StatusCode::NOT_FOUND);
        e
    }

    pub fn inner(&self) -> &CoreError {
        &self.inner
    }

    pub fn force_status(&mut self, status: StatusCode) {
        self.forced_status = Some(status);
    }

    pub fn set_retry_after_secs(&mut self, secs: i64) {
        self.retry_after_secs = Some(secs);
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        // Always log the internal cause; never put it in the response body.
        let code = self.inner.api_code();
        tracing::warn!(
            request_id = %crate::request_id::current(),
            code = ?code,
            error = %self.inner,
            "request failed"
        );

        match self.representation {
            ErrorRepresentation::OAuth => oauth_error_response(self),
            ErrorRepresentation::Json => json_error_response(self, code),
            ErrorRepresentation::Html => html_error_response(self, code),
        }
    }
}

/// Produce an RFC 6749 §5.2 wire-format response.
fn oauth_error_response(e: HttpError) -> Response {
    let (status, error_code, description) = match &e.inner {
        CoreError::Protocol { code, description } => {
            let status = match code {
                ProtocolError::InvalidClient => StatusCode::UNAUTHORIZED,
                ProtocolError::TemporarilyUnavailable => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::BAD_REQUEST,
            };
            (status, code.as_str(), Some(description.clone()))
        }
        CoreError::Unauthenticated | CoreError::InvalidCredentials => (
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("client authentication failed".into()),
        ),
        _ => {
            // Do not leak internal error details over the protocol wire.
            (StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        }
    };

    let status = e.forced_status.unwrap_or(status);
    let body = OAuthErrorBody {
        error: error_code,
        error_description: description,
    };

    let mut resp = (status, Json(body)).into_response();

    // RFC 6749 §3.2.1: when the server authenticates the client via HTTP
    // Basic and that authentication fails, it MUST include a
    // WWW-Authenticate header.
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Basic realm=\"sui-id\""),
        );
    }
    // RFC 6749 §5.1 / BCP 212: token endpoint responses must not be cached.
    if let Ok(val) = axum::http::HeaderValue::from_str("no-store") {
        resp.headers_mut()
            .insert(axum::http::header::CACHE_CONTROL, val);
    }
    // Add Retry-After for rate-limit (429) responses.
    if let Some(secs) = e.retry_after_secs
        && let Ok(val) = axum::http::HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    resp
}

fn json_error_response(e: HttpError, code: ApiErrorCode) -> Response {
    let status = e.forced_status.unwrap_or_else(|| {
        StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    });
    let payload = build_api_error(&e.inner, &crate::request_id::current(), code);
    let mut resp = (status, Json(payload)).into_response();
    if let Some(secs) = e.retry_after_secs
        && let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    resp
}

fn html_error_response(e: HttpError, code: ApiErrorCode) -> Response {
    // v0.48.1: For HTML-representation Unauthenticated errors
    // (typical case: an admin tries to GET /admin without a valid
    // session cookie), redirect to /admin/login instead of
    // rendering a 401 page. The 401 page itself has a "Back home"
    // link that goes to `/` — and `/` redirects an initialised
    // system back to `/admin`, producing a lock-out loop where
    // every click on "Back home" round-trips through another 401.
    //
    // The redirect-to-login pattern is what every reasonable web
    // app does when a protected GET hits an unauthenticated user;
    // the 401 page was only ever appropriate for genuine error
    // conditions (malformed cookie, server side problem), not for
    // "you need to sign in".
    //
    // RFC 108 C5: the open-redirect safety logic the comment above once
    // deferred is now `same_site_return_path`, already used by every other
    // `next=` site. `html_error_response` itself never sees the original
    // request, so it only marks the response; `crate::error_locale`'s
    // middleware, which still holds the request, appends `?next=` to the
    // Location header below.
    if matches!(e.inner, CoreError::Unauthenticated)
        && matches!(e.representation, ErrorRepresentation::Html)
        && e.forced_status.is_none()
    {
        let mut resp = Redirect::to("/admin/login").into_response();
        resp.extensions_mut().insert(UnauthenticatedRedirectToLogin);
        return resp;
    }

    // RFC 155 D2/R2, item 4 §4 item 3's last bullet (dispatched
    // 2026-12-15): `class_a_body` found, inside a command's own
    // transaction, that the acting console account holds the `Admin`
    // role but no second factor. Nothing was written. Redirect to the
    // account page's two-factor section for a `GET` and a `POST` alike
    // -- a plain `Redirect` answers both, since the response carries no
    // method of its own.
    if matches!(
        e.inner,
        CoreError::Store(sui_id_store::StoreError::ConsoleFactorRequired)
    ) && matches!(e.representation, ErrorRepresentation::Html)
        && e.forced_status.is_none()
    {
        return Redirect::to("/me/security/overview").into_response();
    }

    let status = e.forced_status.unwrap_or_else(|| {
        StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    });
    // Per-status titles previously fed a manual error-page renderer;
    // RFC 042 replaced that path with `sui_id_web::render_error`,
    // which derives the title from the status code internally. The
    // local mapping is no longer needed.
    let status_u16 = status.as_u16();
    // Rendered in the default language here; the response edge
    // ([`crate::error_locale::middleware`]) renders it again in the
    // person's own, which only the request can tell.
    let request_id = crate::request_id::current();
    let body = sui_id_web::render_error(
        status_u16,
        &request_id,
        Default::default(),
        e.forbidden_reason,
    );
    let mut resp = (status, Html(body)).into_response();
    resp.extensions_mut().insert(ErrorPageToLocalize {
        status: status_u16,
        request_id,
        forbidden_reason: e.forbidden_reason,
    });
    if let Some(secs) = e.retry_after_secs
        && let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    resp
}

fn build_api_error(err: &CoreError, request_id: &str, code: ApiErrorCode) -> ApiError {
    let mut payload = ApiError::new(code, safe_user_message(err), request_id.to_owned());
    if let CoreError::Protocol {
        code: pe,
        description,
    } = err
    {
        payload = payload.with_protocol_code(pe.as_str());
        payload.message = description.clone();
    }
    payload
}

/// Produce a message suitable for surfacing in API or HTML responses.
/// Internal failures are deliberately collapsed to a generic phrasing.
fn safe_user_message(err: &CoreError) -> String {
    match err {
        CoreError::InvalidCredentials | CoreError::Unauthenticated => {
            "Authentication is required.".into()
        }
        CoreError::Forbidden => "You are not allowed to perform this action.".into(),
        CoreError::NotFound => "The requested resource does not exist.".into(),
        CoreError::Conflict(msg) => msg.clone(),
        CoreError::BadRequest(msg) => msg.clone(),
        // RFC 150 R2 review, D6: this generic, English-only path is a
        // fallback for any caller that does not localize the error
        // itself (the create-user and rename handlers do, via
        // `username_conflict_refusal`).
        CoreError::UsernameInUse => "This username is already in use.".into(),
        CoreError::UsernameReserved => "This username was used before and is reserved.".into(),
        // RFC 151: this generic, English-only path is a fallback for
        // any caller that does not localize the error itself (the
        // reset/self-service-change handlers do, via their own flash).
        CoreError::PasswordTooShort { min_len } => {
            format!("Password must be at least {min_len} characters.")
        }
        CoreError::PasswordTooLong { max_len } => {
            format!("Password must be at most {max_len} characters.")
        }
        // RFC 003 requirement 3: this generic, English-only path is a
        // fallback for any caller that does not localize the error
        // itself (the setup wizard, self-service change, and
        // forgot-password/admin-link completion pages do, via
        // `password_breach_refusal`).
        CoreError::PasswordBreached => "This password appears in a known breach.".into(),
        CoreError::InvalidEmailAddress => "The email address is not valid.".into(),
        CoreError::NotInitialized => "This server has not been initialized yet.".into(),
        CoreError::AlreadyInitialized => "This server is already initialized.".into(),
        CoreError::Protocol { description, .. } => description.clone(),
        CoreError::Store(_)
        | CoreError::Password
        | CoreError::Jwt
        | CoreError::Internal
        | CoreError::ConfigError(_) => "An internal error occurred.".into(),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "errors/tests.rs"]
mod tests;
