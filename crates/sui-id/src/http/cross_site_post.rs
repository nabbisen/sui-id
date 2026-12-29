//! RFC 097 stage 2 held fix §2.A: refuse a `POST` the browser's own
//! `Sec-Fetch-Site` header says came from another website.
//!
//! `SameSite=Lax` cookies already stop the textbook version of this
//! (a cross-site top-level `POST` that smuggles the session cookie into
//! a state-changing request), but that protection is a side effect of a
//! cookie attribute, not a check this app makes itself. A browser new
//! enough to send `Sec-Fetch-Site` lets us check the thing directly:
//! sui-id refuses any `POST` whose header is present and is not
//! `same-origin` or `none` -- not only the known cross-site values
//! (`cross-site`, `same-site`), but any future label this app does not
//! yet recognize either, before any handler -- including the admin
//! console's own [`crate::csrf`] double-submit check -- ever runs. A
//! request with no `Sec-Fetch-Site` header at all (an older browser, or
//! a non-browser client) passes through unchanged, exactly as it does
//! today.
//!
//! Five OAuth2 protocol endpoints are exempt, kept here in one list: a
//! confidential or public client calls these directly, not from a page
//! sui-id rendered, so there is no same-origin relationship to check.
//! Anything else that becomes a `POST` later is covered automatically
//! -- this list is the only place that needs to grow.

use axum::extract::Request;
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Routes a browser never reaches by submitting one of sui-id's own
/// forms: an OAuth2 client calls these directly. Exempt from the
/// same-origin check for that reason.
const EXEMPT_POST_PATHS: &[&str] = &[
    "/oauth2/token",
    "/oauth2/register",
    "/oauth2/introspect",
    "/oauth2/revoke",
    "/oauth2/userinfo",
];

pub async fn middleware(req: Request, next: Next) -> Response {
    if req.method() == Method::POST
        && !EXEMPT_POST_PATHS.contains(&req.uri().path())
        && is_cross_site(&req)
    {
        tracing::warn!(
            path = %req.uri().path(),
            "refused a POST whose Sec-Fetch-Site header said it came from another website"
        );
        return crate::errors::HttpError::html_403_cross_site_form().into_response();
    }
    next.run(req).await
}

/// `None` (no header at all) and the two values a same-origin
/// submission ever carries (`same-origin`, `none`) pass; every other
/// value -- `cross-site`, `same-site`, or a future label this app does
/// not yet know about -- is refused. Fail closed on the unrecognized
/// case, not open.
fn is_cross_site(req: &Request) -> bool {
    match req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        None | Some("same-origin") | Some("none") => false,
        Some(_) => true,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "cross_site_post/tests.rs"]
mod tests;
