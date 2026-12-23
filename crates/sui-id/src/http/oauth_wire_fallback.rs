//! RFC 108 C8: a malformed request to `/oauth2/token`, `/oauth2/revoke`
//! or `/oauth2/introspect` -- wrong `Content-Type`, unparsable form body,
//! or a wrong method -- never reaches the handler at all: axum's own
//! `Form` extractor rejects it first, with a plain-text body in none of
//! sui-id's own wire formats. Every real handler failure on these three
//! already answers in RFC 6749 §5.2 JSON through [`crate::errors::HttpError::oauth`];
//! this layer catches only what axum's extractors reject before that
//! code ever runs, and gives it the same shape: `400` +
//! `{"error":"invalid_request"}` + `Cache-Control: no-store`.
//!
//! Scoped to exactly these three routes via `MethodRouter::layer`, not
//! applied router-wide -- a malformed request anywhere else gets
//! [`crate::error_locale`]'s HTML page instead.

use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

pub async fn middleware(req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    let status = resp.status();
    let already_oauth_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if already_oauth_json
        || !matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::UNPROCESSABLE_ENTITY
        )
    {
        return resp;
    }
    let mut out = (
        StatusCode::BAD_REQUEST,
        axum::Json(crate::errors::OAuthErrorBody {
            error: "invalid_request",
            error_description: None,
        }),
    )
        .into_response();
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "oauth_wire_fallback/tests.rs"]
mod tests;
