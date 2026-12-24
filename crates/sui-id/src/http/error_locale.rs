//! RFC 042 §2: render an HTML error page in the person's own language.
//!
//! Every HTML error page is marked [`ErrorPageToLocalize`]. This layer,
//! which still holds the request's language headers, resolves the
//! language the way every page does and renders the page again. JSON
//! and OAuth-wire responses carry no mark and pass through untouched.
//!
//! RFC 108 C5: the sign-in redirect is marked
//! [`UnauthenticatedRedirectToLogin`] instead, carrying the request's own
//! path and query forward as `?next=` -- validated the same way every
//! other `next=` site validates one, through `same_site_return_path`.
//! Stage 1 check fix round F1: only a `GET` is a page that was opened,
//! and so only a `GET`'s own path and query is ever a candidate to
//! carry forward this way -- a form that was sent carries nothing,
//! since replaying it as a `GET` against a different route is not the
//! same action the person asked for.
//!
//! RFC 108 C8: a request this router never matches (404), a method a
//! matched route doesn't answer (405), a query string or body a
//! handler's own extractor rejects (400, 415, 422) never reaches a
//! handler at all -- axum answers all of these itself, in a plain-text
//! body in none of sui-id's own wire formats. Catch whatever reaches
//! here still in that shape (nothing marked it, and it isn't already
//! HTML) and render it as the same page
//! [`crate::errors::html_error_response`] renders for everything else.
//! The three OAuth wire endpoints are carved out earlier, by
//! [`crate::oauth_wire_fallback`], into their own format -- by the time
//! a response from those routes reaches here, it is already
//! `application/json` and this layer leaves it alone.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::AppState;
use crate::errors::{ErrorPageToLocalize, UnauthenticatedRedirectToLogin};

pub async fn middleware(State(app): State<AppState>, req: Request, next: Next) -> Response {
    // Keep only what the language order reads: the cookies (session and
    // language) and `Accept-Language`.
    let mut headers = HeaderMap::new();
    for name in [header::COOKIE, header::ACCEPT_LANGUAGE] {
        for value in req.headers().get_all(&name) {
            headers.append(name.clone(), value.clone());
        }
    }
    let original = (req.method() == axum::http::Method::GET)
        .then(|| req.uri().path_and_query().map(|pq| pq.as_str().to_owned()))
        .flatten();
    let form_sent = form_sent(req.method(), req.uri().path());
    let mut resp = next.run(req).await;
    if let Some(mark) = resp.extensions_mut().remove::<ErrorPageToLocalize>() {
        let lang = crate::handlers::resolve_request_locale(&app, &headers).await;
        *resp.body_mut() = Body::from(sui_id_web::render_error(
            mark.status,
            &mark.request_id,
            lang,
            mark.forbidden_reason,
        ));
        resp.headers_mut().remove(header::CONTENT_LENGTH);
    }
    if resp
        .extensions_mut()
        .remove::<UnauthenticatedRedirectToLogin>()
        .is_some()
    {
        if let Some(next_path) = original.as_deref()
            && crate::same_site_return_path::same_site_return_path(next_path).is_some()
            && let Ok(value) = HeaderValue::from_str(&format!(
                "/admin/login?next={}",
                percent_encoding::utf8_percent_encode(
                    next_path,
                    percent_encoding::NON_ALPHANUMERIC
                )
            ))
        {
            resp.headers_mut().insert(header::LOCATION, value);
        } else if form_sent {
            resp.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_static("/admin/login?msg=not_saved"),
            );
        }
    }
    // RFC 108 C8: a raw axum rejection that reached here untouched --
    // not already rendered as HTML by `html_error_response` (it always
    // sets this same content type) and not already a JSON wire-format
    // response (`oauth_wire_fallback`, or a JSON API error).
    let already_handled = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html") || v.starts_with("application/json"));
    if !already_handled
        && matches!(
            resp.status(),
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::UNPROCESSABLE_ENTITY
        )
    {
        let status = resp.status();
        let lang = crate::handlers::resolve_request_locale(&app, &headers).await;
        let request_id = crate::request_id::current();
        *resp.body_mut() = Body::from(sui_id_web::render_error(
            status.as_u16(),
            &request_id,
            lang,
            Default::default(),
        ));
        resp.headers_mut().remove(header::CONTENT_LENGTH);
        if let Ok(value) = HeaderValue::from_str("text/html; charset=utf-8") {
            resp.headers_mut().insert(header::CONTENT_TYPE, value);
        }
    }
    resp
}

/// A form was sent, to an address outside the sign-in steps
/// themselves -- a pure predicate over the pieces of the request this
/// decision actually needs, so it can be checked directly rather than
/// only through whichever route happens to exercise it today.
fn form_sent(method: &axum::http::Method, path: &str) -> bool {
    *method == axum::http::Method::POST && !path.starts_with("/admin/login")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "error_locale/tests.rs"]
mod tests;
