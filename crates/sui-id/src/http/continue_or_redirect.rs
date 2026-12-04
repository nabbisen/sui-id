//! The chooser (RFC 153 D2): the one function every form exit that
//! can lead to another origin calls, instead of building its own
//! redirect.
//!
//! `dest` is the handler's own already-decided destination -- the
//! exact value that, before RFC 153, went straight into `Location`.
//! It is never raw, unvalidated user input: every caller has already
//! run it through `same_site_return_path` (for a sui-id-relative
//! path) or built it from a validated client record (for the
//! client's own redirect_uri, always an absolute URL and so never
//! starting with `/`).
//!
//! `dest` under `/oauth2/`, or an absolute URL, gets the continue
//! page. Everything else -- `/admin`, `/me/security/...` -- keeps
//! today's 303, so a console sign-in is unchanged.

use axum::http::{HeaderName, HeaderValue, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use sui_id_core::errors::CoreError;
use sui_id_i18n::Locale;

use crate::errors::HttpError;

const REFRESH: HeaderName = HeaderName::from_static("refresh");

/// `true` when `dest` is a destination this RFC must not 303 to
/// directly: a sui-id path under `/oauth2/`, or an absolute URL (a
/// client's redirect_uri -- `same_site_return_path` never produces
/// one, so any value not starting with `/` is one by construction).
fn leads_to_another_origin(dest: &str) -> bool {
    dest.starts_with("/oauth2/") || !dest.starts_with('/')
}

/// Build the response for a form exit whose destination may be, or
/// lead to, another origin.
///
/// `client_name` is `Some` only when a registered client was named
/// for this destination; a raw, unvalidated value (an unknown
/// `client_id`, say) must never be passed here (RFC 153 D3).
pub fn continue_or_redirect(dest: &str, client_name: Option<&str>, lang: Locale) -> Response {
    if !leads_to_another_origin(dest) {
        return Redirect::to(dest).into_response();
    }
    // RFC 153 D4: DEST takes no input of its own. If it cannot be a
    // header value (stray control bytes -- the same case `Redirect`
    // itself would otherwise answer with a bare, unstyled 500 for,
    // per `response/redirect.rs`'s own `IntoResponse`), answer with
    // the existing HTML error page instead of reproducing that.
    let Ok(refresh) = HeaderValue::from_str(&format!("0;url={dest}")) else {
        return HttpError::html(CoreError::Internal)
            .with_lang(lang)
            .into_response();
    };
    let body = sui_id_web::render_continue_page(dest, client_name, lang);
    let mut resp = Html(body).into_response();
    resp.headers_mut().insert(REFRESH, refresh);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "continue_or_redirect/tests.rs"]
mod tests;
