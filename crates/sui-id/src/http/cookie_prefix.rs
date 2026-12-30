//! RFC 097 stage 2 §2.B: when `cookie_secure` is on, every
//! cookie of ours crosses the edge under a `__Host-` prefixed name.
//!
//! A browser enforces `__Host-` itself: it refuses to store a cookie
//! under that name unless the response that set it was `Secure`, had
//! `Path=/`, and carried no `Domain` attribute -- which also means only
//! the exact host that terminated the TLS connection could have set it.
//! A sibling subdomain sharing the same registrable domain (and able to
//! plant an ordinary cookie for it) cannot plant one under a `__Host-`
//! name. This is the layer that makes that true without widening every
//! cookie reader in the app: each one keeps reading and writing the
//! plain name (`sui_id_session`, `sui_id_csrf`, ...) it always has; this
//! is the one place, right at the edge, that translates between the two
//! forms.
//!
//! - Incoming `Cookie` header: `__Host-sui_id_x` becomes `sui_id_x`. A
//!   *plain* `sui_id_x` -- one not under the `__Host-` form -- is
//!   dropped rather than passed through: with `cookie_secure` on, the
//!   only legitimate source of that name is this same layer's own
//!   translation, so an un-prefixed one arriving on the wire is, at
//!   best, stale, and at worst, planted by something that is not this
//!   site. Any other cookie (one that is not ours) passes through
//!   untouched.
//! - Outgoing `Set-Cookie` header: `sui_id_x=...` becomes
//!   `__Host-sui_id_x=...`, with `Path=/` and `Secure` forced and any
//!   `Domain` attribute dropped, regardless of what the handler that
//!   built it asked for. Every other attribute (`HttpOnly`, `SameSite`,
//!   `Max-Age`, `Expires`) is kept as given -- including a clearing
//!   `Max-Age=0`, so a handler that clears a cookie at its own
//!   (possibly narrower) `Path` still clears the one the browser
//!   actually holds, since this layer rewrites every one of our
//!   cookies to `Path=/` on the way out, set or cleared alike.
//!
//! With `cookie_secure` off (the default, and every non-HTTPS
//! deployment), this layer does nothing: `__Host-` requires `Secure`,
//! which is meaningless to promise over plain HTTP.
//!
//! Applied once in [`crate::router`], outermost of the three --
//! outside both `cross_site_post` and `error_locale` -- so every reader of the incoming cookies
//! -- `error_locale`'s own copy included -- and every handler, down to
//! the two places in `/oauth2/logout` that parse the `Cookie` header
//! and build a `Set-Cookie` string by hand rather than through
//! [`axum_extra::extract::cookie::CookieJar`] -- sees the same plain
//! names on the way in and is free to build whatever `Set-Cookie`
//! string it likes on the way out; this layer rewrites the header
//! bytes after the fact either way.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;
use cookie::Cookie;

use crate::AppState;

const OUR_PREFIX: &str = "sui_id_";
const HOST_PREFIX: &str = "__Host-";

pub async fn middleware(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    if !app.config.server.cookie_secure {
        return next.run(req).await;
    }
    rewrite_incoming(req.headers_mut());
    let mut resp = next.run(req).await;
    rewrite_outgoing(resp.headers_mut());
    resp
}

/// `__Host-sui_id_x` -> `sui_id_x`; a plain `sui_id_x` is dropped;
/// anything else passes through. A proxy may forward more than one
/// `Cookie` header; every one of them is read, not only the first, and
/// all are replaced by the single header this rewrite writes back. A
/// header whose bytes are not a valid header string is dropped as a
/// whole, since nothing can be read from it.
fn rewrite_incoming(headers: &mut HeaderMap) {
    let raws: Vec<String> = headers
        .get_all(header::COOKIE)
        .into_iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect();
    let mut kept: Vec<String> = Vec::new();
    for raw in raws {
        for parsed in Cookie::split_parse(raw) {
            let Ok(c) = parsed else { continue };
            let name = c.name();
            if let Some(rest) = name.strip_prefix(HOST_PREFIX)
                && rest.starts_with(OUR_PREFIX)
            {
                kept.push(format!("{rest}={}", c.value()));
                continue;
            }
            if name.starts_with(OUR_PREFIX) {
                continue;
            }
            kept.push(format!("{name}={}", c.value()));
        }
    }
    headers.remove(header::COOKIE);
    if kept.is_empty() {
        return;
    }
    if let Ok(v) = HeaderValue::from_str(&kept.join("; ")) {
        headers.insert(header::COOKIE, v);
    }
}

/// `sui_id_x=...` -> `__Host-sui_id_x=...`, with `Path=/` and `Secure`
/// forced and any `Domain` dropped; every other `Set-Cookie` passes
/// through untouched.
fn rewrite_outgoing(headers: &mut HeaderMap) {
    let originals: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .into_iter()
        .cloned()
        .collect();
    if originals.is_empty() {
        return;
    }
    headers.remove(header::SET_COOKIE);
    for orig in originals {
        let rewritten = orig
            .to_str()
            .ok()
            .and_then(|s| Cookie::parse(s.to_owned()).ok())
            .filter(|c| c.name().starts_with(OUR_PREFIX))
            .and_then(|c| {
                let mut c = c.into_owned();
                c.set_name(format!("{HOST_PREFIX}{}", c.name()));
                c.set_path("/");
                c.set_secure(true);
                c.unset_domain();
                HeaderValue::from_str(&c.to_string()).ok()
            });
        match rewritten {
            Some(v) => headers.append(header::SET_COOKIE, v),
            None => headers.append(header::SET_COOKIE, orig),
        };
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "cookie_prefix/tests.rs"]
mod tests;
