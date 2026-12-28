//! Admin panel and login handlers.
//!
//! Split per screen domain (RFC 066, v0.47.1). The original
//! `admin.rs` was 1531 LOC and well over the spec's 500-LOC ceiling;
//! it now exists as this umbrella plus per-domain submodules.
//!
//! External callers (routes wired in `crate::router`) still reach
//! handlers through `crate::handlers::admin::handler_name` — each
//! submodule's `pub` items are flattened into the admin namespace
//! by the `pub use {submodule}::*;` re-exports below.
//!
//! Rust 2018+ module style is used throughout — this file is the
//! umbrella; submodules live in `admin/` as sibling .rs files. No
//! `mod.rs`.

use crate::state::AppState;
use axum::http::{HeaderValue, header};
use axum::response::Response;

#[path = "admin/audit.rs"]
mod audit;
#[path = "admin/auth.rs"]
pub(crate) mod auth;
#[path = "admin/clients.rs"]
pub(crate) mod clients;
#[path = "admin/dashboard.rs"]
mod dashboard;
#[path = "admin/federation_providers.rs"]
mod federation_providers;
#[path = "admin/forms.rs"]
pub mod forms;
#[path = "admin/signing_keys.rs"]
mod signing_keys;
#[path = "admin/users.rs"]
mod users;
#[path = "admin/webauthn.rs"]
pub(crate) mod webauthn;

pub use audit::*;
pub use auth::*;
pub use clients::*;
pub use dashboard::*;
pub use federation_providers::*;
pub use forms::{ConfirmedForm, ConfirmedReasonForm, CsrfOnlyForm, DisableForm};
pub use signing_keys::*;
pub use users::*;
pub use webauthn::*;

// ---------- umbrella-level helpers ----------

/// RFC 104 fix round 1, items 2 and 3: the one place a page turns a
/// resolved id into display text, for a target or an actor alike.
///
/// An actor is always a real account id or absent — never the
/// ambiguous shape a target can have — so it is nameable whenever
/// present. A target is nameable only when
/// `sui_id_store::registry::target_is_nameable` says so for *this
/// row's own* action and note: a typed-text `auth.login.failure` row
/// must never show a name it merely shares the text of with some
/// other, genuine row on the same page (that sharing is exactly
/// evidence item 5's fault — the lookup is batched by text, but
/// whether to use it is decided per row, here).
pub(crate) fn resolved_actor_name(
    names: &std::collections::HashMap<String, sui_id_store::repos::audit_target_names::TargetName>,
    actor: Option<sui_id_shared::ids::UserId>,
    status_deleted: &'static str,
) -> Option<String> {
    let id = actor?;
    names
        .get(&id.to_string())
        .map(|n| format_resolved_name(n, status_deleted))
}

pub(crate) fn resolved_target_name(
    names: &std::collections::HashMap<String, sui_id_store::repos::audit_target_names::TargetName>,
    action: &str,
    target: Option<&str>,
    note: Option<&str>,
    status_deleted: &'static str,
) -> Option<String> {
    let target = target?;
    if !sui_id_store::registry::target_is_nameable(action, note) {
        return None;
    }
    names
        .get(target)
        .map(|n| format_resolved_name(n, status_deleted))
}

fn format_resolved_name(
    n: &sui_id_store::repos::audit_target_names::TargetName,
    status_deleted: &'static str,
) -> String {
    if n.deleted {
        format!("{} ({})", n.name, status_deleted)
    } else {
        n.name.clone()
    }
}

/// Attach a `Set-Cookie` header for the CSRF token to a response.
///
/// Used by every screen that renders a form (login, settings, user
/// detail, etc.). Lives at the umbrella level because moving it into
/// a submodule would force every sibling to `use super::with_csrf_cookie`
/// and lose nothing in clarity — this helper has no internal state.
pub(crate) fn with_csrf_cookie(mut resp: Response, app: &AppState, token: &str) -> Response {
    let cookie = crate::csrf::csrf_cookie(token.to_owned(), app.config.server.cookie_secure);
    if let Ok(v) = HeaderValue::from_str(&cookie.to_string()) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// Render an `otpauth://` URI as an inline SVG QR code for the MFA
/// enrolment screen (TOTP setup, RFC 040).
///
/// Called only through the public wrapper below, by
/// `crate::handlers::me_security::mfa_enroll_start`.
fn render_qr_svg(uri: &str) -> String {
    use qrcode::QrCode;
    use qrcode::render::svg;
    match QrCode::new(uri.as_bytes()) {
        Ok(code) => code
            .render::<svg::Color>()
            .min_dimensions(220, 220)
            .quiet_zone(true)
            .build(),
        Err(_) => "<p class=\"muted\">QR rendering failed; use the secret key below instead.</p>"
            .to_string(),
    }
}

/// Public re-export of the QR-render helper for the self-service
/// MFA enrolment handler (RFC 055). The private `render_qr_svg`
/// stays module-internal; this wrapper exposes it without leaking
/// the rendering detail.
pub fn render_qr_svg_pub(uri: &str) -> String {
    render_qr_svg(uri)
}
