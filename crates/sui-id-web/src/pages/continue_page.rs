//! The continue page (RFC 153 D3).
//!
//! A browser applies `form-action 'self'` to every redirect that
//! follows a form submission, so a 303 that leaves sui-id's origin
//! after a sign-in or consent form never arrives. This page breaks
//! the chain instead: a 200 response, outside `form-action`'s reach,
//! that moves on to `dest` by itself (`Refresh`, set by the caller)
//! and offers a link for a browser that does not honour it.

use super::common::*;
use leptos::prelude::*;

pub fn render_continue_page(
    dest: &str,
    client_name: Option<&str>,
    lang: sui_id_i18n::Locale,
) -> String {
    let t = lang.strings();
    let heading = match client_name {
        Some(name) => (t.continue_heading_named)(name),
        None => t.continue_heading_unnamed.to_owned(),
    };
    let dest = dest.to_owned();
    render(move || {
        let title = heading.clone();
        view! {
            <crate::layout::AuthShell title=title lang=lang>
                <div class="auth-card">
                    <h1>{heading.clone()}</h1>
                    <p class="muted">{t.continue_body}</p>
                    <p>
                        <a href=dest.clone() class="button">{t.continue_link}</a>
                    </p>
                </div>
            </crate::layout::AuthShell>
        }
    })
}
