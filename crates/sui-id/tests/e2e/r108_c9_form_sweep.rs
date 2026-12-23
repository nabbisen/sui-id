//! RFC 108 C9: a guard that walks every console page reachable from
//! `/admin` and `/me/security`, as actually rendered, and submits every
//! distinct "just click submit" POST form it finds there once -- a
//! plainer Rust stand-in for
//! `rfcs/handoffs/108-client-confirm-screens/evidence-0.101.0/form-sweep.py`
//! (the sketch the architect measured 0.100.0's dead buttons with, not a
//! design copied here). "Just click submit" means every field on the
//! form is a hidden or submit input -- a form asking for typed or
//! chosen input (text, password, checkbox, select) is read, but never
//! submitted with made-up values, since refusing an empty required
//! field is expected, not a dead button.
//!
//! A submission answering with `200`, `303`, or `302` passes (a render,
//! a success redirect, or a step-up/other redirect are all live
//! buttons). Anything else is named in the panic message.
//!
//! **Closure condition**: run once against the commit *before* commit 1
//! of the 0.101.0 stage 1 dispatch (0.100.0's own released pages) and
//! confirm it reports the three known-dead buttons: client disable,
//! client enable, and the signing-key rotate form posting with no
//! `_confirmed` field. See that run's transcript in the stage 1 return.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use sui_id::{AppState, build_router};
use sui_id_core::password::hash_password;
use sui_id_shared::ids::ClientId;
use sui_id_store::models::{ClientRow, ConsentPolicy, RegistrationSource, TokenEndpointAuthMethod};
use sui_id_store::repos::clients;
use tower::ServiceExt;

async fn seed_client(state: &AppState, name: &str, is_disabled: bool) -> ClientId {
    let id = ClientId::new();
    let now = Utc::now();
    let row = ClientRow {
        id,
        name: name.into(),
        confidential: true,
        secret_hash: Some(
            hash_password("a-plausible-client-secret-00")
                .await
                .expect("hash"),
        ),
        redirect_uris: vec!["https://rp.test/cb".into()],
        allowed_scopes: "openid".into(),
        post_logout_redirect_uris: vec![],
        is_disabled,
        is_deleted: false,
        consent_policy: ConsentPolicy::default(),
        registered_via: RegistrationSource::default(),
        logo_uri: None,
        homepage_uri: None,
        privacy_policy_uri: None,
        tos_uri: None,
        token_endpoint_auth_method: Some(TokenEndpointAuthMethod::ClientSecretPost),
        grant_types: None,
        response_types: None,
        created_at: now,
        updated_at: now,
    };
    clients::create(&state.db, &row).await.expect("seed client");
    id
}

// ---------- a minimal, Leptos-SSR-shaped form/link scanner ----------
// Not a general HTML parser: double-quoted attributes, no nesting of
// the tags it looks for, matching this project's own SSR output (the
// same simplifying assumptions `form-sweep.py`'s own `HTMLParser`
// subclass makes).

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(&tag[start..start + end])
}

struct FoundForm {
    action: String,
    fields: Vec<(String, String)>,
    /// `false` once any field needs real, typed or chosen input this
    /// sweep cannot supply -- such a form is read, but never submitted.
    simple: bool,
    button_text: String,
}

fn tag_slice(s: &str, start: usize) -> &str {
    let end = s[start..]
        .find('>')
        .map(|i| start + i + 1)
        .unwrap_or(s.len());
    &s[start..end]
}

fn extract_forms(html: &str) -> Vec<FoundForm> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<form") {
        let open_tag = tag_slice(rest, start);
        let body_start = start + open_tag.len();
        let close_rel = rest[body_start..].find("</form>");
        let close = close_rel.map(|i| body_start + i).unwrap_or(rest.len());
        let body = &rest[body_start..close];
        let method = attr(open_tag, "method")
            .unwrap_or("get")
            .to_ascii_lowercase();
        if method == "post" {
            let action = attr(open_tag, "action").unwrap_or("").to_owned();
            let mut fields = Vec::new();
            let mut simple = true;
            let mut ir = body;
            while let Some(s) = ir.find("<input") {
                let tag = tag_slice(ir, s);
                ir = &ir[s + tag.len()..];
                let Some(name) = attr(tag, "name") else {
                    continue;
                };
                let typ = attr(tag, "type").unwrap_or("text");
                match typ {
                    "hidden" | "submit" => {
                        fields.push((name.to_owned(), attr(tag, "value").unwrap_or("").to_owned()));
                    }
                    _ => simple = false,
                }
            }
            if body.contains("<select") || body.contains("<textarea") {
                simple = false;
            }
            let button_text = match body.find("<button") {
                Some(bs) => {
                    let open = tag_slice(body, bs);
                    let be = bs + open.len();
                    let bclose = body[be..]
                        .find("</button>")
                        .map(|i| be + i)
                        .unwrap_or(body.len());
                    body[be..bclose]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                }
                None => String::new(),
            };
            out.push(FoundForm {
                action,
                fields,
                simple,
                button_text,
            });
        }
        rest = &rest[close.saturating_add("</form>".len()).min(rest.len())..];
        if close == rest.len() && close_rel.is_none() {
            break;
        }
    }
    out
}

fn extract_links(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<a ") {
        let tag = tag_slice(rest, start);
        if let Some(href) = attr(tag, "href") {
            out.push(href.to_owned());
        }
        rest = &rest[start + tag.len()..];
    }
    out
}

/// Normalizes a path's UUID-shaped segments to `{id}`, so two rows of
/// the same kind of thing produce one dedup key, the same way
/// `form-sweep.py`'s own `re.sub` does.
fn normalize_ids(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.len() == 36 && seg.chars().filter(|c| *c == '-').count() == 4 {
                "{id}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
async fn every_simple_confirm_form_reachable_from_admin_and_me_security_submits_cleanly() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    seed_client(&state, "r108-c9-enabled-client", false).await;
    seed_client(&state, "r108-c9-disabled-client", true).await;

    let router = build_router(state.clone());
    let mut jar: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    jar.insert("sui_id_session".to_owned(), session);

    fn jar_header(jar: &std::collections::HashMap<String, String>) -> String {
        jar.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn absorb_set_cookie(
        jar: &mut std::collections::HashMap<String, String>,
        headers: &axum::http::HeaderMap,
    ) {
        for v in headers.get_all(header::SET_COOKIE) {
            let Ok(raw) = v.to_str() else { continue };
            let Some((pair, _)) = raw.split_once(';') else {
                continue;
            };
            if let Some((name, value)) = pair.split_once('=') {
                jar.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    async fn get(
        router: &axum::Router,
        jar: &mut std::collections::HashMap<String, String>,
        path: &str,
    ) -> (StatusCode, Option<String>, String) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::COOKIE, jar_header(jar))
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("GET");
        absorb_set_cookie(jar, resp.headers());
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        (status, location, body)
    }

    let mut seen = std::collections::HashSet::new();
    let mut todo = vec!["/admin".to_owned(), "/me/security/overview".to_owned()];
    // (normalized action+csrf-free key, page it was found on, the form itself)
    let mut forms: Vec<(String, String, FoundForm)> = Vec::new();

    while let Some(path) = todo.pop() {
        let key = path.split(['?', '#']).next().unwrap_or(&path).to_owned();
        if seen.contains(&key)
            || key.contains("logout")
            || !(key.starts_with("/admin") || key.starts_with("/me"))
        {
            continue;
        }
        seen.insert(key.clone());
        if seen.len() > 160 {
            break;
        }
        let (status, location, body) = get(&router, &mut jar, &path).await;
        if status.is_redirection() {
            if let Some(loc) = location {
                todo.push(loc);
            }
            continue;
        }
        if status != StatusCode::OK {
            continue;
        }
        for href in extract_links(&body) {
            if !href.is_empty() {
                todo.push(href);
            }
        }
        for f in extract_forms(&body) {
            let dedup_key = format!(
                "{}|{}",
                normalize_ids(&f.action),
                f.button_text.to_ascii_lowercase()
            );
            if forms.iter().any(|(k, ..)| *k == dedup_key) {
                continue;
            }
            forms.push((dedup_key, key.clone(), f));
        }
    }

    assert!(
        seen.len() > 10,
        "the sweep must reach a meaningful page count, got {}",
        seen.len()
    );
    assert!(
        forms.iter().any(|(k, ..)| k.contains("rotate-secret")),
        "the sweep must reach the seeded client's rotate-secret confirm form"
    );
    // RFC 108 R9: the guard must also fail when a page is added that it
    // cannot reach -- not just when a reached page's own form is broken.
    // A page with no incoming link from anywhere this sweep visits would
    // otherwise go unmissed, so the three confirm pages this dispatch
    // adds are named here explicitly, not left to how the crawl happens
    // to discover them.
    for must_reach in [
        "/admin/clients/{id}/disable-confirm",
        "/admin/clients/{id}/enable-confirm",
        "/admin/clients/{id}/rotate-secret-confirm",
    ] {
        assert!(
            seen.iter().any(|p| normalize_ids(p) == must_reach),
            "the sweep never reached {must_reach} -- it has no link the crawl could follow"
        );
    }

    // Destructive or order-sensitive actions run last, so they cannot
    // disturb a sibling form's own target resource first (the same
    // precaution `form-sweep.py`'s own sort key takes).
    forms.sort_by_key(|(k, ..)| {
        (
            k.contains("logout"),
            k.contains("revoke-all") || k.contains("/delete") || k.contains("mfa/disable"),
        )
    });

    let mut broken = Vec::new();
    for (key, page, f) in &forms {
        if !f.simple {
            continue;
        }
        let body: String = f
            .fields
            .iter()
            .map(|(k, v)| format!("{k}={}", utf8_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&f.action)
                    .header(header::COOKIE, jar_header(&jar))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("POST");
        absorb_set_cookie(&mut jar, resp.headers());
        let status = resp.status();
        if !matches!(
            status,
            StatusCode::OK | StatusCode::SEE_OTHER | StatusCode::FOUND
        ) {
            let location = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            broken.push(format!(
                "{status} | {key} | on {page} -> {} | location={location}",
                f.action
            ));
        }
    }

    assert!(
        broken.is_empty(),
        "dead buttons found:\n{}",
        broken.join("\n")
    );
}
