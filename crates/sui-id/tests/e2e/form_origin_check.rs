//! RFC 097 stage 2 held fix §2.A: sui-id accepts a console form only
//! from its own pages.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`]. The unit tests for the pure logic of the layer
//! live beside `cross_site_post.rs`; the tests here drive the real
//! router, since the layer only does anything as part of the full
//! middleware stack.

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use std::collections::BTreeSet;
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;

const EXEMPT_POST_PATHS: &[&str] = &[
    "/oauth2/token",
    "/oauth2/register",
    "/oauth2/introspect",
    "/oauth2/revoke",
    "/oauth2/userinfo",
];

/// The exact refusal copy (`en.rs`'s `error_403_cross_site_body`).
/// Asserting on it, rather than on the status alone, distinguishes a
/// real refusal from some unrelated 403 a route might also answer
/// with.
const CROSS_SITE_REFUSAL_MARKER: &str = "This form was sent from another website";

/// A route path as the router's own source names it (`{id}`, `{*path}`)
/// is not a URI a request can actually carry; substitute a concrete
/// segment. The substituted value never has to resolve to a real
/// resource -- the layer under test runs before route matching, so it
/// answers (or doesn't) before whether the path 404s is ever decided.
fn concretize(path: &str) -> String {
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            for c2 in chars.by_ref() {
                if c2 == '}' {
                    break;
                }
            }
            out.push('x');
        } else {
            out.push(c);
        }
    }
    out
}

async fn post(
    state: &AppState,
    path: &str,
    sec_fetch_site: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Vec<(header::HeaderName, HeaderValue)>, String) {
    // The server default locale is `ja`; force `en` so the refusal-page
    // marker check below is reliable regardless of which locale a given
    // test server happens to default to.
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::ACCEPT_LANGUAGE, "en");
    if let Some(v) = sec_fetch_site {
        req = req.header("sec-fetch-site", v);
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("valid request"))
        .await
        .expect("infallible service");
    let status = resp.status();
    let headers: Vec<_> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    (status, headers, body)
}

/// The fault table's own row: every `POST` in the router except the
/// five is refused with `cross-site` and with `same-site`; the list of
/// routes to check comes from the router's own source, not a hand-kept
/// copy of it.
#[tokio::test]
async fn every_post_route_except_the_five_refuses_a_cross_site_submission() {
    let state = test_app();
    let post_paths: BTreeSet<String> = crate::r120_routes::routes()
        .into_iter()
        .filter(|(method, _, _)| method == "POST")
        .map(|(_, path, _)| path)
        .collect();
    assert!(
        post_paths.len() > 20,
        "sanity: the router should have well over 20 POST routes, got {}",
        post_paths.len()
    );
    for path in &post_paths {
        let concrete = concretize(path);
        let exempt = EXEMPT_POST_PATHS.contains(&path.as_str());
        for label in ["cross-site", "same-site"] {
            let (status, _, body) = post(&state, &concrete, Some(label), None).await;
            let refused =
                status == StatusCode::FORBIDDEN && body.contains(CROSS_SITE_REFUSAL_MARKER);
            if exempt {
                assert!(
                    !refused,
                    "exempt route {path} must still answer a {label} POST, not refuse it"
                );
            } else {
                assert!(
                    refused,
                    "route {path} must refuse a {label} POST with the cross-site page; got {status}: {body:.200}"
                );
            }
        }
    }
}

/// The fault table's own row: `same-origin`, `none`, and no header at
/// all pass; only a present header that is neither of those is refused
/// -- including a value this app has never seen, not only the two
/// known cross-site labels.
#[tokio::test]
async fn same_origin_none_absent_and_unknown_labels_are_handled_correctly() {
    let state = test_app();
    let non_exempt_post = "/admin/login";
    for (label, should_refuse) in [
        (None, false),
        (Some("same-origin"), false),
        (Some("none"), false),
        (Some("cross-site"), true),
        (Some("same-site"), true),
        (Some("a-future-value-nobody-has-defined-yet"), true),
    ] {
        let (status, _, body) = post(&state, non_exempt_post, label, None).await;
        let refused = status == StatusCode::FORBIDDEN && body.contains(CROSS_SITE_REFUSAL_MARKER);
        assert_eq!(
            refused, should_refuse,
            "Sec-Fetch-Site: {label:?} on {non_exempt_post}: expected refused={should_refuse}, got status {status}"
        );
    }
}

/// The fault table's own row: the five are still answered with
/// `cross-site` -- each one individually, not only as a side effect of
/// the sweep above.
#[tokio::test]
async fn each_of_the_five_exempt_routes_still_answers_a_cross_site_post() {
    let state = test_app();
    for path in EXEMPT_POST_PATHS {
        let (status, _, body) = post(&state, path, Some("cross-site"), None).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{path} must not be refused by the cross-site layer"
        );
        assert!(
            !body.contains(CROSS_SITE_REFUSAL_MARKER),
            "{path} must not carry the cross-site refusal page"
        );
    }
}

/// The fault table's own row: the refusal page is rendered in the
/// reader's own language.
#[tokio::test]
async fn the_refusal_page_is_localized() {
    let state = test_app();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header("sec-fetch-site", "cross-site")
        .header(header::ACCEPT_LANGUAGE, "ja");
    req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("別のウェブサイトから送信された"),
        "Accept-Language: ja must render the Japanese refusal copy: {body:.400}"
    );
}

/// Total rows in the `sessions` table, active or not -- a plain count
/// to confirm a refusal created nothing, not whether anything already
/// there is still valid.
async fn session_row_count(db: &sui_id_store::Database) -> i64 {
    db.with_read(|conn| {
        conn.prepare("SELECT COUNT(*) FROM sessions")?
            .query_row([], |row| row.get(0))
            .map_err(Into::into)
    })
    .await
    .expect("count sessions")
}

/// The fault table's own row: a refused sign-in sets no cookie and
/// writes no session.
#[tokio::test]
async fn a_refused_cross_site_login_sets_no_cookie_and_creates_no_session() {
    let (state, _mailer) = test_app_with_mailer();
    // No second factor, so a plain username+password login succeeds
    // immediately (sets a session cookie right away) when it is let
    // through -- the credentials below are genuinely correct, so a
    // fault that lets the handler run anyway would still show a cookie.
    let session_before = complete_setup_and_login_without_second_factor(&state).await;
    let sessions_before = session_row_count(&state.db).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header("sec-fetch-site", "cross-site")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "username={}&password={}",
            urlencode(USERNAME),
            urlencode(PASSWORD),
        )))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        !resp.headers().iter().any(|(k, _)| k == header::SET_COOKIE),
        "a refused login must set no cookie at all"
    );
    let sessions_after = session_row_count(&state.db).await;
    assert_eq!(
        sessions_after, sessions_before,
        "a refused login must create no session"
    );
    // The legitimate session from setup is untouched by the refusal.
    assert!(!session_before.is_empty());
}
