//! RFC 097 stage 2 held fix §2.B: once `cookie_secure` is on, every
//! cookie sui-id sets uses the `__Host-` prefix.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`]. The unit tests for the pure logic of the layer
//! live beside `cookie_prefix.rs`; the tests here drive the real
//! router, since the layer only does anything as part of the full
//! middleware stack.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

use super::common::*;

/// The fault table's own row: with `cookie_secure`, every cookie
/// sui-id sets has the prefix, `Secure`, `Path=/`, and no `Domain` --
/// exercised through the real setup+login flow, not just the layer's
/// own unit tests.
#[tokio::test]
async fn cookie_secure_setup_and_login_sets_every_cookie_with_the_host_prefix() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);

    let setup_req = Request::builder()
        .method(Method::POST)
        .uri("/setup/admin")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "setup_token={}&username={}&password={}&confirm_password={}",
            urlencode(SETUP_TOKEN),
            urlencode(USERNAME),
            urlencode(PASSWORD),
            urlencode(PASSWORD),
        )))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(setup_req)
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "setup must succeed");
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("ascii").to_owned())
        .collect();
    assert!(
        !set_cookies.is_empty(),
        "setup must set at least one cookie"
    );
    for c in &set_cookies {
        let name = c.split('=').next().expect("name");
        assert!(
            name.starts_with("__Host-sui_id_") || !name.starts_with("sui_id_"),
            "every cookie of ours must carry the __Host- prefix once cookie_secure is on: {c:.80}"
        );
        if name.starts_with("__Host-sui_id_") {
            assert!(c.contains("Secure"), "{c:.80} must be Secure");
            assert!(
                c.contains("Path=/") && !c.contains("Path=/;;"),
                "{c:.80} must be Path=/"
            );
            assert!(
                !c.to_ascii_lowercase().contains("domain="),
                "{c:.80} must carry no Domain"
            );
        }
    }
    let session_value = set_cookies
        .iter()
        .find_map(|c| c.strip_prefix("__Host-sui_id_session=")?.split(';').next())
        .expect("a __Host- prefixed session cookie")
        .to_owned();

    // The browser would send this cookie back under the name it
    // actually received it as; a plain, un-prefixed name must not
    // authenticate once cookie_secure is on (covered at the unit
    // level), and a protected page must accept the real one.
    let whoami_req = Request::builder()
        .method(Method::GET)
        .uri("/admin")
        .header(
            header::COOKIE,
            format!("__Host-sui_id_session={session_value}"),
        )
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(whoami_req)
        .await
        .expect("service");
    // A session fresh out of setup has no second factor yet, so `/admin`
    // may still redirect -- but to the two-factor page, never back to
    // `/admin/login`, which is what an *unrecognized* cookie gets.
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        !location.contains("/admin/login"),
        "the real __Host- cookie must authenticate /admin, not redirect to login (got status {}, Location: {location})",
        resp.status()
    );
}

/// The fault table's own row: with `cookie_secure = false`, names and
/// paths are as today -- the layer must not rename unconditionally.
#[tokio::test]
async fn cookie_secure_false_leaves_names_and_paths_unchanged() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("service");
    assert_ne!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "the plain-named session cookie must still authenticate when cookie_secure is off"
    );
}

/// The fault table's own row: `/oauth2/logout` identifies the person by
/// the prefixed cookie -- it parses the `Cookie` header by hand, not
/// through the normal jar, and must still see the plain name after the
/// edge layer rewrites it.
#[tokio::test]
async fn oauth2_logout_recognizes_the_session_under_cookie_secure() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let setup_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "setup_token={}&username={}&password={}&confirm_password={}",
                    urlencode(SETUP_TOKEN),
                    urlencode(USERNAME),
                    urlencode(PASSWORD),
                    urlencode(PASSWORD),
                )))
                .expect("req"),
        )
        .await
        .expect("service");
    let session_value = setup_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("__Host-sui_id_session=")?
                .split(';')
                .next()
                .map(str::to_owned)
        })
        .expect("a __Host- session cookie from setup");

    let logout_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/oauth2/logout")
                .header(
                    header::COOKIE,
                    format!("__Host-sui_id_session={session_value}"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("service");
    // `/oauth2/logout`'s hand-parsed branch must have matched the
    // session (not silently found nothing): it clears the cookie it
    // recognized, under the same prefixed name it was set with.
    let cleared = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| {
            let s = v.to_str().unwrap_or_default();
            s.starts_with("__Host-sui_id_session=") && s.contains("Max-Age=0")
        });
    assert!(
        cleared,
        "/oauth2/logout must clear the __Host- prefixed session cookie it recognized"
    );
}
