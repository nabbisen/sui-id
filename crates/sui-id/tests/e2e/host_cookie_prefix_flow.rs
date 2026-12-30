//! RFC 097 stage 2 §2.B: once `cookie_secure` is on, every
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

/// The fault table's own row (RFC 097 stage 4 §8.4): all of it, with
/// `cookie_secure = true`, through the shim fix round 1 added.
/// `/oauth2/logout` reads the session through the ordinary cookie jar
/// (RFC 097 stage 4 §1) -- recognizing the `__Host-` prefixed cookie
/// proves the edge layer's rewrite still reaches it. A session with no
/// ID token only asks (nothing ends by a session cookie alone), and
/// the ask page's own fresh CSRF cookie must be set under the same
/// `__Host-` prefix too.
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
    // A session with no ID token only asks -- it must have recognized
    // the session (the ask page, not the plain "nothing to end" page)
    // and its own fresh CSRF cookie must carry the same __Host- prefix
    // every cookie of ours does under cookie_secure.
    assert_eq!(
        logout_resp.status(),
        StatusCode::OK,
        "the ask page, since a live session was recognized but nothing proves agreement yet"
    );
    let csrf_set = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| {
            v.to_str()
                .unwrap_or_default()
                .starts_with("__Host-sui_id_csrf=")
        });
    assert!(
        csrf_set,
        "/oauth2/logout's ask page must set its CSRF cookie under the __Host- prefix too"
    );
}

/// The fault table's own row: with `cookie_secure` on, a 404 is still
/// rendered in the signed-in account's own language, not the
/// browser's -- which needs the cookie-prefix layer to have already
/// turned `__Host-sui_id_session` back into the plain name
/// `error_locale` reads, before `error_locale` takes its own copy of
/// the request's cookies (RFC 097 stage 2 §2.1).
#[tokio::test]
async fn cookie_secure_404_still_follows_the_accounts_own_language() {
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
    assert_eq!(
        setup_resp.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );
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

    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        admin,
        Some("en"),
        chrono::Utc::now(),
    )
    .await
    .expect("set alice's preference to en");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/this-route-does-not-exist")
                .header(
                    header::COOKIE,
                    format!("__Host-sui_id_session={session_value}"),
                )
                .header(header::ACCEPT_LANGUAGE, "ja")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("<html lang=\"en\""),
        "alice's own preference (en) must win over Accept-Language (ja) even with \
         cookie_secure on: {}",
        &body[..200.min(body.len())]
    );
}

/// Shared by the 405 and refused-cross-site-form tests below: an admin
/// set up over a `cookie_secure = true` router, preference set to
/// `en`, with the `__Host-` session cookie value from that setup.
async fn setup_admin_with_host_session_in_en() -> (sui_id::AppState, String) {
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
    assert_eq!(
        setup_resp.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );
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

    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        admin,
        Some("en"),
        chrono::Utc::now(),
    )
    .await
    .expect("set alice's preference to en");

    (state, session_value)
}

/// Addendum correction: the 404 row above was the only error-page
/// localization under `cookie_secure` the fault table had a test for.
/// A 405 (right path, wrong method) goes through the exact same
/// `cookie_prefix` / `error_locale` ordering, so it needs its own
/// proof, not an inference from the 404 case. Fault: delete the
/// `cookie_prefix` layer from `with_common_layers` (`router.rs`).
#[tokio::test]
async fn cookie_secure_405_still_follows_the_accounts_own_language() {
    let (state, session_value) = setup_admin_with_host_session_in_en().await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/admin/users")
                .header(
                    header::COOKIE,
                    format!("__Host-sui_id_session={session_value}"),
                )
                .header(header::ACCEPT_LANGUAGE, "ja")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("<html lang=\"en\""),
        "alice's own preference (en) must win over Accept-Language (ja) on a 405, \
         even with cookie_secure on: {}",
        &body[..200.min(body.len())]
    );
}

/// Addendum correction: a refused cross-site form POST is rendered by
/// `error_locale` from a response `cross_site_post` already produced,
/// which only works if `cookie_prefix` (outermost) has already turned
/// the incoming `__Host-sui_id_session` back into the plain name
/// `error_locale` reads its own copy of -- not exercised by the 404 or
/// 405 rows above, since neither goes through `cross_site_post`.
/// Fault: delete the `cookie_prefix` layer from `with_common_layers`
/// (`router.rs`).
#[tokio::test]
async fn cookie_secure_refused_cross_site_form_still_follows_the_accounts_own_language() {
    let (state, session_value) = setup_admin_with_host_session_in_en().await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("__Host-sui_id_session={session_value}"),
                )
                .header(header::ACCEPT_LANGUAGE, "ja")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("service");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("This form was sent from another website"),
        "expected the cross-site refusal page, got: {}",
        &body[..200.min(body.len())]
    );
    assert!(
        body.contains("<html lang=\"en\""),
        "alice's own preference (en) must win over Accept-Language (ja) on a refused \
         cross-site form, even with cookie_secure on: {}",
        &body[..200.min(body.len())]
    );
}

/// The fault table's own row: the CSRF cookie carries the `__Host-`
/// prefix in a whole request/response cycle through the real router,
/// not only in `cookie_prefix`'s own unit test against a hand-built
/// header.
#[tokio::test]
async fn csrf_cookie_carries_the_host_prefix_in_a_real_response() {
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
    assert_eq!(
        setup_resp.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );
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

    // `/me/security/overview`, not `/admin/login`: the CSRF
    // double-submit cookie protects authenticated forms, not the
    // unauthenticated sign-in page -- and a session fresh out of setup,
    // with no second factor yet, lands here rather than the dashboard.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(
                    header::COOKIE,
                    format!("__Host-sui_id_session={session_value}"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("service");
    let csrf_cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            (s.starts_with("__Host-sui_id_csrf=") || s.starts_with("sui_id_csrf="))
                .then(|| s.to_owned())
        });
    assert!(
        csrf_cookie
            .as_deref()
            .is_some_and(|c| c.starts_with("__Host-sui_id_csrf=")),
        "the CSRF cookie set on a real /admin response must carry the __Host- \
         prefix when cookie_secure is on, got {csrf_cookie:?}"
    );
}
