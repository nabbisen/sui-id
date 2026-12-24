//! /admin/settings/* tabs (v0.20.3).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};

use super::common::*;
use tower::ServiceExt;

// ---------- /admin/settings/* (v0.20.3) ----------

#[tokio::test]
async fn settings_index_redirects_to_basic() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("settings");
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(location, "/admin/settings/basic");
}

#[tokio::test]
async fn settings_basic_renders_for_admin() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/basic")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("basic");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    // Tab strip is rendered with all five tabs.
    assert!(body.contains("/admin/settings/basic"));
    assert!(body.contains("/admin/settings/security"));
    assert!(body.contains("/admin/settings/authentication"));
    assert!(body.contains("/admin/settings/logs"));
    assert!(body.contains("/admin/settings/other"));
    // Active tab marker.
    assert!(
        body.contains(r#"href="/admin/settings/basic" aria-current="page""#),
        "basic tab should be aria-current"
    );
    // Body content.
    assert!(body.contains("Issuer"));
    assert!(body.contains("Listen address"));
    assert!(body.contains("Discovery"));
    assert!(body.contains("JWKS"));
}

#[tokio::test]
async fn settings_security_renders_lockout_and_headers() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/security")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("security");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("アカウントロックアウト"));
    assert!(body.contains("HSTS"));
    assert!(body.contains("Content-Security-Policy"));
    assert!(body.contains("X-Frame-Options"));
    assert!(body.contains("CORS"));
}

#[tokio::test]
async fn settings_authentication_renders_lifetimes() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/authentication")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authentication");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("PKCE"));
    assert!(body.contains("Argon2id"));
    assert!(body.contains("Access token"));
    assert!(body.contains("Refresh"));
}

#[tokio::test]
async fn settings_logs_renders_with_24h_counts_and_chain_status() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/logs")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("logs");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("auth.login.success"));
    assert!(body.contains("auth.login.failure"));
    assert!(body.contains("auth.password.changed_self"));
    // Chain check report. With a fresh test_app there should be at
    // least one row (the setup), so chain status is "正常".
    assert!(body.contains("ハッシュチェーン"));
    assert!(body.contains("/admin/audit"));
}

#[tokio::test]
async fn settings_other_renders_versions_and_paths() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/other")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("other");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("sui-id バージョン"));
    assert!(body.contains("スキーマバージョン"));
    assert!(body.contains("DB ファイル"));
    assert!(body.contains("マスターキーファイル"));
    assert!(body.contains("/admin/users"));
    assert!(body.contains("/admin/clients"));
}

#[tokio::test]
async fn settings_pages_require_admin() {
    let state = test_app();
    let router = build_router(state);
    for path in [
        "/admin/settings/basic",
        "/admin/settings/security",
        "/admin/settings/authentication",
        "/admin/settings/logs",
        "/admin/settings/other",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("settings");
        // Anonymous request must NOT see settings.
        assert_ne!(resp.status(), StatusCode::OK, "{path} leaked to anon");
    }
}

async fn idle_timeout_confirm_body_en(state: &AppState, session: &str, secs: i64) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/admin/settings/security/idle-timeout-confirm?secs={secs}"
                ))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("idle-timeout-confirm");
    assert_eq!(resp.status(), StatusCode::OK);
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

/// `0.99.0` stage 1 §4, restated for RFC 102's `0.101.0`
/// ("every sign-in lasts 12 hours"): the to-off sentence states
/// `SESSION_LIFETIME_HOURS` as the constant it is, not a number typed
/// into the string -- this pins today's real value so a literal
/// standing in for the constant at the call site would drift silently
/// the next time the constant changes. The sentence itself no longer
/// names a second, directory-or-federated number at all -- one
/// constant, one number, whichever way the person signed in.
///
/// **Mutation** (§4): `idle_timeout_confirm_get` passing a literal `12`
/// instead of `sui_id_core::session::SESSION_LIFETIME_HOURS` reads the
/// same today, so this alone cannot catch it; the real guard is that
/// `SESSION_LIFETIME_HOURS` has exactly one definition
/// (`sui-id-store/src/models.rs`, re-exported by `sui-id-core`) this
/// call site reads, not a second copy. Confirmed by temporarily
/// hardcoding `24` at the call site: this test fails because the page
/// then says "24", not "12".
#[tokio::test]
async fn idle_timeout_confirm_to_off_states_the_real_session_lifetime() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let to_off = idle_timeout_confirm_body_en(&state, &session, 0).await;
    assert!(
        to_off.contains(&format!(
            "a session then ends {} hours after the sign-in.",
            sui_id_core::session::SESSION_LIFETIME_HOURS
        )),
        "{to_off}"
    );
}

/// `0.99.0` stage 1 §3.3 / §4: the direct `POST
/// /admin/settings/security/idle-timeout` saves a strengthening at once,
/// the same way `hibp_mode_post` does, but never a weakening -- that goes
/// to the confirm screen instead, exactly as
/// `weakening_with_no_fresh_step_up_is_not_saved`
/// (`q3b_hibp_mode.rs`) already proves for the breach check.
///
/// **Mutation** (§4): the direct POST's weakening branch in
/// `idle_timeout_post` saving immediately instead of redirecting.
/// Routing it through `change_idle_session_timeout` under
/// `StrengthenOnly` (the strengthening branch's own call) is masked --
/// the store's own classifier refuses it with `Conflict`, which this
/// handler already maps back to the same confirm redirect, so the test
/// still passes. The mutation that actually bypasses both layers calls
/// `repos::server_settings::update_idle_session_timeout` directly, with
/// no command and no classifier in the way; that is what the line below
/// must fail against.
#[tokio::test]
async fn idle_timeout_direct_post_redirects_a_weakening_to_the_confirm_screen() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/security")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf");

    // Strengthen off -> 900 first (saves directly), so the next request
    // is an unambiguous weakening (900 -> 0), not off -> off.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/settings/security/idle-timeout")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&secs=900")))
                .expect("req"),
        )
        .await
        .expect("post strengthen");
    assert!(resp.status().is_redirection());

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/settings/security/idle-timeout")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&secs=0")))
                .expect("req"),
        )
        .await
        .expect("post weaken");
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        location.contains("idle-timeout-confirm"),
        "a weakening must redirect to the confirm screen, got {location:?}"
    );

    let row = sui_id_store::repos::server_settings::get(&state.db)
        .await
        .expect("settings");
    assert_eq!(
        row.idle_session_timeout_secs, 900,
        "the direct POST must not have saved the weakening"
    );
}

async fn max_sessions_confirm_body_en(state: &AppState, session: &str, cap: i64) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/admin/settings/security/max-sessions-confirm?cap={cap}"
                ))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("max-sessions-confirm");
    assert_eq!(resp.status(), StatusCode::OK);
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

/// `0.99.0` stage 1 fix round, F4: weakening the session cap to 0 ("Off")
/// gets its own sentence, not the "more sessions" one -- "Off" can be
/// misread as "no sessions", and "more" understates "any number".
///
/// **Mutation** (§4): reverting `render_settings_max_sessions_confirm`'s
/// `new_cap == 0` branch to always use
/// `settings_security_max_sessions_confirm_impact_higher` fails the
/// first assertion below.
#[tokio::test]
async fn max_sessions_confirm_to_off_gets_its_own_sentence() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let to_off = max_sessions_confirm_body_en(&state, &session, 0).await;
    assert!(to_off.contains("There is no longer a limit"), "{to_off}");
    assert!(
        !to_off.contains("One account may keep more sessions open at once."),
        "the to-off screen must not show the \"more\" sentence: {to_off}"
    );

    let higher = max_sessions_confirm_body_en(&state, &session, 5).await;
    assert!(
        higher.contains("One account may keep more sessions open at once."),
        "{higher}"
    );
    assert!(
        !higher.contains("There is no longer a limit"),
        "a higher, non-zero cap must not show the to-off sentence: {higher}"
    );
}
