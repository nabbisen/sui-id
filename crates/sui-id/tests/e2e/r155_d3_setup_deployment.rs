//! RFC 155 series check (2026-12-17), F15's D3 row: the real
//! deployment story end to end through the actual `sui-id` binary --
//! `sui-id init` writes a starter config, `sui-id setup
//! --admin-username ...` creates the first administrator (headless,
//! the same command a real operator runs), the admin signs in over
//! HTTP, enrols a factor through the real `/me/security/mfa` flow,
//! and only then reaches the console -- proving D2's door and D3's
//! "first factor, on the account page, no wizard step" against the
//! actual CLI commands a deployment runs, not only
//! `create_initial_admin_headless` called directly in-process as
//! every other test in this suite does.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::process::Command;
use sui_id::build_router;
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;
use tower::ServiceExt;

#[tokio::test]
async fn sui_id_setup_then_sign_in_enroll_a_factor_and_reach_the_console() {
    let dir = tempfile::tempdir().expect("tempdir");

    let init = Command::new(env!("CARGO_BIN_EXE_sui-id"))
        .args(["init", "--output", "sui-id.toml"])
        .current_dir(dir.path())
        .output()
        .expect("run sui-id init");
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    const PASSWORD: &str = "Str0ng-Passw0rd-2026!";
    let setup = Command::new(env!("CARGO_BIN_EXE_sui-id"))
        .args([
            "--config",
            "sui-id.toml",
            "setup",
            "--admin-username",
            "root",
            "--admin-display-name",
            "Root Administrator",
        ])
        .current_dir(dir.path())
        .env("SUI_ID_ADMIN_PASSWORD", PASSWORD)
        .env_remove("SUI_ID_MASTER_KEY")
        .output()
        .expect("run sui-id setup");
    assert!(
        setup.status.success(),
        "setup: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let setup_stdout = String::from_utf8_lossy(&setup.stdout);
    assert!(
        !setup_stdout.contains("password:"),
        "the password was supplied via SUI_ID_ADMIN_PASSWORD, so setup must not print a generated one: {setup_stdout}"
    );

    // Reopen the instance the CLI just created, as the HTTP layer would.
    let key = std::fs::read_to_string(dir.path().join("sui-id.key")).expect("key file");
    let db = Database::open(
        &dir.path().join("sui-id.sqlite"),
        MasterKey::from_base64(key.trim()).expect("key"),
    )
    .expect("reopen the db the CLI created");
    let (state, _mailer) = app_over_db(db);

    // Sign in with the real password -- a factor-less admin, so no
    // MFA challenge yet.
    let login_body = format!("username=root&password={}", urlencode(PASSWORD));
    let login_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(login_body))
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let session = extract_set_cookie(login_resp.headers(), "sui_id_session")
        .expect("session cookie on sign-in");

    // Follow the door's own redirect: /admin refuses a factor-less
    // admin (D2), landing on the account page, not any console page.
    let admin_get = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get /admin");
    assert_eq!(admin_get.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        admin_get
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/me/security/overview"),
        "a freshly deployed, factor-less admin lands on the account page, not the console"
    );

    // D3: the account page, no wizard step -- enroll the first factor
    // through the real HTTP round trip.
    enroll_mfa_for(&state, &session).await;

    // Now the console itself is reachable.
    let admin_get = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get /admin again");
    assert_eq!(
        admin_get.status(),
        StatusCode::OK,
        "with a factor enrolled through the real deployment flow, the console is reachable"
    );
}
