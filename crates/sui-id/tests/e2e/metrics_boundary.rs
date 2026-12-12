//! RFC 097 stage 2 part 1: the `metrics` boundary's worksheet (RFC 006).
//!
//! `metrics_session_validity.rs` already covers an ended session (revoked,
//! expired, a disabled or deleted user) and an admitted auditor. This file
//! covers the rest of RFC 006's P1 and P5, and the role gate, that no test
//! exercised before this worksheet: no credential at all; the bearer path,
//! valid and wrong, with and without a configured token; a self-service
//! user's own valid session; and the route's absence when disabled.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use sui_id::{AppState, build_router};
use sui_id_store::metrics::Metrics;
use tower::ServiceExt;

fn enable_metrics(state: &mut AppState) {
    let mut cfg = (*state.config).clone();
    cfg.server.metrics_enabled = true;
    state.config = Arc::new(cfg);
    state.metrics = Some(Metrics::new().expect("metrics"));
}

fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn get_metrics(state: &AppState, headers: &[(header::HeaderName, String)]) -> StatusCode {
    let mut builder = Request::builder().method(Method::GET).uri("/metrics");
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let req = builder.body(Body::empty()).expect("req");
    build_router(state.clone())
        .oneshot(req)
        .await
        .expect("metrics response")
        .status()
}

#[tokio::test]
async fn a_request_with_no_credential_is_refused() {
    let mut state = test_app();
    enable_metrics(&mut state);

    assert_eq!(get_metrics(&state, &[]).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_valid_bearer_token_is_admitted() {
    let mut state = test_app();
    enable_metrics(&mut state);

    let token = "the-correct-scrape-token";
    let hash = sha256_hex(token);
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(hash), chrono::Utc::now())
        .await
        .expect("set metrics token");

    let status = get_metrics(
        &state,
        &[(header::AUTHORIZATION, format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_wrong_bearer_token_is_refused() {
    let mut state = test_app();
    enable_metrics(&mut state);

    let hash = sha256_hex("the-correct-scrape-token");
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(hash), chrono::Utc::now())
        .await
        .expect("set metrics token");

    let status = get_metrics(
        &state,
        &[(
            header::AUTHORIZATION,
            "Bearer a-guessed-wrong-token".to_string(),
        )],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// F2 (review of the M5 stage 2 part 1 return, 2026-12-12): RFC 006 P6,
/// rotation is immediate -- there is no grace window where both the old
/// and new token are valid.
#[tokio::test]
async fn the_old_token_is_refused_after_rotation() {
    let mut state = test_app();
    enable_metrics(&mut state);

    let old_token = "old-scrape-token";
    let old_hash = sha256_hex(old_token);
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(old_hash), chrono::Utc::now())
        .await
        .expect("set old token");

    let status_old_before = get_metrics(
        &state,
        &[(header::AUTHORIZATION, format!("Bearer {old_token}"))],
    )
    .await;
    assert_eq!(status_old_before, StatusCode::OK);

    let new_token = "new-scrape-token";
    let new_hash = sha256_hex(new_token);
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(new_hash), chrono::Utc::now())
        .await
        .expect("rotate");

    let status_old_after = get_metrics(
        &state,
        &[(header::AUTHORIZATION, format!("Bearer {old_token}"))],
    )
    .await;
    assert_eq!(status_old_after, StatusCode::UNAUTHORIZED);

    let status_new = get_metrics(
        &state,
        &[(header::AUTHORIZATION, format!("Bearer {new_token}"))],
    )
    .await;
    assert_eq!(status_new, StatusCode::OK);
}

#[tokio::test]
async fn bearer_auth_is_unavailable_when_no_token_is_configured() {
    let mut state = test_app();
    enable_metrics(&mut state);
    // No `rotate_metrics_token` call: `metrics_token_hash` stays `NULL`.

    let status = get_metrics(
        &state,
        &[(header::AUTHORIZATION, "Bearer anything-at-all".to_string())],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_route_is_not_mounted_when_disabled() {
    // `metrics_enabled` defaults to false; no registry is installed
    // either, so a bug that mounted the route anyway would 503, not 200 —
    // the test still tells the two apart from the P5 property it checks.
    let state = test_app();

    assert_eq!(get_metrics(&state, &[]).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_self_service_users_session_is_refused() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'user' WHERE id = ?1",
                [admin.id.to_string()],
            )?)
        })
        .await
        .expect("demote to self-service user");

    let status = get_metrics(
        &state,
        &[(header::COOKIE, format!("sui_id_session={session}"))],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
