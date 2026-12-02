//! Held finding M: `/metrics`'s session check must refuse a session that
//! has ended — revoked, expired, or belonging to a since-disabled or
//! deleted user — the same way every other admin page does.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::str::FromStr;
use std::sync::Arc;
use sui_id::{AppState, build_router};
use sui_id_core::time::MockClock;
use sui_id_shared::ids::SessionId;
use sui_id_store::metrics::Metrics;
use tower::ServiceExt;

/// Turns on `metrics_enabled` and installs a live registry, so `/metrics`
/// is both routed and able to answer (rather than 404 or 503).
fn enable_metrics(state: &mut AppState) {
    let mut cfg = (*state.config).clone();
    cfg.server.metrics_enabled = true;
    state.config = Arc::new(cfg);
    state.metrics = Some(Metrics::new().expect("metrics"));
}

async fn get_metrics_status(state: &AppState, session: &str) -> StatusCode {
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    build_router(state.clone())
        .oneshot(req)
        .await
        .expect("metrics response")
        .status()
}

fn session_id(cookie: &str) -> SessionId {
    SessionId::from_str(cookie).expect("session id")
}

#[tokio::test]
async fn a_revoked_session_is_refused() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    let sid = session_id(&session);
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2",
                rusqlite::params![chrono::Utc::now(), sid.to_string()],
            )?)
        })
        .await
        .expect("revoke");

    assert_eq!(
        get_metrics_status(&state, &session).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_expired_session_is_refused() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    let row = sui_id_store::repos::sessions::get(&state.db, session_id(&session))
        .await
        .expect("session row");
    // Move the clock past the session's own expiry rather than editing
    // the row, so this exercises the same `session::resolve` expiry
    // check every other admin page relies on.
    state.clock = Arc::new(MockClock::at(row.expires_at + chrono::Duration::seconds(1)));

    assert_eq!(
        get_metrics_status(&state, &session).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_disabled_users_session_is_refused() {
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
                "UPDATE users SET is_disabled = 1 WHERE id = ?1",
                [admin.id.to_string()],
            )?)
        })
        .await
        .expect("disable user");

    assert_eq!(
        get_metrics_status(&state, &session).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_deleted_users_session_is_refused() {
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
                "UPDATE users SET is_deleted = 1 WHERE id = ?1",
                [admin.id.to_string()],
            )?)
        })
        .await
        .expect("delete user");

    assert_eq!(
        get_metrics_status(&state, &session).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_live_auditors_session_is_admitted() {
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
                "UPDATE users SET role = 'auditor' WHERE id = ?1",
                [admin.id.to_string()],
            )?)
        })
        .await
        .expect("demote to auditor");

    assert_eq!(get_metrics_status(&state, &session).await, StatusCode::OK);
}
