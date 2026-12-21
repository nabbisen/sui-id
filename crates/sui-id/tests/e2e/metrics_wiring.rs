//! RFC 006 fix round ("before the preparation", 2026-12-21): the two
//! gauges (A1), HTTP-latency labelling (A2), and the GC-driven
//! `token_revoked(expired_gc)` wiring -- all three read `AppState::metric()`
//! (a per-instance `Metrics`, not the process-global one `sui_id_store::
//! global_metrics()` returns), so unlike the store-crate wiring tested at
//! `crates/sui-id-store/src/commands/tests/runner/metrics.rs`, these need
//! no cross-test lock: `enable_metrics` gives each test its own registry.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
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

async fn scrape(state: &AppState, session: &str) -> String {
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("metrics response");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

/// Rotates the metrics bearer token to a known value and scrapes with it
/// -- used whenever a test must not touch any session's own cookie (a
/// cookie-authenticated scrape would itself count as "using" that
/// session, via the same lazy touch every other admin page gives it).
async fn scrape_with_bearer(state: &AppState) -> String {
    let hash = {
        use sha2::{Digest, Sha256};
        Sha256::digest(b"scrape-token")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(hash), chrono::Utc::now())
        .await
        .expect("set metrics token");
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(header::AUTHORIZATION, "Bearer scrape-token")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("metrics response");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

/// Parses `name value` out of a Prometheus text-format gauge line that
/// carries no labels (exactly one sample per family).
fn gauge_value(body: &str, name: &str) -> f64 {
    body.lines()
        .find(|l| l.starts_with(&format!("{name} ")))
        .unwrap_or_else(|| panic!("metric {name} not present in scrape:\n{body}"))
        .rsplit(' ')
        .next()
        .expect("value field")
        .parse()
        .expect("numeric gauge value")
}

// ── A1: sui_id_active_sessions, computed fresh at scrape time ───────────

#[tokio::test]
async fn active_sessions_gauge_tracks_a_session_being_revoked() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    let before = scrape(&state, &session).await;
    assert_eq!(
        gauge_value(&before, "sui_id_active_sessions"),
        1.0,
        "exactly the one session complete_setup_and_login leaves live"
    );

    let sid: sui_id_shared::ids::SessionId = session.parse().expect("session id");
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

    // The revoked session's own cookie can no longer authenticate the
    // scrape (RFC 006 P1 == every other admin page's session check) --
    // scrape with the bearer path instead, same token convention
    // `metrics_boundary.rs` uses.
    let after = scrape_with_bearer(&state).await;

    assert_eq!(
        gauge_value(&after, "sui_id_active_sessions"),
        0.0,
        "the gauge must drop to 0 once the only session is revoked"
    );
}

#[tokio::test]
async fn active_sessions_gauge_respects_the_idle_window() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;
    let sid: sui_id_shared::ids::SessionId = session.parse().expect("session id");

    // Back-date the session's own last use, well past any idle timeout
    // below -- scraping with the bearer token (never this session's own
    // cookie) so nothing touches it afterward and undoes this.
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE sessions SET last_used_at = ?1 WHERE id = ?2",
                rusqlite::params![
                    chrono::Utc::now() - chrono::TimeDelta::hours(2),
                    sid.to_string()
                ],
            )?)
        })
        .await
        .expect("back-date last_used_at");

    let off = scrape_with_bearer(&state).await;
    assert_eq!(
        gauge_value(&off, "sui_id_active_sessions"),
        1.0,
        "idle timeout off (0): a stale-but-unexpired, unrevoked session still counts"
    );

    sui_id_store::repos::server_settings::update_idle_session_timeout(
        &state.db,
        300,
        chrono::Utc::now(),
    )
    .await
    .expect("set idle timeout");

    let on = scrape_with_bearer(&state).await;
    assert_eq!(
        gauge_value(&on, "sui_id_active_sessions"),
        0.0,
        "idle timeout on (300s): a session idle for two hours must not count"
    );
}

// ── A1: sui_id_signing_keys_active / _retired, against an independent
//    read of the same database truth, via the same derive_state the
//    handler itself calls ───────────────────────────────────────────────

#[tokio::test]
async fn signing_key_gauges_equal_an_independent_count_from_the_database() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    // Three keys spanning all three derived states: old enough to have a
    // successor (Retired), old enough to sign (Signing), too new to sign
    // yet (PublishedNotYetSigning).
    let now = chrono::Utc::now();
    let jwks_max_age = sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS;
    for (label, age_secs) in [
        ("retired", jwks_max_age * 2),
        ("signer", jwks_max_age + 60),
        ("too-new", 0),
    ] {
        sui_id_store::repos::signing_keys::insert_with_plaintext_at(
            &state.db,
            sui_id_shared::ids::SigningKeyId::new(),
            "Ed25519",
            format!("key-material-{label}").as_bytes(),
            format!("pub-{label}").as_bytes(),
            now - chrono::TimeDelta::seconds(age_secs),
        )
        .await
        .expect("seed signing key");
    }

    let body = scrape(&state, &session).await;
    let active = gauge_value(&body, "sui_id_signing_keys_active");
    let retired = gauge_value(&body, "sui_id_signing_keys_retired");

    // Independently recompute, the same way the handler does, from a
    // fresh read of the same table.
    let keys = sui_id_store::repos::signing_keys::list_published(&state.db)
        .await
        .expect("list keys");
    let scrape_now = chrono::Utc::now();
    let (mut expect_active, mut expect_retired) = (0i64, 0i64);
    for k in &keys {
        match sui_id_store::repos::signing_keys::derive_state(&keys, k.id, scrape_now) {
            sui_id_shared::api::SigningKeyState::Retired { .. } => expect_retired += 1,
            _ => expect_active += 1,
        }
    }

    assert_eq!(active, expect_active as f64, "active gauge vs. database");
    assert_eq!(retired, expect_retired as f64, "retired gauge vs. database");
    assert!(
        expect_retired >= 1 && expect_active >= 1,
        "sanity: the fixture must actually exercise both states"
    );
}

// ── A2: sui_id_http_request_duration_seconds — matched route template,
//    `unmatched` for a 404, never the raw path ──────────────────────────

#[tokio::test]
async fn http_latency_histogram_labels_a_matched_route_and_an_unmatched_one() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let session = complete_setup_and_login(&state).await;

    // A matched route: OIDC discovery, unauthenticated and always 200.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    // An unmatched route: nothing registers this path.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/this-route-does-not-exist")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let body = scrape(&state, &session).await;
    assert!(
        body.contains("route=\"/.well-known/openid-configuration\""),
        "the matched request must be labelled with its route template:\n{body}"
    );
    assert!(
        body.contains("route=\"unmatched\""),
        "the 404 must be labelled `unmatched`, never the raw path:\n{body}"
    );
    assert!(
        !body.contains("route=\"/this-route-does-not-exist\""),
        "the raw, unbounded-cardinality path must never appear as a label:\n{body}"
    );
}

// ── A3: token_revoked(expired_gc) — the rows the cleanup task purges ────

#[tokio::test]
async fn gc_purging_expired_refresh_tokens_counts_token_revoked_expired_gc() {
    let mut state = test_app();
    enable_metrics(&mut state);
    let _session = complete_setup_and_login(&state).await;

    let user = sui_id_store::repos::users::list(&state.db)
        .await
        .expect("list users")
        .into_iter()
        .next()
        .expect("the setup-created admin");
    let client_id = sui_id_shared::ids::ClientId::new();
    sui_id_store::repos::clients::create(
        &state.db,
        &sui_id_store::models::ClientRow {
            id: client_id,
            name: "gc-test-client".into(),
            confidential: false,
            secret_hash: None,
            redirect_uris: vec!["https://example.test/cb".into()],
            allowed_scopes: "openid".into(),
            post_logout_redirect_uris: vec![],
            is_disabled: false,
            is_deleted: false,
            consent_policy: sui_id_store::models::ConsentPolicy::default(),
            registered_via: sui_id_store::models::RegistrationSource::default(),
            logo_uri: None,
            homepage_uri: None,
            privacy_policy_uri: None,
            tos_uri: None,
            token_endpoint_auth_method: None,
            grant_types: None,
            response_types: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("create client");

    let root_id = sui_id_shared::RefreshTokenId::generate();
    let family = sui_id_shared::FamilyId::root_of(&root_id);
    let row = sui_id_store::models::RefreshTokenRow {
        id: root_id,
        user_id: user.id,
        client_id,
        scope: "openid".into(),
        // Already expired, so the GC purges it on this cycle.
        expires_at: chrono::Utc::now() - chrono::TimeDelta::hours(1),
        revoked_at: None,
        created_at: chrono::Utc::now() - chrono::TimeDelta::hours(2),
        auth_methods: vec![],
        family_id: family,
        auth_time: Some(chrono::Utc::now() - chrono::TimeDelta::hours(2)),
    };
    let prepared = sui_id_store::repos::refresh_tokens::prepare_refresh_token(state.db.key(), row)
        .expect("prepare token");
    sui_id_store::commands::insert_initial_refresh_token(&state.db, prepared)
        .await
        .expect("seed expired refresh token");

    sui_id::gc::run_once(&state).await;

    let m = state.metric().expect("metrics installed");
    let count = m
        .token_revoked_total
        .with_label_values(&[sui_id_store::metrics::revoke_reason::EXPIRED_GC])
        .get();
    assert_eq!(
        count, 1,
        "the one expired, purged refresh token must count exactly one, as expired_gc"
    );
}
