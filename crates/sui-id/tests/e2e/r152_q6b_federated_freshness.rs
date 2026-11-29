//! RFC 152 D2 (Q6b): a federated sign-in proves it is new, upstream.
//! Test 2 (the ones needing only `/start`, not a full round trip --
//! tests 3-6 are covered directly against `resolve_federated_sign_in_time`
//! in `handlers/federation/tests.rs`, and test 9's own full round trip
//! with a local second factor is covered by that same pure function's
//! own first-arm contract plus `promote`'s own "always Credential"
//! property, already proven at the store level by Q6's own `l01_
//! replaces_...` test family and `commands::tests::runner::federation`).
//!
//! Harness: `federation_fail_closed`'s own shared mock upstream and
//! config helper, the same ones `r096_b1_stage7.rs` builds on.

use super::common::*;
use super::federation_fail_closed::{add_federation_provider_config, mock_upstream};
use axum::body::Body;
use axum::http::{Method, Request, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

async fn seed_provider_row(state: &AppState, issuer: &str) {
    let sealed_secret = sui_id_store::crypto::seal(
        state.db.key(),
        super::federation_fail_closed::TEST_CLIENT_SECRET.as_bytes(),
        sui_id_store::repos::federation_provider::AAD,
    )
    .expect("seal test client secret");
    let id = uuid::Uuid::new_v4().to_string();
    let issuer = issuer.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "INSERT INTO federation_provider \
                 (id, slug, display_name, issuer, client_id, client_secret_enc, \
                  provision_mode, enabled, validation_status, id_token_algs, \
                  evidence_config_version, evidence_activation_generation, \
                  evidence_policy_digest, evidence_observed_at, \
                  evidence_metadata_fingerprint, evidence_jwks_fingerprint, \
                  created_at, updated_at) \
                 VALUES (?1, 'up', 'Up', ?2, 'client', ?3, 'provision_on_first_login', 1, \
                 'validated', 'RS256', 0, 0, \
                 X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                 '2026-01-01T00:00:00Z', \
                 X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                 X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                 '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                rusqlite::params![id, issuer, sealed_secret],
            )?;
            Ok(())
        })
        .await
        .expect("seed provider row");
}

async fn start(state: &AppState, next: &str) -> String {
    let uri = format!("/auth/federated/up/start?next={}", urlencode(next));
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert!(resp.status().is_redirection(), "start: {}", resp.status());
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("upstream redirect")
        .to_owned()
}

async fn latest_fresh_requested_at(state: &AppState) -> Option<String> {
    state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT fresh_requested_at FROM federation_login_attempt \
                 ORDER BY created_at DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("latest attempt")
}

/// RFC 152 D2 (Q6b), test 2: `federated_start` with a re-authentication
/// marker in `next` sends `prompt=login&max_age=0` upstream, and stores
/// `fresh_requested_at`; without one, neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test2_a_marker_in_next_asks_the_provider_for_a_fresh_sign_in() {
    let mut state = test_app();
    let (issuer, _slot) = mock_upstream().await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    add_federation_provider_config(&mut state, &issuer);
    seed_provider_row(&state, &issuer).await;

    // (a) no marker at all.
    let location = start(&state, "/me/security").await;
    assert!(
        !location.contains("prompt=login") && !location.contains("max_age=0"),
        "no marker, no fresh request: {location}"
    );
    assert_eq!(latest_fresh_requested_at(&state).await, None);

    // (b) next carries a valid, matching, unexpired marker.
    let req = sui_id::reauth_state::ReauthRequest {
        client_id: "some-client".into(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("xyz".into()),
        nonce: None,
        code_challenge: "ch".into(),
    };
    let now = state.clock.now();
    let marker = sui_id::reauth_state::seal(state.db.key(), now, now, &req);
    let next = format!(
        "/oauth2/authorize?client_id=some-client&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&state=xyz&code_challenge=ch&code_challenge_method=S256\
         &prompt=login&sui_id_reauth={}",
        utf8_encode(&marker)
    );
    let location = start(&state, &next).await;
    assert!(
        location.contains("&prompt=login&max_age=0"),
        "a fresh request must ask the provider too: {location}"
    );
    assert!(
        latest_fresh_requested_at(&state).await.is_some(),
        "the attempt must record when it asked"
    );
}
