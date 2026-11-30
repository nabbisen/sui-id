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
        expect_user_id: None,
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

// ── Through the real callback (architect's review of Q6b) ─────────────────
//
// `resolve_federated_sign_in_time` is tested on its own in
// `handlers::federation::tests`. These tests hold the callback to what it
// returns. With the callback made to ignore it (never refusing, always
// recording `credential`), every federation test passed, 128 of 128, so a
// federated sign-in would have met `prompt=login` with nothing confirmed
// upstream. Both callback paths are driven: first-time provisioning, and a
// returning identity's existing link.

use super::r096_b1_stage7 as stage7;
use std::sync::{Arc, Mutex};

/// What the mock provider puts in its ID token's `auth_time`.
#[derive(Clone, Copy)]
enum AuthTime {
    Absent,
    Now,
}

/// Stage 7's mock upstream, with `auth_time` chosen per test, and read at
/// the moment the token is minted.
async fn mock_upstream_with(
    sub: &'static str,
    email: &'static str,
    auth_time: Arc<Mutex<AuthTime>>,
) -> (String, super::federation_fail_closed::NonceSlot) {
    let slot = super::federation_fail_closed::nonce_slot();
    let slot_for_token = slot.clone();
    let issuer = super::tls_mock::serve_https(move |issuer| {
        let issuer_for_token = issuer.clone();
        axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || {
                    let issuer = issuer.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": format!("{issuer}/token"),
                            "jwks_uri": format!("{issuer}/jwks"),
                            "response_types_supported": ["code"],
                            "code_challenge_methods_supported": ["S256"],
                            "authorization_response_iss_parameter_supported": true,
                            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                            "subject_types_supported": ["public"],
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                axum::routing::get(|| async { axum::Json(stage7::jwks_json()) }),
            )
            .route(
                "/token",
                axum::routing::post(move || {
                    let slot = slot_for_token.clone();
                    let issuer = issuer_for_token.clone();
                    let auth_time = auth_time.clone();
                    async move {
                        let nonce = slot
                            .lock()
                            .expect("lock")
                            .take()
                            .expect("start sets the nonce before the callback");
                        let now = chrono::Utc::now().timestamp();
                        let mut claims = serde_json::json!({
                            "sub": sub,
                            "iss": issuer,
                            "aud": "client",
                            "nonce": nonce,
                            "iat": now,
                            "exp": 9_999_999_999i64,
                            "email": email,
                            "email_verified": true,
                            "preferred_username": "fresh-fed-user",
                        });
                        if let AuthTime::Now = *auth_time.lock().expect("lock") {
                            claims["auth_time"] = serde_json::json!(now);
                        }
                        let token = stage7::sign(&claims);
                        axum::Json(serde_json::json!({ "access_token": "at", "id_token": token }))
                    }
                }),
            )
    })
    .await;
    (issuer, slot)
}

/// An authorize path carrying a marker that opens under this server's key,
/// so `federated_start` asks the provider for a fresh sign-in.
fn next_with_marker(state: &AppState) -> String {
    let req = sui_id::reauth_state::ReauthRequest {
        client_id: "some-client".into(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("xyz".into()),
        nonce: None,
        code_challenge: "ch".into(),
        expect_user_id: None,
    };
    let now = state.clock.now();
    let marker = sui_id::reauth_state::seal(state.db.key(), now, now, &req);
    format!(
        "/oauth2/authorize?client_id=some-client&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&state=xyz&code_challenge=ch&code_challenge_method=S256\
         &prompt=login&sui_id_reauth={}",
        utf8_encode(&marker)
    )
}

async fn sign_in_through_callback(
    state: &AppState,
    slot: &super::federation_fail_closed::NonceSlot,
    next: Option<&str>,
) -> (axum::http::StatusCode, axum::http::HeaderMap) {
    let uri = match next {
        Some(n) => format!("/auth/federated/up/start?next={}", urlencode(n)),
        None => "/auth/federated/up/start".to_owned(),
    };
    let started = stage7::start_uri(state, slot, &uri).await;
    stage7::callback(state, &started).await
}

async fn authenticated_by_of(state: &AppState, session: &str) -> String {
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT authenticated_by FROM sessions WHERE id = ?1",
                [session],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("session row")
}

async fn users_with_email(state: &AppState, email: &'static str) -> i64 {
    state
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM users WHERE email_normalized = ?1",
                [email],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("count users")
}

fn assert_refused_with_next_kept(headers: &axum::http::HeaderMap) {
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect location");
    assert!(
        location.starts_with("/admin/login?fed_error=not_confirmed_fresh&reauth=1&next="),
        "refused, with the relying party's flow kept: {location}"
    );
    let next = url::form_urlencoded::parse(location.split_once('?').expect("query").1.as_bytes())
        .find(|(k, _)| k == "next")
        .map(|(_, v)| v.into_owned())
        .expect("next is kept");
    assert!(
        next.starts_with("/oauth2/authorize?") && next.contains("&sui_id_reauth="),
        "the relying party's request and its marker survive the refusal: {next}"
    );
    assert!(
        extract_set_cookie(headers, "sui_id_session").is_none(),
        "a refused sign-in issues no session"
    );
}

/// The provider never sends `auth_time`. A fresh request is refused on the
/// provisioning path (and no user is created) and on the existing-link
/// path. An ordinary sign-in is `provider_unreported`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_request_a_provider_does_not_confirm_is_refused_on_both_paths() {
    let mut state = stage7::base_state().await;
    let auth_time = Arc::new(Mutex::new(AuthTime::Absent));
    let (issuer, slot) =
        mock_upstream_with("sub-q6b-absent", "q6b-absent@example.com", auth_time).await;
    add_federation_provider_config(&mut state, &issuer);
    stage7::seed_provider_row(&state, &issuer).await;

    // Provisioning, fresh asked: refused, and nobody is created.
    let next = next_with_marker(&state);
    let (status, headers) = sign_in_through_callback(&state, &slot, Some(&next)).await;
    assert!(status.is_redirection(), "callback: {status}");
    assert_refused_with_next_kept(&headers);
    assert_eq!(users_with_email(&state, "q6b-absent@example.com").await, 0);

    // Provisioning, nothing asked: signed in, from the accept moment.
    let (status, headers) = sign_in_through_callback(&state, &slot, None).await;
    assert!(status.is_redirection(), "callback: {status}");
    let session = extract_set_cookie(&headers, "sui_id_session").expect("a session");
    assert_eq!(
        authenticated_by_of(&state, &session).await,
        "provider_unreported"
    );

    // The existing link, fresh asked: refused too.
    let next = next_with_marker(&state);
    let (status, headers) = sign_in_through_callback(&state, &slot, Some(&next)).await;
    assert!(status.is_redirection(), "callback: {status}");
    assert_refused_with_next_kept(&headers);
}

/// The provider sends `auth_time`. An ordinary sign-in is
/// `provider_reported`; a fresh request is `provider_confirmed`, and lands on
/// the relying party's `next`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_request_a_provider_confirms_is_recorded_as_confirmed() {
    let mut state = stage7::base_state().await;
    let auth_time = Arc::new(Mutex::new(AuthTime::Now));
    let (issuer, slot) = mock_upstream_with("sub-q6b-now", "q6b-now@example.com", auth_time).await;
    add_federation_provider_config(&mut state, &issuer);
    stage7::seed_provider_row(&state, &issuer).await;

    let (_, headers) = sign_in_through_callback(&state, &slot, None).await;
    let session = extract_set_cookie(&headers, "sui_id_session").expect("a session");
    assert_eq!(
        authenticated_by_of(&state, &session).await,
        "provider_reported"
    );

    let next = next_with_marker(&state);
    let (status, headers) = sign_in_through_callback(&state, &slot, Some(&next)).await;
    assert!(status.is_redirection(), "callback: {status}");
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect location");
    assert!(
        location.starts_with("/oauth2/authorize?"),
        "a confirmed fresh sign-in returns to the relying party's flow: {location}"
    );
    let session = extract_set_cookie(&headers, "sui_id_session").expect("a session");
    assert_eq!(
        authenticated_by_of(&state, &session).await,
        "provider_confirmed"
    );
}
