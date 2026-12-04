//! RFC 152 D2/D9 (Q6a): `auth_time` in every ID token, carried unchanged
//! through a refresh, fail-closed on a missing one, and the empty scope
//! list's end.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;
use url::Url;

use super::common::*;

fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let segments: Vec<&str> = jwt.split('.').collect();
    assert_eq!(segments.len(), 3, "JWT must have header.payload.signature");
    let payload = Base64UrlUnpadded::decode_vec(segments[1]).expect("base64url payload");
    serde_json::from_slice(&payload).expect("payload JSON")
}

async fn get_code(state: &AppState, session: &str, client_id: &str, challenge: &str) -> String {
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();
    Url::parse(&location)
        .expect("absolute redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code in redirect")
}

async fn exchange_code(
    state: &AppState,
    code: &str,
    client_id: &str,
    client_secret: &str,
    verifier: &str,
) -> serde_json::Value {
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("token");
    assert_eq!(resp.status(), StatusCode::OK, "code exchange must succeed");
    let bytes = read_body(resp.into_body()).await;
    serde_json::from_slice(&bytes).expect("json")
}

async fn exchange_refresh(
    state: &AppState,
    refresh_token: &str,
    client_id: &str,
    client_secret: &str,
) -> axum::response::Response {
    let body = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}&client_id={client_id}&client_secret={client_secret}"
    );
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("refresh")
}

async fn session_authenticated_at(state: &AppState, session_id: &str) -> i64 {
    let session_id = session_id.to_owned();
    state
        .db
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT authenticated_at FROM sessions WHERE id = ?1",
                [session_id],
                |r| r.get::<_, chrono::DateTime<chrono::Utc>>(0),
            )?)
        })
        .await
        .expect("session row")
        .timestamp()
}

// RFC 152 D2 (Q6a), test 4 (direct path) + test 6 (every ID token has an
// integer auth_time, from exchange).
#[tokio::test]
async fn the_authorization_code_path_carries_auth_time_into_the_id_token() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let session_authenticated_at = session_authenticated_at(&state, &session).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();

    let code = get_code(&state, &session, &client_id, &challenge).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;

    let claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let auth_time = claims["auth_time"]
        .as_i64()
        .expect("auth_time must be an integer");
    assert_eq!(
        auth_time, session_authenticated_at,
        "auth_time must be the signing-in session's own authenticated_at"
    );
}

// RFC 152 D2 (Q6a), test 4 (the consent POST path): the same claim, issued
// through `/oauth2/consent` rather than the direct authorize redirect.
#[tokio::test]
async fn the_consent_post_path_also_carries_auth_time_into_the_id_token() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;
    use sui_id_store::models::ConsentPolicy;
    // Pinned well away from the real wall clock: a mutation that reads
    // `chrono::Utc::now()` instead of the session's own `authenticated_at`
    // would read the *real* now and miss by years, not by a timing race.
    let mut state = test_app();
    state.clock = Arc::new(MockClock::at(
        "2020-01-01T00:00:00Z".parse().expect("fixed instant"),
    ));
    let session = complete_setup_and_login(&state).await;
    let session_authenticated_at = session_authenticated_at(&state, &session).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("consent policy");
    let (verifier, challenge) = pkce_pair();

    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize");
    assert_eq!(resp.status(), StatusCode::OK, "the consent screen");
    let consent_cookie =
        extract_set_cookie(resp.headers(), "sui_id_consent").expect("consent state cookie");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf cookie");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/consent")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_session={session}; sui_id_consent={consent_cookie}; sui_id_csrf={csrf}"
                    ),
                )
                .body(Body::from(format!("decision=approve&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("consent post");
    // RFC 153 R6, E6: the client's redirect_uri is always absolute, so
    // this now answers with the continue page (`Refresh`), not a 303.
    let location = resp
        .headers()
        .get("refresh")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("0;url="))
        .expect("continue-page refresh header")
        .to_owned();
    let code = Url::parse(&location)
        .expect("absolute redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code in redirect");

    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let auth_time = claims["auth_time"]
        .as_i64()
        .expect("auth_time must be an integer");
    assert_eq!(
        auth_time, session_authenticated_at,
        "auth_time must be the signing-in session's own authenticated_at"
    );
}

// RFC 152 D2 (Q6a), test 5 + test 6 (the refresh branch): after the clock
// advances, a refresh's ID token and new refresh token carry the
// *original* sign-in time, not the refresh's own moment.
#[tokio::test]
async fn a_refresh_repeats_the_original_auth_time_not_the_refreshs_own_now() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let login_now = chrono::Utc::now();
    state.clock = Arc::new(MockClock::at(login_now));
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();

    let code = get_code(&state, &session, &client_id, &challenge).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let original_claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let original_auth_time = original_claims["auth_time"].as_i64().expect("auth_time");
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // Advance the clock well past the sign-in, then refresh.
    let later = login_now + chrono::Duration::hours(2);
    state.clock = Arc::new(MockClock::at(later));
    let resp = exchange_refresh(&state, &refresh_token, &client_id, &client_secret).await;
    assert_eq!(resp.status(), StatusCode::OK, "refresh must succeed");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let refreshed_claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let refreshed_auth_time = refreshed_claims["auth_time"].as_i64().expect("auth_time");

    assert_eq!(
        refreshed_auth_time, original_auth_time,
        "a refresh must repeat the original auth_time, never the refresh's own now"
    );
    assert_ne!(
        refreshed_auth_time,
        later.timestamp(),
        "sanity: the refresh's own now must actually differ from the original sign-in"
    );

    // A second rotation, further still, must also carry the *original*
    // time -- this is what actually proves the successor row stores it,
    // not just that the first response's own claim happened to be built
    // from the still-in-scope `auth_time` local rather than the row.
    let new_refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    let even_later = later + chrono::Duration::hours(2);
    state.clock = Arc::new(MockClock::at(even_later));
    let resp = exchange_refresh(&state, &new_refresh_token, &client_id, &client_secret).await;
    assert_eq!(resp.status(), StatusCode::OK, "second refresh must succeed");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let twice_refreshed_claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let twice_refreshed_auth_time = twice_refreshed_claims["auth_time"]
        .as_i64()
        .expect("auth_time");
    assert_eq!(
        twice_refreshed_auth_time, original_auth_time,
        "a second rotation must still carry the original auth_time, proving the stored \
         successor row (not just the first response) carries it forward"
    );
}

// RFC 152 D2 (Q6a), test 7: a refresh token whose `auth_time` is cleared
// directly in SQL is refused with `invalid_grant`, never falls back to
// `now`.
#[tokio::test]
async fn a_refresh_token_with_no_recorded_auth_time_is_refused() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();

    let code = get_code(&state, &session, &client_id, &challenge).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    state
        .db
        .with_conn(|conn| {
            conn.execute("UPDATE refresh_tokens SET auth_time = NULL", [])?;
            Ok(())
        })
        .await
        .expect("clear auth_time");

    let resp = exchange_refresh(&state, &refresh_token, &client_id, &client_secret).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a refresh token with no recorded auth_time must be refused, not silently re-stamped"
    );
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(json["error"].as_str(), Some("invalid_grant"));
}

// RFC 152 D9 (Q6a), test 13: a request for a scope the app's own list does
// not name is `invalid_scope`, naming the console page.
#[tokio::test]
async fn a_request_for_a_scope_the_app_does_not_allow_is_invalid_scope_naming_the_console() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client_with_scopes(&state, &session, "openid").await;
    let (_verifier, challenge) = pkce_pair();

    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid%20something_undefined&state=xyz\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize");
    assert!(
        resp.status().is_redirection(),
        "a known client/redirect_uri still redirects the protocol error"
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();
    assert!(
        location.contains("error=invalid_scope"),
        "expected invalid_scope, got {location}"
    );
    let parsed = Url::parse(&location).expect("absolute redirect");
    let description = parsed
        .query_pairs()
        .find(|(k, _)| k == "error_description")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    assert!(
        description.contains("Applications") && description.contains("Apps"),
        "the refusal must name the console page: {description}"
    );
    let _ = client_secret; // only the id matters for this request
}
