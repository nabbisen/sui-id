//! RFC 155's option C, §4: `authorize` must pick the choose-account
//! and consent pages' language the way every other page does, not by
//! reading `server_settings.default_lang` directly.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_store::models::ConsentPolicy;
use tower::ServiceExt;

use super::common::*;

fn authorize_url(client_id: &str, challenge: &str, extra: &str) -> String {
    format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&code_challenge={challenge}&code_challenge_method=S256{extra}"
    )
}

/// `GET /oauth2/authorize`, with an `Accept-Language` header when one
/// is given. Returns the response body — the caller checks both the
/// status and the `<html lang="…">` it carries.
async fn get_authorize(
    state: &AppState,
    url: &str,
    session: &str,
    accept_language: Option<&str>,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(header::COOKIE, format!("sui_id_session={session}"));
    if let Some(al) = accept_language {
        req = req.header(header::ACCEPT_LANGUAGE, al);
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("authorize");
    let status = resp.status();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    (status, body)
}

// ── the choose-account page (RFC 152 D3, Q6c) ──────────────────────────

#[tokio::test]
async fn select_account_page_follows_accept_language_over_the_servers_default() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");

    let (status, body) = get_authorize(&state, &url, &session, Some("en-US,en;q=0.9")).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("lang=\"en\""),
        "server default is ja, but Accept-Language: en must still win: {}",
        &body[..200.min(body.len())]
    );
}

#[tokio::test]
async fn select_account_page_follows_the_accounts_own_preference() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let alice = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("alice")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        alice,
        Some("en"),
        chrono::Utc::now(),
    )
    .await
    .expect("set alice's preference to en");
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");

    // The browser asks for Japanese; the account's own preference must
    // still win over both it and the server default (also ja).
    let (status, body) = get_authorize(&state, &url, &session, Some("ja")).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("lang=\"en\""),
        "alice's own preference is en, whatever the browser sends: {}",
        &body[..200.min(body.len())]
    );
}

// ── the consent page (RFC 038, RFC 120) ─────────────────────────────────

async fn client_asking_for_consent_every_time(state: &AppState, session: &str) -> String {
    let (client_id, _secret) = create_client(state, session).await;
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("consent policy");
    client_id
}

#[tokio::test]
async fn consent_page_follows_accept_language_over_the_servers_default() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let client_id = client_asking_for_consent_every_time(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "");

    let (status, body) = get_authorize(&state, &url, &session, Some("en-US,en;q=0.9")).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "expected the consent screen: {body}"
    );
    assert!(
        body.contains("lang=\"en\""),
        "server default is ja, but Accept-Language: en must still win: {}",
        &body[..200.min(body.len())]
    );
}

#[tokio::test]
async fn consent_page_follows_the_accounts_own_preference() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let alice = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("alice")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        alice,
        Some("en"),
        chrono::Utc::now(),
    )
    .await
    .expect("set alice's preference to en");
    let client_id = client_asking_for_consent_every_time(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "");

    let (status, body) = get_authorize(&state, &url, &session, Some("ja")).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "expected the consent screen: {body}"
    );
    assert!(
        body.contains("lang=\"en\""),
        "alice's own preference is en, whatever the browser sends: {}",
        &body[..200.min(body.len())]
    );
}
