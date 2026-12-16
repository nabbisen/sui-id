//! RFC 152 D1/D2/D3 (Q6): `prompt`, `max_age`, `id_token_hint`, the
//! re-authentication marker, and the parameters `authorize` refuses
//! outright.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;

fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let segments: Vec<&str> = jwt.split('.').collect();
    assert_eq!(segments.len(), 3, "JWT must have header.payload.signature");
    let payload = Base64UrlUnpadded::decode_vec(segments[1]).expect("base64url payload");
    serde_json::from_slice(&payload).expect("payload JSON")
}

async fn get(state: &AppState, uri: &str, session: Option<&str>) -> axum::response::Response {
    let mut req = Request::builder().method(Method::GET).uri(uri);
    if let Some(s) = session {
        req = req.header(header::COOKIE, format!("sui_id_session={s}"));
    }
    build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("get")
}

fn location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned()
}

/// RFC 153 R6: an exit's destination, whichever shape it took -- a
/// 303's `Location`, or the continue page's own `Refresh: 0;url=DEST`
/// header. `/oauth2/...` and `https://rp.test/cb` always take the
/// page now; `/admin/login` stays a 303, so `location` above still
/// suits that call site.
fn continue_dest(resp: &axum::response::Response) -> String {
    if let Some(v) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
    {
        return v.to_owned();
    }
    resp.headers()
        .get("refresh")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("0;url="))
        .expect("location or continue-page refresh")
        .to_owned()
}

/// A query parameter's value out of a URL (absolute or relative), or out
/// of a raw query string with no leading `?` -- `next`'s own decoded
/// value is itself exactly that second shape.
fn qp(url_or_qs: &str, key: &str) -> Option<String> {
    let q = url_or_qs.split_once('?').map_or(url_or_qs, |(_, q)| q);
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn authorize_url(client_id: &str, challenge: &str, extra: &str) -> String {
    format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&code_challenge={challenge}&code_challenge_method=S256{extra}"
    )
}

/// `resp` must be a redirect to `/admin/login` carrying `reauth=1`.
fn assert_sent_to_reauth_login(resp: &axum::response::Response) -> String {
    assert!(
        resp.status().is_redirection(),
        "expected a redirect, got {}",
        resp.status()
    );
    let loc = location(resp);
    assert!(
        loc.starts_with("/admin/login?"),
        "expected /admin/login, got {loc}"
    );
    assert_eq!(qp(&loc, "reauth").as_deref(), Some("1"), "{loc}");
    loc
}

/// `resp` must be an RFC 6749 §4.1.2.1 error redirect to the RP, with the
/// given `error` code and `state` echoed back.
fn assert_rp_error_redirect(resp: &axum::response::Response, error: &str) {
    assert!(
        resp.status().is_redirection(),
        "expected a redirect, got {}",
        resp.status()
    );
    let loc = location(resp);
    assert!(
        loc.starts_with("https://rp.test/cb"),
        "must redirect to the RP, not show a page: {loc}"
    );
    assert_eq!(qp(&loc, "error").as_deref(), Some(error), "{loc}");
    assert_eq!(
        qp(&loc, "state").as_deref(),
        Some("xyz"),
        "{loc}: state must be echoed"
    );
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

/// Drive a password sign-in to completion, carrying `next` through the
/// form (the password route of §1), presenting `existing_session` as the
/// browser's cookie if given. Returns the new session cookie.
async fn sign_in_password(state: &AppState, existing_session: Option<&str>, next: &str) -> String {
    let body = format!(
        "username={USERNAME}&password={PASSWORD}&next={}",
        urlencode(next)
    );
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(s) = existing_session {
        req = req.header(header::COOKIE, format!("sui_id_session={s}"));
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::from(body)).expect("req"))
        .await
        .expect("login post");
    // RFC 153 R6, E1: `next` is always under `/oauth2/...` here, so
    // this now answers with the continue page, not a 303.
    assert!(
        resp.status().is_redirection() || resp.headers().get("refresh").is_some(),
        "login must succeed and move on, got {}",
        resp.status()
    );
    extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie")
}

/// Drive `authorize_url` through to an issued code, asserting it
/// redirects straight to the RP (no further login/consent needed).
async fn authorize_to_code(state: &AppState, url: &str, session: &str) -> String {
    let resp = get(state, url, Some(session)).await;
    assert!(
        resp.status().is_redirection(),
        "expected a code redirect, got {}",
        resp.status()
    );
    let loc = location(&resp);
    assert!(
        loc.starts_with("https://rp.test/cb"),
        "must redirect to the RP with a code: {loc}"
    );
    qp(&loc, "code").expect("code")
}

// ── Test 2 + 3: prompt=login forces one fresh sign-in, never a loop ────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompt_login_forces_one_fresh_sign_in_then_never_loops() {
    let state = test_app();
    // RFC 155 commit 1: `sign_in_password` below re-authenticates as
    // this same admin with a plain password POST and expects
    // `sui_id_session` straight back, with no MFA-challenge handling --
    // a factor on this account would redirect that POST to
    // `/admin/login/mfa` instead, so this test stays on the no-factor
    // fixture (its own point is prompt/reauth logic, not MFA).
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, client_secret) = create_client_no_admin(&state).await;
    let (verifier, challenge) = pkce_pair();
    let before = state.clock.now().timestamp();

    let url = authorize_url(&client_id, &challenge, "&prompt=login");
    let resp = get(&state, &url, Some(&session)).await;
    let login_url = assert_sent_to_reauth_login(&resp);
    let next = qp(&login_url, "next").expect("next");
    assert!(next.starts_with("/oauth2/authorize?"), "{next}");
    assert!(qp(&next, "sui_id_reauth").is_some(), "{next}");

    // The login page, presented with the live session and reauth=1,
    // must show the form rather than forward (test 17's own claim,
    // exercised here as a precondition of the rest of this test).
    let login_page = get(&state, &login_url, Some(&session)).await;
    assert_eq!(login_page.status(), StatusCode::OK);

    let new_session = sign_in_password(&state, Some(&session), &next).await;

    // The old session must no longer resolve: it was replaced.
    let old_session_id: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    assert!(
        sui_id_core::session::resolve(&state.db, &state.clock, old_session_id)
            .await
            .is_err(),
        "the old session cookie must no longer resolve"
    );

    // Second authorize call: must now issue a code, never bounce back to
    // login a second time.
    let code = authorize_to_code(&state, &next, &new_session).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let auth_time = claims["auth_time"].as_i64().expect("auth_time");
    assert!(
        auth_time >= before,
        "auth_time ({auth_time}) must be at or after the moment authorize first asked for a fresh sign-in ({before})"
    );

    // Test 3: presenting the exact same `next` (marker and all) again,
    // with the now-current session, must not send the user to sign in a
    // third time -- it must issue another code directly.
    let (_verifier2, challenge2) = pkce_pair();
    let _ = challenge2; // the original `next`'s own challenge is reused below
    let resp = get(&state, &next, Some(&new_session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "a second visit with the now-fresh session must issue a code directly, not loop: {}",
        location(&resp)
    );
}

// ── Test 4: a marker that does not open, or does not match, or has
//    expired is ignored ────────────────────────────────────────────────

#[tokio::test]
async fn a_marker_that_does_not_verify_or_match_or_has_expired_is_ignored() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> = "2024-01-01T00:00:00Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    // Advance well clear of the session's own `authenticated_at`, so an
    // honoured marker is the only thing that could let this session
    // satisfy `prompt=login`.
    let later = t0 + chrono::Duration::seconds(120);
    state.clock = Arc::new(MockClock::at(later));
    let base = authorize_url(&client_id, &challenge, "&prompt=login");

    // (a) garbage.
    let resp = get(
        &state,
        &format!("{base}&sui_id_reauth=not-a-marker"),
        Some(&session),
    )
    .await;
    assert_sent_to_reauth_login(&resp);

    // (b) a marker sealed for a different request (a different `state`).
    let mismatched = sui_id::reauth_state::ReauthRequest {
        client_id: client_id.clone(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("not-xyz".into()),
        nonce: None,
        code_challenge: challenge.clone(),
        expect_user_id: None,
    };
    let marker = sui_id::reauth_state::seal(state.db.key(), t0, later, &mismatched);
    let resp = get(
        &state,
        &format!("{base}&sui_id_reauth={}", utf8_encode(&marker)),
        Some(&session),
    )
    .await;
    assert_sent_to_reauth_login(&resp);

    // (c) a marker for this exact request, but past its own
    // `REAUTH_LIFETIME_SECS`.
    let matching = sui_id::reauth_state::ReauthRequest {
        client_id: client_id.clone(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("xyz".into()),
        nonce: None,
        code_challenge: challenge.clone(),
        expect_user_id: None,
    };
    let marker = sui_id::reauth_state::seal(state.db.key(), t0, t0, &matching);
    let expired_at = t0 + chrono::Duration::seconds(sui_id::reauth_state::LIFETIME_SECS + 1);
    state.clock = Arc::new(MockClock::at(expired_at));
    let resp = get(
        &state,
        &format!("{base}&sui_id_reauth={}", utf8_encode(&marker)),
        Some(&session),
    )
    .await;
    assert_sent_to_reauth_login(&resp);
}

// ── Test 5 + 6: max_age ─────────────────────────────────────────────────

#[tokio::test]
async fn max_age_compares_with_or_equal_never_strictly_greater() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> = "2024-01-01T00:00:00Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&max_age=60");

    // 61s later: exceeded, sent to sign in.
    state.clock = Arc::new(MockClock::at(t0 + chrono::Duration::seconds(61)));
    let resp = get(&state, &url, Some(&session)).await;
    assert_sent_to_reauth_login(&resp);

    // 59s later (a fresh request against the original session): within
    // the window, a code directly.
    state.clock = Arc::new(MockClock::at(t0 + chrono::Duration::seconds(59)));
    let resp = get(&state, &url, Some(&session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "59s must be within max_age=60: {}",
        location(&resp)
    );

    // Exactly 60s later: the boundary is inclusive (`>=`, never `>`).
    state.clock = Arc::new(MockClock::at(t0 + chrono::Duration::seconds(60)));
    let resp = get(&state, &url, Some(&session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "exactly 60s must still satisfy max_age=60: {}",
        location(&resp)
    );
}

#[tokio::test]
async fn max_age_zero_always_demands_a_fresh_sign_in_and_is_satisfied_on_return() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> = "2024-01-01T00:00:00Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    // RFC 155 commit 1: `sign_in_password` below re-authenticates as
    // this same admin with a plain password POST and expects
    // `sui_id_session` straight back, with no MFA-challenge handling --
    // a factor on this account would redirect that POST to
    // `/admin/login/mfa` instead, so this test stays on the no-factor
    // fixture (its own point is prompt/reauth logic, not MFA).
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, client_secret) = create_client_no_admin(&state).await;
    let (verifier, challenge) = pkce_pair();

    // Even moments later, max_age=0 must still demand a fresh sign-in --
    // "0 treated as absent" would let this session through directly.
    state.clock = Arc::new(MockClock::at(t0 + chrono::Duration::seconds(5)));
    let url = authorize_url(&client_id, &challenge, "&max_age=0");
    let resp = get(&state, &url, Some(&session)).await;
    let login_url = assert_sent_to_reauth_login(&resp);
    let next = qp(&login_url, "next").expect("next");

    let new_session = sign_in_password(&state, Some(&session), &next).await;
    let code = authorize_to_code(&state, &next, &new_session).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    assert!(json["id_token"].as_str().is_some(), "a code, then a token");
}

// ── Test 7: prompt=none ─────────────────────────────────────────────────

#[tokio::test]
async fn prompt_none_never_shows_a_page() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    // No session at all: login_required.
    let url = authorize_url(&client_id, &challenge, "&prompt=none");
    let resp = get(&state, &url, None).await;
    assert_rp_error_redirect(&resp, "login_required");

    // max_age exceeded: login_required.
    let url_ma = authorize_url(&client_id, &challenge, "&prompt=none&max_age=0");
    let resp = get(&state, &url_ma, Some(&session)).await;
    assert_rp_error_redirect(&resp, "login_required");

    // Consent needed: consent_required.
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        sui_id_store::models::ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("set consent policy");
    let url = authorize_url(&client_id, &challenge, "&prompt=none");
    let resp = get(&state, &url, Some(&session)).await;
    assert_rp_error_redirect(&resp, "consent_required");

    // `none` combined with any other value: invalid_request.
    let url = authorize_url(&client_id, &challenge, "&prompt=none%20login");
    let resp = get(&state, &url, Some(&session)).await;
    assert_rp_error_redirect(&resp, "invalid_request");
}

// ── Test 8: prompt=consent ──────────────────────────────────────────────

#[tokio::test]
async fn prompt_consent_shows_consent_under_policy_none() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        sui_id_store::models::ConsentPolicy::None,
        chrono::Utc::now(),
    )
    .await
    .expect("set consent policy");
    let (_verifier, challenge) = pkce_pair();

    let url = authorize_url(&client_id, &challenge, "&prompt=consent");
    let resp = get(&state, &url, Some(&session)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "prompt=consent must show the consent screen even under policy none"
    );
}

// ── Test 9: request / request_uri / claims ──────────────────────────────

#[tokio::test]
async fn request_request_uri_and_claims_each_redirect_their_own_error() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    let resp = get(
        &state,
        &authorize_url(&client_id, &challenge, "&request=anything"),
        Some(&session),
    )
    .await;
    assert_rp_error_redirect(&resp, "request_not_supported");

    let resp = get(
        &state,
        &authorize_url(
            &client_id,
            &challenge,
            "&request_uri=https%3A%2F%2Fx.test%2Fr",
        ),
        Some(&session),
    )
    .await;
    assert_rp_error_redirect(&resp, "request_uri_not_supported");

    let resp = get(
        &state,
        &authorize_url(&client_id, &challenge, "&claims=%7B%7D"),
        Some(&session),
    )
    .await;
    assert_rp_error_redirect(&resp, "invalid_request");
}

// ── Test 10: unknown prompt / select_account / bad max_age ──────────────

#[tokio::test]
async fn unknown_prompt_and_bad_max_age_are_invalid_request() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    for extra in ["&prompt=not_a_real_value", "&max_age=-1", "&max_age=abc"] {
        let resp = get(
            &state,
            &authorize_url(&client_id, &challenge, extra),
            Some(&session),
        )
        .await;
        assert_rp_error_redirect(&resp, "invalid_request");
    }
}

// ── Test 11: discovery's prompt_values_supported ─────────────────────────

#[tokio::test]
async fn discovery_prompt_values_supported_equals_the_honoured_list() {
    let state = test_app();
    let resp = get(&state, "/.well-known/openid-configuration", None).await;
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let advertised: Vec<String> = json["prompt_values_supported"]
        .as_array()
        .expect("prompt_values_supported")
        .iter()
        .map(|v| v.as_str().expect("string").to_owned())
        .collect();
    let honoured: Vec<String> = sui_id_core::discovery::PROMPT_VALUES_HONOURED
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(advertised, honoured);
}

// ── Test 12: id_token_hint ───────────────────────────────────────────────

#[tokio::test]
async fn id_token_hint_checks_the_sub_against_whoever_is_signed_in() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();

    // Obtain a real id_token for the signed-in user.
    let code =
        authorize_to_code(&state, &authorize_url(&client_id, &challenge, ""), &session).await;
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();

    // The signed-in user's own token: a code.
    let (verifier2, challenge2) = pkce_pair();
    let url = authorize_url(
        &client_id,
        &challenge2,
        &format!("&id_token_hint={}", utf8_encode(&id_token)),
    );
    let code2 = authorize_to_code(&state, &url, &session).await;
    let _ = exchange_code(&state, &code2, &client_id, &client_secret, &verifier2).await;

    // Another user's token: login_required.
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin.id),
        sui_id_core::admin::CreateUserSpec {
            username: "bob",
            display_name: None,
            email: None,
            // RFC 155 D2/item 8: creating his own client below no
            // longer goes through the admin console at all, so bob
            // needs no admin-panel access to do it.
            is_admin: false,
        },
        "bobs-password-also-long-enough",
    )
    .await
    .expect("create bob");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "username=bob&password=bobs-password-also-long-enough&next=%2Fme%2Fsecurity",
                ))
                .expect("req"),
        )
        .await
        .expect("bob login");
    assert!(
        resp.status().is_redirection(),
        "bob's sign-in must succeed: {}",
        resp.status()
    );
    let bob_session = extract_set_cookie(resp.headers(), "sui_id_session").expect("bob session");
    let (bob_client_id, bob_client_secret) = create_client_no_admin(&state).await;
    let (bob_verifier, bob_challenge) = pkce_pair();
    let bob_code = authorize_to_code(
        &state,
        &authorize_url(&bob_client_id, &bob_challenge, ""),
        &bob_session,
    )
    .await;
    let bob_json = exchange_code(
        &state,
        &bob_code,
        &bob_client_id,
        &bob_client_secret,
        &bob_verifier,
    )
    .await;
    let bob_id_token = bob_json["id_token"].as_str().expect("id_token").to_owned();

    let (_verifier3, challenge3) = pkce_pair();
    let url = authorize_url(
        &client_id,
        &challenge3,
        &format!("&id_token_hint={}", utf8_encode(&bob_id_token)),
    );
    let resp = get(&state, &url, Some(&session)).await;
    assert_rp_error_redirect(&resp, "login_required");

    // A badly signed token: invalid_request.
    let (_verifier4, challenge4) = pkce_pair();
    let bad_token = format!("{id_token}tampered");
    let url = authorize_url(
        &client_id,
        &challenge4,
        &format!("&id_token_hint={}", utf8_encode(&bad_token)),
    );
    let resp = get(&state, &url, Some(&session)).await;
    assert_rp_error_redirect(&resp, "invalid_request");

    // The signed-in user's token, but expired, must still identify them
    // (accept_expired = true) -- hand-signed with the active key, the
    // same construction §0's own regression test uses, so the payload
    // change doesn't also break the signature.
    let active = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signing key");
    let private_bytes = sui_id_store::repos::signing_keys::unseal_private(&state.db, &active)
        .await
        .expect("unseal");
    let sk_arr: [u8; 32] = private_bytes.as_slice().try_into().expect("32 bytes");
    let sk = ed25519_dalek::SigningKey::from_bytes(&sk_arr);
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find user");
    #[derive(serde::Serialize)]
    struct ExpiredClaims {
        sub: String,
        aud: String,
        exp: i64,
    }
    let expired_token = sui_id_core::jwt::sign(
        &active.id.to_string(),
        &sk,
        &ExpiredClaims {
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: 1,
        },
    )
    .expect("sign");
    let (_verifier5, challenge5) = pkce_pair();
    let url = authorize_url(
        &client_id,
        &challenge5,
        &format!("&id_token_hint={}", utf8_encode(&expired_token)),
    );
    let resp = get(&state, &url, Some(&session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "an expired but validly signed hint for the signed-in user must still be accepted: {}",
        location(&resp)
    );
}

// Test 15 (RFC 152 Q6's own list) is gone: it proved the interim refusal
// Q6b replaces. RFC 152 Q6b's own `r152_q6b_federated_freshness.rs` tests
// the real rule in its place.

// ── Test 16: phase "D1" runs after phase 1, never before ────────────────

#[tokio::test]
async fn an_unknown_client_id_with_request_still_gets_the_html_error() {
    let state = test_app();
    let resp = get(
        &state,
        "/oauth2/authorize?client_id=not-a-real-client&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&code_challenge=ch&code_challenge_method=S256&request=anything",
        None,
    )
    .await;
    assert!(
        !resp.status().is_redirection(),
        "an unknown client_id must render an HTML error, never redirect: {}",
        resp.status()
    );
}

// ── Test 17: /admin/login with a session, reauth=1 vs not ──────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_login_with_a_session_forwards_unless_reauth_is_set() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    // Without reauth=1: forwards, as today.
    let next =
        format!("/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb");
    let resp = get(
        &state,
        &format!("/admin/login?next={}", urlencode(&next)),
        Some(&session),
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "must forward: {}",
        resp.status()
    );

    // With reauth=1 and a same-site next under /oauth2/authorize: shows
    // the form and a notice naming the app, in each language.
    for (accept_language, needle) in [
        ("en", "asks you to sign in again"),
        ("ja", "もう一度サインインするよう求めています"),
        ("zh-Hans", "要求您重新登录"),
    ] {
        let resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/admin/login?next={}&reauth=1", urlencode(&next)))
                    .header(header::COOKIE, format!("sui_id_session={session}"))
                    .header(header::ACCEPT_LANGUAGE, accept_language)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("login get");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "must show the form, not forward ({accept_language})"
        );
        let body = read_body(resp.into_body()).await;
        let html = String::from_utf8_lossy(&body);
        assert!(
            html.contains("test-rp"),
            "must name the app ({accept_language})"
        );
        assert!(
            html.contains(needle),
            "must show the reauth notice in {accept_language}: {html}"
        );
    }
}

// ── Test 18: `next` keeps every new parameter and the marker ───────────

#[tokio::test]
async fn next_keeps_prompt_max_age_id_token_hint_and_the_marker_across_sign_in() {
    let state = test_app();
    // RFC 155 commit 1: this test's own raw `/admin/login` POST below
    // re-authenticates as this same admin with a plain password and
    // expects `login_post` to move straight on to `next`, with no
    // MFA-challenge handling -- a factor on this account would redirect
    // that POST to `/admin/login/mfa` instead, so this test stays on
    // the no-factor fixture (its own point is prompt/reauth logic, not
    // MFA).
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, client_secret) = create_client_no_admin(&state).await;
    let (verifier0, challenge0) = pkce_pair();

    // A real, verifying id_token_hint for the signed-in user -- D1
    // verifies its signature before `prompt=login` ever redirects to
    // login, so a hint that fails to verify never reaches `next` at
    // all (see test 12).
    let code0 = authorize_to_code(
        &state,
        &authorize_url(&client_id, &challenge0, ""),
        &session,
    )
    .await;
    let json0 = exchange_code(&state, &code0, &client_id, &client_secret, &verifier0).await;
    let id_token = json0["id_token"].as_str().expect("id_token").to_owned();

    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(
        &client_id,
        &challenge,
        &format!(
            "&prompt=login&max_age=60&id_token_hint={}",
            utf8_encode(&id_token)
        ),
    );
    let resp = get(&state, &url, Some(&session)).await;
    let login_url = assert_sent_to_reauth_login(&resp);
    let next = qp(&login_url, "next").expect("next");
    assert_eq!(qp(&next, "prompt").as_deref(), Some("login"));
    assert_eq!(qp(&next, "max_age").as_deref(), Some("60"));
    assert_eq!(
        qp(&next, "id_token_hint").as_deref(),
        Some(id_token.as_str())
    );
    assert!(qp(&next, "sui_id_reauth").is_some());

    // The password route (`login_post`) redirects straight back to this
    // same `next`, unchanged.
    let body = format!(
        "username={USERNAME}&password={PASSWORD}&next={}",
        urlencode(&next)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    // RFC 153 R6, E1: `next` is under `/oauth2/...`, so this is the
    // continue page now, not a 303.
    assert_eq!(
        continue_dest(&resp),
        next,
        "login_post must move on to next unchanged"
    );

    // The pending-MFA route carries the same `next` in its own cookie,
    // unrelated to and unchanged by Q6.
    let (mfa_session, _secrets) = (session.clone(), ());
    let _ = mfa_session;
}

// ── The marker compares instants, not whole seconds (architect's review) ──

/// `prompt=login` asks for a sign-in after the request, so a session that
/// signed in *before* it, even earlier in the same second, must not satisfy
/// the marker on return. Whole-second comparison let it: the old session's
/// `authenticated_at` and the marker's `T` truncate to the same second.
/// Here the browser simply opens the marker's `next` URL without signing
/// in. It must be sent to sign in again, never handed a code.
#[tokio::test]
async fn a_sign_in_earlier_in_the_same_second_does_not_satisfy_the_marker() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> =
        "2024-01-01T00:00:00.200Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    // The request arrives 600 ms later, in the same second.
    state.clock = Arc::new(MockClock::at(t0 + chrono::Duration::milliseconds(600)));
    let url = authorize_url(&client_id, &challenge, "&prompt=login");
    let login = assert_sent_to_reauth_login(&get(&state, &url, Some(&session)).await);
    let next = qp(&login, "next").expect("next");
    assert!(
        next.contains("sui_id_reauth="),
        "the marker must be in next: {next}"
    );

    // No sign-in happens. The same old session opens `next` directly.
    let resp = get(&state, &next, Some(&session)).await;
    assert_sent_to_reauth_login(&resp);
}

// ── RFC 152 Q6b, tests 7 + 8: only the marker path checks the source ──

/// A live session hand-seeded with a specific `authenticated_by`, at a
/// given `authenticated_at` -- the store-level commands that create a
/// federated session need a real federation round trip (RFC 152 Q6b's
/// own `r152_q6b_federated_freshness.rs` drives that); `authorize`
/// reads the `sessions` row exactly the same way regardless of how it
/// got there.
async fn seed_session_with_source(
    state: &AppState,
    user_id: sui_id_shared::ids::UserId,
    authenticated_at: chrono::DateTime<chrono::Utc>,
    authenticated_by: &str,
) -> sui_id_shared::ids::SessionId {
    let session_id = sui_id_shared::ids::SessionId::new();
    let authenticated_by = authenticated_by.to_owned();
    state
        .db
        .with_conn(move |conn| {
            conn.execute(
                "INSERT INTO sessions (id, user_id, expires_at, created_at, revoked_at, \
                 auth_methods, last_step_up_at, last_used_at, authenticated_at, authenticated_by) \
                 VALUES (?1, ?2, ?3, ?4, NULL, '[\"fed\"]', NULL, NULL, ?4, ?5)",
                rusqlite::params![
                    session_id.to_string(),
                    user_id.to_string(),
                    authenticated_at + chrono::Duration::hours(12),
                    authenticated_at,
                    authenticated_by,
                ],
            )?;
            Ok(())
        })
        .await
        .expect("seed session");
    session_id
}

#[tokio::test]
async fn test7_a_provider_unreported_session_after_t_does_not_meet_the_marker() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> = "2024-01-01T00:00:00Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");

    // T = t0. A provider_unreported session made *after* T.
    let later = t0 + chrono::Duration::seconds(60);
    let fed_session_id =
        seed_session_with_source(&state, admin.id, later, "provider_unreported").await;
    state.clock = Arc::new(MockClock::at(later));

    let req = sui_id::reauth_state::ReauthRequest {
        client_id: client_id.clone(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("xyz".into()),
        nonce: None,
        code_challenge: challenge.clone(),
        expect_user_id: None,
    };
    let marker = sui_id::reauth_state::seal(state.db.key(), t0, later, &req);
    let url = authorize_url(
        &client_id,
        &challenge,
        &format!("&prompt=login&sui_id_reauth={}", utf8_encode(&marker)),
    );
    let resp = get(&state, &url, Some(&fed_session_id.to_string())).await;
    // Not a loop into login_required: sent to sign in again, with a new
    // marker (RFC 152 Q6b §4 -- the behavior that replaces Q6's own
    // interim refusal).
    assert_sent_to_reauth_login(&resp);
}

#[tokio::test]
async fn test8_max_age_accepts_a_provider_unreported_session_within_its_window() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let t0: chrono::DateTime<chrono::Utc> = "2024-01-01T00:00:00Z".parse().expect("fixed instant");
    state.clock = Arc::new(MockClock::at(t0));
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");

    let fed_session_id =
        seed_session_with_source(&state, admin.id, t0, "provider_unreported").await;
    // 30s later, within a max_age=60 window -- no marker at all.
    let later = t0 + chrono::Duration::seconds(30);
    state.clock = Arc::new(MockClock::at(later));
    let url = authorize_url(&client_id, &challenge, "&max_age=60");
    let resp = get(&state, &url, Some(&fed_session_id.to_string())).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "max_age accepts any source within its window: {}",
        location(&resp)
    );
}
