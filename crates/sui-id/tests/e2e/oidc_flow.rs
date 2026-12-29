//! OIDC end-to-end happy and unhappy paths: full flow, PKCE, redirect_uri, discovery, healthz, rate limit, GC of expired auth codes.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;

use super::common::*;
use tower::ServiceExt;
use url::Url;

#[tokio::test]
async fn full_flow_setup_authorize_token_userinfo_refresh() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    // /authorize - should redirect with ?code=...
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&nonce=n0&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    assert!(
        resp.status().is_redirection(),
        "expected redirect, got {}",
        resp.status()
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location header")
        .to_owned();
    let parsed = Url::parse(&location).expect("absolute redirect");
    assert_eq!(parsed.host_str(), Some("rp.test"));
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code in redirect");

    // /token authorization_code grant
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    assert_eq!(resp.status(), StatusCode::OK, "/token should succeed");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let access = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    let refresh = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    assert!(
        json["id_token"].is_string(),
        "openid scope should yield id_token"
    );
    assert_eq!(json["token_type"].as_str(), Some("Bearer"));

    // /userinfo with the bearer access token
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/userinfo")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("userinfo");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = read_body(resp.into_body()).await;
    let info: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    // RFC 152 D4 (Q8): preferred_username/name are gated on the
    // `profile` scope now, like email already was — this flow's own
    // request (line 26) asks for `scope=openid` alone, so neither is
    // returned.
    assert_eq!(info["preferred_username"].as_str(), None);
    assert_eq!(info["name"].as_str(), None);

    // refresh_token grant
    let body = format!(
        "grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}&client_secret={client_secret}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("refresh");
    assert_eq!(resp.status(), StatusCode::OK, "refresh should succeed");
    let body_bytes = read_body(resp.into_body()).await;
    let json2: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let new_refresh = json2["refresh_token"].as_str().expect("rotated refresh");
    assert_ne!(new_refresh, refresh, "refresh tokens must rotate");

    // Old refresh must now be rejected.
    let body = format!(
        "grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}&client_secret={client_secret}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("replay");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "replayed refresh must fail"
    );
}

#[tokio::test]
async fn pkce_mismatch_is_rejected() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    let (_verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let parsed = Url::parse(&location).expect("redirect");
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    // Use a *wrong* verifier.
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier=not-the-right-verifier-at-all-x"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// `authorize::bind_code`'s exchange-time check: a code issued to one
/// client is redeemed presenting a *different* client's credentials, at
/// the same registered redirect_uri (`create_client` always registers
/// `https://rp.test/cb`, so this isolates the `client_id` comparison
/// from the `redirect_uri` one). The authorize-time redirect check
/// (`redirect_uri_mismatch_is_rejected_at_authorize`, below) is a
/// different step; this is the one that runs again at exchange.
#[tokio::test]
async fn a_code_redeemed_by_a_different_client_than_issued_to_is_rejected() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _client_secret) = create_client(&state, &session).await;
    let (other_client_id, other_client_secret) = create_client(&state, &session).await;
    assert_ne!(client_id, other_client_id, "two distinct clients");

    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let parsed = Url::parse(&location).expect("redirect");
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    // Redeem client_id's code as other_client_id, at the same
    // registered redirect_uri and with the right verifier -- the only
    // wrong thing here is which client is presenting it.
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={other_client_id}&client_secret={other_client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a different client must not redeem this code"
    );
}

/// `authorize::bind_code`'s other half: `if consumed.0.redirect_uri !=
/// req.redirect_uri { ...invalid_grant... }`. The authorize-time check
/// (`redirect_uri_mismatch_is_rejected_at_authorize`, below) only proves a
/// mismatch is refused before a code is even issued; this is the one that
/// runs again at exchange, against the registered `client_id`'s own code,
/// isolating `redirect_uri` from the `client_id` comparison the sibling
/// test above isolates.
#[tokio::test]
async fn a_code_redeemed_with_a_different_redirect_uri_than_issued_to_is_rejected() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let parsed = Url::parse(&location).expect("redirect");
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    // Redeem with the right client and verifier, at a redirect_uri the
    // code was not issued under -- the only wrong thing here is which
    // redirect_uri is presented.
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fother\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a different redirect_uri must not redeem this code"
    );
}

#[tokio::test]
async fn redirect_uri_mismatch_is_rejected_at_authorize() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _) = create_client(&state, &session).await;

    let (_v, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Fattacker.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    // Should NOT be a redirect to the attacker.
    if resp.status().is_redirection() {
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            !loc.contains("attacker.test"),
            "redirect must not point at attacker.test, got {loc}"
        );
    } else {
        // 400-class response also acceptable.
        assert!(
            resp.status().is_client_error(),
            "expected error, got {}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn discovery_advertises_only_supported_features() {
    let state = test_app();
    let router = build_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("discovery");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let algs = json["id_token_signing_alg_values_supported"]
        .as_array()
        .expect("array");
    assert!(algs.iter().any(|v| v.as_str() == Some("EdDSA")));
    assert!(!algs.iter().any(|v| v.as_str() == Some("RS256")));
}

#[tokio::test]
async fn healthz_returns_ok_and_does_not_leak_state() {
    let state = test_app();
    let router = build_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("healthz");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(json["status"].as_str(), Some("ok"));
    // Must NOT leak whether the system is initialized, who is logged in, etc.
    assert!(json.get("initialized").is_none());
    assert!(json.get("user_count").is_none());
}

#[tokio::test]
async fn login_rate_limit_returns_429_with_retry_after() {
    let state = test_app();
    // RFC 155 D2: the factor-bearing default makes two real
    // `/admin/login` HTTP round trips of its own (the TOTP enrolment's
    // re-login), consuming budget from the same IP-keyed login limiter
    // this test's own loop measures -- the no-factor fixture's account
    // creation signs its session in at the store layer, not through
    // `/admin/login`, so it leaves the budget untouched.
    let _session = complete_setup_and_login_without_second_factor(&state).await;

    // The window arithmetic (what "exhausted" means, when it resets) is
    // already proven deterministically, with a controllable clock, by
    // crates/sui-id/src/runtime/ratelimit/tests.rs. This test's only job
    // is to show the route is wired to that same limiter and returns 429
    // with a sane Retry-After once it is exhausted -- so the budget is
    // burned by calling the limiter directly, in-process, rather than by
    // ten real HTTP round trips racing the 60-second window under
    // whatever load the machine is under. `ClientIp`'s own fallback
    // (`handlers.rs`) is `127.0.0.1` for a request with no `ConnectInfo`,
    // exactly what `router.oneshot` below produces, so this uses the same
    // key the real request will.
    let ip: std::net::IpAddr = "127.0.0.1".parse().expect("loopback");
    for i in 0..10 {
        let decision = state.limiters.login.check("login", ip, state.clock.now());
        assert!(decision.allowed, "request {i} unexpectedly throttled");
    }

    // The eleventh attempt, the only real HTTP request this test makes,
    // should be throttled with 429 + Retry-After.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("username=alice&password=wrong"))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login throttled");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry = resp
        .headers()
        .get(header::RETRY_AFTER)
        .expect("retry-after header");
    let secs: i64 = retry.to_str().expect("ascii").parse().expect("integer");
    assert!(secs > 0 && secs <= 60);
}

/// RFC 097 stage 2 fix round 1, item 2 (browser-login-rate-limit): the
/// claim names the second-factor POST as sharing the password step's
/// bucket, but the only cited test drove `/admin/login`, never
/// `/admin/login/mfa` -- deleting `enforce_rate_limit` from
/// `mfa_challenge_post` turned no end-to-end test red. Same technique as
/// `login_rate_limit_returns_429_with_retry_after`: burn the shared
/// `login` bucket in-process, then one real HTTP request to the
/// second-factor route. `enforce_rate_limit` runs before CSRF or any
/// session check in `mfa_challenge_post`, so an otherwise-invalid form
/// still proves the limiter is reached first.
#[tokio::test]
async fn mfa_challenge_post_rate_limit_returns_429_with_retry_after() {
    let state = test_app();
    let _session = complete_setup_and_login_without_second_factor(&state).await;

    let ip: std::net::IpAddr = "127.0.0.1".parse().expect("loopback");
    for i in 0..10 {
        let decision = state.limiters.login.check("login", ip, state.clock.now());
        assert!(decision.allowed, "request {i} unexpectedly throttled");
    }

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("code=000000&_csrf=wrong"))
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa challenge throttled");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry = resp
        .headers()
        .get(header::RETRY_AFTER)
        .expect("retry-after header");
    let secs: i64 = retry.to_str().expect("ascii").parse().expect("integer");
    assert!(secs > 0 && secs <= 60);
}

#[tokio::test]
async fn gc_purges_expired_auth_codes() {
    use chrono::{Duration, Utc};
    use sui_id_store::models::AuthorizationCodeRow;
    use sui_id_store::repos::auth_codes;

    let state = test_app();
    // Complete setup so that a real user and client exist in the DB.
    // Migration 0019 added FK constraints on auth_codes(user_id, client_id),
    // so we need real referents to insert a test row.
    let session = complete_setup_and_login(&state).await;
    let (client_id_str, _) = create_client(&state, &session).await;
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find user");
    let client_id: sui_id_shared::ids::ClientId = client_id_str.parse().expect("client_id");

    // Insert a code that already expired one minute ago.
    let row = AuthorizationCodeRow {
        code_hash: sui_id_shared::CodeHash::from_stored("deadbeef".repeat(8)),
        client_id,
        user_id: user.id,
        redirect_uri: "https://rp.test/cb".into(),
        scope: "openid".into(),
        nonce: None,
        code_challenge: "x".into(),
        code_challenge_method: "S256".into(),
        expires_at: Utc::now() - Duration::minutes(1),
        consumed: false,
        created_at: Utc::now() - Duration::minutes(2),
        auth_methods: vec![],
        auth_time: Utc::now() - Duration::minutes(2),
    };
    auth_codes::insert(&state.db, &row).await.expect("insert");

    // Confirm the row exists before GC.
    let count_before: i64 = state
        .db
        .with_conn(|conn| {
            Ok(conn
                .query_row("SELECT COUNT(*) FROM auth_codes", [], |r| r.get(0))
                .expect("count"))
        })
        .await
        .expect("query");
    assert!(count_before >= 1);

    sui_id::gc::run_once(&state).await;

    let count_after: i64 = state
        .db
        .with_conn(|conn| {
            Ok(conn
                .query_row("SELECT COUNT(*) FROM auth_codes", [], |r| r.get(0))
                .expect("count"))
        })
        .await
        .expect("query");
    assert_eq!(count_after, 0, "expired auth code should have been GCed");
}

/// RFC 123 D1's per-IP bucket applies to `/oauth2/token` too, not only
/// `/oauth2/introspect` and `/oauth2/revoke` -- `enforce_rate_limit` with
/// `RateLimitKey::Token` runs first in the `token` handler, before the
/// request body is even parsed into a grant, so any repeated POST trips
/// it. Modelled on `r123.rs`'s `shrink_client_endpoint_limits`: the
/// production budget (60/60s, `ratelimit.rs`'s `Limiters::default`) is too
/// large to exhaust quickly, so this shrinks `AppState::limiters.token`
/// immediately after construction, before the state is ever cloned.
#[tokio::test]
async fn token_endpoint_refuses_past_its_own_per_ip_limit() {
    let mut state = test_app();
    {
        let limiters = std::sync::Arc::get_mut(&mut state.limiters)
            .expect("limiters must be uniquely owned before first use");
        limiters.token = sui_id::ratelimit::Limiter::new(3, 60);
    }

    let mut saw_429 = false;
    for _ in 0..6 {
        let body = "grant_type=authorization_code&code=garbage&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
                     &client_id=00000000-0000-4000-8000-000000000099&client_secret=garbage";
        let router = build_router(state.clone());
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("req");
        let resp = router.oneshot(req).await.expect("token");
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "six requests from one IP all accepted; /oauth2/token's own per-IP limit did not fire"
    );
}
