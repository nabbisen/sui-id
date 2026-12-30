//! RFC 097 stage 4 §1/§8.4: sui-id signs a person out only when the
//! request comes from their own browser, and either the app proves it
//! is theirs or the person agrees. Each test here is named after one
//! row of RFC 097's own fault table (§8.4); the seven tests that assert
//! the *old* rule live on in `logout_jwks.rs`, `scope_logout.rs`,
//! `host_cookie_prefix_flow.rs` and `r120_routes.rs`, changed rather
//! than deleted.

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64ct::{Base64, Encoding};
use sui_id::build_router;

use super::common::*;
use tower::ServiceExt;
use url::Url;

/// Log in as a non-admin person — `/admin/login` is the one sign-in
/// page both the console and the OIDC flow use (RFC 108 C10's
/// `LoginContext::Generic`), and neither `create_user_with_password`'s
/// callers nor this test need an administrator for any of it.
async fn login_as(state: &sui_id::AppState, username: &str, password: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={password}&next=/me/security/overview"
                )))
                .expect("req"),
        )
        .await
        .expect("login POST");
    assert!(
        resp.status().is_redirection(),
        "expected login to redirect, got {}",
        resp.status()
    );
    extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie set")
}

/// Like `common::id_token_for`, but for a client whose consent policy
/// shows a screen on its one authorization (`ConsentPolicy::FirstTime`,
/// `ConsentPolicy::Always`): approves it and reads the code off the
/// continue page RFC 153 R6 sends it through, rather than off a bare
/// redirect's `Location`.
async fn id_token_for_after_first_time_consent(
    state: &sui_id::AppState,
    session: &str,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
) -> String {
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri={}\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
        urlencode(redirect_uri),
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
    assert_eq!(resp.status(), StatusCode::OK, "expected the consent screen");
    let consent_cookie =
        extract_set_cookie(resp.headers(), "sui_id_consent").expect("consent cookie");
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
    let dest = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            resp.headers()
                .get("refresh")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("0;url="))
                .map(str::to_owned)
        })
        .expect("location or continue-page refresh");
    let code = Url::parse(&dest)
        .expect("dest url")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    // RFC 7591's own default: a dynamically registered client's secret
    // goes in `Authorization: Basic`, not the form body (unlike the
    // admin-created clients `common::id_token_for` covers).
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_id={client_id}&code_verifier={verifier}",
        urlencode(redirect_uri),
    );
    let basic = Base64::encode_string(format!("{client_id}:{client_secret}").as_bytes());
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("token");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    json["id_token"]
        .as_str()
        .unwrap_or_else(|| panic!("id_token missing: {json}"))
        .to_owned()
}

async fn session_is_live(state: &sui_id::AppState, session: &str) -> bool {
    let sid: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    sui_id_core::session::resolve(&state.db, &state.clock, sid)
        .await
        .is_ok()
}

async fn nothing_revoked(state: &sui_id::AppState) -> bool {
    !sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit list")
        .iter()
        .any(|r| r.action == "auth.sessions.revoked")
}

/// Fault: refuse an expired token. This person's own ID token, expired,
/// with their matching session: ended at once, and back at the
/// registered address with `state`.
#[tokio::test]
async fn an_expired_token_with_the_matching_session_ends_it_and_returns_with_state() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let id_token = id_token_for(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;

    // Past the token's lifetime (15 minutes by default), well under
    // the session's own 12-hour absolute lifetime.
    let later = state.clock.now() + chrono::Duration::minutes(20);
    state.clock = Arc::new(MockClock::at(later));

    let logout_url = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb&state=xyz",
        utf8_encode(&id_token)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert!(
        resp.status().is_redirection(),
        "an expired token, matching the session, still ends and goes: got {}",
        resp.status()
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.starts_with("https://rp.test/cb"), "{loc}");
    assert!(loc.contains("state=xyz"), "{loc}");
}

/// Fault: end the sessions of the token's `sub`. The ID token without
/// the session cookie ends nothing: the person's sessions and refresh
/// tokens still work.
#[tokio::test]
async fn a_token_with_no_session_cookie_ends_nothing() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let id_token = id_token_for(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;

    let logout_url = format!("/oauth2/logout?id_token_hint={}", utf8_encode(&id_token));
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .body(Body::empty())
        .expect("req");
    router.oneshot(req).await.expect("logout");

    assert!(
        nothing_revoked(&state).await,
        "the token's own person's sessions must still work"
    );
    assert!(session_is_live(&state, &session).await);
}

/// Fault: compare only that a token is present. The ID token in
/// another person's browser: the page names *that* person, and
/// neither is signed out.
#[tokio::test]
async fn a_token_naming_someone_else_asks_naming_the_browsers_own_person() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let (client_id, client_secret) = create_client(&state, &admin_session).await;
    let admin_token = id_token_for(
        &state,
        &admin_session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;

    let bob_password = "bobs-own-password-1";
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin.id),
        sui_id_core::admin::CreateUserSpec {
            username: "bob",
            display_name: Some("Bob"),
            email: None,
            is_admin: false,
        },
        bob_password,
    )
    .await
    .expect("create bob");
    let bob_session = login_as(&state, "bob", bob_password).await;

    let logout_url = format!("/oauth2/logout?id_token_hint={}", utf8_encode(&admin_token));
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={bob_session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert_eq!(resp.status(), StatusCode::OK, "the ask page");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    // The username ("bob"), not the display name ("Bob") -- the
    // account menu shows the username, and nothing else on this page
    // does, so the display name would be new information an
    // attacker-controlled request could use to confirm an account.
    assert!(
        body.contains("bob"),
        "the page must name the browser's own person by username, not the token's: {body}"
    );
    assert!(
        !body.contains("Bob"),
        "the page must show the username, not the display name: {body}"
    );

    assert!(nothing_revoked(&state).await, "neither is signed out");
    assert!(session_is_live(&state, &admin_session).await);
    assert!(session_is_live(&state, &bob_session).await);
}

/// Fault: treat the cookie alone as agreement. No token, a forged
/// token, and a token that disagrees with `client_id`: the page, and
/// nothing has changed, in all three shapes.
#[tokio::test]
async fn no_forged_or_mismatched_token_all_only_ask_and_change_nothing() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let id_token = id_token_for(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;

    async fn assert_only_asks(state: &sui_id::AppState, session: &str, url: &str) {
        let router = build_router(state.clone());
        let req = Request::builder()
            .method(Method::GET)
            .uri(url)
            .header(header::COOKIE, format!("sui_id_session={session}"))
            .body(Body::empty())
            .expect("req");
        let resp = router.oneshot(req).await.expect("logout");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{url}: expected the ask page, got {}",
            resp.status()
        );
    }

    // No token at all.
    assert_only_asks(
        &state,
        &session,
        &format!("/oauth2/logout?client_id={client_id}"),
    )
    .await;

    // A forged token: corrupt the signature segment of an otherwise
    // well-formed one.
    let forged = format!("{id_token}x");
    assert_only_asks(
        &state,
        &session,
        &format!("/oauth2/logout?id_token_hint={}", utf8_encode(&forged)),
    )
    .await;

    // A token that disagrees with an explicitly supplied `client_id`.
    assert_only_asks(
        &state,
        &session,
        &format!(
            "/oauth2/logout?id_token_hint={}&client_id=not-the-real-client",
            utf8_encode(&id_token)
        ),
    )
    .await;

    assert!(
        nothing_revoked(&state).await,
        "nothing changed across all three"
    );
    assert!(session_is_live(&state, &session).await);
}

/// Fault: delete the check. The button without its CSRF token: 403,
/// still signed in.
#[tokio::test]
async fn the_confirm_button_without_its_csrf_token_is_refused_and_changes_nothing() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/logout/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::from("_csrf=wrong-token".to_owned()))
        .expect("req");
    let resp = router.oneshot(req).await.expect("confirm");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    assert!(nothing_revoked(&state).await);
    assert!(session_is_live(&state, &session).await);
}

/// Fault: take the address from the form unchecked. The button goes
/// back to the app through the continue page (RFC 153); an address
/// changed in the form is refused.
#[tokio::test]
async fn the_confirm_button_leaves_through_the_continue_page() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    // No token: this is the *ask* outcome, so the button itself must
    // do both the ending and the leaving.
    let get_url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&get_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout GET");
    assert_eq!(resp.status(), StatusCode::OK, "the ask page");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on ask page");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/logout/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!(
            "_csrf={csrf}&client_id={client_id}&post_logout_redirect_uri={}",
            urlencode("https://rp.test/cb"),
        )))
        .expect("req");
    let resp = router.oneshot(req).await.expect("confirm");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the continue page, not a bare redirect, since this crosses origins from a POST"
    );
    assert!(
        resp.headers().get("refresh").is_some(),
        "RFC 153's continue page sets a refresh header"
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(body.contains("https://rp.test/cb"), "{body}");
}

#[tokio::test]
async fn the_confirm_buttons_address_is_rechecked_not_trusted_from_the_form() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    let get_url = format!("/oauth2/logout?client_id={client_id}");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&get_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on ask page");

    // The button presses with the address swapped for an unregistered
    // one: it must never be reached.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/logout/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!(
            "_csrf={csrf}&client_id={client_id}&post_logout_redirect_uri={}",
            urlencode("https://attacker.test/"),
        )))
        .expect("req");
    let resp = router.oneshot(req).await.expect("confirm");
    let no_refresh_header = resp.headers().get("refresh").is_none();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        !body.contains("attacker.test"),
        "a changed address must be refused: {body}"
    );
    assert!(
        no_refresh_header,
        "no continue page to an unregistered address"
    );
}

/// Fault: always show the last page. Nobody signed in: back to a
/// registered address, else the last page.
#[tokio::test]
async fn with_nobody_signed_in_a_registered_address_is_still_reached_else_the_last_page() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    let url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert!(
        resp.status().is_redirection(),
        "a registered address is still reached with nobody signed in: got {}",
        resp.status()
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.starts_with("https://rp.test/cb"), "{loc}");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .header(header::ACCEPT_LANGUAGE, "en")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout bare");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains(sui_id_i18n::Locale::En.strings().signed_out_flash),
        "{body}"
    );
}

/// Fault: treat it as one an administrator added. An app that
/// registered itself: no fallback, and no return without its token.
#[tokio::test]
async fn a_dynamic_client_has_no_fallback_and_no_return_without_its_token() {
    let state = test_app();
    let (session, totp_secret) = complete_setup_and_login_with_secret(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    let token = random_registration_token_plaintext();
    sui_id_store::repos::client_registration_token::create(
        &state.db,
        &sui_id_store::repos::client_registration_token::RegistrationTokenRow {
            id: sui_id_shared::ids::RegistrationTokenId::new(),
            token_hash: {
                use sha2::{Digest, Sha256};
                Sha256::digest(token.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            },
            max_uses: 1,
            used_count: 0,
            expires_at: None,
            revoked_at: None,
            note: None,
            created_at: state.clock.now(),
            updated_at: state.clock.now(),
        },
    )
    .await
    .expect("seed registration token");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/register")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"redirect_uris":["https://dyn-rp.test/cb"],"client_name":"Self-registered RP","scope":"openid","post_logout_redirect_uris":["https://dyn-rp.test/goodbye"]}"#,
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("register");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = read_body(resp.into_body()).await;
    let reg: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let client_id = reg["client_id"].as_str().expect("client_id").to_owned();
    let client_secret = reg["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();

    // A dynamically registered client starts disabled -- enable it so
    // the test isolates *registered_via*, not *is_disabled*.
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin.id, &session),
        client_id.parse().expect("client id"),
        false,
        None,
        &state.caches,
    )
    .await
    .expect("enable");

    // No fallback: redirect_uris has "https://dyn-rp.test/cb", which is
    // not in post_logout_redirect_uris, even with a bare client_id.
    let url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fdyn-rp.test%2Fcb"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout 1");
    assert!(
        !resp.status().is_redirection(),
        "a self-registered client's own redirect_uris must never be a fallback"
    );

    // No return without its token, even to its own registered
    // post_logout_redirect_uris, from a bare client_id.
    let url2 = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fdyn-rp.test%2Fgoodbye"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url2)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout 2");
    assert!(
        !resp.status().is_redirection(),
        "a self-registered client needs its own token to return at all"
    );

    // With its own token, the registered post-logout address works.
    // A self-registered client is seeded at `ConsentPolicy::FirstTime`
    // (RFC 136 D1), so its one authorize round trip shows the consent
    // screen that `id_token_for` does not expect.
    let id_token = id_token_for_after_first_time_consent(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://dyn-rp.test/cb",
    )
    .await;
    let url3 = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Fdyn-rp.test%2Fgoodbye",
        utf8_encode(&id_token)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url3)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout 3");
    assert!(resp.status().is_redirection(), "got {}", resp.status());
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.starts_with("https://dyn-rp.test/goodbye"), "{loc}");

    // No fallback, even with a proven token, for a self-registered
    // client that named *no* `post_logout_redirect_uris` of its own --
    // unlike an admin-added client (RFC 095 rule 8), it never falls
    // back to `redirect_uris`.
    //
    // `logout 3` above just ended every session this person has (it
    // *is* their own token); a fresh one is needed to register and
    // authorize the second client below.
    let session = login_with_totp(&state, USERNAME, PASSWORD, &totp_secret).await;
    let token2 = random_registration_token_plaintext();
    sui_id_store::repos::client_registration_token::create(
        &state.db,
        &sui_id_store::repos::client_registration_token::RegistrationTokenRow {
            id: sui_id_shared::ids::RegistrationTokenId::new(),
            token_hash: {
                use sha2::{Digest, Sha256};
                Sha256::digest(token2.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            },
            max_uses: 1,
            used_count: 0,
            expires_at: None,
            revoked_at: None,
            note: None,
            created_at: state.clock.now(),
            updated_at: state.clock.now(),
        },
    )
    .await
    .expect("seed second registration token");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/register")
        .header(header::AUTHORIZATION, format!("Bearer {token2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"redirect_uris":["https://dyn-rp2.test/cb"],"client_name":"Self-registered RP, no post-logout list","scope":"openid"}"#,
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("register 2");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = read_body(resp.into_body()).await;
    let reg2: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let client_id2 = reg2["client_id"].as_str().expect("client_id").to_owned();
    let client_secret2 = reg2["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin.id, &session),
        client_id2.parse().expect("client id"),
        false,
        None,
        &state.caches,
    )
    .await
    .expect("enable 2");
    let id_token2 = id_token_for_after_first_time_consent(
        &state,
        &session,
        &client_id2,
        &client_secret2,
        "https://dyn-rp2.test/cb",
    )
    .await;
    let url4 = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Fdyn-rp2.test%2Fcb",
        utf8_encode(&id_token2)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url4)
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout 4");
    assert!(
        !resp.status().is_redirection(),
        "a self-registered client with no post_logout_redirect_uris of its own \
         must never fall back to redirect_uris, even with a proven token: got {}",
        resp.status()
    );
}

/// Fault: skip the check. A disabled app: no return, and its name is
/// not shown.
#[tokio::test]
async fn a_disabled_app_has_no_return_and_its_name_is_not_shown() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let (client_id, _secret) = create_client_with_scopes(&state, &session, "openid").await;

    refresh_step_up(&state, &session).await;
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin.id, &session),
        client_id.parse().expect("client id"),
        true,
        Some("test".into()),
        &state.caches,
    )
    .await
    .expect("disable");

    let url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert!(
        !resp.status().is_redirection(),
        "a disabled app has no return address"
    );
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the ask page (session present, no token)"
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        !body.contains("test-rp"),
        "a disabled app's name must not be shown: {body}"
    );
}

/// Fault: delete the line; log the whole request. A refused address is
/// in the log, with the app and the reason, and without the token.
#[tokio::test]
async fn a_refused_address_is_logged_with_the_app_and_not_the_token() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let id_token = id_token_for(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;
    let captured = Captured::install();

    let url = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Fattacker.test%2F",
        utf8_encode(&id_token)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    let rid = request_id_of(resp.headers());

    let log = captured.lines_for(&rid).join("\n");
    assert!(
        log.contains("refused post_logout_redirect_uri"),
        "no refusal line:\n{log}"
    );
    assert!(log.contains(&client_id), "the app must be named:\n{log}");
    assert!(
        !log.contains(&id_token),
        "the token itself must never be logged:\n{log}"
    );
}

/// Fault: render English (unconditionally). The ask page and the last
/// page each follow the requested locale.
#[tokio::test]
async fn the_ask_page_and_the_last_page_follow_the_requested_locale() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/oauth2/logout?client_id={client_id}"))
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .header(header::ACCEPT_LANGUAGE, "ja")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout ask");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains(sui_id_i18n::Locale::Ja.strings().logout_confirm_title),
        "{body}"
    );

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .header(header::ACCEPT_LANGUAGE, "ja")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout last page");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains(sui_id_i18n::Locale::Ja.strings().signed_out_flash),
        "{body}"
    );
}

/// Fault: remove the new condition. A disabled app's origin gets no
/// CORS header, and gets it again when enabled.
#[tokio::test]
async fn disabling_a_client_removes_its_cors_origin_and_enabling_brings_it_back() {
    use sui_id_core::admin::CreateClientSpec;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;

    let origin = "https://disable-cors-rp.test";
    let created = sui_id_core::admin::create_client(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        session.parse().expect("session id"),
        CreateClientSpec {
            name: "disable-cors-rp",
            redirect_uris: &[format!("{origin}/cb")],
            confidential: false,
            allowed_scopes: "openid",
            post_logout_redirect_uris: &[],
            consent_policy: sui_id_store::models::ConsentPolicy::default(),
            homepage_uri: None,
            privacy_policy_uri: None,
            tos_uri: None,
        },
        &state.caches,
    )
    .await
    .expect("create");

    assert!(
        state.caches.redirect_origins.contains(origin).await,
        "sanity: registered"
    );

    refresh_step_up(&state, &session).await;
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        created.row.id,
        true,
        None,
        &state.caches,
    )
    .await
    .expect("disable");
    assert!(
        !state.caches.redirect_origins.contains(origin).await,
        "a disabled app's origin gets no CORS header"
    );

    refresh_step_up(&state, &session).await;
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        created.row.id,
        false,
        None,
        &state.caches,
    )
    .await
    .expect("enable");
    assert!(
        state.caches.redirect_origins.contains(origin).await,
        "and gets it again once re-enabled"
    );
}

// ---------- RFC 097 stage 4 §1's own narrowing of client_id ----------

/// Create a registered client named `name`, otherwise identical to
/// [`create_client`] (same redirect URI, same default scopes) --
/// needed wherever a test must tell two real, registered apps apart on
/// the page, rather than naming one that does not exist (review round
/// 2, item 2).
async fn create_named_client(
    state: &sui_id::AppState,
    session: &str,
    name: &str,
) -> (String, String) {
    refresh_step_up(state, session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/clients/new")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("clients/new GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie set on GET");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/clients")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!(
            "name={}&redirect_uri_0={}&confidential=true&scope_profile=true&scope_email=true&_csrf={csrf}&save=1",
            urlencode(name),
            urlencode("https://rp.test/cb"),
        )))
        .expect("req");
    let resp = router.oneshot(req).await.expect("create client");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected 200 from clients page"
    );
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    let mut codes: Vec<String> = Vec::new();
    let mut rest = html.as_str();
    while let Some(start) = rest.find("class=\"code\">") {
        rest = &rest[start + "class=\"code\">".len()..];
        if let Some(end) = rest.find("</span>") {
            codes.push(rest[..end].to_owned());
            rest = &rest[end..];
        } else {
            break;
        }
    }
    assert!(
        codes.len() >= 2,
        "expected client id and secret in HTML, found {codes:?}"
    );
    (codes[0].clone(), codes[1].clone())
}

/// Review round 2, item 2: the previous version of this test could
/// pass for reasons that have nothing to do with `decide_logout` --
/// a `client_id` repeated twice in one query string (`400`, before any
/// handler runs) and a `client_id` naming no registered app at all
/// (nothing to return to regardless). Rewritten with two real,
/// differently-named apps, A and B, both registered at the same
/// address, so a return or a name on the page can only come from this
/// code's own decision.
#[tokio::test]
async fn a_forged_or_mismatched_token_with_client_id_has_no_return_or_app_name() {
    let state = test_app();
    let (session, totp_secret) = complete_setup_and_login_with_secret(&state).await;
    let (client_a, secret_a) = create_named_client(&state, &session, "app-a").await;
    let (client_b, _secret_b) = create_named_client(&state, &session, "app-b").await;
    let token_a = id_token_for(&state, &session, &client_a, &secret_a, "https://rp.test/cb").await;
    let forged = format!("{token_a}x");

    // Nobody signed in: `NothingToEnd`'s own `redirect`/`app_name`.
    // Pair 1: A's real token, naming B as the explicit `client_id` --
    // disagreement, not absence of a token.
    // Pair 2: a forged token, naming A -- unverifiable, not absence.
    for (hint_token, explicit_client_id) in [(&token_a, &client_b), (&forged, &client_a)] {
        let url = format!(
            "/oauth2/logout?id_token_hint={}&client_id={explicit_client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb",
            utf8_encode(hint_token)
        );
        let router = build_router(state.clone());
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .body(Body::empty())
            .expect("req");
        let resp = router.oneshot(req).await.expect("logout");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{url}: a forged or mismatched token's client_id must not fall back to a return"
        );
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
        assert!(!body.contains("app-a"), "app A not named: {body}");
        assert!(!body.contains("app-b"), "app B not named: {body}");
    }

    // The button: `agreed = true` ends the browser's own session (it
    // is live and nobody else's), but still must not return to or name
    // the falsely claimed app -- for each pair, its own fresh session.
    for (hint_token, explicit_client_id) in [(&token_a, &client_b), (&forged, &client_a)] {
        let session = login_with_totp(&state, USERNAME, PASSWORD, &totp_secret).await;
        let url = format!(
            "/oauth2/logout?id_token_hint={}&client_id={explicit_client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb",
            utf8_encode(hint_token)
        );
        let router = build_router(state.clone());
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(header::COOKIE, format!("sui_id_session={session}"))
            .body(Body::empty())
            .expect("req");
        let resp = router.oneshot(req).await.expect("logout ask");
        assert_eq!(resp.status(), StatusCode::OK, "the ask page");
        let csrf_cookie = extract_csrf_cookie(resp.headers()).expect("csrf cookie");
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
        let csrf = extract_csrf_token(&body);

        let router = build_router(state.clone());
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth2/logout/confirm")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("sui_id_session={session}; sui_id_csrf={csrf_cookie}"),
            )
            .body(Body::from(format!(
                "_csrf={csrf}&id_token_hint={}&client_id={explicit_client_id}\
                 &post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb",
                utf8_encode(hint_token)
            )))
            .expect("req");
        let resp = router.oneshot(req).await.expect("confirm");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the button ends the session but must not return to the falsely claimed app"
        );
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
        assert!(!body.contains("app-a"), "app A not named: {body}");
        assert!(!body.contains("app-b"), "app B not named: {body}");
        assert!(
            !session_is_live(&state, &session).await,
            "the button still ends it"
        );
    }
}

/// Fault: refuse `client_id` always. With no token at all, a bare
/// `client_id` for an admin-registered app still returns, unchanged by
/// the narrowing that applies only once a token is present.
#[tokio::test]
async fn client_id_alone_still_returns_when_no_token_is_sent() {
    use sui_id_core::admin::CreateClientSpec;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let created = sui_id_core::admin::create_client(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        session.parse().expect("session id"),
        CreateClientSpec {
            name: "bare-client-id-rp",
            redirect_uris: &["https://rp.test/cb".into()],
            confidential: true,
            allowed_scopes: "openid",
            post_logout_redirect_uris: &["https://rp.test/goodbye".into()],
            consent_policy: sui_id_store::models::ConsentPolicy::default(),
            homepage_uri: None,
            privacy_policy_uri: None,
            tos_uri: None,
        },
        &state.caches,
    )
    .await
    .expect("create");
    let client_id = created.row.id.to_string();

    let url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fgoodbye"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert!(
        resp.status().is_redirection(),
        "a bare client_id, no token: still returns for an admin-registered app, got {}",
        resp.status()
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.starts_with("https://rp.test/goodbye"), "{loc}");
}

/// Fault: put `new_token()` back, in each. The ask page, the consent
/// screen, and the choice of account all keep an existing CSRF cookie
/// the browser already has, rather than minting a new one that would
/// refuse a console form already open in another tab.
#[tokio::test]
async fn the_ask_consent_and_select_account_pages_keep_an_existing_csrf_cookie() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let existing = "already-open-form-token-0123456789abcdef";

    // The ask page.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/oauth2/logout?client_id={client_id}"))
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={existing}"),
        )
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout ask");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        extract_csrf_cookie(resp.headers()).as_deref(),
        Some(existing),
        "the ask page must keep the browser's own CSRF cookie"
    );

    // The choice of account.
    let (_v, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256\
         &prompt=select_account"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={existing}"),
        )
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("select_account");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        extract_csrf_cookie(resp.headers()).as_deref(),
        Some(existing),
        "the choice of account must keep the browser's own CSRF cookie"
    );

    // The consent screen (a client whose policy always shows it).
    use sui_id_core::admin::CreateClientSpec;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let created = sui_id_core::admin::create_client(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        session.parse().expect("session id"),
        CreateClientSpec {
            name: "always-consents",
            redirect_uris: &["https://rp2.test/cb".into()],
            confidential: true,
            allowed_scopes: "openid",
            post_logout_redirect_uris: &[],
            consent_policy: sui_id_store::models::ConsentPolicy::Always,
            homepage_uri: None,
            privacy_policy_uri: None,
            tos_uri: None,
        },
        &state.caches,
    )
    .await
    .expect("create");
    let (_v2, challenge2) = pkce_pair();
    let auth_url2 = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Frp2.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge2}&code_challenge_method=S256",
        created.row.id
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url2)
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={existing}"),
        )
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("consent");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        extract_csrf_cookie(resp.headers()).as_deref(),
        Some(existing),
        "the consent screen must keep the browser's own CSRF cookie"
    );
}

/// Fault: delete each line. A disabled app, an unknown one, a
/// self-registered app with no token, and a token that names a
/// different app than `client_id`: each is refused with its own
/// reason in the log, and the token itself is never in it.
#[tokio::test]
async fn each_refused_identity_logs_its_own_reason_never_the_token() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let (disabled_client_id, client_secret) =
        create_client_with_scopes(&state, &session, "openid").await;
    // A legitimate token from before the app was disabled.
    let id_token = id_token_for(
        &state,
        &session,
        &disabled_client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;
    refresh_step_up(&state, &session).await;
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin.id, &session),
        disabled_client_id.parse().expect("client id"),
        true,
        Some("test".into()),
        &state.caches,
    )
    .await
    .expect("disable");

    let token = random_registration_token_plaintext();
    sui_id_store::repos::client_registration_token::create(
        &state.db,
        &sui_id_store::repos::client_registration_token::RegistrationTokenRow {
            id: sui_id_shared::ids::RegistrationTokenId::new(),
            token_hash: {
                use sha2::{Digest, Sha256};
                Sha256::digest(token.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            },
            max_uses: 1,
            used_count: 0,
            expires_at: None,
            revoked_at: None,
            note: None,
            created_at: state.clock.now(),
            updated_at: state.clock.now(),
        },
    )
    .await
    .expect("seed registration token");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/register")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"redirect_uris":["https://dyn-rp.test/cb"],"client_name":"Self-registered RP","scope":"openid"}"#,
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("register");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = read_body(resp.into_body()).await;
    let reg: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let dynamic_client_id = reg["client_id"].as_str().expect("client_id").to_owned();
    sui_id_core::admin::set_client_disabled(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin.id, &session),
        dynamic_client_id.parse().expect("client id"),
        false,
        None,
        &state.caches,
    )
    .await
    .expect("enable");

    // Created now, while the admin's own session and step-up are still
    // fresh -- none of the logout requests below carry a session
    // cookie (a trustworthy token naming the admin's own disabled app,
    // with the admin's own session attached, would end that session
    // via `same_person`, which is not what this test is about).
    let (other_client_id, _other_secret) = create_client(&state, &session).await;

    let captured = Captured::install();

    // 1. A disabled app, named by its own (verified) token.
    let url = format!("/oauth2/logout?id_token_hint={}", utf8_encode(&id_token));
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout 1");
    let rid1 = request_id_of(resp.headers());

    // 2. An unknown app.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout?client_id=00000000-0000-0000-0000-000000000000")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout 2");
    let rid2 = request_id_of(resp.headers());

    // 3. A self-registered app, bare `client_id`, no token.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/oauth2/logout?client_id={dynamic_client_id}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout 3");
    let rid3 = request_id_of(resp.headers());

    // 4. A token not accepted -- names a different app than `client_id`.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth2/logout?id_token_hint={}&client_id={other_client_id}",
            utf8_encode(&id_token)
        ))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout 4");
    let rid4 = request_id_of(resp.headers());

    // 5. A forged token -- cannot even be parsed as a real person's,
    // so this refusal is logged before `resolve_logout_app_identity`
    // runs at all. The cause comes from the verification error, never
    // the token (review round 2, item 3).
    let forged = format!("{id_token}x");
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth2/logout?id_token_hint={}",
            utf8_encode(&forged)
        ))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout 5");
    let rid5 = request_id_of(resp.headers());

    for (rid, label, reason) in [
        (
            &rid1,
            "disabled",
            "logout: refused -- the token's own app is disabled or deleted",
        ),
        (
            &rid2,
            "unknown",
            "logout: refused -- client_id names an unknown app",
        ),
        (
            &rid3,
            "self-registered, no token",
            "logout: refused -- a self-registered app's bare client_id proves nothing \
             without its own token",
        ),
        (
            &rid4,
            "token not accepted",
            "logout: refused -- the id_token_hint names a different app than client_id",
        ),
        (
            &rid5,
            "forged",
            "logout: refused -- the id_token_hint was not accepted",
        ),
    ] {
        let log = captured.lines_for(rid).join("\n");
        assert!(
            log.contains(reason),
            "{label}: expected its own reason, not just any refusal:\n{log}"
        );
        assert!(
            !log.contains(&id_token) && !log.contains(&forged),
            "{label}: the token itself must never be logged:\n{log}"
        );
    }
}

/// Fault: put `.ok()` back. The `sessions` table cannot be read: the
/// ordinary error page, never "you are signed out", and no `Set-Cookie`
/// that clears a session that was never actually confirmed ended.
#[tokio::test]
async fn a_session_read_error_is_the_error_page_not_signed_out() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    state
        .db
        .with_conn(|c| Ok(c.execute_batch("ALTER TABLE sessions RENAME TO sessions_gone")?))
        .await
        .expect("break sessions");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert_eq!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a database that cannot be read is an error page, not a sign-out"
    );
    assert!(
        resp.headers().get(header::SET_COOKIE).is_none(),
        "nothing was confirmed ended, so nothing is cleared: {:?}",
        resp.headers().get(header::SET_COOKIE)
    );
}

/// Fault: delete the `no-store` header, in any handler. Every answer
/// from both addresses -- the ask page, a redirect, and the last page
/// -- carries `Cache-Control: no-store`.
#[tokio::test]
async fn every_logout_answer_is_no_store() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let id_token = id_token_for(
        &state,
        &session,
        &client_id,
        &client_secret,
        "https://rp.test/cb",
    )
    .await;

    fn assert_no_store(resp: &axum::response::Response, label: &str) {
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&header::HeaderValue::from_static("no-store")),
            "{label}"
        );
    }

    // The ask page.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/oauth2/logout?client_id={client_id}"))
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone()).oneshot(req).await.expect("ask");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_no_store(&resp, "the ask page");

    // A redirect (EndAndGo).
    let url = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb",
        utf8_encode(&id_token)
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("redirect");
    assert!(resp.status().is_redirection());
    assert_no_store(&resp, "a redirect");

    // The last page (NothingToEnd, nobody signed in, no app resolved).
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("last page");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_no_store(&resp, "the last page");
}

/// Fault: delete `revoke_all_for_user`. A sign-out ends the person's
/// refresh tokens too: one minted before still works right up to the
/// sign-out, and is refused after.
#[tokio::test]
async fn a_sign_out_ends_the_persons_refresh_tokens() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let code = Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("token");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // Works right up to the sign-out.
    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={client_id}&client_secret={client_secret}",
        urlencode(&refresh_token)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("refresh before");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "works right up to the sign-out"
    );
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("rotated refresh_token")
        .to_owned();

    let logout_url = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb",
        utf8_encode(&id_token)
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout");
    assert!(resp.status().is_redirection());

    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={client_id}&client_secret={client_secret}",
        urlencode(&refresh_token)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("refresh after");
    assert_ne!(resp.status(), StatusCode::OK, "refused after the sign-out");
}

/// Authorizes and exchanges a code for an admin-created client, over an
/// already-live session, returning `(id_token, refresh_token)`. Shared
/// by both halves of
/// [`an_id_token_with_no_session_leaves_the_refresh_token_working`].
async fn issue_id_and_refresh_tokens(
    state: &sui_id::AppState,
    session: &str,
    client_id: &str,
    client_secret: &str,
) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let code = Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("token");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    (id_token, refresh_token)
}

/// Asserts a refresh token still works (`200`, a fresh access token).
async fn refresh_still_works(
    state: &sui_id::AppState,
    refresh_token: &str,
    client_id: &str,
    client_secret: &str,
    address: &str,
) {
    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={client_id}&client_secret={client_secret}",
        urlencode(refresh_token)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("refresh after");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{address}: an id_token_hint with no session cookie ends nothing -- \
         the refresh token still works"
    );
}

/// Review round 2, item 1: the accepted design says an `id_token_hint`
/// with no session cookie "ends nothing: the person's sessions and
/// refresh tokens still work" -- an ID token is not a secret proof of
/// anything on its own (it outlives its own expiry in logs and browser
/// histories), so it must never, alone, let anyone end another
/// person's refresh tokens. Both addresses: the plain `GET` and the
/// confirm button's `POST`, each with its own token so one address's
/// request can never be mistaken for the other's effect.
#[tokio::test]
async fn an_id_token_with_no_session_leaves_the_refresh_token_working() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    // `GET /oauth2/logout`, no session cookie at all -- `NothingToEnd`.
    let (id_token, refresh_token) =
        issue_id_and_refresh_tokens(&state, &session, &client_id, &client_secret).await;
    let logout_url = format!("/oauth2/logout?id_token_hint={}", utf8_encode(&id_token));
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "no registered address, the last page"
    );
    assert!(
        session_is_live(&state, &session).await,
        "nothing to end: no session was touched"
    );
    refresh_still_works(&state, &refresh_token, &client_id, &client_secret, "GET").await;

    // The confirm button's `POST`, same shape, a fresh token pair, and
    // its own double-submit CSRF pair -- `check_token` only ever
    // compares the cookie against the form field, so nothing need have
    // issued either of them first.
    let (id_token, refresh_token) =
        issue_id_and_refresh_tokens(&state, &session, &client_id, &client_secret).await;
    let csrf = "test-csrf-token-for-no-session-logout";
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/logout/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("sui_id_csrf={csrf}"))
        .body(Body::from(format!(
            "_csrf={csrf}&id_token_hint={}",
            utf8_encode(&id_token)
        )))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("logout confirm");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "no registered address, the last page"
    );
    assert!(
        session_is_live(&state, &session).await,
        "nothing to end: no session was touched"
    );
    refresh_still_works(&state, &refresh_token, &client_id, &client_secret, "POST").await;
}

/// Fault: delete the `cookie_prefix` layer. With `cookie_secure =
/// true`, the confirm button's own path -- not only the ask page --
/// ends the session and clears the `__Host-`-prefixed cookie.
#[tokio::test]
async fn the_confirm_button_ends_the_session_under_cookie_secure() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let setup_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "setup_token={}&username={}&password={}&confirm_password={}",
                    urlencode(SETUP_TOKEN),
                    urlencode(USERNAME),
                    urlencode(PASSWORD),
                    urlencode(PASSWORD),
                )))
                .expect("req"),
        )
        .await
        .expect("setup");
    let session = setup_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("__Host-sui_id_session=")?
                .split(';')
                .next()
                .map(str::to_owned)
        })
        .expect("a __Host- session cookie from setup");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .header(header::COOKIE, format!("__Host-sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone()).oneshot(req).await.expect("ask");
    assert_eq!(resp.status(), StatusCode::OK, "the ask page");
    let csrf_cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("__Host-sui_id_csrf=")?
                .split(';')
                .next()
                .map(str::to_owned)
        })
        .expect("a __Host- csrf cookie from the ask page");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    let csrf = extract_csrf_token(&body);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/logout/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("__Host-sui_id_session={session}; __Host-sui_id_csrf={csrf_cookie}"),
        )
        .body(Body::from(format!("_csrf={csrf}")))
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("confirm");
    assert!(!resp.status().is_server_error(), "{}", resp.status());
    let cleared = resp.headers().get_all(header::SET_COOKIE).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.starts_with("__Host-sui_id_session=") && s.contains("Max-Age=0"))
    });
    assert!(
        cleared,
        "the __Host- session cookie must be cleared: {:?}",
        resp.headers()
    );

    let sid: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    assert!(
        sui_id_core::session::resolve(&state.db, &state.clock, sid)
            .await
            .is_err(),
        "the session is ended"
    );
}

/// Fault: put back `Caches::new()`. In `dev`, a sign-out with an ID
/// token works -- through the real binary, since the fault is in
/// `serve_dev`'s own wiring, not in any function an in-process test
/// could call around it.
/// A minimal HTTP/1.1 client over a raw socket, for the one test that
/// drives a real subprocess (`dev_mode_sign_out_with_an_id_token_works`,
/// below). RFC 134 D4 (G19) forbids `reqwest::Client::builder()` anywhere
/// under `crates/sui-id/tests/` -- a hand-rolled client there would be a
/// second, unreviewed federation-style egress client -- and this flow
/// needs each hop's own status and headers without reqwest's default
/// redirect-following (which would try to actually reach
/// `http://localhost:3000/callback`, nothing's there). `Connection:
/// close` makes "read to EOF" a correct way to read the whole response.
struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn raw_http(
    addr: &str,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form_body: Option<&str>,
) -> RawResponse {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let body = form_body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if form_body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let split_at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header/body separator");
    let head = String::from_utf8_lossy(&raw[..split_at]).into_owned();
    let resp_body = raw[split_at + 4..].to_vec();
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    RawResponse {
        status,
        headers,
        body: resp_body,
    }
}

#[test]
fn dev_mode_sign_out_with_an_id_token_works() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const BIN: &str = env!("CARGO_BIN_EXE_sui-id");

    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn drain(mut pipe: impl Read + Send + 'static) -> std::sync::Arc<std::sync::Mutex<Vec<u8>>> {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let shared = buf.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => shared.lock().expect("lock").extend_from_slice(&chunk[..n]),
                }
            }
        });
        buf
    }

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let bind = format!("127.0.0.1:{port}");

    let mut child = KillOnDrop(
        Command::new(BIN)
            .arg("dev")
            .arg("--bind")
            .arg(&bind)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn"),
    );
    let out_buf = drain(child.0.stdout.take().expect("stdout"));
    let err_buf = drain(child.0.stderr.take().expect("stderr"));

    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().expect("wait") {
            panic!(
                "sui-id dev exited early ({status:?}): stdout={} stderr={}",
                String::from_utf8_lossy(&out_buf.lock().expect("lock")),
                String::from_utf8_lossy(&err_buf.lock().expect("lock")),
            );
        }
        if String::from_utf8_lossy(&out_buf.lock().expect("lock"))
            .contains("sui-id (dev mode) listening")
        {
            break;
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.0.kill();
            panic!(
                "sui-id dev never reported listening: stdout={} stderr={}",
                String::from_utf8_lossy(&out_buf.lock().expect("lock")),
                String::from_utf8_lossy(&err_buf.lock().expect("lock")),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // The default seed's own client line, from stderr's summary:
    // `client\t{name}\t{client_id}\t{secret}\t{uris}`.
    let err_text = String::from_utf8_lossy(&err_buf.lock().expect("lock")).into_owned();
    let client_line = err_text
        .lines()
        .find(|l| l.starts_with("client\t"))
        .expect("seed summary names the default client");
    let fields: Vec<&str> = client_line.split('\t').collect();
    let client_id = fields.get(2).expect("client_id field").to_owned();
    let client_secret = fields.get(3).expect("secret field").to_owned();
    let redirect_uri = "http://localhost:3000/callback";

    let rt = tokio::runtime::Runtime::new().expect("rt");
    let err_buf_for_debug = err_buf.clone();
    rt.block_on(async move {
        let login = raw_http(
            &bind,
            "POST",
            "/admin/login",
            None,
            Some(&format!(
                "username={}&password={}",
                urlencode("alice"),
                urlencode("alice-alice-alice"),
            )),
        )
        .await;
        assert!(
            (300..400).contains(&login.status),
            "login: {}",
            login.status
        );
        let session_cookie = login
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .find_map(|(_, v)| v.strip_prefix("sui_id_session=")?.split(';').next())
            .expect("session cookie")
            .to_owned();

        let (verifier, challenge) = pkce_pair();
        let auth_path = format!(
            "/oauth2/authorize?client_id={client_id}&redirect_uri={}\
             &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
            urlencode(redirect_uri),
        );
        let authorize = raw_http(
            &bind,
            "GET",
            &auth_path,
            Some(&format!("sui_id_session={session_cookie}")),
            None,
        )
        .await;
        let location = authorize.header("location").expect("authorize redirect").to_owned();
        let code = Url::parse(&location)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("code");

        let token_resp = raw_http(
            &bind,
            "POST",
            "/oauth2/token",
            None,
            Some(&format!(
                "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
                urlencode(&code),
                urlencode(redirect_uri),
                urlencode(client_id),
                urlencode(client_secret),
                urlencode(&verifier),
            )),
        )
        .await;
        assert_eq!(token_resp.status, 200, "token exchange");
        let token_json: serde_json::Value =
            serde_json::from_slice(&token_resp.body).expect("json");
        let id_token = token_json["id_token"].as_str().expect("id_token").to_owned();

        // The fault ("put back `Caches::new()`") leaves the JWKS cache
        // empty, so this ID token never verifies, and logout only
        // asks (200) instead of ending the session at once (303).
        let logout_path = format!(
            "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri={}",
            urlencode(&id_token),
            urlencode(redirect_uri),
        );
        let logout = raw_http(
            &bind,
            "GET",
            &logout_path,
            Some(&format!("sui_id_session={session_cookie}")),
            None,
        )
        .await;
        if logout.status != 303 {
            let body = String::from_utf8_lossy(&logout.body).into_owned();
            let err_text =
                String::from_utf8_lossy(&err_buf_for_debug.lock().expect("lock")).into_owned();
            let status = logout.status;
            panic!("logout: expected 303, got {status}: {body}\nstderr:\n{err_text}");
        }
        let loc = logout.header("location").unwrap_or("");
        assert!(loc.starts_with(redirect_uri), "{loc}");
    });
}
