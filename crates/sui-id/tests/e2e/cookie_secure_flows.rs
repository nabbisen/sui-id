//! RFC 097 stage 2 held fix round, §3's own row: each flow of the
//! original dispatch's §4 still works end to end with `cookie_secure =
//! true`, driven through [`cookie_secure_browser_shim`] so these tests
//! read almost exactly like their plain-`cookie_secure`-off originals
//! -- the shim, not a change at any of those originals' own call
//! sites, is what makes the `__Host-` prefix transparent here. Fault
//! to plant for all of them alike: delete the `cookie_prefix` layer
//! from `with_common_layers` (`router.rs`).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::AppState;
use url::Url;

use super::common::*;

async fn setup_admin_via_shim(state: &AppState) -> String {
    let body = format!(
        "setup_token={}&username={}&password={}&confirm_password={}",
        urlencode(SETUP_TOKEN),
        urlencode(USERNAME),
        urlencode(PASSWORD),
        urlencode(PASSWORD),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/setup/admin")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = cookie_secure_browser_shim(state, req).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "setup must succeed");
    state
        .caches
        .jwks
        .rebuild(&state.db)
        .await
        .expect("rebuild jwks cache after setup");
    extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie set")
}

/// "A code": the full authorization-code flow (RFC 097 original
/// dispatch §4), against a client created directly in the store
/// ([`create_client_no_admin`] makes no HTTP call of its own, so it
/// needs no shim) -- setup, `/oauth2/authorize`, `/oauth2/token`,
/// `/oauth2/userinfo`, all through the shim.
#[tokio::test]
async fn cookie_secure_code_flow_authorize_token_userinfo() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);

    let session = setup_admin_via_shim(&state).await;
    let (client_id, client_secret) = create_client_no_admin(&state).await;

    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&nonce=n0&code_challenge={challenge}&code_challenge_method=S256"
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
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
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(resp.status(), StatusCode::OK, "/token should succeed");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let access = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    assert!(
        json["id_token"].is_string(),
        "openid scope should yield id_token"
    );

    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/userinfo")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

/// "Consent": `/oauth2/authorize` renders the consent screen, and
/// `/oauth2/consent` answers it, both through the shim.
#[tokio::test]
async fn cookie_secure_consent_flow_approve_issues_a_code() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);

    let session = setup_admin_via_shim(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    // Ask every time, so this request reaches the consent screen rather
    // than auto-consenting.
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        sui_id_store::models::ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("consent policy");

    let (_verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri={}&response_type=code\
         &scope=openid&state=rp-state&code_challenge={challenge}&code_challenge_method=S256",
        urlencode("https://rp.test/cb"),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(resp.status(), StatusCode::OK, "the consent screen");
    let consent_cookie = extract_set_cookie(resp.headers(), "sui_id_consent")
        .expect("the screen sets its state cookie");
    let csrf =
        extract_set_cookie(resp.headers(), "sui_id_csrf").expect("the screen sets a csrf cookie");

    let cookies =
        format!("sui_id_session={session}; sui_id_consent={consent_cookie}; sui_id_csrf={csrf}");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/consent")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookies)
        .body(Body::from(format!("decision=approve&_csrf={csrf}")))
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    // RFC 153 R6, E6: an absolute redirect target answers with the
    // continue page (200, `Refresh`), never a 303.
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.status());
    let dest = resp
        .headers()
        .get("refresh")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("0;url="))
        .unwrap_or_default()
        .to_owned();
    assert!(
        dest.starts_with("https://rp.test/cb") && dest.contains("code="),
        "approval must issue a code back to the client, got {dest:?}"
    );
}

fn qp(url_or_qs: &str, key: &str) -> Option<String> {
    let q = url_or_qs.split_once('?').map_or(url_or_qs, |(_, q)| q);
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// "Account choice": `/oauth2/select_account`'s own screen, the
/// switch decision, signing in as the chosen account, and the code
/// that follows -- all through the shim.
#[tokio::test]
async fn cookie_secure_account_choice_flow_switch_and_issue_code() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);

    let session_a = setup_admin_via_shim(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    // RFC 155 D2: creating a user now requires the acting admin's own
    // account to hold a second factor -- a DB-backed check, not
    // satisfied by `admin_actor_for`'s own flag.
    give_second_factor_directly(&state, admin_id).await;
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username: "bob",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "bob-the-tester-password",
    )
    .await
    .expect("create bob");
    let (client_id, client_secret) = create_client_no_admin(&state).await;
    let (verifier, challenge) = pkce_pair();

    // GET the select_account screen.
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&state=xyz&code_challenge={challenge}\
         &code_challenge_method=S256&prompt=select_account"
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session_a}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the select_account screen"
    );
    let select_cookie = extract_set_cookie(resp.headers(), sui_id::select_account_state::COOKIE)
        .expect("the screen sets its state cookie");
    let csrf =
        extract_set_cookie(resp.headers(), "sui_id_csrf").expect("the screen sets a csrf cookie");

    // POST the "switch" decision.
    let cookies = format!(
        "sui_id_session={session_a}; {}={select_cookie}; sui_id_csrf={csrf}",
        sui_id::select_account_state::COOKIE,
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/select_account")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookies)
        .body(Body::from(format!("decision=switch&_csrf={csrf}")))
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let login_url = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();
    assert!(login_url.starts_with("/admin/login?"), "{login_url}");
    let next = qp(&login_url, "next").expect("next");

    // Sign in as bob, presenting alice's existing session so it gets
    // replaced (RFC 152 D2, Q6).
    let body = format!(
        "username=bob&password={}&next={}",
        urlencode("bob-the-tester-password"),
        urlencode(&next),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("sui_id_session={session_a}"))
        .body(Body::from(body))
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert!(
        resp.status().is_redirection() || resp.headers().get("refresh").is_some(),
        "login must succeed and move on, got {}",
        resp.status()
    );
    let session_b =
        extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie");

    // The first session must no longer resolve: switching replaced it.
    let old_session_id: sui_id_shared::ids::SessionId = session_a.parse().expect("session id");
    assert!(
        sui_id_core::session::resolve(&state.db, &state.clock, old_session_id)
            .await
            .is_err(),
        "the first session must no longer resolve after switching accounts"
    );

    // Following `next` as bob issues the code with no second page.
    let req = Request::builder()
        .method(Method::GET)
        .uri(&next)
        .header(header::COOKIE, format!("sui_id_session={session_b}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        resp.status().is_redirection() && location.starts_with("https://rp.test/cb"),
        "after switching, the code is issued without asking again: {} {location}",
        resp.status(),
    );
    let code = qp(&location, "code").expect("code");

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
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(resp.status(), StatusCode::OK, "code exchange must succeed");
    let bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert!(json["id_token"].is_string());
}

/// Same as [`crate::federation_fail_closed::federated_signin_with_next`],
/// but through the shim instead of `build_router` directly -- so it
/// drives a real `cookie_secure = true` round trip, not a bypass of it.
async fn federated_signin_via_shim(
    state: &AppState,
    nonce_slot: &crate::federation_fail_closed::NonceSlot,
) -> crate::federation_fail_closed::Outcome {
    let start = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri("/auth/federated/up/start")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert!(start.status().is_redirection(), "start: {}", start.status());
    let browser_binding =
        extract_set_cookie(start.headers(), "sui_id_fed_browser_binding").expect("binding cookie");
    let location = start
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("upstream redirect")
        .to_owned();
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter")
        .to_owned();
    let nonce_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("nonce="))
        .expect("nonce parameter")
        .to_owned();
    let nonce_param = percent_encoding::percent_decode_str(&nonce_param)
        .decode_utf8()
        .expect("nonce parameter is valid UTF-8")
        .into_owned();
    *nonce_slot.lock().expect("lock") = Some(nonce_param);

    let cb = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/auth/federated/callback?code=the-code&state={state_param}"
            ))
            .header(
                header::COOKIE,
                format!("sui_id_fed_browser_binding={browser_binding}"),
            )
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    crate::federation_fail_closed::Outcome {
        status: cb.status(),
        location: cb
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned(),
        session_cookie: extract_set_cookie(cb.headers(), "sui_id_session")
            .filter(|v| !v.is_empty()),
        pending_mfa_cookie: extract_set_cookie(cb.headers(), "sui_id_pending_mfa")
            .filter(|v| !v.is_empty()),
        headers: cb.headers().clone(),
    }
}

/// "An identity provider without a second factor": a federated sign-in
/// against a linked local user with no MFA lands directly on a
/// session, through the shim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookie_secure_federated_signin_without_second_factor() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (mut state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    setup_admin_via_shim(&state).await;

    state.http_client = std::sync::Arc::new(Some(crate::tls_mock::federation_test_client(
        crate::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = crate::federation_fail_closed::mock_upstream().await;
    crate::federation_fail_closed::add_federation_provider_config(&mut state, &issuer);
    let user = crate::federation_fail_closed::linked_user(&state, &issuer).await;

    let o = federated_signin_via_shim(&state, &nonce_slot).await;
    assert_eq!(o.location, "/me/security");
    assert!(o.session_cookie.is_some(), "the harness reaches a session");
    let count: i64 = state
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM sessions WHERE user_id = ?1",
                [user.to_string()],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("session count");
    assert_eq!(count, 1);
}

/// "An identity provider with a second factor": a federated sign-in
/// against a linked local user who holds TOTP is sent to
/// `/admin/login/mfa`, and a correct code there issues the session --
/// all through the shim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookie_secure_federated_signin_with_second_factor() {
    use sui_id_core::totp;

    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (mut state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    setup_admin_via_shim(&state).await;

    state.http_client = std::sync::Arc::new(Some(crate::tls_mock::federation_test_client(
        crate::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = crate::federation_fail_closed::mock_upstream().await;
    crate::federation_fail_closed::add_federation_provider_config(&mut state, &issuer);
    let user_id = crate::federation_fail_closed::linked_user(&state, &issuer).await;

    let secret = b"0123456789ABCDEF".to_vec();
    sui_id_store::repos::user_totp::upsert_pending(&state.db, user_id, &secret)
        .await
        .expect("upsert_pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, user_id, b"[]")
        .await
        .expect("confirm");

    let o = federated_signin_via_shim(&state, &nonce_slot).await;
    assert_eq!(o.location, "/admin/login/mfa", "MFA must be required");
    let fed_pending =
        extract_set_cookie(&o.headers, "sui_id_fed_mfa_pending").expect("fed pending cookie");
    let fed_csrf = extract_set_cookie(&o.headers, "sui_id_fed_mfa_csrf").expect("fed csrf cookie");
    let fed_browser_binding = extract_set_cookie(&o.headers, "sui_id_fed_mfa_browser_binding")
        .expect("fed browser binding cookie");
    let pending_mfa_cookie = o
        .pending_mfa_cookie
        .clone()
        .expect("the generic pending-mfa cookie is dual-issued alongside the federated one");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/login/mfa")
        .header(
            header::COOKIE,
            format!("sui_id_fed_mfa_pending={fed_pending}; sui_id_fed_mfa_csrf={fed_csrf}"),
        )
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    let admin_csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("admin csrf cookie");

    let totp_row = sui_id_store::repos::user_totp::get(&state.db, user_id)
        .await
        .expect("totp lookup")
        .expect("confirmed TOTP factor");
    let step = choose_totp_step(&state, totp_row.last_used_step).await;
    let code = totp::code_for_step(&secret, step).await;

    let cookies = format!(
        "sui_id_fed_mfa_pending={fed_pending}; sui_id_fed_mfa_csrf={fed_csrf}; \
         sui_id_fed_mfa_browser_binding={fed_browser_binding}; sui_id_pending_mfa={pending_mfa_cookie}; \
         sui_id_csrf={admin_csrf}"
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookies)
        .body(Body::from(format!(
            "code={code:06}&_csrf={admin_csrf}&fed_csrf={fed_csrf}"
        )))
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "a correct code must issue a session"
    );
    assert!(
        extract_set_cookie(resp.headers(), "sui_id_session").is_some(),
        "session cookie set"
    );
}

/// "Step-up, TOTP kind": `/me/security/step-up`'s GET and a correct
/// code's POST, through the shim.
#[tokio::test]
async fn cookie_secure_step_up_totp_flow_marks_session_fresh() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let session = setup_admin_via_shim(&state).await;

    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("alice exists");
    let secret = b"step-up-test-secret\x00\x00\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, user.id, secret)
        .await
        .expect("upsert pending totp");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, user.id, b"[]")
        .await
        .expect("confirm totp");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/me/security/step-up?return_to=/me/security")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert_eq!(resp.status(), StatusCode::OK, "step-up GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie");

    let now = chrono::Utc::now().timestamp();
    let step = now / 30;
    let code = sui_id_core::totp::code_for_step(secret, step).await;

    let body = format!("_csrf={csrf}&code={code}&return_to=/me/security");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/me/security/step-up")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(body))
        .expect("req");
    let resp = cookie_secure_browser_shim(&state, req).await;
    assert!(
        resp.status().is_redirection(),
        "expected redirect, got {}",
        resp.status()
    );

    let session_id = sui_id_shared::ids::SessionId::from_uuid(
        session.parse::<uuid::Uuid>().expect("session id is uuid"),
    );
    let row = sui_id_store::repos::sessions::get(&state.db, session_id)
        .await
        .expect("session row");
    assert!(
        row.last_step_up_at.is_some(),
        "session must be marked fresh after a successful step-up"
    );
}
