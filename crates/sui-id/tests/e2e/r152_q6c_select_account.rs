//! RFC 152 D3 (Q6c): `prompt=select_account`'s own two-choice page.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;

fn location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned()
}

/// RFC 153 R6: the destination of an exit that may now take either
/// shape -- a 303's `Location`, or the continue page's own
/// `Refresh: 0;url=DEST` header. An `/oauth2/...` or
/// `https://rp.test/cb` destination always takes the page; `/admin/...`
/// and `/me/...` stay a 303 and so are unaffected (`location` above
/// still suits those call sites).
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

/// What the `select_account` screen hands the browser.
struct Screen {
    cookie: String,
    csrf: String,
    body: String,
}

async fn select_account_screen(state: &AppState, url: &str, session: &str) -> Screen {
    let resp = get(state, url, Some(session)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the select_account screen"
    );
    let cookie = extract_set_cookie(resp.headers(), sui_id::select_account_state::COOKIE)
        .expect("the screen sets its state cookie");
    let csrf = extract_csrf_cookie(resp.headers()).expect("the screen sets a csrf cookie");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    Screen { cookie, csrf, body }
}

/// `POST /oauth2/select_account`.
async fn post_select_account(
    state: &AppState,
    session: &str,
    screen: &Screen,
    decision: &str,
) -> axum::response::Response {
    let cookies = format!(
        "sui_id_session={session}; {}={}; sui_id_csrf={}",
        sui_id::select_account_state::COOKIE,
        screen.cookie,
        screen.csrf,
    );
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/select_account")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookies)
                .body(Body::from(format!(
                    "decision={decision}&_csrf={}",
                    screen.csrf
                )))
                .expect("req"),
        )
        .await
        .expect("select_account post")
}

/// Sign in as `username`/`password`, presenting `existing_session` (if
/// any) so the command replaces it (RFC 152 D2, Q6) — generalises
/// `r152_q6_prompt_reauth`'s own `sign_in_password`, which hard-codes
/// the bootstrap admin, to a caller-chosen account. `totp_secret`,
/// Base32, is `Some` exactly when `username` holds a second factor (RFC
/// 155 D2) — the login then redirects to `/admin/login/mfa` instead of
/// setting `sui_id_session` straight back, and this follows that
/// challenge the same way [`login_with_totp`] does.
async fn sign_in_as(
    state: &AppState,
    existing_session: Option<&str>,
    next: &str,
    username: &str,
    password: &str,
    totp_secret: Option<&str>,
) -> String {
    use sui_id_core::totp;

    let body = format!(
        "username={}&password={}&next={}",
        urlencode(username),
        urlencode(password),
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
    // RFC 153 R6, E1: when `next` is under `/oauth2/...` (as it is for
    // every caller below that passes one), login now answers with the
    // continue page (200, `Refresh`), not a 303.
    assert!(
        resp.status().is_redirection() || resp.headers().get("refresh").is_some(),
        "login must succeed and move on, got {}",
        resp.status()
    );
    if let Some(secret_b32) = totp_secret {
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            location.ends_with("/admin/login/mfa"),
            "sign_in_as: a factor-holding account must be sent to the MFA challenge, got {location}"
        );
        let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa")
            .expect("sign_in_as: pending-mfa cookie set");
        let challenge_resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/admin/login/mfa")
                    .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("mfa challenge get");
        let csrf = extract_set_cookie(challenge_resp.headers(), "sui_id_csrf")
            .expect("sign_in_as: csrf cookie set");
        let secret = decode_b32(secret_b32);
        // See `common::login_again_for_admin`: the server only accepts a
        // step in `now_step - 1 ..= now_step + 1` AND strictly past the
        // account's own replay cursor, so a naive `+1` nudge can collide
        // with a step the bootstrap login already consumed. Pick the
        // smallest still-acceptable step; wait for the next window if
        // none is currently free.
        let user = sui_id_store::repos::users::find_by_username(&state.db, username)
            .await
            .expect("sign_in_as: account exists");
        let totp_row = sui_id_store::repos::user_totp::get(&state.db, user.id)
            .await
            .expect("totp lookup")
            .expect("sign_in_as: MFA challenge with no confirmed TOTP factor");
        let mut attempts = 0;
        let step = loop {
            let now_step = state.clock.now().timestamp() / 30;
            if let Some(step) = (now_step - 1..=now_step + 1).find(|s| *s > totp_row.last_used_step)
            {
                break step;
            }
            attempts += 1;
            assert!(
                attempts < 80,
                "sign_in_as: no acceptable TOTP step after 40s -- \
                 state.clock isn't advancing (a pinned MockClock?)"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        };
        let code = totp::code_for_step(&secret, step).await;
        let resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/login/mfa")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(
                        header::COOKIE,
                        format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
                    )
                    .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
                    .expect("req"),
            )
            .await
            .expect("mfa challenge post");
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "sign_in_as: expected a redirect after a correct code"
        );
        return extract_set_cookie(resp.headers(), "sui_id_session")
            .expect("sign_in_as: session cookie set after mfa");
    }
    extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie")
}

async fn create_second_user(state: &AppState, username: &str, password: &str) {
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: None,
            email: None,
            is_admin: false,
        },
        password,
    )
    .await
    .expect("create second user");
}

fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let segments: Vec<&str> = jwt.split('.').collect();
    assert_eq!(segments.len(), 3, "JWT must have header.payload.signature");
    let payload = Base64UrlUnpadded::decode_vec(segments[1]).expect("base64url payload");
    serde_json::from_slice(&payload).expect("payload JSON")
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

// ── c1: the page shows both forms and the switch sentence ──────────────

#[tokio::test]
async fn c1_select_account_page_shows_both_forms_and_the_switch_sentence() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();

    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");
    let screen = select_account_screen(&state, &url, &session).await;

    assert!(
        screen.body.contains(r#"name="decision" value="continue""#),
        "{}",
        screen.body
    );
    assert!(
        screen.body.contains(r#"name="decision" value="switch""#),
        "{}",
        screen.body
    );
    assert!(screen.body.contains("Alice"), "{}", screen.body);
    // The switch sentence must name the account being signed out, not a
    // generic warning — the one correctness property item 2 states.
    assert!(screen.body.contains("sui-id"), "{}", screen.body);
}

// ── c2: Continue never re-stamps auth_time ──────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_continuing_does_not_re_stamp_auth_time() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;
    let (verifier, challenge) = pkce_pair();

    // The real `authenticated_at` the sign-in above actually recorded —
    // a `now()` read before it can disagree by the wall-clock delta
    // between the two, which a plain `SystemClock` test app has no way
    // to pin to zero.
    let session_id: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    let t0 = sui_id_store::repos::sessions::get(&state.db, session_id)
        .await
        .expect("session row")
        .authenticated_at;

    // Move time forward well past the sign-in, with no fresh sign-in in
    // between: `authenticated_at` must stay at `t0`.
    let later = t0 + chrono::Duration::seconds(120);
    state.clock = Arc::new(MockClock::at(later));

    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");
    let screen = select_account_screen(&state, &url, &session).await;
    let resp = post_select_account(&state, &session, &screen, "continue").await;
    // RFC 153 R6, E7: `next` is always `/oauth2/authorize?...`, so this
    // exit always takes the continue page now, not a 303.
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.status());
    let next = continue_dest(&resp);
    assert!(next.starts_with("/oauth2/authorize?"), "{next}");
    assert!(qp(&next, "sui_id_chosen").is_some(), "{next}");

    let resp = get(&state, &next, Some(&session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "the chosen marker must let the request through directly: {}",
        location(&resp)
    );
    let code = qp(&location(&resp), "code").expect("code");
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let auth_time = claims["auth_time"].as_i64().expect("auth_time");
    assert_eq!(
        auth_time,
        t0.timestamp(),
        "Continue must not re-stamp auth_time to `later`"
    );
}

// ── c3: a chosen marker is bound to its session and its exact request ──

#[tokio::test]
async fn c3_a_chosen_marker_is_bound_to_its_session_and_its_exact_request() {
    let state = test_app();
    let session_a = complete_setup_and_login(&state).await;
    create_second_user(&state, "bob", "bob-the-tester-password").await;
    let session_b = sign_in_as(&state, None, "/me/", "bob", "bob-the-tester-password", None).await;

    let (client_id, _secret) = create_client(&state, &session_a).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");

    let screen = select_account_screen(&state, &url, &session_a).await;
    let resp = post_select_account(&state, &session_a, &screen, "continue").await;
    // RFC 153 R6, E7: same as c2 -- the continue page, not a 303.
    let next = continue_dest(&resp);
    let marker = qp(&next, "sui_id_chosen").expect("chosen marker");

    // (a) the exact same marker, presented by a different session: must
    // show the choice page again, not skip it.
    let resp = get(&state, &next, Some(&session_b)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a different session must not have the choice already made for it"
    );

    // (b) the same session, but a different request (a different
    // `state`): must also show the page again.
    let mismatched_url = authorize_url(
        &client_id,
        &challenge,
        &format!(
            "&prompt=select_account&sui_id_chosen={}",
            urlencode(&marker)
        ),
    )
    .replace("state=xyz", "state=different");
    let resp = get(&state, &mismatched_url, Some(&session_a)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a different request must not be treated as already chosen: {marker}"
    );
}

// ── c4: switching accounts replaces the first session ───────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_switching_accounts_replaces_the_first_session_and_issues_a_code_for_the_new_user() {
    let state = test_app();
    let session_a = complete_setup_and_login(&state).await;
    create_second_user(&state, "bob", "bob-the-tester-password").await;
    let (client_id, client_secret) = create_client(&state, &session_a).await;
    let (verifier, challenge) = pkce_pair();

    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");
    let screen = select_account_screen(&state, &url, &session_a).await;
    let resp = post_select_account(&state, &session_a, &screen, "switch").await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let login_url = location(&resp);
    assert!(login_url.starts_with("/admin/login?"), "{login_url}");
    assert_eq!(
        qp(&login_url, "reauth").as_deref(),
        Some("1"),
        "{login_url}"
    );
    let next = qp(&login_url, "next").expect("next");

    let session_b = sign_in_as(
        &state,
        Some(&session_a),
        &next,
        "bob",
        "bob-the-tester-password",
        None,
    )
    .await;

    // The first session must no longer resolve: switching replaced it.
    let old_session_id: sui_id_shared::ids::SessionId = session_a.parse().expect("session id");
    assert!(
        sui_id_core::session::resolve(&state.db, &state.clock, old_session_id)
            .await
            .is_err(),
        "the first session must no longer resolve after switching accounts"
    );

    // Signing in as Bob *was* the choice (RFC 152 D3: `login`'s path):
    // the request goes straight on to the code, with no second page.
    let resp = get(&state, &next, Some(&session_b)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "after switching, the code is issued without asking again: {} {}",
        resp.status(),
        location(&resp)
    );
    let code = qp(&location(&resp), "code").expect("code");
    let json = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;
    let claims = decode_jwt_payload(json["id_token"].as_str().expect("id_token"));
    let bob_id = sui_id_store::repos::users::find_by_username(&state.db, "bob")
        .await
        .expect("bob")
        .id
        .to_string();
    assert_eq!(claims["sub"].as_str().expect("sub"), bob_id);
}

// ── c5: `select_account login` binds the same account, or reshows the
//    choice for a different one ──────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5_select_account_login_binds_the_same_account_and_reshows_the_choice_for_a_different_one()
{
    let state = test_app();
    // RFC 155 commit 2: `create_client` below is a genuine admin-console
    // write, now checked, so alice needs the factor-bearing default --
    // `sign_in_as`'s own `totp_secret` parameter (above) carries her
    // through the MFA challenge part (a)'s re-login hits.
    let (session_a, secret_a) = complete_setup_and_login_with_secret(&state).await;
    create_second_user(&state, "bob", "bob-the-tester-password").await;
    let (client_id, client_secret) = create_client(&state, &session_a).await;
    let (verifier, challenge) = pkce_pair();

    // (a) continuing as the same account: signs in again, as alice, and
    // proceeds straight to a code — no second choice page.
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account%20login");
    let screen = select_account_screen(&state, &url, &session_a).await;
    let resp = post_select_account(&state, &session_a, &screen, "continue").await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let login_url = location(&resp);
    assert!(login_url.starts_with("/admin/login?"), "{login_url}");
    // The account is shown fixed, not editable.
    let login_page = get(&state, &login_url, Some(&session_a)).await;
    assert_eq!(login_page.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(login_page.into_body()).await).to_string();
    assert!(
        body.contains(&format!(r#"name="username" value="{USERNAME}""#)),
        "{body}"
    );
    assert!(!body.contains(r#"id="username""#), "{body}");
    let next = qp(&login_url, "next").expect("next");

    let session_a2 = sign_in_as(
        &state,
        Some(&session_a),
        &next,
        USERNAME,
        PASSWORD,
        Some(&secret_a),
    )
    .await;
    let resp = get(&state, &next, Some(&session_a2)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("https://rp.test/cb"),
        "the same account re-authenticating must proceed directly: {}",
        location(&resp)
    );
    let code = qp(&location(&resp), "code").expect("code");
    let _ = exchange_code(&state, &code, &client_id, &client_secret, &verifier).await;

    // (b) continuing, but a *different* account signs in instead: the
    // choice page is shown again, for the new account, with a notice.
    let (verifier2, challenge2) = pkce_pair();
    let url2 = authorize_url(&client_id, &challenge2, "&prompt=select_account%20login")
        .replace("state=xyz", "state=zzz");
    let screen2 = select_account_screen(&state, &url2, &session_a2).await;
    let resp = post_select_account(&state, &session_a2, &screen2, "continue").await;
    let login_url2 = location(&resp);
    let next2 = qp(&login_url2, "next").expect("next");
    let session_b = sign_in_as(
        &state,
        Some(&session_a2),
        &next2,
        "bob",
        "bob-the-tester-password",
        None,
    )
    .await;
    let resp = get(&state, &next2, Some(&session_b)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a different account signing in must reshow the choice page, not proceed"
    );
    let body2 = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(body2.contains("bob"), "{body2}");
    assert!(
        body2.contains(
            sui_id_i18n::Locale::default()
                .strings()
                .select_account_different_account_notice
        ),
        "{body2}"
    );
    let _ = verifier2;
}

// ── c6: CSRF is required on the POST ────────────────────────────────────

#[tokio::test]
async fn c6_select_account_post_requires_csrf() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");
    let screen = select_account_screen(&state, &url, &session).await;

    let cookies = format!(
        "sui_id_session={session}; {}={}; sui_id_csrf={}",
        sui_id::select_account_state::COOKIE,
        screen.cookie,
        screen.csrf,
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/select_account")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookies)
                .body(Body::from("decision=continue&_csrf=not-the-token"))
                .expect("req"),
        )
        .await
        .expect("select_account post");
    assert!(
        !resp.status().is_redirection(),
        "a mismatched csrf must be refused, got a redirect to {}",
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("?")
    );
}

// ── c7: discovery advertises select_account ─────────────────────────────

#[tokio::test]
async fn c7_discovery_prompt_values_supported_includes_select_account() {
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
    assert!(
        advertised.iter().any(|v| v == "select_account"),
        "{advertised:?}"
    );
}

// ── c8: both forms are plain POSTs, needing no JavaScript ──────────────

#[tokio::test]
async fn c8_both_forms_are_plain_posts_needing_no_javascript() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");
    let screen = select_account_screen(&state, &url, &session).await;

    // Two real <form method="post"> elements, each with its own
    // submit button — no onclick/fetch/script required to act on
    // either choice.
    assert_eq!(
        screen
            .body
            .matches(r#"<form method="post" action="/oauth2/select_account">"#)
            .count(),
        2,
        "{}",
        screen.body
    );
    assert_eq!(
        screen.body.matches("<button type=\"submit\"").count(),
        2,
        "{}",
        screen.body
    );
    assert!(!screen.body.contains("onclick"), "{}", screen.body);
}
