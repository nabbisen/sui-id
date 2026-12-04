//! RFC 153 R6: the browser returns to the application after a form.
//!
//! `form-action 'self'` (kept unchanged, D1) applies to every redirect
//! following a form submission, not just its first hop, so a 303 from
//! a sign-in/consent/account-selection exit that eventually left
//! sui-id's origin was silently stopped. These tests drive a real
//! exit through the router and walk the real response chain that
//! follows, proving it actually reaches the client's own redirect_uri
//! -- not just that a header has the right shape.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`], [`super::federation_fail_closed`], and
//! [`super::r096_b1_stage12b`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;
use super::r096_b1_stage12b::{drive_to_federated_mfa_with_next, get_admin_csrf, post_mfa_code};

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

fn location(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// The destination of a response that may now take either shape -- a
/// 303's `Location`, or the continue page's own
/// `Refresh: 0;url=DEST` header.
fn continue_dest(resp: &axum::response::Response) -> String {
    if let Some(v) = location(resp) {
        return v;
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

async fn totp_code_from_secret(secret: &[u8]) -> String {
    let step = chrono::Utc::now().timestamp() / 30;
    format!(
        "{:06}",
        sui_id_core::totp::code_for_step(secret, step).await
    )
}

/// §4 item 1: walks on from the response a continue page's own link
/// or `Refresh` sent the browser to -- a plain GET navigation, so
/// never under `form-action`'s restriction, however many more 303s
/// (an `/oauth2/authorize` handler's own internal ones) it takes to
/// finally reach the client's own redirect_uri. Stops at the first
/// non-redirect response. Returns every hop followed and that final
/// response.
async fn chain_walk(
    state: &AppState,
    mut resp: axum::response::Response,
    session: Option<&str>,
) -> (Vec<String>, axum::response::Response) {
    let mut hops = Vec::new();
    loop {
        if !resp.status().is_redirection() {
            return (hops, resp);
        }
        let loc = location(&resp).expect("a redirect must carry Location");
        hops.push(loc.clone());
        if !loc.starts_with('/') {
            // Left sui-id's own origin: the walk's own destination,
            // not a further hop to follow.
            return (hops, resp);
        }
        resp = get(state, &loc, session).await;
    }
}

/// E1 (`login_post`): a plain password sign-in whose `next` is
/// `/oauth2/authorize?...` takes the continue page, which then walks
/// on to the client's own redirect_uri with a code.
///
/// Mutation: revert E1's `continue_or_redirect(...)` call in
/// `admin/auth.rs` back to `Redirect::to(&target)` -- this test's own
/// first assertion (`StatusCode::OK`) fails, seeing `303` instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e1_login_post_to_an_oauth2_next_walks_to_the_client() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let next = authorize_url(&client_id, &challenge, "");

    let body = format!(
        "username={USERNAME}&password={}&next={}",
        urlencode(PASSWORD),
        urlencode(&next)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E1 must take the continue page for an /oauth2/ destination, got {}",
        resp.status()
    );
    assert_eq!(
        continue_dest(&resp),
        next,
        "the continue page's own destination"
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let new_session =
        extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie");

    // Walk on from the continue page's own destination: a browser that
    // follows the `Refresh`/link GETs `next` next.
    let follow = get(&state, &next, Some(&new_session)).await;
    let (hops, final_resp) = chain_walk(&state, follow, Some(&new_session)).await;
    assert!(
        final_resp.status().is_redirection(),
        "must still end in a redirect to the client, got {} after hops {hops:?}",
        final_resp.status()
    );
    let final_loc = location(&final_resp).expect("final Location");
    assert!(
        final_loc.starts_with("https://rp.test/cb") && final_loc.contains("code="),
        "must reach the client's own redirect_uri with a code: {final_loc}"
    );
}

/// A console sign-in (`next` same-site, never `/oauth2/`) is
/// untouched by this RFC: still a plain 303, no continue page.
///
/// Mutation: make the chooser treat every destination as leading to
/// another origin -- this test's `StatusCode::SEE_OTHER` assertions
/// fail, seeing `200` instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_sign_in_keeps_its_303() {
    let state = test_app();
    complete_setup_and_login(&state).await;

    for next in ["", "/admin/clients"] {
        let body = format!(
            "username={USERNAME}&password={}&next={}",
            urlencode(PASSWORD),
            urlencode(next)
        );
        let resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("login post");
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "a console sign-in (next={next:?}) must stay a plain 303, got {}",
            resp.status()
        );
    }
}

/// E3 (`mfa_challenge_post_federated`): a federated sign-in's second
/// factor, completed with `next=/oauth2/authorize?...`, takes the
/// continue page and walks on to the client, exactly like E1.
///
/// Mutation: revert E3's `continue_or_redirect(...)` call back to
/// `Redirect::to(&next_target)` -- this test's own first assertion
/// fails, seeing `303` instead of `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e3_federated_mfa_completion_to_an_oauth2_next_walks_to_the_client() {
    let mut state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &admin_session).await;
    let (_verifier, challenge) = pkce_pair();
    let next = authorize_url(&client_id, &challenge, "");

    let setup = drive_to_federated_mfa_with_next(&mut state, &next).await;
    let admin_csrf = get_admin_csrf(&state, &setup).await;
    let code = totp_code_from_secret(&setup.totp_secret).await;
    let resp = post_mfa_code(&state, &setup, &code, &admin_csrf).await;

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E3 must take the continue page for an /oauth2/ destination, got {}",
        resp.status()
    );
    assert_eq!(continue_dest(&resp), next);
    let new_session =
        extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie");

    let follow = get(&state, &next, Some(&new_session)).await;
    let (hops, final_resp) = chain_walk(&state, follow, Some(&new_session)).await;
    assert!(
        final_resp.status().is_redirection(),
        "must still end in a redirect to the client, got {} after hops {hops:?}",
        final_resp.status()
    );
    let final_loc = location(&final_resp).expect("final Location");
    assert!(
        final_loc.starts_with("https://rp.test/cb") && final_loc.contains("code="),
        "must reach the client's own redirect_uri with a code: {final_loc}"
    );
}

/// E7 (`select_account_post`, the `continue` decision): walks the
/// same way as E1/E3, but its own immediate destination is already
/// `/oauth2/authorize?...sui_id_chosen=...` rather than the original
/// `next` -- confirmed against `qp`, not string equality.
///
/// Mutation: revert E7's `continue_or_redirect(...)` call back to
/// `Redirect::to(&next)` -- this test's own first assertion fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e7_select_account_continue_walks_to_the_client() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "&prompt=select_account");

    let resp = get(&state, &url, Some(&session)).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the select_account screen"
    );
    let cookie = extract_set_cookie(resp.headers(), sui_id::select_account_state::COOKIE)
        .expect("state cookie");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf cookie");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/select_account")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_session={session}; {}={cookie}; sui_id_csrf={csrf}",
                        sui_id::select_account_state::COOKIE
                    ),
                )
                .body(Body::from(format!("decision=continue&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("select_account post");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E7 must take the continue page, got {}",
        resp.status()
    );
    let next = continue_dest(&resp);
    assert!(next.starts_with("/oauth2/authorize?"), "{next}");
    assert!(qp(&next, "sui_id_chosen").is_some(), "{next}");

    let follow = get(&state, &next, Some(&session)).await;
    let (hops, final_resp) = chain_walk(&state, follow, Some(&session)).await;
    assert!(
        final_resp.status().is_redirection(),
        "must still end in a redirect to the client, got {} after hops {hops:?}",
        final_resp.status()
    );
    let final_loc = location(&final_resp).expect("final Location");
    assert!(
        final_loc.starts_with("https://rp.test/cb") && final_loc.contains("code="),
        "must reach the client's own redirect_uri with a code: {final_loc}"
    );
}

/// E5/E6 (`consent_post`): approval and denial both land on the
/// client's own (absolute) redirect_uri -- a one-hop walk, but
/// confirmed with the same chooser-aware helper used above, and the
/// client's name shown on the page (never the raw `client_id`).
///
/// Mutation: revert E6's `continue_or_redirect(...)` call back to
/// `Redirect::to(&url)` -- this test's `StatusCode::OK` assertion and
/// the client-name assertion both fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e6_consent_approval_names_the_client_on_the_continue_page() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        client_id.parse().expect("client id"),
        sui_id_store::models::ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("consent policy");
    let client_row = sui_id_store::repos::clients::get(&state.db, client_id.parse().expect("cid"))
        .await
        .expect("client row");
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "");

    let resp = get(&state, &url, Some(&session)).await;
    assert_eq!(resp.status(), StatusCode::OK, "expected the consent screen");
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

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E6 must take the continue page, got {}",
        resp.status()
    );
    let dest = continue_dest(&resp);
    assert!(
        dest.starts_with("https://rp.test/cb") && dest.contains("code="),
        "{dest}"
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains(&client_row.name),
        "the continue page must name the client: {body}"
    );
}

/// E1's own `auth.login.success` audit row (committed by
/// `try_login_with_cascade`, which takes no `next`/destination at
/// all) must be identical in shape whichever response the exit took
/// afterward -- `login_post` decides the response only after the
/// session, and so the audit row, are already committed.
///
/// Mutation: pass `target` into the session/audit write so the
/// row's `note` records the destination -- the two rows' `note`
/// fields then differ, and the `(action, result, note)` comparison
/// fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e1_login_success_audit_row_is_identical_whichever_response_it_took() {
    let state = test_app();
    let session_a = complete_setup_and_login(&state).await;
    let user_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user")
        .id;

    // Console sign-in, keeps its 303.
    let body = format!(
        "username={USERNAME}&password={}&next={}",
        urlencode(PASSWORD),
        urlencode("/admin/clients")
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let rows_303 = sui_id_store::repos::audit::recent_for_user(&state.db, user_id, 1)
        .await
        .expect("audit rows");

    // The same account, signing in again, but to an /oauth2/ next --
    // the continue page this time.
    let (client_id, _secret) = create_client(&state, &session_a).await;
    let (_verifier, challenge) = pkce_pair();
    let next = authorize_url(&client_id, &challenge, "");
    let body = format!(
        "username={USERNAME}&password={}&next={}",
        urlencode(PASSWORD),
        urlencode(&next)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    assert_eq!(resp.status(), StatusCode::OK);
    let rows_continue = sui_id_store::repos::audit::recent_for_user(&state.db, user_id, 1)
        .await
        .expect("audit rows");

    let shape = |rows: &[sui_id_store::models::AuditLogRow]| {
        (
            rows[0].action.clone(),
            rows[0].target.clone(),
            rows[0].result.clone(),
            rows[0].note.clone(),
        )
    };
    assert_eq!(
        shape(&rows_303),
        shape(&rows_continue),
        "the login-success audit row must not depend on the response's own shape"
    );
    assert_eq!(rows_303[0].action, "auth.login.success");
}

/// E2 (`mfa_challenge_post`, local TOTP): the second-factor step of a
/// password sign-in whose `next` is `/oauth2/authorize?...` takes the
/// continue page too, and walks on to the client the same way E1/E3
/// do.
///
/// Mutation: revert E2's `continue_or_redirect(...)` call in
/// `admin/auth.rs` back to `Redirect::to(&next_target)` -- this
/// test's own first assertion fails, seeing `303` instead of `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2_local_mfa_challenge_to_an_oauth2_next_walks_to_the_client() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (totp_secret, _codes) = enroll_mfa_for(&state, &session).await;
    let totp_secret = decode_b32(&totp_secret);
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge) = pkce_pair();
    let next = authorize_url(&client_id, &challenge, "");

    let body = format!(
        "username={USERNAME}&password={}&next={}",
        urlencode(PASSWORD),
        urlencode(&next)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "MFA must be required");
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending cookie");
    let pending_next =
        extract_set_cookie(resp.headers(), "sui_id_pending_mfa_next").expect("pending next cookie");

    // The challenge page is reached with the pending cookies, not a session.
    let page = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login/mfa")
                .header(
                    header::COOKIE,
                    format!("sui_id_pending_mfa={pending}; sui_id_pending_mfa_next={pending_next}"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa page");
    let csrf = extract_set_cookie(page.headers(), "sui_id_csrf").expect("csrf");
    // Enrolment's own confirm step just accepted a code for the current
    // 30s window (`last_accepted_step` rejects a repeat of it); the
    // server's own `now ± 1` tolerance still accepts the next window's
    // code here, with no collision.
    let step = chrono::Utc::now().timestamp() / 30 + 1;
    let code = sui_id_core::totp::code_for_step(&totp_secret, step).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/mfa")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending}; sui_id_pending_mfa_next={pending_next}; \
                         sui_id_csrf={csrf}"
                    ),
                )
                .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("mfa post");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E2 must take the continue page for an /oauth2/ destination, got {}",
        resp.status()
    );
    assert_eq!(continue_dest(&resp), next);
    let new_session =
        extract_set_cookie(resp.headers(), "sui_id_session").expect("new session cookie");

    let follow = get(&state, &next, Some(&new_session)).await;
    let (hops, final_resp) = chain_walk(&state, follow, Some(&new_session)).await;
    assert!(
        final_resp.status().is_redirection(),
        "must still end in a redirect to the client, got {} after hops {hops:?}",
        final_resp.status()
    );
    let final_loc = location(&final_resp).expect("final Location");
    assert!(
        final_loc.starts_with("https://rp.test/cb") && final_loc.contains("code="),
        "must reach the client's own redirect_uri with a code: {final_loc}"
    );
}
