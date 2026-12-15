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
use super::webauthn_softauth::SoftPasskey;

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

/// Decodes the HTML entities Leptos's own attribute escaping emits
/// (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`). `&amp;` last, so an
/// already-decoded `&lt;` is never re-decoded into `<`.
fn decode_html_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// The continue page's own `<a href=... class="button">` destination,
/// with Leptos's HTML-entity escaping decoded back out -- what a
/// person actually lands on if they use the link rather than wait for
/// `Refresh`. Located by the `class="button"` tag itself, not the
/// first `href` in the document (the skip-link and any stylesheet
/// `<link>` both have one that comes earlier).
fn extract_href(html: &str) -> String {
    let (_, _, href) = extract_href_span(html);
    href
}

/// Same as [`extract_href`], but also returns the byte span of the
/// raw (undecoded) attribute value within `html`, so a caller can cut
/// it out and search the rest of the page.
fn extract_href_span(html: &str) -> (usize, usize, String) {
    let anchor = html.find("class=\"button\"").expect("the continue link");
    let tag_start = html[..anchor].rfind('<').expect("tag start");
    let tag = &html[tag_start..anchor];
    let href_rel = tag.find("href=\"").expect("a link to the destination") + "href=\"".len();
    let href_start = tag_start + href_rel;
    let href_end = href_start + html[href_start..].find('"').expect("closing quote");
    (
        href_start,
        href_end,
        decode_html_entities(&html[href_start..href_end]),
    )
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
#[tokio::test]
async fn e1_login_post_to_an_oauth2_next_walks_to_the_client() {
    let state = test_app();
    // RFC 155 D2: this test POSTs a raw username/password and expects
    // the continue page straight back -- no MFA-challenge handling, and
    // its own point is the continue-page redirect shape, not MFA.
    let session = complete_setup_and_login_without_second_factor(&state).await;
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

    // H3: the link itself -- what a person lands on who does not
    // wait for `Refresh` -- must equal `next` (which, via
    // `authorize_url`, contains `&`), once Leptos's own HTML-entity
    // escaping is decoded back out.
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert_eq!(extract_href(&html), next, "the continue page's own link");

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

/// H2 (fix-round review): an unknown `client_id` in `next` must fall
/// back to the unnamed heading, and that id must never appear in the
/// page's own visible text -- only in the link's own `href`, which
/// necessarily carries the destination, `client_id` included.
///
/// Mutation: make `client_name_for_oauth_next` return the parsed id's
/// own text when the lookup fails (instead of `None`) -- the unnamed
/// heading no longer appears, and this test's own first body
/// assertion fails.
#[tokio::test]
async fn an_unknown_client_id_gives_the_unnamed_heading_and_never_leaks_outside_the_link() {
    let state = test_app();
    // RFC 155 D2: same reason as E1 above -- a raw login POST with no
    // MFA-challenge handling.
    complete_setup_and_login_without_second_factor(&state).await;
    let unknown_client_id = sui_id_shared::ids::ClientId::new().to_string();
    let (_verifier, challenge) = pkce_pair();
    let next = authorize_url(&unknown_client_id, &challenge, "");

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
                .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "still takes the continue page"
    );
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        html.contains("Continuing to the application"),
        "an unknown client_id must fall back to the unnamed heading: {html}"
    );

    let (href_start, href_end, _) = extract_href_span(&html);
    let mut without_href = html.clone();
    without_href.replace_range(href_start..href_end, "");
    assert!(
        !without_href.contains(&unknown_client_id),
        "the unknown client_id must appear nowhere outside the href: {without_href}"
    );
}

/// A console sign-in (`next` same-site, never `/oauth2/`) is
/// untouched by this RFC: still a plain 303, no continue page.
///
/// Mutation: make the chooser treat every destination as leading to
/// another origin -- this test's `StatusCode::SEE_OTHER` assertions
/// fail, seeing `200` instead.
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
    // H3: the link itself must equal the destination (carries the
    // code and `&state=`), once Leptos's own HTML-entity escaping is
    // decoded back out.
    assert_eq!(extract_href(&body), dest, "the continue page's own link");
}

/// H5 (fix-round review): E6b (`consent_post`'s `begin_authorization`
/// error branch). It is reached by narrowing the client's
/// `allowed_scopes` *after* the consent screen is shown but *before*
/// the approve POST: the screen's own GET already passed
/// `begin_authorization` once, with the client's then-current policy;
/// `consent_post` calls it a second time with the scope the consent
/// screen itself recorded, against whatever policy holds by then.
/// Disabling or deleting the client does not reach this branch --
/// `validate_client_and_redirect_uri` (called before the consent
/// screen is ever shown) refuses a disabled or deleted client first,
/// with the HTML error page and no redirect at all
/// (`sui-id-core/src/oidc/authorize.rs:96`).
///
/// Mutation: revert E6b's `continue_or_redirect(...)` call in
/// `oidc.rs` back to `protocol_error_redirect(...)` -- this test's
/// own `StatusCode::OK` assertion fails, seeing `303` instead.
#[tokio::test]
async fn e6b_a_scope_narrowed_after_consent_is_shown_takes_the_continue_page() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let cid = client_id
        .parse::<sui_id_shared::ids::ClientId>()
        .expect("client id");
    sui_id_store::repos::clients::update_consent_policy(
        &state.db,
        cid,
        sui_id_store::models::ConsentPolicy::Always,
        chrono::Utc::now(),
    )
    .await
    .expect("consent policy");
    let client_row = sui_id_store::repos::clients::get(&state.db, cid)
        .await
        .expect("client row");
    let (_verifier, challenge) = pkce_pair();
    let url = authorize_url(&client_id, &challenge, "");

    let resp = get(&state, &url, Some(&session)).await;
    assert_eq!(resp.status(), StatusCode::OK, "expected the consent screen");
    let consent_cookie =
        extract_set_cookie(resp.headers(), "sui_id_consent").expect("consent state cookie");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf cookie");

    // Narrow the policy *after* the screen recorded `scope=openid`,
    // *before* the approve POST re-validates it.
    sui_id_store::repos::clients::set_allowed_scopes(&state.db, cid, "profile")
        .await
        .expect("narrow scopes");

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
        "E6b must take the continue page, got {}",
        resp.status()
    );
    let dest = continue_dest(&resp);
    assert!(
        dest.starts_with("https://rp.test/cb") && dest.contains("error=invalid_scope"),
        "{dest}"
    );
    assert!(dest.contains("&state="), "{dest}");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains(&client_row.name),
        "E6b's page names the client too (E5/E6's own client): {body}"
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
#[tokio::test]
async fn e1_login_success_audit_row_is_identical_whichever_response_it_took() {
    let state = test_app();
    // RFC 155 D2: both logins below are raw username/password POSTs
    // expecting `auth.login.success` straight back -- no MFA-challenge
    // handling, and the account's own factor state isn't this test's
    // point (the audit row's shape, independent of the response taken).
    let session_a = complete_setup_and_login_without_second_factor(&state).await;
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
#[tokio::test]
async fn e2_local_mfa_challenge_to_an_oauth2_next_walks_to_the_client() {
    let state = test_app();
    // RFC 155 D2: this test enrols its own fresh factor below -- the
    // factor-bearing default would already hold one.
    let session = complete_setup_and_login_without_second_factor(&state).await;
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

/// H4 (fix-round review): E4 (`webauthn_auth_complete`), driven with a
/// real software authenticator (`webauthn_softauth::SoftPasskey`)
/// rather than an inserted credential row -- a genuine registration
/// ceremony first, through `/me/security/passkeys/register/{start,
/// complete}` (no step-up needed: `require_step_up_if_factor` and
/// `require_factor_addition_proof` both skip it for a user with no
/// factor yet -- `user_has_mfa` false -- requiring only the current
/// password, already supplied; see the review's own note on this
/// below), then a real sign-in ceremony through `/admin/login/webauthn/
/// {start,complete}`.
///
/// Mutation: revert E4's `continue_or_redirect(...)` call in
/// `admin/webauthn.rs` back to `Redirect::to(&next)` -- this test's
/// own first assertion fails, seeing `303` instead of `200`.
#[tokio::test]
async fn e4_passkey_sign_in_to_an_oauth2_next_walks_to_the_client() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    let passkey = SoftPasskey::generate(vec![1, 2, 3, 4, 5, 6, 7, 8]);

    // Register the passkey for real, through the real routes. The
    // dispatch's own §4's H4 named `require_fresh_step_up` at
    // `me_security/passkey.rs:212` as `register/complete`'s gate;
    // that line is `passkey_delete`'s own gate. `register/complete`'s
    // actual gate is `require_step_up_if_factor`, which skips entirely
    // when `user_has_mfa` is false -- true here, so only
    // `register/start`'s own `current_password` check (RFC 102 B7,
    // `require_factor_addition_proof`) applies; no step-up ceremony
    // is driven.
    let csrf = fetch_csrf(&state, &session).await;
    let start_body = format!(
        "nickname=Test+Key&_csrf={csrf}&current_password={}",
        urlencode(PASSWORD)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(start_body))
                .expect("req"),
        )
        .await
        .expect("register start");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "register/start must accept the current password for a user with no factor yet, got {}",
        resp.status()
    );
    let webauthn_pending =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let nickname_cookie =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_nickname").expect("nickname cookie");
    let ccr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("CCR JSON");
    let challenge = ccr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let credential = passkey.register(rp_id, origin, &challenge);

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_session={session}; sui_id_csrf={csrf}; \
                         sui_id_webauthn_pending={webauthn_pending}; \
                         sui_id_webauthn_nickname={nickname_cookie}"
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={csrf}",
                    urlencode(&credential)
                )))
                .expect("req"),
        )
        .await
        .expect("register complete");
    let status = resp.status();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // `0.99.0` stage 1 §3.4: the completion answers 200 with a
    // same-origin path, never a redirect; `added` is the success path.
    assert!(
        status.is_success()
            && body.contains("\"path\":\"/me/security/passkeys?passkey_notice=added\""),
        "passkey registration must succeed, got {status}: {body}"
    );

    // Now drive E4: a fresh sign-in, with the account now requiring a
    // second factor, completed with the passkey.
    let (client_id, _secret) = create_client(&state, &session).await;
    let (_verifier, challenge_pkce) = pkce_pair();
    let next = authorize_url(&client_id, &challenge_pkce, "");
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
    let csrf2 = extract_set_cookie(page.headers(), "sui_id_csrf").expect("csrf");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending}; sui_id_pending_mfa_next={pending_next}; \
                         sui_id_csrf={csrf2}"
                    ),
                )
                .body(Body::from(format!("_csrf={csrf2}")))
                .expect("req"),
        )
        .await
        .expect("webauthn start");
    assert_eq!(resp.status(), StatusCode::OK, "webauthn/start must succeed");
    let webauthn_pending2 =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let challenge2 = rcr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let assertion = passkey.authenticate(rp_id, origin, &challenge2, 1);

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending}; sui_id_pending_mfa_next={pending_next}; \
                         sui_id_webauthn_pending={webauthn_pending2}; sui_id_csrf={csrf2}"
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={csrf2}",
                    urlencode(&assertion)
                )))
                .expect("req"),
        )
        .await
        .expect("webauthn complete");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "E4 must take the continue page for an /oauth2/ destination, got {}",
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
