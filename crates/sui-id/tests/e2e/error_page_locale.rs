//! RFC 042 §2 (P1, the authorize-locale check, 2026-12-19): an HTML error
//! page must follow the same order every page follows, not the hard-coded
//! `Ja` default.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`]. The unit tests for the mark itself
//! (`ErrorPageToLocalize`) live beside `errors.rs`. The layer's own test,
//! on a one-route router, is the last test below.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;

/// A malformed-but-complete `authorize` link: every required parameter is
/// present, so axum hands the request to the handler; the handler then
/// fails to find `client_id` and answers 400 with the HTML error page.
/// Dropping any one parameter would make axum refuse the query before the
/// handler ever runs, which would not exercise this page at all.
const BROKEN_APP_LINK: &str = "/oauth2/authorize?client_id=not-an-id&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
     &response_type=code&scope=openid&state=xyz&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

async fn get_error_page(
    state: &AppState,
    session: Option<&str>,
    accept_language: Option<&str>,
) -> (StatusCode, String) {
    let mut req = Request::builder().method(Method::GET).uri(BROKEN_APP_LINK);
    if let Some(s) = session {
        req = req.header(header::COOKIE, format!("sui_id_session={s}"));
    }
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

/// G1's pattern (the authorize-locale check, 2026-12-19): every test below
/// expects the server default to differ from the language it asserts --
/// confirm that is still true, rather than silently passing on a
/// migration whose default happens to match.
async fn assert_server_default_is_ja(state: &AppState) {
    let settings = sui_id_store::repos::server_settings::get(&state.db)
        .await
        .expect("server settings");
    assert_eq!(
        settings.default_lang, "ja",
        "this test needs a server default that differs from the language it expects (en); \
         it just got {:?}, which would make the assertion pass for the wrong reason",
        settings.default_lang
    );
}

#[tokio::test]
async fn error_page_follows_accept_language_over_the_servers_default() {
    let state = test_app();
    assert_server_default_is_ja(&state).await;

    let (status, body) = get_error_page(&state, None, Some("en-US,en;q=0.9")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains("<html lang=\"en\""),
        "server default is ja, but Accept-Language: en must still win: {}",
        &body[..200.min(body.len())]
    );
}

#[tokio::test]
async fn error_page_follows_the_servers_default_when_nothing_else_is_known() {
    let state = test_app();
    let _session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::commands::change_default_lang(&state.db, admin, "en".into(), chrono::Utc::now())
        .await
        .expect("default en");

    // No session and no Accept-Language: this is the case main fails
    // whatever the person does, since it never reads the server default
    // for an error page at all -- it only ever renders Ja.
    let (status, body) = get_error_page(&state, None, None).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains("<html lang=\"en\""),
        "nothing else is known, so the server default (en) must be used: {}",
        &body[..200.min(body.len())]
    );
}

#[tokio::test]
async fn error_page_follows_the_accounts_own_preference() {
    let state = test_app();
    assert_server_default_is_ja(&state).await;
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

    // The browser asks for Japanese; the account's own preference must
    // still win over both it and the server default (also ja).
    let (status, body) = get_error_page(&state, Some(&session), Some("ja")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains("<html lang=\"en\""),
        "alice's own preference is en, whatever the browser sends: {}",
        &body[..200.min(body.len())]
    );
}

/// G3 and G4's dispatch §2: a former `.with_lang` site -- the "unsupported
/// locale" refusal in `language_post` -- now gets its language from the
/// response edge, the same as every other error page.
#[tokio::test]
async fn former_with_lang_site_still_follows_the_account_preference() {
    let state = test_app();
    assert_server_default_is_ja(&state).await;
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

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("profile GET");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf");

    let body = format!("_csrf={csrf}&locale=xx");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/language")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::ACCEPT_LANGUAGE, "ja")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("<html lang=\"en\""),
        "alice's own preference is en, whatever the browser sends: {}",
        &body[..200.min(body.len())]
    );
}

/// Dispatch §3 item 6: a test router with one route is enough to prove the
/// layer's second render keeps the status and the `Retry-After` header a
/// handler set, rather than reconstructing a bare response from scratch.
#[tokio::test]
async fn status_and_retry_after_survive_the_second_render() {
    use axum::Router;
    use axum::routing::get;
    use sui_id::AppState;
    use sui_id::errors::HttpError;
    use sui_id_core::errors::CoreError;

    async fn rate_limited() -> HttpError {
        let mut e = HttpError::html(CoreError::Internal);
        e.force_status(StatusCode::TOO_MANY_REQUESTS);
        e.set_retry_after_secs(37);
        e
    }

    let state = test_app();

    let router: Router<AppState> = Router::new().route("/rate-limited", get(rate_limited));
    let router = router
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            sui_id::error_locale::middleware,
        ))
        .with_state(state.clone());

    let req = Request::builder()
        .method(Method::GET)
        .uri("/rate-limited")
        .header(header::ACCEPT_LANGUAGE, "en")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("rate-limited");

    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp.headers()
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().ok()),
        Some(Some("37")),
        "Retry-After must survive the response-edge re-render"
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        body.contains("<html lang=\"en\""),
        "the 429 page must still follow the language order: {}",
        &body[..200.min(body.len())]
    );
}
