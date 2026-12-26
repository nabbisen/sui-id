//! RFC 108 C5's companion: the sign-in page says when a form was not
//! saved (`?msg=not_saved`), and the existing `?msg=session_revoked`
//! (sent by `me_security/sessions.rs` since the page was first built)
//! is finally read. Covers the walk-table of where the sentence must
//! and must not appear, plus the two recognised `msg` values and an
//! unrecognised one.
//!
//! `r108_c5_next_redirect.rs` already covers the opened-page (`GET`)
//! and the sent-form (`POST`) cases against the same route; this file
//! covers the other rows of the table and the `msg`-rendering itself.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

/// `en` throughout -- this harness's default locale (no cookie, no
/// `Accept-Language`) is not English, so every check against the
/// English copy pins the language explicitly rather than relying on
/// whatever the fixture's own default happens to be.
async fn get(state: &AppState, uri: &str) -> Resp {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, "sui_id_lang=en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    Resp::from(resp).await
}

struct Resp {
    status: axum::http::StatusCode,
    location: Option<String>,
    body: String,
}

impl Resp {
    async fn from(resp: axum::response::Response) -> Self {
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        Resp {
            status,
            location,
            body,
        }
    }
}

// ---------- the walk-table ----------

/// Row: the sign-in's own steps. `/admin/login/mfa` is under
/// `/admin/login` itself, so `error_locale`'s `form_sent` guard never
/// considers it a "form sent elsewhere" case in the first place -- and
/// separately, it needs no session to reach (it is part of signing in),
/// so it never raises `CoreError::Unauthenticated` at all. Either way,
/// a `POST` with no pending state never lands on `?msg=not_saved`.
#[tokio::test]
async fn row_sign_in_steps_post_never_shows_not_saved() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/mfa")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("_csrf=no-such-token&code=000000"))
                .expect("req"),
        )
        .await
        .expect("mfa post with no pending state");
    let r = Resp::from(resp).await;
    assert_ne!(
        r.location.as_deref(),
        Some("/admin/login?msg=not_saved"),
        "the sign-in's own step must never say a form was not saved"
    );
}

/// Row: signing out when the session has already ended. `logout`
/// checks the session cookie itself and no-ops if it is absent or
/// stale -- it never goes through `HttpError::html(Unauthenticated)`,
/// so `error_locale`'s `UnauthenticatedRedirectToLogin` mark, and the
/// `msg=not_saved` it can attach, never apply here at all.
#[tokio::test]
async fn row_sign_out_with_no_session_loses_nothing() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/logout")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("_csrf=no-such-token"))
                .expect("req"),
        )
        .await
        .expect("logout with no session");
    let r = Resp::from(resp).await;
    assert_eq!(
        r.location.as_deref(),
        Some("/admin/login"),
        "signing out with no session loses nothing, and says so as today, not as 'not saved'"
    );
}

/// Row: JSON and OAuth endpoints are unaffected -- `/oauth2/userinfo`
/// with no bearer token answers with its own JSON error, never a
/// redirect to the sign-in page at all.
#[tokio::test]
async fn row_json_and_oauth_endpoints_are_unaffected() {
    let state = test_app();
    let r = get(&state, "/oauth2/userinfo").await;
    assert_eq!(r.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.location, None,
        "a JSON error answers in place, never a redirect"
    );
    assert!(r.body.contains("\"request_id\""), "a JSON body: {}", r.body);
}

/// Row: somebody already signed in opens `/admin/login` directly (with
/// or without `?msg=`) -- forwarded to their own landing page as
/// today, before the `msg` sentence is ever considered.
#[tokio::test]
async fn row_already_signed_in_opening_login_is_forwarded_with_no_sentence() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login?msg=not_saved")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("already signed in opens /admin/login");
    let r = Resp::from(resp).await;
    assert!(
        r.status.is_redirection(),
        "forwarded, not shown the sign-in page"
    );
    assert_ne!(
        r.location.as_deref(),
        Some("/admin/login"),
        "forwarded away from the login page itself: {:?}",
        r.location
    );
}

// ---------- `msg` itself ----------

#[tokio::test]
async fn msg_not_saved_shows_the_sentence_in_three_languages() {
    let state = test_app();
    for (lang_cookie, expect) in [
        (
            "en",
            "You were not signed in, so what you sent was not saved. Sign in, then do it again.",
        ),
        (
            "ja",
            "サインインしていなかったため、送信した内容は保存されていません。サインインしてから、もう一度操作してください。",
        ),
        (
            "zh-Hans",
            "您当时未登录，因此提交的内容未保存。请登录后重新操作。",
        ),
    ] {
        let builder = Request::builder()
            .method(Method::GET)
            .uri("/admin/login?msg=not_saved")
            .header(header::COOKIE, format!("sui_id_lang={lang_cookie}"));
        let resp = build_router(state.clone())
            .oneshot(builder.body(Body::empty()).expect("req"))
            .await
            .expect("login with msg=not_saved");
        let r = Resp::from(resp).await;
        assert_eq!(r.status, axum::http::StatusCode::OK);
        assert!(
            r.body.contains(expect),
            "expected {expect:?} in body for lang {lang_cookie:?}:\n{}",
            r.body
        );
    }
}

#[tokio::test]
async fn msg_session_revoked_shows_the_existing_signed_out_text() {
    let state = test_app();
    let r = get(&state, "/admin/login?msg=session_revoked").await;
    assert_eq!(r.status, axum::http::StatusCode::OK);
    assert!(
        r.body.contains("You are signed out."),
        "the existing signed-out text: {}",
        r.body
    );
}

#[tokio::test]
async fn an_unknown_msg_value_shows_nothing_and_is_never_echoed() {
    let state = test_app();
    let r = get(&state, "/admin/login?msg=something-made-up-xyz").await;
    assert_eq!(r.status, axum::http::StatusCode::OK);
    assert!(
        !r.body.contains("something-made-up-xyz"),
        "the raw value must never be echoed: {}",
        r.body
    );
    assert!(
        !r.body.contains("You were not signed in"),
        "no sentence for an unrecognised value: {}",
        r.body
    );
    assert!(
        !r.body.contains("You are signed out."),
        "no sentence for an unrecognised value: {}",
        r.body
    );
}

/// Row: the passkey step of a sign-in whose pending sign-in is gone. This
/// step does answer "not signed in" (`webauthn_auth_start`), so it is the
/// live case for `form_sent`'s exception: the person was signing in, and
/// nothing they sent was lost.
#[tokio::test]
async fn row_passkey_step_with_no_pending_sign_in_never_shows_not_saved() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, "sui_id_csrf=abc")
                .body(Body::from("_csrf=abc"))
                .expect("req"),
        )
        .await
        .expect("passkey step with no pending sign-in");
    let r = Resp::from(resp).await;
    assert!(r.status.is_redirection(), "status {}", r.status);
    assert_eq!(r.location.as_deref(), Some("/admin/login"));
}
