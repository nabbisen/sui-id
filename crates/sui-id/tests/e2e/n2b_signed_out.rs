//! RFC 144 (Refresh, §6): sign-out says so plainly, and the session
//! cookie it clears no longer opens an admin page.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

#[tokio::test]
async fn signing_out_says_so_and_the_old_cookie_stops_working() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/logout")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("logout POST");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&body).to_string();
    assert!(
        html.contains("You are signed out."),
        "the sign-in page must say plainly that the person is signed out: {html}"
    );

    // The old session cookie must no longer open an admin page.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET /admin after logout");
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "the session cookie from before sign-out must no longer open /admin"
    );
}

/// RFC 108 C10/R12: the sign-in page speaks to whoever is reading it. With
/// no destination asked for, it says only "Sign in" -- not after a
/// sign-out, not on the bare page, and not after a wrong password -- and
/// never the admin-panel-specific "Use an administrator or auditor
/// account", which presumes a destination nobody named.
#[tokio::test]
async fn no_destination_never_names_a_role_before_or_after_sign_out_or_a_wrong_password() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;

    let admin_only = "Use an administrator or auditor account.";

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/logout")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("logout POST");
    let body = read_body(resp.into_body()).await;
    let signed_out_html = String::from_utf8_lossy(&body).to_string();
    assert!(
        !signed_out_html.contains(admin_only),
        "the signed-out page must name no role: {signed_out_html}"
    );

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login")
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET /admin/login");
    let body = read_body(resp.into_body()).await;
    let bare_html = String::from_utf8_lossy(&body).to_string();
    assert!(
        !bare_html.contains(admin_only),
        "the bare sign-in page must name no role: {bare_html}"
    );

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::from(format!(
                    "username={USERNAME}&password=wrong-password"
                )))
                .expect("req"),
        )
        .await
        .expect("POST /admin/login with a wrong password");
    let body = read_body(resp.into_body()).await;
    let wrong_password_html = String::from_utf8_lossy(&body).to_string();
    assert!(
        !wrong_password_html.contains(admin_only),
        "the wrong-password retry page, with no destination asked for, must name no role: {wrong_password_html}"
    );
    assert_eq!(
        bare_html.contains("Sign in"),
        wrong_password_html.contains("Sign in"),
        "the bare page and the wrong-password retry page must agree on the title"
    );
}
