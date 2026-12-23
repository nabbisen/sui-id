//! RFC 108 C10/R10: `GET /` decides home directly, by role, for every
//! already-signed-in visitor -- never bouncing through `/admin` first.
//! A signed-out visitor lands on the sign-in page, with no destination
//! named (`derive_login_context` then renders it as [`LoginContext::Generic`],
//! covered by `n2b_signed_out`'s own test, not this file's).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_core::admin::CreateUserSpec;
use tower::ServiceExt;

async fn root_location(state: &AppState, session: Option<&str>) -> String {
    let mut req = Request::builder().method(Method::GET).uri("/");
    if let Some(s) = session {
        req = req.header(header::COOKIE, format!("sui_id_session={s}"));
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("GET /");
    assert!(resp.status().is_redirection(), "got {}", resp.status());
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

#[tokio::test]
async fn signed_out_lands_on_the_sign_in_page_with_no_destination() {
    let state = test_app();
    complete_setup_and_login(&state).await;
    assert_eq!(root_location(&state, None).await, "/admin/login");
}

#[tokio::test]
async fn a_signed_in_administrator_lands_on_the_console() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    assert_eq!(root_location(&state, Some(&session)).await, "/admin");
}

#[tokio::test]
async fn a_signed_in_ordinary_user_lands_on_their_own_account() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let actor = admin_actor_on_session(admin.id, &admin_session);
    let bob_password = "a-password-strong-enough-1";
    create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        CreateUserSpec {
            username: "bob",
            display_name: Some("Bob"),
            email: None,
            is_admin: false,
        },
        bob_password,
    )
    .await
    .expect("create bob");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=bob&password={bob_password}")))
                .expect("req"),
        )
        .await
        .expect("bob login");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let bob_session = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            v.to_str()
                .ok()?
                .strip_prefix("sui_id_session=")?
                .split(';')
                .next()
                .map(str::to_owned)
        })
        .expect("bob session cookie");

    assert_eq!(
        root_location(&state, Some(&bob_session)).await,
        "/me/security"
    );
}
