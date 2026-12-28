//! RFC 104 stage 1, fix round 1, item 9, evidence 8: the *deleted* mark
//! is missing on the audit log, the user detail page and the dashboard.
//! The fault was first seen in a running server, "because nothing there
//! was deleted" in any existing test -- these three tests plant exactly
//! that: a second account signs in (so it is named as an actor on the
//! pages that keep full history), is then deleted (so it is also named
//! as a target everywhere), and each page is checked for the English
//! `status_deleted` word next to its name (`sui_id_lang=en`, since the
//! default locale is Japanese).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

/// Create "bob", sign bob in (an `auth.login.success` row naming bob as
/// actor), then have the admin delete bob (a `user.delete` row naming
/// bob as target) -- returns the admin session cookie value.
async fn setup_signed_in_then_deleted_account(state: &sui_id::AppState) -> String {
    let admin_session = complete_setup_and_login(state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, "alice")
        .await
        .expect("alice")
        .id;
    let admin_actor = admin_actor_on_session(admin_id, &admin_session);
    let clock = sui_id_core::time::system_clock();

    create_user_with_password(
        &state.db,
        &clock,
        &admin_actor,
        sui_id_core::admin::CreateUserSpec {
            username: "bob",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "bobs-password-12345",
    )
    .await
    .expect("create bob");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=bob&password=bobs-password-12345"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "bob's own sign-in must succeed"
    );

    let bob_id = sui_id_store::repos::users::find_by_username(&state.db, "bob")
        .await
        .expect("bob")
        .id;
    sui_id_core::admin::delete_user(&state.db, &clock, &admin_actor, bob_id, None)
        .await
        .expect("delete bob");

    admin_session
}

#[tokio::test]
async fn the_audit_log_marks_a_deleted_actor_and_a_deleted_target() {
    let state = test_app();
    let admin_session = setup_signed_in_then_deleted_account(&state).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/audit")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("audit page");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // bob is both the actor and the target of his own `auth.login.
    // success` row (2 marks), and the target of `user.delete` and
    // `user.create` (1 mark each) -- 4 marks in all.
    assert_eq!(
        body.matches("bob (Deleted)").count(),
        4,
        "bob must be marked Deleted as an actor and as a target: {body}"
    );
}

#[tokio::test]
async fn the_admins_own_detail_page_marks_a_deleted_target() {
    let state = test_app();
    let admin_session = setup_signed_in_then_deleted_account(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, "alice")
        .await
        .expect("alice")
        .id;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{admin_id}"))
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("user detail page");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // Alice's own recent-audit list (actor or target = alice) includes
    // `user.delete` and `user.create`, both naming bob as the target.
    assert_eq!(
        body.matches("bob (Deleted)").count(),
        2,
        "the user.delete and user.create rows' target (bob) must carry the Deleted mark: {body}"
    );
}

#[tokio::test]
async fn the_dashboard_marks_a_deleted_target() {
    let state = test_app();
    let admin_session = setup_signed_in_then_deleted_account(&state).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("dashboard page");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // The important-events card's two most recent rows are `user.delete`
    // and `user.create`, both naming bob as the target.
    assert_eq!(
        body.matches("bob (Deleted)").count(),
        2,
        "the dashboard's recent-events card must carry the Deleted mark on bob's target: {body}"
    );
}
