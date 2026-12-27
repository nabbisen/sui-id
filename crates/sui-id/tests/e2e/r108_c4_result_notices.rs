//! RFC 108 closure, R4: `/me/security/overview` renders a result
//! notice for its one recognised `?msg=` value, and nothing for an
//! unrecognised one. `r108_not_saved_notice.rs` covers the sign-in
//! page's own `?msg=` set (a different route); `me_security.rs`'s own
//! tests cover the sessions page's `?msg=session_revoked` family, not
//! the overview page this file covers.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

async fn overview(state: &AppState, session: &str, query: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/me/security/overview{query}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("overview");
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

#[tokio::test]
async fn an_unknown_msg_shows_nothing_but_the_recognised_one_shows_its_notice() {
    let state = test_app();
    let s = complete_setup_and_login(&state).await;
    let t = sui_id_i18n::Locale::default()
        .strings()
        .me_overview_password_changed_notice;

    assert!(
        overview(&state, &s, "?msg=password_changed")
            .await
            .contains(t),
        "the recognised value shows its notice"
    );
    assert!(
        !overview(&state, &s, "?msg=zzz").await.contains(t),
        "an unknown value must show nothing"
    );
    assert!(
        !overview(&state, &s, "").await.contains(t),
        "no msg at all must show nothing"
    );
}
