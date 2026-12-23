//! RFC 108 C5: an unauthenticated `GET` to a session-gated route is
//! redirected to `/admin/login`, carrying the original request back as
//! `?next=` -- but only when `same_site_return_path` accepts it.
//! `error_locale::middleware` is the one site that builds this `next=`;
//! this is its own isolation test, not a round trip through login (that
//! is `sign_in_return_path`'s and `r120_routes`'s own territory).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, header};
use sui_id::build_router;
use tower::ServiceExt;

#[tokio::test]
async fn an_unauthenticated_get_carries_its_own_path_and_query_as_next() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/sessions")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("unauthenticated GET");
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert_eq!(location, "/admin/login?next=%2Fme%2Fsecurity%2Fsessions");
}

/// RFC 108 R5: an address the existing same-site check refuses is never
/// carried -- here, the request's own query string holds a backslash,
/// which `same_site_return_path` rejects on its own terms. The redirect
/// still happens; it just carries no `next=` at all.
#[tokio::test]
async fn a_path_and_query_the_same_site_check_refuses_is_not_carried() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/sessions?x=\\y")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("unauthenticated GET with a refused query");
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert_eq!(
        location, "/admin/login",
        "a same-site-refused path+query must not be carried as next="
    );
}
