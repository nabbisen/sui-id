//! RFC 108 C8: a request axum's own router or extractors refuse before
//! any sui-id handler runs -- an unmatched path (404), a wrong method on
//! a matched one (405), or a body an extractor rejects (415, 422) --
//! used to answer in axum's own plain-text default, in none of sui-id's
//! wire formats. Everywhere but the three OAuth protocol endpoints, it
//! is now sui-id's own localized HTML error page
//! ([`crate::error_locale`]'s own fallback); at those three, it is the
//! RFC 6749 §5.2 JSON shape ([`crate::oauth_wire_fallback`]).
//!
//! **Mutation** (closure condition): comment out the `!already_handled
//! && matches!(...)` branch in `error_locale::middleware` and
//! `an_unmatched_path_gets_sui_ids_own_404_page` fails -- the body no
//! longer contains the page's own title text, because axum's default
//! empty 404 body comes back untouched.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

#[tokio::test]
async fn an_unmatched_path_gets_sui_ids_own_404_page() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/this/route/does/not/exist")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/html")),
        "expected an HTML page, got {:?}",
        resp.headers().get(header::CONTENT_TYPE)
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        body.contains(
            sui_id_i18n::Locale::default()
                .strings()
                .error_not_found_title
        ),
        "expected sui-id's own not-found page, got: {body}"
    );
}

#[tokio::test]
async fn a_wrong_method_on_a_real_admin_route_gets_sui_ids_own_405_page() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/admin/users")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/html")),
        "expected an HTML page, got {:?}",
        resp.headers().get(header::CONTENT_TYPE)
    );
}

/// Stage 1 check fix round F2: `/oauth2/authorize` is not one of the
/// three OAuth *wire* endpoints -- it is a page, so a request it cannot
/// read must answer as a page too, not with the query-deserializer's
/// own plain-text library message. `error_locale::middleware`'s
/// fallback now covers 400, not only 404/405/415/422.
#[tokio::test]
async fn a_malformed_authorize_link_gets_sui_ids_own_400_page() {
    let state = test_app();
    for uri in [
        "/oauth2/authorize",
        "/oauth2/authorize?client_id=a&client_id=b",
    ] {
        let resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/html")),
            "{uri}: expected an HTML page, got {:?}",
            resp.headers().get(header::CONTENT_TYPE)
        );
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        assert!(
            !body.contains("deserialize"),
            "{uri}: the query-deserializer's own text leaked through: {body}"
        );
    }
}

/// The three protocol endpoints are carved out of the generic HTML
/// fallback above: a malformed request to any of them answers in the
/// RFC 6749 wire format instead, never HTML.
#[tokio::test]
async fn a_malformed_request_to_each_oauth_wire_endpoint_is_json_not_html() {
    let state = test_app();
    for path in ["/oauth2/token", "/oauth2/revoke", "/oauth2/introspect"] {
        let resp = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .expect("req"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .map(|v| v.as_bytes()),
            Some(b"no-store".as_slice()),
            "{path}"
        );
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        assert_eq!(body, r#"{"error":"invalid_request"}"#, "{path}");
    }
}

/// RFC 108 closure, R8: the test above covers a wrong content type.
/// Each endpoint's own required field -- `grant_type`, `token`, `token`
/// -- answers the same way when it is missing entirely, and when it is
/// repeated (a form can carry a name twice; the handler must not just
/// take whichever value a particular deserializer happens to keep).
#[tokio::test]
async fn a_missing_or_repeated_field_to_each_oauth_wire_endpoint_is_json_not_html() {
    let state = test_app();
    for (path, field) in [
        ("/oauth2/token", "grant_type"),
        ("/oauth2/revoke", "token"),
        ("/oauth2/introspect", "token"),
    ] {
        for body in ["x=1".to_owned(), format!("{field}=a&{field}=b")] {
            let resp = build_router(state.clone())
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(body.clone()))
                        .expect("req"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path} [{body}]");
            let got = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
            assert_eq!(got, r#"{"error":"invalid_request"}"#, "{path} [{body}]");
        }
    }
}
