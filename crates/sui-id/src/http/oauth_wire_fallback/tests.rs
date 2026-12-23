use super::*;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::routing::post;
use tower::ServiceExt;

/// A stand-in for `oidc::token` etc: rejects on a bad `Content-Type` the
/// same way axum's real `Form` extractor does, succeeds (with a JSON
/// body, so the middleware must leave it alone) otherwise.
async fn echo_form(
    _form: axum::extract::Form<std::collections::HashMap<String, String>>,
) -> Response {
    axum::Json(serde_json::json!({"error": "invalid_grant"})).into_response()
}

fn router() -> Router {
    Router::new()
        .route("/oauth2/token", post(echo_form))
        .layer(axum::middleware::from_fn(middleware))
}

async fn body_string(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

#[tokio::test]
async fn a_bad_content_type_becomes_invalid_request_with_no_store() {
    let resp = router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.as_bytes()),
        Some(b"no-store".as_slice())
    );
    let body = body_string(resp).await;
    assert_eq!(body, r#"{"error":"invalid_request"}"#);
}

#[tokio::test]
async fn a_wrong_method_becomes_invalid_request_too() {
    let resp = router()
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/oauth2/token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_string(resp).await;
    assert_eq!(body, r#"{"error":"invalid_request"}"#);
}

#[tokio::test]
async fn a_well_formed_request_is_left_alone() {
    let resp = router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=authorization_code"))
                .expect("req"),
        )
        .await
        .expect("response");
    // The handler's own well-formed JSON error (a real RFC 6749 refusal,
    // e.g. invalid_grant) must pass through untouched -- never replaced
    // with the generic fallback body.
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert_eq!(body, r#"{"error":"invalid_grant"}"#);
}
