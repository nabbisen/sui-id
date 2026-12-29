use super::*;
use axum::body::Body;
use axum::http::{HeaderValue, Request as HttpRequest};

fn req(method: Method, path: &str, sec_fetch_site: Option<&str>) -> Request {
    let mut builder = HttpRequest::builder().method(method).uri(path);
    if let Some(v) = sec_fetch_site {
        builder = builder.header("sec-fetch-site", HeaderValue::from_str(v).expect("static"));
    }
    builder.body(Body::empty()).expect("valid request")
}

#[test]
fn same_origin_and_none_and_absent_are_not_cross_site() {
    assert!(!is_cross_site(&req(
        Method::POST,
        "/admin/login",
        Some("same-origin")
    )));
    assert!(!is_cross_site(&req(
        Method::POST,
        "/admin/login",
        Some("none")
    )));
    assert!(!is_cross_site(&req(Method::POST, "/admin/login", None)));
}

#[test]
fn cross_site_and_same_site_are_refused() {
    assert!(is_cross_site(&req(
        Method::POST,
        "/admin/login",
        Some("cross-site")
    )));
    assert!(is_cross_site(&req(
        Method::POST,
        "/admin/login",
        Some("same-site")
    )));
}

/// The fault table's own row: "an unknown label is refused". A future
/// value this app has never seen must fail closed, not pass through
/// unrecognized.
#[test]
fn an_unrecognized_label_is_treated_as_cross_site() {
    assert!(is_cross_site(&req(
        Method::POST,
        "/admin/login",
        Some("some-future-value-nobody-has-defined-yet")
    )));
}

#[test]
fn exempt_paths_are_exactly_the_five_oauth2_protocol_routes() {
    assert_eq!(
        EXEMPT_POST_PATHS,
        [
            "/oauth2/token",
            "/oauth2/register",
            "/oauth2/introspect",
            "/oauth2/revoke",
            "/oauth2/userinfo",
        ]
    );
}
