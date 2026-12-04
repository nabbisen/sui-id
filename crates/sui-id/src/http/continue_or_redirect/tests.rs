use super::*;
use axum::body::to_bytes;

async fn body_text(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// RFC 153 §4 item 2: `/oauth2/...` gives the page. Mutation ("always
/// 303"): make `leads_to_another_origin` return `false`
/// unconditionally -- this fails.
#[tokio::test]
async fn an_oauth2_destination_gives_the_page() {
    let resp = continue_or_redirect(
        "/oauth2/authorize?client_id=abc",
        Some("Example App"),
        Locale::En,
    );
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert_eq!(
        resp.headers().get(&REFRESH).unwrap(),
        "0;url=/oauth2/authorize?client_id=abc"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body = body_text(resp).await;
    assert!(body.contains("Continuing to Example App"), "{body}");
}

/// A client's own redirect_uri -- always absolute, never starting
/// with `/` -- also gives the page (E5/E6/E6b's own destination
/// shape).
#[tokio::test]
async fn an_absolute_url_destination_gives_the_page() {
    let resp = continue_or_redirect(
        "https://client.example/callback?code=abc",
        Some("Example App"),
        Locale::En,
    );
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert_eq!(
        resp.headers().get(&REFRESH).unwrap(),
        "0;url=https://client.example/callback?code=abc"
    );
}

/// RFC 153 §4 item 2: `/admin` and `/me/security` keep the 303.
/// Mutation ("always the page"): make `leads_to_another_origin`
/// return `true` unconditionally -- this fails.
#[tokio::test]
async fn a_console_destination_keeps_the_303() {
    for dest in ["/admin", "/me/security/overview"] {
        let resp = continue_or_redirect(dest, None, Locale::En);
        assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER, "{dest}");
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .map(|v| v.to_str().unwrap()),
            Some(dest),
            "{dest}"
        );
    }
}

/// No registered client named: the unnamed heading, never the raw
/// destination text standing in for a name.
#[tokio::test]
async fn no_client_name_gives_the_unnamed_heading() {
    let resp = continue_or_redirect("/oauth2/authorize?client_id=unknown-xyz", None, Locale::En);
    let body = body_text(resp).await;
    assert!(body.contains("Continuing to the application"), "{body}");
    assert!(
        !body.contains("Continuing to unknown-xyz"),
        "an unnamed destination must not borrow its own query text as a name: {body}"
    );
}

/// RFC 153 D4: a destination that cannot be a header value (a stray
/// control byte) answers with the existing HTML error page, not a
/// panic and not the bare 500 `Redirect::into_response` would give.
#[tokio::test]
async fn an_unheaderable_destination_gives_the_html_error_page_not_a_panic() {
    let resp = continue_or_redirect(
        "/oauth2/authorize?x=\r\nbad",
        Some("Example App"),
        Locale::En,
    );
    assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_text(resp).await;
    assert!(
        body.contains("<html"),
        "must be the HTML error page: {body}"
    );
}
