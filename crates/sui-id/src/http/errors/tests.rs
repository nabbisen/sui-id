use super::*;

fn location(resp: &Response) -> Option<&str> {
    resp.headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
}

/// RFC 155 D2/R2, H1 (the architect's H1-HTTP check, 2026-12-16, §1 M2):
/// deterministic coverage of `html_error_response`'s redirect, so this no
/// longer depends on reaching it through a real admin session (which the
/// door, once built, will answer first).
#[test]
fn console_factor_required_html_redirects_to_me_security_overview() {
    let resp = HttpError::html(CoreError::Store(
        sui_id_store::StoreError::ConsoleFactorRequired,
    ))
    .into_response();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), Some("/me/security/overview"));
}

/// M1: the same error, over JSON representation (the OIDC and
/// registration handlers' shape), must be `Forbidden` (403) -- never the
/// generic `Store(_) => Internal` (500) a refused administrator would
/// otherwise be answered, and logged, as.
#[test]
fn console_factor_required_json_is_forbidden_not_internal() {
    let resp = HttpError::api(CoreError::Store(
        sui_id_store::StoreError::ConsoleFactorRequired,
    ))
    .into_response();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// `ConsoleRoleRequired` has no redirect special-case (RFC 155's dispatch
/// names one only for the factor-less condition) -- both representations
/// go through `api_code()`'s own carve-out and land on 403, the same
/// response a user-role account gets at the console door today.
#[test]
fn console_role_required_is_forbidden_html_and_json() {
    let html = HttpError::html(CoreError::Store(
        sui_id_store::StoreError::ConsoleRoleRequired,
    ))
    .into_response();
    assert_eq!(html.status(), StatusCode::FORBIDDEN);
    assert_eq!(location(&html), None, "no redirect for this variant");

    let json = HttpError::api(CoreError::Store(
        sui_id_store::StoreError::ConsoleRoleRequired,
    ))
    .into_response();
    assert_eq!(json.status(), StatusCode::FORBIDDEN);
}

/// RFC 042 §2 (P1, the authorize-locale check, 2026-12-19), dispatch §3
/// item 4: an HTML error page the handler gave no language to is marked
/// for the response edge to resolve and render again.
#[test]
fn html_error_with_no_lang_is_marked_for_localization() {
    let resp = HttpError::html(CoreError::NotFound).into_response();
    assert!(
        resp.extensions().get::<ErrorPageToLocalize>().is_some(),
        "an HTML error page with no `.with_lang` must carry the mark"
    );
}

/// Item 4, second half: a handler that already resolved a language is not
/// marked -- it is not rendered twice.
#[test]
fn html_error_with_lang_is_not_marked_for_localization() {
    let resp = HttpError::html(CoreError::NotFound)
        .with_lang(sui_id_i18n::Locale::En)
        .into_response();
    assert!(
        resp.extensions().get::<ErrorPageToLocalize>().is_none(),
        "a handler that already resolved a language must not be re-rendered"
    );
}

/// Item 5: JSON and OAuth-wire errors are never marked -- only the HTML
/// representation renders a page at all.
#[test]
fn json_and_oauth_errors_are_never_marked_for_localization() {
    let json = HttpError::api(CoreError::NotFound).into_response();
    assert!(json.extensions().get::<ErrorPageToLocalize>().is_none());

    let oauth = HttpError::oauth(CoreError::Unauthenticated).into_response();
    assert!(oauth.extensions().get::<ErrorPageToLocalize>().is_none());
}
