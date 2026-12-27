//! RFC 108 C10, stage 1 check fix round F3 and F4.
//!
//! F3: "An address the same-site check refuses counts as no page asked
//! for" (RFC 108 §3, C10) -- `//evil.example/x` is refused by
//! `same_site_return_path` the same way a backslash-bearing query is
//! (`r108_c5_next_redirect`'s own territory), so a sign-in bound for it
//! must behave exactly as an empty `next` does: land an ordinary user
//! on their own account, and show the sign-in page's generic words,
//! never the administrators' ones.
//!
//! F4: "Asking for an admin page is still refused for an ordinary
//! user... The refusal links to signing in to their own account" --
//! the `login_no_admin_access` refusal page, specifically, carries a
//! link to `/admin/login?next=/me/security`, and following it signs in
//! to the account's own page rather than retrying the admin one.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use sui_id_core::admin::CreateUserSpec;
use tower::ServiceExt;

async fn seed_bob(state: &sui_id::AppState) -> (&'static str, String) {
    let admin_session = complete_setup_and_login(state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let actor = admin_actor_on_session(admin.id, &admin_session);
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
        BOB_PASSWORD,
    )
    .await
    .expect("create bob");
    ("bob", admin_session)
}

const BOB_PASSWORD: &str = "a-password-strong-enough-1";

struct LoginResp {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

async fn post_login(state: &sui_id::AppState, username: &str, next: &str) -> LoginResp {
    post_login_with_password(state, username, BOB_PASSWORD, next).await
}

async fn post_login_with_password(
    state: &sui_id::AppState,
    username: &str,
    password: &str,
    next: &str,
) -> LoginResp {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={}&next={}",
                    urlencode(password),
                    urlencode(next)
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    LoginResp {
        status,
        location,
        body,
    }
}

async fn get_login_page(state: &sui_id::AppState, uri: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET login page");
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

/// What a reader actually reads: the page's own `<h1>` heading and any
/// intro paragraph after it, up to (not including) the form -- which
/// carries an invisible, request-specific hidden field (the echoed
/// `next=`) that must not defeat a straight `assert_eq!` of the title
/// and body wording. Searches only the document body, not the inline
/// stylesheet in `<head>` -- which, for this very page, mentions the
/// literal text `<h1>` in one of its own comments.
fn lede(body: &str) -> String {
    let body_start = body.find("<body").expect("body");
    let rest = &body[body_start..];
    let i = rest.find("<h1>").expect("h1 heading");
    let end = rest[i..].find("<form").map(|e| i + e).unwrap_or(rest.len());
    rest[i..end].to_owned()
}

#[tokio::test]
async fn f3_a_same_site_refused_next_signs_in_an_ordinary_user_to_their_own_account() {
    let state = test_app();
    let (username, _) = seed_bob(&state).await;

    let r = post_login(&state, username, "//evil.example/x").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "must sign in, not refuse");
    assert_eq!(
        r.location.as_deref(),
        Some("/me/security"),
        "an off-site next is no destination -- lands on the account's own page"
    );
}

#[tokio::test]
async fn f3_the_sign_in_page_reads_the_same_for_a_refused_next_as_for_no_next() {
    let state = test_app();
    complete_setup_and_login(&state).await;

    let plain = get_login_page(&state, "/admin/login").await;
    let off_site = get_login_page(&state, "/admin/login?next=%2F%2Fevil.example%2Fx").await;
    assert_eq!(
        lede(&plain),
        lede(&off_site),
        "a same-site-refused next must read exactly as no next does"
    );
    assert!(
        !lede(&off_site).contains(sui_id_i18n::Locale::default().strings().login_body_admin),
        "must never show the administrators' words for a refused next"
    );
}

#[tokio::test]
async fn f4_the_admin_refusal_links_to_signing_in_for_the_account_s_own_page() {
    let state = test_app();
    let (username, _) = seed_bob(&state).await;

    let r = post_login(&state, username, "/admin").await;
    assert_eq!(r.status, StatusCode::OK, "the refusal page itself");
    let t = sui_id_i18n::Locale::default().strings();
    assert!(
        r.body.contains(t.login_no_admin_access),
        "expected the refusal's own flash text"
    );
    assert!(
        r.body.contains("/admin/login?next=%2Fme%2Fsecurity")
            && r.body.contains(t.login_own_account_link),
        "expected a link to sign in for the account's own page: {}",
        r.body
    );

    // Follow the link, then actually sign in through it.
    let followed = get_login_page(&state, "/admin/login?next=%2Fme%2Fsecurity").await;
    assert!(followed.contains("name=\"next\" value=\"/me/security\""));
    let signed_in = post_login(&state, username, "/me/security").await;
    assert_eq!(signed_in.status, StatusCode::SEE_OTHER);
    assert_eq!(signed_in.location.as_deref(), Some("/me/security"));
}

/// Like [`lede`], but with the transient `<div role="alert">...</div>`
/// flash a wrong password adds -- and the Leptos marker its own
/// conditional leaves on a plain `GET` instead -- removed from both,
/// so a wrong password's banner cannot be mistaken for a difference
/// in the page's actual words.
fn lede_without_alert(body: &str) -> String {
    let w = lede(body);
    let w = match w.split_once("<div role=\"alert\"") {
        None => w,
        Some((before, rest)) => format!(
            "{before}{}",
            rest.split_once("</div>").expect("alert div closes").1
        ),
    };
    w.replace("<!>", "")
}

/// RFC 108 closure, R12: the sign-in page's words are the same before
/// and after a wrong password -- for no destination, for the
/// account's own page, for an admin page, and for an app -- except
/// for the error itself.
#[tokio::test]
async fn the_same_words_before_and_after_a_wrong_password() {
    let state = test_app();
    let (username, admin_session) = seed_bob(&state).await;
    refresh_step_up(&state, &admin_session).await;
    let (client_id, _) = create_client(&state, &admin_session).await;
    let app = format!("/oauth2/authorize?client_id={client_id}");

    let mut bad = vec![];
    for next in ["", "/me/security", "/admin", app.as_str()] {
        let before =
            get_login_page(&state, &format!("/admin/login?next={}", urlencode(next))).await;
        let after = post_login_with_password(&state, username, "wrong-wrong-wrong", next).await;
        let (a, b) = (lede_without_alert(&before), lede_without_alert(&after.body));
        if a != b {
            bad.push(format!(
                "next={next}\n  before: {a}\n  after {}: {b}",
                after.status
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
