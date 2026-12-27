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
    location_at(state, session, "/").await
}

/// Like [`root_location`], at any URI -- used to check that opening
/// the sign-in page itself, while already signed in, lands on the
/// same home `/` does (RFC 108 C10, R10).
async fn location_at(state: &AppState, session: Option<&str>, uri: &str) -> String {
    let mut req = Request::builder().method(Method::GET).uri(uri);
    if let Some(s) = session {
        req = req.header(header::COOKIE, format!("sui_id_session={s}"));
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("GET");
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

/// A direct password sign-in, for an account with no second factor
/// yet -- returns the new session cookie and the sign-in response's
/// own `Location` -- the login handler's landing, computed once and
/// returned directly, not only `/` or `/admin/login`'s own, separate
/// landing logic, which a later request would exercise instead.
async fn password_login(state: &AppState, username: &str, password: &str) -> (String, String) {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={password}"
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "{username}: direct sign-in"
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .expect("login redirect location")
        .to_str()
        .expect("ascii location")
        .to_owned();
    let session = resp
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
        .expect("session cookie");
    (session, location)
}

/// RFC 108 closure, R10: an auditor landing by password -- not only
/// through a second-factor completion, which `r108_c10_endings.rs`
/// already covers -- lands on the console, by `/admin/login` and by
/// `/` alike.
#[tokio::test]
async fn an_auditor_by_password_lands_on_the_console_both_ways() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let actor = admin_actor_on_session(admin.id, &admin_session);
    const PW: &str = "a-password-strong-enough-r10-a";
    let row = create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        CreateUserSpec {
            username: "r10-aud",
            display_name: Some("r10-aud"),
            email: None,
            is_admin: true,
        },
        PW,
    )
    .await
    .expect("create auditor");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'auditor' WHERE id = ?1",
                [row.id.to_string()],
            )?)
        })
        .await
        .expect("demote to auditor");

    let (session, login_location) = password_login(&state, "r10-aud", PW).await;
    assert_eq!(
        login_location, "/admin",
        "the sign-in response's own redirect"
    );
    assert_eq!(location_at(&state, Some(&session), "/").await, "/admin");
    assert_eq!(
        location_at(&state, Some(&session), "/admin/login").await,
        "/admin"
    );
}

/// RFC 108 closure, R10: an ordinary user who opens the sign-in page
/// itself while already signed in lands on their own home, the same
/// `/` does -- not shown the form again.
#[tokio::test]
async fn an_ordinary_user_opening_the_login_page_while_signed_in_lands_on_their_account() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let actor = admin_actor_on_session(admin.id, &admin_session);
    const PW: &str = "a-password-strong-enough-r10-u";
    create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        CreateUserSpec {
            username: "r10-user",
            display_name: Some("r10-user"),
            email: None,
            is_admin: false,
        },
        PW,
    )
    .await
    .expect("create user");

    let (session, login_location) = password_login(&state, "r10-user", PW).await;
    assert_eq!(
        login_location, "/me/security",
        "the sign-in response's own redirect"
    );
    assert_eq!(
        location_at(&state, Some(&session), "/admin/login").await,
        "/me/security"
    );
}

/// RFC 108 closure, R10: a directory (federated-username-source)
/// account, with no local admin rights, lands on its own account
/// page by password -- the same as a local ordinary user.
#[tokio::test]
async fn a_directory_account_by_password_lands_on_its_own_account() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    const PW: &str = "a-password-strong-enough-r10-d";
    let mut users = std::collections::HashMap::new();
    users.insert(
        "r10-dir".to_owned(),
        (PW.to_owned(), "r10-dir-stable-id".to_owned(), None, None),
    );
    state.user_sources = vec![std::sync::Arc::new(
        sui_id_store::user_source::InMemoryUserSource {
            slug: "corp".into(),
            users,
        },
    )];

    let (session, login_location) = password_login(&state, "r10-dir", PW).await;
    assert_eq!(
        login_location, "/me/security",
        "the sign-in response's own redirect"
    );
    assert_eq!(
        location_at(&state, Some(&session), "/").await,
        "/me/security"
    );
}
