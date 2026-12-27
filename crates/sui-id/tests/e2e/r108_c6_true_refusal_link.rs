//! RFC 108 closure, R6: the 403 page's "Back home" link, followed to
//! its end, must land on a page that actually opens for its reader --
//! not back onto a page that refuses them again. The page itself
//! always points at `/`, for every reader (`error.rs`); what makes
//! this hold is that `/`'s own root-landing logic (RFC 108 C10) sends
//! each role to a home it can actually read.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_core::admin::CreateUserSpec;
use tower::ServiceExt;

async fn seed(state: &AppState, admin_session: &str, username: &'static str, auditor: bool) {
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let actor = admin_actor_on_session(admin.id, admin_session);
    let row = create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        CreateUserSpec {
            username,
            display_name: Some(username),
            email: None,
            is_admin: auditor,
        },
        PASSWORD,
    )
    .await
    .expect("create account");
    if auditor {
        let id = row.id;
        state
            .db
            .with_conn(move |c| {
                Ok(c.execute(
                    "UPDATE users SET role = 'auditor' WHERE id = ?1",
                    [id.to_string()],
                )?)
            })
            .await
            .expect("demote to auditor");
    }
}

async fn sign_in(state: &AppState, username: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={PASSWORD}"
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "{username}: expected a direct sign-in"
    );
    extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie")
}

async fn get(state: &AppState, uri: &str, session: &str) -> (StatusCode, Option<String>, String) {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET");
    let status = resp.status();
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    (status, loc, body)
}

/// `href="..." class="button secondary"` on the 403 page -- the one
/// link that page has.
fn back_home_href(body: &str) -> String {
    let i = body
        .find("class=\"button secondary\"")
        .expect("back-home link");
    let a = body[..i].rfind("<a").expect("<a before the class");
    let tag = &body[a..a + body[a..].find('>').unwrap()];
    let k = " href=\"";
    let s = tag.find(k).expect("href") + k.len();
    tag[s..s + tag[s..].find('"').unwrap()].to_owned()
}

#[tokio::test]
async fn the_403_pages_link_opens_for_an_ordinary_user_and_for_an_auditor() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    seed(&state, &admin_session, "r6-user", false).await;
    seed(&state, &admin_session, "r6-aud", true).await;

    for (username, forbidden_uri) in [("r6-user", "/admin/users"), ("r6-aud", "/admin/users/new")] {
        let session = sign_in(&state, username).await;
        if username == "r6-aud" {
            enroll_mfa_for(&state, &session).await;
        }
        let (status, _, body) = get(&state, forbidden_uri, &session).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{username}: {forbidden_uri}");

        let mut to = back_home_href(&body);
        let mut final_status = status;
        for _ in 0..5 {
            let (s, loc, _) = get(&state, &to, &session).await;
            final_status = s;
            if s.is_redirection() {
                to = loc.unwrap_or_default();
                continue;
            }
            break;
        }
        assert_eq!(
            final_status,
            StatusCode::OK,
            "{username}: the 403 page's own link must end at a page that opens for them, ending at {to}"
        );
    }
}
