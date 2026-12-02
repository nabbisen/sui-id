//! RFC 150 R1 — admin edit of a user's display name and preferred
//! language (U38, U39). Store-level happy-path, LDAP-refusal, and
//! rollback coverage lives in `sui-id-store`'s own
//! `commands::tests::runner::user_admin` (`u38_*`, `u39_*`); these
//! tests cover what only the HTTP layer can prove: that the combined
//! form runs a changed field's command and skips an unchanged one,
//! that a directory user's form never offers the display-name field
//! and a forged POST is still refused, and that an auditor gets no
//! form and a direct POST is rejected.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

use super::common::*;
use super::r115_stage2::production_sources;

async fn audit_row_count(state: &sui_id::AppState) -> i64 {
    state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?))
        .await
        .expect("count")
}

async fn make_target(
    state: &sui_id::AppState,
    admin_id: sui_id_shared::ids::UserId,
) -> sui_id_shared::ids::UserId {
    create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username: "r150-r1-target",
            display_name: Some("Ann"),
            email: None,
            is_admin: false,
        },
        "target-very-strong-password",
    )
    .await
    .expect("create target")
    .id
}

async fn set_source_ldap(state: &sui_id::AppState, id: sui_id_shared::ids::UserId) {
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET source = 'ldap' WHERE id = ?1",
                [id.to_string()],
            )?)
        })
        .await
        .expect("set source=ldap");
}

async fn demote_to_auditor(state: &sui_id::AppState, id: sui_id_shared::ids::UserId) {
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

async fn post_identity(
    state: &sui_id::AppState,
    session: &str,
    csrf: &str,
    target: sui_id_shared::ids::UserId,
    display_name: Option<&str>,
    language: Option<&str>,
) -> axum::response::Response {
    let mut fields = vec![format!("_csrf={csrf}")];
    if let Some(d) = display_name {
        fields.push(format!("display_name={}", utf8_encode(d)));
    }
    fields.push(format!("language={}", utf8_encode(language.unwrap_or(""))));
    let body = fields.join("&");
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{target}/identity"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("resp")
}

/// Changing the display name only must run exactly one command (U38):
/// the audit tail grows by exactly one row, and the language the
/// request also carries, unchanged, never fires U39.
/// Mutation: always run both commands regardless of what changed.
#[tokio::test]
async fn display_name_only_change_writes_exactly_one_audit_row() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    let csrf = fetch_csrf(&state, &session).await;
    let before = audit_row_count(&state).await;

    let resp = post_identity(&state, &session, &csrf, target, Some("Annie"), None).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "expected a redirect");

    let row = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("get");
    assert_eq!(row.display_name, Some("Annie".into()));
    assert_eq!(row.preferred_lang, None, "language was never touched");
    assert_eq!(
        audit_row_count(&state).await,
        before + 1,
        "exactly one command ran"
    );
}

/// Submitting the form with neither field changed must run neither
/// command: no audit row at all.
/// Mutation: always run both commands regardless of what changed.
#[tokio::test]
async fn unchanged_submission_writes_no_audit_row() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    let csrf = fetch_csrf(&state, &session).await;
    let before = audit_row_count(&state).await;

    let resp = post_identity(&state, &session, &csrf, target, Some("Ann"), None).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(audit_row_count(&state).await, before, "nothing changed");
}

/// RFC 150 §1a: a directory user's form never offers the display-name
/// field (the GET page renders the read-only note instead); a forged
/// POST that still carries one is refused before either command runs.
/// Mutation: let the handler accept it.
#[tokio::test]
async fn ldap_user_detail_page_offers_no_display_name_field() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    set_source_ldap(&state, target).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        !html.contains(r#"name="display_name""#),
        "a directory user's form must not offer the field"
    );
}

/// A forged POST against a directory user's target, carrying a changed
/// `display_name`, is refused before any command runs.
/// Mutation: let the handler accept it.
#[tokio::test]
async fn ldap_user_forged_display_name_post_is_refused() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    set_source_ldap(&state, target).await;
    let csrf = fetch_csrf(&state, &session).await;
    let before = audit_row_count(&state).await;

    let resp = post_identity(&state, &session, &csrf, target, Some("Hijacked"), None).await;
    assert!(
        resp.status().is_client_error(),
        "expected a refusal, got {}",
        resp.status()
    );

    let row = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("get");
    assert_eq!(row.display_name, Some("Ann".into()), "nothing was written");
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
}

/// RFC 071: an auditor's `can_write=false` page offers no identity-edit
/// form, and a direct POST is rejected -- `CurrentAdmin` is admin-only
/// and runs before the handler body.
/// Mutation: drop the admin check.
#[tokio::test]
async fn auditor_sees_no_identity_form_and_a_post_is_refused() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    let csrf = fetch_csrf(&state, &session).await;
    demote_to_auditor(&state, admin_id).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        !html.contains(r#"name="display_name""#),
        "an auditor must not see the identity-edit form"
    );
    assert!(
        html.contains("Ann"),
        "an auditor must still see the display name value"
    );

    let before = audit_row_count(&state).await;
    let resp = post_identity(&state, &session, &csrf, target, Some("Hijacked"), None).await;
    assert!(
        resp.status().is_client_error(),
        "expected a refusal, got {}",
        resp.status()
    );
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
}

/// RFC 150 §3: no production path outside `commands.rs` (U09's own
/// self-service email-verification completion aside -- out of scope
/// here, R1 adds no email path at all) calls `users::update_email`.
/// A new call site is the architect's decision, not an edit to this
/// count. Mutation target is the scan itself: a call added anywhere
/// in production sources must raise the count above zero.
#[test]
fn no_production_call_to_update_email() {
    // Every occurrence of `update_email(` except the definition itself
    // (`...fn update_email(`) is a call.
    let mut found: Vec<(String, usize)> = Vec::new();
    for (rel, text) in production_sources() {
        let n = text
            .match_indices("update_email(")
            .filter(|(i, _)| !text[..*i].ends_with("fn "))
            .count();
        if n > 0 {
            found.push((rel, n));
        }
    }
    assert!(
        found.is_empty(),
        "users::update_email has a production caller RFC 150 §3 does not expect: {found:?}"
    );
}
