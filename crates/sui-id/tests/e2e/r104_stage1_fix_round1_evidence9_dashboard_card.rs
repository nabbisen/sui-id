//! RFC 104 stage 1, fix round 1, item 9, evidence 9: the dashboard's
//! important-events card rendering without a target, and `auth.mfa.
//! lockout` left out of the card's own prefix list. Both were "first
//! seen to take effect in a running server" because no test plants a
//! targetless important event, or an `auth.mfa.lockout` one, and then
//! actually reads the rendered dashboard page.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_store::models::AuditLogRow;
use sui_id_store::repos::audit;
use tower::ServiceExt;

async fn get(state: &AppState, uri: &str, session: &str) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET")
}

async fn body_of(resp: axum::response::Response) -> String {
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

#[tokio::test]
async fn the_card_renders_a_targetless_important_event_without_breaking() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // `admin.master_key.rotated` is one of `DASHBOARD_IMPORTANT_PREFIXES`
    // and `registry::meaning_of` gives it `TargetKind::None` -- a row
    // the card must show with an empty Target cell, not a panic or a
    // literal "None"/"null" leaking onto the page.
    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: None,
            action: "admin.master_key.rotated".into(),
            target: None,
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a targetless important event");

    let resp = get(&state, "/admin", &session).await;
    assert_eq!(resp.status(), StatusCode::OK, "the dashboard must not fail");
    let body = body_of(resp).await;
    assert!(
        body.contains("admin.master_key.rotated"),
        "the targetless event must still be on the card: {body}"
    );
    assert!(
        !body.contains("None") && !body.contains("null"),
        "a missing target must render as nothing, not a literal None/null: {body}"
    );
}

#[tokio::test]
async fn auth_mfa_lockout_is_on_the_important_events_card() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: None,
            action: "auth.mfa.lockout".into(),
            target: Some("someone".into()),
            result: "denied".into(),
            note: None,
        },
    )
    .await
    .expect("seed an auth.mfa.lockout row");

    let resp = get(&state, "/admin", &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_of(resp).await;
    assert!(
        body.contains("auth.mfa.lockout"),
        "auth.mfa.lockout must appear on the dashboard's important-events card: {body}"
    );
}

/// RFC 104 fix round 2, item 2: the mirror of the two tests above. An
/// important event with both a label and a nameable actor must show
/// each of them, in its own row, on the dashboard's card -- not just
/// "does not break" or "the bare code appears".
#[tokio::test]
async fn the_card_shows_the_label_and_the_actor_of_an_important_event() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");

    // `admin.master_key.rotated` is one of `DASHBOARD_IMPORTANT_PREFIXES`
    // and has a registered label; the admin is a nameable actor.
    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: Some(admin.id),
            action: "admin.master_key.rotated".into(),
            target: None,
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed an important event with an actor");

    let resp = get(&state, "/admin", &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_of(resp).await;
    let row = body
        .split("<tr>")
        .find(|row| row.contains("admin.master_key.rotated"))
        .expect("the planted row");

    let t = sui_id_i18n::Locale::En.strings();
    let label = t
        .audit_event_label("admin.master_key.rotated")
        .expect("admin.master_key.rotated has a label");
    assert!(
        row.contains(label),
        "the row's own label must appear: {row}"
    );
    assert!(
        row.contains(USERNAME),
        "the actor's name must appear: {row}"
    );
}
