//! RFC 104 stage 1, fix round 1, item 9, D1/D5/D6: the audit log
//! rendering a row without a label, without a name, or without a note.
//! Each gap is legitimate (an actor-less system event, a note-less
//! event, an action outside the live-and-retired lists) and must
//! render as nothing in that slot -- not a panic, and not a literal
//! "None"/"null" string.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use sui_id_store::models::AuditLogRow;
use sui_id_store::repos::audit;
use tower::ServiceExt;

#[tokio::test]
async fn a_row_without_a_label_a_name_or_a_note_still_renders() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // No label: an action in neither the live nor the retired list.
    // No name: no actor, and a target that is never nameable at that
    // shape (`TargetKind::None`, via no registered meaning at all).
    // No note: `note` is `None`.
    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: None,
            action: "ghost.event".into(),
            target: None,
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a row with no label, no name and no note");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/audit")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("audit page");
    assert_eq!(resp.status(), StatusCode::OK, "the page must not fail");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        body.contains("ghost.event"),
        "the row's own code must still appear: {body}"
    );
    let row = body
        .split("<tr>")
        .find(|row| row.contains("ghost.event"))
        .expect("the planted row");
    assert!(
        !row.contains("None") && !row.contains("null"),
        "a missing label, name or note must render as nothing, not a literal None/null: {row}"
    );
}
