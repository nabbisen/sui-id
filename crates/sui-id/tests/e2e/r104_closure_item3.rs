//! RFC 104 closure check (2026-12-31), item 3 -- tests the closure check
//! found missing: rows (b), (c), (d), (e), (g). Row (a) is
//! `registry::tests::every_registered_events_outcome_and_target_match_the_accepted_table`;
//! row (f) is in `hibp.rs`.

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use sui_id_store::models::AuditLogRow;
use sui_id_store::repos::{audit, users};
use tower::ServiceExt;

use super::common::*;

async fn get_page(state: &sui_id::AppState, session: &str, uri: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .unwrap_or_else(|_| panic!("{uri}"));
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

/// Item 3b: an old row, written as `0.101.0` wrote it -- `auth.lockout`
/// with `result = "ok"`, pre-D3's spelling. D3 says every `AlwaysRefused`
/// event reads Refused regardless of what its own row says. The audit
/// log, the user detail page and the dashboard card all render this
/// row through the same `audit_row_view` (RFC 104 item 2's refactor), so
/// one planted fault there is caught by all three checks here. Faults:
/// replacing the outcome badge's computation with the raw `e.result` (or
/// `r.result`) turns every one of the three checks below red.
#[tokio::test]
async fn an_old_auth_lockout_row_with_ok_reads_refused_everywhere() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");

    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: None,
            action: "auth.lockout".into(),
            target: Some(admin.id.to_string()),
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a pre-0.102.0 lockout row");

    let t = sui_id_i18n::Locale::En.strings();

    let audit_body = get_page(&state, &session, "/admin/audit").await;
    let audit_row = audit_body
        .split("<tr>")
        .find(|r| r.contains("auth.lockout"))
        .expect("the planted row on the audit log");
    assert!(
        audit_row.contains(t.outcome_refused),
        "audit log must show Refused: {audit_row}"
    );
    assert!(
        !audit_row.contains(t.outcome_done),
        "audit log must not show Done: {audit_row}"
    );

    let user_body = get_page(&state, &session, &format!("/admin/users/{}", admin.id)).await;
    let user_row = user_body
        .split("<tr>")
        .find(|r| r.contains("auth.lockout"))
        .expect("the planted row on the user detail page");
    assert!(
        user_row.contains(t.outcome_refused),
        "user detail page must show Refused: {user_row}"
    );
    assert!(
        !user_row.contains(t.outcome_done),
        "user detail page must not show Done: {user_row}"
    );

    let dash_body = get_page(&state, &session, "/admin").await;
    let dash_row = dash_body
        .split("<tr>")
        .find(|r| r.contains("auth.lockout"))
        .expect("the planted row on the dashboard card");
    assert!(
        dash_row.contains(t.outcome_refused),
        "dashboard must show Refused: {dash_row}"
    );
    assert!(
        !dash_row.contains(t.outcome_done),
        "dashboard must not show Done: {dash_row}"
    );
}

/// Item 3c: the copied value is exactly `time|actor|action|target` --
/// compares the whole `data-copy` attribute, not a substring of it.
/// Fault: in `audit_row_view`'s `row_id`, the label in place of
/// `e.action`.
#[tokio::test]
async fn the_copied_value_is_exactly_time_actor_action_target() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");

    let at = chrono::DateTime::parse_from_rfc3339("2026-03-04T05:06:07Z")
        .expect("fixed timestamp")
        .with_timezone(&chrono::Utc);
    let target = sui_id_shared::ids::ClientId::new().to_string();
    audit::append(
        &state.db,
        &AuditLogRow {
            at,
            actor: Some(admin.id),
            action: "client.create".into(),
            target: Some(target.clone()),
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a row with a known row id");

    let body = get_page(&state, &session, "/admin/audit").await;
    let row = body
        .split("<tr>")
        .find(|r| r.contains(&target))
        .expect("the planted row");

    let expected = format!(
        "{}|{}|client.create|{}",
        at.format("%Y-%m-%dT%H:%M:%SZ"),
        admin.id,
        target
    );
    let marker = format!("data-copy=\"{expected}\"");
    assert!(
        row.contains(&marker),
        "data-copy must be exactly {expected:?}: {row}"
    );
}

/// Item 3d: the action's code and the actor's identifier are visible in
/// their own cells, not only inside the copy button's `data-copy`
/// attribute. Faults: delete the `<span>` rendering `e.action`; delete
/// the one rendering `actor_str`.
#[tokio::test]
async fn the_code_and_actor_are_visible_outside_the_copied_value() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");
    let target = sui_id_shared::ids::ClientId::new().to_string();

    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: Some(admin.id),
            action: "client.create".into(),
            target: Some(target.clone()),
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a row");

    let body = get_page(&state, &session, "/admin/audit").await;
    let row = body
        .split("<tr>")
        .find(|r| r.contains(&target))
        .expect("the planted row");

    // Strip the copy button's `data-copy="..."` attribute before
    // looking, so a row that only carries the id in that hidden
    // attribute does not pass this check.
    let without_copy_attr = match row.find("data-copy=\"") {
        Some(start) => {
            let after = &row[start + "data-copy=\"".len()..];
            let end = after
                .find('"')
                .map(|i| start + "data-copy=\"".len() + i + 1);
            match end {
                Some(end) => format!("{}{}", &row[..start], &row[end..]),
                None => row.to_string(),
            }
        }
        None => row.to_string(),
    };

    assert!(
        without_copy_attr.contains("<span class=\"code\">client.create</span>"),
        "the action's code must be visible outside the copied value: {without_copy_attr}"
    );
    let actor_marker = format!("cell-id-inline\">{}<", admin.id);
    assert!(
        without_copy_attr.contains(&actor_marker),
        "the actor's identifier must be visible outside the copied value: {without_copy_attr}"
    );
}

/// Item 3e: the user detail page shows the note. Fault: in
/// `admin/users.rs`, `note: None` instead of `note: r.note`.
#[tokio::test]
async fn the_user_detail_page_shows_the_note() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");

    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: Some(admin.id),
            action: "user.disable".into(),
            target: None,
            result: "ok".into(),
            note: Some("item3e_note_marker".into()),
        },
    )
    .await
    .expect("seed a row with a note");

    let body = get_page(&state, &session, &format!("/admin/users/{}", admin.id)).await;
    assert!(
        body.contains("item3e_note_marker"),
        "the user detail page must show the note: {body}"
    );
}

/// Item 3g: the CSV export holds what was recorded -- the event's code,
/// not its label, and the literal `ok` the old row from item 3b was
/// written with, not a translated/displayed word. Faults: in
/// `csv_line`, the label in place of `e.action`; the displayed word in
/// place of `e.result`.
#[tokio::test]
async fn the_csv_holds_the_recorded_code_and_result_not_the_displayed_words() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find admin");

    audit::append(
        &state.db,
        &AuditLogRow {
            at: chrono::Utc::now(),
            actor: None,
            action: "auth.lockout".into(),
            target: Some(admin.id.to_string()),
            result: "ok".into(),
            note: None,
        },
    )
    .await
    .expect("seed a pre-0.102.0 lockout row");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/audit.csv")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("csv");
    assert_eq!(resp.status(), StatusCode::OK);
    let csv = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();

    let line = csv
        .lines()
        .find(|l| l.contains("auth.lockout"))
        .expect("the planted row's CSV line");
    let fields: Vec<&str> = line.split(',').map(|f| f.trim_matches('"')).collect();
    assert_eq!(
        fields[2], "auth.lockout",
        "the raw code, not its label: {line}"
    );
    assert_eq!(
        fields[4], "ok",
        "the raw recorded result, not Refused: {line}"
    );
}
