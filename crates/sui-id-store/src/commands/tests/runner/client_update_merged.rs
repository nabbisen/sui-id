//! `0.99.0` stage 1 §3.2 — `update_client` runs C02, C03 and C10
//! (`clients_edit_post`'s one caller) inside a single transaction: all
//! three commit together, or none of them do. Each command's own
//! exactly-once and rollback behaviour in isolation is covered by
//! `client_metadata.rs` (C02), `client_update_form.rs` (C03) and
//! `client_app_identity.rs` (C10); this file covers only the property
//! those three cannot, on their own three transactions, express at all:
//! atomicity *across* them.

use super::*;

async fn seed_client(db: &Database) -> ClientId {
    let client = a_client();
    repos::clients::create(db, &client)
        .await
        .expect("create client");
    client.id
}

#[tokio::test]
async fn update_client_commits_all_three_events_together() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let client_id = seed_client(&db).await;
    let before = audit_rows(&db).await;

    crate::commands::update_client(
        &db,
        admin,
        session,
        client_id,
        "renamed".into(),
        vec!["https://rp.test/new".into()],
        "openid profile".into(),
        vec!["https://rp.test/bye".into()],
        crate::models::ConsentPolicy::Always,
        Some("https://home.example".into()),
        Some("https://privacy.example".into()),
        Some("https://tos.example".into()),
        Utc::now(),
    )
    .await
    .expect("update_client");

    assert_eq!(
        audit_rows(&db).await,
        before + 3,
        "C02, C03 and C10 each record their own event"
    );
    let recent = repos::audit::recent(&db, 3).await.expect("audit tail");
    let actions: Vec<&str> = recent.iter().map(|r| r.action.as_str()).collect();
    assert!(
        actions.contains(&"client.update"),
        "C02's event must be among the three: {actions:?}"
    );
    assert!(
        actions.contains(&"client.update_form"),
        "C03's event must be among the three: {actions:?}"
    );
    assert!(
        actions.contains(&"client.app_identity_changed"),
        "C10's event must be among the three: {actions:?}"
    );
    for row in &recent {
        assert!(
            row.note.as_deref().is_some_and(|n| n.contains("step_up=")),
            "every one of the three must carry its own step_up attribute: {row:?}"
        );
    }

    let client = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(client.name, "renamed");
    assert_eq!(client.allowed_scopes, "openid profile");
    assert_eq!(client.homepage_uri.as_deref(), Some("https://home.example"));
}

/// The mutation this guards: running C02, C03 and C10 as three separate
/// transactions again (reverting `0.99.0` stage 1 §3.2) — C02's and
/// C03's writes would then survive C10's injected failure below,
/// instead of rolling back with it.
#[tokio::test]
async fn c10_injected_failure_inside_update_client_rolls_back_c02_and_c03_too() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let client_id = seed_client(&db).await;
    // Seed known starting values distinct from the attempted update, so
    // "unchanged" is unambiguous.
    crate::repos::clients::set_allowed_scopes(&db, client_id, "openid")
        .await
        .expect("seed scopes");
    let original_name = repos::clients::get(&db, client_id)
        .await
        .expect("get client")
        .name;
    let before = audit_rows(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::update_client(
        &db,
        admin,
        session,
        client_id,
        "renamed".into(),
        vec!["https://rp.test/new".into()],
        "openid profile".into(),
        vec!["https://rp.test/bye".into()],
        crate::models::ConsentPolicy::Always,
        Some("https://home.example".into()),
        Some("https://privacy.example".into()),
        Some("https://tos.example".into()),
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(
        audit_rows(&db).await,
        before,
        "no event from any of the three commands survives rollback"
    );
    let client = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(
        client.name, original_name,
        "C02's write (first) must not have survived rollback"
    );
    assert_eq!(
        client.allowed_scopes, "openid",
        "C03's write (second) must not have survived rollback"
    );
    assert_eq!(
        client.homepage_uri, None,
        "C10's own write (third, the injection point) must not have survived either"
    );
}
