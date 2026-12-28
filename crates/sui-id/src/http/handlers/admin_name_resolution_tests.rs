//! RFC 104 fix round 1, items 2 and 3: `resolved_target_name` and
//! `resolved_actor_name` are the one place a page decides whether a
//! row's resolved id turns into a name at all -- not just whether a
//! batched lookup happens to have an entry for that text.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::admin::{resolved_actor_name, resolved_target_name};
use sui_id_shared::ids::UserId;
use sui_id_store::crypto::MasterKey;
use sui_id_store::db::Database;
use sui_id_store::models::{AuditLogRow, UserRow};
use sui_id_store::repos::audit_target_names::resolve_target_names;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

async fn seed_user(db: &Database, username: &str) -> UserId {
    let id = UserId::new();
    sui_id_store::repos::users::create(
        db,
        &UserRow {
            id,
            username: username.to_owned(),
            display_name: None,
            email: None,
            email_normalized: None,
            email_verified_at: None,
            email_verified_address: None,
            preferred_lang: None,
            is_admin: false,
            role: sui_id_store::models::Role::User,
            is_disabled: false,
            is_deleted: false,
            last_login_at: None,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            failed_login_count: 0,
            locked_until: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
        },
    )
    .await
    .expect("seed user");
    id
}

fn row(
    actor: Option<UserId>,
    action: &str,
    target: Option<&str>,
    note: Option<&str>,
) -> AuditLogRow {
    AuditLogRow {
        at: chrono::Utc::now(),
        actor,
        action: action.into(),
        target: target.map(str::to_owned),
        result: "ok".into(),
        note: note.map(str::to_owned),
    }
}

/// Evidence 5: a genuine (matched-account) row and a typed-text row for
/// `auth.login.failure` share the exact same target text -- the real
/// account's id, typed into the username field by someone else. Both
/// are on the same page, in the same `resolve_target_names` call (the
/// shape that matters: the bug was in sharing the one map across
/// rows, not in the map's own contents). The genuine row's own
/// per-row decision must show the name; the typed row's must not --
/// even though both share one map entry.
#[tokio::test]
async fn a_typed_text_row_never_borrows_the_name_a_genuine_row_on_the_same_page_resolved() {
    let db = fresh_db();
    let mallory = seed_user(&db, "mallory").await;
    let genuine = row(
        None,
        "auth.login.failure",
        Some(&mallory.to_string()),
        Some("count=2"),
    );
    let typed = row(
        None,
        "auth.login.failure",
        Some(&mallory.to_string()),
        Some("unknown"),
    );
    let names = resolve_target_names(&db, &[genuine.clone(), typed.clone()])
        .await
        .expect("resolve");

    let genuine_name = resolved_target_name(
        &names,
        &genuine.action,
        genuine.target.as_deref(),
        genuine.note.as_deref(),
        "deleted",
    );
    assert_eq!(genuine_name.as_deref(), Some("mallory"));

    let typed_name = resolved_target_name(
        &names,
        &typed.action,
        typed.target.as_deref(),
        typed.note.as_deref(),
        "deleted",
    );
    assert_eq!(
        typed_name, None,
        "a typed-text row must show no name, even when a genuine row on \
         the same page resolved the identical target text: {typed_name:?}"
    );
}

/// Item 3: the actor is named the same way the target is -- an actor
/// is always a real account id, never ambiguous, so it is always
/// offered to the lookup when present. The deleted-account case of
/// the lookup itself (`TargetName.deleted`) is
/// `audit_target_names::tests::account_target_resolves_to_its_username_and_deleted_flag`'s
/// job; this only checks that `resolved_actor_name` *formats* a
/// `deleted` entry the same way `resolved_target_name` does.
#[tokio::test]
async fn an_actor_is_named_and_marked_deleted_like_a_target() {
    let db = fresh_db();
    let admin = seed_user(&db, "admin").await;
    let r = row(
        Some(admin),
        "user.disable",
        Some("00000000-0000-0000-0000-000000000000"),
        None,
    );
    let names = resolve_target_names(&db, std::slice::from_ref(&r))
        .await
        .expect("resolve");
    let name = resolved_actor_name(&names, r.actor, "deleted");
    assert_eq!(name.as_deref(), Some("admin"));

    let mut deleted_names = std::collections::HashMap::new();
    deleted_names.insert(
        admin.to_string(),
        sui_id_store::repos::audit_target_names::TargetName {
            name: "admin".into(),
            deleted: true,
        },
    );
    let name = resolved_actor_name(&deleted_names, Some(admin), "deleted");
    assert_eq!(name.as_deref(), Some("admin (deleted)"));
}

/// An absent actor (a system-triggered row, e.g. a lockout) names no
/// one -- not a placeholder, not an error.
#[tokio::test]
async fn no_actor_names_no_one() {
    let db = fresh_db();
    let names = resolve_target_names(&db, &[]).await.expect("resolve");
    assert_eq!(resolved_actor_name(&names, None, "deleted"), None);
}
