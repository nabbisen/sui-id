#![allow(clippy::expect_used, clippy::unwrap_used)]
use super::*;
use crate::crypto::MasterKey;
use crate::models::{ClientRow, ConsentPolicy, UserRow};
use chrono::Utc;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

async fn seed_client(db: &Database, name: &str) -> ClientId {
    let id = ClientId::new();
    let now = Utc::now();
    crate::repos::clients::create(
        db,
        &ClientRow {
            id,
            name: name.to_owned(),
            confidential: false,
            secret_hash: None,
            redirect_uris: vec!["https://example.com/cb".into()],
            allowed_scopes: "openid".into(),
            post_logout_redirect_uris: vec![],
            is_disabled: false,
            is_deleted: false,
            consent_policy: ConsentPolicy::default(),
            registered_via: crate::models::RegistrationSource::Admin,
            logo_uri: None,
            homepage_uri: None,
            privacy_policy_uri: None,
            tos_uri: None,
            token_endpoint_auth_method: None,
            grant_types: None,
            response_types: None,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("seed client");
    id
}

async fn seed_user(db: &Database, username: &str) -> UserId {
    let id = UserId::new();
    crate::repos::users::create(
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
            role: crate::models::Role::User,
            is_disabled: false,
            is_deleted: false,
            last_login_at: None,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            failed_login_count: 0,
            locked_until: None,
            source: crate::models::UserSource::Local,
            external_stable_id: None,
        },
    )
    .await
    .expect("seed user");
    id
}

fn row(action: &str, target: &str, note: Option<&str>) -> AuditLogRow {
    AuditLogRow {
        at: Utc::now(),
        actor: None,
        action: action.into(),
        target: Some(target.into()),
        result: "ok".into(),
        note: note.map(str::to_owned),
    }
}

/// Evidence 8: a deleted account's name must come back marked `deleted`.
#[tokio::test]
async fn account_target_resolves_to_its_username_and_deleted_flag() {
    let db = fresh_db();
    let alice = seed_user(&db, "alice").await;
    let rows = vec![row("user.disable", &alice.to_string(), None)];
    let names = resolve_target_names(&db, &rows).await.expect("resolve");
    let n = names.get(&alice.to_string()).expect("alice resolved");
    assert_eq!(n.name, "alice");
    assert!(!n.deleted);

    crate::repos::users::soft_delete(&db, alice)
        .await
        .expect("delete");
    let names = resolve_target_names(&db, &rows).await.expect("resolve");
    let n = names.get(&alice.to_string()).expect("alice still resolved");
    assert_eq!(n.name, "alice");
    assert!(n.deleted, "soft-deleted account must be marked deleted");
}

/// Evidence 5: `auth.login.failure`'s two writers share a target shape
/// (a string the account table's `id` column can parse), but only the
/// matched-account writer's note carries `count=` — telling a real
/// wrong-password attempt against a known account apart from a refusal
/// before any credential check (unknown/disabled/deleted/locked), whose
/// target is the *typed* text, not that account's own identity. Here
/// both rows are given the exact same target string — a real account's
/// id — to isolate the one thing that must decide the outcome: the
/// note's shape, not whether the target happens to parse.
#[tokio::test]
async fn matched_account_login_failure_resolves_but_typed_text_login_failure_does_not() {
    let db = fresh_db();
    let mallory = seed_user(&db, "mallory").await;
    let matched = row("auth.login.failure", &mallory.to_string(), Some("count=2"));
    let typed = row("auth.login.failure", &mallory.to_string(), Some("unknown"));

    let names = resolve_target_names(&db, &[matched])
        .await
        .expect("resolve");
    assert_eq!(
        names.get(&mallory.to_string()).map(|n| n.name.as_str()),
        Some("mallory"),
        "the matched-account writer's row must resolve"
    );

    let names = resolve_target_names(&db, &[typed]).await.expect("resolve");
    assert!(
        !names.contains_key(&mallory.to_string()),
        "the typed-text writer's row must not be resolved as an account, \
         even when the typed text happens to parse as a real account's id"
    );
}

/// A target kind with no name to look up (here: none at all) is left
/// out of the map entirely, not given a placeholder.
#[tokio::test]
async fn a_target_kind_with_no_name_is_left_out_of_the_map() {
    let db = fresh_db();
    let rows = vec![row("settings.default_language.changed", "ignored", None)];
    let names = resolve_target_names(&db, &rows).await.expect("resolve");
    assert!(names.is_empty());
}

/// An unresolvable name (closed live-or-retired list test already covers
/// this, but here specifically through the resolver) is skipped, not
/// treated as an error.
#[tokio::test]
async fn an_unregistered_action_name_is_skipped_without_error() {
    let db = fresh_db();
    let rows = vec![row("not.a.real.event", "some-target", None)];
    let names = resolve_target_names(&db, &rows).await.expect("resolve");
    assert!(names.is_empty());
}

/// A `TargetKind::App` event resolves the same way `Account` does, via
/// `clients::list` rather than a per-id query (clients are few enough
/// to list once and filter in memory).
#[tokio::test]
async fn app_target_resolves_to_its_name() {
    let db = fresh_db();
    let client = seed_client(&db, "Example App").await;
    let rows = vec![row("client.rotate_secret", &client.to_string(), None)];
    let names = resolve_target_names(&db, &rows).await.expect("resolve");
    assert_eq!(
        names.get(&client.to_string()).map(|n| n.name.as_str()),
        Some("Example App")
    );
}
