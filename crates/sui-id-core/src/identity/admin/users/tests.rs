use super::*;
use crate::actor::Actor;
use crate::time::system_clock;
use sui_id_shared::ids::SessionId;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::Role;

fn admin_actor_for(user_id: UserId) -> crate::actor::AdminActor {
    Actor::from_session(user_id, Role::Admin, SessionId::new(), true)
        .into_admin()
        .expect("admin actor")
}

/// RFC 155 D2: `create_user`'s subject is always the new row, never the
/// actor, so every success-path call here is checked -- `admin_actor_for`
/// above types the actor as holding a factor, but `class_a_body` re-reads
/// `user_totp` for a real row, which an arbitrary `UserId::new()` never
/// has. A genuine admin row plus a seeded factor, for the two tests that
/// reach the transaction; the refusal tests above never do.
async fn real_admin_actor(db: &Database) -> crate::actor::AdminActor {
    let user_id = UserId::new();
    let now = chrono::Utc::now();
    sui_id_store::repos::users::create(
        db,
        &sui_id_store::models::UserRow {
            email_verified_address: None,
            id: user_id,
            username: format!("admin-{user_id}"),
            display_name: None,
            is_admin: true,
            role: Role::Admin,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
        },
    )
    .await
    .expect("create admin user");
    sui_id_store::repos::user_totp::seed_enabled(db, user_id, b"create-user-fixture-totp", now)
        .await
        .expect("seed a second factor");
    admin_actor_for(user_id)
}

#[tokio::test]
async fn create_user_allocates_fresh_user_id_not_actor_id() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = real_admin_actor(&db).await;
    let actor_id = actor.user_id();

    let created = create_user(
        &db,
        &clock,
        &actor,
        CreateUserSpec {
            username: "created",
            display_name: None,
            email: None,
            is_admin: false,
        },
    )
    .await
    .expect("create user");

    assert_ne!(created.id, actor_id);
    // RFC 115 D4: no password is chosen at creation, so no credential row.
    assert!(matches!(
        sui_id_store::repos::credentials::get(&db, created.id).await,
        Err(sui_id_store::StoreError::NotFound)
    ));
}

async fn user_count(db: &Database) -> i64 {
    db.with_conn(|c| {
        c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(Into::into)
    })
    .await
    .expect("count")
}

/// RFC 097 M5 stage 2 part 4 fix dispatch item 1: `create_user`'s own
/// optional email field must be shaped like one when present, same as
/// `email_change.rs` and `optional_claims.rs` already require at their
/// own write sites.
#[tokio::test]
async fn create_user_refuses_a_crlf_laden_email_and_writes_no_row() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = admin_actor_for(UserId::new());
    let before = user_count(&db).await;

    let err = create_user(
        &db,
        &clock,
        &actor,
        CreateUserSpec {
            username: "created",
            display_name: None,
            email: Some("victim@sui-id.test\r\nBcc:attacker@evil.test"),
            is_admin: false,
        },
    )
    .await
    .expect_err("a CRLF-laden email must be refused");
    assert!(matches!(err, CoreError::InvalidEmailAddress));
    assert_eq!(
        user_count(&db).await,
        before,
        "no row must have been written"
    );
}

#[tokio::test]
async fn create_user_refuses_a_non_mailbox_shaped_email() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = admin_actor_for(UserId::new());
    let before = user_count(&db).await;

    let err = create_user(
        &db,
        &clock,
        &actor,
        CreateUserSpec {
            username: "created",
            display_name: None,
            email: Some("not-an-email-address"),
            is_admin: false,
        },
    )
    .await
    .expect_err("a non-mailbox-shaped email must be refused");
    assert!(matches!(err, CoreError::InvalidEmailAddress));
    assert_eq!(
        user_count(&db).await,
        before,
        "no row must have been written"
    );
}

#[tokio::test]
async fn create_user_accepts_a_clean_email() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = real_admin_actor(&db).await;

    let created = create_user(
        &db,
        &clock,
        &actor,
        CreateUserSpec {
            username: "created",
            display_name: None,
            email: Some("real@sui-id.test"),
            is_admin: false,
        },
    )
    .await
    .expect("a clean email must be accepted");
    let row = sui_id_store::repos::users::get(&db, created.id)
        .await
        .expect("row");
    assert_eq!(row.email.as_deref(), Some("real@sui-id.test"));
}
