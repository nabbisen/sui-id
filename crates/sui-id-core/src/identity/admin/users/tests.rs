use super::*;
use crate::actor::Actor;
use crate::time::system_clock;
use sui_id_shared::ids::SessionId;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::Role;

fn admin_actor_for(user_id: UserId) -> crate::actor::AdminActor {
    Actor::from_session(user_id, Role::Admin, SessionId::new())
        .into_admin()
        .expect("admin actor")
}

#[tokio::test]
async fn create_user_allocates_fresh_user_id_not_actor_id() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor_id = UserId::new();
    let actor = admin_actor_for(actor_id);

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
    let actor = admin_actor_for(UserId::new());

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
