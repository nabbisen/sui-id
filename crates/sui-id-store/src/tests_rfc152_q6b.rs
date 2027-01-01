#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! RFC 152 D2 (Q6b): migration `0057`'s backfill, test 11.

use crate::migrations;
use crate::sql::Connection;

fn open_raw_at(path: &std::path::Path, version: i32) -> Connection {
    let mut conn = Connection::open(path).expect("open file-backed db");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, version).expect("run_up_to");
    conn
}

fn exec(conn: &Connection, sql: &str) {
    conn.execute_batch(sql)
        .unwrap_or_else(|e| panic!("seed sql failed: {e}\n{sql}"));
}

fn authenticated_by_of(conn: &Connection, session_id: &str) -> Option<String> {
    conn.query_row(
        "SELECT authenticated_by FROM sessions WHERE id = ?1",
        [session_id],
        |r| r.get(0),
    )
    .expect("session row")
}

/// Test 11: a `["fed"]` session becomes `provider_unreported`; a
/// password (`["pwd"]`) session becomes `credential`; a
/// `["fed","totp"]` session (a federated sign-in finished with a local
/// second factor) also becomes `credential` — the backfill reads only
/// whether `fed` is the *only* factor, not whether it is present at
/// all.
#[tokio::test]
async fn migration_0057_backfills_authenticated_by_from_auth_methods() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rfc152-q6b-backfill.sqlite");
    let conn = open_raw_at(&path, 56);

    let user = uuid::Uuid::new_v4().to_string();
    let fed_only = uuid::Uuid::new_v4().to_string();
    let pwd_only = uuid::Uuid::new_v4().to_string();
    let fed_and_totp = uuid::Uuid::new_v4().to_string();
    exec(
        &conn,
        &format!(
            "INSERT INTO users(id, username, display_name, is_admin, is_disabled, is_deleted, \
                 created_at, updated_at, user_uuid, role) \
             VALUES('{user}', 'alice', 'Alice', 0, 0, 0, datetime('now'), datetime('now'), \
                 '{user}', 'user');

             INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, \
                 auth_methods, last_step_up_at, last_used_at, authenticated_at) \
             VALUES('{fed_only}', '{user}', datetime('now', '+1 hour'), datetime('now'), NULL, \
                 '[\"fed\"]', NULL, NULL, datetime('now'));
             INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, \
                 auth_methods, last_step_up_at, last_used_at, authenticated_at) \
             VALUES('{pwd_only}', '{user}', datetime('now', '+1 hour'), datetime('now'), NULL, \
                 '[\"pwd\"]', NULL, NULL, datetime('now'));
             INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, \
                 auth_methods, last_step_up_at, last_used_at, authenticated_at) \
             VALUES('{fed_and_totp}', '{user}', datetime('now', '+1 hour'), datetime('now'), NULL, \
                 '[\"fed\",\"totp\"]', NULL, NULL, datetime('now'));"
        ),
    );
    drop(conn);

    let mut conn = Connection::open(&path).expect("reopen raw");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, 57).expect("run_up_to 57");

    assert_eq!(
        authenticated_by_of(&conn, &fed_only),
        Some("provider_unreported".to_owned()),
        "a federated-only session never had a credential checked"
    );
    assert_eq!(
        authenticated_by_of(&conn, &pwd_only),
        Some("credential".to_owned())
    );
    assert_eq!(
        authenticated_by_of(&conn, &fed_and_totp),
        Some("credential".to_owned()),
        "a local second factor was checked, even though fed is also present"
    );
}

/// Test 11's own last claim: a session row read with `authenticated_by`
/// missing (unreachable in practice after the backfill above, but a
/// defensive proof of the read-side guard, the same shape Q6a's own
/// `authenticated_at` guard has) is `StoreError::Integrity`, never a
/// silent default.
#[tokio::test]
async fn a_session_read_with_authenticated_by_cleared_is_integrity_error() {
    let db = crate::Database::open_in_memory(crate::crypto::MasterKey::generate()).expect("db");
    let user = uuid::Uuid::new_v4().to_string();
    let session = uuid::Uuid::new_v4().to_string();
    let session_for_seed = session.clone();
    db.with_conn(move |conn| {
        let session = session_for_seed;
        conn.execute_batch(&format!(
            "INSERT INTO users(id, username, display_name, is_admin, is_disabled, is_deleted, \
                 created_at, updated_at, user_uuid, role) \
             VALUES('{user}', 'alice', 'Alice', 0, 0, 0, datetime('now'), datetime('now'), \
                 '{user}', 'user');
             INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, \
                 auth_methods, last_step_up_at, last_used_at, authenticated_at, authenticated_by) \
             VALUES('{session}', '{user}', datetime('now', '+1 hour'), datetime('now'), NULL, \
                 '[]', NULL, NULL, datetime('now'), NULL);"
        ))?;
        Ok(())
    })
    .await
    .expect("seed");

    let id: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    let result = crate::repos::sessions::get(&db, id).await;
    assert!(
        result.is_err(),
        "a missing authenticated_by must not silently default: {result:?}"
    );
}
