#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! RFC 152 D5 (Q7): migration `0058` drops `signing_keys.is_active` and
//! `signing_keys.rotated_at`, and the partial unique index that
//! enforced "at most one active key" — a schema-comparison test like
//! Q6a's own migration test (`tests_rfc152_q6a`'s test 10).

use crate::migrations;
use crate::sql::Connection;

fn open_raw_at(path: &std::path::Path, version: i32) -> Connection {
    let mut conn = Connection::open(path).expect("open file-backed db");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, version).expect("run_up_to");
    conn
}

struct ColumnInfo {
    name: String,
    ty: String,
    notnull: i64,
    default: Option<String>,
    pk: i64,
}

fn table_info(conn: &Connection, table: &str) -> Vec<ColumnInfo> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("prepare table_info");
    stmt.query_map([], |r| {
        Ok(ColumnInfo {
            name: r.get(1)?,
            ty: r.get(2)?,
            notnull: r.get(3)?,
            default: r.get(4)?,
            pk: r.get(5)?,
        })
    })
    .expect("query table_info")
    .collect::<crate::sql::Result<Vec<_>>>()
    .expect("collect table_info")
}

fn index_list(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA index_list({table})"))
        .expect("prepare index_list");
    stmt.query_map([], |r| r.get::<_, String>(1))
        .expect("query index_list")
        .collect::<crate::sql::Result<Vec<_>>>()
        .expect("collect index_list")
}

#[tokio::test]
async fn signing_keys_schema_after_0058_drops_is_active_and_rotated_at_only() {
    let dir = tempfile::tempdir().expect("tempdir");

    let before_path = dir.path().join("before.sqlite");
    let before = open_raw_at(&before_path, 57);
    let before_columns = table_info(&before, "signing_keys");
    let before_indices = index_list(&before, "signing_keys");
    drop(before);

    let after_path = dir.path().join("after.sqlite");
    let mut after = open_raw_at(&after_path, 57);
    migrations::run_up_to(&mut after, 58).expect("migrate to 58");
    let after_columns = table_info(&after, "signing_keys");
    let after_indices = index_list(&after, "signing_keys");

    let before_names: Vec<&str> = before_columns.iter().map(|c| c.name.as_str()).collect();
    let after_names: Vec<&str> = after_columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        before_names,
        vec![
            "id",
            "algorithm",
            "private_key_enc",
            "public_key",
            "is_active",
            "created_at",
            "rotated_at"
        ],
        "sanity: schema 57's own column order"
    );
    assert_eq!(
        after_names,
        vec![
            "id",
            "algorithm",
            "private_key_enc",
            "public_key",
            "created_at"
        ],
        "0058 must drop exactly is_active and rotated_at, nothing else, in the same order"
    );

    // Every remaining column is otherwise unchanged.
    for name in [
        "id",
        "algorithm",
        "private_key_enc",
        "public_key",
        "created_at",
    ] {
        let b = before_columns
            .iter()
            .find(|c| c.name == name)
            .expect("before has it");
        let a = after_columns
            .iter()
            .find(|c| c.name == name)
            .expect("after has it");
        assert_eq!(b.ty, a.ty, "{name}: type must be unchanged");
        assert_eq!(b.notnull, a.notnull, "{name}: notnull must be unchanged");
        assert_eq!(b.default, a.default, "{name}: default must be unchanged");
        assert_eq!(b.pk, a.pk, "{name}: primary-key-ness must be unchanged");
    }

    assert!(
        before_indices.contains(&"idx_signing_keys_single_active".to_string()),
        "sanity: schema 57 still has the partial unique index: {before_indices:?}"
    );
    assert!(
        !after_indices.contains(&"idx_signing_keys_single_active".to_string()),
        "0058 must drop the partial unique index: {after_indices:?}"
    );
}
