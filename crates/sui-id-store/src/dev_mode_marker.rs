//! RFC 097 stage 3 fix 1: `sui-id dev --db PATH` must delete only what
//! `dev` itself made. A mark in `sui_meta`, written right after every
//! file this crate creates for `dev` and checked before any later
//! `dev` run reuses the same path.
//!
//! The mark is read through a real SQLite connection, never the raw
//! bytes: after a killed server the main file can be a bare 4096
//! bytes with the actual data still sitting in its `-wal` sibling,
//! which only SQLite's own reader merges back in
//! ([`crate::migrations::open_preview_connection`] already exists for
//! exactly this).

use crate::db::Database;
use crate::errors::StoreResult;
use std::path::Path;

const MARK_KEY: &str = "dev_mode_marker";
const MARK_VALUE: &str = "1";

/// Stamp `db`'s `sui_meta` with the mark. Called once, right after
/// `Database::open` on a freshly (re)created file, before anything is
/// seeded.
pub async fn mark_dev_mode_made(db: &Database) -> StoreResult<()> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO sui_meta(key, value) VALUES (?1, ?2)",
            crate::sql::params![MARK_KEY, MARK_VALUE],
        )?;
        Ok(())
    })
    .await
}

/// Whether `path` already carries the mark, asked through a fresh,
/// read-only connection that never waits on another process's lock
/// and never changes the file. `false` for anything short of an exact
/// match: no such file, not a database, no `sui_meta` table, no row,
/// or a different value -- the refusal this backs treats all of those
/// alike (left alone, not explained row by row).
pub fn path_has_dev_mode_mark(path: &Path) -> bool {
    let Ok(conn) = crate::migrations::open_preview_connection(path) else {
        return false;
    };
    conn.query_row(
        "SELECT value FROM sui_meta WHERE key = ?1",
        crate::sql::params![MARK_KEY],
        |row| row.get::<_, String>(0),
    )
    .map(|v| v == MARK_VALUE)
    .unwrap_or(false)
}
