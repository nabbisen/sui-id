//! Retired usernames (RFC 150 R2, migration `0059`). A name freed by a
//! rename (U40) is retired, not freed outright: it stays reserved until
//! an administrator releases it (U41), so a federated or directory
//! first sign-in never receives a name someone else used to hold. See
//! [`crate::repos::users::username_state_within_tx`] for the combined
//! free/held/retired decision this table is one half of.

use crate::errors::StoreResult;
use chrono::{DateTime, Utc};
use crate::sql::{OptionalExtension, params};
use sui_id_shared::ids::UserId;

pub struct RetiredUsernameRow {
    pub username: String,
    pub last_holder_id: UserId,
    pub retired_at: DateTime<Utc>,
}

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<RetiredUsernameRow> {
    Ok(RetiredUsernameRow {
        username: row.get(0)?,
        last_holder_id: row.get::<_, String>(1)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
        })?,
        retired_at: row.get(2)?,
    })
}

pub fn find_within_tx(
    conn: &crate::sql::Connection,
    username: &str,
) -> StoreResult<Option<RetiredUsernameRow>> {
    Ok(conn
        .query_row(
            "SELECT username, last_holder_id, retired_at FROM retired_usernames \
             WHERE username = ?1",
            [username],
            map,
        )
        .optional()?)
}

/// U40's own retirement of the name it renamed away from.
pub fn insert_within_tx(
    conn: &crate::sql::Connection,
    username: &str,
    last_holder_id: UserId,
    retired_at: DateTime<Utc>,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO retired_usernames (username, last_holder_id, retired_at) \
         VALUES (?1, ?2, ?3)",
        params![username, last_holder_id.to_string(), retired_at],
    )?;
    Ok(())
}

/// U40 taking back one's own retired name, or U41 releasing one.
pub fn remove_within_tx(conn: &crate::sql::Connection, username: &str) -> StoreResult<()> {
    conn.execute(
        "DELETE FROM retired_usernames WHERE username = ?1",
        [username],
    )?;
    Ok(())
}

/// Every retired-by-rename name, for the Retired-names page's first
/// source (its second is `users::list_deleted`).
pub async fn list(db: &crate::Database) -> StoreResult<Vec<RetiredUsernameRow>> {
    db.with_read(|conn| {
        let mut stmt = conn.prepare(
            "SELECT username, last_holder_id, retired_at FROM retired_usernames \
             ORDER BY retired_at DESC",
        )?;
        let rows: Result<Vec<_>, _> = stmt.query_map([], map)?.collect();
        Ok(rows?)
    })
    .await
}
