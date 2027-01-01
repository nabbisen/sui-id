//! Credential storage. The password hash is opaque (Argon2id PHC format) and
//! is therefore stored as TEXT, not encrypted again.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::CredentialRow;
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::UserId;

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<CredentialRow> {
    Ok(CredentialRow {
        user_id: row.get::<_, String>(0)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        password_hash: row.get(1)?,
        updated_at: row.get::<_, DateTime<Utc>>(2)?,
    })
}

pub async fn upsert(db: &Database, cred: &CredentialRow) -> StoreResult<()> {
    let cred = cred.clone();
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT INTO credentials(user_id, password_hash, updated_at) \
             VALUES(?1, ?2, ?3) \
             ON CONFLICT(user_id) DO UPDATE SET \
                 password_hash = excluded.password_hash, \
                 updated_at = excluded.updated_at",
            params![
                cred.user_id.to_string(),
                cred.password_hash,
                cred.updated_at,
            ],
        )?;
        Ok(())
    })
    .await
}

/// Same as [`upsert`] but runs inside a caller-owned transaction.
pub fn upsert_within_tx(tx: &crate::sql::Transaction<'_>, cred: &CredentialRow) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO credentials(user_id, password_hash, updated_at) \
         VALUES(?1, ?2, ?3) \
         ON CONFLICT(user_id) DO UPDATE SET \
             password_hash = excluded.password_hash, \
             updated_at = excluded.updated_at",
        params![
            cred.user_id.to_string(),
            cred.password_hash,
            cred.updated_at,
        ],
    )?;
    Ok(())
}

pub async fn get(db: &Database, user_id: UserId) -> StoreResult<CredentialRow> {
    db.with_read(move |conn| {
        conn.prepare(
            "SELECT user_id, password_hash, updated_at FROM credentials WHERE user_id = ?1",
        )?
        .query_row([user_id.to_string()], map)
        .map_err(|e| match e {
            crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })
    })
    .await
}
