//! `client_registration_token` repository — initial access tokens for
//! RFC 7591 dynamic client registration (RFC 008, P4/P5).
//!
//! Tokens are stored hashed (SHA-256 hex).  Each token has a `max_uses`
//! cap (0 = unlimited) and an optional `expires_at` TTL.  `used_count` is
//! incremented atomically when a registration succeeds.  Tokens are
//! revoked by the operator via the admin panel or CLI.
//!
//! The constant-time comparison happens at the call site (the handler),
//! not here — this repo only does CRUD and consumption tracking.

use crate::{Database, StoreResult, errors::StoreError};
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::RegistrationTokenId;

#[derive(Debug, Clone)]
pub struct RegistrationTokenRow {
    pub id: RegistrationTokenId,
    /// SHA-256 hex of the raw bearer token.
    pub token_hash: String,
    /// 0 = unlimited.
    pub max_uses: i64,
    pub used_count: i64,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<RegistrationTokenRow> {
    Ok(RegistrationTokenRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        token_hash: row.get(1)?,
        max_uses: row.get(2)?,
        used_count: row.get(3)?,
        expires_at: row.get(4)?,
        revoked_at: row.get(5)?,
        note: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

const SELECT: &str = "SELECT id, token_hash, max_uses, used_count, expires_at, revoked_at, \
     note, created_at, updated_at FROM client_registration_token";

/// Insert a new token. RFC 094 C14: fixture-seeding callers across the
/// e2e suite are many; kept, unchanged, for them (grepped before this
/// round's commit, the same check stage 2 ran for its own dead-wrapper
/// removals). The sealed path is the new `create_within_tx`.
pub async fn create(db: &Database, row: &RegistrationTokenRow) -> StoreResult<()> {
    let row = row.clone();
    db.with_conn(move |conn| create_within_tx(conn, &row)).await
}

/// The same insert as [`create`], run inside a caller-supplied
/// transaction. `commands::issue_registration_token` (C14) is the only
/// sealed caller.
pub fn create_within_tx(
    conn: &crate::sql::Connection,
    row: &RegistrationTokenRow,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO client_registration_token \
         (id, token_hash, max_uses, used_count, expires_at, revoked_at, \
          note, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            row.id.to_string(),
            row.token_hash.clone(),
            row.max_uses,
            row.used_count,
            row.expires_at,
            row.revoked_at,
            row.note.clone(),
            row.created_at,
            row.updated_at,
        ],
    )?;
    Ok(())
}

/// Fetch all tokens ordered by creation date, newest first.
pub async fn list(db: &Database) -> StoreResult<Vec<RegistrationTokenRow>> {
    db.with_read(|conn| {
        let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY created_at DESC"))?;
        let rows = stmt.query_map([], map)?;
        rows.collect::<crate::sql::Result<Vec<_>>>()
            .map_err(StoreError::from)
    })
    .await
}

/// Fetch a single token by id.
pub async fn get(db: &Database, id: RegistrationTokenId) -> StoreResult<RegistrationTokenRow> {
    let id_str = id.to_string();
    db.with_read(move |conn| {
        conn.prepare(&format!("{SELECT} WHERE id = ?1"))?
            .query_row([&id_str], map)
            .map_err(|e| match e {
                crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
                other => StoreError::from(other),
            })
    })
    .await
}

/// Find a token by its hash.  Returns `None` if not found (rather than
/// `NotFound`) so the caller can make a constant-time decision without
/// branching on error.
pub async fn find_by_hash(
    db: &Database,
    token_hash: &str,
) -> StoreResult<Option<RegistrationTokenRow>> {
    let hash = token_hash.to_owned();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!("{SELECT} WHERE token_hash = ?1"))?;
        let mut rows = stmt.query_map([&hash], map)?;
        match rows.next() {
            Some(Ok(row)) => Ok(Some(row)),
            Some(Err(e)) => Err(StoreError::from(e)),
            None => Ok(None),
        }
    })
    .await
}

/// `true` when `row`, as of `now`, is not revoked, not expired, and has not
/// hit `max_uses`. The same rule [`consume_within_tx`] enforces atomically;
/// split out so a caller can ask it read-only, with no write lock held.
fn is_valid(row: &RegistrationTokenRow, now: DateTime<Utc>) -> bool {
    if row.revoked_at.is_some() {
        return false;
    }
    if row.expires_at.is_some_and(|exp| now > exp) {
        return false;
    }
    if row.max_uses > 0 && row.used_count >= row.max_uses {
        return false;
    }
    true
}

/// A read-only, non-authoritative check: `false` for an unknown, revoked,
/// expired, or exhausted token hash. A caller still consuming the token
/// (`consume`/`consume_within_tx`) must do so atomically — a token this
/// returns `true` for can still be spent, revoked, or expired by the time
/// that runs. This exists only to let an unusable token be refused before
/// a caller does expensive work (hashing a client secret) on a request
/// that cannot succeed.
pub async fn looks_valid(db: &Database, token_hash: &str, now: DateTime<Utc>) -> StoreResult<bool> {
    Ok(find_by_hash(db, token_hash)
        .await?
        .is_some_and(|row| is_valid(&row, now)))
}

/// Atomically check that the token is valid and consume one use.
///
/// Returns `Ok(true)` if the token was valid and the use was recorded.
/// Returns `Ok(false)` if the token is invalid (expired, revoked, or
/// max_uses exhausted).  Never returns `NotFound` — callers should treat
/// an unknown hash the same as an exhausted token (constant-time, P5).
pub async fn consume(db: &Database, token_hash: &str, now: DateTime<Utc>) -> StoreResult<bool> {
    let hash = token_hash.to_owned();
    db.with_tx(move |tx| consume_within_tx(tx, &hash, now))
        .await
}

/// Same as [`consume`], for a caller that already holds a transaction (RFC
/// 094 C15: the sealed Class-A capability). Takes `&crate::sql::Connection`
/// rather than `&Transaction` so it accepts either a bare connection
/// (`consume`'s own use, via deref) or a `WriteTx`'s transaction.
pub fn consume_within_tx(
    conn: &crate::sql::Connection,
    token_hash: &str,
    now: DateTime<Utc>,
) -> StoreResult<bool> {
    // Read
    let row_opt: Option<RegistrationTokenRow> = {
        let mut stmt = conn.prepare(&format!("{SELECT} WHERE token_hash = ?1"))?;
        let mut rows = stmt.query_map([token_hash], map)?;
        match rows.next() {
            Some(Ok(r)) => Some(r),
            Some(Err(e)) => return Err(StoreError::from(e)),
            None => None,
        }
    };
    let row = match row_opt {
        None => return Ok(false),
        Some(r) => r,
    };
    // Validate
    if !is_valid(&row, now) {
        return Ok(false);
    }
    // Consume
    conn.execute(
        "UPDATE client_registration_token \
         SET used_count = used_count + 1, updated_at = ?1 WHERE id = ?2",
        params![now, row.id.to_string()],
    )?;
    Ok(true)
}

/// Revoke a token immediately. Returns `NotFound` if the id is unknown.
/// RFC 094 M2b wave 4 stage 4: kept, unchanged, for `tests.rs`'s
/// `revoke_blocks_consume` — a real test-seeding caller a first,
/// qualified-path-only grep missed (it calls `revoke` bare, via `use
/// super::*`), caught before this round's commit rather than after a
/// broken build. The sealed path is the new `revoke_within_tx`.
pub async fn revoke(db: &Database, id: RegistrationTokenId, now: DateTime<Utc>) -> StoreResult<()> {
    db.with_tx(move |tx| revoke_within_tx(tx, id, now)).await
}

/// The same update as [`revoke`], run inside a caller-supplied
/// transaction. `commands::revoke_registration_token` (C22) is the only
/// sealed caller.
pub fn revoke_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: RegistrationTokenId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE client_registration_token \
         SET revoked_at = ?1, updated_at = ?2 WHERE id = ?3",
        params![now, now, id.to_string()],
    )?;
    if n == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
