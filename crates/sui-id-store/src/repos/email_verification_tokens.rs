//! `email_verification_tokens` table — see migration 0060 (RFC 101 R3).
//!
//! The plaintext token is never stored. Callers compute SHA-256 and pass
//! the hash bytes to [`find_by_hash`] / [`mark_consumed_within_tx`].
//! Modeled directly on `password_reset_tokens`, the table this one was
//! split off from rather than merged into (RFC 101 D6, this migration's
//! own doc comment): same shape, same single-use/expiring/revocable
//! lifecycle, deliberately a separate table.

use crate::{Database, StoreError, StoreResult, models::EmailVerificationTokenRow};
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::{EmailVerificationTokenId, UserId};

fn map_row(row: &crate::sql::Row<'_>) -> crate::sql::Result<EmailVerificationTokenRow> {
    let id_str: String = row.get(0)?;
    let user_id_str: String = row.get(1)?;
    Ok(EmailVerificationTokenRow {
        id: id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        user_id: user_id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
        })?,
        token_hash: row.get(2)?,
        address_normalized: row.get(3)?,
        issued_at: row.get::<_, DateTime<Utc>>(4)?,
        expires_at: row.get::<_, DateTime<Utc>>(5)?,
        consumed_at: row.get::<_, Option<DateTime<Utc>>>(6)?,
        revoked_at: row.get::<_, Option<DateTime<Utc>>>(7)?,
        requester_ip: row.get(8)?,
    })
}

const SELECT_COLUMNS: &str = "id, user_id, token_hash, address_normalized, issued_at, \
     expires_at, consumed_at, revoked_at, requester_ip";

pub async fn insert(db: &Database, row: &EmailVerificationTokenRow) -> StoreResult<()> {
    let row = row.clone();
    db.with_conn(move |conn| insert_within_tx(conn, &row)).await
}

pub fn insert_within_tx(
    conn: &crate::sql::Connection,
    row: &EmailVerificationTokenRow,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO email_verification_tokens(id, user_id, token_hash, address_normalized, \
                                                 issued_at, expires_at, consumed_at, \
                                                 revoked_at, requester_ip) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            row.id.to_string(),
            row.user_id.to_string(),
            row.token_hash,
            row.address_normalized,
            row.issued_at,
            row.expires_at,
            row.consumed_at,
            row.revoked_at,
            row.requester_ip,
        ],
    )
    .map_err(|e| match e {
        crate::sql::Error::SqliteFailure(err, _)
            if err.code == crate::sql::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict
        }
        other => StoreError::from(other),
    })?;
    Ok(())
}

/// Look up a token row by its hashed value. Returns `None` if no row
/// matches. The caller is responsible for checking that the row is
/// unconsumed, unrevoked and not expired before honouring it.
pub async fn find_by_hash(
    db: &Database,
    token_hash: &[u8],
) -> StoreResult<Option<EmailVerificationTokenRow>> {
    let token_hash = token_hash.to_vec();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLUMNS} FROM email_verification_tokens WHERE token_hash = ?1"
        ))?;
        let res = stmt.query_row([token_hash], map_row);
        match res {
            Ok(row) => Ok(Some(row)),
            Err(crate::sql::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

/// Mark a token row as consumed, inside a caller-owned transaction, iff it
/// still belongs to `user_id` *and* its `address_normalized` still matches
/// that user's current `email_normalized`. One guarded, atomic statement:
/// the WHERE clause is U42's real re-validation (RFC 103 D13's pattern for
/// U10), not the outer handler's own prior reads, which are only a fast
/// path for choosing which refusal page to render. Idempotent in practice:
/// the row continues to exist post-consume so a replay attempt sees
/// "consumed" rather than "missing" (same reasoning as `password_reset_
/// tokens::mark_consumed_within_tx`).
pub fn mark_consumed_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: EmailVerificationTokenId,
    user_id: UserId,
    consumed_at: DateTime<Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE email_verification_tokens SET consumed_at = ?1 \
         WHERE id = ?2 AND user_id = ?3 AND consumed_at IS NULL AND revoked_at IS NULL \
           AND expires_at > ?1 \
           AND address_normalized = (SELECT email_normalized FROM users WHERE id = ?3)",
        params![consumed_at, id.to_string(), user_id.to_string()],
    )?;
    if n == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

/// Revoke a single token by id, inside the caller's transaction, without
/// consuming it. Used when U42 refuses a link because the account's
/// address has changed since it was issued (RFC 101 R3's dispatch §3.4
/// step 4): the link must never be presentable again, even though this
/// request did not consume it.
pub fn revoke_within_tx(
    conn: &crate::sql::Connection,
    id: EmailVerificationTokenId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE email_verification_tokens SET revoked_at = ?1 \
         WHERE id = ?2 AND consumed_at IS NULL AND revoked_at IS NULL",
        params![now, id.to_string()],
    )?;
    Ok(())
}

/// Async wrapper around [`revoke_within_tx`] for the one caller
/// (`POST /verify-email`'s address-changed refusal, §3.4 step 4) that
/// is not already inside a transaction of its own. Plain write (U43,
/// Class "P" — see `command-inventory.md`'s RFC 101 R3 section for why
/// this one isn't part of U42's sealed transaction).
pub async fn revoke(
    db: &Database,
    id: EmailVerificationTokenId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| revoke_within_tx(conn, id, now))
        .await
}

/// Invalidate the user's other outstanding tokens (unconsumed, unrevoked,
/// unexpired at `now`) by setting `revoked_at`, on the caller's
/// transaction. `except` spares the token U42 is in the middle of
/// consuming. Returns how many were revoked.
pub fn revoke_outstanding_for_user_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    except: Option<EmailVerificationTokenId>,
    now: DateTime<Utc>,
) -> StoreResult<usize> {
    let except = except.map(|id| id.to_string());
    Ok(conn.execute(
        "UPDATE email_verification_tokens SET revoked_at = ?1 \
         WHERE user_id = ?2 AND consumed_at IS NULL AND revoked_at IS NULL \
           AND expires_at > ?1 AND id <> COALESCE(?3, '')",
        params![now, user_id.to_string(), except],
    )?)
}

/// Count outstanding (unconsumed, unrevoked, unexpired) verification
/// tokens for a user. The request handler refuses "issue another link"
/// beyond a small ceiling (RFC 101 R3's dispatch §3.3).
pub async fn count_active_for_user(
    db: &Database,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<i64> {
    db.with_read(move |conn| {
        let n: i64 = conn
            .prepare(
                "SELECT COUNT(*) FROM email_verification_tokens \
             WHERE user_id = ?1 AND consumed_at IS NULL AND revoked_at IS NULL \
               AND expires_at > ?2",
            )?
            .query_row(params![user_id.to_string(), now], |row| row.get(0))?;
        Ok(n)
    })
    .await
}

/// Periodic cleanup helper: delete rows whose `expires_at` is in the
/// past. The cutoff comes from the caller so the test suite can drive
/// deterministic clocks.
pub async fn delete_expired(db: &Database, before: DateTime<Utc>) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "DELETE FROM email_verification_tokens WHERE expires_at < ?1",
            params![before],
        )?;
        Ok(n)
    })
    .await
}
