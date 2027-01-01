//! `email_change_requests` table — see migration 0061 (RFC 101 series 2).
//!
//! The plaintext token is never stored. Callers compute SHA-256 and pass
//! the hash bytes to [`find_by_hash`] / [`mark_consumed_within_tx`].
//! Modeled on `email_verification_tokens`, which is itself modeled on
//! `password_reset_tokens` (RFC 101 D6): single-use, hashed at rest,
//! expiring, revocable — here "revocable" splits into cancelled (never
//! confirmed) and consumed (confirmed), which must never both be set
//! (migration 0061's own `CHECK`).

use crate::{Database, StoreError, StoreResult, models::EmailChangeRequestRow};
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::{EmailChangeRequestId, UserId};

fn map_row(row: &crate::sql::Row<'_>) -> crate::sql::Result<EmailChangeRequestRow> {
    let id_str: String = row.get(0)?;
    let user_id_str: String = row.get(1)?;
    let initiated_by_str: Option<String> = row.get(6)?;
    Ok(EmailChangeRequestRow {
        id: id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        user_id: user_id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
        })?,
        new_address: row.get(2)?,
        new_address_normalized: row.get(3)?,
        previous_address: row.get(4)?,
        token_hash: row.get(5)?,
        initiated_by: initiated_by_str
            .map(|s| {
                s.parse().map_err(|e| {
                    crate::sql::Error::FromSqlConversionFailure(
                        6,
                        crate::sql::types::Type::Text,
                        Box::new(e),
                    )
                })
            })
            .transpose()?,
        issued_at: row.get::<_, DateTime<Utc>>(7)?,
        expires_at: row.get::<_, DateTime<Utc>>(8)?,
        consumed_at: row.get::<_, Option<DateTime<Utc>>>(9)?,
        cancelled_at: row.get::<_, Option<DateTime<Utc>>>(10)?,
        requester_ip: row.get(11)?,
    })
}

const SELECT_COLUMNS: &str = "id, user_id, new_address, new_address_normalized, \
     previous_address, token_hash, initiated_by, issued_at, expires_at, consumed_at, \
     cancelled_at, requester_ip";

pub async fn insert(db: &Database, row: &EmailChangeRequestRow) -> StoreResult<()> {
    let row = row.clone();
    db.with_conn(move |conn| insert_within_tx(conn, &row)).await
}

pub fn insert_within_tx(
    conn: &crate::sql::Connection,
    row: &EmailChangeRequestRow,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO email_change_requests(id, user_id, new_address, new_address_normalized, \
                                            previous_address, token_hash, initiated_by, \
                                            issued_at, expires_at, consumed_at, cancelled_at, \
                                            requester_ip) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            row.id.to_string(),
            row.user_id.to_string(),
            row.new_address,
            row.new_address_normalized,
            row.previous_address,
            row.token_hash,
            row.initiated_by.map(|id| id.to_string()),
            row.issued_at,
            row.expires_at,
            row.consumed_at,
            row.cancelled_at,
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

/// Look up a request row by its hashed token value. The caller is
/// responsible for checking liveness before honouring it — the same
/// "fast path, not authority" split as `email_verification_tokens::
/// find_by_hash` (RFC 103 D13's pattern): this is how the handler chooses
/// which refusal page to render; the guarded writes below are what
/// actually decide.
pub async fn find_by_hash(
    db: &Database,
    token_hash: &[u8],
) -> StoreResult<Option<EmailChangeRequestRow>> {
    let token_hash = token_hash.to_vec();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLUMNS} FROM email_change_requests WHERE token_hash = ?1"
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

/// The user's one live request (unconsumed, uncancelled, unexpired at
/// `now`), if any. Used by the overview page, the confirm-screen GET, and
/// the admin user page — all need to show "what is pending", not look it
/// up by token.
pub async fn find_live_for_user(
    db: &Database,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<Option<EmailChangeRequestRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLUMNS} FROM email_change_requests \
             WHERE user_id = ?1 AND consumed_at IS NULL AND cancelled_at IS NULL \
               AND expires_at > ?2"
        ))?;
        let res = stmt.query_row(params![user_id.to_string(), now], map_row);
        match res {
            Ok(row) => Ok(Some(row)),
            Err(crate::sql::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

/// Cancel the user's current live request, if any, inside the caller's
/// transaction (D6: "invalidated when a competing change is initiated").
/// A plain write — there is at most one live row per user by the time
/// `U11` calls this, so no guard beyond "still live" is needed.
pub fn cancel_live_for_user_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE email_change_requests SET cancelled_at = ?1 \
         WHERE user_id = ?2 AND consumed_at IS NULL AND cancelled_at IS NULL",
        params![now, user_id.to_string()],
    )?;
    Ok(())
}

/// Mark a request consumed, inside a caller-owned transaction, iff it
/// still belongs to `user_id` and is still live. One guarded, atomic
/// statement — the real re-validation (RFC 103 D13's pattern, same as
/// `email_verification_tokens::mark_consumed_within_tx`): the handler's
/// own prior `find_by_hash` lookup only chooses which refusal page to
/// show. Does *not* check the new address is still free — the caller
/// (`U44`) does that separately via the `users` table's own unique
/// index, inside the same transaction, and undoes this write by rolling
/// the whole transaction back if that fails.
///
/// Returns the row's own `new_address`, `new_address_normalized` and
/// `initiated_by`, read back in the same `UPDATE ... RETURNING`
/// statement that proves the row is live and the caller's (fix round
/// F3): the guard ties *consuming* the row to `id` and `user_id`, but
/// says nothing about which address gets written -- that must come
/// from the row this statement just locked, not from a value the
/// caller read earlier and could pass mismatched.
pub fn mark_consumed_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: EmailChangeRequestId,
    user_id: UserId,
    consumed_at: DateTime<Utc>,
) -> StoreResult<ConsumedRequest> {
    let res = tx.query_row(
        "UPDATE email_change_requests SET consumed_at = ?1 \
         WHERE id = ?2 AND user_id = ?3 AND consumed_at IS NULL AND cancelled_at IS NULL \
           AND expires_at > ?1 \
         RETURNING new_address, new_address_normalized, initiated_by",
        params![consumed_at, id.to_string(), user_id.to_string()],
        |row| {
            let new_address: String = row.get(0)?;
            let new_address_normalized: String = row.get(1)?;
            let initiated_by: Option<String> = row.get(2)?;
            Ok((new_address, new_address_normalized, initiated_by))
        },
    );
    match res {
        Ok((new_address, new_address_normalized, initiated_by_str)) => {
            let initiated_by = initiated_by_str
                .map(|s| {
                    s.parse().map_err(|e| {
                        crate::sql::Error::FromSqlConversionFailure(
                            2,
                            crate::sql::types::Type::Text,
                            Box::new(e),
                        )
                    })
                })
                .transpose()?;
            Ok(ConsumedRequest {
                new_address,
                new_address_normalized,
                initiated_by,
            })
        }
        Err(crate::sql::Error::QueryReturnedNoRows) => Err(StoreError::NotFound),
        Err(e) => Err(e.into()),
    }
}

/// The three fields [`mark_consumed_within_tx`] reads back from the row
/// it just consumed, inside the same guarded statement -- never values
/// a caller read earlier and could pass mismatched (fix round F3).
pub struct ConsumedRequest {
    pub new_address: String,
    pub new_address_normalized: String,
    pub initiated_by: Option<UserId>,
}

/// Cancel the user's live request, whichever one it is, and return its
/// id -- `U45`'s own closure (cancelling by user, not by a known id,
/// since the caller never has to name one: at most one is ever live).
/// `Err(StoreError::NoChange)` when there was nothing live -- the
/// signal `U45`'s own wrapper reads as "not an error, nothing written"
/// (dispatch §3.5), not propagated to the caller.
pub fn cancel_live_request_for_user_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<EmailChangeRequestId> {
    use crate::sql::OptionalExtension;
    let id: Option<String> = conn
        .query_row(
            "SELECT id FROM email_change_requests \
             WHERE user_id = ?1 AND consumed_at IS NULL AND cancelled_at IS NULL \
               AND expires_at > ?2",
            params![user_id.to_string(), now],
            |row| row.get(0),
        )
        .optional()?;
    let Some(id) = id else {
        return Err(StoreError::NoChange);
    };
    let id: EmailChangeRequestId = id.parse().map_err(|_| {
        StoreError::Integrity(format!("email_change_requests.id {id:?} is not an id"))
    })?;
    let n = conn.execute(
        "UPDATE email_change_requests SET cancelled_at = ?1 \
         WHERE id = ?2 AND consumed_at IS NULL AND cancelled_at IS NULL",
        params![now, id.to_string()],
    )?;
    if n == 0 {
        // Raced with something else between the read above and this
        // write (consumed or cancelled in between) -- still "nothing
        // to cancel" from this call's own point of view.
        return Err(StoreError::NoChange);
    }
    Ok(id)
}

/// Cancel one request by id, guarded by `user_id` so the person can only
/// ever cancel their own (an administrator passes the target's `user_id`,
/// never their own). A no-op (`Ok(false)`) if nothing matched — "cancelling
/// nothing is not an error" (dispatch §3.5); the caller decides whether a
/// no-op still deserves its own event.
pub fn cancel_one_within_tx(
    conn: &crate::sql::Connection,
    id: EmailChangeRequestId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<bool> {
    let n = conn.execute(
        "UPDATE email_change_requests SET cancelled_at = ?1 \
         WHERE id = ?2 AND user_id = ?3 AND consumed_at IS NULL AND cancelled_at IS NULL",
        params![now, id.to_string(), user_id.to_string()],
    )?;
    Ok(n > 0)
}

/// Cancel the user's live request by id, without the Class-A seam —
/// the plain-write sibling U44's confirm path reaches for when the new
/// address was taken since the request was issued (dispatch §3.4 step
/// 3): "let the unique index decide, inside the transaction" names the
/// detection, not this cleanup. Mirrors `email_verification_tokens::
/// revoke`'s own relationship to `U42`/`U43` (RFC 101 R3): a plain write
/// adjacent to the sealed command, not inside it, because invalidating a
/// now-impossible-to-honour row is closer to tidying up than to a second
/// security mutation.
pub async fn cancel(
    db: &Database,
    id: EmailChangeRequestId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| {
        cancel_one_within_tx(conn, id, user_id, now)?;
        Ok(())
    })
    .await
}

/// Periodic cleanup helper: delete rows whose `expires_at` is in the
/// past. The cutoff comes from the caller so the test suite can drive
/// deterministic clocks.
pub async fn delete_expired(db: &Database, before: DateTime<Utc>) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "DELETE FROM email_change_requests WHERE expires_at < ?1",
            params![before],
        )?;
        Ok(n)
    })
    .await
}

/// Count requests of any state (live, consumed or cancelled) started in
/// the last 24 hours for `user_id` — the relay bound (dispatch §3.3):
/// "each request sends two mails", so this counts attempts, not just
/// live ones, unlike `email_verification_tokens::count_active_for_user`.
pub async fn count_started_since(
    db: &Database,
    user_id: UserId,
    since: DateTime<Utc>,
) -> StoreResult<i64> {
    db.with_read(move |conn| {
        let n: i64 = conn
            .prepare(
                "SELECT COUNT(*) FROM email_change_requests \
                 WHERE user_id = ?1 AND issued_at > ?2",
            )?
            .query_row(params![user_id.to_string(), since], |row| row.get(0))?;
        Ok(n)
    })
    .await
}
