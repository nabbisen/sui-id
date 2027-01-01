//! Server-side admin session store.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::{SessionRow, SignInTimeSource};
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::{SessionId, UserId};

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<SessionRow> {
    let auth_methods_json: String = row.get(5)?;
    let auth_methods = serde_json::from_str(&auth_methods_json).map_err(|e| {
        crate::sql::Error::FromSqlConversionFailure(5, crate::sql::types::Type::Text, Box::new(e))
    })?;
    Ok(SessionRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        user_id: row.get::<_, String>(1)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
        })?,
        expires_at: row.get::<_, DateTime<Utc>>(2)?,
        created_at: row.get::<_, DateTime<Utc>>(3)?,
        revoked_at: row.get::<_, Option<DateTime<Utc>>>(4)?,
        auth_methods,
        last_step_up_at: row.get::<_, Option<DateTime<Utc>>>(6)?,
        last_step_up_method: row.get::<_, Option<String>>(10)?,
        last_used_at: row.get::<_, Option<DateTime<Utc>>>(7)?,
        authenticated_at: row.get::<_, Option<DateTime<Utc>>>(8)?.ok_or_else(|| {
            crate::sql::Error::FromSqlConversionFailure(
                8,
                crate::sql::types::Type::Text,
                "sessions.authenticated_at is missing".into(),
            )
        })?,
        authenticated_by: row
            .get::<_, Option<String>>(9)?
            .ok_or_else(|| {
                crate::sql::Error::FromSqlConversionFailure(
                    9,
                    crate::sql::types::Type::Text,
                    "sessions.authenticated_by is missing".into(),
                )
            })
            .and_then(|s| {
                s.parse::<SignInTimeSource>().map_err(|e| {
                    crate::sql::Error::FromSqlConversionFailure(
                        9,
                        crate::sql::types::Type::Text,
                        Box::new(e),
                    )
                })
            })?,
    })
}

const SELECT_COLS: &str = "id, user_id, expires_at, created_at, revoked_at, auth_methods, \
    last_step_up_at, last_used_at, authenticated_at, authenticated_by, last_step_up_method";

/// Insert a session row. **Crate-private (RFC 102 A4):** a session for a
/// sign-in is created only through the sign-in commands L01-L04, each of
/// which commits the row with its audit event. See
/// `tests/compile_fail/session_insert_is_private.rs`.
#[cfg(test)] // this crate's own tests only
pub(crate) async fn insert(db: &Database, s: &SessionRow) -> StoreResult<()> {
    let s = s.clone();
    db.with_conn(move |conn| insert_within_tx(conn, &s)).await
}

/// Same as [`insert`], for a sign-in command that already holds its Class-A
/// transaction. Crate-private for the same reason (RFC 102 A4).
pub(crate) fn insert_within_tx(conn: &crate::sql::Connection, s: &SessionRow) -> StoreResult<()> {
    // RFC 152 D2: `auth_time` may be older than the truth, never newer. A
    // sign-in cannot have happened after the session it created, so a row
    // whose `authenticated_at` is later than its own `created_at` is a
    // caller's mistake. Every session is inserted here, so this is the one
    // place that catches it, whichever sign-in path built the row.
    if s.authenticated_at > s.created_at {
        return Err(StoreError::Integrity(format!(
            "session {}: authenticated_at {} is later than created_at {}",
            s.id, s.authenticated_at, s.created_at
        )));
    }
    let methods_json = serde_json::to_string(&s.auth_methods)?;
    conn.execute(
        "INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, \
         auth_methods, last_step_up_at, last_used_at, authenticated_at, authenticated_by, \
         last_step_up_method) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            s.id.to_string(),
            s.user_id.to_string(),
            s.expires_at,
            s.created_at,
            s.revoked_at,
            methods_json,
            s.last_step_up_at,
            s.last_used_at,
            s.authenticated_at,
            s.authenticated_by.as_str(),
            s.last_step_up_method,
        ],
    )?;
    Ok(())
}

pub async fn get(db: &Database, id: SessionId) -> StoreResult<SessionRow> {
    db.with_read(move |conn| {
        conn.prepare(&format!("SELECT {SELECT_COLS} FROM sessions WHERE id = ?1"))?
            .query_row([id.to_string()], map)
            .map_err(|e| match e {
                crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
                other => StoreError::from(other),
            })
    })
    .await
}

/// A session row together with whether its user is active (neither
/// disabled nor deleted), read in one statement. Session resolution uses
/// this so refusing an inactive user's session costs no extra round trip.
/// A session whose user row is missing is `NotFound`.
pub async fn get_with_user_active(db: &Database, id: SessionId) -> StoreResult<(SessionRow, bool)> {
    db.with_read(move |conn| {
        conn.prepare(
            "SELECT s.id, s.user_id, s.expires_at, s.created_at, s.revoked_at, \
             s.auth_methods, s.last_step_up_at, s.last_used_at, s.authenticated_at, \
             s.authenticated_by, s.last_step_up_method, \
             u.is_disabled = 0 AND u.is_deleted = 0 \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?1",
        )?
        .query_row([id.to_string()], |row| {
            Ok((map(row)?, row.get::<_, bool>(11)?))
        })
        .map_err(|e| match e {
            crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })
    })
    .await
}

/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `revoke_within_tx`, U18's own). Kept for
/// `tests_state_machine::sessions`' own in-crate property test.
#[cfg(test)]
pub async fn revoke(db: &Database, id: SessionId) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![Utc::now(), id.to_string()],
        )?;
        Ok(())
    })
    .await
}

/// Cycle J stage 10: no production caller (the real paths go through
/// `revoke_all_for_user_within_tx`, inside U02/U04/U10/L06). Kept for
/// `tests_state_machine::sessions`' own in-crate property test.
#[cfg(test)]
pub async fn revoke_all_for_user(db: &Database, user_id: UserId) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
            params![Utc::now(), user_id.to_string()],
        )?;
        Ok(n)
    })
    .await
}

/// Same as [`revoke_all_for_user`] but runs inside a caller-owned
/// transaction, so it participates in the caller's atomicity boundary.
pub fn revoke_all_for_user_within_tx(
    tx: &crate::sql::Transaction<'_>,
    user_id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<usize> {
    let n = tx.execute(
        "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        params![now, user_id.to_string()],
    )?;
    Ok(n)
}

/// Revoke one session inside a caller-owned transaction. Returns the
/// number of rows changed: 0 when the session is already revoked.
pub fn revoke_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: SessionId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<usize> {
    let n = tx.execute(
        "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
        params![now, id.to_string()],
    )?;
    Ok(n)
}

/// Add one to the session's consecutive step-up failure count and return
/// the new value (RFC 102 L06). The session must exist, belong to
/// `user_id` and be unrevoked; otherwise `NotFound`.
pub fn increment_step_up_failure_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: SessionId,
    user_id: UserId,
) -> StoreResult<i64> {
    let n = tx.execute(
        "UPDATE sessions SET step_up_failure_count = step_up_failure_count + 1 \
         WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
        params![id.to_string(), user_id.to_string()],
    )?;
    if n == 0 {
        return Err(crate::StoreError::NotFound);
    }
    let count: i64 = tx.query_row(
        "SELECT step_up_failure_count FROM sessions WHERE id = ?1",
        params![id.to_string()],
        |r| r.get(0),
    )?;
    Ok(count)
}

/// Delete sessions that are past their expiry. Hygiene only — expired
/// sessions are already filtered out at lookup time.
pub async fn purge_expired(db: &Database) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [Utc::now()])?;
        Ok(n)
    })
    .await
}

/// List every currently-active session belonging to a given user, newest first.
pub async fn list_active_for_user(db: &Database, user_id: UserId) -> StoreResult<Vec<SessionRow>> {
    let now = Utc::now();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLS} FROM sessions \
                      WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2 \
                      ORDER BY created_at DESC"
        ))?;
        let rows = stmt
            .query_map(params![user_id.to_string(), now], map)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Revoke every active session for the user *except* the supplied id.
///
/// Cycle J stage 10: no production caller (the real path is
/// `revoke_all_for_user_except_within_tx`, inside U09/U19). Kept for
/// `tests_state_machine::sessions`' own in-crate property test.
#[cfg(test)]
pub async fn revoke_all_for_user_except(
    db: &Database,
    user_id: UserId,
    keep: SessionId,
) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE sessions SET revoked_at = ?1 \
             WHERE user_id = ?2 AND id != ?3 AND revoked_at IS NULL",
            params![Utc::now(), user_id.to_string(), keep.to_string()],
        )?;
        Ok(n)
    })
    .await
}

/// Same as [`revoke_all_for_user_except`] but runs inside a caller-owned
/// transaction, so it participates in the caller's atomicity boundary.
pub fn revoke_all_for_user_except_within_tx(
    tx: &crate::sql::Transaction<'_>,
    user_id: UserId,
    keep: SessionId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<usize> {
    let n = tx.execute(
        "UPDATE sessions SET revoked_at = ?1 \
         WHERE user_id = ?2 AND id != ?3 AND revoked_at IS NULL",
        params![now, user_id.to_string(), keep.to_string()],
    )?;
    Ok(n)
}

/// Update a session's `last_step_up_at` timestamp to `at`. Used after a
/// successful step-up challenge to mark the session as freshly
/// MFA-elevated. Idempotent: writing the same value twice is harmless.
///
/// We do not gate this on `revoked_at IS NULL` — the caller has already
/// resolved the session through `session::resolve` (which does that
/// check) and a race where the session is revoked between resolve and
/// touch is benign: a revoked session can't be used for anything
/// regardless of step-up state.
/// RFC 102 L02: record which factor made a new session fresh, inside the
/// caller's transaction.
pub(crate) fn set_step_up_method_within_tx(
    conn: &crate::sql::Connection,
    id: SessionId,
    method: &str,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE sessions SET last_step_up_method = ?1 WHERE id = ?2",
        params![method, id.to_string()],
    )?;
    Ok(())
}

/// RFC 102 L05: re-read a session for a step-up commit, inside the caller's
/// transaction. It must exist, belong to `user_id`, be unrevoked and
/// unexpired at `now`, and its user must be active; otherwise `NotFound`.
pub fn require_live_session_within_tx(
    conn: &crate::sql::Connection,
    id: SessionId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let live: bool = conn
        .query_row(
            "SELECT s.user_id = ?2 AND s.revoked_at IS NULL AND s.expires_at > ?3 \
             AND u.is_disabled = 0 AND u.is_deleted = 0 \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?1",
            params![id.to_string(), user_id.to_string(), now],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            crate::sql::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?
        .unwrap_or(false);
    if !live {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 102 L05: record a successful step-up on the session — freshness,
/// the method, and the end of the run of failures L06 counts — inside the
/// caller's transaction. RFC 152 D2 (Q6a): also moves `authenticated_at`
/// to `at`, in the same write — a completed step-up through L05 (a TOTP
/// code or a passkey) is itself a fresh sign-in, so `auth_time` moves
/// with it.
pub(crate) fn record_step_up_within_tx(
    conn: &crate::sql::Connection,
    id: SessionId,
    method: &str,
    at: DateTime<Utc>,
) -> StoreResult<()> {
    conn.execute(
        "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = ?2, \
         step_up_failure_count = 0, authenticated_at = ?1, authenticated_by = ?4 \
         WHERE id = ?3",
        params![
            at,
            method,
            id.to_string(),
            SignInTimeSource::Credential.as_str()
        ],
    )?;
    Ok(())
}

/// Update `last_used_at` to `at`. Called by the application layer
/// from authenticated request handlers, throttled so a busy session
/// produces at most one UPDATE per minute (see
/// `core::session::touch_last_used`). A revoked session being
/// touched is benign.
pub async fn touch_last_used(db: &Database, id: SessionId, at: DateTime<Utc>) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE sessions SET last_used_at = ?1 WHERE id = ?2",
            params![at, id.to_string()],
        )?;
        Ok(())
    })
    .await
}

/// Count the active (un-expired, un-revoked) sessions for a user
/// at the given moment. Used by the concurrent-session-cap check
/// at login time.
/// `count_active_for_user_within_tx` below is also called from
/// `commands.rs`'s in-transaction eviction path with a `&Transaction`, so
/// its signature stays on a plain `&Connection` rather than `&ReadConn` —
/// this wrapper reads the same query directly instead of delegating to it.
pub async fn count_active_for_user(
    db: &Database,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<i64> {
    db.with_read(move |conn| {
        let n: i64 = conn
            .prepare(
                "SELECT COUNT(*) FROM sessions \
                 WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
            )?
            .query_row(params![user_id.to_string(), now], |row| row.get(0))?;
        Ok(n)
    })
    .await
}

/// Same as [`count_active_for_user`], on a caller-held connection or
/// transaction (RFC 102 L01's in-transaction eviction).
pub fn count_active_for_user_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<i64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sessions \
         WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
        params![user_id.to_string(), now],
        |row| row.get(0),
    )?;
    Ok(n)
}

/// Return up to `limit` of the oldest active sessions for a user,
/// ordered by `created_at` ascending. Drives the FIFO eviction
/// path: at login time, when the post-insert active count would
/// exceed the cap by `k`, the application revokes the `k` oldest
/// rows returned here.
/// `oldest_active_for_user_within_tx` below is also called from
/// `commands.rs`'s in-transaction eviction path with a `&Transaction`, so
/// its signature stays on a plain `&Connection` rather than `&ReadConn` —
/// same reason and same shape as `count_active_for_user` above.
pub async fn oldest_active_for_user(
    db: &Database,
    user_id: UserId,
    now: DateTime<Utc>,
    limit: i64,
) -> StoreResult<Vec<SessionRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLS} FROM sessions \
             WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2 \
             ORDER BY created_at ASC LIMIT ?3"
        ))?;
        let rows = stmt
            .query_map(params![user_id.to_string(), now, limit], map)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Same as [`oldest_active_for_user`], on a caller-held connection or
/// transaction (RFC 102 L01's in-transaction eviction).
pub fn oldest_active_for_user_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    now: DateTime<Utc>,
    limit: i64,
) -> StoreResult<Vec<SessionRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SELECT_COLS} FROM sessions \
         WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2 \
         ORDER BY created_at ASC LIMIT ?3"
    ))?;
    let rows = stmt
        .query_map(params![user_id.to_string(), now, limit], map)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Count sessions that are neither revoked, hard-expired, nor past the
/// idle-timeout window — RFC 006's own definition of `sui_id_active_sessions`
/// (`revoked_at IS NULL` and `last_used_at` within the idle window), also
/// used by the admin dashboard's active-session stat card.
/// `idle_timeout_secs <= 0` means the idle timeout is off (same condition
/// `sui_id_core::session::resolve` itself checks), so only `expires_at`
/// bounds a session then.
///
/// Fixes a bug found while wiring the metrics gauge: this query referenced
/// a `revoked` column that was never in the `sessions` table (only
/// `revoked_at`) and compared the TEXT `expires_at` column against
/// `unixepoch('now')`, an integer — so every call errored, and the
/// dashboard's stat card (which discards the error with `unwrap_or(0)`)
/// has been silently showing 0 since this function was written.
pub async fn count_active_total(
    db: &Database,
    now: DateTime<Utc>,
    idle_timeout_secs: i64,
) -> StoreResult<usize> {
    db.with_read(move |conn| {
        let n: i64 = if idle_timeout_secs > 0 {
            let cutoff = now - chrono::Duration::seconds(idle_timeout_secs);
            conn.prepare(
                "SELECT COUNT(*) FROM sessions \
                 WHERE revoked_at IS NULL AND expires_at > ?1 \
                 AND COALESCE(last_used_at, created_at) > ?2",
            )?
            .query_row(params![now, cutoff], |row| row.get(0))?
        } else {
            conn.prepare(
                "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > ?1",
            )?
            .query_row(params![now], |row| row.get(0))?
        };
        Ok(n as usize)
    })
    .await
}
