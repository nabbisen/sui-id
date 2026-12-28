//! User CRUD.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::UserRow;
use chrono::{DateTime, Utc};
use rusqlite::params;
use sui_id_shared::ids::UserId;

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
    let user_uuid_str: String = row.get(8)?;
    // Migration 0004 added `user_uuid` with `DEFAULT ''` and immediately
    // backfilled all existing rows. In a correctly-migrated database this
    // string is never empty. If it were empty (e.g. from a direct SQL write
    // that bypassed the application), `Uuid::parse_str("")` would return an
    // opaque conversion error that would surface as a 500 with no actionable
    // message. We handle it explicitly: emit a warning and use `Uuid::nil()`
    // so that the row can still be read (the user can log in; WebAuthn will
    // fail for this row until the operator repairs the value). A future
    // migration will add `CHECK (user_uuid <> '')` once the safe parent-table
    // rebuild strategy is available.
    let user_uuid = if user_uuid_str.is_empty() {
        tracing::warn!(
            "users row has empty user_uuid — using nil UUID as fallback; \
             repair with: UPDATE users SET user_uuid = lower(hex(randomblob(4))) || '-' || \
             lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || \
             substr('89ab', 1+(abs(random())%4), 1) || substr(lower(hex(randomblob(2))),2) || '-' || \
             lower(hex(randomblob(6))) WHERE user_uuid = ''"
        );
        uuid::Uuid::nil()
    } else {
        uuid::Uuid::parse_str(&user_uuid_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
        })?
    };
    Ok(UserRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        username: row.get(1)?,
        display_name: row.get(2)?,
        is_admin: row.get::<_, i64>(3)? != 0,
        // RFC 071: read role column; fall back to is_admin for rows
        // that predate migration 0027 (role will be '' or NULL in that case).
        role: row
            .get::<_, Option<String>>(15)?
            .as_deref()
            .and_then(crate::models::Role::from_db_str)
            .unwrap_or_else(|| {
                if row.get::<_, i64>(3).unwrap_or(0) != 0 {
                    crate::models::Role::Admin
                } else {
                    crate::models::Role::User
                }
            }),
        is_disabled: row.get::<_, i64>(4)? != 0,
        is_deleted: row.get::<_, i64>(5)? != 0,
        user_uuid,
        created_at: row.get::<_, DateTime<Utc>>(6)?,
        updated_at: row.get::<_, DateTime<Utc>>(7)?,
        failed_login_count: row.get::<_, i64>(9)?,
        locked_until: row.get::<_, Option<DateTime<Utc>>>(10)?,
        email: row.get::<_, Option<String>>(11)?,
        preferred_lang: row.get::<_, Option<String>>(12)?,
        email_normalized: row.get::<_, Option<String>>(13)?,
        email_verified_at: row.get::<_, Option<chrono::DateTime<chrono::Utc>>>(14)?,
        last_login_at: row.get::<_, Option<chrono::DateTime<chrono::Utc>>>(16)?,
        // RFC 005: source discriminator and external stable id (migration 0034).
        source: row
            .get::<_, Option<String>>(17)?
            .as_deref()
            .and_then(crate::models::UserSource::parse)
            .unwrap_or_default(),
        external_stable_id: row.get::<_, Option<String>>(18)?,
        email_verified_address: row.get::<_, Option<String>>(19)?,
    })
}

const SELECT_USER: &str = "SELECT id, username, display_name, is_admin, is_disabled, \
                           is_deleted, created_at, updated_at, user_uuid, \
                           failed_login_count, locked_until, email, preferred_lang, \
                           email_normalized, email_verified_at, role, last_login_at, \
                           source, external_stable_id, email_verified_address \
                           FROM users";

/// RFC 150 §2: whether a username is free to give to a new or renamed
/// user. `users.username` is unique across every row, deleted ones
/// included, so a name is held by at most one row at a time; a name
/// retired by a rename (U40) lives in `retired_usernames` instead,
/// since the row that used to hold it no longer does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameState {
    Free,
    HeldByLive(UserId),
    HeldByDeleted(UserId),
    Retired {
        last_holder_id: UserId,
        retired_at: chrono::DateTime<chrono::Utc>,
    },
}

/// RFC 150 R2 review, D7: the one thing a transaction's
/// `&rusqlite::Connection` and an out-of-transaction
/// [`crate::read_conn::ReadConn`] both offer that
/// [`username_state_query`] needs — an optional single-row read — so
/// that function can run the one decision against either, instead of
/// `username_state_within_tx` and `username_state` each carrying their
/// own copy of the same two queries (which can drift against each
/// other, exactly the thing this type's existence is meant to make
/// impossible). Not a general-purpose abstraction: this is the one
/// pair of queries RFC 150 §2's review asked to be unified, not a
/// replacement for the `count_admins`/`count_admins_within_tx`
/// duplication this module's history already accepted elsewhere.
trait OptionalRow {
    fn query_row_opt<T, P, F>(&self, sql: &str, params: P, f: F) -> StoreResult<Option<T>>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>;
}

impl OptionalRow for rusqlite::Connection {
    fn query_row_opt<T, P, F>(&self, sql: &str, params: P, f: F) -> StoreResult<Option<T>>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        use rusqlite::OptionalExtension;
        Ok(self.query_row(sql, params, f).optional()?)
    }
}

impl OptionalRow for crate::read_conn::ReadConn<'_> {
    fn query_row_opt<T, P, F>(&self, sql: &str, params: P, f: F) -> StoreResult<Option<T>>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        use rusqlite::OptionalExtension;
        Ok(self.prepare(sql)?.query_row(params, f).optional()?)
    }
}

/// Whether a username is free to give to a new or renamed user —
/// the one decision [`username_state_within_tx`] and [`username_state`]
/// both reduce to, against either a transaction's connection or a
/// read-only one (RFC 150 R2 review, D7).
fn username_state_query<C: OptionalRow>(conn: &C, username: &str) -> StoreResult<UsernameState> {
    if let Some((id, is_deleted)) = conn.query_row_opt(
        "SELECT id, is_deleted FROM users WHERE username = ?1",
        [username],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
    )? {
        let id: UserId = id.parse().map_err(|e| {
            StoreError::from(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(e),
            ))
        })?;
        return Ok(if is_deleted != 0 {
            UsernameState::HeldByDeleted(id)
        } else {
            UsernameState::HeldByLive(id)
        });
    }
    if let Some((last_holder_id, retired_at)) = conn.query_row_opt(
        "SELECT last_holder_id, retired_at FROM retired_usernames WHERE username = ?1",
        [username],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, chrono::DateTime<chrono::Utc>>(1)?,
            ))
        },
    )? {
        let last_holder_id: UserId = last_holder_id.parse().map_err(|e| {
            StoreError::from(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(e),
            ))
        })?;
        return Ok(UsernameState::Retired {
            last_holder_id,
            retired_at,
        });
    }
    Ok(UsernameState::Free)
}

/// The one function both store inserts (`create_within_tx`,
/// `upsert_shadow`) and the merged automatic-name resolver
/// (`crate::federation_identity::resolve_shadow_username`, in the
/// `sui-id` crate) call to decide this — never `find_by_username`
/// alone, which cannot see `retired_usernames` at all.
pub fn username_state_within_tx(
    conn: &rusqlite::Connection,
    username: &str,
) -> StoreResult<UsernameState> {
    username_state_query(conn, username)
}

/// Async form of [`username_state_within_tx`], for a caller with no
/// transaction of its own (the automatic-name resolvers). Runs the
/// same [`username_state_query`] against the read-only
/// [`crate::read_conn::ReadConn`] `with_read` hands out, so the two
/// forms can never disagree (RFC 150 R2 review, D7).
pub async fn username_state(db: &Database, username: &str) -> StoreResult<UsernameState> {
    let username = username.to_owned();
    db.with_read(move |conn| username_state_query(conn, &username))
        .await
}

pub async fn create(db: &Database, user: &UserRow) -> StoreResult<()> {
    let user = user.clone();
    db.with_conn(move |conn| create_within_tx(conn, &user))
        .await
}

/// Same as [`create`], for a caller that already holds a transaction (RFC
/// 094 U01: the sealed Class-A capability). Takes `&rusqlite::Connection`
/// rather than `&Transaction` so it accepts either a bare connection
/// (`create`'s own use, via deref) or a `WriteTx`'s transaction —
/// `rusqlite::Transaction` derefs to `Connection`.
pub fn create_within_tx(conn: &rusqlite::Connection, user: &UserRow) -> StoreResult<()> {
    // RFC 150 §2: a retired name is reserved, not free -- the UNIQUE
    // constraint below only catches a name a live or deleted row still
    // holds, never one that sits in `retired_usernames` instead.
    match username_state_within_tx(conn, &user.username)? {
        UsernameState::Free => {}
        UsernameState::Retired { .. } => return Err(StoreError::UsernameReserved),
        UsernameState::HeldByLive(_) | UsernameState::HeldByDeleted(_) => {
            return Err(StoreError::Conflict);
        }
    }
    let email_normalized = user.email.as_deref().map(sui_id_shared::normalize_email);
    conn.execute(
        "INSERT INTO users(id, username, display_name, is_admin, role, is_disabled, is_deleted, \
                            created_at, updated_at, user_uuid, \
                            failed_login_count, locked_until, email, preferred_lang, \
                            email_normalized) \
         VALUES(?1, ?2, ?3, ?4, ?15, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            user.id.to_string(),
            user.username,
            user.display_name,
            user.is_admin as i64,
            user.is_disabled as i64,
            user.is_deleted as i64,
            user.created_at,
            user.updated_at,
            user.user_uuid.to_string(),
            user.failed_login_count,
            user.locked_until,
            user.email,
            user.preferred_lang,
            email_normalized,
            user.role.as_str(),
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict
        }
        other => StoreError::from(other),
    })?;
    Ok(())
}

/// Update a user's preferred UI language. `lang` is a BCP-47 tag
/// or `None` to clear ("no preference"). Application-layer
/// validation should ensure the tag is one of `Locale::ALL` before
/// calling.
pub async fn set_preferred_lang(
    db: &Database,
    id: UserId,
    lang: Option<&str>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let lang = lang.map(str::to_owned);
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE users SET preferred_lang = ?1, updated_at = ?2 WHERE id = ?3",
            params![lang, now, id.to_string()],
        )?;
        if n == 0 {
            Err(StoreError::NotFound)
        } else {
            Ok(())
        }
    })
    .await
}

pub async fn get(db: &Database, id: UserId) -> StoreResult<UserRow> {
    db.with_read(move |conn| {
        conn.prepare(&format!("{SELECT_USER} WHERE id = ?1"))?
            .query_row([id.to_string()], map_row)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
                other => StoreError::from(other),
            })
    })
    .await
}

pub async fn find_by_username(db: &Database, username: &str) -> StoreResult<UserRow> {
    let username = username.to_owned();
    db.with_read(move |conn| {
        conn.prepare(&format!("{SELECT_USER} WHERE username = ?1"))?
            .query_row([username], map_row)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
                other => StoreError::from(other),
            })
    })
    .await
}

/// Every deleted user's row, newest-deleted first. RFC 150 R2's
/// Retired-names page's second source: a deleted user's current
/// username is unavailable exactly like a retired one, until U41
/// releases it.
pub async fn list_deleted(db: &Database) -> StoreResult<Vec<UserRow>> {
    db.with_read(|conn| {
        let mut stmt = conn.prepare(&format!(
            "{SELECT_USER} WHERE is_deleted = 1 ORDER BY updated_at DESC"
        ))?;
        let rows: Result<Vec<_>, _> = stmt.query_map([], map_row)?.collect();
        Ok(rows?)
    })
    .await
}

/// Find a user by normalised email address. The caller should pass a
/// value produced by `sui_id_shared::normalize_email`; this function
/// operates on the `email_normalized` index column (migration 0020)
/// so the lookup is O(log n) and case-insensitive.
///
/// Returns `Ok(None)` when no user matches.
pub async fn find_by_email_normalized(
    db: &Database,
    normalized: &str,
) -> StoreResult<Option<UserRow>> {
    let normalized = normalized.to_owned();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!("{SELECT_USER} WHERE email_normalized = ?1"))?;
        let res = stmt.query_row([normalized], map_row);
        match res {
            Ok(row) => Ok(Some(row)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

/// Find a user by email address, normalising the input automatically.
/// Thin wrapper over `find_by_email_normalized` for callers that hold
/// the original-case address.
pub async fn find_by_email(db: &Database, email: &str) -> StoreResult<Option<UserRow>> {
    find_by_email_normalized(db, &sui_id_shared::normalize_email(email)).await
}

/// Whether any row -- live or deleted -- already holds `normalized` as
/// its email (RFC 101 series 2, `U11`'s enumeration-safe in-use check,
/// dispatch §3.3: "by any row, deleted ones included"). `SELECT_USER`
/// has no `is_deleted` filter, the same fact `find_by_email_normalized`
/// already rests on; this is its boolean, inside-a-transaction sibling,
/// cheaper than fetching the row this command never needs.
pub fn email_normalized_in_use_within_tx(
    conn: &rusqlite::Connection,
    normalized: &str,
) -> StoreResult<bool> {
    let n: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE email_normalized = ?1)",
        [normalized],
        |row| row.get(0),
    )?;
    Ok(n != 0)
}

/// The target's own source, read fresh inside the caller's transaction
/// (fix round F2: `U11`'s own directory refusal must not trust a value
/// a caller read earlier -- the same "ask the database" authority its
/// in-use check already follows).
pub fn source_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<crate::models::UserSource> {
    conn.query_row(
        "SELECT source FROM users WHERE id = ?1",
        [user_id.to_string()],
        |row| {
            let source: String = row.get(0)?;
            Ok(crate::models::UserSource::parse(&source).unwrap_or_default())
        },
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// Like `get` but returns `Ok(None)` instead of `Err(NotFound)`.
/// Convenience for callers (notably the post-password-reset
/// notification path) that legitimately want to no-op on a missing
/// row instead of treating it as an error.
pub async fn find_by_id_opt(db: &Database, id: UserId) -> StoreResult<Option<UserRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!("{SELECT_USER} WHERE id = ?1"))?;
        let res = stmt.query_row([id.to_string()], map_row);
        match res {
            Ok(row) => Ok(Some(row)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

pub async fn list(db: &Database) -> StoreResult<Vec<UserRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!("{SELECT_USER} ORDER BY created_at ASC"))?;
        let rows = stmt
            .query_map([], map_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Total row count, for [`list_page`]'s own caller to compute a page count
/// from (RFC 149 Q5 §1: a full list states its total).
pub async fn count(db: &Database) -> StoreResult<i64> {
    db.with_read(|conn| {
        Ok(conn
            .prepare("SELECT COUNT(*) FROM users")?
            .query_row([], |r| r.get(0))?)
    })
    .await
}

/// One page of [`list`]'s own order, `created_at ASC` with `id` as the
/// tie-break (RFC 149 Q5 §2) — two rows sharing a `created_at` (migrated
/// or seeded together) would otherwise sort however SQLite's own,
/// unspecified tie-break happened to land them, which can differ between
/// two reads of the same unchanged table.
pub async fn list_page(db: &Database, offset: i64, limit: i64) -> StoreResult<Vec<UserRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "{SELECT_USER} ORDER BY created_at ASC, id ASC LIMIT ?1 OFFSET ?2"
        ))?;
        let rows = stmt
            .query_map(params![limit, offset], map_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Toggle the `is_disabled` flag (suspend / un-suspend).
///
/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `set_disabled_within_tx`, U02/U03's own). Kept behind `test-support`:
/// callers span `sui-id-core`'s `authn::federated_mfa` tests, this
/// crate's own `commands::tests::runner::federation`, and `sui-id`'s
/// `tests/e2e/auth_flow_integrity.rs`.
#[cfg(any(test, feature = "test-support"))]
pub async fn set_disabled(db: &Database, id: UserId, disabled: bool) -> StoreResult<()> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE users SET is_disabled = ?1, updated_at = ?2 WHERE id = ?3",
            params![disabled as i64, Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Same as [`set_disabled`] but runs inside a caller-owned transaction
/// (RFC 094 U02/U03: the sealed Class-A capability).
pub fn set_disabled_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
    disabled: bool,
) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE users SET is_disabled = ?1, updated_at = ?2 WHERE id = ?3",
        params![disabled as i64, Utc::now(), id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Soft-delete a user. Hard delete is intentionally not exposed at this
/// layer: it would orphan audit-log references.
///
/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `soft_delete_within_tx`, U04's own). Kept for this crate's own
/// `commands::tests::runner::mfa`'s in-crate test seeding.
#[cfg(test)]
pub async fn soft_delete(db: &Database, id: UserId) -> StoreResult<()> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE users SET is_deleted = 1, is_disabled = 1, updated_at = ?1 WHERE id = ?2",
            params![Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Same as [`soft_delete`] but runs inside a caller-owned transaction
/// (RFC 094 U04: the sealed Class-A capability).
pub fn soft_delete_within_tx(conn: &rusqlite::Connection, id: UserId) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE users SET is_deleted = 1, is_disabled = 1, updated_at = ?1 WHERE id = ?2",
        params![Utc::now(), id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Increment the user's consecutive-failure counter and (when the
/// caller decides the lock window applies) stamp `locked_until`.
/// Returns the new failure count, inside a caller-owned transaction
/// (RFC 094 U22: the sealed Class-A capability, not a bare
/// `with_conn`-opened one). Commit is the caller's responsibility.
///
/// `lock_until` is the wall-clock time before which the account is
/// refused. `None` means "increment the counter but don't lock yet"
/// — used at low failure counts where we want to count but not yet
/// punish. The decision is intentionally outside this function so
/// that the `sui_id_core` layer can choose the backoff curve.
///
/// Cycle J stage 10 (fix round): the bare async `record_login_failure`
/// this replaced had no caller anywhere, including tests — every real
/// and test caller already names either this function or
/// `commands::record_login_failure` (U22's own sealed command, a
/// different function sharing the name, `use super::*`-imported by its
/// own tests) — so it is deleted rather than kept alongside this one.
pub fn record_login_failure_within_tx(
    tx: &rusqlite::Transaction<'_>,
    id: UserId,
    lock_until: Option<DateTime<Utc>>,
) -> StoreResult<i64> {
    let count: i64 = tx
        .query_row(
            "SELECT failed_login_count FROM users WHERE id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    let new_count = count + 1;
    tx.execute(
        "UPDATE users SET failed_login_count = ?1, locked_until = ?2, updated_at = ?3 WHERE id = ?4",
        params![new_count, lock_until, Utc::now(), id.to_string()],
    )?;
    Ok(new_count)
}

/// Reset the user's failure counter and clear any active lock.
///
/// **Has no production caller** (RFC 118, correction 1): the resets that run are
/// L01/L03 (`record_password_login_within_tx`), L02
/// (`record_second_factor_login_within_tx`), U08 (`admin_unlock`) and, for the
/// password lockout only, U09 and U10 (`clear_password_lockout_within_tx`).
pub async fn clear_lockout(db: &Database, id: UserId) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL, updated_at = ?1 WHERE id = ?2",
            params![Utc::now(), id.to_string()],
        )?;
        Ok(())
    }).await
}

/// RFC 102 L01: the bookkeeping of a successful password sign-in, on the
/// caller's transaction. Re-reads the user first: a user who is no longer
/// active, or who was locked after the password was verified (a concurrent
/// failure crossed the threshold), is `NotFound` and nothing is written.
/// Otherwise clears the failure counter and a stale lock, and sets
/// `last_login_at`.
pub fn record_password_login_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let (disabled, deleted, locked_until): (bool, bool, Option<chrono::DateTime<chrono::Utc>>) =
        conn.query_row(
            "SELECT is_disabled, is_deleted, locked_until FROM users WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    if disabled || deleted || locked_until.is_some_and(|until| until > now) {
        return Err(StoreError::NotFound);
    }
    conn.execute(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL, updated_at = ?1, \
         last_login_at = ?1 WHERE id = ?2",
        params![now, id.to_string()],
    )?;
    Ok(())
}

/// What [`clear_password_lockout_within_tx`] found and did, read inside the
/// transaction that wrote the credential (RFC 118 D1, D4).
///
/// `password_failures` is the counter that was cleared. It reaches the audit
/// row (D5) and never a page: the page is handed [`Self::cleared`] and
/// [`Self::second_factor_lock_until`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordLockoutCleared {
    /// `failed_login_count` before the clear.
    pub password_failures: i64,
    /// A lock was live and was lifted.
    pub lock_lifted: bool,
    /// A lock is live and was **kept**, because the second-factor lockout may
    /// have set it. This is when it lifts.
    pub second_factor_lock_until: Option<DateTime<Utc>>,
}

impl PasswordLockoutCleared {
    /// Something was there to clear: a non-zero counter or a live lock. What
    /// D5's `lockout_cleared` attribute and D4's first sentence are keyed on.
    pub fn cleared(&self) -> bool {
        self.password_failures > 0 || self.lock_lifted
    }

    /// The attribute value, `None` when nothing was there to clear.
    pub fn attribute(&self) -> Option<i64> {
        self.cleared().then_some(self.password_failures)
    }
}

/// RFC 118 D1: clear the *password* lockout on the caller's transaction, and
/// only that. Called by U09 and U10, in the transaction that writes the
/// credential (D3: the one helper, so there is no second path).
///
/// - `failed_login_count` is cleared **always**;
/// - `locked_until` is cleared **only when** `mfa_failure_count` is under
///   [`crate::commands::MFA_FAILURE_LOCKOUT_THRESHOLD`];
/// - `mfa_failure_count` is **never** written.
///
/// `locked_until` is one column with two causes: U22 writes it from
/// `failed_login_count`, L07 from `mfa_failure_count`, and nothing records which
/// did. A credential change proves more than the password attempt the password
/// counter was counting, so it may clear that lock; it proves nothing about the
/// second factor, so it must not clear this one. Without the condition, the
/// holder of a user's mailbox could reset the password, lift a second-factor
/// lock and guess second-factor codes.
///
/// Returns what was found, so U10 can hand its caller a pre-clear snapshot.
/// `NotFound` if the user does not exist.
pub fn clear_password_lockout_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
    now: DateTime<Utc>,
) -> StoreResult<PasswordLockoutCleared> {
    let (password_failures, locked_until, mfa_failures): (i64, Option<DateTime<Utc>>, i64) = conn
        .query_row(
            "SELECT failed_login_count, locked_until, mfa_failure_count FROM users WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    let second_factor_may_hold_it = mfa_failures >= crate::commands::MFA_FAILURE_LOCKOUT_THRESHOLD;
    let live = locked_until.filter(|until| *until > now);
    if second_factor_may_hold_it {
        conn.execute(
            "UPDATE users SET failed_login_count = 0, updated_at = ?1 WHERE id = ?2",
            params![now, id.to_string()],
        )?;
    } else {
        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL, updated_at = ?1 \
             WHERE id = ?2",
            params![now, id.to_string()],
        )?;
    }
    Ok(PasswordLockoutCleared {
        password_failures,
        lock_lifted: !second_factor_may_hold_it && live.is_some(),
        second_factor_lock_until: if second_factor_may_hold_it {
            live
        } else {
            None
        },
    })
}

/// RFC 102 L02: the bookkeeping of a completed second-factor sign-in, on
/// the caller's transaction. The same re-read as
/// [`record_password_login_within_tx`] (active, not deleted, not locked;
/// otherwise `NotFound`), then clears the password counter, a stale lock
/// and the second-factor failure count, and sets `last_login_at`.
pub fn record_second_factor_login_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    record_password_login_within_tx(conn, id, now)?;
    conn.execute(
        "UPDATE users SET mfa_failure_count = 0 WHERE id = ?1",
        [id.to_string()],
    )?;
    Ok(())
}

/// RFC 102 L07: add one to the user's consecutive second-factor failure
/// count and return the new value. `NotFound` if the user does not exist.
pub fn increment_mfa_failure_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
) -> StoreResult<i64> {
    conn.query_row(
        "UPDATE users SET mfa_failure_count = mfa_failure_count + 1 WHERE id = ?1 \
         RETURNING mfa_failure_count",
        [id.to_string()],
        |r| r.get(0),
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// Admin-initiated unlock: reset the password-failure count, the
/// second-factor failure count and the lock, without requiring a successful
/// password check. The second-factor count is cleared too (RFC 102 stage
/// 9): otherwise the next wrong code after an `auth.mfa.lockout` unlock
/// would be the sixth and lock the account again.
///
/// Cycle J stage 10 (fix round): this doc once said "used by `sui-id
/// admin unlock-user`" — true before U08 was sealed, not since.
/// `admin_unlock_within_tx` is U08's own path now
/// (`commands::admin_unlock_user`); this bare form has no production
/// caller left, confirmed by a full-workspace grep, and is kept only for
/// `commands::tests::runner::lockout` and `tests/e2e/lockout.rs`'s own
/// "the same statement, without the sealed command's audit wrapper"
/// tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn admin_unlock(db: &Database, id: UserId) -> StoreResult<()> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE users SET failed_login_count = 0, mfa_failure_count = 0, locked_until = NULL, \
             updated_at = ?1 WHERE id = ?2",
            params![Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Same as [`admin_unlock`], for a caller that already holds a
/// transaction (RFC 094 U08: the sealed Class-A capability).
pub fn admin_unlock_within_tx(conn: &rusqlite::Connection, id: UserId) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE users SET failed_login_count = 0, mfa_failure_count = 0, locked_until = NULL, \
             updated_at = ?1 WHERE id = ?2",
        params![Utc::now(), id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Update a user's email address. Writes both `email` (original case)
/// and `email_normalized` (via `sui_id_shared::normalize_email`) in
/// the same statement so the two columns stay in sync.
///
/// Pass `None` to clear the email from the account.
pub async fn update_email(
    db: &Database,
    id: UserId,
    email: Option<&str>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let normalized = email.map(sui_id_shared::normalize_email);
    let email = email.map(str::to_owned);
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE users SET email = ?1, email_normalized = ?2, updated_at = ?3 WHERE id = ?4",
            params![email, normalized, now, id.to_string()],
        )?;
        if n == 0 {
            Err(StoreError::NotFound)
        } else {
            Ok(())
        }
    })
    .await
}

/// Batch-resolve user IDs to usernames (RFC 043 dashboard).
/// Unknown IDs are silently skipped.
pub async fn resolve_usernames(
    db: &Database,
    ids: &[UserId],
) -> StoreResult<std::collections::HashMap<UserId, String>> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "SELECT id, username FROM users WHERE id IN ({})",
        placeholders.join(", ")
    );
    let id_strings: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&sql)?;
        let params: Vec<rusqlite::types::Value> = id_strings
            .iter()
            .map(|s| rusqlite::types::Value::Text(s.clone()))
            .collect();
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                let id_str: String = row.get(0)?;
                let username: String = row.get(1)?;
                Ok((id_str, username))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut map = std::collections::HashMap::new();
        for (id_str, username) in rows {
            if let Ok(uid) = id_str.parse::<UserId>() {
                map.insert(uid, username);
            }
        }
        Ok(map)
    })
    .await
}

/// RFC 104 D5: batch-resolve account IDs to their username and whether
/// the account is deleted, for a page of audit rows whose target names
/// it looks up once, not once per row. Unknown IDs are silently skipped
/// — an id that matches no account at all (never existed, or the string
/// was never an id to begin with) is left unresolved, shown as its bare
/// identifier.
pub async fn resolve_account_names(
    db: &Database,
    ids: &[UserId],
) -> StoreResult<std::collections::HashMap<UserId, (String, bool)>> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "SELECT id, username, is_deleted FROM users WHERE id IN ({})",
        placeholders.join(", ")
    );
    let id_strings: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&sql)?;
        let params: Vec<rusqlite::types::Value> = id_strings
            .iter()
            .map(|s| rusqlite::types::Value::Text(s.clone()))
            .collect();
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                let id_str: String = row.get(0)?;
                let username: String = row.get(1)?;
                let is_deleted: i64 = row.get(2)?;
                Ok((id_str, username, is_deleted != 0))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut map = std::collections::HashMap::new();
        for (id_str, username, is_deleted) in rows {
            if let Ok(uid) = id_str.parse::<UserId>() {
                map.insert(uid, (username, is_deleted));
            }
        }
        Ok(map)
    })
    .await
}

/// RFC 073/155 D8: count every console account (administrator or
/// auditor, not just administrators -- D1/D8 widened this) with no
/// second factor, active and not deleted. Role is read the same way
/// [`get_role_within_tx`] does (the `is_admin` fallback for a row with
/// no `role` column value yet); the factor question goes only to
/// [`holds_second_factor`] -- RFC 155 D7's one read form -- rather than
/// a third copy of its SQL here.
pub async fn count_admins_without_mfa(db: &Database) -> StoreResult<usize> {
    let candidates: Vec<UserId> = db
        .with_read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, role, is_admin FROM users \
                 WHERE is_disabled = 0 AND is_deleted = 0",
            )?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let role_str: Option<String> = row.get(1)?;
                let is_admin: i64 = row.get(2)?;
                Ok((id, role_str, is_admin))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, role_str, is_admin) = row?;
                let role = role_str
                    .as_deref()
                    .and_then(crate::models::Role::from_db_str)
                    .unwrap_or(if is_admin != 0 {
                        crate::models::Role::Admin
                    } else {
                        crate::models::Role::User
                    });
                if role.can_read_admin()
                    && let Ok(uid) = id.parse::<UserId>()
                {
                    out.push(uid);
                }
            }
            Ok(out)
        })
        .await?;

    let mut n = 0usize;
    for uid in candidates {
        if !holds_second_factor(db, uid).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// RFC 073: True if the user has at least one MFA factor enrolled
/// (enabled TOTP secret OR any WebAuthn credential). RFC 155 D7: a thin
/// name over [`holds_second_factor`], kept for its existing callers
/// (sign-in's own check predates this RFC's unification).
pub async fn has_mfa(db: &Database, user_id: &UserId) -> StoreResult<bool> {
    holds_second_factor(db, *user_id).await
}

/// RFC 155 D7's own OR-combination (an enabled TOTP secret, or any
/// WebAuthn credential), as a pure function over the two facts rather
/// than a query -- [`holds_second_factor_within_tx`] and
/// [`holds_second_factor`] both read the two facts and return this,
/// so this is the one definition, not a second copy of it; a
/// removal-confirmation page (RFC 155 D4) calls it directly with the
/// counts the state *after* a removal would have, which neither of
/// those two can express since both read the *live* state.
pub fn holds_a_factor(totp_enabled: bool, passkey_count: usize) -> bool {
    totp_enabled || passkey_count > 0
}

/// RFC 155 D7: the one definition of "this account holds a second
/// factor" -- an enabled TOTP secret, or any WebAuthn credential --
/// read inside the caller's own transaction. Every other copy of this
/// fact (sign-in's [`has_mfa`] above, the dashboard count, the step-up
/// freshness check, the console door and commit checks) calls this or
/// [`holds_second_factor`]; a source scan
/// (`r155_*::no_factor_sql_outside_the_one_function`) fails if the raw
/// `user_totp`/`user_webauthn_credentials` SQL appears anywhere else
/// under `crates/*/src/`.
pub fn holds_second_factor_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<bool> {
    let (totp_enabled, passkey_count): (bool, i64) = conn.query_row(
        "SELECT \
            (SELECT COUNT(*) FROM user_totp WHERE user_id = ?1 AND enabled = 1) > 0, \
            (SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?1)",
        [user_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(holds_a_factor(totp_enabled, passkey_count as usize))
}

/// [`holds_second_factor_within_tx`]'s read-only sibling, for a caller (an
/// HTTP extractor, a read-only page) that isn't already inside a
/// [`Database::class_a`]/`with_tx` transaction. Its own copy of the query
/// -- `ReadConn` has no path back to a raw `&Connection`
/// ([`crate::read_conn`]'s own doc), so it cannot just call the
/// `within_tx` form -- but it is still one of exactly the two places RFC
/// 155 D7 allows this SQL; [`holds_second_factor_within_tx`] is the only
/// other one.
pub async fn holds_second_factor(db: &Database, user_id: UserId) -> StoreResult<bool> {
    let uid = user_id.to_string();
    db.with_read(move |conn| {
        let (totp_enabled, passkey_count): (bool, i64) = conn
            .prepare(
                "SELECT \
                (SELECT COUNT(*) FROM user_totp WHERE user_id = ?1 AND enabled = 1) > 0, \
                (SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?1)",
            )?
            .query_row(params![uid], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(holds_a_factor(totp_enabled, passkey_count as usize))
    })
    .await
}

/// RFC 103 D13: whether the user may receive a local password — active,
/// not deleted, `source = local`, and **no `federation_link` row** —
/// read inside the caller's transaction. A missing user is `NotFound`.
///
/// The `federation_link` check (`0.93.0` O7 §0, RFC 103 T10) is not
/// redundant with `source = local`: RFC 096-B1 stage 7's F04 stores a
/// provisioned federated user with `source = local`, so a user still
/// linked to an upstream would otherwise pass this check and receive a
/// local password that bypasses it entirely. This function has exactly
/// one caller (`commands::consume_and_reset_password`, U10/D13's own
/// completion recheck), which is why the federation check lives here
/// rather than in a sibling function.
pub fn is_active_local_within_tx(conn: &rusqlite::Connection, id: UserId) -> StoreResult<bool> {
    let (disabled, deleted, source, has_federation_link): (i64, i64, String, i64) = conn
        .query_row(
            "SELECT is_disabled, is_deleted, source, \
                    EXISTS (SELECT 1 FROM federation_link WHERE federation_link.user_id = users.id) \
             FROM users WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    Ok(disabled == 0
        && deleted == 0
        && source == crate::models::UserSource::Local.as_str()
        && has_federation_link == 0)
}

/// Same as [`is_active_local_within_tx`], without the `source = local`
/// restriction (RFC 096-B1 stage 10b, F03's own authority recheck): a
/// federated user, whether F04-provisioned or an existing local account
/// with a link, is "active" the same way — not disabled, not deleted.
/// `NotFound` if the user no longer exists at all.
pub fn is_active_within_tx(conn: &rusqlite::Connection, id: UserId) -> StoreResult<bool> {
    let (disabled, deleted): (i64, i64) = conn
        .query_row(
            "SELECT is_disabled, is_deleted FROM users WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    Ok(disabled == 0 && deleted == 0)
}

/// Every other way `user_id` can sign in, besides the federation link
/// about to be removed (`0.93.0` O7 §1). The unlink confirm page needs
/// this to state its consequence truthfully: unlinking a federation-only
/// user with none of these leaves them unable to sign in at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignInMethods {
    /// A `credentials` row — a local password.
    pub password: bool,
    /// A `user_webauthn_credentials` row — a passkey, which signs in by
    /// itself.
    pub passkeys: bool,
    /// A `federation_link` to a provider other than the one being
    /// unlinked.
    pub other_links: bool,
    /// `source` is not local (an LDAP user signs in through the
    /// directory).
    pub directory: bool,
}

impl SignInMethods {
    /// True if at least one of the four holds.
    pub fn any(&self) -> bool {
        self.password || self.passkeys || self.other_links || self.directory
    }
}

/// Read [`SignInMethods`] for `user_id`, excluding `except_provider` from
/// the federation-link count — the provider about to be unlinked, which
/// no longer binds the account once the unlink completes. `NotFound` if
/// the user does not exist.
pub async fn other_sign_in_methods(
    db: &Database,
    user_id: UserId,
    except_provider: sui_id_shared::ids::FederationProviderId,
) -> StoreResult<SignInMethods> {
    let uid = user_id.to_string();
    let except = except_provider.to_string();
    db.with_read(move |conn| {
        conn.prepare(
            "SELECT \
                EXISTS (SELECT 1 FROM credentials WHERE user_id = ?1), \
                EXISTS (SELECT 1 FROM user_webauthn_credentials WHERE user_id = ?1), \
                EXISTS (SELECT 1 FROM federation_link WHERE user_id = ?1 AND provider_id != ?2), \
                (SELECT source FROM users WHERE id = ?1) \
             FROM users WHERE id = ?1",
        )?
        .query_row(rusqlite::params![uid, except], |row| {
            let password: i64 = row.get(0)?;
            let passkeys: i64 = row.get(1)?;
            let other_links: i64 = row.get(2)?;
            let source: String = row.get(3)?;
            Ok(SignInMethods {
                password: password != 0,
                passkeys: passkeys != 0,
                other_links: other_links != 0,
                directory: source != crate::models::UserSource::Local.as_str(),
            })
        })
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })
    })
    .await
}

/// Change a user's role (RFC 071), inside a caller-owned transaction
/// (RFC 094 U05: the sealed Class-A capability). Writes both `role`
/// (new) and `is_admin` (compat shim) so old code that still reads
/// `is_admin` continues to work until migration 0029 drops the column.
///
/// Cycle J stage 10 (fix round): this doc comment's own attribution had
/// drifted onto `is_active_local_within_tx`, above, sometime before
/// this stage — fixed here rather than left, while already touching
/// this exact function pair. The bare async `set_role` this replaced
/// had no caller anywhere, including tests, so it is deleted rather
/// than kept alongside this one.
pub fn set_role_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    role: crate::models::Role,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET role = ?2, is_admin = ?3, updated_at = datetime('now') \
         WHERE id = ?1 AND is_deleted = 0",
        params![
            user_id.to_string(),
            role.as_str().to_owned(),
            role.is_admin() as i64
        ],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Read a user's current role inside a caller-owned transaction. Used by
/// U05's guarded recheck: the role a command branches on must be read
/// from the same transaction that performs the change, not from a value
/// the caller resolved before acquiring the writer (RFC 094 "racy state
/// is rechecked inside the transaction").
/// What U37 (issue a recovery link) needs to know about its target, read
/// inside its transaction (RFC 103 D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryTarget {
    pub role: crate::models::Role,
    pub source: crate::models::UserSource,
    pub is_disabled: bool,
    pub is_deleted: bool,
    /// The account has never held a credential **and** has never signed in
    /// (RFC 115 D10): `NOT EXISTS credentials AND last_login_at IS NULL`. Read
    /// in the same statement as the rest, so it is the same fresh read D5
    /// already performs. Credential rows are never deleted, so a live
    /// account can never satisfy it. The `last_login_at` clause is not
    /// redundant: it keeps the rule correct if a later RFC introduces
    /// passwordless local accounts, where "no credential row" would stop
    /// meaning "never activated".
    pub never_activated: bool,
    /// The account has **ever** had a password-reset or recovery token, of any
    /// kind and in any state (RFC 115 D11). Read in the same statement as the
    /// rest; with `never_activated` it decides whether a link is provisioning.
    pub has_any_token: bool,
    /// The account has at least one `federation_link` row (RFC 103 T10,
    /// `0.93.0` O7 §0). Read in the same statement, never from `source`:
    /// RFC 096-B1 stage 7's F04 stores a provisioned federated user with
    /// `source = local` (the legacy path it replaced used `ldap`), so
    /// `source` alone cannot distinguish a federated account any more --
    /// the same reason `step_up::first_factor_proof` reads the link
    /// first.
    pub has_federation_link: bool,
}

/// Read the target's role, source and state, including a deleted user (which
/// U37 refuses explicitly rather than reporting as unknown). `NotFound` if
/// there is no such user.
pub fn recovery_target_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<RecoveryTarget> {
    conn.query_row(
        "SELECT role, is_admin, source, is_disabled, is_deleted, \
                (NOT EXISTS (SELECT 1 FROM credentials WHERE credentials.user_id = users.id) \
                 AND last_login_at IS NULL), \
                EXISTS (SELECT 1 FROM password_reset_tokens WHERE password_reset_tokens.user_id = users.id), \
                EXISTS (SELECT 1 FROM federation_link WHERE federation_link.user_id = users.id) \
         FROM users WHERE id = ?1",
        [user_id.to_string()],
        |row| {
            let role_str: Option<String> = row.get(0)?;
            let is_admin: i64 = row.get(1)?;
            let source: String = row.get(2)?;
            let is_disabled: i64 = row.get(3)?;
            let is_deleted: i64 = row.get(4)?;
            let never_activated: i64 = row.get(5)?;
            let has_any_token: i64 = row.get(6)?;
            let has_federation_link: i64 = row.get(7)?;
            Ok(RecoveryTarget {
                role: role_str
                    .as_deref()
                    .and_then(crate::models::Role::from_db_str)
                    .unwrap_or(if is_admin != 0 {
                        crate::models::Role::Admin
                    } else {
                        crate::models::Role::User
                    }),
                // An unrecognised source is treated as not local: refused.
                source: crate::models::UserSource::parse(&source)
                    .unwrap_or(crate::models::UserSource::Ldap),
                is_disabled: is_disabled != 0,
                is_deleted: is_deleted != 0,
                never_activated: never_activated != 0,
                has_any_token: has_any_token != 0,
                has_federation_link: has_federation_link != 0,
            })
        },
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

pub fn get_role_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<crate::models::Role> {
    conn.query_row(
        "SELECT role, is_admin FROM users WHERE id = ?1 AND is_deleted = 0",
        [user_id.to_string()],
        |row| {
            let role_str: Option<String> = row.get(0)?;
            let is_admin: i64 = row.get(1)?;
            Ok(role_str
                .as_deref()
                .and_then(crate::models::Role::from_db_str)
                .unwrap_or(if is_admin != 0 {
                    crate::models::Role::Admin
                } else {
                    crate::models::Role::User
                }))
        },
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// RFC 150 U38: the user's current display name and directory source,
/// read from the same transaction the change itself runs in — the race
/// `get_role_within_tx`'s own doc comment names does not apply here (no
/// count is derived from this read), but the shape matches it, so U38's
/// directory refusal and old-value attribute come from one query.
pub fn get_display_name_and_source_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<(Option<String>, crate::models::UserSource)> {
    conn.query_row(
        "SELECT display_name, source FROM users WHERE id = ?1 AND is_deleted = 0",
        [user_id.to_string()],
        |row| {
            let display_name: Option<String> = row.get(0)?;
            let source: String = row.get(1)?;
            Ok((
                display_name,
                crate::models::UserSource::parse(&source).unwrap_or_default(),
            ))
        },
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// RFC 150 U38. `display_name` trimmed and empty means *none* is the
/// caller's job (`crate::commands::change_user_display_name`), matching
/// `CreateUserSpec`'s own contract — this just writes what it is given.
pub fn set_display_name_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    display_name: Option<&str>,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET display_name = ?2, updated_at = datetime('now') \
         WHERE id = ?1 AND is_deleted = 0",
        params![user_id.to_string(), display_name],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 150 U39: the user's current preferred language, read from the
/// same transaction the change runs in, so old/new are attributed from
/// one consistent snapshot.
pub fn get_preferred_lang_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<Option<String>> {
    conn.query_row(
        "SELECT preferred_lang FROM users WHERE id = ?1 AND is_deleted = 0",
        [user_id.to_string()],
        |row| row.get(0),
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// RFC 150 U39, the sealed-transaction form of [`set_preferred_lang`].
pub fn set_preferred_lang_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    lang: Option<&str>,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET preferred_lang = ?2, updated_at = datetime('now') \
         WHERE id = ?1 AND is_deleted = 0",
        params![user_id.to_string(), lang],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 150 U40: the user's current username and directory source, read
/// from the same transaction the rename runs in -- same shape as
/// [`get_display_name_and_source_within_tx`], for the same reason (the
/// directory refusal and the old-value attribute come from one query).
pub fn get_username_and_source_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<(String, crate::models::UserSource)> {
    conn.query_row(
        "SELECT username, source FROM users WHERE id = ?1 AND is_deleted = 0",
        [user_id.to_string()],
        |row| {
            let username: String = row.get(0)?;
            let source: String = row.get(1)?;
            Ok((
                username,
                crate::models::UserSource::parse(&source).unwrap_or_default(),
            ))
        },
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// RFC 150 U40. `new_username` is already trimmed and checked non-free
/// by the caller (`crate::commands::change_username`); this just writes
/// what it is given.
pub fn set_username_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    new_username: &str,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET username = ?2, updated_at = datetime('now') \
         WHERE id = ?1 AND is_deleted = 0",
        params![user_id.to_string(), new_username],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// `U44` (RFC 101 series 2): write the confirmed new address, and verify
/// it in the same statement — confirming *is* D1's proof, the same
/// reasoning R3's `set_email_verified_within_tx` applies to the address
/// already on the account. Unlike that function, `email_verified_address`
/// is set from the caller's own `new_address_normalized`, not read back
/// from the row: this statement is what makes it the row's
/// `email_normalized` in the first place, so there is nothing to read
/// back yet.
///
/// A `UNIQUE` violation on `idx_users_email_normalized` (the new address
/// was taken by another account since the request was issued) surfaces
/// as [`StoreError::Conflict`], not swallowed — `U44`'s own transaction
/// is what lets the index decide (dispatch §3.4 step 3), and its caller
/// maps `Conflict` to the request's own cancellation, a plain write
/// outside this transaction (mirroring `email_verification_tokens::
/// revoke`'s relationship to `U42`/`U43`).
pub fn set_email_change_confirmed_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    new_address: &str,
    new_address_normalized: &str,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let rows = conn
        .execute(
            "UPDATE users SET email = ?2, email_normalized = ?3, email_verified_at = ?4, \
             email_verified_address = ?3, updated_at = ?4 WHERE id = ?1",
            params![
                user_id.to_string(),
                new_address,
                new_address_normalized,
                now
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Conflict
            }
            other => StoreError::from(other),
        })?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// U42 (RFC 101 R3): mark the account's *current* address verified.
/// `email_verified_address` is set to `email_normalized` itself, not a
/// value the caller passes in — U42's own guarded consume
/// (`email_verification_tokens::mark_consumed_within_tx`) already proved,
/// inside this same transaction, that the token's `address_normalized`
/// equals the row's current `email_normalized`; reading it back from the
/// row here, rather than threading it through as a second argument, makes
/// the two columns agree by construction instead of by two callers
/// staying in sync.
pub fn set_email_verified_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
    verified_at: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET email_verified_at = ?2, email_verified_address = email_normalized \
         WHERE id = ?1",
        params![user_id.to_string(), verified_at],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 150 U41: release a deleted user's name by giving the row its
/// own id as a username instead -- the architect's decision. The
/// column is `NOT NULL UNIQUE`; a UUID is unique by construction and
/// unattainable by a human typing a name, so it can never collide with
/// a real request and never needs releasing itself. Only ever applied
/// to a row `username_state_within_tx` already found deleted.
pub fn release_deleted_users_name_within_tx(
    conn: &rusqlite::Connection,
    user_id: UserId,
) -> StoreResult<()> {
    let rows = conn.execute(
        "UPDATE users SET username = ?1 WHERE id = ?1 AND is_deleted = 1",
        [user_id.to_string()],
    )?;
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 071: Count non-deleted users whose role = 'admin'.
/// Used by the last-admin safeguard before a demotion is permitted.
pub async fn count_admins(db: &Database) -> StoreResult<usize> {
    db.with_read(move |conn| {
        let n: i64 = conn
            .prepare("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0")?
            .query_row([], |row| row.get(0))?;
        Ok(n as usize)
    })
    .await
}

/// Same as [`count_admins`] but runs inside a caller-owned transaction
/// (RFC 094 U05: the racy last-admin count must be read from the same
/// transaction that performs the demotion, not from a pre-transaction
/// snapshot — see [`get_role_within_tx`]'s doc comment).
pub fn count_admins_within_tx(conn: &rusqlite::Connection) -> StoreResult<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0",
        [],
        |row| row.get(0),
    )?;
    Ok(n as usize)
}

// ── RFC 005: LDAP shadow-row management ──────────────────────────────────────

/// Find a user by their external stable identity (RFC 005).
///
/// Used during the LDAP auth cascade to detect whether a shadow row already
/// exists for an externally-authenticated user before creating one.
pub async fn find_by_external_stable_id(
    db: &Database,
    source: &crate::models::UserSource,
    external_stable_id: &str,
) -> StoreResult<UserRow> {
    let source_str = source.as_str().to_owned();
    let eid = external_stable_id.to_owned();
    db.with_read(move |conn| {
        conn.prepare(&format!(
            "{SELECT_USER} WHERE source = ?1 AND external_stable_id = ?2"
        ))?
        .query_row(rusqlite::params![source_str, eid], map_row)
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })
    })
    .await
}

/// Data required to create or update an LDAP shadow row (RFC 005).
pub struct LdapShadowData {
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub external_stable_id: String,
}

/// Create a new LDAP shadow row or update display fields on an existing one.
///
/// **Create path** (first sign-in): inserts a `source='ldap'` user with no
/// `credentials` row.  The caller must never call `credentials::create` for
/// this user (P5).
///
/// **Update path** (subsequent sign-in, same `external_stable_id`): refreshes
/// `display_name` and `email` if they have changed upstream.  The `source`
/// column is never changed.
///
/// Returns the `UserId` of the shadow row (new or existing).
pub async fn upsert_ldap_shadow(
    db: &Database,
    data: LdapShadowData,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<UserId> {
    db.with_conn(move |conn| upsert_shadow(conn, &data, None, now))
        .await
}

/// [`upsert_ldap_shadow`] on the caller's transaction (RFC 102 L03, which
/// subsumes the manifest's U26).
///
/// `id` is the id the caller resolved before the transaction (the
/// sign-in's actor). An existing shadow row with another id is `NotFound`,
/// and a new row is created with exactly that id.
pub fn upsert_ldap_shadow_within_tx(
    conn: &rusqlite::Connection,
    data: &LdapShadowData,
    id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<UserId> {
    upsert_shadow(conn, data, Some(id), now)
}

/// The shared upsert. `expected_id` is `None` only for the raw async
/// upsert, whose callers (the directory MFA branch, federation
/// provisioning) do not resolve an id first.
fn upsert_shadow(
    conn: &rusqlite::Connection,
    data: &LdapShadowData,
    expected_id: Option<UserId>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<UserId> {
    use rusqlite::OptionalExtension;
    let source_str = crate::models::UserSource::Ldap.as_str();
    let existing: Option<(String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT id, display_name, email FROM users \
             WHERE source = ?1 AND external_stable_id = ?2",
            rusqlite::params![source_str, data.external_stable_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    match existing {
        Some((id_str, display_name, email)) => {
            let id: UserId = id_str
                .parse()
                .map_err(|_| StoreError::Integrity(format!("malformed user id {id_str:?}")))?;
            if expected_id.is_some_and(|expected| expected != id) {
                return Err(StoreError::NotFound);
            }
            // Update display fields if anything changed upstream.
            if display_name != data.display_name || email.as_deref() != data.email.as_deref() {
                let email_norm = data.email.as_deref().map(sui_id_shared::normalize_email);
                conn.execute(
                    "UPDATE users SET display_name = ?1, email = ?2, \
                     email_normalized = ?3, updated_at = ?4 WHERE id = ?5",
                    rusqlite::params![data.display_name, data.email, email_norm, now, id_str],
                )?;
            }
            Ok(id)
        }
        None => {
            // First sign-in: create a password-less shadow row. RFC 150
            // §2: the merged resolver (`crate::federation_identity::
            // resolve_shadow_username`, in the `sui-id` crate) already
            // picked a free name; this is the same defensive backstop
            // U38's own in-transaction LDAP check is -- a resolver
            // race, not the expected path.
            if !matches!(
                username_state_within_tx(conn, &data.username)?,
                UsernameState::Free
            ) {
                return Err(StoreError::Conflict);
            }
            let new_id = match expected_id {
                Some(id) => id,
                None => UserId::new(),
            };
            let email_norm = data.email.as_deref().map(sui_id_shared::normalize_email);
            conn.execute(
                "INSERT INTO users \
                 (id, username, display_name, is_admin, role, is_disabled, is_deleted, \
                  user_uuid, failed_login_count, email, email_normalized, \
                  source, external_stable_id, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, 0, 'user', 0, 0, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    new_id.to_string(),
                    data.username,
                    data.display_name,
                    uuid::Uuid::new_v4().to_string(),
                    data.email,
                    email_norm,
                    source_str,
                    data.external_stable_id,
                    now,
                    now,
                ],
            )?;
            Ok(new_id)
        }
    }
}

/// RFC 102 L04: the bookkeeping of a federated sign-in, on the caller's
/// transaction. Re-reads the user as active (not disabled, not deleted;
/// otherwise `NotFound`, nothing written) and sets `last_login_at`.
pub fn record_federated_login_within_tx(
    conn: &rusqlite::Connection,
    id: UserId,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE users SET last_login_at = ?1 \
         WHERE id = ?2 AND is_disabled = 0 AND is_deleted = 0",
        rusqlite::params![now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

// ── RFC 005: shadow row tests ─────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests_rfc005;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests_o7_sign_in_methods;
