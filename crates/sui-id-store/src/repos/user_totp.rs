//! TOTP enrolment and lookup.
//!
//! Two encrypted columns: `secret_enc` (the TOTP secret) and
//! `recovery_codes_enc` (a JSON array of Argon2id hashes). Both are
//! sealed under the master key by the application layer using the same
//! XChaCha20-Poly1305 helper as every other encrypted column. The
//! plaintext does not appear in the row.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::UserTotpRow;
use chrono::{DateTime, Utc};
use crate::sql::{OptionalExtension, params};
use sui_id_shared::ids::UserId;

const AAD: &[u8] = b"sui-id/user_totp/v1";
const RECOVERY_AAD: &[u8] = b"sui-id/user_totp/recovery/v1";

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<UserTotpRow> {
    let id_str: String = row.get(0)?;
    Ok(UserTotpRow {
        user_id: id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        secret_enc: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        recovery_codes_enc: row.get(3)?,
        last_used_step: row.get(4)?,
        created_at: row.get::<_, DateTime<Utc>>(5)?,
        confirmed_at: row.get::<_, Option<DateTime<Utc>>>(6)?,
    })
}

const SELECT: &str = "SELECT user_id, secret_enc, enabled, recovery_codes_enc, \
                      last_used_step, created_at, confirmed_at FROM user_totp";

pub async fn get(db: &Database, user_id: UserId) -> StoreResult<Option<UserTotpRow>> {
    db.with_read(move |conn| {
        Ok(conn
            .prepare(&format!("{SELECT} WHERE user_id = ?1"))?
            .query_row([user_id.to_string()], map)
            .optional()?)
    })
    .await
}

/// Same as [`get`], on the caller's own transaction (RFC 096-B1 stage
/// 10b, F03: the authoritative, durable re-read `last_used_step`/
/// `recovery_codes_enc` freshness checks run against, inside the same
/// transaction that then consumes the proof — no gap between the read
/// and the write for a concurrent consumer to land in).
pub fn get_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
) -> StoreResult<Option<UserTotpRow>> {
    Ok(conn
        .prepare(&format!("{SELECT} WHERE user_id = ?1"))?
        .query_row([user_id.to_string()], map)
        .optional()?)
}

/// Insert (or replace) a TOTP enrolment for the user. Used by both the
/// initial unconfirmed insert and by the "regenerate secret" path.
pub async fn upsert_pending(
    db: &Database,
    user_id: UserId,
    plaintext_secret: &[u8],
) -> StoreResult<()> {
    let enc = crate::crypto::seal(db.key(), plaintext_secret, AAD)?;
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO user_totp \
             (user_id, secret_enc, enabled, recovery_codes_enc, last_used_step, created_at, confirmed_at) \
             VALUES (?1, ?2, 0, NULL, 0, ?3, NULL)",
            params![user_id.to_string(), enc, Utc::now()],
        )?;
        Ok(())
    }).await
}

/// Insert an already-confirmed TOTP enrolment directly, bypassing
/// `confirm_enrollment`/U12's step-up proof and audit record. RFC 155's
/// dev-mode factor seeding (item 9) is the one caller: a developer-
/// chosen starting condition, not an administrator's decision about
/// it -- the same reasoning `server_settings::update_hibp_mode`'s own
/// dev-mode caller already gives for its direct write. No recovery
/// codes are generated; a seeded account that needs them regenerates
/// for real, through U14. This is a write, not a read of "does this
/// account hold a factor", so it is not one of RFC 155 D7's two
/// allowed readers and the source scan does not look for it.
pub async fn seed_enabled(
    db: &Database,
    user_id: UserId,
    plaintext_secret: &[u8],
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let enc = crate::crypto::seal(db.key(), plaintext_secret, AAD)?;
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO user_totp \
             (user_id, secret_enc, enabled, recovery_codes_enc, last_used_step, created_at, confirmed_at) \
             VALUES (?1, ?2, 1, NULL, 0, ?3, ?3)",
            params![user_id.to_string(), enc, now],
        )?;
        Ok(())
    })
    .await
}

/// Decrypt and return the raw TOTP secret. Caller must zero the buffer.
pub async fn decrypt_secret(db: &Database, row: &UserTotpRow) -> StoreResult<Vec<u8>> {
    crate::crypto::open(db.key(), &row.secret_enc, AAD)
}

/// Mark the enrolment as confirmed and store the (already-hashed) recovery
/// codes JSON. Atomic — the user is only "MFA enabled" once both fields
/// are written.
///
/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `confirm_with_recovery_within_tx`, U12's own). Kept behind
/// `test-support`: callers span `sui-id-core`'s `authn::step_up` tests,
/// this crate's own `commands::tests::runner::{federation,login,mfa}`,
/// and several of `sui-id`'s e2e suites.
#[cfg(any(test, feature = "test-support"))]
pub async fn confirm_with_recovery(
    db: &Database,
    user_id: UserId,
    recovery_codes_json_plain: &[u8],
) -> StoreResult<()> {
    let enc = crate::crypto::seal(db.key(), recovery_codes_json_plain, RECOVERY_AAD)?;
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE user_totp SET enabled = 1, recovery_codes_enc = ?1, confirmed_at = ?2 \
             WHERE user_id = ?3",
            params![enc, Utc::now(), user_id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Seal a recovery-codes JSON blob for storage. Sealing needs only the key,
/// so callers do it before opening a transaction.
pub fn seal_recovery_codes(
    db: &Database,
    recovery_codes_json_plain: &[u8],
) -> StoreResult<Vec<u8>> {
    crate::crypto::seal(db.key(), recovery_codes_json_plain, RECOVERY_AAD)
}

/// [`confirm_with_recovery`] inside a caller-owned transaction, with the
/// recovery codes already sealed, and the replay cursor advanced in the
/// same statement.
pub fn confirm_with_recovery_within_tx(
    tx: &crate::sql::Transaction<'_>,
    user_id: UserId,
    sealed_recovery_codes: &[u8],
    last_used_step: i64,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE user_totp SET enabled = 1, recovery_codes_enc = ?1, confirmed_at = ?2, \
         last_used_step = ?3 WHERE user_id = ?4 AND enabled = 0",
        params![
            sealed_recovery_codes,
            Utc::now(),
            last_used_step,
            user_id.to_string()
        ],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// [`set_recovery_codes`] inside a caller-owned transaction, with the blob
/// already sealed. Only an enabled enrolment has recovery codes to replace.
pub fn set_recovery_codes_within_tx(
    tx: &crate::sql::Transaction<'_>,
    user_id: UserId,
    sealed_recovery_codes: &[u8],
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE user_totp SET recovery_codes_enc = ?1 WHERE user_id = ?2 AND enabled = 1",
        params![sealed_recovery_codes, user_id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 102 L02: advance the TOTP replay cursor to `step`, only forwards.
/// Zero rows (the step was already used, or a later one was stored first,
/// or TOTP is not enabled) is `NotFound`, so one code cannot complete two
/// sign-ins and the stored step never moves backwards.
pub fn advance_last_used_step_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    step: i64,
) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE user_totp SET last_used_step = ?1 \
         WHERE user_id = ?2 AND enabled = 1 AND last_used_step < ?1",
        params![step, user_id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 102 L02: replace the sealed recovery-code blob only if it is still
/// the one the caller matched against (compare-and-swap on the
/// ciphertext). Zero rows is `NotFound`, so one recovery code cannot be
/// spent twice.
pub fn swap_recovery_codes_within_tx(
    conn: &crate::sql::Connection,
    user_id: UserId,
    expected_sealed: &[u8],
    new_sealed: &[u8],
) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE user_totp SET recovery_codes_enc = ?1 \
         WHERE user_id = ?2 AND enabled = 1 AND recovery_codes_enc = ?3",
        params![new_sealed, user_id.to_string(), expected_sealed],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    // RFC 006: counted by the caller, after its own transaction commits
    // (this function runs inside one, via `*_within_tx`) -- not here.
    Ok(())
}

/// Decrypt the recovery codes JSON. Returns `None` when the user has
/// never confirmed enrolment.
pub async fn decrypt_recovery_codes(
    db: &Database,
    row: &UserTotpRow,
) -> StoreResult<Option<Vec<u8>>> {
    match &row.recovery_codes_enc {
        Some(blob) => Ok(Some(crate::crypto::open(db.key(), blob, RECOVERY_AAD)?)),
        None => Ok(None),
    }
}

/// Replace the recovery codes blob (used when the user regenerates them
/// after MFA is already enabled).
///
/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `set_recovery_codes_within_tx`, U14's own). Kept for this crate's own
/// `commands::tests::runner::master_key`'s in-crate test seeding.
#[cfg(test)]
pub async fn set_recovery_codes(
    db: &Database,
    user_id: UserId,
    recovery_codes_json_plain: &[u8],
) -> StoreResult<()> {
    let enc = crate::crypto::seal(db.key(), recovery_codes_json_plain, RECOVERY_AAD)?;
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE user_totp SET recovery_codes_enc = ?1 WHERE user_id = ?2",
            params![enc, user_id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// Same mutation as the pre-cycle-I-stage-2 `delete` (removed — its one
/// caller, `authn::mfa::disable`, now goes through the sealed
/// `commands::disable_totp`), for a caller that already holds a
/// transaction (RFC 094 U07: the sealed Class-A capability). Returns
/// `true` if a row was removed, `false` if the user had none — unlike
/// [`delete`], absence is not an error here: "no TOTP enrollment to
/// remove" is a routine, expected outcome of an MFA reset, not a failure
/// that should abort the surrounding transaction.
pub fn delete_within_tx(conn: &crate::sql::Connection, user_id: UserId) -> StoreResult<bool> {
    let n = conn.execute(
        "DELETE FROM user_totp WHERE user_id = ?1",
        [user_id.to_string()],
    )?;
    Ok(n > 0)
}

/// Re-seal every `secret_enc` row under `new_key`. Used by master-key
/// rotation through the [`crate::sealed_columns`] registry; does not
/// commit. Split from `recovery_codes_enc`'s own
/// [`reseal_all_recovery`] (held finding R) so each registered column
/// has one resealer with a uniform signature.
pub fn reseal_all_secret(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let rows: Vec<(String, Vec<u8>)> = {
        let mut stmt = tx.prepare("SELECT user_id, secret_enc FROM user_totp")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<crate::sql::Result<_>>()?
    };
    let mut count = 0u64;
    for (user_id, enc) in rows {
        let plain = crate::crypto::open(old_key, &enc, AAD)?;
        let resealed = crate::crypto::seal(new_key, &plain, AAD)?;
        tx.execute(
            "UPDATE user_totp SET secret_enc = ?1 WHERE user_id = ?2",
            crate::sql::params![resealed, user_id],
        )?;
        count += 1;
    }
    Ok(crate::sealed_columns::ResealCounts::resealed(count))
}

/// Re-seal every non-`NULL` `recovery_codes_enc` row under `new_key`.
/// See [`reseal_all_secret`].
pub fn reseal_all_recovery(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let rows: Vec<(String, Vec<u8>)> = {
        let mut stmt = tx.prepare(
            "SELECT user_id, recovery_codes_enc FROM user_totp \
             WHERE recovery_codes_enc IS NOT NULL",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<crate::sql::Result<_>>()?
    };
    let mut count = 0u64;
    for (user_id, enc) in rows {
        let plain = crate::crypto::open(old_key, &enc, RECOVERY_AAD)?;
        let resealed = crate::crypto::seal(new_key, &plain, RECOVERY_AAD)?;
        tx.execute(
            "UPDATE user_totp SET recovery_codes_enc = ?1 WHERE user_id = ?2",
            crate::sql::params![resealed, user_id],
        )?;
        count += 1;
    }
    Ok(crate::sealed_columns::ResealCounts::resealed(count))
}

/// RFC 100 stage 1: one sealed `secret_enc` value and its AAD, for the
/// startup key check's "open one sealed row" step — see
/// `signing_keys::first_for_key_check`'s doc comment for the shared
/// rationale.
pub fn first_for_key_check_secret(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    conn.query_row("SELECT secret_enc FROM user_totp LIMIT 1", [], |r| {
        r.get::<_, Vec<u8>>(0)
    })
    .optional()
    .map(|opt| opt.map(|enc| (enc, AAD.to_vec())))
}

/// Held finding R (RFC 100's six-table reseal missed this second column):
/// one sealed `recovery_codes_enc` value and its AAD, for the same
/// purpose as [`first_for_key_check_secret`]. Nullable — a user who
/// enrolled TOTP but never generated recovery codes has none.
pub fn first_for_key_check_recovery(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    conn.query_row(
        "SELECT recovery_codes_enc FROM user_totp WHERE recovery_codes_enc IS NOT NULL LIMIT 1",
        [],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map(|opt| opt.map(|enc| (enc, RECOVERY_AAD.to_vec())))
}
