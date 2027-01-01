//! `smtp_config` table — singleton row, see migration 0014.
//!
//! The row is keyed on the literal string `'singleton'`. Reads use
//! `get()` (returns `Option`); writes use `upsert()` (insert or
//! update by primary key).

use crate::{
    Database, StoreError, StoreResult,
    crypto::MasterKey,
    models::{SmtpConfigRow, SmtpTlsMode},
};
use chrono::{DateTime, Utc};
use crate::sql::params;

const SINGLETON_ID: &str = "singleton";

/// AAD for the password seal/open. Distinct from any other column
/// AAD in the schema, so a sealed value cannot be cross-fed to a
/// different column even if the master key were misused.
pub const SMTP_PASSWORD_AAD: &[u8] = b"smtp.password";

fn map_row(row: &crate::sql::Row<'_>) -> crate::sql::Result<SmtpConfigRow> {
    let tls_mode_str: String = row.get(3)?;
    let tls_mode = SmtpTlsMode::parse(&tls_mode_str).ok_or_else(|| {
        crate::sql::Error::FromSqlConversionFailure(
            3,
            crate::sql::types::Type::Text,
            Box::new(StoreError::Integrity(format!(
                "unknown smtp_config.tls_mode value: {tls_mode_str}"
            ))),
        )
    })?;
    Ok(SmtpConfigRow {
        enabled: row.get::<_, i64>(1)? != 0,
        host: row.get(2)?,
        port: row.get::<_, i64>(4)? as u16,
        tls_mode,
        username: row.get(5)?,
        password_enc: row.get::<_, Option<Vec<u8>>>(6)?,
        from_address: row.get(7)?,
        from_name: row.get(8)?,
        base_url: row.get(9)?,
        created_at: row.get::<_, DateTime<Utc>>(10)?,
        updated_at: row.get::<_, DateTime<Utc>>(11)?,
    })
}

const SELECT_COLUMNS: &str = "id, enabled, host, tls_mode, port, username, \
                              password_enc, from_address, from_name, base_url, \
                              created_at, updated_at";

/// Fetch the current SMTP configuration, if any.
pub async fn get(db: &Database) -> StoreResult<Option<SmtpConfigRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLUMNS} FROM smtp_config WHERE id = ?1"
        ))?;
        let res = stmt.query_row([SINGLETON_ID], map_row);
        match res {
            Ok(row) => Ok(Some(row)),
            Err(crate::sql::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

/// Insert or update the singleton SMTP configuration row.
///
/// Always writes `id = 'singleton'`; the row's primary key is
/// fixed by the schema's CHECK constraint.
///
/// Cycle J stage 10 (fix round): no production caller anywhere (full
/// workspace grep) -- the "direct (no-pending-change) settings-save
/// path" [`upsert_within_tx`]'s own doc comment once named no longer
/// exists; every SMTP config change goes through the pending-change
/// flow now. Kept behind `test-support`: callers span this crate's own
/// `commands::tests::runner::master_key` and several of `sui-id`'s
/// e2e suites.
#[cfg(any(test, feature = "test-support"))]
pub async fn upsert(db: &Database, row: &SmtpConfigRow) -> StoreResult<()> {
    let row = row.clone();
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT INTO smtp_config(id, enabled, host, port, tls_mode, username, \
                                      password_enc, from_address, from_name, base_url, \
                                      created_at, updated_at) \
             VALUES('singleton', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(id) DO UPDATE SET \
                enabled = excluded.enabled, \
                host = excluded.host, \
                port = excluded.port, \
                tls_mode = excluded.tls_mode, \
                username = excluded.username, \
                password_enc = excluded.password_enc, \
                from_address = excluded.from_address, \
                from_name = excluded.from_name, \
                base_url = excluded.base_url, \
                updated_at = excluded.updated_at",
            params![
                row.enabled as i64,
                row.host,
                row.port as i64,
                row.tls_mode.as_str(),
                row.username,
                row.password_enc,
                row.from_address,
                row.from_name,
                row.base_url,
                row.created_at,
                row.updated_at,
            ],
        )?;
        Ok(())
    })
    .await
}

/// RFC 094 M2b stage 2, S08: the same upsert as [`upsert`], run inside a
/// caller-supplied transaction. `commands::apply_pending_settings_change`
/// is the only sealed caller, and -- measured in cycle J stage 10's fix
/// round -- the only caller of any kind in production: [`upsert`] has
/// none, and is kept only for test seeding. Measured before this stage:
/// no `_within_tx` form existed here at all.
pub fn upsert_within_tx(tx: &crate::sql::Transaction<'_>, row: &SmtpConfigRow) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO smtp_config(id, enabled, host, port, tls_mode, username, \
                                  password_enc, from_address, from_name, base_url, \
                                  created_at, updated_at) \
         VALUES('singleton', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(id) DO UPDATE SET \
            enabled = excluded.enabled, \
            host = excluded.host, \
            port = excluded.port, \
            tls_mode = excluded.tls_mode, \
            username = excluded.username, \
            password_enc = excluded.password_enc, \
            from_address = excluded.from_address, \
            from_name = excluded.from_name, \
            base_url = excluded.base_url, \
            updated_at = excluded.updated_at",
        params![
            row.enabled as i64,
            row.host,
            row.port as i64,
            row.tls_mode.as_str(),
            row.username,
            row.password_enc,
            row.from_address,
            row.from_name,
            row.base_url,
            row.created_at,
            row.updated_at,
        ],
    )?;
    Ok(())
}

/// Decrypt the SMTP password using the supplied master key.
/// Returns `None` if the row has no password set (relay does
/// not require authentication).
pub async fn decrypt_password(
    row: &SmtpConfigRow,
    master_key: &MasterKey,
) -> StoreResult<Option<String>> {
    let Some(ct) = row.password_enc.as_deref() else {
        return Ok(None);
    };
    let plaintext = crate::crypto::open(master_key, ct, SMTP_PASSWORD_AAD)?;
    let s = String::from_utf8(plaintext).map_err(|_| StoreError::Crypto)?;
    Ok(Some(s))
}

/// Seal an SMTP password for storage. Returns the ciphertext bytes
/// suitable for `SmtpConfigRow.password_enc`.
pub async fn seal_password(plaintext: &str, master_key: &MasterKey) -> StoreResult<Vec<u8>> {
    crate::crypto::seal(master_key, plaintext.as_bytes(), SMTP_PASSWORD_AAD)
}

/// Re-seal the singleton `password_enc` (if present) under
/// `new_key`. Returns 1 if a password was re-sealed, 0 if none
/// is configured. Used by master-key rotation; does not commit.
pub fn reseal_all(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let row: Option<Vec<u8>> = tx
        .query_row(
            "SELECT password_enc FROM smtp_config WHERE id = 'singleton'",
            [],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .or_else(|e| match e {
            crate::sql::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(enc) = row else {
        return Ok(crate::sealed_columns::ResealCounts::resealed(0));
    };
    let plain = crate::crypto::open(old_key, &enc, SMTP_PASSWORD_AAD)?;
    let resealed = crate::crypto::seal(new_key, &plain, SMTP_PASSWORD_AAD)?;
    tx.execute(
        "UPDATE smtp_config SET password_enc = ?1 WHERE id = 'singleton'",
        crate::sql::params![resealed],
    )?;
    Ok(crate::sealed_columns::ResealCounts::resealed(1))
}

/// RFC 100 stage 1: the sealed `password_enc` value and its AAD, for the
/// startup key check's "open one sealed row" step — see
/// `signing_keys::first_for_key_check`'s doc comment for the shared
/// rationale. The singleton row's `password_enc` is nullable (no SMTP
/// configured yet), so a present row with a `NULL` password does not
/// count as a sealed row — `reseal_all` makes exactly this same
/// distinction just above.
pub fn first_for_key_check(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    use crate::sql::OptionalExtension;
    let row: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT password_enc FROM smtp_config WHERE id = 'singleton'",
            [],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?;
    Ok(row.flatten().map(|enc| (enc, SMTP_PASSWORD_AAD.to_vec())))
}

#[cfg(test)]
mod tests;
