//! Signing key storage. Private key bytes are sealed with the master key.
//!
//! RFC 152 D5 (Q7): which key signs, which are published but not yet
//! signing, and which have retired is never stored — [`choose_signer`]
//! and [`derive_state`] compute it fresh from `created_at` and the
//! moment asked, every time.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::SigningKeyRow;
use chrono::{DateTime, Duration, Utc};
use crate::sql::params;
use sui_id_shared::api::SigningKeyState;
use sui_id_shared::ids::SigningKeyId;

const AAD: &[u8] = b"sui-id/signing_key/v1";

/// How long a newly rotated key must be published in JWKS before
/// anything signs with it, and how long a retired key's own signatures
/// must still verify before it may be deleted (RFC 152 D5, Q7).
pub const JWKS_MAX_AGE_SECS: i64 = 300;

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<SigningKeyRow> {
    Ok(SigningKeyRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        algorithm: row.get(1)?,
        private_key_enc: row.get(2)?,
        public_key: row.get(3)?,
        created_at: row.get::<_, DateTime<Utc>>(4)?,
    })
}

/// Which of `keys` is signing right now: the newest key old enough
/// (`created_at <= now - JWKS_MAX_AGE_SECS`), or, if none qualifies —
/// a fresh install with only its first key, say — the oldest key, so
/// there is always exactly one signer.
///
/// `keys` must be non-empty: a running server always has at least one
/// (RFC 147 §2); every caller reads them from such a database.
pub fn choose_signer(keys: &[SigningKeyRow], now: DateTime<Utc>) -> &SigningKeyRow {
    let threshold = Duration::seconds(JWKS_MAX_AGE_SECS);
    keys.iter()
        .filter(|k| now - k.created_at >= threshold)
        .max_by_key(|k| k.created_at)
        .unwrap_or_else(|| {
            #[allow(clippy::expect_used)]
            keys.iter()
                .min_by_key(|k| k.created_at)
                .expect("signing_keys: `keys` must be non-empty")
        })
}

/// `key_id`'s own derived state among `keys`, at `now`. Panics if
/// `key_id` does not name one of `keys` — every caller already has the
/// row in hand from the same read that produced `keys`.
pub fn derive_state(
    keys: &[SigningKeyRow],
    key_id: SigningKeyId,
    now: DateTime<Utc>,
) -> SigningKeyState {
    let signer = choose_signer(keys, now);
    #[allow(clippy::expect_used)]
    let key = keys
        .iter()
        .find(|k| k.id == key_id)
        .expect("derive_state: key_id must be one of keys");
    if key.id == signer.id {
        SigningKeyState::Signing
    } else if key.created_at > signer.created_at {
        SigningKeyState::PublishedNotYetSigning {
            starts_signing_at: key.created_at + Duration::seconds(JWKS_MAX_AGE_SECS),
        }
    } else {
        // Retired: it signed until the key that succeeded it (the next
        // one, by created_at) itself became old enough to take over.
        #[allow(clippy::expect_used)]
        let successor = keys
            .iter()
            .filter(|k| k.created_at > key.created_at)
            .min_by_key(|k| k.created_at)
            .expect("a retired key always has a successor: the signer is newer than it");
        SigningKeyState::Retired {
            retired_at: successor.created_at + Duration::seconds(JWKS_MAX_AGE_SECS),
        }
    }
}

/// Insert a new signing key. Pass the *plaintext* private key bytes in
/// `private_key_plain`; this function seals them before INSERT.
///
/// Test-only: no production caller. Production insertion is K01,
/// `insert_sealed_on_conn`, which takes an already-sealed blob so
/// plaintext key material is never handed to a repo function in a real
/// build. Gated so it cannot become a second, unaudited insertion path
/// (`0.91.0`, primitive-coverage follow-up after `0.90.0`'s preparation
/// review).
#[cfg(any(test, feature = "test-support"))]
pub async fn insert_with_plaintext(
    db: &Database,
    id: SigningKeyId,
    algorithm: &str,
    private_key_plain: &[u8],
    public_key: &[u8],
) -> StoreResult<SigningKeyRow> {
    insert_with_plaintext_at(db, id, algorithm, private_key_plain, public_key, Utc::now()).await
}

/// Like [`insert_with_plaintext`], but with an explicit `created_at` —
/// RFC 152 D5 (Q7): a test proving a given key is the signer, still
/// publishing, or already retired needs to control its age, since that
/// is now the only thing [`choose_signer`]/[`derive_state`] read.
#[cfg(any(test, feature = "test-support"))]
pub async fn insert_with_plaintext_at(
    db: &Database,
    id: SigningKeyId,
    algorithm: &str,
    private_key_plain: &[u8],
    public_key: &[u8],
    created_at: DateTime<Utc>,
) -> StoreResult<SigningKeyRow> {
    let sealed = crate::crypto::seal(db.key(), private_key_plain, AAD)?;
    let algorithm = algorithm.to_owned();
    let public_key = public_key.to_vec();
    let algorithm_copy = algorithm.clone();
    let public_key_copy = public_key.clone();
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT INTO signing_keys(id, algorithm, private_key_enc, public_key, created_at) \
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![id.to_string(), algorithm, sealed, public_key, created_at],
        )?;
        Ok(())
    })
    .await?;
    Ok(SigningKeyRow {
        id,
        algorithm: algorithm_copy,
        private_key_enc: vec![],
        public_key: public_key_copy,
        created_at,
    })
}

/// AAD used when sealing / opening signing key private bytes. Exposed so the
/// rotation path in `sui-id-core::admin` can seal the key *before* entering
/// the DB transaction.
pub const SIGNING_KEY_AAD: &[u8] = AAD;

/// Insert a signing key using already-sealed private key bytes, directly on
/// a `Transaction`. Used by K01 (rotation): insert only — there is no more
/// "retire the active key" step, since activity is derived, not stored.
pub fn insert_sealed_on_conn(
    tx: &crate::sql::Transaction<'_>,
    id: SigningKeyId,
    algorithm: &str,
    private_key_sealed: &[u8],
    public_key: &[u8],
    now: DateTime<Utc>,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO signing_keys(id, algorithm, private_key_enc, public_key, created_at) \
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            id.to_string(),
            algorithm,
            private_key_sealed,
            public_key,
            now
        ],
    )?;
    Ok(())
}

/// Whether any signing key row exists at all, for a caller that already
/// holds a transaction — the initial-setup bootstrap's own "insert the
/// first key only if none exists yet" check. Replaces the pre-RFC-152-D5
/// `has_active_within_tx`: with no stored `is_active`, "any key exists"
/// is the same existence question that check was really asking during
/// setup, when at most one key has ever been inserted.
pub fn has_any_within_tx(conn: &crate::sql::Connection) -> StoreResult<bool> {
    use crate::sql::OptionalExtension;
    Ok(conn
        .query_row("SELECT 1 FROM signing_keys LIMIT 1", [], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Every signing key, newest first, outside any transaction. Used by
/// JWKS, the signer lookup, the admin page, and the dashboard's key-age
/// warning.
pub async fn list_published(db: &Database) -> StoreResult<Vec<SigningKeyRow>> {
    db.with_read(move |conn| {
        let mut stmt =
            conn.prepare("SELECT id, algorithm, private_key_enc, public_key, created_at FROM signing_keys ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Every signing key, read inside a caller-supplied transaction — used
/// by K03's own delete guard, which must see the set it is judging
/// `target` against without a second, possibly-disagreeing read.
pub fn list_within_tx(tx: &crate::sql::Transaction<'_>) -> StoreResult<Vec<SigningKeyRow>> {
    let mut stmt = tx.prepare(
        "SELECT id, algorithm, private_key_enc, public_key, created_at FROM signing_keys ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// The key that signs right now, read fresh from the database.
pub async fn signer(db: &Database, now: DateTime<Utc>) -> StoreResult<SigningKeyRow> {
    let keys = list_published(db).await?;
    if keys.is_empty() {
        return Err(StoreError::NotFound);
    }
    Ok(choose_signer(&keys, now).clone())
}

/// K03's own delete guard, run inside the caller's transaction: only a
/// retired key (RFC 152 D5, Q7) may be deleted — never the signer, and
/// never a key published but not yet old enough to sign, since it may
/// become the signer before any newer key does.
pub fn delete_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: SigningKeyId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let keys = list_within_tx(tx)?;
    if !keys.iter().any(|k| k.id == id) {
        return Err(StoreError::NotFound);
    }
    match derive_state(&keys, id, now) {
        SigningKeyState::Retired { .. } => {
            tx.execute("DELETE FROM signing_keys WHERE id = ?1", [id.to_string()])?;
            Ok(())
        }
        SigningKeyState::Signing | SigningKeyState::PublishedNotYetSigning { .. } => {
            Err(StoreError::Conflict)
        }
    }
}

/// Decrypt the private key bytes for a row.
pub async fn unseal_private(db: &Database, row: &SigningKeyRow) -> StoreResult<Vec<u8>> {
    crate::crypto::open(db.key(), &row.private_key_enc, AAD)
}

/// Re-seal every `private_key_enc` row under `new_key`. Used by
/// master-key rotation. Runs inside the caller's transaction —
/// the function does not commit.
pub fn reseal_all(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let mut stmt = tx.prepare("SELECT id, private_key_enc FROM signing_keys")?;
    let rows = stmt
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let enc: Vec<u8> = row.get(1)?;
            Ok((id, enc))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut count = 0u64;
    for (id, enc) in rows {
        let plain = crate::crypto::open(old_key, &enc, AAD)?;
        let resealed = crate::crypto::seal(new_key, &plain, AAD)?;
        tx.execute(
            "UPDATE signing_keys SET private_key_enc = ?1 WHERE id = ?2",
            crate::sql::params![resealed, id],
        )?;
        count += 1;
    }
    Ok(crate::sealed_columns::ResealCounts::resealed(count))
}

/// RFC 100 stage 1: one sealed `private_key_enc` value and its AAD, for
/// the startup key check's "open one sealed row" step — the exact same
/// column and [`AAD`] [`reseal_all`] re-seals, read on a read-only
/// connection with no transaction, since this never writes.
pub fn first_for_key_check(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    use crate::sql::OptionalExtension;
    conn.query_row(
        "SELECT private_key_enc FROM signing_keys LIMIT 1",
        [],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map(|opt| opt.map(|enc| (enc, AAD.to_vec())))
}

/// Seal a signing key's private half for storage. Sealing needs only the
/// master key, so the caller does it before K01's transaction (RFC 094:
/// crypto work stays outside the write lock).
pub fn seal_private_key(db: &Database, private_key_plain: &[u8]) -> StoreResult<Vec<u8>> {
    crate::crypto::seal(db.key(), private_key_plain, AAD)
}

/// K01: insert the new key, atomically with its audit event. No more
/// "retire the active key" step — there is nothing to retire; the new
/// row simply exists, and [`choose_signer`] takes it into account from
/// then on. Returns the `created_at` timestamp actually written, so the
/// caller doesn't re-derive a slightly different one with a second
/// `Utc::now()` call.
pub fn rotate_atomic_within_tx(
    tx: &crate::sql::Transaction<'_>,
    new_id: SigningKeyId,
    algorithm: &str,
    private_key_sealed: &[u8],
    public_key: &[u8],
    now: DateTime<Utc>,
) -> StoreResult<DateTime<Utc>> {
    insert_sealed_on_conn(tx, new_id, algorithm, private_key_sealed, public_key, now)?;
    Ok(now)
}

#[cfg(test)]
#[path = "signing_keys/tests.rs"]
mod tests;
