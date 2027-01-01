//! RFC 096-B1 stage 11: F06, the federated WebAuthn ceremony (migration
//! 0047, RFC 096 `:756-758`). One row per in-flight challenge, at most
//! one per `federation_mfa_pending` row (the table's own `pending_id
//! TEXT NOT NULL UNIQUE`).
//!
//! ## Why this module has no `webauthn-rs` dependency
//!
//! `ceremony_state_sealed` is opaque here, the same way
//! `user_webauthn_credentials.passkey_enc` already is: `sui-id-store`
//! cannot depend on `webauthn-rs` (stage 10a's own placement argument —
//! it is `sui-id-core`'s dependency, and adding it here would be the
//! owner-visible trade that argument declined to make). This module
//! seals and opens the bytes; `sui-id-core`'s own code (the verifier,
//! and F06's caller) is the only thing that ever deserializes what is
//! inside them.
//!
//! ## AAD binding
//!
//! `ceremony_state_sealed` is bound to `pending_id`, `provider_id`,
//! `provider_config_version`, `provider_activation_generation` and
//! `user_id` — the same five-column, reconstruct-from-the-row
//! convention `federation_mfa_pending::build_aad` already uses for its
//! own `continuation_sealed`. `rp_id`/`origin` are deliberately **not**
//! bound: they are not secret and not cryptographic state (webauthn-rs's
//! own serialized `PasskeyAuthentication`, inside the sealed bytes,
//! already carries the origin/RP binding that matters for the actual
//! assertion verification); they are stored in the clear so a consumer
//! can recheck them against the *current* config without needing the
//! master key, mirroring how a provider's own `enabled` flag is
//! rechecked live rather than sealed.

use crate::errors::{StoreError, StoreResult};
use crate::models::FederationWebauthnCeremonyRow;
use crate::sql::params;
use sui_id_shared::ids::{
    FederationMfaPendingId, FederationProviderId, FederationWebauthnCeremonyId, UserId,
};

const SELECT_COLUMNS: &str = "id, pending_id, provider_id, provider_config_version, \
    provider_activation_generation, user_id, ceremony_state_sealed, rp_id, origin, \
    created_at, pending_expires_at, expires_at";

fn map_row(row: &crate::sql::Row<'_>) -> crate::sql::Result<FederationWebauthnCeremonyRow> {
    let id_str: String = row.get(0)?;
    let pending_id_str: String = row.get(1)?;
    let provider_id_str: String = row.get(2)?;
    let user_id_str: String = row.get(5)?;
    Ok(FederationWebauthnCeremonyRow {
        id: id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        pending_id: pending_id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
        })?,
        provider_id: provider_id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(2, crate::sql::types::Type::Text, Box::new(e))
        })?,
        provider_config_version: row.get(3)?,
        provider_activation_generation: row.get(4)?,
        user_id: user_id_str.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(5, crate::sql::types::Type::Text, Box::new(e))
        })?,
        ceremony_state_sealed: row.get(6)?,
        rp_id: row.get(7)?,
        origin: row.get(8)?,
        created_at: row.get(9)?,
        pending_expires_at: row.get(10)?,
        expires_at: row.get(11)?,
    })
}

/// The AAD bound into `ceremony_state_sealed` (module doc). Same
/// NUL-separated safety argument as `federation_mfa_pending::build_aad`.
pub fn build_aad(
    pending_id: FederationMfaPendingId,
    provider_id: FederationProviderId,
    provider_config_version: i64,
    provider_activation_generation: i64,
    user_id: UserId,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(pending_id.to_string().as_bytes());
    aad.push(0);
    aad.extend_from_slice(provider_id.to_string().as_bytes());
    aad.push(0);
    aad.extend_from_slice(provider_config_version.to_string().as_bytes());
    aad.push(0);
    aad.extend_from_slice(provider_activation_generation.to_string().as_bytes());
    aad.push(0);
    aad.extend_from_slice(user_id.to_string().as_bytes());
    aad
}

/// `contracts/write-commands.toml`'s own F06 row: "atomically replace
/// at most one ... ceremony" — one guarded `INSERT OR REPLACE`, keyed
/// on the table's own `pending_id UNIQUE`, not a separate
/// delete-then-insert this write could race past. A second F06 call
/// for the same still-pending row supersedes the first ceremony
/// outright, the same way a fresh TOTP code submission does not need
/// the previous one to be withdrawn first.
pub fn insert_or_replace_within_tx(
    conn: &crate::sql::Connection,
    row: &FederationWebauthnCeremonyRow,
) -> StoreResult<()> {
    conn.execute(
        "INSERT OR REPLACE INTO federation_webauthn_ceremony( \
            id, pending_id, provider_id, provider_config_version, provider_activation_generation, \
            user_id, ceremony_state_sealed, rp_id, origin, created_at, pending_expires_at, expires_at \
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            row.id.to_string(),
            row.pending_id.to_string(),
            row.provider_id.to_string(),
            row.provider_config_version,
            row.provider_activation_generation,
            row.user_id.to_string(),
            row.ceremony_state_sealed,
            row.rp_id,
            row.origin,
            row.created_at,
            row.pending_expires_at,
            row.expires_at,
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

/// RFC 096-B1 stage 11: the verifier's own read (async, read-only —
/// stage 10a's own discipline, no writes from this path) and F03's
/// durable re-read (the `_within_tx` twin below) both need the full
/// row. `Ok(None)` for no ceremony, the same "absence is not an error"
/// shape `federation_mfa_pending::find_by_id` already uses.
pub async fn find_by_pending_id(
    db: &crate::Database,
    pending_id: FederationMfaPendingId,
) -> StoreResult<Option<FederationWebauthnCeremonyRow>> {
    let id_str = pending_id.to_string();
    db.with_read(move |read| {
        match read
            .prepare(&format!(
                "SELECT {SELECT_COLUMNS} FROM federation_webauthn_ceremony WHERE pending_id = ?1"
            ))?
            .query_row([id_str], map_row)
        {
            Ok(row) => Ok(Some(row)),
            Err(crate::sql::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(StoreError::from(e)),
        }
    })
    .await
}

/// Same as [`find_by_pending_id`], on the caller's own transaction
/// (F03's own durable recheck — the verifier's earlier read is never
/// trusted a second time).
pub fn find_by_pending_id_within_tx(
    conn: &crate::sql::Connection,
    pending_id: FederationMfaPendingId,
) -> StoreResult<Option<FederationWebauthnCeremonyRow>> {
    match conn
        .prepare(&format!(
            "SELECT {SELECT_COLUMNS} FROM federation_webauthn_ceremony WHERE pending_id = ?1"
        ))?
        .query_row([pending_id.to_string()], map_row)
    {
        Ok(row) => Ok(Some(row)),
        Err(crate::sql::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(StoreError::from(e)),
    }
}

/// RFC 096 `:798-801`: F03 "consumes ceremony/pending" on a correct
/// completion, and "consumes only that failed ceremony" on a wrong one
/// — both are this same guarded-by-identity delete, called from two
/// different branches of F03's own match. Guarded on `id`, not merely
/// `pending_id`: the caller passes the exact ceremony id it already
/// durably re-read, so a ceremony replaced by a concurrent F06 call
/// between that read and this delete is not the one consumed.
pub fn consume_within_tx(
    conn: &crate::sql::Connection,
    id: FederationWebauthnCeremonyId,
) -> StoreResult<bool> {
    let n = conn.execute(
        "DELETE FROM federation_webauthn_ceremony WHERE id = ?1",
        [id.to_string()],
    )?;
    Ok(n == 1)
}

/// RFC 096 `:767-768`: exhaustion "deletes bound method ceremonies," and
/// `:798-801` a wrong WebAuthn completion "consumes only that failed
/// ceremony." Both are this same idempotent delete-by-`pending_id` —
/// the table's own `pending_id UNIQUE` already guarantees at most one
/// row for either caller to find, so there is no `id` to be guarded on
/// here the way [`consume_within_tx`] is: whichever ceremony is
/// currently bound to the row, if any, is the one either RFC sentence
/// means. `Ok(false)` for "nothing was there to delete" is not an
/// error — both callers call this unconditionally, including on the
/// common case of a TOTP/recovery wrong proof with no WebAuthn
/// ceremony ever created for the row.
pub fn delete_by_pending_id_within_tx(
    conn: &crate::sql::Connection,
    pending_id: FederationMfaPendingId,
) -> StoreResult<bool> {
    let n = conn.execute(
        "DELETE FROM federation_webauthn_ceremony WHERE pending_id = ?1",
        [pending_id.to_string()],
    )?;
    Ok(n == 1)
}

/// RFC 096-B2 S2b §B: every bound ceremony for one provider, deleted —
/// migration 0050's own upgrade SQL (`:207`), scoped by `provider_id`
/// (this table's own column, migration 0047) instead of unconditionally,
/// on the caller's own transaction (C23, C25, and later C17's disable
/// and C18). Unlike [`consume_within_tx`]/[`delete_by_pending_id_within_
/// tx`], this reaches every in-flight ceremony for the provider at once,
/// not one keyed row — the same relationship [`federation_mfa_pending::
/// invalidate_for_provider_within_tx`] has to [`federation_mfa_pending::
/// invalidate_within_tx`]. Returns the count deleted.
pub fn delete_for_provider_within_tx(
    conn: &crate::sql::Connection,
    provider_id: FederationProviderId,
) -> StoreResult<usize> {
    let n = conn.execute(
        "DELETE FROM federation_webauthn_ceremony WHERE provider_id = ?1",
        [provider_id.to_string()],
    )?;
    Ok(n)
}

// ── Master-key rotation (held finding R) ────────────────────────────────────

/// Re-seal every `ceremony_state_sealed` row under `new_key`. Used by
/// master-key rotation through the [`crate::sealed_columns`] registry;
/// does not commit. The AAD is rebuilt from each row's own identifiers
/// with [`build_aad`], exactly as sealing does.
///
/// Review fix round 1 (H1): this table was never resealed before held
/// finding R, so a row from before `0.97.0` can be sealed under a key
/// older than `old_key`. Rather than propagate `StoreError::Crypto` and
/// abort the whole rotation, delete the row: a WebAuthn ceremony this
/// old has long since expired (and its parent `federation_mfa_pending`
/// row, if it too is stuck under an older key, deletes this row by
/// cascade on its own — see that table's `reseal_all`).
pub fn reseal_all(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, String, i64, i64, String, Vec<u8>)> = {
        let mut stmt = tx.prepare(
            "SELECT id, pending_id, provider_id, provider_config_version, \
             provider_activation_generation, user_id, ceremony_state_sealed \
             FROM federation_webauthn_ceremony",
        )?;
        stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<crate::sql::Result<_>>()?
    };
    let mut counts = crate::sealed_columns::ResealCounts::default();
    for (
        id_str,
        pending_id_str,
        provider_id_str,
        config_version,
        activation_generation,
        user_id_str,
        enc,
    ) in rows
    {
        let pending_id: FederationMfaPendingId =
            pending_id_str.parse().map_err(|_| StoreError::Crypto)?;
        let provider_id: FederationProviderId =
            provider_id_str.parse().map_err(|_| StoreError::Crypto)?;
        let user_id: UserId = user_id_str.parse().map_err(|_| StoreError::Crypto)?;
        let aad = build_aad(
            pending_id,
            provider_id,
            config_version,
            activation_generation,
            user_id,
        );
        match crate::crypto::open(old_key, &enc, &aad) {
            Ok(plain) => {
                let resealed = crate::crypto::seal(new_key, &plain, &aad)?;
                tx.execute(
                    "UPDATE federation_webauthn_ceremony SET ceremony_state_sealed = ?1 WHERE id = ?2",
                    params![resealed, id_str],
                )?;
                counts.resealed += 1;
            }
            Err(StoreError::Crypto) => {
                tx.execute(
                    "DELETE FROM federation_webauthn_ceremony WHERE id = ?1",
                    params![id_str],
                )?;
                counts.deleted += 1;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(counts)
}

/// One sealed `ceremony_state_sealed` value and its row-derived AAD, for
/// the startup key check's "open one sealed row" step — see
/// `federation_login_attempt::first_for_key_check`'s doc comment for the
/// shared rationale.
pub fn first_for_key_check(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    use crate::sql::OptionalExtension;
    #[allow(clippy::type_complexity)]
    let row: Option<(String, String, String, i64, i64, String, Vec<u8>)> = conn
        .query_row(
            "SELECT id, pending_id, provider_id, provider_config_version, \
             provider_activation_generation, user_id, ceremony_state_sealed \
             FROM federation_webauthn_ceremony LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((
        _id_str,
        pending_id_str,
        provider_id_str,
        config_version,
        activation_generation,
        user_id_str,
        enc,
    )) = row
    else {
        return Ok(None);
    };
    let (Ok(pending_id), Ok(provider_id), Ok(user_id)) = (
        pending_id_str.parse::<FederationMfaPendingId>(),
        provider_id_str.parse::<FederationProviderId>(),
        user_id_str.parse::<UserId>(),
    ) else {
        return Ok(None);
    };
    let aad = build_aad(
        pending_id,
        provider_id,
        config_version,
        activation_generation,
        user_id,
    );
    Ok(Some((enc, aad)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
