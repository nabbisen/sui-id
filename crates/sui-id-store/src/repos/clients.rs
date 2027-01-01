//! Client (relying party) CRUD.

use crate::db::Database;
use crate::errors::{StoreError, StoreResult};
use crate::models::ClientRow;
use crate::repos::json_util::require_valid_json;
use chrono::{DateTime, Utc};
use crate::sql::params;
use sui_id_shared::ids::ClientId;

/// JSON-array column, nullable, "unrecorded" distinct from "recorded as
/// empty" (RFC 095 M3 stage 4a C1) — `grant_types`/`response_types`'s own
/// shape, not `redirect_uris`/`post_logout_redirect_uris`'s (NOT NULL,
/// default `"[]"`).
fn parse_optional_json_array(
    raw: Option<String>,
    col: usize,
) -> crate::sql::Result<Option<Vec<String>>> {
    raw.map(|s| {
        serde_json::from_str(&s).map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(col, crate::sql::types::Type::Text, Box::new(e))
        })
    })
    .transpose()
}

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<ClientRow> {
    let uris_json: String = row.get(4)?;
    let redirect_uris: Vec<String> = serde_json::from_str(&uris_json).map_err(|e| {
        crate::sql::Error::FromSqlConversionFailure(4, crate::sql::types::Type::Text, Box::new(e))
    })?;
    let allowed_scopes: String = row.get(7)?;
    let post_logout_json: String = row.get(8)?;
    let post_logout_redirect_uris: Vec<String> =
        serde_json::from_str(&post_logout_json).map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(8, crate::sql::types::Type::Text, Box::new(e))
        })?;
    let consent_policy_str: String = row.get(11).unwrap_or_else(|_| "none".to_string());
    let registered_via_str: String = row.get(12).unwrap_or_else(|_| "admin".to_string());
    let auth_method_str: Option<String> = row.get(17)?;
    let grant_types = parse_optional_json_array(row.get(18)?, 18)?;
    let response_types = parse_optional_json_array(row.get(19)?, 19)?;
    Ok(ClientRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        name: row.get(1)?,
        confidential: row.get::<_, i64>(2)? != 0,
        secret_hash: row.get(3)?,
        redirect_uris,
        allowed_scopes,
        post_logout_redirect_uris,
        is_disabled: row.get::<_, i64>(5)? != 0,
        is_deleted: row.get::<_, i64>(6)? != 0,
        consent_policy: crate::models::ConsentPolicy::parse(&consent_policy_str),
        registered_via: crate::models::RegistrationSource::parse(&registered_via_str),
        logo_uri: row.get(13)?,
        homepage_uri: row.get(14)?,
        privacy_policy_uri: row.get(15)?,
        tos_uri: row.get(16)?,
        // RFC 095 M3 stage 4b §0.2: `map`, not `and_then` -- `parse` is now
        // infallible, so this is the only place "no value stored" is
        // allowed to collapse to `None`; a stored-but-unparseable value
        // must come out as `Some(Unknown(_))`, not disappear into the same
        // `None` a genuinely absent column produces.
        token_endpoint_auth_method: auth_method_str
            .as_deref()
            .map(crate::models::TokenEndpointAuthMethod::parse),
        grant_types,
        response_types,
        created_at: row.get::<_, DateTime<Utc>>(9)?,
        updated_at: row.get::<_, DateTime<Utc>>(10)?,
    })
}

// Column order in SELECT: id, name, confidential, secret_hash, redirect_uris,
//                         is_disabled, is_deleted, allowed_scopes,
//                         post_logout_redirect_uris, created_at, updated_at,
//                         consent_policy, registered_via, logo_uri,
//                         homepage_uri, privacy_policy_uri, tos_uri,
//                         token_endpoint_auth_method, grant_types,
//                         response_types.
const SELECT: &str = "SELECT id, name, confidential, secret_hash, redirect_uris, \
                      is_disabled, is_deleted, allowed_scopes, \
                      post_logout_redirect_uris, created_at, updated_at, consent_policy, \
                      registered_via, logo_uri, homepage_uri, privacy_policy_uri, tos_uri, \
                      token_endpoint_auth_method, grant_types, response_types \
                      FROM clients";

pub async fn create(db: &Database, c: &ClientRow) -> StoreResult<()> {
    let c = c.clone();
    db.with_conn(move |conn| create_within_tx(conn, &c)).await
}

/// Same as [`create`], for a caller that already holds a transaction (RFC
/// 094 C15: the sealed Class-A capability). Takes `&crate::sql::Connection`
/// rather than `&Transaction` so it accepts either a bare connection
/// (`create`'s own use, via deref) or a `WriteTx`'s transaction.
///
/// **Does not set `registered_via`** — that column alone is stamped
/// afterward by `set_registered_via`, which the command inventory
/// classifies as **C11, class `I`**: an *internal mutation primitive*,
/// `sealed = false`, callable only beneath a named A/P/O capability and
/// carrying **no audit event of its own**. Class I is an explicit
/// exclusion from Class A, not a bypass and not a separate audit. A
/// caller that needs a non-default value must call it in the same
/// transaction, which is what C15 does. `consent_policy`
/// and the application-identity URIs (`logo_uri`/`homepage_uri`/
/// `privacy_policy_uri`/`tos_uri`) **are** written here, from the row —
/// fixed 2026-10-02 (the "persistence bug"): the `INSERT` previously
/// silently dropped all five, including these four, falling back to the
/// table's defaults regardless of what the caller passed. `update_
/// consent_policy` (C09) and `update_app_identity` (C10) remain the
/// correct, separately-audited path for changing them *after* creation —
/// this only fixes the initial value creation itself already claims.
///
/// `token_endpoint_auth_method`/`grant_types`/`response_types` (RFC 095 M3
/// stage 4a) are written the same way, from the row, straight through:
/// `None` writes SQL `NULL`, not a default — the column has none — so a
/// caller that passes `None` because it genuinely does not know leaves the
/// row exactly as unrecorded as it should.
pub fn create_within_tx(conn: &crate::sql::Connection, c: &ClientRow) -> StoreResult<()> {
    let uris = serde_json::to_string(&c.redirect_uris)?;
    let post_logout = serde_json::to_string(&c.post_logout_redirect_uris)?;
    // Pre-condition: validate that the serialised JSON round-trips correctly
    // before writing, so a future read cannot encounter corrupt JSON.
    require_valid_json::<Vec<String>>(&uris, "clients.redirect_uris")?;
    require_valid_json::<Vec<String>>(&post_logout, "clients.post_logout_redirect_uris")?;
    let grant_types = c
        .grant_types
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let response_types = c
        .response_types
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    if let Some(gt) = &grant_types {
        require_valid_json::<Vec<String>>(gt, "clients.grant_types")?;
    }
    if let Some(rt) = &response_types {
        require_valid_json::<Vec<String>>(rt, "clients.response_types")?;
    }
    conn.execute(
        "INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
                             is_disabled, is_deleted, allowed_scopes, \
                             post_logout_redirect_uris, created_at, updated_at, \
                             consent_policy, logo_uri, homepage_uri, privacy_policy_uri, \
                             tos_uri, token_endpoint_auth_method, grant_types, \
                             response_types) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                ?17, ?18, ?19)",
        params![
            c.id.to_string(),
            c.name,
            c.confidential as i64,
            c.secret_hash,
            uris,
            c.is_disabled as i64,
            c.is_deleted as i64,
            c.allowed_scopes,
            post_logout,
            c.created_at,
            c.updated_at,
            c.consent_policy.as_str(),
            c.logo_uri,
            c.homepage_uri,
            c.privacy_policy_uri,
            c.tos_uri,
            c.token_endpoint_auth_method.as_ref().map(|m| m.as_str()),
            grant_types,
            response_types,
        ],
    )?;
    Ok(())
}

pub async fn get(db: &Database, id: ClientId) -> StoreResult<ClientRow> {
    db.with_read(move |conn| {
        conn.prepare(&format!("{SELECT} WHERE id = ?1"))?
            .query_row([id.to_string()], map)
            .map_err(|e| match e {
                crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
                other => StoreError::from(other),
            })
    })
    .await
}

pub async fn list(db: &Database) -> StoreResult<Vec<ClientRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY created_at ASC"))?;
        let rows = stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// Total row count, for [`list_page`]'s own caller to compute a page count
/// from (RFC 149 Q5 §1: a full list states its total).
pub async fn count(db: &Database) -> StoreResult<i64> {
    db.with_read(|conn| {
        Ok(conn
            .prepare("SELECT COUNT(*) FROM clients")?
            .query_row([], |r| r.get(0))?)
    })
    .await
}

/// One page of [`list`]'s own order, `created_at ASC` with `id` as the
/// tie-break (RFC 149 Q5 §2) — two rows sharing a `created_at` (seeded
/// together, say) would otherwise sort however SQLite's own, unspecified
/// tie-break happened to land them, which can differ between two reads of
/// the same unchanged table.
pub async fn list_page(db: &Database, offset: i64, limit: i64) -> StoreResult<Vec<ClientRow>> {
    db.with_read(move |conn| {
        let mut stmt = conn.prepare(&format!(
            "{SELECT} ORDER BY created_at ASC, id ASC LIMIT ?1 OFFSET ?2"
        ))?;
        let rows = stmt
            .query_map(params![limit, offset], map)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
}

/// The same update the removed bare `update_basic` made, run inside a
/// caller-supplied transaction. RFC 094 M2b wave 4 stage 3: the bare
/// async form had exactly two callers, `update_client_basic` (converted
/// here) and `update_client` (the `Option`-argument form, which had no
/// caller anywhere in `crates/`, confirmed by a full-workspace grep, and
/// is removed too) — no test-seeding callers, so it is removed outright
/// rather than kept alongside this sibling. `commands::update_client_basic`
/// (C02) is the only caller. Takes `&crate::sql::Connection` rather than
/// `&Transaction` so a future test-seeding caller could reach it via a
/// bare connection too, the same reasoning [`create_within_tx`]'s doc
/// comment gives, though none exists today.
pub fn update_basic_within_tx(
    conn: &crate::sql::Connection,
    id: ClientId,
    name: Option<&str>,
    redirect_uris: Option<&[String]>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    // Read current row to merge new values.
    let current: ClientRow = conn
        .query_row(&format!("{SELECT} WHERE id = ?1"), [id.to_string()], map)
        .map_err(|e| match e {
            crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
            other => StoreError::from(other),
        })?;
    let new_name = name.unwrap_or(&current.name);
    let new_uris = redirect_uris
        .map(<[_]>::to_vec)
        .unwrap_or(current.redirect_uris.clone());
    let uris_json = serde_json::to_string(&new_uris)?;
    require_valid_json::<Vec<String>>(&uris_json, "clients.redirect_uris")?;
    conn.execute(
        "UPDATE clients SET name = ?1, redirect_uris = ?2, updated_at = ?3 WHERE id = ?4",
        params![new_name, uris_json, now, id.to_string()],
    )?;
    Ok(())
}

/// Replace the `allowed_scopes` policy for a client.
///
/// RFC 094 M2b wave 4 stage 2: the only production caller was the
/// client-update form's handler, now converted to the sealed C03
/// command (`set_allowed_scopes_within_tx`, below). This async form
/// remains for `commands::tests::runner::client_update_form`'s and
/// `r095_m3_stage4b_enforce_matrix.rs`'s test seeding, unrelated to
/// C03's own path. Cycle J stage 10 (fix round): gated behind
/// `test-support` for the latter, a cross-crate caller.
#[cfg(any(test, feature = "test-support"))]
pub async fn set_allowed_scopes(db: &Database, id: ClientId, scopes: &str) -> StoreResult<()> {
    let scopes = scopes.to_owned();
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE clients SET allowed_scopes = ?1, updated_at = ?2 WHERE id = ?3",
            params![scopes, Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// The same update as [`set_allowed_scopes`], run inside a
/// caller-supplied transaction. `commands::update_client_form` (C03) is
/// the only sealed caller.
pub fn set_allowed_scopes_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    scopes: &str,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET allowed_scopes = ?1, updated_at = ?2 WHERE id = ?3",
        params![scopes, now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// The same update as the removed bare `set_post_logout_redirect_uris`,
/// run inside a caller-supplied transaction. RFC 094 M2b wave 4 stage 2:
/// the bare async form had exactly one caller (the client-update form's
/// handler, through `sui-id-core`) and no test-seeding callers, so it is
/// removed outright rather than kept alongside this sibling —
/// confirmed by a full-workspace grep before deleting it, the discipline
/// stage 1's near-miss established. `commands::update_client_form` (C03)
/// is the only caller.
pub fn set_post_logout_redirect_uris_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    uris: &[String],
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let json = serde_json::to_string(uris)?;
    require_valid_json::<Vec<String>>(&json, "clients.post_logout_redirect_uris")?;
    let n = tx.execute(
        "UPDATE clients SET post_logout_redirect_uris = ?1, updated_at = ?2 WHERE id = ?3",
        params![json, now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `set_disabled_within_tx`'s own doc, below). Kept behind
/// `test-support`: callers span this crate's own `repos::audit::
/// tests_rfc095_stage6` and several of `sui-id`'s e2e suites
/// (`r094_m2a_consent_policy_persistence`, `r095_m3_stage1b_
/// loopback_port_matching`, `r095_m3_stage5_browser_presentation`,
/// `r120`).
#[cfg(any(test, feature = "test-support"))]
pub async fn set_disabled(db: &Database, id: ClientId, disabled: bool) -> StoreResult<()> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE clients SET is_disabled = ?1, updated_at = ?2 WHERE id = ?3",
            params![disabled as i64, Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// RFC 094 M2b wave 4 stage 1: the same update as [`set_disabled`], run
/// inside a caller-supplied transaction. `commands::disable_client`/
/// `commands::enable_client` are the only sealed callers; [`set_disabled`]
/// remains for test seeding unrelated to either command's own path (it
/// has callers across several e2e suites that only need a client in a
/// given state, not the audit record).
pub fn set_disabled_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    disabled: bool,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET is_disabled = ?1, updated_at = ?2 WHERE id = ?3",
        params![disabled as i64, now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `soft_delete_within_tx`'s own doc, below). Kept for this crate's own
/// `repos::audit::tests_rfc095_stage6`'s in-crate test seeding.
#[cfg(test)]
pub async fn soft_delete(db: &Database, id: ClientId) -> StoreResult<()> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE clients SET is_deleted = 1, is_disabled = 1, updated_at = ?1 WHERE id = ?2",
            params![Utc::now(), id.to_string()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await
}

/// RFC 094 M2b wave 4 stage 1: the same update as [`soft_delete`], run
/// inside a caller-supplied transaction. `commands::delete_client` is
/// the only sealed caller; [`soft_delete`] remains for test seeding, same
/// reasoning as [`set_disabled_within_tx`]'s doc comment.
pub fn soft_delete_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET is_deleted = 1, is_disabled = 1, updated_at = ?1 WHERE id = ?2",
        params![now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Patch a client's `secret_hash` to a caller-supplied value.
/// Used **only** by dev mode to give a confidential client a
/// predictable secret instead of the auto-generated one. Not
/// exposed in the production HTTP path.
/// The same update the removed bare `set_dev_secret_hash` made, run
/// inside a caller-supplied transaction. RFC 094 M2b wave 4 stage 3:
/// the bare async form had exactly one caller (`dev_mode.rs`'s
/// patch-in-a-predictable-secret seeding) and no test-seeding callers,
/// so it is removed outright rather than kept alongside this sibling
/// — confirmed by a full-workspace grep before deleting it.
/// `commands::set_dev_client_secret` (C08) is the only caller.
pub fn set_dev_secret_hash_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    new_hash: Option<&str>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET secret_hash = ?1 WHERE id = ?2",
        params![new_hash, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Update the consent policy for a client (RFC 038).
///
/// Cycle J stage 10 (fix round): no production caller (the real path is
/// `update_consent_policy_within_tx`'s own doc, below). Kept behind
/// `test-support`: its only caller is `sui-id`'s `tests/e2e/r120.rs`.
#[cfg(any(test, feature = "test-support"))]
pub async fn update_consent_policy(
    db: &Database,
    id: ClientId,
    policy: crate::models::ConsentPolicy,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE clients SET consent_policy = ?1, updated_at = ?2 WHERE id = ?3",
            crate::sql::params![policy.as_str(), now, id.to_string()],
        )?;
        Ok(())
    })
    .await
}

/// The same update as [`update_consent_policy`], run inside a
/// caller-supplied transaction. `commands::update_client_form` (C03) is
/// the only sealed caller. Unlike [`update_consent_policy`] (kept
/// unchanged for `r120.rs`'s test seeding), this sibling checks the
/// affected-row count: RFC 094 M2b wave 4 stage 1's review found the
/// missing-row case unguarded in `set_disabled_within_tx` (a disable of
/// a nonexistent client returned `Ok` and wrote an audit record for a
/// change that never happened) and asked that every `_within_tx`
/// primitive this stage adds check it from the start.
pub fn update_consent_policy_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    policy: crate::models::ConsentPolicy,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET consent_policy = ?1, updated_at = ?2 WHERE id = ?3",
        crate::sql::params![policy.as_str(), now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Update the client secret hash (RFC 047 — secret rotation).
/// The same update the removed bare `set_secret_hash` made, run inside
/// a caller-supplied transaction. RFC 094 M2b wave 4 stage 3: the bare
/// async form had exactly one caller (`rotate_client_secret`) and no
/// test-seeding callers, so it is removed outright rather than kept
/// alongside this sibling — confirmed by a full-workspace grep before
/// deleting it. `commands::rotate_client_secret` (C07) is the only
/// caller. Unlike the removed original (which never checked the
/// affected-row count), this sibling does: the same
/// `NotFound`-guard discipline every `_within_tx` primitive since RFC
/// 094 M2b wave 4 stage 1's review has carried.
pub fn set_secret_hash_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    hash: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let n = tx.execute(
        "UPDATE clients SET secret_hash = ?1, updated_at = ?2 WHERE id = ?3",
        crate::sql::params![hash, now, id.to_string()],
    )?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// RFC 008: update a client's application-identity fields.
///
/// Validates that any non-None URI is HTTPS (or http://localhost).  Returns
/// `StoreError::InvalidData` if any URL fails the check (P6).
pub async fn update_app_identity(
    db: &Database,
    id: ClientId,
    logo_uri: Option<String>,
    homepage_uri: Option<String>,
    privacy_policy_uri: Option<String>,
    tos_uri: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    db.with_tx(move |tx| {
        update_app_identity_within_tx(
            tx,
            id,
            logo_uri,
            homepage_uri,
            privacy_policy_uri,
            tos_uri,
            now,
        )
    })
    .await
}

/// The four application-identity columns, as read by
/// [`get_app_identity_within_tx`].
pub struct AppIdentityUris {
    pub logo_uri: Option<String>,
    pub homepage_uri: Option<String>,
    pub privacy_policy_uri: Option<String>,
    pub tos_uri: Option<String>,
}

/// RFC 140 stage 1, C10: read a client's current application-identity
/// fields inside an existing transaction, so the sealed command
/// (`commands::update_client_app_identity`) can preserve `logo_uri`
/// unchanged — stage 1 does not manage it, RFC 140 §5 decided 2026-10-30
/// (by upload, stage 2 not yet built) — and
/// know which of the three fields it does manage actually changed,
/// both from a value read fresh inside this same transaction rather
/// than one a caller fetched earlier and could be holding stale (the
/// class of bug RFC 094 M2b wave 3's `origins_before` had).
pub fn get_app_identity_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
) -> StoreResult<AppIdentityUris> {
    tx.query_row(
        "SELECT logo_uri, homepage_uri, privacy_policy_uri, tos_uri FROM clients WHERE id = ?1",
        [id.to_string()],
        |r| {
            Ok(AppIdentityUris {
                logo_uri: r.get(0)?,
                homepage_uri: r.get(1)?,
                privacy_policy_uri: r.get(2)?,
                tos_uri: r.get(3)?,
            })
        },
    )
    .map_err(|e| match e {
        crate::sql::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::from(other),
    })
}

/// Same write [`update_app_identity`] wraps, for a caller that already
/// holds a transaction (RFC 140 stage 1, C10's sealed command). Still
/// validates with [`is_valid_app_uri`] — the store's own backstop,
/// laxer than every caller that reaches it (the admin HTTP handler
/// validates HTTPS-only, before this ever runs).
pub fn update_app_identity_within_tx(
    tx: &crate::sql::Transaction<'_>,
    id: ClientId,
    logo_uri: Option<String>,
    homepage_uri: Option<String>,
    privacy_policy_uri: Option<String>,
    tos_uri: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    for uri in [&logo_uri, &homepage_uri, &privacy_policy_uri, &tos_uri]
        .into_iter()
        .flatten()
    {
        if !is_valid_app_uri(uri) {
            return Err(StoreError::InvalidData(format!(
                "application-identity URI must be HTTPS (or http://localhost): {uri}"
            )));
        }
    }
    let id_str = id.to_string();
    let n = tx.execute(
        "UPDATE clients SET logo_uri = ?1, homepage_uri = ?2, \
         privacy_policy_uri = ?3, tos_uri = ?4, updated_at = ?5 WHERE id = ?6",
        params![
            logo_uri,
            homepage_uri,
            privacy_policy_uri,
            tos_uri,
            now,
            id_str
        ],
    )?;
    if n == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

/// Update the `registered_via` field on a client row.
pub async fn set_registered_via(
    db: &Database,
    id: ClientId,
    via: crate::models::RegistrationSource,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| set_registered_via_within_tx(conn, id, via, now))
        .await
}

/// Same as [`set_registered_via`], for a caller that already holds a
/// transaction (RFC 094 C15/C11: the sealed Class-A capability).
pub fn set_registered_via_within_tx(
    conn: &crate::sql::Connection,
    id: ClientId,
    via: crate::models::RegistrationSource,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE clients SET registered_via = ?1, updated_at = ?2 WHERE id = ?3",
        params![via.as_str(), now, id.to_string()],
    )?;
    if n == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

/// Returns true when the URI is HTTPS or http://localhost (P6).
pub fn is_valid_app_uri(uri: &str) -> bool {
    if uri.starts_with("https://") {
        return true;
    }
    // Allow http://localhost for development registrations.
    if uri.starts_with("http://localhost") || uri.starts_with("http://127.0.0.1") {
        return true;
    }
    false
}
