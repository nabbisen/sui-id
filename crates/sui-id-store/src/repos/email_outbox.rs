//! Repository functions for the `email_outbox` table (RFC 001).
//!
//! The outbox is a persistent queue for outgoing mail. Rows are written
//! by `OutboxMailSender::send` on the request thread and drained by the
//! `OutboxWorker` background task. The worker claims one row at a time,
//! attempts delivery, and either marks the row `sent` or schedules a
//! retry with exponential backoff.

use chrono::{DateTime, Utc};
use sui_id_shared::ids::EmailOutboxId;

use crate::sql::OptionalExtension;

use crate::models::{EmailOutboxRow, EmailOutboxState};
use crate::{Database, StoreResult};

/// AAD tag for the encrypted recipient address column.
pub const RECIPIENT_AAD: &[u8] = b"email_outbox.recipient";
/// AAD tag for the encrypted payload column.
pub const PAYLOAD_AAD: &[u8] = b"email_outbox.payload";

// ── private mapper ────────────────────────────────────────────────────────────

fn map(row: &crate::sql::Row<'_>) -> crate::sql::Result<EmailOutboxRow> {
    let state_str: String = row.get(1)?;
    let state = state_str.parse::<EmailOutboxState>().map_err(|e| {
        crate::sql::Error::FromSqlConversionFailure(1, crate::sql::types::Type::Text, Box::new(e))
    })?;
    Ok(EmailOutboxRow {
        id: row.get::<_, String>(0)?.parse().map_err(|e: uuid::Error| {
            crate::sql::Error::FromSqlConversionFailure(0, crate::sql::types::Type::Text, Box::new(e))
        })?,
        state,
        template: row.get(2)?,
        recipient_enc: row.get(3)?,
        payload_enc: row.get(4)?,
        attempt_count: row.get(5)?,
        next_attempt_at: row.get(6)?,
        last_error: row.get(7)?,
        locale: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

// ── public API ────────────────────────────────────────────────────────────────

/// Persist a new outbox row in `queued` state. Returns the row's id.
pub async fn enqueue(db: &Database, row: EmailOutboxRow) -> StoreResult<EmailOutboxId> {
    let id = row.id;
    db.with_conn(move |conn| enqueue_within_tx(conn, &row))
        .await?;
    // RFC 006 / RFC 097 fix dispatch item 4: counted only after the
    // write succeeds, so a failed write is not counted as enqueued.
    if let Some(m) = crate::global_metrics() {
        m.email_outbox_enqueued();
    }
    Ok(id)
}

/// Same as [`enqueue`], for a caller that already holds a transaction (RFC
/// 094 O01: the sealed `Operational` capability). Takes
/// `&crate::sql::Connection` so it accepts a bare connection or, via deref, a
/// `WriteTx`'s transaction. Does not touch the metrics counter — callers
/// inside a larger transaction increment it themselves if they want it, to
/// avoid double-counting on rollback/retry.
pub fn enqueue_within_tx(conn: &crate::sql::Connection, row: &EmailOutboxRow) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO email_outbox \
         (id, state, template, recipient_enc, payload_enc, attempt_count, \
          next_attempt_at, last_error, locale, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        crate::sql::params![
            row.id.to_string(),
            EmailOutboxState::Queued.as_str(),
            row.template,
            row.recipient_enc,
            row.payload_enc,
            0_i64,
            row.next_attempt_at,
            Option::<String>::None,
            row.locale,
            row.created_at,
            row.updated_at,
        ],
    )?;
    Ok(())
}

/// Claim one eligible queued row (next_attempt_at ≤ now) and mark it
/// `sending`. Returns `None` if the queue is empty or not yet due.
pub async fn claim_one_eligible(
    db: &Database,
    now: DateTime<Utc>,
) -> StoreResult<Option<EmailOutboxRow>> {
    db.with_conn(move |conn| {
        let tx = conn.unchecked_transaction()?;
        let maybe_row: Option<EmailOutboxRow> = tx
            .query_row(
                "SELECT id, state, template, recipient_enc, payload_enc, \
                        attempt_count, next_attempt_at, last_error, locale, created_at, updated_at \
                 FROM email_outbox \
                 WHERE state = 'queued' AND next_attempt_at <= ?1 \
                 ORDER BY next_attempt_at ASC LIMIT 1",
                [now],
                map,
            )
            .optional()?;
        let claimed = if let Some(mut r) = maybe_row {
            tx.execute(
                "UPDATE email_outbox SET state = 'sending', updated_at = ?1 WHERE id = ?2",
                crate::sql::params![now, r.id.to_string()],
            )?;
            // Reflect the new state in the returned row.
            r.state = EmailOutboxState::Sending;
            r.updated_at = now;
            Some(r)
        } else {
            None
        };
        tx.commit()?;
        Ok(claimed)
    })
    .await
}

/// Mark a `sending` row as successfully sent.
pub async fn mark_sent(db: &Database, id: EmailOutboxId, now: DateTime<Utc>) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE email_outbox SET state = 'sent', updated_at = ?1 WHERE id = ?2",
            crate::sql::params![now, id.to_string()],
        )?;
        Ok(())
    })
    .await
}

/// Record a transient delivery failure; schedule a retry at `next_attempt_at`.
pub async fn record_failure(
    db: &Database,
    id: EmailOutboxId,
    error: String,
    next_attempt_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE email_outbox \
             SET state = 'queued', attempt_count = attempt_count + 1, \
                 last_error = ?1, next_attempt_at = ?2, updated_at = ?3 \
             WHERE id = ?4",
            crate::sql::params![error, next_attempt_at, now, id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    // RFC 094 O02 / RFC 097 fix dispatch item 4: counted after the
    // write succeeds, naming this as a retried (not permanent) failure.
    if let Some(m) = crate::global_metrics() {
        m.email_outbox_failed(crate::metrics::outbox_fail_reason::TRANSPORT);
    }
    Ok(())
}

/// Mark a row permanently failed after exhausting all retry attempts.
pub async fn mark_permanently_failed(
    db: &Database,
    id: EmailOutboxId,
    error: String,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE email_outbox \
             SET state = 'failed', attempt_count = attempt_count + 1, \
                 last_error = ?1, updated_at = ?2 \
             WHERE id = ?3",
            crate::sql::params![error, now, id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    // RFC 094 O02 / RFC 097 fix dispatch item 4: counted after the
    // write succeeds, naming this as a permanent failure.
    if let Some(m) = crate::global_metrics() {
        m.email_outbox_failed(crate::metrics::outbox_fail_reason::PERMANENT);
    }
    Ok(())
}

/// Reset stuck `sending` rows to `queued` at startup or on a slow tick.
/// A row is considered stuck if it has been in `sending` since before
/// `threshold`. Returns the number of rows reset.
pub async fn requeue_stuck_sending(
    db: &Database,
    threshold: DateTime<Utc>,
    now: DateTime<Utc>,
) -> StoreResult<usize> {
    db.with_conn(move |conn| {
        let n = conn.execute(
            "UPDATE email_outbox \
             SET state = 'queued', next_attempt_at = ?1, updated_at = ?2 \
             WHERE state = 'sending' AND updated_at < ?3",
            crate::sql::params![now, now, threshold],
        )?;
        Ok(n)
    })
    .await
}

/// Re-seal `recipient_enc` alone, with a new master key. Used by
/// master-key rotation through the [`crate::sealed_columns`] registry;
/// does not commit. Split from `payload_enc`'s own [`reseal_all_payload`]
/// (held finding R) so each registered column has one resealer with a
/// uniform signature, even though both still live in the same table.
pub fn reseal_all_recipient(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let rows: Vec<(String, Vec<u8>)> = {
        let mut stmt = tx.prepare("SELECT id, recipient_enc FROM email_outbox")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<crate::sql::Result<_>>()?
    };
    let mut count = 0u64;
    for (id, rec_enc) in rows {
        let plain = crate::crypto::open(old_key, &rec_enc, RECIPIENT_AAD)?;
        let resealed = crate::crypto::seal(new_key, &plain, RECIPIENT_AAD)?;
        tx.execute(
            "UPDATE email_outbox SET recipient_enc = ?1 WHERE id = ?2",
            crate::sql::params![resealed, id],
        )?;
        count += 1;
    }
    Ok(crate::sealed_columns::ResealCounts::resealed(count))
}

/// Re-seal `payload_enc` alone, with a new master key. See
/// [`reseal_all_recipient`].
pub fn reseal_all_payload(
    tx: &crate::sql::Transaction<'_>,
    old_key: &crate::crypto::MasterKey,
    new_key: &crate::crypto::MasterKey,
) -> StoreResult<crate::sealed_columns::ResealCounts> {
    let rows: Vec<(String, Vec<u8>)> = {
        let mut stmt = tx.prepare("SELECT id, payload_enc FROM email_outbox")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<crate::sql::Result<_>>()?
    };
    let mut count = 0u64;
    for (id, pay_enc) in rows {
        let plain = crate::crypto::open(old_key, &pay_enc, PAYLOAD_AAD)?;
        let resealed = crate::crypto::seal(new_key, &plain, PAYLOAD_AAD)?;
        tx.execute(
            "UPDATE email_outbox SET payload_enc = ?1 WHERE id = ?2",
            crate::sql::params![resealed, id],
        )?;
        count += 1;
    }
    Ok(crate::sealed_columns::ResealCounts::resealed(count))
}

/// RFC 100 stage 1: one sealed `recipient_enc` value and its AAD, for the
/// startup key check's "open one sealed row" step — see
/// `signing_keys::first_for_key_check`'s doc comment for the shared
/// rationale.
pub fn first_for_key_check_recipient(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    conn.query_row("SELECT recipient_enc FROM email_outbox LIMIT 1", [], |r| {
        r.get::<_, Vec<u8>>(0)
    })
    .optional()
    .map(|opt| opt.map(|enc| (enc, RECIPIENT_AAD.to_vec())))
}

/// Held finding R: the same probe as [`first_for_key_check_recipient`],
/// for `payload_enc`.
pub fn first_for_key_check_payload(
    conn: &crate::sql::Connection,
) -> crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>> {
    conn.query_row("SELECT payload_enc FROM email_outbox LIMIT 1", [], |r| {
        r.get::<_, Vec<u8>>(0)
    })
    .optional()
    .map(|opt| opt.map(|enc| (enc, PAYLOAD_AAD.to_vec())))
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// RFC 073: Count rows that have been pending in `queued` state for
/// longer than `stuck_threshold`. Used by the dashboard to surface
/// "outbox stuck" warnings — typically when SMTP credentials are wrong
/// or the SMTP host is unreachable.
pub async fn count_stuck_pending(
    db: &Database,
    stuck_threshold: chrono::Duration,
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<usize> {
    let cutoff = (now - stuck_threshold).to_rfc3339();
    db.with_read(move |conn| {
        let n: i64 = conn
            .prepare(
                "SELECT COUNT(*) FROM email_outbox \
                 WHERE state = 'queued' AND created_at < ?1",
            )?
            .query_row(crate::sql::params![cutoff], |row| row.get(0))?;
        Ok(n as usize)
    })
    .await
}

#[cfg(test)]
mod tests;
