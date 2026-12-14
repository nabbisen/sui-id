//! RFC 097 fix dispatch item 4, fix round: the outbox's two counters.
//!
//! This is its own integration-test binary, not a unit test inside
//! `sui-id-core`, so no unrelated test shares its process -- the only
//! other code able to move `sui_id_store::GLOBAL_METRICS` here is what
//! each test below spawns itself. `cargo test` still runs this
//! binary's own tests on multiple threads by default, so the four
//! tests still serialize on `LOCK` and assert exact (`==`) deltas,
//! rather than `>=1`, against the shared process-wide counters.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use sui_id_core::mail::SmtpMailSender;
use sui_id_core::mail::outbox::OutboxWorker;
use sui_id_core::time::system_clock;
use sui_id_shared::ids::EmailOutboxId;
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;
use sui_id_store::metrics::{Metrics, outbox_fail_reason};
use sui_id_store::models::{EmailOutboxRow, EmailOutboxState, SmtpConfigRow, SmtpTlsMode};
use sui_id_store::repos::email_outbox;
use tokio::net::TcpListener;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("in-memory db")
}

/// Installs a real `Metrics` as the process global if none is
/// installed yet. Idempotent: every test in this binary runs under
/// `LOCK`, so only the first one actually installs it.
fn ensure_global_metrics() {
    if sui_id_store::global_metrics().is_none() {
        let m = Metrics::new().expect("metrics");
        sui_id_store::set_global_metrics(m);
    }
}

fn enqueued_count() -> i64 {
    sui_id_store::global_metrics()
        .expect("installed by ensure_global_metrics")
        .email_outbox_enqueued_total
        .get() as i64
}

fn failed_count(reason: &str) -> i64 {
    sui_id_store::global_metrics()
        .expect("installed by ensure_global_metrics")
        .email_outbox_failed_total
        .with_label_values(&[reason])
        .get() as i64
}

fn seed_row(db: &Database, id: EmailOutboxId, payload: &[u8]) -> EmailOutboxRow {
    let now = chrono::Utc::now();
    EmailOutboxRow {
        id,
        state: EmailOutboxState::Queued,
        template: "direct".into(),
        recipient_enc: sui_id_store::crypto::seal(
            db.key(),
            b"to@sui-id.test",
            email_outbox::RECIPIENT_AAD,
        )
        .expect("seal recipient"),
        payload_enc: sui_id_store::crypto::seal(db.key(), payload, email_outbox::PAYLOAD_AAD)
            .expect("seal payload"),
        attempt_count: 0,
        next_attempt_at: now,
        last_error: None,
        locale: None,
        created_at: now,
        updated_at: now,
    }
}

const VALID_PAYLOAD: &[u8] =
    br#"{"to":"to@sui-id.test","subject":"s","text_body":"b","html_body":null}"#;

async fn wait_until_failed(db: &Database, id: EmailOutboxId) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let state: String = db
                .with_tx(move |tx| {
                    tx.query_row(
                        "SELECT state FROM email_outbox WHERE id = ?1",
                        [id.to_string()],
                        |r| r.get(0),
                    )
                    .map_err(Into::into)
                })
                .await
                .expect("read row");
            if state == "failed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("row must reach failed within the outer bound");
}

/// A successful enqueue -- counted only after the write succeeds
/// (moved there by this same fix round; see the mutation report in
/// the return).
#[tokio::test]
async fn a_successful_enqueue_counts_once() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = test_db();
    let before = enqueued_count();
    email_outbox::enqueue(&db, seed_row(&db, EmailOutboxId::new(), VALID_PAYLOAD))
        .await
        .expect("enqueue");
    assert_eq!(
        enqueued_count(),
        before + 1,
        "enqueueing one row must count exactly one enqueue"
    );
}

/// A transient failure that is scheduled for a retry.
#[tokio::test]
async fn a_retried_failure_counts_as_transport() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = test_db();
    let id = EmailOutboxId::new();
    email_outbox::enqueue(&db, seed_row(&db, id, VALID_PAYLOAD))
        .await
        .expect("enqueue");
    let before = failed_count(outbox_fail_reason::TRANSPORT);
    let now = chrono::Utc::now();
    email_outbox::record_failure(&db, id, "transient".into(), now, now)
        .await
        .expect("record_failure");
    assert_eq!(
        failed_count(outbox_fail_reason::TRANSPORT),
        before + 1,
        "a retried failure must count exactly one transport failure"
    );
}

/// A failure at `max_attempts`, driven through the real worker
/// against a peer that never answers -- `process_row` itself chooses
/// `mark_permanently_failed` once `attempt >= max_attempts`.
#[tokio::test]
async fn a_failure_at_max_attempts_counts_as_permanent() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((_socket, _)) = listener.accept().await else {
            return;
        };
        // Accept, then never write a byte -- every attempt times out.
        std::future::pending::<()>().await;
    });

    let db = test_db();
    let now = chrono::Utc::now();
    sui_id_store::repos::smtp_config::upsert(
        &db,
        &SmtpConfigRow {
            enabled: true,
            host: addr.ip().to_string(),
            port: addr.port(),
            tls_mode: SmtpTlsMode::StartTls,
            username: None,
            password_enc: None,
            from_address: "sender@sui-id.test".into(),
            from_name: None,
            base_url: "https://sui-id.test".into(),
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("seed smtp_config");

    let id = EmailOutboxId::new();
    email_outbox::enqueue(&db, seed_row(&db, id, VALID_PAYLOAD))
        .await
        .expect("enqueue");

    let before = failed_count(outbox_fail_reason::PERMANENT);
    let sender = std::sync::Arc::new(
        SmtpMailSender::new(db.clone(), "sui-id-test")
            .with_session_timeout(std::time::Duration::from_millis(200)),
    );
    // max_attempts = 1: the first failure is already the last one.
    let worker = OutboxWorker::new(db.clone(), sender, system_clock(), 3600, 1);
    let handle = worker.spawn();

    wait_until_failed(&db, id).await;
    handle.abort();
    let _ = handle.await;

    assert_eq!(
        failed_count(outbox_fail_reason::PERMANENT),
        before + 1,
        "a failure at max_attempts must count exactly one permanent failure"
    );
}

/// An undecryptable payload -- `process_row` marks it permanently
/// failed before ever touching the network, so no SMTP config or
/// stand-in peer is needed here.
#[tokio::test]
async fn an_undecryptable_payload_counts_as_permanent() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = test_db();
    let id = EmailOutboxId::new();
    let mut row = seed_row(&db, id, VALID_PAYLOAD);
    row.payload_enc = b"not a valid sealed payload".to_vec();
    email_outbox::enqueue(&db, row).await.expect("enqueue");

    let before = failed_count(outbox_fail_reason::PERMANENT);
    let sender = std::sync::Arc::new(SmtpMailSender::new(db.clone(), "sui-id-test"));
    let worker = OutboxWorker::new(db.clone(), sender, system_clock(), 3600, 5);
    let handle = worker.spawn();

    wait_until_failed(&db, id).await;
    handle.abort();
    let _ = handle.await;

    assert_eq!(
        failed_count(outbox_fail_reason::PERMANENT),
        before + 1,
        "an undecryptable payload must count exactly one permanent failure"
    );
}
