//! RFC 093 G09 follow-up (review finding B2): `wasm-smtp-tokio`'s
//! implicit-TLS transport hits the identical rustls `ClientConfig::builder()`
//! panic as `ldap3`'s TLS path (see
//! `crates/sui-id-store/tests/ldap_smoke.rs` for the full mechanism). The
//! `serve_dev` entry point builds a real `SmtpMailSender` without going
//! through `runtime::startup::prepare()`, so it was missed by the original
//! fix, which only ran there. The fix now installs the provider in `main()`
//! before subcommand dispatch, covering every entry point including
//! `serve_dev`; this test proves the same provider-install precondition
//! this crate depends on for that fix to work, using the exact call site
//! `SmtpMailSender::send` uses (`mail.rs:197`).
//!
//! Unlike `ldap_smoke.rs`, this is a positive-only check: installing a
//! provider is a harmless, idempotent, additive operation for any other
//! test that happens to share this process, so it needs none of
//! `ldap_smoke.rs`'s subprocess isolation. It does not attempt a
//! `SmtpMailSender::send` end-to-end (that requires a live `smtp_config` DB
//! row and is exercised by the existing outbox/e2e coverage); it isolates
//! the one thing this finding was about — the transport construction that
//! panics without a provider.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use tokio::net::TcpListener;
use wasm_smtp_tokio::TokioTlsTransport;

/// With the provider installed (matching `runtime::startup::
/// install_rustls_crypto_provider`'s choice of `aws_lc_rs`), the implicit-TLS
/// transport reaches the TLS/provider path — `ClientConfig::builder()`
/// succeeds — and only fails once it attempts a handshake against a fixture
/// that never speaks TLS. A connection-level error or timeout here is
/// expected and acceptable; a panic is not.
#[tokio::test]
async fn smtp_implicit_tls_reaches_provider_path_without_panicking() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    let accept = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            drop(stream);
        }
    });

    let attempt = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TokioTlsTransport::connect_implicit_tls(
            &addr.ip().to_string(),
            addr.port(),
            &addr.ip().to_string(),
        ),
    )
    .await;

    match attempt {
        Ok(Ok(_)) => panic!("connection unexpectedly succeeded against a non-TLS fixture"),
        Ok(Err(_)) => {
            // A typed IO/TLS error (rather than a panic) proves the provider
            // path executed.
        }
        Err(_) => {
            // Timed out mid-handshake. A missing provider panics
            // immediately rather than hanging, so this also proves the
            // provider path was reached.
        }
    }

    accept.abort();
}

/// Held finding: an SMTP session had no time bound at all (neither
/// `wasm-smtp` nor `wasm-smtp-tokio` add one). `run_smtp_session` is now
/// wrapped, whole-session, in `bounded_session`/`SMTP_SESSION_TIMEOUT` --
/// these tests drive `SmtpMailSender` (and, for the fourth, `OutboxWorker`)
/// through a raw TCP stand-in against both kinds of peer the project's own
/// rule requires: one that never answers, and one that keeps answering but
/// never finishes.
mod session_bound {
    use super::super::*;
    use std::time::Duration;
    use sui_id_store::Database;
    use sui_id_store::crypto::MasterKey;
    use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    enum Peer {
        /// Accepts the connection, then answers nothing, ever.
        Silent,
        /// Accepts, then sends an SMTP continuation line (`220-...`, never
        /// a terminating `220 ...`) every 100ms, forever.
        Drip,
    }

    /// Starts one stand-in, accepting exactly one connection, and returns
    /// its loopback `(host, port)`.
    async fn stand_in(peer: Peer) -> (String, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            match peer {
                Peer::Silent => loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                },
                Peer::Drip => loop {
                    if socket
                        .write_all(b"220-stand-in.test ESMTP\r\n")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                },
            }
        });
        (addr.ip().to_string(), addr.port())
    }

    fn cfg(host: String, port: u16) -> SmtpConfigRow {
        let now = chrono::Utc::now();
        SmtpConfigRow {
            enabled: true,
            host,
            port,
            tls_mode: SmtpTlsMode::StartTls,
            username: None,
            password_enc: None,
            from_address: "sender@sui-id.test".into(),
            from_name: None,
            base_url: "https://sui-id.test".into(),
            created_at: now,
            updated_at: now,
        }
    }

    fn test_db() -> Database {
        Database::open_in_memory(MasterKey::generate()).expect("in-memory db")
    }

    fn mail() -> OutgoingMail {
        OutgoingMail {
            to: "recipient@sui-id.test".into(),
            subject: "subject".into(),
            text_body: "body".into(),
            html_body: None,
            locale: None,
        }
    }

    /// Control: `smtp-session-bounded-by-timeout`, half 1 -- a peer that
    /// accepts and never writes a byte (not even the greeting).
    #[tokio::test]
    async fn a_silent_peer_is_bound_by_the_session_timeout() {
        let (host, port) = stand_in(Peer::Silent).await;
        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(host, port))
            .await
            .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_millis(300));

        let outcome = tokio::time::timeout(Duration::from_secs(2), sender.send(mail()))
            .await
            .expect("must not hang past the outer bound -- the test's own safety net");
        let err = outcome.expect_err("a silent peer must fail the send, not hang or succeed");
        assert!(
            err.to_string().contains("timed out"),
            "expected a session-timeout error: {err}"
        );
    }

    /// Control: `smtp-session-bounded-by-timeout`, half 2 -- a peer that
    /// keeps answering (a continuation line every 100ms) but never
    /// completes a response. A per-read bound would pass this and still
    /// hang; the whole-session bound does not.
    #[tokio::test]
    async fn a_dripping_peer_is_bound_by_the_session_timeout() {
        let (host, port) = stand_in(Peer::Drip).await;
        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(host, port))
            .await
            .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_millis(300));

        let outcome = tokio::time::timeout(Duration::from_secs(2), sender.send(mail()))
            .await
            .expect("must not hang past the outer bound -- the test's own safety net");
        let err = outcome.expect_err("a dripping peer must fail the send, not hang or succeed");
        assert!(
            err.to_string().contains("timed out"),
            "expected a session-timeout error: {err}"
        );
    }

    /// `test_connection` goes through the same `bounded_session` call as
    /// `send` -- proved against the silent peer, not re-proved against the
    /// dripping one (the bound is the same call either way).
    #[tokio::test]
    async fn test_connection_is_bound_by_the_session_timeout() {
        let (host, port) = stand_in(Peer::Silent).await;
        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(host, port))
            .await
            .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_millis(300));

        let outcome = tokio::time::timeout(Duration::from_secs(2), sender.test_connection())
            .await
            .expect("must not hang past the outer bound -- the test's own safety net");
        let err = outcome.expect_err("a silent peer must fail test_connection, not hang");
        assert!(
            err.to_string().contains("timed out"),
            "expected a session-timeout error: {err}"
        );
    }

    /// The worker continues: two rows queued against a relay that is
    /// silent for both, with a short session bound. The first attempt
    /// must not stall the second -- before this fix, one hung session
    /// stopped the whole outbox until a restart.
    #[tokio::test]
    async fn the_worker_claims_the_second_row_after_the_first_times_out() {
        use sui_id_shared::ids::EmailOutboxId;
        use sui_id_store::models::{EmailOutboxRow, EmailOutboxState};
        use sui_id_store::repos::email_outbox;

        let (host, port) = stand_in(Peer::Silent).await;
        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(host, port))
            .await
            .expect("seed smtp_config");

        let now = chrono::Utc::now();
        let seed_row = |id: EmailOutboxId| EmailOutboxRow {
            id,
            state: EmailOutboxState::Queued,
            template: "direct".into(),
            recipient_enc: sui_id_store::crypto::seal(
                db.key(),
                b"to@sui-id.test",
                email_outbox::RECIPIENT_AAD,
            )
            .expect("seal recipient"),
            payload_enc: sui_id_store::crypto::seal(
                db.key(),
                br#"{"to":"to@sui-id.test","subject":"s","text_body":"b","html_body":null}"#,
                email_outbox::PAYLOAD_AAD,
            )
            .expect("seal payload"),
            attempt_count: 0,
            next_attempt_at: now,
            last_error: None,
            locale: None,
            created_at: now,
            updated_at: now,
        };
        let first = EmailOutboxId::new();
        let second = EmailOutboxId::new();
        email_outbox::enqueue(&db, seed_row(first))
            .await
            .expect("enqueue first");
        email_outbox::enqueue(&db, seed_row(second))
            .await
            .expect("enqueue second");

        let sender = std::sync::Arc::new(
            SmtpMailSender::new(db.clone(), "sui-id-test")
                .with_session_timeout(Duration::from_millis(200)),
        );
        let worker = crate::mail::outbox::OutboxWorker::new(
            db.clone(),
            sender,
            crate::time::system_clock(),
            3600,
            5,
        );
        let handle = worker.spawn();

        let read_row = |id: EmailOutboxId| {
            let db = db.clone();
            async move {
                db.with_tx(move |tx| {
                    let (attempt_count, state): (i64, String) = tx.query_row(
                        "SELECT attempt_count, state FROM email_outbox WHERE id = ?1",
                        [id.to_string()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    Ok((attempt_count, state))
                })
                .await
                .expect("read row")
            }
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (first_count, _) = read_row(first).await;
                let (second_count, _) = read_row(second).await;
                if first_count >= 1 && second_count >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect(
            "both rows must have been attempted within the outer bound -- \
             the first timing out must not stop the worker from claiming \
             the second",
        );

        handle.abort();
    }
}
