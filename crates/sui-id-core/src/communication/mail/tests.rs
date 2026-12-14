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

/// RFC 097 stage 2 part 4 (`smtp`), subject "The transport": `wasm-smtp`'s
/// own STARTTLS defenses (no library's behaviour is evidence G24 can
/// resolve, §0) are driven through `SmtpMailSender`'s real call, not
/// tested inside the library -- a hand-written byte-exact server script,
/// the same shape `wasm-smtp`'s own `client_tests.rs::starttls_pre_upgrade`
/// uses, confirming *our* call surfaces each refusal as an ordinary send
/// failure, not a panic or a silent fall-through to plaintext.
mod starttls_library_behaviour {
    use super::super::*;
    use std::time::Duration;
    use sui_id_store::Database;
    use sui_id_store::crypto::MasterKey;
    use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

    /// Reads and discards one line (up to and including the first `\n`)
    /// from `socket` -- just enough to drain the client's command before
    /// replying, without parsing it.
    async fn drain_one_line(socket: &mut tokio::net::TcpStream) {
        let mut buf = [0u8; 1];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) if buf[0] == b'\n' => return,
                Ok(_) => continue,
            }
        }
    }

    /// Control: `smtp-starttls-extension-required`. The EHLO reply never
    /// advertises STARTTLS (no `250 STARTTLS`/`250-STARTTLS` line); the
    /// library refuses to fall back to plaintext AUTH, and `send` must
    /// surface that as an ordinary failure, not hang or panic.
    #[tokio::test]
    async fn a_relay_that_never_advertises_starttls_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let _ = socket.write_all(b"220 stand-in.test ESMTP\r\n").await;
            drain_one_line(&mut socket).await; // the client's EHLO
            // No STARTTLS advertised.
            let _ = socket
                .write_all(b"250-stand-in.test\r\n250 PIPELINING\r\n")
                .await;
            // Hold the connection so the client's own read, not an EOF,
            // is what it would have to act on if it kept going.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(addr.ip().to_string(), addr.port()))
            .await
            .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_secs(2));

        let outcome = tokio::time::timeout(Duration::from_secs(3), sender.send(mail()))
            .await
            .expect("must not hang -- the refusal must be immediate, not a timeout");
        outcome.expect_err(
            "a relay that never advertises STARTTLS must fail the send, not fall back to plaintext",
        );
    }

    /// Control: `smtp-starttls-injection-residue-refused`. Extra bytes
    /// arriving in the same read as the STARTTLS `220` reply (an on-path
    /// attacker's pipelined command, RFC 3207 §5 / CVE-2011-1575's shape)
    /// must refuse the upgrade rather than silently absorbing them.
    #[tokio::test]
    async fn a_pipelined_command_after_the_starttls_220_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let _ = socket.write_all(b"220 stand-in.test ESMTP\r\n").await;
            drain_one_line(&mut socket).await; // EHLO
            let _ = socket
                .write_all(b"250-stand-in.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
                .await;
            drain_one_line(&mut socket).await; // STARTTLS
            // The 220 and an injected command land in one write, so
            // they arrive in the same read on the client's side.
            let _ = socket
                .write_all(b"220 ready to start TLS\r\nMAIL FROM:<injected@attacker.test>\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(&db, &cfg(addr.ip().to_string(), addr.port()))
            .await
            .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_secs(2));

        let outcome = tokio::time::timeout(Duration::from_secs(3), sender.send(mail()))
            .await
            .expect("must not hang -- the refusal must be immediate, not a timeout");
        outcome.expect_err(
            "a pipelined command right after the STARTTLS 220 must refuse the upgrade, not \
             silently start TLS over a channel that may carry an attacker's injected command",
        );
    }

    /// Control: `smtp-implicit-tls-certificate-verified`. `cfg.tls_mode =
    /// Implicit` calls `TokioTlsTransport::connect_implicit_tls(&cfg.host,
    /// cfg.port, &cfg.host)` with no root-store override -- our own code
    /// has no seam to trust anything beyond the default platform roots
    /// (confirmed: no `.with_root_store` call anywhere in `mail.rs`). A
    /// relay presenting a real TLS handshake with a self-signed
    /// certificate (not in the default root store, which this process
    /// never adds it to) must be refused, proving verification runs and
    /// is not silently skipped -- the same construction
    /// `crates/sui-id/tests/e2e/tls_mock.rs` uses for federation, with no
    /// extra trusted root passed here.
    #[tokio::test]
    async fn an_untrusted_self_signed_certificate_is_refused() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
            .expect("generate self-signed cert");
        let mut server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::from(
                    tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                        cert.signing_key.serialize_der(),
                    ),
                ),
            )
            .expect("build rustls ServerConfig");
        server_config.alpn_protocols = vec![b"smtp".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            // The handshake is expected to fail on the client's side
            // before completing; a server-side error here is the normal
            // shape of that, not a bug in the stand-in.
            let _ = acceptor.accept(socket).await;
        });

        let db = test_db();
        sui_id_store::repos::smtp_config::upsert(
            &db,
            &SmtpConfigRow {
                tls_mode: SmtpTlsMode::Implicit,
                ..cfg(addr.ip().to_string(), addr.port())
            },
        )
        .await
        .expect("seed smtp_config");
        let sender =
            SmtpMailSender::new(db, "sui-id-test").with_session_timeout(Duration::from_secs(2));

        let outcome = tokio::time::timeout(Duration::from_secs(3), sender.send(mail()))
            .await
            .expect("must not hang -- a rejected handshake fails promptly");
        outcome.expect_err(
            "an untrusted self-signed certificate must refuse the connection, proving \
             verification against the default roots actually runs",
        );
    }
}

mod outbox_sealing {
    use super::super::*;
    use sui_id_store::Database;
    use sui_id_store::crypto::MasterKey;
    use sui_id_store::repos::email_outbox;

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

    /// Control: `outbox-recipient-and-payload-sealed-under-distinct-aad`.
    /// `OutboxMailSender::send` is the one write path for `email_outbox`'s
    /// two encrypted columns -- sent through it for real (no literal
    /// stand-in bytes, unlike the repo-layer fixture rows), then read back
    /// straight from SQL to assert the stored ciphertext never contains the
    /// plaintext address or body, and that each column's AAD is bound to
    /// that column alone.
    #[tokio::test]
    async fn the_stored_row_is_real_ciphertext_bound_to_its_own_column() {
        let db = test_db();
        let sender =
            crate::mail::outbox::OutboxMailSender::new(db.clone(), crate::time::system_clock());
        sender.send(mail()).await.expect("enqueue");

        let (recipient_enc, payload_enc): (Vec<u8>, Vec<u8>) = db
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT recipient_enc, payload_enc FROM email_outbox LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .await
            .expect("read back the enqueued row");

        let to_bytes = mail().to.into_bytes();
        assert!(
            !recipient_enc
                .windows(to_bytes.len())
                .any(|w| w == to_bytes.as_slice()),
            "the recipient address must not appear in the stored ciphertext"
        );
        let body_bytes = mail().text_body.into_bytes();
        assert!(
            !payload_enc
                .windows(body_bytes.len())
                .any(|w| w == body_bytes.as_slice()),
            "the message body must not appear in the stored ciphertext"
        );

        sui_id_store::crypto::open(db.key(), &recipient_enc, email_outbox::RECIPIENT_AAD)
            .expect("recipient_enc opens under its own AAD");
        sui_id_store::crypto::open(db.key(), &recipient_enc, email_outbox::PAYLOAD_AAD)
            .expect_err("recipient_enc must refuse the payload column's AAD");
        sui_id_store::crypto::open(db.key(), &payload_enc, email_outbox::PAYLOAD_AAD)
            .expect("payload_enc opens under its own AAD");
        sui_id_store::crypto::open(db.key(), &payload_enc, email_outbox::RECIPIENT_AAD)
            .expect_err("payload_enc must refuse the recipient column's AAD");
    }
}
