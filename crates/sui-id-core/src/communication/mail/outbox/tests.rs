use super::*;

/// Control: `smtp-relay-password-never-in-stored-error-text`'s own
/// limit. `redact_smtp_error` only folds `\r\n` and truncates --
/// `wasm_smtp::error::AuthError::Rejected` (the one AUTH-failure
/// variant this crate's `login` call can return) carries no client
/// credential field, only the server's own reply text, so an
/// ordinary rejection never reaches here with a password in it.
/// This proves what this function does NOT add: if the configured
/// relay's own reply text happened to contain something
/// secret-shaped, this function has no pattern that would strip it
/// -- `last_error` is a plaintext column, unlike `payload_enc`.
#[test]
fn it_strips_crlf_and_truncates_but_has_no_credential_pattern() {
    let server_echoed = "535 5.7.8 rejected for user 'bob' password 'hunter2'\r\nsecond line";
    let got = redact_smtp_error(server_echoed);
    assert_eq!(
        got,
        "535 5.7.8 rejected for user 'bob' password 'hunter2'  second line"
    );
    assert!(!got.contains('\r') && !got.contains('\n'));

    let long = "x".repeat(250);
    assert_eq!(redact_smtp_error(&long), format!("{}…", "x".repeat(200)));
}

/// `&cleaned[..200]` is a byte position, not a character one, so a cut
/// at exactly byte 200 is only sometimes a valid character boundary.
/// The three paddings below put byte 200 at each of the three places a
/// 3-byte character's own bytes can land: its first byte (a real
/// boundary either way), or one byte into it, or two bytes into it
/// (neither of the last two a valid boundary, which `floor_char_boundary`
/// rounds down from).
#[test]
fn it_shortens_multi_byte_text_cleanly_at_every_alignment() {
    for ascii_padding in 0..3 {
        let text = "x".repeat(ascii_padding) + &"日".repeat(80);
        let got = redact_smtp_error(&text);
        assert!(
            got.len() <= 200 + "…".len(),
            "padding {ascii_padding}: got {} bytes ({got})",
            got.len()
        );
        assert!(got.ends_with('…'), "padding {ascii_padding}: {got}");
    }
}

/// The same property, driven through the real `SmtpMailSender` and
/// `OutboxWorker` pair -- not just the pure function. A relay that
/// refuses before `EHLO` (a non-`2xx` greeting) puts its own reply text
/// directly into the error `redact_smtp_error` shortens, with a fixed
/// English prefix ahead of it ("invalid request: SMTP send failed:
/// smtp protocol error: during greeting, expected 2xx response but
/// received 421: ", 113 bytes) built from `wasm_smtp`'s own error
/// `Display` impls. `ascii_padding` shifts the Japanese text by 0, 1,
/// or 2 bytes, which is enough to put the 200th byte of the combined
/// string at each of the three places a character's bytes can land --
/// the same three cases the pure-function test above covers, reached
/// this time through the worker's own retry path rather than
/// constructed directly.
mod greeting_refusal_boundary {
    use super::*;
    use sui_id_store::crypto::MasterKey;
    use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn test_db() -> Database {
        Database::open_in_memory(MasterKey::generate()).expect("in-memory db")
    }

    fn cfg(host: String, port: u16) -> SmtpConfigRow {
        let now = Utc::now();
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

    /// Accepts every connection a send attempt opens (one per row this
    /// test seeds) and answers each with the same non-`2xx` greeting
    /// before the client has sent anything -- a relay that refuses
    /// outright, never a timeout.
    async fn refusing_relay(message: String) -> (String, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let line = format!("421 {message}\r\n");
                let _ = socket.write_all(line.as_bytes()).await;
            }
        });
        (addr.ip().to_string(), addr.port())
    }

    fn seed_row(db: &Database, id: EmailOutboxId) -> EmailOutboxRow {
        let now = Utc::now();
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
        }
    }

    async fn read_row(db: &Database, id: EmailOutboxId) -> (i64, String, Option<String>) {
        let db = db.clone();
        db.with_tx(move |tx| {
            let (attempt_count, state, last_error): (i64, String, Option<String>) = tx.query_row(
                "SELECT attempt_count, state, last_error FROM email_outbox WHERE id = ?1",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            Ok((attempt_count, state, last_error))
        })
        .await
        .expect("read row")
    }

    #[tokio::test]
    async fn a_relay_refusing_in_japanese_at_every_alignment_requeues_and_the_worker_continues() {
        for ascii_padding in 0..3 {
            let message = "x".repeat(ascii_padding) + &"日".repeat(40);
            let (host, port) = refusing_relay(message).await;
            let db = test_db();
            sui_id_store::repos::smtp_config::upsert(&db, &cfg(host, port))
                .await
                .expect("seed smtp_config");

            let first = EmailOutboxId::new();
            let second = EmailOutboxId::new();
            email_outbox::enqueue(&db, seed_row(&db, first))
                .await
                .expect("enqueue first");
            email_outbox::enqueue(&db, seed_row(&db, second))
                .await
                .expect("enqueue second");

            let sender = Arc::new(
                SmtpMailSender::new(db.clone(), "sui-id-test")
                    .with_session_timeout(Duration::from_secs(2)),
            );
            let worker = crate::mail::outbox::OutboxWorker::new(
                db.clone(),
                sender,
                crate::time::system_clock(),
                3600,
                5,
            );
            let handle = worker.spawn();

            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let (first_count, ..) = read_row(&db, first).await;
                    let (second_count, ..) = read_row(&db, second).await;
                    if first_count >= 1 && second_count >= 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "padding {ascii_padding}: both rows must be attempted -- \
                     whatever the first attempt does must not keep the worker \
                     from reaching the second"
                )
            });

            handle.abort();

            for (label, id) in [("first", first), ("second", second)] {
                let (attempt_count, state, last_error) = read_row(&db, id).await;
                assert_eq!(
                    attempt_count, 1,
                    "padding {ascii_padding}, {label} row: exactly one attempt must be counted"
                );
                assert_eq!(
                    state, "queued",
                    "padding {ascii_padding}, {label} row: a transient failure requeues, it does not fail permanently"
                );
                let err = last_error.unwrap_or_default();
                assert!(
                    err.len() <= 200 + "…".len(),
                    "padding {ascii_padding}, {label} row: stored error is {} bytes: {err}",
                    err.len()
                );
                assert!(
                    err.ends_with('…'),
                    "padding {ascii_padding}, {label} row: {err}"
                );
            }
        }
    }
}

mod smtp_off_refusal {
    use super::*;
    use sui_id_store::crypto::MasterKey;
    use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};

    fn test_db() -> Database {
        Database::open_in_memory(MasterKey::generate()).expect("db")
    }

    async fn enable_smtp(db: &Database) {
        let now = Utc::now();
        smtp_config::upsert(
            db,
            &SmtpConfigRow {
                enabled: true,
                host: "smtp.test.invalid".into(),
                port: 587,
                tls_mode: SmtpTlsMode::StartTls,
                username: None,
                password_enc: None,
                from_address: "noreply@test.invalid".into(),
                from_name: None,
                base_url: "https://idp.test.invalid".into(),
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .expect("upsert smtp");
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

    async fn outbox_row_count(db: &Database) -> i64 {
        db.with_conn(|c| {
            c.query_row("SELECT COUNT(*) FROM email_outbox", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .await
        .expect("count")
    }

    /// RFC 001 requirement 6 (0.100.0 fix round): the one write path
    /// every production send passes through refuses to queue with no
    /// enabled SMTP config, the same two errors `SmtpMailSender::send`
    /// returns for the same two reasons.
    #[tokio::test]
    async fn send_queues_a_row_with_smtp_on_and_refuses_with_it_off() {
        let db = test_db();
        let sender = OutboxMailSender::new(db.clone(), crate::time::system_clock());

        let err = sender
            .send(mail())
            .await
            .expect_err("no smtp_config row at all must be refused");
        assert!(matches!(err, CoreError::BadRequest(_)));
        assert_eq!(outbox_row_count(&db).await, 0);

        enable_smtp(&db).await;
        sender.send(mail()).await.expect("smtp on must queue");
        assert_eq!(outbox_row_count(&db).await, 1);

        // Disabled (not merely absent) must be refused the same way.
        let now = Utc::now();
        smtp_config::upsert(
            &db,
            &SmtpConfigRow {
                enabled: false,
                host: "smtp.test.invalid".into(),
                port: 587,
                tls_mode: SmtpTlsMode::StartTls,
                username: None,
                password_enc: None,
                from_address: "noreply@test.invalid".into(),
                from_name: None,
                base_url: "https://idp.test.invalid".into(),
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .expect("disable smtp");
        let err = sender
            .send(mail())
            .await
            .expect_err("a disabled config must be refused");
        assert!(matches!(err, CoreError::BadRequest(_)));
        assert_eq!(
            outbox_row_count(&db).await,
            1,
            "the disabled send must not have queued a second row"
        );
    }
}
