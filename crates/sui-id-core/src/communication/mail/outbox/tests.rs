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
