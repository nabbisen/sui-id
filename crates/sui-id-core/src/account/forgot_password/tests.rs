use super::*;
use chrono::Utc;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};

fn fresh_db() -> Database {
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

async fn outbox_row_count(db: &Database) -> i64 {
    db.with_conn(|c| {
        c.query_row("SELECT COUNT(*) FROM email_outbox", [], |r| r.get(0))
            .map_err(Into::into)
    })
    .await
    .expect("count")
}

/// RFC 001 requirement 6 (0.100.0 fix round): `notify_password_changed`
/// has no check of its own -- it relies on `OutboxMailSender::send`'s
/// own refusal, propagated to its caller (`handlers/me_security/
/// password.rs:196`), which takes the `tracing::warn!` path, not an
/// audited one, on any send failure including this.
#[tokio::test]
async fn notify_password_changed_queues_with_smtp_on_and_refuses_with_it_off() {
    let db = fresh_db();
    let mailer =
        crate::mail::outbox::OutboxMailSender::new(db.clone(), crate::time::system_clock());

    // Deliberately not calling `enable_smtp`: no row is queued.
    let err = notify_password_changed(
        &mailer,
        "alice@test.invalid",
        &Some("Alice".to_string()),
        sui_id_i18n::Locale::En,
    )
    .await
    .expect_err("smtp off must be refused");
    assert!(matches!(err, CoreError::BadRequest(_)));
    assert_eq!(outbox_row_count(&db).await, 0);

    enable_smtp(&db).await;
    notify_password_changed(
        &mailer,
        "alice@test.invalid",
        &Some("Alice".to_string()),
        sui_id_i18n::Locale::En,
    )
    .await
    .expect("smtp on must queue");
    assert_eq!(outbox_row_count(&db).await, 1);
}
