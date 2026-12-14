#![allow(clippy::expect_used)]
use super::*;

/// Control: `smtp-relay-password-sealed-under-its-own-aad`. The doc
/// comment on [`SMTP_PASSWORD_AAD`] claims a sealed value here "cannot
/// be cross-fed to a different column even if the master key were
/// misused" -- this exercises exactly that against a real neighbour
/// column's AAD (`email_outbox`'s), not just an arbitrary byte string.
#[tokio::test]
async fn seal_round_trips_and_refuses_a_foreign_column_aad() {
    let key = crate::crypto::MasterKey::generate();
    let ciphertext = seal_password("hunter2", &key).await.expect("seal");
    assert!(
        !ciphertext
            .windows(b"hunter2".len())
            .any(|w| w == b"hunter2"),
        "the plaintext password must not appear in the ciphertext"
    );

    let row = crate::models::SmtpConfigRow {
        enabled: true,
        host: "mail.example.com".into(),
        port: 587,
        tls_mode: crate::models::SmtpTlsMode::StartTls,
        username: Some("relay-user".into()),
        password_enc: Some(ciphertext.clone()),
        from_address: "sender@sui-id.test".into(),
        from_name: None,
        base_url: "https://sui-id.test".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    let opened = decrypt_password(&row, &key).await.expect("decrypt");
    assert_eq!(opened.as_deref(), Some("hunter2"));

    crate::crypto::open(&key, &ciphertext, crate::repos::email_outbox::RECIPIENT_AAD)
        .expect_err("a value sealed under smtp.password must refuse email_outbox's AAD");
}
