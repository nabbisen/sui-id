#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::mail::InMemoryMailSender;
use crate::mail::{MailSender, OutgoingMail};
use crate::time::system_clock;
use chrono::Utc;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::{Role, SmtpConfigRow, SmtpTlsMode, UserRow};
use sui_id_store::repos::users;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

async fn seed_local_user_with_email(db: &Database, email: &str) -> UserId {
    seed_local_user_with_username_and_email(db, &format!("user-{}", uuid::Uuid::new_v4()), email)
        .await
}

/// Review fix round 1, E3's test needs a username under its own
/// control (a username has no character rule beyond "not empty"),
/// unlike [`seed_local_user_with_email`]'s invented one.
async fn seed_local_user_with_username_and_email(
    db: &Database,
    username: &str,
    email: &str,
) -> UserId {
    let id = UserId::new();
    let now = Utc::now();
    users::create(
        db,
        &UserRow {
            email_verified_address: None,
            id,
            username: username.to_string(),
            display_name: None,
            is_admin: false,
            role: Role::User,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: UserSource::Local,
            external_stable_id: None,
            email: Some(email.into()),
            preferred_lang: None,
            email_normalized: Some(sui_id_shared::normalize_email(email)),
            email_verified_at: None,
        },
    )
    .await
    .expect("create user");
    id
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

/// Test table item 7 (RFC 101 R3's dispatch §4): a verifiable local user
/// — a real address, not yet verified, SMTP on, under the outstanding
/// cap — gets a token and a mail naming the fragment-form link.
#[tokio::test]
async fn request_verification_issues_a_token_for_a_verifiable_local_user() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id = seed_local_user_with_email(&db, "alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    let outcome = request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("request");
    assert_eq!(outcome, VerificationRequestOutcome::Sent);

    let active = email_verification_tokens::count_active_for_user(&db, user_id, Utc::now())
        .await
        .expect("count");
    assert_eq!(active, 1, "exactly one token issued");

    let sent = mailer.drain().await;
    assert_eq!(sent.len(), 1, "mail dispatched");
    assert!(
        sent[0].text_body.contains("/verify-email#t="),
        "the link carries the token in the fragment: {}",
        sent[0].text_body
    );
    assert!(
        !sent[0].text_body.contains("?t="),
        "the token must never appear in a query string"
    );
}

async fn seed_directory_user_with_email(db: &Database, email: &str) -> UserId {
    users::upsert_ldap_shadow(
        db,
        users::LdapShadowData {
            username: format!("ldap-{}", uuid::Uuid::new_v4()),
            display_name: None,
            email: Some(email.into()),
            external_stable_id: uuid::Uuid::new_v4().to_string(),
        },
        Utc::now(),
    )
    .await
    .expect("upsert ldap shadow")
}

/// Table item 8: a directory (LDAP) user's own request is refused inside
/// the handler — the account's own source, not merely the missing button
/// on its account page. Mutation: drop the `UserSource::Ldap` check.
#[tokio::test]
async fn request_verification_refuses_a_directory_user() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id = seed_directory_user_with_email(&db, "ldap-alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    let outcome = request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("request");
    assert_eq!(outcome, VerificationRequestOutcome::RefusedDirectory);
    assert_eq!(mailer.drain().await.len(), 0);
    let active = email_verification_tokens::count_active_for_user(&db, user_id, Utc::now())
        .await
        .expect("count");
    assert_eq!(active, 0, "no token issued");
}

/// Table item 9: with SMTP off, the request is refused — not merely the
/// account page's button missing. Mutation: drop the `smtp_config` check.
#[tokio::test]
async fn request_verification_refuses_when_smtp_is_off() {
    let db = fresh_db();
    // Deliberately not calling `enable_smtp`.
    let user_id = seed_local_user_with_email(&db, "alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    let outcome = request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("request");
    assert_eq!(outcome, VerificationRequestOutcome::RefusedSmtpOff);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Table item 7: a 4th request with 3 outstanding links is refused, and
/// the refusal is itself recorded as a failure row (no token, no mail).
/// Mutation: drop the outstanding-count check.
#[tokio::test]
async fn request_verification_refuses_a_fourth_request_with_three_outstanding() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id = seed_local_user_with_email(&db, "alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    for _ in 0..3 {
        let outcome = request_verification(
            &db,
            &clock,
            &mailer,
            "https://idp.test.invalid",
            user_id,
            None,
        )
        .await
        .expect("request");
        assert_eq!(outcome, VerificationRequestOutcome::Sent);
    }
    mailer.drain().await;

    let outcome = request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("4th request");
    assert_eq!(outcome, VerificationRequestOutcome::RefusedOutstanding);
    assert_eq!(mailer.drain().await.len(), 0, "no mail for the 4th request");

    let active = email_verification_tokens::count_active_for_user(&db, user_id, Utc::now())
        .await
        .expect("count");
    assert_eq!(active, 3, "still exactly the first three tokens");

    let tail = sui_id_store::repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.email.verification_requested");
    assert_eq!(tail.note.as_deref(), Some("outstanding=3"));
    // RFC 104 D4: `"denied"`, not the retired `"failure"`.
    assert_eq!(tail.result, "denied", "a refusal row, not a success");
}

/// Always refuses to send, for review fix round 1 E2's test: a failed
/// send must not leave a token that counts against the outstanding
/// cap.
struct FailingMailSender;

impl MailSender for FailingMailSender {
    fn send<'a>(
        &'a self,
        _mail: OutgoingMail,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = CoreResult<crate::mail::MailSendOutcome>> + Send + 'a>,
    > {
        Box::pin(async { Err(crate::errors::CoreError::BadRequest("send failed".into())) })
    }
}

/// Review fix round 1, E2: a failed send must revoke its own token, so
/// it stops counting against the outstanding-link cap. Three failed
/// sends, while SMTP is reachable but the mailer itself fails, must
/// not leave the user stuck once sending works again. Mutation: skip
/// the revoke in `request_verification`'s `Err` arm.
#[tokio::test]
async fn request_verification_revokes_the_token_on_a_failed_send() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id = seed_local_user_with_email(&db, "alice@test.invalid").await;
    let clock = system_clock();
    let failing = FailingMailSender;

    for _ in 0..3 {
        let outcome = request_verification(
            &db,
            &clock,
            &failing,
            "https://idp.test.invalid",
            user_id,
            None,
        )
        .await
        .expect("request");
        assert_eq!(outcome, VerificationRequestOutcome::MailFailed);
    }

    let active = email_verification_tokens::count_active_for_user(&db, user_id, Utc::now())
        .await
        .expect("count");
    assert_eq!(
        active, 0,
        "each failed send's token must be revoked, not left outstanding"
    );

    let working = InMemoryMailSender::new();
    let outcome = request_verification(
        &db,
        &clock,
        &working,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("4th request, once sending works again");
    assert_eq!(
        outcome,
        VerificationRequestOutcome::Sent,
        "not refused by a cap three revoked tokens must not count against"
    );
}

/// Review fix round 1, E3: a username has no character rule beyond
/// "not empty", and the mail's intro embeds it unescaped on the HTML
/// side. Mutation: remove the escape around `email_verify_email_intro`
/// in the HTML body.
#[tokio::test]
async fn request_verification_escapes_the_username_in_the_html_body() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id =
        seed_local_user_with_username_and_email(&db, "<b>\"x\"</b>", "alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    let outcome = request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("request");
    assert_eq!(outcome, VerificationRequestOutcome::Sent);

    let sent = mailer.last().await.expect("mail");
    assert!(
        sent.text_body.contains("<b>\"x\"</b>"),
        "the text body carries the username verbatim: {}",
        sent.text_body
    );
    let html = sent.html_body.expect("html body");
    assert!(
        !html.contains("<b>\"x\"</b>"),
        "the username must not appear as live markup in the HTML body: {html}"
    );
    assert!(
        html.contains("&lt;b&gt;&quot;x&quot;&lt;/b&gt;"),
        "the username must appear escaped in the HTML body: {html}"
    );
}

/// Review fix round 1, E4: without JavaScript, the link's fragment
/// never reaches the confirm form, and the mail must carry the code
/// to paste in instead -- the field's label on `/verify-email` must
/// also name what it asks for. Mutation: drop the code from the text
/// body.
#[tokio::test]
async fn request_verification_mail_carries_the_code_outside_the_link() {
    let db = fresh_db();
    enable_smtp(&db).await;
    let user_id = seed_local_user_with_email(&db, "alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();

    request_verification(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        None,
    )
    .await
    .expect("request");

    let sent = mailer.last().await.expect("mail");
    let link_start = sent
        .text_body
        .find("/verify-email#t=")
        .expect("link present");
    let token_in_link = sent.text_body[link_start + "/verify-email#t=".len()..]
        .split_whitespace()
        .next()
        .expect("token in link")
        .to_string();
    let after_link = &sent.text_body[link_start + token_in_link.len()..];
    assert!(
        after_link.contains(&token_in_link),
        "the text body carries the code a second time, outside the link: {}",
        sent.text_body
    );
    let html = sent.html_body.expect("html body");
    assert!(
        html.contains(&format!("<code>{token_in_link}</code>")),
        "the HTML body carries the code too: {html}"
    );
}
