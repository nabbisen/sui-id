#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::mail::InMemoryMailSender;
use crate::time::system_clock;
use chrono::Utc;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::{Role, UserRow};
use sui_id_store::repos::users;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

async fn seed_local_user(db: &Database, username: &str, email: Option<&str>) -> UserId {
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
            email: email.map(String::from),
            preferred_lang: None,
            email_normalized: email.map(sui_id_shared::normalize_email),
            email_verified_at: None,
        },
    )
    .await
    .expect("create user");
    id
}

async fn seed_directory_user(db: &Database, email: &str) -> UserId {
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

/// `0.99.0` stage 1 (B4): a step-up-fresh session for the acting user,
/// for `request_change`'s own in-transaction re-check.
async fn seed_stepped_up_session(db: &Database, user_id: UserId) -> sui_id_shared::ids::SessionId {
    let id = sui_id_shared::ids::SessionId::new();
    let now = Utc::now();
    let row = sui_id_store::models::SessionRow {
        id,
        user_id,
        expires_at: now + chrono::Duration::hours(1),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Pwd],
        last_step_up_at: Some(now),
        last_step_up_method: Some("password".to_owned()),
        last_used_at: None,
        authenticated_at: now,
        authenticated_by: sui_id_store::models::SignInTimeSource::Credential,
    };
    sui_id_store::commands::sign_in_with_password(db, row, None)
        .await
        .expect("seed stepped-up session");
    id
}

/// Table item: a verifiable local user with a previous address gets a
/// confirmation mail at the new address and a notice at the old one.
#[tokio::test]
async fn request_change_sends_confirmation_and_notice() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::Sent);

    let sent = mailer.drain().await;
    assert_eq!(sent.len(), 2, "confirmation to new address + notice to old");
    assert!(sent.iter().any(|m| m.to == "new@test.invalid"));
    assert!(sent.iter().any(|m| m.to == "alice@test.invalid"));
    for m in &sent {
        assert!(
            !m.text_body.contains("new@test.invalid") || m.to == "new@test.invalid",
            "the notice to the old address must never name the new one"
        );
    }

    let user = users::get(&db, user_id).await.expect("get");
    assert_eq!(
        user.email.as_deref(),
        Some("alice@test.invalid"),
        "D2: the live address does not move until confirmed"
    );
}

/// Mutation: drop the `UserSource::Ldap` check.
#[tokio::test]
async fn request_change_refuses_a_directory_user() {
    let db = fresh_db();
    let user_id = seed_directory_user(&db, "ldap-alice@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedDirectory);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Dispatch §4: "a directory user is refused inside `U11`, for both
/// actors" -- the self-service case is the test above; this is the
/// same refusal reached through an administrator's own request on the
/// directory user's behalf.
#[tokio::test]
async fn request_change_refuses_a_directory_user_requested_by_an_admin() {
    let db = fresh_db();
    let admin_id = seed_local_user(&db, "admin", Some("admin@test.invalid")).await;
    let user_id = seed_directory_user(&db, "ldap-bob@test.invalid").await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, admin_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        admin_id,
        user_id,
        Some(admin_id),
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedDirectory);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Fix round F2: an administrator naming their own account is refused
/// -- that belongs to R4 (self-service), signed in as themselves, not
/// R5. Mutation: drop the `admin_id == Some(target_user_id)` check.
#[tokio::test]
async fn request_change_refuses_an_administrator_naming_their_own_account() {
    let db = fresh_db();
    let admin_id = seed_local_user(&db, "admin", Some("admin@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, admin_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        admin_id,
        admin_id,
        Some(admin_id),
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedOwnAccount);
    assert_eq!(mailer.drain().await.len(), 0);

    let live = email_change_requests::find_live_for_user(&db, admin_id, chrono::Utc::now())
        .await
        .expect("find live");
    assert!(live.is_none(), "no row was written");
}

/// Mutation: drop the same-address comparison.
#[tokio::test]
async fn request_change_refuses_the_accounts_own_current_address() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "Alice@Test.Invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedSameAddress);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Mutation: drop `sui_id_shared::check_address`'s call.
#[tokio::test]
async fn request_change_refuses_an_address_that_fails_the_shape_check() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "not-an-address",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedInvalidAddress);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Dispatch §4 row 16: the 254-byte bound, exercised through the
/// request itself rather than only through federation's own copy
/// (`crates/sui-id/src/http/optional_claims/tests.rs`'s
/// `an_email_over_254_bytes_is_refused`, same underlying
/// `sui_id_shared::check_address`). Mutation: drop
/// `sui_id_shared::check_address`'s call.
#[tokio::test]
async fn request_change_refuses_an_address_over_254_bytes() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let local = "a".repeat(250);
    let too_long = format!("{local}@example.com");
    assert!(too_long.len() > 254);
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        &too_long,
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedInvalidAddress);
    assert_eq!(mailer.drain().await.len(), 0);
}

/// Mutation: drop the 24h relay-bound count check.
#[tokio::test]
async fn request_change_refuses_a_fourth_request_in_24_hours() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    for n in 0..3 {
        let outcome = request_change(
            &db,
            &clock,
            &mailer,
            "https://idp.test.invalid",
            user_id,
            user_id,
            None,
            &format!("new{n}@test.invalid"),
            None,
            session,
        )
        .await
        .expect("request");
        assert_eq!(outcome, RequestChangeOutcome::Sent);
    }
    mailer.drain().await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "new3@test.invalid",
        None,
        session,
    )
    .await
    .expect("4th request");
    assert_eq!(outcome, RequestChangeOutcome::RefusedTooManyRequests);
    assert_eq!(mailer.drain().await.len(), 0, "no mail for the 4th request");
}

/// Table item: the address is already in use by another account. The
/// mail to the new address differs, but no notice goes to the old one,
/// and the outcome is indistinguishable from an ordinary `Sent`.
#[tokio::test]
async fn request_change_an_address_already_in_use_is_enumeration_safe() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let _taken_by = seed_local_user(&db, "bob", Some("taken@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "taken@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(
        outcome,
        RequestChangeOutcome::Sent,
        "the caller cannot tell this apart from a real request"
    );

    // Fix round F1: an in-use request takes exactly the free path's
    // shape -- a mail to the new address (here saying it's already in
    // use, not carrying a token) and a request-time notice to the
    // previous one, same as `request_change_sends_confirmation_and_
    // notice`'s own assertions below. Mutation: skip the notice in
    // the in-use branch -- without it, this count is 1, not 2.
    let sent = mailer.drain().await;
    assert_eq!(
        sent.len(),
        2,
        "the mail to the new address + the notice to the old, same as a free request"
    );
    assert!(sent.iter().any(|m| m.to == "taken@test.invalid"));
    assert!(sent.iter().any(|m| m.to == "alice@test.invalid"));
    for m in &sent {
        assert!(
            !m.text_body
                .contains("https://idp.test.invalid/confirm-email-change"),
            "an in-use attempt never mails a usable confirmation link"
        );
    }

    let user = users::get(&db, user_id).await.expect("get");
    assert_eq!(
        user.email.as_deref(),
        Some("alice@test.invalid"),
        "nothing changed"
    );
}

/// Fix round F1: "the in-use mail records `change_email_sent` or
/// `change_email_failed` by its real result, and a failure returns
/// `MailFailed`, as the free path does" -- before this fix, the
/// in-use branch swallowed the send result (`let _ = mailer.send(..)
/// .await`) and always reported `Sent`. Mutation: restore that
/// swallow -- without it, this returns `MailFailed`, not `Sent`.
#[tokio::test]
async fn request_change_an_in_use_address_reports_mail_failed_on_a_real_failure() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let _taken_by = seed_local_user(&db, "bob", Some("taken@test.invalid")).await;
    let clock = system_clock();
    let failing = FailingMailSender;
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &failing,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "taken@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::MailFailed);
}

/// Dispatch §3.6: an administrator's request names the admin in the
/// request-time notice body, distinct from the person's own wording.
#[tokio::test]
async fn request_change_by_an_admin_sends_the_admin_worded_notice() {
    let db = fresh_db();
    let admin_id = seed_local_user(&db, "admin", Some("admin@test.invalid")).await;
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, admin_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        admin_id,
        user_id,
        Some(admin_id),
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::Sent);

    let sent = mailer.drain().await;
    let notice = sent
        .iter()
        .find(|m| m.to == "alice@test.invalid")
        .expect("notice to the old address");
    assert!(
        notice.text_body.contains("administrator")
            || notice.text_body.contains("管理者")
            || notice.text_body.contains("管理员"),
        "the admin-initiated wording must differ from the self-service one: {}",
        notice.text_body
    );
}

/// Always refuses to send, for the dispatch §4 row: "a failed send of
/// the confirmation cancels the request" (mirrors `email_verification`'s
/// own `FailingMailSender`, RFC 101 R3's E2 precedent).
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

/// Dispatch §4: a failed send of the confirmation mail cancels the
/// request row -- no one holds a link that never arrived. Mutation:
/// skip the cancel in `request_change`'s `Err` arm.
#[tokio::test]
async fn request_change_cancels_the_row_on_a_failed_confirmation_send() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let failing = FailingMailSender;
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &failing,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::MailFailed);

    let live = email_change_requests::find_live_for_user(&db, user_id, chrono::Utc::now())
        .await
        .expect("find live");
    assert!(
        live.is_none(),
        "a request whose confirmation mail failed must not stay live"
    );
}

/// Dispatch §4: "HTML escaping of every formatted value in the three
/// new mails" -- the confirmation mail, the in-use notice, and the
/// request-time notice (`RequestedBySelf`; `RequestedByAdmin` and
/// `Changed` share the same template, see
/// `send_notice`/`send_changed_notice`). Mutation: remove one of the
/// three `html_escape` calls this test depends on.
#[tokio::test]
async fn request_change_escapes_the_username_in_every_html_body() {
    let db = fresh_db();
    let evil = "<b>\"x\"</b>";
    let user_id = seed_local_user(&db, evil, Some("alice@test.invalid")).await;
    let _taken_by = seed_local_user(&db, "bob", Some("taken@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    // In-use mail: the new address is already someone else's.
    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "taken@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::Sent);
    let in_use_mail = mailer
        .drain()
        .await
        .into_iter()
        .next()
        .expect("in-use mail");
    assert_html_escapes_username(&in_use_mail, evil);

    // Confirmation + request-time notice: a free address.
    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "new@test.invalid",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::Sent);
    let sent = mailer.drain().await;
    assert_eq!(sent.len(), 2, "confirmation to new address + notice to old");
    for mail in &sent {
        assert_html_escapes_username(mail, evil);
    }
}

/// Fix round F5: the request's own normalization must agree with
/// `sui_id_shared::normalize_email`, the same function the unique
/// index, the in-use check and sign-in's lookup all use for "the same
/// address" -- a second, ad hoc copy (`.to_lowercase()` on already
/// `.trim()`-ed input) is a latent divergence risk even though it
/// computes the same value today. No mutation distinguishes behavior
/// here (both forms currently agree); say so rather than fabricate
/// one, per the review's own F3 precedent ("the signature no longer
/// admits the defect").
#[tokio::test]
async fn request_change_normalizes_the_new_address_with_normalize_email() {
    let db = fresh_db();
    let user_id = seed_local_user(&db, "alice", Some("alice@test.invalid")).await;
    let clock = system_clock();
    let mailer = InMemoryMailSender::new();
    let session = seed_stepped_up_session(&db, user_id).await;

    let outcome = request_change(
        &db,
        &clock,
        &mailer,
        "https://idp.test.invalid",
        user_id,
        user_id,
        None,
        "  New.Address@Test.Invalid  ",
        None,
        session,
    )
    .await
    .expect("request");
    assert_eq!(outcome, RequestChangeOutcome::Sent);

    let live = email_change_requests::find_live_for_user(&db, user_id, chrono::Utc::now())
        .await
        .expect("find live")
        .expect("a live request");
    assert_eq!(
        live.new_address_normalized,
        sui_id_shared::normalize_email("  New.Address@Test.Invalid  "),
    );
}

/// Fix round G3's last point ("the page after a failed send"), done
/// at the core level rather than through HTTP: the e2e harness has no
/// way to inject a failing mailer, so this compares the `events` rows
/// of two runs directly -- a free address and an in-use address, both
/// from accounts with a previous address, both through the same
/// always-failing mailer. Since the in-use branch shares the free
/// path's send/notice code from here on (fix round F1), a failure
/// produces the identical action/result shape either way: `requested`
/// (ok), `email_failed` (failure), `notice_failed` (failure) -- the
/// notice send uses the same `FailingMailSender`, so it fails too.
#[tokio::test]
async fn request_change_failed_send_events_match_between_free_and_in_use() {
    let db = fresh_db();
    let free_user = seed_local_user(&db, "alice", Some("alice-old@test.invalid")).await;
    let in_use_user = seed_local_user(&db, "bob", Some("bob-old@test.invalid")).await;
    let _holder = seed_local_user(&db, "carol", Some("shared@test.invalid")).await;
    let clock = system_clock();
    let failing = FailingMailSender;
    let free_session = seed_stepped_up_session(&db, free_user).await;
    let in_use_session = seed_stepped_up_session(&db, in_use_user).await;

    let outcome_free = request_change(
        &db,
        &clock,
        &failing,
        "https://idp.test.invalid",
        free_user,
        free_user,
        None,
        "new@test.invalid",
        None,
        free_session,
    )
    .await
    .expect("free request");
    assert_eq!(outcome_free, RequestChangeOutcome::MailFailed);

    let outcome_in_use = request_change(
        &db,
        &clock,
        &failing,
        "https://idp.test.invalid",
        in_use_user,
        in_use_user,
        None,
        "shared@test.invalid",
        None,
        in_use_session,
    )
    .await
    .expect("in-use request");
    assert_eq!(outcome_in_use, RequestChangeOutcome::MailFailed);

    let event_shape = |user_id: UserId| {
        let db = &db;
        async move {
            sui_id_store::repos::audit::recent_for_user(db, user_id, 10)
                .await
                .expect("audit")
                .into_iter()
                .filter(|r| r.action.starts_with("auth.email.change_"))
                .map(|r| (r.action, r.result))
                .collect::<Vec<_>>()
        }
    };
    let free_events = event_shape(free_user).await;
    let in_use_events = event_shape(in_use_user).await;
    assert_eq!(
        free_events.len(),
        3,
        "change_requested, change_email_failed, change_notice_failed: {free_events:?}"
    );
    assert_eq!(
        free_events, in_use_events,
        "a failed send's event rows must have the same shape either way"
    );
}

fn assert_html_escapes_username(mail: &OutgoingMail, username: &str) {
    let html = mail.html_body.as_deref().expect("html body");
    assert!(
        !html.contains(username),
        "the username must not appear as live markup in the HTML body: {html}"
    );
    assert!(
        html.contains("&lt;b&gt;&quot;x&quot;&lt;/b&gt;"),
        "the username must appear escaped in the HTML body: {html}"
    );
}
