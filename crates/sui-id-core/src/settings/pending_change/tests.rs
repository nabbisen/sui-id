//! RFC 094 M2b stage 2: the one property store-level tests cannot
//! exercise — a validation failure (unknown `tls_mode`) must leave the
//! pending row and `smtp_config` intact, because `apply` rejects it
//! *before* ever calling the sealed S08 command
//! (`sui_id_store::commands::apply_pending_settings_change`). The
//! command's own rollback/exactly-once/binding-failure evidence lives in
//! `sui-id-store/src/commands/tests/runner/pending_settings.rs`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::actor::Actor;
use crate::time::system_clock;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::Role;

/// A real admin user, with a step-up-fresh session (`0.99.0` stage 1,
/// B4: `apply_pending_settings_change` re-checks it inside its own
/// transaction, so the actor must carry a session with a backing row,
/// not a fabricated one).
async fn admin_actor_for(db: &Database) -> crate::actor::AdminActor {
    let user_id = sui_id_shared::ids::UserId::new();
    let now = Utc::now();
    sui_id_store::repos::users::create(
        db,
        &sui_id_store::models::UserRow {
            email_verified_address: None,
            id: user_id,
            username: format!("admin-{user_id}"),
            display_name: None,
            is_admin: true,
            role: Role::Admin,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
        },
    )
    .await
    .expect("create admin user");
    // RFC 155 D2: the commit-time check reads the real `user_totp` row,
    // not this actor's own `holds_second_factor` flag below.
    sui_id_store::repos::user_totp::seed_enabled(db, user_id, b"pending-change-fixture-totp", now)
        .await
        .expect("seed a second factor");
    let session_id = SessionId::new();
    let row = sui_id_store::models::SessionRow {
        id: session_id,
        user_id,
        expires_at: now + chrono::Duration::hours(1),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Pwd],
        last_step_up_at: Some(now),
        // RFC 155 D2/RFC 154 D1: the password fallback no longer
        // applies once the account holds a real factor (seeded above).
        last_step_up_method: Some("totp".to_owned()),
        last_used_at: None,
        authenticated_at: now,
        authenticated_by: sui_id_store::models::SignInTimeSource::Credential,
    };
    sui_id_store::commands::sign_in_with_password(db, row, None)
        .await
        .expect("seed stepped-up session");
    Actor::from_session(user_id, Role::Admin, session_id, true)
        .into_admin()
        .expect("admin actor")
}

fn sample_payload(tls_mode: &str) -> SmtpPasswordChangePayload {
    SmtpPasswordChangePayload {
        enabled: true,
        host: "smtp.example.com".into(),
        port: 587,
        tls_mode: tls_mode.into(),
        username: Some("relay-user".into()),
        password: "correct-secret".into(),
        from_address: "noreply@example.com".into(),
        from_name: None,
        base_url: "https://sui-id.example.com".into(),
    }
}

#[tokio::test]
async fn apply_with_an_unknown_tls_mode_leaves_the_pending_row_and_smtp_config_intact() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = admin_actor_for(&db).await;
    let session_id = actor.session_id();

    let pending = create(
        &db,
        &actor,
        session_id,
        "smtp_password_update",
        &sample_payload("not-a-real-tls-mode"),
        "SMTP password: will be updated",
        "csrf-token",
        &clock,
    )
    .await
    .expect("create pending change");

    let err = apply(&db, pending.id, &actor, session_id, "csrf-token", &clock)
        .await
        .expect_err("an unknown tls_mode must be rejected");
    let message = format!("{err:?}");
    assert!(
        message.contains("unknown tls_mode"),
        "the error must name the field, not the neutral message: {message}"
    );

    // The pending row is still there -- not consumed by the failed
    // validation (this is RFC 094 M2b stage plan §1's defect, as a test:
    // before this stage, `apply` consumed the row before validating).
    let summary =
        sui_id_store::repos::pending_settings_change::get_summary(&db, pending.id, clock.now())
            .await
            .expect("the pending row must still exist");
    assert_eq!(summary, "SMTP password: will be updated");

    // smtp_config was never touched.
    assert!(
        sui_id_store::repos::smtp_config::get(&db)
            .await
            .expect("get smtp_config")
            .is_none(),
        "smtp_config must not have been written"
    );
}

#[tokio::test]
async fn apply_with_a_valid_payload_writes_smtp_config_end_to_end() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let actor = admin_actor_for(&db).await;
    let session_id = actor.session_id();

    let pending = create(
        &db,
        &actor,
        session_id,
        "smtp_password_update",
        &sample_payload("starttls"),
        "SMTP password: will be updated",
        "csrf-token",
        &clock,
    )
    .await
    .expect("create pending change");

    apply(&db, pending.id, &actor, session_id, "csrf-token", &clock)
        .await
        .expect("apply a valid payload");

    let stored = sui_id_store::repos::smtp_config::get(&db)
        .await
        .expect("get smtp_config")
        .expect("smtp_config row exists");
    assert_eq!(stored.host, "smtp.example.com");
    assert_eq!(stored.port, 587);
    assert_eq!(stored.tls_mode, sui_id_store::models::SmtpTlsMode::StartTls);

    // The pending row is gone (single-use).
    assert!(matches!(
        sui_id_store::repos::pending_settings_change::get_summary(&db, pending.id, clock.now())
            .await,
        Err(sui_id_store::StoreError::NotFound)
    ));
}

#[tokio::test]
async fn apply_with_the_wrong_actor_is_refused_with_the_neutral_message_and_leaves_the_row() {
    let db = Database::open_in_memory(MasterKey::generate()).expect("db");
    let clock = system_clock();
    let creator = admin_actor_for(&db).await;
    let impostor = admin_actor_for(&db).await;

    let pending = create(
        &db,
        &creator,
        creator.session_id(),
        "smtp_password_update",
        &sample_payload("starttls"),
        "SMTP password: will be updated",
        "csrf-token",
        &clock,
    )
    .await
    .expect("create pending change");

    let err = apply(
        &db,
        pending.id,
        &impostor,
        impostor.session_id(),
        "csrf-token",
        &clock,
    )
    .await
    .expect_err("a different actor/session must be refused");
    let message = format!("{err:?}");
    assert!(
        message.contains("expired or is no longer valid"),
        "a binding failure must use the same neutral message absence uses: {message}"
    );

    // The row must still exist -- Decision B: a binding failure must
    // not consume it.
    let summary =
        sui_id_store::repos::pending_settings_change::get_summary(&db, pending.id, clock.now())
            .await
            .expect("the pending row must still exist after a binding failure");
    assert_eq!(summary, "SMTP password: will be updated");
}
