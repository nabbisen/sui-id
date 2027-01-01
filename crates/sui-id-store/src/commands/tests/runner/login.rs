//! RFC 094 M2a — rollback coverage for the seven sign-in/step-up commands
//! (RFC 102 Part A/B), L01-L07. Each proves, by injected append failure,
//! that the whole transaction (the domain mutation and the audit append
//! together) rolls back — never merely that the call returned `Err`.

use super::*;
use crate::models::{FederationLinkRow, FederationProviderRow, ProvisionMode, ValidationStatus};
use sui_id_shared::ids::{FederationLoginAttemptId, FederationProviderId, PendingMfaId, SessionId};

fn a_shadow() -> crate::repos::users::LdapShadowData {
    crate::repos::users::LdapShadowData {
        username: format!("ldap-{}", uuid::Uuid::new_v4()),
        display_name: None,
        email: None,
        external_stable_id: format!("dn-{}", uuid::Uuid::new_v4()),
    }
}

pub(super) fn a_pending_session(user_id: UserId) -> crate::models::SessionRow {
    // One clock read: a session is never signed in after it was created.
    let now = Utc::now();
    crate::models::SessionRow {
        id: SessionId::new(),
        user_id,
        expires_at: Utc::now() + TimeDelta::hours(1),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![],
        last_step_up_at: None,
        last_step_up_method: None,
        last_used_at: None,
        authenticated_at: now,
        authenticated_by: crate::models::SignInTimeSource::Credential,
    }
}

fn a_pending_mfa_row(user_id: UserId) -> crate::models::LoginPendingMfaRow {
    crate::models::LoginPendingMfaRow {
        id: PendingMfaId::new(),
        user_id,
        expires_at: Utc::now() + TimeDelta::minutes(5),
        created_at: Utc::now(),
    }
}

pub(super) async fn user_with_confirmed_totp(db: &Database) -> UserId {
    let user = a_user();
    repos::users::create(db, &user).await.expect("create user");
    repos::user_totp::upsert_pending(db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::user_totp::confirm_with_recovery(db, user.id, br#"["code-1","code-2"]"#)
        .await
        .expect("confirm totp");
    user.id
}

async fn mfa_failure_count(db: &Database, id: UserId) -> i64 {
    db.with_conn(move |c| {
        Ok(c.query_row(
            "SELECT mfa_failure_count FROM users WHERE id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )?)
    })
    .await
    .expect("count")
}

async fn step_up_failure_count(db: &Database, id: SessionId) -> i64 {
    db.with_conn(move |c| {
        Ok(c.query_row(
            "SELECT step_up_failure_count FROM sessions WHERE id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )?)
    })
    .await
    .expect("count")
}

// ── L01 — password sign-in ───────────────────────────────────────────

#[tokio::test]
async fn l01_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let mut user = a_user();
    user.failed_login_count = 3;
    repos::users::create(&db, &user).await.expect("create user");
    let session = a_pending_session(user.id);
    let session_id = session.id;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = sign_in_with_password(&db, session, None).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.failed_login_count, 3, "the counter reset rolled back");
    assert!(
        repos::sessions::get(&db, session_id).await.is_err(),
        "no session row was inserted"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // reset the counter and insert a session -- without this, the
    // assertions above would pass just as well if the mutation never ran
    // at all.
    let control_session = a_pending_session(user.id);
    let control_id = control_session.id;
    let before_count = audit_rows(&db).await;
    sign_in_with_password(&db, control_session, None)
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.failed_login_count, 0);
    assert!(repos::sessions::get(&db, control_id).await.is_ok());
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L01");
    record_exactly_once_coverage("L01");
}

async fn replaced_by_sign_in_rows(db: &Database) -> i64 {
    db.with_conn(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.session.revoked' \
             AND note LIKE '%replaced_by_sign_in%'",
            [],
            |r| r.get(0),
        )?)
    })
    .await
    .expect("count")
}

/// RFC 152 D2 (Q6), test 13 + test 14: `replaces` ends the old session
/// atomically with the new one, and a failure anywhere in the
/// transaction undoes both together -- never a partial state where the
/// new session exists but the old one was (or was not) replaced.
#[tokio::test]
async fn l01_replaces_ends_the_old_session_atomically_with_the_new_one() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let old_session_id = seed_active_session(&db, user.id).await;

    // Test 14 first: a failure injected at the exact row the replacement
    // writes -- a trigger that only fires on *this* session's own
    // `revoked_at` update -- must roll back the new session too. This is
    // the one way to fail only the replacement's own write and nothing
    // else: `fail_before/after_next_append` can't target it, because it
    // fires on whichever audit append comes first, and if U18 ran in a
    // transaction of its own (the mutation this guards against), that
    // append would belong to a transaction already committed by the time
    // this one fires -- so a generic "next append" fault can't tell the
    // two shapes apart, but a trigger bound to this exact row can: in
    // that mutation, the main transaction (session insert) commits
    // first, and only the *separate* replacement transaction aborts.
    db.with_conn(move |conn| {
        conn.execute(
            &format!(
                "CREATE TRIGGER fail_replace_of_this_session \
                 BEFORE UPDATE OF revoked_at ON sessions \
                 WHEN NEW.id = '{old_session_id}' AND NEW.revoked_at IS NOT NULL \
                 BEGIN SELECT RAISE(FAIL, 'injected: replacement must fail here'); END;"
            ),
            [],
        )?;
        Ok(())
    })
    .await
    .expect("install trigger");

    let session = a_pending_session(user.id);
    let session_id = session.id;
    let before_audit = latest_audit_action(&db).await;
    let result = sign_in_with_password(&db, session, Some(old_session_id)).await;
    assert!(result.is_err(), "the triggered failure must surface as Err");
    assert!(
        repos::sessions::get(&db, session_id).await.is_err(),
        "no new session was inserted: a separate-transaction replacement \
         would have let this commit before the replacement even ran"
    );
    let old = repos::sessions::get(&db, old_session_id)
        .await
        .expect("old session row still exists");
    assert!(
        old.revoked_at.is_none(),
        "the old session must still be live: its replacement rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    assert_eq!(
        replaced_by_sign_in_rows(&db).await,
        0,
        "no replaced_by_sign_in record on a rolled-back attempt"
    );
    db.with_conn(|conn| {
        conn.execute("DROP TRIGGER fail_replace_of_this_session", [])?;
        Ok(())
    })
    .await
    .expect("remove trigger");
    record_rollback_coverage("L01");

    // Test 13, same user: the real (unfailed) sign-in actually replaces
    // the old session, atomically, with exactly one new U18 record.
    let before_replaced = replaced_by_sign_in_rows(&db).await;
    let session = a_pending_session(user.id);
    let new_session_id = session.id;
    sign_in_with_password(&db, session, Some(old_session_id))
        .await
        .expect("sign-in with a replace must succeed");
    let old = repos::sessions::get(&db, old_session_id)
        .await
        .expect("old session row still exists");
    assert!(
        old.revoked_at.is_some(),
        "the old session must now be revoked"
    );
    assert!(repos::sessions::get(&db, new_session_id).await.is_ok());
    assert_eq!(
        replaced_by_sign_in_rows(&db).await,
        before_replaced + 1,
        "exactly one new replaced_by_sign_in record"
    );
    record_exactly_once_coverage("L01");

    // Test 13, a different user: signing in as someone else while the
    // first user's old session cookie is presented still replaces it
    // (an account switch never merges with the browser's prior
    // identity) -- and the issued session is the *new* user's.
    let other = a_user();
    repos::users::create(&db, &other)
        .await
        .expect("create user");
    let other_old_session_id = seed_active_session(&db, other.id).await;
    let switch_session = a_pending_session(user.id);
    let switch_session_id = switch_session.id;
    sign_in_with_password(&db, switch_session, Some(other_old_session_id))
        .await
        .expect("account switch sign-in must succeed");
    let other_old = repos::sessions::get(&db, other_old_session_id)
        .await
        .expect("still exists");
    assert!(
        other_old.revoked_at.is_some(),
        "the other user's old session must be revoked by this switch too"
    );
    let switched = repos::sessions::get(&db, switch_session_id)
        .await
        .expect("new session exists");
    assert_eq!(
        switched.user_id, user.id,
        "the issued session belongs to the user who actually signed in"
    );
    // The revocation is recorded against the person whose session ended,
    // not the one signing in (architect's review of Q6).
    let target: String = db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT target FROM audit_log WHERE action = 'auth.session.revoked' \
                 AND note LIKE '%replaced_by_sign_in%' ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("the switch's U18 record");
    assert_eq!(
        target,
        other.id.to_string(),
        "U18 must name the old session's owner on an account switch"
    );
}

/// A session that has already expired is not "live": replacing it runs
/// nothing and records nothing (architect's review of Q6).
#[tokio::test]
async fn l01_replacing_an_expired_session_records_nothing() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let expired = seed_active_session(&db, user.id).await;
    let past = Utc::now() - TimeDelta::hours(1);
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET expires_at = ?1 WHERE id = ?2",
            crate::sql::params![past, expired.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("expire it");
    let before = replaced_by_sign_in_rows(&db).await;
    sign_in_with_password(&db, a_pending_session(user.id), Some(expired))
        .await
        .expect("sign-in");
    assert_eq!(
        replaced_by_sign_in_rows(&db).await,
        before,
        "an expired session is not replaced, and no U18 record is written"
    );
}

// ── L02 — second-factor sign-in ──────────────────────────────────────

#[tokio::test]
async fn l02_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let user_id = user_with_confirmed_totp(&db).await;
    let pending_id = PendingMfaId::new();
    repos::login_pending_mfa::insert(
        &db,
        &crate::models::LoginPendingMfaRow {
            id: pending_id,
            user_id,
            expires_at: Utc::now() + TimeDelta::minutes(5),
            created_at: Utc::now(),
        },
    )
    .await
    .expect("seed pending mfa");
    let session = a_pending_session(user_id);
    let session_id = session.id;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = complete_second_factor(
        &db,
        pending_id,
        session,
        SecondFactorProof::Totp { step: 1 },
        None,
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        repos::login_pending_mfa::get(&db, pending_id)
            .await
            .expect("get pending")
            .is_some(),
        "the pending-row consume rolled back"
    );
    assert!(
        repos::sessions::get(&db, session_id).await.is_err(),
        "no session row was inserted"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // consume the pending row and insert a session -- without this, the
    // assertions above would pass just as well if the mutation never ran
    // at all.
    let control_session = a_pending_session(user_id);
    let control_id = control_session.id;
    let before_count = audit_rows(&db).await;
    complete_second_factor(
        &db,
        pending_id,
        control_session,
        SecondFactorProof::Totp { step: 1 },
        None,
    )
    .await
    .expect("the control succeeds");
    assert!(
        repos::login_pending_mfa::get(&db, pending_id)
            .await
            .expect("get pending")
            .is_none(),
        "the control really consumed the pending row"
    );
    assert!(repos::sessions::get(&db, control_id).await.is_ok());
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L02");
    record_exactly_once_coverage("L02");
}

// ── L03 — directory sign-in ──────────────────────────────────────────

#[tokio::test]
async fn l03_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let user_id = UserId::new();
    let session = a_pending_session(user_id);
    let session_id = session.id;
    let shadow = a_shadow();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = sign_in_from_directory(&db, shadow, "corp-ldap".into(), session, None).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        repos::users::get(&db, user_id).await.is_err(),
        "no shadow user row was created"
    );
    assert!(
        repos::sessions::get(&db, session_id).await.is_err(),
        "no session row was inserted"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // create the shadow user and insert a session -- without this, the
    // assertions above would pass just as well if the mutation never ran
    // at all.
    let control_session = a_pending_session(user_id);
    let control_id = control_session.id;
    let before_count = audit_rows(&db).await;
    sign_in_from_directory(&db, a_shadow(), "corp-ldap".into(), control_session, None)
        .await
        .expect("the control succeeds");
    assert!(repos::users::get(&db, user_id).await.is_ok());
    assert!(repos::sessions::get(&db, control_id).await.is_ok());
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L03");
    record_exactly_once_coverage("L03");
}

// ── L08 — directory sign-in, MFA required ────────────────────────────

#[tokio::test]
async fn l08_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let user_id = UserId::new();
    let shadow = a_shadow();
    let pending = a_pending_mfa_row(user_id);
    let pending_id = pending.id;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = sign_in_from_directory_mfa_required(&db, shadow, pending).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        repos::users::get(&db, user_id).await.is_err(),
        "no shadow user row was created"
    );
    assert!(
        repos::login_pending_mfa::get(&db, pending_id)
            .await
            .expect("get pending")
            .is_none(),
        "no pending-MFA row was inserted"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // create the shadow user and insert the pending-MFA row -- without
    // this, the assertions above would pass just as well if the mutation
    // never ran at all.
    let control_pending = a_pending_mfa_row(user_id);
    let control_id = control_pending.id;
    let before_count = audit_rows(&db).await;
    sign_in_from_directory_mfa_required(&db, a_shadow(), control_pending)
        .await
        .expect("the control succeeds");
    assert!(repos::users::get(&db, user_id).await.is_ok());
    assert!(
        repos::login_pending_mfa::get(&db, control_id)
            .await
            .expect("get pending")
            .is_some(),
        "the control really inserted the pending row"
    );
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L08");
    record_exactly_once_coverage("L08");
}

// ── L04 — federated sign-in ───────────────────────────────────────────
//
// RFC 094 `:548`, amended 2026-10-15 (stage 6d): F01 is folded into L04,
// so this suite now seeds the three things that amendment moved inside
// L04's own transaction -- a real `federation_provider` row, a real
// `federation_link`, and a real, still-`exchanging` `federation_login_attempt`
// -- not only the user and session the pre-amendment version needed.

async fn seed_federation_provider(db: &Database) -> FederationProviderId {
    let now = Utc::now();
    let row = FederationProviderRow {
        id: FederationProviderId::new(),
        slug: format!("l04-provider-{}", uuid::Uuid::new_v4()),
        display_name: "L04 Provider".into(),
        issuer: "https://idp.example".into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: None,
    };
    let id = row.id;
    repos::federation_provider::create_enabled_for_test(db, &row, None)
        .await
        .expect("seed provider");
    id
}

async fn seed_federation_link(db: &Database, user_id: UserId, provider_id: FederationProviderId) {
    let now = Utc::now();
    repos::federation_link::upsert(
        db,
        FederationLinkRow {
            user_id,
            provider_id,
            upstream_sub: format!("sub-{}", uuid::Uuid::new_v4()),
            upstream_email: None,
            linked_at: now,
            last_seen_at: now,
        },
    )
    .await
    .expect("seed link");
}

/// A real, claimed (`exchanging`) attempt -- L04's own guarded
/// `exchanging -> completed` transition (the amendment's own move)
/// needs a genuine row to complete, the same fixture shape
/// `federation.rs`'s own `an_exchanging_attempt` uses.
async fn an_exchanging_federation_attempt(
    db: &Database,
    provider_id: FederationProviderId,
    tag: u8,
) -> FederationLoginAttemptId {
    let now = Utc::now();
    let row = repos::federation_login_attempt::insert(
        db,
        provider_id,
        0,
        0,
        [tag; 32],
        [tag.wrapping_add(1); 32],
        [tag.wrapping_add(2); 32],
        b"verifier",
        "https://example.com/cb".into(),
        None,
        None,
        now,
    )
    .await
    .expect("insert attempt");
    repos::federation_login_attempt::claim(
        db,
        row.id,
        now,
        provider_id,
        0,
        0,
        [tag.wrapping_add(2); 32],
    )
    .await
    .expect("claim attempt")
    .id
}

async fn attempt_status(db: &Database, id: FederationLoginAttemptId) -> String {
    db.with_conn(move |c| {
        Ok(c.query_row(
            "SELECT status FROM federation_login_attempt WHERE id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )?)
    })
    .await
    .expect("read attempt status")
}

/// RFC 094 M2a criterion 2, extended by the stage 6d amendment: the move
/// folded a *third* write (the attempt's own guarded completion) into
/// L04's transaction, so an injected failure must now leave neither the
/// session, nor `last_login_at`, nor the attempt's own `completed`
/// status -- the proof this project uses for atomicity
/// (`f03_injected_commit_failure_rolls_back_everything`'s own shape),
/// not only the two writes this test already covered before the fold.
#[tokio::test]
async fn l04_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let provider_id = seed_federation_provider(&db).await;
    seed_federation_link(&db, user.id, provider_id).await;
    let attempt_id = an_exchanging_federation_attempt(&db, provider_id, 1).await;
    let session = a_pending_session(user.id);
    let session_id = session.id;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = sign_in_federated(
        &db,
        attempt_id,
        provider_id,
        "upstream-provider".into(),
        session,
        None,
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(
        row.last_login_at.is_none(),
        "the last_login_at write rolled back"
    );
    assert!(
        repos::sessions::get(&db, session_id).await.is_err(),
        "no session row was inserted"
    );
    assert_eq!(
        attempt_status(&db, attempt_id).await,
        "exchanging",
        "the attempt's own completion rolled back too -- the write the \
         stage 6d amendment folded into this same transaction"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does set
    // last_login_at, insert a session, and complete the attempt --
    // without this, the assertions above would pass just as well if the
    // mutation never ran at all.
    let control_attempt_id = an_exchanging_federation_attempt(&db, provider_id, 2).await;
    let control_session = a_pending_session(user.id);
    let control_id = control_session.id;
    let before_count = audit_rows(&db).await;
    sign_in_federated(
        &db,
        control_attempt_id,
        provider_id,
        "upstream-provider".into(),
        control_session,
        None,
    )
    .await
    .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(row.last_login_at.is_some());
    assert!(repos::sessions::get(&db, control_id).await.is_ok());
    assert_eq!(attempt_status(&db, control_attempt_id).await, "completed");
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L04");
    record_exactly_once_coverage("L04");
}

/// RFC 094 `:548`'s amendment named three authority rechecks the legacy
/// handler ran, stale, before the commit: the provider must still be
/// enabled at commit time, re-read inside this same transaction rather
/// than trusted from whatever the caller read before the upstream round
/// trip.
#[tokio::test]
async fn l04_refuses_when_the_provider_is_disabled_at_commit_time() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let provider_id = seed_federation_provider(&db).await;
    seed_federation_link(&db, user.id, provider_id).await;
    let attempt_id = an_exchanging_federation_attempt(&db, provider_id, 3).await;
    repos::federation_provider::set_disabled(&db, provider_id, Utc::now())
        .await
        .expect("disable provider");

    let session = a_pending_session(user.id);
    let result = sign_in_federated(
        &db,
        attempt_id,
        provider_id,
        "upstream-provider".into(),
        session,
        None,
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a disabled provider must refuse the commit, not succeed"
    );
    assert_eq!(
        attempt_status(&db, attempt_id).await,
        "exchanging",
        "the attempt's own completion rolled back with the refused commit"
    );
}

/// The amendment's second authority recheck: the same active link this
/// stage's own `authority_drift_within_tx` already uses for F03/F06,
/// reused here rather than re-derived -- a link removed since the
/// upstream round trip began must refuse the commit too.
#[tokio::test]
async fn l04_refuses_when_the_link_no_longer_exists_at_commit_time() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let provider_id = seed_federation_provider(&db).await;
    // Deliberately no `federation_link` row.
    let attempt_id = an_exchanging_federation_attempt(&db, provider_id, 4).await;

    let session = a_pending_session(user.id);
    let result = sign_in_federated(
        &db,
        attempt_id,
        provider_id,
        "upstream-provider".into(),
        session,
        None,
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a missing link must refuse the commit, not succeed"
    );
    assert_eq!(attempt_status(&db, attempt_id).await, "exchanging");
}

// ── L05 — step-up success ────────────────────────────────────────────

#[tokio::test]
async fn l05_injected_failure_before_append_rolls_back_everything() {
    let db = fresh_db();
    let user_id = user_with_confirmed_totp(&db).await;
    let session_id = seed_active_session(&db, user_id).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = complete_step_up(
        &db,
        user_id,
        session_id,
        StepUpProof::Totp { step: 1 },
        "/me/security".into(),
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(
        session.last_step_up_at.is_none(),
        "the step-up stamp rolled back"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // stamp last_step_up_at -- without this, the assertion above would
    // pass just as well if the mutation never ran at all.
    let before_count = audit_rows(&db).await;
    complete_step_up(
        &db,
        user_id,
        session_id,
        StepUpProof::Totp { step: 1 },
        "/me/security".into(),
        Utc::now(),
    )
    .await
    .expect("the control succeeds");
    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.last_step_up_at.is_some());
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L05");
    record_exactly_once_coverage("L05");
}

/// RFC 154 3.2's guard: a password proof satisfies only the no-factor,
/// non-federated session `policy_for_session` issued it for. If a second
/// factor is enrolled after the step-up page's password check but before
/// L05 commits (a second browser tab, say), L05 must not accept the proof
/// anyway -- it re-reads the account's current factors inside its own
/// transaction and refuses.
#[tokio::test]
async fn l05_password_proof_rolls_back_once_a_second_factor_has_appeared() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;

    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::user_totp::confirm_with_recovery(&db, user.id, br#"["code-1","code-2"]"#)
        .await
        .expect("confirm totp");

    let result = complete_step_up(
        &db,
        user.id,
        session_id,
        StepUpProof::Password,
        "/me/security".into(),
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "a password proof no longer satisfies an account that now has a second factor"
    );

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.last_step_up_at.is_none(), "rolled back");
    assert_eq!(
        latest_audit_action(&db).await,
        None,
        "nothing written on the refusal"
    );

    // Control: the identical call, on an account that never gained a
    // second factor, really does succeed -- without this, the assertion
    // above would pass just as well if the guard were unreachable.
    let other_user = a_user();
    repos::users::create(&db, &other_user)
        .await
        .expect("create user");
    let other_session_id = seed_active_session(&db, other_user.id).await;
    complete_step_up(
        &db,
        other_user.id,
        other_session_id,
        StepUpProof::Password,
        "/me/security".into(),
        Utc::now(),
    )
    .await
    .expect("a password proof satisfies an account with no second factor");
    let other_session = repos::sessions::get(&db, other_session_id)
        .await
        .expect("get session");
    assert!(other_session.last_step_up_at.is_some());
    assert_eq!(
        other_session.last_step_up_method,
        Some("password".to_owned())
    );
}

/// RFC 152 D2 (Q6b), test 10: L05 moves `authenticated_at` *and*
/// `authenticated_by` together, in the same write -- a completed step-up
/// is a credential sui-id itself just checked, whatever the session's
/// prior source was.
#[tokio::test]
async fn l05_moves_authenticated_at_and_authenticated_by_together() {
    let db = fresh_db();
    let user_id = user_with_confirmed_totp(&db).await;
    // Seeded as `ProviderUnreported`, deliberately *not* `Credential` --
    // the point of this test is that L05 overwrites whatever the
    // session's prior source was, which a session already `Credential`
    // could not distinguish from L05 simply never writing the column.
    let session_id = SessionId::new();
    let seed_now = Utc::now();
    repos::sessions::insert(
        &db,
        &SessionRow {
            id: session_id,
            user_id,
            expires_at: seed_now + TimeDelta::hours(1),
            created_at: seed_now,
            revoked_at: None,
            auth_methods: vec![sui_id_shared::AuthMethod::Fed],
            last_step_up_at: None,
            last_step_up_method: None,
            last_used_at: None,
            authenticated_at: seed_now,
            authenticated_by: crate::models::SignInTimeSource::ProviderUnreported,
        },
    )
    .await
    .expect("seed session");

    let now = Utc::now();
    complete_step_up(
        &db,
        user_id,
        session_id,
        StepUpProof::Totp { step: 1 },
        "/me/security".into(),
        now,
    )
    .await
    .expect("step up");

    let after = repos::sessions::get(&db, session_id).await.expect("get");
    assert_eq!(after.authenticated_at, now);
    assert_eq!(
        after.authenticated_by,
        crate::models::SignInTimeSource::Credential
    );
}

/// RFC 154 stage 2 §3.4: a step-up-purpose attempt bound to this exact
/// session/user, matching `federation.rs`'s own `start_federated_step_up`
/// (`AttemptSeed::StepUp`). `require_step_up_attempt_within_tx` checks
/// purpose + session + user, not `status` -- no `claim()` call needed.
async fn a_step_up_federation_attempt(
    db: &Database,
    provider_id: FederationProviderId,
    session_id: SessionId,
    user_id: UserId,
    tag: u8,
) -> FederationLoginAttemptId {
    let now = Utc::now();
    let row = repos::federation_login_attempt::insert_step_up(
        db,
        provider_id,
        0,
        0,
        [tag; 32],
        [tag.wrapping_add(1); 32],
        [tag.wrapping_add(2); 32],
        b"verifier",
        "https://example.com/cb".into(),
        None,
        session_id,
        user_id,
        now,
    )
    .await
    .expect("insert step-up attempt");
    // `require_step_up_attempt_within_tx`'s own `complete_within_tx` only
    // transitions `exchanging -> completed` -- the real HTTP callback
    // claims the attempt (`pending -> exchanging`) before L05 ever runs.
    repos::federation_login_attempt::claim(
        db,
        row.id,
        now,
        provider_id,
        0,
        0,
        [tag.wrapping_add(2); 32],
    )
    .await
    .expect("claim step-up attempt")
    .id
}

/// RFC 154 stage 2 §3.4's own in-transaction guard: a federated proof
/// satisfies only a no-second-factor session. If a second factor is
/// enrolled after the HTTP layer's own checks pass but before L05
/// commits, L05 re-reads the account's current factors inside its own
/// transaction and refuses -- same shape as
/// `l05_password_proof_rolls_back_once_a_second_factor_has_appeared`.
#[tokio::test]
async fn l05_federated_proof_rolls_back_once_a_second_factor_has_appeared() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let provider_id = seed_federation_provider(&db).await;
    seed_federation_link(&db, user.id, provider_id).await;
    let attempt_id = a_step_up_federation_attempt(&db, provider_id, session_id, user.id, 1).await;

    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::user_totp::confirm_with_recovery(&db, user.id, br#"["code-1","code-2"]"#)
        .await
        .expect("confirm totp");

    let result = complete_step_up(
        &db,
        user.id,
        session_id,
        StepUpProof::Federated { attempt_id },
        "/me/security".into(),
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "a federated proof no longer satisfies an account that now has a second factor"
    );

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.last_step_up_at.is_none(), "rolled back");
    assert_eq!(
        latest_audit_action(&db).await,
        None,
        "nothing written on the refusal"
    );

    // Control: the identical call, on an account that never gained a
    // second factor, really does succeed.
    let other_user = a_user();
    repos::users::create(&db, &other_user)
        .await
        .expect("create user");
    let other_session_id = seed_active_session(&db, other_user.id).await;
    seed_federation_link(&db, other_user.id, provider_id).await;
    let other_attempt_id =
        a_step_up_federation_attempt(&db, provider_id, other_session_id, other_user.id, 2).await;
    complete_step_up(
        &db,
        other_user.id,
        other_session_id,
        StepUpProof::Federated {
            attempt_id: other_attempt_id,
        },
        "/me/security".into(),
        Utc::now(),
    )
    .await
    .expect("a federated proof satisfies an account with no second factor");
    let other_session = repos::sessions::get(&db, other_session_id)
        .await
        .expect("get session");
    assert!(other_session.last_step_up_at.is_some());
    assert_eq!(
        other_session.last_step_up_method,
        Some("federated".to_owned())
    );
}

/// RFC 154 stage 2 §3.4's own in-transaction guard, the link side: the
/// HTTP layer's own check 2 (`federation.rs`'s `find_by_sub`) already re-
/// validates the link at callback time, so a link removed before the
/// callback never reaches L05 at all -- this test exercises L05's *own*
/// `still_linked` re-check directly, the one guard no HTTP-level check
/// duplicates (a link removed in the narrower window between the HTTP
/// check and this transaction's commit).
#[tokio::test]
async fn l05_federated_proof_rolls_back_once_the_link_has_been_removed() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let provider_id = seed_federation_provider(&db).await;
    seed_federation_link(&db, user.id, provider_id).await;
    let attempt_id = a_step_up_federation_attempt(&db, provider_id, session_id, user.id, 3).await;

    // No `federation_link::delete` exists (removal isn't a production
    // surface); matches `federation.rs`'s own
    // `f03_invalidated_when_the_link_is_removed_without_the_row_cascading`.
    db.with_conn({
        let user_id = user.id;
        move |conn| {
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            conn.execute(
                "DELETE FROM federation_link WHERE user_id = ?1 AND provider_id = ?2",
                [user_id.to_string(), provider_id.to_string()],
            )?;
            conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            Ok(())
        }
    })
    .await
    .expect("remove the link without cascading the row");

    let result = complete_step_up(
        &db,
        user.id,
        session_id,
        StepUpProof::Federated { attempt_id },
        "/me/security".into(),
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "a federated proof no longer satisfies an account whose link was removed"
    );

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.last_step_up_at.is_none(), "rolled back");
    assert_eq!(
        latest_audit_action(&db).await,
        None,
        "nothing written on the refusal"
    );

    // Control: the identical call, with the link still in place, succeeds.
    let other_user = a_user();
    repos::users::create(&db, &other_user)
        .await
        .expect("create user");
    let other_session_id = seed_active_session(&db, other_user.id).await;
    seed_federation_link(&db, other_user.id, provider_id).await;
    let other_attempt_id =
        a_step_up_federation_attempt(&db, provider_id, other_session_id, other_user.id, 4).await;
    complete_step_up(
        &db,
        other_user.id,
        other_session_id,
        StepUpProof::Federated {
            attempt_id: other_attempt_id,
        },
        "/me/security".into(),
        Utc::now(),
    )
    .await
    .expect("a federated proof satisfies a still-linked account");
    let other_session = repos::sessions::get(&db, other_session_id)
        .await
        .expect("get session");
    assert!(other_session.last_step_up_at.is_some());
}

// ── L06 — step-up failure ────────────────────────────────────────────

#[tokio::test]
async fn l06_injected_failure_before_append_rolls_back_the_counter() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = record_step_up_failure(&db, user.id, session_id, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(
        step_up_failure_count(&db, session_id).await,
        0,
        "the counter bump rolled back"
    );
    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.revoked_at.is_none());
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // bump the counter -- without this, the assertion above would pass
    // just as well if the mutation never ran at all.
    let before_count = audit_rows(&db).await;
    record_step_up_failure(&db, user.id, session_id, Utc::now())
        .await
        .expect("the control succeeds");
    assert_eq!(step_up_failure_count(&db, session_id).await, 1);
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L06");
    record_exactly_once_coverage("L06");
}

// ── L07 — second-factor failure ──────────────────────────────────────

#[tokio::test]
async fn l07_injected_failure_before_append_rolls_back_the_counter() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = record_second_factor_failure(&db, user.id, |_count| None).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(
        mfa_failure_count(&db, user.id).await,
        0,
        "the counter bump rolled back"
    );
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(row.locked_until.is_none());
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // bump the counter -- without this, the assertion above would pass
    // just as well if the mutation never ran at all.
    let before_count = audit_rows(&db).await;
    record_second_factor_failure(&db, user.id, |_count| None)
        .await
        .expect("the control succeeds");
    assert_eq!(mfa_failure_count(&db, user.id).await, 1);
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("L07");
    record_exactly_once_coverage("L07");
}
