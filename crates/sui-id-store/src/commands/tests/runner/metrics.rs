//! RFC 006 fix round ("before the preparation", 2026-12-21): the nine
//! metrics nothing updated. One test per counter wired here, each
//! asserting the exact delta on the process-global registry -- not
//! `>=1` -- so every test in this file runs under [`LOCK`], same
//! reasoning and same shape as `crates/sui-id-core/tests/outbox_metrics.
//! rs`'s own lock: nothing else in this crate's test binary reads or
//! writes `GLOBAL_METRICS`, but two of *these* tests running
//! concurrently on the same shared counters would corrupt each other's
//! delta.

use super::login::a_pending_session;
use super::refresh::{a_successor, seed_family};
use super::*;
use sui_id_shared::ids::PendingMfaId;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ensure_global_metrics() {
    if crate::global_metrics().is_none() {
        let m = crate::metrics::Metrics::new().expect("metrics");
        crate::set_global_metrics(m);
    }
}

fn m() -> &'static crate::metrics::Metrics {
    crate::global_metrics().expect("installed by ensure_global_metrics")
}

fn signin_passkey_count() -> i64 {
    m().signin_via_passkey_total.get() as i64
}

fn mfa_recovery_consumed_count() -> i64 {
    m().mfa_recovery_consumed_total.get() as i64
}

fn mfa_enrolled_count(kind: &str) -> i64 {
    m().mfa_enrolled_total.with_label_values(&[kind]).get() as i64
}

fn token_revoked_count(reason: &str) -> i64 {
    m().token_revoked_total.with_label_values(&[reason]).get() as i64
}

fn forgot_password_requested_count() -> i64 {
    m().forgot_password_requested_total.get() as i64
}

// ── L02 — second-factor sign-in: signin_passkey, mfa_recovery_consumed ──

#[tokio::test]
async fn l02_webauthn_proof_counts_signin_passkey() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let user_id = super::login::user_with_confirmed_totp(&db).await;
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
    let before = signin_passkey_count();

    complete_second_factor(&db, pending_id, session, SecondFactorProof::Webauthn, None)
        .await
        .expect("complete");

    assert_eq!(
        signin_passkey_count(),
        before + 1,
        "a webauthn-proof sign-in must count exactly one passkey sign-in"
    );
}

#[tokio::test]
async fn l02_totp_proof_does_not_count_signin_passkey() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let user_id = super::login::user_with_confirmed_totp(&db).await;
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
    let before = signin_passkey_count();

    complete_second_factor(
        &db,
        pending_id,
        session,
        SecondFactorProof::Totp { step: 1 },
        None,
    )
    .await
    .expect("complete");

    assert_eq!(
        signin_passkey_count(),
        before,
        "a totp-proof sign-in must not count as a passkey sign-in"
    );
}

#[tokio::test]
async fn l02_recovery_code_proof_counts_mfa_recovery_consumed() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let user_id = super::login::user_with_confirmed_totp(&db).await;
    let row = repos::user_totp::get(&db, user_id)
        .await
        .expect("get totp")
        .expect("row");
    let expected_sealed = row.recovery_codes_enc.expect("seeded recovery codes");
    let new_sealed =
        repos::user_totp::seal_recovery_codes(&db, br#"["code-3","code-4"]"#).expect("seal");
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
    let before = mfa_recovery_consumed_count();

    complete_second_factor(
        &db,
        pending_id,
        session,
        SecondFactorProof::RecoveryCode {
            expected_sealed,
            new_sealed,
        },
        None,
    )
    .await
    .expect("complete");

    assert_eq!(
        mfa_recovery_consumed_count(),
        before + 1,
        "consuming one recovery code at sign-in must count exactly one"
    );
}

// ── U12/U15 — adding a second factor: mfa_enrolled ───────────────────────

#[tokio::test]
async fn u12_confirm_totp_counts_mfa_enrolled_totp() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (user_id, session) = an_actor_session_stepped_up_at(&db, t).await;
    repos::user_totp::upsert_pending(&db, user_id, b"totp-secret-placeholder")
        .await
        .expect("seed pending totp");
    let sealed = repos::user_totp::seal_recovery_codes(&db, br#"["code-1","code-2"]"#)
        .expect("seal recovery codes");
    let before = mfa_enrolled_count(crate::metrics::mfa_kind::TOTP);

    confirm_totp_enrollment(&db, user_id, session, sealed, 0, Utc::now())
        .await
        .expect("confirm");

    assert_eq!(
        mfa_enrolled_count(crate::metrics::mfa_kind::TOTP),
        before + 1,
        "confirming TOTP enrolment must count exactly one totp enrolment"
    );
}

#[tokio::test]
async fn u15_register_passkey_counts_mfa_enrolled_webauthn() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (user_id, session) = an_actor_session_stepped_up_at(&db, t).await;
    let row = crate::models::UserWebauthnCredentialRow {
        id: sui_id_shared::ids::WebauthnCredentialId::new(),
        user_id,
        credential_id: format!("cred-{}", uuid::Uuid::new_v4()).into_bytes(),
        passkey_enc: vec![],
        nickname: "test passkey".into(),
        created_at: Utc::now(),
        last_used_at: None,
    };
    let before = mfa_enrolled_count(crate::metrics::mfa_kind::WEBAUTHN);

    register_passkey(&db, session, row, Utc::now())
        .await
        .expect("register");

    assert_eq!(
        mfa_enrolled_count(crate::metrics::mfa_kind::WEBAUTHN),
        before + 1,
        "registering a passkey must count exactly one webauthn enrolment"
    );
}

// ── U02/U04/C05/C06 — admin actions revoking refresh tokens ──────────────

#[tokio::test]
async fn u02_disable_user_with_a_refresh_token_counts_token_revoked_admin() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let (user_id, _client_id, _family, _hash) = seed_family(&db).await;
    let before = token_revoked_count(crate::metrics::revoke_reason::ADMIN);

    disable_user(
        &db,
        admin,
        session,
        user_id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("disable");

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::ADMIN),
        before + 1,
        "disabling a user with one outstanding refresh token must revoke exactly one, as admin"
    );
}

// ── T04 — refresh-token reuse: token_revoked(theft_detected) by family size ──

#[tokio::test]
async fn t04_reuse_counts_token_revoked_theft_detected_by_family_size() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let (user_id, client_id, family, hash) = seed_family(&db).await;

    let s1 = a_successor(user_id, client_id, family.clone());
    let p1 = repos::refresh_tokens::prepare_refresh_token(db.key(), s1).unwrap();
    rotate_refresh_token(&db, hash.clone(), client_id, Utc::now(), p1)
        .await
        .expect("first rotation");

    let before = token_revoked_count(crate::metrics::revoke_reason::THEFT_DETECTED);
    let s2 = a_successor(user_id, client_id, family);
    let p2 = repos::refresh_tokens::prepare_refresh_token(db.key(), s2).unwrap();
    let audited = rotate_refresh_token(&db, hash, client_id, Utc::now(), p2)
        .await
        .expect("replay");
    let T04Outcome::TheftDetected { family_revoked } = audited.into_inner() else {
        panic!("expected TheftDetected");
    };

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::THEFT_DETECTED),
        before + family_revoked,
        "a replay must revoke exactly the family's own count, as theft_detected"
    );
}

// ── `refresh_tokens::revoke_all_for_user` — token_revoked(logout) ────────
//
// The only production caller is `sui_id_core::session::logout_user`
// (RP-initiated and self-service sign-out both go through it); tested
// here at the repo function it actually wires the metric in, since that
// crate cannot reach `GLOBAL_METRICS` test-free of the sui-id-store
// test binary's own lock discipline.

#[tokio::test]
async fn revoke_all_for_user_counts_token_revoked_logout() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    // `seed_family` issues exactly one refresh token (T09) for its user.
    let (user_id, _client_id, _family, _hash) = seed_family(&db).await;
    let before = token_revoked_count(crate::metrics::revoke_reason::LOGOUT);

    let n = repos::refresh_tokens::revoke_all_for_user(&db, user_id)
        .await
        .expect("revoke");

    assert_eq!(n, 1, "sanity: exactly one token was outstanding");
    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::LOGOUT),
        before + 1,
        "a logout revoking one token must count exactly one, as logout"
    );
}

// ── `forgot_password_requests::record` — forgot_password_requested ──────

#[tokio::test]
async fn record_counts_forgot_password_requested() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let before = forgot_password_requested_count();

    repos::forgot_password_requests::record(
        &db,
        sui_id_shared::ids::ForgotPasswordRequestId::new(),
        "someone@sui-id.test".into(),
        None,
        Utc::now(),
    )
    .await
    .expect("record");

    assert_eq!(
        forgot_password_requested_count(),
        before + 1,
        "one accepted request must count exactly one"
    );
}

// ── G4: one test per remaining uncovered call site, so removing any one
//    of them leaves the suite green (not a near-duplicate of u02's) ─────

#[tokio::test]
async fn u04_delete_user_with_a_refresh_token_counts_token_revoked_admin() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let (user_id, _client_id, _family, _hash) = seed_family(&db).await;
    let before = token_revoked_count(crate::metrics::revoke_reason::ADMIN);

    delete_user(
        &db,
        admin,
        session,
        user_id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("delete");

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::ADMIN),
        before + 1,
        "deleting a user with one outstanding refresh token must revoke exactly one, as admin"
    );
}

#[tokio::test]
async fn c05_disable_client_with_a_refresh_token_counts_token_revoked_admin() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let client_id = super::client_lifecycle::seed_client_with_tokens(&db, 1, false).await;
    let before = token_revoked_count(crate::metrics::revoke_reason::ADMIN);

    disable_client(
        &db,
        admin,
        session,
        client_id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("disable");

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::ADMIN),
        before + 1,
        "disabling a client with one outstanding refresh token must revoke exactly one, as admin"
    );
}

#[tokio::test]
async fn c06_delete_client_with_a_refresh_token_counts_token_revoked_admin() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let client_id = super::client_lifecycle::seed_client_with_tokens(&db, 1, false).await;
    let before = token_revoked_count(crate::metrics::revoke_reason::ADMIN);

    delete_client(
        &db,
        admin,
        session,
        client_id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("delete");

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::ADMIN),
        before + 1,
        "deleting a client with one outstanding refresh token must revoke exactly one, as admin"
    );
}

#[tokio::test]
async fn u09_sign_out_others_with_a_refresh_token_counts_token_revoked_logout() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let (user_id, _client_id, _family, _hash) = seed_family(&db).await;
    repos::credentials::upsert(
        &db,
        &crate::models::CredentialRow {
            user_id,
            password_hash: "old-hash-placeholder".into(),
            updated_at: Utc::now(),
        },
    )
    .await
    .expect("seed credential");
    let before = token_revoked_count(crate::metrics::revoke_reason::LOGOUT);

    let new_credential = crate::models::CredentialRow {
        user_id,
        password_hash: "new-hash-placeholder".into(),
        updated_at: Utc::now(),
    };
    change_password_self(&db, user_id, new_credential, None, true, false, false)
        .await
        .expect("change password with sweep");

    assert_eq!(
        token_revoked_count(crate::metrics::revoke_reason::LOGOUT),
        before + 1,
        "a self-service password change sweeping one refresh token must count exactly one, as logout"
    );
}

// ── F03 — federated MFA promotion: signin_passkey, mfa_recovery_consumed ─

#[tokio::test]
async fn f03_webauthn_promotion_counts_signin_passkey() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let f = super::federation::f03_fixture(&db, 201).await;
    let (credential_id, expected_sealed) =
        super::federation::seed_webauthn_credential(&db, f.user_id, 201).await;
    let now = Utc::now();
    let ceremony_id = begin_federation_webauthn_ceremony(
        &db,
        f.pending_id,
        b"sealed-state".to_vec(),
        "idp.example".into(),
        "https://idp.example".into(),
        now,
    )
    .await
    .expect("begin ceremony");
    let before = signin_passkey_count();

    complete_federated_mfa(
        &db,
        f.pending_id,
        Some(F03Proof::Webauthn {
            ceremony_id,
            credential_id,
            expected_sealed,
            new_sealed: vec![0xBB, 201],
        }),
        now,
        None,
    )
    .await
    .expect("promotion succeeds");

    assert_eq!(
        signin_passkey_count(),
        before + 1,
        "a federated sign-in promoted by a passkey assertion must count exactly one"
    );
}

#[tokio::test]
async fn f03_recovery_promotion_counts_mfa_recovery_consumed() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let db = fresh_db();
    let f = super::federation::f03_fixture(&db, 202).await;
    let now = Utc::now();
    let expected_sealed = repos::user_totp::get(&db, f.user_id)
        .await
        .unwrap()
        .unwrap()
        .recovery_codes_enc
        .expect("recovery codes sealed");
    let new_sealed = repos::user_totp::seal_recovery_codes(&db, br#"["hash-b"]"#).unwrap();
    let before = mfa_recovery_consumed_count();

    complete_federated_mfa(
        &db,
        f.pending_id,
        Some(F03Proof::Recovery {
            expected_sealed,
            new_sealed,
        }),
        now,
        None,
    )
    .await
    .expect("promotion succeeds");

    assert_eq!(
        mfa_recovery_consumed_count(),
        before + 1,
        "a federated sign-in that consumed a recovery code must count exactly one"
    );
}
