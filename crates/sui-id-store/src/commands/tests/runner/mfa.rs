use super::*;

// ── U07 — admin MFA reset ──────────────────────────────────────

async fn seed_passkey(db: &Database, user_id: UserId) {
    repos::user_webauthn_credentials::create(
        db,
        &crate::models::UserWebauthnCredentialRow {
            id: sui_id_shared::ids::WebauthnCredentialId::new(),
            user_id,
            credential_id: format!("cred-{}", uuid::Uuid::new_v4()).into_bytes(),
            passkey_enc: vec![],
            nickname: "test passkey".into(),
            created_at: Utc::now(),
            last_used_at: None,
        },
        b"passkey-json-placeholder",
    )
    .await
    .expect("seed passkey");
}

#[tokio::test]
async fn u07_reset_removes_totp_and_passkeys_and_appends_event() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    seed_passkey(&db, user.id).await;
    seed_passkey(&db, user.id).await;
    let before = audit_rows(&db).await;

    let audited = admin_reset_mfa(
        &db,
        admin,
        session,
        user.id,
        Some("lost authenticator".to_string()),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("reset");
    let (totp_removed, passkeys_removed) = audited.into_inner();
    assert!(totp_removed);
    assert_eq!(passkeys_removed, 2);

    assert!(
        repos::user_totp::get(&db, user.id)
            .await
            .expect("get totp")
            .is_none(),
        "TOTP enrollment must be gone"
    );
    assert!(
        repos::user_webauthn_credentials::list_for_user(&db, user.id)
            .await
            .expect("list passkeys")
            .is_empty(),
        "every passkey must be gone"
    );

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "mfa.admin_reset");
    assert_eq!(
        tail.note.as_deref(),
        Some("totp=removed passkeys=2 reason=lost%20authenticator step_up=fresh:totp:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U07");
}

#[tokio::test]
async fn u07_reset_with_no_factors_reports_absent_and_zero() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");

    let audited = admin_reset_mfa(
        &db,
        admin,
        session,
        user.id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("reset");
    let (totp_removed, passkeys_removed) = audited.into_inner();
    assert!(!totp_removed);
    assert_eq!(passkeys_removed, 0);

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(
        tail.note.as_deref(),
        Some("totp=absent passkeys=0 step_up=fresh:totp:7")
    );
}

#[tokio::test]
async fn u07_reset_of_nonexistent_user_returns_not_found_and_appends_nothing() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_audit = latest_audit_action(&db).await;

    let result = admin_reset_mfa(&db, admin, session, UserId::new(), None, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "the existence probe (get_role_within_tx) must reject a target that \
         was never created, not silently succeed with nothing to remove"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
}

#[tokio::test]
async fn u07_reset_of_soft_deleted_user_returns_not_found() {
    // Reviewer finding, 2026-09-09 (`.git-exclude/reviewed/
    // 094-wave-b-u07-2026-09-09.md` §2): `get_role_within_tx`
    // (reused here as an existence probe) filters `is_deleted = 0`;
    // `users::get`, the pre-conversion check it replaced, did not.
    // A reset against a soft-deleted user used to succeed; it must
    // now be rejected, deliberately, not as an unstated side effect
    // of borrowing a helper for its query shape.
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::users::soft_delete(&db, user.id)
        .await
        .expect("soft delete");
    let before_audit = latest_audit_action(&db).await;

    let result = admin_reset_mfa(&db, admin, session, user.id, None, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "a soft-deleted target must be rejected, not silently reset"
    );

    assert!(
        repos::user_totp::get(&db, user.id)
            .await
            .expect("get totp")
            .is_some(),
        "the TOTP row must be untouched -- rejection happens before any mutation"
    );
    assert_eq!(
        latest_audit_action(&db).await,
        before_audit,
        "a rejected reset must not emit an audit row"
    );
}

#[tokio::test]
async fn u07_injected_failure_before_append_rolls_back_totp_and_passkey_removal() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    seed_passkey(&db, user.id).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = admin_reset_mfa(&db, admin, session, user.id, None, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        repos::user_totp::get(&db, user.id)
            .await
            .expect("get totp")
            .is_some(),
        "the TOTP delete rolled back"
    );
    assert_eq!(
        repos::user_webauthn_credentials::list_for_user(&db, user.id)
            .await
            .expect("list passkeys")
            .len(),
        1,
        "the passkey delete rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("U07");
}

// ── U12 — confirm TOTP enrollment, store-level rollback ─────────────────
// A different mechanism from the same prerequisite's e2e counterpart
// (`r102_factor_added_rolls_back_with_its_write`, which forces the audit
// insert to fail via a real SQL trigger at the HTTP layer): this is the
// `fault_injector`-based proof RFC 094 M2a asks for, reachable only from
// inside this crate.

#[tokio::test]
async fn u12_injected_failure_before_append_leaves_enrollment_unconfirmed() {
    let db = fresh_db();
    let t = Utc::now();
    let (user_id, session) = an_actor_session_stepped_up_at(&db, t).await;
    repos::user_totp::upsert_pending(&db, user_id, b"totp-secret-placeholder")
        .await
        .expect("seed pending totp");
    let sealed = repos::user_totp::seal_recovery_codes(&db, br#"["code-1","code-2"]"#)
        .expect("seal recovery codes");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result =
        confirm_totp_enrollment(&db, user_id, session, sealed.clone(), 0, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::user_totp::get(&db, user_id)
        .await
        .expect("get totp")
        .expect("row still exists");
    assert!(!row.enabled, "the confirm rolled back: still unconfirmed");
    assert!(
        row.recovery_codes_enc.is_none(),
        "the recovery codes write rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: the same call, with no failure injected, confirms the
    // enrollment and writes the event.
    let before = audit_rows(&db).await;
    confirm_totp_enrollment(&db, user_id, session, sealed, 0, t + TimeDelta::seconds(7))
        .await
        .expect("the control succeeds");
    let row = repos::user_totp::get(&db, user_id)
        .await
        .expect("get totp")
        .expect("row");
    assert!(row.enabled);
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_added");
    assert_eq!(
        tail.note.as_deref(),
        Some("method=totp step_up=fresh:password:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_rollback_coverage("U12");
    record_exactly_once_coverage("U12");
}

/// `0.99.0` stage 1 (B4): U12's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u12_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    repos::user_totp::upsert_pending(&db, user_id, b"totp-secret-placeholder")
        .await
        .expect("seed pending totp");
    let sealed = repos::user_totp::seal_recovery_codes(&db, br#"["code-1","code-2"]"#)
        .expect("seal recovery codes");
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before = audit_rows(&db).await;

    let result = confirm_totp_enrollment(&db, user_id, session, sealed, 0, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert!(
        !repos::user_totp::get(&db, user_id)
            .await
            .expect("get totp")
            .expect("row still exists")
            .enabled,
        "a stale session must not confirm the enrolment"
    );
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

// ── U14, U15 — an injected append failure leaves the factor unchanged ───
// (RFC 102 closure prerequisite 4; U12's counterpart is the e2e test
// `r102_factor_added_rolls_back_with_its_write`.) Each has a control that
// runs the same call with no injected failure, so the test cannot pass
// because the call was never able to change the factor.

async fn user_with_confirmed_totp(db: &Database) -> UserId {
    let user = a_user();
    repos::users::create(db, &user).await.expect("create user");
    repos::user_totp::upsert_pending(db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::user_totp::confirm_with_recovery(db, user.id, br#"["old-hash-1","old-hash-2"]"#)
        .await
        .expect("confirm");
    user.id
}

/// Same as [`user_with_confirmed_totp`], but also seeds a live session
/// with a fresh step-up, for a command that re-checks it (RFC 102 B4).
async fn user_with_confirmed_totp_and_session(
    db: &Database,
) -> (UserId, sui_id_shared::ids::SessionId) {
    let user_id = user_with_confirmed_totp(db).await;
    let session = seed_active_session(db, user_id).await;
    // This user already has a confirmed second factor -- `password`
    // alone no longer counts (RFC 154 D3); record the step-up as `totp`.
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'totp' WHERE id = ?2",
            crate::sql::params![Utc::now(), session.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("mark session fresh");
    (user_id, session)
}

async fn recovery_blob(db: &Database, user: UserId) -> Vec<u8> {
    repos::user_totp::get(db, user)
        .await
        .expect("get totp")
        .expect("enrolment")
        .recovery_codes_enc
        .expect("recovery codes")
}

#[tokio::test]
async fn u14_injected_failure_before_append_leaves_the_recovery_codes_unchanged() {
    let db = fresh_db();
    let (user, session) = user_with_confirmed_totp_and_session(&db).await;
    let before = recovery_blob(&db, user).await;
    let before_audit = latest_audit_action(&db).await;
    let sealed = repos::user_totp::seal_recovery_codes(&db, br#"["new-hash-1"]"#).expect("seal");

    db.fault_injector().fail_before_next_append();
    let result = regenerate_recovery_codes(&db, user, session, sealed.clone(), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");
    assert_eq!(
        recovery_blob(&db, user).await,
        before,
        "the old codes are still the stored ones"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: the same call, with no failure injected, replaces the codes
    // and writes the event.
    let before_count = audit_rows(&db).await;
    regenerate_recovery_codes(&db, user, session, sealed.clone(), Utc::now())
        .await
        .expect("the control succeeds");
    assert_eq!(recovery_blob(&db, user).await, sealed);
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_added");
    assert_eq!(
        tail.note.as_deref(),
        Some("method=recovery_codes step_up=fresh:totp:0")
    );
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("U14");
    record_exactly_once_coverage("U14");
}

/// `0.99.0` stage 1 (B4): U14's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u14_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (user, session) = user_with_confirmed_totp_and_session(&db).await;
    let before = recovery_blob(&db, user).await;
    let sealed = repos::user_totp::seal_recovery_codes(&db, br#"["new-hash-1"]"#).expect("seal");
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before_audit = audit_rows(&db).await;

    let result = regenerate_recovery_codes(&db, user, session, sealed, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert_eq!(recovery_blob(&db, user).await, before, "codes unchanged");
    assert_eq!(audit_rows(&db).await, before_audit, "no event written");
}

#[tokio::test]
async fn u15_injected_failure_before_append_registers_no_passkey() {
    let db = fresh_db();
    let t = Utc::now();
    let (user_id, session) = an_actor_session_stepped_up_at(&db, t).await;
    let row = || crate::models::UserWebauthnCredentialRow {
        id: sui_id_shared::ids::WebauthnCredentialId::new(),
        user_id,
        credential_id: b"cred-u15".to_vec(),
        passkey_enc: b"sealed-passkey-placeholder".to_vec(),
        nickname: "u15".into(),
        created_at: Utc::now(),
        last_used_at: None,
    };
    let count = |db: &Database| {
        let db = db.clone();
        async move {
            repos::user_webauthn_credentials::list_for_user(&db, user_id)
                .await
                .expect("list passkeys")
                .len()
        }
    };
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = register_passkey(&db, session, row(), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");
    assert_eq!(count(&db).await, 0, "no passkey was registered");
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: with no failure injected the same registration lands.
    let before_count = audit_rows(&db).await;
    register_passkey(&db, session, row(), t + TimeDelta::seconds(7))
        .await
        .expect("the control succeeds");
    assert_eq!(count(&db).await, 1);
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_added");
    assert_eq!(
        tail.note.as_deref(),
        Some("method=webauthn step_up=fresh:password:7")
    );
    assert_eq!(audit_rows(&db).await, before_count + 1, "exactly one event");
    record_rollback_coverage("U15");
    record_exactly_once_coverage("U15");
}

/// `0.99.0` stage 1 (B4): U15's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u15_refuses_a_stale_session_and_registers_no_passkey() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let row = crate::models::UserWebauthnCredentialRow {
        id: sui_id_shared::ids::WebauthnCredentialId::new(),
        user_id,
        credential_id: b"cred-u15-stale".to_vec(),
        passkey_enc: b"sealed-passkey-placeholder".to_vec(),
        nickname: "u15".into(),
        created_at: Utc::now(),
        last_used_at: None,
    };
    let before = audit_rows(&db).await;

    let result = register_passkey(&db, session, row, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert_eq!(
        repos::user_webauthn_credentials::list_for_user(&db, user_id)
            .await
            .expect("list passkeys")
            .len(),
        0,
        "no passkey was registered"
    );
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

// ── U13 — disable TOTP (cycle I stage 2) ─────────────────────────────────
// `auth.mfa.factor_removed`, `method = totp`, shared with U16 (the same
// shape `auth.mfa.factor_added` already shares across U12/U14/U15).

#[tokio::test]
async fn u13_injected_failure_before_append_leaves_totp_enrolled() {
    let db = fresh_db();
    let (user, session) = user_with_confirmed_totp_and_session(&db).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = disable_totp(&db, user, session, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");
    assert!(
        repos::user_totp::get(&db, user)
            .await
            .expect("get totp")
            .is_some(),
        "the disable rolled back: still enrolled"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: the same call, with no failure injected, removes the
    // enrolment and writes the event.
    let before = audit_rows(&db).await;
    disable_totp(&db, user, session, Utc::now())
        .await
        .expect("the control succeeds");
    assert!(
        repos::user_totp::get(&db, user)
            .await
            .expect("get totp")
            .is_none(),
        "TOTP enrolment must be gone"
    );
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_removed");
    assert_eq!(
        tail.note.as_deref(),
        Some("method=totp step_up=fresh:totp:0"),
        "the shared event must say which factor -- this is what tells U13 apart from U16"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_rollback_coverage("U13");
    record_exactly_once_coverage("U13");
}

#[tokio::test]
async fn u13_against_a_user_with_no_totp_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    let before = audit_rows(&db).await;

    let result = disable_totp(&db, user_id, session, Utc::now()).await;
    match result {
        Err(StoreError::NotFound) => {}
        Ok(_) => {
            panic!("disabling TOTP that was never enrolled must be NotFound, not a silent success")
        }
        Err(e) => panic!("expected NotFound, got a different error: {e}"),
    }
    assert_eq!(audit_rows(&db).await, before, "no event for a no-op");
}

/// `0.99.0` stage 1 (B4): U13's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u13_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (user, session) = user_with_confirmed_totp_and_session(&db).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before = audit_rows(&db).await;

    let result = disable_totp(&db, user, session, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert!(
        repos::user_totp::get(&db, user)
            .await
            .expect("get totp")
            .is_some(),
        "a stale session must not disable TOTP"
    );
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

// ── U16 — delete a passkey (cycle I stage 2) ─────────────────────────────
// `auth.mfa.factor_removed`, `method = webauthn`.

#[tokio::test]
async fn u16_injected_failure_before_append_leaves_the_passkey_in_place() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    let credential_id = sui_id_shared::ids::WebauthnCredentialId::new();
    repos::user_webauthn_credentials::create(
        &db,
        &crate::models::UserWebauthnCredentialRow {
            id: credential_id,
            user_id,
            credential_id: b"cred-u16".to_vec(),
            passkey_enc: b"sealed-passkey-placeholder".to_vec(),
            nickname: "u16".into(),
            created_at: Utc::now(),
            last_used_at: None,
        },
        b"passkey-json-placeholder",
    )
    .await
    .expect("seed passkey");
    // This passkey is itself the user's second factor -- `password`
    // alone no longer counts (RFC 154 D3). Record the freshness as a
    // `webauthn` step-up, matching what a real deletion flow requires.
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_method = 'webauthn' WHERE id = ?1",
            crate::sql::params![session.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("mark session's step-up as webauthn");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = delete_passkey(&db, user_id, session, credential_id, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");
    assert_eq!(
        repos::user_webauthn_credentials::list_for_user(&db, user_id)
            .await
            .expect("list passkeys")
            .len(),
        1,
        "the delete rolled back: the passkey is still there"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: the same call, with no failure injected, removes the
    // passkey and writes the event.
    let before = audit_rows(&db).await;
    delete_passkey(&db, user_id, session, credential_id, Utc::now())
        .await
        .expect("the control succeeds");
    assert!(
        repos::user_webauthn_credentials::list_for_user(&db, user_id)
            .await
            .expect("list passkeys")
            .is_empty(),
        "the passkey must be gone"
    );
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_removed");
    assert_eq!(
        tail.note.as_deref(),
        Some("method=webauthn step_up=fresh:webauthn:0")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_rollback_coverage("U16");
    record_exactly_once_coverage("U16");
}

#[tokio::test]
async fn u16_against_a_nonexistent_credential_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    let before = audit_rows(&db).await;

    let result = delete_passkey(
        &db,
        user_id,
        session,
        sui_id_shared::ids::WebauthnCredentialId::new(),
        Utc::now(),
    )
    .await;
    match result {
        Err(StoreError::NotFound) => {}
        Ok(_) => panic!("deleting a passkey that does not exist must be NotFound"),
        Err(e) => panic!("expected NotFound, got a different error: {e}"),
    }
    assert_eq!(audit_rows(&db).await, before, "no event for a no-op");
}

/// `0.99.0` stage 1 (B4): U16's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u16_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (user_id, session) = an_actor_session(&db).await;
    let credential_id = sui_id_shared::ids::WebauthnCredentialId::new();
    repos::user_webauthn_credentials::create(
        &db,
        &crate::models::UserWebauthnCredentialRow {
            id: credential_id,
            user_id,
            credential_id: b"cred-u16-stale".to_vec(),
            passkey_enc: b"sealed-passkey-placeholder".to_vec(),
            nickname: "u16".into(),
            created_at: Utc::now(),
            last_used_at: None,
        },
        b"passkey-json-placeholder",
    )
    .await
    .expect("seed passkey");
    // This passkey is itself the user's second factor -- `password`
    // alone no longer counts (RFC 154 D3); back-date a `webauthn`
    // step-up so only its age, not its method, is what is on trial.
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'webauthn' WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before = audit_rows(&db).await;

    let result = delete_passkey(&db, user_id, session, credential_id, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert_eq!(
        repos::user_webauthn_credentials::list_for_user(&db, user_id)
            .await
            .expect("list passkeys")
            .len(),
        1,
        "the passkey must still be there"
    );
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

// ── U17 — rename a passkey (cycle I stage 2) ─────────────────────────────
// `auth.mfa.factor_renamed`. No event existed under any name before this
// stage.

#[tokio::test]
async fn u17_injected_failure_before_append_leaves_the_nickname_unchanged() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let credential_id = sui_id_shared::ids::WebauthnCredentialId::new();
    repos::user_webauthn_credentials::create(
        &db,
        &crate::models::UserWebauthnCredentialRow {
            id: credential_id,
            user_id: user.id,
            credential_id: b"cred-u17".to_vec(),
            passkey_enc: b"sealed-passkey-placeholder".to_vec(),
            nickname: "old nickname".into(),
            created_at: Utc::now(),
            last_used_at: None,
        },
        b"passkey-json-placeholder",
    )
    .await
    .expect("seed passkey");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = rename_passkey(
        &db,
        user.id,
        credential_id.to_string(),
        "new nickname".to_string(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");
    let unchanged = repos::user_webauthn_credentials::list_for_user(&db, user.id)
        .await
        .expect("list passkeys");
    assert_eq!(
        unchanged[0].nickname, "old nickname",
        "the rename rolled back: the old nickname is still there"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit, "no event");

    // Control: the same call, with no failure injected, renames the
    // passkey and writes the event.
    let before = audit_rows(&db).await;
    rename_passkey(
        &db,
        user.id,
        credential_id.to_string(),
        "new nickname".to_string(),
    )
    .await
    .expect("the control succeeds");
    let renamed = repos::user_webauthn_credentials::list_for_user(&db, user.id)
        .await
        .expect("list passkeys");
    assert_eq!(renamed[0].nickname, "new nickname");
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.mfa.factor_renamed");
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_rollback_coverage("U17");
    record_exactly_once_coverage("U17");
}

#[tokio::test]
async fn u17_against_a_nonexistent_credential_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let before = audit_rows(&db).await;

    let result = rename_passkey(
        &db,
        user.id,
        sui_id_shared::ids::WebauthnCredentialId::new().to_string(),
        "new nickname".to_string(),
    )
    .await;
    match result {
        Err(StoreError::NotFound) => {}
        Ok(_) => {
            panic!("renaming a passkey that does not exist must be NotFound, not a silent no-op")
        }
        Err(e) => panic!("expected NotFound, got a different error: {e}"),
    }
    assert_eq!(audit_rows(&db).await, before, "no event for a no-op");
}
