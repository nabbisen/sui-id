use super::*;

#[tokio::test]
async fn u01_creates_the_user_and_no_credential() {
    // RFC 115 D4: U01 has no credential parameter. The account exists, its
    // event is written, and there is nothing to sign in with until its
    // holder sets a password through a recovery link.
    let db = fresh_db();
    let user = a_user();
    let before = audit_rows(&db).await;

    let audited = create_user(&db, an_admin(&db).await, user.clone())
        .await
        .expect("create");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.id, user.id);
    assert!(
        matches!(
            repos::credentials::get(&db, user.id).await,
            Err(StoreError::NotFound)
        ),
        "U01 must not write a credential row"
    );
    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("user.create")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U01");
}

#[tokio::test]
async fn u01_a_conflicting_create_writes_nothing() {
    // A real SQL-level failure (duplicate primary key), distinct
    // from -- and weaker than -- the two injected-failure tests
    // right below: SQLite's default `ABORT` conflict resolution
    // means the one failed statement here writes nothing on its
    // own, so "nothing new persisted" would hold even if `class_a`
    // never rolled back anything. Kept for the real-SQL-failure
    // case it does cover; the injected tests are what actually
    // exercise `class_a`'s own rollback behavior.
    let db = fresh_db();
    let user = a_user();
    repos::users::create(&db, &user)
        .await
        .expect("first create");

    let before = latest_audit_action(&db).await;

    let mut dup = a_user();
    dup.id = user.id; // force the conflict
    let result = create_user(&db, an_admin(&db).await, dup).await;
    assert!(matches!(result, Err(StoreError::Conflict)));

    // No new audit row from the failed attempt.
    assert_eq!(latest_audit_action(&db).await, before);
}

#[tokio::test]
async fn u01_injected_failure_before_append_rolls_back_the_user_insert() {
    let db = fresh_db();
    let user = a_user();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = create_user(&db, an_admin(&db).await, user.clone()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    // The user insert really ran (it's before this injection
    // point); proving rollback requires it to be gone, not merely
    // that this test never looked for it.
    assert!(
        repos::users::get(&db, user.id).await.is_err(),
        "no user row: the insert rolled back"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("U01");
}

#[tokio::test]
async fn u01_injected_failure_after_append_rolls_back_the_user_insert_and_the_append() {
    let db = fresh_db();
    let user = a_user();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_after_next_append();
    let result = create_user(&db, an_admin(&db).await, user.clone()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        repos::users::get(&db, user.id).await.is_err(),
        "no user row: the insert rolled back with the audit row"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("U01");
}

// ── U02-U05 — user administration wave (disable/enable/delete/role) ─

#[tokio::test]
async fn u02_disable_flips_flag_revokes_session_and_records_reason() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let before = audit_rows(&db).await;

    let audited = disable_user(
        &db,
        admin,
        session,
        user.id,
        Some("policy violation".to_string()),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("disable");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(row.is_disabled);

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(
        session.revoked_at.is_some(),
        "the target's session must be revoked in the same transaction as the disable"
    );

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.disable");
    assert_eq!(
        tail.note.as_deref(),
        Some("reason=policy%20violation step_up=fresh:totp:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U02");
}

#[tokio::test]
async fn u02_disable_without_reason_records_only_the_step_up_evidence() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");

    disable_user(
        &db,
        admin,
        session,
        user.id,
        None,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("disable");

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.note.as_deref(), Some("step_up=fresh:totp:7"));
}

#[tokio::test]
async fn u02_injected_failure_before_append_rolls_back_disable_and_session_revoke() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = disable_user(&db, admin, session, user.id, None, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(!row.is_disabled, "the flag flip rolled back");
    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(
        session.revoked_at.is_none(),
        "the session revoke rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("U02");
}

#[tokio::test]
async fn u02_stale_password_proof_on_a_totp_admin_rolls_back_at_the_gate() {
    // RFC 154 fix round F8, §4 row 2: the in-transaction re-check inside
    // the gated command itself (`session_step_up_evidence_within_tx`) is
    // a different code path from L05's own `complete_step_up` guard --
    // already covered by
    // `login::l05_password_proof_rolls_back_once_a_second_factor_has_appeared`
    // -- so it needs its own proof. An admin session marked fresh by
    // `password`, for an account that already has a second factor, must
    // not satisfy a gated command's own re-check either (RFC 154 D3:
    // freshness counts only at the account's *current* strength).
    let db = fresh_db();
    let (admin, session) = an_admin_session_without_second_factor(&db).await;
    repos::user_totp::upsert_pending(&db, admin, b"totp-secret-placeholder")
        .await
        .expect("seed totp");
    repos::user_totp::confirm_with_recovery(&db, admin, br#"["code-1","code-2"]"#)
        .await
        .expect("confirm totp");

    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let target_session_id = seed_active_session(&db, user.id).await;
    let before_audit = latest_audit_action(&db).await;

    let result = disable_user(&db, admin, session, user.id, None, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a password proof no longer satisfies an admin whose account now has a second factor"
    );

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(!row.is_disabled, "nothing written on the refusal");
    let target_session = repos::sessions::get(&db, target_session_id)
        .await
        .expect("get session");
    assert!(
        target_session.revoked_at.is_none(),
        "the session revoke rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
}

#[tokio::test]
async fn u03_enable_clears_disabled_flag_and_appends_event() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let mut user = a_user();
    user.is_disabled = true;
    repos::users::create(&db, &user).await.expect("create user");
    let before = audit_rows(&db).await;

    let audited = enable_user(&db, admin, session, user.id, t + TimeDelta::seconds(7))
        .await
        .expect("enable");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(!row.is_disabled);

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.enable");
    assert_eq!(tail.note.as_deref(), Some("step_up=fresh:totp:7"));
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U03");
}

#[tokio::test]
async fn u03_injected_failure_before_append_rolls_back_the_enable() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let mut user = a_user();
    user.is_disabled = true;
    repos::users::create(&db, &user).await.expect("create user");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = enable_user(&db, admin, session, user.id, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(row.is_disabled, "the flag flip rolled back");
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does flip
    // the flag -- without this, the assertions above would pass just as
    // well if the mutation never ran at all.
    enable_user(&db, admin, session, user.id, Utc::now())
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(!row.is_disabled);
    record_rollback_coverage("U03");
}

#[tokio::test]
async fn u04_delete_soft_deletes_revokes_session_and_records_reason() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let before = audit_rows(&db).await;

    let audited = delete_user(
        &db,
        admin,
        session,
        user.id,
        Some("gdpr request".to_string()),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("delete");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(row.is_deleted);
    assert!(row.is_disabled);

    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(session.revoked_at.is_some());

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.delete");
    assert_eq!(
        tail.note.as_deref(),
        Some("reason=gdpr%20request step_up=fresh:totp:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U04");
}

#[tokio::test]
async fn u04_injected_failure_before_append_rolls_back_delete_and_session_revoke() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let session_id = seed_active_session(&db, user.id).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = delete_user(&db, admin, session, user.id, None, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert!(!row.is_deleted, "the soft-delete rolled back");
    let session = repos::sessions::get(&db, session_id)
        .await
        .expect("get session");
    assert!(
        session.revoked_at.is_none(),
        "the session revoke rolled back too"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("U04");
}

#[tokio::test]
async fn u05_role_change_updates_role_and_records_old_and_new_role() {
    let db = fresh_db();
    let t = Utc::now();
    let (actor, session) = an_admin_session_stepped_up_at(&db, t).await;
    let mut admin_a = a_user();
    admin_a.role = crate::models::Role::Admin;
    admin_a.is_admin = true;
    let mut admin_b = a_user();
    admin_b.role = crate::models::Role::Admin;
    admin_b.is_admin = true;
    repos::users::create(&db, &admin_a).await.expect("create a");
    repos::users::create(&db, &admin_b).await.expect("create b");
    let before = audit_rows(&db).await;

    // Two admins exist, so demoting one leaves one behind — the
    // guard must not fire.
    let audited = change_user_role(
        &db,
        actor,
        session,
        admin_a.id,
        crate::models::Role::User,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("role change");
    audited.into_inner();

    let row = repos::users::get(&db, admin_a.id).await.expect("get");
    assert_eq!(row.role, crate::models::Role::User);

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.role_change");
    assert_eq!(
        tail.note.as_deref(),
        Some("old_role=admin new_role=user step_up=fresh:totp:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U05");
}

/// RFC 156 §6 row 7: U05's own re-check, inside its transaction, is what
/// actually refuses a lapsed session -- not merely the HTTP handler's
/// gate, which this store-layer test never goes through.
#[tokio::test]
async fn u05_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (actor, session) = an_admin_session(&db).await;
    let mut admin_a = a_user();
    admin_a.role = crate::models::Role::Admin;
    admin_a.is_admin = true;
    let mut admin_b = a_user();
    admin_b.role = crate::models::Role::Admin;
    admin_b.is_admin = true;
    repos::users::create(&db, &admin_a).await.expect("create a");
    repos::users::create(&db, &admin_b).await.expect("create b");
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(crate::commands::STEP_UP_FRESHNESS_SECS + 60),
                session.to_string()
            ],
        )?;
        Ok(())
    })
    .await
    .expect("backdate step-up");
    let before = audit_rows(&db).await;

    let result = change_user_role(
        &db,
        actor,
        session,
        admin_a.id,
        crate::models::Role::User,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the role change"
    );
    let row = repos::users::get(&db, admin_a.id).await.expect("get");
    assert_eq!(row.role, crate::models::Role::Admin, "nothing changed");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

/// `0.99.0` stage 1 §3.6 (RFC 156 §6 row 7): every target role is
/// re-checked, not only a demotion that starts from an administrator --
/// the mutation this guards is U05's own re-check gated on
/// `old_role.is_admin()`, which a starting role of `User` or `Auditor`
/// would silently skip (the other stale test above starts from `Admin`,
/// so it alone would not catch it).
#[tokio::test]
async fn u05_refuses_a_stale_session_for_every_target_role() {
    let db = fresh_db();
    let (actor, session) = an_admin_session(&db).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(crate::commands::STEP_UP_FRESHNESS_SECS + 60),
                session.to_string()
            ],
        )?;
        Ok(())
    })
    .await
    .expect("backdate step-up");

    for (starting_role, target_role) in [
        (crate::models::Role::User, crate::models::Role::Admin),
        (crate::models::Role::User, crate::models::Role::Auditor),
        (crate::models::Role::Auditor, crate::models::Role::User),
    ] {
        let mut target = a_user();
        target.role = starting_role;
        target.is_admin = starting_role.is_admin();
        repos::users::create(&db, &target)
            .await
            .expect("create target");
        let before = audit_rows(&db).await;

        let result =
            change_user_role(&db, actor, session, target.id, target_role, Utc::now()).await;
        assert!(
            matches!(result, Err(StoreError::StepUpRequired)),
            "{starting_role:?} -> {target_role:?} must refuse a stale session"
        );
        let row = repos::users::get(&db, target.id).await.expect("get");
        assert_eq!(
            row.role, starting_role,
            "{starting_role:?} -> {target_role:?}: nothing changed"
        );
        assert_eq!(
            audit_rows(&db).await,
            before,
            "{starting_role:?} -> {target_role:?}: nothing recorded"
        );
    }
}

/// RFC 156 §6 row 7: a fresh change to auditor records `fresh:…` just as
/// the existing admin-to-user test does -- the dispatch names this
/// direction specifically, since it is the one the happy-path test above
/// does not cover.
#[tokio::test]
async fn u05_a_fresh_change_to_auditor_records_fresh_step_up() {
    let db = fresh_db();
    let t = Utc::now();
    let (actor, session) = an_admin_session_stepped_up_at(&db, t).await;
    let target = a_user();
    repos::users::create(&db, &target)
        .await
        .expect("create target");
    let before = audit_rows(&db).await;

    let audited = change_user_role(
        &db,
        actor,
        session,
        target.id,
        crate::models::Role::Auditor,
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("role change");
    audited.into_inner();

    let row = repos::users::get(&db, target.id).await.expect("get");
    assert_eq!(row.role, crate::models::Role::Auditor);
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.role_change");
    assert_eq!(
        tail.note.as_deref(),
        Some("old_role=user new_role=auditor step_up=fresh:totp:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
}

#[tokio::test]
async fn u05_last_admin_guard_blocks_demotion_and_makes_no_change() {
    let db = fresh_db();
    let mut only_admin = a_user();
    only_admin.role = crate::models::Role::Admin;
    only_admin.is_admin = true;
    repos::users::create(&db, &only_admin)
        .await
        .expect("create admin");
    // RFC 155 D2/R2: the acting identity must itself be a real `Admin`
    // row with a factor now, which an uncounted third party
    // (`an_actor_session`) can no longer be -- the only admin this test
    // may act as without inflating the count it asserts is `only_admin`
    // itself, attempting to demote itself. The guard is the same
    // "the system must always have an admin" invariant either way.
    let t = Utc::now();
    let session = a_session_for_stepped_up_at(&db, only_admin.id, t).await;
    give_second_factor(&db, only_admin.id, session, t).await;
    let before_audit = latest_audit_action(&db).await;

    let result = change_user_role(
        &db,
        only_admin.id,
        session,
        only_admin.id,
        crate::models::Role::User,
        t,
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "demoting the last admin must be rejected"
    );

    let row = repos::users::get(&db, only_admin.id).await.expect("get");
    assert_eq!(
        row.role,
        crate::models::Role::Admin,
        "the guard fired before the mutation, not after"
    );
    assert_eq!(
        latest_audit_action(&db).await,
        before_audit,
        "a rejected guard must not emit an audit row"
    );
}

#[tokio::test]
async fn u05_promoting_a_user_is_never_blocked_by_the_last_admin_guard() {
    let db = fresh_db();
    let (actor, session) = an_admin_session(&db).await;
    let mut only_admin = a_user();
    only_admin.role = crate::models::Role::Admin;
    only_admin.is_admin = true;
    let candidate = a_user();
    repos::users::create(&db, &only_admin)
        .await
        .expect("create admin");
    repos::users::create(&db, &candidate)
        .await
        .expect("create candidate");

    // Promotion never reduces the admin count, so the guard (which
    // only fires when `old_role.is_admin() && !new_role.is_admin()`)
    // must not apply here even though only one admin exists.
    change_user_role(
        &db,
        actor,
        session,
        candidate.id,
        crate::models::Role::Admin,
        Utc::now(),
    )
    .await
    .expect("promotion must not be blocked");

    let row = repos::users::get(&db, candidate.id).await.expect("get");
    assert_eq!(row.role, crate::models::Role::Admin);
}

/// The property `u05_last_admin_guard_blocks_demotion_and_makes_no_
/// change` does not cover: that test demotes the *only* admin, which
/// the HTTP handler's pre-transaction `another_admin_can_sign_in`
/// check already catches on its own — it never exercises the guard's
/// actual reason for existing inside the transaction, the race between
/// two concurrent demotions that both observe "another admin can
/// still sign in" before either commits. Reviewer finding, 2026-09-08
/// (`.git-exclude/reviewed/094-wave-a-user-admin-u01-u05-2026-09-08.md`
/// §2): mutating away the guard's `if` block still failed the
/// single-admin test, so that test could not distinguish "the guard
/// works" from "the guard is needed." Measured directly (temporary
/// probe, since reverted) before writing this: two admins, two
/// concurrent demotions, `successes=1 admins_remaining=1` — the race
/// really is closed by
/// `another_admin_can_sign_in_within_tx`/`get_role_within_tx` reading
/// from the same transaction that performs the demotion.
/// Same shape as `concurrent_class_a_commands_maintain_one_unbroken_
/// chain` above: real `tokio::spawn` concurrency through the real
/// `class_a` path, not an argument about mutex serialization.
#[tokio::test]
async fn u05_concurrent_demotions_of_the_last_two_admins_leave_exactly_one() {
    let db = fresh_db();
    let mut admin_a = a_user();
    admin_a.role = crate::models::Role::Admin;
    admin_a.is_admin = true;
    let mut admin_b = a_user();
    admin_b.role = crate::models::Role::Admin;
    admin_b.is_admin = true;
    repos::users::create(&db, &admin_a).await.expect("create a");
    repos::users::create(&db, &admin_b).await.expect("create b");
    // RFC 155 D2/R2: the acting identity must itself be a real `Admin`
    // row with a factor now, which an uncounted third party
    // (`an_actor_session`) can no longer be -- and a third, separate
    // admin would change the guard's own arithmetic (three admins, not
    // two, so demoting either target would never reach the "last one"
    // threshold at all). Acting as `admin_a` keeps exactly the original
    // two admins in play, at a new cost: if `admin_a`'s own demotion
    // wins the race, the loser's transaction then finds its actor (also
    // `admin_a`) no longer `Admin`, and is refused by `class_a_body`'s
    // role check (`ConsoleRoleRequired`, not `ConsoleFactorRequired` --
    // the architect's interim review, 2026-12-16, H1: the two conditions
    // are distinct variants now) instead of U05's own guard -- an
    // equally real refusal, just a different reason depending on which
    // side of the race it lands.
    let t = Utc::now();
    let session = a_session_for_stepped_up_at(&db, admin_a.id, t).await;
    give_second_factor(&db, admin_a.id, session, t).await;
    let actor = admin_a.id;

    let handles: Vec<_> = [admin_a.id, admin_b.id]
        .into_iter()
        .map(|target| {
            let db = db.clone();
            tokio::spawn(async move {
                change_user_role(&db, actor, session, target, crate::models::Role::User, t).await
            })
        })
        .collect();

    let mut successes = 0;
    let mut refusals = 0;
    for handle in handles {
        match handle.await.expect("task join") {
            Ok(audited) => {
                audited.into_inner();
                successes += 1;
            }
            Err(StoreError::Conflict | StoreError::ConsoleRoleRequired) => refusals += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    assert_eq!(
        successes, 1,
        "exactly one demotion must win the race, not zero and not both"
    );
    assert_eq!(
        refusals, 1,
        "the loser must be refused -- by U05's own guard, or by RFC 155's \
         role check (its actor no longer `Admin`, if its own demotion is \
         what won) -- not a silent success"
    );
    let admin_count: i64 = db
        .with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0",
                [],
                |row| row.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("count");
    assert_eq!(
        admin_count, 1,
        "the last admin must never be reachable via a race the pre-check missed"
    );
}

/// RFC 155 D2/R2, the architect's interim review (2026-12-16, H1):
/// `class_a_body`'s console check is two distinct conditions, not one --
/// an actor with no factor at all (`u37_web_needs_a_fresh_step_up`,
/// `recovery.rs`, asserts `ConsoleFactorRequired`) is a different refusal
/// from an actor who still holds one but whose role has moved off
/// `Admin` since the door let it through (demoted mid-flight, or racing
/// another demotion -- see `u05_concurrent_demotions_of_the_last_two_
/// admins_leave_exactly_one`, above). This test is that second condition
/// in isolation, on a command with no U05-shaped guard of its own, so
/// nothing but `class_a_body` itself can be answering. If the two
/// variants were ever collapsed back into one, this assertion is the one
/// that would fail -- `u37`'s factor-less case already covers the other
/// side, so the pair together proves the split, not just one direction
/// of it.
#[tokio::test]
async fn console_check_role_no_longer_admin_is_console_role_required_not_console_factor_required() {
    let db = fresh_db();
    let (actor, _session) = an_admin_session(&db).await;
    let mut target = a_user();
    target.display_name = Some("Ann".into());
    repos::users::create(&db, &target)
        .await
        .expect("create target");
    db.with_conn(move |c| repos::users::set_role_within_tx(c, actor, crate::models::Role::User))
        .await
        .expect("demote the actor directly, bypassing change_user_role");
    let before = audit_rows(&db).await;

    let result = change_user_display_name(&db, actor, target.id, Some("Annie".into())).await;
    match &result {
        Err(StoreError::ConsoleRoleRequired) => {}
        Err(e) => panic!(
            "a factor-holding actor whose role is no longer Admin must be refused \
             with ConsoleRoleRequired, not {e}"
        ),
        Ok(_) => panic!("expected ConsoleRoleRequired, got Ok"),
    }

    let row = repos::users::get(&db, target.id).await.expect("get");
    assert_eq!(row.display_name, Some("Ann".into()), "nothing was written");
    assert_eq!(audit_rows(&db).await, before, "no audit row either");
}

#[tokio::test]
async fn u05_injected_failure_before_append_rolls_back_the_role_change() {
    let db = fresh_db();
    let (actor, session) = an_admin_session(&db).await;
    let mut admin_a = a_user();
    admin_a.role = crate::models::Role::Admin;
    admin_a.is_admin = true;
    let mut admin_b = a_user();
    admin_b.role = crate::models::Role::Admin;
    admin_b.is_admin = true;
    repos::users::create(&db, &admin_a).await.expect("create a");
    repos::users::create(&db, &admin_b).await.expect("create b");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = change_user_role(
        &db,
        actor,
        session,
        admin_a.id,
        crate::models::Role::User,
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, admin_a.id).await.expect("get");
    assert_eq!(
        row.role,
        crate::models::Role::Admin,
        "the role change rolled back"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // demote -- without this, the assertions above would pass just as
    // well if the mutation never ran at all.
    change_user_role(
        &db,
        actor,
        session,
        admin_a.id,
        crate::models::Role::User,
        Utc::now(),
    )
    .await
    .expect("the control succeeds");
    let row = repos::users::get(&db, admin_a.id).await.expect("get");
    assert_eq!(row.role, crate::models::Role::User);
    record_rollback_coverage("U05");
}

// ── U38 — admin display-name change (RFC 150 §1, §1a) ──────────────────

#[tokio::test]
async fn u38_display_name_change_updates_name_and_records_old_and_new() {
    let db = fresh_db();
    let mut user = a_user();
    user.display_name = Some("Ann".into());
    repos::users::create(&db, &user).await.expect("create");
    let before = audit_rows(&db).await;

    let audited = change_user_display_name(&db, an_admin(&db).await, user.id, Some("Annie".into()))
        .await
        .expect("display name change");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.display_name, Some("Annie".into()));

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.display_name_change");
    assert_eq!(
        tail.note.as_deref(),
        Some("old_display_name=Ann new_display_name=Annie")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U38");
}

/// RFC 150 §1a: the command itself refuses a directory (LDAP) target,
/// not only the handler that normally never offers the field for one
/// (`crate::models::UserSource::Ldap` is refreshed from the directory on
/// every sign-in; an administrator's edit here would be silently
/// overwritten at the user's next sign-in).
#[tokio::test]
async fn u38_refuses_a_directory_user_inside_the_command() {
    let db = fresh_db();
    let user_id = super::recovery::seed_user(&db, |u| {
        u.source = crate::models::UserSource::Ldap;
        u.display_name = Some("Directory Ann".into());
    })
    .await;
    let before = audit_rows(&db).await;

    let result =
        change_user_display_name(&db, an_admin(&db).await, user_id, Some("Hijacked".into())).await;
    assert!(result.is_err(), "a directory user's name must be refused");

    let row = repos::users::get(&db, user_id).await.expect("get");
    assert_eq!(
        row.display_name,
        Some("Directory Ann".into()),
        "nothing was written"
    );
    assert_eq!(audit_rows(&db).await, before, "no audit row either");
}

#[tokio::test]
async fn u38_injected_failure_before_append_rolls_back_the_display_name_change() {
    let db = fresh_db();
    let mut user = a_user();
    user.display_name = Some("Ann".into());
    repos::users::create(&db, &user).await.expect("create");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result =
        change_user_display_name(&db, an_admin(&db).await, user.id, Some("Annie".into())).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(
        row.display_name,
        Some("Ann".into()),
        "the display-name change rolled back"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // change the name.
    change_user_display_name(&db, an_admin(&db).await, user.id, Some("Annie".into()))
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.display_name, Some("Annie".into()));
    record_rollback_coverage("U38");
}

// ── U39 — admin language change (RFC 150 §1) ────────────────────────────

#[tokio::test]
async fn u39_language_change_updates_language_and_records_old_and_new() {
    let db = fresh_db();
    let mut user = a_user();
    user.preferred_lang = Some("en".into());
    repos::users::create(&db, &user).await.expect("create");
    let before = audit_rows(&db).await;

    let audited = change_user_language(&db, an_admin(&db).await, user.id, Some("ja".into()))
        .await
        .expect("language change");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.preferred_lang, Some("ja".into()));

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.language_change");
    assert_eq!(
        tail.note.as_deref(),
        Some("old_language=en new_language=ja")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U39");
}

/// RFC 150 §1: setting the language to *none* clears the stored
/// preference -- it must read back as `NULL`/`None`, not an empty
/// string (which `preferred_lang.is_some()` reads would then
/// misreport as "a preference is set").
#[tokio::test]
async fn u39_setting_language_to_none_clears_it() {
    let db = fresh_db();
    let mut user = a_user();
    user.preferred_lang = Some("ja".into());
    repos::users::create(&db, &user).await.expect("create");

    change_user_language(&db, an_admin(&db).await, user.id, None)
        .await
        .expect("language change")
        .into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.preferred_lang, None, "cleared, not an empty string");
}

#[tokio::test]
async fn u39_injected_failure_before_append_rolls_back_the_language_change() {
    let db = fresh_db();
    let mut user = a_user();
    user.preferred_lang = Some("en".into());
    repos::users::create(&db, &user).await.expect("create");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = change_user_language(&db, an_admin(&db).await, user.id, Some("ja".into())).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(
        row.preferred_lang,
        Some("en".into()),
        "the language change rolled back"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // change the language.
    change_user_language(&db, an_admin(&db).await, user.id, Some("ja".into()))
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.preferred_lang, Some("ja".into()));
    record_rollback_coverage("U39");
}

// ── RFC 150 R2: a retired name is reserved, not free ────────────────────

/// Test table item 2: `create_within_tx`'s own check, not only the
/// `username_state` function it calls.
/// Mutation: skip the retired check in `create_within_tx`.
#[tokio::test]
async fn create_refuses_a_retired_username() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let old_username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    change_username(
        &db,
        admin,
        session,
        user.id,
        "renamed-away".into(),
        Utc::now(),
    )
    .await
    .expect("rename")
    .into_inner();

    let mut other = a_user();
    other.username = old_username;
    let result = repos::users::create(&db, &other).await;
    assert!(
        matches!(result, Err(StoreError::UsernameReserved)),
        "a retired name must be refused at create, got {result:?}"
    );
}

// ── U40 — admin username change / rename (RFC 150 R2) ───────────────────

/// Test table item 1 (store half; the HTTP e2e suite covers sign-in and
/// session survival): one audit row carrying both names, and the old
/// name is retired rather than freed.
/// Mutation: do not retire the old name.
#[tokio::test]
async fn u40_rename_updates_username_and_retires_the_old_one_recording_old_and_new() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    let old_username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    let before = audit_rows(&db).await;

    let audited = change_username(
        &db,
        admin,
        session,
        user.id,
        "renamed".into(),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("rename");
    audited.into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.username, "renamed");

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.username_change");
    assert_eq!(
        tail.note.as_deref(),
        Some(
            format!(
                "old_username={old_username} new_username=renamed \
                 step_up=fresh:totp:7"
            )
            .as_str()
        )
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    assert!(
        matches!(
            repos::users::username_state(&db, &old_username).await,
            Ok(repos::users::UsernameState::Retired { last_holder_id, .. }) if last_holder_id == user.id
        ),
        "the old name must be retired, not free"
    );
    record_exactly_once_coverage("U40");
}

/// Mutation: let the command accept a directory user's target.
#[tokio::test]
async fn u40_refuses_a_directory_user_inside_the_command() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user_id = super::recovery::seed_user(&db, |u| {
        u.source = crate::models::UserSource::Ldap;
    })
    .await;
    let before = audit_rows(&db).await;

    let result = change_username(&db, admin, session, user_id, "hijacked".into(), Utc::now()).await;
    assert!(result.is_err(), "a directory user's rename must be refused");
    assert_eq!(audit_rows(&db).await, before, "no audit row either");
}

/// RFC 150 R2 review, D7: `username_state_within_tx` and
/// `username_state` now share one implementation
/// (`username_state_query`), so this pins that they still agree
/// across every state the type can hold.
/// Mutation: give one of the two forms its own query again, e.g. drop
/// the `is_deleted` check from `username_state`'s path alone.
#[tokio::test]
async fn username_state_within_tx_and_username_state_agree_on_every_state() {
    let db = fresh_db();

    let free_name = "r150-r2-d7-free".to_owned();

    let live = a_user();
    repos::users::create(&db, &live).await.expect("create live");

    let deleted = a_user();
    repos::users::create(&db, &deleted)
        .await
        .expect("create deleted");
    repos::users::soft_delete(&db, deleted.id)
        .await
        .expect("soft delete");

    let (admin, session) = an_admin_session(&db).await;
    let retiree = a_user();
    repos::users::create(&db, &retiree)
        .await
        .expect("create retiree");
    let retired_name = retiree.username.clone();
    change_username(
        &db,
        admin,
        session,
        retiree.id,
        "r150-r2-d7-renamed".into(),
        Utc::now(),
    )
    .await
    .expect("rename away, retiring retired_name");

    for name in [
        free_name,
        live.username.clone(),
        deleted.username.clone(),
        retired_name,
    ] {
        let via_tx = db
            .with_conn({
                let name = name.clone();
                move |conn| repos::users::username_state_within_tx(conn, &name)
            })
            .await
            .expect("within_tx");
        let via_async = repos::users::username_state(&db, &name)
            .await
            .expect("async");
        assert_eq!(via_tx, via_async, "must agree for {name:?}");
    }
}

/// RFC 150 R2 review, D1: the command's own backstop against an empty
/// name, independent of the HTTP handler's pre-check -- `""` trims to
/// itself and would otherwise be found free.
/// Mutation: drop this check.
#[tokio::test]
async fn u40_refuses_an_empty_name_inside_the_command() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create");
    let before = audit_rows(&db).await;

    let result = change_username(&db, admin, session, user.id, "".into(), Utc::now()).await;
    assert!(result.is_err(), "an empty name must be refused");
    assert_eq!(audit_rows(&db).await, before, "no audit row either");
}

/// Test table item 4: taking back one's own retired name is the one
/// exception to "the new name must be free".
/// Mutation: refuse it.
#[tokio::test]
async fn u40_takes_back_its_own_retired_name_and_removes_the_retired_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let original = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    change_username(&db, admin, session, user.id, "temporary".into(), Utc::now())
        .await
        .expect("rename away")
        .into_inner();

    change_username(&db, admin, session, user.id, original.clone(), Utc::now())
        .await
        .expect("take back own retired name")
        .into_inner();

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.username, original, "the original name is held again");
    assert!(
        matches!(
            repos::users::username_state(&db, &original).await,
            Ok(repos::users::UsernameState::HeldByLive(id)) if id == user.id
        ),
        "the taken-back name is no longer retired"
    );
    assert!(
        matches!(
            repos::users::username_state(&db, "temporary").await,
            Ok(repos::users::UsernameState::Retired { last_holder_id, .. }) if last_holder_id == user.id
        ),
        "renaming back away retires the intermediate name in turn"
    );
}

/// Test table item 5: a retired name belongs to the one user it was
/// retired from, not to any renamer.
/// Mutation: allow any retired name.
#[tokio::test]
async fn u40_refuses_another_users_retired_name() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let owner = a_user();
    let retired_name = owner.username.clone();
    repos::users::create(&db, &owner)
        .await
        .expect("create owner");
    change_username(
        &db,
        admin,
        session,
        owner.id,
        "owner-renamed".into(),
        Utc::now(),
    )
    .await
    .expect("owner renames away")
    .into_inner();

    let other = a_user();
    repos::users::create(&db, &other)
        .await
        .expect("create other");
    let result = change_username(&db, admin, session, other.id, retired_name, Utc::now()).await;
    assert!(
        result.is_err(),
        "a name retired from a different user must be refused"
    );
}

#[tokio::test]
async fn u40_injected_failure_before_append_rolls_back_the_rename() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let old_username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = change_username(&db, admin, session, user.id, "renamed".into(), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.username, old_username, "the rename rolled back");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    assert!(
        matches!(
            repos::users::username_state(&db, "renamed").await,
            Ok(repos::users::UsernameState::Free)
        ),
        "the new name must not have been reserved either"
    );

    // Control: the same call, with no failure injected, really does
    // rename.
    change_username(&db, admin, session, user.id, "renamed".into(), Utc::now())
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user.id).await.expect("get");
    assert_eq!(row.username, "renamed");
    record_rollback_coverage("U40");
}

// ── U41 — admin username release (RFC 150 R2) ───────────────────────────

/// Test table item 6: releasing a renamed-away name removes its
/// `retired_usernames` row and frees it for reuse.
#[tokio::test]
async fn u41_releases_a_renamed_away_name_removing_its_retired_row() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let user = a_user();
    let old_username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    change_username(
        &db,
        admin,
        session,
        user.id,
        "renamed-away".into(),
        Utc::now(),
    )
    .await
    .expect("rename")
    .into_inner();
    let before = audit_rows(&db).await;

    let audited = release_username(
        &db,
        admin,
        session,
        old_username.clone(),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("release");
    audited.into_inner();

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "user.username_release");
    assert_eq!(
        tail.note.as_deref(),
        Some(
            format!(
                "username={old_username} last_holder_id={} \
                 step_up=fresh:totp:7",
                user.id
            )
            .as_str()
        )
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    assert!(
        matches!(
            repos::users::username_state(&db, &old_username).await,
            Ok(repos::users::UsernameState::Free)
        ),
        "the released name must be free"
    );

    let mut other = a_user();
    other.username = old_username;
    repos::users::create(&db, &other)
        .await
        .expect("a released name must be creatable again");
    record_exactly_once_coverage("U41");
}

/// Test table item 7: releasing a deleted user's name sets that row's
/// `username` to its own `id`, and the name becomes creatable again.
#[tokio::test]
async fn u41_releases_a_deleted_users_name_setting_its_username_to_its_own_id() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let username = user.username.clone();
    let id = user.id;
    repos::users::create(&db, &user).await.expect("create");
    repos::users::soft_delete(&db, id).await.expect("delete");

    release_username(&db, admin, session, username.clone(), Utc::now())
        .await
        .expect("release")
        .into_inner();

    let row = repos::users::get(&db, id).await.expect("get");
    assert_eq!(row.username, id.to_string(), "username became its own id");

    let mut other = a_user();
    other.username = username;
    repos::users::create(&db, &other)
        .await
        .expect("a released name must be creatable again");
}

/// Mutation: allow releasing a live user's name.
#[tokio::test]
async fn u41_refuses_a_live_users_name() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");

    let result = release_username(&db, admin, session, username, Utc::now()).await;
    assert!(result.is_err(), "a live user's name must not be releasable");
}

#[tokio::test]
async fn u41_injected_failure_before_append_rolls_back_the_release() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let user = a_user();
    let old_username = user.username.clone();
    repos::users::create(&db, &user).await.expect("create");
    change_username(
        &db,
        admin,
        session,
        user.id,
        "renamed-away".into(),
        Utc::now(),
    )
    .await
    .expect("rename")
    .into_inner();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = release_username(&db, admin, session, old_username.clone(), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        matches!(
            repos::users::username_state(&db, &old_username).await,
            Ok(repos::users::UsernameState::Retired { last_holder_id, .. }) if last_holder_id == user.id
        ),
        "the release rolled back: the name is still retired"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // release.
    release_username(&db, admin, session, old_username.clone(), Utc::now())
        .await
        .expect("the control succeeds");
    assert!(matches!(
        repos::users::username_state(&db, &old_username).await,
        Ok(repos::users::UsernameState::Free)
    ));
    record_rollback_coverage("U41");
}

/// Fault: put a default back (e.g. `.unwrap_or(false)`). RFC 071 stage
/// 5 fix 2's safeguard must propagate a `users`-table read failure as
/// `Err`, never silently answer `false` (which, at its one caller in
/// `role_change_authorized`, would show the "you are the only
/// administrator who can sign in" sentence for a reason that was
/// actually a database failure).
#[tokio::test]
async fn another_admin_can_sign_in_propagates_a_users_read_failure() {
    let db = fresh_db();
    let admin = an_admin(&db).await;

    db.with_conn(|c| Ok(c.execute_batch("ALTER TABLE users RENAME TO users_gone")?))
        .await
        .expect("break users table");

    let err = repos::users::another_admin_can_sign_in(&db, admin)
        .await
        .expect_err("an unreadable users table must surface as Err, not a default");
    assert!(matches!(err, StoreError::Db(_)), "{err:?}");
}

/// Fault: remove `u.is_disabled = 0` from `require_live_session_
/// within_tx`. Isolates that clause from `revoked_at` -- the normal
/// disable path (`disable_user`) always revokes the target's sessions
/// in the same transaction, so a race between two commands that both
/// disable each other is closed by `revoked_at` alone regardless of
/// this clause (confirmed directly: not a property this test
/// exercises). `is_disabled` earns its own place for a session that
/// stays live (not revoked) while its owner is disabled by some other
/// path -- the test-support `set_disabled` is exactly that shape, the
/// same one `sui-id-core`'s federated-MFA tests and this crate's own
/// federation tests already use.
#[tokio::test]
async fn require_live_session_within_tx_refuses_a_disabled_actor_even_with_a_live_session() {
    let db = fresh_db();
    let mut admin = a_user();
    admin.role = crate::models::Role::Admin;
    admin.is_admin = true;
    repos::users::create(&db, &admin)
        .await
        .expect("create admin");
    let t = Utc::now();
    let session = a_session_for_stepped_up_at(&db, admin.id, t).await;
    give_second_factor(&db, admin.id, session, t).await;

    repos::users::set_disabled(&db, admin.id, true)
        .await
        .expect("disable, without touching the session");

    let err = db
        .with_conn(move |c| {
            repos::sessions::require_live_session_within_tx(c, session, admin.id, t)
        })
        .await
        .expect_err("a disabled actor's still-live session must not count as live");
    assert!(matches!(err, StoreError::NotFound), "{err:?}");
}
