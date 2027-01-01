use super::*;
use crate::models::{
    EmailChangeRequestRow, EmailVerificationTokenRow, PasswordResetTokenRow, ResetTokenOrigin,
    Role, UserSource,
};
use crate::repos::{email_change_requests, email_verification_tokens, password_reset_tokens};
use sha2::{Digest, Sha256};
use sui_id_shared::ids::PasswordResetTokenId;
use sui_id_shared::ids::{EmailChangeRequestId, EmailVerificationTokenId};

// ── U11/U44/U45 — email change (RFC 101 series 2, R4/R5) ────────────────

async fn seed_user(db: &Database, email: Option<&str>) -> UserId {
    let mut user = a_user();
    user.source = UserSource::Local;
    user.role = Role::User;
    user.email = email.map(String::from);
    user.email_normalized = email.map(sui_id_shared::normalize_email);
    let id = user.id;
    repos::users::create(db, &user).await.expect("create user");
    id
}

/// `0.99.0` stage 1 (B4): a step-up-fresh session for an already-seeded
/// `user_id`, for `request_email_change`'s own in-transaction re-check.
async fn seed_stepped_up_session(db: &Database, user_id: UserId) -> sui_id_shared::ids::SessionId {
    seed_stepped_up_session_at(db, user_id, Utc::now()).await
}

/// Same as [`seed_stepped_up_session`], but the proof's instant is the
/// caller's to choose -- see `an_admin_session_stepped_up_at`.
async fn seed_stepped_up_session_at(
    db: &Database,
    user_id: UserId,
    at: chrono::DateTime<Utc>,
) -> sui_id_shared::ids::SessionId {
    let session = seed_active_session(db, user_id).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'password' \
             WHERE id = ?2",
            crate::sql::params![at, session.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("mark session fresh");
    session
}

fn a_change_row(
    user_id: UserId,
    new_address: &str,
    now: chrono::DateTime<Utc>,
) -> EmailChangeRequestRow {
    EmailChangeRequestRow {
        id: EmailChangeRequestId::new(),
        user_id,
        new_address: new_address.into(),
        new_address_normalized: sui_id_shared::normalize_email(new_address),
        previous_address: None,
        token_hash: Sha256::digest(uuid::Uuid::new_v4().as_bytes()).to_vec(),
        initiated_by: None,
        issued_at: now,
        expires_at: now + TimeDelta::hours(24),
        consumed_at: None,
        cancelled_at: None,
        requester_ip: None,
    }
}

#[tokio::test]
async fn u11_records_a_new_request_and_cancels_none_when_there_is_no_earlier_one() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let row = a_change_row(user_id, "new@test.invalid", now);
    let before = audit_rows(&db).await;
    let session = seed_stepped_up_session(&db, user_id).await;

    let audited =
        crate::commands::request_email_change(&db, user_id, session, None, row.clone(), Utc::now())
            .await
            .expect("request");
    assert_eq!(
        audited.into_inner(),
        crate::commands::RequestEmailChangeOutcome::Created(row.id),
        "the address was free"
    );

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live")
        .expect("a live request exists");
    assert_eq!(live.id, row.id);
    assert_eq!(live.new_address_normalized, row.new_address_normalized);

    let tail = latest_audit_action(&db).await;
    assert_eq!(tail.as_deref(), Some("auth.email.change_requested"));
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U11");
}

#[tokio::test]
async fn u11_a_second_request_cancels_the_first() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let session = seed_stepped_up_session(&db, user_id).await;
    let first = a_change_row(user_id, "first@test.invalid", now);
    crate::commands::request_email_change(&db, user_id, session, None, first.clone(), Utc::now())
        .await
        .expect("first request");

    let second = a_change_row(user_id, "second@test.invalid", now);
    crate::commands::request_email_change(&db, user_id, session, None, second.clone(), Utc::now())
        .await
        .expect("second request");

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live")
        .expect("a live request exists");
    assert_eq!(live.id, second.id, "only the second request is live");

    // Mutation: skip the cancel-live-request-for-user step inside U11.
    // Without it, both rows would be live, and the first's own token
    // would still confirm the first (stale) address.
    let first_reloaded = email_change_requests::find_by_hash(&db, &first.token_hash)
        .await
        .expect("find by hash")
        .expect("row still exists");
    assert!(
        first_reloaded.cancelled_at.is_some(),
        "the first request was cancelled, not merely superseded"
    );
}

/// Fix round F1: an in-use request now takes exactly the free path's
/// shape at the store layer -- a row is still inserted, born already
/// cancelled, so it counts against the daily cap and gives the caller
/// a `request_id`, but can never be confirmed and leaves no live row.
/// `U11`'s own `outcome=address_in_use` note is unchanged, for
/// administrators reading the audit log directly; it is the HTTP-level
/// response and event list (the requester's own view) that must not
/// differ, covered by `r101_series2::in_use_address_is_indistinguishable_
/// from_a_free_one`. Mutation: skip the insert in the in-use branch.
#[tokio::test]
async fn u11_an_address_already_in_use_inserts_a_row_born_cancelled() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let _other = seed_user(&db, Some("taken@test.invalid")).await;
    let now = Utc::now();
    let row = a_change_row(user_id, "taken@test.invalid", now);
    let before = audit_rows(&db).await;
    let session = seed_stepped_up_session_at(&db, user_id, now).await;

    let audited = crate::commands::request_email_change(
        &db,
        user_id,
        session,
        None,
        row.clone(),
        now + TimeDelta::seconds(7),
    )
    .await
    .expect("request");
    assert_eq!(
        audited.into_inner(),
        crate::commands::RequestEmailChangeOutcome::AddressInUse
    );

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_none(), "the row is born cancelled, never live");

    let reloaded = email_change_requests::find_by_hash(&db, &row.token_hash)
        .await
        .expect("find by hash")
        .expect("a row was written");
    assert_eq!(
        reloaded.cancelled_at,
        Some(reloaded.issued_at),
        "born cancelled, not cancelled later"
    );
    assert!(reloaded.consumed_at.is_none());

    let since = now - chrono::Duration::hours(24);
    let recent = email_change_requests::count_started_since(&db, user_id, since)
        .await
        .expect("count");
    assert_eq!(recent, 1, "an in-use attempt counts against the daily cap");

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.email.change_requested");
    assert_eq!(
        tail.note.as_deref(),
        Some("outcome=address_in_use step_up=fresh:password:7")
    );
    assert_eq!(
        audit_rows(&db).await,
        before + 1,
        "exactly one event, same shape as a free request"
    );
}

/// `0.99.0` stage 1 (B4): U11's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn u11_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let row = a_change_row(user_id, "new@test.invalid", now);
    let session = seed_stepped_up_session(&db, user_id).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            crate::sql::params![
                Utc::now() - TimeDelta::seconds(crate::commands::STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before = audit_rows(&db).await;

    let result =
        crate::commands::request_email_change(&db, user_id, session, None, row.clone(), Utc::now())
            .await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_none(), "no request must have been created");
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

/// Fix round F2: the directory refusal is `U11`'s own authority now,
/// not only the caller's early check. Mutation: drop the
/// `source_within_tx` check from `request_email_change`.
#[tokio::test]
async fn u11_refuses_a_directory_target_inside_its_own_transaction() {
    let db = fresh_db();
    let mut ldap_user = a_user();
    ldap_user.source = UserSource::Ldap;
    ldap_user.email = Some("ldap@test.invalid".into());
    ldap_user.email_normalized = Some(sui_id_shared::normalize_email("ldap@test.invalid"));
    let user_id = ldap_user.id;
    repos::users::create(&db, &ldap_user)
        .await
        .expect("create ldap user");
    // `create` leaves `source` to the column default; write the
    // requested one, same as `recovery.rs`'s own `seed_user` helper.
    db.with_conn(move |c| {
        c.execute(
            "UPDATE users SET source = 'ldap' WHERE id = ?1",
            crate::sql::params![user_id.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("set source");
    let now = Utc::now();
    let row = a_change_row(user_id, "new@test.invalid", now);
    let session = seed_stepped_up_session(&db, user_id).await;

    let audited =
        crate::commands::request_email_change(&db, user_id, session, None, row, Utc::now())
            .await
            .expect("request");
    assert_eq!(
        audited.into_inner(),
        crate::commands::RequestEmailChangeOutcome::RefusedDirectory
    );
    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_none(), "no row was written");

    // Fix round G2: a directory refusal is not an enumeration
    // question (unlike `address_in_use`); the audit row must say it
    // was refused, not record it as an ordinary successful request.
    // RFC 104 D4: `"denied"`, not the retired `"failure"` -- sui-id
    // refused the request, it tried nothing that could fail.
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.result, "denied");
}

/// Fix round F2: an administrator naming their own account is refused
/// inside `U11`'s own transaction -- the real gap the review found
/// ("an administrator can start an administrator-initiated change on
/// their own account by posting the form directly"). Mutation: drop
/// the `admin_id == Some(target_user_id)` check from
/// `request_email_change`.
#[tokio::test]
async fn u11_refuses_an_administrator_naming_their_own_account() {
    let db = fresh_db();
    let admin_id = seed_user(&db, Some("admin@test.invalid")).await;
    let now = Utc::now();
    let row = a_change_row(admin_id, "new@test.invalid", now);
    let session = seed_stepped_up_session(&db, admin_id).await;

    let audited = crate::commands::request_email_change(
        &db,
        admin_id,
        session,
        Some(admin_id),
        row,
        Utc::now(),
    )
    .await
    .expect("request");
    assert_eq!(
        audited.into_inner(),
        crate::commands::RequestEmailChangeOutcome::RefusedOwnAccount
    );
    let live = email_change_requests::find_live_for_user(&db, admin_id, now)
        .await
        .expect("find live");
    assert!(live.is_none(), "no row was written");

    // Fix round G2: same as the directory refusal -- not an
    // enumeration question, so the audit row must say it was refused.
    // RFC 104 D4: `"denied"`, not the retired `"failure"`.
    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.result, "denied");
}

/// Fix round G2: `address_in_use` is the one outcome that must stay
/// `ok` -- that is F1's whole point, the requester cannot tell this
/// apart from a real request from the outside, and the audit result
/// is part of that outside-visible surface for an administrator too
/// (unlike the `outcome` note, which legitimately differs). Mutation:
/// make `AddressInUse` record `AuditResult::Failure` like the other
/// two refusals.
#[tokio::test]
async fn u11_address_in_use_and_a_real_request_both_record_ok() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let _other = seed_user(&db, Some("taken@test.invalid")).await;
    let now = Utc::now();

    let session = seed_stepped_up_session(&db, user_id).await;
    let free_row = a_change_row(user_id, "new@test.invalid", now);
    crate::commands::request_email_change(&db, user_id, session, None, free_row, Utc::now())
        .await
        .expect("free request");
    let free_tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(free_tail.result, "ok");

    let in_use_row = a_change_row(user_id, "taken@test.invalid", now);
    crate::commands::request_email_change(&db, user_id, session, None, in_use_row, Utc::now())
        .await
        .expect("in-use request");
    let in_use_tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(in_use_tail.result, "ok");
}

#[tokio::test]
async fn u11_injected_failure_before_append_rolls_back_the_request() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let row = a_change_row(user_id, "new@test.invalid", now);
    let before_audit = latest_audit_action(&db).await;
    let session = seed_stepped_up_session(&db, user_id).await;

    db.fault_injector().fail_before_next_append();
    let result =
        crate::commands::request_email_change(&db, user_id, session, None, row.clone(), Utc::now())
            .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_none(), "the insert rolled back");
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control.
    crate::commands::request_email_change(&db, user_id, session, None, row, Utc::now())
        .await
        .expect("the control succeeds");
    record_rollback_coverage("U11");
}

async fn insert_live_request(
    db: &Database,
    user_id: UserId,
    new_address: &str,
) -> EmailChangeRequestRow {
    let now = Utc::now();
    let row = a_change_row(user_id, new_address, now);
    email_change_requests::insert(db, &row)
        .await
        .expect("insert");
    row
}

#[tokio::test]
async fn u44_confirms_and_revokes_outstanding_reset_and_verification_tokens() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let row = insert_live_request(&db, user_id, "new@test.invalid").await;
    let now = Utc::now();

    password_reset_tokens::insert(
        &db,
        &PasswordResetTokenRow {
            id: PasswordResetTokenId::new(),
            user_id,
            token_hash: Sha256::digest(uuid::Uuid::new_v4().as_bytes()).to_vec(),
            issued_at: now,
            expires_at: now + TimeDelta::minutes(30),
            consumed_at: None,
            requester_ip: None,
            issued_via: ResetTokenOrigin::Email,
            issued_by: None,
            revoked_at: None,
        },
    )
    .await
    .expect("insert reset token");
    email_verification_tokens::insert(
        &db,
        &EmailVerificationTokenRow {
            id: EmailVerificationTokenId::new(),
            user_id,
            token_hash: Sha256::digest(uuid::Uuid::new_v4().as_bytes()).to_vec(),
            address_normalized: "alice@test.invalid".into(),
            issued_at: now,
            expires_at: now + TimeDelta::hours(24),
            consumed_at: None,
            revoked_at: None,
            requester_ip: None,
        },
    )
    .await
    .expect("insert verification token");

    let before = audit_rows(&db).await;
    crate::commands::confirm_email_change(&db, user_id, row.id, now)
        .await
        .expect("confirm");

    let user = repos::users::get(&db, user_id).await.expect("get");
    assert_eq!(
        user.email_normalized.as_deref(),
        Some(row.new_address_normalized.as_str())
    );
    assert!(
        user.email_is_verified(),
        "confirming is itself the proof (D1)"
    );

    let reset_active = password_reset_tokens::count_active_for_user(&db, user_id, now)
        .await
        .expect("count reset");
    assert_eq!(reset_active, 0, "D7: outstanding reset links are revoked");
    let verify_active = email_verification_tokens::count_active_for_user(&db, user_id, now)
        .await
        .expect("count verification");
    assert_eq!(
        verify_active, 0,
        "R3's own outstanding-link cap is not inherited"
    );

    let tail = latest_audit_action(&db).await;
    assert_eq!(tail.as_deref(), Some("auth.email.changed"));
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U44");
}

#[tokio::test]
async fn u44_refuses_another_accounts_request_without_consuming_it() {
    let db = fresh_db();
    let owner = seed_user(&db, Some("owner@test.invalid")).await;
    let other = seed_user(&db, Some("other@test.invalid")).await;
    let row = insert_live_request(&db, owner, "new@test.invalid").await;
    let now = Utc::now();

    let result = crate::commands::confirm_email_change(&db, other, row.id, now).await;
    assert!(matches!(
        result,
        Err(crate::commands::ConfirmEmailChangeError::InvalidOrExpired)
    ));

    let still_live = email_change_requests::find_live_for_user(&db, owner, now)
        .await
        .expect("find live")
        .expect("still live for its real owner");
    assert_eq!(still_live.id, row.id);
}

#[tokio::test]
async fn u44_refuses_and_cancels_when_the_address_was_taken_since_the_request() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let row = insert_live_request(&db, user_id, "taken@test.invalid").await;
    let _taker = seed_user(&db, Some("taken@test.invalid")).await;
    let now = Utc::now();

    let result = crate::commands::confirm_email_change(&db, user_id, row.id, now).await;
    assert!(matches!(
        result,
        Err(crate::commands::ConfirmEmailChangeError::AddressTaken)
    ));

    let user = repos::users::get(&db, user_id).await.expect("get");
    assert_ne!(
        user.email_normalized.as_deref(),
        Some(row.new_address_normalized.as_str()),
        "the live address never changed"
    );
    let reloaded = email_change_requests::find_by_hash(&db, &row.token_hash)
        .await
        .expect("find by hash")
        .expect("row still exists");
    assert!(
        reloaded.cancelled_at.is_some(),
        "the now-unusable request was cancelled"
    );
}

#[tokio::test]
async fn u44_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let row = insert_live_request(&db, user_id, "new@test.invalid").await;
    let now = Utc::now();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::confirm_email_change(&db, user_id, row.id, now).await;
    assert!(result.is_err());

    let user = repos::users::get(&db, user_id).await.expect("get");
    assert_ne!(
        user.email_normalized.as_deref(),
        Some(row.new_address_normalized.as_str())
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    let still_live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(still_live.is_some(), "the consume rolled back too");

    crate::commands::confirm_email_change(&db, user_id, row.id, now)
        .await
        .expect("the control succeeds");
    record_rollback_coverage("U44");
}

#[tokio::test]
async fn u45_cancels_the_live_request_and_records_one_event() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let row = insert_live_request(&db, user_id, "new@test.invalid").await;
    let now = Utc::now();
    let before = audit_rows(&db).await;

    let audited = crate::commands::cancel_email_change(&db, user_id, None, user_id, now)
        .await
        .expect("cancel")
        .expect("something was cancelled");
    audited.into_inner();

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_none());
    let reloaded = email_change_requests::find_by_hash(&db, &row.token_hash)
        .await
        .expect("find by hash")
        .expect("row still exists");
    assert!(reloaded.cancelled_at.is_some());

    let tail = latest_audit_action(&db).await;
    assert_eq!(tail.as_deref(), Some("auth.email.change_cancelled"));
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U45");
}

#[tokio::test]
async fn u45_cancelling_nothing_is_not_an_error() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let before = audit_rows(&db).await;

    let result = crate::commands::cancel_email_change(&db, user_id, None, user_id, now)
        .await
        .expect("cancel is not an error");
    assert!(result.is_none(), "nothing was live");
    assert_eq!(audit_rows(&db).await, before, "nothing was written");
}

#[tokio::test]
async fn u45_admin_cancellation_records_the_admin_event_variant() {
    let db = fresh_db();
    let (admin_id, _session) = an_admin_session(&db).await;
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    insert_live_request(&db, user_id, "new@test.invalid").await;
    let now = Utc::now();

    crate::commands::cancel_email_change(&db, admin_id, Some(admin_id), user_id, now)
        .await
        .expect("cancel")
        .expect("something was cancelled");

    let tail = latest_audit_action(&db).await;
    assert_eq!(tail.as_deref(), Some("user.email_change_cancelled"));
}

#[tokio::test]
async fn u45_injected_failure_before_append_rolls_back_the_cancel() {
    let db = fresh_db();
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    insert_live_request(&db, user_id, "new@test.invalid").await;
    let now = Utc::now();
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::cancel_email_change(&db, user_id, None, user_id, now).await;
    assert!(result.is_err());

    let live = email_change_requests::find_live_for_user(&db, user_id, now)
        .await
        .expect("find live");
    assert!(live.is_some(), "the cancel rolled back");
    assert_eq!(latest_audit_action(&db).await, before_audit);

    crate::commands::cancel_email_change(&db, user_id, None, user_id, now)
        .await
        .expect("the control succeeds");
    record_rollback_coverage("U45");
}

/// Fix round F3: the written address, and the event's `initiated_by`,
/// come from the row `U44`'s own guarded statement reads back -- never
/// from a value the caller could read earlier and pass mismatched.
/// `confirm_email_change`'s signature no longer takes those three
/// values at all, so no mutation at a call site can reintroduce this
/// defect; this test instead pins the row's own field values and the
/// admin-initiated case's `initiated_by` note end to end.
#[tokio::test]
async fn u44_writes_the_address_and_initiated_by_from_the_consumed_row() {
    let db = fresh_db();
    let admin_id = seed_user(&db, Some("admin@test.invalid")).await;
    let user_id = seed_user(&db, Some("alice@test.invalid")).await;
    let now = Utc::now();
    let mut row = a_change_row(user_id, "new@test.invalid", now);
    row.initiated_by = Some(admin_id);
    email_change_requests::insert(&db, &row)
        .await
        .expect("insert");

    crate::commands::confirm_email_change(&db, user_id, row.id, now)
        .await
        .expect("confirm");

    let user = repos::users::get(&db, user_id).await.expect("get");
    assert_eq!(user.email.as_deref(), Some(row.new_address.as_str()));
    assert_eq!(
        user.email_normalized.as_deref(),
        Some(row.new_address_normalized.as_str())
    );

    let note = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .and_then(|r| r.note)
        .expect("a note");
    assert_eq!(
        crate::registry::note_field(&note, "initiated_by").as_deref(),
        Some(admin_id.to_string().as_str()),
    );
}
