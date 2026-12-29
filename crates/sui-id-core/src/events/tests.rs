use super::*;
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

/// RFC 104 fix round 2, item 3: `emit`'s own real path, not
/// `recorded_outcome_value_by_name` called directly. A variant that
/// claims `Denied` for an `AlwaysDone` name (`TestAlwaysDoneClaimingDenied`
/// exists solely for this) must still produce a row recording the
/// declaration's own value (`ok`), through the real unmutated `emit`.
#[tokio::test]
async fn emit_records_the_declared_value_not_the_variants_claimed_one() {
    let db = fresh_db();
    let clock = crate::time::system_clock();
    let user_id = UserId::new();
    emit(
        &db,
        &clock,
        &Context::anonymous(),
        SecurityEvent::TestAlwaysDoneClaimingDenied { user_id },
    )
    .await;

    let rows = sui_id_store::repos::audit::recent(&db, 10)
        .await
        .expect("recent");
    let row = rows
        .iter()
        .find(|r| r.action == "auth.password.reset_completed")
        .expect("a row");
    assert_eq!(row.result, "ok");
}

/// Review fix round 1, E6: every `EmailVerificationRefusalReason`
/// has exactly one note -- there is no state, as the old
/// `Option<token_id>` / `Option<String>` pair admitted, for which
/// `SecurityEvent::note` has nothing (or two things) to say. No
/// mutation is attached: the type itself removes the impossible
/// states, so there is nothing a one-line edit could still reach.
#[test]
fn email_verification_refused_note_is_exact_per_reason() {
    let user_id = UserId::new();
    let cases = [
        (
            EmailVerificationRefusalReason::Directory,
            "reason=directory",
        ),
        (
            EmailVerificationRefusalReason::NoAddress,
            "reason=no_address",
        ),
        (
            EmailVerificationRefusalReason::AlreadyVerified,
            "reason=already_verified",
        ),
        (
            EmailVerificationRefusalReason::SmtpOff,
            "reason=smtp_unconfigured",
        ),
        (
            EmailVerificationRefusalReason::Outstanding(3),
            "outstanding=3",
        ),
    ];
    for (reason, expected) in cases {
        let ev = SecurityEvent::EmailVerificationRefused { user_id, reason };
        assert_eq!(ev.note().as_deref(), Some(expected));
        // RFC 104 D4: a refusal is `Denied`, not the retired `Failure`.
        assert!(matches!(ev.outcome(), Outcome::Denied));
    }
}

#[test]
fn email_verification_issued_note_names_the_token() {
    let user_id = UserId::new();
    let token_id = EmailVerificationTokenId::new();
    let ev = SecurityEvent::EmailVerificationIssued { user_id, token_id };
    assert_eq!(ev.note(), Some(format!("token_id={token_id}")));
    assert!(matches!(ev.outcome(), Outcome::Ok));
}

/// RFC 097 stage 2, `database-writer` A6: `emit`'s own `audit::append` call
/// (`events.rs`, the `if let Err(e) = audit::append(...)` arm) is the one
/// Class-B call site RFC 094's A6 covers that had no fault-injected test —
/// `emit_must_attempt` (`repos::audit::tests`) and the Class-A runner's
/// rollback already do. Same real-DB-level fault as
/// `repos::audit::tests::break_audit_log`: a trigger that rejects every
/// insert, so there is nothing `emit` could special-case to tell a genuine
/// failure from an injected one. `emit` returns `()`, so the only
/// observable claim is that it returns at all rather than panicking or
/// propagating — exactly A6's fail-safe guarantee for this fire-and-forget
/// site.
async fn break_audit_log(db: &Database) {
    db.with_conn(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER events_tests_reject_audit BEFORE INSERT ON audit_log \
             BEGIN SELECT RAISE(ABORT, 'events test: audit_log insert rejected'); END;",
        )?;
        Ok(())
    })
    .await
    .expect("install trigger");
}

#[tokio::test]
async fn emit_does_not_block_the_caller_when_the_append_itself_fails() {
    let db = fresh_db();
    break_audit_log(&db).await;
    let clock = crate::time::system_clock();
    let user_id = UserId::new();

    // Must return normally even though the audit-log insert this triggers
    // is rejected by the trigger above. The fault that turns this red:
    // change the `if let Err(e) = audit::append(...).await { tracing::warn!(...) }`
    // arm in `events::emit` to `audit::append(...).await.expect(...)` — the
    // same shape as the bug A6 exists to forbid, just unguarded.
    emit(
        &db,
        &clock,
        &Context::anonymous(),
        SecurityEvent::TestAlwaysDoneClaimingDenied { user_id },
    )
    .await;

    // The broken append must not have left a row either: nothing to find.
    let rows = sui_id_store::repos::audit::recent(&db, 10)
        .await
        .expect("recent");
    assert!(rows.is_empty());
}
