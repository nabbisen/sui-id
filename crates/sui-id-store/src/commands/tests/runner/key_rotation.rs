use super::*;

#[tokio::test]
async fn k01_rotates_key_and_appends_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let new_id = SigningKeyId::new();
    let before = audit_rows(&db).await;
    let audited = rotate_signing_key(
        &db,
        admin,
        session,
        new_id,
        "ed25519".into(),
        b"sealed-placeholder".to_vec(),
        b"public-key-placeholder".to_vec(),
        None,
        Utc::now(),
    )
    .await
    .expect("rotate");
    audited.into_inner();

    let signer = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("signing key");
    assert_eq!(signer.id, new_id);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("signing_key.rotate")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("K01");
}

// ── Stage 2 items 2-3: injected-failure rollback proofs ──────────
//
// The acceptance bar (per the Stage 2 direction, §3): an injected
// failure must roll back *both* the mutation and the audit row,
// verified by observing state before and after -- not by asserting
// that the call returned `Err`. All three tests below do exactly
// that: capture "before" state, inject, assert `Err`, then assert
// "after" state is identical to "before" -- for both the domain
// table and the audit log.

#[tokio::test]
async fn k01_injected_failure_before_append_rolls_back_the_mutation() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_signer = repos::signing_keys::signer(&db, Utc::now()).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = rotate_signing_key(
        &db,
        admin,
        session,
        SigningKeyId::new(),
        "ed25519".into(),
        b"sealed-placeholder".to_vec(),
        b"public-key-placeholder".to_vec(),
        None,
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    // The mutation (key insert/activation) never happened: same
    // "no active key" state as before, not a half-activated new key.
    assert_eq!(
        before_signer.err().map(|e| e.to_string()),
        repos::signing_keys::signer(&db, Utc::now())
            .await
            .err()
            .map(|e| e.to_string())
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("K01");
}

#[tokio::test]
async fn k01_injected_failure_after_append_rolls_back_the_mutation_and_the_append() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_after_next_append();
    let result = rotate_signing_key(
        &db,
        admin,
        session,
        SigningKeyId::new(),
        "ed25519".into(),
        b"sealed-placeholder".to_vec(),
        b"public-key-placeholder".to_vec(),
        None,
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    // append_within_tx really ran (it's before this injection
    // point) and really inserted a row -- proving this rolls back
    // requires that the row is gone, not merely that this test
    // never looked for it.
    assert!(
        repos::signing_keys::signer(&db, Utc::now()).await.is_err(),
        "no signing key: the mutation rolled back with the audit row"
    );
    assert_eq!(
        latest_audit_action(&db).await,
        before_audit,
        "the audit row append_within_tx just wrote must not survive \
         an uncommitted transaction"
    );
}

#[tokio::test]
async fn k01_injected_commit_failure_rolls_back_the_mutation_and_the_append() {
    // Distinct from the two tests above: the closure itself returns
    // `Ok` (mutation succeeded, event built, append succeeded) --
    // this proves that a rejection at SQLite's own commit boundary,
    // which no domain code observes or controls, still prevents
    // `Audited<T>` from ever being constructed and still leaves no
    // trace in either table.
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_audit = latest_audit_action(&db).await;

    db.fail_next_commit_for_test();
    let result = rotate_signing_key(
        &db,
        admin,
        session,
        SigningKeyId::new(),
        "ed25519".into(),
        b"sealed-placeholder".to_vec(),
        b"public-key-placeholder".to_vec(),
        None,
        Utc::now(),
    )
    .await;
    assert!(
        result.is_err(),
        "a rejected commit must surface as Err, not a silently-empty Ok"
    );

    assert!(
        repos::signing_keys::signer(&db, Utc::now()).await.is_err(),
        "no signing key: a rejected commit persists nothing"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // The hook self-disarmed after firing once: a real rotation now
    // succeeds normally, proving this test didn't leave the
    // connection unable to commit anything ever again.
    let audited = rotate_signing_key(
        &db,
        admin,
        session,
        SigningKeyId::new(),
        "ed25519".into(),
        b"sealed-placeholder".to_vec(),
        b"public-key-placeholder".to_vec(),
        None,
        Utc::now(),
    )
    .await
    .expect("rotate after the injected commit failure has cleared");
    audited.into_inner();
}

// ── K03 — delete a retired signing key (RFC 094 M2b wave 4 stage 3) ──────

/// Two keys, old enough apart that the older one has genuinely retired
/// under RFC 152 D5 (Q7)'s derived state: the newer is the signer, the
/// older's own successor is the newer one. Returns `(retired_id, now)`.
async fn seed_a_retired_key(db: &Database) -> (SigningKeyId, chrono::DateTime<chrono::Utc>) {
    let now = Utc::now();
    let max_age = chrono::Duration::seconds(repos::signing_keys::JWKS_MAX_AGE_SECS);
    let retired_id = SigningKeyId::new();
    repos::signing_keys::insert_with_plaintext_at(
        db,
        retired_id,
        "ed25519",
        b"retired-key",
        b"pub",
        now - max_age * 3,
    )
    .await
    .expect("seed the retired key");
    repos::signing_keys::insert_with_plaintext_at(
        db,
        SigningKeyId::new(),
        "ed25519",
        b"signing-key",
        b"pub",
        now - max_age,
    )
    .await
    .expect("seed the signer");
    (retired_id, now)
}

#[tokio::test]
async fn a_k03_signing_delete() {
    let db = fresh_db();
    let (id, now) = seed_a_retired_key(&db).await;
    let (admin, session) = an_admin_session_stepped_up_at(&db, now).await;
    let before = audit_rows(&db).await;

    let audited = delete_signing_key(
        &db,
        admin,
        session,
        id,
        Some("cleanup".into()),
        now + TimeDelta::seconds(7),
    )
    .await
    .expect("delete");
    audited.into_inner();

    assert!(
        matches!(
            repos::signing_keys::list_published(&db).await,
            Ok(rows) if !rows.iter().any(|r| r.id == id)
        ),
        "the key row must be gone"
    );
    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("signing_key.delete")
    );
    let note = last_event(&db).await.note.expect("note");
    assert_eq!(
        crate::registry::note_field(&note, "reason").as_deref(),
        Some("cleanup")
    );
    assert_eq!(
        crate::registry::note_field(&note, "step_up").as_deref(),
        Some("fresh:password:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("K03");
}

/// `0.99.0` stage 1 (B4): K03's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn k03_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let (id, _now) = seed_a_retired_key(&db).await;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            rusqlite::params![
                Utc::now() - TimeDelta::seconds(STEP_UP_FRESHNESS_SECS + 60),
                session.to_string(),
            ],
        )?;
        Ok(())
    })
    .await
    .expect("stale-ify session");
    let before = audit_rows(&db).await;

    let result = delete_signing_key(&db, admin, session, id, None, Utc::now()).await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    assert!(
        matches!(
            repos::signing_keys::list_published(&db).await,
            Ok(rows) if rows.iter().any(|r| r.id == id)
        ),
        "a stale session must not delete the key"
    );
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

async fn last_event(db: &Database) -> crate::models::AuditLogRow {
    repos::audit::recent(db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row")
}

#[tokio::test]
async fn k03_injected_failure_before_append_rolls_back_the_delete() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let (id, now) = seed_a_retired_key(&db).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = delete_signing_key(&db, admin, session, id, None, now).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        matches!(
            repos::signing_keys::list_published(&db).await,
            Ok(rows) if rows.iter().any(|r| r.id == id)
        ),
        "the delete must not have survived rollback"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("K03");
}

#[tokio::test]
async fn k03_against_a_nonexistent_key_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let ghost = SigningKeyId::new();
    let before = audit_rows(&db).await;

    let result = delete_signing_key(&db, admin, session, ghost, None, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "expected NotFound"
    );
    assert_eq!(
        audit_rows(&db).await,
        before,
        "a delete of a nonexistent key must not write an audit record"
    );
}

#[tokio::test]
async fn k03_against_the_signer_is_conflict_and_writes_no_record() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let id = SigningKeyId::new();
    // The only key in the table: it signs immediately, by k5's own
    // rule, however old or new.
    repos::signing_keys::insert_with_plaintext(&db, id, "ed25519", b"active-key", b"pub")
        .await
        .expect("seed the signer");
    let before = audit_rows(&db).await;

    let result = delete_signing_key(&db, admin, session, id, None, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "expected Conflict for the signer"
    );
    assert!(
        matches!(
            repos::signing_keys::list_published(&db).await,
            Ok(rows) if rows.iter().any(|r| r.id == id)
        ),
        "the signer must still exist"
    );
    assert_eq!(
        audit_rows(&db).await,
        before,
        "a refused delete of the signer must not write an audit record"
    );
}

/// RFC 152 D5 (Q7) item 6: K03 also refuses a key *newer* than the
/// signer — published, but not yet old enough to take over — not only
/// the signer itself.
#[tokio::test]
async fn k03_against_a_published_not_yet_signing_key_is_conflict() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let now = Utc::now();
    let max_age = chrono::Duration::seconds(repos::signing_keys::JWKS_MAX_AGE_SECS);
    // The signer: old enough to sign.
    repos::signing_keys::insert_with_plaintext_at(
        &db,
        SigningKeyId::new(),
        "ed25519",
        b"signing-key",
        b"pub",
        now - max_age,
    )
    .await
    .expect("seed the signer");
    // Newer than the signer: published, but not yet old enough itself.
    let publishing_id = SigningKeyId::new();
    repos::signing_keys::insert_with_plaintext_at(
        &db,
        publishing_id,
        "ed25519",
        b"publishing-key",
        b"pub",
        now,
    )
    .await
    .expect("seed the publishing key");
    let before = audit_rows(&db).await;

    let result = delete_signing_key(&db, admin, session, publishing_id, None, now).await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "expected Conflict for a key newer than the signer"
    );
    assert_eq!(audit_rows(&db).await, before);
}
