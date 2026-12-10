//! RFC 094 M2b wave 4 stage 3 — C01 (create client), C02 (update basic
//! info), C07 (rotate secret), C08 (dev-mode secret patch). All one-write
//! commands; each sealed command now carries its own audit event in the
//! same transaction as its write.

use super::*;

async fn last_event(db: &Database) -> crate::models::AuditLogRow {
    repos::audit::recent(db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row")
}

// ── C01 — create client ──────────────────────────────────────────────────

#[tokio::test]
async fn a_c01_create() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let row = a_client();
    let client_id = row.id;
    let before = audit_rows(&db).await;

    let audited =
        crate::commands::create_client(&db, admin, session, row, t + TimeDelta::seconds(7))
            .await
            .expect("create client");
    audited.into_inner();

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.id, client_id);

    let event = last_event(&db).await;
    assert_eq!(event.action, "client.create");
    // RFC 149 Q4 §4: the consent policy chosen at creation is now
    // recorded — `a_client()`'s own default (`ConsentPolicy::None`).
    // RFC 156 D5: C01 re-checks step-up freshness and records it,
    // same as every other gated command.
    assert_eq!(
        event.note.as_deref(),
        Some("consent_policy=none step_up=fresh:password:7")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("C01");
}

/// RFC 156 §6 row 10: C01's own re-check, inside its transaction, is
/// what actually refuses a lapsed session for an administrator's own
/// registration of a client -- not merely the HTTP handler's gate,
/// which this store-layer test never goes through.
#[tokio::test]
async fn c01_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let row = a_client();
    let client_id = row.id;
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            rusqlite::params![
                Utc::now() - TimeDelta::seconds(crate::commands::STEP_UP_FRESHNESS_SECS + 60),
                session.to_string()
            ],
        )?;
        Ok(())
    })
    .await
    .expect("backdate step-up");
    let before = audit_rows(&db).await;

    let result = crate::commands::create_client(&db, admin, session, row, Utc::now()).await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the creation"
    );
    assert!(
        repos::clients::get(&db, client_id).await.is_err(),
        "nothing created"
    );
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

/// RFC 156 §6 row 10: dev mode's own seed path has no session to step
/// up -- it runs as the system principal, and records
/// `not_applicable:system_principal`, not a value a forged session
/// could produce.
#[tokio::test]
async fn c01_seeded_by_the_system_principal_records_not_applicable() {
    let db = fresh_db();
    let row = a_client();
    let client_id = row.id;
    let before = audit_rows(&db).await;

    let audited = crate::commands::create_client_as_system_principal(&db, row)
        .await
        .expect("create client as system principal");
    audited.into_inner();

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.id, client_id);

    let event = last_event(&db).await;
    assert_eq!(event.action, "client.create");
    assert_eq!(
        event.note.as_deref(),
        Some("consent_policy=none step_up=not_applicable:system_principal")
    );
    assert!(
        event.actor.is_none(),
        "the system principal is never an actor"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
}

#[tokio::test]
async fn c01_injected_failure_before_append_rolls_back_the_create() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let row = a_client();
    let client_id = row.id;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::create_client(&db, admin, session, row, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        matches!(
            repos::clients::get(&db, client_id).await,
            Err(StoreError::NotFound)
        ),
        "the create must not have survived rollback"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("C01");
}

// ── C02 — update client basic info ───────────────────────────────────────

#[tokio::test]
async fn a_c02_basic() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let row = a_client();
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before = audit_rows(&db).await;

    let audited = crate::commands::update_client_basic(
        &db,
        admin,
        session,
        client_id,
        "renamed-rp".into(),
        vec!["https://rp.test/new-cb".into()],
        Utc::now(),
    )
    .await
    .expect("update basic");
    audited.into_inner();

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.name, "renamed-rp");
    assert_eq!(
        stored.redirect_uris,
        vec!["https://rp.test/new-cb".to_string()]
    );

    let event = last_event(&db).await;
    assert_eq!(event.action, "client.update");
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("C02");
}

/// RFC 156 §6 row 9: C02's own re-check, inside its transaction, is
/// what actually refuses a lapsed session.
#[tokio::test]
async fn c02_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let row = a_client();
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    db.with_conn(move |c| {
        c.execute(
            "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
            rusqlite::params![
                Utc::now() - TimeDelta::seconds(crate::commands::STEP_UP_FRESHNESS_SECS + 60),
                session.to_string()
            ],
        )?;
        Ok(())
    })
    .await
    .expect("backdate step-up");
    let before = audit_rows(&db).await;

    let result = crate::commands::update_client_basic(
        &db,
        admin,
        session,
        client_id,
        "renamed-rp".into(),
        vec!["https://rp.test/new-cb".into()],
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the update"
    );
    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.name, row.name, "nothing changed");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

#[tokio::test]
async fn c02_injected_failure_before_append_rolls_back_the_update() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let row = a_client();
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::update_client_basic(
        &db,
        admin,
        session,
        client_id,
        "renamed-rp".into(),
        vec!["https://rp.test/new-cb".into()],
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(
        stored.name, row.name,
        "the rename must not have survived rollback"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("C02");
}

#[tokio::test]
async fn c02_against_a_nonexistent_client_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let ghost = ClientId::new();
    let before = audit_rows(&db).await;

    let result = crate::commands::update_client_basic(
        &db,
        admin,
        session,
        ghost,
        "x".into(),
        vec!["https://rp.test/cb".into()],
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "expected NotFound"
    );
    assert_eq!(audit_rows(&db).await, before);
}

// ── C07 — rotate client secret ───────────────────────────────────────────

#[tokio::test]
async fn a_c07_secret() {
    let db = fresh_db();
    let t = Utc::now();
    let (admin, session) = an_admin_session_stepped_up_at(&db, t).await;
    let mut row = a_client();
    row.confidential = true;
    row.secret_hash = Some("old-hash".into());
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before = audit_rows(&db).await;

    let audited = crate::commands::rotate_client_secret(
        &db,
        admin,
        session,
        client_id,
        "new-hash".into(),
        Some("scheduled".into()),
        t + TimeDelta::seconds(7),
    )
    .await
    .expect("rotate secret");
    audited.into_inner();

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.secret_hash.as_deref(), Some("new-hash"));

    let event = last_event(&db).await;
    assert_eq!(event.action, "client.rotate_secret");
    let note = event.note.expect("note");
    assert_eq!(
        crate::registry::note_field(&note, "reason").as_deref(),
        Some("scheduled")
    );
    assert_eq!(
        crate::registry::note_field(&note, "step_up").as_deref(),
        Some("fresh:password:7")
    );
    assert!(
        !note.contains("new-hash") && !note.contains("old-hash"),
        "the note must never carry the secret hash"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("C07");
}

#[tokio::test]
async fn c07_injected_failure_before_append_rolls_back_the_rotation() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let mut row = a_client();
    row.confidential = true;
    row.secret_hash = Some("old-hash".into());
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::rotate_client_secret(
        &db,
        admin,
        session,
        client_id,
        "new-hash".into(),
        None,
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(
        stored.secret_hash.as_deref(),
        Some("old-hash"),
        "the rotation must not have survived rollback"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("C07");
}

#[tokio::test]
async fn c07_against_a_nonexistent_client_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let ghost = ClientId::new();
    let before = audit_rows(&db).await;

    let result = crate::commands::rotate_client_secret(
        &db,
        admin,
        session,
        ghost,
        "h".into(),
        None,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "expected NotFound"
    );
    assert_eq!(audit_rows(&db).await, before);
}

/// `0.99.0` stage 1 (B4): C07's own re-check, inside its transaction, is
/// what refuses a lapsed session.
#[tokio::test]
async fn c07_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let mut row = a_client();
    row.confidential = true;
    row.secret_hash = Some("old-hash".into());
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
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

    let result = crate::commands::rotate_client_secret(
        &db,
        admin,
        session,
        client_id,
        "new-hash".into(),
        None,
        Utc::now(),
    )
    .await;
    assert!(matches!(result, Err(StoreError::StepUpRequired)));
    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.secret_hash.as_deref(), Some("old-hash"));
    assert_eq!(audit_rows(&db).await, before, "no event written");
}

// ── C08 — patch a dev-mode client's secret hash ──────────────────────────

#[tokio::test]
async fn a_c08_dev_secret() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let mut row = a_client();
    row.confidential = true;
    row.secret_hash = Some("generated-hash".into());
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before = audit_rows(&db).await;

    let audited = crate::commands::set_dev_client_secret(&db, admin, client_id, "dev-hash".into())
        .await
        .expect("set dev secret");
    audited.into_inner();

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(stored.secret_hash.as_deref(), Some("dev-hash"));

    let event = last_event(&db).await;
    assert_eq!(event.action, "client.dev_secret_set");
    assert_eq!(event.note, None, "no attributes, in particular no hash");
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("C08");
}

#[tokio::test]
async fn c08_injected_failure_before_append_rolls_back_the_patch() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let mut row = a_client();
    row.confidential = true;
    row.secret_hash = Some("original-hash".into());
    let client_id = row.id;
    repos::clients::create(&db, &row)
        .await
        .expect("seed client");
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result =
        crate::commands::set_dev_client_secret(&db, admin, client_id, "dev-hash".into()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let stored = repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    assert_eq!(
        stored.secret_hash.as_deref(),
        Some("original-hash"),
        "the patch must not have survived rollback"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("C08");
}

#[tokio::test]
async fn c08_against_a_nonexistent_client_is_notfound_and_writes_no_record() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let ghost = ClientId::new();
    let before = audit_rows(&db).await;

    let result = crate::commands::set_dev_client_secret(&db, admin, ghost, "h".into()).await;
    assert!(
        matches!(result, Err(StoreError::NotFound)),
        "expected NotFound"
    );
    assert_eq!(audit_rows(&db).await, before);
}
