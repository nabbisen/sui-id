//! RFC 094 M2b stage 3 — S01–S06, the six sealed `server_settings`/
//! `smtp_config` (direct save) commands. Lean pattern, same as stage 1's
//! S07/S09: one exactly-once test, one injected-failure rollback test,
//! per command.
//!
//! For S01, S03, S04 and S05, the exactly-once test **is** the dispatch's
//! own "the production path now produces a record where it previously
//! produced none" evidence (§4) — each calls the sealed command with
//! exactly the shape its real HTTP (or CLI, for S05) caller uses, and
//! before this stage none of the four had any emission site at all for
//! that path (S01's admin-settings-page path; S03/S04/S05 had no
//! atomic path to compare against in the first place). S02 and S06
//! already had a record before this stage (via the setup wizard's
//! atomic pair and the best-effort append, respectively), so their
//! exactly-once tests carry only G20's usual duty, not this one.

use super::*;

// ── S01 — change default language ────────────────────────────────────────

#[tokio::test]
async fn s01_change_default_lang_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let audited = crate::commands::change_default_lang(&db, admin, "en".into(), Utc::now())
        .await
        .expect("change default lang");
    assert_eq!(audited.into_inner(), ("ja".to_string(), "en".to_string()));

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.default_lang, "en");

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.default_language.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S01");
}

#[tokio::test]
async fn s01_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before_lang = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .default_lang;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_default_lang(&db, admin, "en".into(), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_lang = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .default_lang;
    assert_eq!(after_lang, before_lang, "the setting must not have changed");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S01");
}

// ── S02 — change HIBP mode ────────────────────────────────────────────────

#[tokio::test]
async fn s02_change_hibp_mode_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("change hibp mode");
    let crate::commands::HibpModeOutcome::Written(audited) = outcome else {
        panic!("a real change (warn -> block) must be Written, not Unchanged");
    };
    assert_eq!(
        audited.into_inner(),
        (
            crate::models::HibpMode::Warn,
            crate::models::HibpMode::Block
        )
    );

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.hibp_mode, crate::models::HibpMode::Block);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.hibp_mode.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S02");
}

/// RFC 156 §6 row 5: `Confirmed`'s own re-check, inside its
/// transaction, is what actually refuses a lapsed session -- not
/// merely the HTTP handler's gate, which this store-layer test never
/// goes through.
#[tokio::test]
async fn s02_confirmed_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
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

    let result = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the weakening"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    assert_eq!(after, crate::models::HibpMode::Warn, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

#[tokio::test]
async fn s02_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_mode = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_mode = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    assert_eq!(after_mode, before_mode, "the setting must not have changed");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S02");
}

/// Q3b's review: the direction is decided inside the transaction. With
/// `block` stored, a `StrengthenOnly` change to `warn` (what a handler
/// would send after reading `off` a moment earlier) is refused, and
/// nothing is written or recorded.
#[tokio::test]
async fn s02_strengthen_only_refuses_a_weakening_of_the_stored_mode() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("set block");
    let before = audit_rows(&db).await;

    let result = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Warn,
        crate::commands::HibpModeAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a weakening must be refused without a confirmed proof"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    assert_eq!(after, crate::models::HibpMode::Block, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");

    // A weakening with a confirmed proof still goes through.
    crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Warn,
        crate::commands::HibpModeAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("weaken with a confirmed proof");
    crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen without it");
}

/// RFC 156 §6 row 6: a real strengthening under `StrengthenOnly` records
/// `not_required:strengthening`; resaving the mode already stored
/// writes and records nothing, rather than an audit row with no change
/// behind it.
#[tokio::test]
async fn s02_strengthen_only_records_not_required_and_an_unchanged_mode_writes_nothing() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen warn -> block");
    assert!(
        matches!(outcome, crate::commands::HibpModeOutcome::Written(_)),
        "a real strengthening must be Written"
    );
    let tail = crate::repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "settings.hibp_mode.changed");
    assert_eq!(
        tail.note.as_deref(),
        Some("old=warn new=block step_up=not_required:strengthening")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    let outcome = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Block,
        crate::commands::HibpModeAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("resaving the stored mode");
    assert!(
        matches!(outcome, crate::commands::HibpModeOutcome::Unchanged(_)),
        "resaving the stored mode must be Unchanged"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "nothing new recorded");
}

/// RFC 156 §6 row 1 (second mutation) and row 2: `FirstRun`'s authority
/// is the exact session S12 opened the window for, not merely the same
/// admin acting again. Guards both dropping the column comparison
/// entirely and narrowing it to the actor instead of the session.
#[tokio::test]
async fn s02_first_run_authority_refuses_a_different_session_for_the_same_admin() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await
    .expect("open first-run window");
    let other_session = seed_active_session(&db, admin).await;
    let before = audit_rows(&db).await;

    let result = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Off,
        crate::commands::HibpModeAuthority::FirstRun {
            session_id: other_session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a different session for the same admin must not satisfy FirstRun"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    assert_eq!(after, crate::models::HibpMode::Warn, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");

    // The session S12 actually opened the window for still works.
    crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Off,
        crate::commands::HibpModeAuthority::FirstRun {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("the opening session satisfies FirstRun");
}

/// RFC 156 §6 row 3: the window closes with the session that opened it,
/// not with the admin account in general -- a sign-out before `/setup/
/// hibp` leaves `first_run_session_id` pointing at a session that no
/// longer exists to be live.
#[tokio::test]
async fn s02_first_run_authority_refuses_once_the_session_has_signed_out() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await
    .expect("open first-run window");
    crate::repos::sessions::revoke(&db, session)
        .await
        .expect("sign out");
    let before = audit_rows(&db).await;

    let result = crate::commands::change_hibp_mode(
        &db,
        admin,
        crate::models::HibpMode::Off,
        crate::commands::HibpModeAuthority::FirstRun {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a signed-out setup session must not satisfy FirstRun"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .hibp_mode;
    assert_eq!(after, crate::models::HibpMode::Warn, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

// ── S03 — change idle session timeout ────────────────────────────────────
//
// `0.99.0` stage 1 §3.3: the same `StrengthenOnly`/`Confirmed` authority
// as S02, mirrored test for test — `classify_idle_timeout_change`'s own
// direction (`0`/off is weakest; a shorter enforced timeout is stronger
// than a longer one) is pinned by `models/tests.rs`, not repeated here.

#[tokio::test]
async fn s03_change_idle_session_timeout_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("change idle timeout");
    let crate::commands::SettingValueOutcome::Written(audited) = outcome else {
        panic!("a real change (0 -> 900) must be Written, not Unchanged");
    };
    assert_eq!(audited.into_inner(), (0, 900));

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.idle_session_timeout_secs, 900);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.idle_timeout.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S03");
}

/// RFC 156 §6 row 5's own property, carried to S03: `Confirmed`'s
/// re-check, inside its transaction, is what refuses a lapsed session.
#[tokio::test]
async fn s03_confirmed_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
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

    let result = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the weakening"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .idle_session_timeout_secs;
    assert_eq!(after, 0, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

#[tokio::test]
async fn s03_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_secs = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .idle_session_timeout_secs;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_secs = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .idle_session_timeout_secs;
    assert_eq!(after_secs, before_secs, "the setting must not have changed");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S03");
}

/// With `900` stored, a `StrengthenOnly` change to `1800` (a longer,
/// weaker timeout) is refused, and nothing is written or recorded.
#[tokio::test]
async fn s03_strengthen_only_refuses_a_weakening_of_the_stored_value() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("set 900");
    let before = audit_rows(&db).await;

    let result = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        1800,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a weakening must be refused without a confirmed proof"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .idle_session_timeout_secs;
    assert_eq!(after, 900, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");

    // A weakening with a confirmed proof still goes through.
    crate::commands::change_idle_session_timeout(
        &db,
        admin,
        1800,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("weaken with a confirmed proof");
    crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen without it");
}

/// A real strengthening under `StrengthenOnly` records
/// `not_required:strengthening`; resaving the value already stored
/// writes and records nothing.
#[tokio::test]
async fn s03_strengthen_only_records_not_required_and_an_unchanged_value_writes_nothing() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen 0 -> 900");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Written(_)),
        "a real strengthening must be Written"
    );
    let tail = crate::repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "settings.idle_timeout.changed");
    assert_eq!(
        tail.note.as_deref(),
        Some("old=0 new=900 step_up=not_required:strengthening")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    let outcome = crate::commands::change_idle_session_timeout(
        &db,
        admin,
        900,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("resaving the stored value");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Unchanged(_)),
        "resaving the stored value must be Unchanged"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "nothing new recorded");
}

// ── S04 — change max concurrent sessions ─────────────────────────────────
//
// `0.99.0` stage 1 §3.3: same authority and test shape as S03.

#[tokio::test]
async fn s04_change_max_concurrent_sessions_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("change max sessions");
    let crate::commands::SettingValueOutcome::Written(audited) = outcome else {
        panic!("a real change (0 -> 5) must be Written, not Unchanged");
    };
    assert_eq!(audited.into_inner(), (0, 5));

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.max_concurrent_sessions, 5);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.max_sessions.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S04");
}

#[tokio::test]
async fn s04_confirmed_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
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

    let result = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the weakening"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .max_concurrent_sessions;
    assert_eq!(after, 0, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

#[tokio::test]
async fn s04_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_cap = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .max_concurrent_sessions;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_cap = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .max_concurrent_sessions;
    assert_eq!(after_cap, before_cap, "the setting must not have changed");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S04");
}

/// With `5` stored, a `StrengthenOnly` change to `20` (a looser, weaker
/// cap) is refused, and nothing is written or recorded.
#[tokio::test]
async fn s04_strengthen_only_refuses_a_weakening_of_the_stored_value() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("set 5");
    let before = audit_rows(&db).await;

    let result = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        20,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a weakening must be refused without a confirmed proof"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .max_concurrent_sessions;
    assert_eq!(after, 5, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");

    // A weakening with a confirmed proof still goes through.
    crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        20,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("weaken with a confirmed proof");
    crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen without it");
}

/// A real strengthening under `StrengthenOnly` records
/// `not_required:strengthening`; resaving the value already stored
/// writes and records nothing.
#[tokio::test]
async fn s04_strengthen_only_records_not_required_and_an_unchanged_value_writes_nothing() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen 0 -> 5");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Written(_)),
        "a real strengthening must be Written"
    );
    let tail = crate::repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "settings.max_sessions.changed");
    assert_eq!(
        tail.note.as_deref(),
        Some("old=0 new=5 step_up=not_required:strengthening")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    let outcome = crate::commands::change_max_concurrent_sessions(
        &db,
        admin,
        5,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("resaving the stored value");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Unchanged(_)),
        "resaving the stored value must be Unchanged"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "nothing new recorded");
}

// ── S11 — change the minimum password length (RFC 151) ───────────────────
//
// `0.99.0` stage 1 §3.3: same authority as S02/S03/S04 — `classify_
// password_min_len_change`'s own direction (lower is weaker, no `0`/
// "off" sentinel) is pinned by `models/tests.rs`, not repeated here.
// Before this stage every save recorded a row, including a no-op
// resubmission of the floor value already stored; that short-circuit
// is new here too.

#[tokio::test]
async fn s11_change_password_min_len_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("change password min len");
    let crate::commands::SettingValueOutcome::Written(audited) = outcome else {
        panic!("a real change (12 -> 16) must be Written, not Unchanged");
    };
    assert_eq!(audited.into_inner(), (12, 16));

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.password_min_len, 16);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.password_min_len.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S11");
}

#[tokio::test]
async fn s11_confirmed_refuses_a_stale_session_and_makes_no_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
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

    let result = crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::StepUpRequired)),
        "a stale session must refuse the strengthening"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .password_min_len;
    assert_eq!(after, 12, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");
}

#[tokio::test]
async fn s11_injected_failure_before_append_rolls_back_the_change() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_min = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .password_min_len;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_min = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .password_min_len;
    assert_eq!(after_min, before_min, "the setting must not have changed");
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S11");
}

/// With `16` stored, a `StrengthenOnly` change to `12` (lower, weaker)
/// is refused, and nothing is written or recorded.
#[tokio::test]
async fn s11_strengthen_only_refuses_a_weakening_of_the_stored_value() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("set 16");
    let before = audit_rows(&db).await;

    let result = crate::commands::change_password_min_len(
        &db,
        admin,
        12,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "a weakening must be refused without a confirmed proof"
    );
    let after = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .password_min_len;
    assert_eq!(after, 16, "nothing written");
    assert_eq!(audit_rows(&db).await, before, "nothing recorded");

    // A weakening with a confirmed proof still goes through.
    crate::commands::change_password_min_len(
        &db,
        admin,
        12,
        crate::commands::SettingAuthority::Confirmed {
            session_id: session,
        },
        Utc::now(),
    )
    .await
    .expect("weaken with a confirmed proof");
    crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen without it");
}

/// A real strengthening under `StrengthenOnly` records
/// `not_required:strengthening`; resaving the value already stored
/// writes and records nothing, where every save used to record a row
/// regardless.
#[tokio::test]
async fn s11_strengthen_only_records_not_required_and_an_unchanged_value_writes_nothing() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let outcome = crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("strengthen 12 -> 16");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Written(_)),
        "a real strengthening must be Written"
    );
    let tail = crate::repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "settings.password_min_len.changed");
    assert_eq!(
        tail.note.as_deref(),
        Some("old=12 new=16 step_up=not_required:strengthening")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    let outcome = crate::commands::change_password_min_len(
        &db,
        admin,
        16,
        crate::commands::SettingAuthority::StrengthenOnly,
        Utc::now(),
    )
    .await
    .expect("resaving the stored value");
    assert!(
        matches!(outcome, crate::commands::SettingValueOutcome::Unchanged(_)),
        "resaving the stored value must be Unchanged"
    );
    assert_eq!(audit_rows(&db).await, before + 1, "nothing new recorded");
}

/// RFC 151 Decision 1 / §4: the command's own half of the stricter-only
/// floor, independent of migration 0055's `CHECK` — refuses *before*
/// opening a transaction, so nothing is written and no audit row
/// appears. **Mutation**: lowering `PASSWORD_MIN_LEN_FLOOR` to 8 would
/// make `11` pass this check (still failing the `CHECK`, so the
/// store-level test in `tests_rfc151.rs` is the one that would then
/// catch it) — the two are deliberately independent per-layer guards,
/// not one checked twice.
#[tokio::test]
async fn s11_refuses_11_and_129_and_accepts_12_and_128() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;

    for bad in [11, 129] {
        let before = audit_rows(&db).await;
        let result = crate::commands::change_password_min_len(
            &db,
            admin,
            bad,
            crate::commands::SettingAuthority::StrengthenOnly,
            Utc::now(),
        )
        .await;
        let err = match result {
            Ok(_) => panic!("{bad} must be refused"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                StoreError::PasswordMinLenOutOfRange {
                    floor: 12,
                    ceiling: 128
                }
            ),
            "{bad}: {err:?}"
        );
        assert_eq!(audit_rows(&db).await, before, "{bad}: nothing written");
    }

    for good in [12, 128] {
        crate::commands::change_password_min_len(
            &db,
            admin,
            good,
            crate::commands::SettingAuthority::StrengthenOnly,
            Utc::now(),
        )
        .await
        .unwrap_or_else(|e| panic!("{good} must be accepted: {e}"));
    }
}

// ── S05 — rotate metrics token ────────────────────────────────────────────
//
// No admin actor: the only real caller is the CLI, which opens the
// database directly with the master key and has no authenticated
// `UserId` (`ActorRequirement::None`, `system_principal: permitted`).

#[tokio::test]
async fn s05_rotate_metrics_token_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let before = audit_rows(&db).await;

    let audited = crate::commands::rotate_metrics_token(&db, Some("a-hash".into()), Utc::now())
        .await
        .expect("rotate metrics token");
    audited.into_inner();

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.metrics_token_hash.as_deref(), Some("a-hash"));

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.metrics_token.rotated")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S05");
}

#[tokio::test]
async fn s05_injected_failure_before_append_rolls_back_the_rotation() {
    let db = fresh_db();
    let before_hash = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .metrics_token_hash;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result =
        crate::commands::rotate_metrics_token(&db, Some("a-hash".into()), Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let after_hash = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings")
        .metrics_token_hash;
    assert_eq!(
        after_hash, before_hash,
        "the token hash must not have changed"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S05");
}

// ── S06 — change SMTP configuration (direct save) ────────────────────────

fn sample_smtp_row(now: chrono::DateTime<Utc>) -> crate::models::SmtpConfigRow {
    crate::models::SmtpConfigRow {
        enabled: true,
        host: "smtp.example.com".into(),
        port: 587,
        tls_mode: crate::models::SmtpTlsMode::StartTls,
        username: Some("relay-user".into()),
        password_enc: None,
        from_address: "noreply@example.com".into(),
        from_name: None,
        base_url: "https://sui-id.example.com".into(),
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn s06_change_smtp_config_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;
    let row = sample_smtp_row(Utc::now());

    let audited = crate::commands::change_smtp_config(&db, admin, row.clone())
        .await
        .expect("change smtp config");
    audited.into_inner();

    let stored = crate::repos::smtp_config::get(&db)
        .await
        .expect("get smtp_config")
        .expect("smtp_config row exists");
    assert_eq!(stored.host, row.host);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("auth.smtp_config.changed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S06");
}

#[tokio::test]
async fn s06_injected_failure_before_append_rolls_back_the_write() {
    let db = fresh_db();
    let (admin, _session) = an_admin_session(&db).await;
    let before_audit = latest_audit_action(&db).await;
    let row = sample_smtp_row(Utc::now());

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::change_smtp_config(&db, admin, row).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert!(
        crate::repos::smtp_config::get(&db)
            .await
            .expect("get smtp_config")
            .is_none(),
        "smtp_config must not have been written"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S06");
}

// ── S12 — open the first-run window (RFC 156 D1) ─────────────────────────

#[tokio::test]
async fn s12_opens_the_window_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before = audit_rows(&db).await;

    let audited = crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await
    .expect("open first-run window");
    audited.into_inner();

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(settings.first_run_session_id, Some(session));

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("settings.first_run.opened")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("S12");
}

#[tokio::test]
async fn s12_injected_failure_before_append_rolls_back_the_open() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let settings = crate::repos::server_settings::get(&db)
        .await
        .expect("get settings");
    assert_eq!(
        settings.first_run_session_id, None,
        "the window must not have opened"
    );
    assert_eq!(latest_audit_action(&db).await, before_audit);
    record_rollback_coverage("S12");
}

#[tokio::test]
async fn s12_a_second_open_is_refused_and_writes_no_record() {
    let db = fresh_db();
    let (admin, session) = an_admin_session(&db).await;
    crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await
    .expect("first open");
    let before = audit_rows(&db).await;

    let result = crate::commands::open_first_run_window(
        &db,
        admin,
        session,
        crate::commands::InitialAdminCreated::new(),
        Utc::now(),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Conflict)),
        "expected Conflict"
    );
    assert_eq!(audit_rows(&db).await, before, "no second event");
}
