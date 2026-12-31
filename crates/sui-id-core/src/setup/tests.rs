use super::*;
use sui_id_store::crypto::MasterKey;

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

// ---------- generate_admin_password (RFC 077) ----------

#[test]
fn generated_password_is_24_alphanumeric_chars() {
    let pw = generate_admin_password();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
}

#[test]
fn generated_passwords_differ_across_calls() {
    let a = generate_admin_password();
    let b = generate_admin_password();
    assert_ne!(a.as_str(), b.as_str());
}

#[test]
fn generated_password_satisfies_standard_policy() {
    let pw = generate_admin_password();
    check_password_policy(&pw, SecurityLevel::Standard.password_min_len())
        .expect("generated password must pass Standard policy");
}

// ---------- create_initial_admin_headless (RFC 077) ----------

#[tokio::test]
async fn headless_setup_creates_admin_and_marks_initialized() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    let created = create_initial_admin_headless(
        &db,
        &clock,
        "first-admin",
        "a-long-enough-password",
        Some("First Admin"),
        Some("admin@example.com"),
    )
    .await
    .expect("headless setup");

    assert_eq!(created.username, "first-admin");
    assert!(state::is_initialized(&db).expect("state read"));

    // The headless path writes an ordinary credential row.
    credentials::get(&db, created.user_id).await.expect("cred");
}

async fn user_count(db: &Database) -> i64 {
    db.with_conn(|c| {
        c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(Into::into)
    })
    .await
    .expect("count")
}

/// RFC 097 M5 stage 2 part 4 fix dispatch item 1: the initial admin's
/// own optional email field must be shaped like one when present, same
/// as `email_change.rs` and `optional_claims.rs` already require at
/// their own write sites.
#[tokio::test]
async fn headless_setup_refuses_a_crlf_laden_email_and_writes_no_row() {
    let db = fresh_db();
    let clock = crate::time::system_clock();
    let before = user_count(&db).await;

    let result = create_initial_admin_headless(
        &db,
        &clock,
        "first-admin",
        "a-long-enough-password",
        None,
        Some("victim@sui-id.test\r\nBcc:attacker@evil.test"),
    )
    .await;
    assert!(matches!(result, Err(CoreError::InvalidEmailAddress)));
    assert_eq!(
        user_count(&db).await,
        before,
        "no row must have been written"
    );
    assert!(!state::is_initialized(&db).expect("state read"));
}

#[tokio::test]
async fn headless_setup_refuses_a_non_mailbox_shaped_email() {
    let db = fresh_db();
    let clock = crate::time::system_clock();
    let before = user_count(&db).await;

    let result = create_initial_admin_headless(
        &db,
        &clock,
        "first-admin",
        "a-long-enough-password",
        None,
        Some("not-an-email-address"),
    )
    .await;
    assert!(matches!(result, Err(CoreError::InvalidEmailAddress)));
    assert_eq!(
        user_count(&db).await,
        before,
        "no row must have been written"
    );
}

#[tokio::test]
async fn headless_setup_accepts_a_clean_email() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    let created = create_initial_admin_headless(
        &db,
        &clock,
        "first-admin",
        "a-long-enough-password",
        None,
        Some("real@sui-id.test"),
    )
    .await
    .expect("a clean email must be accepted");
    let row = sui_id_store::repos::users::get(&db, created.user_id)
        .await
        .expect("row");
    assert_eq!(row.email.as_deref(), Some("real@sui-id.test"));
}

/// Cycle I stage 4, added in review. The six S10 tests all live in
/// `sui-id-store`'s own command runner and call `complete_initial_setup`
/// directly, so none of them can see *this* layer choosing to call it.
/// Replacing that one call with the four separate bare writes it
/// replaced — recording nothing at all — left every S10 test green; only
/// RFC 115 D4's text-scanning credential allowlist noticed, and only
/// because the revert happened to reintroduce `credentials::upsert` into
/// this file. That protection is incidental. This test is not: it pins
/// the record of the most privileged operation this system performs to
/// the path that actually runs it.
#[tokio::test]
async fn headless_setup_records_the_event_through_the_sealed_command() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    let created = create_initial_admin_headless(
        &db,
        &clock,
        "audited-admin",
        "a-long-enough-password",
        None,
        None,
    )
    .await
    .expect("headless setup");

    let rows = sui_id_store::repos::audit::recent(&db, 50)
        .await
        .expect("audit list");
    let setup_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.action == "admin.setup.completed")
        .collect();
    assert_eq!(
        setup_rows.len(),
        1,
        "exactly one setup event, committed with the writes"
    );
    let row = setup_rows[0];
    assert_eq!(
        row.target.as_deref(),
        Some(created.user_id.to_string().as_str()),
        "the event names the admin it created"
    );
    assert_eq!(
        row.actor, None,
        "first-run setup has no authorized actor (RFC 120 D5)"
    );
    assert!(
        row.note
            .as_deref()
            .unwrap_or("")
            .contains("authorized_by=filesystem"),
        "the headless path is authorized by the filesystem: {:?}",
        row.note
    );
    assert!(
        !rows
            .iter()
            .any(|r| r.action == "setup.create_initial_admin"),
        "the retired event name must not be emitted"
    );
}

/// The other half of the pair. Swapping the two constants the wrappers
/// pass left the whole workspace green except the test above — which
/// catches an inversion but not both wrappers being set to the same
/// value. Two tests, one per wrapper, is what actually pins the choice.
#[tokio::test]
async fn web_wizard_setup_records_that_a_setup_token_authorized_it() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    let created = create_initial_admin(
        &db,
        &clock,
        "expected-token",
        "expected-token",
        "wizard-admin",
        "a-long-enough-password",
        None,
        None,
        false,
        false,
    )
    .await
    .expect("web wizard setup");

    let rows = sui_id_store::repos::audit::recent(&db, 50)
        .await
        .expect("audit list");
    let row = rows
        .iter()
        .find(|r| r.action == "admin.setup.completed")
        .expect("a setup event");
    assert_eq!(
        row.target.as_deref(),
        Some(created.user_id.to_string().as_str())
    );
    assert_eq!(
        row.actor, None,
        "no authorized actor at first run (RFC 120 D5)"
    );
    assert!(
        row.note
            .as_deref()
            .unwrap_or("")
            .contains("authorized_by=setup_token"),
        "the wizard path is authorized by the setup token: {:?}",
        row.note
    );
}

/// RFC 104 D9: the setup wizard carries the breach check's result into
/// `admin.setup.completed`, the same `hibp` attribute
/// `auth.password.changed_self` and `auth.password.reset_completed`
/// already carry. Each of the three outcomes gets its own database, since
/// `create_initial_admin` refuses a second first-run.
#[tokio::test]
async fn the_setup_wizard_records_its_own_breach_check() {
    async fn hibp_attribute_of(hibp_warned: bool, hibp_unavailable: bool) -> Option<String> {
        let db = fresh_db();
        let clock = crate::time::system_clock();
        create_initial_admin(
            &db,
            &clock,
            "expected-token",
            "expected-token",
            "wizard-admin",
            "a-long-enough-password",
            None,
            None,
            hibp_warned,
            hibp_unavailable,
        )
        .await
        .expect("web wizard setup");

        let rows = sui_id_store::repos::audit::recent(&db, 50)
            .await
            .expect("audit list");
        let row = rows
            .iter()
            .find(|r| r.action == "admin.setup.completed")
            .expect("a setup event");
        let note = row.note.as_deref().unwrap_or("");
        note.split_whitespace()
            .find_map(|kv| kv.strip_prefix("hibp=").map(str::to_owned))
    }

    assert_eq!(
        hibp_attribute_of(true, false).await.as_deref(),
        Some("warned")
    );
    assert_eq!(
        hibp_attribute_of(false, true).await.as_deref(),
        Some("unavailable")
    );
    assert_eq!(
        hibp_attribute_of(false, false).await,
        None,
        "a clean password records no hibp attribute at all"
    );
}

#[tokio::test]
async fn headless_setup_fails_when_already_initialized() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    create_initial_admin_headless(
        &db,
        &clock,
        "first-admin",
        "a-long-enough-password",
        None,
        None,
    )
    .await
    .expect("first setup");

    let second = create_initial_admin_headless(
        &db,
        &clock,
        "second-admin",
        "another-long-password",
        None,
        None,
    )
    .await;
    assert!(matches!(second, Err(CoreError::AlreadyInitialized)));
}

#[tokio::test]
async fn headless_setup_enforces_standard_password_policy() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    // 8 chars passes Development but must fail here: setup is always Standard.
    let r = create_initial_admin_headless(&db, &clock, "first-admin", "changeme", None, None).await;
    assert!(matches!(r, Err(CoreError::PasswordTooShort { .. })));
    assert!(!state::is_initialized(&db).expect("state read"));
}

#[tokio::test]
async fn web_wizard_path_still_requires_matching_token() {
    let db = fresh_db();
    let clock = crate::time::system_clock();

    let r = create_initial_admin(
        &db,
        &clock,
        "expected-token",
        "wrong-token",
        "first-admin",
        "a-long-enough-password",
        None,
        None,
        false,
        false,
    )
    .await;
    assert!(matches!(r, Err(CoreError::Forbidden)));

    let ok = create_initial_admin(
        &db,
        &clock,
        "expected-token",
        "expected-token",
        "first-admin",
        "a-long-enough-password",
        None,
        None,
        false,
        false,
    )
    .await;
    assert!(ok.is_ok());
    credentials::get(&db, ok.unwrap().user_id)
        .await
        .expect("cred");
}
