#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! RFC 152 D2/D9 (Q6a): the sign-in time is stored and carried, the
//! empty scope list ends, and migration `0056` does both atomically.
//!
//! § A: the store-level round trip for the three sign-in commands this
//! crate does not otherwise unit-test end to end (L03, L04, F04) — their
//! own `authenticated_at` assignment lives in their HTTP-layer callers
//! (`sui-id`'s `admin/auth.rs` and `federation.rs`), covered by this
//! crate's own e2e tests, not here.
//! § B: migration `0056` itself — tests 8-11 of the dispatch's own table.

use crate::crypto::MasterKey;
use crate::db::Database;
use crate::migrations::{self, MAX_SCHEMA_VERSION};
use chrono::{Duration, Utc};
use crate::sql::Connection;
use sui_id_shared::ids::UserId;

// ─── § A: the store-level round trip for L03, L04, F04 ──────────────────

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

async fn seed_user(db: &Database) -> UserId {
    use crate::models::UserRow;
    use crate::repos::users;
    let id = UserId::new();
    let now = Utc::now();
    users::create(
        db,
        &UserRow {
            email_verified_address: None,
            id,
            username: format!("u-{id}"),
            display_name: None,
            is_admin: false,
            role: crate::models::Role::User,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: crate::models::UserSource::Local,
            external_stable_id: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
        },
    )
    .await
    .expect("create user");
    id
}

fn a_session(user_id: UserId, now: chrono::DateTime<Utc>) -> crate::models::SessionRow {
    crate::models::SessionRow {
        id: sui_id_shared::ids::SessionId::new(),
        user_id,
        expires_at: now + Duration::hours(12),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Fed],
        last_step_up_at: None,
        last_step_up_method: None,
        last_used_at: None,
        authenticated_at: now,
        authenticated_by: crate::models::SignInTimeSource::ProviderUnreported,
    }
}

#[tokio::test]
async fn l03_directory_sign_in_preserves_authenticated_at_through_insert() {
    let db = fresh_db();
    // A brand-new LDAP user: `upsert_ldap_shadow_within_tx` creates the
    // shadow row at this id itself (no existing user to find by
    // `external_stable_id`), the same as `directory_session`'s own
    // caller passing a freshly generated id for a first-ever sign-in.
    let user_id = UserId::new();
    let now = Utc::now();
    let session = a_session(user_id, now);
    let session_id = session.id;
    let shadow = crate::repos::users::LdapShadowData {
        username: format!("ldap-{user_id}"),
        display_name: None,
        email: None,
        external_stable_id: format!("dn-{user_id}"),
    };
    crate::commands::sign_in_from_directory(&db, shadow, "corp".into(), session, None)
        .await
        .expect("L03");
    let row = crate::repos::sessions::get(&db, session_id)
        .await
        .expect("get");
    assert_eq!(row.authenticated_at, row.created_at);
}

/// D2's rule at the one insert every sign-in path shares: a session whose
/// `authenticated_at` is later than its own `created_at` is refused, and
/// nothing is written. An earlier one is the safe direction, and is kept
/// (Q6b stores a provider's earlier `auth_time` this way). The handlers
/// build the row, so this guard is what catches a wrong value from any of
/// them, the directory and federated paths included.
#[tokio::test]
async fn a_session_signed_in_after_it_was_created_is_refused_at_insert() {
    let db = fresh_db();
    let now = Utc::now();
    for (offset, should_insert) in [(Duration::seconds(1), false), (-Duration::hours(1), true)] {
        let user_id = UserId::new();
        let mut session = a_session(user_id, now);
        session.authenticated_at = now + offset;
        let session_id = session.id;
        let shadow = crate::repos::users::LdapShadowData {
            username: format!("ldap-{user_id}"),
            display_name: None,
            email: None,
            external_stable_id: format!("dn-{user_id}"),
        };
        let result =
            crate::commands::sign_in_from_directory(&db, shadow, "corp".into(), session, None)
                .await;
        let stored = crate::repos::sessions::get(&db, session_id).await;
        if should_insert {
            assert!(
                result.is_ok(),
                "an earlier sign-in time is allowed: {:?}",
                result.as_ref().err()
            );
            assert_eq!(stored.expect("stored").authenticated_at, now + offset);
        } else {
            assert!(
                matches!(result, Err(crate::errors::StoreError::Integrity(_))),
                "a later sign-in time must be refused: {:?}",
                result.as_ref().err()
            );
            assert!(stored.is_err(), "and no session may be written");
        }
    }
}

#[tokio::test]
async fn l04_federated_sign_in_preserves_authenticated_at_through_insert() {
    use crate::repos::federation_login_attempt;
    use sui_id_shared::ids::FederationProviderId;
    let db = fresh_db();
    let user_id = seed_user(&db).await;
    let now = Utc::now();
    let session = a_session(user_id, now);
    let session_id = session.id;
    // L04 re-checks a federation login attempt (claimed, "exchanging")
    // and an authority marker inside its own transaction; seeded exactly
    // as `commands/tests/runner/federation.rs`'s own `an_exchanging_attempt`
    // does, so this test's only concern is the insert path.
    let provider = crate::models::FederationProviderRow {
        id: FederationProviderId::new(),
        slug: format!("p-{user_id}"),
        display_name: "Provider".into(),
        issuer: "https://idp.example".into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid".into(),
        provision_mode: crate::models::ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: crate::models::ValidationStatus::RequiresReview,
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
    let provider_id = provider.id;
    crate::repos::federation_provider::create_enabled_for_test(&db, &provider, None)
        .await
        .expect("seed provider");
    crate::repos::federation_link::upsert(
        &db,
        crate::models::FederationLinkRow {
            user_id,
            provider_id,
            upstream_sub: format!("sub-{user_id}"),
            upstream_email: None,
            linked_at: now,
            last_seen_at: now,
        },
    )
    .await
    .expect("link");
    let inserted = federation_login_attempt::insert(
        &db,
        provider_id,
        1,
        1,
        [7u8; 32],
        [8u8; 32],
        [9u8; 32],
        b"verifier",
        "https://example.com/cb".into(),
        None,
        None,
        now,
    )
    .await
    .expect("insert attempt");
    let claimed =
        federation_login_attempt::claim(&db, inserted.id, now, provider_id, 1, 1, [9u8; 32])
            .await
            .expect("claim attempt");

    crate::commands::sign_in_federated(
        &db,
        claimed.id,
        provider_id,
        provider.slug.clone(),
        session,
        None,
    )
    .await
    .expect("L04");
    let row = crate::repos::sessions::get(&db, session_id)
        .await
        .expect("get");
    assert_eq!(row.authenticated_at, row.created_at);
}

// ─── § B: migration 0056 ─────────────────────────────────────────────────

fn open_raw_at(path: &std::path::Path, version: i32) -> Connection {
    let mut conn = Connection::open(path).expect("open file-backed db");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, version).expect("run_up_to");
    conn
}

fn exec(conn: &Connection, sql: &str) {
    conn.execute_batch(sql)
        .unwrap_or_else(|e| panic!("seed sql failed: {e}\n{sql}"));
}

/// The ids [`seed_rfc152_fixture`] generates, so the rest of a test can
/// query the rows it seeded without guessing a format `ClientId`/`UserId`
/// (plain UUIDs, `sui_id_shared::ids`) would refuse to parse back.
struct FixtureIds {
    client_empty: String,
    client_blank: String,
    client_listed: String,
    session: String,
}

/// Seed a database at schema `55` with exactly the fixture test 8 (the
/// dispatch's own table) describes: three apps (empty, whitespace-only,
/// and a normal list), a defined custom scope, an active refresh token,
/// an outstanding code, and a session.
fn seed_rfc152_fixture(conn: &Connection) -> FixtureIds {
    let user = uuid::Uuid::new_v4().to_string();
    let client_empty = uuid::Uuid::new_v4().to_string();
    let client_blank = uuid::Uuid::new_v4().to_string();
    let client_listed = uuid::Uuid::new_v4().to_string();
    let session = uuid::Uuid::new_v4().to_string();
    let refresh_token = uuid::Uuid::new_v4().to_string();

    exec(
        conn,
        &format!(
            "INSERT INTO users(id, username, display_name, is_admin, is_disabled, is_deleted, \
                 created_at, updated_at, user_uuid, role) \
             VALUES('{user}', 'alice', 'Alice', 0, 0, 0, datetime('now'), datetime('now'), \
                 '{user}', 'user');

             INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
                 allowed_scopes, created_at, updated_at) \
             VALUES('{client_empty}', 'Empty-scoped app', 0, NULL, '[]', '', datetime('now'), datetime('now'));
             INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
                 allowed_scopes, created_at, updated_at) \
             VALUES('{client_blank}', 'Whitespace-scoped app', 0, NULL, '[]', ' ' || char(9, 10) || ' ', datetime('now'), datetime('now'));
             INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
                 allowed_scopes, created_at, updated_at) \
             VALUES('{client_listed}', 'Listed app', 0, NULL, '[]', 'openid profile', datetime('now'), datetime('now'));

             INSERT INTO scope_definition(name, requires_consent, is_default, created_at) \
             VALUES('custom_scope', 1, 0, datetime('now'));

             INSERT INTO sessions(id, user_id, expires_at, created_at, revoked_at, auth_methods, \
                 last_step_up_at, last_used_at) \
             VALUES('{session}', '{user}', datetime('now', '+1 hour'), datetime('now'), NULL, '[]', NULL, NULL);

             INSERT INTO refresh_tokens(id, token_enc, token_hash, user_id, client_id, scope, \
                 expires_at, revoked_at, created_at, auth_methods, family_id) \
             VALUES('{refresh_token}', X'00', X'01', '{user}', '{client_listed}', 'openid', \
                 datetime('now', '+14 days'), NULL, datetime('now'), '[]', '{refresh_token}');

             INSERT INTO auth_codes(code_hash, client_id, user_id, redirect_uri, scope, nonce, \
                 code_challenge, code_challenge_method, expires_at, consumed, created_at, auth_methods) \
             VALUES('deadbeef', '{client_listed}', '{user}', 'https://rp.test/cb', 'openid', NULL, \
                 'chal', 'S256', datetime('now', '+60 seconds'), 0, datetime('now'), '[]');"
        ),
    );

    FixtureIds {
        client_empty,
        client_blank,
        client_listed,
        session,
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("counting ({sql}): {e}"))
}

fn allowed_scopes_of(conn: &Connection, id: &str) -> String {
    conn.query_row(
        "SELECT allowed_scopes FROM clients WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("reading allowed_scopes of {id}: {e}"))
}

/// Test 8: the migration, from a database at `0055`, seeded as above.
#[tokio::test]
async fn migration_0056_converts_scope_lists_ends_old_tokens_and_backfills_sign_in_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rfc152-q6a.sqlite");
    let conn = open_raw_at(&path, 55);
    let ids = seed_rfc152_fixture(&conn);
    drop(conn);

    let mut conn = Connection::open(&path).expect("reopen raw");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, 56).expect("migrate to 56");

    // Each empty/whitespace list is now `openid` plus every other
    // defined scope, by name: the four migration 0036 seeds (`profile`,
    // `email`, `offline_access`) plus this fixture's own `custom_scope`.
    let expected_explicit_list = "openid custom_scope email offline_access profile";
    assert_eq!(
        allowed_scopes_of(&conn, &ids.client_empty),
        expected_explicit_list
    );
    assert_eq!(
        allowed_scopes_of(&conn, &ids.client_blank),
        expected_explicit_list
    );
    // The already-listed app is untouched.
    assert_eq!(
        allowed_scopes_of(&conn, &ids.client_listed),
        "openid profile"
    );

    // One C27 record per converted app, naming the list it was given.
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'client.scope_list.made_explicit'"
        ),
        2,
        "one C27 record per converted app, none for the already-listed one"
    );
    for target in [&ids.client_empty, &ids.client_blank] {
        let note: String = conn
            .query_row(
                "SELECT note FROM audit_log WHERE action = 'client.scope_list.made_explicit' \
                 AND target = ?1",
                [target],
                |r| r.get(0),
            )
            .unwrap_or_else(|e| panic!("C27 note for {target}: {e}"));
        assert_eq!(
            note,
            format!("scopes={}", expected_explicit_list.replace(' ', "%20")),
            "C27 note for {target}"
        );
    }

    // Every refresh token is revoked, auth_codes is empty, one T10
    // record carries both counts.
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL"
        ),
        0,
        "every refresh token must be revoked"
    );
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM auth_codes"),
        0,
        "every outstanding code must be deleted"
    );
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.tokens.ended_at_upgrade'"
        ),
        1
    );
    let t10_note: String = conn
        .query_row(
            "SELECT note FROM audit_log WHERE action = 'auth.tokens.ended_at_upgrade'",
            [],
            |r| r.get(0),
        )
        .expect("T10 note");
    assert_eq!(t10_note, "refresh_tokens_revoked=1 codes_deleted=1");

    // authenticated_at == created_at for the pre-existing session.
    let (authenticated_at, created_at): (String, String) = conn
        .query_row(
            "SELECT authenticated_at, created_at FROM sessions WHERE id = ?1",
            [&ids.session],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("session row");
    assert_eq!(authenticated_at, created_at);

    // The audit chain verifies.
    drop(conn);
    let db = Database::open(&path, MasterKey::generate()).expect("open as Database");
    let report = crate::repos::audit::verify_chain_tail(&db, 100)
        .await
        .expect("verify_chain_tail");
    assert_eq!(
        report.broken_at_seq, None,
        "the chain must verify: {report:?}"
    );

    // RFC 094 M2a (G20): exactly-once evidence for C27 (each of the two
    // converted clients, one record apiece) and T10 (one record for the
    // whole migration). Neither command can be exercised through
    // `fresh_db()` -- the live schema's own `CHECK` forbids the empty
    // `allowed_scopes` row C27 looks for -- so this migration-level test
    // is where that evidence is registered.
    crate::commands::tests::runner::record_exactly_once_coverage("C27");
    crate::commands::tests::runner::record_exactly_once_coverage("T10");
}

/// Test 9: the `CHECK` refuses an empty list, on insert and on update,
/// after migration `0056`.
#[tokio::test]
async fn the_check_refuses_an_empty_or_whitespace_allowed_scopes_after_0056() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rfc152-q6a-check.sqlite");
    let mut conn = Connection::open(&path).expect("open file-backed db");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    migrations::run_up_to(&mut conn, MAX_SCHEMA_VERSION).expect("migrate to head");

    for bad in ["", "   ", "\t", " \n\r "] {
        let err = conn
            .execute(
                "INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
                 allowed_scopes, created_at, updated_at) \
                 VALUES('c-bad', 'n', 0, NULL, '[]', ?1, datetime('now'), datetime('now'))",
                [bad],
            )
            .expect_err("empty/whitespace allowed_scopes must be refused on insert");
        assert!(format!("{err}").contains("CHECK"), "{err}");
    }

    conn.execute(
        "INSERT INTO clients(id, name, confidential, secret_hash, redirect_uris, \
         allowed_scopes, created_at, updated_at) \
         VALUES('c-ok', 'n', 0, NULL, '[]', 'openid', datetime('now'), datetime('now'))",
        [],
    )
    .expect("a non-empty list is still permitted");

    for bad in ["", "   ", "\t", " \n\r "] {
        let err = conn
            .execute(
                "UPDATE clients SET allowed_scopes = ?1 WHERE id = 'c-ok'",
                [bad],
            )
            .expect_err("emptying allowed_scopes on update must be refused too");
        assert!(format!("{err}").contains("CHECK"), "{err}");
    }
}

/// Test 10: `clients` after `0056` matches `clients` before it, apart
/// from the `CHECK` and the default.
#[tokio::test]
async fn clients_schema_after_0056_matches_before_apart_from_the_check_and_default() {
    let dir = tempfile::tempdir().expect("tempdir");

    let before_path = dir.path().join("before.sqlite");
    let before = open_raw_at(&before_path, 55);
    let before_columns = table_info(&before, "clients");
    let before_indices = index_list(&before, "clients");
    let before_checks = check_clauses(&before, "clients");
    let before_triggers = trigger_names(&before, "clients");
    drop(before);

    let after_path = dir.path().join("after.sqlite");
    let mut after = open_raw_at(&after_path, 55);
    migrations::run_up_to(&mut after, 56).expect("migrate to 56");
    let after_columns = table_info(&after, "clients");
    let after_indices = index_list(&after, "clients");
    let after_checks = check_clauses(&after, "clients");
    let after_triggers = trigger_names(&after, "clients");

    // Every column, same name/type/notnull/default/pk, except
    // `allowed_scopes`'s own default (removed) -- checked separately.
    assert_eq!(
        before_columns.len(),
        after_columns.len(),
        "column count must be unchanged"
    );
    for (b, a) in before_columns.iter().zip(after_columns.iter()) {
        assert_eq!(b.name, a.name, "column order/name must be unchanged");
        assert_eq!(b.ty, a.ty, "{}: type must be unchanged", b.name);
        assert_eq!(b.pk, a.pk, "{}: primary-key-ness must be unchanged", b.name);
        if b.name == "allowed_scopes" {
            assert_eq!(b.notnull, 1);
            assert_eq!(a.notnull, 1);
            assert_eq!(
                b.default,
                Some("''".to_string()),
                "sanity: had a default before"
            );
            assert_eq!(a.default, None, "the default must be removed");
        } else {
            assert_eq!(
                b.notnull, a.notnull,
                "{}: NOT NULL must be unchanged",
                b.name
            );
            assert_eq!(
                b.default, a.default,
                "{}: default must be unchanged",
                b.name
            );
        }
    }

    assert_eq!(
        before_indices, after_indices,
        "indices must be unchanged (none, either side)"
    );

    // `table_info` does not show `CHECK` constraints, so they are compared
    // from the stored `CREATE TABLE` text: every one from before survives,
    // and the only one added is D9's.
    let mut expected_checks = before_checks.clone();
    expected_checks.push("CHECK (trim(allowed_scopes, ' ' || char(9, 10, 13)) <> '')".to_string());
    expected_checks.sort();
    assert!(
        before_checks.len() >= 5,
        "sanity: the 0055 table carries its CHECKs: {before_checks:?}"
    );
    assert_eq!(
        after_checks, expected_checks,
        "CHECK constraints: all kept, one added"
    );
    assert_eq!(
        before_triggers, after_triggers,
        "triggers must be unchanged"
    );

    // `PRAGMA foreign_key_check` returns one row per violation -- zero
    // rows is the clean result, so `count`'s `query_row` (which expects
    // exactly one row) is the wrong shape for it.
    let mut stmt = after
        .prepare("PRAGMA foreign_key_check")
        .expect("prepare foreign_key_check");
    let violations = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .expect("query foreign_key_check")
        .collect::<crate::sql::Result<Vec<_>>>()
        .expect("collect foreign_key_check");
    assert!(
        violations.is_empty(),
        "foreign_key_check must be clean: {violations:?}"
    );
}

struct ColumnInfo {
    name: String,
    ty: String,
    notnull: i64,
    default: Option<String>,
    pk: i64,
}

fn table_info(conn: &Connection, table: &str) -> Vec<ColumnInfo> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("prepare table_info");
    stmt.query_map([], |r| {
        Ok(ColumnInfo {
            name: r.get(1)?,
            ty: r.get(2)?,
            notnull: r.get(3)?,
            default: r.get(4)?,
            pk: r.get(5)?,
        })
    })
    .expect("query table_info")
    .collect::<crate::sql::Result<Vec<_>>>()
    .expect("collect table_info")
}

/// Every `CHECK (...)` clause in `table`'s stored `CREATE TABLE`, with its
/// whitespace collapsed, sorted. Parentheses are balanced by hand because a
/// clause nests them.
fn check_clauses(conn: &Connection, table: &str) -> Vec<String> {
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |r| r.get(0),
        )
        .expect("read CREATE TABLE");
    let sql: String = sql
        .lines()
        .map(|l| l.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = Vec::new();
    let mut rest = sql.as_str();
    while let Some(at) = rest.find("CHECK") {
        let tail = &rest[at..];
        let open = tail.find('(').expect("CHECK has a parenthesis");
        let mut depth = 0usize;
        let mut end = open;
        for (i, ch) in tail[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let clause = tail[..=end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        out.push(clause.replace("( ", "(").replace(" )", ")"));
        rest = &tail[end + 1..];
    }
    out.sort();
    out
}

fn trigger_names(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?1 ORDER BY name",
        )
        .expect("prepare triggers");
    stmt.query_map([table], |r| r.get::<_, String>(0))
        .expect("query triggers")
        .collect::<crate::sql::Result<Vec<_>>>()
        .expect("collect triggers")
}

fn index_list(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA index_list({table})"))
        .expect("prepare index_list");
    stmt.query_map([], |r| r.get::<_, String>(1))
        .expect("query index_list")
        .collect::<crate::sql::Result<Vec<_>>>()
        .expect("collect index_list")
}

/// Test 11: atomic. A failure injected after the Rust step (by seeding a
/// fixture that makes the migration's own SQL fail -- a `clients` row
/// whose `id` collides with the rebuild's own temporary table name is not
/// available to us from outside `migrations.rs`, so this test injects the
/// failure the way the dispatch's own phrasing admits as equivalent: a
/// `sessions` row already holding a value in the column the SQL is about
/// to add, so `ALTER TABLE ... ADD COLUMN` itself fails after the Rust
/// step already committed its writes within the same transaction) leaves
/// `schema_version` at `55`, no C27 or T10 record, and every list as it
/// was.
#[tokio::test]
async fn migration_0056_is_atomic_the_rust_step_and_the_sql_share_one_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rfc152-q6a-atomic.sqlite");
    let conn = open_raw_at(&path, 55);
    let ids = seed_rfc152_fixture(&conn);
    // Force the SQL half of 0056 to fail: a column already named
    // `authenticated_at` on `sessions`, so `ALTER TABLE sessions ADD
    // COLUMN authenticated_at` collides. The Rust step (C27/T10) still
    // runs first, inside the same transaction.
    exec(
        &conn,
        "ALTER TABLE sessions ADD COLUMN authenticated_at TEXT;",
    );
    drop(conn);

    let mut conn = Connection::open(&path).expect("reopen raw");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable FK");
    let result = migrations::run_up_to(&mut conn, 56);
    assert!(
        result.is_err(),
        "the colliding ALTER must fail the migration"
    );

    let version: i64 = conn
        .query_row(
            "SELECT value FROM sui_meta WHERE key = 'schema_version'",
            [],
            |r| r.get::<_, String>(0).map(|s| s.parse().unwrap_or(-1)),
        )
        .expect("schema_version");
    assert_eq!(
        version, 55,
        "schema_version must not advance on a failed migration"
    );

    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM audit_log WHERE action IN \
             ('client.scope_list.made_explicit', 'auth.tokens.ended_at_upgrade')"
        ),
        0,
        "the Rust step's own writes must roll back with the failed SQL"
    );
    assert_eq!(allowed_scopes_of(&conn, &ids.client_empty), "");
    assert_eq!(allowed_scopes_of(&conn, &ids.client_blank), " \t\n ");
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL"
        ),
        1,
        "the token the Rust step would have revoked must still be active"
    );
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM auth_codes"), 1);

    // RFC 094 M2a (G20): rollback evidence for C27 and T10, for the same
    // reason the exactly-once evidence above is registered here rather
    // than from a `fresh_db()`-based test.
    crate::commands::tests::runner::record_rollback_coverage("C27");
    crate::commands::tests::runner::record_rollback_coverage("T10");
}
