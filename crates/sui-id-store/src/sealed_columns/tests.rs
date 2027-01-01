//! Held finding R: the registry's own completeness check.
//!
//! Review fix round 1 (H3): the primary guard is now
//! [`every_enc_or_sealed_column_in_the_schema_is_registered`] below --
//! it reads the *migrated schema itself* (every table's columns, via
//! `PRAGMA table_info` over `sqlite_master`) and asserts every `*_enc`/
//! `*_sealed` column has exactly one entry in
//! [`crate::sealed_columns::SEALED_COLUMNS`]. A call-site text scan
//! (below) can only ever be as complete as its own naming convention;
//! the schema itself cannot be worked around by an unconventional call
//! site, a column sealed through some other crate's helper, or a
//! migration added without updating this file by hand.
//!
//! The call-site scan, [`every_crypto_seal_and_open_call_site_is_accounted_for`],
//! is kept as a secondary check: it still catches a *stray* `crypto::
//! seal`/`crypto::open` call that is not a column's own `reseal_all`/
//! `first_for_key_check` at all (the schema scan would not notice
//! that), and its own history -- unqualified `seal(`/`open(` calls
//! that were invisible to it until held finding R's fix round
//! normalized them -- is a real, if narrower, class of gap worth
//! continuing to catch. A column sealed through a bare, unqualified
//! `seal(`/`open(` (no `crypto::` prefix) would still be invisible to
//! it.

use std::path::Path;

/// Every production file this scan expects to find `crypto::seal(`/
/// `crypto::open(` call sites in, and exactly how many. Regenerate by
/// running [`scan`] and pasting its output here -- the one place this
/// list is written by hand. Most of each count comes from
/// [`crate::sealed_columns::SEALED_COLUMNS`]'s own `reseal_all` (one
/// `open` + one `seal`) and, for the three federation tables,
/// `first_for_key_check`'s AAD rebuild reusing the same `open`; a new
/// registered column changes a number here, not a line of scanning
/// code. `master_key_check.rs`'s own two lines (the sentinel) are
/// deliberately excluded -- the sentinel is resealed unconditionally,
/// not through this registry (see the module doc).
const EXPECTED: &[(&str, usize)] = &[
    ("crates/sui-id-core/src/authn/federated_mfa.rs", 2),
    ("crates/sui-id-core/src/communication/mail/outbox.rs", 3),
    ("crates/sui-id-core/src/settings/pending_change.rs", 2),
    ("crates/sui-id-store/src/commands.rs", 8),
    ("crates/sui-id-store/src/repos/email_outbox.rs", 4),
    (
        // RFC 154 stage 2 §3.2: `insert_step_up` seals its own PKCE
        // verifier, the same shape `insert`'s already does -- 4 -> 5.
        "crates/sui-id-store/src/repos/federation_login_attempt.rs",
        5,
    ),
    ("crates/sui-id-store/src/repos/federation_mfa_pending.rs", 2),
    // Review fix round 1 (H1): dropped from 5 to 3 -- `reseal_all` no
    // longer opens or reseals this column at all (it only counts rows
    // still carrying a secret), so its own `open`/`seal` pair is gone;
    // `first_for_key_check`'s own `open`-adjacent read stays.
    ("crates/sui-id-store/src/repos/federation_provider.rs", 3),
    (
        "crates/sui-id-store/src/repos/federation_webauthn_ceremony.rs",
        2,
    ),
    (
        "crates/sui-id-store/src/repos/pending_settings_change.rs",
        2,
    ),
    ("crates/sui-id-store/src/repos/refresh_tokens.rs", 7),
    ("crates/sui-id-store/src/repos/signing_keys.rs", 5),
    ("crates/sui-id-store/src/repos/smtp_config.rs", 4),
    ("crates/sui-id-store/src/repos/user_totp.rs", 11),
    (
        "crates/sui-id-store/src/repos/user_webauthn_credentials.rs",
        6,
    ),
];

/// A test file, by this codebase's own naming: inside a `tests/`
/// directory, named exactly `tests.rs`, or starting with `tests_`
/// (this crate's sibling-file convention for `#[cfg(test)] mod
/// tests_rfcNNN;`). None of these hold a column's real sealing code.
fn is_test_path(path: &Path) -> bool {
    if path.components().any(|c| c.as_os_str() == "tests") {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name == "tests.rs" || name.starts_with("tests_")
}

/// Walk both crates' `src/` trees and count `crypto::seal(`/
/// `crypto::open(` call sites per non-test production file, as a path
/// relative to the workspace root, sorted.
fn scan() -> Vec<(String, usize)> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let mut found = Vec::new();
    for crate_name in ["sui-id-store", "sui-id-core"] {
        let src = workspace_root.join("crates").join(crate_name).join("src");
        for entry in walkdir::WalkDir::new(&src)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rs"))
        {
            let path = entry.path();
            if is_test_path(path) {
                continue;
            }
            let rel = path
                .strip_prefix(&workspace_root)
                .expect("under workspace root")
                .to_str()
                .expect("utf8 path")
                .replace('\\', "/");
            // The sentinel: resealed unconditionally, not a registered
            // column -- see the module doc.
            if rel == "crates/sui-id-store/src/master_key_check.rs" {
                continue;
            }
            let contents = std::fs::read_to_string(path).expect("read source file");
            let n = contents.matches("crypto::seal(").count()
                + contents.matches("crypto::open(").count();
            if n > 0 {
                found.push((rel, n));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn every_crypto_seal_and_open_call_site_is_accounted_for() {
    let mut expected: Vec<(String, usize)> = EXPECTED
        .iter()
        .map(|(p, n)| ((*p).to_string(), *n))
        .collect();
    expected.sort();
    assert_eq!(
        scan(),
        expected,
        "a `crypto::seal(`/`crypto::open(` call site appeared (or \
         vanished) outside sealed_columns::SEALED_COLUMNS's own \
         reseal/probe functions, or EXPECTED above is stale -- register \
         the column (or, for a call that is not a column, update \
         EXPECTED) before this passes"
    );
}

// ── Review fix round 1 (H3): schema-driven completeness check ────────────

/// Every `(table, column)` in the migrated schema whose column name
/// ends in `_enc` or `_sealed`, read directly from `sqlite_master` and
/// each table's own `PRAGMA table_info` -- not from any hand-written
/// list. `master_key_sentinel.sealed` falls outside this rule on its
/// own: its column is named `sealed`, with no leading `_`, since it is
/// resealed unconditionally and is not a registered column at all (see
/// the module doc) -- no separate exclusion is needed for it.
fn schema_sealed_columns(conn: &crate::sql::Connection) -> Vec<(String, String)> {
    let mut tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .expect("prepare table list")
        .query_map([], |r| r.get::<_, String>(0))
        .expect("query table list")
        .collect::<Result<_, _>>()
        .expect("collect table names");
    tables.sort();

    let mut found = Vec::new();
    for table in tables {
        let columns: Vec<String> = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .expect("prepare table_info")
            .query_map([], |r| r.get::<_, String>(1))
            .expect("query table_info")
            .collect::<Result<_, _>>()
            .expect("collect column names");
        for column in columns {
            if column.ends_with("_enc") || column.ends_with("_sealed") {
                found.push((table.clone(), column));
            }
        }
    }
    found.sort();
    found
}

/// The registry's own `(table, column)` set, sorted the same way
/// [`schema_sealed_columns`] is, for a direct comparison.
fn registered_columns() -> Vec<(String, String)> {
    let mut registered: Vec<(String, String)> = crate::sealed_columns::SEALED_COLUMNS
        .iter()
        .map(|c| (c.table.to_string(), c.column.to_string()))
        .collect();
    registered.sort();
    registered
}

/// **The primary completeness guard (review fix round 1, H3).** Runs
/// every migration against a fresh in-memory database, then asserts
/// the schema's own `*_enc`/`*_sealed` columns are exactly
/// `SEALED_COLUMNS`'s 13 entries -- not a hand-maintained count of call
/// sites, but the schema itself. A migration that adds a sealed column
/// without registering it, or a registry entry whose column no longer
/// exists, fails here regardless of how the column is sealed or
/// opened in code.
///
/// Mutation: see
/// [`schema_scan_catches_an_unregistered_enc_column`] below, which
/// proves this comparison actually notices a column the registry does
/// not list, by injecting one onto the same migrated schema.
#[test]
fn every_enc_or_sealed_column_in_the_schema_is_registered() {
    let mut conn = crate::sql::Connection::open_in_memory().expect("open in-memory db");
    crate::migrations::run(&mut conn).expect("run migrations");

    assert_eq!(
        schema_sealed_columns(&conn),
        registered_columns(),
        "every `*_enc`/`*_sealed` column in the migrated schema must have \
         exactly one entry in sealed_columns::SEALED_COLUMNS -- a column \
         missing here is unregistered (K08 will never reseal it, and the \
         startup key check will never probe it), and an entry with no \
         matching column here is stale and should be removed"
    );
}

/// Mutation proof for [`every_enc_or_sealed_column_in_the_schema_is_registered`]:
/// adds a `*_enc` column to a real, migrated table -- the same shape a
/// forgetful future migration would -- without touching
/// `SEALED_COLUMNS`, and asserts the schema scan and the registry now
/// disagree. Before H3 (the call-site text scan alone), nothing any
/// test ran would have noticed this column at all.
#[test]
fn schema_scan_catches_an_unregistered_enc_column() {
    let mut conn = crate::sql::Connection::open_in_memory().expect("open in-memory db");
    crate::migrations::run(&mut conn).expect("run migrations");
    conn.execute(
        "ALTER TABLE smtp_config ADD COLUMN imap_password_enc BLOB",
        [],
    )
    .expect("inject an unregistered *_enc column");

    assert_ne!(
        schema_sealed_columns(&conn),
        registered_columns(),
        "the schema scan must notice a *_enc column the registry does not list"
    );
}
