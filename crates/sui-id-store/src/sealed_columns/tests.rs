//! Held finding R: the registry's own completeness check. A scan for
//! `crypto::seal(`/`crypto::open(` call sites, outside tests and the
//! sentinel, must find exactly what `EXPECTED` below says -- no more,
//! no less. A column sealed through a bare, unqualified `seal(`/`open(`
//! (no `crypto::` prefix) would be invisible to this scan; this crate's
//! own call sites were normalized to the qualified form for exactly
//! this reason (held finding R's own fix round) -- a new sealed column
//! must follow that convention, or this test cannot see it either.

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
        "crates/sui-id-store/src/repos/federation_login_attempt.rs",
        4,
    ),
    ("crates/sui-id-store/src/repos/federation_mfa_pending.rs", 2),
    ("crates/sui-id-store/src/repos/federation_provider.rs", 5),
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
    ("crates/sui-id-store/src/repos/user_totp.rs", 10),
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
