//! RFC 155 §3 F18/F29: `user_totp::seed_enabled` enables a factor with no
//! step-up and no audit record — `contracts/write-authority.toml`'s own
//! comment says "the web path must never reach this entry," but nothing
//! enforced that before this test. Dev-mode startup seeding
//! (`crates/sui-id/src/runtime/dev_mode.rs`) is the one legitimate
//! production caller; in the shape of `r096_b2_stage4_c17_scope.rs`, this
//! test is what makes that more than a comment.
//!
//! **Matches the bare identifier `seed_enabled`, not the qualified path**
//! (F29): a qualified-string match (`user_totp::seed_enabled`) is bypassed
//! by a braced import (`use ...::user_totp::{seed_enabled};` then a bare
//! `seed_enabled(...)` call) or an aliased one (`use ...::user_totp as t;`
//! then `t::seed_enabled(...)`) — neither spells the qualified string this
//! test used to look for, and both would call the real command unnoticed.
//! `contains_whole_identifier` (the same whole-identifier match
//! `r096_b2_stage6_c18_c20_scope.rs` uses) catches both: an aliased call
//! still contains the bare word `seed_enabled`, and a braced-import call
//! is nothing but that word.
//!
//! Matching the bare identifier instead of the qualified path also means
//! the function's own definition now matches too — unlike the qualified
//! search, which (as the previous version of this comment noted) never
//! found the definition, since within its own module the function calls
//! itself unqualified. `sui-id-store/src/repos/user_totp.rs` is allowed
//! for exactly that reason, alongside `dev_mode.rs`, the one legitimate
//! caller.
//!
//! The three crate-internal `tests.rs`-sibling callers (fixtures under
//! `sui-id-core/src/.../tests.rs`) are genuine callers of this same
//! function, but excluded the same way `r096_b1_stage10b_f03_scope.rs`
//! excludes test files — they are `#[cfg(test)]` fixtures, not reachable
//! from an HTTP handler.
//!
//! **Scope.** `crates/*/src`, every crate.

use std::path::{Path, PathBuf};

const FORBIDDEN_NAME: &str = "seed_enabled";

/// Its own definition, and its one legitimate production caller;
/// anything else naming the identifier is the violation this test
/// exists to catch.
const ALLOWED_FILES: &[&str] = &[
    "sui-id/src/runtime/dev_mode.rs",
    "sui-id-store/src/repos/user_totp.rs",
];

fn crates_dir() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is always this crate's own root
    // (`crates/sui-id`), the Cargo.toml the `e2e` test binary belongs
    // to, regardless of where under `tests/` this file lives.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .canonicalize()
        .expect("crates/ directory (one level up from crates/sui-id)")
}

/// `true` for a path this test does not treat as production source: a
/// `tests` directory component anywhere under `src/`, or a sibling test
/// file named `tests.rs` / `tests_*.rs`.
fn is_test_file(path: &Path) -> bool {
    if path
        .components()
        .any(|c| c.as_os_str() == std::ffi::OsStr::new("tests"))
    {
        return true;
    }
    match path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) => stem == "tests" || stem.starts_with("tests_"),
        None => false,
    }
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") && !is_test_file(&path) {
            out.push(path);
        }
    }
}

/// `true` if `name` occurs in `text` as a whole identifier -- neither
/// side of the match is an identifier character (`[A-Za-z0-9_]`). Plain
/// `str::contains` is not enough: a longer identifier that merely
/// contains `seed_enabled` as a substring (there is none today, but
/// nothing stops one being added later) would be a false positive the
/// same way `delete_federation_provider` was for
/// `r096_b2_stage6_c18_c20_scope.rs`.
fn contains_whole_identifier(text: &str, name: &str) -> bool {
    let is_ident_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = text.as_bytes();
    let needle = name.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(name) {
        let at = start + rel;
        let before_ok = at == 0 || !is_ident_char(bytes[at - 1]);
        let after = at + needle.len();
        let after_ok = after >= bytes.len() || !is_ident_char(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = at + 1;
    }
    false
}

/// `path`, relative to `crates/`, with OS-native separators normalized
/// to `/` so the comparison against [`ALLOWED_FILES`] is portable.
fn crate_relative(path: &Path, crates: &Path) -> String {
    path.strip_prefix(crates)
        .expect("path under crates/")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

#[test]
fn seed_enabled_is_called_only_from_dev_mode_startup_seeding() {
    let crates = crates_dir();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("read crates/ dir") {
        let entry = entry.expect("dir entry");
        let src = entry.path().join("src");
        if src.is_dir() {
            rs_files(&src, &mut files);
        }
    }
    assert!(
        !files.is_empty(),
        "expected to scan at least one crate's src/ under crates/"
    );

    let mut hits: Vec<String> = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read .rs file");
        if contains_whole_identifier(&text, FORBIDDEN_NAME) {
            hits.push(crate_relative(path, &crates));
        }
    }
    hits.sort();

    let mut expected: Vec<String> = ALLOWED_FILES.iter().map(|s| s.to_string()).collect();
    expected.sort();

    assert_eq!(
        hits, expected,
        "RFC 155 §3 F18/F29: `{FORBIDDEN_NAME}` must appear in production source only \
         in its own definition and its one legitimate caller ({ALLOWED_FILES:?}) -- \
         write-authority.toml's own comment says the web path must never reach this \
         entry. A new caller anywhere else, including under `crates/sui-id/src/http/`, \
         a braced import, or an aliased module path, would show up here. Found: {hits:#?}"
    );
}
