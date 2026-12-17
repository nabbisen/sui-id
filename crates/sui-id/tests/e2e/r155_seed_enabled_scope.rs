//! RFC 155 §3 F18: `user_totp::seed_enabled` enables a factor with no
//! step-up and no audit record — `contracts/write-authority.toml`'s own
//! comment says "the web path must never reach this entry," but nothing
//! enforced that before this test. Dev-mode startup seeding
//! (`crates/sui-id/src/runtime/dev_mode.rs`) is the one legitimate
//! production caller; in the shape of `r096_b2_stage4_c17_scope.rs`, this
//! test is what makes that more than a comment.
//!
//! The scan matches the qualified path `user_totp::seed_enabled`, not the
//! bare function name: `r096_b2_stage5b_login_buttons.rs` defines its own,
//! unrelated local test helper also named `seed_enabled`, which a bare-name
//! search would wrongly catch. The three crate-internal `tests.rs`-sibling
//! callers (fixtures under `sui-id-core/src/.../tests.rs`) are genuine
//! callers of this same function, but excluded the same way
//! `r096_b1_stage10b_f03_scope.rs` excludes test files — they are
//! `#[cfg(test)]` fixtures, not reachable from an HTTP handler.
//!
//! **Scope.** `crates/*/src`, every crate — the command's own definition
//! lives in `sui-id-store`, but the definition site is never matched here:
//! within its own module the function is called unqualified (`seed_enabled`,
//! not `user_totp::seed_enabled`), so the qualified search naturally finds
//! only call sites, not the definition.

use std::path::{Path, PathBuf};

const FORBIDDEN_NAME: &str = "user_totp::seed_enabled";

/// Exactly this one file; anything else naming the qualified call is the
/// violation this test exists to catch.
const ALLOWED_FILES: &[&str] = &["sui-id/src/runtime/dev_mode.rs"];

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
        if text.contains(FORBIDDEN_NAME) {
            hits.push(crate_relative(path, &crates));
        }
    }
    hits.sort();

    let mut expected: Vec<String> = ALLOWED_FILES.iter().map(|s| s.to_string()).collect();
    expected.sort();

    assert_eq!(
        hits, expected,
        "RFC 155 §3 F18: `{FORBIDDEN_NAME}` must appear in production source only \
         in its one legitimate caller ({ALLOWED_FILES:?}) -- write-authority.toml's \
         own comment says the web path must never reach this entry. A new caller \
         anywhere else, including under `crates/sui-id/src/http/`, would show up \
         here. Found: {hits:#?}"
    );
}
