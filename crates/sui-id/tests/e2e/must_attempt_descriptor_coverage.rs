//! Every `MustAttemptDescriptor` in source has a real-writer test naming
//! its row's actor, target and required attributes.
//!
//! `must_attempt_descriptor_names()` does not re-type that set by hand:
//! it scans `crates/` for the one syntactic shape an instantiation takes
//! (`= MustAttemptDescriptor { .. name: "..." .. }`), as opposed to the
//! type's own struct definition (`pub struct MustAttemptDescriptor {`) or
//! a function's return type (`-> &'static MustAttemptDescriptor {`), both
//! of which also contain the bare substring `MustAttemptDescriptor {`. A
//! new descriptor with no entry in `GUARDED` below makes this test fail,
//! rather than silently passing with one fewer thing checked than exists.

use super::r120_routes::repo_root;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `(event name, where its real-writer test lives)`. Each right-hand side
/// is a pointer for a reader, not something this test parses — the
/// assertion below only compares names.
const GUARDED: &[(&str, &str)] = &[
    (
        "auth.federation.mfa_rejected",
        "commands::tests::runner::federation::f03_rejected_still_pending_writes_an_audit_row_naming_the_account",
    ),
    (
        "auth.federation.mfa_exhausted",
        "commands::tests::runner::federation::f03_attempts_exhausted_writes_an_audit_row_naming_the_account",
    ),
    (
        "auth.federation.mfa_invalidated",
        "commands::tests::runner::federation::f03_invalidated_writes_an_audit_row_naming_the_account",
    ),
    (
        "auth.federation.mfa_success",
        "commands::tests::runner::federation::f03_promoted_writes_an_audit_row_naming_the_account",
    ),
    (
        "auth.federation.mfa_required",
        "e2e::federation_fail_closed::fed_mfa_required_audit_row_names_the_account_and_provider",
    ),
    (
        "auth.federation.signin.upstream_failure",
        "http::federation_attempt_terminalize::tests::each_reason_terminalizes_and_records_its_own_event_name",
    ),
    (
        "auth.federation.takeover_blocked",
        "http::federation_attempt_terminalize::tests::each_reason_terminalizes_and_records_its_own_event_name",
    ),
    (
        "auth.federation.link_required",
        "http::federation_attempt_terminalize::tests::each_reason_terminalizes_and_records_its_own_event_name",
    ),
    (
        "auth.federation.signin.denied",
        "http::federation_attempt_terminalize::tests::each_reason_terminalizes_and_records_its_own_event_name",
    ),
    (
        "auth.step_up.federated_refused",
        "http::federation_attempt_terminalize::tests::each_reason_terminalizes_and_records_its_own_event_name",
    ),
    (
        "oauth2.exchange_code.user_revoked",
        "e2e::auth_flow_integrity::exchange_code_rejected_when_user_disabled_before_exchange",
    ),
    (
        "token.introspect",
        "e2e::r094_cycle_j_stage10_r1_must_attempt::introspect_records_the_event_naming_the_client",
    ),
    (
        "token.revoke",
        "e2e::r094_cycle_j_stage10_r1_must_attempt::revoke_records_the_event_when_nothing_is_broken",
    ),
    (
        "audit.chain.verification_failed",
        "audit_chain::tests::a_could_not_verify_result_writes_an_audit_row_naming_the_limit_and_detail",
    ),
];

fn guarded_names() -> BTreeSet<String> {
    GUARDED.iter().map(|(name, _)| name.to_string()).collect()
}

fn must_attempt_descriptor_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut stack = vec![repo_root().join("crates")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if file_name == "target" || file_name == "tests" {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !file_name.ends_with(".rs") {
                continue;
            }
            if file_name == "tests.rs" || file_name.starts_with("tests_") {
                continue;
            }
            scan_file(&path, &mut names);
        }
    }
    names
}

fn scan_file(path: &Path, names: &mut BTreeSet<String>) {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let needle = "MustAttemptDescriptor {";
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find(needle) {
        let pos = search_from + rel;
        search_from = pos + needle.len();
        // An instantiation (`static X: MustAttemptDescriptor =
        // MustAttemptDescriptor { .. }` or `MustAttemptDescriptor { .. }`
        // as an inline expression) is always preceded by `=`. The
        // struct's own definition and a function's `-> &'static
        // MustAttemptDescriptor` return type are not.
        if !text[..pos].trim_end().ends_with('=') {
            continue;
        }
        let window_end = (pos + 2000).min(text.len());
        let window = &text[pos..window_end];
        let name = window
            .split("name:")
            .nth(1)
            .and_then(|rest| rest.trim_start().strip_prefix('"'))
            .and_then(|rest| rest.split_once('"'))
            .map(|(name, _)| name.to_owned())
            .unwrap_or_else(|| {
                panic!("a MustAttemptDescriptor instantiation with no name: field found in {}, byte {pos}", path.display())
            });
        names.insert(name);
    }
}

#[test]
fn every_must_attempt_descriptor_in_source_has_a_guard_test() {
    let found = must_attempt_descriptor_names();
    let guarded = guarded_names();
    let unguarded: Vec<_> = found.difference(&guarded).collect();
    assert!(
        unguarded.is_empty(),
        "these MustAttemptDescriptor names exist in source with no entry \
         in GUARDED (add a real-writer test asserting name, actor, target \
         and required attributes, then list it here): {unguarded:?}"
    );
    let stale: Vec<_> = guarded.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "GUARDED names a descriptor no longer found in source (renamed or \
         removed — update this list): {stale:?}"
    );
}

#[test]
fn the_repo_root_resolves_to_a_real_crates_directory() {
    let crates_dir: PathBuf = repo_root().join("crates");
    assert!(crates_dir.is_dir(), "{}", crates_dir.display());
}
