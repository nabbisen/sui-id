//! `0.99.0` stage 1 follow-up §3.2: no two tests in this suite bind the
//! same port. `key_rotation.rs` and `o2a_cli_registry.rs` once both
//! bound port 18817 for two different spawned servers; under CI's
//! parallel scheduling the second bind can lose the race, failing a
//! test that changed nothing (CI run `48465950660`, attempt 1). This
//! scans every source file here for the two ways a test writes its own
//! port -- `127.0.0.1:<port>` and `config(<port>)` -- and fails, naming
//! both places, the first time one is written twice.

use std::path::{Path, PathBuf};

/// Values the two patterns below also catch that are never a server's
/// own bound port, so a real repeat of one is not a collision:
/// - `0`: "let the OS pick one" -- never the same bind twice *by
///   construction*, so a literal repeat of `0` itself is never the
///   collision this check exists to catch.
/// - `8801`: the shipped config sample's own default address
///   (`cli/handlers.rs:1567`, `runtime/config.rs:275`). Every test here
///   writes it only as a `replace` *source* --
///   `.replace("127.0.0.1:8801", "127.0.0.1:<port>")` -- never as the
///   port it actually serves on.
/// - `49152`, `51234`: RFC 095's two fixed loopback-port-matching
///   values (`architecture.md:197-199`), asserted only as redirect-URI
///   and origin-cache strings against an in-process `test_app()` in
///   `r095_m3_stage1b_loopback_port_matching.rs` and
///   `r095_m3_stage1_registration_validation.rs`. No TCP listener is
///   ever bound to either.
const NOT_A_BIND_PORT: &[u16] = &[0, 8801, 49152, 51234];

/// A port whose every occurrence is confined to one named file is a
/// rewrite within that file's own test(s), not a cross-test collision
/// -- but only for the port named here, not as a general rule: two
/// tests in the *same* file binding the same port is exactly the K03
/// bug this check also exists to catch (`key_rotation.rs` once wrote
/// `18823` twice, for two different tests).
///
/// `o2a_cli_registry.rs`'s `bare_config_serves_and_prints_no_notice`
/// reads the config its own `Home::config()` just wrote at port 18816
/// and replaces that address with a different one before serving --
/// the second occurrence is a `replace` source, consumed before any
/// server starts, never a second bind.
///
/// `metrics_listener.rs`'s two real-process tests each bind one address
/// once and then write it again only as a request target or an
/// occupying bind against that same, single bind -- `the_wiring_...`
/// owns 18960 (its main listener) and 18961 (its own metrics listener);
/// `an_occupied_own_address_stops_startup` owns 18962 and 18963, its
/// own disjoint pair, so the two tests never share a port between them.
const INTRA_FILE_REWRITE: &[(u16, &str)] = &[
    (18816, "o2a_cli_registry.rs"),
    (18960, "metrics_listener.rs"),
    (18961, "metrics_listener.rs"),
    (18962, "metrics_listener.rs"),
    (18963, "metrics_listener.rs"),
];

fn e2e_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e")
}

fn rs_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {dir:?}: {e}")) {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            rs_files_under(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every digit run immediately after `prefix` on `line`, each parsed as
/// a port.
fn ports_after(line: &str, prefix: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find(prefix) {
        let after = &rest[at + prefix.len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(port) = digits.parse::<u16>() {
            ports.push(port);
        }
        rest = after;
    }
    ports
}

/// Every port this file writes as `127.0.0.1:<port>` or `config(<port>)`,
/// each with its 1-indexed line.
fn ports_in(text: &str) -> Vec<(u16, usize)> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for port in ports_after(line, "127.0.0.1:") {
            found.push((port, i + 1));
        }
        for port in ports_after(line, ".config(") {
            found.push((port, i + 1));
        }
    }
    found
}

#[test]
fn every_e2e_port_is_bound_by_at_most_one_test() {
    let mut files = Vec::new();
    rs_files_under(&e2e_dir(), &mut files);
    assert!(files.len() > 20, "sanity: found too few files: {files:?}");

    let mut by_port: std::collections::BTreeMap<u16, Vec<(String, usize)>> = Default::default();
    for path in &files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let name = path
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        for (port, line) in ports_in(&text) {
            by_port.entry(port).or_default().push((name.clone(), line));
        }
    }

    let mut violations = Vec::new();
    for (port, locations) in &by_port {
        if locations.len() < 2 || NOT_A_BIND_PORT.contains(port) {
            continue;
        }
        if let Some((_, file)) = INTRA_FILE_REWRITE.iter().find(|(p, _)| p == port)
            && locations.iter().all(|(f, _)| f == file)
        {
            continue;
        }
        let where_: Vec<String> = locations.iter().map(|(f, l)| format!("{f}:{l}")).collect();
        violations.push(format!("{port} written at {}", where_.join(", ")));
    }

    assert!(
        violations.is_empty(),
        "a port is written by more than one e2e test (give each its own, \
         unused elsewhere in crates/*/tests and crates/*/src):\n{}",
        violations.join("\n")
    );
}
