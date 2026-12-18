//! RFC 155 F23: no inline event-handler attribute (`onsubmit=`,
//! `onclick=`, and so on) anywhere under `crates/sui-id-web/src`. The
//! server's `Content-Security-Policy: script-src 'self'` (no
//! `'unsafe-inline'`, no `'unsafe-hashes'`) blocks every one of these
//! the same way it blocks an inline `<script>` block, so a form built
//! with one submits unconfirmed in a real browser -- the defect F23
//! found in four forms, none of which had ever shown a dialog since
//! the policy first shipped (`git log -S`). A confirming form carries
//! `data-confirm="MESSAGE"` instead; `/static/confirm.js` reads it.

use std::fs;
use std::path::Path;

fn src_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every `.rs` source under `src`, skipping `tests.rs`, anything under
/// a `tests/` directory, and this module's own file, which quotes the
/// very pattern it scans for. The name is the path relative to `src`.
fn all_sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir)
            .expect("read src dir")
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "tests") {
                    continue;
                }
                walk(&path, root, out);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && path
                    .file_name()
                    .is_some_and(|n| n != "tests.rs" && n != "no_inline_handlers.rs")
            {
                let name = path
                    .strip_prefix(root)
                    .expect("under src")
                    .to_string_lossy()
                    .into_owned();
                let src = fs::read_to_string(&path).expect("read source");
                out.push((name, src));
            }
        }
    }
    let root = src_dir();
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

/// Line numbers (1-based) of any inline event-handler attribute --
/// `on` followed by one or more lowercase letters, then `=` -- such as
/// `onsubmit=`, `onclick=`, `onchange=`. Matches the attribute name
/// only, not any occurrence of "on" elsewhere (e.g. in text or a
/// different attribute name), by requiring it to start right after a
/// word boundary (whitespace or `<`) and to be followed immediately by
/// `=`.
fn inline_handler_lines(src: &str) -> Vec<usize> {
    let mut hits = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut pos = 0;
        while let Some(found) = line[pos..].find("on") {
            let start = pos + found;
            let before_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            if before_ok {
                let rest = &line[start + 2..];
                let letters_end = rest
                    .find(|c: char| !c.is_ascii_lowercase())
                    .unwrap_or(rest.len());
                if letters_end > 0 && rest.as_bytes().get(letters_end) == Some(&b'=') {
                    hits.push(i + 1);
                }
            }
            pos = start + 2;
        }
    }
    hits
}

#[test]
fn no_inline_event_handler_attribute_anywhere_under_src() {
    let mut offenders = Vec::new();
    for (name, src) in all_sources() {
        for line in inline_handler_lines(&src) {
            offenders.push(format!("{name}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "inline event-handler attribute(s) found (CSP's script-src 'self' blocks every one):\n{}",
        offenders.join("\n")
    );
}
