//! RFC 147 §1 and §2, and RFC 144 (Refresh, §3): source scans over
//! `crates/sui-id-web/src/pages`'s top-level files (not its test
//! subdirectories, e.g. `clients/tests.rs`, which hold assertions,
//! not markup), that fail the moment a future page regresses a
//! repair — not just the sites each RFC measured.

use std::fs;
use std::path::Path;

fn pages_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pages")
}

/// Every page source under `src/pages`, **including its subdirectories**
/// (`settings/`, `me_security/`, `setup/` hold 18 pages), skipping test
/// files: a file named `tests.rs`, anything under a `tests/` directory,
/// and this module's own source, which quotes the very literals it scans
/// for. The name is the path relative to `src/pages`.
fn page_sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir)
            .expect("read pages dir")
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
                    .is_some_and(|n| n != "tests.rs" && n != "repair_checks.rs")
            {
                let name = path
                    .strip_prefix(root)
                    .expect("under pages")
                    .to_string_lossy()
                    .into_owned();
                let src = fs::read_to_string(&path).expect("read page source");
                out.push((name, src));
            }
        }
    }
    let root = pages_dir();
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

// ── §1: every primary action has a visible label ──────────────────────────

/// Scans forward from each `button__icon` (an icon inside a button) to the
/// nearest closing `</a>` or `</button>`, whichever comes first, and
/// requires a `{t.` interpolation in between: the visible label. An
/// `aria-label=t.…` attribute (no braces) does not count, so an icon with
/// only an accessible name is exactly what this rejects.
fn icons_without_a_label(src: &str) -> Vec<usize> {
    let mut bad = vec![];
    let mut search_from = 0usize;
    while let Some(rel) = src[search_from..].find("button__icon") {
        let pos = search_from + rel;
        let close_a = src[pos..].find("</a>").map(|i| pos + i);
        let close_button = src[pos..].find("</button>").map(|i| pos + i);
        let close = match (close_a, close_button) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => src.len(),
        };
        if !src[pos..close].contains("{t.") {
            bad.push(src[..pos].matches('\n').count() + 1);
        }
        search_from = pos + "button__icon".len();
    }
    bad
}

#[test]
fn every_button_icon_has_a_visible_label() {
    for (name, src) in page_sources() {
        let bad = icons_without_a_label(&src);
        assert!(
            bad.is_empty(),
            "{name}: button__icon with no visible {{t.…}} label, at line(s) {bad:?}"
        );
    }
}

/// Every button, and every link drawn as one, whose content holds no
/// word: no letter and no interpolation outside its inner tags. The
/// check above starts from the `button__icon` class, so a bare `"+"`
/// without that class needs this one.
fn buttons_without_a_word(src: &str) -> Vec<usize> {
    let mut bad = vec![];
    for (open, close) in [("<button", "</button>"), ("<a ", "</a>")] {
        for (pos, _) in src.match_indices(open) {
            let Some(end) = src[pos..].find(close).map(|i| pos + i) else {
                continue;
            };
            let element = &src[pos..end];
            // The opening tag ends at the first `>` outside a string and
            // outside braces, so `=move |_| a > b` cannot end it early.
            let (mut depth, mut quoted, mut tag_end) = (0i32, false, None);
            for (i, c) in element.char_indices() {
                match c {
                    '"' => quoted = !quoted,
                    '{' | '(' if !quoted => depth += 1,
                    '}' | ')' if !quoted => depth -= 1,
                    '>' if !quoted && depth == 0 => {
                        tag_end = Some(i + 1);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(tag_end) = tag_end else { continue };
            let (tag, content) = element.split_at(tag_end);
            if open == "<a " && !tag.contains("button") {
                continue;
            }
            // Drop the tags inside, so an attribute's text is not a word.
            let mut in_tag = false;
            let says_something = content.chars().any(|c| {
                match c {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ => {}
                }
                !in_tag && (c == '{' || c.is_alphabetic())
            });
            if !says_something {
                bad.push(src[..pos].matches('\n').count() + 1);
            }
        }
    }
    bad
}

#[test]
fn every_button_says_a_word() {
    let mut seen = 0usize;
    for (name, src) in page_sources() {
        seen += src.matches("<button").count();
        let bad = buttons_without_a_word(&src);
        assert!(
            bad.is_empty(),
            "{name}: a button with no word in it, at line(s) {bad:?}"
        );
    }
    assert!(seen > 20, "the scan read only {seen} buttons");
}

/// The icon-only button is retired, not only labelled: `.button--icon` was
/// a fixed 32px circle, and the label N1 put inside it wrapped one
/// character per line (found in 0.92.0's N2a walk). Neither a page nor the
/// stylesheet may use the class again.
#[test]
fn the_icon_only_button_class_is_retired() {
    let retired = ["button", "--icon"].concat();
    for (name, src) in page_sources() {
        assert!(
            !src.contains(&retired),
            "{name}: uses the retired `{retired}` class"
        );
    }
    assert!(
        !crate::components::components_css().contains(&retired),
        "the stylesheet defines the retired `{retired}` class"
    );
}

// ── §2: every `empty_state(…, None)` call is on the named, reasoned list ──

/// The balanced-paren argument text of the call whose `(` sits at
/// `open_paren`.
fn call_args(src: &str, open_paren: usize) -> &str {
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut i = open_paren;
    loop {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open_paren + 1..i];
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// Splits `args` on its top-level commas (depth 0 relative to `args`
/// itself), so `Some(("/path", t.label))` is one argument, not three.
fn top_level_args(args: &str) -> Vec<&str> {
    let mut parts = vec![];
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in args.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(args[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(args[start..].trim());
    parts
}

/// Every `empty_state(message, None)` call's line and own `message`
/// argument, for a bare literal `None` second argument — not a
/// conditional that merely evaluates to `None` sometimes, which
/// several pages already pass deliberately (confirmed below).
fn bare_none_empty_state_calls(src: &str) -> Vec<(usize, String)> {
    let mut found = vec![];
    let mut search_from = 0usize;
    while let Some(rel) = src[search_from..].find("empty_state(") {
        let name_pos = search_from + rel;
        let open_paren = name_pos + "empty_state".len();
        let args = call_args(src, open_paren);
        let parts = top_level_args(args);
        if parts.len() >= 2 && parts[1] == "None" {
            found.push((
                src[..name_pos].matches('\n').count() + 1,
                parts[0].to_owned(),
            ));
        }
        search_from = open_paren + 1;
    }
    found
}

#[test]
fn every_bare_none_empty_state_is_on_the_named_list() {
    // RFC 147 §2's own reasoned exception: an empty audit log has no
    // next step, since nothing a user does produces one. RFC 150 §2's
    // retired-names list is the same shape -- a retired or released
    // name is a side effect of a rename or a deletion elsewhere, never
    // something added directly, so an empty list has no action to
    // offer either.
    //
    // Named by the call's own `message` argument, not by which file
    // it is in: `users.rs` holds both this reasoned exception
    // (`t.retired_names_empty`) and the main list's own
    // `empty_state(t.empty_users, ..)`, whose `None` leg is a
    // conditional (`if can_write { Some(..) } else { None }`), never
    // this bare-`None` shape -- allowing the whole file would also
    // wave through the main list losing its "add a user" action to a
    // bare `None`, which is exactly what this test exists to catch.
    // RFC 104 fix round 2, item 4: `t.empty_audit_no_match` is the same
    // reasoned exception as `t.empty_audit` -- a filter or cursor that
    // matches nothing has no action to offer either.
    const ALLOWED: &[&str] = &[
        "t.empty_audit",
        "t.empty_audit_no_match",
        "t.retired_names_empty",
    ];

    for (name, src) in page_sources() {
        for (line, message) in bare_none_empty_state_calls(&src) {
            assert!(
                ALLOWED.contains(&message.as_str()),
                "{name}:{line}: a new bare `empty_state({message}, None)` needs a reason \
                 added to this test's ALLOWED list, same as t.empty_audit's"
            );
        }
    }
}

/// RFC 147 §2's own confirmation: these already pass a real action
/// (not a bare `None`), so the fix needed was in `federation_providers.rs`
/// and `signing_keys.rs` alone. `users.rs` moved to the other test's
/// `ALLOWED` list once RFC 150 §2 gave it a second, actionless
/// `empty_state` call (the retired-names list) alongside this one.
#[test]
fn pages_the_rfc_says_already_pass_an_action_do() {
    for name in ["clients.rs", "dashboard.rs"] {
        let src = fs::read_to_string(pages_dir().join(name)).expect("read page source");
        assert!(
            src.contains("empty_state("),
            "{name}: expected an empty_state( call to confirm against"
        );
        assert!(
            bare_none_empty_state_calls(&src).is_empty(),
            "{name}: expected no bare `None` call, since the RFC says this page already \
             passes an action"
        );
    }
    let passkey_src = fs::read_to_string(pages_dir().join("me_security").join("passkey.rs"))
        .expect("read me_security/passkey.rs");
    assert!(passkey_src.contains("empty_state("));
    assert!(bare_none_empty_state_calls(&passkey_src).is_empty());
}

// ── RFC 144 (Refresh, §3): no placeholder carries guidance ────────────────

/// No page sets a `placeholder=` attribute. RFC 144's refresh: a
/// placeholder reads as text already typed, and disappears the
/// moment typing begins, which is when an uncertain reader most
/// wants the guidance. Every field's guidance now lives in visible
/// `field__hint` text instead.
#[test]
fn no_page_sets_a_placeholder_attribute() {
    for (name, src) in page_sources() {
        let lines: Vec<usize> = src
            .match_indices("placeholder=")
            .map(|(pos, _)| src[..pos].matches('\n').count() + 1)
            .collect();
        assert!(
            lines.is_empty(),
            "{name}: placeholder= attribute at line(s) {lines:?} — RFC 144 moves \
             every field's guidance to visible field__hint text instead"
        );
    }
}

/// The stylesheet carries no `::placeholder` rule either — RFC 144 N2a's
/// interim one (`--fg-muted` on a vanishing placeholder) is deleted along
/// with the attribute it styled.
#[test]
fn components_css_has_no_placeholder_rule() {
    assert!(
        !crate::components::components_css().contains("::placeholder"),
        "the stylesheet still defines a ::placeholder rule, but no page sets \
         the attribute it would style"
    );
}

// ── An audit table's header heads every cell its rows render ───────────────

/// The user detail page once headed the audit page's six-cell rows with
/// three columns, so a UUID sat under *Action* and the action under
/// *Outcome* (found in 0.92.0's N2b walk). Both tables now take their header
/// from `audit_table_head`; this checks that it and a rendered row each have
/// `AUDIT_COLUMNS` cells.
#[test]
fn the_audit_header_heads_every_cell_of_an_audit_row() {
    use super::audit::{AUDIT_COLUMNS, audit_row_view, audit_table_head};
    let t = sui_id_i18n::Locale::En.strings();
    let entry = sui_id_shared::api::AuditLogEntryDto {
        at: chrono::Utc::now(),
        actor: None,
        actor_name: None,
        action: "user.create".into(),
        target: Some("00000000-0000-0000-0000-000000000000".into()),
        result: "ok".into(),
        note: None,
        target_name: None,
    };
    let head = super::common::render(|| audit_table_head(t));
    let row = super::common::render(|| audit_row_view(t, entry));
    // `<th ` or `<th>`, not `<thead`.
    let cells = |html: &str, tag: &str| {
        html.matches(&format!("<{tag} ")).count() + html.matches(&format!("<{tag}>")).count()
    };
    assert_eq!(cells(&head, "th"), AUDIT_COLUMNS, "header cells: {head}");
    assert_eq!(cells(&row, "td"), AUDIT_COLUMNS, "row cells: {row}");
}

/// RFC 104 Evidence 11: the copyable row identifier carries the event's
/// *code*, never its label — a label is Rust-side text, not a value the
/// audit log's own filter (which matches `action LIKE ...` in SQL) or a
/// CSV export, which both read straight off the stored row, could ever
/// see anyway; this is the one place a label could leak in by habit.
#[test]
fn the_copied_row_identifier_carries_the_code_not_the_label() {
    use super::audit::audit_row_view;
    let t = sui_id_i18n::Locale::En.strings();
    let entry = sui_id_shared::api::AuditLogEntryDto {
        at: chrono::Utc::now(),
        actor: None,
        actor_name: None,
        action: "user.create".into(),
        target: Some("00000000-0000-0000-0000-000000000000".into()),
        result: "ok".into(),
        note: None,
        target_name: None,
    };
    assert_eq!(
        t.audit_event_label("user.create"),
        Some("User created"),
        "this test's own premise: the label must differ from the code"
    );
    let row = super::common::render(|| audit_row_view(t, entry));
    assert!(
        row.contains("data-copy=\"") && row.contains("user.create"),
        "row must still carry the code: {row}"
    );
    assert!(
        !row.contains("data-copy=\"User created"),
        "the copyable value must not be the label: {row}"
    );
}

// ── A key-value row is a table row, so it sits inside a table ──────────────

/// `kv_row` and its three wrappers render a `<tr>`. Outside a `<tbody>` (the
/// overview and MFA pages once put them in a `<dl>`, or in nothing) the
/// browser drops the cells, and the label and value run together into one
/// line: "Passkeys0Active sessions1" (found in 0.92.0's N2b walk). Every
/// call in a page must follow an open `<tbody>`.
#[test]
fn every_key_value_row_is_inside_a_table_body() {
    const CALLS: [&str; 4] = ["kv_row(", "kv_text(", "kv_code(", "kv_bool_badge("];
    for (name, src) in page_sources() {
        // The helpers' own definitions, and their calls to each other.
        if name == "common.rs" {
            continue;
        }
        let mut bad = vec![];
        for call in CALLS {
            let mut from = 0;
            while let Some(rel) = src[from..].find(call) {
                let pos = from + rel;
                from = pos + call.len();
                // `kv_row(` also matches inside `fn kv_row(` or `use … kv_row`.
                let before = &src[..pos];
                if before.ends_with("fn ")
                    || !before.ends_with(|c: char| !c.is_alphanumeric() && c != '_')
                {
                    continue;
                }
                let open = before.rfind("<tbody>");
                let close = before.rfind("</tbody>");
                if !matches!((open, close), (Some(o), c) if c.is_none_or(|c| o > c)) {
                    bad.push(before.matches('\n').count() + 1);
                }
            }
        }
        bad.sort_unstable();
        assert!(
            bad.is_empty(),
            "{name}: a key-value row outside a <tbody>, at line(s) {bad:?}"
        );
    }
}

/// RFC 149 §5/§6 test 9: `.kv-list` (the unstyled `<dl>` the TOTP/passkey
/// and recovery-link-expiry blocks once used) is gone — both moved onto
/// the key-value table the line above already guards.
#[test]
fn no_kv_list_remains() {
    for (name, src) in page_sources() {
        assert!(
            !src.contains("kv-list"),
            "{name}: still references the retired kv-list class"
        );
    }
}

/// Q3 §6 test 3: every `crate::components::help_details(...)` call's
/// `body` argument — read from the `Strings` source, not re-derived here
/// — has at most three sentences. A period inside a quoted CLI command
/// or an env var name (neither contains one) would otherwise miscount,
/// so this also fails loudly if such a thing is ever added rather than
/// silently undercounting.
#[test]
fn every_help_block_is_at_most_three_sentences() {
    let strings_src = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../sui-id-i18n/src/locale/en.rs"),
    )
    .expect("read en.rs");
    let mut checked = 0usize;
    for (name, src) in page_sources() {
        let mut from = 0usize;
        while let Some(rel) = src[from..].find("crate::components::help_details(") {
            let pos = from + rel;
            // The call's third argument, `t.help_*_body` — scan every
            // `t.help_*` field within the call (the second argument,
            // `t.help_about_*`, is not it) for the one ending `_body`.
            let window_end = (pos + 600).min(src.len());
            let window = &src[pos..window_end];
            let mut search_from = 0usize;
            let mut field = None;
            while let Some(wrel) = window[search_from..].find("t.help_") {
                let start = search_from + wrel + 2; // past "t."
                let end = start
                    + window[start..]
                        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .unwrap_or(0);
                let candidate = &window[start..end];
                search_from = end;
                if candidate.ends_with("_body") {
                    field = Some(candidate.to_owned());
                    break;
                }
            }
            from = pos + 1;
            let no_body_msg =
                format!("{name}: a help_details(...) call has no t.help_*_body argument");
            let field = field.expect(&no_body_msg);
            let marker = format!("{field}: \"");
            let not_found_msg = format!("{name}: {field} not found in en.rs");
            let val_rel = strings_src.find(&marker).expect(&not_found_msg);
            let val_start = val_rel + marker.len();
            let no_close_msg = format!("{name}: {field}'s closing quote not found");
            let val_end_rel = strings_src[val_start..].find("\",\n").expect(&no_close_msg);
            let text = &strings_src[val_start..val_start + val_end_rel];
            let sentences = text.matches(". ").count() + 1;
            assert!(
                sentences <= 3,
                "{name}: {field} has {sentences} sentences (at most three allowed): {text:?}"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 11,
        "expected 11 help blocks (Q3's 9 plus Q4's redirect-uri and additional-scopes blocks, \
         plus RFC 150 §2's rename-methods block, minus the rotation block RFC 152 Q7 moved \
         to help_details_owned — its body is computed, not a string literal, so this census \
         (which only scans help_details(...) calls with a literal t.help_*_body) cannot see \
         it), found {checked} — a page was added, removed, or stopped calling help_details"
    );
}

/// Q3 §6 test 4: every `crate::github_doc_url!("path")` this crate
/// expands resolves to a real file under the repository root; a
/// `"#slug"` immediately following it (in the same `concat!`) resolves
/// to a real heading in that file (mdBook/GitHub's own slug rule:
/// lowercase, drop everything but letters/digits/spaces/hyphens, spaces
/// become hyphens).
/// How many `#anchor`s follow a `github_doc_url!` call today (Q4's review).
/// The operators-split fix (0.100.0) added one (the session-limits help,
/// to `configuration.md#security`, no operator page covering it yet) and
/// dropped two whose anchor only restated the target page's own title
/// (signing-key-rotation.md, backup-and-restore.md): 12 - 2 + 1 = 11.
/// RFC 108 stage 1's fix round 1 moved the session-limits help to its own
/// *Session policy* operator page, with no `#anchor` (the page covers
/// only idle timeout and the session cap, so the whole page is the
/// target) -- the session help then lost its anchor: 11 - 1 = 10.
const ANCHORS_EXPECTED: usize = 10;

#[test]
fn every_learn_more_link_resolves() {
    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("repo root")
    }
    fn slugify(heading: &str) -> String {
        let mut out = String::new();
        for c in heading.chars() {
            let c = c.to_ascii_lowercase();
            // GitHub/mdBook's own rule keeps letters, digits and
            // underscore (found the hard way: "allowed_scopes" keeps
            // its underscore in the real anchor, which an
            // alphanumeric-only check would silently merge away into
            // "allowedscopes" — a false pass, not a real check, until
            // a mismatched href surfaced it).
            if c.is_ascii_alphanumeric() || c == '_' {
                out.push(c);
            } else if (c == ' ' || c == '-') && !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
        }
        while out.ends_with('-') {
            out.pop();
        }
        out
    }
    let root = repo_root();
    let mut checked = 0usize;
    let mut anchors_checked = 0usize;
    for (name, src) in page_sources() {
        let marker = "crate::github_doc_url!(\"";
        let mut from = 0usize;
        while let Some(rel) = src[from..].find(marker) {
            let path_start = from + rel + marker.len();
            let path_end = path_start + src[path_start..].find('"').expect("closing quote");
            let rel_path = &src[path_start..path_end];
            from = path_end + 1;
            checked += 1;
            let file_path = root.join(rel_path);
            let read_msg = format!("{name}: {rel_path}: could not read this doc file");
            let content = fs::read_to_string(&file_path).expect(&read_msg);

            // An anchor, if the very next string literal (skipping
            // whitespace/commas/newlines) starts with '#'.
            let tail = &src[path_end + 1..];
            let Some(next_quote_rel) = tail.find('"') else {
                continue;
            };
            let between = &tail[..next_quote_rel];
            if !between
                .trim_matches(|c: char| c.is_whitespace() || c == ',' || c == ')')
                .is_empty()
            {
                // Something else sits between — not an adjacent anchor.
                continue;
            }
            let anchor_start = next_quote_rel + 1;
            let Some(anchor_end_rel) = tail[anchor_start..].find('"') else {
                continue;
            };
            let candidate = &tail[anchor_start..anchor_start + anchor_end_rel];
            let Some(slug) = candidate.strip_prefix('#') else {
                continue;
            };
            let headings: Vec<String> = content
                .lines()
                .filter(|l| l.trim_start().starts_with('#'))
                .map(|l| slugify(l.trim_start().trim_start_matches('#').trim()))
                .collect();
            anchors_checked += 1;
            assert!(
                headings.iter().any(|h| h == slug),
                "{name}: {rel_path}#{slug} — no heading slugifies to {slug:?}; headings found: {headings:?}"
            );
        }
    }
    assert_eq!(
        checked, 16,
        "expected 16 github_doc_url! call sites, found {checked} — one was added or removed"
    );
    // Q4's review: until Q4, every anchor was skipped (the `)` closing
    // the macro sat between it and the call), and the test still passed.
    // Counting the anchors checked makes a skip fail, not pass.
    assert_eq!(
        anchors_checked, ANCHORS_EXPECTED,
        "expected {ANCHORS_EXPECTED} anchors checked, found {anchors_checked} — an anchor was \
         added, removed, or silently skipped"
    );
}

// ── RFC 144 N2e §2: a password match you can see ──────────────────────────

/// The three forms with a confirmation field (`pages/setup/admin.rs`'s
/// one, `pages/auth.rs`'s two — change-password and password-reset)
/// each load the script, name their confirmation field's
/// `data-confirms`, and render the shared status element exactly once
/// per form.
#[test]
fn every_confirmation_field_is_wired_to_the_match_script() {
    let sources: std::collections::HashMap<String, String> = page_sources().into_iter().collect();
    // The file stem, not the full source-file name: G13 (`check-audit-matrix.sh`)
    // greps every quoted auth-namespaced literal for an audit-event name,
    // and the full name quoted together with its extension matched that
    // shape (found in source, no matrix row) — a false positive from this
    // test's own fixture, not a real audit event.
    const EXPECTATIONS: &[(&str, usize)] = &[("setup/admin", 1), ("auth", 2)];
    for (stem, expected_forms) in EXPECTATIONS {
        let file = format!("{stem}.rs");
        assert!(
            sources.contains_key(file.as_str()),
            "{file}: not found under src/pages"
        );
        let src = &sources[file.as_str()];
        for (needle, label) in [
            ("/static/password-match.js", "script tag"),
            ("data-confirms=", "confirmation field"),
            ("password_match_status(", "status-element call"),
        ] {
            let found = src.matches(needle).count();
            assert_eq!(
                found, *expected_forms,
                "{file}: expected {expected_forms} {label}(s) ({needle}), found {found}"
            );
        }
    }
}

/// Q3's review: Q2 replaced the settings tab strip with the sidebar, but
/// four messages still sent the reader to *Settings → …*, a place that
/// no longer exists (the dashboard's SMTP, HIBP and cookie warnings, and
/// the setup wizard's last step). No shipped locale may name it again.
#[test]
fn no_message_names_the_retired_settings_navigation() {
    let locale_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sui-id-i18n/src/locale");
    let retired = [
        "Settings →",
        "Settings tab",
        "設定 →",
        "設定タブで",
        "设置 →",
        "设置选项卡",
    ];
    for file in ["en.rs", "ja.rs", "zh_hans.rs"] {
        let src = fs::read_to_string(locale_dir.join(file)).expect("read locale");
        for line in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for name in retired {
                assert!(
                    !line.contains(name),
                    "{file}: a message names the retired settings navigation ({name}): {}",
                    line.trim()
                );
            }
        }
    }
}
