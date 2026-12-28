//! RFC 104 stage 1 commit 3 (D1) — every registered and retired event has
//! a label, in every locale in `Locale::ALL`, bound both ways and against
//! `docs/src/reference/audit-events.md`'s Label column.
//!
//! The 106 live names come from `contracts/audit-coverage-matrix.md`'s
//! own Event name column, not a list re-typed here -- G23
//! (`cargo xtask audit-structure`) already proves that document's names
//! match source exactly, so a drift between source and this test's
//! expectations would already fail a different gate first. The 8 retired
//! names come from `docs/src/reference/audit-events.md`'s own "Retired
//! events" bullets, the one place they are still named in prose.

use super::r120_routes::repo_root;
use std::collections::BTreeSet;
use sui_id_i18n::Locale;
use sui_id_store::registry::{event_meaning, kind_for_name};

fn matrix_event_names() -> BTreeSet<String> {
    let path = repo_root().join("contracts/audit-coverage-matrix.md");
    let text = std::fs::read_to_string(&path).expect("read audit-coverage-matrix.md");
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let (name, _) = rest.split_once('`')?;
            Some(name.to_owned())
        })
        .collect()
}

fn retired_event_names() -> BTreeSet<String> {
    let path = repo_root().join("docs/src/reference/audit-events.md");
    let text = std::fs::read_to_string(&path).expect("read audit-events.md");
    let retired_section = text
        .split("## Retired events")
        .nth(1)
        .expect("a Retired events section");
    retired_section
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("- `")?;
            let (name, _) = rest.split_once('`')?;
            Some(name.to_owned())
        })
        .collect()
}

/// Every name `Strings::audit_event_label`'s own match handles, read from
/// `crates/sui-id-i18n/src/strings.rs`'s source text rather than tried one
/// by one -- fix round 1 evidence item 4: a hand-picked probe list (four
/// names, in `a_name_dropped_from_both_lists_has_no_label` below) proves
/// those four have no label, never that *no* name outside the live and
/// retired lists does. This reads the match's own arms, the one place
/// that set is actually declared.
fn match_arm_names() -> BTreeSet<String> {
    let path = repo_root().join("crates/sui-id-i18n/src/strings.rs");
    let text = std::fs::read_to_string(&path).expect("read strings.rs");
    let start = text
        .find("pub fn audit_event_label")
        .expect("audit_event_label exists");
    let body = &text[start..];
    let end = body.find("_ => return None,").expect("a catch-all arm");
    body[..end]
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix('"')?;
            let (name, _) = rest.split_once('"')?;
            Some(name.to_owned())
        })
        .collect()
}

/// `name -> English label` from every `| \`name\` | label | ... |` row in
/// `docs/src/reference/audit-events.md`'s own tables -- the same text this
/// test requires `Locale::En.strings().audit_event_label(name)` to equal.
fn doc_labels() -> std::collections::BTreeMap<String, String> {
    let path = repo_root().join("docs/src/reference/audit-events.md");
    let text = std::fs::read_to_string(&path).expect("read audit-events.md");
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let (name, rest) = rest.split_once('`')?;
            let rest = rest.strip_prefix(" | ")?;
            let (label, _) = rest.split_once(" | ")?;
            Some((name.to_owned(), label.to_owned()))
        })
        .collect()
}

#[test]
fn every_live_event_has_a_label_in_every_locale_matching_the_doc() {
    let matrix_names = matrix_event_names();
    assert_eq!(matrix_names.len(), 106, "G23's own count");
    let labels = doc_labels();
    assert_eq!(labels.len(), 106, "one table row per live event");

    for name in &matrix_names {
        assert!(
            kind_for_name(name).is_some(),
            "{name} is in the coverage matrix but registry::kind_for_name doesn't know it"
        );
        assert!(
            event_meaning(name).is_some(),
            "{name} is in the coverage matrix but has no RFC 104 meaning"
        );
        let expected_label = labels
            .get(name)
            .unwrap_or_else(|| panic!("{name} has no row in audit-events.md's tables"));
        for locale in Locale::ALL {
            let label = locale
                .strings()
                .audit_event_label(name)
                .unwrap_or_else(|| panic!("{name} has no {locale:?} label"));
            assert!(!label.is_empty(), "{name}'s {locale:?} label is empty");
            if *locale == Locale::En {
                assert_eq!(
                    label, expected_label,
                    "{name}'s English label must match audit-events.md's Label column"
                );
            }
        }
    }
}

#[test]
fn every_retired_event_has_a_label_in_every_locale_and_no_kind() {
    let retired_names = retired_event_names();
    assert_eq!(
        retired_names.len(),
        8,
        "the handoff's own retired-events count"
    );

    for name in &retired_names {
        assert!(
            kind_for_name(name).is_none(),
            "{name} is retired but still resolves to a live AuditEventKind"
        );
        assert!(
            event_meaning(name).is_some(),
            "{name} is retired but registry::event_meaning doesn't know it"
        );
        for locale in Locale::ALL {
            let label = locale
                .strings()
                .audit_event_label(name)
                .unwrap_or_else(|| panic!("{name} has no {locale:?} label"));
            assert!(!label.is_empty(), "{name}'s {locale:?} label is empty");
        }
    }
}

#[test]
fn live_and_retired_names_are_disjoint_and_cover_every_label() {
    // Evidence item 4's other half: a label naming an event in neither
    // list. Every name either list resolves is tested above; this
    // confirms the two lists themselves don't overlap, so "live" and
    // "retired" stay a true partition, not two lists that happen to
    // agree on some names today.
    let matrix_names = matrix_event_names();
    let retired_names = retired_event_names();
    let overlap: Vec<_> = matrix_names.intersection(&retired_names).collect();
    assert!(overlap.is_empty(), "names in both lists: {overlap:?}");
}

#[test]
fn a_name_dropped_from_both_lists_has_no_label() {
    // Review fix round, cycle I stage 2: `mfa.disable`, `webauthn.
    // credential.delete` and `auth.sessions.bulk_revoke_self` were
    // retired, not simply renamed -- and three *other* names
    // (`auth.login.locked`, `auth.login.mfa_required`, `auth.logout`)
    // never matched any registered or retired event at all; their
    // stale `audit_event_*` fields are gone as of this commit. A label
    // existing for a name in neither list is exactly evidence item 4's
    // other failure shape.
    for stale in [
        "auth.login.locked",
        "auth.login.mfa_required",
        "auth.logout",
        "not.a.real.event",
    ] {
        assert!(kind_for_name(stale).is_none(), "{stale} should not be live");
        assert!(
            event_meaning(stale).is_none(),
            "{stale} should have no meaning"
        );
        for locale in Locale::ALL {
            assert!(
                locale.strings().audit_event_label(stale).is_none(),
                "{stale} should have no {locale:?} label"
            );
        }
    }
}

/// Evidence item 4, closed exhaustively rather than by four probes:
/// `audit_event_label`'s match handles exactly the live names plus the
/// retired names, no more and no fewer. A stale arm for any name outside
/// that union -- not just the four `a_name_dropped_from_both_lists_has_
/// no_label` happens to try -- fails this.
#[test]
fn the_labels_match_handles_exactly_the_live_and_retired_names() {
    let mut expected = matrix_event_names();
    expected.extend(retired_event_names());
    let actual = match_arm_names();
    let extra: Vec<_> = actual.difference(&expected).collect();
    let missing: Vec<_> = expected.difference(&actual).collect();
    assert!(
        extra.is_empty(),
        "audit_event_label handles a name in neither list: {extra:?}"
    );
    assert!(
        missing.is_empty(),
        "audit_event_label has no arm for a live or retired name: {missing:?}"
    );
}
