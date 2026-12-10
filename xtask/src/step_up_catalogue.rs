//! `0.99.0` stage 1 §3.5: `docs/src/reference/audit-events.md`'s opening
//! paragraph names every event whose own row records a `step_up`
//! attribute. At `0.98.1` the architect compared that list against the
//! source by hand (eighteen and eighteen); this reads both sides and
//! fails the moment they drift, the same way `columns::check` already
//! does for the matrix's own `step_up` column, but against the doc's
//! prose list instead of a table.
//!
//! The source side reuses `columns::read_registry`'s own result: an event
//! name is in scope here exactly when its `Descriptor::attributes` map
//! carries a `step_up` key, whatever descriptor(s) reach it (the shared
//! constant `STEP_UP_ATTRIBUTE`, or an inline `AttributeSpec` naming
//! `step_up`, as the four policy-setting commands and `auth.sessions.revoked`
//! use).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::columns;
use crate::write_commands::DeclaredCommand;

pub(crate) struct Outcome {
    pub(crate) doc_count: usize,
    pub(crate) source_count: usize,
    pub(crate) failures: Vec<String>,
}

/// Every backtick-quoted, dot-separated event name inside `text`. Used on
/// the doc's opening paragraph, which the caller has already isolated.
#[allow(clippy::expect_used)]
fn backticked_event_names(text: &str) -> BTreeSet<String> {
    let re = regex::Regex::new(r"`([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)`").expect("fixed pattern");
    re.captures_iter(text).map(|c| c[1].to_string()).collect()
}

/// The doc's own list of events that record `step_up`: the paragraph
/// between its fixed opening sentence and "Every gated command records
/// it" (the sentence immediately after the list, in
/// `docs/src/reference/audit-events.md`; fix round F5 -- the previous
/// marker, "Other gated actions check the proof when they start",
/// stopped being true once this stage's own fix made every gated
/// command record the attribute).
fn doc_step_up_events(text: &str) -> anyhow::Result<BTreeSet<String>> {
    let start_marker = "Every event below whose own row names a `step_up` attribute records";
    let end_marker = "Every gated command records it";
    let start = text
        .find(start_marker)
        .ok_or_else(|| anyhow::anyhow!("audit-events.md: opening `step_up` sentence not found"))?;
    let end = text[start..].find(end_marker).ok_or_else(|| {
        anyhow::anyhow!("audit-events.md: \"{end_marker}\" not found after the opening sentence")
    })?;
    Ok(backticked_event_names(&text[start..start + end]))
}

pub(crate) fn check(
    root: &Path,
    doc_rel: &Path,
    code: &BTreeMap<String, DeclaredCommand>,
) -> anyhow::Result<Outcome> {
    let doc_path = root.join(doc_rel);
    let doc_text = std::fs::read_to_string(&doc_path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", doc_rel.display()))?;
    let doc_events = doc_step_up_events(&doc_text)?;

    let (registry, src_failures) = columns::read_registry(root, code);
    let mut failures: Vec<String> = src_failures
        .into_iter()
        .map(|f| format!("(step-up-catalogue source) {f}"))
        .collect();
    let source_events: BTreeSet<String> = registry
        .values()
        .filter(|d| d.attributes.contains_key("step_up"))
        .map(|d| d.name.clone())
        .collect();

    for missing in source_events.difference(&doc_events) {
        failures.push(format!(
            "(step-up-catalogue) {} records `step_up` but is not in {}'s opening list",
            missing,
            doc_rel.display()
        ));
    }
    for extra in doc_events.difference(&source_events) {
        failures.push(format!(
            "(step-up-catalogue) {} is in {}'s opening list but no reachable descriptor \
             records `step_up` for it",
            extra,
            doc_rel.display()
        ));
    }

    Ok(Outcome {
        doc_count: doc_events.len(),
        source_count: source_events.len(),
        failures,
    })
}
