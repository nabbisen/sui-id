//! Status badges.
//!
//! Owns: the `.badge`, `.badge--ok`, `.badge--warn`, `.badge--danger`,
//! `.badge--accent`, `.badge--info`, `.badge--muted` CSS family, the
//! [`StatusKind`] enum, and the [`status_badge`] render function.
//!
//! The status vocabulary is frozen by RFC 044 / RFC 052: every
//! reachable badge state has both a canonical text string (in
//! [`sui_id_i18n::Strings`]) and a single CSS class. Adding a new
//! variant requires both a new `StatusKind` value and a matching
//! `status_*` string field; see the [`status_badge`] match arms for
//! the contract.
//!
//! Two CSS sub-constants preserve cascade order: the muted variant
//! (RFC 052) sits AFTER the confirm-screen rules in the original
//! `components.rs`.

use leptos::prelude::*;

pub const BADGES_BASE_CSS: &str = r#"
/* ------------------------------------------------------------------ */
/* Status badges                                                       */
/* ------------------------------------------------------------------ */

.badge {
  display: inline-flex;
  align-items: center;
  gap: var(--space-1);
  padding: 2px var(--space-2);
  border-radius: var(--radius-sm);
  font-size: var(--font-size-caption);
  font-weight: var(--font-weight-medium);
  background: var(--surface-subtle);
  color: var(--fg-muted);
  border: var(--border-width-default) solid var(--border-muted);
}
/* RFC 144 refresh, rule 3: warning/success/danger are never text. Each
 * takes the banner convention (components/banners.rs): a tinted fill,
 * text in --fg-default, and the semantic colour on the border. Danger
 * could be text under rule 3, but the RFC's own "What else moves" lists
 * it alongside ok/warn for the same convention, so all three move
 * together, for one visual language across every badge. --accent stays
 * text on its own tint — rule 3's one exception, already checked by the
 * palette (the current nav item composes the identical pair). */
.badge--ok      { color: var(--fg-default); background: var(--success-subtle); border-color: var(--success-default); }
.badge--warn    { color: var(--fg-default); background: var(--warning-subtle); border-color: var(--warning-default); }
.badge--danger  { color: var(--fg-default); background: var(--danger-subtle);  border-color: var(--danger-default); }
.badge--accent  { color: var(--accent-default);  background: var(--accent-subtle); border-color: transparent; }

/* RFC 144 R5: a tint alone marks .badge--accent's state; under
 * prefers-contrast: more it also gets a solid border, in its own
 * semantic colour, same as the current nav item and the pressed theme
 * toggle (components/chrome.rs). */
@media (prefers-contrast: more) {
  .badge--accent { border-color: var(--accent-default); }
}

"#;

pub const BADGES_MUTED_CSS: &str = r#"
/* ── Status badge muted variant (RFC 052) ──────────────────────────── */
/* Used for `retired` and similar low-emphasis status values that aren't */
/* failure, warning, or success — just "no longer current."              */
/* RFC 144: var(--surface-subtle), not color-mix() — the contrast gate   */
/* cannot resolve a color-mix() pair, only a plain custom-property ref.  */
.badge--muted {
  background: var(--surface-subtle);
  color: var(--fg-muted);
}
"#;

/// Status badge kind. One source of truth for the badge text and CSS
/// class mapping; previously duplicated across 24+ call sites in
/// `pages.rs`.
///
/// New variants must add a matching `status_*` field to
/// [`sui_id_i18n::Strings`] and update the match in [`status_badge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    /// Live and serving traffic. → `badge badge--ok`
    Active,
    /// Recoverable suspension. → `badge badge--warn`
    Disabled,
    /// Tombstoned (soft delete or hard delete). → `badge badge--danger`
    Deleted,
    /// Administrator role marker. → `badge badge--accent`
    Admin,
    /// Generic on indicator. → `badge badge--ok`
    On,
    /// Generic off indicator. → `badge` (neutral)
    Off,
    /// Currently the active signing key. → `badge badge--ok`
    InUse,
    /// Old signing key, kept for token verification. → `badge badge--muted`
    Retired,
    /// Visible to clients via JWKS. → `badge badge--ok`
    Published,
    /// Awaiting human or automated decision. → `badge badge--info`
    Pending,
    /// Service is healthy. → `badge badge--ok`
    Healthy,
    /// Service is unhealthy. → `badge badge--danger`
    Unhealthy,
    /// A check did not complete — an unknown, not a known-good or a
    /// known-bad result. Deliberately its own colour, not `Healthy`'s green
    /// or `Unhealthy`'s red: collapsing it into either would be the same
    /// mistake RFC 121 fixed in the words, just done again in the colour.
    /// → `badge badge--warn`
    Unknown,
    /// RFC 136 D2: a client whose `registered_via` is `'dynamic'` — it
    /// registered itself through a protocol endpoint, not an
    /// administrator. There is no corresponding variant for an
    /// administrator-created client; it gets no badge at all. →
    /// `badge badge--info`
    SelfRegistered,
    /// RFC 095 M3 stage 4a §5: a client row whose `token_endpoint_auth_method`
    /// is `NULL` — never recorded, and permanently exempt from stage 4b's
    /// channel check until an administrator records one (not yet built).
    /// `--warn`, not `--info` like `SelfRegistered`: the design's own words
    /// are that this exemption "must not be an invisible one", which is a
    /// real, if low-severity, standing cost rather than a neutral fact. →
    /// `badge badge--warn`
    AuthMethodUnrecorded,
    /// RFC 095 M3 stage 4b §0.2: a client row whose `token_endpoint_auth_method`
    /// holds a value outside the closed set — present, but not one
    /// `validate_auth_method` would ever have written, which only happens
    /// if a database was changed from outside. `--danger`, not `--warn`
    /// like `AuthMethodUnrecorded`: a value nobody can parse is worth more
    /// alarm than one nobody recorded, not less, per the design's own
    /// words. → `badge badge--danger`
    AuthMethodUnrecognized,
}

/// Render a status badge with localised text and the matching CSS
/// class. The badge sits inline; wrap it in a `<td>` or other parent
/// at the call site if needed.
pub fn status_badge(t: &'static sui_id_i18n::Strings, kind: StatusKind) -> impl IntoView {
    let (class, text) = match kind {
        StatusKind::Active => ("badge badge--ok", t.status_active),
        StatusKind::Disabled => ("badge badge--warn", t.status_disabled),
        StatusKind::Deleted => ("badge badge--danger", t.status_deleted),
        StatusKind::Admin => ("badge badge--accent", t.status_admin),
        StatusKind::On => ("badge badge--ok", t.status_on),
        StatusKind::Off => ("badge", t.status_off),
        StatusKind::InUse => ("badge badge--ok", t.status_in_use),
        StatusKind::Retired => ("badge badge--muted", t.status_retired),
        StatusKind::Published => ("badge badge--ok", t.status_published),
        StatusKind::Pending => ("badge badge--info", t.status_pending),
        StatusKind::Healthy => ("badge badge--ok", t.status_healthy),
        StatusKind::Unhealthy => ("badge badge--danger", t.status_unhealthy),
        StatusKind::Unknown => ("badge badge--warn", t.status_unknown),
        StatusKind::SelfRegistered => ("badge badge--info", t.status_self_registered),
        StatusKind::AuthMethodUnrecorded => ("badge badge--warn", t.status_auth_method_unrecorded),
        StatusKind::AuthMethodUnrecognized => {
            ("badge badge--danger", t.status_auth_method_unrecognized)
        }
    };
    view! { <span class=class>{text}</span> }
}

/// RFC 104 D2/D3's three outcomes, plus `token.introspect`'s own two
/// answers. One source of truth for an audit row's outcome badge;
/// previously duplicated, each with its own text and class, across the
/// audit log, the person's own security page, and the dashboard.
pub fn outcome_badge(
    t: &'static sui_id_i18n::Strings,
    outcome: sui_id_store::registry::DisplayedOutcome,
) -> impl IntoView {
    use sui_id_store::registry::DisplayedOutcome as O;
    let (class, text) = match outcome {
        O::Done => ("badge badge--ok", t.outcome_done),
        O::Refused => ("badge badge--danger", t.outcome_refused),
        O::Failed => ("badge badge--danger", t.outcome_failed),
        O::Active => ("badge badge--ok", t.outcome_active),
        O::Inactive => ("badge badge--muted", t.outcome_inactive),
    };
    view! { <span class=class>{text}</span> }
}
