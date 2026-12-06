use super::{resolve_return_target, sanitise_return_to};

// ── RFC 154 §3.6: the return-path table replaces RFC 089's flat
// prefix allowlist with a per-action-shape match ─────────────────────

#[test]
fn allowlisted_admin_users_path_accepted() {
    let result = sanitise_return_to("/admin/users/some-uuid/delete-confirm");
    assert_eq!(result, "/admin/users/some-uuid/delete-confirm");
}

#[test]
fn allowlisted_admin_signing_keys_path_accepted() {
    let result = sanitise_return_to("/admin/signing-keys/some-id/delete-confirm");
    assert_eq!(result, "/admin/signing-keys/some-id/delete-confirm");
}

#[test]
fn allowlisted_admin_settings_email_confirm_path_accepted() {
    let result = sanitise_return_to("/admin/settings/email/confirm");
    assert_eq!(result, "/admin/settings/email/confirm");
}

#[test]
fn allowlisted_admin_settings_hibp_mode_confirm_path_with_query_accepted() {
    let result = sanitise_return_to("/admin/settings/authentication/hibp-mode-confirm?mode=warn");
    assert_eq!(
        result,
        "/admin/settings/authentication/hibp-mode-confirm?mode=warn"
    );
}

#[test]
fn allowlisted_me_security_path_accepted() {
    let result = sanitise_return_to("/me/security/mfa");
    assert_eq!(result, "/me/security/mfa");
}

#[test]
fn non_allowlisted_admin_dashboard_collapses_to_default() {
    let result = sanitise_return_to("/admin/dashboard");
    assert_eq!(
        result, "/me/security",
        "admin dashboard is not step-up gated"
    );
}

#[test]
fn an_admin_settings_path_not_in_the_table_collapses_to_default() {
    // Stage 1's table is narrower than the flat prefix allowlist it
    // replaced: a same-site `/admin/settings/*` path that isn't one of
    // the two real gated settings actions is no longer accepted, even
    // though the old prefix-only allowlist would have let it through.
    let result = sanitise_return_to("/admin/settings/security");
    assert_eq!(result, "/me/security");
}

#[test]
fn a_sign_out_everywhere_return_to_names_its_own_action() {
    let t = sui_id_i18n::Locale::En.strings();
    let (path, action) = resolve_return_target("/me/security", t);
    assert_eq!(path, "/me/security");
    assert_eq!(action, t.step_up_action_sign_out_everywhere);
}

#[test]
fn an_invalid_return_to_collapsing_to_me_security_gets_the_generic_name() {
    // Same final redirect target as the test above, but never the same
    // name: an unrecognised path never borrows `/me/security`'s own
    // action wording just because both collapse to the same place.
    let t = sui_id_i18n::Locale::En.strings();
    let (path, action) = resolve_return_target("/admin/settings/security", t);
    assert_eq!(path, "/me/security");
    assert_eq!(action, t.step_up_action_generic);
    assert_ne!(action, t.step_up_action_sign_out_everywhere);
}

#[test]
fn an_id_carrying_return_to_names_its_action() {
    let t = sui_id_i18n::Locale::En.strings();
    let (path, action) = resolve_return_target("/admin/users/some-uuid/delete-confirm", t);
    assert_eq!(path, "/admin/users/some-uuid/delete-confirm");
    assert_eq!(action, t.step_up_action_delete_user);
}

#[test]
fn non_allowlisted_root_collapses_to_default() {
    let result = sanitise_return_to("/");
    assert_eq!(result, "/me/security");
}

#[test]
fn non_allowlisted_admin_bare_collapses_to_default() {
    let result = sanitise_return_to("/admin");
    assert_eq!(result, "/me/security");
}

// ── Existing format-check tests (unchanged) ───────────────────────────

#[test]
fn empty_string_collapses() {
    assert_eq!(sanitise_return_to(""), "/me/security");
}

#[test]
fn absolute_url_collapses() {
    assert_eq!(sanitise_return_to("https://evil.example/"), "/me/security");
}

#[test]
fn protocol_relative_collapses() {
    assert_eq!(sanitise_return_to("//evil.example"), "/me/security");
}

#[test]
fn backslash_prefix_collapses() {
    assert_eq!(sanitise_return_to("/\\evil"), "/me/security");
}

#[test]
fn embedded_newline_collapses() {
    assert_eq!(
        sanitise_return_to("/admin/users/\nX-Header: injected"),
        "/me/security"
    );
}

#[test]
fn embedded_nul_collapses() {
    assert_eq!(sanitise_return_to("/admin/users/\0etc"), "/me/security");
}
