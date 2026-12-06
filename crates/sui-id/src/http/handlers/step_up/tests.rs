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

// ── RFC 154 §3's own rule: no handler re-implements it ────────────────

/// Walks `crates/sui-id/src/http/handlers/*.rs`, recursively, skipping this
/// module (`step_up`, which *is* the rule's one caller besides
/// `handlers.rs` -- not walked at all, since it is `handlers.rs`'s sibling
/// file, not under this directory). Every other handler must decide
/// whether a session is stepped up through [`super::super::super::
/// require_fresh_step_up`] or [`super::super::super::
/// require_fresh_step_up_or_refuse_federated`] (re-exported by
/// `handlers.rs`), never its own call to `user_has_mfa`,
/// `first_factor_proof` or `first_factor_proof_decision`.
///
/// `admin/users.rs` is the one allowed exception, and only for
/// `user_has_mfa`: RFC 103 D6 requires a genuine second-factor proof for
/// issuing a recovery link -- stricter than the general step-up rule,
/// which RFC 154 D1 widened to also accept a password proof -- so the
/// handler reads `user_has_mfa` itself, after `require_fresh_step_up` has
/// already run, to show the right refusal page instead of a dead-end
/// redirect. That is layering a documented, RFC-103-specific exception on
/// top of the shared gate, not a second decision of the gate itself, and
/// predates this stage (RFC 103 stage 4, RFC 115 stage 3).
#[test]
fn no_other_handler_reimplements_the_rule() {
    let handlers_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http/handlers");
    let mut offenders = Vec::new();
    let mut stack = vec![handlers_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("handlers dir must exist") {
            let path = entry.expect("readable dir entry").path();
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("step_up") {
                    continue; // this module -- the rule's own other caller.
                }
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("step_up.rs")
                && dir == handlers_dir
            {
                continue; // this module's own source file, the rule's other caller.
            }
            let relative = path
                .strip_prefix(&handlers_dir)
                .expect("walked path is under handlers_dir");
            let text = std::fs::read_to_string(&path).expect("readable source file");
            let is_admin_users = relative == std::path::Path::new("admin/users.rs");
            for (lineno, line) in text.lines().enumerate() {
                let calls_user_has_mfa = line.contains("user_has_mfa");
                let calls_first_factor = line.contains("first_factor_proof_decision")
                    || line.contains("first_factor_proof(");
                if calls_first_factor || (calls_user_has_mfa && !is_admin_users) {
                    offenders.push(format!(
                        "{}:{}: {}",
                        relative.display(),
                        lineno + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "a handler outside step_up.rs re-implements the step-up rule instead of calling \
         require_fresh_step_up / require_fresh_step_up_or_refuse_federated:\n{}",
        offenders.join("\n")
    );
}
