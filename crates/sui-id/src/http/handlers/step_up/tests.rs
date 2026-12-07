use super::{resolve_return_target, sanitise_return_to};

// ── RFC 154 §3.6: the return-path table replaces RFC 089's flat
// prefix allowlist with a per-action-shape match ─────────────────────

// RFC 154 fix round F1: `StepUpTarget::parse` now parses an id-carrying
// segment into the real id type it names, not an opaque echoed string --
// a placeholder like "some-uuid" is no longer a valid `UserId` and would
// collapse to the fallback, so these use real UUID shapes.

#[test]
fn allowlisted_admin_users_path_accepted() {
    let result =
        sanitise_return_to("/admin/users/00000000-0000-0000-0000-000000000001/delete-confirm");
    assert_eq!(
        result,
        "/admin/users/00000000-0000-0000-0000-000000000001/delete-confirm"
    );
}

#[test]
fn allowlisted_admin_signing_keys_path_accepted() {
    let result = sanitise_return_to(
        "/admin/signing-keys/00000000-0000-0000-0000-000000000001/delete-confirm",
    );
    assert_eq!(
        result,
        "/admin/signing-keys/00000000-0000-0000-0000-000000000001/delete-confirm"
    );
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
    let (path, action) = resolve_return_target(
        "/admin/users/00000000-0000-0000-0000-000000000001/delete-confirm",
        t,
    );
    assert_eq!(
        path,
        "/admin/users/00000000-0000-0000-0000-000000000001/delete-confirm"
    );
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

// ── RFC 154 fix round F1: every target round-trips ─────────────────────

#[test]
fn every_step_up_target_round_trips_through_its_own_path() {
    // target -> path() -> parse() -> the same variant, naming the same
    // action -- proving `parse` really does recognise every shape `path`
    // can produce, not just the handful exercised above. `path`/`action`
    // are exhaustive matches over the enum (a variant missing from either
    // is a compile error, not a silent runtime fallback); this is the
    // complementary proof that the *parse* direction covers every
    // variant too.
    use crate::handlers::StepUpTarget;
    use sui_id_shared::ids::{ClientId, FederationProviderId, SigningKeyId, UserId};

    let user = UserId::new();
    let provider = FederationProviderId::new();
    let client = ClientId::new();
    let signing_key = SigningKeyId::new();

    let targets: Vec<StepUpTarget> = vec![
        StepUpTarget::SignOutEverywhere,
        StepUpTarget::ManageMfa,
        StepUpTarget::ManagePasskeys,
        StepUpTarget::ChangeOwnEmail,
        StepUpTarget::DisableUser(user),
        StepUpTarget::DeleteUser(user),
        StepUpTarget::ResetUserMfa(user),
        StepUpTarget::IssueRecoveryLink(user),
        StepUpTarget::RenameUser(user),
        StepUpTarget::ChangeUserEmail(user),
        StepUpTarget::ReleaseUsername("jane_doe-99".to_owned()),
        StepUpTarget::UnlinkFederation(user, provider),
        StepUpTarget::DeleteClient(client),
        StepUpTarget::ManageClient,
        StepUpTarget::DeleteSigningKey(signing_key),
        StepUpTarget::RotateSigningKey,
        StepUpTarget::EnableFederationProvider(provider),
        StepUpTarget::DisableFederationProvider(provider),
        StepUpTarget::DeleteFederationProvider(provider),
        StepUpTarget::ChangeHibpMode(sui_id_store::models::HibpMode::Block),
        StepUpTarget::ConfirmEmailSettings,
    ];

    let t = sui_id_i18n::Locale::En.strings();
    for target in &targets {
        let path = target.path();
        let parsed = StepUpTarget::parse(&path);
        assert!(
            parsed.is_some(),
            "{path} did not round-trip back to a target"
        );
        let parsed = parsed.unwrap();
        assert_eq!(&parsed, target, "{path} parsed back to a different target");
        assert_eq!(
            parsed.action(t),
            target.action(t),
            "{path} named a different action after the round trip"
        );
    }
}

#[test]
fn unlink_federation_keeps_its_two_ids_in_order_through_the_round_trip() {
    // `UnlinkFederation` carries two distinct ids in the same path --
    // confirm they survive in the right order, not just that *some* two
    // ids parsed.
    use crate::handlers::StepUpTarget;
    use sui_id_shared::ids::{FederationProviderId, UserId};

    let user = UserId::new();
    let other_user = UserId::new();
    let provider = FederationProviderId::new();

    let path = StepUpTarget::UnlinkFederation(user, provider).path();
    let parsed = StepUpTarget::parse(&path);
    assert!(
        matches!(parsed, Some(StepUpTarget::UnlinkFederation(_, _))),
        "expected UnlinkFederation, got {parsed:?}"
    );
    if let Some(StepUpTarget::UnlinkFederation(parsed_user, parsed_provider)) = parsed {
        assert_eq!(parsed_user, user);
        assert_eq!(parsed_provider, provider);
        assert_ne!(parsed_user, other_user);
    }
}

// ── RFC 154 §3's own rule: no handler re-implements it ────────────────

/// Walks `crates/sui-id/src/http/handlers/*.rs`, recursively, skipping this
/// module (`step_up`, which *is* the rule's one caller besides
/// `handlers.rs` -- not walked at all, since it is `handlers.rs`'s sibling
/// file, not under this directory). Every handler under this directory
/// must decide whether a session is stepped up through
/// [`super::super::super::require_fresh_step_up`] or
/// [`super::super::super::require_fresh_step_up_or_refuse_federated`]
/// (re-exported by `handlers.rs`), never its own call to `user_has_mfa`,
/// `first_factor_proof` or `first_factor_proof_decision`.
///
/// Fix round F7: `admin/users.rs` used to be exempted file-wide for
/// `user_has_mfa` (RFC 103 D6 needs a genuine second-factor proof for
/// issuing a recovery link, stricter than the general rule RFC 154 D1
/// widened to also accept a password proof). That exemption is gone --
/// `admin/users.rs` now calls `administrator_has_second_factor`
/// (`handlers.rs`), the one function allowed to call `user_has_mfa`
/// directly, and since `handlers.rs` itself sits outside this walk (it is
/// this directory's sibling, not under it), no exemption is needed here
/// at all: a `user_has_mfa` call appearing anywhere this walk reaches is
/// always the rule being reimplemented.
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
            for (lineno, line) in text.lines().enumerate() {
                let calls_user_has_mfa = line.contains("user_has_mfa");
                let calls_first_factor = line.contains("first_factor_proof_decision")
                    || line.contains("first_factor_proof(");
                if calls_first_factor || calls_user_has_mfa {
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
