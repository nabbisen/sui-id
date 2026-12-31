use super::{resolve_return_target, sanitise_return_to};
use sui_id_shared::ids::{ClientId, FederationProviderId, SigningKeyId, UserId};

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
    let id = sui_id_shared::ids::PendingChangeId::new();
    let result = sanitise_return_to(&format!(
        "/admin/settings/email/confirm?pending_change_id={id}"
    ));
    assert_eq!(
        result,
        format!("/admin/settings/email/confirm?pending_change_id={id}")
    );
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
    // RFC 108 C3: `SignOutEverywhere`'s own path moved to
    // `/me/security/sessions` -- the page where the form that gates it
    // actually lives.
    let t = sui_id_i18n::Locale::En.strings();
    let (path, action) = resolve_return_target("/me/security/sessions", t);
    assert_eq!(path, "/me/security/sessions");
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

// ── RFC 154 fix round F1 / stage 2 §3.0: every target round-trips,
// from a list that cannot fall behind the enum ─────────────────────────

// `every_step_up_target!` takes the sample list once and generates two
// things from it: the function the round-trip test iterates
// (`all_step_up_targets()`), and a `match` over that same list with no
// wildcard arm. So the list cannot fall behind `StepUpTarget`: a variant
// missing from it is a non-exhaustive match (E0004), a build failure --
// not the silent runtime fallback stage 1's review found (a hand-kept
// `Vec` a new variant could skip without anything noticing). Same
// pattern as `every_action!`/`every_role!` in `sui-id-core`'s authz
// tests (0.91.0 S3).

macro_rules! __step_up_target_ignore_arg {
    ($($tt:tt)*) => {
        _
    };
}

macro_rules! every_step_up_target {
    ($($Variant:ident $(( $($arg:expr),+ ))?),+ $(,)?) => {
        fn all_step_up_targets() -> Vec<crate::handlers::StepUpTarget> {
            use crate::handlers::StepUpTarget::*;
            vec![$($Variant $(( $($arg),+ ))?),+]
        }

        /// Compiled, never called: fails to build (E0004) if the list
        /// above misses a variant of `StepUpTarget`.
        #[allow(dead_code)]
        fn every_step_up_target_is_listed(t: &crate::handlers::StepUpTarget) {
            use crate::handlers::StepUpTarget::*;
            match t {
                $($Variant $(( $(__step_up_target_ignore_arg!($arg)),+ ))? => {})+
            }
        }
    };
}

every_step_up_target! {
    SignOutEverywhere,
    ManageMfa,
    ManagePasskeys,
    ChangeOwnEmail,
    DisableUser(UserId::new()),
    DeleteUser(UserId::new()),
    ResetUserMfa(UserId::new()),
    IssueRecoveryLink(UserId::new()),
    RenameUser(UserId::new()),
    ChangeUserEmail(UserId::new()),
    ChangeUserRole(UserId::new(), sui_id_store::models::Role::Admin),
    ReleaseUsername("jane_doe-99".to_owned()),
    UnlinkFederation(UserId::new(), FederationProviderId::new()),
    DeleteClient(ClientId::new()),
    EditClient(ClientId::new()),
    ManageClient,
    DisableClient(ClientId::new()),
    EnableClient(ClientId::new()),
    RotateClientSecret(ClientId::new()),
    DeleteSigningKey(SigningKeyId::new()),
    RotateSigningKey,
    EnableFederationProvider(FederationProviderId::new()),
    DisableFederationProvider(FederationProviderId::new()),
    DeleteFederationProvider(FederationProviderId::new()),
    ChangeHibpMode(sui_id_store::models::HibpMode::Block),
    ChangeIdleTimeout(900),
    ChangeMaxSessions(5),
    ChangePasswordMinLen(16),
    PasskeyRegistrationLapsed,
    ConfirmEmailSettings(sui_id_shared::ids::PendingChangeId::new()),
}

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

    let t = sui_id_i18n::Locale::En.strings();
    for target in &all_step_up_targets() {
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
/// [`super::super::super::require_fresh_step_up`] (re-exported by
/// `handlers.rs`), never its own call to `user_has_mfa`,
/// `first_factor_proof` or `first_factor_proof_decision`. RFC 154 stage 2
/// §3.4 removes `require_fresh_step_up_or_refuse_federated`, the
/// stage-1-only second way through this gate -- `require_fresh_step_up`
/// is the only one left.
///
/// Fix round F7: `admin/users.rs` used to be exempted file-wide for
/// `user_has_mfa` (RFC 103 D6 needed a genuine second-factor proof for
/// issuing a recovery link, stricter than the general rule RFC 154 D1
/// widened to also accept a password proof). That exemption, and the
/// `handlers.rs` function it named (`administrator_has_second_factor`),
/// are both gone: RFC 155 D2/item 8 removed D6's own check entirely,
/// since the console door now holds the same requirement for every
/// administrator command before any of this could run. `handlers.rs`
/// sits outside this walk either way (it is this directory's sibling,
/// not under it), so no exemption is needed here: a `user_has_mfa` call
/// appearing anywhere this walk reaches is always the rule being
/// reimplemented.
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
         require_fresh_step_up:\n{}",
        offenders.join("\n")
    );
}
