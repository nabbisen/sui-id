use super::*;

// ── RFC 104 D1-D5: event meaning ─────────────────────────────────────

/// D3's own backward-compatibility rule, and this stage's evidence item
/// 1: an *always Refused* event's own row is never consulted, even when
/// an old row (written before `0.102.0`) recorded `ok` -- the exact
/// shape a pre-migration `auth.lockout` row has. Planted fault: change
/// `AuthLockout`'s arm in `meaning_of` to `AlwaysDone`, or have
/// `OutcomeDeclaration::displayed` read the row for `AlwaysRefused`;
/// either turns this red.
#[test]
fn an_always_refused_event_ignores_an_old_rows_recorded_ok() {
    let meaning = meaning_of(AuditEventKind::AuthLockout);
    assert_eq!(meaning.outcome, OutcomeDeclaration::AlwaysRefused);
    assert_eq!(meaning.outcome.displayed("ok"), DisplayedOutcome::Refused);
}

/// The same rule for `AlwaysDone` and `AlwaysFailed`: the row is never
/// consulted either way.
#[test]
fn an_always_declared_event_ignores_its_own_row_either_way() {
    let done = meaning_of(AuditEventKind::UserCreate);
    assert_eq!(done.outcome, OutcomeDeclaration::AlwaysDone);
    assert_eq!(done.outcome.displayed("denied"), DisplayedOutcome::Done);

    let failed = meaning_of(AuditEventKind::AuditChainVerificationFailed);
    assert_eq!(failed.outcome, OutcomeDeclaration::AlwaysFailed);
    assert_eq!(failed.outcome.displayed("ok"), DisplayedOutcome::Failed);
}

/// D3's row-decides rule for the three `DoneOrRefused` events: `"ok"`
/// reads `Done`, and anything else -- including the retired spellings
/// `fail`, `failure`, `error` an old row might still hold -- reads
/// `Refused`.
#[test]
fn a_done_or_refused_event_reads_ok_as_done_and_anything_else_as_refused() {
    let meaning = meaning_of(AuditEventKind::AuthEmailChangeRequested);
    assert_eq!(meaning.outcome, OutcomeDeclaration::DoneOrRefused);
    assert_eq!(meaning.outcome.displayed("ok"), DisplayedOutcome::Done);
    for old_spelling in ["denied", "fail", "failure", "error", "anything"] {
        assert_eq!(
            meaning.outcome.displayed(old_spelling),
            DisplayedOutcome::Refused,
            "recorded {old_spelling:?} must still read Refused"
        );
    }
}

/// D2: `token.introspect` keeps its own two answers, never folded into
/// Done/Refused/Failed.
#[test]
fn token_introspect_keeps_its_own_two_answers() {
    let meaning = meaning_of(AuditEventKind::TokenIntrospect);
    assert_eq!(meaning.outcome, OutcomeDeclaration::Answers);
    assert_eq!(
        meaning.outcome.displayed("active"),
        DisplayedOutcome::Active
    );
    assert_eq!(
        meaning.outcome.displayed("inactive"),
        DisplayedOutcome::Inactive
    );
}

/// `kind_for_name` and `meaning_of` agree with each other, by construction,
/// for a representative sample spanning every [`TargetKind`] and
/// [`OutcomeDeclaration`] — not exhaustive here (the i18n binding test,
/// RFC 104 §3, is exhaustive over the registered-event list); this guards
/// the lookup mechanism itself.
#[test]
fn kind_for_name_and_meaning_of_agree_on_a_representative_sample() {
    let cases: &[(&str, AuditEventKind, TargetKind)] = &[
        (
            "auth.login.failure",
            AuditEventKind::AuthLoginFailure,
            TargetKind::AccountOrTyped,
        ),
        (
            "auth.consent.granted",
            AuditEventKind::AuthConsentGranted,
            TargetKind::App,
        ),
        (
            "federation.provider.created",
            AuditEventKind::FederationProviderCreate,
            TargetKind::Provider,
        ),
        (
            "signing_key.rotate",
            AuditEventKind::SigningKeyRotate,
            TargetKind::SigningKey,
        ),
        (
            "settings.pending_change.created",
            AuditEventKind::SettingsPendingChangeCreated,
            TargetKind::Other,
        ),
        (
            "auth.smtp_config.changed",
            AuditEventKind::AuthSmtpConfigChanged,
            TargetKind::None,
        ),
        (
            "auth.password.reset_requested",
            AuditEventKind::AuthPasswordResetRequested,
            TargetKind::Account,
        ),
    ];
    for (name, kind, target) in cases {
        assert_eq!(kind_for_name(name), Some(*kind), "{name}");
        assert_eq!(meaning_of(*kind).target, *target, "{name}");
        assert_eq!(event_meaning(name).unwrap().target, *target, "{name}");
    }
}

/// RFC 104 closure item 3a: every registered event's outcome and target,
/// against the accepted table (`rfcs/handoffs/104-audit-event-labels/
/// README.md#the-events`) written out here as a literal list -- not
/// derived from `meaning_of` itself, which would check nothing. 106
/// events: 17 `AlwaysRefused`, 6 `AlwaysFailed`, 3 `DoneOrRefused`, 1
/// `Answers`, and the other 79 `AlwaysDone`.
#[test]
fn every_registered_events_outcome_and_target_match_the_accepted_table() {
    use OutcomeDeclaration::{AlwaysDone, AlwaysFailed, AlwaysRefused, Answers, DoneOrRefused};
    use TargetKind::{Account, AccountOrTyped, App, None as NoTarget, Other, Provider, SigningKey};

    const EXPECTED: &[(&str, OutcomeDeclaration, TargetKind)] = &[
        ("auth.login.success", AlwaysDone, Account),
        ("auth.login.failure", AlwaysRefused, AccountOrTyped),
        ("auth.lockout", AlwaysRefused, Account),
        ("auth.login.password_ok_mfa_required", AlwaysDone, Account),
        ("auth.mfa.success", AlwaysDone, Account),
        ("auth.mfa.failure", AlwaysRefused, Account),
        ("auth.mfa.lockout", AlwaysRefused, Account),
        ("auth.password.changed_self", AlwaysDone, Account),
        ("auth.password.reset_requested", AlwaysDone, Account),
        ("auth.password.reset_email_sent", AlwaysDone, Account),
        ("auth.password.reset_email_failed", AlwaysFailed, Account),
        ("auth.password.reset_throttled", AlwaysRefused, Account),
        ("auth.password.reset_completed", AlwaysDone, Account),
        ("auth.email.verification_requested", DoneOrRefused, Account),
        ("auth.email.verification_email_sent", AlwaysDone, Account),
        (
            "auth.email.verification_email_failed",
            AlwaysFailed,
            Account,
        ),
        ("auth.email.verified", AlwaysDone, Account),
        ("auth.email.change_requested", DoneOrRefused, Account),
        ("auth.email.change_email_sent", AlwaysDone, Account),
        ("auth.email.change_email_failed", AlwaysFailed, Account),
        ("auth.email.change_notice_sent", AlwaysDone, Account),
        ("auth.email.change_notice_failed", AlwaysFailed, Account),
        ("auth.email.changed", AlwaysDone, Account),
        ("auth.email.change_cancelled", AlwaysDone, Account),
        ("auth.refresh.rotated", AlwaysDone, Account),
        ("auth.refresh.theft_detected", AlwaysRefused, Account),
        ("auth.session.revoked", AlwaysDone, Account),
        ("auth.sessions.revoked", AlwaysDone, Account),
        ("auth.consent.granted", AlwaysDone, App),
        ("auth.consent.revoked", AlwaysDone, App),
        ("auth.mfa.factor_added", AlwaysDone, Account),
        ("auth.mfa.factor_removed", AlwaysDone, Account),
        ("auth.mfa.factor_renamed", AlwaysDone, Account),
        ("auth.step_up.success", AlwaysDone, Account),
        ("auth.step_up.failure", AlwaysRefused, Account),
        ("auth.step_up.session_revoked", AlwaysRefused, Account),
        ("auth.step_up.federated_refused", AlwaysRefused, Account),
        ("auth.federation.signin.success", AlwaysDone, Account),
        ("auth.federation.provisioned", AlwaysDone, Account),
        ("auth.federation.mfa_required", AlwaysDone, Account),
        ("auth.federation.mfa_success", AlwaysDone, Account),
        ("auth.federation.mfa_rejected", AlwaysRefused, Account),
        ("auth.federation.mfa_exhausted", AlwaysRefused, Account),
        ("auth.federation.mfa_invalidated", AlwaysRefused, Account),
        ("auth.federation.signin.denied", AlwaysRefused, Account),
        (
            "auth.federation.signin.upstream_failure",
            AlwaysFailed,
            NoTarget,
        ),
        ("auth.federation.takeover_blocked", AlwaysRefused, NoTarget),
        ("auth.federation.link_required", AlwaysRefused, NoTarget),
        ("auth.smtp_config.changed", AlwaysDone, NoTarget),
        ("auth.tokens.ended_at_upgrade", AlwaysDone, NoTarget),
        ("user.create", AlwaysDone, Account),
        ("user.disable", AlwaysDone, Account),
        ("user.enable", AlwaysDone, Account),
        ("user.delete", AlwaysDone, Account),
        ("user.role_change", AlwaysDone, Account),
        ("user.display_name_change", AlwaysDone, Account),
        ("user.language_change", AlwaysDone, Account),
        ("user.username_change", AlwaysDone, Account),
        ("user.username_release", AlwaysDone, NoTarget),
        ("user.email_change_requested", DoneOrRefused, Account),
        ("user.email_change_cancelled", AlwaysDone, Account),
        ("user.recovery_link.issued", AlwaysDone, Account),
        ("mfa.admin_reset", AlwaysDone, Account),
        ("admin.user.unlock", AlwaysDone, Account),
        ("client.create", AlwaysDone, App),
        ("client.update", AlwaysDone, App),
        ("client.update_form", AlwaysDone, App),
        ("client.disable", AlwaysDone, App),
        ("client.enable", AlwaysDone, App),
        ("client.delete", AlwaysDone, App),
        ("client.rotate_secret", AlwaysDone, App),
        ("client.dev_secret_set", AlwaysDone, App),
        ("client.app_identity_changed", AlwaysDone, App),
        ("client.scope_list.made_explicit", AlwaysDone, App),
        ("client.dynamic_register", AlwaysDone, App),
        ("client.registration_token.created", AlwaysDone, Other),
        ("client.registration_token.revoked", AlwaysDone, Other),
        ("signing_key.rotate", AlwaysDone, SigningKey),
        ("signing_key.delete", AlwaysDone, SigningKey),
        ("admin.master_key.resealed", AlwaysDone, NoTarget),
        ("admin.master_key.rotated", AlwaysDone, NoTarget),
        ("admin.master_key.backup_removed", AlwaysDone, NoTarget),
        ("admin.master_key.backup_renewed", AlwaysDone, NoTarget),
        ("admin.setup.completed", AlwaysDone, Account),
        ("settings.pending_change.created", AlwaysDone, Other),
        ("settings.pending_change.applied", AlwaysDone, Other),
        ("settings.pending_change.cancelled", AlwaysDone, Other),
        (
            "settings.pending_change.binding_failed",
            AlwaysRefused,
            Other,
        ),
        ("settings.default_language.changed", AlwaysDone, NoTarget),
        ("settings.hibp_mode.changed", AlwaysDone, NoTarget),
        ("settings.idle_timeout.changed", AlwaysDone, NoTarget),
        ("settings.max_sessions.changed", AlwaysDone, NoTarget),
        ("settings.metrics_token.rotated", AlwaysDone, NoTarget),
        ("settings.password_min_len.changed", AlwaysDone, NoTarget),
        ("federation.provider.created", AlwaysDone, Provider),
        ("federation.provider.policy_updated", AlwaysDone, Provider),
        (
            "federation.provider.removed_from_configuration",
            AlwaysDone,
            Provider,
        ),
        (
            "federation.provider.display_name_changed",
            AlwaysDone,
            Provider,
        ),
        ("federation.provider.enabled", AlwaysDone, Provider),
        ("federation.provider.disabled", AlwaysDone, Provider),
        ("federation.provider.deleted", AlwaysDone, Provider),
        ("federation.link.deleted", AlwaysDone, Account),
        ("audit.chain.verification_failed", AlwaysFailed, NoTarget),
        ("oauth2.exchange_code.user_revoked", AlwaysRefused, App),
        ("token.introspect", Answers, App),
        ("token.revoke", AlwaysDone, App),
    ];

    assert_eq!(EXPECTED.len(), 106, "the accepted table has 106 events");
    assert_eq!(
        EXPECTED
            .iter()
            .filter(|(_, o, _)| *o == AlwaysRefused)
            .count(),
        17,
        "17 Refused"
    );
    assert_eq!(
        EXPECTED
            .iter()
            .filter(|(_, o, _)| *o == AlwaysFailed)
            .count(),
        6,
        "6 Failed"
    );
    assert_eq!(
        EXPECTED
            .iter()
            .filter(|(_, o, _)| *o == DoneOrRefused)
            .count(),
        3,
        "3 Done or Refused"
    );
    assert_eq!(
        EXPECTED.iter().filter(|(_, o, _)| *o == Answers).count(),
        1,
        "1 its answer"
    );
    assert_eq!(
        EXPECTED.iter().filter(|(_, o, _)| *o == AlwaysDone).count(),
        79,
        "the other 79 Done"
    );

    for (name, outcome, target) in EXPECTED {
        let kind = kind_for_name(name);
        assert!(kind.is_some(), "{name} is not a registered event name");
        let meaning = meaning_of(kind.unwrap());
        assert_eq!(meaning.outcome, *outcome, "{name}'s outcome");
        assert_eq!(meaning.target, *target, "{name}'s target");
    }
}

/// D1: a retired name has a meaning read from the closed list, not from
/// `kind_for_name` (which must return `None` for it: nothing writes it
/// anymore).
#[test]
fn a_retired_name_has_a_meaning_but_no_kind() {
    assert_eq!(kind_for_name("user.reset_password"), None);
    assert_eq!(
        retired_event_meaning("user.reset_password"),
        Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account
        })
    );
    assert_eq!(
        event_meaning("user.reset_password"),
        Some(EventMeaning {
            outcome: OutcomeDeclaration::AlwaysDone,
            target: TargetKind::Account
        })
    );
}

/// D1: a name in neither list -- never registered, never retired -- has
/// no meaning at all.
#[test]
fn an_unregistered_name_has_no_meaning() {
    assert_eq!(event_meaning("not.a.real.event"), None);
}

// ── Registry unit tests (Stage 1 item 5) ────────────────────────────
// Duplicate-name, class-mismatch, missing-field, and stable-serialization
// are checked against the slice's real descriptor table in
// `commands.rs`'s own test module (it owns the table); this module
// tests the registry machinery itself, independent of any one slice.

#[test]
fn audit_attributes_builder_rejects_duplicate_names() {
    let err = AuditAttributes::builder()
        .attribute("a", "1")
        .attribute("a", "2")
        .build()
        .unwrap_err();
    assert_eq!(err, AuditBuildError::DuplicateAttribute("a"));
}

#[test]
fn audit_attributes_builder_rejects_too_many() {
    let mut builder = AuditAttributes::builder();
    for i in 0..MAX_ATTRIBUTES {
        builder = builder.attribute(Box::leak(i.to_string().into_boxed_str()), "v");
    }
    builder = builder.attribute("one_too_many", "v");
    assert_eq!(
        builder.build().unwrap_err(),
        AuditBuildError::TooManyAttributes
    );
}

#[test]
fn audit_attributes_builder_rejects_oversize_value() {
    let long = "x".repeat(MAX_ATTRIBUTE_VALUE_BYTES + 1);
    let err = AuditAttributes::builder()
        .attribute("a", long)
        .build()
        .unwrap_err();
    assert_eq!(err, AuditBuildError::AttributeTooLong("a"));
}

#[test]
fn audit_attributes_builder_accepts_within_bounds() {
    let attrs = AuditAttributes::builder()
        .attribute("a", "1")
        .attribute("b", "2")
        .build()
        .unwrap();
    let collected: Vec<_> = attrs.iter().collect();
    assert_eq!(collected, vec![("a", "1"), ("b", "2")]);
}

#[test]
fn audit_result_as_str_is_stable() {
    // SIEM queries and audit-log alerts pivot on these strings.
    assert_eq!(AuditResult::Ok.as_str(), "ok");
    assert_eq!(AuditResult::Failure.as_str(), "failure");
}

// ── Stage 2 item 1: AuthorizedCommandContext gating ─────────────────
// The negative property (a `forbidden` command cannot use
// `for_system_actor`) is a compile-time fact, proved by
// `tests/compile_fail/system_principal_forbidden_cannot_use_system_
// actor.rs`, not by anything runnable here. This test only checks that
// the proof-only command's own macro-generated wiring is correct —
// that `declare_write_command!`'s `system_principal: forbidden;` arm
// didn't silently produce a mismatched or unreachable descriptor.

#[test]
fn proof_only_forbidden_command_descriptor_matches() {
    let descriptor = ProofOnlyForbiddenSystemPrincipalCommand::descriptor(
        &ProofOnlyForbiddenSystemPrincipalEvent::Occurred,
    );
    assert_eq!(
        descriptor.kind,
        AuditEventKind::ProofOnlySystemPrincipalForbidden
    );
    assert_eq!(descriptor.name, "proof_only.system_principal_forbidden");
}

// ── F2 (`0.99.0` stage 1 fix round): `required_when` ────────────────
//
// `attribute_is_required` is exercised through the real `class_a_body`
// path (via `ProofOnlyRequiredWhenCommand`, not a bare unit call), the
// same way a real command's own stale/fresh pair is tested elsewhere in
// this codebase -- the property that matters is what the Class-A runner
// actually does with a transaction, not what the predicate alone returns.

fn fresh_db() -> crate::Database {
    crate::Database::open_in_memory(crate::crypto::MasterKey::generate()).expect("db")
}

#[tokio::test]
async fn required_when_satisfied_commits() {
    let db = fresh_db();
    let context = AuthorizedCommandContext::<ProofOnlyRequiredWhenCommand>::for_system_actor(None);
    let result = db
        .class_a(
            context,
            |_tx: &mut ClassATx<'_, ProofOnlyRequiredWhenCommand>| {
                Ok::<_, StoreError>((
                    (),
                    ProofOnlyRequiredWhenEvent::Occurred {
                        mode: "strict",
                        proof: Some("x"),
                    },
                ))
            },
        )
        .await;
    assert!(result.is_ok(), "expected Ok, got an error");
}

#[tokio::test]
async fn required_when_condition_not_met_commits_without_the_attribute() {
    let db = fresh_db();
    let context = AuthorizedCommandContext::<ProofOnlyRequiredWhenCommand>::for_system_actor(None);
    let result = db
        .class_a(
            context,
            |_tx: &mut ClassATx<'_, ProofOnlyRequiredWhenCommand>| {
                Ok::<_, StoreError>((
                    (),
                    ProofOnlyRequiredWhenEvent::Occurred {
                        mode: "lenient",
                        proof: None,
                    },
                ))
            },
        )
        .await;
    assert!(result.is_ok(), "expected Ok, got an error");
}

/// F2's own named mutation: the condition-met shape drops the conditioned
/// attribute from its rendered attributes. Before this fix, nothing would
/// catch this -- the attribute was `required: false` outright (U19's own
/// first-round fix, reverted in this round). Now the runner rolls it back.
#[tokio::test]
async fn required_when_unmet_rolls_back() {
    let db = fresh_db();
    let context = AuthorizedCommandContext::<ProofOnlyRequiredWhenCommand>::for_system_actor(None);
    let result = db
        .class_a(
            context,
            |_tx: &mut ClassATx<'_, ProofOnlyRequiredWhenCommand>| {
                Ok::<_, StoreError>((
                    (),
                    ProofOnlyRequiredWhenEvent::Occurred {
                        mode: "strict",
                        proof: None,
                    },
                ))
            },
        )
        .await;
    assert!(
        matches!(&result, Err(StoreError::Integrity(msg)) if msg.contains("proof")),
        "expected the transaction to roll back with a StoreError::Integrity mentioning \"proof\""
    );
}

/// RFC 104 fix round 1, item 2: the one "is this typed text?" decision,
/// exercised directly rather than only through its callers.
mod target_is_nameable_tests {
    use super::super::target_is_nameable;

    #[test]
    fn a_plain_account_target_is_always_nameable() {
        assert!(target_is_nameable("user.create", None));
    }

    #[test]
    fn a_matched_account_login_failure_is_nameable() {
        assert!(target_is_nameable("auth.login.failure", Some("count=2")));
    }

    #[test]
    fn a_typed_text_login_failure_is_never_nameable() {
        assert!(!target_is_nameable("auth.login.failure", None));
        assert!(!target_is_nameable(
            "auth.login.failure",
            Some("reason=unknown_user")
        ));
    }

    #[test]
    fn an_app_or_provider_target_is_nameable() {
        assert!(target_is_nameable("client.create", None));
        assert!(target_is_nameable("federation.provider.enabled", None));
    }

    #[test]
    fn a_target_kind_with_no_name_is_never_nameable() {
        assert!(!target_is_nameable("signing_key.rotate", None));
        assert!(!target_is_nameable(
            "settings.default_language.changed",
            None
        ));
    }

    #[test]
    fn an_unregistered_action_is_never_nameable() {
        assert!(!target_is_nameable("ghost.event", Some("count=1")));
    }
}

/// RFC 104 fix round 1, item 8: an always-outcome event's row takes its
/// declaration's own value and ignores a wrong one from the writer --
/// `recorded_value()` existed with no caller before this round, so a
/// wrong value planted in any of these writers reached a row with no
/// test noticing (measured directly in the running server for
/// `auth.login.failure`, which read `ok`).
mod recorded_outcome_value_tests {
    use super::super::{AuditEventKind, recorded_outcome_value, recorded_outcome_value_by_name};

    /// The fix round's own five named writers, by kind.
    #[test]
    fn a_wrong_value_never_reaches_the_row_of_a_named_always_event() {
        for kind in [
            AuditEventKind::AuthLoginFailure,
            AuditEventKind::AuthMfaFailure,
            AuditEventKind::AuthStepUpFailure,
            AuditEventKind::RefreshTheftDetected,
            AuditEventKind::AuthFederationSigninUpstreamFailure,
        ] {
            assert_ne!(
                recorded_outcome_value(kind, "deliberately-wrong"),
                "deliberately-wrong",
                "{kind:?} must not record a planted wrong value"
            );
        }
    }

    /// The same five, through the name-based entry point
    /// (`events::emit` and the two direct rows in `authn/session.rs`
    /// use this one, not the typed-kind one).
    #[test]
    fn a_wrong_value_never_reaches_the_row_of_a_named_always_event_by_name() {
        for name in [
            "auth.login.failure",
            "auth.mfa.failure",
            "auth.step_up.failure",
            "auth.refresh.theft_detected",
            "auth.federation.signin.upstream_failure",
        ] {
            assert_ne!(
                recorded_outcome_value_by_name(name, "deliberately-wrong"),
                "deliberately-wrong",
                "{name} must not record a planted wrong value"
            );
        }
    }

    #[test]
    fn each_always_kind_records_its_own_declared_value_regardless_of_the_writer() {
        assert_eq!(
            recorded_outcome_value(AuditEventKind::AuthLoginFailure, "ok"),
            "denied"
        );
        assert_eq!(
            recorded_outcome_value(AuditEventKind::AuthFederationSigninUpstreamFailure, "ok"),
            "failure"
        );
    }

    /// A `DoneOrRefused` (or `Answers`) event's writer still decides --
    /// this override must never silently take that authority away from
    /// the one kind of event whose row genuinely varies.
    #[test]
    fn a_done_or_refused_event_keeps_the_writers_own_value() {
        assert_eq!(
            recorded_outcome_value(AuditEventKind::AuthEmailVerificationRequested, "ok"),
            "ok"
        );
        assert_eq!(
            recorded_outcome_value(AuditEventKind::AuthEmailVerificationRequested, "denied"),
            "denied"
        );
    }

    #[test]
    fn an_unregistered_name_passes_the_writers_value_through() {
        assert_eq!(
            recorded_outcome_value_by_name("ghost.event", "whatever"),
            "whatever"
        );
    }
}
