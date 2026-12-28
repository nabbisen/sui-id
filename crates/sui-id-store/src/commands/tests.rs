#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::registry::{CommandSpec, SystemPrincipalPermitted};

// ── Stage 2 item 1: every slice command is a deliberate declaration,
//    not a silent default. A compile-time fact, not a runtime check —
//    this only fails to *compile* if a `system_principal:` clause is
//    ever removed or the macro's `permitted` arm stops emitting the
//    impl; it can't regress at runtime.
const _: fn() = || {
    fn assert_system_principal_permitted<C: SystemPrincipalPermitted>() {}
    assert_system_principal_permitted::<U22>();
    assert_system_principal_permitted::<U08>();
    assert_system_principal_permitted::<U10>();
    assert_system_principal_permitted::<U37>();
    assert_system_principal_permitted::<C15>();
    // U01-U07 and U09 are deliberately absent: all eight are
    // `system_principal: forbidden` (an authenticated actor —
    // admin or self-service — is required; U09's self-service actor
    // is still an "authorized actor" in `for_authorized_actor`'s
    // sense, just not an admin one). U01's compile-negative proof is
    // `tests/compile_fail/
    // admin_command_forbidden_cannot_use_system_actor.rs` — there is
    // no positive equivalent to assert here, since "does not
    // implement a trait" isn't expressible as a bound.
};

// ── Stage 1 item 5: duplicate-name / class-mismatch / missing-field /
//    stable-serialization tests, against this slice's real table ──────

fn all_descriptors() -> Vec<&'static EventDescriptor> {
    vec![
        &K01_ROTATED,
        &U22_FAILURE,
        &U22_LOCKOUT,
        &U01_CREATE,
        &U02_DISABLE,
        &U03_ENABLE,
        &U04_DELETE,
        &U05_ROLE_CHANGE,
        &U07_ADMIN_RESET,
        &U08_UNLOCK,
        &U09_CHANGED_SELF,
        &U10_RESET_COMPLETED,
        &U37_ISSUED,
        &U38_DISPLAY_NAME_CHANGE,
        &U39_LANGUAGE_CHANGE,
        &U40_USERNAME_CHANGE,
        &U41_USERNAME_RELEASE,
        &T04_ROTATED,
        &T04_THEFT_DETECTED,
        &L06_FAILURE,
        &L06_SESSION_REVOKED,
        &MFA_FACTOR_ADDED,
        &L01_SUCCESS,
        &L02_SUCCESS,
        &L05_SUCCESS,
        &L04_SUCCESS,
        &L07_FAILURE,
        &L07_LOCKOUT,
        &C15_DYNAMIC_REGISTER,
        &F04_PROVISIONED,
    ]
}

#[test]
fn no_duplicate_event_names() {
    let names: Vec<&str> = all_descriptors().iter().map(|d| d.name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        names.len(),
        sorted.len(),
        "duplicate event name in the descriptor table: {names:?}"
    );
}

#[test]
fn no_duplicate_event_kinds() {
    let kinds: Vec<AuditEventKind> = all_descriptors().iter().map(|d| d.kind).collect();
    let mut sorted = kinds.clone();
    sorted.sort_by_key(|k| format!("{k:?}"));
    sorted.dedup();
    assert_eq!(kinds.len(), sorted.len(), "duplicate AuditEventKind");
}

/// The correction requested against the 2026-09-08 blocking finding
/// (`.git-exclude/reviewed/094-stage2-addendum-decision-consuming-
/// constructor-2026-09-08.md` §3): the compile-time mechanism
/// (`for_system_actor` gated to `SystemPrincipalPermitted`,
/// `for_authorized_actor` structurally unable to omit the actor)
/// only closes two of three possible `(system_principal,
/// ActorRequirement)` pairings. It does not stop a command declaring
/// `system_principal: permitted;` *and* an `ActorRequirement::Required`
/// descriptor — that command's only-gated constructor still produces
/// `actor: None` for a descriptor that says the actor is mandatory,
/// and nothing rejects it. Measured, not assumed, before writing this
/// test: setting one of U22's descriptors to `Required` while leaving
/// U22 `permitted` compiled and every other test still passed.
///
/// General over both directions (§5 of the same review, requested
/// explicitly): `None` also requires `forbidden` — a command whose
/// only constructor is `for_authorized_actor` cannot honour a
/// descriptor that says the actor must never be present either.
/// `Optional` is compatible with both, so it isn't asserted against.
///
/// Hand-maintained per command, the same way `all_descriptors()`
/// already is: whether a command implements `SystemPrincipalPermitted`
/// isn't queryable as runtime data, so this can't be generated from
/// the descriptor table the way `no_duplicate_event_names` is.
#[test]
fn actor_requirement_agrees_with_system_principal_for_every_command() {
    fn check(
        command: &str,
        system_principal_permitted: bool,
        descriptors: &[&'static EventDescriptor],
    ) {
        for d in descriptors {
            match d.actor {
                ActorRequirement::Required => assert!(
                    !system_principal_permitted,
                    "{command} ({}): ActorRequirement::Required but \
                     system_principal: permitted -- for_system_actor \
                     can still construct a context with no actor",
                    d.name
                ),
                ActorRequirement::None => assert!(
                    system_principal_permitted,
                    "{command} ({}): ActorRequirement::None but \
                     system_principal: forbidden -- for_authorized_actor \
                     is the only constructor and it always supplies an actor",
                    d.name
                ),
                ActorRequirement::Optional => {}
            }
        }
    }

    check("K01", false, &[&K01_ROTATED]);
    check("U22", true, &[&U22_FAILURE, &U22_LOCKOUT]);
    check("U01", false, &[&U01_CREATE]);
    check("U02", false, &[&U02_DISABLE]);
    check("U03", false, &[&U03_ENABLE]);
    check("U04", false, &[&U04_DELETE]);
    check("U05", false, &[&U05_ROLE_CHANGE]);
    check("U07", true, &[&U07_ADMIN_RESET]);
    check("U08", true, &[&U08_UNLOCK]);
    check("U09", false, &[&U09_CHANGED_SELF]);
    check("U10", true, &[&U10_RESET_COMPLETED]);
    check("U37", true, &[&U37_ISSUED]);
    check("U38", false, &[&U38_DISPLAY_NAME_CHANGE]);
    check("U39", false, &[&U39_LANGUAGE_CHANGE]);
    check("U40", false, &[&U40_USERNAME_CHANGE]);
    check("U41", false, &[&U41_USERNAME_RELEASE]);
    check("T04", true, &[&T04_ROTATED, &T04_THEFT_DETECTED]);
    check("L05", false, &[&L05_SUCCESS]);
    check("L06", false, &[&L06_FAILURE, &L06_SESSION_REVOKED]);
    check("U12", false, &[&MFA_FACTOR_ADDED]);
    check("U14", false, &[&MFA_FACTOR_ADDED]);
    check("U15", false, &[&MFA_FACTOR_ADDED]);
    check("L01", false, &[&L01_SUCCESS]);
    check("L02", false, &[&L02_SUCCESS]);
    check("L03", false, &[&L01_SUCCESS]);
    check("L04", false, &[&L04_SUCCESS]);
    check("L07", false, &[&L07_FAILURE, &L07_LOCKOUT]);
    check("F04", false, &[&F04_PROVISIONED]);
}

// `every_descriptor_is_atomic_class` lived here through RFC 096-B1 stage
// 6a: a runtime loop asserting `d.class == AuditClass::Atomic` for every
// sealed `EventDescriptor`, because `AuditClass` had a second variant,
// `MustAttempt`, for a Class-B mechanism that did not exist yet. Stage 6b
// built that mechanism (`repos::audit::emit_must_attempt`) with its own
// descriptor type, `MustAttemptDescriptor` — which has no `class` field
// at all, so it cannot be confused with an `EventDescriptor` the way a
// stray `class: AuditClass::MustAttempt` on the latter could have been.
// `AuditClass` was narrowed to its one real variant in the same change.
// The property this test checked — "every `EventDescriptor` a sealed
// Class-A command carries is Atomic" — is now true because there is no
// other value `class` could hold, not because nothing has tried the
// other one yet. `tests/compile_fail/audit_class_must_attempt_does_not_
// exist.rs` is the replacement: the old assertion proved a runtime fact
// about today's descriptors; this one proves the fact can never stop
// holding, by showing the variant it would need does not exist to name.

#[test]
fn k01_descriptor_maps_are_exhaustive_and_correct() {
    let event = K01Event::Rotated {
        new_key: SigningKeyId::new(),
        algorithm: "ed25519".into(),
        starts_signing_at: chrono::Utc::now(),
        reason: None,
        step_up: SessionStepUpEvidence::Fresh {
            method: "totp".into(),
            age_secs: 10,
        },
    };
    assert_eq!(K01::descriptor(&event).name, "signing_key.rotate");
}

#[test]
fn u22_both_branches_map_to_distinct_descriptors() {
    let uid = UserId::new();
    let failure = U22Event::Failure {
        user_id: uid,
        count: 1,
    };
    let lockout = U22Event::Lockout {
        user_id: uid,
        count: 5,
        locked_for_secs: 30,
    };
    assert_eq!(U22::descriptor(&failure).name, "auth.login.failure");
    assert_eq!(U22::descriptor(&lockout).name, "auth.lockout");
    assert_ne!(
        U22::descriptor(&failure).name,
        U22::descriptor(&lockout).name
    );
}

#[test]
fn u01_has_one_event_and_the_warned_hibp_event_is_retired() {
    // RFC 115 D9: U01 sets no password, so the HIBP-flagged branch is
    // unreachable and its event is gone from the registry. Pinned by name so
    // a revival shows up as a diff here.
    let created = U01Event::Created {
        user_id: UserId::new(),
    };
    assert_eq!(U01::descriptor(&created).name, "user.create");
    assert!(
        all_descriptors()
            .iter()
            .all(|d| d.name != "user.create_warned_hibp"),
        "user.create_warned_hibp must not be registered"
    );
}

#[test]
fn missing_field_is_a_compile_error_not_a_runtime_check() {
    // Not a runnable test: documents that `AttributeSpec` mismatches
    // (a variant's `attributes()` emitting a name absent from its
    // descriptor's `attributes` list) are not currently caught here —
    // that check belongs to the structural comparison tool (Stage 1
    // item 6), which reads the generated attribute set against the
    // declared one. Registering it as a known gap rather than a silent
    // omission: see the Stage 1 submission's disclosure section.
}

// ── Stage 1 item 4: generated reference documentation ───────────────

#[test]
fn reference_markdown_covers_every_descriptor_and_is_deterministic() {
    let descriptors = all_descriptors();
    let rendered = crate::registry::generate_reference_markdown(&descriptors);

    for d in &descriptors {
        assert!(
            rendered.contains(&format!("`{}`", d.name)),
            "reference table is missing {}",
            d.name
        );
    }
    // K01's declared attribute must actually appear, not just the
    // event name -- proves the attribute column isn't silently empty.
    assert!(rendered.contains("`algorithm`"));

    let rendered_again = crate::registry::generate_reference_markdown(&descriptors);
    assert_eq!(
        rendered, rendered_again,
        "generation must be deterministic — a doc-drift check diffs two renders"
    );
}

// ── Stable-serialization: event names, once emitted, never change
//    shape silently. ─────────────────────────────────────────────────

#[test]
fn event_names_match_command_inventory() {
    // These strings are the audit-log `action` column's contract
    // with every existing consumer (SIEM queries, `rfcs/handoffs/
    // 094-transactional-audit/command-inventory.md`). Pinned literally,
    // not derived, so a rename shows up as a diff here.
    let expected = [
        "signing_key.rotate",
        "auth.login.failure",
        "auth.lockout",
        "user.create",
        "user.disable",
        "user.enable",
        "user.delete",
        "user.role_change",
        "mfa.admin_reset",
        "admin.user.unlock",
        "auth.password.changed_self",
        "auth.password.reset_completed",
        "user.recovery_link.issued",
        "auth.refresh.rotated",
        "auth.refresh.theft_detected",
        "auth.step_up.success",
        "auth.step_up.failure",
        "auth.step_up.session_revoked",
        "auth.mfa.factor_added",
        "auth.login.success",
        "auth.mfa.success",
        "auth.federation.signin.success",
        "auth.mfa.failure",
        "auth.mfa.lockout",
        "client.dynamic_register",
        "auth.federation.provisioned",
        "user.display_name_change",
        "user.language_change",
        "user.username_change",
        "user.username_release",
    ];
    let mut actual: Vec<&str> = all_descriptors().iter().map(|d| d.name).collect();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

// ── End-to-end runner tests ─────────────────────────────────────────
// Real `Database`, real SQLite. Proves the runners actually work, not
// just that the descriptor tables are internally consistent.

#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
pub(crate) mod runner;

// ── RFC 102 stage 5a: bounded upstream identifiers on L03 and L04 ──────

fn attribute_map(attributes: &AuditAttributes) -> Vec<(String, String)> {
    attributes
        .iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[test]
fn l03_success_records_source_and_stable_id() {
    let event = L03Event::Success {
        user_id: UserId::new(),
        source: "corp".into(),
        stable_id: "uid=bob,ou=people,dc=example,dc=com".into(),
        evicted: 0,
    };
    assert_eq!(L03::descriptor(&event).name, "auth.login.success");
    assert_eq!(
        attribute_map(&event.attributes().expect("attributes")),
        vec![
            ("evicted".to_owned(), "0".to_owned()),
            ("source".to_owned(), "corp".to_owned()),
            (
                "stable_id".to_owned(),
                "uid=bob,ou=people,dc=example,dc=com".to_owned()
            ),
        ]
    );
}

#[test]
fn l03_stable_id_is_truncated_to_255_bytes() {
    let long = "x".repeat(600);
    let event = L03Event::Success {
        user_id: UserId::new(),
        source: "corp".into(),
        stable_id: long.clone(),
        evicted: 0,
    };
    let attributes = event.attributes().expect("a long id still builds");
    let stable_id = attributes
        .iter()
        .find(|(k, _)| *k == "stable_id")
        .map(|(_, v)| v.to_owned())
        .expect("stable_id");
    assert_eq!(stable_id, long[..EXTERNAL_ID_ATTRIBUTE_BYTES]);
}

/// RFC 096 `:714-715` (stage 7's own carried-in item): L04 no longer
/// carries the upstream `sub` as an attribute at all -- it already lives
/// durably on the `federation_link` row, so the audit trail stays
/// reconstructible from internal ids without it. Unlike
/// [`l03_stable_id_is_truncated_to_255_bytes`], there is no corresponding
/// "L04's sub is truncated" test any more: that behaviour no longer
/// exists, not merely untested.
#[test]
fn l04_success_records_provider() {
    let event = L04Event::Success {
        user_id: UserId::new(),
        provider: "up".into(),
        evicted: 1,
    };
    assert_eq!(
        L04::descriptor(&event).name,
        "auth.federation.signin.success"
    );
    assert_eq!(
        attribute_map(&event.attributes().expect("attributes")),
        vec![
            ("provider".to_owned(), "up".to_owned()),
            ("evicted".to_owned(), "1".to_owned()),
        ]
    );
}

/// RFC 096 `:714-715`: F04's attributes carry only internal ids and the
/// fixed mode literal -- never the upstream `sub` the handler resolved
/// this user by. Mutation evidence (stage 7's own package): adding `sub`
/// as a third attribute here is exactly what this test exists to catch.
#[test]
fn f04_provisioned_records_only_provider_id_and_mode() {
    let provider_id = FederationProviderId::new();
    let event = F04Event::Provisioned {
        user_id: UserId::new(),
        provider_id,
    };
    assert_eq!(F04::descriptor(&event).name, "auth.federation.provisioned");
    assert_eq!(
        attribute_map(&event.attributes().expect("attributes")),
        vec![
            ("provider_id".to_owned(), provider_id.to_string()),
            ("mode".to_owned(), "provision_on_first_login".to_owned()),
        ]
    );
}

#[test]
fn truncate_utf8_leaves_short_values_alone() {
    assert_eq!(truncate_utf8("abc", 255), "abc");
    assert_eq!(truncate_utf8(&"a".repeat(255), 255).len(), 255);
    assert_eq!(truncate_utf8("ééé", 3), "é");
}

// ── RFC 102 stage 7: B4 ─────────────────────────────────────────────────

#[test]
fn b4_every_gated_descriptor_requires_step_up() {
    for d in [
        &U02_DISABLE,
        &U03_ENABLE,
        &U04_DELETE,
        &U07_ADMIN_RESET,
        &U37_ISSUED,
        &K01_ROTATED,
    ] {
        let step_up = d
            .attributes
            .iter()
            .find(|a| a.name == "step_up")
            .unwrap_or_else(|| panic!("{} has no step_up attribute", d.name));
        assert!(step_up.required, "{}: step_up must be required", d.name);
    }
    // No other descriptor requires anything yet, except K01's own
    // `starts_signing_at` (RFC 152 D5, Q7): derived from the key's own
    // `created_at`, never absent, so it is required like `step_up` is.
    for d in all_descriptors() {
        for a in d.attributes {
            if a.required {
                assert!(
                    a.name == "step_up"
                        || (d.name == "signing_key.rotate" && a.name == "starts_signing_at"),
                    "{}: unexpected required {}",
                    d.name,
                    a.name
                );
            }
        }
    }
}

#[test]
fn b4_session_evidence_renders_only_session_forms() {
    // Structural: `SessionStepUpEvidence` is what a session-bound entry
    // computes, and RFC 154 stage 2 §3.1 leaves it exactly this one form
    // -- stage 1's `NotRequired` interim is gone. The system-principal
    // form is written only by the operator entries, `U07Event::OperatorReset`
    // and `U37Event::OperatorIssued`.
    let evidence = SessionStepUpEvidence::Fresh {
        method: "totp".into(),
        age_secs: 12,
    };
    let rendered = evidence.as_attribute();
    assert!(rendered.starts_with("fresh:"), "{rendered}");
    assert!(!rendered.contains("not_applicable"));
    // Exhaustive: adding a variant fails to compile here until it is
    // considered.
    match evidence {
        SessionStepUpEvidence::Fresh { .. } => {}
    }
    assert_eq!(
        SessionStepUpEvidence::Fresh {
            method: "webauthn".into(),
            age_secs: 42
        }
        .as_attribute(),
        "fresh:webauthn:42"
    );
}

#[test]
fn b4_only_the_operator_reset_records_not_applicable() {
    let uid = UserId::new();
    let web = U07Event::Reset {
        user_id: uid,
        totp_removed: false,
        passkeys_removed: 0,
        reason: None,
        step_up: SessionStepUpEvidence::Fresh {
            method: "totp".into(),
            age_secs: 12,
        },
    };
    let cli = U07Event::OperatorReset {
        user_id: uid,
        totp_removed: false,
        passkeys_removed: 0,
        reason: "lost".into(),
    };
    let step_up = |e: &U07Event| {
        e.attributes()
            .expect("attributes")
            .iter()
            .find(|(k, _)| *k == "step_up")
            .map(|(_, v)| v.to_owned())
    };
    assert_eq!(step_up(&web).as_deref(), Some("fresh:totp:12"));
    assert_eq!(
        step_up(&cli).as_deref(),
        Some("not_applicable:system_principal")
    );
}

// ── RFC 103 stage 3: U37 ────────────────────────────────────────────────

#[test]
fn u37_both_entries_record_the_same_attribute_set_and_differ_in_via_and_step_up() {
    let target = UserId::new();
    let expires_at = chrono::DateTime::parse_from_rfc3339("2026-09-22T12:30:00Z")
        .expect("time")
        .with_timezone(&chrono::Utc);
    let web = U37Event::Issued {
        target,
        reason: "call-back verified".into(),
        expires_at,
        invalidated: 2,
        provisioning: false,
        step_up: SessionStepUpEvidence::Fresh {
            method: "totp".into(),
            age_secs: 7,
        },
    };
    let cli = U37Event::OperatorIssued {
        target,
        reason: "call-back verified".into(),
        expires_at,
        invalidated: 0,
        provisioning: false,
    };
    assert_eq!(U37::descriptor(&web).name, "user.recovery_link.issued");
    assert_eq!(U37::descriptor(&cli).name, "user.recovery_link.issued");
    assert_eq!(
        attribute_map(&web.attributes().expect("attributes")),
        vec![
            ("reason".to_owned(), "call-back verified".to_owned()),
            ("via".to_owned(), "web".to_owned()),
            ("expires_at".to_owned(), "2026-09-22T12:30:00Z".to_owned()),
            ("invalidated".to_owned(), "2".to_owned()),
            ("step_up".to_owned(), "fresh:totp:7".to_owned()),
        ]
    );
    assert_eq!(
        attribute_map(&cli.attributes().expect("attributes")),
        vec![
            ("reason".to_owned(), "call-back verified".to_owned()),
            ("via".to_owned(), "cli".to_owned()),
            ("expires_at".to_owned(), "2026-09-22T12:30:00Z".to_owned()),
            ("invalidated".to_owned(), "0".to_owned()),
            (
                "step_up".to_owned(),
                "not_applicable:system_principal".to_owned()
            ),
        ]
    );
    // Every attribute the events emit is declared, and every declared one is
    // emitted: the descriptor and the events cannot drift apart silently.
    // `provisioning` is declared but emitted only for a provisioning link
    // (RFC 115 D11): an ordinary link emits every declared attribute except
    // that one, and `u37_records_provisioning_on_both_entries…` proves the
    // provisioning link emits all of them.
    let declared: Vec<&str> = U37_ISSUED.attributes.iter().map(|a| a.name).collect();
    for event in [&web, &cli] {
        let emitted: Vec<String> = attribute_map(&event.attributes().expect("attributes"))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let mut emitted: Vec<&str> = emitted.iter().map(String::as_str).collect();
        emitted.push("provisioning");
        let mut declared = declared.clone();
        emitted.sort_unstable();
        declared.sort_unstable();
        assert_eq!(emitted, declared);
    }
}

#[test]
fn u37_records_provisioning_on_both_entries_and_only_when_it_applies() {
    // RFC 115 D11: the attribute is present, ahead of `step_up`, only for a
    // provisioning link; an ordinary link's note is unchanged.
    let target = UserId::new();
    let expires_at = chrono::Utc::now();
    let web = U37Event::Issued {
        target,
        reason: "r".into(),
        expires_at,
        invalidated: 0,
        provisioning: true,
        step_up: SessionStepUpEvidence::Fresh {
            method: "totp".into(),
            age_secs: 1,
        },
    };
    let cli = U37Event::OperatorIssued {
        target,
        reason: "r".into(),
        expires_at,
        invalidated: 0,
        provisioning: true,
    };
    for (event_attrs, last) in [
        (attribute_map(&web.attributes().expect("attrs")), "step_up"),
        (attribute_map(&cli.attributes().expect("attrs")), "step_up"),
    ] {
        let names: Vec<&str> = event_attrs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names.last(), Some(&last), "step_up stays last");
        assert!(
            event_attrs.contains(&("provisioning".to_owned(), "1".to_owned())),
            "{event_attrs:?}"
        );
        let mut emitted: Vec<&str> = event_attrs.iter().map(|(k, _)| k.as_str()).collect();
        let mut declared: Vec<&str> = U37_ISSUED.attributes.iter().map(|a| a.name).collect();
        emitted.sort_unstable();
        declared.sort_unstable();
        assert_eq!(
            emitted, declared,
            "a provisioning link emits every declared attribute"
        );
    }
}

#[test]
fn u37_events_never_carry_the_token_or_its_hash() {
    // Structural, by construction: neither variant has a field that could hold
    // one. This pins that the attribute names stay free of any such name.
    for a in U37_ISSUED.attributes {
        assert!(
            !a.name.contains("token") && !a.name.contains("hash") && !a.name.contains("secret"),
            "{}",
            a.name
        );
    }
}

#[test]
fn every_registered_event_escapes_every_one_of_its_attributes() {
    // RFC 105: the encoding is applied by the one builder, to **every** event,
    // not only the ones known to carry free text. Give each attribute each
    // registered event declares a value that imitates the next pair, render the
    // note the runner renders, and check no value crossed a boundary.
    let hostile = "x step_up=fresh:totp:1 via=cli\nnext=1";
    let mut checked = 0;
    for descriptor in all_descriptors() {
        let mut builder = AuditAttributes::builder();
        for spec in descriptor.attributes {
            builder = builder.attribute(spec.name, hostile);
        }
        let attrs = builder.build().expect("attributes");
        let Some(note) = crate::registry::render_note(&attrs) else {
            assert!(descriptor.attributes.is_empty(), "{}", descriptor.name);
            continue;
        };
        let keys: Vec<String> = crate::registry::parse_note(&note)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let declared: Vec<String> = descriptor
            .attributes
            .iter()
            .map(|a| a.name.to_owned())
            .collect();
        assert_eq!(keys, declared, "{}: {note:?}", descriptor.name);
        assert!(!note.contains('\n'), "{}: one line", descriptor.name);
        assert_eq!(
            note.matches('=').count(),
            declared.len(),
            "{}: only the separators are `=`: {note:?}",
            descriptor.name
        );
        for name in &declared {
            assert_eq!(
                crate::registry::note_field(&note, name).as_deref(),
                Some(hostile),
                "{}.{name} reads back as written",
                descriptor.name
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 10,
        "the registered events with attributes were checked ({checked})"
    );
}

#[test]
fn u10_records_origin() {
    let event = U10Event::Completed {
        user_id: UserId::new(),
        origin: crate::models::ResetTokenOrigin::Cli,
        hibp_warned: false,
        hibp_unavailable: false,
        lockout_cleared: None,
    };
    assert_eq!(
        attribute_map(&event.attributes().expect("attributes")),
        vec![("origin".to_owned(), "cli".to_owned())]
    );
}

#[test]
fn u09_and_u10_record_lockout_cleared_when_given_and_only_then() {
    // RFC 118 D5: present when a counter was non-zero or a lock was live,
    // after `hibp` on U10, and absent otherwise.
    let u10 = U10Event::Completed {
        user_id: UserId::new(),
        origin: crate::models::ResetTokenOrigin::Email,
        hibp_warned: true,
        hibp_unavailable: false,
        lockout_cleared: Some(4),
    };
    assert_eq!(
        attribute_map(&u10.attributes().expect("attributes")),
        vec![
            ("origin".to_owned(), "email".to_owned()),
            ("hibp".to_owned(), "warned".to_owned()),
            ("lockout_cleared".to_owned(), "4".to_owned())
        ]
    );
    let u09 = |lockout_cleared| U09Event::Changed {
        user_id: UserId::new(),
        sessions_revoked: 0,
        refresh_tokens_revoked: 0,
        lockout_cleared,
        hibp_warned: false,
        hibp_unavailable: false,
    };
    let names = |e: &U09Event| -> Vec<String> {
        attribute_map(&e.attributes().expect("attributes"))
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert!(names(&u09(Some(3))).contains(&"lockout_cleared".to_owned()));
    assert!(!names(&u09(None)).contains(&"lockout_cleared".to_owned()));
}

#[test]
fn u10_records_a_warn_mode_breach_hit_and_only_then() {
    // RFC 115 D9: the outcome that used to be discarded. Present as
    // `hibp=warned` when the warn-mode check found the password; absent
    // otherwise, so an ordinary completion's note is unchanged.
    let warned = U10Event::Completed {
        user_id: UserId::new(),
        origin: crate::models::ResetTokenOrigin::Email,
        hibp_warned: true,
        hibp_unavailable: false,
        lockout_cleared: None,
    };
    assert_eq!(
        attribute_map(&warned.attributes().expect("attributes")),
        vec![
            ("origin".to_owned(), "email".to_owned()),
            ("hibp".to_owned(), "warned".to_owned())
        ]
    );
}

#[test]
fn u10_records_the_check_never_running_and_only_then() {
    // RFC 108 commit 3: `hibp=unavailable` when the breach check itself
    // couldn't run, kept apart from `hibp=warned` and from an ordinary
    // completion's absent note.
    let unavailable = U10Event::Completed {
        user_id: UserId::new(),
        origin: crate::models::ResetTokenOrigin::Email,
        hibp_warned: false,
        hibp_unavailable: true,
        lockout_cleared: None,
    };
    assert_eq!(
        attribute_map(&unavailable.attributes().expect("attributes")),
        vec![
            ("origin".to_owned(), "email".to_owned()),
            ("hibp".to_owned(), "unavailable".to_owned())
        ]
    );
}

#[test]
fn u09_records_a_warn_mode_breach_hit_and_only_then() {
    // RFC 104 D9: `auth.password.changed_self` carries `hibp=warned` as
    // `auth.password.reset_completed` does -- the self-service path had
    // no audit-note mechanism for this at all before this change.
    let warned = U09Event::Changed {
        user_id: UserId::new(),
        sessions_revoked: 0,
        refresh_tokens_revoked: 0,
        lockout_cleared: None,
        hibp_warned: true,
        hibp_unavailable: false,
    };
    assert_eq!(
        attribute_map(&warned.attributes().expect("attributes")),
        vec![
            ("sessions_revoked".to_owned(), "0".to_owned()),
            ("refresh_tokens_revoked".to_owned(), "0".to_owned()),
            ("hibp".to_owned(), "warned".to_owned()),
        ]
    );
}

#[test]
fn u09_records_the_check_never_running_and_only_then() {
    // RFC 104 D9, same as U10's RFC 108 commit 3 shape: `hibp=unavailable`
    // when the breach check itself couldn't run, kept apart from
    // `hibp=warned` and from an ordinary change's absent note.
    let unavailable = U09Event::Changed {
        user_id: UserId::new(),
        sessions_revoked: 0,
        refresh_tokens_revoked: 0,
        lockout_cleared: None,
        hibp_warned: false,
        hibp_unavailable: true,
    };
    assert_eq!(
        attribute_map(&unavailable.attributes().expect("attributes")),
        vec![
            ("sessions_revoked".to_owned(), "0".to_owned()),
            ("refresh_tokens_revoked".to_owned(), "0".to_owned()),
            ("hibp".to_owned(), "unavailable".to_owned()),
        ]
    );
}

// ── RFC 154 §3.1: `step_up_rule`, the one rule both the HTTP gate and
//    every in-transaction re-check decide freshness by ──────────────────

fn step_up_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

#[test]
fn no_second_factor_no_proof_is_stale() {
    // D1: the old free pass is gone. No proof at all must challenge.
    assert_eq!(
        step_up_rule(
            false,
            false,
            None,
            None,
            step_up_now(),
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn no_second_factor_fresh_password_is_fresh() {
    // D1/D2: a password proof satisfies an account with no second factor.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            false,
            false,
            Some(now),
            Some("password"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Fresh(RecordedStepUpMethod::Password)
    );
}

#[test]
fn no_second_factor_stale_password_is_stale() {
    let now = step_up_now();
    let at = now - chrono::Duration::seconds(STEP_UP_FRESHNESS_SECS + 1);
    assert_eq!(
        step_up_rule(
            false,
            false,
            Some(at),
            Some("password"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn second_factor_fresh_password_is_stale() {
    // D3: the downgrade-walk guard. A password proof never satisfies an
    // account that currently has a second factor, however fresh.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            true,
            false,
            Some(now),
            Some("password"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn second_factor_fresh_totp_is_fresh() {
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            true,
            false,
            Some(now),
            Some("totp"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Fresh(RecordedStepUpMethod::Totp)
    );
}

#[test]
fn second_factor_fresh_webauthn_is_fresh() {
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            true,
            false,
            Some(now),
            Some("webauthn"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Fresh(RecordedStepUpMethod::Webauthn)
    );
}

#[test]
fn unparseable_method_is_stale_whatever_its_age() {
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            false,
            false,
            Some(now),
            Some("unknown"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
    assert_eq!(
        step_up_rule(false, false, Some(now), None, now, STEP_UP_FRESHNESS_SECS),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn federated_with_no_second_factor_and_no_proof_is_stale() {
    // RFC 154 stage 2 §3.1: the stage-1 free pass is gone. A federated
    // account with no second factor and no recorded proof must challenge,
    // same as any other account.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(false, true, None, None, now, STEP_UP_FRESHNESS_SECS),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn federated_with_no_second_factor_fresh_password_is_stale() {
    // RFC 154 stage 2 §3.1's table: `password` stops counting the moment
    // the account is linked to a provider, even though it would have
    // counted for the same account before it linked one (D1/D2).
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            false,
            true,
            Some(now),
            Some("password"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn federated_with_no_second_factor_fresh_federated_proof_is_fresh() {
    // RFC 154 stage 2 (D4): the equivalent first-factor proof a federated
    // account with no second factor now has.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            false,
            true,
            Some(now),
            Some("federated"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Fresh(RecordedStepUpMethod::Federated)
    );
}

#[test]
fn not_federated_with_no_second_factor_fresh_federated_proof_is_stale() {
    // The mirror image: `federated` stops counting the moment the
    // account is unlinked, even if the proof was recorded while it was
    // still linked.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            false,
            false,
            Some(now),
            Some("federated"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn second_factor_fresh_federated_proof_is_stale() {
    // D3's downgrade-walk guard applies to `federated` too: it never
    // satisfies an account that currently has a second factor.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(
            true,
            true,
            Some(now),
            Some("federated"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Stale
    );
}

#[test]
fn federated_with_second_factor_follows_the_ordinary_rule() {
    // D1's interim is only for a federated account with *no* second
    // factor; one that has enrolled TOTP/WebAuthn (through whatever path
    // let it, e.g. a local credential kept from before a federation link
    // was added) is held to the ordinary rule, same as any other account.
    let now = step_up_now();
    assert_eq!(
        step_up_rule(true, true, None, None, now, STEP_UP_FRESHNESS_SECS),
        StepUpRuleOutcome::Stale
    );
    assert_eq!(
        step_up_rule(
            true,
            true,
            Some(now),
            Some("totp"),
            now,
            STEP_UP_FRESHNESS_SECS
        ),
        StepUpRuleOutcome::Fresh(RecordedStepUpMethod::Totp)
    );
}

#[test]
fn recorded_step_up_method_parse_and_second_factor_eligibility() {
    assert_eq!(
        RecordedStepUpMethod::parse("totp"),
        Some(RecordedStepUpMethod::Totp)
    );
    assert_eq!(
        RecordedStepUpMethod::parse("webauthn"),
        Some(RecordedStepUpMethod::Webauthn)
    );
    assert_eq!(
        RecordedStepUpMethod::parse("password"),
        Some(RecordedStepUpMethod::Password)
    );
    assert_eq!(
        RecordedStepUpMethod::parse("federated"),
        Some(RecordedStepUpMethod::Federated)
    );
    assert_eq!(RecordedStepUpMethod::parse("recovery_code"), None);
    assert_eq!(RecordedStepUpMethod::parse(""), None);
    assert!(RecordedStepUpMethod::Totp.satisfies_second_factor());
    assert!(RecordedStepUpMethod::Webauthn.satisfies_second_factor());
    assert!(!RecordedStepUpMethod::Password.satisfies_second_factor());
    assert!(!RecordedStepUpMethod::Federated.satisfies_second_factor());
}

#[test]
fn recorded_step_up_method_counts_now_matches_the_table() {
    // RFC 154 stage 2 §3.1's table, exhaustively: (has_second_factor,
    // is_federated) against every method.
    use RecordedStepUpMethod::{Federated, Password, Totp, Webauthn};
    for (has_second_factor, is_federated) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        assert!(Totp.counts_now(has_second_factor, is_federated));
        assert!(Webauthn.counts_now(has_second_factor, is_federated));
    }
    assert!(Password.counts_now(false, false));
    assert!(!Password.counts_now(false, true));
    assert!(!Password.counts_now(true, false));
    assert!(!Password.counts_now(true, true));
    assert!(Federated.counts_now(false, true));
    assert!(!Federated.counts_now(false, false));
    assert!(!Federated.counts_now(true, false));
    assert!(!Federated.counts_now(true, true));
}
