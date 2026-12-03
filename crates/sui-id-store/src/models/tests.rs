use super::{
    HibpMode, HibpModeChange, Role, SignInTimeSource, UserRow, UserSource,
    classify_hibp_mode_change,
};
use chrono::Utc;

fn a_user() -> UserRow {
    let now = Utc::now();
    UserRow {
        id: sui_id_shared::ids::UserId::new(),
        username: "alice".into(),
        display_name: None,
        email: Some("alice@test.invalid".into()),
        email_normalized: Some("alice@test.invalid".into()),
        email_verified_at: None,
        email_verified_address: None,
        preferred_lang: None,
        is_admin: false,
        role: Role::User,
        is_disabled: false,
        is_deleted: false,
        last_login_at: None,
        user_uuid: uuid::Uuid::new_v4(),
        created_at: now,
        updated_at: now,
        failed_login_count: 0,
        locked_until: None,
        source: UserSource::Local,
        external_stable_id: None,
    }
}

/// RFC 149 Q3b §2: every pair, both directions, including the
/// diagonal — the chooser itself, not just one call site's use of
/// it (`settings.rs`'s own mutation table tests the call sites;
/// this pins the function they both call).
#[test]
fn every_pair_classifies_as_its_own_direction() {
    let modes = [HibpMode::Off, HibpMode::Warn, HibpMode::Block];
    for &old in &modes {
        for &new in &modes {
            let got = classify_hibp_mode_change(old, new);
            let expected = match (old, new) {
                (HibpMode::Off, HibpMode::Off)
                | (HibpMode::Warn, HibpMode::Warn)
                | (HibpMode::Block, HibpMode::Block) => HibpModeChange::Unchanged,
                (HibpMode::Off, HibpMode::Warn)
                | (HibpMode::Off, HibpMode::Block)
                | (HibpMode::Warn, HibpMode::Block) => HibpModeChange::Strengthened,
                (HibpMode::Warn, HibpMode::Off)
                | (HibpMode::Block, HibpMode::Off)
                | (HibpMode::Block, HibpMode::Warn) => HibpModeChange::Weakened,
            };
            assert_eq!(got, expected, "{old:?} -> {new:?}");
        }
    }
}

/// RFC 152 D2 (Q6b), test 1: exactly `Credential` and `ProviderConfirmed`
/// meet a fresh-sign-in requirement; `ProviderReported` and
/// `ProviderUnreported` never do, however recent `authenticated_at` is —
/// both can read newer than the truth.
#[test]
fn meets_a_fresh_requirement_is_exactly_credential_and_provider_confirmed() {
    let expected = [
        (SignInTimeSource::Credential, true),
        (SignInTimeSource::ProviderConfirmed, true),
        (SignInTimeSource::ProviderReported, false),
        (SignInTimeSource::ProviderUnreported, false),
    ];
    for (source, meets) in expected {
        assert_eq!(source.meets_a_fresh_requirement(), meets, "{source:?}");
    }
}

/// RFC 101 R3's dispatch §3.2: the one rule every claim site (OIDC
/// `email_verified`, forgot-password's filter, the account overview)
/// must delegate to, pinned directly rather than only through those
/// call sites. Mutation: compute as `email_verified_at.is_some()` alone.
#[test]
fn email_is_verified_is_false_after_an_address_change_that_leaves_verified_at_set() {
    let mut user = a_user();
    assert!(!user.email_is_verified(), "never verified yet");

    user.email_verified_at = Some(Utc::now());
    user.email_verified_address = Some("alice@test.invalid".into());
    assert!(
        user.email_is_verified(),
        "verified_at set for the address currently on the account"
    );

    // The address moves on; `email_verified_at` is untouched by that
    // write (only `email_is_verified`'s own address comparison reacts).
    user.email_normalized = Some("alice-new@test.invalid".into());
    assert!(
        !user.email_is_verified(),
        "a stale verification for an address no longer on the account \
         must not read as verified"
    );
}
