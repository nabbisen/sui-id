use super::{
    HibpMode, Role, SettingChange, SignInTimeSource, SmtpPasswordNote, UserRow, UserSource,
    choose_smtp_password_note, classify_hibp_mode_change, classify_idle_timeout_change,
    classify_max_sessions_change, classify_password_min_len_change,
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
                | (HibpMode::Block, HibpMode::Block) => SettingChange::Unchanged,
                (HibpMode::Off, HibpMode::Warn)
                | (HibpMode::Off, HibpMode::Block)
                | (HibpMode::Warn, HibpMode::Block) => SettingChange::Strengthened,
                (HibpMode::Warn, HibpMode::Off)
                | (HibpMode::Block, HibpMode::Off)
                | (HibpMode::Block, HibpMode::Warn) => SettingChange::Weakened,
            };
            assert_eq!(got, expected, "{old:?} -> {new:?}");
        }
    }
}

/// `0.99.0` stage 1 §3.3 / §4: `0` on either side, the floor/ceiling-
/// adjacent bounds, and equality -- both classifiers share
/// `classify_off_is_weakest`, so one table exercises both.
/// **Mutation:** treating `0` as merely the smallest number (a plain
/// ascending comparison with no off-is-weakest special case) would
/// classify `900 -> 0` as a strengthening and `0 -> 900` as a
/// weakening; both cases below are the opposite.
#[test]
fn idle_timeout_and_max_sessions_classify_off_as_the_weakest_value() {
    let cases: &[(i64, i64, SettingChange)] = &[
        (0, 0, SettingChange::Unchanged),
        (0, 900, SettingChange::Strengthened),
        (900, 0, SettingChange::Weakened),
        (900, 900, SettingChange::Unchanged),
        (900, 1800, SettingChange::Weakened),
        (1800, 900, SettingChange::Strengthened),
        (0, 1, SettingChange::Strengthened),
        (1, 0, SettingChange::Weakened),
    ];
    for &(old, new, expected) in cases {
        assert_eq!(
            classify_idle_timeout_change(old, new),
            expected,
            "idle timeout {old} -> {new}"
        );
        assert_eq!(
            classify_max_sessions_change(old, new),
            expected,
            "max sessions {old} -> {new}"
        );
    }
}

/// `0.99.0` stage 1 §3.3 / §4: unlike the two above, lower is simply
/// weaker here -- no `0`/"off" sentinel, including at `0` itself.
#[test]
fn password_min_len_classifies_lower_as_weaker_with_no_off_sentinel() {
    let cases: &[(i64, i64, SettingChange)] = &[
        (12, 12, SettingChange::Unchanged),
        (12, 16, SettingChange::Strengthened),
        (16, 12, SettingChange::Weakened),
        (0, 0, SettingChange::Unchanged),
        (0, 12, SettingChange::Strengthened),
        (12, 0, SettingChange::Weakened),
    ];
    for &(old, new, expected) in cases {
        assert_eq!(
            classify_password_min_len_change(old, new),
            expected,
            "{old} -> {new}"
        );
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

/// Fix round 1, item 3: one row of the table per test, pinned directly on
/// the chooser rather than only through the confirm page's own rendering.
#[test]
fn a_typed_password_always_wins() {
    assert_eq!(
        choose_smtp_password_note(true, false, false, false),
        SmtpPasswordNote::NewPassword
    );
    assert_eq!(
        choose_smtp_password_note(true, true, true, true),
        SmtpPasswordNote::NewPassword
    );
}

#[test]
fn a_stored_password_with_mail_on_and_a_user_name_will_be_sent() {
    assert_eq!(
        choose_smtp_password_note(false, true, true, true),
        SmtpPasswordNote::KeepsPasswordAndSends
    );
}

#[test]
fn a_stored_password_with_mail_off_or_no_user_name_stays_unsent() {
    assert_eq!(
        choose_smtp_password_note(false, true, false, true),
        SmtpPasswordNote::KeepsPasswordNoSend,
        "mail off"
    );
    assert_eq!(
        choose_smtp_password_note(false, true, true, false),
        SmtpPasswordNote::KeepsPasswordNoSend,
        "no user name"
    );
    assert_eq!(
        choose_smtp_password_note(false, true, false, false),
        SmtpPasswordNote::KeepsPasswordNoSend,
        "both"
    );
}

#[test]
fn no_stored_password_says_so_regardless_of_mail_or_user_name() {
    assert_eq!(
        choose_smtp_password_note(false, false, true, true),
        SmtpPasswordNote::NoPassword
    );
    assert_eq!(
        choose_smtp_password_note(false, false, false, false),
        SmtpPasswordNote::NoPassword
    );
}
