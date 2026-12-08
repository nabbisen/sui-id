#![allow(clippy::unwrap_used)]
//! Unit tests for `sui-id-i18n`.

use crate::{Locale, STRINGS_JA, negotiate_from_accept_language};

#[test]
fn parse_round_trip() {
    // All locales that appear in ALL plus the zh variants.
    for &loc in Locale::ALL {
        assert_eq!(Locale::parse(loc.tag()), Some(loc));
    }
    // zh variants are not in ALL but must round-trip.
    assert_eq!(Locale::parse(Locale::ZhHans.tag()), Some(Locale::ZhHans));
    assert_eq!(Locale::parse(Locale::ZhHant.tag()), Some(Locale::ZhHant));
}

#[test]
fn parse_tolerates_region_suffix() {
    assert_eq!(Locale::parse("en-US"), Some(Locale::En));
    assert_eq!(Locale::parse("ja_JP"), Some(Locale::Ja));
    assert_eq!(Locale::parse("EN"), Some(Locale::En));
}

#[test]
fn parse_zh_variants() {
    // Simplified
    assert_eq!(Locale::parse("zh"), Some(Locale::ZhHans)); // legacy / bare
    assert_eq!(Locale::parse("zh-Hans"), Some(Locale::ZhHans));
    assert_eq!(Locale::parse("zh-CN"), Some(Locale::ZhHans));
    assert_eq!(Locale::parse("zh-SG"), Some(Locale::ZhHans));
    // Traditional
    assert_eq!(Locale::parse("zh-Hant"), Some(Locale::ZhHant));
    assert_eq!(Locale::parse("zh-TW"), Some(Locale::ZhHant));
    assert_eq!(Locale::parse("zh-HK"), Some(Locale::ZhHant));
    assert_eq!(Locale::parse("zh-MO"), Some(Locale::ZhHant));
}

#[test]
fn parse_unknown_returns_none() {
    assert_eq!(Locale::parse(""), None);
    assert_eq!(Locale::parse("xyz"), None);
    assert_eq!(Locale::parse("fr-FR"), None);
}

#[test]
fn negotiate_picks_first_recognised() {
    assert_eq!(
        negotiate_from_accept_language("fr;q=1, en;q=0.5"),
        Some(Locale::En)
    );
    assert_eq!(negotiate_from_accept_language("ja, en"), Some(Locale::Ja));
    assert_eq!(negotiate_from_accept_language(""), None);
    assert_eq!(
        negotiate_from_accept_language("zh, fr"),
        Some(Locale::ZhHans)
    );
    assert_eq!(
        negotiate_from_accept_language("zh-TW, zh"),
        Some(Locale::ZhHant)
    );
}

#[test]
fn each_locale_in_all_has_strings() {
    for &loc in Locale::ALL {
        let s = loc.strings();
        assert!(!s.button_save.is_empty(), "{loc:?}.button_save empty");
        assert!(!s.login_title.is_empty(), "{loc:?}.login_title empty");
    }
}

#[test]
fn zh_hans_strings_are_non_empty() {
    let s = Locale::ZhHans.strings();
    assert!(!s.button_save.is_empty());
    assert!(!s.login_title.is_empty());
}

#[test]
fn native_names_are_in_their_own_script() {
    assert!(STRINGS_JA.button_save.chars().any(|c| c >= '\u{3040}'));
    assert!(Locale::Ja.native_name().contains("日本語"));
    assert!(Locale::En.native_name().is_ascii());
    assert!(Locale::ZhHans.native_name().contains("简体"));
    assert!(Locale::ZhHant.native_name().contains("繁體"));
}

#[test]
fn locale_native_names_in_strings_tables() {
    // Every locale's strings table carries names for both zh variants.
    for &loc in &[Locale::Ja, Locale::En, Locale::ZhHans] {
        let s = loc.strings();
        assert!(
            !s.locale_native_zh_hans.is_empty(),
            "{loc:?}.locale_native_zh_hans empty"
        );
        assert!(
            !s.locale_native_zh_hant.is_empty(),
            "{loc:?}.locale_native_zh_hant empty"
        );
    }
}

#[test]
fn serde_round_trip() {
    use serde_json;
    for &loc in &[Locale::Ja, Locale::En, Locale::ZhHans, Locale::ZhHant] {
        let json = serde_json::to_string(&loc).unwrap();
        let back: Locale = serde_json::from_str(&json).unwrap();
        assert_eq!(back, loc, "serde round-trip failed for {loc:?}");
    }
}

#[test]
fn serde_legacy_zh_deserialises_to_zh_hans() {
    // Stored preferences written before the Simplified/Traditional split
    // used `"zh"`. They must continue to deserialise correctly.
    let back: Locale = serde_json::from_str("\"zh\"").unwrap();
    assert_eq!(back, Locale::ZhHans);
}

#[test]
fn step_up_code_hint_text_is_pinned() {
    // RFC 154 fix round F3: the hint used to say "...or a recovery code"
    // -- a recovery code has never been eligible for step-up (RFC 102
    // B3) -- but RFC 154 §3.7 (never mention a factor the account
    // doesn't have, or a path that's refused) covers mentioning a
    // refused option just as much as offering it, so the sentence
    // naming recovery codes at all was itself the defect, not just its
    // wording. Pinned to the exact text so a reversion is caught, not
    // just a substring check a differently-worded claim could dodge.
    assert_eq!(
        Locale::En.strings().step_up_code_hint,
        "The six-digit code from your authenticator app."
    );
    assert_eq!(
        Locale::Ja.strings().step_up_code_hint,
        "認証アプリの 6 桁コード。"
    );
    assert_eq!(
        Locale::ZhHans.strings().step_up_code_hint,
        "认证器应用的 6 位验证码。"
    );
    // ZhHant delegates to ZhHans (RFC 150-era precedent): same value, no
    // separate source to drift.
    assert_eq!(
        Locale::ZhHant.strings().step_up_code_hint,
        Locale::ZhHans.strings().step_up_code_hint
    );
}

#[test]
fn step_up_lede_states_the_reason_and_the_actionable_window() {
    // RFC 154 fix round F4: the shipped lede dropped both the reason
    // ("confirm your identity" alone doesn't say why) and an actionable
    // meaning for "5 minutes" (a bare duration isn't a promise). RFC
    // 154 §4 D1's own example sentence supplies the reason wording;
    // restored here along with a concrete "you won't be asked again"
    // meaning for the window.
    assert_eq!(
        Locale::En.strings().step_up_lede,
        "Before performing this security-sensitive action, please confirm your identity. \
         This makes sure the request comes from you, and not from someone using this browser. \
         You won't be asked again for five minutes."
    );
    assert_eq!(
        Locale::Ja.strings().step_up_lede,
        "セキュリティ上重要な操作を行う前に、本人確認をお願いします。\
         これは、このブラウザを使う別の人物ではなく、あなた自身からのリクエストであることを確認するためです。\
         確認後 5 分間は再度本人確認を求められません。"
    );
    assert_eq!(
        Locale::ZhHans.strings().step_up_lede,
        "执行此安全敏感操作之前，请确认您的身份。这样可以确保该请求来自您本人，而不是使用此浏览器的其他人。确认后 5 分钟内不会再次要求验证。"
    );
    assert_eq!(
        Locale::ZhHant.strings().step_up_lede,
        Locale::ZhHans.strings().step_up_lede
    );
}

#[test]
fn step_up_code_hint_never_names_a_recovery_code() {
    // RFC 154 §3.7: the step-up page never mentions a factor or method
    // the account doesn't have or that's refused -- recovery codes are
    // never accepted at step-up (RFC 102 B3), so the hint must never
    // name them in any locale, not even to say so.
    assert!(!Locale::En.strings().step_up_code_hint.contains("recovery"));
    assert!(
        !Locale::Ja
            .strings()
            .step_up_code_hint
            .contains("リカバリー")
    );
    assert!(!Locale::ZhHans.strings().step_up_code_hint.contains("恢复"));
    assert!(!Locale::ZhHant.strings().step_up_code_hint.contains("恢复"));
    assert!(!Locale::ZhHant.strings().step_up_code_hint.contains("恢復"));
}

/// RFC 156 D5 fix round F4: C03's partial-save notice names what C02
/// already saved (name, redirect URIs) and what did not commit (its own
/// three fields, plus C10's links, which never ran) -- never the C02
/// fields in the "not saved" half, and never C10's own three field
/// labels standing in for the collective "links" name. The mutation
/// this guards: swapping this closure's body with C10's.
#[test]
fn client_edit_partial_save_c03_failed_notice_names_what_saved_and_what_did_not() {
    for locale in Locale::ALL {
        let text = (locale.strings().client_edit_partial_save_c03_failed_notice)(
            "NAME_LABEL",
            "REDIRECT_LABEL",
            "SCOPES_LABEL",
            "POSTLOGOUT_LABEL",
            "CONSENT_LABEL",
            "LINKS_LABEL",
        );
        for saved in ["NAME_LABEL", "REDIRECT_LABEL"] {
            assert!(
                text.contains(saved),
                "{locale:?}: C03's notice must name {saved} among what was saved: {text}"
            );
        }
        for not_saved in [
            "SCOPES_LABEL",
            "POSTLOGOUT_LABEL",
            "CONSENT_LABEL",
            "LINKS_LABEL",
        ] {
            assert!(
                text.contains(not_saved),
                "{locale:?}: C03's notice must name {not_saved} among what was not saved: {text}"
            );
        }
    }
}

/// RFC 156 D5 fix round F4: C10's partial-save notice names only its own
/// three field labels (what did not commit); C02's and C03's fields all
/// committed, so neither the field labels nor the collective "links"
/// name appear. The mutation this guards: swapping this closure's body
/// with C03's.
#[test]
fn client_edit_partial_save_c10_failed_notice_names_only_its_own_fields() {
    for locale in Locale::ALL {
        let text = (locale.strings().client_edit_partial_save_c10_failed_notice)(
            "HOMEPAGE_LABEL",
            "PRIVACY_LABEL",
            "TOS_LABEL",
        );
        for not_saved in ["HOMEPAGE_LABEL", "PRIVACY_LABEL", "TOS_LABEL"] {
            assert!(
                text.contains(not_saved),
                "{locale:?}: C10's notice must name {not_saved}: {text}"
            );
        }
        assert!(
            !text.contains(locale.strings().clients_app_identity_links_collective_label),
            "{locale:?}: C10's notice must not use the collective \"links\" name -- \
             C02 and C03 already committed, only C10's own three fields did not: {text}"
        );
    }
}

/// RFC 156 D5 fix round F3: the confirm-link suffix names the actual
/// submit button, never a hard-coded one -- `Save` and `Register` are
/// different buttons on different pages.
#[test]
fn step_up_confirm_link_suffix_names_the_button_it_is_given() {
    for locale in Locale::ALL {
        let save = (locale.strings().step_up_confirm_link_suffix)("SAVE_BUTTON");
        let register = (locale.strings().step_up_confirm_link_suffix)("REGISTER_BUTTON");
        assert!(save.contains("SAVE_BUTTON"), "{locale:?}: {save}");
        assert!(
            register.contains("REGISTER_BUTTON"),
            "{locale:?}: {register}"
        );
        assert_ne!(save, register, "{locale:?}: must not be the same text");
    }
}
