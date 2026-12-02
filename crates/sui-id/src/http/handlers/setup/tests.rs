use super::friendly_error_text;
use sui_id_core::errors::CoreError;
use sui_id_i18n::Locale;

/// RFC 150 R2: the first administrator's creator is told, in their own language, that the
/// name is in use or reserved -- not the generic failure.
#[test]
fn setup_names_a_username_in_use_or_reserved_in_the_visitors_language() {
    for lang in [Locale::En, Locale::Ja, Locale::ZhHans] {
        let t = lang.strings();
        assert_eq!(
            friendly_error_text(&CoreError::UsernameInUse, lang),
            t.username_in_use_error
        );
        assert_eq!(
            friendly_error_text(&CoreError::UsernameReserved, lang),
            t.rename_reserved_error
        );
        assert_ne!(
            friendly_error_text(&CoreError::UsernameInUse, lang),
            t.setup_generic_failure
        );
    }
}
