//! RFC 104 §5c: `describe_auth_methods` names each factor in the
//! reader's language, and tells a directory sign-in apart from one
//! through an identity provider -- both set `AuthMethod::Fed`, so only
//! `authenticated_by` carries the distinction.
use super::describe_auth_methods;
use sui_id_shared::AuthMethod;
use sui_id_store::models::SignInTimeSource;

fn t() -> &'static sui_id_i18n::Strings {
    sui_id_i18n::Locale::En.strings()
}

#[test]
fn fed_with_a_checked_credential_reads_as_the_directory() {
    let out = describe_auth_methods(t(), &[AuthMethod::Fed], SignInTimeSource::Credential);
    assert_eq!(out, "Directory");
}

#[test]
fn fed_without_a_checked_credential_reads_as_an_identity_provider() {
    for source in [
        SignInTimeSource::ProviderConfirmed,
        SignInTimeSource::ProviderReported,
        SignInTimeSource::ProviderUnreported,
    ] {
        let out = describe_auth_methods(t(), &[AuthMethod::Fed], source);
        assert_eq!(out, "Identity provider", "{source:?}");
    }
}

#[test]
fn non_fed_methods_are_unaffected_by_authenticated_by() {
    // `authenticated_by` only matters for `Fed`; every other method's
    // word is the same whatever it says.
    for source in [
        SignInTimeSource::Credential,
        SignInTimeSource::ProviderConfirmed,
    ] {
        assert_eq!(
            describe_auth_methods(t(), &[AuthMethod::Pwd], source),
            "Password"
        );
    }
}

#[test]
fn several_methods_join_with_a_plus() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Pwd, AuthMethod::Totp],
        SignInTimeSource::Credential,
    );
    assert_eq!(out, "Password + Authenticator app");
}

#[test]
fn every_method_has_a_word() {
    for m in [
        AuthMethod::Pwd,
        AuthMethod::Totp,
        AuthMethod::RecoveryCode,
        AuthMethod::Webauthn,
        AuthMethod::Fed,
    ] {
        let out = describe_auth_methods(t(), &[m], SignInTimeSource::Credential);
        assert!(!out.is_empty(), "{m:?}");
    }
}
