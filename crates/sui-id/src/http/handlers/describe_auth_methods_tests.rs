//! RFC 104 §5c, fix round 1 item 6: `describe_auth_methods` names each
//! factor in the reader's language, and tells a directory sign-in
//! apart from one through an identity provider. Both `AuthMethod::Pwd`
//! and `AuthMethod::Fed` are set the same way whether the check ran
//! against this account's own directory bind or an upstream provider
//! -- the account's own `source` is what actually decides, not
//! `authenticated_by` alone (a local second factor sets that to
//! `Credential` on every session, directory or not).
use super::describe_auth_methods;
use sui_id_shared::AuthMethod;
use sui_id_store::models::{SignInTimeSource, UserSource};

fn t() -> &'static sui_id_i18n::Strings {
    sui_id_i18n::Locale::En.strings()
}

#[test]
fn fed_alone_on_a_directory_account_with_a_checked_credential_reads_as_the_directory() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Fed],
        SignInTimeSource::Credential,
        &UserSource::Ldap,
    );
    assert_eq!(out, "Directory");
}

#[test]
fn fed_on_a_non_directory_account_reads_as_an_identity_provider_even_with_a_checked_credential() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Fed],
        SignInTimeSource::Credential,
        &UserSource::Local,
    );
    assert_eq!(out, "Identity provider");
}

#[test]
fn fed_without_a_checked_credential_reads_as_an_identity_provider_even_on_a_directory_account() {
    for source in [
        SignInTimeSource::ProviderConfirmed,
        SignInTimeSource::ProviderReported,
        SignInTimeSource::ProviderUnreported,
    ] {
        let out = describe_auth_methods(t(), &[AuthMethod::Fed], source, &UserSource::Ldap);
        assert_eq!(out, "Identity provider", "{source:?}");
    }
}

/// The fix round's own evidence: a directory sign-in, then a second
/// factor, used to read as "Identity provider" -- the local factor's
/// `Credential` marker swallowed the directory one entirely, because
/// `authenticated_by` alone cannot tell the two apart once anything
/// else sets it.
#[test]
fn fed_with_a_local_second_factor_on_a_directory_account_still_reads_as_an_identity_provider() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Fed, AuthMethod::Totp],
        SignInTimeSource::Credential,
        &UserSource::Ldap,
    );
    assert_eq!(
        out, "Identity provider + Authenticator app",
        "a local second factor means Fed was not the session's one method, so it cannot be presumed a directory sign-in"
    );
}

/// Item 6's other half of the table: a directory *password* sign-in,
/// then a second factor, used to read as plain "Password" -- `Pwd`
/// never consulted the account's own source at all.
#[test]
fn pwd_on_a_directory_account_reads_as_the_directory_even_with_a_second_factor() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Pwd, AuthMethod::Totp],
        SignInTimeSource::Credential,
        &UserSource::Ldap,
    );
    assert_eq!(out, "Directory + Authenticator app");
}

#[test]
fn pwd_on_a_non_directory_account_reads_as_password() {
    for source in [
        SignInTimeSource::Credential,
        SignInTimeSource::ProviderConfirmed,
    ] {
        assert_eq!(
            describe_auth_methods(t(), &[AuthMethod::Pwd], source, &UserSource::Local),
            "Password"
        );
    }
}

#[test]
fn non_pwd_non_fed_methods_are_unaffected_by_source_or_authenticated_by() {
    for source in [UserSource::Local, UserSource::Ldap] {
        for authenticated_by in [
            SignInTimeSource::Credential,
            SignInTimeSource::ProviderConfirmed,
        ] {
            assert_eq!(
                describe_auth_methods(t(), &[AuthMethod::Totp], authenticated_by, &source),
                "Authenticator app"
            );
        }
    }
}

#[test]
fn several_methods_join_with_a_plus() {
    let out = describe_auth_methods(
        t(),
        &[AuthMethod::Pwd, AuthMethod::Totp],
        SignInTimeSource::Credential,
        &UserSource::Local,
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
        let out =
            describe_auth_methods(t(), &[m], SignInTimeSource::Credential, &UserSource::Local);
        assert!(!out.is_empty(), "{m:?}");
    }
}
