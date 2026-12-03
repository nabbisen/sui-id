//! # sui-id-shared
//!
//! Shared types crossing crate boundaries. Kept intentionally small: only DTOs,
//! protocol-level enums, and a public-facing API error type live here. Internal
//! domain logic stays in `sui-id-core`.

#![forbid(unsafe_code)]

pub mod api;
pub mod auth_method;
pub mod errors;
pub mod ids;
pub mod secrets;

pub use auth_method::{AuthMethod, acr_from_methods, amr_from_methods};
pub use errors::{ApiError, ApiErrorCode};
pub use secrets::{CodeHash, FamilyId, RawRefreshToken, RefreshTokenHash, RefreshTokenId};

/// Normalise an email address for case-insensitive uniqueness checks and
/// lookup. The original-case form is preserved separately in `UserRow.email`
/// for display purposes; this function produces the canonical form used for
/// database indexing and forgot-password lookup.
///
/// Rule: trim leading/trailing whitespace, then convert to lowercase.
/// We do not perform full RFC 5321 local-part canonicalisation (dots,
/// plus-addressing) — those vary by provider and are not universally
/// applicable.
pub fn normalize_email(input: &str) -> String {
    input.trim().to_lowercase()
}

/// A username is the input trimmed at both ends, then compared exactly
/// (RFC 150 §2) — unlike [`normalize_email`], case still counts. Every
/// entry point that accepts a username (console create and rename, both
/// setups, sign-in, and the CLI's own user-naming commands) uses this,
/// so none of them can diverge on what "the same name" means.
pub fn trim_username(input: &str) -> String {
    input.trim().to_owned()
}

/// Why an address failed [`check_address`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    TooLong,
    NotMailboxShaped,
}

/// The one address-shape check (RFC 101 series 2, dispatch §3.2): moved
/// here from `sui-id`'s federation claim validation, which was its only
/// caller before this series, so RFC 101 R4's own address-change request
/// can share it rather than invent a second copy. Federation's own call
/// site is unchanged in behaviour — same bound, same rules, same rejects.
///
/// Deliberately narrower than RFC 5322's full grammar: the bound exists to
/// reject garbage, not to accept every byte RFC 5322 technically allows.
/// No dot-in-domain requirement — `user@intranet` and `user@localhost` are
/// accepted, the same ruling federation's own ADR records against lockout
/// risk for an internal IdP's plausible upstream address.
pub fn check_address(s: &str) -> Result<(), AddressError> {
    if s.len() > 254 {
        return Err(AddressError::TooLong);
    }
    let Some((local, domain)) = s.split_once('@') else {
        return Err(AddressError::NotMailboxShaped);
    };
    if domain.contains('@') {
        return Err(AddressError::NotMailboxShaped);
    }
    let plain = |c: char| !c.is_whitespace() && !c.is_control();
    let local_ok = !local.is_empty() && local.chars().all(plain);
    let domain_ok = !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && domain.chars().all(plain);
    if local_ok && domain_ok {
        Ok(())
    } else {
        Err(AddressError::NotMailboxShaped)
    }
}
