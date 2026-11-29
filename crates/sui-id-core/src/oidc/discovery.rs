//! OIDC Discovery document construction.
//!
//! Only the metadata sui-id actually supports is advertised. We deliberately
//! omit fields that would imply features we have not implemented (the spec
//! permits provider metadata to describe a subset).

use serde::Serialize;

/// The scopes this server supports, in the order shown everywhere a
/// human sees them. RFC 149 Q4 §1: the one list discovery advertises
/// and the app form's checkboxes are built from — they cannot drift,
/// because there is only one list. `openid` is first and is not an
/// ordinary choice: OpenID Connect requires it, so the form shows it
/// checked and disabled, and the server includes it in every client's
/// scopes regardless of what was submitted.
pub const STANDARD_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];

/// The `prompt` values `authorize::authorize` honours (RFC 152 D1, Q6).
/// `prompt_values_supported` below is generated from this same list, so
/// the two cannot drift apart — a value added to the parser but not here
/// (or the reverse) is exactly what test 11 exists to catch.
/// `select_account` is not here yet: RFC 152 D3's two-choice page is
/// Q6c, so until it ships `select_account` is refused as `invalid_request`
/// like any other unrecognised value, even though OIDC Core names it.
pub const PROMPT_VALUES_HONOURED: &[&str] = &["none", "login", "consent"];

#[derive(Debug, Serialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub end_session_endpoint: String,
    /// RFC 7662.
    pub introspection_endpoint: String,
    /// RFC 7009.
    pub revocation_endpoint: String,
    pub jwks_uri: String,

    pub response_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    /// Per RFC 8414 §2: declares the auth methods accepted at
    /// `/oauth2/introspect`. We accept the same set as `/token`
    /// minus `none`, because RFC 7662 §2.1 forbids public clients
    /// from introspecting.
    pub introspection_endpoint_auth_methods_supported: Vec<&'static str>,
    pub revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub scopes_supported: Vec<&'static str>,
    /// RFC 152 D1 (Q6): generated from [`PROMPT_VALUES_HONOURED`], never
    /// written separately.
    pub prompt_values_supported: Vec<&'static str>,
}

impl Discovery {
    pub fn build(issuer: &str) -> Self {
        let trimmed = issuer.trim_end_matches('/');
        Self {
            issuer: trimmed.to_owned(),
            authorization_endpoint: format!("{trimmed}/oauth2/authorize"),
            token_endpoint: format!("{trimmed}/oauth2/token"),
            userinfo_endpoint: format!("{trimmed}/oauth2/userinfo"),
            end_session_endpoint: format!("{trimmed}/oauth2/logout"),
            introspection_endpoint: format!("{trimmed}/oauth2/introspect"),
            revocation_endpoint: format!("{trimmed}/oauth2/revoke"),
            jwks_uri: format!("{trimmed}/.well-known/jwks.json"),

            response_types_supported: vec!["code"],
            subject_types_supported: vec!["public"],
            id_token_signing_alg_values_supported: vec!["EdDSA"],
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            introspection_endpoint_auth_methods_supported: vec![
                "client_secret_basic",
                "client_secret_post",
            ],
            revocation_endpoint_auth_methods_supported: vec![
                "client_secret_basic",
                "client_secret_post",
            ],
            grant_types_supported: vec!["authorization_code", "refresh_token"],
            code_challenge_methods_supported: vec!["S256"],
            scopes_supported: STANDARD_SCOPES.to_vec(),
            prompt_values_supported: PROMPT_VALUES_HONOURED.to_vec(),
        }
    }
}

#[cfg(test)]
#[path = "discovery/tests.rs"]
mod tests;
