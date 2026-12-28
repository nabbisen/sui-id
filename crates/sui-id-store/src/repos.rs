//! Thin SQL → typed-row repositories.
//!
//! Each submodule covers one entity. Functions take a `Database` and operate
//! on a short-lived locked connection. Errors are surfaced as `StoreError` so
//! the caller can distinguish "not found" from real failures.

pub mod audit;
pub mod audit_target_names;
pub mod auth_codes;
pub mod client_registration_token;
pub mod clients;
pub mod credentials;
pub mod email_change_requests;
pub mod email_outbox;
pub mod email_verification_tokens;
pub mod federation_link;
pub mod federation_login_attempt;
pub mod federation_mfa_pending;
pub mod federation_provider;
pub mod federation_webauthn_ceremony;
pub mod forgot_password_requests;
pub mod json_util;
pub mod login_pending_mfa;
pub mod password_reset_tokens;
pub mod pending_settings_change;
pub mod refresh_tokens;
pub mod retired_usernames;
pub mod revoked_access_tokens;
pub mod scope_definition;
pub mod server_settings;
pub mod sessions;
pub mod signing_keys;
pub mod smtp_config;
pub mod state;
pub mod user_consent;
pub mod user_totp;
pub mod user_webauthn_credentials;
pub mod users;
pub mod webauthn_pending;
