//! Core domain error type.
//!
//! Variants are categorised so that the HTTP layer can map them to the
//! correct `ApiErrorCode` without inspecting the underlying cause.

use sui_id_shared::errors::ApiErrorCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("authentication required")]
    Unauthenticated,

    #[error("forbidden")]
    Forbidden,

    #[error("resource not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),

    /// RFC 150 R2 review, D6: a chosen username is already held by a
    /// live or deleted user. Typed, like [`Self::PasswordTooShort`],
    /// so the HTTP layer can localize the message instead of echoing
    /// an English literal built by the caller.
    #[error("username already in use")]
    UsernameInUse,

    /// RFC 150 §2 / R2 review, D6: a chosen username was retired by a
    /// rename and must be released (People → Retired names) before it
    /// can be used again.
    #[error("username was used before and is reserved")]
    UsernameReserved,

    #[error("invalid request: {0}")]
    BadRequest(String),

    /// RFC 151: a new password shorter than the configured minimum.
    /// Typed (not [`CoreError::BadRequest`]) so an HTTP handler can
    /// localize the message with the actual `min_len` instead of
    /// echoing an English sentence verbatim in every language.
    #[error("password must be at least {min_len} characters")]
    PasswordTooShort { min_len: usize },

    /// RFC 151: a new password longer than the fixed ceiling. Typed for
    /// the same reason as [`CoreError::PasswordTooShort`].
    #[error("password is unreasonably long (max {max_len})")]
    PasswordTooLong { max_len: usize },

    /// RFC 003 requirement 3 (fix round, 0.100.0): a new password was
    /// found in a known data breach under `Block` mode. Typed so the
    /// HTTP layer renders one localized catalog string at every entry
    /// point, instead of each site building its own English literal.
    #[error("password found in a known data breach")]
    PasswordBreached,

    /// RFC 097 M5 stage 2 part 4 fix dispatch item 1: an email-shaped
    /// field failed `sui_id_shared::check_address` at a write site that
    /// stores it (not merely one that sends to it, which `smtp`'s own
    /// CR/LF refusal already covers independently). `0.100.0`
    /// conformance follow-up (F3): the message says what is expected,
    /// the same sense `invalid_email_address_flash` gives every HTML
    /// reader.
    #[error("invalid email address: enter one like name@example.com")]
    InvalidEmailAddress,

    #[error("system not yet initialized")]
    NotInitialized,

    #[error("system already initialized")]
    AlreadyInitialized,

    #[error("OAuth/OIDC protocol error: {code}")]
    Protocol {
        code: ProtocolError,
        description: String,
    },

    #[error(transparent)]
    Store(#[from] sui_id_store::StoreError),

    #[error("password hashing failure")]
    Password,

    #[error("JWT processing failure")]
    Jwt,

    #[error("internal failure")]
    Internal,

    /// Emitted during process initialisation when a required configuration
    /// value is invalid. Causes a fast startup abort with a clear message.
    #[error("configuration error: {0}")]
    ConfigError(String),
}

/// Subset of the OAuth 2.0 / OIDC error vocabulary that sui-id may emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    UnsupportedResponseType,
    AccessDenied,
    ServerError,
    /// RFC 6749 extension: returned when the service is temporarily unable
    /// to handle the request (e.g. rate-limiting). Maps to HTTP 429.
    TemporarilyUnavailable,
    /// OIDC Core §3.1.2.6: `prompt=none` was given, but no session exists,
    /// `max_age`/`prompt=login` needs a fresh sign-in the session does not
    /// have, or (RFC 152 Q6, until Q6b) the only session able to satisfy a
    /// fresh requirement is federated and sui-id cannot yet confirm that
    /// upstream.
    LoginRequired,
    /// OIDC Core §3.1.2.6: `prompt=none` was given, but the client's
    /// consent policy would otherwise show the consent screen.
    ConsentRequired,
    /// OIDC Core §3.1.2.1: the `request` parameter (a signed/encrypted
    /// request object) is not supported.
    RequestNotSupported,
    /// OIDC Core §3.1.2.1: the `request_uri` parameter is not supported.
    RequestUriNotSupported,
}

impl ProtocolError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::RequestNotSupported => "request_not_supported",
            Self::RequestUriNotSupported => "request_uri_not_supported",
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CoreError {
    /// Map this error to a stable wire-level error code.
    pub fn api_code(&self) -> ApiErrorCode {
        match self {
            Self::InvalidCredentials | Self::Unauthenticated => ApiErrorCode::Unauthorized,
            Self::Forbidden => ApiErrorCode::Forbidden,
            Self::NotFound => ApiErrorCode::NotFound,
            Self::Conflict(_) | Self::UsernameInUse | Self::UsernameReserved => {
                ApiErrorCode::Conflict
            }
            Self::BadRequest(_)
            | Self::PasswordTooShort { .. }
            | Self::PasswordTooLong { .. }
            | Self::PasswordBreached
            | Self::InvalidEmailAddress => ApiErrorCode::BadRequest,
            Self::NotInitialized | Self::AlreadyInitialized => ApiErrorCode::InvalidState,
            Self::Protocol { .. } => ApiErrorCode::Protocol,
            Self::Store(sui_id_store::StoreError::NotFound) => ApiErrorCode::NotFound,
            Self::Store(sui_id_store::StoreError::Conflict) => ApiErrorCode::Conflict,
            // RFC 155 D2/R2, H1 (the architect's F1/F3/P1/H1 check,
            // 2026-12-16, §2): the response a user-role account gets at
            // the console door today -- the same refusal, whether the
            // door caught it before any command ran, or a command's own
            // commit-layer check caught it because the role moved off
            // `Admin` after the door already let the request through.
            Self::Store(sui_id_store::StoreError::ConsoleRoleRequired) => ApiErrorCode::Forbidden,
            // RFC 155 D2/R2, H1 (the architect's H1-HTTP check, 2026-12-16,
            // §1 M1): `html_error_response`'s redirect to
            // `/me/security/overview` only fires for an HTML error with no
            // forced status -- every other representation (JSON today: the
            // OIDC and registration handlers) falls through to `api_code()`,
            // which had no arm of its own for this variant and so landed on
            // the generic `Store(_) => Internal` below. A refused
            // administrator must never be answered -- or logged -- as the
            // server's own failure.
            Self::Store(sui_id_store::StoreError::ConsoleFactorRequired) => ApiErrorCode::Forbidden,
            Self::Store(_) | Self::Password | Self::Jwt | Self::Internal | Self::ConfigError(_) => {
                ApiErrorCode::Internal
            }
        }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
