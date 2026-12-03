//! Strongly-typed identifiers.
//!
//! All resources expose UUID v4 ids. Wrapping them in newtypes prevents the
//! classic "I passed a user id where a client id was expected" bug at compile
//! time, while keeping the wire format identical to a plain UUID string.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }
            pub fn from_uuid(u: Uuid) -> Self {
                Self(u)
            }
            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(Uuid::parse_str(s)?))
            }
        }
    };
}

define_id!(UserId, "Identifier of a normal user account.");
define_id!(
    ClientId,
    "Identifier of an OAuth/OIDC client (relying party)."
);
define_id!(SessionId, "Identifier of a server-side session.");
define_id!(
    PendingChangeId,
    "Identifier of a pending settings change (RFC 090)."
);
define_id!(SigningKeyId, "Identifier of a JWT signing key.");
define_id!(
    PendingMfaId,
    "Identifier of a short-lived 'password verified, MFA pending' record."
);
define_id!(
    WebauthnPendingId,
    "Identifier of a short-lived WebAuthn registration or authentication ceremony."
);
define_id!(
    WebauthnCredentialId,
    "Identifier of a registered WebAuthn passkey (sui-id-side row id, not the authenticator's credential id)."
);
define_id!(
    PasswordResetTokenId,
    "Identifier of a forgot-password reset token row. The token *value* itself is a 32-byte secret stored hashed; this id is the row's primary key."
);

define_id!(
    EmailVerificationTokenId,
    "Identifier of an email-verification token row (RFC 101 R3). The token *value* itself is a 32-byte secret stored hashed; this id is the row's primary key."
);

define_id!(
    EmailChangeRequestId,
    "Identifier of a pending email-change request row (RFC 101 series 2). The token *value* itself is a 32-byte secret stored hashed; this id is the row's primary key."
);

define_id!(
    EmailOutboxId,
    "Identifier of a queued outbound email row in the persistent outbox."
);

define_id!(
    FederationProviderId,
    "Identifier of a federated identity provider row (RFC 004)."
);

define_id!(
    RegistrationTokenId,
    "Identifier of an RFC 7591 initial access token row (RFC 008). The raw token value is stored hashed; this id is the row's primary key."
);

define_id!(
    ForgotPasswordRequestId,
    "Identifier of a durably recorded `/forgot-password` request row (RFC 124 D1): the request path's only write, before a background worker performs the address-dependent work."
);

define_id!(
    FederationLoginAttemptId,
    "Identifier of an upstream OIDC federation login attempt row (RFC 096 :577-589)."
);

define_id!(
    FederationMfaPendingId,
    "Identifier of a federated local-MFA continuation row (RFC 096 :728-734, migration 0047)."
);

define_id!(
    FederationWebauthnCeremonyId,
    "Identifier of an in-flight federated WebAuthn ceremony row (RFC 096 :756-758, migration 0047)."
);

#[cfg(test)]
mod tests;
