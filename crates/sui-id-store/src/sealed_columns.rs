//! Held finding R: one registry naming every column-encrypted value in
//! this database, so master-key rotation (K08, `commands.rs`) and the
//! startup key check (`master_key_check::first_sealed_row`) both reseal
//! and probe **every** registered column, generated from one list
//! rather than hand-copied into each. See the memory note *a guard must
//! generate the list it guards*: before this, K08 named six tables by
//! hand, and five other sealed columns — added after K08 was written,
//! each in its own stage, each without touching K08 — silently went on
//! rotation leaving them under the old key.
//!
//! A new sealed column joins this list in exactly one place: add a
//! `reseal_all`/`first_for_key_check` pair to its own repo module (the
//! existing ones are the template), then one entry here. Forgetting the
//! entry is caught by `tests::every_crypto_seal_and_open_call_site_is_accounted_for`,
//! not by a reviewer reading K08's body.
//!
//! The master-key sentinel (`master_key_sentinel.sealed`) is
//! deliberately **not** in this registry: it is always resealed
//! unconditionally by `master_key_check::reseal_sentinel_within_tx`,
//! which nothing here could make more exhaustive, and it is not a
//! secret column read by a table's own feature the way these are.

use crate::crypto::MasterKey;
use crate::errors::StoreResult;
use crate::repos::{
    email_outbox, federation_login_attempt, federation_mfa_pending, federation_provider,
    federation_webauthn_ceremony, pending_settings_change, refresh_tokens, signing_keys,
    smtp_config, user_totp, user_webauthn_credentials,
};

/// One sealed value read back for the startup key check, with the AAD
/// it was sealed under — a fixed constant for most columns, rebuilt
/// from the row's own identifiers for the three federation tables
/// whose AAD is per-row.
type FirstForKeyCheckResult = crate::sql::Result<Option<(Vec<u8>, Vec<u8>)>>;

/// What one column's `reseal_all` did with its rows — three disjoint
/// counts, review fix round 1 (H1). Before this, `reseal_all` returned
/// a bare resealed count and propagated `StoreError::Crypto` on any row
/// the old key could not open, aborting K08's whole transaction. That
/// is correct for the eight columns K08 always resealed — a row they
/// cannot open is damage — but the five held-finding-R columns can
/// legitimately hold a row sealed under an *earlier* key than "old",
/// left there by any rotation before `0.97.0` (these five were never
/// resealed before this stage), which made the very first post-upgrade
/// rotation on such a deployment refuse forever.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResealCounts {
    /// Opened under the old key and re-sealed under the new one.
    pub resealed: u64,
    /// Could not be opened under the old key, so the row was deleted
    /// instead of propagating the failure. Only the short-lived
    /// columns (a pending settings change, the three federation
    /// sign-in tables) use this: each is already unusable once its own
    /// key is lost, and each is naturally bounded to live minutes, so
    /// deleting it loses nothing a caller could still act on.
    pub deleted: u64,
    /// Left exactly as stored, never opened at all. Only
    /// `federation_provider.client_secret_enc` uses this: C23
    /// (`reconcile_federation_provider`, `sui-id`'s own startup)
    /// re-seals it from the configured environment variable at every
    /// start, so K08 attempting it too would only add a second way for
    /// an old-old-key row to abort rotation, for no benefit.
    pub left: u64,
}

impl ResealCounts {
    pub fn resealed(n: u64) -> Self {
        Self {
            resealed: n,
            ..Self::default()
        }
    }
}

/// One column this database seals with the master key.
pub struct SealedColumn {
    pub table: &'static str,
    pub column: &'static str,
    /// Re-seal every row's value in this column alone under a new key,
    /// deleting or leaving one the old key cannot open per its own
    /// policy (see [`ResealCounts`]). Runs inside the caller's
    /// transaction; does not commit.
    pub reseal_all:
        fn(&crate::sql::Transaction<'_>, &MasterKey, &MasterKey) -> StoreResult<ResealCounts>,
    /// One sealed value from this column, with its AAD. `None` if the
    /// column has no row (table empty, this column entirely `NULL`, or
    /// the table does not exist yet on a database old enough to
    /// predate its migration).
    pub first_for_key_check: fn(&crate::sql::Connection) -> FirstForKeyCheckResult,
}

/// Every sealed column, in a fixed order (unrelated to any priority —
/// callers that care about order, like [`first_sealed_row`], only use
/// it for determinism). K08 reseals every one of these; nothing is
/// listed by hand in K08 itself beyond this array.
pub const SEALED_COLUMNS: &[SealedColumn] = &[
    SealedColumn {
        table: "signing_keys",
        column: "private_key_enc",
        reseal_all: signing_keys::reseal_all,
        first_for_key_check: signing_keys::first_for_key_check,
    },
    SealedColumn {
        table: "refresh_tokens",
        column: "token_enc",
        reseal_all: refresh_tokens::reseal_all,
        first_for_key_check: refresh_tokens::first_for_key_check,
    },
    SealedColumn {
        table: "user_totp",
        column: "secret_enc",
        reseal_all: user_totp::reseal_all_secret,
        first_for_key_check: user_totp::first_for_key_check_secret,
    },
    SealedColumn {
        table: "user_totp",
        column: "recovery_codes_enc",
        reseal_all: user_totp::reseal_all_recovery,
        first_for_key_check: user_totp::first_for_key_check_recovery,
    },
    SealedColumn {
        table: "user_webauthn_credentials",
        column: "passkey_enc",
        reseal_all: user_webauthn_credentials::reseal_all,
        first_for_key_check: user_webauthn_credentials::first_for_key_check,
    },
    SealedColumn {
        table: "smtp_config",
        column: "password_enc",
        reseal_all: smtp_config::reseal_all,
        first_for_key_check: smtp_config::first_for_key_check,
    },
    SealedColumn {
        table: "email_outbox",
        column: "recipient_enc",
        reseal_all: email_outbox::reseal_all_recipient,
        first_for_key_check: email_outbox::first_for_key_check_recipient,
    },
    SealedColumn {
        table: "email_outbox",
        column: "payload_enc",
        reseal_all: email_outbox::reseal_all_payload,
        first_for_key_check: email_outbox::first_for_key_check_payload,
    },
    // ── Held finding R: the five columns K08 missed ──────────────────────
    SealedColumn {
        table: "pending_settings_change",
        column: "payload_enc",
        reseal_all: pending_settings_change::reseal_all,
        first_for_key_check: pending_settings_change::first_for_key_check,
    },
    SealedColumn {
        table: "federation_provider",
        column: "client_secret_enc",
        reseal_all: federation_provider::reseal_all,
        first_for_key_check: federation_provider::first_for_key_check,
    },
    SealedColumn {
        table: "federation_login_attempt",
        column: "pkce_verifier_sealed",
        reseal_all: federation_login_attempt::reseal_all,
        first_for_key_check: federation_login_attempt::first_for_key_check,
    },
    SealedColumn {
        table: "federation_mfa_pending",
        column: "continuation_sealed",
        reseal_all: federation_mfa_pending::reseal_all,
        first_for_key_check: federation_mfa_pending::first_for_key_check,
    },
    SealedColumn {
        table: "federation_webauthn_ceremony",
        column: "ceremony_state_sealed",
        reseal_all: federation_webauthn_ceremony::reseal_all,
        first_for_key_check: federation_webauthn_ceremony::first_for_key_check,
    },
];

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
