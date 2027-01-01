//! Store-specific error type.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database I/O error")]
    Db(#[from] crate::sql::Error),

    #[error("encryption / decryption failure")]
    Crypto,

    #[error("invalid master key length: expected 32 bytes, got {0}")]
    InvalidMasterKeyLength(usize),

    #[error("requested resource was not found")]
    NotFound,

    #[error("requested operation conflicts with current state")]
    Conflict,

    /// RFC 150 §2: the name was used before and is retired, not free --
    /// distinct from [`Self::Conflict`] (held by a live or deleted
    /// user) so the HTTP layer can give the specific "an administrator
    /// can release it" message rather than a generic conflict.
    #[error("username was used before and is reserved")]
    UsernameReserved,

    /// RFC 096-B2 S2b: a command whose entire purpose is to change
    /// something found nothing to change (C23's trust policy already
    /// matches, or C25's provider is already disabled). Not an error
    /// condition for the caller — `Database::class_a`'s closure returns
    /// this to force a rollback of a transaction that opened but made no
    /// write (not even a reseal or a generation bump), and the command's
    /// own public wrapper converts it to `Ok(None)` rather than
    /// propagating it. RFC 096 `:449-452`: "a generation must never be
    /// burned for nothing" is the rule this exists to satisfy without
    /// duplicating the same early-exit shape in every caller.
    #[error("nothing to change")]
    NoChange,

    #[error("data integrity violation: {0}")]
    Integrity(String),

    /// RFC 151: S11's own pre-transaction range check
    /// (`commands::PASSWORD_MIN_LEN_FLOOR`/`_CEILING`) — the command's
    /// own half of the stricter-only floor, independent of migration
    /// 0055's `CHECK`. Typed, not a bare [`StoreError::Integrity`]
    /// string, so the HTTP layer can localize the refusal with the
    /// actual `floor`/`ceiling` instead of echoing English text.
    #[error("password minimum must be between {floor} and {ceiling}")]
    PasswordMinLenOutOfRange { floor: i64, ceiling: i64 },

    #[error("serialization error")]
    Serde(#[from] serde_json::Error),

    /// A JSON-TEXT column value failed to deserialize. Indicates either
    /// corruption from an out-of-band write or a bug in a previous write
    /// path. Surfaced as a typed error so callers can decide whether to
    /// skip the row, reject the request, or page an operator.
    #[error("corrupt JSON in column '{context}': {source}")]
    CorruptJson {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    /// A `tokio::task::spawn_blocking` task panicked or was cancelled.
    /// This is a programming error (the closure panicked) or a runtime
    /// shutdown condition; treated as an internal error by callers.
    #[error("blocking DB task failed: {0}")]
    JoinError(String),

    #[error("invalid data: {0}")]
    InvalidData(String),

    /// RFC 097 stage 3 fix 2: reading the audit hash chain's current
    /// head (`append`/`append_within_tx`'s own first step) failed. This
    /// used to be swallowed by `.unwrap_or_default()`, which could not
    /// tell a real read error apart from the legitimate empty-table
    /// answer `''` -- both looked the same, so a transient read failure
    /// quietly minted a row chained onto an empty `prev_hash`, exactly
    /// as if the table really were empty. `context` names which of the
    /// two call sites failed and what that means for the caller: a
    /// `Class A` command's own state change is refused along with it
    /// (`append_within_tx`), or only the one Class-B event goes
    /// unrecorded (`append`, fire-and-forget).
    #[error("could not read the last audit record, so {context}: {source}")]
    AuditChainReadFailed {
        context: &'static str,
        #[source]
        source: crate::sql::Error,
    },

    /// RFC 102 B4: a step-up-gated command found, inside its transaction,
    /// that the acting session is no longer fresh (or no longer live) while
    /// the user has a second factor. Nothing was written; the caller sends
    /// the user to step up again.
    #[error("a fresh step-up is required")]
    StepUpRequired,

    /// RFC 155 D2/R2: `class_a_body` found, inside the command's own
    /// transaction, that the acting console account still has the
    /// `Admin` role the door checked, but does not hold a second
    /// factor. Checked fresh on every Class-A command that isn't
    /// `self_service`, not only at the door
    /// (`Actor::into_admin`/`into_read_admin`) -- a factor removed
    /// between the page and the commit refuses the command here, even
    /// though the door already let the request through. Nothing was
    /// written; the caller redirects to the account page's two-factor
    /// section.
    #[error("the admin console requires a second factor")]
    ConsoleFactorRequired,

    /// RFC 155 D2/R2, the architect's interim review (2026-12-16, H1):
    /// the same commit-layer check as [`StoreError::ConsoleFactorRequired`],
    /// for the other condition it used to share that one variant with --
    /// the acting account's role has moved off `Admin` since the door let
    /// the request through (demoted mid-flight, or the losing side of a
    /// race against another demotion). The factor is irrelevant here: an
    /// account with no `Admin` role at all is refused for that reason,
    /// whether or not it holds one. Nothing was written.
    #[error("the admin console requires the Admin role")]
    ConsoleRoleRequired,

    /// RFC 103: U37 (issue a recovery link) refused, before writing
    /// anything. The variant says why, so the operation's caller can show
    /// an explicit message (D5, D8).
    #[error("recovery link refused: {0}")]
    RecoveryRefused(RecoveryRefusal),

    /// RFC 094 cycle I stage 4, S10: found, inside its transaction, that
    /// first-run setup already completed — the race the outer, cheap
    /// `state::is_initialized` checks cannot close by themselves. Nothing
    /// was written. Distinct from `Conflict` (which `users::create_within_tx`
    /// already uses for a colliding username) so the caller can tell the
    /// two apart and report the right one.
    #[error("the system is already initialized")]
    AlreadyInitialized,

    /// RFC 112 D6: the database's stored schema version is **newer** than this
    /// build's `migrations::MAX_SCHEMA_VERSION`. Nothing was written. `found` is
    /// `i64` so a stored value beyond `i32` is reported as what it is: too new.
    #[error(
        "the database schema is newer than this build understands \
         (found version {found}; this build supports up to {supported})"
    )]
    SchemaTooNew { found: i64, supported: i32 },

    /// RFC 112 D2, D6: the stored schema version cannot be trusted: unreadable
    /// (not a canonical non-negative integer, empty, a BLOB, negative) or
    /// **absent from a database that has application tables** (a foreign SQLite
    /// file, or a sui-id database whose row was lost). `tables` is how many
    /// application tables the database has. Nothing was written, and no
    /// migration ran: re-running them from 0001 against a populated database is
    /// the defect this refuses.
    #[error("the database schema version is unreadable: {detail} ({tables} application table(s))")]
    SchemaVersionInvalid { tables: usize, detail: String },

    /// RFC 112 D6: a migration failed to apply. It used to surface as
    /// `Db`, whose Display is "database I/O error", which sends an operator to
    /// look at their disk.
    #[error("migration {version} failed to apply")]
    MigrationFailed {
        version: i32,
        #[source]
        source: crate::sql::Error,
    },

    /// RFC 096-B1 stage 0 / RFC 094's 2026-08-12 amendment: `ReadConn`
    /// refused to prepare a statement because `sqlite3_stmt_readonly`
    /// did not call it read-only. Nothing was read or written through
    /// it — see `read_conn.rs`'s module doc.
    #[error("ReadConn refused a non-read-only statement: {sql}")]
    NotReadOnly { sql: String },

    /// RFC 096-B1 stage 0: `ReadConn` refuses every `PRAGMA`
    /// unconditionally, because `sqlite3_stmt_readonly` is documented as
    /// unreliable for `PRAGMA` specifically — see `read_conn.rs`'s module
    /// doc for why this is a zero-cost refusal today.
    #[error("ReadConn refuses PRAGMA unconditionally: {sql}")]
    PragmaRefused { sql: String },

    /// RFC 096-B1 stage 0 (fix): `ReadConn` refuses every transaction-control
    /// or connection-config statement unconditionally, by leading keyword,
    /// because `sqlite3_stmt_readonly` reports all of them read-only despite
    /// their effect on connection, transaction, or filesystem state (SQLite's
    /// own documentation for `sqlite3_stmt_readonly` names this class
    /// explicitly). `keyword` is the matched keyword, upper-cased, so an
    /// operator reading the error knows which rule fired and why.
    #[error(
        "ReadConn refuses {keyword} unconditionally: it changes connection, \
         transaction, or filesystem state even though sqlite3_stmt_readonly \
         reports it read-only ({sql})"
    )]
    NonContentEffectRefused { keyword: String, sql: String },

    /// RFC 096-B1 stage 0 (fix): `ReadConn` refuses every `EXPLAIN` /
    /// `EXPLAIN QUERY PLAN` statement unconditionally. Not independently
    /// exploitable — SQLite never executes the explained statement's own
    /// side effects, only lists its bytecode (checked directly: an
    /// `EXPLAIN ATTACH ...` does not create the attached file) — but an
    /// `EXPLAIN`-prefixed statement reports the same `sqlite3_stmt_readonly`
    /// value as its unprefixed form and defeats a first-keyword check
    /// looking for the unprefixed form, so it is refused rather than relied
    /// on to stay harmless by an undocumented-as-a-guarantee accident of how
    /// `EXPLAIN` happens to behave today.
    #[error("ReadConn refuses EXPLAIN unconditionally: {sql}")]
    ExplainRefused { sql: String },

    /// RFC 096-B1 stage 3: a `federation_login_attempt` claim was refused
    /// because `expires_at <= now_at_claim` (RFC 096 `:587-588`). Distinct
    /// from [`Self::ClockRegression`], which is the *other* time-based
    /// refusal and must not be confused with this one — a backward clock
    /// makes a row look less elapsed, not more, so it cannot be detected by
    /// this check and needs its own.
    #[error("the attempt expired before it was claimed")]
    AttemptExpired,

    /// RFC 096-B1 stage 3: a `federation_login_attempt` claim was refused
    /// because the wall clock read at claim time is earlier than the row's
    /// own `created_at` — RFC 096 `:589`'s "clock regression fails closed."
    /// `expires_at <= now_at_claim` alone is the wrong test under a backward
    /// clock (it makes the window look less elapsed, not more), so this is
    /// checked independently rather than folded into
    /// [`Self::AttemptExpired`].
    #[error("the wall clock read at claim time precedes the attempt's created_at")]
    ClockRegression,

    /// RFC 096-B1 stage 6c, RFC 096 `:597-598`: a `federation_login_attempt`
    /// claim was refused because the row's own `provider_id`,
    /// `provider_config_version` or `provider_activation_generation` does
    /// not match what the caller (which already resolved the provider from
    /// the state cookie) expected. Distinct from the superseded-provider
    /// check this replaces as a *separate* post-claim step: `:597` puts
    /// this match inside the claim's own transaction, atomic with the
    /// `pending -> exchanging` write, not after it.
    #[error("the attempt's provider identity/version/generation does not match the caller's")]
    AttemptProviderMismatch,

    /// RFC 096-B1 stage 6c, RFC 096 `:598`: the presented browser-binding
    /// cookie digest did not match the attempt's own `browser_binding_sha256`
    /// in a constant-time comparison. A missing cookie is represented the
    /// same way a wrong one is — the caller passes some 32-byte value either
    /// way — so this variant alone does not distinguish "absent" from
    /// "wrong," by design (RFC 096 `:598`'s own requirement that a missing
    /// cookie must not become a bypass with a different observable shape).
    #[error("the presented browser-binding digest does not match the attempt's own")]
    AttemptBrowserBindingMismatch,

    /// `0.91.0` stage 1, addendum A2: [`crate::commands::reseal_master_key`]'s
    /// post-commit `PRAGMA wal_checkpoint(TRUNCATE)` reported `busy != 0`
    /// — another connection held the WAL open, so the already-committed
    /// re-seal could not be made durable against a power loss before
    /// this call returned. The re-seal **has** committed; the key files
    /// have **not** been touched — the checkpoint runs before `cli.rs`
    /// reaches the renames.
    ///
    /// Not retryable: the database is now sealed under the new key, so a
    /// second rotation would start from the wrong old key. The caller
    /// (`cli.rs`) names the files and what to do.
    #[error(
        "the master-key re-seal committed, but could not be made durable against a \
         power loss: another connection holds the database open. The database is now \
         sealed under the new key. The key files were not touched."
    )]
    RotationNotDurable,

    /// RFC 100 `0.94.0` P1: K08 (reseal under a new key, for rotation)
    /// or K05 (completion) refused, before writing anything. The
    /// variant says why.
    #[error("master-key rotation refused: {0}")]
    RotationRefused(RotationRefusal),
}

/// Why K08 or K05 (RFC 100 `0.94.0` P1) refused a master-key rotation
/// step, before writing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationRefusal {
    /// K08: a `master_key_rotation` row is already pending — a second
    /// rotation cannot start, and recovery, not a fresh K08 call, owns
    /// finishing or cleaning the one in progress.
    AlreadyPending,
    /// K08: the record's old fingerprint does not match the database's
    /// current key — this reseal was not derived from the key this
    /// database is actually sealed under.
    OldFingerprintMismatch,
    /// K05: no `master_key_rotation` row exists to complete.
    NoRow,
    /// K05: a row exists, but names a different `rotation_id` than the
    /// one given.
    RotationIdMismatch,
    /// K09 (RFC 100 `0.94.0` P3): removing a `RetainUntil` backup needs
    /// an explicit `--verification-reference` -- that disposition's own
    /// row carries none to reuse, unlike `RemoveAfterVerified`.
    VerificationReferenceRequired,
    /// K10 (RFC 100 `0.94.0` P3): only a `RetainUntil` row has a
    /// `review_at` to renew.
    RenewalRequiresRetainUntil,
    /// K10: the renewed `review_at` must be after the current time.
    RenewalNotInFuture,
}

impl std::fmt::Display for RotationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AlreadyPending => "a rotation is already pending",
            Self::OldFingerprintMismatch => {
                "the record's old fingerprint does not match the database's current key"
            }
            Self::NoRow => "no rotation row exists to complete",
            Self::VerificationReferenceRequired => {
                "a --verification-reference is required to remove a retained backup"
            }
            Self::RenewalRequiresRetainUntil => "only a retained backup has a review date to renew",
            Self::RenewalNotInFuture => "the renewed review date must be in the future",
            Self::RotationIdMismatch => "the row names a different rotation",
        })
    }
}

/// Why U37 refused to issue a recovery link (RFC 103 D5, D6, D8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRefusal {
    /// The recorded reason is empty (D6).
    ReasonRequired,
    /// The reason is longer than `commands::RECOVERY_REASON_MAX_CHARS`
    /// characters after trimming.
    ReasonTooLong,
    /// The reason contains an ASCII control character.
    ReasonHasControlCharacters,
    /// No user has that id.
    TargetUnknown,
    /// The target is the issuing administrator (web only): self-service
    /// password change and forgot-password exist for that.
    TargetIsSelf,
    /// The target is an administrator (web only): administrators recover
    /// only through the CLI, so a stolen admin session cannot capture
    /// another administrator.
    TargetIsAdmin,
    /// The target's identity is not local (RFC 103 T10).
    TargetNonLocal,
    /// The target has a `federation_link` to an upstream, whatever
    /// `source` says (RFC 103 T10, `0.93.0` O7 §0): a user still linked
    /// upstream signs in through it, never through a local password
    /// this link would otherwise let them bypass it with.
    TargetFederated,
    /// The target is disabled.
    TargetDisabled,
    /// The target is deleted.
    TargetDeleted,
    /// The issuer, or the CLI, has already issued the hour's limit (D8).
    Throttled,
}

impl std::fmt::Display for RecoveryRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReasonRequired => "a reason is required",
            Self::ReasonTooLong => {
                return write!(
                    f,
                    "the reason is too long (at most {} characters, and at most {} bytes)",
                    crate::commands::RECOVERY_REASON_MAX_CHARS,
                    crate::registry::MAX_ATTRIBUTE_VALUE_BYTES
                );
            }
            Self::ReasonHasControlCharacters => {
                "the reason must not contain control characters such as a newline or tab"
            }
            Self::TargetUnknown => "no such user",
            Self::TargetIsSelf => "the target is the issuing administrator",
            Self::TargetIsAdmin => "the target is an administrator",
            Self::TargetNonLocal => "the target is not a local account",
            Self::TargetFederated => "the target is linked to a federation provider",
            Self::TargetDisabled => "the target is disabled",
            Self::TargetDeleted => "the target is deleted",
            Self::Throttled => "the hourly limit of recovery links has been reached",
        })
    }
}

pub type StoreResult<T> = Result<T, StoreError>;
