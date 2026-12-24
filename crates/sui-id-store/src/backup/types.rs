//! Backup public types.

use crate::crypto::MasterKey;
use serde::{Deserialize, Serialize};

// The encrypted-envelope magic bytes and the Argon2id key-derivation
// parameters these paragraphs used to document now live with their actual
// declarations in `ops.rs` (`ENCRYPTED_MAGIC` and the module-level format
// doc); nothing here declared them, so this text was dangling.

/// Where a backup's own copy of the master key came from (RFC 150 R0).
/// Serialised in lower-snake-case in the manifest (`"key_file"` /
/// `"environment"`), the form the dispatch's own examples use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKeyOrigin {
    KeyFile,
    Environment,
}

/// Provenance metadata written into every backup. `restore` consults
/// `format_version` and `schema_version` before doing anything
/// destructive; everything else is for the operator to read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub sui_id_version: String,
    pub schema_version: i64,
    pub created_at: String,
    pub hostname: String,
    pub issuer: String,
    /// RFC 150 R0. `None` for a manifest written before this field
    /// existed — [`Manifest::key_origin_or_default`] reads that as
    /// [`BackupKeyOrigin::KeyFile`], since every backup until then only
    /// ever read the key file.
    #[serde(default)]
    pub key_origin: Option<BackupKeyOrigin>,
}

impl Manifest {
    pub fn key_origin_or_default(&self) -> BackupKeyOrigin {
        self.key_origin.unwrap_or(BackupKeyOrigin::KeyFile)
    }
}

#[derive(Default)]
pub struct BackupOptions {
    /// When `Some`, the backup is encrypted under a key derived from
    /// the passphrase. When `None`, a plain tarball is produced.
    pub passphrase: Option<String>,
    /// The master key, when it came from `SUI_ID_MASTER_KEY` rather
    /// than the key file (RFC 150 R0). Resolved by the caller, which
    /// alone knows about that variable (`sui-id`'s own CLI layer) —
    /// `sui-id-store` never reads the environment itself.
    pub env_key: Option<MasterKey>,
}

impl std::fmt::Debug for BackupOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupOptions")
            .field("passphrase", &self.passphrase)
            .field("env_key", &self.env_key.is_some())
            .finish()
    }
}

#[derive(Default)]
pub struct RestoreOptions {
    pub force: bool,
    /// Required when the backup file is encrypted. Optional otherwise
    /// (a plain tarball is accepted with `passphrase = None`).
    pub passphrase: Option<String>,
    /// The master key that will be in effect after this restore, when
    /// `SUI_ID_MASTER_KEY` is set (RFC 150 R0) — resolved by the
    /// caller, same reasoning as [`BackupOptions::env_key`].
    pub env_key: Option<MasterKey>,
    /// `--key-to-file PATH`: write an environment-origin backup's key
    /// there too. Refused as meaningless against a key-file-origin
    /// backup.
    pub key_to_file: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for RestoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreOptions")
            .field("force", &self.force)
            .field("passphrase", &self.passphrase)
            .field("env_key", &self.env_key.is_some())
            .field("key_to_file", &self.key_to_file)
            .finish()
    }
}

/// Result of `verify-backup` — purely informational.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub manifest: Manifest,
    pub encrypted: bool,
    /// Total bytes of the tar (post-decrypt if encrypted).
    pub tar_bytes: usize,
    /// Bytes of the inner SQLite snapshot.
    pub db_bytes: usize,
    /// Whether the master key entry is present.
    pub key_present: bool,
    /// RFC 150 R0: where this backup's key came from.
    pub key_origin: BackupKeyOrigin,
    /// RFC 106 D1: `true` once the key above was checked against a
    /// sentinel in the archive's own database; `false` for a backup made
    /// before RFC 100's sentinel existed, which could not be checked here.
    /// The CLI prints a tick for the key only when this is `true`.
    pub sentinel_checked: bool,
}

/// What a restore actually did with the key, for the CLI layer to
/// report (RFC 150 R0) — `run_restore` itself never prints anything.
#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub key_origin: BackupKeyOrigin,
    /// The fingerprint of the key now in effect (RFC 100's own form —
    /// never the key bytes).
    pub key_fingerprint: String,
    pub wrote_key_file: bool,
    /// `true` once a sentinel in the restored database was checked
    /// against the effective key; `false` for a backup made before
    /// RFC 100's sentinel existed, which could not be checked here.
    pub sentinel_checked: bool,
}

/// Every way `run_backup`, `run_restore` and `run_verify` can refuse or fail.
///
/// A dedicated type rather than new [`crate::StoreError`] variants: `StoreError`
/// is mapped onto HTTP and API error codes by `sui-id-core`, and archive-format
/// refusals that no request path can produce do not belong in that mapping.
/// One variant per refusal; each `Display` is the message the CLI printed
/// before the move into this crate, and underlying causes are kept as
/// `#[source]` so an `anyhow` report (`{:#}`) prints the same chain.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    // ---- backup ----
    #[error("refusing to overwrite existing file {}", .0.display())]
    DestinationExists(std::path::PathBuf),
    #[error("configured database does not exist at {}", .0.display())]
    DatabaseMissing(std::path::PathBuf),
    #[error("configured key file does not exist at {}", .0.display())]
    KeyFileMissing(std::path::PathBuf),
    /// RFC 150 R0: the key came from `SUI_ID_MASTER_KEY`, and `--encrypt`
    /// was not given. Writing it into a plain tarball would put an
    /// environment secret on disk in the clear — refused before
    /// anything is written.
    #[error(
        "the master key came from SUI_ID_MASTER_KEY, and this backup is not encrypted: a plain \
         backup would write that key to disk in the clear. Pass --encrypt."
    )]
    EnvironmentKeyRequiresEncryption,
    #[error("creating temp dir for snapshot")]
    CreateTempDir(#[source] std::io::Error),
    #[error("opening source database for snapshot")]
    OpenSourceDatabase(#[source] rusqlite::Error),
    #[error("snapshot path must be valid UTF-8")]
    SnapshotPathNotUtf8,
    #[error("VACUUM INTO failed")]
    VacuumInto(#[source] rusqlite::Error),
    #[error("reading database snapshot")]
    ReadSnapshot(#[source] std::io::Error),
    #[error("reading master key file")]
    ReadKeyFile(#[source] std::io::Error),
    #[error("reopening snapshot to read schema_version")]
    ReopenSnapshot(#[source] rusqlite::Error),
    #[error("serialising MANIFEST")]
    SerializeManifest(#[source] serde_json::Error),
    #[error("creating backup file {}", .path.display())]
    CreateBackupFile {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ---- restore / verify: reading the archive ----
    #[error("backup file {} does not exist", .0.display())]
    SourceMissing(std::path::PathBuf),
    #[error("reading {}", .path.display())]
    ReadSource {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("this backup is encrypted; supply --decrypt and provide the passphrase")]
    PassphraseRequired,
    #[error("backup file is not encrypted, but a passphrase was provided")]
    PassphraseForPlainBackup,
    #[error("parsing MANIFEST.json")]
    ParseManifest(#[source] serde_json::Error),
    #[error("backup is missing sui-id.sqlite entry")]
    MissingDatabaseEntry,
    #[error("backup is missing sui-id.key entry")]
    MissingKeyEntry,
    /// RFC 150 R0: the archive's own key entry is not the base64 text
    /// [`crate::backup::run_backup`] always writes — a hand-edited or
    /// corrupted archive.
    #[error("backup's own key entry is not a valid master key")]
    KeyEntryMalformed,

    // ---- restore: compatibility and destinations ----
    #[error(
        "backup format_version {found} is newer than this build supports ({supported}). \
         Restore on a newer sui-id or downgrade the backup."
    )]
    FormatVersionTooNew { found: u32, supported: u32 },
    #[error(
        "backup schema_version {found} is newer than this build supports (max {max}). \
         Use a newer sui-id binary to restore this backup."
    )]
    SchemaVersionTooNew { found: i64, max: i64 },
    /// RFC 112 D4: the database inside the snapshot (or being snapshotted) has
    /// a schema version that cannot be trusted: unreadable, or missing from a
    /// database that has tables. Never recorded as `0`, never restored.
    #[error("the database's schema version is unreadable: {0}")]
    SchemaVersionUnreadable(String),
    #[error(
        "refusing to overwrite existing database at {} (pass --force to override)",
        .0.display()
    )]
    DatabaseExists(std::path::PathBuf),
    #[error(
        "refusing to overwrite existing key file at {} (pass --force to override)",
        .0.display()
    )]
    KeyFileExists(std::path::PathBuf),
    #[error("creating temp file {}", .path.display())]
    CreateTempFile {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("renaming temp file into {}", .path.display())]
    RenameTempFile {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// RFC 106 D1 / RFC 150 R0: the judged key (the environment's, if set,
    /// otherwise the archive's own) does not open the sentinel the
    /// archive's database records. `candidate_source` names which key was
    /// judged, so a mismatch against an environment key reads as that,
    /// not as the archive's own key being at fault. Named fingerprints
    /// only, never key bytes (RFC 100's own form).
    #[error(
        "{candidate_source} (fingerprint {candidate_fingerprint}) does not open this backup's \
         own sentinel, written under fingerprint {backup_fingerprint}; restore under the \
         matching key, or set SUI_ID_MASTER_KEY to it."
    )]
    KeyMismatch {
        candidate_source: &'static str,
        candidate_fingerprint: String,
        backup_fingerprint: String,
    },
    /// RFC 150 R0: `--key-to-file` only means something for a backup
    /// whose key came from the environment — a key-file-origin backup
    /// already restores its key to a file by default.
    #[error(
        "--key-to-file is meaningless for a backup whose key came from the key file, not the \
         environment; it already restores to a file"
    )]
    KeyToFileMeaningless,
    /// RFC 150 R0's review, D2: `--key-to-file` writes through
    /// `write_atomic`, same as the database and key file, so it needs
    /// the same existing-file refusal — a mistyped path, or one
    /// pointing at another deployment's key file, must not be
    /// silently replaced.
    #[error(
        "refusing to overwrite existing file at {} (pass --force to override)",
        .0.display()
    )]
    KeyToFileExists(std::path::PathBuf),

    /// RFC 106 D5: a directory that could not be created, named with the
    /// system's own reason (B5: this used to surface as "creating temp
    /// file … Not a directory", naming the wrong path for the wrong
    /// reason).
    #[error("creating directory {}", .path.display())]
    CreateDirectory {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ---- verify / restore: the shared archive checks (RFC 106 D1) ----
    #[error("staging snapshot for check")]
    StageSnapshot(#[source] std::io::Error),
    #[error("opening staged snapshot for check")]
    OpenStagedSnapshot(#[source] rusqlite::Error),
    #[error("running integrity_check")]
    RunIntegrityCheck(#[source] rusqlite::Error),
    #[error("SQLite integrity_check failed: {0}")]
    IntegrityCheckFailed(String),

    // ---- encrypted envelope ----
    #[error("encryption failed")]
    Encrypt,
    #[error("encrypted backup truncated (header missing)")]
    EnvelopeTruncated,
    #[error(
        "encrypted backup envelope version {found} is not supported (this build supports {supported})"
    )]
    EnvelopeVersionUnsupported { found: u32, supported: u32 },
    #[error("encrypted backup nonce has invalid length")]
    EnvelopeNonceLength,
    #[error("could not decrypt backup — wrong passphrase, or the file has been tampered with")]
    Decrypt,
    #[error("argon2 params: {0}")]
    Argon2Params(String),
    #[error("argon2 derive: {0}")]
    Argon2Derive(String),

    // ---- tar ----
    #[error("tar entry name too long: {0}")]
    TarNameTooLong(String),
    #[error("tar entry name is not UTF-8")]
    TarNameNotUtf8(#[source] std::str::Utf8Error),
    #[error("truncated tar entry for {0}")]
    TarTruncatedEntry(String),
    #[error("tar archive contains no entries")]
    TarEmpty,
    #[error("invalid octal digit in tar header")]
    TarInvalidOctal,

    /// A write to the output stream failed. Before the move this was a bare
    /// `?` on `std::io::Error` with no added context; `transparent` keeps it so.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
