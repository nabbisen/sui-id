//! Backup, restore, and verify operations, plus internal crypto/fs helpers.
//! Crypto and filesystem helpers live here (rather than in separate files)
//! to keep the cross-file import surface minimal.

//! Backup and restore helpers.
//!
//! ## Backup file layout
//!
//! A plain (unencrypted) backup is a POSIX ustar tarball of three
//! entries:
//!
//!   * `MANIFEST.json` — provenance metadata (sui-id version, schema
//!     version, source hostname, issuer, creation timestamp).
//!     Operators read this without needing the master key, and
//!     `restore` consults it before clobbering anything.
//!   * `sui-id.sqlite` — a SQLite-consistent snapshot of the database
//!     produced via `VACUUM INTO`. Safe to take while sui-id is
//!     running.
//!   * `sui-id.key`    — a verbatim copy of the master key file.
//!
//! Plain backups have file mode 0600 — they contain the master key.
//!
//! ## Encrypted backup
//!
//! With `--encrypt` (or programmatically, [`BackupOptions::passphrase`]),
//! the tarball above is wrapped in an encrypted envelope:
//!
//! ```text
//!   magic(8)    "SUIDIDBK"
//!   version(4)  big-endian u32, currently 1
//!   salt(16)    Argon2id input
//!   nonce(24)   XChaCha20-Poly1305 nonce
//!   ciphertext  XChaCha20-Poly1305 over the inner tar
//!   tag(16)     Poly1305 authentication tag (appended by the AEAD)
//! ```
//!
//! Key derivation: Argon2id over the operator's passphrase with
//! conservative parameters (m_cost=64 MiB, t_cost=3, p_cost=1). The
//! 32-byte derived key is used directly as the AEAD key. The salt is
//! random per backup and stored in the envelope; the nonce is also
//! random per backup.
//!
//! Operators who want to ship a backup over a transport they don't
//! trust (cloud storage, email, removable media) should always use
//! the encrypted form. The plain form is fine for backups that stay
//! on the same trust boundary as the host (a local disk, the same
//! VPC), where the master key being inline is not an issue.
//!
//! ## Restore safety (RFC 106)
//!
//! `verify` and `restore` share one check function ([`check_archive`],
//! D1): format, schema, the key's own form, the key against the
//! restored database's own sentinel, and a SQLite integrity check.
//! Neither has a check of its own about the archive; what only
//! `restore` can know — whether the destination files already exist,
//! and a key given through the environment — is checked separately,
//! after.
//!
//! `restore` refuses to clobber an existing database or key file
//! without `--force`. It also reads the manifest first and refuses
//! a backup whose `format_version` is newer than this build knows,
//! or whose `schema_version` is newer than the latest migration this
//! build can run. Both are reversible operator failures: rebuild
//! with the right binary version.
//!
//! Nothing is replaced until everything above has passed and the new
//! database and key have been staged, written and synced beside their
//! targets (D2). Only then are the old database's `-wal`, `-shm` and
//! `-journal` files removed and the new files renamed into place (D3)
//! — the new database must never meet the old one's log, which SQLite
//! would otherwise replay onto it.

use super::types::BackupError;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use getrandom;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const ENTRY_MANIFEST: &str = "MANIFEST.json";
const ENTRY_DB: &str = "sui-id.sqlite";
const ENTRY_KEY: &str = "sui-id.key";

/// On-disk format version for the MANIFEST and the encrypted
/// envelope. Bumped when the layout changes in a way that older
/// restores can't read.
use super::FORMAT_VERSION;
use super::tar::{read_tar, write_tar_entry, write_tar_terminator};
use super::types::{
    BackupKeyOrigin, BackupOptions, Manifest, RestoreOptions, RestoreReport, VerifyReport,
};
use crate::crypto::MasterKey;

type Result<T> = std::result::Result<T, BackupError>;
const ENCRYPTED_MAGIC: &[u8; 8] = b"SUIDIDBK";
const ARGON2_M_COST_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

/// Back up the database at `db_path` and the master key at `key_file` into
/// `dest`. `issuer` is recorded in the manifest for the operator.
pub fn run_backup(
    db_path: &Path,
    key_file: &Path,
    issuer: &str,
    dest: &Path,
    opts: &BackupOptions,
) -> Result<()> {
    if dest.exists() {
        return Err(BackupError::DestinationExists(dest.to_path_buf()));
    }

    if !db_path.exists() {
        return Err(BackupError::DatabaseMissing(db_path.to_path_buf()));
    }

    // RFC 150 R0: a key from SUI_ID_MASTER_KEY is included only in an
    // encrypted backup — a plain tarball would put it on disk in the
    // clear. With a key file, nothing here changes.
    let (key_bytes, key_origin) = if let Some(env_key) = &opts.env_key {
        if opts.passphrase.is_none() {
            return Err(BackupError::EnvironmentKeyRequiresEncryption);
        }
        (
            env_key.to_base64().into_bytes(),
            BackupKeyOrigin::Environment,
        )
    } else {
        if !key_file.exists() {
            return Err(BackupError::KeyFileMissing(key_file.to_path_buf()));
        }
        (
            std::fs::read(key_file).map_err(BackupError::ReadKeyFile)?,
            BackupKeyOrigin::KeyFile,
        )
    };

    // Step 1: snapshot via VACUUM INTO, into a staging area with mode 0700.
    // `create_snapshot_file` creates the destination empty, at mode 0600,
    // before `VACUUM INTO` ever writes to it — `VACUUM INTO` keeps a
    // pre-existing file's own mode, so there is no later `set_permissions`
    // call to forget (fix round 1, H1).
    let staged = StagedFile::new(ENTRY_DB)?;
    create_snapshot_file(staged.path())?;
    {
        let conn = crate::sql::Connection::open(db_path).map_err(BackupError::OpenSourceDatabase)?;
        let target = staged
            .path()
            .to_str()
            .ok_or(BackupError::SnapshotPathNotUtf8)?;
        let quoted = target.replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{quoted}'"))
            .map_err(BackupError::VacuumInto)?;
    }
    let db_bytes = std::fs::read(staged.path()).map_err(BackupError::ReadSnapshot)?;

    // Step 2: read schema_version from the snapshot for the manifest, with the
    // one reader every caller uses (RFC 112 D4). It used to be `unwrap_or(0)`
    // twice, so a snapshot whose version could not be read was stamped `0`,
    // passed `restore`'s check, and was re-run from 0001 on the next open. A
    // snapshot that is **newer** than this build is recorded truthfully: taking
    // a backup of a database this binary cannot open is the operator's way out.
    let schema_version: i64 = {
        let conn = crate::sql::Connection::open_with_flags(
            staged.path(),
            crate::sql::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(BackupError::ReopenSnapshot)?;
        match crate::migrations::read_stored_version(&conn) {
            // Nothing was ever stored here: an archive of it would verify,
            // and a restore of that archive would replace real data.
            Ok(v) if v.number() == 0 => {
                return Err(BackupError::NothingToBackUp(db_path.to_path_buf()));
            }
            Ok(v) => v.number(),
            Err(crate::migrations::SchemaError::Read(e)) => {
                return Err(BackupError::ReopenSnapshot(e));
            }
            Err(e) => return Err(BackupError::SchemaVersionUnreadable(e.to_string())),
        }
    };

    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        sui_id_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version,
        created_at: chrono::Utc::now().to_rfc3339(),
        hostname: hostname_or_unknown(),
        issuer: issuer.to_owned(),
        key_origin: Some(key_origin),
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(BackupError::SerializeManifest)?;

    // Step 3: build the inner tar in memory so we can optionally
    // encrypt it as one blob.
    let mut tar_buf = Vec::with_capacity(db_bytes.len() + key_bytes.len() + 4096);
    write_tar_entry(&mut tar_buf, ENTRY_MANIFEST, &manifest_bytes)?;
    write_tar_entry(&mut tar_buf, ENTRY_DB, &db_bytes)?;
    write_tar_entry(&mut tar_buf, ENTRY_KEY, &key_bytes)?;
    write_tar_terminator(&mut tar_buf)?;
    drop(db_bytes);

    // Step 4: write to dest, encrypted or plain. `staged` (the snapshot) is
    // dropped either way, which removes it.
    write_backup_file(dest, &tar_buf, opts.passphrase.as_deref())
}

/// `dest`'s directory is created first, named with the system's reason if it
/// cannot be (D5). The file is written, synced, and its directory synced
/// (D4) — a failure at any of those three steps removes the file this call
/// created, so a partial archive never survives to refuse the next attempt
/// (commit 3).
fn write_backup_file(dest: &Path, tar_buf: &[u8], passphrase: Option<&str>) -> Result<()> {
    ensure_parent_dir(dest)?;
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dest)
        .map_err(|source| BackupError::CreateBackupFile {
            path: dest.to_path_buf(),
            source,
        })?;

    let write_result = (|| -> Result<()> {
        if let Some(passphrase) = passphrase {
            let envelope = encrypt_envelope(passphrase, tar_buf)?;
            out.write_all(&envelope)?;
        } else {
            out.write_all(tar_buf)?;
        }
        sync_file_checked(&out, "backup.file", dest)
    })();
    drop(out);

    if let Err(e) = write_result {
        let _ = std::fs::remove_file(dest);
        return Err(e);
    }

    if let Err(e) = sync_dir_checked(dir_of(dest), "backup.dir") {
        let _ = std::fs::remove_file(dest);
        return Err(e);
    }

    Ok(())
}

/// Restore a backup tarball into `db_path` and `key_file`.
///
/// RFC 106: everything is checked, and every refusal about an existing
/// destination is raised, before anything is touched — an error from this
/// phase is wrapped in [`BackupError::NothingWasChanged`]. Only then is the
/// new database and key staged beside their targets (synced); the old
/// database's `-wal`/`-shm`/`-journal` removed; and the staged files renamed
/// into place (each followed by a directory sync). An error from that
/// second phase is wrapped in [`BackupError::PartiallyReplaced`] — from that
/// point on, running the same command again resumes and completes it.
pub fn run_restore(
    db_path: &Path,
    key_file: &Path,
    src: &Path,
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    let staged = stage_restore(db_path, key_file, src, opts)
        .map_err(|e| BackupError::NothingWasChanged(super::types::Unchanged(Box::new(e))))?;
    commit_restore(staged)
        .map_err(|e| BackupError::PartiallyReplaced(super::types::Interrupted(Box::new(e))))
}

/// What [`stage_restore`] leaves ready for [`commit_restore`]: the new
/// database and (if any) key already staged beside their targets, written
/// and synced (D2). Nothing at `db_path`, `key_file` or a `key_target` has
/// been touched — a staged file lives under a name nothing else reads.
struct StagedRestore {
    db_path: PathBuf,
    staged_db: Staged,
    key_target: Option<PathBuf>,
    staged_key: Option<Staged>,
    backup_key_origin: BackupKeyOrigin,
    key_fingerprint: String,
    sentinel_checked: bool,
}

/// Steps 1 and 2 of the replace-safely order (D2): every check (shared
/// with `verify`, D1), every refusal about a destination that already
/// exists, then staging. An error anywhere in this function means nothing
/// at the real destination paths has changed.
fn stage_restore(
    db_path: &Path,
    key_file: &Path,
    src: &Path,
    opts: &RestoreOptions,
) -> Result<StagedRestore> {
    if !src.exists() {
        return Err(BackupError::SourceMissing(src.to_path_buf()));
    }
    let bytes = read_source(src)?;
    let checked = check_archive(
        &bytes,
        opts.passphrase.as_deref(),
        KeyToJudge::Effective(opts.env_key.as_ref()),
    )?;
    let backup_key_origin = checked.manifest.key_origin_or_default();

    // RFC 150 R0's review, D3: the key file is only ever written for a
    // key-file-origin backup restored with no SUI_ID_MASTER_KEY set.
    if opts.key_to_file.is_some() && backup_key_origin == BackupKeyOrigin::KeyFile {
        return Err(BackupError::KeyToFileMeaningless);
    }
    // RFC 106 commit 2, trap (b): `--key-to-file` naming one of this
    // restore's own targets would have the key replace the database, or
    // have the restore silently overwrite the key with itself. Refused
    // even with `--force`.
    if let Some(path) = &opts.key_to_file
        && (same_file(path, db_path) || same_file(path, key_file))
    {
        return Err(BackupError::KeyToFileCollides(path.clone()));
    }

    let will_write_key_file =
        backup_key_origin == BackupKeyOrigin::KeyFile && opts.env_key.is_none();

    if !opts.force {
        if db_path.exists() {
            return Err(BackupError::DatabaseExists(db_path.to_path_buf()));
        }
        if will_write_key_file && key_file.exists() {
            return Err(BackupError::KeyFileExists(key_file.to_path_buf()));
        }
        if let Some(path) = &opts.key_to_file
            && path.exists()
        {
            return Err(BackupError::KeyToFileExists(path.clone()));
        }
        // RFC 106 commit 2: a `-wal`/`-shm`/`-journal` with no database
        // beside it is surprising state — it may belong to an unrelated or
        // stale database, and applying it to a freshly restored one is
        // exactly B3's danger. Refuse without `--force`; with `--force`,
        // step 3 below removes whichever of these exist regardless.
        refuse_orphan_wal_family(db_path)?;
    }

    ensure_parent_dir(db_path)?;
    ensure_parent_dir(key_file)?;
    if let Some(path) = &opts.key_to_file {
        ensure_parent_dir(path)?;
    }

    // RFC 150 R0: where (if anywhere) the key goes.
    let key_target: Option<PathBuf> =
        match (backup_key_origin, opts.env_key.is_some(), &opts.key_to_file) {
            // Environment-origin backup: never written unless asked by name.
            (BackupKeyOrigin::Environment, _, Some(path)) => Some(path.clone()),
            (BackupKeyOrigin::Environment, _, None) => None,
            // Key-file-origin backup: as always, except the file would
            // never be read with SUI_ID_MASTER_KEY set.
            (BackupKeyOrigin::KeyFile, true, None) => None,
            (BackupKeyOrigin::KeyFile, false, None) => Some(key_file.to_path_buf()),
            // --key-to-file against a key-file-origin backup is refused
            // above, before anything is written.
            (BackupKeyOrigin::KeyFile, _, Some(_)) => {
                unreachable!("KeyToFileMeaningless refuses this combination earlier")
            }
        };

    // Whatever the paths are called, the key must not land on the database.
    // Judged here, where every directory exists and can be resolved.
    if let Some(target) = &key_target
        && same_target(target, db_path)
    {
        return Err(BackupError::SameTarget {
            key: target.clone(),
            database: db_path.to_path_buf(),
        });
    }

    // Step 2 (D2): stage the database, and the key if any, beside their
    // targets — written and synced.
    let staged_db = stage_bytes(db_path, &checked.db_bytes, "restore.stage_db")?;
    let staged_key = match &key_target {
        Some(target) => Some(stage_bytes(
            target,
            &checked.key_bytes,
            "restore.stage_key",
        )?),
        None => None,
    };

    Ok(StagedRestore {
        db_path: db_path.to_path_buf(),
        staged_db,
        key_target,
        staged_key,
        backup_key_origin,
        key_fingerprint: checked.key_fingerprint,
        sentinel_checked: checked.sentinel_checked,
    })
}

/// Steps 3 and 4 of the replace-safely order (D3): remove the *old*
/// database's `-wal`/`-shm`/`-journal`, then rename the staged database
/// and (if any) key into place, syncing each directory. From here on, a
/// failure is no longer "nothing was changed" — [`run_restore`] wraps it
/// to say so, and that running the same command again resumes and
/// finishes it.
fn commit_restore(s: StagedRestore) -> Result<RestoreReport> {
    remove_wal_family(&s.db_path, "restore.wal_dir")?;

    // Between the two renames below, the new database briefly stands
    // beside the old key (or no key, with `--key-to-file`) — sui-id's own
    // start refuses that pairing by the sentinel (RFC 106 commit 2, trap
    // (d); held by
    // `restore_leaves_a_refusable_pair_if_interrupted_between_the_two_renames`
    // in the e2e suite).
    commit_staged(&s.staged_db.0, &s.db_path, "restore.db_dir")?;
    if let (Some(staged), Some(target)) = (&s.staged_key, &s.key_target) {
        commit_staged(&staged.0, target, "restore.key_dir")?;
    }

    Ok(RestoreReport {
        key_origin: s.backup_key_origin,
        key_fingerprint: s.key_fingerprint,
        wrote_key_file: s.staged_key.is_some(),
        sentinel_checked: s.sentinel_checked,
    })
}

/// Read a backup file and report what's inside, without writing
/// anything. Useful before a real restore — see `sui-id verify-backup`.
pub fn run_verify(src: &Path, passphrase: Option<&str>) -> Result<VerifyReport> {
    if !src.exists() {
        return Err(BackupError::SourceMissing(src.to_path_buf()));
    }
    let bytes = read_source(src)?;
    let encrypted = is_encrypted(&bytes);
    let checked = check_archive(&bytes, passphrase, KeyToJudge::Archive)?;
    let key_origin = checked.manifest.key_origin_or_default();
    Ok(VerifyReport {
        manifest: checked.manifest,
        encrypted,
        tar_bytes: checked.tar_bytes_len,
        db_bytes: checked.db_bytes.len(),
        key_present: !checked.key_bytes.is_empty(),
        key_origin,
        sentinel_checked: checked.sentinel_checked,
    })
}

// ---------- RFC 106: one shared set of checks (D1) -----------------

/// Which key [`check_archive`] judges against the restored database's own
/// sentinel, and how a mismatch should name it.
enum KeyToJudge<'a> {
    /// `verify`: the archive's own key — there is no other key to ask about.
    Archive,
    /// `restore`: the key that will be in effect afterward — the
    /// environment's, if set, otherwise the archive's own. A mismatch
    /// against the environment's key names the variable.
    Effective(Option<&'a MasterKey>),
}

/// What [`check_archive`] found, common to `verify` and `restore`.
struct Checked {
    manifest: Manifest,
    db_bytes: Vec<u8>,
    key_bytes: Vec<u8>,
    tar_bytes_len: usize,
    /// The fingerprint of the key [`check_archive`] judged (RFC 100's own
    /// form — never the key bytes).
    key_fingerprint: String,
    /// `true` once a sentinel in the archive's database was checked
    /// against the judged key; `false` for a backup made before RFC 100's
    /// sentinel existed, which could not be checked here. `verify` prints
    /// a tick for the key only when this is `true`.
    sentinel_checked: bool,
}

/// `verify` and `restore` call this one function (D1): format, schema, the
/// key's own form, the key against the sentinel, and a SQLite integrity
/// check — in that order, so the cheapest checks refuse first. Neither
/// caller has a check of its own about the archive; what only `restore` can
/// know (destinations, an environment key) is checked by its own caller,
/// after this returns.
///
/// Every staged read goes through one file: its directory is mode 0700
/// and the file mode 0600, both removed when the guard drops, so an early
/// return — any `?` below — still cleans up.
///
/// RFC 106 fix round 1, F5: every refusal this call (or anything it calls)
/// raises about the archive's own content, rather than about this
/// machine, is folded into [`BackupError::BackupDamaged`], so both
/// commands say the same thing about it, in the same words.
fn check_archive(
    bytes: &[u8],
    passphrase: Option<&str>,
    key_to_judge: KeyToJudge,
) -> Result<Checked> {
    check_archive_inner(bytes, passphrase, key_to_judge).map_err(wrap_if_damaged)
}

/// `true` for a refusal that means the archive's own content cannot be
/// trusted — never for one about this machine (a failed write of the
/// temporary copy, or a destination that already exists) and never for
/// one that already names its own next step (a format or schema version
/// newer than this build, or a passphrase problem).
fn is_damage(e: &BackupError) -> bool {
    matches!(
        e,
        BackupError::OpenStagedSnapshot(_)
            | BackupError::RunIntegrityCheck(_)
            | BackupError::IntegrityCheckFailed(_)
            | BackupError::ArchiveDatabaseEmpty
            | BackupError::SchemaVersionUnreadable(_)
            | BackupError::KeyEntryMalformed
            | BackupError::TarEmpty
            | BackupError::TarTruncatedEntry(_)
            | BackupError::TarInvalidOctal
            | BackupError::TarNameTooLong(_)
            | BackupError::TarNameNotUtf8(_)
            | BackupError::MissingDatabaseEntry
            | BackupError::MissingKeyEntry
            | BackupError::ParseManifest(_)
            | BackupError::EnvelopeTruncated
            | BackupError::EnvelopeNonceLength
    )
}

fn wrap_if_damaged(e: BackupError) -> BackupError {
    if is_damage(&e) {
        BackupError::BackupDamaged(error_chain_text(&e))
    } else {
        e
    }
}

/// `e`'s own message, followed by each cause in its `source()` chain —
/// the text an `anyhow` report (`{:#}`) would print, joined into one
/// line rather than split across "Caused by:" paragraphs, since
/// [`BackupError::BackupDamaged`] is the one line both commands print.
fn error_chain_text(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cause = c.source();
    }
    s
}

fn check_archive_inner(
    bytes: &[u8],
    passphrase: Option<&str>,
    key_to_judge: KeyToJudge,
) -> Result<Checked> {
    let (tar_bytes_len, manifest, db_bytes, key_bytes) = parse_backup(bytes, passphrase)?;
    check_manifest_compatibility(&manifest)?;

    let staged = StagedFile::new("archive-check.sqlite")?;
    write_staged(staged.path(), &db_bytes)?;

    {
        let conn = open_staged_readonly(staged.path())?;
        check_schema_version(&conn)?;
    }

    let backup_key = parse_key_bytes(&key_bytes)?;
    let (candidate, candidate_source): (&MasterKey, &'static str) = match key_to_judge {
        KeyToJudge::Archive => (&backup_key, "the backup's own key"),
        KeyToJudge::Effective(Some(env)) => (env, "the key in SUI_ID_MASTER_KEY"),
        KeyToJudge::Effective(None) => (&backup_key, "the backup's own key"),
    };
    let sentinel_checked = {
        let conn = open_staged_readonly(staged.path())?;
        check_key_against_sentinel(&conn, candidate, candidate_source)?
    };

    {
        let conn = open_staged_readonly(staged.path())?;
        run_integrity_check(&conn)?;
    }

    Ok(Checked {
        key_fingerprint: crate::crypto::fingerprint(candidate),
        manifest,
        db_bytes,
        key_bytes,
        tar_bytes_len,
        sentinel_checked,
    })
}

fn open_staged_readonly(path: &Path) -> Result<crate::sql::Connection> {
    crate::sql::Connection::open_with_flags(path, crate::sql::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(BackupError::OpenStagedSnapshot)
}

fn check_schema_version(conn: &crate::sql::Connection) -> Result<()> {
    let stored = match crate::migrations::read_stored_version(conn) {
        Ok(v) if v.number() == 0 => return Err(BackupError::ArchiveDatabaseEmpty),
        Ok(v) => v,
        Err(crate::migrations::SchemaError::Read(e)) => {
            return Err(BackupError::OpenStagedSnapshot(e));
        }
        Err(e) => return Err(BackupError::SchemaVersionUnreadable(e.to_string())),
    };
    match crate::migrations::check_supported(stored) {
        Ok(()) => Ok(()),
        Err(crate::migrations::SchemaError::TooNew { found, supported }) => {
            Err(BackupError::SchemaVersionTooNew {
                found,
                max: i64::from(supported),
            })
        }
        Err(e) => Err(BackupError::SchemaVersionUnreadable(e.to_string())),
    }
}

/// `Ok(true)` once compared; `Ok(false)` when the database has no sentinel
/// (a backup from before RFC 100). [`BackupError::KeyMismatch`] names
/// `candidate_source` so a mismatch against an environment key says so,
/// rather than reading as if the archive's own key were at fault.
fn check_key_against_sentinel(
    conn: &crate::sql::Connection,
    candidate: &MasterKey,
    candidate_source: &'static str,
) -> Result<bool> {
    match crate::master_key_check::read_sentinel(conn).map_err(BackupError::OpenStagedSnapshot)? {
        Some(row) => {
            if crate::master_key_check::sentinel_opens(candidate, &row.sealed) {
                Ok(true)
            } else {
                Err(BackupError::KeyMismatch {
                    candidate_source,
                    candidate_fingerprint: crate::crypto::fingerprint(candidate),
                    backup_fingerprint: row.key_fingerprint,
                })
            }
        }
        None => Ok(false),
    }
}

fn run_integrity_check(conn: &crate::sql::Connection) -> Result<()> {
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(BackupError::RunIntegrityCheck)?;
    if result == "ok" {
        Ok(())
    } else {
        Err(BackupError::IntegrityCheckFailed(result))
    }
}

/// The archive's own `sui-id.key` entry, parsed back into a key — the
/// same base64 text form [`run_backup`] wrote it in, whichever origin.
fn parse_key_bytes(key_bytes: &[u8]) -> Result<MasterKey> {
    let s = std::str::from_utf8(key_bytes).map_err(|_| BackupError::KeyEntryMalformed)?;
    MasterKey::from_base64(s.trim()).map_err(|_| BackupError::KeyEntryMalformed)
}

// ---------- RFC 142 stage 5: the automatic pre-migration backup ---

/// Free-space measurement for the pre-migration snapshot (§5). `needed` is
/// already doubled: one multiple of the database's own size (main file plus
/// `-wal`, if any) for the snapshot itself, one of headroom for the
/// migrations that follow it, since a table rebuild can briefly double a
/// table. `available` is `None` when it could not be measured on this
/// platform — never by itself a reason to refuse (§5: take the snapshot
/// anyway, and say it was not checked).
#[derive(Debug, Clone, Copy)]
pub struct FreeSpaceCheck {
    pub needed_bytes: u64,
    pub available_bytes: Option<u64>,
}

impl FreeSpaceCheck {
    /// Only a *measured* shortfall refuses. `available_bytes: None` is not
    /// short — it is unmeasurable, which `database::open` takes as "proceed,
    /// and say so."
    pub fn is_short(&self) -> bool {
        matches!(self.available_bytes, Some(avail) if avail < self.needed_bytes)
    }

    /// The size of the snapshot itself: half of [`Self::needed_bytes`],
    /// which is deliberately doubled for migration headroom. Operator lines
    /// name the two separately; a line that called `needed_bytes` the
    /// backup's size would state it at twice its real size.
    pub fn snapshot_bytes(&self) -> u64 {
        self.needed_bytes / 2
    }
}

/// Bytes to whole megabytes, **rounded down**. Operator-facing lines do not
/// use this: they go through `sui_id::database`'s own formatter, which says
/// "under 1 MB" rather than "0 MB" and rounds a requirement up.
pub fn to_mb(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

/// Measure free space for a pre-migration snapshot of the database at
/// `db_path`. Reads only file sizes and the filesystem's own `statvfs`;
/// opens nothing.
pub fn check_free_space(db_path: &Path) -> FreeSpaceCheck {
    let db_size = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_size = {
        let mut wal = db_path.as_os_str().to_owned();
        wal.push("-wal");
        std::fs::metadata(wal).map(|m| m.len()).unwrap_or(0)
    };
    let needed_bytes = (db_size + wal_size).saturating_mul(2);
    FreeSpaceCheck {
        needed_bytes,
        available_bytes: available_bytes_beside(db_path),
    }
}

#[cfg(unix)]
fn available_bytes_beside(db_path: &Path) -> Option<u64> {
    let dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stat = rustix::fs::statvfs(dir).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

#[cfg(not(unix))]
fn available_bytes_beside(_db_path: &Path) -> Option<u64> {
    // No safe, already-locked `statvfs` equivalent for non-Unix platforms;
    // `check_free_space` reports this as unmeasurable, which is not a
    // refusal (§5).
    None
}

/// The pre-migration snapshot's name: derived from the database's own file
/// name, in its own directory, so an operator with several can see which
/// one to restore without opening any (RFC 142 stage 5 §4).
pub fn pre_migration_snapshot_path(db_path: &Path, from: i64, to: i32) -> PathBuf {
    pre_migration_snapshot_path_at(db_path, from, to, chrono::Utc::now())
}

/// [`pre_migration_snapshot_path`] for a given instant, so the name's one
/// format can be computed for a time other than now. The name has
/// one-second resolution: a test that predicts it must cover every second
/// its call might land in, not only the second it read.
pub fn pre_migration_snapshot_path_at(
    db_path: &Path,
    from: i64,
    to: i32,
    at: chrono::DateTime<chrono::Utc>,
) -> PathBuf {
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("database");
    let stamp = at.format("%Y%m%dT%H%M%SZ");
    db_path.with_file_name(format!(
        "{file_name}.pre-upgrade-schema-{from}-to-{to}-{stamp}.sqlite"
    ))
}

/// Take the automatic pre-migration snapshot: a plain (unencrypted)
/// `VACUUM INTO` beside the database, not `run_backup`'s encrypted path, so
/// a restore needs only `sqlite3` (D4). Measured before building (§4):
/// `VACUUM INTO` works from a read-only source connection and includes
/// committed WAL frames, so the source is never opened for writing — this
/// reuses [`crate::migrations::open_preview_connection`], which already
/// avoids leaving `-shm`/`-wal` behind and already percent-encodes the
/// path. `VACUUM INTO` also accepts a pre-created empty file and keeps its
/// mode, so the destination is created `0600` *before* any bytes are
/// written to it — never world-readable, not even for an instant — and
/// `create_new` means an existing file of the same name is never
/// overwritten: this returns an error instead, and the caller removes
/// nothing (the existing file was never touched).
///
/// RFC 106 commit 3: this call needs no change for D4. `VACUUM INTO`
/// already syncs the file it writes (traced against SQLite's own source:
/// it is implemented as an ordinary `sqlite3_backup` into a database opened
/// without `PRAGMA synchronous=off`, so the destination's own commit is
/// durable before the statement returns) — there is no separate "sync"
/// step here to forget.
///
/// On a failure *after* creation (the `VACUUM INTO` itself), the partial
/// file this call created is removed before returning.
pub fn pre_migration_snapshot(db_path: &Path, from: i64, to: i32) -> Result<PathBuf> {
    let dest = pre_migration_snapshot_path(db_path, from, to);
    create_snapshot_file(&dest)?;

    // Every failure from here on removes the file this call just created —
    // not only a `VACUUM INTO` failure. The source connection can fail too
    // (RFC 142 stage 5 §3's documented race: the database can vanish or
    // become unreadable between the free-space check and this call), and a
    // partial file left behind either way is exactly what §3 point 4
    // forbids.
    match vacuum_into(db_path, &dest) {
        Ok(()) => Ok(dest),
        Err(e) => {
            let _ = std::fs::remove_file(&dest);
            Err(e)
        }
    }
}

fn vacuum_into(db_path: &Path, dest: &Path) -> Result<()> {
    let conn = crate::migrations::open_preview_connection(db_path)
        .map_err(BackupError::OpenSourceDatabase)?;
    let target = dest.to_str().ok_or(BackupError::SnapshotPathNotUtf8)?;
    let quoted = target.replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{quoted}'"))
        .map_err(BackupError::VacuumInto)
}

/// `create_new` so an existing file of the same name is refused, not
/// overwritten (§4). Unix gets mode `0600` at creation, atomically with
/// `O_CREAT | O_EXCL` — never a window where the file exists world-
/// readable. A non-Unix build still gets `create_new`'s collision safety;
/// it just cannot also set the mode here (no safe, already-locked API for
/// it), so the file is created with the platform's own default permissions.
#[cfg(unix)]
pub(crate) fn create_snapshot_file(dest: &Path) -> Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dest)
        .map(|_| ())
        .map_err(|source| BackupError::CreateBackupFile {
            path: dest.to_path_buf(),
            source,
        })
}

#[cfg(not(unix))]
pub(crate) fn create_snapshot_file(dest: &Path) -> Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dest)
        .map(|_| ())
        .map_err(|source| BackupError::CreateBackupFile {
            path: dest.to_path_buf(),
            source,
        })
}

// ---------- internals ---------------------------------------------

fn read_source(src: &Path) -> Result<Vec<u8>> {
    std::fs::read(src).map_err(|source| BackupError::ReadSource {
        path: src.to_path_buf(),
        source,
    })
}

fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == ENCRYPTED_MAGIC
}

/// Common reader for both plain and encrypted backups.
/// Returns: (tar_byte_len, manifest, db_bytes, key_bytes).
fn parse_backup(
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<(usize, Manifest, Vec<u8>, Vec<u8>)> {
    let tar_bytes: Vec<u8> = if is_encrypted(bytes) {
        let pass = passphrase.ok_or(BackupError::PassphraseRequired)?;
        decrypt_envelope(pass, bytes)?
    } else {
        if passphrase.is_some() {
            // Operator passed --decrypt but the file is plain. Almost
            // certainly a misuse — refuse rather than silently ignore.
            return Err(BackupError::PassphraseForPlainBackup);
        }
        bytes.to_vec()
    };
    let entries = read_tar(&tar_bytes)?;
    let manifest_bytes = entries
        .iter()
        .find(|(name, _)| name == ENTRY_MANIFEST)
        .map(|(_, b)| b.as_slice());
    let manifest = match manifest_bytes {
        Some(b) => serde_json::from_slice::<Manifest>(b).map_err(BackupError::ParseManifest)?,
        None => {
            // Backups created before v0.13.0 don't have a manifest.
            // Fabricate a permissive one so they still restore. The
            // schema_version is unknown; we mark it 0 so the
            // compatibility check stays out of the way.
            Manifest {
                format_version: 0,
                sui_id_version: "<pre-0.13>".into(),
                schema_version: 0,
                created_at: "".into(),
                hostname: "".into(),
                issuer: "".into(),
                key_origin: None,
            }
        }
    };
    let db_bytes = entries
        .iter()
        .find(|(name, _)| name == ENTRY_DB)
        .map(|(_, b)| b.clone())
        .ok_or(BackupError::MissingDatabaseEntry)?;
    let key_bytes = entries
        .iter()
        .find(|(name, _)| name == ENTRY_KEY)
        .map(|(_, b)| b.clone())
        .ok_or(BackupError::MissingKeyEntry)?;
    Ok((tar_bytes.len(), manifest, db_bytes, key_bytes))
}

fn check_manifest_compatibility(m: &Manifest) -> Result<()> {
    // Future format versions: refuse — we wouldn't know how to read
    // the inner data even if everything else looked fine.
    if m.format_version > FORMAT_VERSION {
        return Err(BackupError::FormatVersionTooNew {
            found: m.format_version,
            supported: FORMAT_VERSION,
        });
    }
    // Future schema versions: refuse — migrations only go forward, so
    // a backup from a newer build cannot be opened by this one.
    let our_max_schema = crate::migrations::MAX_SCHEMA_VERSION as i64;
    if m.schema_version > our_max_schema {
        return Err(BackupError::SchemaVersionTooNew {
            found: m.schema_version,
            max: our_max_schema,
        });
    }
    Ok(())
}

fn encrypt_envelope(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    // A broken OS CSPRNG means we cannot mint a salt/nonce safe to use for
    // encryption; continuing with non-random output would be a real
    // vulnerability, so this must panic rather than degrade.
    let mut salt = [0u8; 16];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut salt).expect("system RNG unavailable");
    let mut nonce = [0u8; 24];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut nonce).expect("system RNG unavailable");
    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let xnonce = <&XNonce>::from(&nonce);
    let ciphertext = cipher
        .encrypt(xnonce, plaintext)
        .map_err(|_| BackupError::Encrypt)?;

    let mut out = Vec::with_capacity(8 + 4 + 16 + 24 + ciphertext.len());
    out.extend_from_slice(ENCRYPTED_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// D6: the magic-mismatch check is removed. The only caller
/// ([`parse_backup`]) reaches this function exclusively through
/// `is_encrypted`, which has already compared these same eight bytes —
/// a mismatch here could never be reached.
fn decrypt_envelope(passphrase: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    const HEADER_LEN: usize = 8 + 4 + 16 + 24;
    if bytes.len() < HEADER_LEN + 16 {
        return Err(BackupError::EnvelopeTruncated);
    }
    let (_magic, rest) = bytes.split_at(8);
    let (version_bytes, rest) = rest.split_at(4);
    // split_at(4) guarantees version_bytes.len() == 4, so this cannot fail.
    #[allow(clippy::unwrap_used)]
    let version = u32::from_be_bytes(version_bytes.try_into().unwrap());
    if version != FORMAT_VERSION {
        return Err(BackupError::EnvelopeVersionUnsupported {
            found: version,
            supported: FORMAT_VERSION,
        });
    }
    let (salt, rest) = rest.split_at(16);
    let (nonce, ciphertext) = rest.split_at(24);
    let key = derive_key(passphrase, salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let xnonce = <&XNonce>::try_from(nonce).map_err(|_| BackupError::EnvelopeNonceLength)?;
    let plaintext = cipher
        .decrypt(xnonce, ciphertext)
        .map_err(|_| BackupError::Decrypt)?;
    Ok(plaintext)
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|e| BackupError::Argon2Params(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| BackupError::Argon2Derive(e.to_string()))?;
    Ok(out)
}

fn hostname_or_unknown() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            // Fallback: read /etc/hostname. Best-effort — used for the
            // operator's eye, never for a security decision.
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<unknown>".into())
}

/// D5: `path`'s parent is created, named with the system's reason if it
/// cannot be. Replaces three identical `create_dir_all(...).ok()` calls
/// that silently discarded the one case any of them existed to catch (B5:
/// *"creating temp file … Not a directory"*, naming the wrong path for the
/// wrong reason).
fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| BackupError::CreateDirectory {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// The directory `path` is in: `.` for a bare file name.
fn dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// The name [`stage_bytes`] stages `target` under, beside it. Appends to
/// the whole file name, rather than replacing the extension
/// (`Path::with_extension`) — `sui-id.sqlite` and `sui-id.key` both end in
/// `.restoring` under the old scheme, so staging both before either is
/// renamed would have the key replace the database (RFC 106 commit 2,
/// trap, found at `k20`).
fn staging_path(target: &Path) -> Result<PathBuf> {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(BackupError::SnapshotPathNotUtf8)?;
    Ok(target.with_file_name(format!("{name}.restoring")))
}

/// Stage `bytes` beside `target` (never at `target` itself), mode `0600`,
/// written and synced (D2, D4). A stale staged file from an interrupted
/// restore is cleared first — `create_new` would otherwise refuse it.
fn stage_bytes(target: &Path, bytes: &[u8], sync_point: &str) -> Result<Staged> {
    let staged = staging_path(target)?;
    if staged.exists() {
        std::fs::remove_file(&staged).ok();
    }
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&staged)
        .map_err(|source| BackupError::CreateTempFile {
            path: staged.clone(),
            source,
        })?;
    // From here the file is this call's own: a failure removes it.
    let guard = Staged(staged.clone());
    f.write_all(bytes)
        .map_err(|source| BackupError::WriteTempFile {
            path: staged.clone(),
            source,
        })?;
    sync_file_checked(&f, sync_point, &staged)?;
    Ok(guard)
}

/// A file staged beside its target. Dropped before it is renamed, it is
/// removed: a restore that changed nothing leaves nothing. After the
/// rename there is nothing under this name.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Rename `staged` into `target`, then sync `target`'s directory (D2, D3,
/// D4) — the second half of staging a file into place.
fn commit_staged(staged: &Path, target: &Path, sync_point: &str) -> Result<()> {
    std::fs::rename(staged, target).map_err(|source| BackupError::RenameTempFile {
        path: target.to_path_buf(),
        source,
    })?;
    sync_dir_checked(dir_of(target), sync_point)
}

/// `db_path`'s `-wal`, `-shm` and `-journal`, each path, whether or not it
/// currently exists.
fn wal_family_paths(db_path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut s = db_path.as_os_str().to_owned();
        s.push(suffix);
        PathBuf::from(s)
    })
}

/// RFC 106 commit 2: without `--force`, one of `db_path`'s WAL-family files
/// with no database at `db_path` is refused — it may belong to an
/// unrelated or stale database, and letting a freshly restored database
/// meet it is exactly B3's danger.
fn refuse_orphan_wal_family(db_path: &Path) -> Result<()> {
    if db_path.exists() {
        return Ok(());
    }
    for artifact in wal_family_paths(db_path) {
        if artifact.exists() {
            return Err(BackupError::OrphanWalArtifact {
                artifact,
                database: db_path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// D3: remove the *old* database's `-wal`/`-shm`/`-journal` (each missing
/// one is not an error — most restores have none), then sync the
/// directory they lived in.
fn remove_wal_family(db_path: &Path, sync_point: &str) -> Result<()> {
    for artifact in wal_family_paths(db_path) {
        match std::fs::remove_file(&artifact) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(BackupError::RemoveWalArtifact {
                    path: artifact,
                    source,
                });
            }
        }
    }
    sync_dir_checked(dir_of(db_path), sync_point)
}

/// `true` when `a` and `b` name one directory entry, however each is
/// spelled. Neither file need exist; both directories must.
fn same_target(a: &Path, b: &Path) -> bool {
    a.file_name() == b.file_name()
        && match (dir_of(a).canonicalize(), dir_of(b).canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
}

/// `true` when `a` and `b` are the same path textually, or — if both exist
/// — the same file by device and inode. Deliberately does not resolve a
/// path that does not exist yet (the normal case for a restore's own
/// targets): a misconfigured `--key-to-file` pointing at a database that
/// has not been created yet is still caught by the textual comparison.
fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

fn sync_file_checked(f: &std::fs::File, point: &str, path: &Path) -> Result<()> {
    #[cfg(not(feature = "test-support"))]
    let _ = point;
    #[cfg(feature = "test-support")]
    if failpoint::fire(point) {
        return Err(BackupError::SyncFile {
            path: path.to_path_buf(),
            source: std::io::Error::other(format!("sui-id test failpoint at {point}")),
        });
    }
    f.sync_all().map_err(|source| BackupError::SyncFile {
        path: path.to_path_buf(),
        source,
    })
}

fn sync_dir_checked(dir: &Path, point: &str) -> Result<()> {
    #[cfg(not(feature = "test-support"))]
    let _ = point;
    #[cfg(feature = "test-support")]
    if failpoint::fire(point) {
        return Err(BackupError::SyncDirectory {
            path: dir.to_path_buf(),
            source: std::io::Error::other(format!("sui-id test failpoint at {point}")),
        });
    }
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|source| BackupError::SyncDirectory {
            path: dir.to_path_buf(),
            source,
        })
}

/// RFC 106 R4: the store crate cannot depend on `sui-id`'s own
/// `key_adapter::failpoint` (the pattern this follows), since `sui-id`
/// depends on this crate, not the reverse. A small point-named injection
/// local to this module, same idea: never compiled into a release build,
/// since `test-support` is dev-only (no production build of any crate
/// enables it, same as `sui-id-store`'s own feature doc says).
#[cfg(feature = "test-support")]
mod failpoint {
    pub const ENV_VAR: &str = "SUI_ID_BACKUP_FAILPOINT";

    /// `true` only when `point` is exactly what the environment names —
    /// read fresh every call, so a test can change points between calls
    /// within one process (`cargo test` runs each test in its own thread,
    /// but a child process started by a test is a fresh read anyway).
    pub fn fire(point: &str) -> bool {
        std::env::var(ENV_VAR).map(|v| v == point).unwrap_or(false)
    }
}

/// A place to stage archive bytes for a read-only check, or a database
/// snapshot for `backup create` — never beside the real files, since
/// SQLite can create a log next to what it opens. The directory is mode
/// `0700` (created, not `create_dir_all` — an existing directory of this
/// exact name is a real error, never silently reused or `chmod`'d);
/// callers that write into it set mode `0600` on the file themselves.
/// Dropping this value removes the file (if it was ever created) and the
/// directory, so every early return — any `?` after [`StagedFile::new`]
/// — still cleans up.
pub(crate) struct StagedFile {
    pub(crate) dir: PathBuf,
    path: PathBuf,
}

impl StagedFile {
    /// `name` is the file this call site intends to write at
    /// [`StagedFile::path`]; the directory alone is created here.
    pub(crate) fn new(name: &str) -> Result<Self> {
        let dir = tempfile_dir()?;
        let path = dir.join(name);
        Ok(Self { dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        // Fix round 1, H2: opening the staged copy can leave its own
        // `-wal`/`-shm` beside it (measured: `verify` on a WAL-mode
        // database). `remove_dir` would refuse a directory that is not
        // empty and leave all of it behind; remove it with whatever is
        // in it.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Write `bytes` to `path` (inside a [`StagedFile`]'s directory) at mode
/// `0600`. `path` is always a fresh name under a just-created directory, so
/// `create_new` is also a correctness check, not only a safety margin.
pub(crate) fn write_staged(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(BackupError::StageSnapshot)?;
    f.write_all(bytes).map_err(BackupError::StageSnapshot)
}

/// A fresh, private staging directory: process id + nanosecond timestamp +
/// a tiny bit of randomness, so concurrent callers (cron + manual run, or
/// parallel test threads) never share one. Mode `0700` at creation
/// (`DirBuilder::mode` + `create`, not `create_dir_all`): an existing
/// directory of this exact name is a real error, surfaced as one, never
/// quietly reused at whatever mode it already had.
pub(crate) fn tempfile_dir() -> Result<PathBuf> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let base = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut rand_byte = [0u8; 4];
    // A broken OS CSPRNG here is a symptom of a broken system; this suffix
    // only needs to avoid collisions, but there is nothing safe to fall
    // back to, so this must panic rather than silently degrade.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut rand_byte).expect("system RNG unavailable");
    let suffix = u32::from_le_bytes(rand_byte);
    let unique = format!(
        "sui-id-backup-{}-{}-{:08x}",
        std::process::id(),
        nanos,
        suffix
    );
    // Ensure the base (ordinarily already there -- the system temp
    // directory) exists, the same as `create_dir_all` always did. Only the
    // unique directory below gets the non-recursive, collision-as-error
    // treatment and the 0700 mode.
    std::fs::create_dir_all(&base).map_err(BackupError::CreateTempDir)?;
    let dir = base.join(unique);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(BackupError::CreateTempDir)?;
    Ok(dir)
}
