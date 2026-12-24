//! RFC 106 stage 2: `verify` and `restore` share one set of checks (D1),
//! and nothing real is replaced until everything is staged and synced
//! (D2-D4-for-restore). RFC 106 §4's R1-R3 are this file's closure rows
//! so far.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use sui_id::backup::{self, BackupOptions, RestoreOptions};
use sui_id::config::{Config, LogConfig, ServerConfig, StorageConfig, TokensConfig};
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;

const PASS: &str = "correct horse battery staple";
const BIN: &str = env!("CARGO_BIN_EXE_sui-id");

fn cfg(db_path: PathBuf, key_file: PathBuf) -> Config {
    Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "https://idp.test".into(),
            cookie_secure: false,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: StorageConfig { db_path, key_file },
        tokens: TokensConfig::default(),
        user_sources: Vec::new(),
        federation_providers: Vec::new(),
        log: LogConfig {
            format: "fmt".into(),
            filter: "off".into(),
            access_log: false,
            file: None,
        },
        security: sui_id::config::SecurityConfig::default(),
    }
}

/// A migrated, real on-disk database and its key file under `dir`, with a
/// master-key sentinel (RFC 100) recorded — unlike `backup_checks.rs`'s own
/// `source()`, which this mirrors, every test here that cares about the
/// sentinel can rely on one existing.
fn source(dir: &Path) -> Config {
    let db_path = dir.join("src.sqlite");
    let key_file = dir.join("src.key");
    let key = MasterKey::generate();
    std::fs::write(&key_file, key.to_base64()).expect("key");
    let key2 = MasterKey::from_base64(&key.to_base64()).unwrap();
    let db = Database::open(&db_path, key).expect("open db");
    // `Database::open` alone never writes the sentinel -- only `sui-id`'s
    // own keyring resolution does, on real startup. Tests here that need
    // one (R1's key-against-sentinel check) write it directly.
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(sui_id_store::master_key_check::ensure_sentinel_written(
            &db, &key2,
        ))
        .expect("write sentinel");
    drop(db);
    cfg(db_path, key_file)
}

fn empty_target(dir: &Path) -> Config {
    cfg(dir.join("dst.sqlite"), dir.join("dst.key"))
}

fn err_text<T: std::fmt::Debug>(r: anyhow::Result<T>) -> String {
    format!("{:#}", r.expect_err("expected a refusal"))
}

fn plain_backup(dir: &Path) -> (Config, PathBuf) {
    let src = source(dir);
    let out = dir.join("plain.tar");
    backup::run_backup(&src, &out, &BackupOptions::default()).expect("backup");
    (src, out)
}

fn plain_backup_with_bulk_data(dir: &Path) -> (Config, PathBuf) {
    let src = source_with_bulk_data(dir);
    let out = dir.join("plain.tar");
    backup::run_backup(&src, &out, &BackupOptions::default()).expect("backup");
    (src, out)
}

/// A backup whose key came from `SUI_ID_MASTER_KEY`, not a key file (RFC
/// 150 R0) -- the only kind for which `--key-to-file` on restore means
/// anything, since this kind of backup holds its key only in the
/// (encrypted) archive, with no key file for restore to recreate on its
/// own.
fn env_key_backup(dir: &Path) -> (Config, PathBuf) {
    let src = source(dir);
    let key = MasterKey::from_base64(
        std::fs::read_to_string(&src.storage.key_file)
            .unwrap()
            .trim(),
    )
    .unwrap();
    let out = dir.join("env.tar");
    let opts = BackupOptions {
        passphrase: Some(PASS.into()),
        env_key: Some(key),
    };
    backup::run_backup(&src, &out, &opts).expect("backup");
    (src, out)
}

fn no_force() -> RestoreOptions {
    RestoreOptions {
        force: false,
        passphrase: None,
        env_key: None,
        key_to_file: None,
    }
}

fn forced() -> RestoreOptions {
    RestoreOptions {
        force: true,
        ..no_force()
    }
}

fn wal_path(db_path: &Path) -> PathBuf {
    let mut s = db_path.as_os_str().to_owned();
    s.push("-wal");
    PathBuf::from(s)
}

// ============================================================ R1 ====
//
// "For each check in D1, an archive that fails only that check is refused
// by both commands, with the same message."

#[test]
fn r1_format_version_too_new_refused_by_both_with_the_same_message() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    // Hand-bump the manifest's format_version past what this build knows,
    // leaving the schema version, key and database entries exactly as a
    // real backup wrote them -- this fails *only* the format check.
    bump_manifest_format_version(&a, 99999);

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        restore_err.contains("format_version 99999 is newer"),
        "{restore_err}"
    );
    assert!(
        verify_err.contains("format_version 99999 is newer"),
        "{verify_err}"
    );
}

#[test]
fn r1_manifest_schema_version_too_new_refused_by_both_with_the_same_message() {
    // This exercises `check_manifest_compatibility`'s schema_version
    // branch (the manifest's own claim, checked before the archive is
    // even opened) -- the same function `r1_format_version_too_new`
    // above exercises. The *database's own* recorded version, read
    // after staging (`check_schema_version`), is the "schema" row of
    // D1's own five checks; it is held by `sui-id-store`'s own unit
    // tests instead (`restore_reads_the_databases_own_version_when_the_manifest_lies`
    // and its neighbours in `backup/tests.rs`), which already assert
    // both commands refuse with the same `BackupError` variant.
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    bump_manifest_schema_version(&a, 999_999);

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        restore_err.contains("schema_version 999999 is newer"),
        "{restore_err}"
    );
    assert!(
        verify_err.contains("schema_version 999999 is newer"),
        "{verify_err}"
    );
}

#[test]
fn r1_key_form_malformed_refused_by_both_with_the_same_message() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    replace_key_entry(&a, b"not a valid base64 master key");

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        restore_err.contains("not a valid master key"),
        "{restore_err}"
    );
    assert!(
        verify_err.contains("not a valid master key"),
        "{verify_err}"
    );
}

#[test]
fn r1_key_against_sentinel_mismatch_refused_by_both_with_the_same_fingerprints() {
    let t = tempfile::tempdir().unwrap();
    let (src, a) = plain_backup(t.path());
    // Swap in an unrelated, well-formed key: the archive's own key no
    // longer opens its own database's sentinel.
    let other = MasterKey::generate();
    replace_key_entry(&a, other.to_base64().as_bytes());
    let src_fp = sui_id_store::crypto::fingerprint(
        &MasterKey::from_base64(
            std::fs::read_to_string(&src.storage.key_file)
                .unwrap()
                .trim(),
        )
        .unwrap(),
    );

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    for (name, e) in [("restore", &restore_err), ("verify", &verify_err)] {
        assert!(
            e.contains("does not open this backup's own sentinel"),
            "{name}: {e}"
        );
        assert!(
            e.contains(&src_fp),
            "{name} names the backup's own fingerprint: {e}"
        );
    }
}

#[test]
fn r1_integrity_check_failure_refused_by_both_with_the_same_message() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup_with_bulk_data(t.path());
    corrupt_a_late_page_leaving_the_schema_readable(&a);

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        restore_err.contains("integrity_check failed"),
        "{restore_err}"
    );
    assert!(
        verify_err.contains("integrity_check failed"),
        "{verify_err}"
    );
    // `verify`'s own cleanup (its staged copy is held by a `Drop` guard,
    // same as restore's) is held in-process by
    // `staged_file_drop_removes_both_the_file_and_the_directory` in
    // `ops.rs` itself -- not reasserted here as a leftover-directory
    // scan, since this test runs with other tests in the same process
    // and pid, where such a scan would be a race, not a check.
}

// ---- archive-mutation helpers (read a real backup, rewrite one entry) --

fn read_tar_entries(path: &Path) -> Vec<(String, Vec<u8>)> {
    let bytes = std::fs::read(path).unwrap();
    parse_plain_tar(&bytes)
}

/// A tiny reader for the plain ustar format `sui-id-store::backup::tar`
/// writes -- duplicated here (rather than made `pub`) because these tests
/// mutate one entry of a *real* backup and re-serialize it, which needs a
/// writer too, and the production module has no reason to expose either
/// outside itself.
fn parse_plain_tar(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut idx = 0;
    const BLOCK: usize = 512;
    while idx + BLOCK <= bytes.len() {
        let header = &bytes[idx..idx + BLOCK];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end]).unwrap().to_owned();
        let mut size = 0u64;
        for &b in &header[124..136] {
            if b == 0 || b == b' ' {
                break;
            }
            size = size * 8 + (b - b'0') as u64;
        }
        idx += BLOCK;
        let body = bytes[idx..idx + size as usize].to_vec();
        out.push((name, body));
        idx += (size as usize).div_ceil(BLOCK) * BLOCK;
    }
    out
}

fn write_plain_tar(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut h[100..108], 0o600);
        write_octal(&mut h[124..136], body.len() as u64);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        for b in &mut h[148..156] {
            *b = b' ';
        }
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..148 + s.len()].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(body);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn write_octal(buf: &mut [u8], mut v: u64) {
    let n = buf.len();
    for i in (0..n - 1).rev() {
        buf[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    buf[n - 1] = 0;
}

fn rewrite_entry(path: &Path, name: &str, new_body: Vec<u8>) {
    let mut entries = read_tar_entries(path);
    for (n, b) in &mut entries {
        if n == name {
            *b = new_body.clone();
        }
    }
    std::fs::write(path, write_plain_tar(&entries)).unwrap();
}

fn bump_manifest_format_version(path: &Path, new_version: u32) {
    let entries = read_tar_entries(path);
    let m = entries.iter().find(|(n, _)| n == "MANIFEST.json").unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&m.1).unwrap();
    v["format_version"] = serde_json::json!(new_version);
    rewrite_entry(path, "MANIFEST.json", serde_json::to_vec(&v).unwrap());
}

fn bump_manifest_schema_version(path: &Path, new_version: i64) {
    let entries = read_tar_entries(path);
    let m = entries.iter().find(|(n, _)| n == "MANIFEST.json").unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&m.1).unwrap();
    v["schema_version"] = serde_json::json!(new_version);
    rewrite_entry(path, "MANIFEST.json", serde_json::to_vec(&v).unwrap());
}

fn replace_key_entry(path: &Path, new_key_bytes: &[u8]) {
    rewrite_entry(path, "sui-id.key", new_key_bytes.to_vec());
}

/// A real, migrated database with a scratch table big enough to span
/// several pages -- `corrupt_a_late_page_leaving_the_schema_readable`
/// targets a page in that bulk data, leaving `sqlite_master` and the
/// stored schema version (early pages) intact, so the corruption is
/// caught only by `PRAGMA integrity_check`, not by the earlier, cheaper
/// checks that `check_archive` runs first.
fn source_with_bulk_data(dir: &Path) -> Config {
    let cfg = source(dir);
    let key = MasterKey::from_base64(
        std::fs::read_to_string(&cfg.storage.key_file)
            .unwrap()
            .trim(),
    )
    .unwrap();
    let db = Database::open(&cfg.storage.db_path, key).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(db.with_conn(|conn| {
        conn.execute_batch("CREATE TABLE scratch_bulk(v BLOB);")
            .map_err(sui_id_store::StoreError::from)?;
        let blob = vec![0x11u8; 200_000];
        conn.execute("INSERT INTO scratch_bulk VALUES (?1)", [blob])
            .map_err(sui_id_store::StoreError::from)
    }))
    .expect("seed bulk data");
    drop(db);
    cfg
}

fn corrupt_a_late_page_leaving_the_schema_readable(path: &Path) {
    let entries = read_tar_entries(path);
    let db = entries.iter().find(|(n, _)| n == "sui-id.sqlite").unwrap();
    let mut bytes = db.1.clone();
    let len = bytes.len();
    assert!(
        len > 100_000,
        "the bulk data must have produced a large file: {len}"
    );
    for b in bytes.iter_mut().skip(len - 4096).take(2048) {
        *b = 0xCD;
    }
    rewrite_entry(path, "sui-id.sqlite", bytes);
}

// ============================================================ R2 ====
//
// "A refused restore leaves every existing file byte for byte as it was."
// One case per refusal (not one case for all).

fn snapshot_dir(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            out.insert(
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            );
        }
    }
    out
}

#[test]
fn r2_refusing_an_existing_database_leaves_every_file_untouched() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    let dst_dir = t.path().join("dst");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let dst = empty_target(&dst_dir);
    std::fs::write(&dst.storage.db_path, b"existing database bytes").unwrap();
    std::fs::write(&dst.storage.key_file, b"existing key bytes").unwrap();
    std::fs::write(wal_path(&dst.storage.db_path), b"existing wal bytes").unwrap();
    let before = snapshot_dir(&dst_dir);

    let e = err_text(backup::run_restore(&dst, &a, &no_force()));
    assert!(e.contains("refusing to overwrite existing database"), "{e}");
    assert_eq!(
        before,
        snapshot_dir(&dst_dir),
        "every existing file byte for byte unchanged"
    );
}

#[test]
fn r2_refusing_an_orphan_wal_leaves_every_file_untouched() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    let dst_dir = t.path().join("dst");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let dst = empty_target(&dst_dir);
    // No database, but a stray -wal: refused without --force (RFC 106
    // commit 2), since it may belong to an unrelated or stale database.
    std::fs::write(wal_path(&dst.storage.db_path), b"an orphan wal").unwrap();
    let before = snapshot_dir(&dst_dir);

    let e = err_text(backup::run_restore(&dst, &a, &no_force()));
    assert!(e.contains("exists, but"), "{e}");
    assert!(!dst.storage.db_path.exists());
    assert_eq!(before, snapshot_dir(&dst_dir));

    // `--force` proceeds: the old family is removed and the restore
    // completes normally.
    backup::run_restore(&dst, &a, &forced()).expect("forced restore over the orphan wal");
    assert!(dst.storage.db_path.exists());
    assert!(!wal_path(&dst.storage.db_path).exists());
}

#[test]
fn r2_refusing_a_key_to_file_collision_leaves_every_file_untouched() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = env_key_backup(t.path());
    let dst_dir = t.path().join("dst");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let dst = empty_target(&dst_dir);
    let before = snapshot_dir(&dst_dir);

    // --key-to-file names this restore's own database: refused even with
    // --force (RFC 106 commit 2, trap b).
    let opts = RestoreOptions {
        force: true,
        passphrase: Some(PASS.into()),
        key_to_file: Some(dst.storage.db_path.clone()),
        ..no_force()
    };
    let e = err_text(backup::run_restore(&dst, &a, &opts));
    assert!(
        e.contains("is this restore's own database or key file"),
        "{e}"
    );
    assert_eq!(before, snapshot_dir(&dst_dir));
}

// ============================================================ R3 ====
//
// Restoring after a crash is safe: a stale, non-empty `-wal` beside the
// destination must not be replayed onto the restored database. The test
// first shows the log was not empty (as `restore-over-a-crash.py` does
// with a real `kill -9`); this reproduces the same end state --  an open
// connection that never ran its own shutdown logic -- without needing a
// subprocess.

#[test]
fn r3_restore_after_a_crash_does_not_replay_the_stale_wal() {
    let t = tempfile::tempdir().unwrap();
    let live_db = t.path().join("live.sqlite");
    let live_key_file = t.path().join("live.key");
    let key = MasterKey::generate();
    std::fs::write(&live_key_file, key.to_base64()).unwrap();

    let db = Database::open(&live_db, key).expect("real, migrated schema");
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(db.with_conn(|conn| {
        conn.execute_batch(
            "CREATE TABLE snapshot_marker(v TEXT); \
             INSERT INTO snapshot_marker VALUES ('before-crash');",
        )
        .map_err(sui_id_store::StoreError::from)
    }))
    .expect("seed before-crash row");

    // Take the backup now, while the row is just "before-crash".
    let out = t.path().join("earlier.tar");
    let live_cfg = cfg(live_db.clone(), live_key_file.clone());
    backup::run_backup(&live_cfg, &out, &BackupOptions::default()).expect("backup");

    // More writes, never checkpointed and the connection never cleanly
    // closed -- `db` stays open exactly as a killed process's connection
    // would.
    rt.block_on(db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO snapshot_marker VALUES ('after-crash-not-in-any-backup')",
            [],
        )
        .map_err(sui_id_store::StoreError::from)
    }))
    .expect("seed after-crash row, left in the wal only");
    let wal_len = std::fs::metadata(wal_path(&live_db))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        wal_len > 0,
        "the log must be non-empty before restore, as the crash script shows"
    );

    let report = backup::run_restore(&live_cfg, &out, &forced()).expect("restore over a crash");
    assert_eq!(report.key_origin, sui_id::backup::BackupKeyOrigin::KeyFile);

    let fresh = rusqlite::Connection::open(&live_db).unwrap();
    let integrity: String = fresh
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let rows: Vec<String> = fresh
        .prepare("SELECT v FROM snapshot_marker ORDER BY v")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        vec!["before-crash".to_string()],
        "only the backup's own rows"
    );
    drop(db);
}

// ===================================================== commit-2 traps ===

fn sample_config(dir: &Path, db: &Path, key: &Path) -> PathBuf {
    let sample = Command::new(BIN)
        .arg("--print-sample-config")
        .output()
        .expect("sample config");
    let mut text = String::from_utf8(sample.stdout).expect("utf8");
    text = text
        .replace("./sui-id.sqlite", &db.display().to_string())
        .replace("./sui-id.key", &key.display().to_string())
        .replace("127.0.0.1:8801", "127.0.0.1:0");
    let path = dir.join("cfg.toml");
    std::fs::write(&path, text).expect("write config");
    path
}

fn unlock_nobody(cfg_path: &Path) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(["admin", "unlock-user", "--username", "nobody", "--config"])
        .arg(cfg_path);
    cmd.output().expect("spawn sui-id admin unlock-user")
}

#[test]
fn trap_d_restore_leaves_a_refusable_pair_if_interrupted_between_the_two_renames() {
    // Simulate the moment between renaming the database into place and
    // renaming the key into place: the server's own startup must refuse
    // a database whose sentinel the *old* key can no longer open, the
    // same way it would refuse any other wrong-key pair.
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("t.sqlite");
    let key = t.path().join("t.key");
    let cfg_path = sample_config(t.path(), &db, &key);

    // Real startup: creates the database, the key file and its sentinel.
    let out = unlock_nobody(&cfg_path);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(db.exists());

    // The database is already the "new" one; swap the key file for an
    // unrelated key, the way it would briefly sit if the database's own
    // rename had completed but the key's had not yet.
    let other_key = MasterKey::generate();
    std::fs::write(&key, other_key.to_base64()).unwrap();

    let out2 = unlock_nobody(&cfg_path);
    assert!(!out2.status.success());
    let stderr = String::from_utf8_lossy(&out2.stderr);
    assert!(stderr.contains("does not open this database"), "{stderr}");
}

#[test]
fn trap_c_a_restore_interrupted_after_replacing_the_database_resumes_on_rerun() {
    let t = tempfile::tempdir().unwrap();
    let (src, a) = plain_backup(t.path());
    let dst_dir = t.path().join("dst");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let dst = empty_target(&dst_dir);
    // Simulate "the database rename already happened, the key rename did
    // not" by hand: put the archive's own database in place, but leave
    // an unrelated key beside it.
    let db_bytes = read_tar_entries(&a)
        .into_iter()
        .find(|(n, _)| n == "sui-id.sqlite")
        .unwrap()
        .1;
    std::fs::write(&dst.storage.db_path, db_bytes).unwrap();
    let old_key = MasterKey::generate();
    std::fs::write(&dst.storage.key_file, old_key.to_base64()).unwrap();

    // Rerunning the same restore (with --force, since a database now
    // exists) completes it: the key ends up as the backup's too.
    let report = backup::run_restore(&dst, &a, &forced()).expect("resumes and completes");
    assert_eq!(
        std::fs::read_to_string(&dst.storage.key_file).unwrap(),
        std::fs::read_to_string(src.storage.key_file).unwrap()
    );
    assert!(report.wrote_key_file);
}

// =========================================== ordering (D3) ===========

const FAILPOINT_VAR: &str = "SUI_ID_BACKUP_FAILPOINT";

fn bootstrap_and_backup(t: &Path) -> (PathBuf, PathBuf) {
    let db = t.join("t.sqlite");
    let key = t.join("t.key");
    let cfg_path = sample_config(t, &db, &key);
    unlock_nobody(&cfg_path);
    let archive = t.join("out.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (cfg_path, archive)
}

#[test]
fn trap_wal_must_be_removed_before_the_database_is_committed() {
    // D3: the old `-wal`/`-shm`/`-journal` must be gone *before* the new
    // database is renamed into place -- never left to coexist with it,
    // even for the instant between two steps. Interrupting right after
    // the database's own commit (its directory sync) exposes a swap of
    // steps 3 and 4: if the wal were removed *after* instead of before,
    // it would still be sitting there when this failpoint fires.
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfg = sample_config(t.path(), &dst_db, &dst_key);
    std::fs::write(&dst_db, b"old db").unwrap();
    std::fs::write(&dst_key, "stale").unwrap();
    std::fs::write(wal_path(&dst_db), b"stale wal content").unwrap();

    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--force",
            "--config",
        ])
        .arg(&dst_cfg)
        .env(FAILPOINT_VAR, "restore.db_dir")
        .output()
        .expect("spawn sui-id");
    assert!(!out.status.success());
    assert!(
        !wal_path(&dst_db).exists(),
        "D3: the old -wal must be removed before the database is committed, \
         not left to coexist with the new one even for an instant"
    );
}
