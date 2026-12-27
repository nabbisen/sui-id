//! RFC 106 stage 2: `verify` and `restore` share one set of checks (D1),
//! nothing real is replaced until everything is staged and synced (D2-D4),
//! and every refusal says what was found (D7). RFC 106 §4 (R1-R5) is the
//! closure list this file holds. Fix round 1 (F1-F8) is below R5.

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
    unlock_nobody_with_env(cfg_path, &[])
}

fn unlock_nobody_with_env(cfg_path: &Path, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(["admin", "unlock-user", "--username", "nobody", "--config"])
        .arg(cfg_path);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn sui-id admin unlock-user")
}

/// The real server start (not a parsed report) accepts what restore
/// left behind: `admin unlock-user` on a user that does not exist gets
/// past every key/sentinel check and fails only on "no such user",
/// exit code 1 -- the same signal `r150_r0_backup_env_key.rs`'s own
/// `bootstrap` relies on.
fn assert_server_accepts(cfg_path: &Path, env: &[(&str, &str)]) {
    let out = unlock_nobody_with_env(cfg_path, env);
    assert_eq!(
        out.status.code(),
        Some(1),
        "server's own start must accept the restored database and key: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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

// ============================================================ R4 ====
//
// A sync failure at any of the fault-injection points `sui-id-store`'s
// backup module exposes under `test-support` makes both `backup create`
// and `backup restore` exit non-zero, naming the right point. Driven as
// a subprocess, `SUI_ID_BACKUP_FAILPOINT` set on the *child*'s own
// environment only (the same pattern `key_rotation.rs` and
// `r150_r0_backup_env_key.rs` use for their own failpoint env vars).

const FAILPOINT_VAR: &str = "SUI_ID_BACKUP_FAILPOINT";

/// The child's own pid, so a
/// caller can confirm its staging directory (named
/// `sui-id-backup-<pid>-...`, held by a `Drop` guard) is gone once it
/// exits -- held-finding tests in `ops.rs` itself cover the directory's
/// and file's modes directly; this is the cleanup half, exercised
/// end to end.
fn run_with_failpoint_checked(args: &[&str], cfg_path: &Path, point: &str) -> (Output, u32) {
    let child = Command::new(BIN)
        .args(args)
        .arg(cfg_path)
        .env(FAILPOINT_VAR, point)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sui-id");
    let pid = child.id();
    let out = child.wait_with_output().expect("wait for sui-id");
    (out, pid)
}

fn assert_no_leftover_staging_dir(pid: u32) {
    let base = std::env::temp_dir();
    let prefix = format!("sui-id-backup-{pid}-");
    let leftover: Vec<_> = std::fs::read_dir(&base)
        .expect("read temp dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&prefix))
        .collect();
    assert!(leftover.is_empty(), "left behind: {leftover:?}");
}

#[test]
fn r4_backup_create_file_sync_failure_is_reported_and_leaves_no_partial_file() {
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("t.sqlite");
    let key = t.path().join("t.key");
    let cfg_path = sample_config(t.path(), &db, &key);
    unlock_nobody(&cfg_path);

    let archive = t.path().join("out.tar");
    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--config",
        ],
        &cfg_path,
        "backup.file",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("syncing"), "{stderr}");
    assert!(
        !archive.exists(),
        "the partial backup file must not be left in place"
    );
    assert_no_leftover_staging_dir(pid);
}

#[test]
fn r4_backup_create_dir_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("t.sqlite");
    let key = t.path().join("t.key");
    let cfg_path = sample_config(t.path(), &db, &key);
    unlock_nobody(&cfg_path);

    let archive = t.path().join("out.tar");
    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--config",
        ],
        &cfg_path,
        "backup.dir",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("syncing"), "{stderr}");
    assert!(
        !archive.exists(),
        "the partial backup file must not be left in place"
    );
    assert_no_leftover_staging_dir(pid);
}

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
fn r4_restore_stage_db_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    // A fresh destination, never bootstrapped: nothing exists yet, so
    // step 2's staging is what the failpoint interrupts.
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfgdir = t.path().join("dst_cfgdir");
    std::fs::create_dir_all(&dst_cfgdir).unwrap();
    let dst_cfg = sample_config(&dst_cfgdir, &dst_db, &dst_key);

    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ],
        &dst_cfg,
        "restore.stage_db",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("syncing") || stderr.contains("writing"),
        "{stderr}"
    );
    assert!(!dst_db.exists(), "nothing was changed");
    assert_no_leftover_staging_dir(pid);
}

#[test]
fn r4_restore_wal_dir_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfg = sample_config(t.path(), &dst_db, &dst_key);

    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ],
        &dst_cfg,
        "restore.wal_dir",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("syncing"), "{stderr}");
    assert!(
        stderr.contains("interrupted") || stderr.contains("resumes"),
        "a failure past staging is 'partially replaced', not 'nothing was changed': {stderr}"
    );
    // Fix round 1, F8: `restore.wal_dir`, `restore.db_dir` and
    // `restore.key_dir` all sync the same directory in this fixture
    // (every target is a sibling under `t.path()`), so the "syncing"
    // check above would pass the same way if a different one of the
    // three had fired instead. The failpoint's own text names the point
    // it fired at; assert that, not only that *a* sync failed.
    assert!(stderr.contains("restore.wal_dir"), "{stderr}");
    assert_no_leftover_staging_dir(pid);
}

#[test]
fn r4_restore_db_dir_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfg = sample_config(t.path(), &dst_db, &dst_key);

    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ],
        &dst_cfg,
        "restore.db_dir",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("syncing"), "{stderr}");
    // Fix round 1, F8: see `r4_restore_wal_dir_sync_failure_is_reported`.
    assert!(stderr.contains("restore.db_dir"), "{stderr}");
    assert_no_leftover_staging_dir(pid);
}

#[test]
fn r4_restore_key_dir_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfg = sample_config(t.path(), &dst_db, &dst_key);

    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ],
        &dst_cfg,
        "restore.key_dir",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("syncing"), "{stderr}");
    // Fix round 1, F8: see `r4_restore_wal_dir_sync_failure_is_reported`.
    assert!(stderr.contains("restore.key_dir"), "{stderr}");
    assert_no_leftover_staging_dir(pid);
}

#[test]
fn r4_restore_stage_key_sync_failure_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfgdir = t.path().join("dst_cfgdir2");
    std::fs::create_dir_all(&dst_cfgdir).unwrap();
    let dst_cfg = sample_config(&dst_cfgdir, &dst_db, &dst_key);

    let (out, pid) = run_with_failpoint_checked(
        &[
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ],
        &dst_cfg,
        "restore.stage_key",
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("syncing") || stderr.contains("writing"),
        "{stderr}"
    );
    assert!(
        !dst_db.exists(),
        "nothing was changed: the db is only staged, never committed"
    );
    // Fix round 1, F2: the database was already staged (beside `dst_db`,
    // as `dst.sqlite.restoring`) before this failpoint fired on the key.
    // Before the fix, nothing removed it on this path: a staged database
    // on a disk that is already full stayed there.
    assert!(
        !dst_db.with_file_name("dst.sqlite.restoring").exists(),
        "the database already staged before the key's own staging failed \
         must not be left behind"
    );
    assert_no_leftover_staging_dir(pid);
}

// ============================================================ R5 ====
//
// Every archive kind restores, and the server's own start accepts the
// result: plain, encrypted, no-manifest (pre-0.13), key-to-file (an
// environment-origin backup, recreating a key file on restore) and
// key-in-environment (an environment-origin backup, restored and opened
// with no key file at all).

fn fresh_dst(t: &Path, name: &str) -> (PathBuf, PathBuf) {
    let dir = t.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.join("dst.sqlite"), dir.join("dst.key"))
}

#[test]
fn r5_plain_archive_restores_and_the_server_accepts_it() {
    let t = tempfile::tempdir().unwrap();
    let src_db = t.path().join("src.sqlite");
    let src_key = t.path().join("src.key");
    let src_cfg = sample_config(t.path(), &src_db, &src_key);
    unlock_nobody(&src_cfg);

    let archive = t.path().join("plain.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&src_cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (dst_db, dst_key) = fresh_dst(t.path(), "dst");
    let dst_cfg = sample_config(dst_db.parent().unwrap(), &dst_db, &dst_key);
    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&dst_cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_server_accepts(&dst_cfg, &[]);
}

#[test]
fn r5_encrypted_archive_restores_and_the_server_accepts_it() {
    let t = tempfile::tempdir().unwrap();
    let src_db = t.path().join("src.sqlite");
    let src_key = t.path().join("src.key");
    let src_cfg = sample_config(t.path(), &src_db, &src_key);
    unlock_nobody(&src_cfg);

    let archive = t.path().join("enc.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--encrypt",
            "--config",
        ])
        .arg(&src_cfg)
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (dst_db, dst_key) = fresh_dst(t.path(), "dst");
    let dst_cfg = sample_config(dst_db.parent().unwrap(), &dst_db, &dst_key);
    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--decrypt",
            "--config",
        ])
        .arg(&dst_cfg)
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_server_accepts(&dst_cfg, &[]);
}

#[test]
fn r5_manifest_less_archive_restores_and_the_server_accepts_it() {
    let t = tempfile::tempdir().unwrap();
    let src_db = t.path().join("src.sqlite");
    let src_key = t.path().join("src.key");
    let src_cfg = sample_config(t.path(), &src_db, &src_key);
    unlock_nobody(&src_cfg);

    let archive = t.path().join("plain.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&src_cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Drop MANIFEST.json -- a pre-0.13 archive, before RFC 106 D1's
    // shared checks ever had one to read.
    let entries: Vec<_> = read_tar_entries(&archive)
        .into_iter()
        .filter(|(n, _)| n != "MANIFEST.json")
        .collect();
    std::fs::write(&archive, write_plain_tar(&entries)).unwrap();

    let (dst_db, dst_key) = fresh_dst(t.path(), "dst");
    let dst_cfg = sample_config(dst_db.parent().unwrap(), &dst_db, &dst_key);
    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&dst_cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_server_accepts(&dst_cfg, &[]);
}

#[test]
fn r5_key_to_file_recreates_a_key_file_from_an_environment_origin_backup() {
    let t = tempfile::tempdir().unwrap();
    let src_db = t.path().join("src.sqlite");
    let src_key = t.path().join("src.key");
    let src_cfg = sample_config(t.path(), &src_db, &src_key);
    unlock_nobody(&src_cfg);
    let real_key = std::fs::read_to_string(&src_key).unwrap();

    let archive = t.path().join("env.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--encrypt",
            "--config",
        ])
        .arg(&src_cfg)
        .env("SUI_ID_MASTER_KEY", real_key.trim())
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (dst_db, dst_key) = fresh_dst(t.path(), "dst");
    let dst_dir = dst_db.parent().unwrap().to_path_buf();
    let dst_cfg = sample_config(&dst_dir, &dst_db, &dst_key);
    // `--key-to-file` naming this restore's own configured key file is
    // refused even with `--force` (RFC 106 commit 2, trap b) -- a
    // design question worth raising on its own (see the return), so
    // this test recreates the key at a *different* path and points a
    // second config at it, rather than leaning on that refusal either
    // way.
    let recovered_key = dst_dir.join("recovered.key");
    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--decrypt",
            "--key-to-file",
            recovered_key.to_str().unwrap(),
            "--config",
        ])
        .arg(&dst_cfg)
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        recovered_key.exists(),
        "the key file was recreated by --key-to-file"
    );
    assert!(
        !dst_key.exists(),
        "nothing was written at the configured key_file path"
    );

    let cfg2_dir = dst_dir.join("cfg2");
    std::fs::create_dir_all(&cfg2_dir).unwrap();
    let dst_cfg2 = sample_config(&cfg2_dir, &dst_db, &recovered_key);
    assert_server_accepts(&dst_cfg2, &[]);
}

#[test]
fn r5_key_in_environment_only_restores_with_no_key_file_ever_written() {
    let t = tempfile::tempdir().unwrap();
    let src_db = t.path().join("src.sqlite");
    let src_key = t.path().join("src.key");
    let src_cfg = sample_config(t.path(), &src_db, &src_key);
    unlock_nobody(&src_cfg);
    let real_key = std::fs::read_to_string(&src_key).unwrap();

    let archive = t.path().join("env.tar");
    let out = Command::new(BIN)
        .args([
            "backup",
            "create",
            "--to",
            archive.to_str().unwrap(),
            "--encrypt",
            "--config",
        ])
        .arg(&src_cfg)
        .env("SUI_ID_MASTER_KEY", real_key.trim())
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (dst_db, dst_key) = fresh_dst(t.path(), "dst");
    let dst_cfg = sample_config(dst_db.parent().unwrap(), &dst_db, &dst_key);
    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--decrypt",
            "--config",
        ])
        .arg(&dst_cfg)
        .env("SUI_ID_MASTER_KEY", real_key.trim())
        .env("SUI_ID_BACKUP_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dst_key.exists(),
        "no key file for an environment-origin restore with no --key-to-file"
    );
    assert_server_accepts(&dst_cfg, &[("SUI_ID_MASTER_KEY", real_key.trim())]);
}

// =========================================== ordering (D3) ===========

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

// ===================================================== fix round 1 ===
//
// F1-F8 against the stage-2 check (`0.101.0-stage-2-check-2026-12-24.md`).
// F6's two halves (G21, the unused `point` parameter) and most of F2-F4
// (the prototype's `Staged`/`same_target`/`dir_of`) are code fixes with no
// test of their own beyond what already holds; this section is the new
// test coverage F8 asks for.

#[test]
fn f1_key_to_file_spelled_another_way_is_still_refused() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = env_key_backup(t.path());
    let dst_dir = t.path().join("dst");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let dst_db = dst_dir.join("sui-id.sqlite");
    let dst_key = dst_dir.join("sui-id.key");
    let dst_cfg = cfg(dst_db.clone(), dst_key);
    // The same file as `dst_db`, spelled through `dst`'s own parent and
    // back -- `Path`'s `PartialEq` does not normalize `..` away (unlike
    // `.`, which it does), so `same_file`'s textual check sees a
    // different path; the file does not exist yet, so there is no inode
    // for its fallback to compare either. `same_target` resolves the
    // parent directory through the real filesystem instead.
    let spelled_another_way = dst_dir.join("..").join("dst").join("sui-id.sqlite");

    let err = err_text(backup::run_restore(
        &dst_cfg,
        &a,
        &RestoreOptions {
            key_to_file: Some(spelled_another_way),
            passphrase: Some(PASS.into()),
            ..forced()
        },
    ));
    assert!(err.contains("same file"), "{err}");
    assert!(
        err.contains("sui-id.sqlite"),
        "the refusal names both paths: {err}"
    );
    assert!(!dst_db.exists(), "nothing was changed");
}

#[test]
fn f1_a_configuration_naming_one_file_for_both_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    let one_path = t.path().join("one-file");
    let dst_cfg = cfg(one_path.clone(), one_path.clone());

    let err = err_text(backup::run_restore(&dst_cfg, &a, &forced()));
    assert!(err.contains("same file"), "{err}");
    assert!(!one_path.exists(), "nothing was changed");
}

#[test]
fn f3_a_refused_restores_message_is_not_also_printed_as_its_own_cause() {
    let t = tempfile::tempdir().unwrap();
    let (_cfg_path, archive) = bootstrap_and_backup(t.path());
    bump_manifest_format_version(&archive, 99999);
    let dst_db = t.path().join("dst.sqlite");
    let dst_key = t.path().join("dst.key");
    let dst_cfg = sample_config(t.path(), &dst_db, &dst_key);

    let out = Command::new(BIN)
        .args([
            "backup",
            "restore",
            "--from",
            archive.to_str().unwrap(),
            "--config",
        ])
        .arg(&dst_cfg)
        .output()
        .expect("spawn sui-id");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let occurrences = stderr.matches("format_version 99999 is newer").count();
    assert_eq!(
        occurrences, 1,
        "the refusal's own text must not also be printed again as its own \
         cause, under Caused by: {stderr}"
    );
}

#[test]
fn f4_backup_create_with_a_bare_to_still_syncs_the_current_directory() {
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("t.sqlite");
    let key = t.path().join("t.key");
    let cfg_path = sample_config(t.path(), &db, &key);
    unlock_nobody(&cfg_path);

    let out = Command::new(BIN)
        .args(["backup", "create", "--to", "bare.tar", "--config"])
        .arg(&cfg_path)
        .env(FAILPOINT_VAR, "backup.dir")
        .current_dir(t.path())
        .output()
        .expect("spawn sui-id");
    assert!(
        !out.status.success(),
        "a bare --to (no directory part) must still sync its directory -- \
         before the fix, the directory sync was skipped entirely for it, \
         so this failpoint was never reached and the command exited 0"
    );
    assert!(
        !t.path().join("bare.tar").exists(),
        "the partial backup file must not be left in place"
    );
}

#[test]
fn f5_an_archive_cut_off_mid_entry_is_damage_in_one_form_for_both_commands() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    let bytes = std::fs::read(&a).unwrap();
    std::fs::write(&a, &bytes[..bytes.len() / 2]).unwrap();

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    for (name, e) in [("restore", &restore_err), ("verify", &verify_err)] {
        assert!(e.contains("This backup is damaged"), "{name}: {e}");
        assert!(e.contains("Try an earlier backup"), "{name}: {e}");
    }
}

/// Fix round 1, F8: "the database's own version, with a manifest that
/// lies, joins R1 and is given to both commands" -- `check_schema_version`
/// (the database's *own* recorded version, read after staging) had no e2e
/// row of its own; only `check_manifest_compatibility`'s cheaper check on
/// the manifest's own claim did (`r1_manifest_schema_version_too_new...`
/// above). `sui_meta` is the real table `sui-id-store`'s migrations module
/// reads (`crate::migrations`, `META_KEY_SCHEMA_VERSION`); this writes it
/// directly in a real, already-migrated database's own copy, with the
/// manifest kept at its true (low) version -- the manifest lies by
/// omission, not by being wrong about what it was told.
#[test]
fn r1_database_own_schema_version_too_new_with_a_lying_manifest_refused_by_both() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    let entries = read_tar_entries(&a);
    let db_bytes = entries
        .iter()
        .find(|(n, _)| n == "sui-id.sqlite")
        .unwrap()
        .1
        .clone();
    let db_path = t.path().join("doctored.sqlite");
    std::fs::write(&db_path, &db_bytes).unwrap();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE sui_meta SET value = '9999999' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    rewrite_entry(&a, "sui-id.sqlite", std::fs::read(&db_path).unwrap());

    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        restore_err.contains("schema_version 9999999 is newer"),
        "{restore_err}"
    );
    assert!(
        verify_err.contains("schema_version 9999999 is newer"),
        "{verify_err}"
    );
}

// ===================================================== fix round 2 ===
//
// G1-G5 against the stage-2 check, round 2
// (`0.101.0-stage-2-check-round-2-2026-12-24.md`).

/// Fix round 2, G1: an archive of a never-migrated database verified
/// cleanly and a forced restore of it silently destroyed whatever was at
/// the destination -- exactly what RFC 106 exists to prevent. Both
/// commands now refuse it as damage, and a forced restore over a live
/// destination leaves that destination's bytes untouched.
#[test]
fn g1_empty_database_archive_refused_by_both_commands_and_a_live_destination_is_untouched() {
    let t = tempfile::tempdir().unwrap();
    let (live, a) = plain_backup(t.path());

    // A real, valid, but never-migrated SQLite file (no application
    // tables, so its stored schema version is 0) swapped into the
    // archive's database entry.
    let fresh_db = t.path().join("fresh-for-swap.sqlite");
    rusqlite::Connection::open(&fresh_db).unwrap();
    rewrite_entry(&a, "sui-id.sqlite", std::fs::read(&fresh_db).unwrap());

    let verify_err = err_text(backup::run_verify(&a, None));
    assert!(
        verify_err.contains("This backup is damaged"),
        "{verify_err}"
    );
    assert!(verify_err.contains("its database is empty"), "{verify_err}");

    // `live` already has a real, populated database at its own paths --
    // restoring onto it, with --force, is the dangerous case the finding
    // measured: a forced restore that "succeeded" by replacing real data
    // with nothing.
    let before = std::fs::read(&live.storage.db_path).unwrap();
    let restore_err = err_text(backup::run_restore(&live, &a, &forced()));
    assert!(
        restore_err.contains("This backup is damaged"),
        "{restore_err}"
    );
    assert!(
        restore_err.contains("its database is empty"),
        "{restore_err}"
    );
    let after = std::fs::read(&live.storage.db_path).unwrap();
    assert_eq!(
        before, after,
        "a damaged archive refused even with --force must leave a live \
         destination byte for byte unchanged"
    );
}

/// Fix round 2, G1: `backup create` against a database that was never
/// migrated refuses outright, rather than truthfully recording it as
/// schema version 0 and letting the archive verify (and later restore)
/// as if it held something.
#[test]
fn g1_backup_create_refuses_an_empty_database_via_the_real_binary() {
    let t = tempfile::tempdir().unwrap();
    let db = t.path().join("fresh.sqlite");
    let key = t.path().join("fresh.key");
    rusqlite::Connection::open(&db).unwrap();
    std::fs::write(&key, MasterKey::generate().to_base64()).unwrap();
    let cfg_path = sample_config(t.path(), &db, &key);
    let dest = t.path().join("out.tar");

    let out = Command::new(BIN)
        .args(["backup", "create", "--to"])
        .arg(&dest)
        .arg("--config")
        .arg(&cfg_path)
        .output()
        .expect("spawn sui-id");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("there is nothing to back up"), "{stderr}");
    assert!(!dest.exists(), "no file is written");
}

/// Fix round 2, G2: a garbled key entry is damage, in the one form both
/// commands give for it -- before, it named what was wrong with no next
/// step.
#[test]
fn g2_garbled_key_entry_is_damage_in_one_form_for_both_commands() {
    let t = tempfile::tempdir().unwrap();
    let (_src, a) = plain_backup(t.path());
    rewrite_entry(&a, "sui-id.key", b"not a valid key".to_vec());

    let verify_err = err_text(backup::run_verify(&a, None));
    let restore_err = err_text(backup::run_restore(
        &empty_target(t.path()),
        &a,
        &no_force(),
    ));
    for (name, e) in [("verify", &verify_err), ("restore", &restore_err)] {
        assert!(e.contains("This backup is damaged"), "{name}: {e}");
        assert!(
            e.contains("backup's own key entry is not a valid master key"),
            "{name}: {e}"
        );
        assert!(e.contains("Try an earlier backup"), "{name}: {e}");
    }
}

/// RFC 106 closure, R2: the one existing forced-refusal test
/// (`g1_…`) compares only the database file. A restore that removed
/// the key file, or the live `-wal`, before the archive check ran
/// would pass it and still leave a database nobody can open. Compare
/// every file in the destination directory, not just the database.
#[test]
fn r2_a_forced_refusal_leaves_every_file() {
    let t = tempfile::tempdir().unwrap();
    let (live, a) = plain_backup(t.path());
    replace_key_entry(&a, MasterKey::generate().to_base64().as_bytes());
    std::fs::write(
        wal_path(&live.storage.db_path),
        b"a wal of the live database",
    )
    .unwrap();
    let all = || {
        let mut v: Vec<_> = std::fs::read_dir(live.storage.db_path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
            .collect();
        v.sort();
        v
    };
    let before = all();
    assert!(
        before.iter().any(|(p, _)| p == &live.storage.key_file),
        "the key file is among them"
    );
    err_text(backup::run_restore(&live, &a, &forced()));
    assert!(
        before == all(),
        "a forced restore refused by an archive check changed a file"
    );
}
