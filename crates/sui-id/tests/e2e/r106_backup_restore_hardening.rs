//! RFC 106 stage 2 commit 1: `verify` and `restore` share one set of
//! checks (D1). RFC 106 §4's R1 ("for each check in D1, an archive that
//! fails only that check is refused by both commands, with the same
//! message") is this file's first closure row.

use std::path::{Path, PathBuf};
use sui_id::backup::{self, BackupOptions, RestoreOptions};
use sui_id::config::{Config, LogConfig, ServerConfig, StorageConfig, TokensConfig};
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;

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

fn no_force() -> RestoreOptions {
    RestoreOptions {
        force: false,
        passphrase: None,
        env_key: None,
        key_to_file: None,
    }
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
