//! RFC 150 R0: `backup create` and `backup restore` with a master key
//! from `SUI_ID_MASTER_KEY`.
//!
//! Every test drives the real `sui-id` binary as a subprocess, setting
//! `SUI_ID_MASTER_KEY` (and, where needed, `SUI_ID_BACKUP_PASSPHRASE`) on
//! that child's own environment only -- never on this test binary's own
//! process, the mechanism `tests/e2e/key_rotation.rs`'s
//! `run_with_master_key_env` already established as safe under `cargo
//! test`'s parallel test threads.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use sui_id_store::Database;
use sui_id_store::crypto::MasterKey;

const BIN: &str = env!("CARGO_BIN_EXE_sui-id");
const PASS: &str = "correct horse battery staple";

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("t.sqlite")
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("t.key")
    }

    fn config(&self) -> PathBuf {
        let sample = Command::new(BIN)
            .arg("--print-sample-config")
            .output()
            .expect("sample");
        let mut text = String::from_utf8(sample.stdout).expect("utf8");
        text = text
            .replace("./sui-id.sqlite", &self.db().display().to_string())
            .replace("./sui-id.key", &self.key().display().to_string())
            .replace("127.0.0.1:8801", "127.0.0.1:0");
        let path = self.dir.path().join("cfg.toml");
        std::fs::write(&path, text).expect("config");
        path
    }

    fn run_with_env(&self, args: &[&str], cfg: &Path, env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(BIN);
        cmd.args(args).arg(cfg);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run")
    }

    /// Creates `self.db()`, migrated, through the real startup path (so
    /// RFC 100's sentinel is written) -- `admin unlock-user` on a user
    /// that does not exist fails with exit code 1 only after the
    /// database and (with no key in the environment) the key file exist.
    fn bootstrap(&self, cfg: &Path, env: &[(&str, &str)]) {
        let out = self.run_with_env(
            &["admin", "unlock-user", "--username", "nobody", "--config"],
            cfg,
            env,
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(self.db().exists(), "database must exist after bootstrap");
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn fresh_key_b64() -> String {
    MasterKey::generate().to_base64()
}

fn fingerprint_of(key_b64: &str) -> String {
    sui_id_store::crypto::fingerprint(&MasterKey::from_base64(key_b64).expect("valid key"))
}

#[test]
fn environment_key_without_encrypt_is_refused_and_writes_nothing() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);
    assert!(
        !home.key().exists(),
        "an environment-origin source must have no key file"
    );

    let out = home.dir.path().join("out.tar");
    let output = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .arg("--config")
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64);
        cmd.output().expect("run")
    };
    assert_ne!(output.status.code(), Some(0), "{}", stdout(&output));
    let err = stderr(&output);
    assert!(err.contains("SUI_ID_MASTER_KEY"), "{err}");
    assert!(err.contains("--encrypt"), "{err}");
    assert!(!out.exists(), "nothing must be written on refusal");
}

#[test]
fn environment_key_with_encrypt_round_trips_and_manifest_says_environment() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);

    let out = home.dir.path().join("out.tar.enc");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .args(["--encrypt", "--config"])
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));
    assert!(out.exists());

    let verify = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "verify", "--from"])
            .arg(&out)
            .arg("--decrypt")
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
    assert!(
        stdout(&verify).contains("Key origin:     environment"),
        "{}",
        stdout(&verify)
    );

    // Restore into a fresh target without the environment set: the
    // backup's own key takes effect.
    let target = Home::new();
    let target_cfg = target.config();
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(
        stderr(&restore).contains("sui-id will not start until SUI_ID_MASTER_KEY"),
        "{}",
        stderr(&restore)
    );
    assert!(target.db().exists());
    assert!(
        !target.key().exists(),
        "no --key-to-file, no env set: no key file"
    );

    // The restored database opens under the original key -- the round trip.
    let key = MasterKey::from_base64(&key_b64).expect("valid key");
    Database::open(&target.db(), key).expect("restored database opens under the original key");
}

#[test]
fn restore_under_a_different_master_key_is_refused_before_writing_both_fingerprints_named() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);

    let out = home.dir.path().join("out.tar.enc");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .args(["--encrypt", "--config"])
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let other_key_b64 = fresh_key_b64();
    let target = Home::new();
    let target_cfg = target.config();
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .env("SUI_ID_MASTER_KEY", &other_key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_ne!(restore.status.code(), Some(0), "{}", stdout(&restore));
    let err = stderr(&restore);
    assert!(
        err.contains(&fingerprint_of(&other_key_b64)),
        "candidate fingerprint named: {err}"
    );
    assert!(
        err.contains(&fingerprint_of(&key_b64)),
        "backup's own fingerprint named: {err}"
    );
    assert!(!target.db().exists(), "nothing written on a key mismatch");
    assert!(!target.key().exists(), "nothing written on a key mismatch");
}

#[test]
fn environment_origin_backup_restored_without_the_flag_leaves_no_key_file() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);

    let out = home.dir.path().join("out.tar.enc");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .args(["--encrypt", "--config"])
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let target = Home::new();
    let target_cfg = target.config();
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(target.db().exists());
    assert!(!target.key().exists(), "no flag: no key file written");
}

#[test]
fn key_to_file_writes_the_key_mode_0600_and_it_opens_the_sentinel() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);

    let out = home.dir.path().join("out.tar.enc");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .args(["--encrypt", "--config"])
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let target = Home::new();
    let target_cfg = target.config();
    let key_to_file = target.dir.path().join("recovered.key");
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .arg("--key-to-file")
            .arg(&key_to_file)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(key_to_file.exists());
    let mode = std::fs::metadata(&key_to_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let written = std::fs::read_to_string(&key_to_file).expect("read key file");
    let key = MasterKey::from_base64(written.trim()).expect("valid key");
    Database::open(&target.db(), key)
        .expect("the written key opens the restored database's sentinel");
}

#[test]
fn key_to_file_refuses_to_overwrite_an_existing_file_without_force() {
    let home = Home::new();
    let cfg = home.config();
    let key_b64 = fresh_key_b64();
    home.bootstrap(&cfg, &[("SUI_ID_MASTER_KEY", &key_b64)]);

    let out = home.dir.path().join("out.tar.enc");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .args(["--encrypt", "--config"])
            .arg(&cfg)
            .env("SUI_ID_MASTER_KEY", &key_b64)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let target = Home::new();
    let target_cfg = target.config();
    let key_to_file = target.dir.path().join("recovered.key");
    std::fs::write(&key_to_file, b"some other deployment's key file\n").expect("seed existing");

    let restore_without_force = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .arg("--key-to-file")
            .arg(&key_to_file)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_ne!(
        restore_without_force.status.code(),
        Some(0),
        "{}",
        stdout(&restore_without_force)
    );
    assert!(
        stderr(&restore_without_force).contains("--force"),
        "{}",
        stderr(&restore_without_force)
    );
    assert_eq!(
        std::fs::read(&key_to_file).expect("still there"),
        b"some other deployment's key file\n",
        "refused, so the existing file must be untouched"
    );
    assert!(
        !target.db().exists(),
        "nothing else must be written on this refusal either"
    );

    let restore_with_force = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--force", "--from"])
            .arg(&out)
            .args(["--decrypt", "--config"])
            .arg(&target_cfg)
            .arg("--key-to-file")
            .arg(&key_to_file)
            .env("SUI_ID_BACKUP_PASSPHRASE", PASS);
        cmd.output().expect("run")
    };
    assert_eq!(
        restore_with_force.status.code(),
        Some(0),
        "{}",
        stderr(&restore_with_force)
    );
    let written = std::fs::read_to_string(&key_to_file).expect("read key file");
    let key = MasterKey::from_base64(written.trim()).expect("valid key, so --force overwrote it");
    Database::open(&target.db(), key).expect("the written key opens the restored database");
}

#[test]
fn key_file_backup_restored_with_master_key_set_and_a_stale_key_file_present_is_not_refused() {
    let home = Home::new();
    let cfg = home.config();
    // No SUI_ID_MASTER_KEY here: a key-file-origin source.
    home.bootstrap(&cfg, &[]);
    assert!(home.key().exists());
    let key_b64 = std::fs::read_to_string(home.key()).expect("key file");

    let out = home.dir.path().join("out.tar");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .arg("--config")
            .arg(&cfg);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let target = Home::new();
    let target_cfg = target.config();
    // A key file already sits at the target's configured path. Restore
    // will not write it (SUI_ID_MASTER_KEY is set below), so its mere
    // existence must not trigger the --force refusal (RFC 150 R0's
    // review, D3).
    std::fs::write(target.key(), b"a stale key file\n").expect("seed stale key file");
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .arg("--config")
            .arg(&target_cfg)
            .env("SUI_ID_MASTER_KEY", key_b64.trim());
        cmd.output().expect("run")
    };
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(target.db().exists());
    assert_eq!(
        std::fs::read(target.key()).expect("still there"),
        b"a stale key file\n",
        "not written, so the stale file is left exactly as it was"
    );
}

#[test]
fn key_file_backup_restored_with_master_key_set_writes_no_key_file() {
    let home = Home::new();
    let cfg = home.config();
    // No SUI_ID_MASTER_KEY here: a key-file-origin source.
    home.bootstrap(&cfg, &[]);
    assert!(home.key().exists());
    let key_b64 = std::fs::read_to_string(home.key()).expect("key file");

    let out = home.dir.path().join("out.tar");
    let create = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "create", "--to"])
            .arg(&out)
            .arg("--config")
            .arg(&cfg);
        cmd.output().expect("run")
    };
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let target = Home::new();
    let target_cfg = target.config();
    let restore = {
        let mut cmd = Command::new(BIN);
        cmd.args(["backup", "restore", "--from"])
            .arg(&out)
            .arg("--config")
            .arg(&target_cfg)
            .env("SUI_ID_MASTER_KEY", key_b64.trim());
        cmd.output().expect("run")
    };
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(target.db().exists());
    assert!(
        !target.key().exists(),
        "SUI_ID_MASTER_KEY set over a key-file backup: no key file written"
    );
    assert!(
        stderr(&restore).contains("was not written"),
        "{}",
        stderr(&restore)
    );
}
