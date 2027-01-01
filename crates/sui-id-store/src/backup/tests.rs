#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;

// (moved from backup.rs by RFC 075)
mod tests_inner {
    use super::tar::{read_tar, write_tar_entry, write_tar_terminator};
    use super::*;
    use std::fs::File;
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    const ENTRY_MANIFEST: &str = "MANIFEST.json";
    const ENTRY_DB: &str = "sui-id.sqlite";
    const ENTRY_KEY: &str = "sui-id.key";

    /// The three values the store API takes, standing in for the binary's
    /// `Config` that these tests built before the move into this crate.
    struct Target {
        db: PathBuf,
        key: PathBuf,
        issuer: String,
    }

    fn target(db: PathBuf, key: PathBuf, issuer: &str) -> Target {
        Target {
            db,
            key,
            issuer: issuer.to_owned(),
        }
    }

    fn backup(t: &Target, dest: &Path, opts: &BackupOptions) -> Result<(), BackupError> {
        run_backup(&t.db, &t.key, &t.issuer, dest, opts)
    }

    fn restore(
        t: &Target,
        src: &Path,
        opts: &RestoreOptions,
    ) -> Result<RestoreReport, BackupError> {
        run_restore(&t.db, &t.key, src, opts)
    }

    fn fake_files(dir: &Path) -> (PathBuf, PathBuf) {
        let db = dir.join("sui-id.sqlite");
        let key = dir.join("sui-id.key");
        // For the round-trip test we don't need a real SQLite file; the
        // tar pipe doesn't care. The end-to-end backup() function does
        // need a real SQLite file, exercised separately.
        std::fs::write(&db, b"sqlite-fake-bytes").unwrap();
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        (db, key)
    }

    /// The bytes of a real SQLite database that looks like a migrated sui-id one:
    /// a `sui_meta` row and one application table. Restore now reads the
    /// database's own schema version (RFC 112 D4), so the fake bytes these
    /// tests used to restore (`b"db-bytes"`, which is not a database) are refused.
    fn snapshot_bytes(schema_version: &str) -> Vec<u8> {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("snap.sqlite");
        let conn = crate::sql::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE sui_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
             INSERT INTO sui_meta(key, value) VALUES('schema_version', '{schema_version}'); \
             CREATE TABLE t(k TEXT); INSERT INTO t VALUES('hello');"
        ))
        .unwrap();
        drop(conn);
        std::fs::read(&path).unwrap()
    }

    /// K28 (backup-into-store equivalence record): the writer refuses a
    /// name that does not fit the 100-byte ustar name field. Every name
    /// the public path writes is a constant, so this check is reachable
    /// only here.
    #[test]
    fn k28_tar_writer_refuses_name_of_100_bytes_or_more() {
        let mut buf = Vec::new();
        let name = "n".repeat(100);
        let err = write_tar_entry(&mut buf, &name, b"x").unwrap_err();
        assert!(
            format!("{err:#}").contains("tar entry name too long"),
            "{err:#}"
        );
        assert!(buf.is_empty(), "nothing written for a refused entry");
        write_tar_entry(&mut buf, &"n".repeat(99), b"x").expect("99 bytes fits");
    }

    #[test]
    fn tar_round_trip_two_entries() {
        let tmp = TempDir::new().expect("tempdir");
        let dest = tmp.path().join("out.tar");
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&dest)
                .unwrap();
            write_tar_entry(&mut f, "a", b"hello").unwrap();
            write_tar_entry(&mut f, "b", b"world!!!").unwrap();
            write_tar_terminator(&mut f).unwrap();
        }
        let mut bytes = Vec::new();
        File::open(&dest).unwrap().read_to_end(&mut bytes).unwrap();
        let entries = read_tar(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "a");
        assert_eq!(entries[0].1, b"hello");
        assert_eq!(entries[1].0, "b");
        assert_eq!(entries[1].1, b"world!!!");
    }

    #[test]
    fn restore_refuses_to_overwrite_without_force() {
        let tmp = TempDir::new().expect("tempdir");
        let (db, key) = fake_files(tmp.path());
        let cfg = target(db.clone(), key.clone(), "https://x");
        let backup_path = tmp.path().join("backup.tar");
        // Build a backup tar by hand — bypass run_backup since fake_files
        // didn't create a real SQLite file.
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&backup_path)
                .unwrap();
            write_tar_entry(&mut f, ENTRY_DB, &snapshot_bytes("5")).unwrap();
            write_tar_entry(
                &mut f,
                ENTRY_KEY,
                b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )
            .unwrap();
            write_tar_terminator(&mut f).unwrap();
        }
        // db & key already exist, so restore must refuse.
        let r = restore(
            &cfg,
            &backup_path,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        );
        assert!(r.is_err(), "expected refusal to overwrite without --force");
        // With --force, it succeeds.
        restore(
            &cfg,
            &backup_path,
            &RestoreOptions {
                force: true,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        )
        .expect("force restore");
        assert_eq!(std::fs::read(&db).unwrap(), snapshot_bytes("5"));
        assert_eq!(
            std::fs::read(&key).unwrap(),
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }

    #[test]
    fn restore_creates_files_when_destinations_dont_exist() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = target(
            tmp.path().join("subdir").join("sui-id.sqlite"),
            tmp.path().join("subdir").join("sui-id.key"),
            "https://x",
        );
        let backup_path = tmp.path().join("backup.tar");
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&backup_path)
                .unwrap();
            write_tar_entry(&mut f, ENTRY_DB, &snapshot_bytes("5")).unwrap();
            write_tar_entry(
                &mut f,
                ENTRY_KEY,
                b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )
            .unwrap();
            write_tar_terminator(&mut f).unwrap();
        }
        restore(
            &cfg,
            &backup_path,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        )
        .expect("restore");
        assert!(cfg.db.exists());
        assert!(cfg.key.exists());
    }

    #[test]
    fn run_backup_round_trip_via_real_sqlite() {
        let tmp = TempDir::new().expect("tempdir");
        let db = tmp.path().join("source.sqlite");
        let key = tmp.path().join("source.key");
        // Real SQLite file.
        {
            let conn = crate::sql::Connection::open(&db).unwrap();
            // A sui_meta version row makes it a migrated sui-id database; a
            // database with tables and no version is refused (RFC 112 D2).
            conn.execute_batch(
                "CREATE TABLE sui_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); \
                 INSERT INTO sui_meta VALUES ('schema_version', '5'); \
                 CREATE TABLE t (k TEXT PRIMARY KEY); INSERT INTO t VALUES ('hello');",
            )
            .unwrap();
        }
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let cfg = target(db.clone(), key.clone(), "https://x");
        let dest = tmp.path().join("backup.tar");
        backup(&cfg, &dest, &BackupOptions::default()).expect("backup");
        assert!(dest.exists());
        // Verify mode 0600.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Restore into a fresh location and check the SQLite file is queryable.
        let cfg2 = target(
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
            &cfg.issuer,
        );
        restore(
            &cfg2,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        )
        .expect("restore");
        let conn = crate::sql::Connection::open(&cfg2.db).unwrap();
        let v: String = conn
            .query_row("SELECT k FROM t LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "hello");
        // Key file restored byte-for-byte.
        let restored_key = std::fs::read(&cfg2.key).unwrap();
        assert_eq!(
            restored_key,
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }

    // ---------- v0.13.0 additions: encryption, manifest, verify ----------

    fn make_real_sqlite_db(dir: &Path) -> (PathBuf, PathBuf) {
        let db = dir.join("sui-id.sqlite");
        let key = dir.join("sui-id.key");
        // Real SQLite with a sui_meta row so the manifest can read
        // schema_version. Mimics the post-migration state.
        let conn = crate::sql::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE sui_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); \
             INSERT INTO sui_meta(key, value) VALUES('schema_version', '5'); \
             CREATE TABLE t(k TEXT); INSERT INTO t VALUES('hello');",
        )
        .unwrap();
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        (db, key)
    }

    fn fake_cfg(_dir: &Path, db: PathBuf, key: PathBuf) -> Target {
        target(db, key, "https://idp.test")
    }

    #[test]
    fn manifest_present_in_plain_backup() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar");
        backup(&cfg, &dest, &BackupOptions::default()).unwrap();

        let bytes = std::fs::read(&dest).unwrap();
        let entries = read_tar(&bytes).unwrap();
        let m_bytes = entries
            .iter()
            .find(|(n, _)| n == ENTRY_MANIFEST)
            .map(|(_, b)| b)
            .expect("MANIFEST.json present");
        let m: Manifest = serde_json::from_slice(m_bytes).unwrap();
        assert_eq!(m.format_version, FORMAT_VERSION);
        assert_eq!(m.schema_version, 5);
        assert_eq!(m.issuer, "https://idp.test");
        assert!(!m.created_at.is_empty());
    }

    #[test]
    fn encrypted_backup_round_trips_with_correct_passphrase() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar.enc");
        backup(
            &cfg,
            &dest,
            &BackupOptions {
                passphrase: Some("hunter2-correct-horse".into()),
                env_key: None,
            },
        )
        .unwrap();

        // Restore into a fresh location.
        let cfg2 = fake_cfg(
            tmp.path(),
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
        );
        restore(
            &cfg2,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: Some("hunter2-correct-horse".into()),
                env_key: None,
                key_to_file: None,
            },
        )
        .unwrap();
        let conn = crate::sql::Connection::open(&cfg2.db).unwrap();
        let v: String = conn.query_row("SELECT k FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(v, "hello");
    }

    #[test]
    fn encrypted_backup_rejects_wrong_passphrase() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar.enc");
        backup(
            &cfg,
            &dest,
            &BackupOptions {
                passphrase: Some("right-pass".into()),
                env_key: None,
            },
        )
        .unwrap();

        let cfg2 = fake_cfg(
            tmp.path(),
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
        );
        let r = restore(
            &cfg2,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: Some("wrong-pass".into()),
                env_key: None,
                key_to_file: None,
            },
        );
        assert!(r.is_err());
        // Failure should not have written the destination files.
        assert!(!cfg2.db.exists());
        assert!(!cfg2.key.exists());
    }

    #[test]
    fn restore_of_encrypted_without_passphrase_errors() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar.enc");
        backup(
            &cfg,
            &dest,
            &BackupOptions {
                passphrase: Some("p".into()),
                env_key: None,
            },
        )
        .unwrap();

        let cfg2 = fake_cfg(
            tmp.path(),
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
        );
        let r = restore(
            &cfg2,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        );
        let msg = format!("{}", r.unwrap_err());
        assert!(
            msg.contains("encrypted"),
            "error should mention encryption; got: {msg}"
        );
    }

    #[test]
    fn restore_of_plain_with_passphrase_errors() {
        // A plain tarball + --decrypt is almost certainly an
        // operator misuse. Refuse rather than silently ignore.
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar");
        backup(&cfg, &dest, &BackupOptions::default()).unwrap();

        let cfg2 = fake_cfg(
            tmp.path(),
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
        );
        let r = restore(
            &cfg2,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: Some("anything".into()),
                env_key: None,
                key_to_file: None,
            },
        );
        assert!(r.is_err());
    }

    #[test]
    fn verify_reports_manifest_and_runs_integrity_check() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar");
        backup(&cfg, &dest, &BackupOptions::default()).unwrap();
        let report = run_verify(&dest, None).expect("verify");
        assert!(!report.encrypted);
        assert_eq!(report.manifest.schema_version, 5);
        assert_eq!(report.manifest.format_version, FORMAT_VERSION);
        assert!(report.key_present);
        assert!(report.db_bytes > 0);
    }

    #[test]
    fn verify_works_on_encrypted_backup_with_passphrase() {
        let tmp = TempDir::new().unwrap();
        let (db, key) = make_real_sqlite_db(tmp.path());
        let cfg = fake_cfg(tmp.path(), db, key);
        let dest = tmp.path().join("out.tar.enc");
        backup(
            &cfg,
            &dest,
            &BackupOptions {
                passphrase: Some("p".into()),
                env_key: None,
            },
        )
        .unwrap();
        let report = run_verify(&dest, Some("p")).expect("verify");
        assert!(report.encrypted);
        assert_eq!(report.manifest.schema_version, 5);
    }

    #[test]
    fn restore_refuses_backup_with_too_new_schema_version() {
        // Hand-craft a manifest with a future schema_version.
        let tmp = TempDir::new().unwrap();
        let dest = tmp.path().join("out.tar");
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            sui_id_version: "future".into(),
            schema_version: 9999,
            created_at: "2099-01-01T00:00:00Z".into(),
            hostname: "x".into(),
            issuer: "x".into(),
            key_origin: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

        // A real SQLite file so restore doesn't trip on integrity.
        let inner_db = tmp.path().join("inner.sqlite");
        let conn = crate::sql::Connection::open(&inner_db).unwrap();
        conn.execute_batch("CREATE TABLE t(k TEXT)").unwrap();
        let db_bytes = std::fs::read(&inner_db).unwrap();

        let mut tar_buf = Vec::new();
        write_tar_entry(&mut tar_buf, ENTRY_MANIFEST, &manifest_bytes).unwrap();
        write_tar_entry(&mut tar_buf, ENTRY_DB, &db_bytes).unwrap();
        write_tar_entry(
            &mut tar_buf,
            ENTRY_KEY,
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap();
        write_tar_terminator(&mut tar_buf).unwrap();
        std::fs::write(&dest, &tar_buf).unwrap();

        let cfg = fake_cfg(
            tmp.path(),
            tmp.path().join("restored.sqlite"),
            tmp.path().join("restored.key"),
        );
        let r = restore(
            &cfg,
            &dest,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        );
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("schema_version"), "got: {msg}");
    }

    // ---------- RFC 112 D4: the database's own schema version ----------
    //
    // Backup create, restore and verify read the version with the one reader the
    // server uses. Before, backup create read it with `unwrap_or(0)` twice, and
    // restore trusted the manifest (a manifest-less archive is fabricated as 0).

    fn archive(dir: &Path, manifest_schema: Option<i64>, db_bytes: &[u8]) -> PathBuf {
        let mut tar_buf = Vec::new();
        if let Some(schema_version) = manifest_schema {
            let manifest = Manifest {
                format_version: FORMAT_VERSION,
                sui_id_version: "x".into(),
                schema_version,
                created_at: "2099-01-01T00:00:00Z".into(),
                hostname: "x".into(),
                issuer: "x".into(),
                key_origin: None,
            };
            write_tar_entry(
                &mut tar_buf,
                ENTRY_MANIFEST,
                &serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }
        write_tar_entry(&mut tar_buf, ENTRY_DB, db_bytes).unwrap();
        write_tar_entry(
            &mut tar_buf,
            ENTRY_KEY,
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap();
        write_tar_terminator(&mut tar_buf).unwrap();
        let dest = dir.join("a.tar");
        std::fs::write(&dest, &tar_buf).unwrap();
        dest
    }

    /// RFC 106 D7: `run_restore` wraps every refusal in
    /// `NothingWasChanged` or `PartiallyReplaced`, so a test can still
    /// match the underlying check it is pinning without restating that
    /// wrapper at every call site.
    fn unwrap_restore_err(e: BackupError) -> BackupError {
        match e {
            BackupError::NothingWasChanged(inner) => *inner.0,
            BackupError::PartiallyReplaced(inner) => *inner.0,
            other => other,
        }
    }

    fn restore_into(dir: &Path, src: &Path) -> (Result<RestoreReport, BackupError>, Target) {
        let cfg = fake_cfg(dir, dir.join("restored.sqlite"), dir.join("restored.key"));
        let r = restore(
            &cfg,
            src,
            &RestoreOptions {
                force: false,
                passphrase: None,
                env_key: None,
                key_to_file: None,
            },
        );
        (r, cfg)
    }

    #[test]
    fn restore_reads_the_databases_own_version_when_the_manifest_lies() {
        // The manifest says 5; the database inside says 9999.
        let tmp = TempDir::new().unwrap();
        let src = archive(tmp.path(), Some(5), &snapshot_bytes("9999"));
        let (r, cfg) = restore_into(tmp.path(), &src);
        let r = r.map_err(unwrap_restore_err);
        assert!(
            matches!(r, Err(BackupError::SchemaVersionTooNew { found: 9999, .. })),
            "{r:?}"
        );
        assert!(!cfg.db.exists() && !cfg.key.exists(), "nothing was written");
    }

    #[test]
    fn restore_refuses_a_manifest_less_archive_whose_database_is_too_new() {
        // RFC 106 F1 in this respect: the fabricated manifest says 0 "so the
        // compatibility check stays out of the way".
        let tmp = TempDir::new().unwrap();
        let src = archive(tmp.path(), None, &snapshot_bytes("9999"));
        let (r, cfg) = restore_into(tmp.path(), &src);
        let r = r.map_err(unwrap_restore_err);
        assert!(
            matches!(r, Err(BackupError::SchemaVersionTooNew { .. })),
            "{r:?}"
        );
        assert!(!cfg.db.exists(), "nothing was written");
    }

    #[test]
    fn restore_refuses_a_database_with_no_readable_version_and_writes_nothing() {
        let tmp = TempDir::new().unwrap();
        // A populated database with no version row.
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("s.sqlite");
        crate::sql::Connection::open(&p)
            .unwrap()
            .execute_batch("CREATE TABLE t(k TEXT);")
            .unwrap();
        let src = archive(tmp.path(), Some(5), &std::fs::read(&p).unwrap());
        let (r, cfg) = restore_into(tmp.path(), &src);
        let r = r.map_err(unwrap_restore_err);
        // RFC 106 fix round 2, G2: `SchemaVersionUnreadable` is folded into
        // `BackupDamaged`, the one form both commands give for a refusal
        // that means the archive's own content cannot be trusted.
        assert!(
            matches!(r, Err(BackupError::BackupDamaged(ref m)) if m.contains("schema version is unreadable")),
            "{r:?}"
        );
        assert!(!cfg.db.exists() && !cfg.key.exists());
        // And a garbled stamp.
        let src = archive(tmp.path(), Some(5), &snapshot_bytes("garbage"));
        let (r, _) = restore_into(tmp.path(), &src);
        let r = r.map_err(unwrap_restore_err);
        assert!(
            matches!(r, Err(BackupError::BackupDamaged(ref m)) if m.contains("schema version is unreadable")),
            "{r:?}"
        );
    }

    #[test]
    fn verify_fails_where_restore_would_on_the_databases_own_version() {
        let tmp = TempDir::new().unwrap();
        let src = archive(tmp.path(), Some(5), &snapshot_bytes("9999"));
        assert!(matches!(
            run_verify(&src, None),
            Err(BackupError::SchemaVersionTooNew { found: 9999, .. })
        ));
        let ok = archive(tmp.path(), Some(5), &snapshot_bytes("5"));
        run_verify(&ok, None).expect("a current archive still verifies");
    }

    #[test]
    fn backup_create_refuses_a_database_with_no_readable_version_and_writes_no_file() {
        // It used to stamp `schema_version: 0` into the manifest.
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("foreign.sqlite");
        let key = tmp.path().join("k.key");
        crate::sql::Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE ledger(x TEXT);")
            .unwrap();
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let cfg = target(db, key, "https://x");
        let dest = tmp.path().join("out.tar");
        let r = backup(&cfg, &dest, &BackupOptions::default());
        assert!(
            matches!(r, Err(BackupError::SchemaVersionUnreadable(_))),
            "{r:?}"
        );
        assert!(!dest.exists(), "no archive was written");
    }

    #[test]
    fn backup_create_records_a_too_new_database_truthfully() {
        // The operator's way out of a refusal is a backup; it must work, and it
        // must say what the database is so an older restore refuses it.
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("new.sqlite");
        let key = tmp.path().join("k.key");
        std::fs::write(&db, snapshot_bytes("9999")).unwrap();
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let cfg = target(db, key, "https://x");
        let dest = tmp.path().join("out.tar");
        backup(&cfg, &dest, &BackupOptions::default()).expect("backup of a too-new database works");
        let report = run_verify_manifest_only(&dest);
        assert_eq!(report, 9999);
    }

    /// The manifest's recorded version, without `verify`'s schema refusal.
    fn run_verify_manifest_only(src: &Path) -> i64 {
        let bytes = std::fs::read(src).unwrap();
        let entries = read_tar(&bytes).unwrap();
        let m: Manifest =
            serde_json::from_slice(&entries.iter().find(|(n, _)| n == ENTRY_MANIFEST).unwrap().1)
                .unwrap();
        m.schema_version
    }

    #[test]
    fn backup_create_refuses_a_fresh_database_as_nothing_to_back_up() {
        // A database with no application tables is fresh, which is 0 (D2);
        // RFC 106 fix round 2, G1: an archive of it would verify and a
        // restore of it would destroy real data at the destination, so
        // `backup create` now refuses it outright rather than recording it
        // truthfully as version 0.
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("fresh.sqlite");
        let key = tmp.path().join("k.key");
        crate::sql::Connection::open(&db)
            .unwrap()
            .execute_batch("PRAGMA user_version = 0;")
            .unwrap();
        std::fs::write(&key, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let cfg = target(db.clone(), key, "https://x");
        let dest = tmp.path().join("out.tar");
        let err = backup(&cfg, &dest, &BackupOptions::default()).unwrap_err();
        assert!(matches!(err, BackupError::NothingToBackUp(p) if p == db));
        assert!(!dest.exists(), "no file is written");
    }

    /// RFC 142 stage 5 §5: `needed` is 2x the database's own size (one
    /// multiple for the snapshot, one of headroom for the migrations
    /// themselves), not 1x. A real file of a known size, not a guess.
    #[test]
    fn free_space_needed_is_twice_the_database_plus_wal_size() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("t.sqlite");
        std::fs::write(&db, vec![0u8; 10_000]).unwrap();
        let wal = tmp.path().join("t.sqlite-wal");
        std::fs::write(&wal, vec![0u8; 2_000]).unwrap();

        let check = super::super::check_free_space(&db);
        assert_eq!(
            check.needed_bytes,
            2 * (10_000 + 2_000),
            "needed must be 2x (db + wal), not 1x"
        );
    }

    /// RFC 142 stage 5 §3 point 4 / §8 mutation table: a failure to open
    /// the source (not only a `VACUUM INTO` failure) must still remove the
    /// destination file this call already created.
    #[test]
    fn a_snapshot_failure_before_vacuum_into_still_removes_the_partial_file() {
        let dir = TempDir::new().unwrap();
        let fake_db = dir.path().join("fake.sqlite"); // never created
        let err = super::super::pre_migration_snapshot(&fake_db, 44, 49)
            .expect_err("the source does not exist");
        assert!(matches!(err, BackupError::OpenSourceDatabase(_)), "{err:?}");

        let remaining: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            remaining.is_empty(),
            "the partial file must be removed: {remaining:?}"
        );
    }
}

/// RFC 106 fix round 1, F6: moved from `ops.rs`, where G21 (inline test
/// placement) refused it.
mod staging_mode_tests {
    use super::ops::{StagedFile, create_snapshot_file, tempfile_dir, write_staged};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn tempfile_dir_is_mode_0700_while_it_exists() {
        let dir = tempfile_dir().unwrap();
        assert_eq!(mode_of(&dir), 0o700);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn staged_file_is_mode_0600_in_a_mode_0700_directory_while_it_exists() {
        let staged = StagedFile::new("probe.sqlite").unwrap();
        write_staged(staged.path(), b"hello").unwrap();
        assert_eq!(mode_of(staged.path()), 0o600);
        assert_eq!(mode_of(&staged.dir), 0o700);
    }

    #[test]
    fn staged_file_drop_removes_both_the_file_and_the_directory() {
        let path;
        let dir;
        {
            let staged = StagedFile::new("probe.sqlite").unwrap();
            write_staged(staged.path(), b"hello").unwrap();
            path = staged.path().to_path_buf();
            dir = staged.dir.clone();
        }
        assert!(
            !path.exists(),
            "the staged file must be gone once its guard drops"
        );
        assert!(
            !dir.exists(),
            "the staging directory must be gone once its guard drops"
        );
    }

    #[test]
    fn staged_file_drop_removes_the_directory_even_when_nothing_was_ever_written() {
        let dir;
        {
            let staged = StagedFile::new("probe.sqlite").unwrap();
            dir = staged.dir.clone();
            assert_eq!(mode_of(&dir), 0o700);
        }
        assert!(
            !dir.exists(),
            "an early return before any write still cleans up"
        );
    }

    /// Fix round 1, H3: the existing tests above hold `write_staged`, the
    /// helper — but `backup create`'s own snapshot goes through
    /// `create_snapshot_file` instead (H1: pre-created empty, at mode
    /// `0600`, so `VACUUM INTO` keeps that mode rather than needing a
    /// later `set_permissions`). This holds the function `run_backup`
    /// actually calls, not only `write_staged`.
    #[test]
    fn create_snapshot_file_is_mode_0600_while_it_exists() {
        let staged = StagedFile::new("probe.sqlite").unwrap();
        create_snapshot_file(staged.path()).unwrap();
        assert_eq!(mode_of(staged.path()), 0o600);
    }

    /// Fix round 1, H2: a sidecar left beside the staged copy (what a
    /// WAL-mode database leaves when `verify`/`restore` open it for a
    /// check) must not survive the guard either.
    #[test]
    fn staged_file_drop_removes_a_sidecar_left_beside_it() {
        let dir;
        let sidecar;
        {
            let staged = StagedFile::new("probe.sqlite").unwrap();
            write_staged(staged.path(), b"hello").unwrap();
            sidecar = staged.path().with_extension("sqlite-wal");
            std::fs::write(&sidecar, b"wal content").unwrap();
            dir = staged.dir.clone();
        }
        assert!(
            !sidecar.exists(),
            "a sidecar beside the staged copy must be gone once its guard drops, \
             the same as the copy itself"
        );
        assert!(!dir.exists(), "the staging directory must be gone too");
    }
}
