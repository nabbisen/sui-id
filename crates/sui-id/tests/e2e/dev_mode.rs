//! Dev mode `--dev` flag-based startup with seeded data (v0.28.0).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

// ---------- v0.28.0: Dev mode ----------

/// Default-seed dev mode: open an in-memory DB, run apply_seed
/// with hardcoded defaults, assert that the admin and the two
/// test users land in the DB, and the OIDC test client is
/// usable.
#[tokio::test]
async fn dev_mode_default_seed_creates_admin_users_and_client() {
    use sui_id::dev_mode::{DevSeed, apply_seed, open_dev_db};

    let db = open_dev_db(None).await.expect("open in-memory dev db");
    let setup_token = "test-dev-setup-token";
    let seed = DevSeed::default();
    let clock = sui_id_core::time::system_clock();
    let outcome = apply_seed(&db, &clock, setup_token, &seed)
        .await
        .expect("apply_seed");

    // Admin lands.
    let admin = sui_id_store::repos::users::find_by_username(&db, "admin")
        .await
        .expect("admin");
    assert!(admin.is_admin);
    assert_eq!(admin.id, outcome.admin_user_id);

    // Two default users land.
    let alice = sui_id_store::repos::users::find_by_username(&db, "alice")
        .await
        .expect("alice");
    assert!(!alice.is_admin);
    let bob = sui_id_store::repos::users::find_by_username(&db, "bob")
        .await
        .expect("bob");
    assert!(!bob.is_admin);

    // One client landed.
    assert_eq!(outcome.clients.len(), 1);
    let client = &outcome.clients[0];
    assert_eq!(client.name, "Dev test client");
    assert_eq!(client.client_secret.as_deref(), Some("test-secret"));
    assert!(client.redirect_uris.iter().any(|u| u.contains(":3000")));
}

/// RFC 094 M2b wave 4 stage 3, C08: the default seed's client carries an
/// operator-supplied secret (`"test-secret"`, asserted above), patched in
/// after `create_client` through the sealed `set_dev_client_secret` —
/// this is the layer that actually runs for C08 (dev-mode seeding, not an
/// HTTP route; the handler-level e2e pattern the other commands in this
/// stage use doesn't apply here). Asserts the audit record, not only the
/// patched value: the value alone would also pass if the patch bypassed
/// the sealed command entirely.
#[tokio::test]
async fn dev_mode_seed_client_secret_patch_is_audited() {
    use sui_id::dev_mode::{DevSeed, apply_seed, open_dev_db};

    let db = open_dev_db(None).await.expect("open in-memory dev db");
    let setup_token = "test-dev-setup-token";
    let seed = DevSeed::default();
    let clock = sui_id_core::time::system_clock();
    let outcome = apply_seed(&db, &clock, setup_token, &seed)
        .await
        .expect("apply_seed");
    let client_id = outcome.clients[0].client_id;

    let stored = sui_id_store::repos::clients::get(&db, client_id)
        .await
        .expect("get client");
    let expected_hash = stored.secret_hash.clone().expect("secret hash patched in");

    let note: Option<String> = db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT note FROM audit_log WHERE action = 'client.dev_secret_set' \
                 AND target = ?1 ORDER BY seq DESC LIMIT 1",
                [client_id.to_string()],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("audit row for client.dev_secret_set");
    assert_eq!(
        note, None,
        "no attributes, in particular never the secret or its hash"
    );
    // The hash itself must never appear anywhere the audit log would
    // carry it -- confirmed structurally (C08Event has no field for it)
    // and here by checking the one place a leak could land.
    let _ = expected_hash;
}

/// Flag overrides: `--dev-admin-password` and
/// `--dev-client-secret` reach apply_seed.
#[tokio::test]
async fn dev_mode_flag_overrides_apply_to_seed() {
    use sui_id::dev_mode::{DevFlagOverrides, DevSeed, apply_seed, open_dev_db};

    let db = open_dev_db(None).await.expect("open");
    let setup_token = "test-dev-setup-token";
    let mut seed = DevSeed::default();
    seed.apply_overrides(DevFlagOverrides {
        admin_password: Some("hunter2-and-then-some".into()),
        client_secret: Some("custom-cs-value-xyz".into()),
    });
    let clock = sui_id_core::time::system_clock();
    let outcome = apply_seed(&db, &clock, setup_token, &seed)
        .await
        .expect("apply");

    // Login as admin with the overridden password should succeed --
    // RFC 155 D6/item 9: the dev-mode admin always holds a seeded
    // factor, so the password-only `login` wrapper (which assumes
    // none) would read a correct password as `Unauthenticated`.
    // `login_with_mfa` reports the password check on its own.
    let login_outcome = sui_id_core::session::login_with_mfa(
        &db,
        &clock,
        "admin",
        "hunter2-and-then-some",
        0,
        sui_id_core::session::SessionAudience::Any,
        None,
    )
    .await
    .expect("admin login");
    assert!(
        matches!(
            login_outcome,
            sui_id_core::session::LoginOutcome::MfaRequired { .. }
        ),
        "the seeded admin holds a factor, so a correct password must ask for it"
    );

    // The first client's effective secret is the override.
    assert_eq!(
        outcome.clients[0].client_secret.as_deref(),
        Some("custom-cs-value-xyz")
    );
}

/// TOML seed: a custom user list and client list replace the
/// defaults, and `public = true` produces a PKCE-only client.
#[tokio::test]
async fn dev_mode_toml_seed_replaces_defaults() {
    use sui_id::dev_mode::{apply_seed, load_seed_from_toml, open_dev_db};

    let toml = r#"
[admin]
username = "ops"
password = "ops-pw-strong-enough"

[[user]]
username = "u1"
password = "u1-pw-strong-enough"

[[client]]
name = "spa"
redirect_uris = ["http://localhost:5173/cb"]
public = true

[[client]]
name = "api"
redirect_uris = ["http://localhost:8000/cb"]
client_secret = "api-secret-strong"
"#;

    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev-seed.toml");
    std::fs::write(&path, toml).expect("write toml");

    let seed = load_seed_from_toml(&path).expect("load seed");
    assert_eq!(seed.admin.username, "ops");
    assert_eq!(seed.users.len(), 1);
    assert_eq!(seed.clients.len(), 2);

    let db = open_dev_db(None).await.expect("open");
    let clock = sui_id_core::time::system_clock();
    let outcome = apply_seed(&db, &clock, "test-dev-setup-token", &seed)
        .await
        .expect("apply");

    // Admin login works -- RFC 155 D6/item 9: this admin also holds a
    // seeded factor, so `login_with_mfa` reports the password check,
    // same reasoning as `dev_mode_flag_overrides_apply_to_seed` above.
    let login_outcome = sui_id_core::session::login_with_mfa(
        &db,
        &clock,
        "ops",
        "ops-pw-strong-enough",
        0,
        sui_id_core::session::SessionAudience::Any,
        None,
    )
    .await
    .expect("admin login");
    assert!(
        matches!(
            login_outcome,
            sui_id_core::session::LoginOutcome::MfaRequired { .. }
        ),
        "the seeded admin holds a factor, so a correct password must ask for it"
    );

    // u1 exists, alice and bob do NOT.
    let _u1 = sui_id_store::repos::users::find_by_username(&db, "u1")
        .await
        .expect("u1 exists");
    let alice = sui_id_store::repos::users::find_by_username(&db, "alice").await;
    assert!(
        alice.is_err(),
        "alice should not exist when TOML supplies users"
    );

    // First client is public (PKCE-only): no secret.
    assert_eq!(outcome.clients.len(), 2);
    assert!(outcome.clients[0].client_secret.is_none());
    // Second client has the supplied secret.
    assert_eq!(
        outcome.clients[1].client_secret.as_deref(),
        Some("api-secret-strong")
    );
}

/// Pinning the dev DB to a path, first use: no file exists yet, so
/// there is nothing to protect -- `open_dev_db` creates it and stamps
/// it with the dev-mode mark (RFC 097 stage 3 fix 1).
#[tokio::test]
async fn dev_mode_pinned_db_creates_and_marks_a_fresh_file() {
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev.sqlite");
    assert!(!path.exists());

    let db = open_dev_db(Some(&path)).await.expect("open with path");
    drop(db);
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > 0, "expected a real SQLite file, size = {size}");
    assert!(
        sui_id_store::dev_mode_marker::path_has_dev_mode_mark(&path),
        "a file dev just created must carry its own mark"
    );
}

/// Restarting on the same path: the mark from the first run lets the
/// second one truncate and recreate the file, rather than refusing
/// it. This is the fault table's item 3 at the library level -- the
/// CLI-level twin, `dev_db_cli_reopens_its_own_file_after_being_killed`
/// below, additionally crashes the first run instead of dropping it
/// cleanly, which is the only way to leave data in a `-wal` sibling
/// for the second run's mark check to have to see through.
#[tokio::test]
async fn dev_mode_pinned_db_reopens_its_own_marked_file() {
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev.sqlite");

    let db = open_dev_db(Some(&path)).await.expect("first open");
    drop(db);
    let db = open_dev_db(Some(&path))
        .await
        .expect("a second open of dev's own file must succeed, not refuse");
    drop(db);
}

/// RFC 097 stage 3 fix 1, fault table item 4: an empty file is
/// accepted without the mark check -- there is nothing in it dev
/// could be deleting.
#[tokio::test]
async fn dev_mode_pinned_db_accepts_an_empty_file() {
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev.sqlite");
    std::fs::write(&path, b"").expect("pre-create empty file");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);

    let db = open_dev_db(Some(&path))
        .await
        .expect("an empty file must be accepted");
    drop(db);
}

/// RFC 097 stage 3 fix 1, fault table item 1: "dev deletes only what
/// dev made" -- a plain file, and a real sui-id database that `dev`
/// never marked (as one `setup` made would be), are both refused and
/// left byte for byte unchanged.
#[tokio::test]
async fn dev_mode_pinned_db_refuses_a_foreign_file_unchanged() {
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");

    let text_path = dir.path().join("notes.txt");
    std::fs::write(&text_path, b"do not delete me").expect("pre-create text file");
    let before = std::fs::read(&text_path).expect("read before");
    let err = open_dev_db(Some(&text_path))
        .await
        .map(|_| ())
        .expect_err("a plain file dev never made must be refused");
    assert!(
        err.to_string()
            .contains("has no mark that `sui-id dev` made it"),
        "expected the refusal's own text, got: {err}"
    );
    let after = std::fs::read(&text_path).expect("read after");
    assert_eq!(
        before, after,
        "a refused file must be left byte for byte unchanged"
    );

    let db_path = dir.path().join("made-by-setup.sqlite");
    {
        let key = sui_id_store::crypto::MasterKey::generate();
        let db = sui_id_store::db::Database::open(&db_path, key).expect("open a real database");
        drop(db);
    }
    let before = std::fs::read(&db_path).expect("read before");
    let err = open_dev_db(Some(&db_path))
        .await
        .map(|_| ())
        .expect_err("a database dev never marked must be refused");
    assert!(
        err.to_string()
            .contains("has no mark that `sui-id dev` made it"),
        "expected the refusal's own text, got: {err}"
    );
    let after = std::fs::read(&db_path).expect("read after");
    assert_eq!(
        before, after,
        "a refused database must be left byte for byte unchanged"
    );
}

/// Review correction: "empty" was a length of 0, which a named pipe
/// also reports without holding any data -- a pipe at `PATH` would
/// have been deleted and replaced by a database. The check must also
/// require a regular file, and (found while writing this test) the
/// mark check itself must never run on a non-regular file either:
/// `path_has_dev_mode_mark` opens `path` through a real connection,
/// and opening a FIFO with no peer blocks. The `tokio::time::timeout`
/// below does not actually bound that: the open happens inside a
/// synchronous call that never yields, so the runtime's own timer
/// never gets polled until it returns -- which, for a FIFO, is never.
/// Measured directly: planting the fault this test guards against
/// hung the process; an external `timeout` was needed to kill it,
/// confirmed once, not kept as part of this test. The real protection
/// is `open_dev_db` never calling the mark check on a non-regular
/// file at all.
/// Mutation: remove the regular-file condition on `has_mark` (not on
/// `is_empty_regular_file` -- that one alone cannot reach the mark
/// check for a pipe either way).
#[tokio::test]
async fn dev_mode_pinned_db_refuses_an_empty_named_pipe_unchanged() {
    use std::os::unix::fs::FileTypeExt;
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");
    let pipe_path = dir.path().join("dev.sqlite");
    let status = std::process::Command::new("mkfifo")
        .arg(&pipe_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");
    assert_eq!(
        std::fs::metadata(&pipe_path).expect("stat the pipe").len(),
        0,
        "a fresh named pipe reports length 0, same as an empty regular file"
    );

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        open_dev_db(Some(&pipe_path)),
    )
    .await
    .expect("open_dev_db must not block trying to open the pipe itself")
    .map(|_| ());
    let err = result.expect_err("a named pipe must be refused, not treated as empty");
    assert!(
        err.to_string()
            .contains("has no mark that `sui-id dev` made it"),
        "expected the refusal's own text, got: {err}"
    );
    assert!(
        std::fs::symlink_metadata(&pipe_path)
            .expect("stat the pipe after")
            .file_type()
            .is_fifo(),
        "the pipe must still be a pipe -- not deleted and replaced"
    );
}

/// RFC 097 stage 3 fix 1, fault table item 2, through the real
/// binary: a foreign file at `--db PATH` is refused before anything
/// is seeded or listens -- the refusal's own text on stderr, a
/// non-zero exit, and the seed summary never printed.
#[test]
fn dev_db_cli_refuses_a_foreign_file_before_listening() {
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().expect("tmpdir");
    let db_path = dir.path().join("notes.txt");
    std::fs::write(&db_path, b"do not delete me").expect("pre-create");

    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_sui-id"))
            .args(["dev", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db_path)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sui-id dev --db"),
    );
    let status = wait_for_dev_bind_refusal(&mut child.0);
    let stdout = read_to_string_from(&mut child.0.stdout);
    let stderr = read_to_string_from(&mut child.0.stderr);

    assert!(
        !status.success(),
        "a foreign --db file must refuse, not start: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("has no mark that `sui-id dev` made it"),
        "expected the refusal's own text in stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains("OIDC discovery") && !stdout.contains("Admin console"),
        "the seed summary must never print once --db is refused: {stdout}"
    );
    assert_eq!(
        std::fs::read(&db_path).expect("read after"),
        b"do not delete me",
        "the refused file must be left unchanged"
    );
}

/// RFC 097 stage 3 fix 1, fault table item 3, through the real
/// binary: a `dev --db PATH` run that is killed rather than exiting
/// cleanly leaves the real data sitting in `PATH-wal`, with the main
/// file as small as SQLite's own empty-database header -- a mark
/// check against the main file's raw bytes alone would find nothing
/// and refuse. A second run at the same path must still see the mark
/// (through a real SQLite connection, which merges the `-wal` back
/// in) and succeed.
#[test]
fn dev_db_cli_reopens_its_own_file_after_being_killed() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn spawn_dev(db_path: &std::path::Path, dir: &std::path::Path) -> std::process::Child {
        Command::new(env!("CARGO_BIN_EXE_sui-id"))
            .args(["dev", "--bind", "127.0.0.1:0", "--db"])
            .arg(db_path)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sui-id dev --db")
    }

    fn wait_for_seed_summary(stderr: &mut impl std::io::Read) -> String {
        let mut buf = [0u8; 4096];
        let mut text = String::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if text.contains("Admin console:") {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "dev mode never finished printing its seed summary: stderr={text}"
            );
            if let Ok(n) = stderr.read(&mut buf)
                && n > 0
            {
                text.push_str(&String::from_utf8_lossy(&buf[..n]));
                continue;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let dir = tempfile::tempdir().expect("tmpdir");
    let db_path = dir.path().join("dev.sqlite");

    let mut first = spawn_dev(&db_path, dir.path());
    let mut first_stderr = first.stderr.take().expect("piped stderr");
    wait_for_seed_summary(&mut first_stderr);
    // An unclean kill, not `first.wait()` -- a clean exit would let
    // SQLite checkpoint the WAL back into the main file on close,
    // which would not exercise the fault this test is for.
    first.kill().expect("kill first run");
    first.wait().expect("reap first run");

    let mut second = KillOnDrop(spawn_dev(&db_path, dir.path()));
    let mut second_stderr = second.0.stderr.take().expect("piped stderr");
    let stderr_text = wait_for_seed_summary(&mut second_stderr);
    assert!(
        !stderr_text.contains("has no mark that `sui-id dev` made it"),
        "a second start on dev's own (killed) file must not refuse: {stderr_text}"
    );
}

/// resolve_seed: TOML overrides defaults, flag overrides apply
/// on top.
#[tokio::test]
async fn dev_mode_resolve_seed_applies_priority() {
    use sui_id::dev_mode::{DevFlagOverrides, resolve_seed};

    let toml = r#"
[admin]
username = "admin-from-toml"
password = "toml-pw-strong"
"#;
    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev-seed.toml");
    std::fs::write(&path, toml).expect("write");

    let (seed, source) = resolve_seed(
        Some(&path),
        DevFlagOverrides {
            admin_password: Some("flag-overrides-toml".into()),
            client_secret: None,
        },
    )
    .expect("resolve");
    // TOML supplied the username; flag overrode the password.
    assert_eq!(seed.admin.username, "admin-from-toml");
    assert_eq!(seed.admin.password, "flag-overrides-toml");
    assert!(source.contains("TOML"));
}

/// RFC 149 Q3b §7 item 3: dev mode's seeding writes `hibp_mode = off`
/// directly — the three dev-mode texts ("HIBP off") were false before
/// this, since nothing wrote it and the column's own default is
/// `warn`.
#[tokio::test]
async fn dev_mode_seed_stores_hibp_mode_off() {
    use sui_id::dev_mode::{DevSeed, apply_seed, open_dev_db};

    let db = open_dev_db(None).await.expect("open in-memory dev db");
    let setup_token = "test-dev-setup-token";
    let seed = DevSeed::default();
    let clock = sui_id_core::time::system_clock();
    let _outcome = apply_seed(&db, &clock, setup_token, &seed)
        .await
        .expect("apply_seed");

    let settings = sui_id_store::repos::server_settings::get(&db)
        .await
        .expect("settings");
    assert_eq!(settings.hibp_mode, sui_id_store::models::HibpMode::Off);
}

/// RFC 155 series check (2026-12-17), F15's D6 row: the seeded factor is
/// no good to an administrator stepping into a fresh dev instance for
/// the first time unless the secret printed at startup -- taken from
/// `seed_summary_lines` itself (RFC 155 F28), not from
/// `DEV_ADMIN_TOTP_SECRET_B32` directly, so a summary that printed the
/// wrong secret (or none) would fail this test instead of passing it
/// unnoticed -- actually computes a code the real sign-in accepts,
/// through the real HTTP login (not the pure `login_with_mfa` check
/// the other tests here use), reaching the console afterward.
#[tokio::test]
async fn dev_mode_printed_secret_completes_sign_in_and_reaches_the_console() {
    use super::common::{app_over_db, login_with_totp};
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use sui_id::build_router;
    use sui_id::dev_mode::{DevSeed, SeedOutcome, apply_seed, open_dev_db, seed_summary_lines};
    use tower::ServiceExt;

    let db = open_dev_db(None).await.expect("open in-memory dev db");
    let setup_token = "test-dev-setup-token";
    let seed = DevSeed::default();
    let clock = sui_id_core::time::system_clock();
    let outcome: SeedOutcome = apply_seed(&db, &clock, setup_token, &seed)
        .await
        .expect("apply_seed");

    let printed_secret = seed_summary_lines(&seed, &outcome, "127.0.0.1:0")
        .await
        .iter()
        .find_map(|line| line.strip_prefix("admin totp (base32)\t"))
        .expect("the summary prints the admin totp (base32) line")
        .to_owned();

    let (state, _mailer) = app_over_db(db);
    let session = login_with_totp(
        &state,
        &seed.admin.username,
        &seed.admin.password,
        &printed_secret,
    )
    .await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get /admin");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the seeded admin, having stepped up with the printed secret, reaches the console"
    );
}

/// Kills the child on drop, including on a panic unwinding through the
/// test that owns one -- used by every test here that spawns a real
/// `sui-id` process and might fail before it exits on its own.
struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// RFC 097 stage 2, part 5 review (fix-round-1 acceptance), item 5: with
/// `confirm_external_bind`'s own check removed (the fault these two
/// tests are mutation-proofs for), the server actually starts listening
/// on `--bind 0.0.0.0:0`, so a plain `.output()`/`.wait_with_output()`
/// wait would hang forever rather than fail with any signal. Polls
/// `try_wait` with a bounded deadline instead; on the fault, `child`'s
/// own `KillOnDrop` reaps the still-running process when the `assert!`
/// below panics.
fn wait_for_dev_bind_refusal(child: &mut std::process::Child) -> std::process::ExitStatus {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the server started: no refusal within the deadline"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn read_to_string_from(stream: &mut Option<impl std::io::Read>) -> String {
    let mut buf = String::new();
    if let Some(s) = stream {
        let _ = std::io::Read::read_to_string(s, &mut buf);
    }
    buf
}

/// RFC 097 stage 2 fix round 1, item 1 (secrets): the claim that dev
/// mode's seeded credentials reach no `tracing::` call was cited against
/// tests that never captured a log stream at all -- a planted
/// `tracing::info!` of the seeded TOTP secret turned none of them red.
/// `init_tracing`'s console layer always writes to stdout (`startup.rs`'s
/// own doc comment), independent of `[log] file`, so capturing the real
/// child process's stdout is enough to see any such call would have
/// reached. Measured against a distinctive, operator-chosen admin
/// password (the default `"admin"` would be too common a substring to
/// prove anything) and the freshly-generated TOTP secret the seed summary
/// itself prints.
#[test]
fn dev_mode_seeded_secrets_reach_only_the_seed_summary_on_stderr_never_stdout() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    const MARKER_PASSWORD: &str = "r097-fix-round-1-probe-pw-9f3c2a";

    let dir = tempfile::tempdir().expect("tmpdir");
    let stdout_path = dir.path().join("stdout");
    let stderr_path = dir.path().join("stderr");
    let _server = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_sui-id"))
            .args([
                "dev",
                "--bind",
                "127.0.0.1:0",
                "--admin-password",
                MARKER_PASSWORD,
            ])
            .current_dir(dir.path())
            .stdout(std::fs::File::create(&stdout_path).expect("stdout file"))
            .stderr(std::fs::File::create(&stderr_path).expect("stderr file"))
            .spawn()
            .expect("spawn sui-id dev"),
    );

    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
    let start = Instant::now();
    let stderr_text = loop {
        let text = read(&stderr_path);
        if text.contains("Admin console:") {
            break text;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "dev mode never finished printing its seed summary: stderr={text}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // Give the console (tracing) layer a moment to flush the "sui-id
    // (dev mode) listening" line that follows the seed summary -- the
    // one line we *expect* to see on stdout, proving stdout is actually
    // being read, not merely empty because nothing has run yet.
    let stdout_text = {
        let start = Instant::now();
        loop {
            let text = read(&stdout_path);
            if text.contains("listening") || start.elapsed() > Duration::from_secs(5) {
                break text;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let totp_secret = stderr_text
        .lines()
        .find_map(|l| l.strip_prefix("admin totp (base32)\t"))
        .expect("the summary prints the admin totp (base32) line")
        .to_owned();

    assert!(
        stderr_text.contains(MARKER_PASSWORD),
        "the designated seed-summary line must carry the password: {stderr_text}"
    );
    assert!(
        !stdout_text.contains(MARKER_PASSWORD),
        "the admin password must never reach stdout (tracing): {stdout_text}"
    );
    assert!(
        !stdout_text.contains(&totp_secret),
        "the TOTP secret must never reach stdout (tracing): {stdout_text}"
    );
}

/// RFC 097 stage 2 fix round 1, item 1: `confirm_external_bind` is a
/// door, not a warning. Through the real `sui-id` binary (the cited
/// evidence before this fix, `dev_flag_alias_prints_notice_and_actually_starts`,
/// binds `127.0.0.1` and never reaches this function at all), a
/// non-loopback `--bind` with stdin closed (no terminal, the
/// non-interactive case the doc comment names) must refuse before the
/// seed is applied or anything listens -- never print the seed summary
/// or OIDC discovery banner that only `serve_dev`'s later lines produce.
///
/// RFC 097 stage 2, part 5 review, item 5: with the door's own check
/// removed, the process keeps running (listening), so the wait below
/// is bounded (`wait_for_dev_bind_refusal`) rather than the plain
/// `.output()` this test used before -- that call would otherwise
/// block forever on the fault, hanging CI with no signal of what
/// failed.
#[test]
fn dev_bind_externally_with_closed_stdin_refuses_before_listening() {
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().expect("tmpdir");
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_sui-id"))
            .args(["dev", "--bind", "0.0.0.0:0"])
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sui-id dev --bind 0.0.0.0:0"),
    );
    let status = wait_for_dev_bind_refusal(&mut child.0);
    let stdout = read_to_string_from(&mut child.0.stdout);
    let stderr = read_to_string_from(&mut child.0.stderr);

    assert!(
        !status.success(),
        "a non-loopback bind with no confirmation must refuse, not start: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("aborted (no 'yes' confirmation for non-loopback dev-bind)"),
        "expected the refusal's own text in stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains("OIDC discovery") && !stdout.contains("Admin console"),
        "the seed summary must never print once the bind is refused: {stdout}"
    );
}

/// Same door, the interactive case: the operator is asked and types
/// anything other than `yes` -- here, literally `no`. Bounded the same
/// way, and for the same reason (review item 5).
#[test]
fn dev_bind_externally_with_stdin_no_refuses_before_listening() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().expect("tmpdir");
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_sui-id"))
            .args(["dev", "--bind", "0.0.0.0:0"])
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sui-id dev --bind 0.0.0.0:0"),
    );
    child
        .0
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(b"no\n")
        .expect("write 'no' to stdin");
    let status = wait_for_dev_bind_refusal(&mut child.0);
    let stdout = read_to_string_from(&mut child.0.stdout);
    let stderr = read_to_string_from(&mut child.0.stderr);

    assert!(
        !status.success(),
        "typing 'no' at the confirmation must refuse, not start: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("aborted (no 'yes' confirmation for non-loopback dev-bind)"),
        "expected the refusal's own text in stderr, got: {stderr}"
    );
}
