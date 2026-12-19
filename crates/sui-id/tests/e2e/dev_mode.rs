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

    let db = open_dev_db(None).expect("open in-memory dev db");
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

    let db = open_dev_db(None).expect("open in-memory dev db");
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

    let db = open_dev_db(None).expect("open");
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

    let db = open_dev_db(None).expect("open");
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

/// Pinning the dev DB to a path: the file is created, and a
/// pre-existing file is truncated each restart.
#[tokio::test]
async fn dev_mode_pinned_db_truncates_existing_file() {
    use sui_id::dev_mode::open_dev_db;

    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("dev.sqlite");
    // Pre-create the file with junk content.
    std::fs::write(&path, b"junk").expect("pre-create");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 4);

    // open_dev_db should remove and re-create.
    let db = open_dev_db(Some(&path)).expect("open with path");
    drop(db);
    // The file now exists and is a real SQLite DB (size > 4 bytes
    // due to the migrations applied at open time).
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > 4, "expected SQLite file, size = {size}");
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

    let db = open_dev_db(None).expect("open in-memory dev db");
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

    let db = open_dev_db(None).expect("open in-memory dev db");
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
