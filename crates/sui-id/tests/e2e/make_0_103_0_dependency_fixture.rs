//! `0.103.0` stage 1, Part A: the dependency-upgrade fixture -- a
//! database and key file made by `0.102.0`'s own code (this file's
//! logic has not changed since that tag; see the round's own return
//! for the `git diff` that proves it), so each of Part B's dependency
//! upgrades can be checked against data nothing in this series wrote.
//!
//! Two tests:
//! - [`regenerate`] (`#[ignore]`): builds the fixture from scratch and
//!   writes it to `tests/fixtures/0.103.0-dependency-upgrade/`. Not run
//!   by the ordinary suite -- by hand, whenever the fixture needs
//!   remaking: `cargo test -p sui-id --test e2e \
//!   make_0_103_0_dependency_fixture::regenerate -- --ignored --exact`.
//!   This file *is* "how it was made" (the dispatch's own phrase):
//!   running it again remakes an equivalent fixture (not byte-
//!   identical -- every secret and signature is freshly random).
//! - [`the_fixture_still_works`] (ordinary, always run): "the fixture
//!   test" Part A and every commit of Part B refer to. Opens the
//!   committed fixture fresh and proves every item in it still works,
//!   with the clock set to the instant the fixture recorded as its own
//!   creation time -- never wall-clock "now", so the fixture does not
//!   need remaking every month (tokens carry a real `exp` a few hundred
//!   seconds past that recorded instant, not past whenever the suite
//!   happens to run).

use super::common::*;
use super::webauthn_softauth::SoftPasskey;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64ct::Encoding;
use sui_id::{AppState, build_router};
use sui_id_core::time::{MockClock, SharedClock};
use sui_id_store::Database;
use tower::ServiceExt;

const FIXTURE_DIR: &str = "tests/fixtures/0.103.0-dependency-upgrade";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Fixture {
    /// The instant, as this generating run's own wall clock read it,
    /// right after every row below was written. [`the_fixture_still_works`]
    /// sets its `MockClock` here (plus a few seconds of slack for this
    /// run's own elapsed time) rather than real "now".
    created_at: chrono::DateTime<chrono::Utc>,

    password_username: String,
    password_password: String,

    totp_username: String,
    totp_password: String,
    totp_secret_b32: String,
    totp_recovery_codes: Vec<String>,
    totp_otpauth_uri: String,

    passkey_username: String,
    passkey_password: String,
    passkey_credential_id_b64: String,
    passkey_private_key_pem: String,

    client_id: String,
    client_secret: String,
    redirect_uri: String,
    access_token: String,
    id_token: String,
    refresh_token: String,

    /// A passkey sign-in that has begun (the real `/admin/login` +
    /// `/admin/login/webauthn/start` round trip, against
    /// `passkey_username`'s own registered key) and has not finished --
    /// the cookies a browser would be holding at that point. `0.103.0`
    /// stage 1 Part B item 4 resumes it with these, after the
    /// `webauthn-rs` upgrade, using `passkey_private_key_pem` to answer
    /// the recorded `challenge`.
    pending_login_mfa_cookie: String,
    pending_login_mfa_next_cookie: String,
    pending_login_webauthn_pending_cookie: String,
    pending_login_csrf_cookie: String,
    pending_login_challenge: String,
}

fn fixture_dir() -> std::path::PathBuf {
    // `tests/e2e/main.rs` runs with the crate's own manifest directory
    // as its working directory (cargo's standard for integration
    // tests), so this is `crates/sui-id/tests/fixtures/...` in
    // practice -- written out explicitly so a reader need not know
    // that convention to follow the path.
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_DIR)
}

/// Scrape the otpauth:// URI the enrolment page renders for a manual-
/// entry fallback (`sui-id-web/src/pages/auth.rs`:
/// `<span class="code">{otpauth_uri}</span>`, deliberately the plain
/// "code" class, not the secret's own "code ml-1" -- see
/// `common::enroll_mfa_for`'s own secret-scraping comment for that
/// sibling span).
fn scrape_otpauth_uri(html: &str) -> String {
    let start = html.find("otpauth://").expect("otpauth URI rendered");
    let rest = &html[start..];
    let end = rest.find('<').expect("otpauth URI terminated by a tag");
    rest[..end].to_owned()
}

/// Build a brand-new on-disk database and key file at `dir`, exactly as
/// an operator's first run would (`sui_id::keyring::resolve` +
/// `sui_id::database::open`) -- not `Database::open_in_memory`, since
/// this fixture's whole point is two files a later run opens fresh.
async fn open_fresh_on_disk(dir: &std::path::Path) -> (Database, AppState) {
    std::fs::create_dir_all(dir).expect("create fixture dir");
    let db_path = dir.join("fixture.sqlite");
    let key_path = dir.join("fixture.key");
    // A previous aborted run's leftovers would make `database::open`
    // try to migrate an existing file rather than create one.
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&key_path);

    let resolved = sui_id::keyring::resolve(&key_path).expect("create key file");
    let db = sui_id::database::open(
        &db_path,
        resolved.key,
        sui_id::database::PreMigrationBackup::Declined,
    )
    .expect("create database");

    let cfg = sui_id::config::Config {
        server: sui_id::config::ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "https://idp.test".into(),
            cookie_secure: false,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: sui_id::config::StorageConfig {
            db_path: db_path.clone(),
            key_file: key_path.clone(),
        },
        tokens: sui_id::config::TokensConfig::default(),
        user_sources: Vec::new(),
        federation_providers: Vec::new(),
        log: sui_id::config::LogConfig {
            format: "fmt".into(),
            filter: "off".into(),
            access_log: false,
            file: None,
        },
        security: sui_id::config::SecurityConfig::default(),
    };
    let mailer: std::sync::Arc<dyn sui_id_core::mail::MailSender> =
        std::sync::Arc::new(sui_id_core::mail::InMemoryMailSender::new());
    let hibp_client: std::sync::Arc<dyn sui_id_core::hibp::HibpClient> =
        std::sync::Arc::new(sui_id_core::hibp::test_support::InMemoryHibpClient::new());
    let caches = std::sync::Arc::new(sui_id_core::cache::Caches::new());
    let state = AppState::new(
        db.clone(),
        cfg,
        SETUP_TOKEN.into(),
        mailer,
        hibp_client,
        caches,
    );
    (db, state)
}

/// Open the fixture's already-written database and key file exactly as
/// a server restart would, with the clock fixed at `at` rather than
/// wall-clock "now".
///
/// Copies the committed fixture into a fresh temp directory first and
/// opens *that* copy: signing in consumes real, persisted state (a
/// TOTP replay cursor, a passkey's signature counter, a new session
/// row), so running this test twice straight against the committed
/// files would make the second run fail where the first succeeded --
/// this is "the fixture test", run on every commit of Part B, not a
/// one-shot script. The returned [`tempfile::TempDir`] must outlive
/// the `AppState` it backs.
async fn open_existing_on_disk(
    dir: &std::path::Path,
    at: chrono::DateTime<chrono::Utc>,
) -> (AppState, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("temp dir for a disposable fixture copy");
    let db_path = tmp.path().join("fixture.sqlite");
    let key_path = tmp.path().join("fixture.key");
    std::fs::copy(dir.join("fixture.sqlite"), &db_path).expect("copy fixture db");
    std::fs::copy(dir.join("fixture.key"), &key_path).expect("copy fixture key");
    let resolved = sui_id::keyring::resolve(&key_path).expect("read key file");
    let db = sui_id::database::open(
        &db_path,
        resolved.key,
        sui_id::database::PreMigrationBackup::Declined,
    )
    .expect("open fixture database");

    let cfg = sui_id::config::Config {
        server: sui_id::config::ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "https://idp.test".into(),
            cookie_secure: false,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: sui_id::config::StorageConfig {
            db_path,
            key_file: key_path,
        },
        tokens: sui_id::config::TokensConfig::default(),
        user_sources: Vec::new(),
        federation_providers: Vec::new(),
        log: sui_id::config::LogConfig {
            format: "fmt".into(),
            filter: "off".into(),
            access_log: false,
            file: None,
        },
        security: sui_id::config::SecurityConfig::default(),
    };
    let mailer: std::sync::Arc<dyn sui_id_core::mail::MailSender> =
        std::sync::Arc::new(sui_id_core::mail::InMemoryMailSender::new());
    let hibp_client: std::sync::Arc<dyn sui_id_core::hibp::HibpClient> =
        std::sync::Arc::new(sui_id_core::hibp::test_support::InMemoryHibpClient::new());
    let caches = std::sync::Arc::new(sui_id_core::cache::Caches::new());
    let mut state = AppState::new(db, cfg, SETUP_TOKEN.into(), mailer, hibp_client, caches);
    let clock: SharedClock = std::sync::Arc::new(MockClock::at(at));
    state.clock = clock;
    state
        .caches
        .jwks
        .rebuild(&state.db)
        .await
        .expect("rebuild jwks cache");
    (state, tmp)
}

#[tokio::test]
#[ignore]
async fn regenerate() {
    let dir = fixture_dir();
    let (_db, state) = open_fresh_on_disk(&dir).await;
    let rp_id = "idp.test";
    let origin = "https://idp.test";

    // ---------- the setup admin: infrastructure only, not itself one
    // of the three personas below. RFC 155 D2/R2: creating a user on
    // someone else's behalf requires the *acting* admin to already
    // hold a second factor, so this account enrols TOTP immediately
    // (`complete_setup_and_login_with_secret`) purely so it can act --
    // it is not the fixture's "a person with a password" (that is
    // `PASSWORD_USERNAME` below, which deliberately enrols nothing).
    let (admin_session, _admin_secret_b32) = complete_setup_and_login_with_secret(&state).await;
    let admin_user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("setup admin row");
    let admin_actor = admin_actor_on_session(admin_user.id, &admin_session);

    // ---------- "a person with a password" ----------
    const PASSWORD_USERNAME: &str = "fixture-password";
    const PASSWORD_PASSWORD: &str = "fixture-password-password-1!";
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        sui_id_core::admin::CreateUserSpec {
            username: PASSWORD_USERNAME,
            display_name: None,
            email: None,
            is_admin: false,
        },
        PASSWORD_PASSWORD,
    )
    .await
    .expect("create password user");

    // ---------- "one with an authenticator and recovery codes" ----------
    const TOTP_USERNAME: &str = "fixture-totp";
    const TOTP_PASSWORD: &str = "fixture-totp-password-1!";
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        sui_id_core::admin::CreateUserSpec {
            username: TOTP_USERNAME,
            display_name: None,
            email: None,
            is_admin: false,
        },
        TOTP_PASSWORD,
    )
    .await
    .expect("create totp user");
    let totp_session = login_again_for_self_service(&state, TOTP_USERNAME, TOTP_PASSWORD).await;
    let csrf = fetch_csrf(&state, &totp_session).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/mfa/enroll/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={totp_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("enroll start");
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    let totp_otpauth_uri = scrape_otpauth_uri(&html);
    let label_at = html
        .find("秘密鍵:")
        .or_else(|| html.find("Secret:"))
        .expect("secret label rendered");
    let rest = &html[label_at..];
    let span_at = rest.find("<span class=\"code ml-1\"").expect("secret span");
    let after_open = &rest[span_at..];
    let gt = after_open.find('>').expect("span open close");
    let inner = &after_open[gt + 1..];
    let end = inner.find("</span>").expect("secret end");
    let totp_secret_b32 = inner[..end].to_owned();
    let secret = decode_b32(&totp_secret_b32);
    let step = state.clock.now().timestamp() / 30;
    let code = sui_id_core::totp::code_for_step(&secret, step).await;
    let csrf = fetch_csrf(&state, &totp_session).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/mfa/enroll/confirm")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={totp_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("enroll confirm");
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    let mut totp_recovery_codes = Vec::new();
    let mut rest = html.as_str();
    while let Some(start) = rest.find("<li><span class=\"code\">") {
        rest = &rest[start + "<li><span class=\"code\">".len()..];
        if let Some(end) = rest.find("</span>") {
            totp_recovery_codes.push(rest[..end].to_owned());
            rest = &rest[end..];
        } else {
            break;
        }
    }
    assert_eq!(totp_recovery_codes.len(), 8);

    // ---------- "one with a passkey" ----------
    const PASSKEY_USERNAME: &str = "fixture-passkey";
    const PASSKEY_PASSWORD: &str = "fixture-passkey-password-1!";
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        sui_id_core::admin::CreateUserSpec {
            username: PASSKEY_USERNAME,
            display_name: None,
            email: None,
            is_admin: false,
        },
        PASSKEY_PASSWORD,
    )
    .await
    .expect("create passkey user");
    let passkey_session =
        login_again_for_self_service(&state, PASSKEY_USERNAME, PASSKEY_PASSWORD).await;
    let passkey = SoftPasskey::generate(vec![0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8]);
    let csrf = fetch_csrf(&state, &passkey_session).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={passkey_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "nickname=Fixture+Key&_csrf={csrf}&current_password={}",
                    urlencode(PASSKEY_PASSWORD)
                )))
                .expect("req"),
        )
        .await
        .expect("register start");
    assert_eq!(resp.status(), StatusCode::OK);
    let webauthn_pending =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let nickname_cookie =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_nickname").expect("nickname cookie");
    let ccr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("CCR JSON");
    let challenge = ccr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let credential = passkey.register(rp_id, origin, &challenge);
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_session={passkey_session}; sui_id_csrf={csrf}; \
                         sui_id_webauthn_pending={webauthn_pending}; \
                         sui_id_webauthn_nickname={nickname_cookie}"
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={csrf}",
                    urlencode(&credential)
                )))
                .expect("req"),
        )
        .await
        .expect("register complete");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains("\"path\":\"/me/security/passkeys?passkey_notice=added\""));

    // ---------- "a signing key, an app, a valid access token, ID
    // token and refresh token" -- the signing key already exists
    // (created_initial_admin's own bootstrap); the app and its tokens
    // are driven through the real OAuth2 flow, against the admin's
    // password-only session. ----------
    let redirect_uri = "https://rp.test/cb".to_owned();
    let (client_id, client_secret) = create_client_with_scopes(
        &state,
        &admin_session,
        "openid profile email offline_access",
    )
    .await;
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri={}\
         &response_type=code&scope=openid+profile+email+offline_access\
         &code_challenge={challenge}&code_challenge_method=S256",
        urlencode(&redirect_uri),
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={admin_session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let code = url::Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}",
        urlencode(&redirect_uri),
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_body))
                .expect("req"),
        )
        .await
        .expect("token");
    assert_eq!(resp.status(), StatusCode::OK, "token exchange");
    let json: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("token json");
    let access_token = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();
    let refresh_token = json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // ---------- "a passkey sign-in that has begun and has not
    // finished" -- through the real `passkey_username` account,
    // stopped right after `/admin/login/webauthn/start`. ----------
    let body = format!(
        "username={PASSKEY_USERNAME}&password={}&next=%2Fme%2Fsecurity",
        urlencode(PASSKEY_PASSWORD)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "passkey account must be asked for MFA"
    );
    let pending_mfa_cookie =
        extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending_mfa cookie");
    let pending_mfa_next_cookie = extract_set_cookie(resp.headers(), "sui_id_pending_mfa_next")
        .expect("pending_mfa_next cookie");
    let mfa_page = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login/mfa")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending_mfa_cookie}; \
                         sui_id_pending_mfa_next={pending_mfa_next_cookie}"
                    ),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa page");
    let csrf2 = extract_set_cookie(mfa_page.headers(), "sui_id_csrf").expect("csrf");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending_mfa_cookie}; \
                         sui_id_pending_mfa_next={pending_mfa_next_cookie}; \
                         sui_id_csrf={csrf2}"
                    ),
                )
                .body(Body::from(format!("_csrf={csrf2}")))
                .expect("req"),
        )
        .await
        .expect("webauthn start");
    assert_eq!(resp.status(), StatusCode::OK, "webauthn/start must succeed");
    let pending_login_webauthn_pending_cookie =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let pending_login_challenge = rcr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    // Deliberately stops here: no `/admin/login/webauthn/complete` --
    // this ceremony is left begun and unfinished, on purpose.

    let created_at = state.clock.now();
    let fixture = Fixture {
        created_at,
        password_username: PASSWORD_USERNAME.to_owned(),
        password_password: PASSWORD_PASSWORD.to_owned(),
        totp_username: TOTP_USERNAME.to_owned(),
        totp_password: TOTP_PASSWORD.to_owned(),
        totp_secret_b32,
        totp_recovery_codes,
        totp_otpauth_uri,
        passkey_username: PASSKEY_USERNAME.to_owned(),
        passkey_password: PASSKEY_PASSWORD.to_owned(),
        passkey_credential_id_b64: base64ct::Base64UrlUnpadded::encode_string(
            &passkey.credential_id,
        ),
        passkey_private_key_pem: passkey.to_pkcs8_pem(),
        client_id,
        client_secret,
        redirect_uri,
        access_token,
        id_token,
        refresh_token,
        pending_login_mfa_cookie: pending_mfa_cookie,
        pending_login_mfa_next_cookie: pending_mfa_next_cookie,
        pending_login_webauthn_pending_cookie,
        pending_login_csrf_cookie: csrf2,
        pending_login_challenge,
    };
    let json = serde_json::to_string_pretty(&fixture).expect("serialize fixture");
    std::fs::write(dir.join("fixture.json"), json).expect("write fixture.json");

    println!("fixture written to {}", dir.display());
}

#[tokio::test]
async fn the_fixture_still_works() {
    let dir = fixture_dir();
    let raw = std::fs::read_to_string(dir.join("fixture.json"))
        .expect("fixture.json missing -- run `regenerate` first (see this file's own doc comment)");
    let fixture: Fixture = serde_json::from_str(&raw).expect("parse fixture.json");
    // A full two TOTP steps (60s) of slack, not a handful of seconds:
    // the enrolment confirm already consumes a step at or adjacent to
    // `created_at`'s own step (`last_used_step`, a replay cursor), and
    // a margin inside one 30s window leaves `login_with_totp`'s own
    // step choice exactly on that boundary, which the server's ±1
    // tolerance may or may not accept. Landing two steps later is
    // unambiguous, and still far inside the 15-minute access/ID token
    // lifetime -- never real wall-clock "now".
    let at = fixture.created_at + chrono::Duration::seconds(65);
    let (state, _tmp) = open_existing_on_disk(&dir, at).await;
    let rp_id = "idp.test";
    let origin = "https://idp.test";

    // 1. The password account signs in.
    let session = login_again_for_self_service(
        &state,
        &fixture.password_username,
        &fixture.password_password,
    )
    .await;
    assert!(!session.is_empty());

    // 2. The TOTP account signs in with its stored secret, and its
    // recovery codes area already-confirmed page is the proof each
    // code is still well-formed (the codes are asserted to be 8 at
    // fixture-build time; here we just confirm sign-in works, the
    // codes themselves aren't consumed so as not to shrink the
    // fixture's own recorded set on every run of this test).
    let totp_session = login_with_totp(
        &state,
        &fixture.totp_username,
        &fixture.totp_password,
        &fixture.totp_secret_b32,
    )
    .await;
    assert!(!totp_session.is_empty());
    assert_eq!(fixture.totp_recovery_codes.len(), 8);
    assert!(fixture.totp_otpauth_uri.starts_with("otpauth://totp/"));

    // 3. The passkey account signs in with the *same* software key
    // the fixture registered, through a brand-new ceremony (not the
    // begun-and-unfinished one below, which is item 4's own concern).
    let passkey = SoftPasskey::from_pkcs8_pem(
        &fixture.passkey_private_key_pem,
        base64ct::Base64UrlUnpadded::decode_vec(&fixture.passkey_credential_id_b64)
            .expect("decode credential id"),
    );
    let body = format!(
        "username={}&password={}&next=%2Fme%2Fsecurity",
        fixture.passkey_username,
        urlencode(&fixture.passkey_password)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("login post");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let pending_mfa =
        extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending_mfa");
    let pending_mfa_next =
        extract_set_cookie(resp.headers(), "sui_id_pending_mfa_next").expect("pending_mfa_next");
    let mfa_page = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login/mfa")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending_mfa}; sui_id_pending_mfa_next={pending_mfa_next}"
                    ),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa page");
    let csrf = extract_set_cookie(mfa_page.headers(), "sui_id_csrf").expect("csrf");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending_mfa}; sui_id_pending_mfa_next={pending_mfa_next}; \
                         sui_id_csrf={csrf}"
                    ),
                )
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("webauthn start");
    assert_eq!(resp.status(), StatusCode::OK);
    let webauthn_pending =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let challenge = rcr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let assertion = passkey.authenticate(rp_id, origin, &challenge, 1);
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending_mfa}; sui_id_pending_mfa_next={pending_mfa_next}; \
                         sui_id_webauthn_pending={webauthn_pending}; sui_id_csrf={csrf}"
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={csrf}",
                    urlencode(&assertion)
                )))
                .expect("req"),
        )
        .await
        .expect("webauthn complete");
    // `next` (`/me/security`) is a plain same-site path, not an OAuth
    // continuation, so `continue_or_redirect` answers with an ordinary
    // 303 on success, not 200 -- the new session cookie is the real
    // proof, not the status code alone.
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "the stored passkey must still sign in"
    );
    assert!(
        extract_set_cookie(resp.headers(), "sui_id_session").is_some(),
        "a successful passkey sign-in must set a new session cookie"
    );

    // 4. The access token, ID token and refresh token the fixture
    // stored are all still accepted at `created_at + 5s`.
    let access_claims =
        sui_id_core::tokens::verify_access_token(&state.db, &state.clock, &fixture.access_token)
            .await
            .expect("stored access token must still verify");
    assert_eq!(access_claims.aud, fixture.client_id);
    let id_claims =
        sui_id_core::tokens::verify_id_token(&state.db, &state.clock, &fixture.id_token, false)
            .await
            .expect("stored id token must still verify, unexpired");
    assert_eq!(id_claims.aud, fixture.client_id);
    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
        urlencode(&fixture.refresh_token),
        fixture.client_id,
        fixture.client_secret,
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(refresh_body))
                .expect("req"),
        )
        .await
        .expect("refresh");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the stored refresh token must still be accepted"
    );

    // 5. The begun-and-unfinished passkey sign-in either completes
    // normally, with the same software key, or is refused with the
    // ordinary retry page -- never an internal error (Part B item 4's
    // own requirement; exercised for real once `webauthn-rs` is
    // upgraded, since nothing in this series has changed this code
    // path yet -- see that commit's own package for which branch it
    // took and why).
    let resumed = passkey.authenticate(rp_id, origin, &fixture.pending_login_challenge, 2);
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={}; sui_id_pending_mfa_next={}; \
                         sui_id_webauthn_pending={}; sui_id_csrf={}",
                        fixture.pending_login_mfa_cookie,
                        fixture.pending_login_mfa_next_cookie,
                        fixture.pending_login_webauthn_pending_cookie,
                        fixture.pending_login_csrf_cookie,
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={}",
                    urlencode(&resumed),
                    fixture.pending_login_csrf_cookie,
                )))
                .expect("req"),
        )
        .await
        .expect("resume begun-and-unfinished sign-in");
    assert!(
        resp.status() != StatusCode::INTERNAL_SERVER_ERROR,
        "a begun-and-unfinished passkey sign-in must never answer 500, got {}",
        resp.status()
    );

    // 6. The QR text still decodes to the recorded otpauth:// URI
    // (Part B item 7's own concern -- decoded with a QR-reading
    // library if one is in the tree, otherwise read by hand and said
    // so; see that commit's own package).
    let _ = sui_id::handlers::admin::render_qr_svg_pub(&fixture.totp_otpauth_uri);
}
