//! Shared test helpers for e2e modules.
//!
//! Lives in its own module file so each themed e2e module
//! (`oidc.rs`, `mfa.rs`, …) can `use super::common::*` without
//! duplicating the boilerplate. Anything used by more than one
//! themed module belongs here; anything used by only one stays
//! co-located with its tests.

#![allow(dead_code)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use sui_id::config::{Config, LogConfig, ServerConfig, StorageConfig, TokensConfig};
use sui_id::{AppState, build_router};
use sui_id_core::actor::{Actor, AdminActor};
use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::models::Role;
use sui_id_store::{Database, crypto::MasterKey};
use tower::ServiceExt;

pub const SETUP_TOKEN: &str = "test-setup-token-do-not-use-in-prod";
pub const USERNAME: &str = "alice";
pub const PASSWORD: &str = "alice-the-tester-password";

/// Build a clean test AppState with an `InMemoryMailSender`.
/// Use [`test_app_with_mailer`] when the test needs to inspect
/// what was sent.
pub fn test_app() -> AppState {
    test_app_with_mailer().0
}

/// Like `test_app` but also returns the in-memory mail sender so
/// the caller can assert on captures.
///
/// RFC 124 D1: spawns a `ForgotPasswordWorker` bound to this state's own
/// mailer, with a short idle tick, so `/forgot-password` tests see the
/// same eventual processing production does — just faster. A test that
/// needs a *different* mailer in the loop (for example, one that gates a
/// send to prove something about ordering) should use [`app_over_db`]
/// directly instead, which spawns no worker of its own, and spawn its own
/// `ForgotPasswordWorker` against whatever `AppState` it builds.
pub fn test_app_with_mailer() -> (
    AppState,
    std::sync::Arc<sui_id_core::mail::InMemoryMailSender>,
) {
    let key = MasterKey::generate();
    let db = Database::open_in_memory(key).expect("open db");
    let (state, mailer) = app_over_db(db);
    spawn_forgot_password_worker(&state);
    (state, mailer)
}

/// Spawn a `ForgotPasswordWorker` against `state`'s own db/clock/mailer, at
/// a test-appropriate idle tick (2ms — fast enough that
/// [`wait_until`]'s few-second timeouts are pure headroom, not a race).
pub fn spawn_forgot_password_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    sui_id_core::forgot_password::ForgotPasswordWorker::new(
        state.db.clone(),
        state.clock.clone(),
        state.mailer.clone(),
        state.issuer().to_owned(),
        std::time::Duration::from_millis(2),
    )
    .spawn()
}

/// The test app over an existing database, for a test that prepared one on
/// disk (for example with an operator command) and wants the HTTP layer over
/// it. Same configuration and stubs as [`test_app_with_mailer`].
pub fn app_over_db(
    db: Database,
) -> (
    AppState,
    std::sync::Arc<sui_id_core::mail::InMemoryMailSender>,
) {
    app_over_db_with_cookie_secure(db, false)
}

/// Like [`app_over_db`], but lets the caller set `cookie_secure`. RFC 097
/// stage 2: the `__Host-` cookie-prefix layer only does anything
/// when this is `true`, and the suite otherwise never exercises that path.
pub fn app_over_db_with_cookie_secure(
    db: Database,
    cookie_secure: bool,
) -> (
    AppState,
    std::sync::Arc<sui_id_core::mail::InMemoryMailSender>,
) {
    let cfg = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "https://idp.test".into(),
            cookie_secure,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: StorageConfig {
            db_path: "/tmp/unused.sqlite".into(),
            key_file: "/tmp/unused.key".into(),
        },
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
    };
    let mailer = std::sync::Arc::new(sui_id_core::mail::InMemoryMailSender::new());
    let mailer_dyn: std::sync::Arc<dyn sui_id_core::mail::MailSender> = mailer.clone();
    // Default HIBP client for tests is a clean (no-breach) in-memory
    // stub. Tests that want to assert breach behaviour use
    // `test_app_with_hibp` instead.
    let hibp_client: std::sync::Arc<dyn sui_id_core::hibp::HibpClient> =
        std::sync::Arc::new(sui_id_core::hibp::test_support::InMemoryHibpClient::new());
    let caches = std::sync::Arc::new(sui_id_core::cache::Caches::new());
    let state = AppState::new(db, cfg, SETUP_TOKEN.into(), mailer_dyn, hibp_client, caches);
    (state, mailer)
}

/// RFC 097 stage 2, fix round 1, §3's own instruction: a stand-in
/// for a real browser, so an existing flow test's body -- written
/// against the plain cookie names every one of its 337 call sites
/// still uses -- can be driven once more with `cookie_secure = true`
/// without touching any of them. It wraps [`build_router`], and
/// translates names only, the same direction a browser does: `__Host-`
/// is added to every one of our cookie names on the way in, and
/// stripped from every one of our cookie names on the way out. Every
/// other attribute (`Secure`, `Path=/`, `Domain`, ...) is left to the
/// real `cookie_prefix` layer inside `build_router`, which still runs,
/// unmocked -- this function only hides the renaming from the caller,
/// the way a browser does.
pub async fn cookie_secure_browser_shim(
    state: &AppState,
    mut req: Request<Body>,
) -> axum::response::Response {
    const OUR_PREFIX: &str = "sui_id_";
    const HOST_PREFIX: &str = "__Host-";
    if let Some(raw) = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    {
        let rewritten: Vec<String> = raw
            .split(';')
            .filter_map(|part| {
                let part = part.trim();
                let (name, value) = part.split_once('=')?;
                Some(if name.starts_with(OUR_PREFIX) {
                    format!("{HOST_PREFIX}{name}={value}")
                } else {
                    part.to_owned()
                })
            })
            .collect();
        if let Ok(v) = axum::http::HeaderValue::from_str(&rewritten.join("; ")) {
            req.headers_mut().insert(header::COOKIE, v);
        }
    }
    let mut resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("service");
    let originals: Vec<axum::http::HeaderValue> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .into_iter()
        .cloned()
        .collect();
    if !originals.is_empty() {
        resp.headers_mut().remove(header::SET_COOKIE);
        for orig in originals {
            let rewritten = orig.to_str().ok().and_then(|s| {
                let (name, rest) = s.split_once('=')?;
                let plain_name = name.strip_prefix(HOST_PREFIX)?;
                Some(format!("{plain_name}={rest}"))
            });
            match rewritten.and_then(|s| axum::http::HeaderValue::from_str(&s).ok()) {
                Some(v) => resp.headers_mut().append(header::SET_COOKIE, v),
                None => resp.headers_mut().append(header::SET_COOKIE, orig),
            };
        }
    }
    resp
}

/// Variant of `test_app_with_mailer` that returns the HIBP stub
/// alongside, so tests can pre-load it with breach plans before
/// running the setup wizard or password change flows.
pub fn test_app_with_hibp() -> (
    AppState,
    std::sync::Arc<sui_id_core::mail::InMemoryMailSender>,
    std::sync::Arc<sui_id_core::hibp::test_support::InMemoryHibpClient>,
) {
    let key = MasterKey::generate();
    let db = Database::open_in_memory(key).expect("open db");
    let cfg = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "https://idp.test".into(),
            cookie_secure: false,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: StorageConfig {
            db_path: "/tmp/unused.sqlite".into(),
            key_file: "/tmp/unused.key".into(),
        },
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
    };
    let mailer = std::sync::Arc::new(sui_id_core::mail::InMemoryMailSender::new());
    let mailer_dyn: std::sync::Arc<dyn sui_id_core::mail::MailSender> = mailer.clone();
    let hibp = std::sync::Arc::new(sui_id_core::hibp::test_support::InMemoryHibpClient::new());
    let hibp_dyn: std::sync::Arc<dyn sui_id_core::hibp::HibpClient> = hibp.clone();
    let caches = std::sync::Arc::new(sui_id_core::cache::Caches::new());
    let state = AppState::new(db, cfg, SETUP_TOKEN.into(), mailer_dyn, hibp_dyn, caches);
    (state, mailer, hibp)
}

pub fn admin_actor_for(user_id: UserId) -> AdminActor {
    Actor::from_session(user_id, Role::Admin, SessionId::new(), true)
        .into_admin()
        .expect("admin actor")
}

/// Create a user **who can sign in**, for a test that needs one.
///
/// RFC 115 makes the product create accounts without a password: the holder
/// chooses it through a recovery link. A test that needs a signed-in-capable
/// target does what the product no longer can. It creates the account through
/// the real, audited U01 (`admin::create_user`, exactly as before) and then
/// writes the credential directly. That second step is a writer of
/// `credentials` outside production code, which is why it lives here, in a
/// test helper, and why `r115_stage2::credentials_writers_are_the_allowlist`
/// scans production sources only.
pub async fn create_user_with_password(
    db: &Database,
    clock: &sui_id_core::time::SharedClock,
    actor: &AdminActor,
    spec: sui_id_core::admin::CreateUserSpec<'_>,
    password: &str,
) -> sui_id_core::errors::CoreResult<sui_id_store::models::UserRow> {
    let row = sui_id_core::admin::create_user(db, clock, actor, spec).await?;
    sui_id_store::repos::credentials::upsert(
        db,
        &sui_id_store::models::CredentialRow {
            user_id: row.id,
            password_hash: sui_id_core::password::hash_password(password)
                .await
                .expect("hash"),
            updated_at: chrono::Utc::now(),
        },
    )
    .await
    .map_err(sui_id_core::errors::CoreError::from)?;
    Ok(row)
}

/// An admin actor bound to the real session `session` (a cookie value).
/// A step-up-gated command re-reads that session in its transaction (RFC
/// 102 B4), so an actor with an invented session id is refused there.
pub fn admin_actor_on_session(user_id: UserId, session: &str) -> AdminActor {
    Actor::from_session(
        user_id,
        Role::Admin,
        session.parse().expect("session id"),
        true,
    )
    .into_admin()
    .expect("admin actor")
}

/// Set the server-settings `hibp_mode` directly. Tests use this
/// to flip between modes without going through the admin settings
/// page.
pub async fn set_hibp_mode(state: &AppState, mode: sui_id_store::models::HibpMode) {
    sui_id_store::repos::server_settings::update_hibp_mode(&state.db, mode, chrono::Utc::now())
        .await
        .expect("update hibp_mode");
}

pub async fn read_body(body: Body) -> Vec<u8> {
    to_bytes(body, 2 * 1024 * 1024)
        .await
        .expect("body")
        .to_vec()
}

pub fn extract_set_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all(header::SET_COOKIE) {
        let raw = v.to_str().ok()?;
        if let Some(rest) = raw.strip_prefix(&format!("{name}=")) {
            let value = rest.split(';').next()?.to_owned();
            return Some(value);
        }
    }
    None
}

pub fn pkce_pair() -> (String, String) {
    let verifier = "verifier-1234567890-abcdef1234567890-XYZ";
    let digest = Sha256::digest(verifier.as_bytes());
    let mut buf = vec![0u8; 64];
    let n = Base64UrlUnpadded::encode(&digest, &mut buf)
        .map(str::len)
        .expect("encode");
    buf.truncate(n);
    let challenge = String::from_utf8(buf).expect("ascii");
    (verifier.to_owned(), challenge)
}

/// A plaintext dynamic-client-registration bearer token in the real,
/// production shape: 32 random bytes, lowercase hex -- exactly what
/// `sui-id admin issue-registration-token` (`cli.rs`) generates. RFC 095
/// M3 stage 1 validates this shape at `POST /oauth2/register`
/// (`dynamic_registration_validation::extract_registration_bearer_token`),
/// so a test fixture in any other shape (the pre-stage-1 convention here
/// was `format!("regtoken-{}", Uuid::new_v4())`) is now rejected before
/// ever reaching the registration-token store, not because the store
/// doesn't have it, but because it never looks like a token the matrix
/// allows a caller to present at all.
pub fn random_registration_token_plaintext() -> String {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("system RNG unavailable");
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// RFC 155 D2: the product's normal state is a console account that holds
/// a second factor, so this -- the fixture nearly every e2e test calls to
/// get an administrator -- is now factor-bearing by default. The one
/// exception is [`complete_setup_and_login_without_second_factor`], for a
/// test whose own point is the no-factor administrator (the architect's
/// stop-report answer, 2026-12-15, §2).
pub async fn complete_setup_and_login(state: &AppState) -> String {
    complete_setup_and_login_with_secret(state).await.0
}

/// Same as [`complete_setup_and_login`], but also returns the TOTP
/// secret (Base32) for a caller that needs to compute further codes
/// (step-up, re-login, and the like).
pub async fn complete_setup_and_login_with_secret(state: &AppState) -> (String, String) {
    let first_session = complete_setup_and_login_without_second_factor(state).await;
    let (secret_b32, _recovery_codes) = enroll_mfa_for(state, &first_session).await;
    // Leave one session: the password-only session the setup wizard
    // itself signed in with is no longer needed once the factor-bearing
    // one below exists, and a fixture that leaves two live sessions for
    // one account is a trap for any test that counts them (RFC 155
    // commit 1's own trap 4).
    if let Ok(id) = first_session.parse() {
        let _ = sui_id_core::session::logout(&state.db, id).await;
    }
    let session = login_with_totp(state, USERNAME, PASSWORD, &secret_b32).await;
    (session, secret_b32)
}

/// The exception to [`complete_setup_and_login`]'s now-normal state: the
/// setup wizard's administrator, signed in, with **no** second factor.
/// For a test whose own point is the no-factor administrator -- a
/// step-up-freshness transition from password-only to stale (RFC 154
/// D1/D3), a factor's own first enrolment, an `amr`/`acr` claim that
/// asserts password-only authentication, or anything RFC 103 D6 /
/// RFC 155 §5.3 ("an administrator with no second factor is told so")
/// still needs to exercise.
pub async fn complete_setup_and_login_without_second_factor(state: &AppState) -> String {
    let router = build_router(state.clone());
    // The 3-step wizard's form lives at /setup/admin and now
    // requires a matching `confirm_password` field. We don't supply
    // an email — empty is treated as None server-side.
    let body = format!(
        "setup_token={SETUP_TOKEN}\
         &username={USERNAME}\
         &display_name=Alice\
         &email=\
         &password={PASSWORD}\
         &confirm_password={PASSWORD}"
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/setup/admin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("setup");
    assert!(
        resp.status() == StatusCode::SEE_OTHER
            || resp.status() == StatusCode::TEMPORARY_REDIRECT
            || resp.status() == StatusCode::FOUND,
        "expected redirect after setup, got {}",
        resp.status()
    );
    state
        .caches
        .jwks
        .rebuild(&state.db)
        .await
        .expect("rebuild jwks cache after setup");
    extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie set")
}

/// Refresh `session`'s step-up freshness to right now (RFC 156 D5: client
/// creation and editing are now step-up-gated, so a test helper that
/// reaches those routes some time after login needs this first, the same
/// direction as [`r102_stage1::make_step_up_stale`] but reversed). Records
/// method `totp`, not `password` -- `password` stops counting the moment
/// the account gains a second factor (RFC 154 D3), and several callers of
/// this helper enrol MFA before creating a client, so `totp` is the one
/// method that counts regardless of the account's current strength.
pub async fn refresh_step_up(state: &AppState, session: &str) {
    // `state.clock`, not wall-clock `Utc::now()` -- several callers of
    // this helper run under a clock advanced or pinned away from real
    // time, and the freshness check it feeds compares against that same
    // clock.
    let now = state.clock.now();
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'totp' WHERE id = ?2",
                rusqlite::params![now, session],
            )?;
            Ok(())
        })
        .await
        .expect("refresh step-up");
}

/// Create a test client. Default `allowed_scopes` is `"openid profile
/// email"` — the create form's own default checkbox state. Use
/// [`create_client_with_scopes`] when a test needs to exercise additional
/// scopes such as `"email"` or `"offline_access"`.
pub async fn create_client(state: &AppState, session_cookie: &str) -> (String, String) {
    // Use empty allowed_scopes so the server uses its own default ("openid profile").
    // This preserves the behaviour of the original helper so existing tests
    // that do not need wider scope continue to work unmodified.
    // Use create_client_with_scopes for tests that need email or offline_access.
    create_client_with_scopes(state, session_cookie, "").await
}

/// Like [`create_client`] but with an explicit `allowed_scopes` policy.
/// Pass a space-separated list; e.g. `"openid profile email"`. RFC 149
/// Q4 rebuilt the create form around per-scope checkboxes and one
/// `redirect_uri_<n>` input per URI (§1, §2) — this translates the
/// same space-separated string callers already passed into that
/// shape, rather than changing every call site.
pub async fn create_client_with_scopes(
    state: &AppState,
    session_cookie: &str,
    allowed_scopes: &str,
) -> (String, String) {
    // RFC 156 D5: `/admin/clients/new` now requires a fresh step-up.
    refresh_step_up(state, session_cookie).await;

    // First, GET the create form to obtain a CSRF cookie + token.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/clients/new")
        .header(header::COOKIE, format!("sui_id_session={session_cookie}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("clients/new GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie set on GET");

    // Empty means "use the form's own default" (profile + email
    // checked, nothing additional) -- the same net scopes the old
    // server-side "openid profile email when left blank" default
    // produced, now chosen on the form instead.
    let (profile, email, offline_access, additional): (bool, bool, bool, Vec<&str>) =
        if allowed_scopes.trim().is_empty() {
            (true, true, false, Vec::new())
        } else {
            let mut profile = false;
            let mut email = false;
            let mut offline_access = false;
            let mut additional = Vec::new();
            for tok in allowed_scopes.split_whitespace() {
                match tok {
                    "openid" => {}
                    "profile" => profile = true,
                    "email" => email = true,
                    "offline_access" => offline_access = true,
                    other => additional.push(other),
                }
            }
            (profile, email, offline_access, additional)
        };

    // Then POST the form with both the cookie and a matching _csrf field.
    let router = build_router(state.clone());
    let mut body = format!(
        "name=test-rp&redirect_uri_0={}&confidential=true&_csrf={csrf}",
        urlencode("https://rp.test/cb"),
    );
    if profile {
        body.push_str("&scope_profile=true");
    }
    if email {
        body.push_str("&scope_email=true");
    }
    if offline_access {
        body.push_str("&scope_offline_access=true");
    }
    if !additional.is_empty() {
        body.push_str(&format!(
            "&additional_scopes={}",
            urlencode(&additional.join(" "))
        ));
    }
    body.push_str("&save=1");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/clients")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session_cookie}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("create client");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected 200 from clients page"
    );
    let body_bytes = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&body_bytes).to_string();
    // The page surfacesthe new client's id+secret as <span class="code">value</span>.
    let mut codes: Vec<String> = Vec::new();
    let mut rest = html.as_str();
    while let Some(start) = rest.find("class=\"code\">") {
        rest = &rest[start + "class=\"code\">".len()..];
        if let Some(end) = rest.find("</span>") {
            codes.push(rest[..end].to_owned());
            rest = &rest[end..];
        } else {
            break;
        }
    }
    assert!(
        codes.len() >= 2,
        "expected client id and secret in HTML, found {codes:?}"
    );
    (codes[0].clone(), codes[1].clone())
}

/// Drive a full authorization-code flow for `client_id` against
/// `session_cookie`'s account and return the resulting ID token.
/// `redirect_uri` must be one of the client's own registered
/// `redirect_uris` -- `"https://rp.test/cb"` for a client made by
/// [`create_client`] or [`create_client_with_scopes`].
pub async fn id_token_for(
    state: &AppState,
    session_cookie: &str,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
) -> String {
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri={}\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
        urlencode(redirect_uri),
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session_cookie}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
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

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}",
        urlencode(redirect_uri),
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    json["id_token"].as_str().expect("id_token").to_owned()
}

/// Create a test client without going through `/admin/clients` at all --
/// the system-principal path `create_client_as_system_principal` already
/// uses for dev/seed data. Some fixtures (an OIDC flow driven by a
/// password-only or otherwise no-factor console account, by design) need
/// a client to exist but have no door-passing admin session to create it
/// with; the admin console is not what they are testing. Same default
/// scopes as [`create_client`].
pub async fn create_client_no_admin(state: &AppState) -> (String, String) {
    let spec = sui_id_core::admin::clients::CreateClientSpec {
        name: "test-rp",
        redirect_uris: &["https://rp.test/cb".to_owned()],
        confidential: true,
        allowed_scopes: "openid profile email",
        post_logout_redirect_uris: &[],
        consent_policy: sui_id_store::models::ConsentPolicy::default(),
        homepage_uri: None,
        privacy_policy_uri: None,
        tos_uri: None,
    };
    let created = sui_id_core::admin::clients::create_client_as_system_principal(
        &state.db,
        &state.clock,
        spec,
        &state.caches,
    )
    .await
    .expect("create client (system principal)");
    (
        created.row.id.to_string(),
        created
            .generated_secret
            .expect("confidential client has a secret"),
    )
}

/// Give `user_id` a confirmed, enabled TOTP secret directly -- RFC 155
/// D7 provisioning, not an enrolment choice, for a fixture that needs a
/// console account to hold a factor partway through (`into_admin`'s own
/// door check reads live state, so this is enough on its own, with no
/// session or sign-in side effect).
pub async fn give_second_factor_directly(state: &AppState, user_id: UserId) {
    sui_id_store::repos::user_totp::upsert_pending(
        &state.db,
        user_id,
        b"e2e-fixture-totp-secret-placeholder",
    )
    .await
    .expect("seed totp");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE user_totp SET enabled = 1 WHERE user_id = ?1",
                [user_id.to_string()],
            )?)
        })
        .await
        .expect("enable seeded totp");
}

/// Fetch a fresh CSRF token from any signed-in GET. The Set-Cookie value
/// is the token; the same value goes in the form's `_csrf` field.
///
/// RFC 155 D2: this used to hit `/admin`, which worked for *any*
/// authenticated session because the CSRF cookie is set on every
/// response (`with_csrf_cookie`), page-agnostic. Once the door started
/// refusing a console account with no factor, that broke the one
/// caller that most needs a CSRF token on exactly such a session --
/// `enroll_mfa_for`, fetching one to *start* enrolling the first
/// factor. `/me/security/overview` is self-service (`CurrentUser`, no
/// console gate) and sets the same cookie, so it works before and
/// after a factor exists.
pub async fn fetch_csrf(state: &AppState, session_cookie: &str) -> String {
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/me/security/overview")
        .header(header::COOKIE, format!("sui_id_session={session_cookie}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("overview GET");
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on overview GET")
}

pub fn utf8_encode(s: &str) -> String {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Helper: enable SMTP so forgot-password / reset-password endpoints
/// stop returning 404. Uses the test mailer that's already wired in.
pub async fn enable_smtp(state: &AppState) {
    use chrono::Utc;
    let now = Utc::now();
    sui_id_store::repos::smtp_config::upsert(
        &state.db,
        &sui_id_store::models::SmtpConfigRow {
            enabled: true,
            host: "smtp.test".into(),
            port: 587,
            tls_mode: sui_id_store::models::SmtpTlsMode::StartTls,
            username: Some("user".into()),
            password_enc: Some(
                sui_id_store::crypto::seal(
                    state.db.key(),
                    b"smtp-pw",
                    sui_id_store::repos::smtp_config::SMTP_PASSWORD_AAD,
                )
                .expect("seal"),
            ),
            from_address: "noreply@example.test".into(),
            from_name: None,
            base_url: "https://idp.test".into(),
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("upsert smtp");
}

/// Set a user's email address and mark it verified in the same call
/// (RFC 101 R3 §6.5: `/forgot-password` sends a link only to a
/// verified address, from 0.97.0, no transition period). Most
/// existing fixtures that give a test user an address are testing
/// something else entirely — a legitimate, eligible user requesting a
/// reset — so they want this, not `users::update_email` alone. A test
/// of the verification gate itself sets the address without calling
/// this.
pub async fn set_email_and_verify(state: &AppState, user_id: UserId, email: &str) {
    let now = chrono::Utc::now();
    sui_id_store::repos::users::update_email(&state.db, user_id, Some(email), now)
        .await
        .expect("set email");
    state
        .db
        .with_conn(move |conn| {
            sui_id_store::repos::users::set_email_verified_within_tx(conn, user_id, now)
        })
        .await
        .expect("mark verified");
}

/// Poll `cond` until it returns `true`, or panic with `msg` once `timeout`
/// elapses.
///
/// RFC 124 D1 moved `/forgot-password`'s per-address work (the lookup, the
/// token, the mail) to a task the handler does not await, so a test
/// observing that work's effect — a captured mail, a token row, an audit
/// event — can no longer assume it is already there the instant the HTTP
/// response returns; it has to wait for it. Keep `timeout` generous: RFC
/// 124's own stage 1 measurement put the slowest branch at well under a
/// millisecond in-process, so a multi-second timeout is pure headroom, not
/// a tuned threshold, and this helper contributes no flakiness of its own.
pub async fn wait_until<F, Fut>(timeout: std::time::Duration, msg: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("{msg}: condition did not become true within {timeout:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// Extract `_csrf` token from rendered HTML. Used by tests that
/// drive form-POSTed flows where the GET-rendered page contains
/// the token as a hidden input.
pub fn extract_csrf_token(html: &str) -> String {
    let needle = "name=\"_csrf\" value=\"";
    let i = html.find(needle).expect("find _csrf input");
    let start = i + needle.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("end of _csrf value");
    rest[..end].to_owned()
}

// ---------- Helpers used by multiple themed modules ----------

/// Look up a `sui_id_csrf` cookie in a response's `Set-Cookie`
/// headers. Equivalent to `extract_set_cookie(headers, "sui_id_csrf")`
/// but kept as a named helper for readability at call sites that
/// only ever care about CSRF.
pub fn extract_csrf_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    extract_set_cookie(headers, "sui_id_csrf")
}

/// `application/x-www-form-urlencoded` percent-encoder, identical
/// to the one used by `utf8_encode` but kept under a more
/// idiomatic name for tests that build login form bodies.
pub fn urlencode(s: &str) -> String {
    utf8_encode(s)
}

/// The TOTP step a caller should submit, for an account whose replay
/// cursor is `last_used_step`: the one chooser every TOTP-submitting
/// helper in this file calls, so a fix to its logic reaches all of them
/// at once (the architect's interim review, 2026-12-16, F1 -- before
/// this function existed, `login_with_totp`, [`login_again_for_admin`]
/// and `r152_q6c_select_account.rs`'s own `sign_in_as` each picked a
/// step their own way).
///
/// The server accepts `its_own_now_step - 1 ..= its_own_now_step + 1`
/// (RFC 6238's drift window, `sui-id-core/src/authn/totp.rs`) and only a
/// step strictly past `last_used_step`. Between this function reading
/// `state.clock` and the server reading it again when the code arrives,
/// at most one 30-second boundary should ever pass -- but picking
/// `now_step - 1` does not survive even that one crossing: if the
/// server's own read has already moved to `now_step + 1`, its window
/// becomes `now_step ..= now_step + 2`, which `now_step - 1` has already
/// fallen out of, and the submission is refused. Starting the search at
/// `now_step` instead survives exactly one forward crossing, because the
/// server's window always still contains the step this function is
/// looking at or the one right after it. Never choose `now_step - 1`.
///
/// Picks the smallest acceptable step; if none is free in the current
/// window (the replay cursor is at or past `now_step + 1`), waits in
/// bounded increments for the next one rather than submit a code the
/// server can never accept.
pub async fn choose_totp_step(state: &AppState, last_used_step: i64) -> i64 {
    let mut attempts = 0;
    loop {
        let now_step = state.clock.now().timestamp() / 30;
        if let Some(step) = (now_step..=now_step + 1).find(|s| *s > last_used_step) {
            return step;
        }
        attempts += 1;
        assert!(
            attempts < 80,
            "choose_totp_step: no acceptable TOTP step after 40s -- \
             state.clock isn't advancing (a pinned MockClock?)"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Issue a fresh session for the given username/password by hitting
/// `/admin/login` directly. The bootstrap helper already does the
/// setup wizard; this is the path tests use to add a *parallel*
/// session under the same identity (e.g. for testing concurrent
/// session caps and revoke-others flows). RFC 155 D2: the bootstrap
/// administrator holds a factor by default now, so this follows the
/// `/admin/login/mfa` challenge itself when the login redirects there --
/// looking the account's own confirmed TOTP secret up in the database
/// directly (no caller-supplied secret needed, so every existing caller
/// keeps working unchanged).
pub async fn login_again_for_admin(state: &AppState, username: &str, password: &str) -> String {
    use sui_id_core::totp;

    let body = format!(
        "username={}&password={}",
        urlencode(username),
        urlencode(password)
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
        .expect("login");
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().expect("utf8");
        if let Some(rest) = s.strip_prefix("sui_id_session=") {
            return rest.split(';').next().unwrap_or("").to_owned();
        }
    }
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    if !location.ends_with("/admin/login/mfa") {
        panic!(
            "login_again_for_admin: no session cookie set, no MFA redirect either (got {location})"
        );
    }
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa")
        .expect("login_again_for_admin: pending-mfa cookie set");
    let user = sui_id_store::repos::users::find_by_username(&state.db, username)
        .await
        .expect("login_again_for_admin: account exists");
    let totp_row = sui_id_store::repos::user_totp::get(&state.db, user.id)
        .await
        .expect("totp lookup")
        .expect("login_again_for_admin: MFA challenge with no confirmed TOTP factor");
    let secret = sui_id_store::repos::user_totp::decrypt_secret(&state.db, &totp_row)
        .await
        .expect("decrypt confirmed totp secret");

    let challenge_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login/mfa")
                .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa challenge get");
    let csrf = extract_set_cookie(challenge_resp.headers(), "sui_id_csrf")
        .expect("login_again_for_admin: csrf cookie set");
    let step = choose_totp_step(state, totp_row.last_used_step).await;
    let code = totp::code_for_step(&secret, step).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/mfa")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("mfa challenge post");
    extract_set_cookie(resp.headers(), "sui_id_session")
        .expect("login_again_for_admin: session cookie set after mfa")
}

/// Like [`login_again_for_admin`], for a plain account. `/admin/login`'s
/// default `next` (`/admin`) is an `AdminReaders`-audience target (RFC
/// 102 A7), which refuses a non-console role outright -- no redirect, no
/// cookie, `login_no_admin_access` instead. Sending `next=/me/security`
/// asks for the `Any`-audience target every role may reach, the same way
/// an OIDC `/oauth2/authorize` redirect to `/admin/login` does for the
/// relying-party case.
pub async fn login_again_for_self_service(
    state: &AppState,
    username: &str,
    password: &str,
) -> String {
    let body = format!(
        "username={}&password={}&next=%2Fme%2Fsecurity",
        urlencode(username),
        urlencode(password)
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
        .expect("login");
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().expect("utf8");
        if let Some(rest) = s.strip_prefix("sui_id_session=") {
            return rest.split(';').next().unwrap_or("").to_owned();
        }
    }
    panic!("login_again_for_self_service: no session cookie set");
}

/// Decode a Base32 (RFC 4648, no padding) secret string into raw
/// bytes. Used by MFA tests to recover the TOTP shared secret out
/// of a rendered enrolment page so the test can compute the
/// expected current code.
pub fn decode_b32(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out: Vec<u8> = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        let c = c.to_ascii_uppercase();
        let idx = ALPHABET.iter().position(|&a| a as char == c);
        let v = match idx {
            Some(v) => v as u32,
            None => continue,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

/// Drive the `/me/security/mfa/enroll/start` + `/confirm`
/// sequence end-to-end for a logged-in session, returning the
/// (secret_b32, recovery_codes) pair. The caller can use the
/// secret to compute valid TOTP codes for subsequent assertions.
pub async fn enroll_mfa_for(state: &AppState, session: &str) -> (String, Vec<String>) {
    use sui_id_core::totp;

    // Start enrolment. RFC 154 D1/D2: a user with no second factor
    // needs a fresh step-up proof, which signing in already left on
    // the session (a password proof satisfies an account with no
    // second factor) -- no password is submitted here.
    let csrf = fetch_csrf(state, session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/me/security/mfa/enroll/start")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("enroll start");
    let status = resp.status();
    let body = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, StatusCode::OK, "enroll start failed: {html}");
    // Pull the Base32 secret out of the page. The Japanese label
    // ("秘密鍵:") plus the next `<span class="code">` wrap the
    // value; the English "Secret:" is rendered the same shape.
    let secret_b32 = {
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
        inner[..end].to_owned()
    };
    let secret = decode_b32(&secret_b32);
    assert_eq!(secret.len(), 20, "decoded TOTP secret length");
    let session_id: SessionId = session.parse().expect("session id");
    let session_row = sui_id_store::repos::sessions::get(&state.db, session_id)
        .await
        .expect("session row");
    let pending = sui_id_store::repos::user_totp::get(&state.db, session_row.user_id)
        .await
        .expect("pending totp lookup")
        .expect("pending totp row");
    let db_secret = sui_id_store::repos::user_totp::decrypt_secret(&state.db, &pending)
        .await
        .expect("decrypt pending totp secret");
    assert_eq!(
        secret, db_secret,
        "rendered TOTP secret must match stored pending secret"
    );
    // `state.clock`, not wall-clock `Utc::now()` -- same reason as
    // `login_with_totp` above.
    let step = state.clock.now().timestamp() / 30;
    let code = totp::code_for_step(&db_secret, step).await;

    // Confirm.
    let csrf = fetch_csrf(state, session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/me/security/mfa/enroll/confirm")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("enroll confirm");
    let status = resp.status();
    let body = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, StatusCode::OK, "enroll confirm failed: {html}");
    // Pull the recovery codes out of the rendered page (each in <span class="code">).
    let mut codes = Vec::new();
    let mut rest = html.as_str();
    while let Some(start) = rest.find("<li><span class=\"code\">") {
        rest = &rest[start + "<li><span class=\"code\">".len()..];
        if let Some(end) = rest.find("</span>") {
            codes.push(rest[..end].to_owned());
            rest = &rest[end..];
        } else {
            break;
        }
    }
    assert_eq!(
        codes.len(),
        8,
        "expected 8 recovery codes, got {}: {codes:?}",
        codes.len()
    );
    (secret_b32, codes)
}

/// RFC 155 commit 1: one login round trip through the real
/// `/admin/login` and `/admin/login/mfa` posts, computing the code from
/// `secret_b32` at the request's own instant -- the same two-step proof
/// `mfa::mfa_enroll_then_login_with_totp_succeeds` already drove by hand.
/// Every one of RFC 155's console-account fixtures below ends by calling
/// this, once the account already holds a confirmed TOTP secret.
pub async fn login_with_totp(
    state: &AppState,
    username: &str,
    password: &str,
    secret_b32: &str,
) -> String {
    use sui_id_core::totp;

    let body = format!(
        "username={}&password={}",
        urlencode(username),
        urlencode(password)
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
        .expect("login");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "login_with_totp: expected a redirect to the MFA challenge"
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        location.ends_with("/admin/login/mfa"),
        "login_with_totp: expected the MFA challenge, got redirect to {location}"
    );
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa")
        .expect("login_with_totp: pending-mfa cookie set");

    let challenge_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/login/mfa")
                .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa challenge get");
    let csrf = extract_set_cookie(challenge_resp.headers(), "sui_id_csrf")
        .expect("login_with_totp: csrf cookie set");

    let secret = decode_b32(secret_b32);
    // `state.clock`, not wall-clock `Utc::now()` -- the server verifies
    // against the app's clock (`sui-id-core/src/authn/mfa.rs`), and a
    // caller running under a `MockClock` pinned away from real time
    // needs this to agree with it (the architect's stop-report answer,
    // 2026-12-15, §2 condition 4). The real replay cursor, not a fixed
    // `+1` nudge, dodges whatever an earlier enrolment step already
    // advanced it past (`choose_totp_step`, F1).
    let user = sui_id_store::repos::users::find_by_username(&state.db, username)
        .await
        .expect("login_with_totp: account exists");
    let totp_row = sui_id_store::repos::user_totp::get(&state.db, user.id)
        .await
        .expect("totp lookup")
        .expect("login_with_totp: MFA challenge with no confirmed TOTP factor");
    let step = choose_totp_step(state, totp_row.last_used_step).await;
    let code = totp::code_for_step(&secret, step).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/mfa")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("mfa challenge post");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "login_with_totp: expected a redirect after a correct code"
    );
    extract_set_cookie(resp.headers(), "sui_id_session")
        .expect("login_with_totp: session cookie set")
}

/// Give an already-created, already-signed-in console account
/// (`first_session`, from [`login_again_for_admin`] or the account's own
/// first sign-in) a confirmed TOTP secret, and sign it back in through
/// [`login_with_totp`]. Covers RFC 155's "an existing account" case, a
/// sibling of [`complete_setup_and_login_with_secret`]'s "the
/// setup-created administrator."
pub async fn enroll_factor_and_relogin(
    state: &AppState,
    username: &str,
    password: &str,
    first_session: &str,
) -> (String, String) {
    let (secret_b32, _recovery_codes) = enroll_mfa_for(state, first_session).await;
    let session = login_with_totp(state, username, password, &secret_b32).await;
    (session, secret_b32)
}

/// Create a brand-new console account (`is_admin` picks administrator vs.
/// plain user at creation; an auditor is a role flip afterward -- see
/// `r096_b2_stage5_admin_surface::demote_to_auditor` -- since
/// `CreateUserSpec` has no `role` field), give it a confirmed TOTP
/// secret, and sign it in through [`login_with_totp`]. Covers RFC 155's
/// "creates a console account" case for tests that need a *second*
/// console account alongside the setup-created one.
pub async fn create_console_account_with_factor(
    state: &AppState,
    actor: &AdminActor,
    username: &str,
    password: &str,
    is_admin: bool,
) -> (UserId, String, String) {
    let row = create_user_with_password(
        &state.db,
        &state.clock,
        actor,
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: Some(username),
            email: None,
            is_admin,
        },
        password,
    )
    .await
    .expect("create console account");
    let first_session = login_again_for_admin(state, username, password).await;
    let (session, secret_b32) =
        enroll_factor_and_relogin(state, username, password, &first_session).await;
    (row.id, session, secret_b32)
}

/// A six-digit TOTP code that no window accepts for `secret`: not the code
/// for any step from one before now to two after. The server accepts
/// `now ± 1`, and its `now` may be one step later than this one's, so that
/// span covers every step the check can land on. A fixed "wrong" code such
/// as `000000` is not wrong for every secret and time: with
/// `b"0123456789ABCDEF"` it was the right code at 2026-11-14 22:20:30 UTC,
/// and a test that sent it as a wrong one failed then.
///
/// Reads `state.clock`, not wall-clock `Utc::now()` (the architect's
/// interim review, 2026-12-16, P1): the server verifies against the
/// app's clock, so under a fixed `MockClock` the two must agree, or a
/// "now" computed from real time can name a step the server's pinned
/// clock still accepts.
pub async fn a_code_no_window_accepts(state: &AppState, secret: &[u8]) -> String {
    let now = state.clock.now().timestamp() / 30;
    let mut accepted = Vec::new();
    for step in now - 1..=now + 2 {
        accepted.push(sui_id_core::totp::code_for_step(secret, step).await);
    }
    (0..1_000_000u32)
        .step_by(111_111)
        .find(|c| !accepted.contains(c))
        .map(|c| format!("{c:06}"))
        .expect("four accepted codes cannot cover ten candidates")
}

/// The `X-Request-Id` a response carries — every response has one,
/// whether the caller sent its own or the server generated one. Use
/// this to pick a request's own lines out of [`Captured`]'s shared
/// sink (RFC 109 D5).
pub(super) fn request_id_of(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("every response carries X-Request-Id")
        .to_owned()
}

static CAPTURE_SINK: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

#[derive(Clone, Copy, Default)]
struct CaptureWriter;

impl Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(sink) = CAPTURE_SINK.get() {
            sink.lock().expect("lock").extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Captures every `TRACE`-level event emitted anywhere in the process —
/// any thread, any task — from the moment [`Captured::install`] is
/// called (RFC 109 D5).
///
/// One subscriber is installed as the process's global default, once
/// per binary (`OnceLock`), rather than the per-test
/// `tracing::subscriber::set_default` pattern this replaces. That
/// pattern needed a `tracing::callsite::rebuild_interest_cache()` call
/// (and, run alongside a sibling test doing the same, sometimes a retry
/// loop) every time, because the interest-cache decision for a given
/// callsite could be cached against whichever test's own,
/// differently-scoped subscriber happened to compute it first. With
/// only one subscriber, ever, installed before any test's first line,
/// that race cannot happen, and no retry is needed.
///
/// It also replaces an earlier, thread-local-scoped version of this
/// same idea: that one swapped a thread-local sink in and out around
/// each guard, so it saw only its own thread's lines — missing a
/// `spawn_blocking` worker's lines, and anything scheduled onto another
/// worker thread by a multi-thread runtime. This one sink, written by
/// every thread unconditionally, has neither limit; because many
/// tests' lines land in the one shared sink, a line is best picked out
/// by the request ID the test itself sent, not by assuming every line
/// since `install()` is this test's own.
pub(super) struct Captured {
    mark: usize,
}

impl Captured {
    pub(super) fn install() -> Self {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            CAPTURE_SINK
                .set(Arc::new(Mutex::new(Vec::new())))
                .expect("set once");
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .with_writer(|| CaptureWriter)
                .finish();
            // `set_global_default` can only succeed once per process; an
            // `Err` here means something else installed a global default
            // first, which this helper treats the same as success (there
            // is nothing left for it to do either way).
            let _ = tracing::subscriber::set_global_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
        });
        let mark = CAPTURE_SINK
            .get()
            .expect("installed above")
            .lock()
            .expect("lock")
            .len();
        Self { mark }
    }

    /// Everything written to the shared sink since this guard was made.
    pub(super) fn contents(&self) -> String {
        let buf = CAPTURE_SINK.get().expect("installed").lock().expect("lock");
        String::from_utf8_lossy(&buf[self.mark..]).into_owned()
    }

    /// Only the lines carrying this id — a test's own, picked out of
    /// whatever else landed in the shared sink meanwhile.
    pub(super) fn lines_for(&self, id: &str) -> Vec<String> {
        self.contents()
            .lines()
            .filter(|l| l.contains(id))
            .map(str::to_owned)
            .collect()
    }
}

/// RFC 102 `0.101.0`: the length a session actually got, read back from
/// its own row rather than asserted against the literal `12` the
/// dispatch's own tests must not write.
pub(super) async fn session_lifetime_hours(state: &AppState, session: &str) -> f64 {
    let sql = format!(
        "SELECT (julianday(expires_at) - julianday(created_at)) * 24 FROM sessions WHERE id = '{session}'"
    );
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("session row")
}

/// Asserts `session`'s own length is the one constant, whichever way
/// the person signed in (RFC 102 `0.101.0`: "every sign-in lasts 12
/// hours" — the number lives in `SESSION_LIFETIME_HOURS`, never
/// repeated here as a literal).
pub(super) async fn assert_session_lifetime_is_the_constant(
    state: &AppState,
    label: &str,
    session: &str,
) {
    let hours = session_lifetime_hours(state, session).await;
    let want = sui_id_core::session::SESSION_LIFETIME_HOURS as f64;
    assert!(
        (hours - want).abs() < 0.01,
        "{label}: expected {want} hours, got {hours}"
    );
}
