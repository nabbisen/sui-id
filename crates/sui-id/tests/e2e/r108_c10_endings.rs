//! RFC 108 C10/F6 "endings": with no page asked for, an ordinary user
//! and an auditor each land on their own home
//! (`federation::home_for_signed_in_user`, the one function F7 asked
//! for) through every second-factor completion this suite can drive
//! for real -- an authenticator code, a recovery code, and a passkey.
//! `r108_c10_root_landing.rs` already covers the admin/ordinary split
//! for an already-signed-in `GET /`; this file covers the sign-in
//! endings themselves, and adds the auditor role neither existing
//! file names.

use super::common::*;
use super::webauthn_softauth::SoftPasskey;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_core::actor::AdminActor;
use sui_id_core::admin::CreateUserSpec;
use sui_id_core::totp;
use tower::ServiceExt;

async fn seed_role_account(
    state: &AppState,
    admin_actor: &AdminActor,
    username: &'static str,
    password: &str,
    auditor: bool,
) {
    let row = create_user_with_password(
        &state.db,
        &state.clock,
        admin_actor,
        CreateUserSpec {
            username,
            display_name: Some(username),
            email: None,
            is_admin: auditor,
        },
        password,
    )
    .await
    .expect("create account");
    if auditor {
        let id = row.id;
        state
            .db
            .with_conn(move |c| {
                Ok(c.execute(
                    "UPDATE users SET role = 'auditor' WHERE id = ?1",
                    [id.to_string()],
                )?)
            })
            .await
            .expect("demote to auditor");
    }
}

async fn password_login_direct(state: &AppState, username: &str, password: &str) -> String {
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
        "password_login_direct: expected a direct sign-in for an account with no factor yet"
    );
    extract_set_cookie(resp.headers(), "sui_id_session")
        .expect("password_login_direct: session cookie set")
}

async fn login_to_pending(state: &AppState, username: &str, password: &str) -> (String, String) {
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
        "login_to_pending: expected the MFA challenge redirect"
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        location.ends_with("/admin/login/mfa"),
        "login_to_pending: expected the MFA challenge, got redirect to {location}"
    );
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa")
        .expect("login_to_pending: pending-mfa cookie set");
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
        .expect("login_to_pending: csrf cookie set");
    (pending, csrf)
}

async fn complete_totp(
    state: &AppState,
    username: &str,
    pending: &str,
    csrf: &str,
    secret_b32: &str,
) -> axum::response::Response {
    let user = sui_id_store::repos::users::find_by_username(&state.db, username)
        .await
        .expect("account exists");
    let totp_row = sui_id_store::repos::user_totp::get(&state.db, user.id)
        .await
        .expect("totp lookup")
        .expect("confirmed totp factor");
    let secret = decode_b32(secret_b32);
    let step = choose_totp_step(state, totp_row.last_used_step).await;
    let code = totp::code_for_step(&secret, step).await;
    build_router(state.clone())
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
        .expect("mfa post")
}

async fn complete_recovery(
    state: &AppState,
    pending: &str,
    csrf: &str,
    recovery_code: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/mfa")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "code={}&_csrf={csrf}",
                    urlencode(recovery_code)
                )))
                .expect("req"),
        )
        .await
        .expect("mfa post")
}

/// Registers one passkey for an account through the real routes --
/// the same ceremony `r153_r6_continue_page.rs`'s `e4_...` test drives,
/// here factored out so both the ordinary-user and the auditor passkey
/// ending can call it.
async fn register_passkey(
    state: &AppState,
    session: &str,
    password: &str,
    passkey: &SoftPasskey,
    rp_id: &str,
    origin: &str,
) {
    let csrf = fetch_csrf(state, session).await;
    let start_body = format!(
        "nickname=Test+Key&_csrf={csrf}&current_password={}",
        urlencode(password)
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(start_body))
                .expect("req"),
        )
        .await
        .expect("register start");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "register/start must accept the current password for a user with no factor yet"
    );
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
                        "sui_id_session={session}; sui_id_csrf={csrf}; \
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
    assert!(
        resp.status().is_success(),
        "passkey registration must succeed, got {}",
        resp.status()
    );
}

async fn complete_passkey(
    state: &AppState,
    pending: &str,
    csrf: &str,
    passkey: &SoftPasskey,
    rp_id: &str,
    origin: &str,
    counter: u32,
) -> axum::response::Response {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("webauthn start");
    assert_eq!(resp.status(), StatusCode::OK, "webauthn/start must succeed");
    let webauthn_pending =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let challenge = rcr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let assertion = passkey.authenticate(rp_id, origin, &challenge, counter);

    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login/webauthn/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_pending_mfa={pending}; sui_id_webauthn_pending={webauthn_pending}; \
                         sui_id_csrf={csrf}"
                    ),
                )
                .body(Body::from(format!(
                    "credential={}&_csrf={csrf}",
                    urlencode(&assertion)
                )))
                .expect("req"),
        )
        .await
        .expect("webauthn complete")
}

fn assert_lands_on(resp: &axum::response::Response, expected: &str, label: &str) {
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "{label}: expected a redirect after a successful completion, got {}",
        resp.status()
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert_eq!(
        location, expected,
        "{label}: expected to land on {expected}, got {location}"
    );
}

async fn setup(state: &AppState) -> AdminActor {
    let admin_session = complete_setup_and_login(state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    admin_actor_on_session(admin.id, &admin_session)
}

// ---- authenticator code ----

#[tokio::test]
async fn ordinary_user_no_destination_via_authenticator_code_lands_on_their_account() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-u1";
    seed_role_account(&state, &admin_actor, "f6-user-totp", PW, false).await;
    let session = password_login_direct(&state, "f6-user-totp", PW).await;
    let (secret_b32, _codes) = enroll_mfa_for(&state, &session).await;

    let (pending, csrf) = login_to_pending(&state, "f6-user-totp", PW).await;
    let resp = complete_totp(&state, "f6-user-totp", &pending, &csrf, &secret_b32).await;
    assert_lands_on(&resp, "/me/security", "ordinary user, authenticator code");
}

#[tokio::test]
async fn auditor_no_destination_via_authenticator_code_lands_on_the_console() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-a1";
    seed_role_account(&state, &admin_actor, "f6-auditor-totp", PW, true).await;
    let session = password_login_direct(&state, "f6-auditor-totp", PW).await;
    let (secret_b32, _codes) = enroll_mfa_for(&state, &session).await;

    let (pending, csrf) = login_to_pending(&state, "f6-auditor-totp", PW).await;
    let resp = complete_totp(&state, "f6-auditor-totp", &pending, &csrf, &secret_b32).await;
    assert_lands_on(&resp, "/admin", "auditor, authenticator code");
}

// ---- recovery code ----

#[tokio::test]
async fn ordinary_user_no_destination_via_recovery_code_lands_on_their_account() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-u2";
    seed_role_account(&state, &admin_actor, "f6-user-recovery", PW, false).await;
    let session = password_login_direct(&state, "f6-user-recovery", PW).await;
    let (_secret_b32, codes) = enroll_mfa_for(&state, &session).await;

    let (pending, csrf) = login_to_pending(&state, "f6-user-recovery", PW).await;
    let resp = complete_recovery(&state, &pending, &csrf, &codes[0]).await;
    assert_lands_on(&resp, "/me/security", "ordinary user, recovery code");
}

#[tokio::test]
async fn auditor_no_destination_via_recovery_code_lands_on_the_console() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-a2";
    seed_role_account(&state, &admin_actor, "f6-auditor-recovery", PW, true).await;
    let session = password_login_direct(&state, "f6-auditor-recovery", PW).await;
    let (_secret_b32, codes) = enroll_mfa_for(&state, &session).await;

    let (pending, csrf) = login_to_pending(&state, "f6-auditor-recovery", PW).await;
    let resp = complete_recovery(&state, &pending, &csrf, &codes[0]).await;
    assert_lands_on(&resp, "/admin", "auditor, recovery code");
}

// ---- passkey ----

#[tokio::test]
async fn ordinary_user_no_destination_via_passkey_lands_on_their_account() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-u3";
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    seed_role_account(&state, &admin_actor, "f6-user-passkey", PW, false).await;
    let session = password_login_direct(&state, "f6-user-passkey", PW).await;
    let passkey = SoftPasskey::generate(vec![10, 11, 12, 13]);
    register_passkey(&state, &session, PW, &passkey, rp_id, origin).await;

    let (pending, csrf) = login_to_pending(&state, "f6-user-passkey", PW).await;
    let resp = complete_passkey(&state, &pending, &csrf, &passkey, rp_id, origin, 1).await;
    assert_lands_on(&resp, "/me/security", "ordinary user, passkey");
}

#[tokio::test]
async fn auditor_no_destination_via_passkey_lands_on_the_console() {
    let state = test_app();
    let admin_actor = setup(&state).await;
    const PW: &str = "a-password-strong-enough-f6-a3";
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    seed_role_account(&state, &admin_actor, "f6-auditor-passkey", PW, true).await;
    let session = password_login_direct(&state, "f6-auditor-passkey", PW).await;
    let passkey = SoftPasskey::generate(vec![20, 21, 22, 23]);
    register_passkey(&state, &session, PW, &passkey, rp_id, origin).await;

    let (pending, csrf) = login_to_pending(&state, "f6-auditor-passkey", PW).await;
    let resp = complete_passkey(&state, &pending, &csrf, &passkey, rp_id, origin, 1).await;
    assert_lands_on(&resp, "/admin", "auditor, passkey");
}

// ---- federated provider, with a second factor ----

/// RFC 108 closure, R10: a fourth second-factor completion this
/// suite can drive for real -- a federated provider's own sign-in,
/// continued through this account's local TOTP factor -- also lands
/// an auditor on the console, not their own account page.
#[tokio::test]
async fn auditor_no_destination_via_federated_provider_with_totp_lands_on_the_console() {
    let mut state = test_app();
    setup(&state).await;
    let setup_fed = super::r096_b1_stage12b::drive_to_federated_mfa_with_next(&mut state, "").await;
    state
        .db
        .with_conn(|c| {
            Ok(c.execute(
                "UPDATE users SET role = 'auditor' \
                 WHERE id IN (SELECT user_id FROM federation_mfa_pending)",
                [],
            )?)
        })
        .await
        .expect("demote the linked account to auditor");
    let admin_csrf = super::r096_b1_stage12b::get_admin_csrf(&state, &setup_fed).await;
    let step = chrono::Utc::now().timestamp() / 30;
    let code = format!(
        "{:06}",
        totp::code_for_step(&setup_fed.totp_secret, step).await
    );
    let resp = super::r096_b1_stage12b::post_mfa_code(&state, &setup_fed, &code, &admin_csrf).await;
    assert_lands_on(&resp, "/admin", "auditor, federated provider with TOTP");
}

// ── RFC 097 stage 2 held fix round, §3's own row: "a passkey" still
//    works with `cookie_secure = true` ─────────────────────────────────

/// [`password_login_direct`]/[`register_passkey`]/[`login_to_pending`]/
/// [`complete_passkey`] above all call `build_router` directly with
/// plain cookie names, so they bypass `cookie_prefix` under
/// `cookie_secure = true`. These local duplicates route through
/// `cookie_secure_browser_shim` instead, leaving the existing call
/// sites above untouched. Fault to plant: delete the `cookie_prefix`
/// layer from `with_common_layers` (`router.rs`).
async fn password_login_direct_secure(state: &AppState, username: &str, password: &str) -> String {
    let body = format!(
        "username={}&password={}",
        urlencode(username),
        urlencode(password)
    );
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("req"),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "password_login_direct_secure: expected a direct sign-in for an account with no factor yet"
    );
    extract_set_cookie(resp.headers(), "sui_id_session")
        .expect("password_login_direct_secure: session cookie set")
}

async fn fetch_csrf_secure(state: &AppState, session_cookie: &str) -> String {
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri("/me/security/overview")
            .header(header::COOKIE, format!("sui_id_session={session_cookie}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on overview GET")
}

async fn register_passkey_secure(
    state: &AppState,
    session: &str,
    password: &str,
    passkey: &SoftPasskey,
    rp_id: &str,
    origin: &str,
) {
    let csrf = fetch_csrf_secure(state, session).await;
    let start_body = format!(
        "nickname=Test+Key&_csrf={csrf}&current_password={}",
        urlencode(password)
    );
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/me/security/passkeys/register/start")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("sui_id_session={session}; sui_id_csrf={csrf}"),
            )
            .body(Body::from(start_body))
            .expect("req"),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "register/start must accept the current password for a user with no factor yet"
    );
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

    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/me/security/passkeys/register/complete")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!(
                    "sui_id_session={session}; sui_id_csrf={csrf}; \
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
    .await;
    assert!(
        resp.status().is_success(),
        "passkey registration must succeed, got {}",
        resp.status()
    );
}

async fn login_to_pending_secure(
    state: &AppState,
    username: &str,
    password: &str,
) -> (String, String) {
    let body = format!(
        "username={}&password={}",
        urlencode(username),
        urlencode(password)
    );
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("req"),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "login_to_pending_secure: expected the MFA challenge redirect"
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        location.ends_with("/admin/login/mfa"),
        "login_to_pending_secure: expected the MFA challenge, got redirect to {location}"
    );
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa")
        .expect("login_to_pending_secure: pending-mfa cookie set");
    let challenge_resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri("/admin/login/mfa")
            .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let csrf = extract_set_cookie(challenge_resp.headers(), "sui_id_csrf")
        .expect("login_to_pending_secure: csrf cookie set");
    (pending, csrf)
}

async fn complete_passkey_secure(
    state: &AppState,
    pending: &str,
    csrf: &str,
    passkey: &SoftPasskey,
    rp_id: &str,
    origin: &str,
    counter: u32,
) -> axum::response::Response {
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/login/webauthn/start")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
            )
            .body(Body::from(format!("_csrf={csrf}")))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "webauthn/start must succeed");
    let webauthn_pending =
        extract_set_cookie(resp.headers(), "sui_id_webauthn_pending").expect("pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let challenge = rcr["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let assertion = passkey.authenticate(rp_id, origin, &challenge, counter);

    cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/login/webauthn/complete")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!(
                    "sui_id_pending_mfa={pending}; sui_id_webauthn_pending={webauthn_pending}; \
                     sui_id_csrf={csrf}"
                ),
            )
            .body(Body::from(format!(
                "credential={}&_csrf={csrf}",
                urlencode(&assertion)
            )))
            .expect("req"),
    )
    .await
}

#[tokio::test]
async fn cookie_secure_ordinary_user_no_destination_via_passkey_lands_on_their_account() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let admin_session = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/setup/admin")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "setup_token={}&username={}&password={}&confirm_password={}",
                urlencode(SETUP_TOKEN),
                urlencode(USERNAME),
                urlencode(PASSWORD),
                urlencode(PASSWORD),
            )))
            .expect("req"),
    )
    .await;
    assert_eq!(
        admin_session.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );
    let admin_session = extract_set_cookie(admin_session.headers(), "sui_id_session")
        .expect("admin session cookie");
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    let admin_actor = admin_actor_on_session(admin.id, &admin_session);
    // RFC 155 D2: creating a user now requires the acting admin's own
    // account to hold a second factor -- a DB-backed check, not
    // satisfied by `admin_actor_on_session`'s own flag.
    give_second_factor_directly(&state, admin.id).await;

    const PW: &str = "a-password-strong-enough-f6-u3-cs";
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    seed_role_account(&state, &admin_actor, "f6-user-passkey-cs", PW, false).await;
    let session = password_login_direct_secure(&state, "f6-user-passkey-cs", PW).await;
    let passkey = SoftPasskey::generate(vec![30, 31, 32, 33]);
    register_passkey_secure(&state, &session, PW, &passkey, rp_id, origin).await;

    let (pending, csrf) = login_to_pending_secure(&state, "f6-user-passkey-cs", PW).await;
    let resp = complete_passkey_secure(&state, &pending, &csrf, &passkey, rp_id, origin, 1).await;
    assert_lands_on(
        &resp,
        "/me/security",
        "ordinary user, passkey, cookie_secure",
    );
}
