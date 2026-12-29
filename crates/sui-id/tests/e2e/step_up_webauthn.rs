//! Step-up authentication via WebAuthn passkey (v0.21.1).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;

use super::common::*;
use super::webauthn_softauth::SoftPasskey;
use tower::ServiceExt;

// ---------- v0.21.1: WebAuthn step-up ----------

#[tokio::test]
async fn step_up_form_shows_passkey_section_for_users_with_passkey() {
    use chrono::Utc;
    let state = test_app();
    // RFC 155 D2: the factor-bearing default enrols TOTP, but this
    // test's own point is a passkey-*only* account (no code field to
    // offer) -- start from no factor, then add just the passkey below.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("alice");

    // Insert a fake passkey row directly. The contents need not be
    // a real webauthn-rs Passkey for the GET form to render — only
    // the existence of *any* row matters for `has_credentials`.
    let cred_row = sui_id_store::models::UserWebauthnCredentialRow {
        id: sui_id_shared::ids::WebauthnCredentialId::new(),
        user_id: user.id,
        credential_id: vec![1, 2, 3, 4],
        passkey_enc: vec![], // create().await seals our plaintext, this is overwritten
        nickname: "Test Key".into(),
        created_at: Utc::now(),
        last_used_at: None,
    };
    sui_id_store::repos::user_webauthn_credentials::create(&state.db, &cred_row, b"{}")
        .await
        .expect("create passkey");

    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/step-up?return_to=/admin/users")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("step-up GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        body.contains(r#"id="step-up-passkey-form""#),
        "passkey form should render"
    );
    assert!(body.contains("/me/security/step-up/webauthn/start"));
    assert!(body.contains("/static/step-up-webauthn.js"));
    // RFC 154 fix round F3: a passkey-only account has no authenticator
    // app to answer a six-digit code with, so no code field either.
    assert!(
        !body.contains(r#"name="code""#),
        "a passkey-only account must not be offered a code field it can't answer"
    );
}

#[tokio::test]
async fn step_up_form_omits_passkey_section_for_users_without_passkey() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/step-up")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("step-up GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(!body.contains(r#"id="step-up-passkey-form""#));
    assert!(!body.contains("/me/security/step-up/webauthn"));
}

#[tokio::test]
async fn step_up_webauthn_start_requires_csrf() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    // No CSRF cookie set: posting to /webauthn/start must fail.
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/step-up/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::from("_csrf=&return_to=/me/security"))
                .expect("req"),
        )
        .await
        .expect("start POST");
    assert!(
        resp.status().is_client_error(),
        "missing CSRF must be rejected, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn step_up_webauthn_finish_without_pending_cookie_fails() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // Get a CSRF cookie via the GET form so the finish call gets
    // past the CSRF guard and hits the pending-cookie check.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/step-up")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf");

    // No pending-id cookie: finish must fail.
    let body = format!(
        "_csrf={csrf}\
         &credential={{}}\
         &return_to=/me/security"
    );
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/step-up/webauthn/finish")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("finish POST");
    assert!(
        resp.status().is_client_error(),
        "missing pending cookie must reject, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn step_up_webauthn_start_for_user_without_passkey_returns_bad_request() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/step-up")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf");

    let body = format!("_csrf={csrf}&return_to=/me/security");
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/step-up/webauthn/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("start POST");
    // The user has no passkey, so start_webauthn returns BadRequest.
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ── RFC 097 stage 2 held fix round, §3's own row: "step-up, WebAuthn
//    kind" with `cookie_secure = true` ─────────────────────────────────

/// No success-path test for WebAuthn step-up exists elsewhere in this
/// suite, so this is built from the same registration ceremony
/// `r108_c10_endings.rs`'s own `register_passkey` drives, plus this
/// file's own `/me/security/step-up/webauthn/{start,finish}` shapes --
/// all routed through `cookie_secure_browser_shim` rather than
/// `build_router` directly, the way `r108_c10_endings.rs`'s own
/// `cookie_secure_*` tests already do. Fault to plant: delete the
/// `cookie_prefix` layer from `with_common_layers` (`router.rs`).
#[tokio::test]
async fn cookie_secure_step_up_webauthn_flow_marks_session_fresh() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let setup_resp = cookie_secure_browser_shim(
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
        setup_resp.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );
    let session =
        extract_set_cookie(setup_resp.headers(), "sui_id_session").expect("admin session cookie");
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    let passkey = SoftPasskey::generate(vec![40, 41, 42, 43]);

    // Register the passkey (self-service), the same ceremony
    // `r108_c10_endings.rs::register_passkey` drives.
    let resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::GET)
            .uri("/me/security/overview")
            .header(header::COOKIE, format!("sui_id_session={session}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie");
    let resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/me/security/passkeys/register/start")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("sui_id_session={session}; sui_id_csrf={csrf}"),
            )
            .body(Body::from(format!(
                "nickname=Test+Key&_csrf={csrf}&current_password={}",
                urlencode(PASSWORD)
            )))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "register/start");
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
        &state,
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
        "registration: {}",
        resp.status()
    );

    // Now the step-up walk itself.
    let resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::GET)
            .uri("/me/security/step-up?return_to=/me/security")
            .header(header::COOKIE, format!("sui_id_session={session}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "step-up GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie");

    let start_body = format!("_csrf={csrf}&return_to=/me/security");
    let resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/me/security/step-up/webauthn/start")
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
        "webauthn/start: {}",
        resp.status()
    );
    let step_up_pending = extract_set_cookie(resp.headers(), "sui_id_step_up_webauthn_pending")
        .expect("step-up pending cookie");
    let rcr: serde_json::Value =
        serde_json::from_slice(&read_body(resp.into_body()).await).expect("RCR JSON");
    let challenge = rcr["challenge_json"]
        .as_str()
        .map(|s| serde_json::from_str::<serde_json::Value>(s).expect("challenge_json parses"))
        .unwrap_or(rcr);
    let challenge = challenge["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let assertion = passkey.authenticate(rp_id, origin, &challenge, 1);

    let finish_body = format!(
        "_csrf={csrf}&credential={}&return_to=/me/security",
        urlencode(&assertion)
    );
    let resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/me/security/step-up/webauthn/finish")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!(
                    "sui_id_session={session}; sui_id_csrf={csrf}; \
                     sui_id_step_up_webauthn_pending={step_up_pending}"
                ),
            )
            .body(Body::from(finish_body))
            .expect("req"),
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "webauthn/finish: expected redirect, got {}",
        resp.status()
    );

    let session_id = sui_id_shared::ids::SessionId::from_uuid(
        session.parse::<uuid::Uuid>().expect("session id is uuid"),
    );
    let row = sui_id_store::repos::sessions::get(&state.db, session_id)
        .await
        .expect("session row");
    assert!(
        row.last_step_up_at.is_some(),
        "session must be marked fresh after a successful WebAuthn step-up"
    );
}
