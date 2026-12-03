//! RFC 101 R3: `/verify-email` and the forgot-password filter it adds
//! (dispatch `0.97.0-r3-verify-the-current-address-2026-12-03.md` §4).
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sha2::{Digest, Sha256};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::{EmailVerificationTokenId, UserId};
use sui_id_store::models::EmailVerificationTokenRow;
use sui_id_store::repos::{email_verification_tokens, users};
use tower::ServiceExt;

use super::common::*;

async fn enable_smtp_row(state: &AppState) {
    use chrono::Utc;
    use sui_id_store::models::{SmtpConfigRow, SmtpTlsMode};
    let now = Utc::now();
    sui_id_store::repos::smtp_config::upsert(
        &state.db,
        &SmtpConfigRow {
            enabled: true,
            host: "smtp.test.invalid".into(),
            port: 587,
            tls_mode: SmtpTlsMode::StartTls,
            username: None,
            password_enc: None,
            from_address: "noreply@test.invalid".into(),
            from_name: None,
            base_url: "https://idp.test.invalid".into(),
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("upsert smtp");
}

/// Insert a live verification token row directly, bypassing
/// `request_verification`, so a test can drive `/verify-email` with a
/// known plaintext.
async fn mint_verification_token(
    state: &AppState,
    user_id: UserId,
    address_normalized: &str,
    plaintext: &str,
) -> EmailVerificationTokenId {
    let now = chrono::Utc::now();
    let row = EmailVerificationTokenRow {
        id: EmailVerificationTokenId::new(),
        user_id,
        token_hash: Sha256::digest(plaintext.as_bytes()).to_vec(),
        address_normalized: address_normalized.into(),
        issued_at: now,
        expires_at: now + chrono::Duration::hours(24),
        consumed_at: None,
        revoked_at: None,
        requester_ip: None,
    };
    email_verification_tokens::insert(&state.db, &row)
        .await
        .expect("insert verification token");
    row.id
}

/// `Ja` is this project's `#[default]` `Locale` — these tests assert
/// against English strings, so every request pins the locale cookie
/// rather than relying on the default.
const EN_LANG_COOKIE: &str = "sui_id_lang=en";

async fn get(
    state: &AppState,
    uri: &str,
    session_cookie: Option<&str>,
) -> axum::response::Response {
    let mut req = Request::builder().method(Method::GET).uri(uri);
    let cookie = match session_cookie {
        Some(session) => format!("sui_id_session={session}; {EN_LANG_COOKIE}"),
        None => EN_LANG_COOKIE.to_owned(),
    };
    req = req.header(header::COOKIE, cookie);
    build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("GET")
}

async fn post_verify_email(
    state: &AppState,
    session_cookie: Option<&str>,
    csrf: &str,
    token: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/verify-email")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let cookie = match session_cookie {
        Some(session) => format!("sui_id_session={session}; sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
        None => format!("sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
    };
    req = req.header(header::COOKIE, cookie);
    let body = format!("_csrf={csrf}&token={}", urlencode(token));
    build_router(state.clone())
        .oneshot(req.body(Body::from(body)).expect("req"))
        .await
        .expect("POST /verify-email")
}

/// §4: "Link POSTed signed out refused (no `CurrentUser`), GET signed
/// out shows no address." Mutation: make the POST route public.
#[tokio::test]
async fn verify_email_get_signed_out_shows_no_address_and_post_is_refused() {
    let state = test_app();
    complete_setup_and_login(&state).await;

    let resp = get(&state, "/verify-email", None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        !body.contains(r#"name="token""#),
        "a signed-out GET must show no confirmation form, and no address \
         (only the signed-in page has a token field): {body}"
    );

    // `CurrentUser`'s own extraction rejects before the handler body —
    // and so before its CSRF check — ever runs, so no real CSRF token
    // is needed to prove this.
    let resp = post_verify_email(&state, None, "irrelevant-csrf", "irrelevant-token").await;
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "a signed-out POST must be refused, not reach the handler's own refusal page"
    );
}

/// §4: "Link for changed address refused and revoked." Mutation: drop
/// the address_normalized comparison (at the handler's own prior
/// check, which is what actually revokes — U42 itself only refuses,
/// atomically, without committing a mutation that has no audit event).
#[tokio::test]
async fn verify_email_post_address_changed_is_refused_and_the_token_revoked() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    users::update_email(
        &state.db,
        user.id,
        Some("old@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("set old address");
    let token_id =
        mint_verification_token(&state, user.id, "old@test.invalid", "addr-changed-token").await;

    // The address moves on before the link is opened.
    users::update_email(
        &state.db,
        user.id,
        Some("new@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("move address");

    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_verify_email(&state, Some(&session), &csrf, "addr-changed-token").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let row =
        email_verification_tokens::find_by_hash(&state.db, &Sha256::digest(b"addr-changed-token"))
            .await
            .expect("lookup")
            .expect("row still exists");
    assert!(
        row.revoked_at.is_some(),
        "an address-changed link must be revoked, not merely refused"
    );
    let _ = token_id;
}

/// §4: "Forgot-password unverified local: no mail/token, same event as
/// unknown" and "confirmation identical unknown/unverified/verified."
/// Mutation: remove the third filter, or special-case the wording.
#[tokio::test]
async fn forgot_password_confirmation_is_byte_identical_for_unknown_and_unverified() {
    let (state, mailer) = test_app_with_mailer();
    complete_setup_and_login(&state).await;
    enable_smtp_row(&state).await;
    let user = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    users::update_email(
        &state.db,
        user.id,
        Some("unverified@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("set address");
    // Deliberately not verified: `set_email_and_verify` is not called.

    let unknown_body = forgot_password_body(&state, "nobody@test.invalid").await;
    let unverified_body = forgot_password_body(&state, "unverified@test.invalid").await;
    assert_eq!(
        unknown_body, unverified_body,
        "the confirmation page must read identically for an unknown address \
         and a real, unverified one"
    );

    // RFC 124 D1: the response above returns before `ForgotPasswordWorker`
    // claims and processes the durably-recorded request — wait for it to
    // drain both before reading the mailer, or this races the worker.
    wait_until(
        std::time::Duration::from_secs(2),
        "forgot-password worker drains both requests",
        || async {
            sui_id_store::repos::forgot_password_requests::count_outstanding(&state.db)
                .await
                .expect("count")
                == 0
        },
    )
    .await;
    assert_eq!(
        mailer.count().await,
        0,
        "neither an unknown address nor a real, unverified one gets mail"
    );
}

async fn forgot_password_body(state: &AppState, email: &str) -> String {
    let csrf = csrf_from_forgot_password(state).await;
    let body = format!("_csrf={csrf}&email={}", urlencode(email));
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/forgot-password")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("POST forgot-password");
    assert_eq!(resp.status(), StatusCode::OK);
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

async fn csrf_from_forgot_password(state: &AppState) -> String {
    let resp = get(state, "/forgot-password", None).await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf")
}

/// §4: "Verification token not accepted by /reset-password, reset
/// token not accepted by /verify-email." Mutation: look both up in one
/// table.
#[tokio::test]
async fn tokens_are_not_accepted_across_the_two_tables() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    users::update_email(
        &state.db,
        user.id,
        Some("alice@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("set address");

    mint_verification_token(&state, user.id, "alice@test.invalid", "verify-only-token").await;

    // A verification token at /reset-password's completion.
    let csrf = fetch_csrf(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&token={}&password=irrelevant-but-long-enough&confirm_password=irrelevant-but-long-enough",
        urlencode("verify-only-token")
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/reset-password")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("POST reset-password");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a verification token must not complete a password reset"
    );
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        body.contains("no longer valid"),
        "must render the ordinary invalid-link page: {body}"
    );

    // A password-reset token at /verify-email's confirmation.
    let reset_token = sui_id_shared::ids::PasswordResetTokenId::new();
    let now = chrono::Utc::now();
    sui_id_store::repos::password_reset_tokens::insert(
        &state.db,
        &sui_id_store::models::PasswordResetTokenRow {
            id: reset_token,
            user_id: user.id,
            token_hash: Sha256::digest(b"reset-only-token").to_vec(),
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(30),
            consumed_at: None,
            requester_ip: None,
            issued_via: sui_id_store::models::ResetTokenOrigin::Email,
            issued_by: None,
            revoked_at: None,
        },
    )
    .await
    .expect("insert reset token");

    let resp = post_verify_email(&state, Some(&session), &csrf, "reset-only-token").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let row = users::get(&state.db, user.id).await.expect("get");
    assert!(
        !row.email_is_verified(),
        "a password-reset token must not verify the address"
    );
}

async fn post_verification_request(
    state: &AppState,
    session_cookie: &str,
    csrf: &str,
) -> axum::response::Response {
    let body = format!("_csrf={csrf}");
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/email/verification")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!(
                        "sui_id_session={session_cookie}; sui_id_csrf={csrf}; {EN_LANG_COOKIE}"
                    ),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("POST verification request")
}

/// §4 (F5): the account overview's email row, and whether the
/// "send a verification link" button and its follow-up POST behave
/// for each state. Mutation: drop a branch of
/// `email_verification_display` (e.g. always `NotVerified { smtp_enabled:
/// true }`).
#[tokio::test]
async fn overview_email_row_reflects_verification_state_and_smtp() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    // No address yet: no button, no "not verified" text.
    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains("No email address on this account"));
    assert!(!body.contains("Send verification link"));

    // An address, SMTP off: the muted sentence, no button.
    users::update_email(
        &state.db,
        user.id,
        Some("alice@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("set address");
    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains("Not verified"));
    assert!(body.contains("this server does not send"));
    assert!(!body.contains("Send verification link"));

    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_verification_request(&state, &session, &csrf).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let active =
        email_verification_tokens::count_active_for_user(&state.db, user.id, chrono::Utc::now())
            .await
            .expect("count");
    assert_eq!(
        active, 0,
        "SMTP off: no token minted even if the form is POSTed directly"
    );

    // SMTP on: the button appears.
    enable_smtp_row(&state).await;
    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains("Send verification link"));

    // Verified: neither the button nor "Not verified".
    set_email_and_verify(&state, user.id, "alice@test.invalid").await;
    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains("Verified"));
    assert!(!body.contains("Send verification link"));
}

/// Mint a session for `user_id` directly (RFC 102 A4's L01), without a
/// real password — the e2e tests need a signed-in-capable session for
/// users (an outstanding-cap target, an LDAP shadow) the HTTP sign-in
/// flow cannot stand up quickly.
async fn sign_in_as(state: &AppState, user_id: UserId) -> String {
    let id = sui_id_shared::ids::SessionId::new();
    let now = chrono::Utc::now();
    sui_id_store::commands::sign_in_with_password(
        &state.db,
        sui_id_store::models::SessionRow {
            id,
            user_id,
            expires_at: now + chrono::Duration::hours(12),
            created_at: now,
            revoked_at: None,
            auth_methods: vec![sui_id_shared::AuthMethod::Pwd],
            last_step_up_at: None,
            last_used_at: None,
            authenticated_at: now,
            authenticated_by: sui_id_store::models::SignInTimeSource::Credential,
        },
        None,
    )
    .await
    .expect("sign in");
    id.to_string()
}

async fn csrf_via_overview(state: &AppState, session: &str) -> String {
    let resp = get(state, "/me/security/overview", Some(session)).await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie")
}

async fn body_text(resp: axum::response::Response) -> String {
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

// Review fix round 1, E1: each refusal says what is true, not the
// generic "the link could not be sent" -- in particular, the
// outstanding-link cap, an ordinary path, must not claim a send
// failure when three links are in fact on their way and each still
// works. Mutation: map `RefusedOutstanding` back to
// `me_overview_email_send_failed_flash`.
//
// One `AppState` per outcome: `RateLimitKey::EmailVerification` is
// shared per IP across every request to one `AppState`'s router (the
// e2e harness has no real peer address, so every request in a test is
// "127.0.0.1"), and a fresh app keeps each scenario under its 5-per-
// 60s budget instead of tripping it on an unrelated scenario's posts.

#[tokio::test]
async fn email_verification_request_refused_no_address_says_so() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = csrf_via_overview(&state, &session).await;
    let resp = post_verification_request(&state, &session, &csrf).await;
    let body = body_text(resp).await;
    assert!(body.contains("No email address on this account"));
    assert!(!body.contains("could not be sent"));
}

#[tokio::test]
async fn email_verification_request_refused_smtp_off_says_so() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    users::update_email(
        &state.db,
        admin.id,
        Some("admin@test.invalid"),
        chrono::Utc::now(),
    )
    .await
    .expect("set address");
    let csrf = csrf_via_overview(&state, &session).await;
    let resp = post_verification_request(&state, &session, &csrf).await;
    let body = body_text(resp).await;
    assert!(body.contains("this server does not send"));
    assert!(!body.contains("could not be sent"));
}

#[tokio::test]
async fn email_verification_request_refused_already_verified_says_so() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    enable_smtp_row(&state).await;
    set_email_and_verify(&state, admin.id, "admin@test.invalid").await;
    let csrf = csrf_via_overview(&state, &session).await;
    let resp = post_verification_request(&state, &session, &csrf).await;
    let body = body_text(resp).await;
    assert!(body.contains("already verified"));
    assert!(!body.contains("could not be sent"));
}

#[tokio::test]
async fn email_verification_request_refused_outstanding_says_so() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    enable_smtp_row(&state).await;
    let actor = admin_actor_for(admin.id);
    let carol = create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        sui_id_core::admin::CreateUserSpec {
            username: "carol",
            display_name: None,
            email: Some("carol@test.invalid"),
            is_admin: false,
        },
        "carol-password-long-enough",
    )
    .await
    .expect("create carol");
    let carol_session = sign_in_as(&state, carol.id).await;
    for _ in 0..3 {
        let csrf = csrf_via_overview(&state, &carol_session).await;
        post_verification_request(&state, &carol_session, &csrf).await;
    }
    let csrf = csrf_via_overview(&state, &carol_session).await;
    let resp = post_verification_request(&state, &carol_session, &csrf).await;
    let body = body_text(resp).await;
    assert!(body.contains("Links already sent to carol@test.invalid still work"));
    assert!(!body.contains("could not be sent"));
    // admin_session is unused otherwise; kept so `carol` is created by a
    // real admin actor rather than an invented one with no session.
    let _ = admin_session;
}

#[tokio::test]
async fn email_verification_request_refused_directory_says_so() {
    let state = test_app();
    let _admin_session = complete_setup_and_login(&state).await;
    let ldap_id = users::upsert_ldap_shadow(
        &state.db,
        users::LdapShadowData {
            username: "ldap-dana".into(),
            display_name: None,
            email: Some("dana@test.invalid".into()),
            external_stable_id: "stable-dana".into(),
        },
        chrono::Utc::now(),
    )
    .await
    .expect("ldap shadow");
    let ldap_session = sign_in_as(&state, ldap_id).await;
    let csrf = csrf_via_overview(&state, &ldap_session).await;
    let resp = post_verification_request(&state, &ldap_session, &csrf).await;
    let body = body_text(resp).await;
    assert!(body.contains("managed by your directory"));
    assert!(!body.contains("could not be sent"));
}

/// Review fix round 1, E7: signed in, `GET /verify-email` must not
/// promise what cannot happen -- no form, and no "This confirms that
/// {address} is yours" sentence with an empty address or an address
/// U42 already revoked every other link for. Mutation: render the
/// form unconditionally (ignore `display`).
#[tokio::test]
async fn verify_email_get_signed_in_shows_no_form_for_no_address_verified_or_directory() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    // No address yet.
    let resp = get(&state, "/verify-email", Some(&admin_session)).await;
    let body = body_text(resp).await;
    assert!(body.contains("No email address on this account"));
    assert!(!body.contains(r#"name="token""#));

    // Already verified.
    set_email_and_verify(&state, admin.id, "admin@test.invalid").await;
    let resp = get(&state, "/verify-email", Some(&admin_session)).await;
    let body = body_text(resp).await;
    assert!(body.contains("already verified"));
    assert!(!body.contains(r#"name="token""#));

    // Directory account.
    let ldap_id = users::upsert_ldap_shadow(
        &state.db,
        users::LdapShadowData {
            username: "ldap-erin".into(),
            display_name: None,
            email: Some("erin@test.invalid".into()),
            external_stable_id: "stable-erin".into(),
        },
        chrono::Utc::now(),
    )
    .await
    .expect("ldap shadow");
    let ldap_session = sign_in_as(&state, ldap_id).await;
    let resp = get(&state, "/verify-email", Some(&ldap_session)).await;
    let body = body_text(resp).await;
    assert!(body.contains("managed by your directory"));
    assert!(!body.contains(r#"name="token""#));
}
