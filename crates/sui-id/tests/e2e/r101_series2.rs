//! RFC 101 series 2 (R4/R5): self-service and admin-initiated email
//! change (dispatch `0.97.0-series-2-change-an-address-2026-12-03.md`
//! §4). Store-level happy path, refusals, and rollback coverage for
//! `U11`/`U44`/`U45`/`U46` lives in `sui-id-store`'s own
//! `commands::tests::runner::email_change`; core-module refusals and
//! mail content live in `sui-id-core`'s `account::email_change::tests`.
//! These tests cover what only the HTTP layer can prove: the real
//! handlers, step-up gating, cross-account refusal, enumeration safety
//! at the response level, and the claim sites.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::UserId;
use tower::ServiceExt;

use super::common::*;

const EN_LANG_COOKIE: &str = "sui_id_lang=en";
/// Every account `make_target` creates shares this password.
const TARGET_PASSWORD: &str = "r101-series2-target-password";

fn location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn body_text(resp: axum::response::Response) -> String {
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

async fn get(state: &AppState, uri: &str, session: Option<&str>) -> axum::response::Response {
    let mut req = Request::builder().method(Method::GET).uri(uri);
    let cookie = match session {
        Some(s) => format!("sui_id_session={s}; {EN_LANG_COOKIE}"),
        None => EN_LANG_COOKIE.to_owned(),
    };
    req = req.header(header::COOKIE, cookie);
    build_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("GET")
}

async fn post(
    state: &AppState,
    uri: &str,
    session: Option<&str>,
    csrf: &str,
    body: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let cookie = match session {
        Some(s) => format!("sui_id_session={s}; sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
        None => format!("sui_id_csrf={csrf}; {EN_LANG_COOKIE}"),
    };
    req = req.header(header::COOKIE, cookie);
    build_router(state.clone())
        .oneshot(req.body(Body::from(body.to_owned())).expect("req"))
        .await
        .expect("POST")
}

/// L06's counter, read the way `r102_stage1.rs`'s own `failure_count`
/// does.
async fn failure_count(state: &AppState, session: &str) -> i64 {
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT step_up_failure_count FROM sessions WHERE id = ?1",
                rusqlite::params![session],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("failure count")
}

/// Push `last_step_up_at` outside RFC 102 B4's 5-minute freshness
/// window (RFC 154 D1/D2 means a fresh sign-in already satisfies it for
/// an account with no second factor, so a test for a *stale* or
/// *stolen* session needs this rather than a bare sign-in).
async fn make_step_up_stale(state: &AppState, session: &str) {
    let at = chrono::Utc::now() - chrono::Duration::seconds(301);
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
                rusqlite::params![at, session],
            )?;
            Ok(())
        })
        .await
        .expect("backdate step-up");
}

/// `sign_in_as` seeds a session row directly (no HTTP login), so it
/// carries no step-up proof. Stamp one on, as RFC 154 D2 says a real
/// password sign-in now would, for a test whose own point is
/// elsewhere (not step-up timing).
async fn stamp_fresh_password_proof(state: &AppState, session: &str) {
    let now = chrono::Utc::now();
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'password' \
                 WHERE id = ?2",
                rusqlite::params![now, session],
            )?;
            Ok(())
        })
        .await
        .expect("stamp step-up");
}

/// `password` is the signed-in account's own current password (0.97.0
/// R7): the gate now asks for it when the account has no second
/// factor, since step-up alone is a no-op for one. The one call site
/// where the account *does* have a factor (`step_up_wins_over_admin_...`
/// below) never reaches the password check at all -- it still redirects
/// to step-up, as before -- so passing a password there changes nothing.
async fn request_self(
    state: &AppState,
    session: &str,
    csrf: &str,
    new_address: &str,
    password: &str,
) -> axum::response::Response {
    let body = format!(
        "_csrf={csrf}&new_address={}&current_password={}",
        urlencode(new_address),
        urlencode(password)
    );
    post(
        state,
        "/me/security/email/change",
        Some(session),
        csrf,
        &body,
    )
    .await
}

async fn request_admin(
    state: &AppState,
    admin_session: &str,
    csrf: &str,
    target: UserId,
    new_address: &str,
) -> axum::response::Response {
    let body = format!("_csrf={csrf}&new_address={}", urlencode(new_address));
    post(
        state,
        &format!("/admin/users/{target}/email-change"),
        Some(admin_session),
        csrf,
        &body,
    )
    .await
}

async fn confirm(
    state: &AppState,
    session: Option<&str>,
    csrf: &str,
    token: &str,
) -> axum::response::Response {
    let body = format!("_csrf={csrf}&token={}", urlencode(token));
    post(state, "/confirm-email-change", session, csrf, &body).await
}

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

/// A request that already has a previous address sends two mails (the
/// confirmation and the notice) -- find the one actually addressed to
/// `to` rather than assuming it is the last one sent.
fn find_mail_to(
    mails: &[sui_id_core::mail::OutgoingMail],
    to: &str,
) -> sui_id_core::mail::OutgoingMail {
    mails
        .iter()
        .find(|m| m.to == to)
        .unwrap_or_else(|| panic!("no mail to {to} among {mails:#?}"))
        .clone()
}

fn extract_change_token(mail: &sui_id_core::mail::OutgoingMail) -> String {
    let prefix = "/confirm-email-change#t=";
    let start = mail.text_body.find(prefix).expect("link in mail") + prefix.len();
    let end = mail.text_body[start..]
        .find(|c: char| c == '\n' || c.is_whitespace())
        .map(|i| start + i)
        .unwrap_or(mail.text_body.len());
    mail.text_body[start..end].to_owned()
}

async fn forgot_password_csrf(state: &AppState) -> String {
    let resp = get(state, "/forgot-password", None).await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf")
}

async fn forgot_password(state: &AppState, email: &str) {
    let csrf = forgot_password_csrf(state).await;
    let body = format!("_csrf={csrf}&email={}", urlencode(email));
    let resp = post(state, "/forgot-password", None, &csrf, &body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    wait_until(
        std::time::Duration::from_secs(2),
        "forgot-password worker drains the request",
        || async {
            sui_id_store::repos::forgot_password_requests::count_outstanding(&state.db)
                .await
                .expect("count")
                == 0
        },
    )
    .await;
}

async fn csrf_via_overview(state: &AppState, session: &str) -> String {
    let resp = get(state, "/me/security/overview", Some(session)).await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie")
}

async fn userinfo_email(state: &AppState, access_token: &str) -> serde_json::Value {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("userinfo");
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&read_body(resp.into_body()).await).expect("json")
}

/// Through the real flow, signed in as the account holder throughout:
/// request (step-up is a no-op with no MFA enrolled), mail captured,
/// confirm -- the address changes, `email_verified` reaches userinfo
/// for the *new* address, and a forgot-password request against the
/// *old* address no longer finds the account (it matches by
/// `email_normalized`, which has already moved).
/// Mutation: `U11` or `U44` writing `users.email` outside the sealed
/// command (D2) would still pass the store-level tests but desync
/// `email_verified_address` from `email_normalized` -- this test reads
/// both through the real claim site, not the row.
#[tokio::test]
async fn full_flow_self_service_request_confirm_changes_address_and_claims() {
    let (state, mailer) = test_app_with_mailer();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    enable_smtp_row(&state).await;
    set_email_and_verify(&state, admin.id, "old@idp.test").await;
    let (client_id, client_secret) =
        create_client_with_scopes(&state, &session, "openid email").await;

    // Before confirmation: the old address is verified and still live,
    // so forgot-password still reaches it.
    forgot_password(&state, "old@idp.test").await;
    let mail = mailer.last().await.expect("reset mail to the old address");
    assert_eq!(mail.to, "old@idp.test");
    mailer.drain().await;

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "new@idp.test", PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mails = mailer.drain().await;
    let mail = find_mail_to(&mails, "new@idp.test");
    let token = extract_change_token(&mail);

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = confirm(&state, Some(&session), &csrf, &token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("new@idp.test"),
        "the success page must name the new address: {body}"
    );

    let tail = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "auth.email.changed")
        .expect("auth.email.changed row");
    assert_eq!(tail.actor, Some(admin.id));
    assert_eq!(tail.result, "ok");

    // The new address is verified immediately (confirming the link
    // already proved mailbox ownership) -- reaches userinfo.
    let tokens =
        authorize_and_exchange_code_series2(&state, &session, &client_id, &client_secret).await;
    let access = tokens["access_token"].as_str().expect("access_token");
    let info = userinfo_email(&state, access).await;
    assert_eq!(info["email"].as_str(), Some("new@idp.test"), "{info}");
    assert_eq!(info["email_verified"].as_bool(), Some(true), "{info}");

    // The old address no longer identifies the account.
    let before = mailer.count().await;
    forgot_password(&state, "old@idp.test").await;
    assert_eq!(
        mailer.count().await,
        before,
        "the old address must no longer reach the account"
    );
    forgot_password(&state, "new@idp.test").await;
    let mail = mailer.last().await.expect("reset mail to the new address");
    assert_eq!(mail.to, "new@idp.test");
}

/// Minimal authorize -> token round trip for this file's own scope
/// checks (RFC 101 series 2's own claim, not R3's broader coverage
/// already in `r101_r3.rs`).
async fn authorize_and_exchange_code_series2(
    state: &AppState,
    session: &str,
    client_id: &str,
    client_secret: &str,
) -> serde_json::Value {
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}\
         &redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid+email&state=xyz&nonce=n0\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize");
    assert!(resp.status().is_redirection());
    let loc = location(&resp);
    let code = url::Url::parse(&loc)
        .expect("url")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let token_body = format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}\
         &code_verifier={verifier}"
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
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&read_body(resp.into_body()).await).expect("json")
}

/// Dispatch §4 row 3: without a fresh step-up, both the self-service
/// and the admin-initiated request redirect to step-up and record
/// nothing. Mutation: drop `require_fresh_step_up` from either POST.
#[tokio::test]
async fn request_without_fresh_step_up_redirects_and_records_nothing_self_and_admin() {
    let state = test_app();
    // Deliberately the no-factor setup helper, not the now-factor-
    // bearing `complete_setup_and_login` default -- this test's own
    // point is the transition from a fresh *password-only* proof to a
    // stale one the moment a factor is enrolled (RFC 154 D3); the
    // factor-bearing default would already leave a fresh `totp` proof
    // on the session, which this test's own enrolment below could
    // never make stale.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    // Enrol MFA so the gate actually fires (no MFA => step-up is a
    // no-op, same precedent as `r150_r2_rename.rs`).
    let secret = b"r101-series2-step-up-secret\x00\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, admin.id, secret)
        .await
        .expect("pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, admin.id, b"[]")
        .await
        .expect("confirm");

    let target = make_target(&state, admin.id, "r101-series2-target").await;

    let before = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 50)
        .await
        .expect("audit")
        .len();

    let csrf = fetch_csrf(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "new@idp.test", PASSWORD).await;
    assert!(resp.status().is_redirection(), "self: {}", resp.status());
    assert!(location(&resp).starts_with("/me/security/step-up"));

    let csrf = fetch_csrf(&state, &session).await;
    let resp = request_admin(&state, &session, &csrf, target, "new2@idp.test").await;
    assert!(resp.status().is_redirection(), "admin: {}", resp.status());
    assert!(location(&resp).starts_with("/me/security/step-up"));

    let after = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 50)
        .await
        .expect("audit")
        .len();
    assert_eq!(before, after, "neither attempt must record anything");
}

async fn make_target(state: &AppState, admin_id: UserId, username: &str) -> UserId {
    create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: None,
            email: None,
            is_admin: false,
        },
        TARGET_PASSWORD,
    )
    .await
    .expect("create target")
    .id
}

/// `0.100.0` conformance follow-up (F1): a local user with a chosen
/// address, for `RefusedSameAddress` -- `make_target` creates one
/// with no address to collide with. No credential row; these tests
/// never sign in as this user.
async fn seed_user(state: &AppState, username: &str, email: Option<&str>) -> UserId {
    let now = chrono::Utc::now();
    let uid = UserId::new();
    sui_id_store::repos::users::create(
        &state.db,
        &sui_id_store::models::UserRow {
            id: uid,
            username: username.into(),
            display_name: None,
            is_admin: false,
            role: sui_id_store::models::Role::User,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
            email: email.map(str::to_owned),
            preferred_lang: None,
            email_normalized: email.map(sui_id_shared::normalize_email),
            email_verified_at: None,
            email_verified_address: None,
        },
    )
    .await
    .expect("seed user");
    uid
}

/// `0.100.0` conformance follow-up (F1): an LDAP-sourced shadow row,
/// for `RefusedDirectory` -- `users::create` does not write `source`
/// at all (it always persists as `local`); only the real LDAP
/// create/update path, `upsert_ldap_shadow`, sets it.
async fn seed_ldap_user(state: &AppState, username: &str, email: &str) -> UserId {
    sui_id_store::repos::users::upsert_ldap_shadow(
        &state.db,
        sui_id_store::repos::users::LdapShadowData {
            username: username.into(),
            display_name: None,
            email: Some(email.into()),
            external_stable_id: format!("f1-dir-{username}"),
        },
        chrono::Utc::now(),
    )
    .await
    .expect("seed ldap shadow")
}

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
            last_step_up_method: None,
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

/// R7 item 5: a target account with a `federation_link` row, so
/// `first_factor_proof` returns `Unavailable` for it (same precedent
/// as `r102_b7_directory_user_rebinds_and_federated_user_is_challenged`).
async fn provision_federated_user(state: &AppState, admin_id: UserId, username: &str) -> UserId {
    use sui_id_store::models::{FederationProviderRow, ProvisionMode, ValidationStatus};
    let target = make_target(state, admin_id, username).await;
    let now = chrono::Utc::now();
    let provider = FederationProviderRow {
        id: sui_id_shared::ids::FederationProviderId::new(),
        slug: format!("r7-{username}"),
        display_name: "R7 Up".into(),
        issuer: "https://r7-up.example.com".into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: Some("RS256".into()),
    };
    sui_id_store::repos::federation_provider::create_enabled_for_test(&state.db, &provider, None)
        .await
        .expect("seed federation provider");
    let sub = format!("r7-sub-{username}");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "INSERT INTO federation_link \
                 (user_id, provider_id, upstream_sub, linked_at, last_seen_at) \
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                rusqlite::params![
                    target.to_string(),
                    provider.id.to_string(),
                    sub,
                    chrono::Utc::now().to_rfc3339(),
                ],
            )?)
        })
        .await
        .expect("link user to provider");
    target
}

/// Dispatch §4 row 4: a link opened as another account is refused
/// (without consuming it), and still works for the real owner.
/// Mutation: remove the handler's own `row.user_id != user_id` check.
#[tokio::test]
async fn confirm_wrong_account_refused_then_owner_still_succeeds() {
    let (state, mailer) = test_app_with_mailer();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    set_email_and_verify(&state, admin.id, "alice@idp.test").await;

    let bob = make_target(&state, admin.id, "r101-series2-bob").await;
    let bob_session = sign_in_as(&state, bob).await;

    let csrf = csrf_via_overview(&state, &admin_session).await;
    let resp = request_self(
        &state,
        &admin_session,
        &csrf,
        "alice-new@idp.test",
        PASSWORD,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mails = mailer.drain().await;
    let mail = find_mail_to(&mails, "alice-new@idp.test");
    let token = extract_change_token(&mail);

    let csrf = csrf_via_overview(&state, &bob_session).await;
    let resp = confirm(&state, Some(&bob_session), &csrf, &token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(body.contains("Wrong account"), "{body}");

    let csrf = csrf_via_overview(&state, &admin_session).await;
    let resp = confirm(&state, Some(&admin_session), &csrf, &token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(body.contains("alice-new@idp.test"), "{body}");
}

/// Not itself a dispatch §4 row -- `/me/security/email/change` is
/// behind `SessionContext` like the rest of `/me/security/*`, so
/// "signed out" here is an ordinary auth-gate redirect, not the
/// "shows no address" case row 5 names (that is `/confirm-email-change`,
/// covered separately below). Still worth a regression: signed out,
/// `GET /me/security/email/change` does not reach the form, and the
/// `POST` is refused before the handler's own body runs. Mutation:
/// make either route public.
#[tokio::test]
async fn signed_out_request_route_is_refused() {
    let state = test_app();
    complete_setup_and_login(&state).await;

    let resp = get(&state, "/me/security/email/change", None).await;
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "a signed-out GET must not reach the form"
    );

    let resp = post(
        &state,
        "/me/security/email/change",
        None,
        "irrelevant-csrf",
        "_csrf=irrelevant-csrf&new_address=x@test.invalid",
    )
    .await;
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "a signed-out POST must be refused, not reach the handler's own refusal page"
    );
}

/// Dispatch §4 row 5: signed out, `GET /confirm-email-change` shows no
/// address (the page reuses `verify_email`'s own signed-out rendering,
/// R3's own precedent), and the `POST` is refused before the handler's
/// own body runs. Mutation: make either route public.
#[tokio::test]
async fn signed_out_confirm_route_shows_no_address_and_post_is_refused() {
    let state = test_app();
    complete_setup_and_login(&state).await;

    let resp = get(&state, "/confirm-email-change", None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains(r#"name="token""#),
        "a signed-out GET must show no confirmation form, and no address \
         (only the signed-in page has a token field): {body}"
    );

    let resp = confirm(&state, None, "irrelevant-csrf", "irrelevant-token").await;
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "a signed-out POST must be refused, not reach the handler's own refusal page"
    );
}

/// Dispatch §4 row 18: with no live request, the confirm page shows no
/// form -- just the "nothing is waiting" sentence. Mutation: always
/// render the form, live request or not.
#[tokio::test]
async fn confirm_page_with_no_live_request_shows_no_form() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let resp = get(&state, "/confirm-email-change", Some(&session)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains(r#"name="token""#),
        "no live request means no form: {body}"
    );
}

/// Dispatch §4 row 7: an address already in use by another account is
/// enumeration-safe -- the response and the requester's own audit row
/// (actor, target, action, result) are identical in shape to a free
/// address, for the identical typed input; only the mail differs (a
/// notice to the in-use case, a real confirmation link to the free
/// one). Mutation: make the in-use branch return the form with an
/// error instead of `Sent`.
#[tokio::test]
async fn in_use_address_is_indistinguishable_from_a_free_one() {
    let (state, mailer) = test_app_with_mailer();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    // Created before either request, so it does not show up as a more
    // recent `user.create` row than the request itself in the lookup
    // below (`recent_for_user` matches on actor *or* target, and `carol`
    // is created by this same admin actor).
    let carol = make_target(&state, admin.id, "r101-series2-carol").await;

    let csrf = csrf_via_overview(&state, &admin_session).await;
    let resp_free = request_self(&state, &admin_session, &csrf, "shared@idp.test", PASSWORD).await;
    assert_eq!(resp_free.status(), StatusCode::OK);
    let body_free = body_text(resp_free).await;
    let tail_free = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "auth.email.change_requested")
        .expect("auth.email.change_requested row");
    assert_eq!(tail_free.result, "ok");
    let mail_free = mailer.last().await.expect("confirmation mail");
    assert_eq!(mail_free.to, "shared@idp.test");

    // Now the same address belongs to another account.
    set_email_and_verify(&state, carol, "shared@idp.test").await;

    let csrf = csrf_via_overview(&state, &admin_session).await;
    let resp_taken = request_self(&state, &admin_session, &csrf, "shared@idp.test", PASSWORD).await;
    assert_eq!(resp_taken.status(), StatusCode::OK);
    let body_taken = body_text(resp_taken).await;
    // Not a full-body comparison: the page's own "pending change ...
    // until {expires}" block ticks forward between the two requests
    // regardless of correctness, so it is expected to differ. What
    // must not differ is the one sentence that tells the requester
    // what happened -- the same sentence either way is the
    // enumeration-safety property this test is checking.
    let sent_flash = "A confirmation link was sent to shared@idp.test.";
    assert!(
        body_free.contains(sent_flash),
        "free-address response must show the ordinary sent flash: {body_free}"
    );
    assert!(
        body_taken.contains(sent_flash),
        "in-use-address response must show the identical sent flash: {body_taken}"
    );
    let tail_taken = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "auth.email.change_requested")
        .expect("auth.email.change_requested row");
    assert_eq!(tail_taken.action, tail_free.action);
    assert_eq!(tail_taken.actor, tail_free.actor);
    assert_eq!(tail_taken.target, tail_free.target);
    assert_eq!(tail_taken.result, tail_free.result);

    // Only the mail differs: the "already in use" notice, not a real
    // confirmation link, and never to the account's own previous
    // address (it had none).
    let mail_taken = mailer.last().await.expect("in-use notice mail");
    assert_eq!(mail_taken.to, "shared@idp.test");
    assert!(
        !mail_taken.text_body.contains("/confirm-email-change#t="),
        "the in-use notice must carry no usable confirmation link: {}",
        mail_taken.text_body
    );
}

/// Fix round G3: the test above reuses the setup admin, who has no
/// previous address, so it could not show F1's first difference (the
/// notice row) and compared no cap. This one uses two otherwise
/// identical accounts, each with its own previous address, and
/// compares (per the review's own four points): the response and its
/// page; the person's own full event list, actions and results; and
/// the fourth request's refusal, counting an in-use attempt the same
/// as a free one. Mutations: (1) make the born-cancelled insert for
/// an in-use request a no-op (does not count toward the cap) -- the
/// cap half must fail; (2) skip the notice for an in-use request --
/// the event-list half must fail.
#[tokio::test]
async fn in_use_vs_free_full_comparison_with_a_previous_address() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let _admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    // A third account already holds the address the in-use scenario
    // will ask for.
    let holder = make_target(&state, admin.id, "r101-series2-g3-holder").await;
    set_email_and_verify(&state, holder, "g3-shared@idp.test").await;

    let free_user = make_target(&state, admin.id, "r101-series2-g3-free").await;
    set_email_and_verify(&state, free_user, "g3-free-old@idp.test").await;
    let free_session = sign_in_as(&state, free_user).await;
    stamp_fresh_password_proof(&state, &free_session).await;

    let in_use_user = make_target(&state, admin.id, "r101-series2-g3-in-use").await;
    set_email_and_verify(&state, in_use_user, "g3-in-use-old@idp.test").await;
    let in_use_session = sign_in_as(&state, in_use_user).await;
    stamp_fresh_password_proof(&state, &in_use_session).await;

    let csrf = csrf_via_overview(&state, &free_session).await;
    let resp_free = request_self(
        &state,
        &free_session,
        &csrf,
        "g3-free-new@idp.test",
        TARGET_PASSWORD,
    )
    .await;
    assert_eq!(resp_free.status(), StatusCode::OK);
    let body_free = body_text(resp_free).await;

    let csrf = csrf_via_overview(&state, &in_use_session).await;
    let resp_in_use = request_self(
        &state,
        &in_use_session,
        &csrf,
        "g3-shared@idp.test",
        TARGET_PASSWORD,
    )
    .await;
    assert_eq!(resp_in_use.status(), StatusCode::OK);
    let body_in_use = body_text(resp_in_use).await;

    // The response and its page: the same sentence shape either way,
    // each naming the address the person themselves just typed (this
    // is the self-service flow's own, already-trusted, render -- not
    // the admin redirect G1 fixed).
    assert!(
        body_free.contains("A confirmation link was sent to g3-free-new@idp.test."),
        "{body_free}"
    );
    assert!(
        body_in_use.contains("A confirmation link was sent to g3-shared@idp.test."),
        "{body_in_use}"
    );

    // The person's own full event list, actions and results -- not
    // just the newest row. An account with a previous address shows a
    // notice event for both; `address_in_use` still records `ok`
    // (fix round G2), so the shape matches exactly.
    let event_shape = |rows: Vec<sui_id_store::models::AuditLogRow>| {
        rows.into_iter()
            .filter(|r| r.action.starts_with("auth.email.change_"))
            .map(|r| (r.action, r.result))
            .collect::<Vec<_>>()
    };
    let free_events = event_shape(
        sui_id_store::repos::audit::recent_for_user(&state.db, free_user, 10)
            .await
            .expect("audit"),
    );
    let in_use_events = event_shape(
        sui_id_store::repos::audit::recent_for_user(&state.db, in_use_user, 10)
            .await
            .expect("audit"),
    );
    assert_eq!(
        free_events.len(),
        3,
        "change_requested, change_email_sent, change_notice_sent: {free_events:?}"
    );
    assert_eq!(
        free_events, in_use_events,
        "the person's own event list must have the same shape either way"
    );

    // The fourth request's refusal: three in-use requests in total
    // count toward the daily cap exactly like three free ones, so a
    // fourth request -- even to a free address -- is refused the same
    // way as the existing free-only cap test.
    for _ in 0..2 {
        let csrf = csrf_via_overview(&state, &in_use_session).await;
        let resp = request_self(
            &state,
            &in_use_session,
            &csrf,
            "g3-shared@idp.test",
            TARGET_PASSWORD,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_text(resp).await;
        assert!(
            body.contains("A confirmation link was sent to g3-shared@idp.test."),
            "{body}"
        );
    }
    let csrf = csrf_via_overview(&state, &in_use_session).await;
    let resp_fourth = request_self(
        &state,
        &in_use_session,
        &csrf,
        "g3-in-use-new-free@idp.test",
        TARGET_PASSWORD,
    )
    .await;
    assert_eq!(resp_fourth.status(), StatusCode::OK);
    let body_fourth = body_text(resp_fourth).await;
    assert!(
        body_fourth.contains("Too many requests in the last 24 hours. Try again later."),
        "a fourth request in 24 hours must be refused, even though three of them were \
         to an address already in use: {body_fourth}"
    );
}

/// Fix round F4: before this fix, the redirect after a successful
/// `POST /admin/users/{id}/email-change` carried no flash at all, so
/// the administrator had no way to tell the confirmation link
/// actually went out. Mutation: drop the `?flash=sent&address=...`
/// query from the success redirect -- the page then shows no sent
/// flash, and this test's `body.contains(...)` assertion fails.
#[tokio::test]
async fn admin_email_change_sent_flash_shows_the_new_address() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f4").await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, dana, "dana-f4@idp.test").await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let loc = location(&resp);
    // Fix round G1: the redirect carries no address at all -- it used
    // to append `&address=<the new address>`, putting a person's
    // address in access logs, proxy logs and browser history.
    assert_eq!(loc, format!("/admin/users/{dana}?flash=sent"));
    assert!(!loc.contains("dana-f4"), "{loc}");

    let resp = get(&state, &loc, Some(&admin_session)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains(
            "A confirmation link was sent. The change waits for the person to confirm it."
        ),
        "{body}"
    );
    // The pending-change row on the same page still names the real
    // address -- read from the database, not from the redirect.
    assert!(
        body.contains("Change to dana-f4@idp.test waiting for confirmation"),
        "{body}"
    );
}

/// Fix round G1: before this fix, `user_detail_flash` read an
/// `address` query parameter straight into the `sent` message with no
/// cross-check against the database -- so a crafted
/// `?flash=sent&address=<anything>` link, sent to an administrator,
/// put arbitrary (Leptos-escaped, so not markup, but still
/// misleading) text on a real `/admin/users/{id}` page. The query
/// param no longer exists; the handler ignores it if present.
/// Mutation: put `address` back on `UserDetailQuery` and thread it
/// into `user_detail_email_change_sent_flash`'s message again.
#[tokio::test]
async fn admin_user_detail_page_ignores_a_crafted_address_parameter() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-g1-craft").await;

    let resp = get(
        &state,
        &format!("/admin/users/{dana}?flash=sent&address=attacker-controlled%40evil.test"),
        Some(&admin_session),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains("attacker-controlled"),
        "a crafted address parameter must not reach the page: {body}"
    );
    assert!(
        body.contains(
            "A confirmation link was sent. The change waits for the person to confirm it."
        ),
        "{body}"
    );
}

/// `0.100.0` conformance follow-up (F1): `RefusedSameAddress` on the
/// administrator's own form names the account, never "your address"
/// -- the administrator is acting on someone else's account.
/// Mutation: map `RefusedSameAddress` back to
/// `me_email_change_refused_same_address`.
#[tokio::test]
async fn admin_email_change_refused_same_address_is_administrator_addressed() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let dana = seed_user(
        &state,
        "r101-series2-dana-f1-same",
        Some("dana-f1-same@idp.test"),
    )
    .await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, dana, "dana-f1-same@idp.test").await;
    assert_eq!(resp.status(), StatusCode::OK, "re-renders the form");
    let body = body_text(resp).await;
    assert!(
        body.contains("That is already r101-series2-dana-f1-same's address."),
        "{body}"
    );
    assert!(
        !body.contains("That is already your address."),
        "must not show the self-service wording: {body}"
    );
}

/// `0.100.0` conformance follow-up (F1): `RefusedDirectory`, same
/// reason as same-address above. Mutation: map `RefusedDirectory`
/// back to `me_overview_email_refused_directory_flash`.
#[tokio::test]
async fn admin_email_change_refused_directory_is_administrator_addressed() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let dana = seed_ldap_user(&state, "r101-series2-dana-f1-dir", "dana-f1-dir@idp.test").await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, dana, "new-f1-dir@idp.test").await;
    assert_eq!(resp.status(), StatusCode::OK, "re-renders the form");
    let body = body_text(resp).await;
    assert!(
        body.contains(
            "r101-series2-dana-f1-dir's address is managed by the directory, and is not verified here."
        ),
        "{body}"
    );
    assert!(
        !body.contains("This address is managed by your directory, and is not verified here."),
        "must not show the self-service wording: {body}"
    );
}

/// `0.100.0` conformance follow-up (F1): `RefusedSmtpOff` -- names
/// what the administrator can do, not "ask your administrator" (the
/// reader already is one). Mutation: map `RefusedSmtpOff` back to
/// `me_email_change_refused_smtp_off`.
#[tokio::test]
async fn admin_email_change_refused_smtp_off_is_administrator_addressed() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f1-smtp").await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, dana, "new-f1-smtp@idp.test").await;
    assert_eq!(resp.status(), StatusCode::OK, "re-renders the form");
    let body = body_text(resp).await;
    assert!(
        body.contains("Set up outgoing mail under System \u{2192} Email first."),
        "{body}"
    );
    assert!(
        !body.contains("Ask your administrator."),
        "must not show the self-service wording: {body}"
    );
}

/// `0.100.0` conformance follow-up (F2): with SMTP off, the
/// self-service overview page offers no "Change email" button --
/// `request_change` would refuse it immediately -- and shows the
/// explanatory line instead; with SMTP on, the button is back.
/// Mutation: show the button regardless of `smtp_enabled`.
#[tokio::test]
async fn self_service_overview_offers_the_button_with_smtp_on_and_the_line_with_it_off() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains(r#"href="/me/security/email/change""#),
        "no button with SMTP off: {body}"
    );
    // G1's fix round: this viewer is the setup-created administrator,
    // looking at their own account -- the one reader who can fix the
    // setting, so they get the administrator line, not the
    // account-holder "ask your administrator" (which would be asking
    // themselves). The role split itself has its own tests, below.
    assert!(
        body.contains("Set up outgoing mail under System \u{2192} Email first."),
        "{body}"
    );

    enable_smtp_row(&state).await;
    let resp = get(&state, "/me/security/overview", Some(&session)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains(r#"href="/me/security/email/change""#),
        "button restored with SMTP on: {body}"
    );
}

/// `0.100.0` conformance follow-up (F2): same, for the administrator's
/// own user-detail page and its "Change email" link. Mutation: show
/// the link regardless of `smtp_enabled`.
#[tokio::test]
async fn admin_user_detail_offers_the_link_with_smtp_on_and_the_line_with_it_off() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f2-link").await;

    let resp = get(
        &state,
        &format!("/admin/users/{dana}"),
        Some(&admin_session),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains(&format!(r#"href="/admin/users/{dana}/email-change""#)),
        "no link with SMTP off: {body}"
    );
    assert!(
        body.contains(
            "Set up outgoing mail under System \u{2192} Email before changing this address."
        ),
        "{body}"
    );

    enable_smtp_row(&state).await;
    let resp = get(
        &state,
        &format!("/admin/users/{dana}"),
        Some(&admin_session),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains(&format!(r#"href="/admin/users/{dana}/email-change""#)),
        "link restored with SMTP on: {body}"
    );
}

/// `0.100.0` conformance follow-up (F2): the self-service form's own
/// `GET` checks SMTP before the step-up, so a bookmarked or typed URL
/// does not send an account with no fresh factor through a step-up
/// for a change that would be refused regardless. Mutation: move the
/// SMTP check after `require_fresh_step_up`.
#[tokio::test]
async fn self_service_email_change_get_with_smtp_off_returns_to_overview_without_step_up() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    // Enrol MFA so the gate would actually fire were it reached (no
    // MFA => step-up is a no-op, same precedent as the test above).
    let secret = b"r101-series2-f2-step-up-secret\x00\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, admin.id, secret)
        .await
        .expect("pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, admin.id, b"[]")
        .await
        .expect("confirm");

    let resp = get(&state, "/me/security/email/change", Some(&session)).await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    assert_eq!(location(&resp), "/me/security/overview");
}

/// `0.100.0` conformance follow-up (F2): same, for the administrator's
/// own form GET. Mutation: move the SMTP check after
/// `require_fresh_step_up`.
#[tokio::test]
async fn admin_email_change_get_with_smtp_off_returns_to_user_detail_without_step_up() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let secret = b"r101-series2-f2-admin-step-up-s\x00\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, admin.id, secret)
        .await
        .expect("pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, admin.id, b"[]")
        .await
        .expect("confirm");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f2-getstepup").await;

    let resp = get(
        &state,
        &format!("/admin/users/{dana}/email-change"),
        Some(&admin_session),
    )
    .await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    assert_eq!(location(&resp), format!("/admin/users/{dana}"));
}

/// `0.100.0` conformance follow-up (F3): one wording for
/// `RefusedInvalidAddress`, at both the self-service and the
/// administrator's own email-change form -- not the second, separate
/// English literal that used to live at the self-service/admin sites
/// (`me_email_change_refused_invalid_address`, now removed). Mutation:
/// restore that key and point either site back at it.
#[tokio::test]
async fn email_change_invalid_address_wording_is_identical_self_and_admin() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f3").await;

    let csrf = fetch_csrf(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "not-an-email-address", PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::OK, "re-renders the form");
    let self_body = body_text(resp).await;
    assert!(
        self_body.contains("Enter an address like name@example.com."),
        "{self_body}"
    );

    let csrf = fetch_csrf(&state, &session).await;
    let resp = request_admin(&state, &session, &csrf, dana, "not-an-email-address").await;
    assert_eq!(resp.status(), StatusCode::OK, "re-renders the form");
    let admin_body = body_text(resp).await;
    assert!(
        admin_body.contains("Enter an address like name@example.com."),
        "{admin_body}"
    );
}

/// Sets a user's `role` column directly (no HTTP path changes role
/// except the admin console's own role-change flow, which is gated
/// behind step-up and not what this test is exercising) -- same
/// precedent as `r096_b2_stage5_admin_surface.rs`'s
/// `demote_to_auditor`, generalized to any role.
async fn set_role(state: &AppState, user_id: UserId, role: sui_id_store::models::Role) {
    let role_str = match role {
        sui_id_store::models::Role::Admin => "admin",
        sui_id_store::models::Role::Auditor => "auditor",
        sui_id_store::models::Role::User => "user",
    }
    .to_owned();
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = ?1 WHERE id = ?2",
                [role_str, user_id.to_string()],
            )?)
        })
        .await
        .expect("set role");
}

/// `0.100.0` conformance follow-up, fix round (G1): an administrator
/// looking at their own account is the one reader who can fix an
/// SMTP-off refusal, so with SMTP off they read the setting's location
/// -- not "ask your administrator", which would just be themselves --
/// at all three sites the review named: the change-email line, the
/// change refusal on `POST`, and the verification line. A user and an
/// auditor keep the account-holder wording, unchanged by this fix
/// round, since neither can fix the setting. One account, flipped
/// through all three roles on its one real-login session (`role` is
/// re-read from the database on every request, same precedent as
/// `r096_b2_stage5_admin_surface.rs`'s `demote_to_auditor`), so the
/// step-up evidence a real `/admin/login` grants is exercised for
/// every role, not assumed to carry over from a raw session insert.
#[tokio::test]
async fn self_service_smtp_off_shows_the_role_correct_line() {
    let state = test_app();
    complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    const G1_USERNAME: &str = "r101-series2-g1-viewer";
    const G1_PASSWORD: &str = "r101-series2-g1-viewer-password";
    let viewer = create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin.id),
        sui_id_core::admin::CreateUserSpec {
            username: G1_USERNAME,
            display_name: None,
            email: Some("g1-viewer@idp.test"),
            is_admin: true,
        },
        G1_PASSWORD,
    )
    .await
    .expect("create G1 viewer")
    .id;
    let session = login_again_for_admin(&state, G1_USERNAME, G1_PASSWORD).await;

    for role in [
        sui_id_store::models::Role::Admin,
        sui_id_store::models::Role::User,
        sui_id_store::models::Role::Auditor,
    ] {
        set_role(&state, viewer, role).await;
        let is_admin_viewer = role == sui_id_store::models::Role::Admin;

        let resp = get(&state, "/me/security/overview", Some(&session)).await;
        assert_eq!(resp.status(), StatusCode::OK, "role {role:?}");
        let body = body_text(resp).await;
        if is_admin_viewer {
            assert!(
                body.contains("Set up outgoing mail under System \u{2192} Email first."),
                "role {role:?}, change-email line: {body}"
            );
            assert!(
                body.contains(
                    "Verification needs email, which this server does not send. Set up \
                     outgoing mail under System \u{2192} Email to enable it."
                ),
                "role {role:?}, verification line: {body}"
            );
            assert!(
                !body.contains("Ask your administrator"),
                "role {role:?} must not read the account-holder wording: {body}"
            );
        } else {
            assert!(
                body.contains(
                    "Changing your email needs to send a confirmation mail, which this server \
                     is not configured to send. Ask your administrator."
                ),
                "role {role:?}, change-email line: {body}"
            );
            assert!(
                body.contains(
                    "Verification needs email, which this server does not send. Ask your \
                     administrator if you need to recover your account."
                ),
                "role {role:?}, verification line: {body}"
            );
            assert!(
                !body.contains("System \u{2192} Email"),
                "role {role:?} must not be told to configure the setting itself: {body}"
            );
        }

        let csrf = csrf_via_overview(&state, &session).await;
        let body_form = format!(
            "_csrf={csrf}&new_address={}",
            urlencode(&format!("new-g1-{role:?}@idp.test"))
        );
        let resp = post(
            &state,
            "/me/security/email/change",
            Some(&session),
            &csrf,
            &body_form,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "role {role:?}: re-renders the form"
        );
        let body = body_text(resp).await;
        if is_admin_viewer {
            assert!(
                body.contains("Set up outgoing mail under System \u{2192} Email first."),
                "role {role:?}, POST refusal: {body}"
            );
            assert!(
                !body.contains("Ask your administrator"),
                "role {role:?}, POST refusal must not read the account-holder wording: {body}"
            );
        } else {
            assert!(
                body.contains(
                    "Changing your email needs to send a confirmation mail, which this server \
                     is not configured to send. Ask your administrator."
                ),
                "role {role:?}, POST refusal: {body}"
            );
        }
    }
}

/// Fix round F4: same gap, the cancel route's own redirect. Mutation:
/// drop the `?flash=cancelled` query from the redirect when something
/// was actually cancelled.
#[tokio::test]
async fn admin_email_change_cancel_flash_shows_the_cancelled_notice() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana-f4-cancel").await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    request_admin(
        &state,
        &admin_session,
        &csrf,
        dana,
        "dana-f4-cancel@idp.test",
    )
    .await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let body = format!("_csrf={csrf}");
    let resp = post(
        &state,
        &format!("/admin/users/{dana}/email-change/cancel"),
        Some(&admin_session),
        &csrf,
        &body,
    )
    .await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let loc = location(&resp);
    assert_eq!(loc, format!("/admin/users/{dana}?flash=cancelled"));

    let resp = get(&state, &loc, Some(&admin_session)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("The pending email change was cancelled."),
        "{body}"
    );
}

/// Dispatch §4 row 8: a second request cancels the first -- the
/// first link is refused (without consuming it, D6), the second
/// still confirms. Mutation: skip the cancel in `U11`.
#[tokio::test]
async fn second_request_cancels_the_first_and_its_link_is_refused() {
    let (state, mailer) = test_app_with_mailer();
    enable_smtp_row(&state).await;
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    set_email_and_verify(&state, admin.id, "old@idp.test").await;

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "first@idp.test", PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mails = mailer.drain().await;
    let mail1 = find_mail_to(&mails, "first@idp.test");
    let token1 = extract_change_token(&mail1);

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "second@idp.test", PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mails = mailer.drain().await;
    let mail2 = find_mail_to(&mails, "second@idp.test");
    let token2 = extract_change_token(&mail2);

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = confirm(&state, Some(&session), &csrf, &token1).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("no longer valid") || body.contains("expired"),
        "the superseded link must be refused: {body}"
    );

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = confirm(&state, Some(&session), &csrf, &token2).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(body.contains("second@idp.test"), "{body}");
}

/// R5: an administrator starts the request, but confirming is always
/// the account holder's own act -- the `auth.email.changed` row's
/// actor is the person, never the administrator, even though `U11`'s
/// own request row is `user.email_change_requested` (the admin).
/// Mutation: record the admin as the actor on confirm, or let an
/// admin's own session confirm it.
#[tokio::test]
async fn admin_initiated_request_confirms_as_the_account_holder() {
    let (state, mailer) = test_app_with_mailer();
    enable_smtp_row(&state).await;
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let dana = make_target(&state, admin.id, "r101-series2-dana").await;
    let dana_session = sign_in_as(&state, dana).await;

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, dana, "dana-new@idp.test").await;
    assert!(
        resp.status().is_redirection(),
        "admin request success redirects to the user's own page: {}",
        resp.status()
    );
    let requested = sui_id_store::repos::audit::recent_for_user(&state.db, dana, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "user.email_change_requested")
        .expect("user.email_change_requested row");
    assert_eq!(requested.actor, Some(admin.id));
    assert_eq!(requested.target, Some(dana.to_string()));

    let mail = mailer.last().await.expect("confirmation mail");
    let token = extract_change_token(&mail);

    let csrf = csrf_via_overview(&state, &dana_session).await;
    let resp = confirm(&state, Some(&dana_session), &csrf, &token).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let changed = sui_id_store::repos::audit::recent_for_user(&state.db, dana, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "auth.email.changed")
        .expect("auth.email.changed row");
    assert_eq!(
        changed.actor,
        Some(dana),
        "confirming is always the account holder's own act (D1), never the admin's"
    );
}

/// Dispatch §4: "an administrator is refused on their own account" --
/// an administrator changes their own address through R4, not R5, so
/// `GET /admin/users/{admin_id}/email-change` redirects there rather
/// than offering the admin form. Mutation: drop the
/// `target == admin_id` check.
#[tokio::test]
async fn admin_targeting_their_own_account_redirects_to_self_service() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    let resp = get(
        &state,
        &format!("/admin/users/{}/email-change", admin.id),
        Some(&session),
    )
    .await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    assert_eq!(location(&resp), "/me/security/email/change");
}

/// Fix round F2: the `GET` redirect above only ever covered the admin
/// *form*. Before this fix, `POST /admin/users/{admin_id}/email-change`
/// had no check of its own at all -- an administrator could bypass the
/// redirect by posting the form directly and get an administrator-
/// initiated change started on their own account. `U11`'s own
/// transaction now refuses it (RequestEmailChangeOutcome::
/// RefusedOwnAccount), so nothing is written and no mail is sent.
/// Mutation: drop the `admin_id == Some(target_user_id)` check from
/// `request_email_change`.
#[tokio::test]
async fn admin_posting_their_own_account_to_the_admin_route_is_refused() {
    let (state, mailer) = test_app_with_mailer();
    let admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");

    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = request_admin(&state, &admin_session, &csrf, admin.id, "new@idp.test").await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "re-renders the form, not a redirect"
    );
    let body = body_text(resp).await;
    assert!(
        body.contains("Use your own account's security settings instead"),
        "shows the own-account refusal text: {body}"
    );

    let live = sui_id_store::repos::email_change_requests::find_live_for_user(
        &state.db,
        admin.id,
        state.clock.now(),
    )
    .await
    .expect("find live");
    assert!(live.is_none(), "nothing was written");
    assert!(mailer.drain().await.is_empty(), "no mail was sent");

    // The core's early check (picking page text, same as the existing
    // directory check) refuses this before ever calling `U11` -- so,
    // same as a directory refusal reached this way, no `U11` event is
    // recorded through this path. `U11`'s own transaction refusing it
    // too, independently, is covered at the store layer by
    // `commands::tests::runner::email_change::
    // u11_refuses_an_administrator_naming_their_own_account`.
    let requested = sui_id_store::repos::audit::recent_for_user(&state.db, admin.id, 5)
        .await
        .expect("audit")
        .into_iter()
        .find(|r| r.action == "user.email_change_requested");
    assert!(requested.is_none(), "the early check never reaches U11");
}

// ---------------------------------------------------------------------
// 0.97.0 R7: a stolen session alone must not move the recovery address
// for an account with no second factor (step-up is a no-op for one).
// ---------------------------------------------------------------------

/// RFC 155 series, commit 1: R7's tests below exercise the self-service
/// step-up gate (`/me/security/*`, exempt from the console's upcoming
/// factor/role check) -- nothing administrator-specific. The setup
/// wizard's forced-admin was only ever a convenient account to carry
/// RFC 154 D1's "a fresh password proof satisfies an account with no
/// second factor" case. A plain user is the honest subject now that a
/// console account is expected to hold a factor. Bootstraps the app
/// (the setup wizard always creates the first admin) and returns a
/// *separate*, plain user account's id and a real, fresh session for
/// it (a real `/admin/login`, not `sign_in_as`, so the login's own
/// password proof is fresh -- `r7_confirm_screen_never_carries_a_
/// password_field` depends on that).
async fn bootstrap_and_login_plain_user(state: &AppState, username: &str) -> (UserId, String) {
    let bootstrap_session = complete_setup_and_login(state).await;
    let bootstrap_admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("bootstrap admin");
    let actor = admin_actor_on_session(bootstrap_admin.id, &bootstrap_session);
    let row = create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: Some(username),
            email: None,
            is_admin: false,
        },
        PASSWORD,
    )
    .await
    .expect("create plain user");
    let session = login_again_for_self_service(state, username, PASSWORD).await;
    (row.id, session)
}

/// R7 item 1 (the finding, as a test): a password-only account, no
/// second factor, with a *stale* session (RFC 154 D1/D2: a fresh
/// sign-in's own password proof would satisfy the gate on its own --
/// this is the scenario where that proof has lapsed, not a fresh
/// login). The attacker holds only the cookie, offers no password at
/// all. Refused: no live request row, no `auth.email.change_requested`
/// event, no mail, and the account's own address is unchanged. A
/// refused request writes nothing, so a subsequent forgot-password
/// request for the attacker's address cannot show the address moved
/// either way -- it only shows that the reset path still does not
/// know that address, with or without this gate.
///
/// Mutation: skip `email_change_post`'s step-up gate entirely -- the
/// request commits, and this test's own first assertion fails.
#[tokio::test]
async fn r7_a_stolen_session_alone_cannot_move_the_address() {
    let (state, mailer) = test_app_with_mailer();
    let (target_id, session) = bootstrap_and_login_plain_user(&state, "r7-target-1").await;
    enable_smtp_row(&state).await;
    set_email_and_verify(&state, target_id, "victim@idp.test").await;
    // RFC 154 D1/D2: the login above already left a fresh password
    // proof -- a stolen session needs to be a *stale* one to test
    // "the cookie alone, with no proof" at all.
    make_step_up_stale(&state, &session).await;

    let before = sui_id_store::repos::audit::recent_for_user(&state.db, target_id, 50)
        .await
        .expect("audit")
        .into_iter()
        .filter(|r| r.action == "auth.email.change_requested")
        .count();

    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&new_address={}",
        urlencode("attacker@evil.invalid")
    );
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    // No proof at all (RFC 154 D1): redirected to the shared step-up
    // page rather than refused inline -- it never gets far enough to
    // ask "is this the right password", because none was offered.
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("/me/security/step-up"),
        "redirected to step-up: {} {}",
        resp.status(),
        location(&resp)
    );

    let after = sui_id_store::repos::audit::recent_for_user(&state.db, target_id, 50)
        .await
        .expect("audit")
        .into_iter()
        .filter(|r| r.action == "auth.email.change_requested")
        .count();
    assert_eq!(before, after, "no email-change request was recorded");

    let live = sui_id_store::repos::email_change_requests::find_live_for_user(
        &state.db,
        target_id,
        state.clock.now(),
    )
    .await
    .expect("find live");
    assert!(live.is_none(), "nothing was written");
    assert!(mailer.drain().await.is_empty(), "no mail was sent");

    let target_after = sui_id_store::repos::users::get(&state.db, target_id)
        .await
        .expect("target");
    assert_eq!(
        target_after.email.as_deref(),
        Some("victim@idp.test"),
        "the account's own address is unchanged"
    );

    // Not proof the address never moved -- a refused request writes
    // nothing, so there is no row to check either way. This only
    // shows the reset path still does not know the attacker's
    // address, with or without the gate above.
    forgot_password(&state, "attacker@evil.invalid").await;
    assert!(
        mailer.drain().await.is_empty(),
        "the reset path does not know the attacker's address"
    );
}

/// R7 item 2: a wrong password on the confirm screen is refused --
/// the screen re-renders with the same address and one sentence.
/// Nothing is recorded (no live request, no
/// `auth.email.change_requested` event, no mail), and L06 counts the
/// failure on the session exactly as it does for RFC 102 B7
/// (`r102_l06_*`).
///
/// Mutation: in `first_factor_proof_decision`, answer a wrong password
/// without running L06 at all -- the request is still refused the same
/// way, but the new failure-count assertion fails (B7's own
/// `r102_l06_*` tests stay green under this mutation -- they never
/// call this caller, so they cannot catch it).
#[tokio::test]
async fn r7_a_wrong_password_is_refused_and_records_nothing() {
    let (state, mailer) = test_app_with_mailer();
    let (target_id, session) = bootstrap_and_login_plain_user(&state, "r7-target-2").await;
    set_email_and_verify(&state, target_id, "victim@idp.test").await;
    // RFC 154 D1/D2: a fresh login's own password proof would satisfy
    // the gate on its own; make it stale so this reaches the step-up
    // page's password check at all.
    make_step_up_stale(&state, &session).await;

    let before = sui_id_store::repos::audit::recent_for_user(&state.db, target_id, 50)
        .await
        .expect("audit")
        .into_iter()
        .filter(|r| r.action == "auth.email.change_requested")
        .count();

    // No fresh proof: redirected to the shared step-up page.
    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("new@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert!(resp.status().is_redirection());
    assert_eq!(
        location(&resp),
        "/me/security/step-up?return_to=%2Fme%2Fsecurity%2Femail%2Fchange"
    );

    // The wrong password there is refused, and counted (L06).
    let step_up_csrf = extract_set_cookie(
        get(&state, &location(&resp), Some(&session))
            .await
            .headers(),
        "sui_id_csrf",
    )
    .expect("csrf cookie");
    let body = format!(
        "_csrf={step_up_csrf}&password=wrong-password&return_to=%2Fme%2Fsecurity%2Femail%2Fchange"
    );
    let resp = post(
        &state,
        "/me/security/step-up",
        Some(&session),
        &step_up_csrf,
        &body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body_text = body_text(resp).await;
    assert!(
        body_text.contains("We could not confirm it is you"),
        "{body_text}"
    );
    assert_eq!(
        failure_count(&state, &session).await,
        1,
        "L06 counts this the same as a wrong step-up code"
    );

    let after = sui_id_store::repos::audit::recent_for_user(&state.db, target_id, 50)
        .await
        .expect("audit")
        .into_iter()
        .filter(|r| r.action == "auth.email.change_requested")
        .count();
    assert_eq!(before, after, "no email-change request was recorded");

    let live = sui_id_store::repos::email_change_requests::find_live_for_user(
        &state.db,
        target_id,
        state.clock.now(),
    )
    .await
    .expect("find live");
    assert!(live.is_none(), "a wrong password writes nothing");
    assert!(mailer.drain().await.is_empty(), "no mail was sent");
}

/// R7 item 3: the right password lets the request through -- same
/// `Sent` response the rest of this suite already proves, now behind
/// the new gate rather than a no-op step-up.
#[tokio::test]
async fn r7_the_right_password_lets_the_request_through() {
    let (state, mailer) = test_app_with_mailer();
    enable_smtp_row(&state).await;
    let (target_id, session) = bootstrap_and_login_plain_user(&state, "r7-target-3").await;
    set_email_and_verify(&state, target_id, "victim@idp.test").await;

    let csrf = csrf_via_overview(&state, &session).await;
    let resp = request_self(&state, &session, &csrf, "new@idp.test", PASSWORD).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("A confirmation link was sent to new@idp.test."),
        "{body}"
    );
    let mails = mailer.drain().await;
    find_mail_to(&mails, "new@idp.test");
}

/// R7 item 5 (RFC 154 stage 2 §3.1/§3.4 widened this): a federated
/// account with no second factor, and no recorded step-up proof yet,
/// is challenged at every one of these three sites -- the shared
/// step-up gate, same as any other account with no fresh proof -- not
/// refused outright with a sentence (D6's old behaviour) and not
/// passed through unchallenged (the stage-1 interim, also gone). An
/// administrator can still start the change for this account (dispatch
/// §1) -- not re-tested here; `request_admin` is untouched by this
/// gate.
///
/// Mutation: in `email_change_post`, skip the `require_fresh_step_up`
/// call -- the GET still redirects (untouched), but the forged real-
/// submit `POST /me/security/email/change` now gets through, and this
/// test's own assertion on that response fails.
#[tokio::test]
async fn r7_a_federated_account_with_no_second_factor_is_challenged_everywhere() {
    let state = test_app();
    enable_smtp_row(&state).await;
    let _admin_session = complete_setup_and_login(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    let federated = provision_federated_user(&state, admin.id, "r7-federated").await;
    let session = sign_in_as(&state, federated).await;

    let resp = get(&state, "/me/security/email/change", Some(&session)).await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("/me/security/step-up"),
        "redirected to step-up: {} {}",
        resp.status(),
        location(&resp)
    );

    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("x@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change/confirm",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("/me/security/step-up"),
        "a forged confirm-screen POST is challenged the same way: {} {}",
        resp.status(),
        location(&resp)
    );

    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&new_address={}",
        urlencode("attacker@evil.invalid")
    );
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert!(
        resp.status().is_redirection() && location(&resp).starts_with("/me/security/step-up"),
        "a forged real-submit POST is challenged the same way: {} {}",
        resp.status(),
        location(&resp)
    );
    let live = sui_id_store::repos::email_change_requests::find_live_for_user(
        &state.db,
        federated,
        state.clock.now(),
    )
    .await
    .expect("find live");
    assert!(live.is_none(), "nothing was written either way");
}

/// R7 item 6 (RFC 154 D1/D6 widened this): the confirm screen itself
/// never carries a password field any more -- any proof now happens on
/// the shared step-up page, not inline on the confirm screen. A fresh
/// login already satisfies the real submit's gate for an account with
/// no second factor (D2); once that proof goes stale, the real submit
/// redirects to the step-up page, which shows the password form for
/// this account -- and the code form once it has a second factor.
#[tokio::test]
async fn r7_confirm_screen_never_carries_a_password_field() {
    let state = test_app();
    let (target_id, session) = bootstrap_and_login_plain_user(&state, "r7-target-5").await;
    set_email_and_verify(&state, target_id, "victim@idp.test").await;

    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("new@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change/confirm",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_text(resp).await;
    assert!(
        !page.contains(r#"name="current_password""#),
        "the confirm screen never carries a password field: {page}"
    );

    // A fresh login's own proof already satisfies the real submit.
    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("new@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a fresh login proof already satisfies step-up"
    );

    // Once stale, the real submit redirects to the step-up page, which
    // shows the password form -- no second factor yet.
    make_step_up_stale(&state, &session).await;
    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("new2@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert!(resp.status().is_redirection());
    assert_eq!(
        location(&resp),
        "/me/security/step-up?return_to=%2Fme%2Fsecurity%2Femail%2Fchange"
    );
    let step_up_page = get(&state, &location(&resp), Some(&session)).await;
    assert_eq!(step_up_page.status(), StatusCode::OK);
    let step_up_body = body_text(step_up_page).await;
    assert!(
        step_up_body.contains(r#"name="password""#),
        "no second factor: the step-up page shows the password form: {step_up_body}"
    );

    // Enrol a second factor; the step-up page now asks for a code
    // instead, and a password no longer satisfies it (D3).
    let secret = b"r101-series2-r7-step-up-secret\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, target_id, secret)
        .await
        .expect("pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, target_id, b"[]")
        .await
        .expect("confirm");

    let resp = get(
        &state,
        "/me/security/step-up?return_to=%2Fme%2Fsecurity%2Femail%2Fchange",
        Some(&session),
    )
    .await;
    let step_up_csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie");
    let page = body_text(resp).await;
    assert!(
        page.contains(r#"name="code""#) && !page.contains(r#"name="password""#),
        "a second factor: the code form, not the password one: {page}"
    );
    let step = chrono::Utc::now().timestamp() / 30;
    let code = sui_id_core::totp::code_for_step(secret, step).await;
    let body =
        format!("_csrf={step_up_csrf}&code={code}&return_to=%2Fme%2Fsecurity%2Femail%2Fchange");
    let resp = post(
        &state,
        "/me/security/step-up",
        Some(&session),
        &step_up_csrf,
        &body,
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "step-up itself must succeed: {}",
        resp.status()
    );

    let csrf = csrf_via_overview(&state, &session).await;
    let body = format!("_csrf={csrf}&new_address={}", urlencode("new3@idp.test"));
    let resp = post(
        &state,
        "/me/security/email/change",
        Some(&session),
        &csrf,
        &body,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the fresh TOTP step-up lets the retry through"
    );
}
