//! MFA / TOTP enrolment, login challenge, recovery codes, disable, admin-initiated reset.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};

use super::common::*;
use super::r102_stage1::sign_in;
use sui_id_shared::ids::WebauthnCredentialId;
use sui_id_store::models::Role;
use tower::ServiceExt;

/// A throwaway session for `user_id`, with a fresh password step-up
/// already recorded — `0.99.0` stage 1's in-transaction re-check (RFC
/// 102 B4) accepts it. Used by the two tests below that drive
/// `mfa::confirm_enrollment` directly, rather than through the gated
/// HTTP route (`enroll_mfa_for` goes through that route, with a real
/// session cookie, and needs none of this).
async fn seed_stepped_up_session(
    db: &sui_id_store::Database,
    user_id: sui_id_shared::ids::UserId,
) -> sui_id_shared::ids::SessionId {
    let id = sui_id_shared::ids::SessionId::new();
    let now = chrono::Utc::now();
    let row = sui_id_store::models::SessionRow {
        id,
        user_id,
        expires_at: now + chrono::Duration::hours(1),
        created_at: now,
        revoked_at: None,
        auth_methods: vec![sui_id_shared::AuthMethod::Pwd],
        last_step_up_at: Some(now),
        last_step_up_method: Some("password".to_owned()),
        last_used_at: None,
        authenticated_at: now,
        authenticated_by: sui_id_store::models::SignInTimeSource::Credential,
    };
    sui_id_store::commands::sign_in_with_password(db, row, None)
        .await
        .expect("seed stepped-up session");
    id
}

#[tokio::test]
async fn mfa_enroll_then_login_with_totp_succeeds() {
    use sui_id_core::totp;
    let state = test_app();
    // RFC 155 D2: the bootstrap admin holds a factor by default now; this
    // test does its own fresh enrolment, which U12/U15 refuse over an
    // existing one, so it needs the no-factor exception.
    let session = complete_setup_and_login_without_second_factor(&state).await;

    // Enrol.
    let (secret_b32, _codes) = enroll_mfa_for(&state, &session).await;
    let secret = decode_b32(&secret_b32);

    // Now: a fresh password login should *NOT* yield a session cookie
    // — instead it should set sui_id_pending_mfa and redirect.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=alice&password=alice-the-tester-password",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "expected redirect to MFA"
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.ends_with("/admin/login/mfa"), "got: {loc}");
    let pending =
        extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending_mfa cookie set");
    let session_cookie = extract_set_cookie(resp.headers(), "sui_id_session");
    assert!(
        session_cookie.is_none(),
        "session cookie must not be set before MFA"
    );

    // Submit a fresh TOTP code.
    let now = chrono::Utc::now().timestamp();
    // Use step+1 to avoid the replay-defence cursor we set at enrolment time.
    let step = now / 30 + 1;
    let code = totp::code_for_step(&secret, step).await;

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/login/mfa")
        .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie");

    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("code={code:06}&_csrf={csrf}")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa POST");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "expected redirect to /admin"
    );
    let session_cookie = extract_set_cookie(resp.headers(), "sui_id_session")
        .expect("session cookie issued after MFA success");
    assert!(!session_cookie.is_empty());
}

#[tokio::test]
async fn mfa_login_with_wrong_code_returns_401() {
    let state = test_app();
    // RFC 155 D2: the bootstrap admin holds a factor by default now; this
    // test does its own fresh enrolment, which U12/U15 refuse over an
    // existing one, so it needs the no-factor exception.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let _ = enroll_mfa_for(&state, &session).await;

    // Password login → pending.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=alice&password=alice-the-tester-password",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login");
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending");

    // Wrong code.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/login/mfa")
        .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("code=000000&_csrf={csrf}")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa POST");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(extract_set_cookie(resp.headers(), "sui_id_session").is_none());
}

#[tokio::test]
async fn mfa_login_with_recovery_code_succeeds_and_consumes_code() {
    let state = test_app();
    // RFC 155 D2: the bootstrap admin holds a factor by default now; this
    // test does its own fresh enrolment, which U12/U15 refuse over an
    // existing one, so it needs the no-factor exception.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (_secret_b32, codes) = enroll_mfa_for(&state, &session).await;
    let one_code = codes[0].clone();

    // Password login → pending.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=alice&password=alice-the-tester-password",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login");
    let pending = extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending");

    // Submit recovery code.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/login/mfa")
        .header(header::COOKIE, format!("sui_id_pending_mfa={pending}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa GET");
    let csrf = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_pending_mfa={pending}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!(
            "code={}&_csrf={csrf}",
            utf8_encode(&one_code)
        )))
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa POST");
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "recovery code should accept"
    );
    assert!(extract_set_cookie(resp.headers(), "sui_id_session").is_some());

    // Reusing the same recovery code must fail. We need a new pending row.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=alice&password=alice-the-tester-password",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login 2");
    let pending2 = extract_set_cookie(resp.headers(), "sui_id_pending_mfa").expect("pending2");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/login/mfa")
        .header(header::COOKIE, format!("sui_id_pending_mfa={pending2}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa GET 2");
    let csrf2 = extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf2");
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login/mfa")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_pending_mfa={pending2}; sui_id_csrf={csrf2}"),
        )
        .body(Body::from(format!(
            "code={}&_csrf={csrf2}",
            utf8_encode(&one_code)
        )))
        .expect("req");
    let resp = router.oneshot(req).await.expect("mfa POST replay");
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "recovery code must be single-use"
    );
}

#[tokio::test]
async fn mfa_disable_lets_user_log_in_with_password_only() {
    let state = test_app();
    // RFC 155 D2: the bootstrap admin holds a factor by default now; this
    // test does its own fresh enrolment, which U12/U15 refuse over an
    // existing one, so it needs the no-factor exception.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (secret_b32, _recovery_codes) = enroll_mfa_for(&state, &session).await;
    let csrf = fetch_csrf(&state, &session).await;
    // RFC 102 B3: recovery codes no longer satisfy step-up, so step up with
    // a TOTP code. Enrolment consumed the current step; use the next one,
    // which verification accepts (±1 step).
    let next_step = chrono::Utc::now().timestamp() / 30 + 1;
    let code = sui_id_core::totp::code_for_step(&decode_b32(&secret_b32), next_step).await;
    let step_up_body = format!("_csrf={csrf}&code={code:06}&return_to=/me/security/mfa");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/step-up")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(step_up_body))
                .expect("req"),
        )
        .await
        .expect("step-up");
    assert!(resp.status().is_redirection());

    // Disable MFA.
    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/me/security/mfa/disable")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("disable");
    assert!(resp.status().is_redirection());
    let alice = sui_id_store::repos::users::find_by_username(&state.db, "alice")
        .await
        .expect("alice");
    assert!(
        !sui_id_core::mfa::is_mfa_enabled(&state.db, alice.id)
            .await
            .unwrap()
    );

    // Password login should now go straight to a session.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=alice&password=alice-the-tester-password",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login post-disable");
    assert!(resp.status().is_redirection());
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!loc.ends_with("/admin/login/mfa"));
    assert!(extract_set_cookie(resp.headers(), "sui_id_session").is_some());
}

// ---------- admin-initiated MFA reset (v0.10.0) ----------

#[tokio::test]
async fn admin_can_reset_users_mfa_factors() {
    use sui_id_core::admin::{CreateUserSpec, admin_reset_mfa};
    use sui_id_core::mfa;
    use sui_id_core::time::system_clock;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, "alice")
        .await
        .expect("admin")
        .id;
    let clock = system_clock();

    // Create a second user (the target) and enrol TOTP for them.
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        CreateUserSpec {
            username: "bob",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "bob-very-strong-password",
    )
    .await
    .expect("create");
    let bob = sui_id_store::repos::users::find_by_username(&state.db, "bob")
        .await
        .expect("bob")
        .id;
    let ticket = mfa::start_enrollment(&state.db, "sui-id", bob, "bob")
        .await
        .expect("start");
    let step = clock.now().timestamp() / 30;
    let code = sui_id_core::totp::code_for_step(&ticket.secret, step).await;
    let bob_session = seed_stepped_up_session(&state.db, bob).await;
    let _ = mfa::confirm_enrollment(&state.db, &clock, bob, bob_session, code)
        .await
        .expect("confirm");
    assert!(mfa::is_mfa_enabled(&state.db, bob).await.unwrap());

    // Admin resets it.
    let report = admin_reset_mfa(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        bob,
        None,
    )
    .await
    .expect("reset");
    assert!(report.totp_removed);
    assert_eq!(report.passkeys_removed, 0);

    // MFA is now off for bob, and the audit log captured the reset.
    assert!(!mfa::is_mfa_enabled(&state.db, bob).await.unwrap());
    let audit = sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit");
    let reset_entries: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "mfa.admin_reset")
        .collect();
    assert_eq!(reset_entries.len(), 1, "exactly one reset row expected");
    assert_eq!(reset_entries[0].actor, Some(admin_id));
    assert_eq!(reset_entries[0].target, Some(bob.to_string()));
    let note = reset_entries[0].note.as_deref().unwrap_or("");
    assert!(
        note.contains("totp=removed") && note.contains("passkeys=0"),
        "audit note should describe what was removed; got {note:?}"
    );
}

#[tokio::test]
async fn admin_mfa_reset_via_http_redirects_and_disables_mfa_requirement() {
    use sui_id_core::admin::CreateUserSpec;
    use sui_id_core::mfa;
    use sui_id_core::time::system_clock;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, "alice")
        .await
        .expect("admin")
        .id;
    let clock = system_clock();

    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        CreateUserSpec {
            username: "carol",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "carol-very-strong-password",
    )
    .await
    .expect("create");
    let carol = sui_id_store::repos::users::find_by_username(&state.db, "carol")
        .await
        .expect("carol")
        .id;
    let ticket = mfa::start_enrollment(&state.db, "sui-id", carol, "carol")
        .await
        .expect("start");
    let step = clock.now().timestamp() / 30;
    let code = sui_id_core::totp::code_for_step(&ticket.secret, step).await;
    let carol_session = seed_stepped_up_session(&state.db, carol).await;
    let _ = mfa::confirm_enrollment(&state.db, &clock, carol, carol_session, code)
        .await
        .expect("confirm");

    // Sanity: a fresh password login for carol now goes to MFA challenge.
    // Carol cannot read the admin panel, so she signs in to `/me/security`;
    // an admin destination is refused before the MFA step (RFC 102 A7).
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "username=carol&password=carol-very-strong-password&next=/me/security",
        ))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login");
    assert!(resp.status().is_redirection());
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(loc.ends_with("/admin/login/mfa"), "got: {loc}");

    // Admin issues the reset via the HTTP endpoint.
    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/admin/users/{carol}/mfa-reset"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("reset");
    assert!(resp.status().is_redirection(), "got {}", resp.status());
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/admin/users")
    );

    assert!(!mfa::is_mfa_enabled(&state.db, carol).await.unwrap());
}

/// RFC 155 series check (2026-12-17), F15's D4 row: an administrator
/// removing their only authenticator app sees D4's sentence first --
/// and the removal itself is never refused (D4 chose "allowed, with a
/// warning" over "refuse it"); a plain user's own confirmation never
/// carries that sentence.
#[tokio::test]
async fn d4_console_admin_removal_sentence_shown_user_removal_not_refused() {
    use sui_id_core::totp;

    // Console admin: the bootstrap account (role Admin), with only a
    // TOTP factor -- disabling it would leave none.
    let admin_state = test_app();
    let admin_session = complete_setup_and_login_without_second_factor(&admin_state).await;
    let (secret_b32, _codes) = enroll_mfa_for(&admin_state, &admin_session).await;

    let page = build_router(admin_state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/mfa")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get mfa tab");
    assert_eq!(page.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(page.into_body()).await).into_owned();
    assert!(
        body.contains("admin console will then ask you to set up two-factor authentication again"),
        "D4's sentence must be in the disable confirmation for a console account: {body}"
    );

    // Step up, then disable: D4 says removal is allowed, never refused.
    let csrf = fetch_csrf(&admin_state, &admin_session).await;
    let next_step = chrono::Utc::now().timestamp() / 30 + 1;
    let code = totp::code_for_step(&decode_b32(&secret_b32), next_step).await;
    let step_up = build_router(admin_state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/step-up")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "_csrf={csrf}&code={code:06}&return_to=/me/security/mfa"
                )))
                .expect("req"),
        )
        .await
        .expect("step-up");
    assert!(step_up.status().is_redirection());

    let csrf = fetch_csrf(&admin_state, &admin_session).await;
    let disable = build_router(admin_state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/mfa/disable")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
                .expect("req"),
        )
        .await
        .expect("disable");
    assert!(
        disable.status().is_redirection(),
        "D4: removal is allowed, never refused, even when it leaves no factor: {}",
        disable.status()
    );
    let admin_row =
        sui_id_store::repos::users::find_by_username(&admin_state.db, super::common::USERNAME)
            .await
            .expect("admin row");
    assert!(
        !sui_id_core::mfa::is_mfa_enabled(&admin_state.db, admin_row.id)
            .await
            .unwrap(),
        "the factor was actually removed, not refused"
    );

    // Plain user: same enrollment, same confirmation page, no sentence.
    // Seeded directly (the same raw-`UserRow` shape other fixtures in
    // this suite use), needing no admin actor of its own.
    let user_state = test_app();
    let now = chrono::Utc::now();
    let plain_user_id = sui_id_shared::ids::UserId::new();
    sui_id_store::repos::users::create(
        &user_state.db,
        &sui_id_store::models::UserRow {
            email_verified_address: None,
            id: plain_user_id,
            username: "plain-user-d4".into(),
            display_name: None,
            is_admin: false,
            role: Role::User,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
            last_login_at: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
        },
    )
    .await
    .expect("create plain user");
    sui_id_store::repos::credentials::upsert(
        &user_state.db,
        &sui_id_store::models::CredentialRow {
            user_id: plain_user_id,
            password_hash: sui_id_core::password::hash_password("plain-user-password-2026!")
                .await
                .expect("hash"),
            updated_at: now,
        },
    )
    .await
    .expect("set password");
    let user_session = sign_in(&user_state, "plain-user-d4", "plain-user-password-2026!").await;
    let (_secret_b32, _codes) = enroll_mfa_for(&user_state, &user_session).await;
    let page = build_router(user_state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/mfa")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={user_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get mfa tab");
    assert_eq!(page.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(page.into_body()).await).into_owned();
    assert!(
        !body.contains("admin console will then ask you to set up two-factor authentication again"),
        "D4's sentence must never appear in a plain user's confirmation: {body}"
    );
}

/// `data-confirm="..."` on the page's one passkey-delete form (RFC 155
/// F23) -- not just anywhere in the body, since F23 moved the
/// confirmation text from an inline `onsubmit` into this attribute.
fn passkey_delete_data_confirm(body: &str) -> String {
    let marker = "data-confirm=\"";
    let at = body
        .find(marker)
        .expect("passkey delete form's data-confirm attribute");
    let after = &body[at + marker.len()..];
    let end = after.find('"').expect("data-confirm attribute closes");
    after[..end].to_owned()
}

async fn get_me_security_passkeys(state: &AppState, session: &str) -> String {
    let page = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/passkeys")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get passkeys tab");
    assert_eq!(page.status(), StatusCode::OK);
    String::from_utf8_lossy(&read_body(page.into_body()).await).into_owned()
}

async fn get_as_resp(state: &AppState, path: &str, session: &str) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get")
}

fn location(resp: &axum::http::Response<Body>) -> Option<String> {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// RFC 155 fix round F26: the passkey half of F15's D4 row -- a console
/// account with only a passkey sees D4's sentence, in the delete
/// form's own `data-confirm` attribute (F23), when it is the account's
/// only factor; gaining a second factor removes it from the same
/// form. Also covers the rest of §6's row that the TOTP-half test
/// above does not: after the removal the account is back on D2's path
/// (`GET /admin` -> 303 to `/me/security/overview`), and re-enrolling
/// restores `/admin`.
#[tokio::test]
async fn d4_passkey_half_sentence_and_row_continuation() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let admin_row = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin row");

    let cred = sui_id_store::models::UserWebauthnCredentialRow {
        id: WebauthnCredentialId::new(),
        user_id: admin_row.id,
        credential_id: vec![0x01, 0x02, 0x03],
        passkey_enc: Vec::new(),
        nickname: "only-passkey".into(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };
    sui_id_store::repos::user_webauthn_credentials::create(&state.db, &cred, b"{}")
        .await
        .expect("seed a passkey");

    // Only a passkey: the sentence shows, in the delete form's own
    // data-confirm attribute.
    let body = get_me_security_passkeys(&state, &session).await;
    let confirm = passkey_delete_data_confirm(&body);
    assert!(
        confirm
            .contains("admin console will then ask you to set up two-factor authentication again"),
        "D4's sentence must be in the passkey delete form's data-confirm attribute: {confirm}"
    );

    // Gain a second passkey: removing the *first* one would still
    // leave the second, so the sentence disappears from the body
    // entirely -- the case `holds_a_factor`'s `passkey_count` argument
    // (not its `totp_enabled` one) alone decides, unlike the TOTP case
    // just below.
    let second_cred = sui_id_store::models::UserWebauthnCredentialRow {
        id: WebauthnCredentialId::new(),
        user_id: admin_row.id,
        credential_id: vec![0x07, 0x08, 0x09],
        passkey_enc: Vec::new(),
        nickname: "second-passkey".into(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };
    sui_id_store::repos::user_webauthn_credentials::create(&state.db, &second_cred, b"{}")
        .await
        .expect("seed a second passkey");
    let body = get_me_security_passkeys(&state, &session).await;
    assert!(
        !body.contains("admin console will then ask you to set up two-factor authentication again"),
        "with a second passkey -- the notice must be gone from either form: {body}"
    );
    state
        .db
        .with_conn(move |conn| {
            sui_id_store::repos::user_webauthn_credentials::delete_within_tx(
                conn,
                second_cred.id,
                admin_row.id,
            )
        })
        .await
        .expect("remove the second passkey again");

    // Gain a second factor (TOTP) instead: the sentence disappears from
    // the same form the same way. The account now holds a factor (the
    // passkey), so a plain password proof no longer counts as fresh
    // (RFC 154 D1/D3); stamp a fresh step-up first, the same way the
    // removal step below does.
    refresh_step_up(&state, &session).await;
    let (_secret_b32, _codes) = enroll_mfa_for(&state, &session).await;
    let body = get_me_security_passkeys(&state, &session).await;
    let confirm = passkey_delete_data_confirm(&body);
    assert!(
        !confirm
            .contains("admin console will then ask you to set up two-factor authentication again"),
        "with a second factor -- the notice must be gone: {confirm}"
    );

    // Back to only-passkey (strip the TOTP factor directly, the same
    // way r155_console_checks.rs's D8 test does), then actually delete
    // the passkey through the real route: D4 says removal is allowed,
    // never refused, even though it is this account's last factor.
    state
        .db
        .with_conn({
            let id = admin_row.id;
            move |c| {
                Ok(c.execute(
                    "UPDATE user_totp SET enabled = 0 WHERE user_id = ?1",
                    [id.to_string()],
                )?)
            }
        })
        .await
        .expect("strip the TOTP factor again");
    refresh_step_up(&state, &session).await;
    let csrf = fetch_csrf(&state, &session).await;
    let delete = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/me/security/passkeys/{}/delete", cred.id))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("delete passkey");
    assert!(
        delete.status().is_redirection(),
        "the removal refused: D4 says removal is allowed, never refused, got {}",
        delete.status()
    );

    // The rest of §6's row: back on D2's path.
    let refused = get_as_resp(&state, "/admin", &session).await;
    assert_eq!(
        refused.status(),
        StatusCode::SEE_OTHER,
        "with no factor left, /admin must refuse again"
    );
    assert_eq!(
        location(&refused).as_deref(),
        Some("/me/security/overview"),
        "redirected to the account page"
    );

    // Re-enrol: /admin is reachable again.
    enroll_mfa_for(&state, &session).await;
    let readmitted = build_router(state.clone())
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
        readmitted.status(),
        StatusCode::OK,
        "re-enrolling restores /admin"
    );

    // A plain (non-console) user with only a passkey never sees the
    // sentence -- it is never a console account, so there is no
    // console-closing consequence to warn about.
    let user_state = test_app();
    let now = chrono::Utc::now();
    let plain_user_id = sui_id_shared::ids::UserId::new();
    sui_id_store::repos::users::create(
        &user_state.db,
        &sui_id_store::models::UserRow {
            email_verified_address: None,
            id: plain_user_id,
            username: "plain-user-d4-passkey".into(),
            display_name: None,
            is_admin: false,
            role: Role::User,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
            last_login_at: None,
            source: sui_id_store::models::UserSource::Local,
            external_stable_id: None,
        },
    )
    .await
    .expect("create plain user");
    sui_id_store::repos::credentials::upsert(
        &user_state.db,
        &sui_id_store::models::CredentialRow {
            user_id: plain_user_id,
            password_hash: sui_id_core::password::hash_password("plain-user-password-2026!")
                .await
                .expect("hash"),
            updated_at: now,
        },
    )
    .await
    .expect("set password");
    // Sign in before the passkey exists -- the account would otherwise
    // already hold a factor at sign-in time and face a passkey
    // challenge instead of landing with a plain session cookie.
    let user_session = sign_in(
        &user_state,
        "plain-user-d4-passkey",
        "plain-user-password-2026!",
    )
    .await;
    let plain_cred = sui_id_store::models::UserWebauthnCredentialRow {
        id: WebauthnCredentialId::new(),
        user_id: plain_user_id,
        credential_id: vec![0x04, 0x05, 0x06],
        passkey_enc: Vec::new(),
        nickname: "plain-user-passkey".into(),
        created_at: now,
        last_used_at: None,
    };
    sui_id_store::repos::user_webauthn_credentials::create(&user_state.db, &plain_cred, b"{}")
        .await
        .expect("seed the plain user's passkey");
    let body = get_me_security_passkeys(&user_state, &user_session).await;
    let confirm = passkey_delete_data_confirm(&body);
    assert!(
        !confirm
            .contains("admin console will then ask you to set up two-factor authentication again"),
        "the sentence shown to users: D4's sentence must never appear in a plain user's \
         passkey delete confirmation: {confirm}"
    );
}

/// *Reset two-factor* removes an authenticator app and every passkey, so
/// it is offered to an administrator for a person who holds either. It was
/// offered for the app alone, and a person who lost their only passkey
/// could not be helped from the console.
#[tokio::test]
async fn reset_two_factor_is_offered_for_a_person_who_holds_only_a_passkey() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let person = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username: "dana",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "dana-very-strong-password",
    )
    .await
    .expect("create")
    .id;
    let page = |state: AppState, session: String| async move {
        let resp = build_router(state)
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/admin/users/{person}"))
                    .header(header::COOKIE, format!("sui_id_session={session}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("user page");
        assert_eq!(resp.status(), StatusCode::OK);
        String::from_utf8(read_body(resp.into_body()).await.to_vec()).expect("utf-8")
    };
    let link = format!("/admin/users/{person}/mfa-reset-confirm");
    assert!(
        !page(state.clone(), session.clone()).await.contains(&link),
        "nothing to reset yet"
    );
    let cred = sui_id_store::models::UserWebauthnCredentialRow {
        id: WebauthnCredentialId::new(),
        user_id: person,
        credential_id: vec![0x0a],
        passkey_enc: Vec::new(),
        nickname: "only-passkey".into(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };
    sui_id_store::repos::user_webauthn_credentials::create(&state.db, &cred, b"{}")
        .await
        .expect("seed a passkey");
    assert!(
        page(state.clone(), session.clone()).await.contains(&link),
        "a person who holds only a passkey can be helped"
    );

    // And what is offered works for them.
    sui_id_core::admin::admin_reset_mfa(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        person,
        None,
    )
    .await
    .expect("reset");
    assert_eq!(
        sui_id_store::repos::user_webauthn_credentials::count_for_user(&state.db, person)
            .await
            .expect("count"),
        0
    );
}
