//! RFC 071, stage 5 fix 2: somebody who can sign in stays an
//! administrator.
//!
//! The safeguard before taking the admin role from somebody is whether
//! *another* admin is neither deleted nor disabled -- not a count of
//! non-deleted admins, which also counts disabled ones and so would
//! wrongly refuse taking the role from a *disabled* admin when one
//! enabled admin remains (that harms nobody). Each test here is named
//! after one row of the review's own fault table.
//!
//! Every acting admin here is bootstrapped via `/setup/admin` (no
//! factor), then given a real confirmed TOTP secret and signed in
//! again through the real `/admin/login` + `/admin/login/mfa` --
//! `CurrentAdmin`/`CurrentAdminOrAuditor` refuse any console actor
//! with no second factor (RFC 155 D2), so a session with no fresh,
//! real step-up never reaches this safeguard's own check at all. Same
//! precedent as `r155_console_checks.rs`'s `give_factor`.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use sui_id::{AppState, build_router};
use sui_id_shared::ids::UserId;
use sui_id_store::models::{Role, UserRow};
use tower::ServiceExt;

/// An `Admin`-role row with no credential of its own, created directly
/// -- same precedent as `r155_console_checks.rs`'s `a_second_admin`,
/// parameterized by the disabled/deleted state the test needs.
fn other_admin_row(disabled: bool, deleted: bool) -> UserRow {
    UserRow {
        email_verified_address: None,
        id: UserId::new(),
        username: format!("stage5-f2-other-admin-{}", uuid::Uuid::new_v4()),
        display_name: None,
        email: None,
        email_normalized: None,
        email_verified_at: None,
        preferred_lang: None,
        is_admin: true,
        role: Role::Admin,
        is_disabled: disabled,
        is_deleted: deleted,
        last_login_at: None,
        user_uuid: uuid::Uuid::new_v4(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        failed_login_count: 0,
        locked_until: None,
        source: sui_id_store::models::UserSource::Local,
        external_stable_id: None,
    }
}

/// Give `user_id` a confirmed TOTP secret directly -- the e2e-layer
/// sibling of the store's own `give_second_factor`, same precedent as
/// `r155_console_checks.rs`'s `give_factor`.
async fn give_factor(state: &AppState, user_id: UserId) {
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

/// Bootstrap the setup-wizard admin, give it a real factor, and sign
/// in again through the real MFA challenge so its session carries a
/// genuine, fresh step-up -- every `/admin/*` mutation and every
/// `CurrentAdminOrAuditor` read requires one (RFC 155 D2).
async fn setup_admin_with_factor(state: &AppState) -> (UserId, String) {
    let _ = complete_setup_and_login_without_second_factor(state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin_a");
    give_factor(state, admin.id).await;
    let session = login_again_for_admin(state, USERNAME, PASSWORD).await;
    (admin.id, session)
}

async fn role_confirm_get(
    state: &AppState,
    session: &str,
    target: UserId,
) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}/role-confirm?role=user"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("role-confirm")
}

async fn role_post(
    state: &AppState,
    session: &str,
    csrf: &str,
    target: UserId,
    role: &str,
) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{target}/role"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}&role={role}&_confirmed=1")))
                .expect("req"),
        )
        .await
        .expect("role post")
}

async fn admin_count_and_audit_count(state: &AppState) -> (i64, i64) {
    state
        .db
        .with_conn(|c| {
            let admins: i64 = c.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0 AND is_disabled = 0",
                [],
                |r| r.get(0),
            )?;
            let audited: i64 = c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'user.role_change'",
                [],
                |r| r.get(0),
            )?;
            Ok((admins, audited))
        })
        .await
        .expect("counts")
}

/// Fault: remove `AND is_disabled = 0` from the safeguard's query.
/// With the only other administrator disabled, demoting oneself is
/// refused -- on the confirmation page, on the `POST`, and in the
/// store command alone -- and nothing changes.
#[tokio::test]
async fn other_administrator_disabled_demoting_oneself_is_refused() {
    let state = test_app();
    let (admin_a, session) = setup_admin_with_factor(&state).await;
    let other = other_admin_row(true, false);
    sui_id_store::repos::users::create(&state.db, &other)
        .await
        .expect("create other admin");

    let before = admin_count_and_audit_count(&state).await;

    let resp = role_confirm_get(&state, &session, admin_a).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "confirm page");

    let csrf = fetch_csrf(&state, &session).await;
    let resp = role_post(&state, &session, &csrf, admin_a, "user").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "POST");

    let result = sui_id_store::commands::change_user_role(
        &state.db,
        admin_a,
        session.parse().expect("sid"),
        admin_a,
        Role::User,
        state.clock.now(),
    )
    .await;
    match result {
        Err(sui_id_store::StoreError::Conflict) => {}
        Err(other) => panic!("expected Conflict, got {other:?}"),
        Ok(_) => panic!("store command alone must also refuse"),
    }

    let after = admin_count_and_audit_count(&state).await;
    assert_eq!(before, after, "nothing changed, nothing was audited");
}

/// Same fault, under the deleted-not-disabled half of the safeguard.
#[tokio::test]
async fn other_administrator_deleted_demoting_oneself_is_refused() {
    let state = test_app();
    let (admin_a, session) = setup_admin_with_factor(&state).await;
    let other = other_admin_row(false, true);
    sui_id_store::repos::users::create(&state.db, &other)
        .await
        .expect("create other admin");

    let before = admin_count_and_audit_count(&state).await;

    let resp = role_confirm_get(&state, &session, admin_a).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "confirm page");

    let csrf = fetch_csrf(&state, &session).await;
    let resp = role_post(&state, &session, &csrf, admin_a, "user").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "POST");

    let result = sui_id_store::commands::change_user_role(
        &state.db,
        admin_a,
        session.parse().expect("sid"),
        admin_a,
        Role::User,
        state.clock.now(),
    )
    .await;
    match result {
        Err(sui_id_store::StoreError::Conflict) => {}
        Err(other) => panic!("expected Conflict, got {other:?}"),
        Ok(_) => panic!("store command alone must also refuse"),
    }

    let after = admin_count_and_audit_count(&state).await;
    assert_eq!(before, after, "nothing changed, nothing was audited");
}

/// Fault: make the function return `false` always. With the other
/// administrator enabled, demoting oneself works.
#[tokio::test]
async fn other_administrator_enabled_it_works() {
    let state = test_app();
    let (admin_a, session) = setup_admin_with_factor(&state).await;
    let other = other_admin_row(false, false);
    sui_id_store::repos::users::create(&state.db, &other)
        .await
        .expect("create other admin");

    let csrf = fetch_csrf(&state, &session).await;
    let resp = role_post(&state, &session, &csrf, admin_a, "user").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{:?}", resp.status());

    let row = sui_id_store::repos::users::get(&state.db, admin_a)
        .await
        .expect("get");
    assert_eq!(row.role, Role::User);
}

/// Fault: go back to a count of enabled ones, `<= 1`. The acting
/// admin (enabled) plus one disabled administrator -- "one enabled,
/// one disabled" -- taking the role from the **disabled** one works:
/// the acting admin alone is enough, since they can still sign in. A
/// `<= 1` count of enabled admins would count only the actor and
/// wrongly refuse it.
#[tokio::test]
async fn one_enabled_one_disabled_taking_the_role_from_the_disabled_one_works() {
    let state = test_app();
    let (_admin_a, session) = setup_admin_with_factor(&state).await;
    let disabled_other = other_admin_row(true, false);
    sui_id_store::repos::users::create(&state.db, &disabled_other)
        .await
        .expect("create disabled other admin");

    let csrf = fetch_csrf(&state, &session).await;
    let resp = role_post(&state, &session, &csrf, disabled_other.id, "user").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{:?}", resp.status());

    let row = sui_id_store::repos::users::get(&state.db, disabled_other.id)
        .await
        .expect("get");
    assert_eq!(row.role, Role::User);
}

async fn body_text(resp: axum::http::Response<Body>) -> String {
    String::from_utf8(read_body(resp.into_body()).await).expect("utf8 body")
}

async fn detail_get(state: &AppState, session: &str, target: UserId) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("detail GET")
}

/// Fault: show the form always (never the sentence). The only
/// administrator who can sign in sees the sentence instead of the
/// form, on their own page; with another administrator who can sign
/// in, they see the form and not the sentence; an auditor sees
/// neither -- the whole section is for administrators only.
#[tokio::test]
async fn the_only_signinable_admin_sees_the_sentence_with_another_the_form_an_auditor_neither() {
    let state = test_app();
    let (admin_a, session) = setup_admin_with_factor(&state).await;

    // Scenario A: admin_a is the only one who can sign in.
    let resp = detail_get(&state, &session, admin_a).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("only administrator who can sign in"),
        "{body}"
    );
    assert!(!body.contains(r#"name="role""#), "{body}");

    // Scenario B: with another admin who can sign in.
    let other = other_admin_row(false, false);
    sui_id_store::repos::users::create(&state.db, &other)
        .await
        .expect("create other admin");
    let resp = detail_get(&state, &session, admin_a).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(body.contains(r#"name="role""#), "{body}");
    assert!(
        !body.contains("only administrator who can sign in"),
        "{body}"
    );

    // Scenario C: an auditor views the same page -- neither.
    let mut auditor = other_admin_row(false, false);
    auditor.id = UserId::new();
    auditor.role = Role::Auditor;
    auditor.is_admin = false;
    auditor.username = format!("stage5-f2-auditor-{}", uuid::Uuid::new_v4());
    sui_id_store::repos::users::create(&state.db, &auditor)
        .await
        .expect("create auditor");
    sui_id_store::repos::credentials::upsert(
        &state.db,
        &sui_id_store::models::CredentialRow {
            user_id: auditor.id,
            password_hash: sui_id_core::password::hash_password("Str0ng-Passw0rd-2026!")
                .await
                .expect("hash"),
            updated_at: Utc::now(),
        },
    )
    .await
    .expect("set auditor password");
    give_factor(&state, auditor.id).await;
    let auditor_session =
        login_again_for_admin(&state, &auditor.username, "Str0ng-Passw0rd-2026!").await;
    let resp = detail_get(&state, &auditor_session, admin_a).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        !body.contains("only administrator who can sign in"),
        "{body}"
    );
    assert!(!body.contains(r#"name="role""#), "{body}");
}

/// Fault: put a default back (`unwrap_or(1)` / similar) at
/// `role_change_authorized`'s one call to the safeguard. The store
/// level's own `another_admin_can_sign_in_propagates_a_users_read_
/// failure` (`sui-id-store`) mutation-tests that this function itself
/// returns `Err`, not a swallowed default, on a `users`-table read
/// failure; this is the outer-bound product guard: under that same
/// failure, `CurrentAdminOrAuditor`'s own `users` read (which every
/// admin request performs first, to identify the viewer) already
/// fails before this page's handler body runs, so the sentence can
/// never appear here either way -- the ordinary error page is shown
/// instead, same as it would be for any other admin page.
#[tokio::test]
async fn users_unreadable_at_the_check_is_the_error_page_not_the_sentence() {
    let state = test_app();
    let (admin_a, session) = setup_admin_with_factor(&state).await;

    state
        .db
        .with_conn(|c| Ok(c.execute_batch("ALTER TABLE users RENAME TO users_gone")?))
        .await
        .expect("break users table");

    let resp = detail_get(&state, &session, admin_a).await;
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "unreadable users must never render the detail page"
    );
    let body = body_text(resp).await;
    assert!(
        !body.contains("only administrator who can sign in"),
        "{body}"
    );
}

/// Two administrators, each disabling the other at the exact same
/// time: one succeeds, one is refused, and exactly one administrator
/// is left able to sign in -- closed by the transaction's own
/// existing requirement that the actor be an administrator, not
/// disabled, with a live session, the same mechanism
/// `u05_concurrent_demotions_of_the_last_two_admins_leave_exactly_one`
/// (`sui-id-store`) already proves for role changes.
///
/// `disable_user` revokes the loser's session in the very same
/// transaction that disables them, so this particular race is closed
/// by `revoked_at` alone -- measured directly: removing `u.is_disabled
/// = 0` from `require_live_session_within_tx` does not turn this test
/// red. That clause's own fault is isolated instead by the
/// store-level `require_live_session_within_tx_refuses_a_disabled_
/// actor_even_with_a_live_session` (`sui-id-store`), which disables a
/// session's owner without touching the session (the test-support
/// `set_disabled` path, same shape as a disable that doesn't also
/// revoke sessions) and confirms the clause alone refuses it.
#[tokio::test]
async fn two_admins_disabling_each_other_concurrently_leaves_one_admin() {
    let state = test_app();
    let (admin_a, session_a) = setup_admin_with_factor(&state).await;
    let admin_actor = admin_actor_on_session(admin_a, &session_a);
    let admin_b = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        sui_id_core::admin::CreateUserSpec {
            username: "stage5-f2-admin-b",
            display_name: None,
            email: None,
            is_admin: true,
        },
        "Str0ng-Passw0rd-2026!",
    )
    .await
    .expect("create admin_b");
    give_factor(&state, admin_b.id).await;
    let session_b =
        login_again_for_admin(&state, "stage5-f2-admin-b", "Str0ng-Passw0rd-2026!").await;

    let csrf_a = fetch_csrf(&state, &session_a).await;
    let csrf_b = fetch_csrf(&state, &session_b).await;

    let state_a = state.clone();
    let session_a2 = session_a.clone();
    let csrf_a2 = csrf_a.clone();
    let target_b = admin_b.id;
    let handle_a = tokio::spawn(async move {
        build_router(state_a.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/users/{target_b}/disabled"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(
                        header::COOKIE,
                        format!("sui_id_session={session_a2}; sui_id_csrf={csrf_a2}"),
                    )
                    .body(Body::from(format!(
                        "_csrf={csrf_a2}&disabled=true&_confirmed=1"
                    )))
                    .expect("req"),
            )
            .await
            .expect("disable b")
    });

    let state_b = state.clone();
    let session_b2 = session_b.clone();
    let csrf_b2 = csrf_b.clone();
    let target_a = admin_a;
    let handle_b = tokio::spawn(async move {
        build_router(state_b.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/users/{target_a}/disabled"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(
                        header::COOKIE,
                        format!("sui_id_session={session_b2}; sui_id_csrf={csrf_b2}"),
                    )
                    .body(Body::from(format!(
                        "_csrf={csrf_b2}&disabled=true&_confirmed=1"
                    )))
                    .expect("req"),
            )
            .await
            .expect("disable a")
    });

    let resp_a = handle_a.await.expect("join a");
    let resp_b = handle_b.await.expect("join b");
    assert!(!resp_a.status().is_server_error(), "{}", resp_a.status());
    assert!(!resp_b.status().is_server_error(), "{}", resp_b.status());

    // A win redirects to the user list (`users_set_disabled`'s own
    // success path); a loss redirects to the step-up re-confirmation
    // page instead (`gated_command_error`'s `StepUpRequired` mapping,
    // the same `303` status as a win) -- so the two must be told apart
    // by `Location`, not by status code alone.
    fn location(resp: &axum::http::Response<Body>) -> Option<String> {
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
    let successes = [&resp_a, &resp_b]
        .iter()
        .filter(|r| {
            r.status() == StatusCode::SEE_OTHER && location(r).as_deref() == Some("/admin/users")
        })
        .count();
    assert_eq!(successes, 1, "exactly one disable must win the race");

    let still_enabled: i64 = state
        .db
        .with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_disabled = 0 AND is_deleted = 0",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("count");
    assert_eq!(
        still_enabled, 1,
        "exactly one administrator must be left able to sign in"
    );
}
