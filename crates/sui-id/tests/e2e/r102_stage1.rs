//! RFC 102 stage 1 — factor additions need proof (B7), step-up failures
//! are counted and throttled (L06, the step-up bucket), recovery codes no
//! longer satisfy step-up (B3), and a storage failure on the success path
//! is never counted as a wrong factor (A9).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::sync::Arc;
use sui_id::{AppState, build_router};
use sui_id_core::time::MockClock;
use sui_id_shared::ids::{SessionId, UserId};
use tower::ServiceExt;

const WRONG_PASSWORD: &str = "definitely-not-the-password";

pub(super) struct Resp {
    pub(super) status: StatusCode,
    pub(super) location: Option<String>,
    pub(super) body: String,
    pub(super) request_id: String,
}

/// A CSRF token from a self-service page, which any signed-in user (not
/// only an admin) can open.
pub(super) async fn me_csrf(state: &AppState, session: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/mfa")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa page");
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on /me/security/mfa")
}

pub(super) async fn post(state: &AppState, path: &str, session: &str, body: &str) -> Resp {
    let csrf = me_csrf(state, session).await;
    let body = if body.is_empty() {
        format!("_csrf={csrf}")
    } else {
        format!("_csrf={csrf}&{body}")
    };
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let request_id = request_id_of(resp.headers());
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        location,
        body,
        request_id,
    }
}

async fn get(state: &AppState, path: &str, session: &str) -> Resp {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let request_id = request_id_of(resp.headers());
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        location,
        body,
        request_id,
    }
}

/// Sign in through `/admin/login` with a self-service `next`, so a
/// non-admin also receives a session cookie.
pub(super) async fn sign_in(state: &AppState, username: &str, password: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={}&password={}&next=/me/security",
                    urlencode(username),
                    urlencode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie")
}

async fn user_of(state: &AppState, session: &str) -> UserId {
    let id: SessionId = session.parse().expect("session id");
    sui_id_store::repos::sessions::get(&state.db, id)
        .await
        .expect("session")
        .user_id
}

async fn scalar(state: &AppState, sql: String) -> i64 {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("scalar")
}

async fn text(state: &AppState, sql: String) -> Option<String> {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("text")
}

async fn exec(state: &AppState, sql: String) {
    state
        .db
        .with_conn(move |c| Ok(c.execute_batch(&sql)?))
        .await
        .expect("exec");
}

async fn failure_count(state: &AppState, session: &str) -> i64 {
    scalar(
        state,
        format!("SELECT step_up_failure_count FROM sessions WHERE id = '{session}'"),
    )
    .await
}

async fn events(state: &AppState, action: &str) -> i64 {
    scalar(
        state,
        format!("SELECT COUNT(*) FROM audit_log WHERE action = '{action}'"),
    )
    .await
}

/// Push `last_step_up_at` outside the freshness window (RFC 102 B4's
/// 5 minutes) without touching `last_step_up_method` — the proof is
/// still the one it was, just stale.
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

async fn is_revoked(state: &AppState, session: &str) -> bool {
    scalar(
        state,
        format!("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = '{session}'"),
    )
    .await
        == 1
}

pub(super) fn redirected_to_step_up(r: &Resp) -> bool {
    r.status.is_redirection()
        && r.location
            .as_deref()
            .is_some_and(|l| l.starts_with("/me/security/step-up"))
}

/// `0.99.0` stage 1 §3.4: `passkey_register_complete` never redirects —
/// it answers 200 with `{"path": ...}` in every outcome, including a
/// lapsed proof, which this checks for in place of
/// [`redirected_to_step_up`].
pub(super) fn answered_a_step_up_path(r: &Resp) -> bool {
    r.status.is_success()
        && r.body
            .contains("\"path\":\"/me/security/step-up?return_to=")
}

/// A signed-in admin with TOTP enabled. Returns (session, secret bytes).
/// RFC 155 D2: the bootstrap admin holds a factor by default now, so this
/// starts from the no-factor fixture -- the enrolment below is this
/// helper's whole point, and re-enrolling over an existing factor is
/// refused (U12/U15).
pub(super) async fn totp_user(state: &AppState) -> (String, Vec<u8>) {
    let session = complete_setup_and_login_without_second_factor(state).await;
    let (secret_b32, _codes) = enroll_mfa_for(state, &session).await;
    (session, decode_b32(&secret_b32))
}

/// The TOTP code for the step after the one enrolment consumed.
pub(super) async fn next_code(secret: &[u8]) -> String {
    let step = chrono::Utc::now().timestamp() / 30 + 1;
    format!(
        "{:06}",
        sui_id_core::totp::code_for_step(secret, step).await
    )
}

pub(super) async fn add_fake_passkey(state: &AppState, user: UserId) {
    exec(
        state,
        format!(
            "INSERT INTO user_webauthn_credentials \
             (id, user_id, credential_id, passkey_enc, nickname, created_at) \
             VALUES ('{}', '{user}', X'0102', X'00', 'test', '2026-01-01T00:00:00Z')",
            uuid::Uuid::new_v4()
        ),
    )
    .await;
}

// ── B7: the stolen session ───────────────────────────────────────────

#[tokio::test]
async fn r102_b7_stolen_session_with_a_factor_cannot_add_one_without_step_up() {
    let state = test_app();
    let (session, _secret) = totp_user(&state).await;
    let user = user_of(&state, &session).await;
    // The same cookie, held by a second client: no step-up has happened.

    let r = post(
        &state,
        "/me/security/passkeys/register/start",
        &session,
        "nickname=thief",
    )
    .await;
    assert!(redirected_to_step_up(&r), "passkey start: {}", r.status);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM webauthn_pending".into()).await,
        0,
        "no ceremony started"
    );

    let r = post(
        &state,
        "/me/security/passkeys/register/complete",
        &session,
        "credential=%7B%7D",
    )
    .await;
    assert!(
        answered_a_step_up_path(&r),
        "passkey complete: {} {}",
        r.status,
        r.body
    );

    let before = sui_id_core::mfa::count_recovery_codes_remaining(&state.db, user)
        .await
        .unwrap();
    let r = post(
        &state,
        "/me/security/mfa/recovery-codes/regenerate",
        &session,
        "",
    )
    .await;
    assert!(redirected_to_step_up(&r), "regenerate: {}", r.status);
    let blob_unchanged = sui_id_core::mfa::count_recovery_codes_remaining(&state.db, user)
        .await
        .unwrap();
    assert_eq!(before, blob_unchanged);
    assert_eq!(
        events(&state, "auth.mfa.factor_added").await,
        1,
        "only the enrolment"
    );
}

#[tokio::test]
async fn r102_b7_passkey_holder_cannot_enrol_totp_without_step_up_even_with_password() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let user = user_of(&state, &session).await;
    add_fake_passkey(&state, user).await;

    let r = post(
        &state,
        "/me/security/mfa/enroll/start",
        &session,
        &format!("current_password={}", urlencode(PASSWORD)),
    )
    .await;
    assert!(redirected_to_step_up(&r), "enroll start: {}", r.status);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM user_totp".into()).await,
        0,
        "no pending enrolment"
    );

    let r = post(
        &state,
        "/me/security/mfa/enroll/confirm",
        &session,
        "code=123456",
    )
    .await;
    assert!(redirected_to_step_up(&r), "enroll confirm: {}", r.status);
}

/// RFC 154 D1/D2: signing in already left a fresh password proof on the
/// session for an account with no second factor, so enrolment proceeds
/// immediately -- no separate password prompt right after login.
#[tokio::test]
async fn r102_b7_a_fresh_login_proof_satisfies_enrolment_immediately() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let ok = post(&state, "/me/security/mfa/enroll/start", &session, "").await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM user_totp".into()).await,
        1
    );
}

/// RFC 154 D1 end to end, through the real HTTP gate (not the store's own
/// in-transaction re-check -- `r102_b4_no_second_factor_steps_up_with_a_fresh_password`
/// in `r102_stage7.rs` proves that side), at the three sites the dispatch
/// names: signing out other sessions (`/me/security`), disabling a user
/// (`users_set_disabled`, asserting the exact `step_up=fresh:password:<n>`
/// note), and deleting an OAuth client (`clients_delete`). An admin,
/// stale, is redirected to the step-up page at each; submitting the
/// password there completes the action (RFC 154 D1's widening to a
/// password proof holds for a factor-bearing admin too, not only a
/// no-factor one). RFC 155 D2/item 8: the first site is self-service
/// and stays on the genuinely no-factor admin; the second and third are
/// console pages the door would otherwise refuse outright, with no
/// step-up page to redirect to at all, so the admin is given a factor
/// before reaching them.
#[tokio::test]
async fn r102_b7_d1_end_to_end_at_three_sites() {
    let mut state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let admin_id = user_of(&state, &session).await;

    // Site 1: `/me/security`'s sign-out of other sessions.
    let other = sign_in(&state, USERNAME, PASSWORD).await;
    make_step_up_stale(&state, &session).await;
    let challenged = post(
        &state,
        "/me/security/sessions/revoke-all-others",
        &session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(challenged.status.is_redirection(), "{}", challenged.status);
    let location = challenged.location.as_deref().expect("redirect location");
    assert!(location.starts_with("/me/security/step-up"), "{location}");
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "password={}&return_to={}",
            urlencode(PASSWORD),
            urlencode(location)
        ),
    )
    .await;
    assert!(stepped_up.status.is_redirection(), "{}", stepped_up.status);
    let after = post(
        &state,
        "/me/security/sessions/revoke-all-others",
        &session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(after.status.is_redirection(), "{}", after.status);
    assert!(is_revoked(&state, &other).await, "other session revoked");

    // Sites 2 and 3 are console pages; the door refuses a no-factor
    // admin before step-up staleness is ever checked. A real enrolment
    // gives this admin a factor -- RFC 154 D1's password fallback no
    // longer applies once it has one, so the step-ups below prove the
    // factor instead, and the `fresh:password:` note a few lines down
    // becomes `fresh:totp:`.
    let (secret_b32, _codes) = enroll_mfa_for(&state, &session).await;
    let secret = decode_b32(&secret_b32);
    // Pinned from here on: site 2 and site 3 each need their own fresh
    // TOTP code, and a real code is only valid within one 30-second
    // step either side of `clock.now()` -- two codes drawn that close
    // together in real time would collide (RFC 6238's own ±1-step
    // window plus `last_used_step`'s replay guard leaves no code
    // valid for both). Advancing a mock clock between them, rather
    // than sleeping the test, gives each its own window on demand.
    state.clock = Arc::new(MockClock::at(state.clock.now()));

    // Site 2: disabling a user (`users_set_disabled`).
    let bob = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username: "bob",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "bob-very-strong-password",
    )
    .await
    .expect("create bob")
    .id;
    make_step_up_stale(&state, &session).await;
    let challenged = post(
        &state,
        &format!("/admin/users/{bob}/disabled"),
        &session,
        "_confirmed=1&disabled=true",
    )
    .await;
    assert!(
        challenged
            .location
            .as_deref()
            .is_some_and(|l| l.starts_with("/me/security/step-up")),
        "{:?}",
        challenged.location
    );
    assert_eq!(
        scalar(
            &state,
            format!("SELECT is_disabled FROM users WHERE id = '{bob}'")
        )
        .await,
        0,
        "the stale attempt must not have disabled bob"
    );
    let step = state.clock.now().timestamp() / 30 + 1;
    let code = format!(
        "{:06}",
        sui_id_core::totp::code_for_step(&secret, step).await
    );
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "code={code}&return_to={}",
            urlencode(&format!("/admin/users/{bob}/disable-confirm"))
        ),
    )
    .await;
    assert!(stepped_up.status.is_redirection(), "{}", stepped_up.status);
    let disabled = post(
        &state,
        &format!("/admin/users/{bob}/disabled"),
        &session,
        "_confirmed=1&disabled=true",
    )
    .await;
    assert!(disabled.status.is_redirection(), "{}", disabled.status);
    let note = text(
        &state,
        format!("SELECT note FROM audit_log WHERE action = 'user.disable' AND target = '{bob}'"),
    )
    .await
    .expect("disable note");
    assert!(note.contains("step_up=fresh:totp:"), "{note}");

    // Site 3: deleting an OAuth client (`clients_delete`).
    // A fresh 30-second step for site 3's own code, clear of site 2's
    // (same reasoning as the pin above).
    state.clock = Arc::new(MockClock::at(
        state.clock.now() + chrono::Duration::seconds(31),
    ));
    let (client_id, _secret) = create_client(&state, &session).await;
    make_step_up_stale(&state, &session).await;
    let challenged = post(
        &state,
        &format!("/admin/clients/{client_id}/delete"),
        &session,
        "_confirmed=1&reason=cleanup",
    )
    .await;
    assert!(
        challenged
            .location
            .as_deref()
            .is_some_and(|l| l.starts_with("/me/security/step-up")),
        "{:?}",
        challenged.location
    );
    assert_eq!(
        scalar(
            &state,
            format!("SELECT is_deleted FROM clients WHERE id = '{client_id}'")
        )
        .await,
        0,
        "the stale attempt must not have deleted the client"
    );
    let step = state.clock.now().timestamp() / 30 + 1;
    let code = format!(
        "{:06}",
        sui_id_core::totp::code_for_step(&secret, step).await
    );
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "code={code}&return_to={}",
            urlencode(&format!("/admin/clients/{client_id}/delete-confirm"))
        ),
    )
    .await;
    assert!(
        stepped_up.status.is_redirection(),
        "{} {}",
        stepped_up.status,
        stepped_up.body
    );
    let deleted = post(
        &state,
        &format!("/admin/clients/{client_id}/delete"),
        &session,
        "_confirmed=1&reason=cleanup",
    )
    .await;
    assert!(deleted.status.is_redirection(), "{}", deleted.status);
    assert_eq!(
        scalar(
            &state,
            format!("SELECT is_deleted FROM clients WHERE id = '{client_id}'")
        )
        .await,
        1
    );
}

/// RFC 154 fix round F2: `clients_set_disabled` shares `main`'s
/// trailing-slash bug (`"/admin/clients/"` vs the literal `/admin/clients`
/// this handler and `clients_rotate_secret_post` both pass) -- the same
/// class of bug as the five sites §2's table already walked, but a sixth
/// and seventh real site, not covered by any existing step-up walk. Walks
/// it end to end: a stale session is challenged, the challenge points at
/// `/admin/clients` (this action's own return target, `ManageClient` --
/// no confirm page to go back to, unlike `clients_delete`), stepping up
/// there lets the retry through, and nothing was written before that.
#[tokio::test]
async fn r102_b7_clients_set_disabled_walks_through_step_up() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    // RFC 155 D2/item 8: this console page would otherwise refuse the
    // no-factor admin outright, before step-up staleness ever came up
    // -- and once the admin holds a factor, RFC 154 D1's password
    // fallback no longer applies either, so the real step-up below
    // must prove the factor, not a password. A real enrolment (not a
    // direct seed) leaves the secret this test needs for that.
    let (secret_b32, _codes) = enroll_mfa_for(&state, &session).await;
    let secret = decode_b32(&secret_b32);
    let (client_id, _secret) = create_client(&state, &session).await;

    make_step_up_stale(&state, &session).await;
    let challenged = post(
        &state,
        &format!("/admin/clients/{client_id}/disabled"),
        &session,
        "_confirmed=1&disabled=true",
    )
    .await;
    assert!(
        challenged
            .location
            .as_deref()
            .is_some_and(|l| l.starts_with("/me/security/step-up")),
        "{:?}",
        challenged.location
    );
    assert_eq!(
        scalar(
            &state,
            format!("SELECT is_disabled FROM clients WHERE id = '{client_id}'")
        )
        .await,
        0,
        "the stale attempt must not have disabled the client"
    );

    let code = next_code(&secret).await;
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!("code={code}&return_to={}", urlencode("/admin/clients")),
    )
    .await;
    assert!(stepped_up.status.is_redirection(), "{}", stepped_up.status);
    // The exact regression this walk exists to catch: `main`'s table had
    // `"/admin/clients/"` (trailing slash) while this handler's own
    // literal is `/admin/clients` (none) -- a mismatch that doesn't block
    // the retry below (the session really is fresh by then), it just
    // sends the person back to the wrong place. Assert the real
    // destination, not just "some redirect".
    assert_eq!(
        stepped_up.location.as_deref(),
        Some("/admin/clients"),
        "stepping up must return to this action's own target, not the generic fallback"
    );

    let disabled = post(
        &state,
        &format!("/admin/clients/{client_id}/disabled"),
        &session,
        "_confirmed=1&disabled=true",
    )
    .await;
    assert!(disabled.status.is_redirection(), "{}", disabled.status);
    assert_eq!(
        scalar(
            &state,
            format!("SELECT is_disabled FROM clients WHERE id = '{client_id}'")
        )
        .await,
        1
    );
}

#[tokio::test]
async fn r102_b7_local_user_without_a_factor_needs_the_password() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    // Let the login's own step-up proof go stale, so this account
    // reaches the gate with no fresh proof -- same as any account
    // whose freshness window has lapsed.
    make_step_up_stale(&state, &session).await;

    // No fresh step-up: redirected to the shared step-up page, no
    // enrolment row.
    let r = post(&state, "/me/security/mfa/enroll/start", &session, "").await;
    assert!(redirected_to_step_up(&r), "enroll start: {}", r.status);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM user_totp".into()).await,
        0
    );

    // Wrong password at the step-up page: refused, counted.
    let r2 = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "password={}&return_to=%2Fme%2Fsecurity%2Fmfa",
            urlencode(WRONG_PASSWORD)
        ),
    )
    .await;
    assert_eq!(r2.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM user_totp".into()).await,
        0
    );
    assert_eq!(failure_count(&state, &session).await, 1);
    assert_eq!(events(&state, "auth.step_up.failure").await, 1);

    // The passkey start also redirects to the same step-up page (it's
    // called by `static/webauthn.js` with `redirect: "manual"`, and
    // handles an opaque redirect identically regardless of what's
    // behind it).
    let r3 = post(
        &state,
        "/me/security/passkeys/register/start",
        &session,
        "nickname=mine",
    )
    .await;
    assert!(redirected_to_step_up(&r3), "passkey start: {}", r3.status);

    // The right password at the step-up page satisfies it...
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "password={}&return_to=%2Fme%2Fsecurity%2Fmfa",
            urlencode(PASSWORD)
        ),
    )
    .await;
    assert!(
        stepped_up.status.is_redirection(),
        "step-up succeeds: {}",
        stepped_up.status
    );

    // ...and enrolment now proceeds.
    let ok = post(&state, "/me/security/mfa/enroll/start", &session, "").await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM user_totp".into()).await,
        1
    );
}

/// RFC 154 3.5: `mfa_regenerate_recovery` gates through the same shared
/// step-up page as the other three sites, for a no-factor account too --
/// not only for the with-factor case `r102_b7_stolen_session_with_a_factor_cannot_add_one_without_step_up`
/// already covers. A no-factor account has never enrolled TOTP at all, so
/// the request past the gate is refused on that unrelated ground (no
/// `user_totp` row -- `CoreError::NotFound`) rather than succeeding --
/// what this test proves is that the gate itself, not the business rule
/// behind it, treated this site identically to the other three: redirected
/// while stale, satisfied by the right password.
#[tokio::test]
async fn r102_b7_local_user_without_a_factor_reaches_the_gate_at_regenerate_too() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    make_step_up_stale(&state, &session).await;

    let r = post(
        &state,
        "/me/security/mfa/recovery-codes/regenerate",
        &session,
        "",
    )
    .await;
    assert!(redirected_to_step_up(&r), "regenerate: {}", r.status);

    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!(
            "password={}&return_to=%2Fme%2Fsecurity%2Fmfa",
            urlencode(PASSWORD)
        ),
    )
    .await;
    assert!(
        stepped_up.status.is_redirection(),
        "step-up succeeds: {}",
        stepped_up.status
    );

    // Past the gate: refused by the unrelated business rule, not sent
    // back to step-up again.
    let r2 = post(
        &state,
        "/me/security/mfa/recovery-codes/regenerate",
        &session,
        "",
    )
    .await;
    assert!(
        !redirected_to_step_up(&r2),
        "the gate is satisfied now: {}",
        r2.status
    );
    assert_eq!(r2.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn r102_n1_fifth_wrong_password_on_the_step_up_page_revokes_the_session() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    make_step_up_stale(&state, &session).await;
    for i in 1..=5 {
        let r = post(
            &state,
            "/me/security/step-up",
            &session,
            &format!(
                "password={}&return_to=%2Fme%2Fsecurity%2Fmfa",
                urlencode(WRONG_PASSWORD)
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "attempt {i}");
    }
    assert!(is_revoked(&state, &session).await);
    assert_eq!(events(&state, "auth.step_up.failure").await, 4);
    assert_eq!(events(&state, "auth.step_up.session_revoked").await, 1);
    let next = get(&state, "/me/security/mfa", &session).await;
    // RFC 108 C5: the login redirect now carries the original request
    // back as `?next=`.
    assert!(
        next.status.is_redirection()
            && next.location.as_deref() == Some("/admin/login?next=%2Fme%2Fsecurity%2Fmfa"),
        "the next request is unauthenticated: {} {:?}",
        next.status,
        next.location
    );
}

#[tokio::test]
async fn r102_b7_directory_user_rebinds_and_federated_user_is_challenged() {
    use sui_id_store::user_source::InMemoryUserSource;
    let mut state = test_app();
    let _admin = complete_setup_and_login(&state).await;
    let mut users = std::collections::HashMap::new();
    users.insert(
        "bob".to_string(),
        (
            "bob-directory-password".to_string(),
            "uuid-bob".to_string(),
            None,
            None,
        ),
    );
    state.user_sources = vec![Arc::new(InMemoryUserSource {
        slug: "corp".into(),
        users,
    })];
    let bob = sign_in(&state, "bob", "bob-directory-password").await;
    // RFC 154 D1/D2: the directory sign-in (L03) already left a fresh
    // password proof. Make it stale so the gate actually redirects to
    // the step-up page for every case below, same as the local-user test.
    make_step_up_stale(&state, &bob).await;

    // Wrong directory password: counted.
    let r = post(
        &state,
        "/me/security/step-up",
        &bob,
        "password=nope&return_to=%2Fme%2Fsecurity%2Fmfa",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(failure_count(&state, &bob).await, 1);

    // The directory password re-binds, satisfying step-up...
    let stepped_up = post(
        &state,
        "/me/security/step-up",
        &bob,
        "password=bob-directory-password&return_to=%2Fme%2Fsecurity%2Fmfa",
    )
    .await;
    assert!(stepped_up.status.is_redirection(), "{}", stepped_up.status);
    // ...and enrolment now proceeds.
    let ok = post(&state, "/me/security/mfa/enroll/start", &bob, "").await;
    assert_eq!(ok.status, StatusCode::OK);

    // No reachable source: refused, not counted. Stale again -- the
    // enrolment above just re-satisfied step-up, which also reset the
    // failure counter to 0 (the same reset a successful TOTP or
    // WebAuthn step-up gets).
    make_step_up_stale(&state, &bob).await;
    let mut offline = state.clone();
    offline.user_sources = Vec::new();
    let r = post(
        &offline,
        "/me/security/step-up",
        &bob,
        "password=bob-directory-password&return_to=%2Fme%2Fsecurity%2Fmfa",
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failure_count(&state, &bob).await, 0);

    // A federated account: RFC 154 stage 2 §3.1 means linking a provider
    // stops the existing password freshness from counting at all (the
    // dispatch's own "a password freshness stops counting the moment the
    // account is linked"), so every gate below now redirects to the
    // step-up page -- neither D6's old outright refusal nor the stage-1
    // interim's free pass exists any more.
    let bob_id = user_of(&state, &bob).await;
    let now = chrono::Utc::now();
    let provider_row = sui_id_store::models::FederationProviderRow {
        id: sui_id_shared::ids::FederationProviderId::new(),
        slug: "up".into(),
        display_name: "Up".into(),
        issuer: "https://up.test".into(),
        client_id: "c".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: sui_id_store::models::ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: sui_id_store::models::ValidationStatus::RequiresReview,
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
    sui_id_store::repos::federation_provider::create_enabled_for_test(
        &state.db,
        &provider_row,
        None,
    )
    .await
    .expect("seed enabled federation provider");
    exec(
        &state,
        format!(
            "INSERT INTO federation_link (user_id, provider_id, upstream_sub, linked_at, \
             last_seen_at) VALUES ('{bob_id}', '{}', 'sub-1', '2026-01-01T00:00:00Z', \
             '2026-01-01T00:00:00Z');",
            provider_row.id
        ),
    )
    .await;
    let r = post(
        &state,
        "/me/security/passkeys/register/start",
        &bob,
        "nickname=x",
    )
    .await;
    assert!(redirected_to_step_up(&r), "{}", r.status);
    // Refused outright, before any credential check -- not counted either,
    // same as the unreachable-source case above.
    assert_eq!(failure_count(&state, &bob).await, 0);

    let r = post(&state, "/me/security/mfa/enroll/start", &bob, "").await;
    assert!(redirected_to_step_up(&r), "{}", r.status);
    assert_eq!(failure_count(&state, &bob).await, 0);

    // The general gate is no longer an exception either: stage 1's
    // interim (letting a federated no-second-factor account through
    // unchallenged) is gone in stage 2, so "revoke all others" is
    // challenged exactly like the two sites above.
    let r = post(
        &state,
        "/me/security/sessions/revoke-all-others",
        &bob,
        &format!("current_session={bob}"),
    )
    .await;
    assert!(
        redirected_to_step_up(&r),
        "stage 2 removes the interim free pass: {}",
        r.status
    );

    // The step-up page itself offers the linked, enabled provider as a
    // button, naming it, rather than any form field.
    let page = get(&state, "/me/security/step-up", &bob).await;
    assert!(page.body.contains("Up"), "{}", page.body);
    assert!(
        page.body.contains("/me/security/step-up/federated/up"),
        "{}",
        page.body
    );
}

// ── L06 on the step-up form ──────────────────────────────────────────

#[tokio::test]
async fn r102_l06_four_failures_then_success_resets_the_count() {
    let state = test_app();
    let (session, secret) = totp_user(&state).await;
    for _ in 0..4 {
        let r = post(
            &state,
            "/me/security/step-up",
            &session,
            "code=000000&return_to=/me/security/mfa",
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(failure_count(&state, &session).await, 4);
    let code = next_code(&secret).await;
    let ok = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!("code={code}&return_to=/me/security/mfa"),
    )
    .await;
    assert!(
        ok.status.is_redirection(),
        "step-up succeeds: {}",
        ok.status
    );
    assert_eq!(failure_count(&state, &session).await, 0);
    assert!(!is_revoked(&state, &session).await);
}

#[tokio::test]
async fn r102_l06_five_failures_revoke_the_session() {
    let state = test_app();
    let (session, _secret) = totp_user(&state).await;
    for _ in 0..5 {
        let r = post(
            &state,
            "/me/security/step-up",
            &session,
            "code=000000&return_to=/me/security/mfa",
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert!(is_revoked(&state, &session).await);
    assert_eq!(events(&state, "auth.step_up.session_revoked").await, 1);
    let next = get(&state, "/me/security/mfa", &session).await;
    // RFC 108 C5: the login redirect now carries the original request
    // back as `?next=`.
    assert_eq!(
        next.location.as_deref(),
        Some("/admin/login?next=%2Fme%2Fsecurity%2Fmfa")
    );
}

#[tokio::test]
async fn r102_step_up_bucket_refuses_a_burst() {
    let state = test_app();
    // No second factor: every step-up attempt is a wrong factor.
    let s1 = complete_setup_and_login_without_second_factor(&state).await;
    let s2 = sign_in(&state, USERNAME, PASSWORD).await;
    let s3 = sign_in(&state, USERNAME, PASSWORD).await;
    // Ten attempts spread over three sessions stay under each session's
    // revocation threshold; the eleventh from the same address is refused.
    let mut statuses = Vec::new();
    for i in 0..11 {
        let s = [&s1, &s2, &s3][i % 3];
        let r = post(
            &state,
            "/me/security/step-up",
            s,
            "code=000000&return_to=/me/security/mfa",
        )
        .await;
        statuses.push(r.status);
    }
    assert!(
        statuses[..10].iter().all(|s| *s == StatusCode::BAD_REQUEST),
        "{statuses:?}"
    );
    assert_eq!(statuses[10], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn r102_a9_storage_failure_on_the_success_path_is_not_counted() {
    let state = test_app();
    let (session, secret) = totp_user(&state).await;
    exec(
        &state,
        "CREATE TRIGGER r102_block_touch BEFORE UPDATE OF last_step_up_at ON sessions \
         BEGIN SELECT RAISE(ABORT, 'r102 test: step-up touch rejected'); END;"
            .into(),
    )
    .await;
    let code = next_code(&secret).await;
    let r = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!("code={code}&return_to=/me/security/mfa"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the uniform response");
    assert_eq!(failure_count(&state, &session).await, 0, "not counted");
    assert_eq!(events(&state, "auth.step_up.failure").await, 0);
}

// ── B3 ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn r102_b3_recovery_code_does_not_satisfy_step_up() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (_secret, codes) = enroll_mfa_for(&state, &session).await;
    let user = user_of(&state, &session).await;
    // Enrolment confirm already left a fresh TOTP proof (L02) -- record
    // it, so "unchanged" below means what it says rather than merely
    // "still null".
    let before = text(
        &state,
        format!("SELECT last_step_up_at FROM sessions WHERE id = '{session}'"),
    )
    .await;
    let r = post(
        &state,
        "/me/security/step-up",
        &session,
        &format!("code={}&return_to=/me/security/mfa", codes[0]),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        sui_id_core::mfa::count_recovery_codes_remaining(&state.db, user)
            .await
            .unwrap(),
        8,
        "not consumed"
    );
    let after = text(
        &state,
        format!("SELECT last_step_up_at FROM sessions WHERE id = '{session}'"),
    )
    .await;
    assert_eq!(before, after, "freshness unchanged");
}

// ── auth.mfa.factor_added is atomic with the enrolment ──────────────

#[tokio::test]
async fn r102_factor_added_rolls_back_with_its_write() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let ok = post(
        &state,
        "/me/security/mfa/enroll/start",
        &session,
        &format!("current_password={}", urlencode(PASSWORD)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);
    let user = user_of(&state, &session).await;
    let pending = sui_id_store::repos::user_totp::get(&state.db, user)
        .await
        .unwrap()
        .unwrap();
    let secret = sui_id_store::repos::user_totp::decrypt_secret(&state.db, &pending)
        .await
        .unwrap();
    exec(
        &state,
        "CREATE TRIGGER r102_reject_audit BEFORE INSERT ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'r102 test: audit rejected'); END;"
            .into(),
    )
    .await;
    let step = chrono::Utc::now().timestamp() / 30;
    let code = format!(
        "{:06}",
        sui_id_core::totp::code_for_step(&secret, step).await
    );
    let r = post(
        &state,
        "/me/security/mfa/enroll/confirm",
        &session,
        &format!("code={code}"),
    )
    .await;
    assert!(
        !r.status.is_success(),
        "confirm fails with the audit log down"
    );
    assert_eq!(
        scalar(&state, "SELECT enabled FROM user_totp".into()).await,
        0,
        "enrolment rolled back"
    );
}
