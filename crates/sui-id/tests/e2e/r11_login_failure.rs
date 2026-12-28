//! R11 Part 1 — login failures through the real handler.
//!
//! - 1a: with `audit_log` inserts failing, a wrong password for a known
//!   user gets the same 401 as an unknown user, the failure counter does
//!   not advance. Since RFC 102 L01, a correct password no longer signs
//!   in either: the success event cannot be written, so no session is
//!   committed, and the response is the same uniform 401.
//! - 1b: a non-credential failure is logged at error level; an ordinary
//!   credential failure is not; the password never appears.
//! - 1c: every failure branch returns an identical status, body and
//!   metric increment.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::UserId;
use sui_id_store::metrics::{Metrics, signin_result};
use sui_id_store::models::{CredentialRow, Role, UserRow, UserSource};
use sui_id_store::repos::{credentials, users};
use tower::ServiceExt;

const WRONG: &str = "definitely-not-the-password";

fn app_with_metrics() -> AppState {
    let mut state = test_app();
    state.metrics = Some(Metrics::new().expect("metrics"));
    state
}

fn wrong_password_count(state: &AppState) -> u64 {
    state
        .metric()
        .expect("metrics enabled")
        .signin_attempts_total
        .with_label_values(&[signin_result::WRONG_PASSWORD])
        .get()
}

async fn post_login(
    state: &AppState,
    username: &str,
    password: &str,
) -> (StatusCode, Vec<u8>, bool, String) {
    let router = build_router(state.clone());
    let body = format!(
        "username={}&password={}&next=",
        urlencode(username),
        urlencode(password)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("login");
    let status = resp.status();
    let has_session = extract_set_cookie(resp.headers(), "sui_id_session").is_some();
    let request_id = request_id_of(resp.headers());
    let bytes = read_body(resp.into_body()).await;
    (status, bytes, has_session, request_id)
}

/// A local user with a password, optionally disabled or locked.
async fn seed_user(state: &AppState, username: &str, password: &str) -> UserId {
    let now = chrono::Utc::now();
    let uid = UserId::new();
    users::create(
        &state.db,
        &UserRow {
            email_verified_address: None,
            id: uid,
            username: username.into(),
            display_name: None,
            is_admin: false,
            role: Role::User,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: UserSource::Local,
            external_stable_id: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
        },
    )
    .await
    .expect("create user");
    credentials::upsert(
        &state.db,
        &CredentialRow {
            user_id: uid,
            password_hash: sui_id_core::password::hash_password(password)
                .await
                .expect("hash"),
            updated_at: now,
        },
    )
    .await
    .expect("credential");
    uid
}

async fn exec(state: &AppState, sql: &'static str) {
    state
        .db
        .with_conn(move |c| Ok(c.execute_batch(sql)?))
        .await
        .expect("sql");
}

async fn failed_login_count(state: &AppState, username: &'static str) -> i64 {
    state
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT failed_login_count FROM users WHERE username = ?1",
                [username],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("count")
}

/// Make every insert into `audit_log`, and only `audit_log`, fail.
async fn break_audit_log(state: &AppState) {
    exec(
        state,
        "CREATE TRIGGER r11_reject_audit BEFORE INSERT ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'r11 test: audit_log insert rejected'); END;",
    )
    .await;
}

// ── 1a ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn r11_1a_audit_outage_known_user_wrong_password() {
    // Control: with the audit log working, a wrong password is counted.
    let control = test_app();
    complete_setup_and_login(&control).await;
    let (status, _, _, _) = post_login(&control, USERNAME, WRONG).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(failed_login_count(&control, USERNAME).await, 1);

    let state = test_app();
    // RFC 155 D2: the bootstrap default now already holds a factor, but
    // this test's own point is a single-step password login during an
    // audit outage (a correct password must get the uniform failure,
    // not a 303 to the MFA challenge) -- the no-factor fixture keeps
    // that single-step shape.
    complete_setup_and_login_without_second_factor(&state).await;
    break_audit_log(&state).await;

    let (unknown_status, unknown_body, _, _) = post_login(&state, "nobody-here", WRONG).await;
    let (known_status, known_body, _, _) = post_login(&state, USERNAME, WRONG).await;
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(known_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        known_body, unknown_body,
        "known-user store failure must look like any failure"
    );
    assert_eq!(
        failed_login_count(&state, USERNAME).await,
        0,
        "U22 rolled back: the wrong password was not counted"
    );

    // RFC 102 L01: no unaudited session. A correct password gets the
    // uniform failure, and is not counted as a wrong one (A9).
    let (ok_status, ok_body, has_session, _) = post_login(&state, USERNAME, PASSWORD).await;
    assert_eq!(ok_status, StatusCode::UNAUTHORIZED);
    assert!(
        !has_session,
        "the correct password no longer signs in during the outage"
    );
    assert_eq!(ok_body, unknown_body, "the uniform failure body");
    assert_eq!(failed_login_count(&state, USERNAME).await, 0);
}

// ── 1b ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn r11_1b_non_credential_failure_is_logged_without_password() {
    let state = test_app();
    complete_setup_and_login(&state).await;
    break_audit_log(&state).await;

    let captured = Captured::install();

    // Ordinary credential failure: no error line.
    let (_, _, _, ordinary_rid) = post_login(&state, "nobody-here", WRONG).await;
    // Filtered to this request's own id: the shared sink (RFC 109 D5)
    // also holds whatever a sibling test running at the same time wrote.
    let ordinary = captured.lines_for(&ordinary_rid).join("\n");
    assert!(
        !ordinary.contains("other than invalid credentials"),
        "an ordinary credential failure must not be logged as an error:\n{ordinary}"
    );

    // Store failure from U22: one error line, carrying the request id.
    let (_, _, _, rid) = post_login(&state, USERNAME, WRONG).await;
    let logged = captured.lines_for(&rid).join("\n");
    let line = logged
        .lines()
        .find(|l| l.contains("other than invalid credentials"))
        .unwrap_or_else(|| panic!("no error line for the store failure:\n{logged}"));
    assert!(line.contains("ERROR"), "wrong level: {line}");
    assert!(line.contains("request_id="), "no request id: {line}");
    assert!(
        line.contains("r11 test: audit_log insert rejected"),
        "cause missing: {line}"
    );
    assert!(
        !logged.contains(WRONG),
        "the submitted password leaked into the log"
    );
}

// ── 1c ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn r11_1c_every_failure_branch_is_identical() {
    let state = app_with_metrics();
    complete_setup_and_login(&state).await;
    seed_user(&state, "carol", "carol-correct-password").await;
    seed_user(&state, "dave", "dave-correct-password").await;
    exec(
        &state,
        "UPDATE users SET is_disabled = 1 WHERE username = 'carol'",
    )
    .await;
    exec(
        &state,
        "UPDATE users SET locked_until = '2999-01-01T00:00:00Z' WHERE username = 'dave'",
    )
    .await;

    // The store-failure branch needs a broken audit log, so it runs on its
    // own app instance; the response must still match byte for byte.
    let broken = app_with_metrics();
    complete_setup_and_login(&broken).await;
    break_audit_log(&broken).await;

    let branches: [(&str, &AppState, &str, &str); 5] = [
        ("unknown user", &state, "nobody-here", WRONG),
        (
            "disabled user, correct password",
            &state,
            "carol",
            "carol-correct-password",
        ),
        (
            "locked user, correct password",
            &state,
            "dave",
            "dave-correct-password",
        ),
        ("known user, wrong password", &state, USERNAME, WRONG),
        (
            "known user, wrong password, store failure",
            &broken,
            USERNAME,
            WRONG,
        ),
    ];

    let mut reference: Option<(StatusCode, Vec<u8>)> = None;
    for (name, app, user, pw) in branches {
        let before = wrong_password_count(app);
        let (status, body, has_session, _) = post_login(app, user, pw).await;
        let after = wrong_password_count(app);
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: status");
        assert!(!has_session, "{name}: no session cookie");
        assert_eq!(
            after - before,
            1,
            "{name}: exactly one wrong_password increment"
        );
        match &reference {
            None => reference = Some((status, body)),
            Some((ref_status, ref_body)) => {
                assert_eq!(status, *ref_status, "{name}: status differs");
                assert!(
                    body == *ref_body,
                    "{name}: body differs from the unknown-user body"
                );
            }
        }
    }
}

// ── 1d ────────────────────────────────────────────────────────────────

/// RFC 094 M2b criterion 2 R1, cycle J stage 10: the best-effort
/// `auth.login.failure` append itself -- not U22's store failure that 1b
/// covers -- now reports its own failure (`authn::session::
/// record_login_failure`'s `tracing::error!`, not a new descriptor: this
/// event name collides with a sealed `EventDescriptor` of the same name,
/// per `contracts/audit-coverage-matrix.md`'s documented "two writers").
/// An unknown-user login hits this append directly; with the audit log
/// broken, the denial must still deny (1a already proves that), and this
/// append's own failure must now be visible.
#[tokio::test]
async fn r11_1d_the_failure_append_itself_is_logged() {
    let state = test_app();
    complete_setup_and_login(&state).await;
    break_audit_log(&state).await;

    let captured = Captured::install();

    let (status, _, has_session, rid) = post_login(&state, "nobody-here", WRONG).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the denial is unchanged");
    assert!(!has_session);

    // Filtered to this request's own id: the shared sink (RFC 109 D5)
    // also holds whatever a sibling test running at the same time wrote.
    let logged = captured.lines_for(&rid).join("\n");
    let line = logged
        .lines()
        .find(|l| l.contains("best-effort audit append failed"))
        .unwrap_or_else(|| panic!("no telemetry line for the failed append:\n{logged}"));
    assert!(line.contains("ERROR"), "wrong level: {line}");
    assert!(
        line.contains("auth.login.failure"),
        "telemetry line present but doesn't name the event: {line}"
    );
    assert!(
        !logged.contains(WRONG),
        "the submitted password leaked into the log"
    );
}

/// RFC 104 fix round 2, item 3: `build_audit_row`'s own real path --
/// a known user's wrong password runs U22 (`commands::
/// record_login_failure`), a real sealed Class-A command, not
/// `recorded_outcome_value` called directly. `U22Event::result()`
/// itself hard-codes `Denied` today, so this also guards against a
/// future edit there reintroducing the pre-`0.102.0` `Ok`
/// (`U22Event::result`'s own doc comment names it) by checking the
/// stored column, which only `build_audit_row`'s declared-value
/// override, not the command's own `result()`, can still get right if
/// a future edit gets that hard-coded value wrong again.
#[tokio::test]
async fn a_known_users_wrong_password_records_the_declared_value_through_u22() {
    let state = app_with_metrics();
    seed_user(&state, "carol", "carol-password").await;

    let (status, _body, has_session, _rid) = post_login(&state, "carol", WRONG).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session);

    let rows = sui_id_store::repos::audit::recent(&state.db, 10)
        .await
        .expect("recent");
    let row = rows
        .iter()
        .find(|r| r.action == "auth.login.failure")
        .expect("an auth.login.failure row");
    assert_eq!(row.result, "denied");
}

/// RFC 104 fix round 2, item 3: `record_login_failure`'s (the
/// core-crate best-effort writer, not U22) own real path, not
/// `recorded_outcome_value_by_name` called directly. An unknown
/// username, through the real `/admin/login` handler, takes the
/// `"unknown user"` branch (`session.rs`'s own `record_login_failure`,
/// not U22) and must still record the declared value (`denied`) --
/// `auth.login.failure` recorded `ok` before D4's table, the exact
/// wrong value this wiring now stops a hand-typed literal from
/// reaching.
#[tokio::test]
async fn an_unknown_username_records_the_declared_value_through_the_best_effort_writer() {
    let state = app_with_metrics();

    let (status, _body, has_session, _rid) = post_login(&state, "nobody-at-all", WRONG).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session);

    let rows = sui_id_store::repos::audit::recent(&state.db, 10)
        .await
        .expect("recent");
    let row = rows
        .iter()
        .find(|r| r.action == "auth.login.failure")
        .expect("an auth.login.failure row");
    assert_eq!(row.result, "denied");
}
