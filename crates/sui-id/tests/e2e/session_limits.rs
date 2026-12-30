//! Idle session timeout and concurrent-session cap (v0.25.0).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::str::FromStr;
use std::sync::Arc;
use sui_id::{AppState, build_router};
use sui_id_core::time::MockClock;
use sui_id_shared::ids::SessionId;

use super::common::*;
use tower::ServiceExt;

// ---------- v0.25.0: Idle session timeout + concurrent session cap ----------

/// Default mode: both knobs are 0, so an idle / over-cap session
/// behaves identically to pre-v0.25.0. Pin this so we don't break
/// the "no opt-in = no behaviour change" promise.
#[tokio::test]
async fn session_no_idle_timeout_when_disabled() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    // Reach back into the DB and make the session look like it
    // was last used 30 days ago. With idle_session_timeout_secs
    // = 0 (default), this should still be valid.
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user");
    let stale = chrono::Utc::now() - chrono::Duration::days(30);
    let user_id_owned = user.id;
    state
        .db
        .with_conn(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_used_at = ?1 WHERE user_id = ?2",
                rusqlite::params![stale, user_id_owned.to_string()],
            )
            .expect("update");
            Ok(())
        })
        .await
        .expect("set stale");
    // Hitting an admin page should still 200 OK.
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin");
    assert_eq!(resp.status(), StatusCode::OK);
}

/// With idle timeout enabled, an authenticated request whose
/// session has been idle past the window is rejected.
#[tokio::test]
async fn session_idle_timeout_revokes_after_window() {
    let state = test_app();
    // RFC 155 commit 1: `complete_setup_and_login` is factor-bearing by
    // default now, and its own TOTP-login round trip signs the wizard's
    // first, password-only session out before it returns -- exactly one
    // live session row for this admin, which the revoked-count assertion
    // below (counting every session for this user, not just the one
    // under test) depends on.
    let session = complete_setup_and_login(&state).await;
    // Configure a 60-second idle timeout.
    sui_id_store::repos::server_settings::update_idle_session_timeout(
        &state.db,
        60,
        chrono::Utc::now(),
    )
    .await
    .expect("set timeout");
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user");
    let stale = chrono::Utc::now() - chrono::Duration::seconds(120);
    let user_id_owned = user.id;
    state
        .db
        .with_conn(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_used_at = ?1 WHERE user_id = ?2",
                rusqlite::params![stale, user_id_owned.to_string()],
            )
            .expect("update");
            Ok(())
        })
        .await
        .expect("set stale");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin");
    // The CurrentAdmin extractor should refuse — redirect to
    // /admin/login or 401, depending on the rejection mapping.
    assert!(
        resp.status() == StatusCode::UNAUTHORIZED || resp.status().is_redirection(),
        "expected redirect or 401, got {}",
        resp.status()
    );
    // The session has been revoked in-place.
    let uid_for_count = user.id;
    let count: i64 = state
        .db
        .with_conn(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL",
                rusqlite::params![uid_for_count.to_string()],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("count");
    assert_eq!(count, 0, "expected session to be revoked");
}

/// FIFO eviction: cap = 2, login 3 times → first session is
/// auto-revoked after the 3rd login.
#[tokio::test]
async fn session_cap_evicts_oldest_in_fifo() {
    let state = test_app();
    // First login also runs setup. After this, there is 1 active
    // session.
    //
    // RFC 155 commit 1: `login_once` below re-authenticates as this
    // same admin with a plain password POST and expects `sui_id_session`
    // straight back, with no MFA-challenge handling -- unrelated to this
    // test's own point (the session cap), so it stays on the no-factor
    // fixture.
    let s1 = complete_setup_and_login_without_second_factor(&state).await;
    // Set cap = 2 (only valid post-setup since the row needs to
    // exist).
    sui_id_store::repos::server_settings::update_max_concurrent_sessions(
        &state.db,
        2,
        chrono::Utc::now(),
    )
    .await
    .expect("set cap");

    // Login twice more; each via the regular login form.
    let login_once = || async {
        let body = format!(
            "username={USERNAME}&password={pw}",
            pw = urlencode(PASSWORD)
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
        assert!(
            resp.status().is_redirection() || resp.status() == StatusCode::SEE_OTHER,
            "expected login redirect, got {}",
            resp.status()
        );
        extract_set_cookie(resp.headers(), "sui_id_session").expect("session cookie")
    };
    let s2 = login_once().await;
    let s3 = login_once().await;

    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user");
    // Active count is now 2 (cap respected).
    let active: i64 = sui_id_store::repos::sessions::count_active_for_user(
        &state.db,
        user.id,
        chrono::Utc::now(),
    )
    .await
    .expect("count");
    assert_eq!(active, 2, "expected 2 active after 3 logins with cap 2");

    // s1 should have been revoked; s2 and s3 should be live.
    // Inline checks instead of closure because sessions::get is async.
    use std::str::FromStr;
    let sid1 = sui_id_shared::ids::SessionId::from_str(&s1).expect("parse s1");
    let sid2 = sui_id_shared::ids::SessionId::from_str(&s2).expect("parse s2");
    let sid3 = sui_id_shared::ids::SessionId::from_str(&s3).expect("parse s3");
    assert!(
        sui_id_store::repos::sessions::get(&state.db, sid1)
            .await
            .expect("get s1")
            .revoked_at
            .is_some(),
        "s1 should be revoked (FIFO)"
    );
    assert!(
        sui_id_store::repos::sessions::get(&state.db, sid2)
            .await
            .expect("get s2")
            .revoked_at
            .is_none(),
        "s2 should remain"
    );
    assert!(
        sui_id_store::repos::sessions::get(&state.db, sid3)
            .await
            .expect("get s3")
            .revoked_at
            .is_none(),
        "s3 should remain"
    );
}

/// Cap = 0 (default) — cap disabled, login N times yields N
/// sessions.
#[tokio::test]
async fn session_cap_disabled_keeps_all_sessions() {
    let state = test_app();
    // RFC 155 commit 1: `login_once` below re-authenticates as this
    // same admin with a plain password POST and expects `sui_id_session`
    // straight back, with no MFA-challenge handling -- unrelated to this
    // test's own point (the session cap), so it stays on the no-factor
    // fixture.
    let _s1 = complete_setup_and_login_without_second_factor(&state).await;
    // Default cap = 0 = disabled.

    // Login twice more without changing the cap.
    let login_once = || async {
        let body = format!(
            "username={USERNAME}&password={pw}",
            pw = urlencode(PASSWORD)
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
        let _ = resp.status();
    };
    login_once().await;
    login_once().await;

    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user");
    let active: i64 = sui_id_store::repos::sessions::count_active_for_user(
        &state.db,
        user.id,
        chrono::Utc::now(),
    )
    .await
    .expect("count");
    assert_eq!(active, 3, "all 3 sessions active when cap disabled");
}

/// Admin POST /admin/settings/security/idle-timeout updates the
/// stored value.
#[tokio::test]
async fn admin_settings_security_idle_timeout_change() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/security")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf");

    let body = format!("_csrf={csrf}&secs=900");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/settings/security/idle-timeout")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");
    assert!(resp.status().is_redirection());

    let row = sui_id_store::repos::server_settings::get(&state.db)
        .await
        .expect("settings");
    assert_eq!(row.idle_session_timeout_secs, 900);
    assert_settings_audited(&state, "settings.idle_timeout.changed").await;
}

/// RFC 094 M2b stage 3: the sealed command writes the audit record in the
/// same transaction as the setting. These two tests already asserted the
/// *value* changed; they did not assert the *record* exists, and that is
/// the half a regression would take.
///
/// Measured 2026-10-24: reverting `settings.rs`'s handler to the bare
/// `server_settings::update_idle_session_timeout` wrapper — which this
/// stage deliberately kept, because three e2e and core tests seed through
/// it — changes the setting, writes nothing, compiles, and leaves all 596
/// e2e tests and every lib suite green. The wrappers are the reason this
/// assertion has to exist at the HTTP layer: the store-level command tests
/// cannot see which function the handler chose.
async fn assert_settings_audited(state: &sui_id::AppState, action: &str) {
    let rows = sui_id_store::repos::audit::recent_filtered(&state.db, 50, Some(action.to_owned()))
        .await
        .expect("audit rows");
    let hits = rows.iter().filter(|r| r.action == action).count();
    assert_eq!(
        hits, 1,
        "exactly one {action} record must exist -- the handler must go \
         through the sealed command, not the bare repo wrapper"
    );
}

/// Admin POST /admin/settings/security/max-sessions updates the
/// stored cap. Also covers out-of-range rejection.
#[tokio::test]
async fn admin_settings_security_max_sessions_change() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/settings/security")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf");

    let body = format!("_csrf={csrf}&cap=5");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/settings/security/max-sessions")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");
    assert!(resp.status().is_redirection());

    let row = sui_id_store::repos::server_settings::get(&state.db)
        .await
        .expect("settings");
    assert_eq!(row.max_concurrent_sessions, 5);
    assert_settings_audited(&state, "settings.max_sessions.changed").await;

    // Out-of-range (>1000) is rejected.
    let body = format!("_csrf={csrf}&cap=99999");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/settings/security/max-sessions")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");
    assert!(
        resp.status().is_client_error(),
        "expected 4xx for out-of-range cap, got {}",
        resp.status()
    );
    // The cap stays at 5 (unchanged).
    let row = sui_id_store::repos::server_settings::get(&state.db)
        .await
        .expect("settings");
    assert_eq!(row.max_concurrent_sessions, 5);
}

// ---------- stage 5 fix 1: `/oauth2/authorize` obeys the idle timeout ----------
//
// Before this fix, `/oauth2/authorize`'s own `resolve_session` read the
// `sessions` table directly and checked only revoked/expired -- never the
// idle timeout `sui_id_core::session::resolve_row` enforces for every
// other session-checking route. These tests exercise `/oauth2/authorize`
// itself, not `resolve_row` in isolation, since the bug was specifically
// that this one caller bypassed it.

fn authorize_url(client_id: &str, challenge: &str, extra: &str) -> String {
    format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri={}\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256{extra}",
        urlencode("https://rp.test/cb"),
    )
}

async fn set_idle_timeout_secs(state: &AppState, secs: i64) {
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE server_settings SET idle_session_timeout_secs = ?1",
                rusqlite::params![secs],
            )?)
        })
        .await
        .expect("set idle timeout");
}

async fn last_session_revoked_note(state: &AppState) -> Option<String> {
    state
        .db
        .with_conn(|c| {
            c.query_row(
                "SELECT note FROM audit_log WHERE action = 'auth.session.revoked' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("note")
}

fn redirect_location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Stage 5 fix 1: `/oauth2/authorize` must enforce the idle timeout the
/// same way every other session-checking route does, through
/// `sui_id_core::session::resolve_row` -- not through a second,
/// idle-timeout-blind read of the `sessions` table.
///
/// Fault: read the row with `sessions::get` again (the pre-fix
/// handler's own behaviour).
#[tokio::test]
async fn authorize_past_the_idle_limit_sends_to_sign_in_then_the_app() {
    let mut state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    set_idle_timeout_secs(&state, 60).await;

    let row =
        sui_id_store::repos::sessions::get(&state.db, SessionId::from_str(&session).expect("sid"))
            .await
            .expect("session row");
    let reference = row.last_used_at.unwrap_or(row.created_at);
    state.clock = Arc::new(MockClock::at(reference + chrono::Duration::seconds(61)));

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "");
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
    assert!(
        resp.status().is_redirection(),
        "expected a redirect to sign in, got {}",
        resp.status()
    );
    let location = redirect_location(&resp);
    assert!(
        location.starts_with("/admin/login"),
        "expected the sign-in page, not an authorization code: {location}"
    );
    assert_eq!(
        last_session_revoked_note(&state).await.as_deref(),
        Some("trigger=idle_timeout")
    );

    // After signing in again, the app gets a code -- the ordinary path,
    // same as after any other sign-in.
    let fresh_session = login_again_for_admin(&state, USERNAME, PASSWORD).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(header::COOKIE, format!("sui_id_session={fresh_session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("authorize again");
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let location = redirect_location(&resp);
    let code = url::Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());
    assert!(code.is_some(), "expected an authorization code: {location}");
}

/// Same fault as above, under `prompt=none`: the app gets
/// `login_required`, never a code, once the session is past its idle
/// limit.
#[tokio::test]
async fn authorize_past_the_idle_limit_with_prompt_none_gets_login_required() {
    let mut state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    set_idle_timeout_secs(&state, 60).await;

    let row =
        sui_id_store::repos::sessions::get(&state.db, SessionId::from_str(&session).expect("sid"))
            .await
            .expect("session row");
    let reference = row.last_used_at.unwrap_or(row.created_at);
    state.clock = Arc::new(MockClock::at(reference + chrono::Duration::seconds(61)));

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "&prompt=none");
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
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let location = redirect_location(&resp);
    let url = url::Url::parse(&location).expect("redirect");
    let error = url
        .query_pairs()
        .find(|(k, _)| k == "error")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        error.as_deref(),
        Some("login_required"),
        "expected login_required, not a code: {location}"
    );
}

/// Fault: delete the `touch_last_used` call. Within the idle limit, a
/// non-`prompt=none` authorize moves **this session's own**
/// `last_used_at` -- read by its id, not by querying the table in
/// general: the test setup leaves an older session on the same account
/// in place.
#[tokio::test]
async fn authorize_within_the_limit_moves_this_sessions_last_used_at() {
    let state = test_app();
    let older_session = complete_setup_and_login_without_second_factor(&state).await;
    // An older, untouched session for the same account -- reading
    // `last_used_at` without filtering by id would see this one and
    // wrongly report no change either way.
    let _ = older_session;
    let session = login_again_for_admin(&state, USERNAME, PASSWORD).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    set_idle_timeout_secs(&state, 3600).await;

    let sid = SessionId::from_str(&session).expect("sid");
    let before = sui_id_store::repos::sessions::get(&state.db, sid)
        .await
        .expect("row")
        .last_used_at;

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "");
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
    let location = redirect_location(&resp);
    let code = url::Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());
    assert!(code.is_some(), "expected a code: {location}");

    let after = sui_id_store::repos::sessions::get(&state.db, sid)
        .await
        .expect("row")
        .last_used_at;
    assert_ne!(before, after, "this session's own last_used_at must move");
}

/// Fault: call `touch_last_used` always (i.e. even under `prompt=none`).
/// An app polling silently must never keep a session alive on its own.
#[tokio::test]
async fn authorize_within_the_limit_with_prompt_none_does_not_move_last_used_at() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    set_idle_timeout_secs(&state, 3600).await;

    let sid = SessionId::from_str(&session).expect("sid");
    let before = sui_id_store::repos::sessions::get(&state.db, sid)
        .await
        .expect("row")
        .last_used_at;

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "&prompt=none");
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
    let location = redirect_location(&resp);
    let code = url::Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());
    assert!(
        code.is_some(),
        "expected a code even under prompt=none (session already fresh): {location}"
    );

    let after = sui_id_store::repos::sessions::get(&state.db, sid)
        .await
        .expect("row")
        .last_used_at;
    assert_eq!(after, before, "prompt=none must never move last_used_at");
}

/// Fault: treat `0` as a limit (rather than "no limit"). A session idle
/// for hours still gets a code when the timeout is disabled.
#[tokio::test]
async fn authorize_idle_timeout_zero_means_no_limit() {
    let mut state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    set_idle_timeout_secs(&state, 0).await;

    let row =
        sui_id_store::repos::sessions::get(&state.db, SessionId::from_str(&session).expect("sid"))
            .await
            .expect("session row");
    let reference = row.last_used_at.unwrap_or(row.created_at);
    state.clock = Arc::new(MockClock::at(reference + chrono::Duration::hours(3)));

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "");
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
    let location = redirect_location(&resp);
    let code = url::Url::parse(&location)
        .expect("redirect")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());
    assert!(code.is_some(), "timeout = 0 must mean no limit: {location}");
}

/// Fault: drop `user_active` from `resolve_row`. A disabled person's
/// session (its row not itself revoked) must get no code.
#[tokio::test]
async fn authorize_a_disabled_persons_session_gets_no_code() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET is_disabled = 1 WHERE id = ?1",
                [admin.id.to_string()],
            )?)
        })
        .await
        .expect("disable");

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "");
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
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let location = redirect_location(&resp);
    assert!(
        !location.contains("code="),
        "a disabled person's session must get no code: {location}"
    );
}

/// Fault: map every error to "nobody" (the pre-fix `resolve_session`'s
/// own `.ok()?` pattern). A `sessions` table that cannot be read is the
/// ordinary error page, never the sign-in page -- a database failure is
/// not "nobody is signed in".
#[tokio::test]
async fn authorize_when_sessions_cannot_be_read_is_the_error_page() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let (client_id, _client_secret) = create_client_no_admin(&state).await;
    state
        .db
        .with_conn(|c| Ok(c.execute_batch("ALTER TABLE sessions RENAME TO sessions_gone")?))
        .await
        .expect("break sessions");

    let (_verifier, challenge) = pkce_pair();
    let auth_url = authorize_url(&client_id, &challenge, "");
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
    assert_eq!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a database that cannot be read is the error page, not the sign-in page"
    );
}
