//! RFC 155 D2/R2, H1 (the architect's F1/F3/P1/H1 check, 2026-12-16, §2):
//! `StoreError::ConsoleFactorRequired` and `ConsoleRoleRequired`'s HTTP
//! mapping, each proven through a real request against [`build_router`],
//! not only the store.
//!
//! Every test here bootstraps its admin(s) directly
//! ([`sui_id_core::setup::create_initial_admin_headless`],
//! `repos::users::create`) and signs in through the real `/admin/login`
//! (and, where a factor is involved, `/admin/login/mfa`) rather than the
//! setup wizard's `/setup/admin` -- that route is blocked while commit
//! 2's commit-layer check is in the tree and no owner-chosen first-run
//! fix exists yet (the commit-1-blocker answer, 2026-12-15).
//! `create_initial_admin_headless` never calls `open_first_run_window`
//! (its own doc comment: "the proof is simply dropped"), so nothing here
//! depends on the wizard completing.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use sui_id::{AppState, build_router};
use sui_id_shared::ids::UserId;
use sui_id_store::models::{Role, UserRow};
use tower::ServiceExt;

/// An `Admin`-role row with no credential of its own -- a second admin,
/// only ever needed so `role_change_authorized`'s last-admin arithmetic
/// sees two, never signed in directly.
fn a_second_admin() -> UserRow {
    UserRow {
        email_verified_address: None,
        id: UserId::new(),
        username: format!("h1-second-admin-{}", uuid::Uuid::new_v4()),
        display_name: None,
        email: None,
        email_normalized: None,
        email_verified_at: None,
        preferred_lang: None,
        is_admin: true,
        role: Role::Admin,
        is_disabled: false,
        is_deleted: false,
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

/// Give `user_id` a confirmed TOTP secret directly (RFC 155 D7
/// provisioning, not an enrolment choice) -- the e2e-layer sibling of
/// the store's own `give_second_factor`.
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

async fn post_identity_change(
    state: &AppState,
    session: &str,
    csrf: &str,
    target: UserId,
    new_display_name: &str,
) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{target}/identity"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "_csrf={csrf}&display_name={}",
                    urlencode(new_display_name)
                )))
                .expect("req"),
        )
        .await
        .expect("identity post")
}

fn location(resp: &axum::http::Response<Body>) -> Option<String> {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// `ConsoleFactorRequired`: an `Admin`-role actor with no second factor
/// at all, acting through a Class-A command (U38, on their own account --
/// `change_user_display_name` takes no `subject`, so `class_a_body`
/// checks every call, self-targeting included) that has no U05-shaped
/// guard of its own, so nothing but the commit-layer check can be
/// answering. A real POST, through the real router -- the dispatch's
/// item 3's last bullet: redirect to `/me/security/overview`, 303 (`V4`:
/// a method-agnostic status, since `Redirect::to` always answers `GET`
/// on the far side).
#[tokio::test]
async fn console_factor_required_redirects_to_me_security_overview() {
    let state = test_app();
    let created = sui_id_core::setup::create_initial_admin_headless(
        &state.db,
        &state.clock,
        "h1-no-factor-admin",
        "Str0ng-Passw0rd-2026!",
        None,
        None,
    )
    .await
    .expect("bootstrap an admin directly, bypassing the blocked wizard");
    // No factor given -- this is the whole point. `login_again_for_admin`
    // is MFA-aware but has nothing to follow here, since this account
    // has no confirmed factor: a plain password login returns the
    // session cookie directly.
    let session =
        login_again_for_admin(&state, "h1-no-factor-admin", "Str0ng-Passw0rd-2026!").await;
    let csrf = fetch_csrf(&state, &session).await;

    let resp = post_identity_change(&state, &session, &csrf, created.user_id, "New Name").await;

    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "a factor-less admin's own command must redirect, not 500 or render a generic error page"
    );
    assert_eq!(
        location(&resp).as_deref(),
        Some("/me/security/overview"),
        "the dispatch's item 3's last bullet: item 2's redirect target"
    );

    let row = sui_id_store::repos::users::get(&state.db, created.user_id)
        .await
        .expect("get");
    assert_ne!(
        row.display_name,
        Some("New Name".into()),
        "the refused command must not have written anything"
    );
}

/// `ConsoleRoleRequired`: two administrators, one (`admin_a`) with a
/// factor and a fresh step-up proof, racing to demote each other via the
/// real `/admin/users/{id}/role` route -- the same race
/// `u05_concurrent_demotions_of_the_last_two_admins_leave_exactly_one`
/// (`sui-id-store`) proves at the store layer, replayed here through the
/// full HTTP stack (CSRF, the last-admin pre-check, the step-up gate,
/// `change_user_role`, and now the commit-layer role check) so the
/// architect's §2 ask -- "test both through a real request" -- covers
/// `ConsoleRoleRequired` too, not only `ConsoleFactorRequired`.
///
/// Like the store-level test it replays, the loser's refusal is not
/// always the same variant: SQLite serializes the two transactions, so
/// which one the loser hits depends on arrival order at the write lock,
/// not just at `class_a_body`'s own read. Sometimes the loser's own
/// transaction starts first and is refused by the *other* request's
/// after-the-fact view (`ConsoleRoleRequired`, 403, the same response a
/// user-role account gets at the console door today); sometimes the
/// loser's transaction is still mid-flight when the winner's commits
/// first, and the last-admin invariant it was relying on
/// (`another_admin_can_sign_in`, read before either write lands) is now
/// stale, so the command itself
/// refuses with `Conflict` (409) rather than ever reaching the role
/// check. The store test's own match arm already tolerates
/// `Conflict | ConsoleRoleRequired` for exactly this reason.
///
/// RFC 155 series, the architect's M1/M2 check (2026-12-16, F4,
/// reproduced locally at a 1-in-300 rate): a third legitimate outcome,
/// `400 Bad Request`. `role_change_authorized`'s own last-admin
/// safeguard runs *before* the step-up gate and the command's
/// transaction, as a plain, uncommitted `another_admin_can_sign_in()`
/// read -- not
/// inside `class_a_body` at all. If the winner's self-demotion commits
/// first, the loser's own pre-check now reads only one remaining admin
/// and correctly refuses *its* target as "the last admin", via
/// `CoreError::BadRequest`, before ever reaching the role check this
/// test otherwise exists to exercise. This is not a defect: refusing to
/// demote what is, at that moment, genuinely the last admin is the
/// correct answer, just reached by a different, non-`class_a_body` path
/// than `ConsoleRoleRequired`'s. What must hold on every run regardless:
/// one winner, one loser, no 5xx, and the account the database actually
/// demoted is the one the winning response's `Location` named.
#[tokio::test]
async fn console_role_required_matches_the_consoles_own_forbidden_response() {
    let state = test_app();
    let created = sui_id_core::setup::create_initial_admin_headless(
        &state.db,
        &state.clock,
        "h1-role-admin-a",
        "Str0ng-Passw0rd-2026!",
        None,
        None,
    )
    .await
    .expect("bootstrap admin_a directly, bypassing the blocked wizard");
    let admin_b = a_second_admin();
    sui_id_store::repos::users::create(&state.db, &admin_b)
        .await
        .expect("create admin_b directly -- no session of its own is needed");

    give_factor(&state, created.user_id).await;
    // Through the real MFA challenge, so the session's own step-up
    // freshness is stamped the way a genuine sign-in stamps it, not a
    // hand-seeded row.
    let session = login_again_for_admin(&state, "h1-role-admin-a", "Str0ng-Passw0rd-2026!").await;
    let csrf = fetch_csrf(&state, &session).await;

    let targets = [created.user_id, admin_b.id];
    let handles: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let state = state.clone();
            let session = session.clone();
            let csrf = csrf.clone();
            tokio::spawn(async move {
                let resp = build_router(state.clone())
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(format!("/admin/users/{target}/role"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .header(
                                header::COOKIE,
                                format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                            )
                            .body(Body::from(format!("_csrf={csrf}&role=user&_confirmed=1")))
                            .expect("req"),
                    )
                    .await
                    .expect("role post");
                (target, resp)
            })
        })
        .collect();

    // RFC 155 series, the architect's M1/M2 check (2026-12-16, §2/F4):
    // identify the winner by its `Location` and by which account's role
    // actually changed in the database -- never by `303` alone, which a
    // step-up challenge (also a redirect) could also produce. Every
    // response is also asserted not to be a `5xx`, as its own check,
    // independent of whether it falls into the two tolerated refusal
    // shapes below -- a busy-database `500` must be reported as a
    // product finding, not folded into "unexpected status".
    let mut responses = Vec::new();
    for handle in handles {
        let (target, resp) = handle.await.expect("task join");
        assert!(
            !resp.status().is_server_error(),
            "a concurrent console role change must never be answered as a \
             server failure (got {}) -- that would be a product finding, \
             not a test-counting problem",
            resp.status()
        );
        responses.push((target, resp));
    }

    let mut winners = Vec::new();
    let mut loser_refusals = 0;
    for (target, resp) in responses {
        match resp.status() {
            StatusCode::SEE_OTHER => {
                assert_eq!(
                    location(&resp).as_deref(),
                    Some(format!("/admin/users/{target}").as_str()),
                    "a winning role change redirects to its own target's page"
                );
                winners.push(target);
            }
            // `ConsoleRoleRequired`'s own mapping (status alone already
            // distinguishes this from the `SEE_OTHER` redirect above --
            // the rendered body's language depends on the request's
            // locale, which defaults to `ja` here, so an English
            // substring check against it would be vacuous, not a check).
            StatusCode::FORBIDDEN => loser_refusals += 1,
            // The other legitimate loser outcome (see the doc comment
            // above): the command's own last-admin invariant found
            // itself stale once the winner committed first, and refused
            // with `Conflict` before ever reaching the role check --
            // exactly what the store-level race test also tolerates.
            StatusCode::CONFLICT => loser_refusals += 1,
            // F4's third outcome (see the doc comment above): the
            // route's own pre-check last-admin safeguard, not
            // `class_a_body`, correctly refused this target once the
            // other request's self-demotion had already committed.
            StatusCode::BAD_REQUEST => loser_refusals += 1,
            other => panic!(
                "expected exactly one SEE_OTHER (the winner) and one FORBIDDEN, \
                 CONFLICT, or BAD_REQUEST (the loser) -- got {other}"
            ),
        }
    }

    assert_eq!(winners.len(), 1, "exactly one demotion must win the race");
    assert_eq!(
        loser_refusals, 1,
        "the loser must be refused -- FORBIDDEN (ConsoleRoleRequired's mapping) \
         or CONFLICT -- not a 500 or the factor-less redirect"
    );

    // Cross-check the HTTP-level winner against the database: the
    // account whose role actually moved off `Admin` must be exactly the
    // one the winning response's `Location` named, not just whichever
    // happened to answer with a 303.
    let mut demoted = Vec::new();
    for t in targets {
        let row = sui_id_store::repos::users::get(&state.db, t)
            .await
            .expect("get");
        if row.role != Role::Admin {
            demoted.push(t);
        }
    }
    assert_eq!(
        demoted, winners,
        "the DB-demoted account must be the HTTP winner, not just a 303"
    );

    let admin_count: i64 = state
        .db
        .with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0",
                [],
                |row| row.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("count");
    assert_eq!(
        admin_count, 1,
        "the last admin must never be reachable via this race either"
    );
}

/// RFC 155 D7: the functions in `sui-id-store/src/repos/users.rs` that may
/// decide whether an account holds a second factor. Everything else calls
/// one of them.
const FACTOR_DEFINITION: [&str; 3] = [
    "holds_a_factor",
    "holds_second_factor_within_tx",
    "holds_second_factor",
];

/// Each place in `source` that decides whether an account holds a second
/// factor, as `(enclosing function, what was found)`. Three shapes, one for
/// each way the copies RFC 155 replaced were written:
///
/// 1. a `SELECT` that reads `user_totp` with `enabled = 1`, however the
///    statement is laid out or aliased;
/// 2. a function returning `bool` that reads both `user_totp` and passkeys;
/// 3. the two facts joined by `||`, as a page's own field initializer.
fn factor_decisions(source: &str) -> Vec<(String, &'static str)> {
    // Comments dropped, and whitespace (with a string's `\` line
    // continuations) collapsed, so layout cannot hide a copy.
    let code = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .map(|l| l.strip_suffix('\\').unwrap_or(l))
        .collect::<Vec<_>>()
        .join(" ");
    let code = code.split_whitespace().collect::<Vec<_>>().join(" ");

    let mut found = Vec::new();
    for item in code.split(" fn ").skip(1) {
        let name: String = item
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let (signature, body) = item.split_once('{').unwrap_or((item, ""));
        for literal in body.split('"').skip(1).step_by(2) {
            if literal.contains("SELECT")
                && literal.contains("user_totp")
                && literal.contains("enabled = 1")
            {
                found.push((name.clone(), "SQL that reads an enabled TOTP secret"));
            }
        }
        let returns_bool =
            signature.contains("Result<bool>") || signature.trim_end().ends_with("-> bool");
        let reads_passkeys = body.contains("webauthn") || body.contains("passkey");
        if returns_bool && body.contains("user_totp") && reads_passkeys {
            found.push((name.clone(), "a bool read from TOTP and passkeys"));
        }
        for (left, right) in body
            .match_indices("||")
            .map(|(i, _)| (&body[..i], &body[i + 2..]))
        {
            let left = left.trim_end().rsplit([',', ';', '{', '(']).next();
            let right = right.split([',', ';', '}', ')']).next();
            let (left, right) = (left.unwrap_or(""), right.unwrap_or(""));
            let passkey = |t: &str| t.contains("passkey") || t.contains("webauthn");
            if (left.contains("totp") && passkey(right))
                || (passkey(left) && right.contains("totp"))
            {
                found.push((name.clone(), "TOTP `||` passkeys"));
            }
        }
    }
    found
}

/// Walks every first-party `.rs` file under `crates/*/src/`, except test
/// modules: a fixture that seeds or removes a factor decides nothing.
#[test]
fn no_factor_sql_outside_the_one_function() {
    let crates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../")
        .canonicalize()
        .expect("crates dir resolves");
    let definition_file = crates_dir.join("sui-id-store/src/repos/users.rs");

    let mut offenders = Vec::new();
    let mut allowed = 0;
    let mut stack = vec![crates_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable crates dir") {
            let path = entry.expect("readable dir entry").path();
            let relative = path.strip_prefix(&crates_dir).unwrap_or(&path);
            let named = |n: &str| relative.components().any(|c| c.as_os_str() == n);
            if path.is_dir() {
                if !named("target") && !named("tests") {
                    stack.push(path);
                }
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs")
                || !named("src")
                || named("tests.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("readable source file");
            for (function, what) in factor_decisions(&text) {
                if path == definition_file && FACTOR_DEFINITION.contains(&function.as_str()) {
                    allowed += 1;
                } else {
                    offenders.push(format!("{}: `{function}`: {what}", relative.display()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "decides on its own whether an account holds a second factor; call \
         `users::holds_second_factor`, `holds_second_factor_within_tx` or `holds_a_factor`:\n{}",
        offenders.join("\n")
    );
    assert!(allowed > 0, "the scan must see the definition itself");
}

/// The scan sees every copy RFC 155 replaced (§2's five, and the sixth its
/// own series wrote on the account page), each in the shape it had.
#[test]
fn the_factor_scan_sees_each_copy_rfc_155_replaced() {
    let copies = [
        (
            "is_mfa_enabled",
            r#"pub async fn is_mfa_enabled(db: &Database, user_id: UserId) -> CoreResult<bool> {
    let totp_on = user_totp::get(db, user_id).await?.map(|r| r.enabled).unwrap_or(false);
    if totp_on {
        return Ok(true);
    }
    crate::webauthn::has_credentials(db, user_id).await
}"#,
        ),
        (
            "user_has_mfa",
            r#"pub async fn user_has_mfa(db: &Database, user_id: UserId) -> CoreResult<bool> {
    let totp = user_totp::get(db, user_id).await?.map(|r| r.enabled).unwrap_or(false);
    if totp {
        return Ok(true);
    }
    let has_passkey = webauthn::has_credentials(db, user_id).await?;
    Ok(has_passkey)
}"#,
        ),
        (
            "has_mfa",
            r#"pub async fn has_mfa(db: &Database, user_id: &UserId) -> StoreResult<bool> {
    let n: i64 = conn.prepare(
        "SELECT \
        (SELECT COUNT(*) FROM user_totp WHERE user_id = ?1 AND enabled = 1) \
      + (SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?1)",
    )?;
    Ok(n > 0)
}"#,
        ),
        (
            "count_admins_without_mfa",
            r#"pub async fn count_admins_without_mfa(db: &Database) -> StoreResult<usize> {
    conn.prepare(
        "SELECT COUNT(*) FROM users u WHERE u.is_admin = 1 \
           AND NOT EXISTS (\
               SELECT 1 FROM user_totp t \
               WHERE t.user_id = u.id AND t.enabled = 1\
           )",
    )?;
}"#,
        ),
        (
            "session_step_up_evidence_within_tx",
            r#"pub(crate) fn session_step_up_evidence_within_tx(conn: &Connection) -> StoreResult<E> {
    let has_second_factor: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM user_totp WHERE user_id = ?1 AND enabled = 1) \
         OR EXISTS(SELECT 1 FROM user_webauthn_credentials WHERE user_id = ?1)",
    )?;
}"#,
        ),
        (
            "security_overview_get",
            r#"pub async fn security_overview_get() -> Result<Html<String>, HttpError> {
    Ok(render(Data { holds_second_factor: totp_enabled || passkey_count > 0, lang }))
}"#,
        ),
    ];
    for (name, source) in copies {
        let found = factor_decisions(source);
        assert!(
            found.iter().any(|(function, _)| function == name),
            "the scan misses the copy `{name}` was: {found:?}"
        );
    }
}

async fn get_as(state: &AppState, path: &str, session: &str) -> StatusCode {
    get_as_resp(state, path, session).await.status()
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

async fn demote_to_auditor(state: &AppState, user_id: UserId) {
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'auditor' WHERE id = ?1",
                [user_id.to_string()],
            )?)
        })
        .await
        .expect("demote to auditor");
}

/// RFC 155 series check (2026-12-17), F15's D1/D2 row: a plain GET on a
/// console page -- `/admin`, read-only, no transaction of its own --
/// has no commit-layer check behind it at all. Only the door
/// (`CurrentAdminOrAuditor`'s `into_read_admin` call, `handlers.rs`) can
/// refuse it, unlike the existing POST test
/// (`console_factor_required_redirects_to_me_security_overview`),
/// which reaches U38's own commit-layer re-check regardless of whether
/// the door itself ran -- both answer the same 303, so that test alone
/// cannot tell "the door refused it" from "the commit check refused it
/// anyway". This one can, and does: see the mutation below.
#[tokio::test]
async fn console_door_refuses_a_get_for_admin_and_auditor_without_a_factor() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let admin_id = {
        let s: sui_id_shared::ids::SessionId = session.parse().expect("session id");
        sui_id_store::repos::sessions::get(&state.db, s)
            .await
            .expect("session")
            .user_id
    };

    // Admin, no factor: refused.
    let refused = get_as_resp(&state, "/admin", &session).await;
    assert_eq!(
        refused.status(),
        StatusCode::SEE_OTHER,
        "a factor-less admin must not reach a console GET"
    );
    assert_eq!(
        location(&refused).as_deref(),
        Some("/me/security/overview"),
        "redirected to the account page"
    );

    // Auditor, no factor: refused too -- the same door, not an
    // admin-only check.
    demote_to_auditor(&state, admin_id).await;
    let refused = get_as_resp(&state, "/admin", &session).await;
    assert_eq!(
        refused.status(),
        StatusCode::SEE_OTHER,
        "a factor-less auditor must not reach a console GET either"
    );
    assert_eq!(
        location(&refused).as_deref(),
        Some("/me/security/overview"),
        "redirected to the account page"
    );

    // Give it a factor: both roles now pass.
    give_factor(&state, admin_id).await;
    assert_eq!(
        get_as(&state, "/admin", &session).await,
        StatusCode::OK,
        "an auditor with a factor reaches the console"
    );

    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'admin' WHERE id = ?1",
                [admin_id.to_string()],
            )?)
        })
        .await
        .expect("promote back to admin");
    assert_eq!(
        get_as(&state, "/admin", &session).await,
        StatusCode::OK,
        "an admin with a factor reaches the console too"
    );
}

async fn post_login(
    state: &AppState,
    username: &str,
    password: &str,
) -> axum::http::Response<Body> {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={}",
                    super::common::urlencode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("login")
}

/// RFC 155 series check (2026-12-17), F15's D2 rows ("sign-in" and
/// "nothing offered"): a factor-less console account's sign-in lands
/// it on `/me/security/overview`, not any console page, and that
/// rendered page offers no sidebar and no console link -- `Chrome::
/// Account`, not `Chrome::ConsolePersonal` -- showing D8's line
/// instead; once it holds a factor, the same page's chrome switches
/// to the console sidebar and the account page's own line (D2's
/// "nothing offered" promise, and D8's line, both end to end through
/// the real router, not only `Chrome::for_person`'s pure unit test).
#[tokio::test]
async fn d2_sign_in_lands_on_the_account_page_with_no_console_link_until_a_factor_exists() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let admin_id = {
        let s: sui_id_shared::ids::SessionId = session.parse().expect("session id");
        sui_id_store::repos::sessions::get(&state.db, s)
            .await
            .expect("session")
            .user_id
    };

    // Sign in again (a fresh, independent round trip): /admin/login ->
    // /admin -> refused -> /me/security/overview.
    let login_resp = post_login(&state, super::common::USERNAME, super::common::PASSWORD).await;
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&login_resp).as_deref(), Some("/admin"));
    let new_session = extract_set_cookie(login_resp.headers(), "sui_id_session")
        .expect("session cookie on fresh sign-in");

    let admin_get = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::COOKIE, format!("sui_id_session={new_session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get /admin");
    assert_eq!(admin_get.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&admin_get).as_deref(),
        Some("/me/security/overview"),
        "the sign-in's own next ends up here, not the console"
    );

    let overview = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={new_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get overview");
    assert_eq!(overview.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(overview.into_body()).await).into_owned();
    assert!(
        !body.contains("class=\"app-shell\""),
        "no factor yet -- no console sidebar: {body}"
    );
    assert!(
        !body.contains("href=\"/admin\" class=\"button secondary\""),
        "no factor yet -- no console link either: {body}"
    );
    assert!(
        body.contains("The admin console needs two-factor authentication"),
        "D8's line must show instead: {body}"
    );

    // Give it a factor. The same session's own account page now has
    // the console link, and a fresh GET /admin now succeeds directly.
    give_factor(&state, admin_id).await;
    let overview_with_factor = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={new_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get overview with factor");
    assert_eq!(overview_with_factor.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&read_body(overview_with_factor.into_body()).await).into_owned();
    assert!(
        body.contains("class=\"app-shell\""),
        "with a factor -- the console sidebar returns: {body}"
    );
    assert!(
        body.contains("href=\"/admin\" class=\"button secondary\""),
        "with a factor -- the console link returns: {body}"
    );
    assert_eq!(
        get_as(&state, "/admin", &new_session).await,
        StatusCode::OK,
        "with a factor -- /admin itself is reachable directly"
    );
}

/// RFC 155 series check (2026-12-17), F15's D8 row: the remaining two
/// of D8's three readers (the account page's own line is already
/// covered by `d2_sign_in_lands_on_the_account_page_with_no_console_link_until_a_factor_exists`
/// above) -- the promotion-confirm screen's notice, and the dashboard's
/// count, with an auditor (not only an admin) contributing to it.
#[tokio::test]
async fn d8_promotion_confirm_notice_and_dashboard_count_include_an_auditor() {
    let state = test_app();
    let created = sui_id_core::setup::create_initial_admin_headless(
        &state.db,
        &state.clock,
        "d8-admin",
        "Str0ng-Passw0rd-2026!",
        None,
        None,
    )
    .await
    .expect("bootstrap an admin directly, bypassing the blocked wizard");
    let admin_id = created.user_id;
    give_factor(&state, admin_id).await;
    // Through the real MFA challenge, so the session's own step-up
    // freshness is stamped -- `users_role_confirm_get` itself requires
    // a fresh step-up before rendering (RFC 102 B4), same as the
    // commit-layer check this file already covers elsewhere.
    let admin_session = login_again_for_admin(&state, "d8-admin", "Str0ng-Passw0rd-2026!").await;

    let actor = admin_actor_on_session(admin_id, &admin_session);
    let target = create_user_with_password(
        &state.db,
        &state.clock,
        &actor,
        sui_id_core::admin::CreateUserSpec {
            username: "d8-target",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "d8-target-password-2026!",
    )
    .await
    .expect("create target user");

    // Promoting a no-factor target into Auditor: the notice appears.
    let confirm = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/admin/users/{}/role-confirm?role=auditor",
                    target.id
                ))
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get role-confirm");
    assert_eq!(confirm.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(confirm.into_body()).await).into_owned();
    assert!(
        body.contains("d8-target has no two-factor authentication yet"),
        "D8's promotion notice must show for a no-factor target: {body}"
    );

    // Give the target a factor: the notice disappears from the same
    // confirm screen.
    give_factor(&state, target.id).await;
    let confirm = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/admin/users/{}/role-confirm?role=auditor",
                    target.id
                ))
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get role-confirm with factor");
    let body = String::from_utf8_lossy(&read_body(confirm.into_body()).await).into_owned();
    assert!(
        !body.contains("has no two-factor authentication yet"),
        "with a factor -- the notice must be gone: {body}"
    );

    // Actually promote the target to Auditor (still no factor removed
    // -- it already has one from the step above), then demote it back
    // to a no-factor state via raw SQL, so the dashboard sees a console
    // account (an auditor specifically) with no factor.
    state
        .db
        .with_conn({
            let id = target.id;
            move |c| {
                Ok(c.execute(
                    "UPDATE users SET role = 'auditor' WHERE id = ?1",
                    [id.to_string()],
                )?)
            }
        })
        .await
        .expect("promote target to auditor");
    state
        .db
        .with_conn({
            let id = target.id;
            move |c| {
                Ok(c.execute(
                    "UPDATE user_totp SET enabled = 0 WHERE user_id = ?1",
                    [id.to_string()],
                )?)
            }
        })
        .await
        .expect("strip the target's factor again");

    let dashboard = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get dashboard");
    assert_eq!(dashboard.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(dashboard.into_body()).await).into_owned();
    assert!(
        body.contains("1 administrator or auditor account(s) without two-factor authentication"),
        "the dashboard's count must include the factor-less auditor: {body}"
    );
}
