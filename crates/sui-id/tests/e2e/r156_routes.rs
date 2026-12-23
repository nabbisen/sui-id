//! RFC 156 — the routes this RFC newly step-up-gates (role change, client
//! create and client edit) are checked behaviourally: a route named gated
//! must turn away a stale-stepped-up session (a redirect for most of them;
//! client create and edit instead re-render the form, D5); the read-only
//! client view, which never asks, must not.
//!
//! D6 (fix round F1) additionally checks the full route surface
//! structurally, the same way RFC 120's `r120_routes` checks the routes
//! that answer with no actor at all: every authenticated POST route is
//! classified in `contracts/step-up-routes.toml`, and that classification
//! is checked against each handler's own source, not taken on trust.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

use super::common::*;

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

/// Sweep-only (`0.99.0` stage 1 fix round, F6): backdates the step-up
/// proof by 7 seconds rather than setting it to right now the way
/// `refresh_step_up` does. The sweep's own fresh-side check
/// (`drive_door_route`'s own assertion below) parses the recorded age
/// out of `step_up=fresh:<method>:<seconds>` and asserts it is in a
/// range that could only come from a real computed age -- a bare
/// `contains("step_up=fresh:totp:")` check would equally pass a fixed,
/// wrong `fresh:totp:0`, which is also the age `refresh_step_up` itself
/// most likely produces in a fast, in-memory test (inferred, not
/// measured).
async fn refresh_step_up_for_sweep(state: &AppState, session: &str) {
    let now = state.clock.now() - chrono::Duration::seconds(7);
    let session = session.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE sessions SET last_step_up_at = ?1, last_step_up_method = 'totp' WHERE id = ?2",
                rusqlite::params![now, session],
            )?;
            Ok(())
        })
        .await
        .expect("backdate step-up for sweep");
}

/// The integer age out of a `step_up=fresh:<method>:<seconds>` note, or
/// `None` if the note does not carry that shape at all.
fn fresh_totp_age(note: &str) -> Option<i64> {
    note.split("step_up=fresh:totp:")
        .nth(1)?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Asserts a recorded event's note carries `step_up=fresh:totp:<age>`
/// with a real, non-constant age -- shared by `drive_door_route`'s own
/// sweep and every hand-written door test below it, so a bare
/// `contains("step_up=fresh:totp:")` check (which a fixed, wrong
/// `fresh:totp:0` would equally pass) can't drift back in through a
/// case not driven by the sweep.
fn assert_fresh_totp_note(note: Option<&str>, context: &str) {
    let age = note.and_then(fresh_totp_age);
    assert!(
        age.is_some_and(|a| a >= 7),
        "{context}: note must carry step_up=fresh:totp: with an age of at least 7, \
         computed from refresh_step_up_for_sweep's 7-second backdate: {note:?}"
    );
}

async fn get(state: &AppState, path: &str, session: &str) -> axum::response::Response {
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

/// Like [`get`], but also carries the jar's current `sui_id_csrf` cookie --
/// needed for fix round F10, where a mid-flow GET (the step-up page) must
/// not look like a fresh browser with no cookie at all, or `ensure_token`
/// mints a token the test would wrongly blame on the step-up success path.
async fn get_with_cookie(
    state: &AppState,
    path: &str,
    session: &str,
    cookie_csrf: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={cookie_csrf}"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get")
}

async fn post(
    state: &AppState,
    path: &str,
    session: &str,
    csrf: &str,
    body: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}&{body}")))
                .expect("req"),
        )
        .await
        .expect("post")
}

/// Like [`post`], but the cookie jar's `sui_id_csrf` value and the form's
/// `_csrf` field are given separately -- needed for fix round F10, where a
/// real browser's cookie jar can hold a value the stale HTML form's hidden
/// field does not (one update by `Set-Cookie`, the other baked in when the
/// page rendered).
async fn post_with_cookie(
    state: &AppState,
    path: &str,
    session: &str,
    cookie_csrf: &str,
    form_csrf: &str,
    body: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={cookie_csrf}"),
                )
                .body(Body::from(format!("_csrf={form_csrf}&{body}")))
                .expect("req"),
        )
        .await
        .expect("post")
}

/// The jar's `sui_id_csrf` value after `resp`, if it changed -- else the
/// jar's prior value, unchanged (a response with no `Set-Cookie` leaves the
/// jar exactly as a real browser would).
fn jar_csrf_after(resp: &axum::response::Response, previous: &str) -> String {
    extract_set_cookie(resp.headers(), "sui_id_csrf").unwrap_or_else(|| previous.to_owned())
}

async fn scalar(state: &AppState, sql: String) -> i64 {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("scalar")
}

async fn scalar_text(state: &AppState, sql: String) -> String {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("scalar_text")
}

fn is_step_up_redirect(resp: &axum::response::Response) -> bool {
    resp.status().is_redirection()
        && resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|l| l.starts_with("/me/security/step-up"))
}

/// GET routes RFC 156 D3/D5 gated or deliberately left open, with why.
/// POST routes need their own CSRF token per call, so they are exercised
/// directly in [`every_gated_post_route_refuses_a_stale_step_up`] instead
/// of through this table.
#[tokio::test]
async fn every_gated_get_route_refuses_a_stale_step_up_and_the_view_route_does_not() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    make_step_up_stale(&state, &session).await;

    // ---- gated: a stale session must be turned away ----
    for path in [
        "/admin/clients/new".to_owned(),
        format!("/admin/clients/{client_id}/edit"),
    ] {
        let resp = get(&state, &path, &session).await;
        assert!(
            is_step_up_redirect(&resp),
            "{path}: expected a step-up redirect, got {} {:?}",
            resp.status(),
            resp.headers().get(header::LOCATION)
        );
    }

    // ---- deliberately ungated: viewing never asks (RFC 156 D5) ----
    let resp = get(&state, &format!("/admin/clients/{client_id}"), &session).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the read-only client view must not require a fresh step-up"
    );
}

async fn demote_to_auditor(state: &AppState, user_id: sui_id_shared::ids::UserId) {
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

/// RFC 156 §6 row 8: the read-only view answers an auditor with no
/// step-up, same as an administrator; the edit page redirects an
/// auditor to the view rather than refusing with a 403 (D5) -- and
/// does so before the step-up gate, so an auditor is never asked to
/// prove anything for a page they cannot write to anyway.
#[tokio::test]
async fn client_view_answers_an_auditor_the_edit_page_redirects_one_to_it() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    demote_to_auditor(&state, admin_id).await;
    make_step_up_stale(&state, &session).await;

    let resp = get(&state, &format!("/admin/clients/{client_id}"), &session).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the view must answer an auditor with no step-up"
    );

    let resp = get(
        &state,
        &format!("/admin/clients/{client_id}/edit"),
        &session,
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "the edit page must redirect an auditor, got {}",
        resp.status()
    );
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("/admin/clients/{client_id}").as_str()),
        "an auditor must be sent to the view, not a step-up challenge or a 403"
    );
}

/// RFC 156 §6 row 7: `POST /admin/users/{id}/role` with a stale session
/// commits nothing and redirects to step-up; the same request, fresh,
/// records `fresh:…`. U05's own re-check (not just this handler's gate)
/// is covered separately, at the store layer, by
/// `u05_refuses_a_stale_session_and_makes_no_change`.
#[tokio::test]
async fn role_change_with_a_stale_session_commits_nothing_fresh_it_records_fresh() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_on_session(admin_id, &session),
        sui_id_core::admin::CreateUserSpec {
            username: "target-for-role-change",
            display_name: None,
            email: None,
            is_admin: false,
        },
        "target-very-strong-password",
    )
    .await
    .expect("create target")
    .id;

    // A fresh CSRF cookie from the (ungated) users list, then go stale.
    let list_resp = get(&state, "/admin/users", &session).await;
    let csrf = extract_set_cookie(list_resp.headers(), "sui_id_csrf").expect("csrf cookie");
    make_step_up_stale(&state, &session).await;

    let resp = post(
        &state,
        &format!("/admin/users/{target}/role"),
        &session,
        &csrf,
        "role=admin&_confirmed=1",
    )
    .await;
    assert!(
        is_step_up_redirect(&resp),
        "POST /admin/users/{{id}}/role: expected a step-up redirect, got {}",
        resp.status()
    );
    assert_eq!(
        scalar_text(
            &state,
            format!("SELECT role FROM users WHERE id = '{target}'")
        )
        .await,
        "user",
        "a stale POST must not have changed the role"
    );
    let before_audit = scalar(&state, "SELECT COUNT(*) FROM audit_log".to_owned()).await;

    refresh_step_up(&state, &session).await;
    let resp = post(
        &state,
        &format!("/admin/users/{target}/role"),
        &session,
        &csrf,
        "role=admin&_confirmed=1",
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "a fresh POST must succeed, got {}",
        resp.status()
    );
    assert_eq!(
        scalar_text(
            &state,
            format!("SELECT role FROM users WHERE id = '{target}'")
        )
        .await,
        "admin",
        "a fresh POST must have changed the role"
    );
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM audit_log".to_owned()).await,
        before_audit + 1,
        "exactly one new event"
    );
    let note = scalar_text(
        &state,
        "SELECT note FROM audit_log WHERE action = 'user.role_change' ORDER BY seq DESC LIMIT 1"
            .to_owned(),
    )
    .await;
    assert!(
        note.contains("step_up=fresh:"),
        "expected a fresh step_up attribute, got {note:?}"
    );
}

/// RFC 156 §6 row 7: the last-administrator refusal is checked before
/// the step-up gate, so a demotion that would leave zero administrators
/// is refused on its own terms even with a stale session -- it must
/// never be answered with a step-up redirect, which would look like a
/// proof is all that stands between the actor and the demotion.
#[tokio::test]
async fn role_change_last_admin_refusal_holds_even_with_a_stale_session() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;

    let list_resp = get(&state, "/admin/users", &session).await;
    let csrf = extract_set_cookie(list_resp.headers(), "sui_id_csrf").expect("csrf cookie");
    make_step_up_stale(&state, &session).await;

    let resp = post(
        &state,
        &format!("/admin/users/{admin_id}/role"),
        &session,
        &csrf,
        "role=user&_confirmed=1",
    )
    .await;
    assert!(
        !is_step_up_redirect(&resp),
        "the last-admin refusal must not look like a step-up challenge, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        scalar_text(
            &state,
            format!("SELECT role FROM users WHERE id = '{admin_id}'")
        )
        .await,
        "admin",
        "the only admin must not have been demoted"
    );
}

/// The two POST routes RFC 156 newly gates with no exempt command path:
/// `/admin/clients` (create) and `/admin/clients/{id}/edit` (edit).
/// `/admin/users/{id}/role` is covered by the two role-change tests
/// above.
#[tokio::test]
async fn every_gated_post_route_refuses_a_stale_step_up_and_writes_nothing() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    // A fresh CSRF cookie from the (ungated) view page, then go stale.
    let view_resp = get(&state, &format!("/admin/clients/{client_id}"), &session).await;
    let csrf = extract_set_cookie(view_resp.headers(), "sui_id_csrf").expect("csrf cookie");
    make_step_up_stale(&state, &session).await;

    let before = scalar(&state, "SELECT COUNT(*) FROM clients".to_owned()).await;

    // RFC 156 D5 fix round F2: like the edit POST below, creation
    // carries no door gate -- C01's own in-transaction re-check is the
    // only check, and a lapse re-renders the new-client form with the
    // typed values and a 409, rather than a redirect that would lose
    // them.
    let resp = post(
        &state,
        "/admin/clients",
        &session,
        &csrf,
        "save=1&name=new-rp&redirect_uri_0=https%3A%2F%2Frp.test%2Fcb",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "POST /admin/clients: expected a re-rendered conflict, not a redirect"
    );
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM clients".to_owned()).await,
        before,
        "a stale POST must not have created a client"
    );
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        html.contains("new-rp"),
        "the typed (uncreated) name must still be on the re-rendered form"
    );
    assert_confirm_link_present(&html);

    // RFC 156 D5: unlike every other gated route, a lapse here does not
    // redirect -- it re-renders the edit form with the typed values
    // (so they are not lost) and a 409, rather than losing the admin's
    // in-progress edit on a round trip through the step-up page.
    let resp = post(
        &state,
        &format!("/admin/clients/{client_id}/edit"),
        &session,
        &csrf,
        "save=1&name=renamed&redirect_uri_0=https%3A%2F%2Frp.test%2Fcb",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "POST /admin/clients/{{id}}/edit: expected a re-rendered conflict, not a redirect"
    );
    assert_ne!(
        scalar_text(
            &state,
            format!("SELECT name FROM clients WHERE id = '{client_id}'")
        )
        .await,
        "renamed",
        "a stale POST must not have renamed the client"
    );
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        html.contains("renamed"),
        "the typed (unsaved) name must still be on the re-rendered form"
    );
    assert_confirm_link_present(&html);
}

/// RFC 156 D5 fix round F3: both lapse notices (creation and edit) carry
/// a link to the step-up confirmation page, opened in a new tab so the
/// typed form is never lost. Checks the link's safety attributes, not
/// just its presence -- `target="_blank"` without `rel="noopener
/// noreferrer"` would let the new tab reach back into this one.
fn assert_confirm_link_present(html: &str) {
    assert!(
        html.contains("/me/security/step-up?return_to="),
        "the lapse notice must link to the step-up confirmation page: {html}"
    );
    assert!(
        html.contains("target=\"_blank\""),
        "the confirm link must open in a new tab: {html}"
    );
    assert!(
        html.contains("rel=\"noopener noreferrer\""),
        "the confirm link must not let the new tab reach back into this one: {html}"
    );
}

/// Enrol TOTP directly via the store layer (same shape
/// `q3b_hibp_mode::complete_fresh_step_up` uses) and complete a fresh
/// step-up through the real `/me/security/step-up` GET+POST, in the same
/// cookie jar as `session` -- the "other tab" the lapse notice's link
/// opens. `cookie_csrf` is the jar's current `sui_id_csrf` value going in;
/// returns the jar's value coming out, which the caller's next request
/// must use for its Cookie header (not necessarily for its form field --
/// that is whatever the stale page already had rendered into it).
async fn complete_step_up_in_same_jar(
    state: &AppState,
    session: &str,
    cookie_csrf: &str,
    return_to: &str,
) -> String {
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin exists");
    let secret = b"r156-f10-step-up-secret\0\0\0\0\0\0\0";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, user.id, secret)
        .await
        .expect("upsert pending totp");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, user.id, b"[]")
        .await
        .expect("confirm totp");

    let encoded_return_to = utf8_encode(return_to);
    let resp = get_with_cookie(
        state,
        &format!("/me/security/step-up?return_to={encoded_return_to}"),
        session,
        cookie_csrf,
    )
    .await;
    let cookie_csrf = jar_csrf_after(&resp, cookie_csrf);

    let step = chrono::Utc::now().timestamp() / 30;
    let code = sui_id_core::totp::code_for_step(secret, step).await;
    let resp = post_with_cookie(
        state,
        "/me/security/step-up",
        session,
        &cookie_csrf,
        &cookie_csrf,
        &format!("code={code}&return_to={encoded_return_to}"),
    )
    .await;
    assert!(
        resp.status().is_redirection(),
        "step-up POST must redirect, got {}",
        resp.status()
    );
    jar_csrf_after(&resp, &cookie_csrf)
}

/// RFC 156 D5 fix round F10: the lapse notice's promise -- "confirming
/// identity never costs that typed work" -- driven through the real
/// step-up flow, not asserted from reading the success path's cookie
/// handling. The stale page's own `_csrf` form field is resubmitted,
/// unchanged, as a real browser's second tab would; the Cookie header
/// tracks the jar's actual, possibly-updated value separately, so a
/// step-up that rotates the cookie (the mutation below) shows up as a
/// mismatch between what the stale form carries and what the jar now
/// holds -- exactly the failure mode a rotation would cause for real.
#[tokio::test]
async fn confirming_identity_in_the_new_tab_does_not_cost_the_typed_create_form() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let view_resp = get(&state, "/admin/clients/new", &session).await;
    let form_csrf = extract_set_cookie(view_resp.headers(), "sui_id_csrf").expect("csrf cookie");
    let cookie_csrf = form_csrf.clone();
    make_step_up_stale(&state, &session).await;

    let body = "save=1&name=f10-create&redirect_uri_0=https%3A%2F%2Frp.test%2Fcb";
    let lapsed = post_with_cookie(
        &state,
        "/admin/clients",
        &session,
        &cookie_csrf,
        &form_csrf,
        body,
    )
    .await;
    assert_eq!(
        lapsed.status(),
        StatusCode::CONFLICT,
        "expected the lapsed re-render before confirming"
    );
    assert_eq!(
        scalar(
            &state,
            "SELECT COUNT(*) FROM clients WHERE name = 'f10-create'".to_owned()
        )
        .await,
        0,
        "the lapsed POST must not have created the client"
    );
    let cookie_csrf = jar_csrf_after(&lapsed, &cookie_csrf);

    let cookie_csrf =
        complete_step_up_in_same_jar(&state, &session, &cookie_csrf, "/admin/clients/new").await;

    let resubmitted = post_with_cookie(
        &state,
        "/admin/clients",
        &session,
        &cookie_csrf,
        &form_csrf,
        body,
    )
    .await;
    assert_eq!(
        resubmitted.status(),
        StatusCode::OK,
        "the resubmitted original body and _csrf must now succeed, got {}",
        resubmitted.status()
    );
    assert_eq!(
        scalar(
            &state,
            "SELECT COUNT(*) FROM clients WHERE name = 'f10-create'".to_owned()
        )
        .await,
        1,
        "the resubmit must have created exactly the one client"
    );
}

/// Same promise as above, for editing: the typed value is not the create
/// form's `name`, but an edit to an existing client's `name`.
#[tokio::test]
async fn confirming_identity_in_the_new_tab_does_not_cost_the_typed_edit_form() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    let view_resp = get(&state, &format!("/admin/clients/{client_id}"), &session).await;
    let form_csrf = extract_set_cookie(view_resp.headers(), "sui_id_csrf").expect("csrf cookie");
    let cookie_csrf = form_csrf.clone();
    make_step_up_stale(&state, &session).await;

    let edit_path = format!("/admin/clients/{client_id}/edit");
    let body = "save=1&name=f10-renamed&redirect_uri_0=https%3A%2F%2Frp.test%2Fcb";
    let lapsed =
        post_with_cookie(&state, &edit_path, &session, &cookie_csrf, &form_csrf, body).await;
    assert_eq!(
        lapsed.status(),
        StatusCode::CONFLICT,
        "expected the lapsed re-render before confirming"
    );
    assert_ne!(
        scalar_text(
            &state,
            format!("SELECT name FROM clients WHERE id = '{client_id}'")
        )
        .await,
        "f10-renamed",
        "the lapsed POST must not have renamed the client"
    );
    let cookie_csrf = jar_csrf_after(&lapsed, &cookie_csrf);

    let cookie_csrf =
        complete_step_up_in_same_jar(&state, &session, &cookie_csrf, &edit_path).await;

    let resubmitted =
        post_with_cookie(&state, &edit_path, &session, &cookie_csrf, &form_csrf, body).await;
    assert!(
        resubmitted.status().is_redirection(),
        "the resubmitted original body and _csrf must now succeed, got {}",
        resubmitted.status()
    );
    assert_eq!(
        scalar_text(
            &state,
            format!("SELECT name FROM clients WHERE id = '{client_id}'")
        )
        .await,
        "f10-renamed",
        "the resubmit must have renamed the client"
    );
}

// ---------- RFC 156 D6 (fix round F1): the step-up-routes contract ----------

/// The extractors that resolve a live session to an actor. Mirrors
/// [`super::r120_routes`]'s own `ACTOR_EXTRACTORS`: a route's handler takes
/// one of these when, and only when, it requires a signed-in actor at all.
const ACTOR_EXTRACTORS: [&str; 5] = [
    "CurrentUser",
    "SessionContext",
    "CurrentAdmin",
    "CurrentAdminOrAuditor",
    "CurrentAdminJson",
];

#[derive(serde::Deserialize)]
struct StepUpRoutesContract {
    route: Vec<ContractRoute>,
}

#[derive(serde::Deserialize, Clone)]
struct ContractRoute {
    method: String,
    path: String,
    handler: String,
    class: String,
    #[serde(default)]
    reason: String,
}

fn step_up_routes_contract() -> StepUpRoutesContract {
    let text = std::fs::read_to_string(
        super::r120_routes::repo_root().join("contracts/step-up-routes.toml"),
    )
    .expect("read contracts/step-up-routes.toml");
    toml::from_str(&text).expect("parse contracts/step-up-routes.toml")
}

/// `(method, path, handler)` for every authenticated POST route, derived the
/// same way [`super::r120_routes::classified`] derives its own sets: parse
/// every `.route(` in the router, then read each handler's signature.
fn authenticated_post_routes() -> Vec<(String, String, String)> {
    use std::collections::BTreeMap;
    let mut paths = Vec::new();
    super::r120_routes::rust_files(&super::r120_routes::src("http"), &mut paths);
    let files: BTreeMap<std::path::PathBuf, String> = paths
        .into_iter()
        .map(|p| {
            let t = std::fs::read_to_string(&p).expect("read source");
            (p, super::r120_routes::strip_line_comments(&t))
        })
        .collect();
    super::r120_routes::routes()
        .into_iter()
        .filter(|(method, _, _)| method == "POST")
        .filter(|(_, _, handler)| {
            let params = super::r120_routes::signature(handler, &files);
            ACTOR_EXTRACTORS.iter().any(|e| params.contains(e))
        })
        .collect()
}

/// The text between the `{` at `open` and its matching `}`. String literals
/// are skipped, the same way [`super::r120_routes::balanced`] skips them
/// for `(`/`)` -- that helper cannot be reused directly here since it is
/// hardcoded to parentheses.
fn balanced_braces(text: &str, open: usize) -> &str {
    let bytes = text.as_bytes();
    assert_eq!(bytes[open], b'{');
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = open;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &text[open..=i];
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    panic!("unbalanced braces reading a handler body");
}

/// The handler's own body only, read from its source file -- the opening
/// `{` is found just past the parameter list's matching `)`, skipping over
/// the return type, then matched to its own closing `}` so a later,
/// unrelated function in the same file is never mistaken for this one's
/// body (as a naive "from here to EOF" read would).
fn handler_body(handler: &str) -> String {
    let name = handler.rsplit("::").next().expect("handler name");
    let mut paths = Vec::new();
    super::r120_routes::rust_files(&super::r120_routes::src("http"), &mut paths);
    let needle = format!("pub async fn {name}(");
    let mut hits: Vec<(std::path::PathBuf, String)> = Vec::new();
    for p in paths {
        let text =
            super::r120_routes::strip_line_comments(&std::fs::read_to_string(&p).expect("read"));
        if let Some(pos) = text.find(&needle) {
            let (_, after_params) = super::r120_routes::balanced(&text, pos + needle.len() - 1);
            let open = text[after_params..].find('{').expect("fn body") + after_params;
            hits.push((p, balanced_braces(&text, open).to_owned()));
        }
    }
    assert_eq!(
        hits.len(),
        1,
        "handler `{handler}` must resolve to exactly one function body, found {:?}",
        hits.iter().map(|(p, _)| p).collect::<Vec<_>>()
    );
    hits.into_iter().next().unwrap().1
}

/// RFC 156 D6: the set of authenticated POST routes this build actually has
/// is exactly the set `contracts/step-up-routes.toml` lists -- an unlisted
/// route (new or renamed) fails loudly instead of silently going
/// unclassified.
#[test]
fn authenticated_post_routes_match_the_step_up_routes_contract() {
    use std::collections::BTreeSet;
    let live: BTreeSet<(String, String, String)> =
        authenticated_post_routes().into_iter().collect();
    let contract = step_up_routes_contract();
    let listed: BTreeSet<(String, String, String)> = contract
        .route
        .iter()
        .map(|r| (r.method.clone(), r.path.clone(), r.handler.clone()))
        .collect();
    assert_eq!(
        listed.len(),
        contract.route.len(),
        "contracts/step-up-routes.toml lists the same (method, path, handler) twice"
    );
    let unlisted: Vec<_> = live.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "authenticated POST route(s) not in contracts/step-up-routes.toml: {unlisted:?}"
    );
    let stale: Vec<_> = listed.difference(&live).collect();
    assert!(
        stale.is_empty(),
        "contracts/step-up-routes.toml lists route(s) that no longer exist: {stale:?}"
    );
}

/// RFC 156 D6: every contract row's class matches what its handler's body
/// actually does -- a `door` handler calls `require_fresh_step_up(`; a
/// `command` handler passes `ctx.session_id` and never calls
/// `require_fresh_step_up(` (fix round F9 -- R3 depends on there being no
/// door redirect to lose the typed form to, and a door gate regained
/// unnoticed is exactly the regression a `command` route must never have);
/// an `ungated` handler never calls `require_fresh_step_up(` either.
///
/// `ungated` is not also asserted to omit `ctx.session_id`: several ungated
/// handlers reference it for reasons unrelated to the command-re-check
/// pattern -- `step_up::webauthn_finish` and
/// `federation::start_federated_step_up` use it to mark the session that is
/// itself the step-up mechanism being driven. (RFC 155's option C,
/// `0.100.0`, removed `setup::lang_post`/`hibp_post`'s own former use of
/// this pattern along with `require_first_run_window` -- the two handlers
/// are plain, parameter-free redirects now, out of this contract's scope
/// entirely.) A blanket "neither" check
/// would fail on these, not on a real regression, so `command` is
/// distinguished from `ungated` by its own positive assertion (`ctx.session_id`
/// present) and, in the TOML, by being hand-limited to the two client routes.
/// `ungated` additionally requires a `reason` (R5): an empty one is a
/// policy error, not a shorthand.
#[test]
fn every_contract_route_classification_matches_its_handlers_body() {
    let contract = step_up_routes_contract();
    for route in &contract.route {
        let body = handler_body(&route.handler);
        let has_door = body.contains("require_fresh_step_up(");
        let has_session_id = body.contains("ctx.session_id");
        match route.class.as_str() {
            "door" => assert!(
                has_door,
                "{} {} ({}) is classified door but its body has no require_fresh_step_up( call",
                route.method, route.path, route.handler
            ),
            "command" => {
                assert!(
                    has_session_id,
                    "{} {} ({}) is classified command but its body never passes ctx.session_id",
                    route.method, route.path, route.handler
                );
                assert!(
                    !has_door,
                    "{} {} ({}) is classified command but its body calls require_fresh_step_up( \
                     -- R3 depends on there being no door redirect to lose the typed form to",
                    route.method, route.path, route.handler
                );
            }
            "ungated" => {
                assert!(
                    !has_door,
                    "{} {} ({}) is classified ungated but its body calls require_fresh_step_up(",
                    route.method, route.path, route.handler
                );
                assert!(
                    !route.reason.trim().is_empty(),
                    "{} {} ({}) is ungated with no reason",
                    route.method,
                    route.path,
                    route.handler
                );
            }
            other => panic!(
                "{} {} ({}): unknown class {other:?}",
                route.method, route.path, route.handler
            ),
        }
    }
}

// ── `0.99.0` stage 1 §3.6 item 3 (RFC 156 §6 row 11) ──────────────────────
//
// The behavioural sweep over every "door" route in
// `contracts/step-up-routes.toml`, not just the handful driven by hand
// above. A valid request from a stale session must answer with the
// step-up redirect and leave the audit log untouched; the same request,
// fresh, must either record exactly one event whose note carries
// `step_up=fresh:`, or (the two enrolment starts, the two confirm-screen-
// only renders) write none at all, which each of their own cases below
// asserts explicitly.
//
// *Mutation 1:* `let _ =` on one handler's `require_fresh_step_up`. That
// route's own stale-session assertion below fails -- the write goes
// through instead of redirecting.
// *Mutation 2:* remove B4 (the in-transaction re-check) from one of the
// commands behind these routes. That route's own fresh-session assertion
// fails -- its event's note no longer carries `step_up=fresh:`, because
// nothing computes it any more.

/// How many audit rows exist right now.
async fn audit_count(state: &AppState) -> i64 {
    scalar(state, "SELECT COUNT(*) FROM audit_log".to_owned()).await
}

/// Drives one door route from a stale session (expect the step-up
/// redirect, no new row) and then, after a fresh step-up, drives the
/// same request again (expect no step-up redirect, and either exactly
/// one new row for `expected_action` whose note carries
/// `step_up=fresh:`, or -- when `expected_action` is `None` -- no new
/// row at all).
async fn drive_door_route(
    state: &AppState,
    session: &str,
    path: &str,
    body: &str,
    expected_action: Option<&str>,
) {
    let csrf = fetch_csrf(state, session).await;
    make_step_up_stale(state, session).await;
    let before = audit_count(state).await;
    let resp = post(state, path, session, &csrf, body).await;
    assert!(
        is_step_up_redirect(&resp),
        "{path}: a stale session must get the step-up redirect, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        audit_count(state).await,
        before,
        "{path}: a stale request must write nothing"
    );

    refresh_step_up_for_sweep(state, session).await;
    let csrf = fetch_csrf(state, session).await;
    let before = audit_count(state).await;
    let resp = post(state, path, session, &csrf, body).await;
    assert!(
        !is_step_up_redirect(&resp),
        "{path}: a fresh request must not be turned away, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    match expected_action {
        Some(action) => {
            let after = audit_count(state).await;
            assert!(
                after > before,
                "{path}: a fresh request must record its event"
            );
            let new_rows = sui_id_store::repos::audit::recent(&state.db, after - before)
                .await
                .expect("audit tail");
            let matches: Vec<_> = new_rows.iter().filter(|r| r.action == action).collect();
            assert_eq!(
                matches.len(),
                1,
                "{path}: expected exactly one {action} row among the new ones: {new_rows:?}"
            );
            let row = matches[0];
            // Never a tighter upper bound than assert_fresh_totp_note's own
            // `>= 7`: the full suite's own scheduling jitter under load
            // pushed one route's observed age to 18s, which a narrow
            // 7..=12 band flagged as if it were a bug. The age can only
            // grow from 7, never shrink below it.
            assert_fresh_totp_note(row.note.as_deref(), path);
        }
        None => {
            assert_eq!(
                audit_count(state).await,
                before,
                "{path}: a fresh request must still record no event"
            );
        }
    }
}

async fn seed_target_user(state: &AppState, username: &str) -> sui_id_shared::ids::UserId {
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");
    create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor_for(admin.id),
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: None,
            email: None,
            is_admin: false,
        },
        "a-target-users-password-1",
    )
    .await
    .expect("create target user")
    .id
}

#[tokio::test]
async fn door_users_set_disabled() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-disable-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/disabled"),
        "disabled=true&_confirmed=1",
        Some("user.disable"),
    )
    .await;
}

#[tokio::test]
async fn door_users_delete() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-delete-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/delete"),
        "_confirmed=1",
        Some("user.delete"),
    )
    .await;
}

#[tokio::test]
async fn door_users_mfa_reset() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-mfa-reset-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/mfa-reset"),
        "_confirmed=1",
        Some("mfa.admin_reset"),
    )
    .await;
}

#[tokio::test]
async fn door_users_recovery_link() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-recovery-link-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/recovery-link"),
        "_confirmed=1&reason=lost+the+device",
        Some("user.recovery_link.issued"),
    )
    .await;
}

#[tokio::test]
async fn door_users_set_role() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-role-change-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/role"),
        "_confirmed=1&role=auditor",
        Some("user.role_change"),
    )
    .await;
}

#[tokio::test]
async fn door_users_rename() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-rename-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/rename"),
        "new_username=door-rename-target-renamed",
        Some("user.username_change"),
    )
    .await;
}

#[tokio::test]
async fn door_users_email_change() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-email-change-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/email-change"),
        "new_address=door-email-change-target%40example.com",
        Some("user.email_change_requested"),
    )
    .await;
}

#[tokio::test]
async fn door_users_email_change_confirm_screen() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-email-confirm-screen-target").await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/email-change/confirm"),
        "new_address=door-email-confirm-screen-target%40example.com",
        None,
    )
    .await;
}

#[tokio::test]
async fn door_users_release() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-release-target").await;
    // Rename away first, via the real rename route, so the original
    // username is retired -- the seed this release case needs.
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post(
        &state,
        &format!("/admin/users/{target}/rename"),
        &session,
        &csrf,
        "new_username=door-release-target-renamed",
    )
    .await;
    assert!(resp.status().is_redirection(), "seed rename must succeed");

    drive_door_route(
        &state,
        &session,
        "/admin/users/retired-names/door-release-target/release",
        "_confirmed=1",
        Some("user.username_release"),
    )
    .await;
}

#[tokio::test]
async fn door_users_unlink_federation() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let target = seed_target_user(&state, "door-unlink-target").await;
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let now = chrono::Utc::now();
    sui_id_store::repos::federation_provider::create(
        &state.db,
        &sui_id_store::models::FederationProviderRow {
            id: provider_id,
            slug: "door-unlink-provider".into(),
            display_name: "Door Unlink".into(),
            issuer: "https://door-unlink.example".into(),
            client_id: "client".into(),
            client_secret_enc: None,
            scopes: "openid email".into(),
            provision_mode: sui_id_store::models::ProvisionMode::LinkOnly,
            enabled: false,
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
        },
        None,
    )
    .await
    .expect("seed federation provider");
    sui_id_store::repos::federation_link::upsert(
        &state.db,
        sui_id_store::models::FederationLinkRow {
            user_id: target,
            provider_id,
            upstream_sub: format!("sub-{target}"),
            upstream_email: None,
            linked_at: now,
            last_seen_at: now,
        },
    )
    .await
    .expect("seed federation link");

    drive_door_route(
        &state,
        &session,
        &format!("/admin/users/{target}/federation/{provider_id}/unlink"),
        "_confirmed=1",
        Some("federation.link.deleted"),
    )
    .await;
}

#[tokio::test]
async fn door_clients_set_disabled() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/clients/{client_id}/disabled"),
        "disabled=true&_confirmed=1",
        Some("client.disable"),
    )
    .await;
}

#[tokio::test]
async fn door_clients_delete() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/clients/{client_id}/delete"),
        "_confirmed=1",
        Some("client.delete"),
    )
    .await;
}

#[tokio::test]
async fn door_clients_rotate_secret() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;
    drive_door_route(
        &state,
        &session,
        &format!("/admin/clients/{client_id}/rotate-secret"),
        "_confirmed=1",
        Some("client.rotate_secret"),
    )
    .await;
}

#[tokio::test]
async fn door_signing_keys_rotate() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/admin/signing-keys/rotate",
        "_confirmed=1",
        Some("signing_key.rotate"),
    )
    .await;
}

#[tokio::test]
async fn door_signing_keys_delete() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;

    // Rotate once (fresh) so the original key can retire, then jump the
    // clock past `JWKS_MAX_AGE_SECS` so it genuinely does.
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post(
        &state,
        "/admin/signing-keys/rotate",
        &session,
        &csrf,
        "_confirmed=1",
    )
    .await;
    assert!(resp.status().is_redirection(), "seed rotation must succeed");
    let original_id = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer")
        .id
        .to_string();
    let later = state.clock.now()
        + chrono::Duration::seconds(sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS + 1);
    state.clock = Arc::new(MockClock::at(later));

    drive_door_route(
        &state,
        &session,
        &format!("/admin/signing-keys/{original_id}/delete"),
        "_confirmed=1",
        Some("signing_key.delete"),
    )
    .await;
}

fn a_test_federation_provider_row(
    id: sui_id_shared::ids::FederationProviderId,
    issuer: &str,
    slug: &str,
) -> sui_id_store::models::FederationProviderRow {
    let now = chrono::Utc::now();
    sui_id_store::models::FederationProviderRow {
        id,
        slug: slug.into(),
        display_name: "Door Federation".into(),
        issuer: issuer.into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: sui_id_store::models::ProvisionMode::LinkOnly,
        enabled: false,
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
    }
}

#[tokio::test]
async fn door_federation_providers_disable() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let row = a_test_federation_provider_row(
        provider_id,
        "https://door-disable.example",
        "door-disable-provider",
    );
    sui_id_store::repos::federation_provider::create_enabled_for_test(&state.db, &row, None)
        .await
        .expect("seed enabled provider");

    drive_door_route(
        &state,
        &session,
        &format!("/admin/federation-providers/{provider_id}/disable"),
        "_confirmed=1",
        Some("federation.provider.disabled"),
    )
    .await;
}

#[tokio::test]
async fn door_federation_providers_delete() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let row = a_test_federation_provider_row(
        provider_id,
        "https://door-delete.example",
        "door-delete-provider",
    );
    sui_id_store::repos::federation_provider::create(&state.db, &row, None)
        .await
        .expect("seed disabled, unconfigured provider");

    drive_door_route(
        &state,
        &session,
        &format!("/admin/federation-providers/{provider_id}/delete"),
        "_confirmed=1",
        Some("federation.provider.deleted"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn door_federation_providers_enable() {
    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, _slot) = super::federation_fail_closed::mock_upstream().await;
    super::federation_fail_closed::add_federation_provider_config(&mut state, &issuer);
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let row = a_test_federation_provider_row(provider_id, &issuer, "up");
    sui_id_store::repos::federation_provider::create(
        &state.db,
        &row,
        Some(super::federation_fail_closed::TEST_CLIENT_SECRET),
    )
    .await
    .expect("seed disabled, configured provider");

    drive_door_route(
        &state,
        &session,
        &format!("/admin/federation-providers/{provider_id}/enable"),
        "_confirmed=1",
        Some("federation.provider.enabled"),
    )
    .await;
}

#[tokio::test]
async fn door_settings_idle_timeout_confirm() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/admin/settings/security/idle-timeout-confirm",
        "_confirmed=1&secs=900",
        Some("settings.idle_timeout.changed"),
    )
    .await;
}

#[tokio::test]
async fn door_settings_max_sessions_confirm() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/admin/settings/security/max-sessions-confirm",
        "_confirmed=1&cap=5",
        Some("settings.max_sessions.changed"),
    )
    .await;
}

#[tokio::test]
async fn door_settings_password_min_len_confirm() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/admin/settings/authentication/password-min-len-confirm",
        "_confirmed=1&len=20",
        Some("settings.password_min_len.changed"),
    )
    .await;
}

#[tokio::test]
async fn door_settings_hibp_mode_confirm() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Block).await;
    drive_door_route(
        &state,
        &session,
        "/admin/settings/authentication/hibp-mode-confirm",
        "_confirmed=1&mode=off",
        Some("settings.hibp_mode.changed"),
    )
    .await;
}

#[tokio::test]
async fn door_settings_email_confirm() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // `email_post` is ungated; stage the pending change once, with no
    // regard to the session's own step-up state later.
    let csrf = fetch_csrf(&state, &session).await;
    let create_resp = post(
        &state,
        "/admin/settings/email",
        &session,
        &csrf,
        "host=smtp.example.com&port=587&tls_mode=starttls&username=&\
         password=door-settings-email-confirm-pw&from_address=noreply%40example.com&\
         from_name=&base_url=https%3A%2F%2Fexample.com",
    )
    .await;
    assert!(
        create_resp.status().is_redirection(),
        "staging the pending change must succeed, got {}",
        create_resp.status()
    );
    let location = create_resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header")
        .to_owned();
    let pending_change_id = location
        .split("pending_change_id=")
        .nth(1)
        .expect("pending_change_id in Location")
        .to_owned();
    let body = format!("pending_change_id={pending_change_id}");

    // The confirm route is bound to this exact session and csrf token
    // (RFC the pending change's own binding check) -- unlike
    // `drive_door_route`, neither attempt below re-fetches a csrf token.
    make_step_up_stale(&state, &session).await;
    let before = audit_count(&state).await;
    let resp = post(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &body,
    )
    .await;
    assert!(
        is_step_up_redirect(&resp),
        "a stale session must get the step-up redirect, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        audit_count(&state).await,
        before,
        "a stale confirm must write nothing"
    );

    refresh_step_up_for_sweep(&state, &session).await;
    let before = audit_count(&state).await;
    let resp = post(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &body,
    )
    .await;
    assert!(
        !is_step_up_redirect(&resp),
        "a fresh confirm must not be turned away, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        audit_count(&state).await,
        before + 1,
        "a fresh confirm must record exactly one event"
    );
    let row = sui_id_store::repos::audit::recent(&state.db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("a row");
    assert_eq!(row.action, "settings.pending_change.applied");
    assert_fresh_totp_note(row.note.as_deref(), "door_settings_email_confirm");
}

#[tokio::test]
async fn door_me_security_email_change() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/email/change",
        "new_address=door-me-email-change%40example.com",
        Some("auth.email.change_requested"),
    )
    .await;
}

#[tokio::test]
async fn door_me_security_email_change_confirm_screen() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/email/change/confirm",
        "new_address=door-me-email-confirm-screen%40example.com",
        None,
    )
    .await;
}

#[tokio::test]
async fn door_me_security_mfa_enroll_start() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(&state, &session, "/me/security/mfa/enroll/start", "", None).await;
}

/// Scrapes the Base32 TOTP secret out of the enroll-start page, the same
/// shape [`enroll_mfa_for`] uses internally.
fn scrape_totp_secret(html: &str) -> String {
    let label_at = html
        .find("秘密鍵:")
        .or_else(|| html.find("Secret:"))
        .expect("secret label rendered");
    let rest = &html[label_at..];
    let span_at = rest.find("<span class=\"code ml-1\"").expect("secret span");
    let after_open = &rest[span_at..];
    let gt = after_open.find('>').expect("span open close");
    let inner = &after_open[gt + 1..];
    let end = inner.find("</span>").expect("secret end");
    inner[..end].to_owned()
}

#[tokio::test]
async fn door_me_security_mfa_enroll_confirm() {
    use sui_id_core::totp;

    let state = test_app();
    // RFC 155 D2: the no-factor exception -- this test starts and
    // confirms a fresh enrolment itself.
    let session = complete_setup_and_login_without_second_factor(&state).await;

    // Start enrolment once (its own stale/fresh behaviour is covered by
    // `door_me_security_mfa_enroll_start` above) to get a pending secret.
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post(&state, "/me/security/mfa/enroll/start", &session, &csrf, "").await;
    assert_eq!(resp.status(), StatusCode::OK, "enroll start must succeed");
    let html = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    let secret = decode_b32(&scrape_totp_secret(&html));

    make_step_up_stale(&state, &session).await;
    let before = audit_count(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let stale_code = a_code_no_window_accepts(&state, &secret).await;
    let resp = post(
        &state,
        "/me/security/mfa/enroll/confirm",
        &session,
        &csrf,
        &format!("code={stale_code}"),
    )
    .await;
    assert!(
        is_step_up_redirect(&resp),
        "a stale session must get the step-up redirect, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        audit_count(&state).await,
        before,
        "a stale confirm must write nothing"
    );

    refresh_step_up_for_sweep(&state, &session).await;
    let csrf = fetch_csrf(&state, &session).await;
    let now = chrono::Utc::now().timestamp();
    let code = totp::code_for_step(&secret, now / 30).await;
    let before = audit_count(&state).await;
    let resp = post(
        &state,
        "/me/security/mfa/enroll/confirm",
        &session,
        &csrf,
        &format!("code={code:06}"),
    )
    .await;
    assert!(
        !is_step_up_redirect(&resp),
        "a fresh confirm must not be turned away, got {} {:?}",
        resp.status(),
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(
        audit_count(&state).await,
        before + 1,
        "a fresh confirm must record exactly one event"
    );
    let row = sui_id_store::repos::audit::recent(&state.db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("a row");
    assert_eq!(row.action, "auth.mfa.factor_added");
    assert_fresh_totp_note(row.note.as_deref(), "door_me_security_mfa_enroll_confirm");
}

#[tokio::test]
async fn door_me_security_mfa_disable() {
    let state = test_app();
    // RFC 155 D2: the no-factor exception -- `enroll_mfa_for` below
    // does its own fresh enrolment.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    enroll_mfa_for(&state, &session).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/mfa/disable",
        "",
        Some("auth.mfa.factor_removed"),
    )
    .await;
}

#[tokio::test]
async fn door_me_security_mfa_recovery_codes_regenerate() {
    let state = test_app();
    // RFC 155 D2: same reason as the disable test above.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    enroll_mfa_for(&state, &session).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/mfa/recovery-codes/regenerate",
        "",
        Some("auth.mfa.factor_added"),
    )
    .await;
}

#[tokio::test]
async fn door_me_security_passkey_register_start() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/passkeys/register/start",
        "nickname=Door+Test+Key",
        None,
    )
    .await;
}

fn json_path(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).expect("JSON body");
    v["path"].as_str().expect("path field").to_owned()
}

/// Drives a real WebAuthn registration ceremony's `start` half, returning
/// the pending/nickname cookies and the completion's own `credential` form
/// value, ready to post to `/me/security/passkeys/register/complete`.
async fn register_start_for_complete(
    state: &AppState,
    session: &str,
    csrf: &str,
    nickname: &str,
    passkey: &super::webauthn_softauth::SoftPasskey,
) -> (String, String, String) {
    let resp = post(
        state,
        "/me/security/passkeys/register/start",
        session,
        csrf,
        &format!(
            "nickname={nickname}&current_password={}",
            urlencode(PASSWORD)
        ),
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
    let credential = passkey.register("idp.test", "https://idp.test", &challenge);
    (webauthn_pending, nickname_cookie, credential)
}

#[tokio::test]
async fn door_me_security_passkey_register_complete() {
    use super::webauthn_softauth::SoftPasskey;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // -- stale: the door gate's own lapse, before completion is posted --
    let csrf = fetch_csrf(&state, &session).await;
    make_step_up_stale(&state, &session).await;
    let before = audit_count(&state).await;
    let resp = post(
        &state,
        "/me/security/passkeys/register/complete",
        &session,
        &csrf,
        "credential=%7B%7D",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the completion must answer 200, never a redirect"
    );
    let path = json_path(&read_body(resp.into_body()).await);
    assert!(
        path.starts_with("/me/security/step-up?return_to="),
        "a stale session must be sent through step-up, got {path}"
    );
    assert_eq!(
        audit_count(&state).await,
        before,
        "a stale completion must write nothing"
    );

    // -- fresh: a genuine ceremony through register/start, then complete --
    refresh_step_up_for_sweep(&state, &session).await;
    let csrf = fetch_csrf(&state, &session).await;
    let passkey = SoftPasskey::generate(vec![9, 9, 9, 9]);
    let (webauthn_pending, nickname_cookie, credential) =
        register_start_for_complete(&state, &session, &csrf, "Door+Complete+Key", &passkey).await;

    let before = audit_count(&state).await;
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
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the completion must answer 200, never a redirect"
    );
    let path = json_path(&read_body(resp.into_body()).await);
    assert_eq!(path, "/me/security/passkeys?passkey_notice=added");
    assert_eq!(
        audit_count(&state).await,
        before + 1,
        "a fresh completion must record exactly one event"
    );
    let row = sui_id_store::repos::audit::recent(&state.db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("a row");
    assert_eq!(row.action, "auth.mfa.factor_added");
    assert_fresh_totp_note(
        row.note.as_deref(),
        "door_me_security_passkey_register_complete",
    );
}

#[tokio::test]
async fn door_me_security_passkey_delete() {
    use super::webauthn_softauth::SoftPasskey;

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let passkey = SoftPasskey::generate(vec![7, 7, 7, 7]);
    let (webauthn_pending, nickname_cookie, credential) =
        register_start_for_complete(&state, &session, &csrf, "Door+Delete+Key", &passkey).await;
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
    assert_eq!(resp.status(), StatusCode::OK, "register complete");

    let session_id: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    let session_row = sui_id_store::repos::sessions::get(&state.db, session_id)
        .await
        .expect("session row");
    let cred = sui_id_store::repos::user_webauthn_credentials::list_for_user(
        &state.db,
        session_row.user_id,
    )
    .await
    .expect("list credentials")
    .into_iter()
    .next()
    .expect("a registered passkey");

    drive_door_route(
        &state,
        &session,
        &format!("/me/security/passkeys/{}/delete", cred.id),
        "",
        Some("auth.mfa.factor_removed"),
    )
    .await;
}

#[tokio::test]
async fn door_me_security_revoke_all_others() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    drive_door_route(
        &state,
        &session,
        "/me/security/sessions/revoke-all-others",
        &format!("current_session={session}"),
        Some("auth.sessions.revoked"),
    )
    .await;
}

/// RFC 156 §6 row 11 / `0.99.0` stage 1 §3.6 item 3: every door route in
/// `contracts/step-up-routes.toml` has its own case above -- a new one
/// added to the contract with no matching case here fails this test,
/// not silently passing the sweep.
#[test]
fn every_door_route_has_its_own_behavioural_case() {
    use std::collections::BTreeSet;
    const COVERED: &[&str] = &[
        "/admin/users/{id}/disabled",
        "/admin/users/{id}/delete",
        "/admin/users/{id}/mfa-reset",
        "/admin/users/{id}/recovery-link",
        "/admin/users/{id}/role",
        "/admin/users/{id}/rename",
        "/admin/users/{id}/email-change",
        "/admin/users/{id}/email-change/confirm",
        "/admin/users/retired-names/{username}/release",
        "/admin/users/{user_id}/federation/{provider_id}/unlink",
        "/admin/clients/{id}/disabled",
        "/admin/clients/{id}/delete",
        "/admin/clients/{id}/rotate-secret",
        "/admin/signing-keys/rotate",
        "/admin/signing-keys/{id}/delete",
        "/admin/federation-providers/{id}/enable",
        "/admin/federation-providers/{id}/disable",
        "/admin/federation-providers/{id}/delete",
        "/admin/settings/security/idle-timeout-confirm",
        "/admin/settings/security/max-sessions-confirm",
        "/admin/settings/authentication/password-min-len-confirm",
        "/admin/settings/authentication/hibp-mode-confirm",
        "/admin/settings/email/confirm",
        "/me/security/email/change",
        "/me/security/email/change/confirm",
        "/me/security/mfa/enroll/start",
        "/me/security/mfa/enroll/confirm",
        "/me/security/mfa/disable",
        "/me/security/mfa/recovery-codes/regenerate",
        "/me/security/passkeys/register/start",
        "/me/security/passkeys/register/complete",
        "/me/security/passkeys/{id}/delete",
        "/me/security/sessions/revoke-all-others",
    ];
    let covered: BTreeSet<&str> = COVERED.iter().copied().collect();
    assert_eq!(covered.len(), COVERED.len(), "COVERED lists a path twice");
    let contract = step_up_routes_contract();
    let doors: BTreeSet<String> = contract
        .route
        .iter()
        .filter(|r| r.class.as_str() == "door")
        .map(|r| r.path.clone())
        .collect();
    let covered_owned: BTreeSet<String> = covered.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        covered_owned, doors,
        "every door route in contracts/step-up-routes.toml needs its own case in this file"
    );
}
