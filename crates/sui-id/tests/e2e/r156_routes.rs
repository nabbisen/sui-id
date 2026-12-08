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
use std::path::Path;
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

fn admin_clients_src() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http/handlers/admin/clients.rs"),
    )
    .expect("read admin/clients.rs")
}

/// RFC 156 D5 fix round F4: C02, C03 and C10's failures each call
/// `partial_save_response` with a different notice -- C02's own
/// (nothing saved yet), then C03's and C10's two new, distinct
/// sentences, in that order. A step-up lapse cannot be forced to land
/// on C03 specifically rather than C02 within a single request (both
/// read the same session at nearly the same instant), so this checks
/// the handler's wiring directly: the mutation this guards is swapping
/// which notice call follows which command's `if let Err(e) =` block.
#[test]
fn clients_edit_post_wires_each_commands_failure_to_its_own_notice() {
    let src = admin_clients_src();
    let c02_block = src
        .find("update_client_basic(")
        .expect("update_client_basic call");
    let c03_block = src
        .find("update_client_form(")
        .expect("update_client_form call");
    let c10_block = src
        .find("update_client_app_identity(")
        .expect("update_client_app_identity call");
    assert!(
        c02_block < c03_block && c03_block < c10_block,
        "expected C02, then C03, then C10 in source order"
    );

    let notice_after = |from: usize, before: usize| -> &str {
        let segment = &src[from..before];
        if segment.contains("client_edit_partial_save_c10_failed_notice") {
            "c10"
        } else if segment.contains("client_edit_partial_save_c03_failed_notice") {
            "c03"
        } else if segment.contains("client_edit_lapsed_notice") {
            "lapsed"
        } else {
            "none"
        }
    };
    assert_eq!(
        notice_after(c02_block, c03_block),
        "lapsed",
        "C02's failure must use the nothing-saved-yet notice"
    );
    assert_eq!(
        notice_after(c03_block, c10_block),
        "c03",
        "C03's failure must use C03's own partial-save notice, not C10's"
    );
    assert_eq!(
        notice_after(c10_block, src.len()),
        "c10",
        "C10's failure must use C10's own partial-save notice, not C03's"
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
/// pattern -- `setup::lang_post`/`hibp_post` pass it to
/// `require_first_run_window`, and `step_up::webauthn_finish` and
/// `federation::start_federated_step_up` use it to mark the session that is
/// itself the step-up mechanism being driven. A blanket "neither" check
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
