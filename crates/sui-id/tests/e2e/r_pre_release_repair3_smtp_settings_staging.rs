//! Pre-release repair 3: `email_post` saves at once only when host, port,
//! TLS mode and user name all equal the stored ones, no password was
//! typed, and mail is not being switched off. Everything else --
//! including first configuration -- stages (confirm + a fresh step-up).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

async fn post_form(
    state: &AppState,
    uri: &str,
    session: &str,
    csrf: &str,
    body: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body.to_owned()))
                .expect("req"),
        )
        .await
        .expect("POST")
}

async fn get(state: &AppState, uri: &str, session: &str) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                // The server's own default locale is Japanese; force
                // English so this file's assertions on rendered text
                // stay legible without depending on that default.
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("GET")
}

fn location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

/// The stored baseline every "changed just one field" test starts from:
/// [`enable_smtp`]'s own fixture values, matching exactly what each test
/// resubmits except for the one field under test.
const BASE_HOST: &str = "smtp.test";
const BASE_PORT: &str = "587";
const BASE_TLS: &str = "starttls";
const BASE_USERNAME: &str = "user";
const BASE_PASSWORD: &str = "smtp-pw";

fn base_form(csrf: &str) -> String {
    format!(
        "_csrf={csrf}&enabled=on&host={BASE_HOST}&port={BASE_PORT}&tls_mode={BASE_TLS}\
         &username={BASE_USERNAME}&password=&from_address=noreply%40example.test\
         &from_name=&base_url=https%3A%2F%2Fidp.test"
    )
}

async fn stored_host(state: &AppState) -> String {
    sui_id_store::repos::smtp_config::get(&state.db)
        .await
        .expect("get smtp_config")
        .expect("smtp_config row exists")
        .host
}

#[tokio::test]
async fn the_first_configuration_always_stages() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    // No `enable_smtp` seed: there is no stored row at all.
    let resp = post_form(
        &state,
        "/admin/settings/email",
        &session,
        &csrf,
        &base_form(&csrf),
    )
    .await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "first configuration must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
    assert!(
        sui_id_store::repos::smtp_config::get(&state.db)
            .await
            .expect("get smtp_config")
            .is_none(),
        "staging alone must not write smtp_config"
    );
}

#[tokio::test]
async fn an_unchanged_submission_saves_directly() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_form(
        &state,
        "/admin/settings/email",
        &session,
        &csrf,
        &base_form(&csrf),
    )
    .await;
    assert_eq!(
        location(&resp),
        "/admin/settings/email",
        "an unchanged submission must save directly, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn switching_mail_on_again_with_nothing_else_changed_saves_directly() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    // Turn it off directly at the repo layer (not through the route under
    // test), then submit "on" with everything else unchanged.
    let mut row = sui_id_store::repos::smtp_config::get(&state.db)
        .await
        .expect("get smtp_config")
        .expect("row exists");
    row.enabled = false;
    sui_id_store::repos::smtp_config::upsert(&state.db, &row)
        .await
        .expect("turn off");
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_form(
        &state,
        "/admin/settings/email",
        &session,
        &csrf,
        &base_form(&csrf),
    )
    .await;
    assert_eq!(
        location(&resp),
        "/admin/settings/email",
        "switching mail back on with nothing else changed must save directly, got status {} \
         location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn switching_mail_off_stages_even_with_nothing_else_changed() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&host={BASE_HOST}&port={BASE_PORT}&tls_mode={BASE_TLS}&username={BASE_USERNAME}\
         &password=&from_address=noreply%40example.test&from_name=&base_url=https%3A%2F%2Fidp.test"
    ); // no `enabled` param at all -- the unchecked-checkbox shape
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "switching mail off must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
    assert!(
        sui_id_store::repos::smtp_config::get(&state.db)
            .await
            .expect("get smtp_config")
            .expect("row still exists")
            .enabled,
        "staging alone must not write smtp_config"
    );
}

#[tokio::test]
async fn a_host_only_change_stages_and_leaves_smtp_config_untouched_until_confirmed() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace(BASE_HOST, "smtp.new-host.test");
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "a host-only change must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
    assert_eq!(
        stored_host(&state).await,
        BASE_HOST,
        "staging alone must not write smtp_config"
    );
}

#[tokio::test]
async fn a_port_only_change_stages() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace("port=587", "port=465");
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "a port-only change must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn a_tls_mode_only_change_stages() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace("tls_mode=starttls", "tls_mode=implicit");
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "a TLS-mode-only change must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn a_username_only_change_stages() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace("username=user", "username=someone-else");
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert!(
        location(&resp).starts_with("/admin/settings/email/confirm"),
        "a user-name-only change must stage, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn a_sender_name_only_change_saves_directly() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace("from_name=&", "from_name=Our+Team&");
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    assert_eq!(
        location(&resp),
        "/admin/settings/email",
        "a sender-name-only change must save directly, got status {} location {:?}",
        resp.status(),
        location(&resp)
    );
}

#[tokio::test]
async fn confirming_a_staged_change_without_a_fresh_proof_changes_nothing() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace(BASE_HOST, "smtp.unconfirmed-host.test");
    let create_resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&create_resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );
    let pending_change_id = loc
        .split("pending_change_id=")
        .nth(1)
        .expect("pending_change_id in Location")
        .to_owned();

    // Make the session's step-up stale, directly at the repo layer.
    state
        .db
        .with_conn({
            let session = session.clone();
            move |c| {
                c.execute(
                    "UPDATE sessions SET last_step_up_at = ?1 WHERE id = ?2",
                    rusqlite::params![chrono::Utc::now() - chrono::Duration::hours(1), session],
                )?;
                Ok(())
            }
        })
        .await
        .expect("make step-up stale");

    let confirm_body = format!("_csrf={csrf}&pending_change_id={pending_change_id}");
    let resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert!(
        resp.status().is_redirection()
            && resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|l| l.starts_with("/me/security/step-up")),
        "a stale confirm must get the step-up redirect, got {} {:?}",
        resp.status(),
        location(&resp)
    );
    assert_eq!(
        stored_host(&state).await,
        BASE_HOST,
        "a stale confirm must change nothing"
    );
}

#[tokio::test]
async fn after_confirmation_the_host_is_new_and_the_stored_password_still_opens() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace(BASE_HOST, "smtp.confirmed-new-host.test");
    let create_resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&create_resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );
    let pending_change_id = loc
        .split("pending_change_id=")
        .nth(1)
        .expect("pending_change_id in Location")
        .to_owned();

    refresh_step_up(&state, &session).await;
    let confirm_body = format!("_csrf={csrf}&pending_change_id={pending_change_id}");
    let resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert!(
        resp.status().is_redirection() || resp.status().is_success(),
        "a fresh confirm must succeed, got {}",
        resp.status()
    );

    let row = sui_id_store::repos::smtp_config::get(&state.db)
        .await
        .expect("get smtp_config")
        .expect("row exists");
    assert_eq!(row.host, "smtp.confirmed-new-host.test");
    let opened = sui_id_store::repos::smtp_config::decrypt_password(&row, state.db.key())
        .await
        .expect("decrypt")
        .expect("a password is still stored");
    assert_eq!(opened, BASE_PASSWORD, "the stored password must still open");
}

#[tokio::test]
async fn the_confirm_page_names_the_new_server_and_never_the_password() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = base_form(&csrf).replace(BASE_HOST, "smtp.shown-on-confirm.test");
    let create_resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&create_resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );

    let resp = get(&state, &loc, &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&bytes);
    assert!(
        html.contains("smtp.shown-on-confirm.test"),
        "confirm page must name the new host"
    );
    assert!(
        !html.contains(BASE_PASSWORD),
        "confirm page must never contain the password"
    );
    assert!(
        html.contains("will send it to this server"),
        "confirm page must say the stored password will be reused, got: {html}"
    );
}

#[tokio::test]
async fn the_confirm_page_says_no_password_is_stored_when_none_is() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    // No `enable_smtp` seed and no password typed below: first
    // configuration, for a relay that needs no authentication.
    let csrf = fetch_csrf(&state, &session).await;
    let body = "_csrf=".to_owned()
        + &csrf
        + "&enabled=on&host=smtp.no-auth.test&port=587&tls_mode=starttls&username=\
           &password=&from_address=noreply%40example.test&from_name=&base_url=https%3A%2F%2Fidp.test";
    let create_resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&create_resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );

    let resp = get(&state, &loc, &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&bytes);
    assert!(
        html.contains("No password is stored"),
        "confirm page must say no password is stored, got: {html}"
    );
}
