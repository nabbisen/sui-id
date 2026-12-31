//! `0.102.0` pre-release repairs, fix round 1.
//!
//! Item 1: a stale proof on the SMTP settings confirm POST returns to
//! that same pending change, not a generic target with no id to act on;
//! each of the four ways a pending change's id can be unusable (expired,
//! already consumed, missing, or malformed) answers with the same
//! sentence and the settings form, never the confirm page or a generic
//! error.
//!
//! Item 2: the confirm page names the sender.
//!
//! Item 3: the password sentence reflects whether mail is on and a user
//! name is set, not only whether a password is stored (`models/tests.rs`
//! pins the pure chooser; `the_confirm_page_says_the_stored_password_
//! stays_without_sending_when_mail_is_off` below pins the real handler's
//! own wiring into it).
//!
//! Item 4: a `POST /setup/admin` with a wrong token shows the refusal,
//! not the form again.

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
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::from(body.to_owned()))
                .expect("req"),
        )
        .await
        .expect("POST")
}

async fn post_form_no_session(state: &AppState, uri: &str, body: &str) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT_LANGUAGE, "en")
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

fn is_step_up_redirect(resp: &axum::response::Response) -> bool {
    resp.status().is_redirection() && location(resp).starts_with("/me/security/step-up")
}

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

const BASE_HOST: &str = "smtp.test";
const BASE_PORT: &str = "587";
const BASE_TLS: &str = "starttls";
const BASE_USERNAME: &str = "user";

fn base_form(csrf: &str) -> String {
    format!(
        "_csrf={csrf}&enabled=on&host={BASE_HOST}&port={BASE_PORT}&tls_mode={BASE_TLS}\
         &username={BASE_USERNAME}&password=&from_address=noreply%40example.test\
         &from_name=&base_url=https%3A%2F%2Fidp.test"
    )
}

async fn stage_a_change(state: &AppState, session: &str, csrf: &str, host: &str) -> String {
    let body = base_form(csrf).replace(BASE_HOST, host);
    let resp = post_form(state, "/admin/settings/email", session, csrf, &body).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );
    loc.split("pending_change_id=")
        .nth(1)
        .expect("pending_change_id in Location")
        .to_owned()
}

async fn backdate_pending_change_expiry(
    state: &AppState,
    pending_change_id: &str,
    at: chrono::DateTime<chrono::Utc>,
) {
    let id = pending_change_id.to_owned();
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE pending_settings_change SET expires_at = ?1 WHERE id = ?2",
                rusqlite::params![at, id],
            )?;
            Ok(())
        })
        .await
        .expect("backdate pending change expiry");
}

// ---------- item 1: the stale-proof round trip returns to the same change ----------

#[tokio::test]
async fn a_stale_proof_on_confirm_returns_to_the_same_pending_change_and_then_succeeds() {
    let state = test_app();
    enable_smtp(&state).await;
    let (session, secret_b32) = complete_setup_and_login_with_secret(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let pending_change_id =
        stage_a_change(&state, &session, &csrf, "smtp.new-host.example.test").await;

    make_step_up_stale(&state, &session).await;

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
        is_step_up_redirect(&resp),
        "a stale confirm must get the step-up redirect, got {} {:?}",
        resp.status(),
        location(&resp)
    );
    let step_up_loc = location(&resp);
    let return_to_encoded = step_up_loc
        .split("return_to=")
        .nth(1)
        .expect("return_to in the step-up redirect")
        .to_owned();
    let decoded: String = url::form_urlencoded::parse(format!("x={return_to_encoded}").as_bytes())
        .find(|(k, _)| k == "x")
        .map(|(_, v)| v.into_owned())
        .expect("decode return_to");
    assert_eq!(
        decoded,
        format!("/admin/settings/email/confirm?pending_change_id={pending_change_id}"),
        "fault 15/16: the return trip must carry this same pending change's id, not a bare path"
    );

    // Drive the real step-up GET+POST (not a shortcut): this exercises
    // the router's own `sanitise_return_to`/`StepUpTarget::parse` on the
    // way back, not just the redirect that sent the browser there.
    let step_up_get = get(&state, &step_up_loc, &session).await;
    assert_eq!(step_up_get.status(), StatusCode::OK);
    let step_up_csrf = extract_set_cookie(step_up_get.headers(), "sui_id_csrf")
        .expect("csrf cookie on step-up GET");
    let secret = decode_b32(&secret_b32);
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin exists");
    let totp_row = sui_id_store::repos::user_totp::get(&state.db, user.id)
        .await
        .expect("totp lookup")
        .expect("confirmed TOTP factor");
    let step = choose_totp_step(&state, totp_row.last_used_step).await;
    let code = sui_id_core::totp::code_for_step(&secret, step).await;
    let step_up_body = format!("_csrf={step_up_csrf}&code={code}&return_to={return_to_encoded}");
    let step_up_post = post_form(
        &state,
        "/me/security/step-up",
        &session,
        &step_up_csrf,
        &step_up_body,
    )
    .await;
    assert!(
        step_up_post.status().is_redirection(),
        "a correct TOTP code must redirect, got {}",
        step_up_post.status()
    );
    assert_eq!(
        location(&step_up_post),
        decoded,
        "after a real proof, the router must send the browser back to this same pending change"
    );

    // Follow the return trip back -- the same confirm page, not a
    // generic one.
    let confirm_page = get(&state, &decoded, &session).await;
    assert_eq!(confirm_page.status(), StatusCode::OK);
    let body = String::from_utf8(read_body(confirm_page.into_body()).await).expect("utf8");
    assert!(
        body.contains("smtp.new-host.example.test"),
        "the return trip must land back on this change's own confirm page: {body:?}"
    );

    // And the confirm POST now succeeds.
    let resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a fresh confirm must now succeed"
    );
    assert_eq!(
        sui_id_store::repos::smtp_config::get(&state.db)
            .await
            .expect("get smtp_config")
            .expect("row exists")
            .host,
        "smtp.new-host.example.test"
    );
}

// ---------- item 1: the four unusable-id cases ----------

async fn assert_unusable(resp: axum::response::Response) {
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "fix round 2, item 2: an unusable id must answer 400, like every other refused change"
    );
    let body = String::from_utf8(read_body(resp.into_body()).await).expect("utf8");
    assert!(
        body.contains(
            "This confirmation has expired or was already used. The form below shows \
             the settings now in effect. If your change is not there, enter it again."
        ),
        "must show the one sentence, got: {body:?}"
    );
    assert!(
        body.contains("SMTP connection") || body.contains("SMTP host"),
        "must show the mail settings form, not the confirm page: {body:?}"
    );
}

#[tokio::test]
async fn an_expired_pending_change_id_gives_the_sentence_and_the_settings_form_on_get_and_post() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let pending_change_id = stage_a_change(&state, &session, &csrf, "smtp.expired.test").await;
    backdate_pending_change_expiry(
        &state,
        &pending_change_id,
        chrono::Utc::now() - chrono::Duration::seconds(10),
    )
    .await;

    let get_resp = get(
        &state,
        &format!("/admin/settings/email/confirm?pending_change_id={pending_change_id}"),
        &session,
    )
    .await;
    assert_unusable(get_resp).await;

    let confirm_body = format!("_csrf={csrf}&pending_change_id={pending_change_id}");
    let post_resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_unusable(post_resp).await;
}

#[tokio::test]
async fn an_already_used_pending_change_id_gives_the_sentence_and_the_settings_form() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let pending_change_id = stage_a_change(&state, &session, &csrf, "smtp.used-once.test").await;
    let confirm_body = format!("_csrf={csrf}&pending_change_id={pending_change_id}");
    let first = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_eq!(
        first.status(),
        StatusCode::OK,
        "the first confirm must succeed"
    );

    let second = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(read_body(second.into_body()).await).expect("utf8");
    assert!(
        body.contains(
            "This confirmation has expired or was already used. The form below shows \
             the settings now in effect. If your change is not there, enter it again."
        ),
        "must show the one sentence, got: {body:?}"
    );
    assert!(
        !body.contains("not saved"),
        "fix round 2, item 1: the change WAS saved -- must not claim otherwise: {body:?}"
    );
    assert!(
        body.contains("smtp.used-once.test"),
        "the form below must show the new host, now in effect: {body:?}"
    );
}

#[tokio::test]
async fn a_missing_pending_change_id_gives_the_sentence_and_the_settings_form() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;

    let get_resp = get(&state, "/admin/settings/email/confirm", &session).await;
    assert_unusable(get_resp).await;

    let confirm_body = format!("_csrf={csrf}&pending_change_id=");
    let post_resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_unusable(post_resp).await;
}

#[tokio::test]
async fn a_malformed_pending_change_id_gives_the_sentence_and_the_settings_form() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;

    let get_resp = get(
        &state,
        "/admin/settings/email/confirm?pending_change_id=not-a-uuid",
        &session,
    )
    .await;
    assert_unusable(get_resp).await;

    let confirm_body = format!("_csrf={csrf}&pending_change_id=not-a-uuid");
    let post_resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_unusable(post_resp).await;
}

// ---------- item 2: the page names the sender ----------

#[tokio::test]
async fn the_confirm_page_names_the_sender() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&enabled=on&host=smtp.names-the-sender.test&port={BASE_PORT}&tls_mode={BASE_TLS}\
         &username={BASE_USERNAME}&password=&from_address=notify%40example.test\
         &from_name=Notifications&base_url=https%3A%2F%2Fidp.test"
    );
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "a host change must stage: {loc:?}"
    );
    let pending_change_id = loc.split("pending_change_id=").nth(1).expect("id");
    let confirm = get(
        &state,
        &format!("/admin/settings/email/confirm?pending_change_id={pending_change_id}"),
        &session,
    )
    .await;
    let html = String::from_utf8(read_body(confirm.into_body()).await).expect("utf8");
    assert!(
        html.contains("Notifications") && html.contains("notify@example.test"),
        "the sender's name and address must both appear: {html:?}"
    );
}

// ---------- item 3: the real handler picks the right password sentence ----------

#[tokio::test]
async fn the_confirm_page_says_the_stored_password_stays_without_sending_when_mail_is_off() {
    let state = test_app();
    enable_smtp(&state).await; // seeds a stored password
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    // Switch mail off, no password typed, username still set: stages
    // (switching off always stages), and the password is kept but mail
    // being off means it will never actually be sent anywhere.
    let body = format!(
        "_csrf={csrf}&host={BASE_HOST}&port={BASE_PORT}&tls_mode={BASE_TLS}\
         &username={BASE_USERNAME}&password=&from_address=noreply%40example.test\
         &from_name=&base_url=https%3A%2F%2Fidp.test"
    );
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "must stage: {loc:?}"
    );
    let pending_change_id = loc.split("pending_change_id=").nth(1).expect("id");
    let confirm = get(
        &state,
        &format!("/admin/settings/email/confirm?pending_change_id={pending_change_id}"),
        &session,
    )
    .await;
    let html = String::from_utf8(read_body(confirm.into_body()).await).expect("utf8");
    assert!(
        html.contains("The stored password stays.") && !html.contains("sui-id will send it"),
        "mail off must not claim the password will be sent: {html:?}"
    );
}

// ---------- item 4: a wrong setup token on POST shows the refusal, not the form ----------

#[tokio::test]
async fn a_wrong_setup_token_on_post_shows_no_form() {
    let state = test_app();
    let body = "setup_token=wrong-token&username=admin&password=correct-horse-battery-staple&\
                confirm_password=correct-horse-battery-staple";
    let resp = post_form_no_session(&state, "/setup/admin", body).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let html = String::from_utf8(read_body(resp.into_body()).await).expect("utf8");
    assert!(
        !html.contains("<form"),
        "a wrong setup token can never succeed, so no form must be offered: {html:?}"
    );
    assert!(
        !html.contains(r#"<a href="/setup" class="button">"#),
        "fix round 1, item 4: no button leading back to the same refusal: {html:?}"
    );
}

// ---------- fix round 2 ----------

#[tokio::test]
async fn the_unusable_page_names_the_signed_in_admin() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let resp = get(&state, "/admin/settings/email/confirm", &session).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(read_body(resp.into_body()).await).expect("utf8");
    assert!(
        body.contains(USERNAME),
        "fix round 2, item 3: the account menu must still name the signed-in admin: {body:?}"
    );
}

#[tokio::test]
async fn the_saved_page_names_the_signed_in_admin() {
    let state = test_app();
    enable_smtp(&state).await;
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let pending_change_id =
        stage_a_change(&state, &session, &csrf, "smtp.names-admin-after-save.test").await;
    let confirm_body = format!("_csrf={csrf}&pending_change_id={pending_change_id}");
    let resp = post_form(
        &state,
        "/admin/settings/email/confirm",
        &session,
        &csrf,
        &confirm_body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "the confirm must succeed");
    let body = String::from_utf8(read_body(resp.into_body()).await).expect("utf8");
    assert!(
        body.contains(USERNAME),
        "fix round 2, item 3: the account menu must still name the signed-in admin \
         after a successful save: {body:?}"
    );
}

#[tokio::test]
async fn clearing_the_user_name_keeps_the_password_unsent_even_with_mail_on() {
    let state = test_app();
    enable_smtp(&state).await; // seeds a stored password, mail on, a user name
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let body = format!(
        "_csrf={csrf}&enabled=on&host={BASE_HOST}&port={BASE_PORT}&tls_mode={BASE_TLS}\
         &username=&password=&from_address=noreply%40example.test\
         &from_name=&base_url=https%3A%2F%2Fidp.test"
    );
    let resp = post_form(&state, "/admin/settings/email", &session, &csrf, &body).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with("/admin/settings/email/confirm"),
        "clearing the user name must stage: {loc:?}"
    );
    let pending_change_id = loc.split("pending_change_id=").nth(1).expect("id");
    let confirm = get(
        &state,
        &format!("/admin/settings/email/confirm?pending_change_id={pending_change_id}"),
        &session,
    )
    .await;
    let html = String::from_utf8(read_body(confirm.into_body()).await).expect("utf8");
    assert!(
        html.contains("The stored password stays.") && !html.contains("will send it"),
        "fault 24: an empty user name must not be treated as present, even with mail on: {html:?}"
    );
}
