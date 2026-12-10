//! `0.99.0` stage 1 §3.4: passkey registration's completion answers
//! every outcome -- added, the proof lapsed, or refused -- with a
//! same-origin path to the script, never an opaque redirect, and the
//! list page renders the notice that path's query carries.
//!
//! **Mutation** (§4), confirmed on this head: `passkey_register_complete`
//! returning a bare `Redirect::to("/me/security/passkeys")` at its final
//! line again. Of the four tests below, exactly one reaches that line --
//! `completion_answers_added_with_a_path_to_the_list_with_its_notice` --
//! and fails on its own `StatusCode::OK` assertion (303, not 200); the
//! lapsed and refused cases return through an earlier branch the
//! mutation does not touch, so they stay green.

use super::common::*;
use super::webauthn_softauth::SoftPasskey;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

async fn exec(state: &AppState, sql: String) {
    state
        .db
        .with_conn(move |c| Ok(c.execute_batch(&sql)?))
        .await
        .expect("exec");
}

/// Backdates the session's own step-up proof past the freshness
/// window, the same shape other B4 tests use to force a lapse.
async fn backdate_step_up(state: &AppState, session: &str) {
    let at = chrono::Utc::now()
        - chrono::Duration::seconds(sui_id_store::commands::STEP_UP_FRESHNESS_SECS + 60);
    exec(
        state,
        format!(
            "UPDATE sessions SET last_step_up_at = '{}' WHERE id = '{session}'",
            at.to_rfc3339()
        ),
    )
    .await;
}

fn json_path(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).expect("JSON body");
    v["path"].as_str().expect("path field").to_owned()
}

async fn passkeys_page_en(state: &AppState, session: &str, notice: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/me/security/passkeys?passkey_notice={notice}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .header(header::ACCEPT_LANGUAGE, "en")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("page");
    String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned()
}

/// A genuine registration ceremony, through the real routes, with a
/// fresh session -- the success path.
#[tokio::test]
async fn completion_answers_added_with_a_path_to_the_list_with_its_notice() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let rp_id = "idp.test";
    let origin = "https://idp.test";
    let passkey = SoftPasskey::generate(vec![9, 9, 9, 9]);
    let csrf = fetch_csrf(&state, &session).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "nickname=Test+Key&_csrf={csrf}&current_password={}",
                    urlencode(PASSWORD)
                )))
                .expect("req"),
        )
        .await
        .expect("register start");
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
    let credential = passkey.register(rp_id, origin, &challenge);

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
}

/// The door gate's own lapse -- the session has a stale step-up proof
/// before the completion is ever posted.
#[tokio::test]
async fn completion_answers_lapsed_with_a_path_through_step_up_back_to_the_list() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    backdate_step_up(&state, &session).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("credential=%7B%7D&_csrf={csrf}")))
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
    assert_eq!(
        path,
        "/me/security/step-up?return_to=%2Fme%2Fsecurity%2Fpasskeys%3Fpasskey_notice%3Dlapsed",
        "the step-up round trip must carry the lapsed notice back to the list"
    );
}

/// No pending ceremony at all (a malformed/replayed completion) with a
/// fresh session -- the door passes, but there is nothing to finish.
#[tokio::test]
async fn completion_answers_refused_with_a_path_to_the_list_with_its_notice() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let csrf = fetch_csrf(&state, &session).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/complete")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("credential=%7B%7D&_csrf={csrf}")))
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
    assert_eq!(path, "/me/security/passkeys?passkey_notice=refused");
}

/// Whether a `class="flash ..."` banner carrying `text` is in the
/// page -- distinct from the page's own pre-rendered, normally-hidden
/// `#passkey-register-error` box, which (fix round F3) carries the
/// "refused" sentence for a client-side ceremony failure regardless of
/// `?passkey_notice=`, since a ceremony the browser itself rejects is
/// the same shape as a server-side refusal, not a lapse.
fn has_flash(body: &str, kind_class: &str, text: &str) -> bool {
    let needle = format!("class=\"flash {kind_class}\"");
    body.find(&needle).is_some_and(|i| {
        let rest = &body[i..];
        let end = rest.find("</div>").unwrap_or(rest.len());
        rest[..end].contains(text)
    })
}

/// The list page's three notices, one per `?passkey_notice=` value.
/// Fix round F3: `lapsed` and `refused` no longer share one sentence --
/// "adding it again now will work" is true after a lapse (the person
/// just proved they can step up, to reach this page at all) but not
/// necessarily after a refusal (a failing authenticator fails again).
#[tokio::test]
async fn the_list_page_renders_each_of_the_three_notices() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    const LAPSED_ONLY: &str = "and adding it again now will work";
    const REFUSED_ONLY: &str = "Try again, or use a different authenticator";

    let added = passkeys_page_en(&state, &session, "added").await;
    assert!(has_flash(&added, "info", "Passkey added."), "{added}");

    let lapsed = passkeys_page_en(&state, &session, "lapsed").await;
    assert!(has_flash(&lapsed, "warn", LAPSED_ONLY), "{lapsed}");
    assert!(
        !has_flash(&lapsed, "warn", REFUSED_ONLY),
        "the lapsed outcome's flash must not show the refused sentence: {lapsed}"
    );

    let refused = passkeys_page_en(&state, &session, "refused").await;
    assert!(has_flash(&refused, "warn", REFUSED_ONLY), "{refused}");
    assert!(
        !has_flash(&refused, "warn", LAPSED_ONLY),
        "the refused outcome's flash must not show the lapsed sentence: {refused}"
    );

    // An unrecognised value: never a flash claiming an outcome that
    // didn't happen -- the page's own pre-rendered, hidden box still
    // carries the refused sentence for a client-side failure, so this
    // checks for the absence of the *flash*, not of the sentence.
    let unknown = passkeys_page_en(&state, &session, "bogus").await;
    assert!(!has_flash(&unknown, "info", "Passkey added."), "{unknown}");
    assert!(!has_flash(&unknown, "warn", LAPSED_ONLY), "{unknown}");
    assert!(!has_flash(&unknown, "warn", REFUSED_ONLY), "{unknown}");
}
