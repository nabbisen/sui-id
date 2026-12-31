//! HIBP password breach check at the setup wizard (v0.24.0).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};

use super::common::*;
use tower::ServiceExt;

// ---------- v0.24.0: HIBP password breach check ----------

/// Default mode is `Warn`; setup wizard accepts a clean password.
/// The InMemoryHibpClient with no plan returns NotBreached, so
/// the setup completes normally — same shape as pre-v0.24.0.
#[tokio::test]
async fn setup_wizard_accepts_clean_password_in_warn_mode() {
    let (state, _mailer, _hibp) = test_app_with_hibp();
    // mode = warn (default).
    let _session = complete_setup_and_login(&state).await;
    // Got here = success.
}

/// In `Warn` mode, a breached password is accepted (the setup
/// completes) but a tracing warning is emitted at the call site.
/// We can't easily assert on tracing output from the e2e test, so
/// we just confirm the happy path still completes when the HIBP
/// stub flags the password.
#[tokio::test]
async fn setup_wizard_accepts_breached_password_in_warn_mode() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    // Pre-program the HIBP stub: PASSWORD has been seen 9001 times.
    hibp.set_breached(PASSWORD, 9001);

    // Setup completes despite the breach hit.
    let _session = complete_setup_and_login(&state).await;
}

/// In `Block` mode, a breached password is refused with a 400.
/// The form re-renders with a flash message. The setup wizard
/// can be retried with a different (un-breached) password.
///
/// RFC 003 requirement 3 (0.100.0 fix round): the flash is the same
/// one catalog `password_breach_blocked` string the self-service
/// change and forgot-password/admin-link completion pages render,
/// in the requester's own language, picked via the ordinary
/// `sui_id_lang` cookie tier `RequestLocale` resolves through.
async fn setup_wizard_rejects_breached_password_in_block_mode_as(
    lang: sui_id_i18n::Locale,
    lang_cookie: &str,
) {
    let (state, _mailer, hibp) = test_app_with_hibp();
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Block).await;
    // Pre-program: the test password is breached.
    hibp.set_breached(PASSWORD, 12345);

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("sui_id_lang={lang_cookie}"))
                .body(Body::from(format!(
                    "setup_token={SETUP_TOKEN}&username={USERNAME}&password={pw}\
                     &confirm_password={pw}&display_name=&email=",
                    pw = PASSWORD,
                )))
                .expect("req"),
        )
        .await
        .expect("setup admin");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = read_body(resp.into_body()).await;
    let body = std::str::from_utf8(&bytes).expect("utf8");
    assert!(
        body.contains(lang.strings().password_breach_blocked),
        "expected the localized breach flash message, got: {}",
        &body[..body.len().min(500)]
    );
    // No admin row should have been created.
    let users_count: i64 = state
        .db
        .with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .await
        .expect("count");
    assert_eq!(users_count, 0);
}

#[tokio::test]
async fn setup_wizard_rejects_breached_password_in_block_mode_ja() {
    setup_wizard_rejects_breached_password_in_block_mode_as(sui_id_i18n::Locale::Ja, "ja").await;
}

#[tokio::test]
async fn setup_wizard_rejects_breached_password_in_block_mode_en() {
    setup_wizard_rejects_breached_password_in_block_mode_as(sui_id_i18n::Locale::En, "en").await;
}

/// `Block` mode with an unbreached password proceeds normally.
#[tokio::test]
async fn setup_wizard_accepts_clean_password_in_block_mode() {
    let (state, _mailer, _hibp) = test_app_with_hibp();
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Block).await;
    let _session = complete_setup_and_login(&state).await;
}

/// `Off` mode skips the check entirely, so a "breached" password
/// in the stub still goes through. Verifies the short-circuit
/// path (no client call at all).
#[tokio::test]
async fn setup_wizard_off_mode_skips_check() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Off).await;
    hibp.set_breached(PASSWORD, 999);
    let _session = complete_setup_and_login(&state).await;
}

/// Fail-open: when the HIBP API is unavailable (the stub returns
/// `Unavailable`), `Block` mode lets the password through anyway.
/// This is the documented policy in migration 0017 — a flaky
/// external API must not lock an admin out of password setting.
#[tokio::test]
async fn setup_wizard_fails_open_when_hibp_unavailable_in_block_mode() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Block).await;
    hibp.set_unavailable(PASSWORD);
    // Setup completes despite Block mode + the would-be-breached
    // password — fail-open.
    let _session = complete_setup_and_login(&state).await;
}

/// RFC 104 D9: `admin.setup.completed` carries the breach check's own
/// result, as `auth.password.changed_self` and
/// `auth.password.reset_completed` already do. Each case gets its own
/// instance: `complete_setup_and_login` runs the wizard once, and the
/// system refuses a second first-run.
async fn hibp_note_of(state: &AppState) -> Option<String> {
    let rows = sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit list");
    let row = rows
        .iter()
        .find(|r| r.action == "admin.setup.completed")
        .expect("a setup event");
    row.note
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("hibp=").map(str::to_owned))
}

#[tokio::test]
async fn setup_wizard_records_warned_in_warn_mode() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    // mode = warn (default).
    hibp.set_breached(PASSWORD, 9001);
    let _session = complete_setup_and_login(&state).await;
    assert_eq!(hibp_note_of(&state).await.as_deref(), Some("warned"));
}

#[tokio::test]
async fn setup_wizard_records_unavailable_when_hibp_could_not_be_reached() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    // mode = warn (default); Block is covered by the fail-open test above.
    hibp.set_unavailable(PASSWORD);
    let _session = complete_setup_and_login(&state).await;
    assert_eq!(hibp_note_of(&state).await.as_deref(), Some("unavailable"));
}

#[tokio::test]
async fn setup_wizard_records_no_hibp_attribute_for_a_clean_password() {
    let (state, _mailer, _hibp) = test_app_with_hibp();
    // mode = warn (default); the stub has no plan, so it reports clean.
    let _session = complete_setup_and_login(&state).await;
    assert_eq!(
        hibp_note_of(&state).await,
        None,
        "a clean password must record no hibp attribute at all"
    );
}

#[tokio::test]
async fn setup_wizard_records_no_hibp_attribute_in_off_mode() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    set_hibp_mode(&state, sui_id_store::models::HibpMode::Off).await;
    // "Breached" per the stub, but the mode is off: no check runs, so
    // there is nothing to record (D9's "absent means absent").
    hibp.set_breached(PASSWORD, 999);
    let _session = complete_setup_and_login(&state).await;
    assert_eq!(hibp_note_of(&state).await, None);
}

// ---------- RFC 104 closure item 3f ----------

/// Mirrors `hibp_note_of` for the self-service password change's own
/// event, rather than the setup wizard's.
async fn password_changed_self_note_of(state: &AppState) -> Option<String> {
    let rows = sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit list");
    let row = rows
        .iter()
        .find(|r| r.action == "auth.password.changed_self")
        .expect("a password-changed-self event");
    row.note
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("hibp=").map(str::to_owned))
}

/// Drives the real `/me/security/password` form end to end, as a logged
/// in user would -- not `sui_id_core::me_security::change_password_self`
/// called directly.
async fn change_own_password_to(state: &AppState, session: &str, new_pw: &str) -> StatusCode {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/password")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("page");
    let csrf = extract_csrf_cookie(resp.headers()).expect("csrf");
    let body = format!(
        "_csrf={}&current_password={}&new_password={}&confirm_password={}",
        csrf,
        urlencode(PASSWORD),
        urlencode(new_pw),
        urlencode(new_pw)
    );
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/password")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("change")
        .status()
}

/// RFC 104 closure item 3f: in Warn mode, changing one's own password to
/// a breached one leaves `hibp=warned` in `auth.password.changed_self`'s
/// row. Fault: in `me_security.rs`, replace `enforcement.audit_flags()`
/// with `(false, false)` -- turns this red (`None` instead of `warned`).
#[tokio::test]
async fn self_password_change_records_warned_in_warn_mode() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    let session = complete_setup_and_login(&state).await;
    let new_pw = "a-different-breached-password";
    hibp.set_breached(new_pw, 42);

    let status = change_own_password_to(&state, &session, new_pw).await;
    assert!(status.is_redirection(), "expected redirect; got {status}");
    assert_eq!(
        password_changed_self_note_of(&state).await.as_deref(),
        Some("warned")
    );
}

/// The other half: when the check cannot run at all, `hibp=unavailable`.
/// Same fault as above turns this red too (`None` instead of
/// `unavailable`).
#[tokio::test]
async fn self_password_change_records_unavailable_when_hibp_could_not_be_reached() {
    let (state, _mailer, hibp) = test_app_with_hibp();
    let session = complete_setup_and_login(&state).await;
    let new_pw = "a-different-unreachable-password";
    hibp.set_unavailable(new_pw);

    let status = change_own_password_to(&state, &session, new_pw).await;
    assert!(status.is_redirection(), "expected redirect; got {status}");
    assert_eq!(
        password_changed_self_note_of(&state).await.as_deref(),
        Some("unavailable")
    );
}
