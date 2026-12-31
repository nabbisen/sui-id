//! Three-step setup wizard (v0.20.4).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;

use super::common::*;
use tower::ServiceExt;

// ---------- v0.20.4: setup wizard 3-step ----------

#[tokio::test]
async fn setup_welcome_renders_when_uninitialized() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("welcome");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("sui-id へようこそ"));
    assert!(body.contains(r#"href="/setup/admin""#));
    // No form on the welcome page.
    assert!(!body.contains(r#"action="/setup/admin""#));
    // Step indicator shows step 1 active.
    assert!(body.contains("ようこそ"));
    assert!(body.contains("管理者作成"));
    assert!(body.contains("完了"));
}

#[tokio::test]
async fn setup_welcome_redirects_when_initialized() {
    let state = test_app();
    let _ = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("welcome after init");
    assert!(resp.status().is_redirection());
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(location, "/admin/login");
}

#[tokio::test]
async fn setup_admin_form_renders_with_email_and_confirm() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/setup/admin?token={SETUP_TOKEN}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains(r#"action="/setup/admin""#));
    assert!(body.contains(r#"name="setup_token""#));
    assert!(body.contains(r#"name="username""#));
    assert!(body.contains(r#"name="email""#));
    assert!(body.contains(r#"name="display_name""#));
    assert!(body.contains(r#"name="password""#));
    assert!(body.contains(r#"name="confirm_password""#));
}

/// Pre-release repair 1: a missing or wrong token refuses the GET before
/// the form is ever rendered -- unlike the POST path, which keeps
/// re-showing the form on a bad token (that case already types
/// everything else correctly; only the hidden token field is wrong).
#[tokio::test]
async fn setup_admin_get_with_a_wrong_token_refuses_with_no_form() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup/admin?token=not-the-real-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin GET, wrong token");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains(sui_id_i18n::Locale::Ja.strings().setup_invalid_token));
    assert!(!body.contains("<form"));
}

/// Same refusal when the query carries no `token` at all.
#[tokio::test]
async fn setup_admin_get_with_no_token_refuses_with_no_form() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup/admin")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin GET, no token");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains(sui_id_i18n::Locale::Ja.strings().setup_invalid_token));
    assert!(!body.contains("<form"));
}

/// End to end, through the pages' own links rather than a hand-built
/// URI: the printed link (`/setup?token=...`) leads to the welcome page,
/// a language change keeps the token in every link on the page, the
/// "begin setup" link carries the token into the admin form, and
/// submitting it creates the administrator.
#[tokio::test]
async fn the_printed_link_leads_to_a_created_admin_even_after_a_language_change() {
    let state = test_app();

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/setup?token={SETUP_TOKEN}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("welcome");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    let lang_en_href = format!("/setup?lang=en&token={SETUP_TOKEN}");
    assert!(
        body.contains(&format!("/setup?lang=en&amp;token={SETUP_TOKEN}")),
        "expected the language link to carry the token: {body}"
    );

    // Follow the language-change link: it's a PRG redirect that sets the
    // language cookie and sends the token along in the `Location`.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&lang_en_href)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("welcome, after language change");
    assert!(resp.status().is_redirection(), "got {}", resp.status());
    let lang_cookie = extract_set_cookie(resp.headers(), "sui_id_lang").expect("lang cookie set");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert_eq!(location, format!("/setup?token={SETUP_TOKEN}"));

    // Follow the redirect, carrying the language cookie: the welcome
    // page now renders in English, with the token still in its links.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&location)
                .header(header::COOKIE, format!("sui_id_lang={lang_cookie}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("welcome, in english");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        body.contains("Welcome to sui-id"),
        "expected English: {body}"
    );
    let admin_href = format!("/setup/admin?token={SETUP_TOKEN}");
    assert!(
        body.contains(&format!(r#"href="{admin_href}""#)),
        "expected the begin-setup link to carry the token: {body}"
    );

    // Follow the begin-setup link: the form renders (the token is valid).
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&admin_href)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("admin GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(body.contains(r#"action="/setup/admin""#));

    // Submit the form; the administrator is created.
    let form = format!(
        "setup_token={SETUP_TOKEN}\
         &username={USERNAME}\
         &email=\
         &password={PASSWORD}\
         &confirm_password={PASSWORD}"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("admin POST");
    assert!(resp.status().is_redirection());
    let row = sui_id_store::repos::users::find_by_username(&state.db, USERNAME).await;
    assert!(row.is_ok(), "expected the administrator to be created");
}

#[tokio::test]
async fn setup_admin_post_creates_admin_with_email_and_redirects_to_done() {
    let state = test_app();
    let body = format!(
        "setup_token={SETUP_TOKEN}\
         &username={USERNAME}\
         &display_name=Alice\
         &email=alice%40example.test\
         &password={PASSWORD}\
         &confirm_password={PASSWORD}"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("admin POST");
    assert!(
        resp.status().is_redirection(),
        "expected redirect, got {}",
        resp.status()
    );
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // RFC 155's option C (`0.100.0`): the admin step now redirects
    // straight to /setup/done -- the language and HIBP steps are gone.
    assert_eq!(location, "/setup/done");
    // Session cookie was set so the operator lands in the console already signed in.
    assert!(extract_set_cookie(resp.headers(), "sui_id_session").is_some());

    // The email was persisted on the user row.
    let row = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user exists");
    assert_eq!(row.email.as_deref(), Some("alice@example.test"));
}

#[tokio::test]
async fn setup_admin_post_rejects_mismatched_confirm() {
    let state = test_app();
    let body = format!(
        "setup_token={SETUP_TOKEN}\
         &username={USERNAME}\
         &email=\
         &password={PASSWORD}\
         &confirm_password=different-password-here"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("admin POST");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("一致しません"));
    // No user was created.
    let result = sui_id_store::repos::users::find_by_username(&state.db, USERNAME).await;
    assert!(matches!(result, Err(sui_id_store::StoreError::NotFound)));
}

/// RFC 097 M5 stage 2 part 4 fix dispatch item 1: a non-mailbox-shaped
/// email refuses the form, re-shown with the localized reason, and
/// writes no user row -- the setup wizard's own site, beside
/// `admin_users_create_form_accepts_email`'s positive control.
#[tokio::test]
async fn setup_admin_post_rejects_a_non_mailbox_shaped_email() {
    let state = test_app();
    let body = format!(
        "setup_token={SETUP_TOKEN}\
         &username={USERNAME}\
         &email=not-an-email-address\
         &password={PASSWORD}\
         &confirm_password={PASSWORD}"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/setup/admin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("admin POST");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        body.contains(
            sui_id_i18n::Locale::Ja
                .strings()
                .invalid_email_address_flash
        ),
        "expected the invalid-email flash text, got: {}",
        &body[..body.len().min(500)]
    );
    // No user was created.
    let result = sui_id_store::repos::users::find_by_username(&state.db, USERNAME).await;
    assert!(matches!(result, Err(sui_id_store::StoreError::NotFound)));
}

#[tokio::test]
async fn setup_done_renders_after_initialization() {
    let state = test_app();
    let _ = complete_setup_and_login(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup/done")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("done");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("セットアップ完了"));
    // RFC 155 D2/D3: the done page's button goes to `/me/security/overview`,
    // the same page and the same line D2 sends every factor-less console
    // request to, not the admin console -- the console refuses a console
    // account with no factor, and the wizard's administrator never has
    // one yet.
    assert!(body.contains(r#"href="/me/security/overview""#));
}

/// Removes `<style>...</style>` and `<script>...</script>` blocks, so a
/// plain substring check against the remaining text isn't tripped up by
/// the page's own embedded CSS/JS (RFC 155's interim check, F9: a
/// `!body.contains("block")` check once false-failed on a CSS comment
/// reading "...the override block below...").
fn strip_style_and_script(html: &str) -> String {
    fn strip_blocks(input: &str, open: &str, close: &str) -> String {
        let mut out = String::new();
        let mut rest = input;
        while let Some(start) = rest.find(open) {
            out.push_str(&rest[..start]);
            match rest[start..].find(close) {
                Some(end) => rest = &rest[start + end + close.len()..],
                None => return out,
            }
        }
        out.push_str(rest);
        out
    }
    strip_blocks(
        &strip_blocks(html, "<style", "</style>"),
        "<script",
        "</script>",
    )
}

/// RFC 155's option C (`0.100.0`), RFC 155 §6 "the done page shows no
/// value": the done page names the two console settings the wizard no
/// longer asks for, but never their value -- `/setup/done` needs no
/// sign-in, and a value here would leak the HIBP mode to anyone. Set
/// HIBP mode to a value distinct from the default (`warn`) before
/// rendering, so a mutation that started showing it would be caught by
/// name.
///
/// Mutation run by hand (RFC 155's interim check, F9): in `render_setup_
/// done`, added `<li>{t.settings_auth_hibp_block_label}</li>` statically
/// to the next-steps list (no change to `done_get` needed -- the label
/// is static, not derived from the stored mode, which was enough to
/// show up in `body`). This test failed at the "the done page must not
/// show the HIBP mode's own label" assertion; reverted `render_setup_
/// done` afterward.
///
/// Second mutation run by hand (F11): in `done.rs`, passed
/// `t.nav_group_security` in place of `&nav_path(NavItem::General, t)`.
/// This test failed at the "expected the console-settings note
/// verbatim" assertion -- the full-note check, not the narrower
/// `nav_path`-only one below it; reverted `done.rs` afterward.
#[tokio::test]
async fn setup_done_names_the_console_settings_but_shows_no_value() {
    let state = test_app();
    let _ = complete_setup_and_login(&state).await;
    sui_id_store::repos::server_settings::update_hibp_mode(
        &state.db,
        sui_id_store::models::HibpMode::Block,
        state.clock.now(),
    )
    .await
    .expect("seed hibp mode");
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup/done")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("done");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    let text = strip_style_and_script(&body);
    let t = sui_id_i18n::Locale::Ja.strings();
    // The exact note the done page renders names both settings, by the
    // console's own existing headings, with no value interpolated in --
    // computed the same way `render_setup_done` does, so a mutation that
    // started interpolating the stored HIBP mode into this call would
    // produce a different string than what's actually on the page.
    let language_path = sui_id_web::layout::nav_path(sui_id_web::layout::NavItem::General, t);
    let hibp_path = sui_id_web::layout::nav_path(sui_id_web::layout::NavItem::SignInSettings, t);
    let expected_note = (t.setup_done_console_settings_note)(
        t.settings_basic_default_lang,
        &language_path,
        t.settings_auth_hibp_section,
        &hibp_path,
    );
    assert!(
        body.contains(&expected_note),
        "expected the console-settings note verbatim, got: {}",
        &body[..body.len().min(2000)]
    );
    // F11: the note names each setting's real menu path, asked from the
    // menu itself (`NavItem::group()`), not a hand-copied group -- a
    // path that would be wrong if the setting moved to another group.
    assert!(
        body.contains(&language_path),
        "expected the note to name the language setting's real menu path"
    );
    assert!(
        body.contains(&hibp_path),
        "expected the note to name the breach-check setting's real menu path"
    );
    // Never the seeded mode's own console label or description, outside
    // any `<style>`/`<script>` block.
    assert!(
        !text.contains(t.settings_auth_hibp_block_label),
        "the done page must not show the HIBP mode's own label"
    );
    assert!(
        !text.contains(t.settings_auth_hibp_block_desc),
        "the done page must not show the HIBP mode's own description"
    );
    assert!(
        !text.contains("block"),
        "the done page's text (style/script stripped) must not name the mode"
    );
}

#[tokio::test]
async fn setup_done_says_not_yet_when_uninitialized() {
    let state = test_app();
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/setup/done")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("done before init");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp.into_body()).await;
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("完了していません"));
    assert!(body.contains(r#"href="/setup""#));
}

#[tokio::test]
async fn admin_users_create_form_accepts_email() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // Get the users page to obtain a CSRF token.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/users/new")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("users GET");
    let csrf =
        extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie set on users GET");
    let body = read_body(resp.into_body()).await;
    let html = String::from_utf8_lossy(&body);
    // The create form must render an email field.
    assert!(html.contains(r#"name="email""#));

    // Submit the form with an email.
    let new_user_pw = "new-user-password-12345";
    let form = format!(
        "username=bob\
         &display_name=Bob\
         &email=bob%40example.test\
         &password={new_user_pw}\
         &_csrf={csrf}"
    );
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/users")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("users POST");
    assert!(resp.status().is_redirection() || resp.status() == StatusCode::OK);

    // Verify the user has the email persisted.
    let row = sui_id_store::repos::users::find_by_username(&state.db, "bob")
        .await
        .expect("bob exists");
    assert_eq!(row.email.as_deref(), Some("bob@example.test"));
}

// RFC 155's option C (`0.100.0`) removed the extended wizard (RFC 012's
// language and HIBP-mode steps) entirely, along with RFC 156 D1's
// first-run window that gated them. `post_setup_admin`,
// `setup_wizard_lang_step_renders`, `wizard_step`, `redirect_target`,
// `setup_wizard_lang_step_saves_selection`,
// `setup_wizard_lang_step_defaults_to_ja`, `setup_wizard_hibp_step_renders`,
// `setup_wizard_hibp_step_saves_block`, `setup_wizard_hibp_step_defaults_to_warn`,
// and `setup_wizard_full_extended_flow_completes` are deleted with them --
// `/setup/lang` and `/setup/hibp` no longer render a form or save
// anything to delete for; `crates/sui-id/tests/e2e/r120.rs`'s
// `setup_lang_and_hibp_always_redirect_and_write_nothing` and
// `setup_lang_and_hibp_redirect_before_initialization_too` cover what
// replaced this section: both paths are now unconditional redirects to
// the console pages that own these settings, with no extractor and no
// write.
