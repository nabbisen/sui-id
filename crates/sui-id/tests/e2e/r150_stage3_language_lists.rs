//! RFC 150 stage 3 (language-lists addition): the account page
//! (`/me/security/language`) and a user's admin page
//! (`/admin/users/{id}/identity`) both build their language radio
//! choices from `Locale::ALL` plus, only if the person already holds
//! it, one more choice carrying the stored value exactly as stored --
//! never hand-naming a language, never normalizing a legacy tag.
//! Fault table, each driven through the real HTTP routes.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

use super::common::*;

async fn make_target(
    state: &sui_id::AppState,
    admin_id: sui_id_shared::ids::UserId,
) -> sui_id_shared::ids::UserId {
    create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username: "r150-s3-target",
            display_name: Some("Ann"),
            email: None,
            is_admin: false,
        },
        "target-very-strong-password",
    )
    .await
    .expect("create target")
    .id
}

async fn get_body(state: &sui_id::AppState, session: &str, uri: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn post_identity(
    state: &sui_id::AppState,
    session: &str,
    csrf: &str,
    target: sui_id_shared::ids::UserId,
    display_name: Option<&str>,
    language: &str,
) -> axum::response::Response {
    let mut fields = vec![format!("_csrf={csrf}")];
    if let Some(d) = display_name {
        fields.push(format!("display_name={}", utf8_encode(d)));
    }
    fields.push(format!("language={}", utf8_encode(language)));
    let body = fields.join("&");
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
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("resp")
}

async fn post_account_language(
    state: &sui_id::AppState,
    session: &str,
    csrf: &str,
    locale: &str,
) -> axum::response::Response {
    let body = format!("_csrf={csrf}&locale={}", utf8_encode(locale));
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/language")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("resp")
}

/// Every `value="..."` of an `<input ...>` tag whose attributes
/// contain `name="{name}"`, in source order. Tailored to the one
/// shape `language_choices` (`pages/common.rs`) renders -- not a
/// general HTML parser.
fn radio_values(html: &str, name: &str) -> Vec<String> {
    let name_needle = format!(r#"name="{name}""#);
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(start) = html[pos..].find("<input").map(|i| i + pos) {
        let Some(end) = html[start..].find('>').map(|i| start + i) else {
            break;
        };
        let tag = &html[start..end];
        if tag.contains(&name_needle)
            && let Some(v) = attr_value(tag, "value")
        {
            out.push(v);
        }
        pos = end + 1;
    }
    out
}

/// The `value="..."` of the one `<input ...>` tag with `name="{name}"`
/// that also carries a `checked` attribute -- `None` if there is no
/// such tag, same convention `r108_c9_form_sweep.rs`'s own `has_attr`
/// uses (a boolean attribute is rendered only when true).
fn checked_radio_value(html: &str, name: &str) -> Option<String> {
    let name_needle = format!(r#"name="{name}""#);
    let mut pos = 0;
    while let Some(start) = html[pos..].find("<input").map(|i| i + pos) {
        let end = html[start..].find('>').map(|i| start + i)?;
        let tag = &html[start..end];
        if tag.contains(&name_needle) && tag.contains("checked") {
            return attr_value(tag, "value");
        }
        pos = end + 1;
    }
    None
}

fn attr_value(tag: &str, attr: &str) -> Option<String> {
    let needle = format!(r#"{attr}=""#);
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_owned())
}

/// Fault table item 1: with nobody holding it, Chinese is offered on
/// neither page. Mutation: add `Locale::ZhHans` back to
/// `language_choices`'s own list.
#[tokio::test]
async fn with_no_stored_choice_neither_page_offers_chinese() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;

    let account_html = get_body(&state, &session, "/me/security/language").await;
    assert_eq!(
        radio_values(&account_html, "locale"),
        vec!["", "ja", "en"],
        "the account page must offer only JA/EN"
    );

    let admin_html = get_body(&state, &session, &format!("/admin/users/{target}")).await;
    assert_eq!(
        radio_values(&admin_html, "language"),
        vec!["", "ja", "en"],
        "the user's admin page must offer only JA/EN"
    );
}

/// Fault table item 2: a person who already holds `zh-Hans` still
/// sees it offered, and checked, on both pages. Mutation: delete the
/// line in `language_choices` that adds the stored choice.
#[tokio::test]
async fn a_stored_zh_hans_choice_is_offered_and_checked_on_both_pages() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        admin_id,
        Some("zh-Hans"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset admin");
    let target = make_target(&state, admin_id).await;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        target,
        Some("zh-Hans"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset target");

    let account_html = get_body(&state, &session, "/me/security/language").await;
    assert_eq!(
        radio_values(&account_html, "locale"),
        vec!["", "ja", "en", "zh-Hans"],
        "the account page must still offer the stored choice"
    );
    assert_eq!(
        checked_radio_value(&account_html, "locale").as_deref(),
        Some("zh-Hans"),
        "the account page must check it"
    );

    let admin_html = get_body(&state, &session, &format!("/admin/users/{target}")).await;
    assert_eq!(
        radio_values(&admin_html, "language"),
        vec!["", "ja", "en", "zh-Hans"],
        "the user's admin page must still offer the stored choice"
    );
    assert_eq!(
        checked_radio_value(&admin_html, "language").as_deref(),
        Some("zh-Hans"),
        "the user's admin page must check it"
    );
}

/// Fault table item 3: an administrator changing only the display
/// name, posting the `language` field exactly as the page rendered it
/// (read out of the page, never hand-written), must leave the stored
/// `zh-Hans` choice untouched and record no language-change event.
/// Mutation: delete the stored-choice line in `language_choices`
/// (same fault as item 2 -- a hand-written `language=zh-Hans` would
/// pass even with it, which is why this test reads the checked value
/// off the page instead).
#[tokio::test]
async fn admin_changing_only_the_display_name_preserves_the_rendered_checked_language() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        target,
        Some("zh-Hans"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset target");
    let csrf = fetch_csrf(&state, &session).await;

    let admin_html = get_body(&state, &session, &format!("/admin/users/{target}")).await;
    let rendered_language =
        checked_radio_value(&admin_html, "language").expect("a checked language radio");
    assert_eq!(rendered_language, "zh-Hans");

    let before = audit_row_count(&state).await;
    let resp = post_identity(
        &state,
        &session,
        &csrf,
        target,
        Some("Annie"),
        &rendered_language,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "expected a redirect");

    let row = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("get");
    assert_eq!(row.display_name, Some("Annie".into()));
    assert_eq!(
        row.preferred_lang.as_deref(),
        Some("zh-Hans"),
        "the stored language must survive, unnormalized"
    );
    assert_eq!(
        audit_row_count(&state).await,
        before + 1,
        "exactly one command (display name) ran -- no language-change record"
    );
}

/// Review correction: the test above only covered a stored
/// `zh-Hans` -- the legacy tag `zh` round-trips through
/// `language_choices` unnormalized too, so it needs its own proof on
/// the admin page, not just on the account page. Mutation: send
/// `tag()` (the parsed, canonical form) instead of the stored value
/// in `language_choices`.
#[tokio::test]
async fn admin_changing_only_the_display_name_preserves_a_stored_legacy_zh_tag() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        target,
        Some("zh"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset target");
    let csrf = fetch_csrf(&state, &session).await;

    let admin_html = get_body(&state, &session, &format!("/admin/users/{target}")).await;
    let rendered_language =
        checked_radio_value(&admin_html, "language").expect("a checked language radio");
    assert_eq!(rendered_language, "zh");

    let before = audit_row_count(&state).await;
    let resp = post_identity(
        &state,
        &session,
        &csrf,
        target,
        Some("Annie"),
        &rendered_language,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "expected a redirect");

    let row = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("get");
    assert_eq!(row.display_name, Some("Annie".into()));
    assert_eq!(
        row.preferred_lang.as_deref(),
        Some("zh"),
        "the stored legacy tag must survive, unnormalized"
    );
    assert_eq!(
        audit_row_count(&state).await,
        before + 1,
        "exactly one command (display name) ran -- no language-change record"
    );
}

/// Review correction: an auditor's read-only view of a user's page
/// must show the *parsed* locale's native name for a stored legacy
/// `zh` tag, not fall through to "no preference" -- the bug the
/// language-lists dispatch itself named as already fixed, but never
/// tested. Mutation: match on the literal `"zh-Hans"` string in place
/// of `Locale::parse`, so a stored `zh` (not `zh-Hans` exactly) no
/// longer matches.
#[tokio::test]
async fn auditor_sees_the_parsed_native_name_for_a_stored_legacy_zh_tag() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        target,
        Some("zh"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset target");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'auditor' WHERE id = ?1",
                [admin_id.to_string()],
            )?)
        })
        .await
        .expect("demote to auditor");

    let admin_html = get_body(&state, &session, &format!("/admin/users/{target}")).await;
    assert!(
        admin_html.contains("中文（简体）"),
        "an auditor must see the parsed native name for a stored zh tag"
    );
    assert!(
        !admin_html.contains("No preference set"),
        "a stored zh tag must not read as no preference"
    );
}

/// Fault table item 4: a stored legacy `zh` tag round-trips through
/// both pages unnormalized -- resubmitting the account page's own
/// rendered value must not rewrite it to `zh-Hans`. Mutation: send
/// `Locale::parse(stored).tag()` instead of the stored value itself
/// (what `language_post` did before this fix).
#[tokio::test]
async fn a_stored_legacy_zh_tag_round_trips_unnormalized() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        admin_id,
        Some("zh"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset admin");

    let account_html = get_body(&state, &session, "/me/security/language").await;
    let rendered = checked_radio_value(&account_html, "locale").expect("a checked radio");
    assert_eq!(
        rendered, "zh",
        "the rendered value must be the stored tag, not the normalized zh-Hans"
    );

    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_account_language(&state, &session, &csrf, &rendered).await;
    assert!(resp.status().is_redirection(), "expected a redirect");

    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("user");
    assert_eq!(
        user.preferred_lang.as_deref(),
        Some("zh"),
        "resubmitting the rendered value must not normalize it"
    );
}

/// Fault table item 5: a language that is neither offered nor already
/// stored is refused on both pages, with nothing written -- on the
/// user's admin page, not even the display name the same POST also
/// carries. Mutation: delete the check (and, for the display-name
/// half, move it below the display-name write).
#[tokio::test]
async fn an_unoffered_unstored_language_is_refused_with_nothing_written() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id).await;
    let csrf = fetch_csrf(&state, &session).await;

    let resp = post_account_language(&state, &session, &csrf, "zh-Hans").await;
    assert!(
        resp.status().is_client_error(),
        "expected a refusal, got {}",
        resp.status()
    );
    let admin = sui_id_store::repos::users::get(&state.db, admin_id)
        .await
        .expect("get admin");
    assert_eq!(admin.preferred_lang, None, "nothing was stored");

    let before = audit_row_count(&state).await;
    let resp = post_identity(&state, &session, &csrf, target, Some("Hijacked"), "zh-Hans").await;
    assert!(
        resp.status().is_client_error(),
        "expected a refusal, got {}",
        resp.status()
    );
    let row = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("get target");
    assert_eq!(
        row.display_name,
        Some("Ann".into()),
        "the display name in the same POST must also be left unchanged"
    );
    assert_eq!(row.preferred_lang, None, "nothing was stored");
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
}

/// Fault table item 6: once a person changes away from a superseded
/// stored choice, it stops being offered -- the extra choice is not
/// kept forever just because it was once shown. Mutation: keep the
/// extra choice always, rather than only while it is still the
/// stored value.
#[tokio::test]
async fn changing_away_from_a_superseded_choice_stops_offering_it() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    sui_id_store::repos::users::set_preferred_lang(
        &state.db,
        admin_id,
        Some("zh-Hans"),
        chrono::Utc::now(),
    )
    .await
    .expect("preset admin");
    let csrf = fetch_csrf(&state, &session).await;

    let resp = post_account_language(&state, &session, &csrf, "en").await;
    assert!(resp.status().is_redirection(), "expected a redirect");

    let account_html = get_body(&state, &session, "/me/security/language").await;
    assert_eq!(
        radio_values(&account_html, "locale"),
        vec!["", "ja", "en"],
        "zh-Hans must no longer be offered once superseded"
    );
}

async fn audit_row_count(state: &sui_id::AppState) -> i64 {
    state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?))
        .await
        .expect("count")
}
