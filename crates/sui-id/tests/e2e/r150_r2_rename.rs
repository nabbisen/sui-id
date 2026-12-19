//! RFC 150 R2 — rename, reserve, release (U40, U41). Store-level
//! happy-path, LDAP-refusal, take-back, and rollback coverage lives in
//! `sui-id-store`'s own `commands::tests::runner::user_admin` (`u40_*`,
//! `u41_*`); these tests cover what only the HTTP layer (and the
//! federation resolver, which spans both crates) can prove.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::str::FromStr;
use sui_id::build_router;
use tower::ServiceExt;

use super::common::*;
use super::r115_stage2::production_sources;

fn location(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn audit_row_count(state: &sui_id::AppState) -> i64 {
    state
        .db
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?))
        .await
        .expect("count")
}

async fn make_target(
    state: &sui_id::AppState,
    admin_id: sui_id_shared::ids::UserId,
    username: &str,
    password: &str,
) -> sui_id_shared::ids::UserId {
    create_user_with_password(
        &state.db,
        &sui_id_core::time::system_clock(),
        &admin_actor_for(admin_id),
        sui_id_core::admin::CreateUserSpec {
            username,
            display_name: None,
            email: None,
            is_admin: false,
        },
        password,
    )
    .await
    .expect("create target")
    .id
}

async fn set_source_ldap(state: &sui_id::AppState, id: sui_id_shared::ids::UserId) {
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET source = 'ldap' WHERE id = ?1",
                [id.to_string()],
            )?)
        })
        .await
        .expect("set source=ldap");
}

async fn login(
    state: &sui_id::AppState,
    username: &str,
    password: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={}&password={}&next=/me/security",
                    utf8_encode(username),
                    utf8_encode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("login resp")
}

async fn post_rename(
    state: &sui_id::AppState,
    session: &str,
    csrf: &str,
    target: sui_id_shared::ids::UserId,
    new_username: &str,
) -> axum::response::Response {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{target}/rename"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "_csrf={csrf}&new_username={}",
                    utf8_encode(new_username)
                )))
                .expect("req"),
        )
        .await
        .expect("resp")
}

/// RFC 150 R2 test table item 1: a rename updates the sign-in name
/// (new works, old does not), leaves the target's existing session
/// alone, and records exactly one audit row.
/// Mutation: do not retire the old name -- covered at the store level
/// in `u40_rename_updates_username_and_retires_the_old_one_recording_old_and_new`;
/// this test's own mutation target is the HTTP/session half: skip the
/// rename handler's command call, or invalidate the target's session
/// on rename, and this test fails.
#[tokio::test]
async fn rename_updates_sign_in_and_keeps_the_existing_session() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target_password = "rename-target-password-1";
    let target = make_target(&state, admin_id, "r150-r2-bob", target_password).await;

    let target_login = login(&state, "r150-r2-bob", target_password).await;
    assert!(
        target_login.status().is_redirection(),
        "expected the target's own login to succeed, got {}",
        target_login.status()
    );
    let target_session =
        extract_set_cookie(target_login.headers(), "sui_id_session").expect("target session");

    let before = audit_row_count(&state).await;
    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = post_rename(&state, &admin_session, &csrf, target, "r150-r2-bobby").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "expected a redirect");
    assert_eq!(
        audit_row_count(&state).await,
        before + 1,
        "exactly one audit row"
    );

    // The old name no longer signs in.
    let old_login = login(&state, "r150-r2-bob", target_password).await;
    assert!(
        !old_login.status().is_redirection(),
        "the old name must no longer sign in"
    );

    // The new name does.
    let new_login = login(&state, "r150-r2-bobby", target_password).await;
    assert!(
        new_login.status().is_redirection(),
        "expected the new name to sign in, got {}",
        new_login.status()
    );

    // The session the target already held, from before the rename,
    // still works -- sessions are bound to the id, not the name.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(header::COOKIE, format!("sui_id_session={target_session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the pre-rename session must survive the rename"
    );
}

/// RFC 150 R2 review, D1: an empty (or all-whitespace) name is
/// refused, and nothing is written -- not accepted as the free name
/// `""`.
/// Mutation: drop the handler's (or the command's) empty-name check.
#[tokio::test]
async fn rename_to_an_empty_name_is_refused_and_writes_nothing() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id, "r150-r2-empty", "empty-target-password-1").await;

    let before = audit_row_count(&state).await;
    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = post_rename(&state, &admin_session, &csrf, target, "   ").await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the form to re-render, got {}",
        resp.status()
    );
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
    let user = sui_id_store::repos::users::get(&state.db, target)
        .await
        .expect("target still exists");
    assert_eq!(
        user.username, "r150-r2-empty",
        "the name must not have changed to empty"
    );
}

/// RFC 150 R2 review, D4: renaming to a name already held by another
/// live user re-renders the form with a translated "in use" message,
/// rather than a generic error page -- distinct from the "reserved"
/// case (D1's sibling fix, same shape as `UsernameReserved` already
/// had).
/// Mutation: route `StoreError::Conflict` to the generic error page.
#[tokio::test]
async fn rename_to_a_name_held_by_another_user_rerenders_the_form() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let _other = make_target(&state, admin_id, "r150-r2-taken", "other-password-1").await;
    let target = make_target(&state, admin_id, "r150-r2-wants-taken", "target-password-1").await;

    let before = audit_row_count(&state).await;
    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/users/{target}/rename"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT_LANGUAGE, "en")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={admin_session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "_csrf={csrf}&new_username={}",
                    utf8_encode("r150-r2-taken")
                )))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the form to re-render, got {}",
        resp.status()
    );
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("already in use"),
        "expected the translated in-use message, got: {html}"
    );
    assert!(
        !html.contains("is reserved"),
        "a name held by a live user is not reserved: {html}"
    );
}

/// RFC 150 R2 review, D5: renaming to the user's own current name is
/// treated as unchanged, same as R1's display-name/language fields --
/// nothing is written, and the admin lands back on the user's page.
/// Mutation: drop the unchanged-name check, letting it reach the
/// command (which would then refuse with `Conflict`, since the
/// target already holds that name).
#[tokio::test]
async fn rename_to_the_same_name_writes_nothing_and_redirects() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(
        &state,
        admin_id,
        "r150-r2-unchanged",
        "unchanged-password-1",
    )
    .await;

    let before = audit_row_count(&state).await;
    let csrf = fetch_csrf(&state, &admin_session).await;
    let resp = post_rename(&state, &admin_session, &csrf, target, "r150-r2-unchanged").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "expected a redirect");
    assert_eq!(location(&resp), format!("/admin/users/{target}"));
    assert_eq!(audit_row_count(&state).await, before, "nothing changed");
}

/// RFC 150 R2 review, D6: creating a user with a name already in use,
/// or one retired by a rename, re-renders the create form with a
/// translated message, never the English literal a lower layer used
/// to build directly.
/// Mutation: route `CoreError::UsernameInUse`/`UsernameReserved`
/// through the generic error page instead of
/// `username_conflict_refusal`'s translated text.
#[tokio::test]
async fn create_with_an_in_use_or_reserved_name_shows_a_translated_message() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_session_id =
        sui_id_shared::ids::SessionId::from_str(&admin_session).expect("parse session id");
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let _taken = make_target(&state, admin_id, "r150-r2-d6-taken", "taken-password-1").await;
    let retiree = make_target(&state, admin_id, "r150-r2-d6-alias", "alias-password-1").await;
    sui_id_store::commands::change_username(
        &state.db,
        admin_id,
        admin_session_id,
        retiree,
        "r150-r2-d6-alias-moved".into(),
        chrono::Utc::now(),
    )
    .await
    .expect("rename away, retiring r150-r2-d6-alias");

    let csrf = fetch_csrf(&state, &admin_session).await;
    let create = async |username: &str| {
        build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/users")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .header(
                        header::COOKIE,
                        format!("sui_id_session={admin_session}; sui_id_csrf={csrf}"),
                    )
                    .body(Body::from(format!(
                        "_csrf={csrf}&username={}",
                        utf8_encode(username)
                    )))
                    .expect("req"),
            )
            .await
            .expect("resp")
    };

    let in_use = create("r150-r2-d6-taken").await;
    assert_eq!(in_use.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(in_use.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("already in use"),
        "expected the translated in-use message, got: {html}"
    );

    let reserved = create("r150-r2-d6-alias").await;
    assert_eq!(reserved.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(reserved.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("is reserved"),
        "expected the translated reserved message, got: {html}"
    );
}

/// RFC 150 R2 test table item 3: federation and directory first
/// sign-in skip a retired name, exactly as the console-create path
/// already does.
/// Mutation: resolve with `find_by_username` alone (or equivalently,
/// stop checking `UsernameState::Retired` in the merged resolver) --
/// `resolve_shadow_username` would then return the retired name itself
/// rather than skipping to the next candidate.
#[tokio::test]
async fn federation_first_sign_in_resolver_skips_a_retired_name() {
    let state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    let admin_session_id =
        sui_id_shared::ids::SessionId::from_str(&admin_session).expect("parse session id");
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    // Retire "r150-federation-base" by renaming it away.
    let target = make_target(&state, admin_id, "r150-alias", "retiree-password-1").await;
    sui_id_store::commands::change_username(
        &state.db,
        admin_id,
        admin_session_id,
        target,
        "r150-federation-base".into(),
        chrono::Utc::now(),
    )
    .await
    .expect("rename to the base name");
    sui_id_store::commands::change_username(
        &state.db,
        admin_id,
        admin_session_id,
        target,
        "r150-federation-base-moved".into(),
        chrono::Utc::now(),
    )
    .await
    .expect("rename away, retiring the base name");

    let resolved =
        sui_id::federation_identity::resolve_shadow_username(&state.db, "r150-federation-base")
            .await;
    assert_eq!(
        resolved, "r150-federation-base2",
        "a retired name must be skipped in favour of the next free candidate"
    );
}

/// RFC 150 R2 test table item 9: rename and release both redirect to
/// step-up, writing nothing, when the admin has MFA enrolled but no
/// recent step-up.
/// Mutation: drop either gate call -- `require_fresh_step_up` in
/// `users_rename_get`/`users_rename`/`users_release_confirm_get`/
/// `users_release` -- and this test's redirect assertion fails.
#[tokio::test]
async fn rename_and_release_without_fresh_step_up_redirect_and_write_nothing() {
    let state = test_app();
    // Deliberately the no-factor setup helper, not the now-factor-bearing
    // default `complete_setup_and_login` (RFC 155 D2) -- this test's own
    // point (two lines below) is that the session *predates* the
    // enrolment, so its `last_step_up_at` is `None`; the factor-bearing
    // default would already leave a fresh `totp` proof on the session,
    // which could never go stale the way this test needs. A factor is
    // given directly a few lines down, once the admin's id is known, so
    // the console door itself does not also refuse every command below
    // -- that write never touches the session, so `last_step_up_at`
    // stays `None` either way.
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let session_id = sui_id_shared::ids::SessionId::from_str(&session).expect("parse session id");
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin");
    // RFC 155 D2/item 8: every command below (including the two just
    // ahead, building fixture data) is a class-A command with this
    // admin as the actor, so without a factor none would even commit
    // -- and once it has one, RFC 154 D1's "no factor, a fresh login
    // counts" fallback stops applying, so `change_username` below also
    // needs a real step-up proof, not just the login. Both the factor
    // and the step-up are given directly, then taken away again right
    // after: the step-up gate this test is actually about (below)
    // depends on the admin having had *neither* up to that point.
    give_second_factor_directly(&state, admin.id).await;
    refresh_step_up(&state, &session).await;
    let target = make_target(&state, admin.id, "r150-r2-stepup", "stepup-password-1").await;

    // Retire a name to exercise the release-confirm route too.
    let retiree = make_target(&state, admin.id, "r150-r2-retiree", "retiree-password-2").await;
    sui_id_store::commands::change_username(
        &state.db,
        admin.id,
        session_id,
        retiree,
        "r150-r2-retiree-2".into(),
        chrono::Utc::now(),
    )
    .await
    .expect("retire r150-r2-retiree");
    state
        .db
        .with_conn({
            let admin_id = admin.id;
            let session = session.clone();
            move |c| {
                c.execute(
                    "DELETE FROM user_totp WHERE user_id = ?1",
                    [admin_id.to_string()],
                )?;
                c.execute(
                    "UPDATE sessions SET last_step_up_at = NULL, last_step_up_method = NULL \
                     WHERE id = ?1",
                    [session],
                )?;
                Ok(())
            }
        })
        .await
        .expect("remove the temporary factor and step-up");

    // Enrol MFA on the admin, same as `step_up_totp.rs`'s own gate
    // test -- the session predates the enrolment, so its
    // `last_step_up_at` is still `None` and the gate fires.
    let secret = b"r150-r2-step-up-secret\x00\x00\x00";
    sui_id_store::repos::user_totp::upsert_pending(&state.db, admin.id, secret)
        .await
        .expect("pending");
    sui_id_store::repos::user_totp::confirm_with_recovery(&state.db, admin.id, b"[]")
        .await
        .expect("confirm");

    let before = audit_row_count(&state).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}/rename"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert!(
        resp.status().is_redirection(),
        "expected a redirect to step-up for the rename GET, got {}",
        resp.status()
    );
    assert!(location(&resp).starts_with("/me/security/step-up"));

    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_rename(&state, &session, &csrf, target, "r150-r2-stepup-renamed").await;
    assert!(
        resp.status().is_redirection(),
        "expected a redirect to step-up for the rename POST, got {}",
        resp.status()
    );
    assert!(location(&resp).starts_with("/me/security/step-up"));

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/users/retired-names/r150-r2-retiree/release-confirm")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert!(
        resp.status().is_redirection(),
        "expected a redirect to step-up for release-confirm, got {}",
        resp.status()
    );

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/users/retired-names/r150-r2-retiree/release")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert!(
        resp.status().is_redirection(),
        "expected a redirect to step-up for release, got {}",
        resp.status()
    );

    assert_eq!(
        audit_row_count(&state).await,
        before,
        "nothing was written while every step was gated on step-up"
    );
}

/// RFC 150 R2 test table item 10: a directory user's detail page
/// offers no "Rename…" link, and a forged POST against that target
/// is refused (U40's own LDAP check, exercised through the HTTP
/// layer).
/// Mutation: let `render_user_detail` offer the link regardless of
/// source, or let `users_rename` accept the forged POST.
#[tokio::test]
async fn ldap_user_offers_no_rename_link_and_a_forged_post_is_refused() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let admin_id = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin")
        .id;
    let target = make_target(&state, admin_id, "r150-r2-ldap", "ldap-password-1").await;
    set_source_ldap(&state, target).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/users/{target}"))
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        !html.contains(&format!("/admin/users/{target}/rename")),
        "a directory user's detail page must not offer a rename link"
    );

    let before = audit_row_count(&state).await;
    let csrf = fetch_csrf(&state, &session).await;
    let resp = post_rename(&state, &session, &csrf, target, "r150-r2-ldap-hijacked").await;
    assert!(
        resp.status().is_client_error(),
        "expected a refusal, got {}",
        resp.status()
    );
    assert_eq!(audit_row_count(&state).await, before, "no command ran");
}

/// RFC 150 R2 test table item 11: only `set_username_within_tx` and
/// `release_deleted_users_name_within_tx` write `users.username`
/// (both in `sui-id-store/src/repos/users.rs`), and only
/// `retired_usernames::remove_within_tx` deletes from
/// `retired_usernames` (`sui-id-store/src/repos/retired_usernames.rs`,
/// called by both U40's take-back and U41). A third production path
/// doing either fails here rather than in review.
/// Mutation: add one -- raises a count above what this pins, or adds
/// a file this does not expect.
#[test]
fn no_production_write_to_username_or_retired_usernames_outside_the_two_repo_functions() {
    let mut update_username: std::collections::BTreeMap<String, usize> = Default::default();
    let mut delete_retired: std::collections::BTreeMap<String, usize> = Default::default();
    for (rel, text) in production_sources() {
        let u = text.matches("UPDATE users SET username").count();
        if u > 0 {
            update_username.insert(rel.clone(), u);
        }
        let d = text.matches("DELETE FROM retired_usernames").count();
        if d > 0 {
            delete_retired.insert(rel, d);
        }
    }
    let expected_update: std::collections::BTreeMap<String, usize> = [
        // `set_username_within_tx` (the rename) and
        // `release_deleted_users_name_within_tx` (U41 on a deleted
        // user's row).
        ("sui-id-store/src/repos/users.rs", 2),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(
        update_username, expected_update,
        "the set of production writers of `users.username` changed; a new writer needs \
         the architect's decision (RFC 150 §2), not an edit to this list"
    );
    let expected_delete: std::collections::BTreeMap<String, usize> =
        [("sui-id-store/src/repos/retired_usernames.rs", 1)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
    assert_eq!(
        delete_retired, expected_delete,
        "the set of production deleters of `retired_usernames` changed; a new one needs \
         the architect's decision (RFC 150 §2), not an edit to this list"
    );
}
