//! A returning directory user can sign in (roadmap `ldap-returning-signin`).
//!
//! A local row with `source = ldap` authenticates against the user sources
//! by its stable id, never against a local credential; a wrong password is
//! counted on the shadow row; only `NotFound` means "unknown locally"; and
//! RFC 102 B7's re-bind uses the same stable id, so a suffixed shadow row
//! still re-binds.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::UserId;
use sui_id_store::user_source::{
    ExternalUserRecord, InMemoryUserSource, UserSource, UserSourceError,
};
use tower::ServiceExt;

const BOB_PW: &str = "bob-directory-password";
const BOB_ID: &str = "uuid-bob";

/// An in-memory directory that counts how often it is asked.
struct Counting {
    inner: InMemoryUserSource,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl UserSource for Counting {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.authenticate(username, password).await
    }
    async fn authenticate_stable_id(
        &self,
        stable_id: &str,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.authenticate_stable_id(stable_id, password).await
    }
    fn slug(&self) -> &str {
        "corp"
    }
}

/// A source that accepts any password and reports another identity.
struct OtherIdentity;

#[async_trait::async_trait]
impl UserSource for OtherIdentity {
    async fn authenticate(
        &self,
        _u: &str,
        _p: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Ok(None)
    }
    async fn authenticate_stable_id(
        &self,
        _s: &str,
        _p: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Ok(Some(ExternalUserRecord {
            stable_id: "uuid-someone-else".into(),
            display_username: "someone".into(),
            email: None,
            display_name: None,
            source_slug: "other".into(),
        }))
    }
    fn slug(&self) -> &str {
        "other"
    }
}

/// A directory that accepts any password, including empty -- the shape of
/// an LDAP server answering an *unauthenticated* bind (RFC 4513 §5.1.2)
/// with success. Used to prove the two independent empty-password
/// refusals hold regardless of what a (possibly misconfigured) directory
/// would do: this stand-in never itself rejects anything.
struct AcceptsAnyPassword;

#[async_trait::async_trait]
impl UserSource for AcceptsAnyPassword {
    async fn authenticate(
        &self,
        username: &str,
        _password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Ok(Some(ExternalUserRecord {
            stable_id: BOB_ID.into(),
            display_username: username.to_owned(),
            email: None,
            display_name: None,
            source_slug: "any".into(),
        }))
    }
    async fn authenticate_stable_id(
        &self,
        stable_id: &str,
        _password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Ok(Some(ExternalUserRecord {
            stable_id: stable_id.to_owned(),
            display_username: "bob".into(),
            email: None,
            display_name: None,
            source_slug: "any".into(),
        }))
    }
    fn slug(&self) -> &str {
        "any"
    }
}

/// A directory that cannot be reached.
struct Unreachable;

#[async_trait::async_trait]
impl UserSource for Unreachable {
    async fn authenticate(
        &self,
        _u: &str,
        _p: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Err(UserSourceError::Transport("connection refused".into()))
    }
    async fn authenticate_stable_id(
        &self,
        _s: &str,
        _p: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        Err(UserSourceError::Transport("connection refused".into()))
    }
    fn slug(&self) -> &str {
        "down"
    }
}

fn directory(entries: &[(&str, &str)]) -> InMemoryUserSource {
    let mut users = std::collections::HashMap::new();
    for (name, id) in entries {
        users.insert(
            (*name).to_owned(),
            (BOB_PW.to_owned(), (*id).to_owned(), None, None),
        );
    }
    InMemoryUserSource {
        slug: "corp".into(),
        users,
    }
}

/// An app whose only user source is a counting in-memory directory.
async fn app_with(entries: &[(&str, &str)]) -> (AppState, Arc<AtomicUsize>) {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    let calls = Arc::new(AtomicUsize::new(0));
    state.user_sources = vec![Arc::new(Counting {
        inner: directory(entries),
        calls: calls.clone(),
    })];
    (state, calls)
}

struct Login {
    status: StatusCode,
    location: Option<String>,
    session: Option<String>,
    pending: Option<String>,
    request_id: String,
}

async fn login(state: &AppState, username: &str, password: &str) -> Login {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={}&password={}&next=/me/security",
                    urlencode(username),
                    urlencode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    Login {
        status: resp.status(),
        location: resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        session: extract_set_cookie(resp.headers(), "sui_id_session").filter(|v| !v.is_empty()),
        pending: extract_set_cookie(resp.headers(), "sui_id_pending_mfa").filter(|v| !v.is_empty()),
        request_id: request_id_of(resp.headers()),
    }
}

async fn user(state: &AppState, username: &str) -> sui_id_store::models::UserRow {
    sui_id_store::repos::users::find_by_username(&state.db, username)
        .await
        .expect("user row")
}

async fn exec(state: &AppState, sql: String) {
    state
        .db
        .with_conn(move |c| Ok(c.execute_batch(&sql)?))
        .await
        .expect("exec");
}

async fn sessions_of(state: &AppState, user: UserId) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{user}'");
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("count")
}

async fn credentials_count_of(state: &AppState, user: UserId) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{user}'");
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("count")
}

#[tokio::test]
async fn ldap_first_and_second_sign_in_both_succeed() {
    let (state, calls) = app_with(&[("bob", BOB_ID)]).await;

    let first = login(&state, "bob", BOB_PW).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    assert!(first.session.is_some(), "first sign-in");
    let bob = user(&state, "bob").await;
    assert_eq!(bob.source, sui_id_store::models::UserSource::Ldap);

    let second = login(&state, "bob", BOB_PW).await;
    assert_eq!(second.status, StatusCode::SEE_OTHER, "second sign-in");
    assert_eq!(second.location.as_deref(), Some("/me/security"));
    assert!(second.session.is_some(), "second sign-in has a cookie");
    assert_eq!(sessions_of(&state, bob.id).await, 2);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the directory was asked each time"
    );
}

#[tokio::test]
async fn ldap_user_never_gets_a_credentials_row() {
    // P5: a source='ldap' user has no local password. Two sign-ins --
    // first-creates and then returning -- both must leave `credentials`
    // untouched for this user.
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;

    let first = login(&state, "bob", BOB_PW).await;
    assert!(first.session.is_some(), "first sign-in");
    let bob = user(&state, "bob").await;
    assert_eq!(credentials_count_of(&state, bob.id).await, 0);

    let second = login(&state, "bob", BOB_PW).await;
    assert!(second.session.is_some(), "second sign-in");
    assert_eq!(credentials_count_of(&state, bob.id).await, 0);
}

#[tokio::test]
async fn ldap_wrong_password_on_the_second_sign_in_is_counted() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());

    let r = login(&state, "bob", "not-the-directory-password").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(
        user(&state, "bob").await.failed_login_count,
        1,
        "counted (U22)"
    );

    // A correct password afterwards signs in and ends the run.
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    assert_eq!(user(&state, "bob").await.failed_login_count, 0);
}

#[tokio::test]
async fn ldap_user_removed_from_the_directory_is_refused() {
    let (mut state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    state.user_sources = vec![Arc::new(directory(&[]))];

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
}

#[tokio::test]
async fn ldap_disabled_shadow_user_is_refused_without_asking_the_directory() {
    let (state, calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    let bob = user(&state, "bob").await;
    exec(
        &state,
        format!("UPDATE users SET is_disabled = 1 WHERE id = '{}'", bob.id),
    )
    .await;
    calls.store(0, Ordering::SeqCst);

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0, "directory not consulted");
    assert_eq!(
        user(&state, "bob").await.failed_login_count,
        0,
        "not counted"
    );
}

#[tokio::test]
async fn ldap_lookup_error_is_refused_logged_and_never_reaches_the_directory() {
    let (state, calls) = app_with(&[("bob", BOB_ID)]).await;
    // The username lookup fails with a storage error, not NotFound.
    exec(&state, "ALTER TABLE users RENAME TO users_gone".into()).await;

    let captured = Captured::install();

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0, "directory not consulted");
    // Filtered to this request's own id: the shared sink (RFC 109 D5)
    // also holds whatever a sibling test running at the same time wrote.
    let logged = captured.lines_for(&r.request_id).join("\n");
    let line = logged
        .lines()
        .find(|l| l.contains("other than invalid credentials"))
        .unwrap_or_else(|| panic!("no log line for the lookup error:\n{logged}"));
    assert!(line.contains("ERROR"), "wrong level: {line}");
    assert!(!logged.contains(BOB_PW), "the password leaked");
}

#[tokio::test]
async fn ldap_suffixed_shadow_user_signs_in_and_rebinds_by_stable_id() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    // A shadow row suffixed on collision: local "bob2", directory "bob".
    sui_id_store::repos::users::upsert_ldap_shadow(
        &state.db,
        sui_id_store::repos::users::LdapShadowData {
            username: "bob2".into(),
            display_name: None,
            email: None,
            external_stable_id: BOB_ID.into(),
        },
        chrono::Utc::now(),
    )
    .await
    .expect("shadow");

    let signed_in = login(&state, "bob2", BOB_PW).await;
    let session = signed_in.session.expect("the suffixed shadow signs in");
    let bob2 = user(&state, "bob2").await;

    // RFC 102 B7: adding a first factor re-binds with the directory
    // password, by stable id; it succeeds and counts nothing.
    let page = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/mfa")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("mfa page");
    let csrf = extract_set_cookie(page.headers(), "sui_id_csrf").expect("csrf");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/mfa/enroll/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!(
                    "_csrf={csrf}&current_password={}",
                    urlencode(BOB_PW)
                )))
                .expect("req"),
        )
        .await
        .expect("enroll start");
    assert_eq!(resp.status(), StatusCode::OK, "re-bind accepted");
    let failures: i64 = {
        let sql = format!("SELECT step_up_failure_count FROM sessions WHERE id = '{session}'");
        state
            .db
            .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
            .await
            .expect("count")
    };
    assert_eq!(failures, 0, "the re-bind was not counted as a failure");
    assert_eq!(bob2.username, "bob2", "the shadow keeps its name");
}

#[tokio::test]
async fn ldap_returning_user_with_a_factor_gets_the_mfa_step() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    let bob = user(&state, "bob").await;
    exec(
        &state,
        format!(
            "INSERT INTO user_webauthn_credentials \
             (id, user_id, credential_id, passkey_enc, nickname, created_at) \
             VALUES ('{}', '{}', X'0102', X'00', 'k', '2026-01-01T00:00:00Z')",
            uuid::Uuid::new_v4(),
            bob.id
        ),
    )
    .await;
    let before = sessions_of(&state, bob.id).await;

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.location.as_deref(), Some("/admin/login/mfa"));
    assert!(r.pending.is_some(), "a pending-MFA row");
    assert!(r.session.is_none(), "no session before the second factor");
    assert_eq!(sessions_of(&state, bob.id).await, before);
}

#[tokio::test]
async fn ldap_record_with_another_stable_id_is_refused_and_not_counted() {
    let (mut state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    state.user_sources = vec![Arc::new(OtherIdentity)];

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(
        user(&state, "bob").await.failed_login_count,
        0,
        "not counted"
    );
}

#[tokio::test]
async fn ldap_unreachable_directory_refuses_without_counting() {
    let (mut state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    state.user_sources = vec![Arc::new(Unreachable)];

    let r = login(&state, "bob", BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        user(&state, "bob").await.failed_login_count,
        0,
        "not counted"
    );
}

#[tokio::test]
async fn ldap_known_local_user_with_a_wrong_password_never_reaches_the_directory() {
    // P4 and L4: a user found locally is decided locally. The directory is
    // asked only for a name the lookup reported as NotFound.
    let (state, calls) = app_with(&[(USERNAME, BOB_ID)]).await;
    let r = login(&state, USERNAME, BOB_PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0, "directory not consulted");
}

#[tokio::test]
async fn ldap_first_sign_in_with_an_empty_password_is_refused() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.user_sources = vec![Arc::new(AcceptsAnyPassword)];

    let r = login(&state, "carol", "").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert!(
        sui_id_store::repos::users::find_by_username(&state.db, "carol")
            .await
            .is_err(),
        "no shadow row created -- the directory was never asked"
    );

    // The right password afterwards still signs carol in, through the same
    // directory.
    assert!(
        login(&state, "carol", "anything-non-empty")
            .await
            .session
            .is_some()
    );
}

#[tokio::test]
async fn ldap_returning_sign_in_with_an_empty_password_is_refused_and_counted() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.user_sources = vec![Arc::new(AcceptsAnyPassword)];
    assert!(
        login(&state, "bob", BOB_PW).await.session.is_some(),
        "first sign-in creates the shadow row"
    );

    let r = login(&state, "bob", "").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.session.is_none());
    assert_eq!(
        user(&state, "bob").await.failed_login_count,
        1,
        "counted exactly as a wrong password is (U22)"
    );

    // The right password afterwards still works, and clears the count.
    assert!(login(&state, "bob", BOB_PW).await.session.is_some());
    assert_eq!(user(&state, "bob").await.failed_login_count, 0);
}

// ── L08: a kept wrapper must not silently regain its production caller ──
//
// `users::upsert_ldap_shadow` (bare, non-transactional) is kept only for
// fixture seeding (this file's own `ldap_suffixed_shadow_user_signs_in_
// and_rebinds_by_stable_id`, and `tests_rfc005.rs`) now that the
// MFA-required directory branch commits through the sealed `L08`
// (`commands::sign_in_from_directory_mfa_required`, cycle J stage 2). A
// dynamic rollback proof already exists at the store layer
// (`l08_injected_failure_before_append_rolls_back_everything`); that proof
// says nothing about which path a *handler* calls, so cycle I stage 3's
// lesson applies here too -- a kept wrapper can let the whole suite stay
// green while a handler quietly reverts to the non-atomic bare call. This
// is the textual guard: it fails the moment `admin/auth.rs` names the bare
// function again, regardless of what the dynamic tests still pass.
#[test]
fn ldap_mfa_required_branch_calls_the_sealed_command_not_the_bare_upsert() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/http/handlers/admin/auth.rs"
    );
    let text = std::fs::read_to_string(path).expect("read admin/auth.rs");
    let production: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !production.contains("upsert_ldap_shadow("),
        "admin/auth.rs must not call the bare, non-transactional \
         `upsert_ldap_shadow` -- the MFA-required branch exists to commit \
         the shadow upsert and the pending-MFA row together (L08)"
    );
    assert!(
        production.contains("sign_in_from_directory_mfa_required("),
        "the MFA-required directory branch must call the L08 sealed command"
    );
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

fn location(resp: &axum::http::Response<Body>) -> Option<String> {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// RFC 155 series check (2026-12-17), F15's D5 row: a directory-sourced
/// (LDAP) account promoted to `Admin` is a console account like any
/// other -- D2's door doesn't exempt it, and D5 says it needs a sui-id
/// factor of its own, not trust in the directory's own `amr`. Refused
/// with none; admitted once it holds one, through the console door
/// (D1/D2), not a fresh step-up (that's a separate gate this test
/// doesn't exercise).
#[tokio::test]
async fn d5_a_directory_console_account_is_refused_then_admitted_once_it_holds_a_factor() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let session = login(&state, "bob", BOB_PW)
        .await
        .session
        .expect("bob signs in");
    let bob = user(&state, "bob").await;
    assert_eq!(bob.source, sui_id_store::models::UserSource::Ldap);
    exec(
        &state,
        format!(
            "UPDATE users SET role = 'admin', is_admin = 1 WHERE id = '{}'",
            bob.id
        ),
    )
    .await;

    let refused = get_as_resp(&state, "/admin", &session).await;
    assert_eq!(
        refused.status(),
        StatusCode::SEE_OTHER,
        "no factor yet -- the console door refuses a directory admin just like a local one"
    );
    assert_eq!(
        location(&refused).as_deref(),
        Some("/me/security/overview"),
        "redirected to the account page"
    );

    exec(
        &state,
        format!(
            "INSERT INTO user_webauthn_credentials \
             (id, user_id, credential_id, passkey_enc, nickname, created_at) \
             VALUES ('{}', '{}', X'0103', X'00', 'k2', '2026-01-01T00:00:00Z')",
            uuid::Uuid::new_v4(),
            bob.id
        ),
    )
    .await;

    assert_eq!(
        get_as(&state, "/admin", &session).await,
        StatusCode::OK,
        "now holding a factor, the same session reaches the console"
    );
}

// ---------- RFC 102 `0.101.0`: every sign-in lasts 12 hours ----------

#[tokio::test]
async fn session_length_directory_first() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let s = login(&state, "bob", BOB_PW).await.session.expect("s");
    super::common::assert_session_lifetime_is_the_constant(&state, "directory, first", &s).await;
}

#[tokio::test]
async fn session_length_directory_returning() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let _first = login(&state, "bob", BOB_PW).await;
    let s = login(&state, "bob", BOB_PW).await.session.expect("s");
    super::common::assert_session_lifetime_is_the_constant(&state, "directory, returning", &s)
        .await;
}

#[tokio::test]
async fn session_length_directory_and_second_factor() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let first = login(&state, "bob", BOB_PW).await.session.expect("s");
    let (secret, _codes) = super::common::enroll_mfa_for(&state, &first).await;
    let s = super::common::login_with_totp(&state, "bob", BOB_PW, &secret).await;
    super::common::assert_session_lifetime_is_the_constant(
        &state,
        "directory and second factor",
        &s,
    )
    .await;
}

/// RFC 104 §5c: a directory sign-in sets `auth_methods = [Fed]`, the same
/// shape a genuine upstream identity provider sets -- `AuthMethod::Fed`'s
/// own doc comment says both paths set it. `authenticated_by` is the only
/// place the two are told apart (`Credential` for a directory password
/// sui-id itself checked, same as `admin/auth.rs`'s own comment on this
/// exact row), and the sessions page must read that, not show the raw
/// method name or call every `Fed` session "identity provider".
#[tokio::test]
async fn a_directory_sign_in_names_the_directory_not_an_identity_provider() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let session = login(&state, "bob", BOB_PW).await.session.expect("s");

    let resp = get_as_resp(&state, "/me/security/sessions", &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();

    let t = sui_id_i18n::Locale::default().strings();
    assert!(
        body.contains(t.auth_method_directory),
        "a directory sign-in must be named as one: {body}"
    );
    assert!(
        !body.contains(t.auth_method_identity_provider),
        "a directory sign-in is not an identity provider: {body}"
    );
}

/// RFC 104 fix round 1, item 6: a local second factor's own
/// MFA-completion (`authn::mfa::complete`) always records the first
/// factor as `AuthMethod::Pwd` -- shared by a local password sign-in
/// and a directory one requiring MFA alike, so `auth_methods` reads
/// `[Pwd, Totp]` either way. Showing `Pwd` as plain "Password"
/// regardless of the account's own source (as the pre-fix code did)
/// named a directory sign-in with a second factor as if it were a
/// local one. Measured by the fix round's own evidence table.
#[tokio::test]
async fn a_directory_sign_in_with_a_second_factor_still_names_the_directory() {
    let (state, _calls) = app_with(&[("bob", BOB_ID)]).await;
    let first = login(&state, "bob", BOB_PW).await.session.expect("s");
    let (secret, _codes) = super::common::enroll_mfa_for(&state, &first).await;
    let session = super::common::login_with_totp(&state, "bob", BOB_PW, &secret).await;

    let resp = get_as_resp(&state, "/me/security/sessions", &session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();

    let t = sui_id_i18n::Locale::default().strings();
    // The nav bar's own "Password" tab link is on this page too, so the
    // factors are checked within the sessions table body alone, not
    // the whole page.
    let table_body = body
        .split("<tbody>")
        .nth(1)
        .and_then(|rest| rest.split("</tbody>").next())
        .expect("a sessions table body");
    assert!(
        table_body.contains(t.auth_method_directory),
        "a directory sign-in with a second factor must still be named a \
         directory sign-in, not a plain password one: {table_body}"
    );
    assert!(
        !table_body.contains(t.auth_method_identity_provider),
        "a directory sign-in is not an identity provider: {table_body}"
    );
    assert!(
        !table_body.contains(t.auth_method_password),
        "a directory sign-in's recorded Pwd factor must not read as a \
         plain local password: {table_body}"
    );
}

/// RFC 104 fix round 2, item 2: the admin user-detail page's own
/// `auth_methods.is_empty()` branch (pre-migration semantics: an empty
/// list still reads as a single base credential) hardcoded the password
/// word directly, bypassing `describe_auth_methods` and the account's
/// own `source` entirely -- so a directory account with an empty-list
/// (pre-migration) session read as a local one on this page, even
/// though a non-empty list already read correctly here.
#[tokio::test]
async fn an_empty_methods_list_on_the_user_detail_page_still_names_the_directory() {
    let mut state = test_app();
    let admin_session = complete_setup_and_login(&state).await;
    state.user_sources = vec![Arc::new(directory(&[("bob", BOB_ID)]))];
    login(&state, "bob", BOB_PW).await;
    let bob = user(&state, "bob").await;
    exec(
        &state,
        format!(
            "UPDATE sessions SET auth_methods = '[]' WHERE user_id = '{}'",
            bob.id
        ),
    )
    .await;

    let resp = get_as_resp(&state, &format!("/admin/users/{}", bob.id), &admin_session).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // The user-detail page's own first table (TOTP/passkeys) has a
    // `<tbody>` of its own before the sessions table's -- the sessions
    // table's row content is after the *second* `<tbody>`, not the first.
    let table_body = body
        .split("<tbody>")
        .nth(2)
        .and_then(|rest| rest.split("</tbody>").next())
        .expect("a sessions table body");

    let t = sui_id_i18n::Locale::default().strings();
    assert!(
        table_body.contains(t.auth_method_directory),
        "an empty methods list on a directory account must still read as \
         a directory sign-in: {table_body}"
    );
    assert!(
        !table_body.contains(t.auth_method_password),
        "an empty methods list on a directory account must not read as a \
         plain local password: {table_body}"
    );
}
