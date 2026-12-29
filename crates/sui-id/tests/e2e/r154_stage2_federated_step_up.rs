//! RFC 154 stage 2 §4 — the federated step-up walk, end to end: a
//! federated account with no second factor, stale at a gated action, is
//! offered its linked provider on the step-up page, completes a real mock
//! round trip with a confirmed-fresh sign-in, and the gated action then
//! succeeds — on the *same* session, never a new one (L05, not L04).
//!
//! Also covers §4's refusal rows (session swap, other identity, subject
//! linked to another user, not confirmed fresh, a disabled provider) and
//! L05's own in-transaction guard, all driven through the real callback
//! rather than asserted against the pure functions alone.
//!
//! Harness: a purpose-built mock upstream (sub and `auth_time`
//! controllable per test, same shape as `r152_q6b_federated_freshness.rs`'s
//! own), plus `r096_b1_stage7`'s signing key/jwks. The account itself is
//! seeded directly (a real `federation_provider` + `federation_link` row,
//! a live session with no step-up proof) rather than provisioned through a
//! sign-in round trip — F04 provisioning is already proven elsewhere
//! (`r096_b1_stage7.rs`); this file's own subject is the step-up flow.

use super::common::*;
use super::r096_b1_stage7 as stage7;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use rusqlite::OptionalExtension;
use std::sync::{Arc, Mutex};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::{FederationProviderId, SessionId, UserId};
use sui_id_store::models::{
    FederationLinkRow, FederationProviderRow, ProvisionMode, Role, UserRow, UserSource,
    ValidationStatus,
};
use tower::ServiceExt;

const SLUG: &str = "up";
const SUB: &str = "r154-sub-1";
/// A confidential client, paired with the mock discovery document's own
/// `token_endpoint_auth_methods_supported: ["client_secret_basic"]` --
/// `create_enabled_for_test`'s own `client_secret_plain` seals this the
/// way `federation_provider::create` would for a real one.
const TEST_CLIENT_SECRET: &str = "r154-stage2-fixture-secret";

/// What the mock provider puts in its ID token's `auth_time`.
#[derive(Clone, Copy)]
enum AuthTime {
    Absent,
    Now,
    /// Before the attempt's own `fresh_requested_at` -- a stale sign-in
    /// the provider nonetheless reports a time for.
    Stale,
}

async fn mock_upstream(sub: &'static str, auth_time: Arc<Mutex<AuthTime>>) -> (String, NonceSlot) {
    let slot = nonce_slot();
    let slot_for_token = slot.clone();
    let issuer = super::tls_mock::serve_https(move |issuer| {
        let issuer_for_token = issuer.clone();
        axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || {
                    let issuer = issuer.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": format!("{issuer}/token"),
                            "jwks_uri": format!("{issuer}/jwks"),
                            "response_types_supported": ["code"],
                            "code_challenge_methods_supported": ["S256"],
                            "authorization_response_iss_parameter_supported": true,
                            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                            "subject_types_supported": ["public"],
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                axum::routing::get(|| async { axum::Json(stage7::jwks_json()) }),
            )
            .route(
                "/token",
                axum::routing::post(move || {
                    let slot = slot_for_token.clone();
                    let issuer = issuer_for_token.clone();
                    let auth_time = auth_time.clone();
                    async move {
                        let nonce = slot
                            .lock()
                            .expect("lock")
                            .take()
                            .expect("start sets the nonce before the callback");
                        let now = chrono::Utc::now().timestamp();
                        let mut claims = serde_json::json!({
                            "sub": sub,
                            "iss": issuer,
                            "aud": "client",
                            "nonce": nonce,
                            "iat": now,
                            "exp": 9_999_999_999i64,
                            "email": "r154-stage2@example.com",
                            "email_verified": true,
                            "preferred_username": "r154-stage2",
                        });
                        match *auth_time.lock().expect("lock") {
                            AuthTime::Absent => {}
                            AuthTime::Now => claims["auth_time"] = serde_json::json!(now),
                            AuthTime::Stale => claims["auth_time"] = serde_json::json!(now - 3600),
                        }
                        let token = stage7::sign(&claims);
                        axum::Json(serde_json::json!({ "access_token": "at", "id_token": token }))
                    }
                }),
            )
    })
    .await;
    (issuer, slot)
}

type NonceSlot = Arc<Mutex<Option<String>>>;

fn nonce_slot() -> NonceSlot {
    Arc::new(Mutex::new(None))
}

async fn add_federation_provider_config(state: &mut AppState, issuer: &str) {
    let mut cfg = (*state.config).clone();
    cfg.federation_providers
        .push(sui_id::config::FederationProviderConfig {
            slug: SLUG.into(),
            display_name: "Up".into(),
            issuer: issuer.into(),
            client_id: "client".into(),
            client_secret_env: String::new(),
            scopes: "openid email".into(),
            provision_mode: "link_only".into(),
            enabled: true,
            allowed_origins: Vec::new(),
            id_token_algs: vec!["RS256".into()],
        });
    state.config = Arc::new(cfg);
}

async fn seed_provider(db: &sui_id_store::Database, issuer: &str) -> FederationProviderId {
    let now = Utc::now();
    let row = FederationProviderRow {
        id: FederationProviderId::new(),
        slug: SLUG.into(),
        display_name: "Up".into(),
        issuer: issuer.into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: None,
    };
    let id = row.id;
    sui_id_store::repos::federation_provider::create_enabled_for_test(
        db,
        &row,
        Some(TEST_CLIENT_SECRET),
    )
    .await
    .expect("seed provider");
    id
}

/// A federated account with no second factor, linked to `provider_id`
/// under `sub`, with a live but stale (no step-up proof at all) session.
async fn seed_federated_user_and_session(
    db: &sui_id_store::Database,
    provider_id: FederationProviderId,
    sub: &str,
) -> (UserId, SessionId) {
    seed_federated_user_and_session_with_role(db, provider_id, sub, Role::User).await
}

async fn seed_federated_user_and_session_with_role(
    db: &sui_id_store::Database,
    provider_id: FederationProviderId,
    sub: &str,
    role: Role,
) -> (UserId, SessionId) {
    let now = Utc::now();
    let user = UserRow {
        email_verified_address: None,
        id: UserId::new(),
        username: format!("r154-{sub}"),
        display_name: None,
        is_admin: role == Role::Admin,
        role,
        is_disabled: false,
        is_deleted: false,
        user_uuid: uuid::Uuid::new_v4(),
        created_at: now,
        updated_at: now,
        failed_login_count: 0,
        locked_until: None,
        email: None,
        preferred_lang: None,
        email_normalized: None,
        email_verified_at: None,
        last_login_at: None,
        source: UserSource::Local,
        external_stable_id: None,
    };
    sui_id_store::repos::users::create(db, &user)
        .await
        .expect("create user");
    sui_id_store::repos::federation_link::upsert(
        db,
        FederationLinkRow {
            user_id: user.id,
            provider_id,
            upstream_sub: sub.to_owned(),
            upstream_email: None,
            linked_at: now,
            last_seen_at: now,
        },
    )
    .await
    .expect("link user to provider");
    let session_id = insert_session(db, user.id, now).await;
    (user.id, session_id)
}

/// `sui_id_store::repos::sessions::insert` is `#[cfg(test)]`-gated to that
/// crate's own tests; an e2e integration test seeds a session the same
/// way `r152_q6_prompt_reauth.rs` already does, by raw `INSERT`.
async fn insert_session(
    db: &sui_id_store::Database,
    user_id: UserId,
    at: chrono::DateTime<Utc>,
) -> SessionId {
    let session_id = SessionId::new();
    db.with_conn(move |conn| {
        conn.execute(
            "INSERT INTO sessions (id, user_id, expires_at, created_at, revoked_at, \
             auth_methods, last_step_up_at, last_used_at, authenticated_at, authenticated_by) \
             VALUES (?1, ?2, ?3, ?4, NULL, '[\"fed\"]', NULL, NULL, ?4, 'credential')",
            rusqlite::params![
                session_id.to_string(),
                user_id.to_string(),
                at + chrono::Duration::hours(1),
                at,
            ],
        )?;
        Ok(())
    })
    .await
    .expect("seed session");
    session_id
}

async fn me_csrf(state: &AppState, session: SessionId) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("me/security/overview");
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie")
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

async fn post_me(state: &AppState, path: &str, session: SessionId, extra_body: &str) -> Resp {
    let csrf = me_csrf(state, session).await;
    let body = format!("_csrf={csrf}&{extra_body}");
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("post");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

async fn get_me(state: &AppState, path: &str, session: SessionId) -> Resp {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_lang=en"),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

fn redirected_to_step_up(r: &Resp) -> bool {
    r.status.is_redirection()
        && r.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|l| l.starts_with("/me/security/step-up?"))
}

/// Start the federated step-up flow (the page's own button): POST
/// `/me/security/step-up/federated/{slug}`, with `session`'s cookie, as a
/// real browser submitting that form would. Returns the browser-binding
/// cookie and the `state` parameter the redirect to the provider carries,
/// and fills `slot` with the nonce, exactly as `r096_b1_stage7::start_uri`
/// does for an ordinary sign-in start.
async fn start_step_up(
    state: &AppState,
    session: SessionId,
    slot: &NonceSlot,
    return_to: &str,
) -> Resp {
    let r = post_me(
        state,
        &format!("/me/security/step-up/federated/{SLUG}"),
        session,
        &format!("return_to={}", urlencode(return_to)),
    )
    .await;
    if r.status.is_redirection() {
        let location = r
            .headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if let Some(nonce_param) = location
            .split(['?', '&'])
            .find_map(|kv| kv.strip_prefix("nonce="))
        {
            let nonce_param = percent_encoding::percent_decode_str(nonce_param)
                .decode_utf8()
                .expect("nonce is valid UTF-8")
                .into_owned();
            *slot.lock().expect("lock") = Some(nonce_param);
        }
    }
    r
}

/// The real `/auth/federated/callback`, with whichever session cookie (or
/// none) the caller wants presented alongside the browser-binding cookie
/// `start_step_up` issued.
async fn callback_as(
    state: &AppState,
    location: &str,
    browser_binding_cookie: &str,
    presented_session: Option<SessionId>,
) -> Resp {
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter");
    let mut cookie = format!("sui_id_fed_browser_binding={browser_binding_cookie}");
    if let Some(s) = presented_session {
        cookie.push_str(&format!("; sui_id_session={s}"));
    }
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/auth/federated/callback?code=the-code&state={state_param}"
                ))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("callback");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

/// Review fix round F1: the provider's own `error=` callback (the person
/// cancelled, or refused consent) instead of a real `code=`. Takes the
/// `state` parameter directly (callers extract it from `start_step_up`'s
/// own redirect location the same way [`callback_as`] does internally),
/// since this request carries no `code` for `callback_as`'s own location
/// string to be built around.
async fn callback_error_as(
    state: &AppState,
    state_param: &str,
    browser_binding_cookie: &str,
    presented_session: Option<SessionId>,
) -> Resp {
    let mut cookie = format!("sui_id_fed_browser_binding={browser_binding_cookie}");
    if let Some(s) = presented_session {
        cookie.push_str(&format!("; sui_id_session={s}"));
    }
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/auth/federated/callback?error=access_denied&state={state_param}"
                ))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("callback");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

fn location_of(r: &Resp) -> String {
    r.headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect location")
        .to_owned()
}

async fn session_row_of(state: &AppState, session: SessionId) -> sui_id_store::models::SessionRow {
    sui_id_store::repos::sessions::get(&state.db, session)
        .await
        .expect("session row")
}

async fn step_up_refused_count(state: &AppState) -> i64 {
    state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.step_up.federated_refused'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("count refused events")
}

async fn step_up_success_count(state: &AppState) -> i64 {
    state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.step_up.success'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("count success events")
}

/// The most recently created attempt's own `status` column, as a string
/// (`"pending"`, `"exchanging"`, `"completed"`, or `"failed"`). Review
/// fix round F2: proving an attempt is actually terminalized, not just
/// that the redirect looks right.
async fn latest_attempt_status(state: &AppState) -> String {
    state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT status FROM federation_login_attempt \
                 ORDER BY created_at DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("latest attempt status")
}

async fn l06_count(state: &AppState) -> i64 {
    state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action IN \
                 ('auth.step_up.failure', 'auth.step_up.session_revoked')",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("count L06 events")
}

/// `note` is `key=value` pairs joined by spaces (`registry::render_note`'s
/// own doc, the *only* place a note is assembled from attributes) -- not
/// JSON.
async fn refused_reason(state: &AppState) -> Option<String> {
    let note: Option<String> = state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT note FROM audit_log \
                 WHERE action = 'auth.step_up.federated_refused' \
                 ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?)
        })
        .await
        .expect("latest refused reason");
    note.and_then(|n| {
        n.split_whitespace()
            .find_map(|kv| kv.strip_prefix("reason="))
            .map(str::to_owned)
    })
}

/// A standard setup: a mock upstream, an enabled provider, a federated
/// user with no second factor and a stale session.
async fn setup(
    auth_time: AuthTime,
) -> (AppState, NonceSlot, FederationProviderId, UserId, SessionId) {
    let state = test_app();
    complete_setup_and_login(&state).await;
    let mut state = state;
    let (issuer, slot) = mock_upstream(SUB, Arc::new(Mutex::new(auth_time))).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    add_federation_provider_config(&mut state, &issuer).await;
    let provider_id = seed_provider(&state.db, &issuer).await;
    let (user_id, session_id) = seed_federated_user_and_session(&state.db, provider_id, SUB).await;
    (state, slot, provider_id, user_id, session_id)
}

// ── The walk: challenged, offered, completed, same session ──────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_walk_a_federated_account_steps_up_and_the_action_completes() {
    let (state, slot, _provider_id, _user_id, session) = setup(AuthTime::Now).await;

    // Stale: the gated action is challenged.
    let r = post_me(
        &state,
        "/me/security/sessions/revoke-all-others",
        session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(redirected_to_step_up(&r), "{}", r.status);

    // The page offers the linked, enabled provider as a button.
    let page = get_me(&state, "/me/security/step-up", session).await;
    assert!(
        page.body
            .contains(&format!("/me/security/step-up/federated/{SLUG}")),
        "{}",
        page.body
    );
    // Not the CSS selector shared across every form page -- the actual
    // `name="password"` input the `StepUpView::Password` arm would render.
    assert!(!page.body.contains("name=\"password\""), "{}", page.body);

    // Start the federated step-up, then complete it with a confirmed
    // fresh sign-in. `return_to` must be a real `StepUpTarget`'s own
    // `path()` string (`start_federated_step_up` parses it, not an
    // arbitrary path) -- `ManageMfa`'s, distinct from L05's own
    // hardcoded fallback (`SignOutEverywhere`'s path, `/me/security`),
    // so a mutation that ignores `next_path` cannot coincide with it.
    let started = start_step_up(&state, session, &slot, "/me/security/mfa").await;
    assert!(started.status.is_redirection(), "{}", started.status);
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/me/security/mfa");
    assert!(
        extract_set_cookie(&callback.headers, "sui_id_session").is_none(),
        "L05 never creates or replaces a session"
    );

    let row = session_row_of(&state, session).await;
    assert_eq!(row.last_step_up_method.as_deref(), Some("federated"));
    assert!(row.last_step_up_at.is_some());

    // The action now completes.
    let r = post_me(
        &state,
        "/me/security/sessions/revoke-all-others",
        session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(!redirected_to_step_up(&r), "{}", r.status);
    assert_eq!(step_up_success_count(&state).await, 1);
}

// ── A gated command records it ───────────────────────────────────────────

// RFC 155 series check F19 (2026-12-17): RFC 155 already settles what
// this test's old premise asked the architect. D5 gives a federated
// console account a sui-id factor like any other; D9 moves every test
// of an administrator's password step-up (RFC 154 D1) to a user
// account, and the same rule moves this one -- a console command never
// records `fresh:federated` by design (that fallback is for an account
// with no real factor, which a console account can no longer be, per
// D2's door). What this test protects -- that a gated command records
// a fresh federated step-up -- still holds for a self-service gated
// command, so it moves there: a federated **user** (not a console
// account) with no factor steps up through the provider, then confirms
// their first authenticator app (U12, `actor: self_service`, whose
// declaration carries `step_up`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_self_service_gated_command_records_fresh_federated() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    let (issuer, slot) = mock_upstream(SUB, Arc::new(Mutex::new(AuthTime::Now))).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    add_federation_provider_config(&mut state, &issuer).await;
    let provider_id = seed_provider(&state.db, &issuer).await;
    let (_user_id, session) =
        seed_federated_user_and_session_with_role(&state.db, provider_id, SUB, Role::User).await;

    let started = start_step_up(&state, session, &slot, "/me/security/mfa").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);

    // `enroll_mfa_for` asserts 200 at both the start and the confirm
    // POST -- it would see a step-up redirect (303) instead and fail
    // outright if the federated proof just completed hadn't left U12's
    // own gate fresh.
    enroll_mfa_for(&state, &session.to_string()).await;

    let note: String = state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT note FROM audit_log \
                 WHERE action = 'auth.mfa.factor_added' ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("note");
    let step_up_attr = note
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("step_up="))
        .expect("step_up attribute present");
    assert!(
        step_up_attr.starts_with("fresh:federated:"),
        "{step_up_attr}"
    );
}

// ── Session swap ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_swap_is_refused() {
    let (state, slot, _provider_id, user_id, session_a) = setup(AuthTime::Now).await;
    // A second, unrelated live session for the same user.
    let session_b = insert_session(&state.db, user_id, Utc::now()).await;

    let started = start_step_up(&state, session_a, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");

    // B's cookie, A's binding cookie.
    let callback = callback_as(&state, &location, &browser_binding, Some(session_b)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/me/security/step-up");
    assert_eq!(refused_reason(&state).await, Some("other_session".into()));
    assert!(
        session_row_of(&state, session_a)
            .await
            .last_step_up_at
            .is_none()
    );
    assert!(
        session_row_of(&state, session_b)
            .await
            .last_step_up_at
            .is_none()
    );

    // No session cookie at all. Review fix round F2: refused and audited
    // the same way a wrong session is (RFC 154 §4's binding row), not
    // left uncommitted-but-unaudited the way this used to be.
    let before_l06 = l06_count(&state).await;
    let started = start_step_up(&state, session_a, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let callback = callback_as(&state, &location, &browser_binding, None).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/admin/login");
    assert_eq!(latest_attempt_status(&state).await, "failed");
    assert_eq!(refused_reason(&state).await, Some("other_session".into()));
    assert_eq!(l06_count(&state).await, before_l06, "L06 never runs here");
}

// ── Other identity / subject linked to another user ──────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_identity_is_refused() {
    let (state, slot, _provider_id, _user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let before_l06 = l06_count(&state).await;

    // The mock's own token route always returns `SUB`, which this
    // attempt's provider never linked to this user under a *different*
    // sub -- simulate "another subject" by relinking `SUB` to someone
    // else first, so `find_by_sub` resolves it away from `step_up_user_id`.
    let other_user = UserRow {
        email_verified_address: None,
        id: UserId::new(),
        username: "r154-other".into(),
        display_name: None,
        is_admin: false,
        role: Role::User,
        is_disabled: false,
        is_deleted: false,
        user_uuid: uuid::Uuid::new_v4(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        failed_login_count: 0,
        locked_until: None,
        email: None,
        preferred_lang: None,
        email_normalized: None,
        email_verified_at: None,
        last_login_at: None,
        source: UserSource::Local,
        external_stable_id: None,
    };
    sui_id_store::repos::users::create(&state.db, &other_user)
        .await
        .expect("create other user");
    // Overwrite the link's user_id directly -- `federation_link::upsert`'s
    // own conflict path only ever updates `upstream_email`/`last_seen_at`.
    state
        .db
        .with_conn({
            let other_id = other_user.id.to_string();
            move |c| {
                c.execute(
                    "UPDATE federation_link SET user_id = ?1 WHERE upstream_sub = ?2",
                    rusqlite::params![other_id, SUB],
                )?;
                Ok(())
            }
        })
        .await
        .expect("relink sub to other user");

    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert!(
        location_of(&callback).starts_with("/me/security/step-up?"),
        "{}",
        location_of(&callback)
    );
    assert_eq!(refused_reason(&state).await, Some("other_identity".into()));
    assert_eq!(l06_count(&state).await, before_l06, "L06 never runs here");
    assert!(
        session_row_of(&state, session)
            .await
            .last_step_up_at
            .is_none()
    );
}

// ── Not confirmed fresh ──────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_confirmed_fresh_is_refused() {
    for auth_time in [AuthTime::Absent, AuthTime::Stale] {
        let (state, slot, _provider_id, _user_id, session) = setup(auth_time).await;
        let started = start_step_up(&state, session, &slot, "/me/security").await;
        let location = location_of(&started);
        let browser_binding = extract_set_cookie(&started.headers, "sui_id_fed_browser_binding")
            .expect("binding cookie");
        let before_l06 = l06_count(&state).await;

        let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
        assert!(callback.status.is_redirection(), "{}", callback.status);
        assert!(
            location_of(&callback).starts_with("/me/security/step-up?"),
            "{}",
            location_of(&callback)
        );
        assert_eq!(
            refused_reason(&state).await,
            Some("not_confirmed_fresh".into())
        );
        assert_eq!(l06_count(&state).await, before_l06, "L06 never runs here");
        assert!(
            session_row_of(&state, session)
                .await
                .last_step_up_at
                .is_none()
        );
    }
}

// ── Disabled provider ────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_provider_is_refused_at_every_stage() {
    let (state, slot, provider_id, _user_id, session) = setup(AuthTime::Now).await;

    // Disabled before the page is even shown: not offered.
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE federation_provider SET enabled = 0 WHERE id = ?1",
                [provider_id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("disable provider");
    let r = post_me(
        &state,
        "/me/security/sessions/revoke-all-others",
        session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(redirected_to_step_up(&r), "{}", r.status);
    let page = get_me(&state, "/me/security/step-up", session).await;
    assert!(
        !page
            .body
            .contains(&format!("/me/security/step-up/federated/{SLUG}")),
        "a disabled provider is never offered: {}",
        page.body
    );

    // A start for it is refused outright, nothing written.
    let before = state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM federation_login_attempt",
                [],
                |r: &rusqlite::Row| r.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("count attempts");
    let started = start_step_up(&state, session, &slot, "/me/security/sessions").await;
    assert!(started.status.is_redirection(), "{}", started.status);
    assert_eq!(
        location_of(&started),
        "/me/security/step-up?fed_step_up_error=provider_unavailable&fed_step_up_provider=Up&return_to=%2Fme%2Fsecurity%2Fsessions"
    );
    let after = state
        .db
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM federation_login_attempt",
                [],
                |r: &rusqlite::Row| r.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("count attempts");
    assert_eq!(before, after, "nothing is written for a disabled provider");

    // Re-enable, start, then disable before the callback arrives.
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE federation_provider SET enabled = 1 WHERE id = ?1",
                [provider_id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("re-enable provider");
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE federation_provider SET enabled = 0 WHERE id = ?1",
                [provider_id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("disable provider again");
    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert!(
        location_of(&callback).starts_with("/me/security/step-up?"),
        "{}",
        location_of(&callback)
    );
    assert_eq!(
        refused_reason(&state).await,
        Some("provider_unavailable".into())
    );
}

// ── F1 (review fix round): a pre-claim failure neither strands the
//    person nor tells them something false ─────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_sign_in_with_the_starting_session_says_not_completed() {
    let (state, slot, _provider_id, _user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security/mfa").await;
    assert!(started.status.is_redirection(), "{}", started.status);
    let location = location_of(&started);
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter")
        .to_owned();
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");

    let before_l06 = l06_count(&state).await;
    let callback = callback_error_as(&state, &state_param, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(
        location_of(&callback),
        "/me/security/step-up?fed_step_up_error=not_completed&fed_step_up_provider=Up&return_to=%2Fme%2Fsecurity%2Fmfa"
    );
    assert_eq!(refused_reason(&state).await, Some("not_completed".into()));
    assert_eq!(step_up_refused_count(&state).await, 1);
    assert_eq!(l06_count(&state).await, before_l06, "L06 never runs here");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_sign_in_with_no_session_cookie_is_byte_for_byte_sign_ins_own_response() {
    let (state, slot, _provider_id, _user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter")
        .to_owned();
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");

    // No session cookie at all: a genuine step-up attempt still exists
    // (found by `state` alone), but the response must be sign-in's own,
    // unchanged -- the same shape a sign-in attempt's cancellation gets.
    let callback = callback_error_as(&state, &state_param, &browser_binding, None).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/admin/login?fed_error=upstream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_claim_with_the_starting_session_says_not_completed() {
    let (state, slot, _provider_id, _user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security/mfa").await;
    assert!(started.status.is_redirection(), "{}", started.status);
    let location = location_of(&started);

    // A wrong browser-binding cookie: `claim` refuses before any
    // mutation -- the same "nothing to terminalize yet" shape
    // `federation_login_attempt::claim`'s own closed failure set gives
    // for an expired or already-used attempt too; this is the one this
    // test can force deterministically rather than waiting out a TTL.
    let before = step_up_refused_count(&state).await;
    let callback = callback_as(&state, &location, "wrong-browser-binding", Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(
        location_of(&callback),
        "/me/security/step-up?fed_step_up_error=not_completed&fed_step_up_provider=Up&return_to=%2Fme%2Fsecurity%2Fmfa"
    );
    assert_eq!(
        step_up_refused_count(&state).await,
        before,
        "the claim never mutated anything, so nothing is audited"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_provider_pre_claim_with_no_session_cookie_gets_sign_ins_own_response() {
    let (state, slot, provider_id, _user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE federation_provider SET enabled = 0 WHERE id = ?1",
                [provider_id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("disable provider");

    // No session cookie at all: the real event is still audited (the
    // attempt is dead regardless of who asks), but the response is
    // sign-in's own generic one -- the provider's name and `return_to`
    // are not handed to a caller who never proved they own this attempt.
    let callback = callback_as(&state, &location, &browser_binding, None).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/admin/login?fed_error=disabled");
    assert_eq!(
        refused_reason(&state).await,
        Some("provider_unavailable".into())
    );
}

// ── L05's own guard: a race since checks 1-3 ─────────────────────────
//
// The link-removal half of this row lives in
// `sui-id-store/src/commands/tests/runner/login.rs`'s
// `l05_federated_proof_rolls_back_once_the_link_has_been_removed`, not
// here: check 2 (`federation.rs`'s `find_by_sub`) already re-validates
// the link fresh at callback time, so removing it before the callback
// (rather than in the narrower window between that HTTP check and L05's
// own transaction) is caught by check 2 as `other_identity` --
// `other_identity_is_refused` below already covers that path. Only
// "a factor added" has no HTTP-level check of its own, so it is the one
// race this file can exercise end-to-end; L05's *own* in-transaction
// guard, decoupled from checks 1-3, is proven at the store level.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l05_guard_a_factor_added_between_start_and_callback_rolls_back() {
    let (state, slot, _provider_id, user_id, session) = setup(AuthTime::Now).await;
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");

    // A second factor appears, in another tab, before the callback.
    sui_id_store::repos::user_totp::upsert_pending(&state.db, user_id, b"placeholder")
        .await
        .expect("seed totp");
    state
        .db
        .with_conn(|c| {
            c.execute("UPDATE user_totp SET enabled = 1", [])?;
            Ok(())
        })
        .await
        .expect("enable totp");

    let before_refused = step_up_refused_count(&state).await;
    let before_success = step_up_success_count(&state).await;
    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(
        location_of(&callback),
        "/me/security/step-up",
        "L05's own rollback redirects bare, like `step_up_other_session_refused` -- \
         it is not one of `step_up_refused`'s four closed reasons"
    );
    assert_eq!(
        step_up_refused_count(&state).await,
        before_refused,
        "L05's own race is not one of the four closed reasons"
    );
    assert_eq!(step_up_success_count(&state).await, before_success);
    assert!(
        session_row_of(&state, session)
            .await
            .last_step_up_at
            .is_none()
    );
}

// ── The ordinary sign-in is no proof ─────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_federated_sign_in_leaves_the_session_not_stepped_up() {
    let mut state = stage7::base_state().await;
    // `stage7::seed_provider_row` inserts `provision_on_first_login`
    // (first-time provisioning, F04/L04); `federation_fail_closed`'s own
    // mock upstream carries no `email`/`email_verified` claim at all
    // (`unverified_email` for a never-before-seen identity) -- this
    // file's own mock (already paired with a confidential client) does.
    let (issuer, slot) = mock_upstream(SUB, Arc::new(Mutex::new(AuthTime::Now))).await;
    add_federation_provider_config(&mut state, &issuer).await;
    stage7::seed_provider_row(&state, &issuer).await;

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/federated/up/start")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    let browser_binding =
        extract_set_cookie(resp.headers(), "sui_id_fed_browser_binding").expect("binding cookie");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("upstream redirect")
        .to_owned();
    let nonce_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("nonce="))
        .expect("nonce parameter");
    let nonce_param = percent_encoding::percent_decode_str(nonce_param)
        .decode_utf8()
        .expect("nonce is valid UTF-8")
        .into_owned();
    *slot.lock().expect("lock") = Some(nonce_param);

    let callback = callback_as(&state, &location, &browser_binding, None).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    let session_cookie =
        extract_set_cookie(&callback.headers, "sui_id_session").expect("a session was issued");
    let session_id: SessionId = session_cookie.parse().expect("session id");
    let row = session_row_of(&state, session_id).await;
    assert!(
        row.last_step_up_at.is_none() && row.last_step_up_method.is_none(),
        "an ordinary federated sign-in records no step-up proof at all"
    );

    // Review fix round F3: the first round trip above provisions a new
    // user and link (`federated_callback`'s `ProvisionEligible` branch).
    // A *second* ordinary sign-in by the same, now-linked identity takes
    // the other `SessionRow` construction entirely --
    // `complete_federated_signin`'s own existing-link, no-MFA branch
    // (`handlers/federation.rs`) -- which the first round trip never
    // reaches. Prove that sibling call site the same way.
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/federated/up/start")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("second start");
    let browser_binding =
        extract_set_cookie(resp.headers(), "sui_id_fed_browser_binding").expect("binding cookie");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("upstream redirect")
        .to_owned();
    let nonce_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("nonce="))
        .expect("nonce parameter");
    let nonce_param = percent_encoding::percent_decode_str(nonce_param)
        .decode_utf8()
        .expect("nonce is valid UTF-8")
        .into_owned();
    *slot.lock().expect("lock") = Some(nonce_param);

    let callback = callback_as(&state, &location, &browser_binding, None).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    let session_cookie =
        extract_set_cookie(&callback.headers, "sui_id_session").expect("a second session");
    let session_id: SessionId = session_cookie.parse().expect("session id");
    let row = session_row_of(&state, session_id).await;
    assert!(
        row.last_step_up_at.is_none() && row.last_step_up_method.is_none(),
        "a returning federated account's ordinary sign-in records no step-up proof either"
    );
}

// ── D5: the same proof adds a factor and changes the address ───────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_after_the_walk_the_same_account_adds_totp_and_changes_its_address() {
    let (state, slot, _provider_id, user_id, session) = setup(AuthTime::Now).await;
    enable_smtp(&state).await;

    // Both gated actions are challenged before any step-up.
    let r = post_me(&state, "/me/security/mfa/enroll/start", session, "").await;
    assert!(redirected_to_step_up(&r), "{}", r.status);
    let r = post_me(
        &state,
        "/me/security/email/change",
        session,
        "new_address=new-address%40example.com",
    )
    .await;
    assert!(redirected_to_step_up(&r), "{}", r.status);

    // The walk: step up with the federated proof.
    let started = start_step_up(&state, session, &slot, "/me/security").await;
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let callback = callback_as(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);

    // Now both gated actions complete -- the same proof that lets a
    // federated account sign out other sessions also lets it add a
    // first factor and change its address (RFC 154 D5). Review fix
    // round F4: assert the real effect each gate guards, not only that
    // the response wasn't a step-up redirect -- a bare non-redirect HTML
    // response (an error page, say) would also satisfy the weaker check.
    let r = post_me(&state, "/me/security/mfa/enroll/start", session, "").await;
    assert!(!redirected_to_step_up(&r), "{}", r.status);
    assert!(
        r.body.contains("otpauth://totp"),
        "the enrollment page renders a real QR/secret: {}",
        r.body
    );
    let totp = sui_id_store::repos::user_totp::get(&state.db, user_id)
        .await
        .expect("query user_totp")
        .expect("a pending TOTP row was written");
    assert!(
        !totp.enabled,
        "enrollment is pending, not confirmed, until the 6-digit code is verified"
    );

    let r = post_me(
        &state,
        "/me/security/email/change",
        session,
        "new_address=new-address%40example.com",
    )
    .await;
    assert!(!redirected_to_step_up(&r), "{}", r.status);
    let pending = sui_id_store::repos::email_change_requests::find_live_for_user(
        &state.db,
        user_id,
        Utc::now(),
    )
    .await
    .expect("query email_change_requests")
    .expect("a pending email change was recorded");
    assert_eq!(pending.user_id, user_id);
}

// ── The page ─────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_shows_one_button_per_provider_no_password_or_code_field() {
    let (state, _slot, provider_id, user_id, session) = setup(AuthTime::Now).await;

    // A second linked, enabled provider -- the page must offer both.
    let second_provider_id = sui_id_shared::ids::FederationProviderId::new();
    let now = Utc::now();
    let second = sui_id_store::models::FederationProviderRow {
        id: second_provider_id,
        slug: "up2".into(),
        display_name: "Up2".into(),
        issuer: "https://idp2.example".into(),
        client_id: "client".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: ProvisionMode::LinkOnly,
        enabled: true,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: None,
    };
    sui_id_store::repos::federation_provider::create_enabled_for_test(&state.db, &second, None)
        .await
        .expect("seed second provider");
    sui_id_store::repos::federation_link::upsert(
        &state.db,
        FederationLinkRow {
            user_id,
            provider_id: second_provider_id,
            upstream_sub: "r154-sub-2".into(),
            upstream_email: None,
            linked_at: now,
            last_seen_at: now,
        },
    )
    .await
    .expect("link second provider");

    let page = get_me(&state, "/me/security/step-up", session).await;
    assert!(
        page.body
            .contains(&format!("/me/security/step-up/federated/{SLUG}")),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("/me/security/step-up/federated/up2"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("name=\"password\""), "{}", page.body);
    assert!(!page.body.contains("name=\"code\""), "{}", page.body);

    // Each of the three reasons the page itself renders (not
    // `other_session`, which shows the ordinary view instead) shows its
    // own sentence, naming the provider.
    let cases = [
        (
            "not_confirmed_fresh",
            "Up did not confirm a new sign-in, so this can't be confirmed.",
        ),
        (
            "other_identity",
            "You signed in to Up as a different account.",
        ),
        ("provider_unavailable", "Up can't be reached right now."),
    ];
    for (reason, sentence) in cases {
        let page = get_me(
            &state,
            &format!("/me/security/step-up?fed_step_up_error={reason}&fed_step_up_provider=Up"),
            session,
        )
        .await;
        assert!(page.body.contains(sentence), "{reason}: {}", page.body);
    }

    let _ = provider_id;
}

/// RFC 155 series check (2026-12-17), F15's D5 row, the federated half:
/// a federated account promoted to `Admin` is a console account like any
/// other -- D5 says it needs a sui-id factor of its own, not trust in
/// the provider's own `amr`. Refused with none; admitted once it holds
/// one. The session itself is never re-established between the two
/// checks -- the door reads the account's current factor state, not
/// anything about how the session was created.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_a_federated_console_account_is_refused_then_admitted_once_it_holds_a_factor() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    let (issuer, _slot) = mock_upstream(SUB, Arc::new(Mutex::new(AuthTime::Now))).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    add_federation_provider_config(&mut state, &issuer).await;
    let provider_id = seed_provider(&state.db, &issuer).await;
    let (admin_id, session) =
        seed_federated_user_and_session_with_role(&state.db, provider_id, SUB, Role::Admin).await;

    let refused = get_me(&state, "/admin", session).await;
    assert_eq!(
        refused.status,
        StatusCode::SEE_OTHER,
        "no factor yet -- the console door refuses a federated admin just like a local one"
    );
    assert_eq!(
        location_of(&refused),
        "/me/security/overview",
        "redirected to the account page"
    );

    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "INSERT INTO user_webauthn_credentials \
                 (id, user_id, credential_id, passkey_enc, nickname, created_at) \
                 VALUES (?1, ?2, X'0104', X'00', 'k3', '2026-01-01T00:00:00Z')",
                rusqlite::params![uuid::Uuid::new_v4().to_string(), admin_id.to_string()],
            )?)
        })
        .await
        .expect("seed a factor");

    let admitted = get_me(&state, "/admin", session).await;
    assert_eq!(
        admitted.status,
        StatusCode::OK,
        "now holding a factor, the same session reaches the console"
    );
}

// ── RFC 097 stage 2 held fix round, §3's own row: the walk still works
//    with `cookie_secure = true` ───────────────────────────────────────

/// [`post_me`]/[`get_me`]/[`start_step_up`]/[`callback_as`] above all
/// call `build_router` directly with plain cookie names, so they
/// bypass `cookie_prefix` under `cookie_secure = true`. These local
/// duplicates route through
/// [`cookie_secure_browser_shim`] instead,
/// leaving the 337 existing call sites above untouched. Fault to
/// plant: delete the `cookie_prefix` layer from `with_common_layers`
/// (`router.rs`).
async fn me_csrf_secure(state: &AppState, session: SessionId) -> String {
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri("/me/security/overview")
            .header(header::COOKIE, format!("sui_id_session={session}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie")
}

async fn post_me_secure(
    state: &AppState,
    path: &str,
    session: SessionId,
    extra_body: &str,
) -> Resp {
    let csrf = me_csrf_secure(state, session).await;
    let body = format!("_csrf={csrf}&{extra_body}");
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("sui_id_session={session}; sui_id_csrf={csrf}"),
            )
            .body(Body::from(body))
            .expect("req"),
    )
    .await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

async fn start_step_up_secure(
    state: &AppState,
    session: SessionId,
    slot: &NonceSlot,
    return_to: &str,
) -> Resp {
    let r = post_me_secure(
        state,
        &format!("/me/security/step-up/federated/{SLUG}"),
        session,
        &format!("return_to={}", urlencode(return_to)),
    )
    .await;
    if r.status.is_redirection() {
        let location = r
            .headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if let Some(nonce_param) = location
            .split(['?', '&'])
            .find_map(|kv| kv.strip_prefix("nonce="))
        {
            let nonce_param = percent_encoding::percent_decode_str(nonce_param)
                .decode_utf8()
                .expect("nonce is valid UTF-8")
                .into_owned();
            *slot.lock().expect("lock") = Some(nonce_param);
        }
    }
    r
}

async fn callback_as_secure(
    state: &AppState,
    location: &str,
    browser_binding_cookie: &str,
    presented_session: Option<SessionId>,
) -> Resp {
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter");
    let mut cookie = format!("sui_id_fed_browser_binding={browser_binding_cookie}");
    if let Some(s) = presented_session {
        cookie.push_str(&format!("; sui_id_session={s}"));
    }
    let resp = cookie_secure_browser_shim(
        state,
        Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/auth/federated/callback?code=the-code&state={state_param}"
            ))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookie_secure_the_walk_a_federated_account_steps_up_and_the_action_completes() {
    let key = sui_id_store::crypto::MasterKey::generate();
    let db = sui_id_store::Database::open_in_memory(key).expect("open db");
    let (mut state, _mailer) = app_over_db_with_cookie_secure(db, true);
    spawn_forgot_password_worker(&state);
    let body = format!(
        "setup_token={}&username={}&password={}&confirm_password={}",
        urlencode(SETUP_TOKEN),
        urlencode(USERNAME),
        urlencode(PASSWORD),
        urlencode(PASSWORD),
    );
    let setup_resp = cookie_secure_browser_shim(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/setup/admin")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("req"),
    )
    .await;
    assert_eq!(
        setup_resp.status(),
        StatusCode::SEE_OTHER,
        "setup must succeed"
    );

    let (issuer, slot) = mock_upstream(SUB, Arc::new(Mutex::new(AuthTime::Now))).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    add_federation_provider_config(&mut state, &issuer).await;
    let provider_id = seed_provider(&state.db, &issuer).await;
    let (_user_id, session) = seed_federated_user_and_session(&state.db, provider_id, SUB).await;

    let r = post_me_secure(
        &state,
        "/me/security/sessions/revoke-all-others",
        session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(redirected_to_step_up(&r), "{}", r.status);

    let started = start_step_up_secure(&state, session, &slot, "/me/security/mfa").await;
    assert!(started.status.is_redirection(), "{}", started.status);
    let location = location_of(&started);
    let browser_binding =
        extract_set_cookie(&started.headers, "sui_id_fed_browser_binding").expect("binding cookie");
    let callback = callback_as_secure(&state, &location, &browser_binding, Some(session)).await;
    assert!(callback.status.is_redirection(), "{}", callback.status);
    assert_eq!(location_of(&callback), "/me/security/mfa");

    let row = session_row_of(&state, session).await;
    assert_eq!(row.last_step_up_method.as_deref(), Some("federated"));
    assert!(row.last_step_up_at.is_some());

    let r = post_me_secure(
        &state,
        "/me/security/sessions/revoke-all-others",
        session,
        &format!("current_session={session}"),
    )
    .await;
    assert!(!redirected_to_step_up(&r), "{}", r.status);
    assert_eq!(step_up_success_count(&state).await, 1);
}
