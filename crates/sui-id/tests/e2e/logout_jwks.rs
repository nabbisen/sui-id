//! Logout (RP-initiated end-session) and signing-key rotation tests.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;

use super::common::*;
use tower::ServiceExt;
use url::Url;

#[tokio::test]
async fn logout_with_id_token_hint_revokes_session_and_redirects() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    // Drive an authorization to obtain an id_token.
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let parsed = Url::parse(&location).expect("redirect");
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();

    let logout_url = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fcb&state=xyz",
        utf8_encode(&id_token)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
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
    assert!(
        location.starts_with("https://rp.test/cb"),
        "should redirect back to RP: {location}"
    );
    assert!(location.contains("state=xyz"));
    let set_cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("sui_id_session="))
        .expect("session cookie cleared");
    assert!(set_cookie.contains("Max-Age=0"));
}

/// RFC 152 Q6's own §0: a regression Q6a left. `IdTokenClaims` gained a
/// required `auth_time`, and the two verifiers of a *presented* token
/// decoded straight into it — so an ID token issued before the upgrade,
/// which has no `auth_time`, failed to decode at all, as if its
/// signature were bad. `verify_id_token_cached` now decodes into
/// `PresentedIdTokenClaims` (`sub`/`aud`/`exp` only), so a claim added to
/// *issued* tokens can never again break reading an older one.
#[tokio::test]
async fn an_id_token_issued_before_auth_time_existed_still_identifies_its_user_at_logout() {
    use ed25519_dalek::SigningKey;

    #[derive(serde::Serialize)]
    struct PreUpgradeIdTokenClaims {
        iss: String,
        sub: String,
        aud: String,
        iat: i64,
        exp: i64,
        jti: String,
        // Deliberately no `auth_time` -- the shape every ID token this
        // server issued before RFC 152 Q6a had.
    }

    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find user");
    let (client_id, _secret) = create_client(&state, &session).await;

    let active = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signing key");
    let private_bytes = sui_id_store::repos::signing_keys::unseal_private(&state.db, &active)
        .await
        .expect("unseal");
    let sk_arr: [u8; 32] = private_bytes.as_slice().try_into().expect("32 bytes");
    let sk = SigningKey::from_bytes(&sk_arr);
    let now = state.clock.now().timestamp();
    let claims = PreUpgradeIdTokenClaims {
        iss: "https://sui-id.test".into(),
        sub: user.id.to_string(),
        aud: client_id.clone(),
        iat: now,
        exp: now + 900,
        jti: "pre-upgrade-jti".into(),
    };
    let pre_upgrade_token =
        sui_id_core::jwt::sign(&active.id.to_string(), &sk, &claims).expect("sign");

    // RFC 097 stage 4 §1: ending the session at once needs the
    // browser's own session cookie, matched against the token's
    // `sub` -- presenting both proves the pre-`auth_time` token still
    // decodes and still identifies its own person.
    let logout_url = format!(
        "/oauth2/logout?id_token_hint={}",
        utf8_encode(&pre_upgrade_token)
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    router.oneshot(req).await.expect("logout");

    let row = last_sessions_revoked(&state).await;
    assert_eq!(
        row.actor,
        Some(user.id),
        "a pre-auth_time token still identifies its own person, matching the \
         session and ending it at once"
    );
    assert!(
        row.note
            .as_deref()
            .unwrap_or("")
            .contains("identified_by=session"),
        "note must say the identity came from the session: {:?}",
        row.note
    );
}

#[tokio::test]
async fn logout_rejects_unregistered_post_redirect() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, _secret) = create_client(&state, &session).await;

    let logout_url = format!(
        "/oauth2/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fattacker.test%2F"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    if resp.status().is_redirection() {
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(!loc.contains("attacker.test"));
    } else {
        assert!(resp.status().is_success());
    }
}

#[tokio::test]
async fn discovery_advertises_end_session_endpoint() {
    let state = test_app();
    let router = build_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("discovery");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let ese = json["end_session_endpoint"]
        .as_str()
        .expect("end_session_endpoint");
    assert!(ese.ends_with("/oauth2/logout"), "{ese}");
}

#[tokio::test]
async fn signing_key_rotation_publishes_both_keys_in_jwks() {
    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;

    // Initially JWKS has exactly one key (created during setup).
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("jwks");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let keys_before = json["keys"].as_array().expect("keys").len();
    assert_eq!(keys_before, 1);
    let kid_before = json["keys"][0]["kid"].as_str().expect("kid").to_owned();

    // Rotate via the admin endpoint.
    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/signing-keys/rotate")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("rotate");
    assert!(
        resp.status().is_redirection(),
        "expected redirect, got {}",
        resp.status()
    );

    // After rotation, JWKS should publish two keys: the new active one
    // plus the retired previous one (grace window).
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("jwks 2");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let keys_after: Vec<_> = json["keys"].as_array().expect("keys").iter().collect();
    assert_eq!(keys_after.len(), 2, "JWKS should publish active + retired");
    let kids: Vec<&str> = keys_after
        .iter()
        .filter_map(|k| k["kid"].as_str())
        .collect();
    assert!(
        kids.contains(&kid_before.as_str()),
        "old kid {kid_before} should still be present"
    );

    // RFC 152 D5 (Q7): a rotated key is published immediately but does
    // not sign until it is old enough — the signer right after
    // rotation is still the *old* key.
    let signer = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer");
    assert_eq!(
        signer.id.to_string(),
        kid_before,
        "immediately after rotation the old key must still be the signer"
    );

    // Once JWKS_MAX_AGE_SECS has passed, the new key takes over.
    use std::sync::Arc;
    use sui_id_core::time::MockClock;
    let later = state.clock.now()
        + chrono::Duration::seconds(sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS);
    state.clock = Arc::new(MockClock::at(later));
    let signer = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer");
    assert_ne!(signer.id.to_string(), kid_before);
}

#[tokio::test]
async fn rotation_does_not_break_existing_authorization_flow() {
    // Pre-rotation: register a client and grab a token. Rotate. The
    // already-issued token should still verify (its kid is still in JWKS).
    // A *new* exchange should produce a token signed with the new key.
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let (client_id, client_secret) = create_client(&state, &session).await;

    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let parsed = Url::parse(&location).expect("redirect");
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let access_old = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    // Rotate.
    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/signing-keys/rotate")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("rotate");
    assert!(resp.status().is_redirection());

    // The pre-rotation access token should still verify against /userinfo.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/userinfo")
        .header(header::AUTHORIZATION, format!("Bearer {access_old}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("userinfo");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "old token should still verify in grace window"
    );
}

#[tokio::test]
async fn cannot_delete_active_signing_key() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    let signer = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer");
    let signer_id = signer.id.to_string();

    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/admin/signing-keys/{signer_id}/delete"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("delete attempt");
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // The signer should still exist.
    let still_signer = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("still signing");
    assert_eq!(still_signer.id.to_string(), signer_id);
}

/// Directly advances a session's `last_step_up_at` to `at` (matching
/// [`AppState::clock`] after a time jump) — the same pattern
/// `r103_stage3`'s own `stepped_up` helper uses, so a test that must
/// jump the clock past `JWKS_MAX_AGE_SECS` (RFC 152 D5, Q7) doesn't
/// also find its own step-up gone stale.
async fn restamp_step_up(
    state: &sui_id::AppState,
    session: &str,
    at: chrono::DateTime<chrono::Utc>,
) {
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
        .expect("restamp step-up");
}

#[tokio::test]
async fn delete_retired_signing_key_drops_it_from_jwks() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;

    // First key (created during setup), then rotate to retire it.
    let original_id = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer")
        .id
        .to_string();
    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/signing-keys/rotate")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("rotate");
    assert!(resp.status().is_redirection());

    // RFC 152 D5 (Q7): the original key only genuinely retires once the
    // new one is old enough to take over. Jump the clock, and restamp
    // the session's own step-up so the delete below isn't itself sent
    // to a stale-step-up challenge.
    let later = state.clock.now()
        + chrono::Duration::seconds(sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS + 1);
    state.clock = Arc::new(MockClock::at(later));
    restamp_step_up(&state, &session, later).await;
    let csrf = fetch_csrf(&state, &session).await;

    // Now delete the retired (original) one.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/admin/signing-keys/{original_id}/delete"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("delete");
    assert!(resp.status().is_redirection() || resp.status().is_success());

    // JWKS should now publish exactly one key.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("jwks");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let kids: Vec<&str> = json["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .filter_map(|k| k["kid"].as_str())
        .collect();
    assert_eq!(kids.len(), 1);
    assert!(
        !kids.contains(&original_id.as_str()),
        "retired+deleted key must be gone"
    );
}

/// RFC 152 D5 (Q7): the delete-confirm page names the moment a token
/// this key signed may still be valid until, for a key that has
/// actually retired — and says nothing of the sort for the signer,
/// which cannot (yet) be deleted at all.
#[tokio::test]
async fn delete_confirm_names_when_a_retired_keys_tokens_may_still_be_valid() {
    use std::sync::Arc;
    use sui_id_core::time::MockClock;

    let mut state = test_app();
    let session = complete_setup_and_login(&state).await;
    let original_id = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("signer")
        .id
        .to_string();

    let csrf = fetch_csrf(&state, &session).await;
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/signing-keys/rotate")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::COOKIE,
            format!("sui_id_session={session}; sui_id_csrf={csrf}"),
        )
        .body(Body::from(format!("_csrf={csrf}&_confirmed=1")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("rotate");
    assert!(resp.status().is_redirection());

    let later = state.clock.now()
        + chrono::Duration::seconds(sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS + 1);
    state.clock = Arc::new(MockClock::at(later));
    restamp_step_up(&state, &session, later).await;

    // The now-retired original key: the confirm page names when its
    // tokens may still be valid.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/admin/signing-keys/{original_id}/delete-confirm"))
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("delete-confirm");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    // The date itself is not translated — present regardless of
    // locale, unlike the sentence wrapping it.
    let retired_keys = sui_id_store::repos::signing_keys::list_published(&state.db)
        .await
        .expect("list published");
    let retired_at = match sui_id_store::repos::signing_keys::derive_state(
        &retired_keys,
        original_id.parse().expect("id"),
        later,
    ) {
        sui_id_shared::api::SigningKeyState::Retired { retired_at } => retired_at,
        other => panic!("expected the original key to have retired, got {other:?}"),
    };
    let max_lifetime_secs = state
        .config
        .tokens
        .access_lifetime_secs
        .max(state.config.tokens.refresh_lifetime_secs);
    let expected_valid_until = (retired_at + chrono::Duration::seconds(max_lifetime_secs))
        .format("%Y-%m-%d %H:%M UTC")
        .to_string();
    assert!(
        body.contains(&expected_valid_until),
        "retired key's own confirm page must name {expected_valid_until}: {body}"
    );

    // The current signer: no such notice, since it cannot be deleted.
    let new_signer_id = sui_id_store::repos::signing_keys::signer(&state.db, state.clock.now())
        .await
        .expect("new signer")
        .id
        .to_string();
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/admin/signing-keys/{new_signer_id}/delete-confirm"
        ))
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("delete-confirm");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).to_string();
    assert!(
        !body.contains("UTC"),
        "the signer's own confirm page must not name a valid-until moment: {body}"
    );
}

/// Cycle I stage 2b: `auth.sessions.revoked` records an actor only when a
/// validated session proved who was there.
///
/// RFC 097 stage 4 §1: the session is now the only way `/oauth2/logout`
/// ever ends anything, so every row this finds has an actor by
/// construction -- the store-level tests exercise
/// `commands::revoke_all_sessions_for_user_as_user` directly, which
/// cannot see the handler getting the decision wrong; the HTTP-level
/// tests below exist to catch that.
async fn last_sessions_revoked(state: &sui_id::AppState) -> sui_id_store::models::AuditLogRow {
    sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit list")
        .into_iter()
        .find(|r| r.action == "auth.sessions.revoked")
        .expect("an auth.sessions.revoked row")
}

/// RFC 097 stage 4 §1: a session cookie alone, with no ID token at
/// all, no longer ends the sign-out by itself -- it only asks. Named
/// `..._records_no_actor` because that is the behaviour it now
/// proves, the reverse of what it asserted before this stage (every
/// session the browser holds is still live afterward).
#[tokio::test]
async fn logout_by_the_session_cookie_alone_asks_and_records_no_actor() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;

    // No id_token_hint: nothing proves this request is the person's
    // own agreement, so it asks rather than ending anything.
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth2/logout")
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("logout");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the ask page, not a redirect"
    );

    let rows = sui_id_store::repos::audit::recent(&state.db, 50)
        .await
        .expect("audit list");
    assert!(
        !rows.iter().any(|r| r.action == "auth.sessions.revoked"),
        "nothing has changed yet: no auth.sessions.revoked row at all"
    );

    // The session itself is still live.
    let sid: sui_id_shared::ids::SessionId = session.parse().expect("session id");
    assert!(
        sui_id_core::session::resolve(&state.db, &state.clock, sid)
            .await
            .is_ok(),
        "the session the browser holds is still valid"
    );
}

/// RFC 097 stage 4 §1: with the session cookie and a token naming the
/// same person both present, the session -- not the token -- is what
/// the audit row now attributes to, the reverse of what this asserted
/// before this stage (the token used to be preferred, and no actor
/// was recorded even though a live session sat right there).
#[tokio::test]
async fn logout_with_a_matching_token_and_session_both_present_records_the_session_as_actor() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find user");
    let (client_id, client_secret) = create_client(&state, &session).await;

    // Drive an authorization to obtain a real id_token.
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth2/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("authorize");
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect to the RP")
        .to_owned();
    let code = Url::parse(&location)
        .expect("url")
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Frp.test%2Fcb\
         &client_id={client_id}&client_secret={client_secret}&code_verifier={verifier}"
    );
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("req");
    let resp = router.oneshot(req).await.expect("token");
    let body_bytes = read_body(resp.into_body()).await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let id_token = json["id_token"].as_str().expect("id_token").to_owned();

    // The token names the same person the session cookie does, so
    // this is the "end at once" path -- and the session, present and
    // matching, is what gets attributed.
    let logout_url = format!("/oauth2/logout?id_token_hint={}", utf8_encode(&id_token));
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri(&logout_url)
        .header(header::COOKIE, format!("sui_id_session={session}"))
        .body(Body::empty())
        .expect("req");
    router.oneshot(req).await.expect("logout");

    let row = last_sessions_revoked(&state).await;
    assert_eq!(
        row.actor,
        Some(user.id),
        "a validated session matching the token's own person is recorded as the actor"
    );
    assert!(
        row.note
            .as_deref()
            .unwrap_or("")
            .contains("identified_by=session"),
        "note must say the identity came from the session: {:?}",
        row.note
    );
}
