//! Federated sign-in fails closed (roadmap: federation-signin-fail-closed).
//!
//! The callback runs against a mock upstream IdP on 127.0.0.1: discovery
//! (naming a `jwks_uri`), a `/jwks` endpoint, and a token endpoint that
//! signs a real RS256 ID token for a fixed `sub` -- RFC 096-B1 stage 4
//! routes the callback through `verify_id_token`'s real signature check
//! before any of this file's own assertions run, so an unsigned token (as
//! this file used before that stage) would be refused before the scenarios
//! below ever get the chance to exercise what they are actually testing.
//! A federation link ties that `sub` to a local user.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64ct::{Base64, Encoding};
use jsonwebtoken::{EncodingKey, Header as JwtHeader, encode};
use std::sync::{Arc, Mutex};
use sui_id::{AppState, build_router};
use sui_id_shared::ids::{SessionId, UserId};
use sui_id_store::models::{Role, UserRow, UserSource};
use tower::ServiceExt;

const SUB: &str = "fed-sub-1";
const SIGNIN_FAILED: &str = "/admin/login?fed_error=signin_failed";

/// Throwaway RSA-2048 fixture key, PKCS#1 DER (`aws-lc-rs`'s
/// `RsaKeyPair::from_der` shape) -- the same literal already committed at
/// `crates/sui-id/src/http/id_token/tests.rs` and
/// `tests/e2e/r096_a_stage4a_verify.rs`, reused rather than generating yet
/// another one: it signs nothing outside throwaway test fixtures in this
/// repository.
const RSA_DER_B64: &str = "MIIEowIBAAKCAQEA7QJIwRyNWtEBgb7B0dIy5t7ucLXgsuoLIx5b6k8oh2DBXVwNq9Gg+R86BmwZ+3m99zrkOLFgGmrXghksq6veRof0OyjYjzk9jxWR6+bvgQsosJM9EHpPgcebr/nbD/OVlA/VV2QoTClUhjhpdx2Ip7tXtKDNx9F7wZUOGeRr0kjtmAteekgaUHlfHReeeZ0ez4znk4ANtGHNFp/iujUqwbe1ntsnEFhEBMBGKgHAWp/DkmtKt1ex0VUAQBlpMJcGUhGi2vkjFrUKsuWoXUytAXlfOoyzPxHbKt5gWyzNgBCryeVxfMD+lcQjBxmdhcV0NhDTNxik7ptDlXM3iXevlQIDAQABAoIBAGOUa5wTkoKfQSpRyx6M2g0tinI5wKR7eF1zgnvycV1b9jJzHF1eEOvKxnbvUYVa08l96Wi2geHnlQ+Y4y9n4VayBZgbo82dZ7NoBSzgFS4bUafK3UPAmAo3oz6vVG6h0e1pL6Jttw606MoSBqHg+0s6B/IhBATaC8y8gzW2xuSNJ6HEgSw601s62it2rZ97NHxkwh84h29mUmVp91tbskqxdo6V6oXLqMq2Ua2Y+MJEf4268pqJIg3ZlPtS3H8zgbsJYanCseHUD54acbV4JIne+6dcOp7YmsTjbzXzgoB4jCOSaZMYl/aJuUzp/OqnbrI+Kl5OcZllEAYZGrvCgqsCgYEA+U/c0ZON56s5ktA8vCe4OHkUyhLiQQW4fNvuW6uhWJ2pm4nCyof/Gc26CKm7wHSzZtiXThkMD/Z668A9hXHdSmb0kNwxVzxdGbCmHUndwQ2JNfktvwis7u6Gd/PmracNDVn4n7S1w9PCHiLK6xY2uynI8FIQkk7q84HK6DyYmD8CgYEA813uXSUEkbBq7/5S7DEh/vI9WlQsxyymA8uzkgZFHW4Ac5EBy+HC6MAsi5aNccV0mUj2HjHnMxlMlafOKzYO61VKOEGO4NFP2n1dRb+R/YBCRwfemAf4xfk+kVPz2HlhEUwHTjV81bJ/pJPNHaJxH09G4/bN/qVVz6Bv/COaoysCgYEAvSZESJUEYrHbunFWwwH3mJD0nuN42RA4CjLqQo6SmSL1HVaFfRd1CeS1sgDku31O50aIdO434pyEYfy2MFpVJC+8eXM11BOuJuGJBkuWfPOCGHr2pCs22QgK6VMYvsMw+eI66SA3j11Ht4l6HqX53EI1e28nt3k8dIcSpOPkeg0CgYA5iS1/a+8GmpTNpGzqVjtZUN/caSYk+JNPNmt/zGeuq4ED0XaBQyCXckeVwMQz76C/VJaLUPT+Ca8neoKtiJxCWumvHyCuWg3s89KHWOEk85u3u06O1uOjumdmaFiwBxJByp23icG3q/mtaRwHM45W/qEd6A2PdHszGRUgoTI//QKBgGdwL/X9/tYbnMYbybQ40KaJY5D3iuxSR47OnA8U1yyY/hUtYOihuqSawH6v2ISOScDiOcQgc+Cny7JQYI6DLzhYw7DhOiSEeQru6hfmSrumkObpztRDTAANpt+CiqLD8k22ljVB6yyFH9DDgeW9sENEfEVeY+N0k32Q0+suXZWW";
pub(super) const RSA_N: &str = "7QJIwRyNWtEBgb7B0dIy5t7ucLXgsuoLIx5b6k8oh2DBXVwNq9Gg-R86BmwZ-3m99zrkOLFgGmrXghksq6veRof0OyjYjzk9jxWR6-bvgQsosJM9EHpPgcebr_nbD_OVlA_VV2QoTClUhjhpdx2Ip7tXtKDNx9F7wZUOGeRr0kjtmAteekgaUHlfHReeeZ0ez4znk4ANtGHNFp_iujUqwbe1ntsnEFhEBMBGKgHAWp_DkmtKt1ex0VUAQBlpMJcGUhGi2vkjFrUKsuWoXUytAXlfOoyzPxHbKt5gWyzNgBCryeVxfMD-lcQjBxmdhcV0NhDTNxik7ptDlXM3iXevlQ";
pub(super) const RSA_E: &str = "AQAB";
pub(super) const KID: &str = "e2e-fail-closed-rsa";

fn der(b64_std: &str) -> Vec<u8> {
    Base64::decode_vec(b64_std).expect("valid base64 DER")
}

fn jwks_json() -> serde_json::Value {
    serde_json::json!({ "keys": [{"kty": "RSA", "kid": KID, "n": RSA_N, "e": RSA_E}] })
}

/// Signs a real RS256 ID token for the attempt-row pipeline (stage 4) to
/// verify. `nonce` must be the value the *caller's own* `/start` just
/// generated -- the mock upstream here never actually receives a request
/// at `authorization_endpoint` (this harness jumps straight from `/start`'s
/// redirect to `/callback`, as real OAuth's own browser hop would), so it
/// has no way to learn the nonce except being told, via [`NonceSlot`].
fn sign_id_token(issuer: &str, nonce: &str, sub: &str) -> String {
    let key = EncodingKey::from_rsa_der(&der(RSA_DER_B64));
    let mut header = JwtHeader::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(KID.to_string());
    let claims = serde_json::json!({
        "sub": sub,
        "iss": issuer,
        "aud": "client",
        "nonce": nonce,
        "iat": chrono::Utc::now().timestamp(),
        // `jsonwebtoken::Validation::new`'s default `required_spec_claims`
        // includes "exp" -- far future, since this suite is not testing
        // expiry.
        "exp": 9_999_999_999i64,
    });
    encode(&header, &claims, &key).expect("sign RS256")
}

/// Carries the one value the mock token endpoint cannot otherwise learn
/// (see [`sign_id_token`]): `federated_signin` fills it from `/start`'s own
/// redirect immediately before firing `/callback`, and the mock `/token`
/// handler reads it when building the ID token it returns.
pub(super) type NonceSlot = Arc<Mutex<Option<String>>>;

pub(super) fn nonce_slot() -> NonceSlot {
    Arc::new(Mutex::new(None))
}

/// Adds a `[[federation_providers]]` config entry naming the mock's own
/// issuer and the slug every test here uses ("up") -- stage 4's new
/// validation pipeline looks this up by slug before it will trust any
/// signature at all (`identity_claims`/`id_token_algs`), independently of
/// the `federation_provider` *database* row `linked_user`/`seed_provider`
/// insert elsewhere. Absent from startup config in production would be a
/// real misconfiguration (`fed_error=config_drift`); here, it is simply
/// the fixture this harness is responsible for providing.
pub(super) fn add_federation_provider_config(state: &mut AppState, issuer: &str) {
    let mut cfg = (*state.config).clone();
    cfg.federation_providers
        .push(sui_id::config::FederationProviderConfig {
            slug: "up".into(),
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

/// Start a mock upstream IdP (over self-signed HTTPS, RFC 134 D3 requires
/// it) and return its issuer URL and the [`NonceSlot`] its `/token` route
/// reads. Callers must also point `state.http_client` at
/// [`super::tls_mock::federation_test_client`] — the real egress client has
/// no reason to trust a cert generated fresh per test — and call
/// [`add_federation_provider_config`] with the returned issuer before
/// driving a sign-in through it.
pub(super) async fn mock_upstream() -> (String, NonceSlot) {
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
                axum::routing::get(|| async { axum::Json(jwks_json()) }),
            )
            .route(
                "/token",
                axum::routing::post(move || {
                    let slot = slot_for_token.clone();
                    let issuer = issuer_for_token.clone();
                    async move {
                        let nonce = slot
                            .lock()
                            .expect("lock")
                            .take()
                            .expect("federated_signin sets the nonce before calling back");
                        let id_token = sign_id_token(&issuer, &nonce, SUB);
                        axum::Json(
                            serde_json::json!({ "access_token": "at", "id_token": id_token }),
                        )
                    }
                }),
            )
    })
    .await;
    (issuer, slot)
}

async fn exec(state: &AppState, sql: String) {
    state
        .db
        .with_conn(move |c| Ok(c.execute_batch(&sql)?))
        .await
        .expect("exec");
}

async fn scalar(state: &AppState, sql: String) -> i64 {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("scalar")
}

/// [`scalar`] for a `TEXT` result -- used to read a `BLOB` column back as
/// `lower(hex(...))` and compare it with a digest computed here.
async fn scalar_text(state: &AppState, sql: String) -> String {
    state
        .db
        .with_conn(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?))
        .await
        .expect("scalar_text")
}

/// RFC 096-B1 stage 12c fix round: every federation fixture used to be a
/// public client while its own discovery document advertised only
/// `client_secret_basic` -- a pairing RFC 096 `:570` forbids ("`none`
/// required for public clients"). Most fixtures become confidential here,
/// sealing this value into `client_secret_enc` the same way
/// `federation_provider::create` does in production (`AAD`, `crypto::seal`).
/// Carries a `:` deliberately -- the exact reserved character
/// `basic_auth_header`'s own unit test already proves is handled, now
/// also exercised end-to-end against a real mock token endpoint.
pub(super) const TEST_CLIENT_SECRET: &str = "fed-fixture-secret:with-a-colon";

/// Seals [`TEST_CLIENT_SECRET`] the way `federation_provider::create`
/// seals a real one, so a raw `INSERT` that binds the result decrypts
/// through the production `decrypt_secret` path unchanged.
pub(super) fn seal_test_client_secret(state: &AppState) -> Vec<u8> {
    sui_id_store::crypto::seal(
        state.db.key(),
        TEST_CLIENT_SECRET.as_bytes(),
        sui_id_store::repos::federation_provider::AAD,
    )
    .expect("seal test client secret")
}

/// A local user linked to the mock upstream's `SUB`. The provider is
/// confidential (`client_secret_enc` set) -- see [`TEST_CLIENT_SECRET`]'s
/// own doc for why.
pub(super) async fn linked_user(state: &AppState, issuer: &str) -> UserId {
    linked_user_with_role(state, issuer, Role::User).await
}

/// Release prep §A: `linked_user` with a chosen role, needed to prove
/// `post_signin_target`'s default is role-appropriate -- `linked_user`
/// itself is kept as the plain-`Role::User` case every other test here
/// already calls, unchanged.
pub(super) async fn linked_user_with_role(state: &AppState, issuer: &str, role: Role) -> UserId {
    let now = chrono::Utc::now();
    let uid = UserId::new();
    sui_id_store::repos::users::create(
        &state.db,
        &UserRow {
            email_verified_address: None,
            id: uid,
            username: "fed-user".into(),
            display_name: None,
            is_admin: role == Role::Admin,
            role,
            last_login_at: None,
            is_disabled: false,
            is_deleted: false,
            user_uuid: uuid::Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            failed_login_count: 0,
            locked_until: None,
            source: UserSource::Local,
            external_stable_id: None,
            email: None,
            preferred_lang: None,
            email_normalized: None,
            email_verified_at: None,
        },
    )
    .await
    .expect("create user");
    let provider = uuid::Uuid::new_v4();
    let sealed_secret = seal_test_client_secret(state);
    {
        let issuer = issuer.to_owned();
        let provider_str = provider.to_string();
        state
            .db
            .with_conn(move |c| {
                c.execute(
                    // RFC 096-B2 S2a: migration 0051's `CHECK` requires
                    // an enabled row to be `validated`, carry `id_token_
                    // algs`, and carry evidence bound to its own
                    // (default, `0`) counters -- the fixed placeholder
                    // values below, the same shape `federation_provider
                    // ::create_enabled_for_test` writes for in-crate
                    // tests.
                    "INSERT INTO federation_provider \
                     (id, slug, display_name, issuer, client_id, client_secret_enc, \
                      enabled, validation_status, id_token_algs, \
                      evidence_config_version, evidence_activation_generation, \
                      evidence_policy_digest, evidence_observed_at, \
                      evidence_metadata_fingerprint, evidence_jwks_fingerprint, \
                      created_at, updated_at) \
                     VALUES (?1, 'up', 'Up', ?2, 'client', ?3, 1, 'validated', 'RS256', \
                     0, 0, \
                     X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                     '2026-01-01T00:00:00Z', \
                     X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                     X'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB', \
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                    rusqlite::params![provider_str, issuer, sealed_secret],
                )?;
                Ok(())
            })
            .await
            .expect("insert confidential provider");
    }
    exec(
        state,
        format!(
            "INSERT INTO federation_link (user_id, provider_id, upstream_sub, linked_at, \
             last_seen_at) VALUES ('{uid}', '{provider}', '{SUB}', '2026-01-01T00:00:00Z', \
             '2026-01-01T00:00:00Z');"
        ),
    )
    .await;
    uid
}

pub(super) struct Outcome {
    pub(super) status: StatusCode,
    pub(super) location: String,
    pub(super) session_cookie: Option<String>,
    pub(super) pending_mfa_cookie: Option<String>,
    /// RFC 096-B1 stage 9 fix round, R1: the full response headers, so a
    /// test can inspect a `Set-Cookie` line's attributes (`Path`,
    /// `Max-Age`) directly rather than only the extracted value —
    /// `extract_set_cookie` strips everything after the first `;`, which
    /// is exactly what let a column committing to an already-expired,
    /// wrongly-scoped cookie pass every existing assertion.
    pub(super) headers: axum::http::HeaderMap,
}

/// Run `/auth/federated/up/start` and then the callback. `nonce_slot` must
/// be the same one the mock upstream's `/token` route reads (from
/// [`mock_upstream`], or a test's own manually-built mock) — this function
/// extracts the nonce `/start` generated from its own upstream-redirect
/// URL and fills the slot immediately before firing the callback, since
/// the mock has no other way to learn it (see [`sign_id_token`]).
pub(super) async fn federated_signin(state: &AppState, nonce_slot: &NonceSlot) -> Outcome {
    federated_signin_with_next(state, nonce_slot, "").await
}

/// Same as [`federated_signin`], but starts the flow with `?next=<next>`
/// (empty means no `next` at all) — RFC 096-B1 stage 12b fix round, item
/// 2: lets a test drive a continuation that actually carries a `next_path`
/// through to the pending row, rather than every e2e sign-in exercising
/// only the no-`next` default.
pub(super) async fn federated_signin_with_next(
    state: &AppState,
    nonce_slot: &NonceSlot,
    next: &str,
) -> Outcome {
    let uri = if next.is_empty() {
        "/auth/federated/up/start".to_owned()
    } else {
        format!(
            "/auth/federated/up/start?next={}",
            percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC)
        )
    };
    let start = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert!(start.status().is_redirection(), "start: {}", start.status());
    // RFC 096-B1 stage 6c: the claim compares this cookie's digest in
    // constant time, so it must round-trip to the callback -- without it,
    // every callback this helper drives would refuse as `fed_error=
    // binding_mismatch` before reaching whatever this test is actually
    // about.
    let browser_binding =
        extract_set_cookie(start.headers(), "sui_id_fed_browser_binding").expect("binding cookie");
    let location = start
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("upstream redirect");
    let state_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("state parameter");
    // Still percent-encoded: `federated_start` built this URL with
    // `utf8_percent_encode(nonce, NON_ALPHANUMERIC)`, unlike `state_param`
    // just above, which happens to round-trip correctly only because it
    // is re-embedded in a *second* URL's query string and so gets
    // percent-decoded again by `Query<CallbackQuery>` on the way in. The
    // nonce goes straight into a JSON claim below instead, so it must be
    // decoded explicitly here or a non-alphanumeric byte in the random
    // token (a `tokio::test` away from "always", not an edge case) would
    // corrupt it and the real `validate_nonce` would, correctly, refuse.
    let nonce_param = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("nonce="))
        .expect("nonce parameter");
    let nonce_param = percent_encoding::percent_decode_str(nonce_param)
        .decode_utf8()
        .expect("nonce parameter is valid UTF-8")
        .into_owned();
    *nonce_slot.lock().expect("lock") = Some(nonce_param);

    let cb = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/auth/federated/callback?code=the-code&state={state_param}"
                ))
                .header(
                    header::COOKIE,
                    // `sui_id_fed_state` is never real here -- `/start`
                    // no longer sets one (RFC 096-B1 stage 12a, §2). A
                    // stale, never-issued value is still sent because
                    // `CookieJar::remove`'s delta only covers a cookie
                    // the jar's `original_cookies` actually saw on this
                    // request (`cookie` crate's own behavior); without
                    // it, `assert_attempt_cookie_expired(.., "sui_id_fed_state")`
                    // below would have nothing to find.
                    format!(
                        "sui_id_fed_state=stale-pre-stage-12a-value; sui_id_fed_browser_binding={browser_binding}"
                    ),
                )
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("callback");
    Outcome {
        status: cb.status(),
        location: cb
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned(),
        session_cookie: extract_set_cookie(cb.headers(), "sui_id_session")
            .filter(|v| !v.is_empty()),
        pending_mfa_cookie: extract_set_cookie(cb.headers(), "sui_id_pending_mfa")
            .filter(|v| !v.is_empty()),
        headers: cb.headers().clone(),
    }
}

/// RFC 096-B1 stage 9 fix round, R1: the exact assertion that would have
/// caught the returned shape — a continuation cookie is present, scoped
/// `Path=/` (not `/auth/federated`, which `/admin/login/mfa` would never
/// receive), and alive (`Max-Age` present and not `0`).
fn assert_continuation_cookie_live(headers: &axum::http::HeaderMap, name: &str) {
    let set_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no Set-Cookie for {name} at all"));
    assert!(
        set_cookie.contains("Path=/;") || set_cookie.ends_with("Path=/"),
        "{name} not scoped Path=/: {set_cookie}"
    );
    assert!(
        !set_cookie.contains("Max-Age=0"),
        "{name} is expired, not live: {set_cookie}"
    );
    let value = set_cookie
        .strip_prefix(&format!("{name}="))
        .and_then(|rest| rest.split(';').next())
        .unwrap_or("");
    assert!(!value.is_empty(), "{name} has an empty value: {set_cookie}");
}

/// The raw value of a `Set-Cookie` line, for comparing against what the
/// row stored. Separate from `extract_set_cookie` only because this one
/// panics with the cookie's name rather than returning `None`, so a
/// missing cookie fails as a missing cookie and not as a digest mismatch.
fn continuation_cookie_value(headers: &axum::http::HeaderMap, name: &str) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.strip_prefix(&format!("{name}=")))
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_else(|| panic!("no Set-Cookie for {name} at all"))
        .to_owned()
}

/// The converse: the attempt's own callback-scoped cookies are expired on
/// this response, the same way every other terminal path already expires
/// them (`terminal()`, stage 6a) — included here so the test states both
/// halves of R1's finding: the old binding is gone, the new ones are live.
fn assert_attempt_cookie_expired(headers: &axum::http::HeaderMap, name: &str) {
    let set_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no Set-Cookie for {name} at all"));
    assert!(
        set_cookie.contains("Max-Age=0"),
        "{name} not expired: {set_cookie}"
    );
    assert!(
        set_cookie.contains("Path=/auth/federated"),
        "{name} removal carries no explicit Path=/auth/federated: {set_cookie}"
    );
}

async fn sessions_of(state: &AppState, user: UserId) -> i64 {
    scalar(
        state,
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{user}'"),
    )
    .await
}

fn assert_refused(o: &Outcome) {
    assert!(o.status.is_redirection(), "status {}", o.status);
    assert_eq!(o.location, SIGNIN_FAILED);
    assert!(o.session_cookie.is_none(), "no session cookie");
    assert!(o.pending_mfa_cookie.is_none(), "no pending-MFA cookie");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_active_linked_user_signs_in() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;

    let o = federated_signin(&state, &nonce_slot).await;
    // Release prep §A: `linked_user` is a plain `Role::User`, so with no
    // `next` the role-appropriate default is `/me/security`, not `/admin`
    // (which `can_read_admin()` would refuse this role on arrival anyway).
    assert_eq!(o.location, "/me/security");
    assert!(o.session_cookie.is_some(), "the harness reaches a session");
    assert_eq!(sessions_of(&state, user).await, 1);
}

/// RFC 096-B2 S2a Part D: the *stored* policy's `id_token_algs` decides,
/// never the config file. `linked_user`'s own `INSERT` stores `RS256`
/// (matching what [`mock_upstream`]'s token endpoint actually signs
/// with -- `sign_id_token`, `jsonwebtoken::Algorithm::RS256`); this test
/// configures the block's own `id_token_algs` to `ES256` instead, which
/// would refuse the real signature if the callback still read it from
/// config (`ES256` ∩ the upstream's advertised RS256 = empty). It does
/// not, so sign-in still succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_sign_in_uses_the_stored_algs_not_the_config_ones() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    {
        let mut cfg = (*state.config).clone();
        cfg.federation_providers
            .push(sui_id::config::FederationProviderConfig {
                slug: "up".into(),
                display_name: "Up".into(),
                issuer: issuer.clone(),
                client_id: "client".into(),
                client_secret_env: String::new(),
                scopes: "openid email".into(),
                provision_mode: "link_only".into(),
                enabled: true,
                allowed_origins: Vec::new(),
                // Deliberately wrong, and deliberately different from the
                // stored row's own `RS256` (`linked_user`'s INSERT) -- if
                // the callback still read this instead of the stored
                // policy, the real RS256 signature below would be refused.
                id_token_algs: vec!["ES256".into()],
            });
        state.config = std::sync::Arc::new(cfg);
    }
    let user = linked_user(&state, &issuer).await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_eq!(
        o.location, "/me/security",
        "the stored policy's RS256 must decide, not the config file's ES256"
    );
    assert!(o.session_cookie.is_some(), "the harness reaches a session");
    assert_eq!(sessions_of(&state, user).await, 1);
}

// ── Release prep §A: where a completed sign-in lands is role-appropriate,
// not unconditionally `/admin` ────────────────────────────────────────────

/// The existing-link direct path (no MFA), a plain `Role::User`: covered
/// again here, explicitly about the fix, even though
/// `fed_active_linked_user_signs_in` above already asserts the same
/// value as part of a different claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_link_non_admin_with_no_next_lands_on_me_security() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    linked_user_with_role(&state, &issuer, Role::User).await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_eq!(o.location, "/me/security");
}

/// The one scenario no other test proves: an existing-link user whose
/// role actually *can* read `/admin` still lands there with no `next` --
/// the fix narrows the default, it does not remove it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_link_admin_with_no_next_still_lands_on_admin() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    linked_user_with_role(&state, &issuer, Role::Admin).await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_eq!(o.location, "/admin");
}

/// A valid `next` still wins over the role-appropriate default, for a
/// plain `Role::User` -- the S5b fix this release does not touch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_link_non_admin_with_a_valid_next_is_not_overridden_by_the_default() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    linked_user_with_role(&state, &issuer, Role::User).await;

    let o = federated_signin_with_next(&state, &nonce_slot, "/oauth2/consent").await;
    assert_eq!(o.location, "/oauth2/consent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_user_with_mfa_gets_the_mfa_step_not_a_session() {
    let mut state = test_app();
    // RFC 155 D2: this test's own `COUNT(*)` assertions below are
    // table-wide, no actor filter -- the factor-bearing default's own
    // password+MFA login round trip would legitimately (and
    // correctly) add an `auth.login.password_ok_mfa_required` row of
    // its own, polluting them. This test's subject is the federated
    // user, not the bootstrap admin, so the no-factor fixture (no MFA
    // round trip at setup) keeps the counts clean.
    complete_setup_and_login_without_second_factor(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;
    exec(
        &state,
        format!(
            "INSERT INTO user_webauthn_credentials \
             (id, user_id, credential_id, passkey_enc, nickname, created_at) \
             VALUES ('{}', '{user}', X'0102', X'00', 'test', '2026-01-01T00:00:00Z')",
            uuid::Uuid::new_v4()
        ),
    )
    .await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_eq!(o.location, "/admin/login/mfa");
    assert!(o.session_cookie.is_none());
    assert!(o.pending_mfa_cookie.is_some());
    assert_eq!(sessions_of(&state, user).await, 0);

    // RFC 096-B1 stage 9, F02: fixes the status-quo bug on this exact
    // branch -- the attempt used to sit `exchanging` forever, since
    // nothing completed it. Now it completes, and exactly one durable
    // `federation_mfa_pending` row is recorded alongside the generic
    // pending-MFA row the harness's own `pending_mfa_cookie` assertion
    // above already covers.
    assert_eq!(
        scalar(&state, "SELECT COUNT(*) FROM federation_mfa_pending".into()).await,
        1,
        "exactly one federated MFA continuation row"
    );
    assert_eq!(
        scalar(
            &state,
            "SELECT COUNT(*) FROM federation_login_attempt WHERE status = 'completed'".into()
        )
        .await,
        1,
        "the attempt completes instead of being left exchanging"
    );

    // RFC 096-B1 stage 9, item 7: the legacy password event is replaced,
    // not duplicated -- no password was presented on this path.
    assert_eq!(
        scalar(
            &state,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.federation.mfa_required'".into()
        )
        .await,
        1,
        "the new, honest observation is recorded"
    );
    assert_eq!(
        scalar(
            &state,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.password_ok_mfa_required'"
                .into()
        )
        .await,
        0,
        "the legacy, factually wrong event is not"
    );

    // RFC 096-B1 stage 9 fix round, R1: the exact assertion that would
    // have caught the returned shape -- `browser_binding_sha256` must
    // commit to a value this response actually leaves the browser able
    // to present, not to `sui_id_fed_browser_binding`, which this same
    // response expires (and which is scoped away from the eventual
    // reader regardless).
    assert_continuation_cookie_live(&o.headers, "sui_id_fed_mfa_pending");
    assert_continuation_cookie_live(&o.headers, "sui_id_fed_mfa_csrf");
    assert_continuation_cookie_live(&o.headers, "sui_id_fed_mfa_browser_binding");
    assert_attempt_cookie_expired(&o.headers, "sui_id_fed_state");
    assert_attempt_cookie_expired(&o.headers, "sui_id_fed_browser_binding");

    // The *commitment*, which presentability alone does not give: each
    // binding column must hold the digest of the value this very response
    // hands the browser. The five assertions above prove a live, correctly
    // scoped cookie exists and a row exists -- separately. A handler that
    // minted one value for the cookie and passed a different one (or the
    // attempt's old digest) to F02 would satisfy every one of them and
    // still leave stage 10 unable to verify anything.
    for (cookie, column) in [
        ("sui_id_fed_mfa_browser_binding", "browser_binding_sha256"),
        ("sui_id_fed_mfa_csrf", "csrf_binding_sha256"),
    ] {
        let raw = continuation_cookie_value(&o.headers, cookie);
        let stored = scalar_text(
            &state,
            format!("SELECT lower(hex({column})) FROM federation_mfa_pending"),
        )
        .await;
        assert_eq!(
            stored,
            sui_id_core::tokens::sha256_hex(&raw),
            "{column} must be the SHA-256 of {cookie}'s own value"
        );
    }
}

/// `auth.federation.mfa_required`'s own audit row, through the real
/// federated sign-in path rather than a hand-built row: both of its
/// required attributes, `actor` and `target`, name the signed-in account.
#[tokio::test]
async fn fed_mfa_required_audit_row_names_the_account_and_provider() {
    let mut state = test_app();
    complete_setup_and_login_without_second_factor(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;
    exec(
        &state,
        format!(
            "INSERT INTO user_webauthn_credentials \
             (id, user_id, credential_id, passkey_enc, nickname, created_at) \
             VALUES ('{}', '{user}', X'0304', X'00', 'test', '2026-01-01T00:00:00Z')",
            uuid::Uuid::new_v4()
        ),
    )
    .await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_eq!(o.location, "/admin/login/mfa");

    let rows = sui_id_store::repos::audit::recent(&state.db, 10)
        .await
        .expect("recent");
    let row = rows
        .iter()
        .find(|r| r.action == "auth.federation.mfa_required")
        .expect("an auth.federation.mfa_required row");
    assert_eq!(row.actor, Some(user));
    assert_eq!(row.target.as_deref(), Some(user.to_string().as_str()));
    assert!(
        row.note
            .as_deref()
            .unwrap_or_default()
            .contains("provider_id="),
        "note: {:?}",
        row.note
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_mfa_read_error_gives_no_session() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;
    // Inject a storage failure into the MFA state read only.
    exec(
        &state,
        "ALTER TABLE user_totp RENAME TO user_totp_gone".into(),
    )
    .await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_refused(&o);
    assert_eq!(sessions_of(&state, user).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_disabled_user_gets_no_session() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;
    exec(
        &state,
        format!("UPDATE users SET is_disabled = 1 WHERE id = '{user}'"),
    )
    .await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_refused(&o);
    assert_eq!(sessions_of(&state, user).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_deleted_user_gets_no_session() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    let user = linked_user(&state, &issuer).await;
    exec(
        &state,
        format!("UPDATE users SET is_deleted = 1 WHERE id = '{user}'"),
    )
    .await;

    let o = federated_signin(&state, &nonce_slot).await;
    assert_refused(&o);
    assert_eq!(sessions_of(&state, user).await, 0);
}

async fn get_with_session(state: &AppState, uri: &str, session: &str) -> StatusCode {
    build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get")
        .status()
}

async fn refused_after(state: &AppState, session: &str, uri: &str, column: &str) {
    let id: SessionId = session.parse().expect("session id");
    let user = sui_id_store::repos::sessions::get(&state.db, id)
        .await
        .expect("session")
        .user_id;
    exec(
        state,
        format!("UPDATE users SET {column} = 1 WHERE id = '{user}'"),
    )
    .await;
    let status = get_with_session(state, uri, session).await;
    assert!(
        status.is_redirection() || status == StatusCode::UNAUTHORIZED,
        "{uri} after {column}: expected refusal, got {status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_existing_session_of_a_user_disabled_afterwards_is_refused_on_me_security() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    linked_user(&state, &issuer).await;
    let session = federated_signin(&state, &nonce_slot)
        .await
        .session_cookie
        .expect("session");
    // Both extractors: `CurrentUser` (the MFA tab) and `SessionContext`
    // (the step-up page) accept the session while the user is active.
    assert_eq!(
        get_with_session(&state, "/me/security/mfa", &session).await,
        StatusCode::OK
    );
    assert_eq!(
        get_with_session(&state, "/me/security/step-up", &session).await,
        StatusCode::OK
    );
    refused_after(&state, &session, "/me/security/mfa", "is_disabled").await;
    assert!(
        !get_with_session(&state, "/me/security/step-up", &session)
            .await
            .is_success()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_existing_session_of_a_user_deleted_afterwards_is_refused_on_me_security() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    state.http_client = std::sync::Arc::new(Some(super::tls_mock::federation_test_client(
        super::tls_mock::LoopbackFixtureResolver,
    )));
    let (issuer, nonce_slot) = mock_upstream().await;
    add_federation_provider_config(&mut state, &issuer);
    linked_user(&state, &issuer).await;
    let session = federated_signin(&state, &nonce_slot)
        .await
        .session_cookie
        .expect("session");
    refused_after(&state, &session, "/me/security/step-up", "is_deleted").await;
}
