//! RFC 152 D6 (Q8): discovery's `claims_supported` and the three
//! `*_parameter_supported` fields.
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

use axum::body::Body;
use axum::http::{Method, Request};
use sui_id::build_router;
use tower::ServiceExt;

use super::common::*;

async fn discovery_json(state: &sui_id::AppState) -> serde_json::Value {
    let router = build_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("discovery");
    let bytes = read_body(resp.into_body()).await;
    serde_json::from_slice(&bytes).expect("json")
}

/// p2: `claims_supported` is exactly the union of every field
/// `IdTokenClaims` and `UserInfo` can serialize, with every optional
/// one present — not a hand-maintained list that can drift from
/// either struct unnoticed.
#[tokio::test]
async fn claims_supported_equals_the_serialized_claims_union() {
    let id_token_claims = sui_id_core::tokens::IdTokenClaims {
        iss: "https://sui-id.test".into(),
        sub: "sub".into(),
        aud: "aud".into(),
        iat: 0,
        exp: 0,
        nonce: Some("n".into()),
        jti: "jti".into(),
        acr: Some("1".into()),
        amr: Some(vec!["pwd".into()]),
        auth_time: 0,
        email: Some("a@b.test".into()),
        email_verified: Some(false),
    };
    let user_info = sui_id::handlers::oidc::UserInfo {
        sub: "sub".into(),
        preferred_username: Some("alice".into()),
        name: Some("Alice".into()),
        email: Some("a@b.test".into()),
        email_verified: Some(false),
    };

    let id_token_keys = serde_json::to_value(&id_token_claims)
        .expect("serialize IdTokenClaims")
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let user_info_keys = serde_json::to_value(&user_info)
        .expect("serialize UserInfo")
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let union: std::collections::BTreeSet<String> =
        id_token_keys.union(&user_info_keys).cloned().collect();

    let state = test_app();
    let json = discovery_json(&state).await;
    let advertised: std::collections::BTreeSet<String> = json["claims_supported"]
        .as_array()
        .expect("claims_supported")
        .iter()
        .map(|v| v.as_str().expect("string").to_owned())
        .collect();

    assert_eq!(
        advertised, union,
        "claims_supported must equal the union of every claim either struct can serialize"
    );
}

/// p3: the three `*_parameter_supported` fields are all `false` —
/// sui-id accepts none of `claims`, `request`, or `request_uri`.
#[tokio::test]
async fn the_three_unsupported_parameter_fields_are_all_false() {
    let state = test_app();
    let json = discovery_json(&state).await;
    assert_eq!(json["claims_parameter_supported"].as_bool(), Some(false));
    assert_eq!(json["request_parameter_supported"].as_bool(), Some(false));
    assert_eq!(
        json["request_uri_parameter_supported"].as_bool(),
        Some(false)
    );
}
