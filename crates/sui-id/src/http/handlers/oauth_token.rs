//! HTTP handlers for the RFC 7662 introspection and RFC 7009
//! revocation endpoints.
//!
//! Both accept the request body as `application/x-www-form-urlencoded`
//! and authenticate the calling client via either HTTP Basic
//! (preferred) or `client_id` + `client_secret` form fields.

use crate::errors::HttpError;
use crate::handlers::AppStateExt;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sui_id_core::errors::CoreError;
use sui_id_store::registry::{
    self, ActorRequirement, AttributeSpec, AuditEventKind, AuditTarget, MustAttemptDescriptor,
    TargetRequirement,
};

/// RFC 094 M2b criterion 2 R1 (cycle J stage 10): this read's own
/// best-effort append now reports its own failure, via
/// [`sui_id_store::repos::audit::emit_must_attempt`], instead of discarding
/// it.
static AUDIT_TOKEN_INTROSPECT_DESCRIPTOR: MustAttemptDescriptor = MustAttemptDescriptor {
    kind: AuditEventKind::TokenIntrospect,
    name: "token.introspect",
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "kind",
        description: "the token's kind (access/refresh), when known",
        required: false,
        required_when: None,
    }],
};

/// RFC 094 M2b criterion 2 R1 and R2 (cycle J stage 10, T05): this
/// revocation's own best-effort append now reports its own failure, via
/// [`sui_id_store::repos::audit::emit_must_attempt`], instead of discarding
/// it. The revocation itself stays Class B — RFC 094 invariant 5 — only the
/// append's own silent failure is fixed.
static AUDIT_TOKEN_REVOKE_DESCRIPTOR: MustAttemptDescriptor = MustAttemptDescriptor {
    kind: AuditEventKind::TokenRevoke,
    name: "token.revoke",
    actor: ActorRequirement::None,
    target: TargetRequirement::Required,
    attributes: &[AttributeSpec {
        name: "token_type_hint",
        description: "the client's token_type_hint, if sent",
        required: false,
        required_when: None,
    }],
};

#[derive(Debug, Deserialize)]
pub struct IntrospectForm {
    pub token: SecretString,
    #[serde(default)]
    pub token_type_hint: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<SecretString>,
}

/// Wire format for `/oauth2/introspect` per RFC 7662 §2.2.
///
/// All fields except `active` are skipped on serialise when None;
/// when `active` is false, all the others must be omitted.
#[derive(Debug, Serialize)]
pub struct IntrospectionWire {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
}

pub async fn introspect(
    state_ext: AppStateExt,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let (client_id, client_secret) =
        client_credentials(&headers, &form.client_id, &form.client_secret)
            .ok_or_else(|| HttpError::oauth(CoreError::Unauthenticated))?;
    enforce_client_endpoint_rate_limits(&app, ip, &client_id)?;
    let cid = sui_id_core::oauth_token::authenticate_client(&app.db, &client_id, &client_secret)
        .await
        .map_err(HttpError::oauth)?;
    let resp = sui_id_core::oauth_token::introspect(
        &app.db,
        &app.clock,
        cid,
        form.token.expose_secret(),
        form.token_type_hint.as_deref(),
    )
    .await
    .map_err(HttpError::oauth)?;
    let wire = IntrospectionWire {
        active: resp.active,
        scope: resp.scope,
        client_id: resp.client_id,
        username: resp.username,
        token_type: resp.token_type,
        exp: resp.exp,
        iat: resp.iat,
        sub: resp.sub,
        aud: resp.aud,
        iss: resp.iss,
    };
    let mut attributes = registry::AuditAttributes::builder();
    if let Some(kind) = &resp.kind {
        attributes = attributes.attribute("kind", kind.to_string());
    }
    let _ = sui_id_store::repos::audit::emit_must_attempt(
        &app.db,
        &AUDIT_TOKEN_INTROSPECT_DESCRIPTOR,
        app.clock.now(),
        None,
        Some(AuditTarget(cid.to_string())),
        if resp.active { "active" } else { "inactive" },
        attributes.build(),
    )
    .await;
    Ok(Json(wire).into_response())
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: SecretString,
    #[serde(default)]
    pub token_type_hint: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<SecretString>,
}

pub async fn revoke(
    state_ext: AppStateExt,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let (client_id, client_secret) =
        client_credentials(&headers, &form.client_id, &form.client_secret)
            .ok_or_else(|| HttpError::oauth(CoreError::Unauthenticated))?;
    enforce_client_endpoint_rate_limits(&app, ip, &client_id)?;
    let cid = sui_id_core::oauth_token::authenticate_client(&app.db, &client_id, &client_secret)
        .await
        .map_err(HttpError::oauth)?;
    sui_id_core::oauth_token::revoke(
        &app.db,
        &app.clock,
        cid,
        form.token.expose_secret(),
        form.token_type_hint.as_deref(),
    )
    .await
    .map_err(HttpError::oauth)?;
    let mut attributes = registry::AuditAttributes::builder();
    if let Some(hint) = &form.token_type_hint {
        attributes = attributes.attribute("token_type_hint", hint.clone());
    }
    let _ = sui_id_store::repos::audit::emit_must_attempt(
        &app.db,
        &AUDIT_TOKEN_REVOKE_DESCRIPTOR,
        app.clock.now(),
        None,
        Some(AuditTarget(cid.to_string())),
        "ok",
        attributes.build(),
    )
    .await;
    // RFC 7009 §2.2: 200 OK with empty body.
    Ok(StatusCode::OK.into_response())
}

/// RFC 123 D1/D2: both buckets, checked immediately after credential
/// extraction and before `authenticate_client` — the one expensive step.
/// Per-IP first, then per-claimed-client-id; a caller tripping either is
/// refused before Argon2 ever runs. Neither requires the claimed `client_id`
/// to be verified first — see `ratelimit`'s module doc.
fn enforce_client_endpoint_rate_limits(
    app: &crate::state::AppState,
    ip: std::net::IpAddr,
    client_id: &str,
) -> Result<(), HttpError> {
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::IntrospectRevoke,
        ip,
        crate::handlers::ErrorAs::OAuth,
    )?;
    crate::handlers::enforce_client_rate_limit(
        &app.limiters.introspect_revoke_client,
        &app.clock,
        "introspect_revoke",
        client_id,
    )
}

/// Pull the client credentials from either an HTTP Basic header or
/// the form body (RFC 6749 §2.3.1 calls Basic preferred; we accept
/// both for ergonomic reasons).
fn client_credentials(
    headers: &HeaderMap,
    form_client_id: &Option<String>,
    form_client_secret: &Option<SecretString>,
) -> Option<(String, String)> {
    if let Some((id, secret)) = crate::handlers::oidc::parse_basic_auth(headers) {
        return Some((id, secret));
    }
    match (form_client_id, form_client_secret) {
        (Some(i), Some(s)) => Some((i.clone(), s.expose_secret().to_owned())),
        _ => None,
    }
}
