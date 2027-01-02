//! WebAuthn / passkey use cases.
//!
//! Wraps the `webauthn-rs` crate (the safe, high-level wrapper) into
//! sui-id's storage layer.
//!
//! Two ceremonies, mirroring the WebAuthn spec:
//!
//! 1. **Registration.** A logged-in user enrols a new passkey.
//!
//!    `start_registration` calls `webauthn-rs::start_passkey_registration`,
//!    serialises the in-progress state to a `webauthn_pending` row, and
//!    returns the `CreationChallengeResponse` JSON for the browser.
//!    `finish_registration` consumes the row and the browser-supplied
//!    `RegisterPublicKeyCredential`, lets webauthn-rs verify, and
//!    persists the resulting `Passkey` sealed under the master key.
//!
//! 2. **Authentication.** Same pattern, with
//!    `start_passkey_authentication` and `finish_passkey_authentication`.
//!    On success the matching credential's signature counter is updated
//!    and a session is promoted (the bin layer wraps this together with
//!    the pending-MFA cookie flow).

use crate::errors::{CoreError, CoreResult};
use crate::time::SharedClock;
use chrono::Duration;
use sui_id_shared::ids::{SessionId, UserId, WebauthnCredentialId, WebauthnPendingId};
use sui_id_store::Database;
use sui_id_store::models::{UserWebauthnCredentialRow, WebauthnPendingKind, WebauthnPendingRow};
use sui_id_store::repos::{user_webauthn_credentials, users, webauthn_pending};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

/// RFC 108 C7: whether `issuer_url` could ever pass [`build`]'s own
/// checks -- the single source of truth both the passkeys page's own
/// "can you register one here" banner and its register-start route
/// read, so neither can drift from what `build` actually accepts.
pub fn origin_eligible(issuer_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(issuer_url) else {
        return false;
    };
    if matches!(
        parsed.host(),
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_))
    ) {
        return false;
    }
    matches!(
        (parsed.scheme(), parsed.host_str()),
        ("https", Some(_)) | ("http", Some("localhost"))
    )
}

/// Build a `Webauthn` instance from a sui-id issuer URL.
///
/// `issuer_url` is the URL the operator advertises in `iss` (taken from
/// the `Config::server.public_url`). The WebAuthn `rp_origin` must
/// match the browser's `window.location.origin` at challenge time —
/// scheme, host, and port. `rp_id` is the bare host.
///
/// # Transport enforcement (RFC 011)
///
/// The WebAuthn spec requires ceremonies to run over HTTPS or on
/// `localhost` HTTP. The browser enforces this on its side; sui-id
/// additionally enforces it here so a misconfigured deployment fails
/// fast at startup with a clear error, matching the project's
/// fail-loud-at-startup posture for other config invariants.
///
/// Accepted combinations:
/// - `https://` with any host that is a real hostname, not a bare IP
///   address (RFC 108 C7: a relying-party id must be a domain string --
///   `127.0.0.1` and `::1` were accepted here, then rejected two lines
///   later inside `WebauthnBuilder`, surfacing as an opaque 500)
/// - `http://` with `localhost`
pub async fn build(issuer_url: &str) -> CoreResult<Webauthn> {
    let parsed = url::Url::parse(issuer_url).map_err(|_| CoreError::Internal)?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().ok_or(CoreError::Internal)?;

    // RFC 108 C7: a WebAuthn relying-party id must be a registrable
    // domain string -- never a bare IP address, under any scheme. Catch
    // this here, with a clear reason, instead of letting it reach
    // `WebauthnBuilder::new` below and surface as a generic internal
    // error.
    if matches!(
        parsed.host(),
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_))
    ) {
        return Err(CoreError::ConfigError(format!(
            "WebAuthn's relying-party id cannot be a bare IP address ({host}); \
             use http://localhost instead of an IP address for local development"
        )));
    }
    // Server-enforced WebAuthn transport invariant.
    // Spec requirement: WebAuthn must run over HTTPS or http on localhost.
    let is_localhost = host == "localhost";
    if scheme != "https" && !(scheme == "http" && is_localhost) {
        return Err(CoreError::ConfigError(format!(
            "WebAuthn requires https, or http on localhost; \
             got {scheme}://{host} — update server.public_url to an https URL \
             (or use http://localhost for local development)"
        )));
    }

    let rp_id = host.to_owned();
    // Trim trailing slash; webauthn-rs is strict on origin formatting.
    let mut origin_str = format!("{scheme}://{host}");
    if let Some(port) = parsed.port() {
        origin_str.push_str(&format!(":{port}"));
    }
    let origin = url::Url::parse(&origin_str).map_err(|_| CoreError::Internal)?;
    let builder = WebauthnBuilder::new(&rp_id, &origin).map_err(|_| CoreError::Internal)?;
    let builder = builder.rp_name("sui-id");
    builder.build().map_err(|_| CoreError::Internal)
}

const PENDING_TTL_SECS: i64 = 5 * 60;

// ---------- registration ----------

pub struct RegistrationStart {
    /// JSON the browser passes to `navigator.credentials.create()`.
    pub challenge_json: String,
    /// Cookie value the caller hands to the user. Maps to the
    /// `webauthn_pending` row.
    pub pending_id: WebauthnPendingId,
}

pub async fn start_registration(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    user_id: UserId,
) -> CoreResult<RegistrationStart> {
    let webauthn = build(issuer_url).await?;
    let user = users::get(db, user_id).await.map_err(|e| match e {
        sui_id_store::StoreError::NotFound => CoreError::NotFound,
        other => CoreError::from(other),
    })?;
    let display = user
        .display_name
        .clone()
        .unwrap_or_else(|| user.username.clone());
    // Exclude credentials this user has already registered, so a
    // second-attempt scan from the same authenticator gets a useful
    // error rather than a duplicate.
    let exclude: Vec<webauthn_rs::prelude::CredentialID> =
        user_webauthn_credentials::list_for_user(db, user_id)
            .await?
            .into_iter()
            .map(|c| webauthn_rs::prelude::CredentialID::from(c.credential_id))
            .collect();
    let exclude = if exclude.is_empty() {
        None
    } else {
        Some(exclude)
    };
    let (ccr, reg_state) = webauthn
        .start_passkey_registration(user.user_uuid, &user.username, &display, exclude)
        .map_err(|_| CoreError::Internal)?;
    let state_json = serde_json::to_string(&reg_state).map_err(|_| CoreError::Internal)?;
    let now = clock.now();
    let pending = WebauthnPendingRow {
        id: WebauthnPendingId::new(),
        kind: WebauthnPendingKind::Register,
        user_id: Some(user_id),
        state_json,
        expires_at: now + Duration::seconds(PENDING_TTL_SECS),
        created_at: now,
    };
    webauthn_pending::insert(db, &pending).await?;
    let challenge_json = serde_json::to_string(&ccr).map_err(|_| CoreError::Internal)?;
    Ok(RegistrationStart {
        challenge_json,
        pending_id: pending.id,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn finish_registration(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    pending_id: WebauthnPendingId,
    user_id: UserId,
    session_id: SessionId,
    nickname: &str,
    credential: &RegisterPublicKeyCredential,
) -> CoreResult<UserWebauthnCredentialRow> {
    let webauthn = build(issuer_url).await?;
    let pending = webauthn_pending::get(db, pending_id)
        .await?
        .ok_or(CoreError::Unauthenticated)?;
    if pending.expires_at < clock.now()
        || pending.kind != WebauthnPendingKind::Register
        || pending.user_id != Some(user_id)
    {
        let _ = webauthn_pending::delete(db, pending_id).await;
        return Err(CoreError::Unauthenticated);
    }
    let reg_state: PasskeyRegistration =
        serde_json::from_str(&pending.state_json).map_err(|_| CoreError::Internal)?;
    let passkey = webauthn
        .finish_passkey_registration(credential, &reg_state)
        .map_err(|_| CoreError::BadRequest("WebAuthn registration verification failed".into()))?;
    // `CredentialID` is `Vec<u8>` itself as of `webauthn-rs` 0.6 (it was a
    // wrapper type with its own unambiguous `AsRef<[u8]>` in 0.5) -- plain
    // `.clone()`, not `.as_ref().to_vec()`, which is now ambiguous between
    // `Vec<u8>`'s own `AsRef<[u8]>` and `AsRef<Vec<u8>>` impls.
    let credential_id_bytes: Vec<u8> = passkey.cred_id().clone();
    let passkey_json = serde_json::to_vec(&passkey).map_err(|_| CoreError::Internal)?;
    let now = clock.now();
    let nickname = if nickname.trim().is_empty() {
        "Passkey".to_string()
    } else {
        nickname.trim().to_string()
    };
    let row = UserWebauthnCredentialRow {
        id: WebauthnCredentialId::new(),
        user_id,
        credential_id: credential_id_bytes,
        passkey_enc: user_webauthn_credentials::seal_passkey(db, &passkey_json)?,
        nickname,
        created_at: now,
        last_used_at: None,
    };
    // U15 (RFC 102 B7): the credential and `auth.mfa.factor_added` commit
    // together. `0.99.0` stage 1 (B4): `session_id` is re-checked for
    // freshness inside that same transaction.
    sui_id_store::commands::register_passkey(db, session_id, row.clone(), now).await?;
    let _ = webauthn_pending::delete(db, pending_id).await;
    Ok(row)
}

// ---------- authentication ----------

pub struct AuthenticationStart {
    pub challenge_json: String,
    pub pending_id: WebauthnPendingId,
}

/// Begin a passkey assertion ceremony for `user_id`. `kind` is the flow the
/// ceremony belongs to — `Authenticate` for the sign-in second factor,
/// `StepUp` for a step-up — and is written once, when the row is created
/// (RFC 102 B-F5: no later kind swap).
pub async fn start_authentication(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    user_id: UserId,
    kind: WebauthnPendingKind,
) -> CoreResult<AuthenticationStart> {
    let webauthn = build(issuer_url).await?;
    let creds = user_webauthn_credentials::list_for_user(db, user_id).await?;
    if creds.is_empty() {
        return Err(CoreError::BadRequest(
            "no WebAuthn credentials enrolled for this user".into(),
        ));
    }
    let mut passkeys: Vec<Passkey> = Vec::with_capacity(creds.len());
    for c in &creds {
        let blob = user_webauthn_credentials::decrypt_passkey(db, c).await?;
        let pk: Passkey = serde_json::from_slice(&blob).map_err(|_| CoreError::Internal)?;
        passkeys.push(pk);
    }
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|_| CoreError::Internal)?;
    let state_json = serde_json::to_string(&auth_state).map_err(|_| CoreError::Internal)?;
    let now = clock.now();
    let pending = WebauthnPendingRow {
        id: WebauthnPendingId::new(),
        kind,
        user_id: Some(user_id),
        state_json,
        expires_at: now + Duration::seconds(PENDING_TTL_SECS),
        created_at: now,
    };
    webauthn_pending::insert(db, &pending).await?;
    let challenge_json = serde_json::to_string(&rcr).map_err(|_| CoreError::Internal)?;
    Ok(AuthenticationStart {
        challenge_json,
        pending_id: pending.id,
    })
}

/// Verify a passkey assertion against the ceremony `pending_id`, which must
/// be of `expected_kind` (RFC 102 B-F5), belong to `expected_user_id` and
/// be unexpired.
///
/// - A ceremony of another kind, or of another user, is refused **before**
///   its state is read, and the row is left in place for the flow that
///   owns it.
/// - An expired ceremony is deleted and refused.
/// - On success the credential's signature counter is updated (U29). An
///   `Authenticate` ceremony is consumed here, as the sign-in path always
///   has been; a `StepUp` ceremony is left for L05, which consumes it in
///   the same transaction as the freshness and its event.
pub async fn finish_authentication(
    db: &Database,
    clock: &SharedClock,
    issuer_url: &str,
    pending_id: WebauthnPendingId,
    expected_user_id: UserId,
    expected_kind: WebauthnPendingKind,
    credential: &PublicKeyCredential,
) -> CoreResult<()> {
    let webauthn = build(issuer_url).await?;
    let pending = webauthn_pending::get(db, pending_id)
        .await?
        .ok_or(CoreError::Unauthenticated)?;
    if pending.kind != expected_kind || pending.user_id != Some(expected_user_id) {
        return Err(CoreError::Unauthenticated);
    }
    if pending.expires_at < clock.now() {
        let _ = webauthn_pending::delete(db, pending_id).await;
        return Err(CoreError::Unauthenticated);
    }
    let auth_state: PasskeyAuthentication =
        serde_json::from_str(&pending.state_json).map_err(|_| CoreError::Internal)?;
    let result = webauthn
        .finish_passkey_authentication(credential, &auth_state)
        .map_err(|_| CoreError::Unauthenticated)?;

    // Update the matching credential's stored passkey blob (for the
    // signature counter, in particular) and bump last_used_at.
    let row = user_webauthn_credentials::find_by_credential_id(db, result.cred_id().as_ref())
        .await?
        .ok_or(CoreError::Unauthenticated)?;
    if row.user_id != expected_user_id {
        // The credential id points at a different user — protocol
        // violation or attempted impersonation. Refuse.
        return Err(CoreError::Unauthenticated);
    }
    let mut passkey: Passkey = {
        let blob = user_webauthn_credentials::decrypt_passkey(db, &row).await?;
        serde_json::from_slice(&blob).map_err(|_| CoreError::Internal)?
    };
    let _changed = passkey.update_credential(&result);
    let new_blob = serde_json::to_vec(&passkey).map_err(|_| CoreError::Internal)?;
    user_webauthn_credentials::update_passkey(db, row.id, &new_blob).await?;
    if expected_kind != WebauthnPendingKind::StepUp {
        let _ = webauthn_pending::delete(db, pending_id).await;
    }
    Ok(())
}

// ---------- listing / management ----------

pub struct CredentialDescriptor {
    pub id: WebauthnCredentialId,
    pub nickname: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub async fn list_for_user(
    db: &Database,
    user_id: UserId,
) -> CoreResult<Vec<CredentialDescriptor>> {
    Ok(user_webauthn_credentials::list_for_user(db, user_id)
        .await?
        .into_iter()
        .map(|r| CredentialDescriptor {
            id: r.id,
            nickname: r.nickname,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        })
        .collect())
}

/// Delete a passkey (cycle I stage 2, U16: the sealed
/// `auth.mfa.factor_removed` command, `method = webauthn`). `0.99.0`
/// stage 1 (B4): `session_id` is re-checked for freshness inside the
/// command's own transaction.
pub async fn delete(
    db: &Database,
    clock: &SharedClock,
    user_id: UserId,
    session_id: SessionId,
    credential_id: WebauthnCredentialId,
) -> CoreResult<()> {
    sui_id_store::commands::delete_passkey(db, user_id, session_id, credential_id, clock.now())
        .await
        .map_err(|e| match e {
            sui_id_store::StoreError::NotFound => CoreError::NotFound,
            other => CoreError::from(other),
        })?;
    Ok(())
}

/// Rename a passkey (cycle I stage 2, U17: the sealed
/// `auth.mfa.factor_renamed` command). Added this stage — no core-layer
/// function existed before it; the handler called the repo's bare
/// `UPDATE` directly, with no audit coverage under any name.
pub async fn rename(
    db: &Database,
    user_id: UserId,
    credential_id: String,
    new_nickname: String,
) -> CoreResult<()> {
    sui_id_store::commands::rename_passkey(db, user_id, credential_id, new_nickname)
        .await
        .map_err(|e| match e {
            sui_id_store::StoreError::NotFound => CoreError::NotFound,
            other => CoreError::from(other),
        })?;
    Ok(())
}

/// True if the user has at least one passkey registered.
pub async fn has_credentials(db: &Database, user_id: UserId) -> CoreResult<bool> {
    Ok(user_webauthn_credentials::count_for_user(db, user_id).await? > 0)
}

#[cfg(test)]
#[path = "webauthn/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "webauthn/integration_tests.rs"]
mod integration_tests;
