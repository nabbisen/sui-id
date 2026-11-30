//! RFC 152 D3 (Q6c): `prompt=select_account`'s two-choice page.
//!
//! Two sealed values, the same HMAC-SHA256-under-its-own-label
//! construction [`crate::consent_state`] already established, each
//! under its own label:
//!
//! - **The cookie** (`seal_cookie`/`open_cookie`): the request the
//!   choice page was rendered for, bound to the session, read back by
//!   `POST /oauth2/select_account` — structurally identical to
//!   `consent_state`'s own cookie.
//! - **The chosen marker** (`seal_chosen`/`open_chosen`): carried in
//!   `next` as [`CHOSEN_QUERY_PARAM`] after *Continue*, also bound to
//!   the session, for [`CHOSEN_LIFETIME_SECS`] — `authorize` honours
//!   it to skip the page a second time for the exact same request.
//!
//! Both carry [`SelectAccountRequest`] and nothing that identifies a
//! user beyond the session itself — the session that opens either
//! value is what the decision was made for.

use axum_extra::extract::cookie::{Cookie, SameSite};
use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sui_id_shared::ids::SessionId;
use sui_id_store::crypto::MasterKey;

/// Name of the cookie.
pub const COOKIE: &str = "sui_id_select_account";

/// The only path the browser sends the cookie to.
pub const COOKIE_PATH: &str = "/oauth2/select_account";

/// How long an issued cookie value verifies, in seconds.
pub const LIFETIME_SECS: i64 = 300;

/// Name of the chosen-marker query parameter.
pub const CHOSEN_QUERY_PARAM: &str = "sui_id_chosen";

/// How long an issued chosen marker verifies, in seconds.
pub const CHOSEN_LIFETIME_SECS: i64 = 300;

const COOKIE_KEY_LABEL: &[u8] = b"sui-id/select-account-state/v1";
const CHOSEN_KEY_LABEL: &[u8] = b"sui-id/select-account-chosen/v1";

type HmacSha256 = Hmac<Sha256>;

/// The authorization request the choice page was rendered for, or that
/// a chosen marker answers. Nothing here identifies a user — both come
/// from the session that opens the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectAccountRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    /// The original request's own `prompt`, carried so `POST
    /// /oauth2/select_account` can tell whether *Continue* must also
    /// re-authenticate (`select_account login`, Q6c item 6) without
    /// re-parsing it from anywhere else.
    pub prompt: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    exp: i64,
    req: SelectAccountRequest,
}

fn mac(key: &MasterKey, label: &[u8], session: SessionId) -> HmacSha256 {
    #[allow(clippy::expect_used)]
    let mut kdf = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    kdf.update(label);
    let subkey = kdf.finalize().into_bytes();
    #[allow(clippy::expect_used)]
    let mut mac = HmacSha256::new_from_slice(&subkey).expect("HMAC accepts any key length");
    let session = session.to_string();
    mac.update(&(session.len() as u64).to_be_bytes());
    mac.update(session.as_bytes());
    mac
}

fn seal_with(
    key: &MasterKey,
    label: &[u8],
    session: SessionId,
    now: i64,
    lifetime_secs: i64,
    req: &SelectAccountRequest,
) -> String {
    let payload = Payload {
        exp: now + lifetime_secs,
        req: req.clone(),
    };
    #[allow(clippy::expect_used)]
    let json = serde_json::to_vec(&payload).expect("select_account payload serialises");
    let body = Base64UrlUnpadded::encode_string(&json);
    let mut m = mac(key, label, session);
    m.update(body.as_bytes());
    let tag = Base64UrlUnpadded::encode_string(&m.finalize().into_bytes());
    format!("{body}.{tag}")
}

fn open_with(
    key: &MasterKey,
    label: &[u8],
    session: SessionId,
    now: i64,
    value: &str,
) -> Option<SelectAccountRequest> {
    let (body, tag) = value.split_once('.')?;
    let tag = Base64UrlUnpadded::decode_vec(tag).ok()?;
    let mut m = mac(key, label, session);
    m.update(body.as_bytes());
    m.verify_slice(&tag).ok()?;
    let json = Base64UrlUnpadded::decode_vec(body).ok()?;
    let payload: Payload = serde_json::from_slice(&json).ok()?;
    if now > payload.exp {
        return None;
    }
    Some(payload.req)
}

/// The `Set-Cookie` that carries `value`: scoped to [`COOKIE_PATH`], out
/// of script's reach, `Secure` under the operator's `cookie_secure`,
/// and gone after [`LIFETIME_SECS`] whether or not the server is asked.
pub fn cookie<'a>(value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(COOKIE, value);
    c.set_path(COOKIE_PATH);
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_max_age(cookie::time::Duration::seconds(LIFETIME_SECS));
    c
}

/// The `Set-Cookie` that removes the cookie, at the path it was set for.
pub fn cleared<'a>(secure: bool) -> Cookie<'a> {
    let mut c = cookie(String::new(), secure);
    c.set_max_age(cookie::time::Duration::seconds(0));
    c
}

/// Produce the cookie's value for `req`, bound to `session`.
pub fn seal_cookie(
    key: &MasterKey,
    session: SessionId,
    now: i64,
    req: &SelectAccountRequest,
) -> String {
    seal_with(key, COOKIE_KEY_LABEL, session, now, LIFETIME_SECS, req)
}

/// The request in `value`, if it was produced by [`seal_cookie`] under
/// this key for this `session` and has not expired at `now`.
pub fn open_cookie(
    key: &MasterKey,
    session: SessionId,
    now: i64,
    value: &str,
) -> Option<SelectAccountRequest> {
    open_with(key, COOKIE_KEY_LABEL, session, now, value)
}

/// Produce the chosen marker's value for `req`, bound to `session`.
pub fn seal_chosen(
    key: &MasterKey,
    session: SessionId,
    now: i64,
    req: &SelectAccountRequest,
) -> String {
    seal_with(
        key,
        CHOSEN_KEY_LABEL,
        session,
        now,
        CHOSEN_LIFETIME_SECS,
        req,
    )
}

/// The request in `value`, if it was produced by [`seal_chosen`] under
/// this key for this `session` and has not expired at `now`.
pub fn open_chosen(
    key: &MasterKey,
    session: SessionId,
    now: i64,
    value: &str,
) -> Option<SelectAccountRequest> {
    open_with(key, CHOSEN_KEY_LABEL, session, now, value)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "select_account_state/tests.rs"]
mod tests;
