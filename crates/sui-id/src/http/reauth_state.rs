//! The re-authentication marker `prompt=login` and `max_age` need (RFC 152
//! D1/D2, Q6).
//!
//! `prompt=login` or an exceeded `max_age` means `/oauth2/authorize` must
//! see a sign-in that happened at or after some moment `T`. Rather than loop
//! ("sign in, come back, still not fresh enough, sign in again, ..."),
//! `authorize` records `T` the first time it decides a fresh sign-in is
//! needed, and carries it — sealed, so the browser cannot forge or alter it
//! — through the sign-in it sends the user to and back into the authorize
//! URL it builds for `next`, as the query parameter [`QUERY_PARAM`].
//!
//! **Not bound to a session, unlike [`crate::consent_state`].** The sign-in
//! this marker survives *replaces* whatever session the browser held (RFC
//! 152 D2's own "one browser never holds two sessions" rule) — binding the
//! marker to a session that is about to be revoked would make it unopenable
//! by the time it matters.
//!
//! Three properties, the same shape `consent_state` already established:
//! - **It carries only the request, and the moment `T`.** No identity.
//! - **It is integrity-protected**, under its own labelled subkey of the
//!   master key — a value that does not verify is not parsed.
//! - **It expires** ([`LIFETIME_SECS`]) and must match the request it is
//!   presented against, field for field (checked by the caller, which holds
//!   both the opened [`ReauthRequest`] and the live query to compare).

use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sui_id_store::crypto::MasterKey;

/// Name of the query parameter the marker travels in.
pub const QUERY_PARAM: &str = "sui_id_reauth";

/// How long an issued marker verifies, in seconds.
pub const LIFETIME_SECS: i64 = 600;

/// Domain-separation label for the derived key. Changing it invalidates
/// every marker in flight, which only costs a user one restart of the
/// sign-in they were already mid-way through.
const KEY_LABEL: &[u8] = b"sui-id/reauth-state/v1";

type HmacSha256 = Hmac<Sha256>;

/// The authorization request a re-authentication marker was issued for.
/// Nothing here identifies a user — the fields are exactly what
/// `authorize` needs to confirm, on return, that this marker answers
/// *this* request and not some other one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    /// RFC 152 D3 (Q6c) item 6, `select_account login` only: the user
    /// the sign-in that answers this marker must be for. `None` for an
    /// ordinary `prompt=login`/`max_age` marker, which accepts whoever
    /// signs in.
    #[serde(default)]
    pub expect_user_id: Option<String>,
}

impl ReauthRequest {
    /// Whether `self` (freshly built from the current query) names the
    /// same OAuth request as `opened` (read back out of a marker) —
    /// deliberately *not* `expect_user_id`, which the caller cannot
    /// know in advance: it is read back from `opened`, never compared
    /// against anything the current request would supply.
    pub fn matches_request(&self, opened: &ReauthRequest) -> bool {
        self.client_id == opened.client_id
            && self.redirect_uri == opened.redirect_uri
            && self.state == opened.state
            && self.nonce == opened.nonce
            && self.code_challenge == opened.code_challenge
    }
}

#[derive(Serialize, Deserialize)]
struct Payload {
    /// The instant `T`, in microseconds since the epoch: a sign-in at or
    /// after it satisfies the request. Whole seconds would let a sign-in
    /// made earlier in the same second satisfy it.
    t_us: i64,
    /// Unix time after which the marker does not verify.
    exp: i64,
    req: ReauthRequest,
}

fn mac(key: &MasterKey) -> HmacSha256 {
    // The key for this purpose is a PRF of the master key under a label, so
    // the master key itself never keys a MAC directly and no other purpose
    // can produce the same key (the same construction `consent_state` uses).
    #[allow(clippy::expect_used)]
    let mut kdf = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    kdf.update(KEY_LABEL);
    let subkey = kdf.finalize().into_bytes();
    #[allow(clippy::expect_used)]
    HmacSha256::new_from_slice(&subkey).expect("HMAC accepts any key length")
}

/// Produce the marker's value for `req`, recording `t` as the instant a
/// sign-in must be at or after, valid from `now` for [`LIFETIME_SECS`].
pub fn seal(key: &MasterKey, t: DateTime<Utc>, now: DateTime<Utc>, req: &ReauthRequest) -> String {
    let payload = Payload {
        t_us: t.timestamp_micros(),
        exp: now.timestamp() + LIFETIME_SECS,
        req: req.clone(),
    };
    // Serialising plain strings, options and integers cannot fail.
    #[allow(clippy::expect_used)]
    let json = serde_json::to_vec(&payload).expect("reauth payload serialises");
    let body = Base64UrlUnpadded::encode_string(&json);
    let mut m = mac(key);
    m.update(body.as_bytes());
    let tag = Base64UrlUnpadded::encode_string(&m.finalize().into_bytes());
    format!("{body}.{tag}")
}

/// The `(t, request)` `value` was sealed with, if it verifies under this
/// key and has not expired at `now`. Anything else is `None`, and nothing
/// in a value that fails verification is parsed. The caller still has to
/// check the request matches the one presented — this function only
/// proves the value is genuine and current.
pub fn open(
    key: &MasterKey,
    now: DateTime<Utc>,
    value: &str,
) -> Option<(DateTime<Utc>, ReauthRequest)> {
    let (body, tag) = value.split_once('.')?;
    let tag = Base64UrlUnpadded::decode_vec(tag).ok()?;
    let mut m = mac(key);
    m.update(body.as_bytes());
    // `verify_slice` compares in constant time.
    m.verify_slice(&tag).ok()?;
    let json = Base64UrlUnpadded::decode_vec(body).ok()?;
    let payload: Payload = serde_json::from_slice(&json).ok()?;
    if now.timestamp() > payload.exp {
        return None;
    }
    Some((DateTime::from_timestamp_micros(payload.t_us)?, payload.req))
}

/// Whether `next` (a same-site path, as `authorize`'s own `send_to_login`
/// builds it) carries an unexpired [`QUERY_PARAM`] marker that opens
/// under `key` (RFC 152 Q6b §3). Used by `federated_start` to decide
/// whether *this* federated sign-in should ask the upstream provider for
/// a fresh one — not whether the marker matches `next`'s own request,
/// which is `authorize`'s own check on return, not this one's to repeat.
pub fn requested_in(key: &MasterKey, now: DateTime<Utc>, next: &str) -> bool {
    let Ok(parsed) = url::Url::parse(&format!("https://localhost{next}")) else {
        return false;
    };
    let Some((_, value)) = parsed.query_pairs().find(|(k, _)| k == QUERY_PARAM) else {
        return false;
    };
    open(key, now, &value).is_some()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "reauth_state/tests.rs"]
mod tests;
