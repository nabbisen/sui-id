//! A minimal software WebAuthn authenticator (RFC 153 R6 fix round,
//! H4): one P-256 key pair that can answer both a registration and
//! any later authentication ceremony, building the real
//! attestationObject/authenticatorData CBOR and signing the real
//! assertion -- the only way to drive a passkey sign-in (E4) through
//! the real routes end to end, rather than inserting a credential row
//! directly (the pattern every other passkey-adjacent test in this
//! suite uses, since until now nothing needed a real ceremony).
//!
//! Not a test module itself -- a helper, like `common.rs`.

#![allow(dead_code)]

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use serde_cbor_2::Value as Cbor;
use std::collections::BTreeMap;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url, no padding -- the only encoding
/// `base64urlsafedata::Base64UrlSafeData` (what every WebAuthn JSON
/// field in this wire format uses) ever emits.
pub fn base64url_nopad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(ALPHABET[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

/// One software passkey: a single P-256 key pair, playing both the
/// registration ceremony and every later authentication ceremony for
/// that one credential.
pub struct SoftPasskey {
    key: EcKey<Private>,
    pub credential_id: Vec<u8>,
}

impl SoftPasskey {
    pub fn generate(credential_id: Vec<u8>) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
        let key = EcKey::generate(&group).expect("EC keygen");
        Self { key, credential_id }
    }

    /// The public key's X/Y coordinates, each left-padded to exactly
    /// 32 bytes -- `COSEEC2Key`'s own `ECDSACurve::coordinate_size`
    /// check refuses anything shorter.
    fn public_point_xy(&self) -> (Vec<u8>, Vec<u8>) {
        let group = self.key.group();
        let mut ctx = BigNumContext::new().expect("bn ctx");
        let mut x = BigNum::new().expect("bn x");
        let mut y = BigNum::new().expect("bn y");
        self.key
            .public_key()
            .affine_coordinates_gfp(group, &mut x, &mut y, &mut ctx)
            .expect("affine coordinates");
        let pad = |mut v: Vec<u8>| {
            while v.len() < 32 {
                v.insert(0, 0);
            }
            v
        };
        (pad(x.to_vec()), pad(y.to_vec()))
    }

    /// The COSE_Key CBOR for this key: a map with the integer keys
    /// RFC 9053 §7.1 defines for an EC2 key (1=kty EC2, 3=alg ES256,
    /// -1=crv P-256, -2=x, -3=y) -- exactly what
    /// `webauthn-rs-core::crypto::TryFrom<&serde_cbor_2::Value> for
    /// COSEKey` reads back out.
    fn cose_key_cbor(&self) -> Vec<u8> {
        let (x, y) = self.public_point_xy();
        let mut m = BTreeMap::new();
        m.insert(Cbor::Integer(1), Cbor::Integer(2));
        m.insert(Cbor::Integer(3), Cbor::Integer(-7));
        m.insert(Cbor::Integer(-1), Cbor::Integer(1));
        m.insert(Cbor::Integer(-2), Cbor::Bytes(x));
        m.insert(Cbor::Integer(-3), Cbor::Bytes(y));
        serde_cbor_2::to_vec(&Cbor::Map(m)).expect("COSE key CBOR")
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let pkey = PKey::from_ec_key(self.key.clone()).expect("EC PKey");
        let mut signer = Signer::new(MessageDigest::sha256(), &pkey).expect("ES256 signer");
        signer.sign_oneshot_to_vec(msg).expect("ES256 sign")
    }

    fn rp_id_hash(rp_id: &str) -> Vec<u8> {
        hash(MessageDigest::sha256(), rp_id.as_bytes())
            .expect("sha256")
            .to_vec()
    }

    /// The `credential` form field for
    /// `POST /me/security/passkeys/register/complete`
    /// (`RegisterPublicKeyCredential`'s own JSON shape): `fmt: "none"`
    /// (the only format `webauthn-rs`'s high-level Passkey API
    /// requests, `AttestationConveyancePreference::None`, so no
    /// signed attestation statement is needed), UP|UV|AT set (user
    /// verification is policy-required for registration), a zero
    /// AAGUID and a zero initial signature counter.
    pub fn register(&self, rp_id: &str, origin: &str, challenge_b64: &str) -> String {
        let mut auth_data = Self::rp_id_hash(rp_id);
        auth_data.push(0x45); // UP | UV | AT
        auth_data.extend_from_slice(&[0, 0, 0, 0]); // counter
        auth_data.extend_from_slice(&[0u8; 16]); // aaguid
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&self.cose_key_cbor());

        let mut att = BTreeMap::new();
        att.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        att.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        att.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth_data));
        let attestation_object = serde_cbor_2::to_vec(&Cbor::Map(att)).expect("attestationObject");

        let client_data_json = format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge_b64}","origin":"{origin}","crossOrigin":false}}"#
        );
        let cred_id_b64 = base64url_nopad(&self.credential_id);
        format!(
            r#"{{"id":"{cred_id_b64}","rawId":"{cred_id_b64}","type":"public-key","response":{{"attestationObject":"{att_b64}","clientDataJSON":"{cdj_b64}"}}}}"#,
            att_b64 = base64url_nopad(&attestation_object),
            cdj_b64 = base64url_nopad(client_data_json.as_bytes()),
        )
    }

    /// The `credential` form field for an authentication ceremony's
    /// own complete endpoint (`PublicKeyCredential`'s JSON shape):
    /// UP|UV set, no attested credential data (not a registration),
    /// and a real ES256 signature over `authenticatorData ||
    /// SHA-256(clientDataJSON)`.
    pub fn authenticate(
        &self,
        rp_id: &str,
        origin: &str,
        challenge_b64: &str,
        counter: u32,
    ) -> String {
        let mut auth_data = Self::rp_id_hash(rp_id);
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"{origin}","crossOrigin":false}}"#
        );
        let client_data_hash = hash(MessageDigest::sha256(), client_data_json.as_bytes())
            .expect("sha256")
            .to_vec();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&client_data_hash);
        let signature = self.sign(&signed);

        let cred_id_b64 = base64url_nopad(&self.credential_id);
        format!(
            r#"{{"id":"{cred_id_b64}","rawId":"{cred_id_b64}","type":"public-key","response":{{"authenticatorData":"{ad_b64}","clientDataJSON":"{cdj_b64}","signature":"{sig_b64}"}}}}"#,
            ad_b64 = base64url_nopad(&auth_data),
            cdj_b64 = base64url_nopad(client_data_json.as_bytes()),
            sig_b64 = base64url_nopad(&signature),
        )
    }
}

#[cfg(test)]
#[path = "webauthn_softauth/tests.rs"]
mod tests;
