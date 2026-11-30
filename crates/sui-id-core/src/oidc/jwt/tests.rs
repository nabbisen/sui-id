use super::*;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TestClaims {
    sub: String,
    iat: u64,
}

#[test]
fn sign_then_verify_recovers_claims() {
    let sk = SigningKey::from_bytes(&[1u8; 32]);
    let vk = sk.verifying_key();
    let claims = TestClaims {
        sub: "user-123".into(),
        iat: 1_700_000_000,
    };
    let token = sign("k1", &sk, &claims).expect("sign");
    let decoded: Decoded<TestClaims> =
        verify(&token, |kid| if kid == "k1" { Some(vk) } else { None }).expect("verify");
    assert_eq!(decoded.claims, claims);
    assert_eq!(decoded.kid, "k1");
}

#[test]
fn tampered_payload_fails_verification() {
    let sk = SigningKey::from_bytes(&[1u8; 32]);
    let vk = sk.verifying_key();
    let token = sign(
        "k1",
        &sk,
        &TestClaims {
            sub: "u".into(),
            iat: 0,
        },
    )
    .expect("sign");
    let parts: Vec<&str> = token.split('.').collect();
    // Replace the payload with a different (well-formed b64url) value but
    // keep the original signature: the signature will no longer match.
    let new_payload = "eyJzdWIiOiJ4Iiwib3RoZXIiOjF9";
    let bad = format!("{}.{}.{}", parts[0], new_payload, parts[2]);
    let r: Result<Decoded<TestClaims>, _> = verify(&bad, |_| Some(vk));
    assert!(r.is_err());
}

#[test]
fn unknown_kid_is_rejected() {
    let sk = SigningKey::from_bytes(&[1u8; 32]);
    let token = sign(
        "k1",
        &sk,
        &TestClaims {
            sub: "x".into(),
            iat: 0,
        },
    )
    .expect("sign");
    let r: Result<Decoded<TestClaims>, _> = verify(&token, |_| None);
    assert!(matches!(r, Err(CoreError::Jwt)));
}

#[test]
fn malformed_token_is_rejected() {
    let sk = SigningKey::from_bytes(&[1u8; 32]);
    let vk = sk.verifying_key();
    let r: Result<Decoded<TestClaims>, _> = verify("not.a.jwt.at.all", |_| Some(vk));
    assert!(matches!(r, Err(CoreError::Jwt)));
}

/// RFC 8032 §7.1, TEST 1: a known secret key, its public key, and its
/// signature over the empty message. Ed25519 is deterministic, so any
/// implementation must reproduce these bytes exactly. It pins the signer to
/// the standard across a change of `ed25519-dalek` (2 to 3, for
/// RUSTSEC-2026-0620), and it reads a 32-byte seed exactly as
/// `signing_keys` stores one, so a key written by an earlier release still
/// signs the same after an upgrade.
#[test]
fn ed25519_matches_rfc_8032_test_1() {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }
    let seed: [u8; 32] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .try_into()
        .expect("32 bytes");
    let sk = SigningKey::from_bytes(&seed);
    assert_eq!(
        sk.verifying_key().to_bytes().to_vec(),
        hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        "public key"
    );
    use ed25519_dalek::Signer as _;
    assert_eq!(
        sk.sign(b"").to_bytes().to_vec(),
        hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
        "signature over the empty message"
    );
}
