use super::*;

fn req() -> ReauthRequest {
    ReauthRequest {
        client_id: "c".into(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("s".into()),
        nonce: None,
        code_challenge: "ch".into(),
    }
}

#[test]
fn a_sealed_marker_opens_until_it_expires() {
    let key = MasterKey::generate();
    let v = seal(&key, 500, 1_000, &req());
    assert_eq!(open(&key, 1_000, &v), Some((500, req())));
    assert_eq!(open(&key, 1_000 + LIFETIME_SECS, &v), Some((500, req())));
    assert_eq!(open(&key, 1_001 + LIFETIME_SECS, &v), None);
}

#[test]
fn a_marker_opens_under_no_other_key() {
    let v = seal(&MasterKey::generate(), 500, 1_000, &req());
    assert_eq!(open(&MasterKey::generate(), 1_000, &v), None);
}

#[test]
fn a_changed_payload_or_tag_does_not_open() {
    let key = MasterKey::generate();
    let v = seal(&key, 500, 1_000, &req());
    let (body, tag) = v.split_once('.').unwrap();

    // A payload that says something else, under the original tag.
    let mut other = req();
    other.state = Some("different".into());
    let changed_body = Base64UrlUnpadded::encode_string(
        &serde_json::to_vec(&Payload {
            t: 500,
            exp: 1_000 + LIFETIME_SECS,
            req: other,
        })
        .unwrap(),
    );
    assert_eq!(open(&key, 1_000, &format!("{changed_body}.{tag}")), None);

    // The original payload under a different tag.
    let mut bad_tag = tag.to_owned();
    bad_tag.replace_range(..1, if tag.starts_with('A') { "B" } else { "A" });
    assert_eq!(open(&key, 1_000, &format!("{body}.{bad_tag}")), None);
}

#[test]
fn garbage_does_not_open() {
    let key = MasterKey::generate();
    assert_eq!(open(&key, 1_000, ""), None);
    assert_eq!(open(&key, 1_000, "not-a-marker"), None);
    assert_eq!(open(&key, 1_000, "a.b"), None);
}

#[test]
fn the_moment_t_travels_independently_of_the_expiry() {
    let key = MasterKey::generate();
    // T can be in the past relative to when the marker was issued -- it is
    // the moment a *sign-in* must be at or after, not the marker's own age.
    let v = seal(&key, 1, 1_000, &req());
    assert_eq!(open(&key, 1_000, &v), Some((1, req())));
}
