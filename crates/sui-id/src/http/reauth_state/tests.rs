use super::*;

fn req() -> ReauthRequest {
    ReauthRequest {
        client_id: "c".into(),
        redirect_uri: "https://rp.test/cb".into(),
        state: Some("s".into()),
        nonce: None,
        code_challenge: "ch".into(),
        expect_user_id: None,
    }
}

#[test]
fn a_sealed_marker_opens_until_it_expires() {
    let key = MasterKey::generate();
    let v = seal(&key, at(500), at(1_000), &req());
    assert_eq!(open(&key, at(1_000), &v), Some((at(500), req())));
    assert_eq!(
        open(&key, at(1_000 + LIFETIME_SECS), &v),
        Some((at(500), req()))
    );
    assert_eq!(open(&key, at(1_001 + LIFETIME_SECS), &v), None);
}

#[test]
fn a_marker_opens_under_no_other_key() {
    let v = seal(&MasterKey::generate(), at(500), at(1_000), &req());
    assert_eq!(open(&MasterKey::generate(), at(1_000), &v), None);
}

#[test]
fn a_changed_payload_or_tag_does_not_open() {
    let key = MasterKey::generate();
    let v = seal(&key, at(500), at(1_000), &req());
    let (body, tag) = v.split_once('.').unwrap();

    // A payload that says something else, under the original tag.
    let mut other = req();
    other.state = Some("different".into());
    let changed_body = Base64UrlUnpadded::encode_string(
        &serde_json::to_vec(&Payload {
            t_us: at(500).timestamp_micros(),
            exp: 1_000 + LIFETIME_SECS,
            req: other,
        })
        .unwrap(),
    );
    assert_eq!(
        open(&key, at(1_000), &format!("{changed_body}.{tag}")),
        None
    );

    // The original payload under a different tag.
    let mut bad_tag = tag.to_owned();
    bad_tag.replace_range(..1, if tag.starts_with('A') { "B" } else { "A" });
    assert_eq!(open(&key, at(1_000), &format!("{body}.{bad_tag}")), None);
}

#[test]
fn garbage_does_not_open() {
    let key = MasterKey::generate();
    assert_eq!(open(&key, at(1_000), ""), None);
    assert_eq!(open(&key, at(1_000), "not-a-marker"), None);
    assert_eq!(open(&key, at(1_000), "a.b"), None);
}

#[test]
fn the_moment_t_travels_independently_of_the_expiry() {
    let key = MasterKey::generate();
    // T can be in the past relative to when the marker was issued -- it is
    // the moment a *sign-in* must be at or after, not the marker's own age.
    let v = seal(&key, at(1), at(1_000), &req());
    assert_eq!(open(&key, at(1_000), &v), Some((at(1), req())));
}

fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("in range")
}

/// `T` keeps its sub-second part, so a sign-in a millisecond before it is
/// earlier, not the same second.
#[test]
fn t_keeps_its_sub_second_part() {
    let key = MasterKey::generate();
    let t = chrono::DateTime::from_timestamp(500, 800_000_000).expect("in range");
    let v = seal(&key, t, at(1_000), &req());
    let (opened, _) = open(&key, at(1_000), &v).expect("opens");
    assert_eq!(opened, t);
    assert!(t - chrono::Duration::milliseconds(1) < opened);
}
