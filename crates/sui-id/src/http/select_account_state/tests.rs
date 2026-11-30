use super::*;

fn req() -> SelectAccountRequest {
    SelectAccountRequest {
        client_id: "c".into(),
        redirect_uri: "https://rp.test/cb".into(),
        scope: "openid".into(),
        state: Some("s".into()),
        nonce: None,
        code_challenge: "ch".into(),
        code_challenge_method: "S256".into(),
        prompt: Some("select_account".into()),
    }
}

#[test]
fn a_sealed_cookie_opens_for_its_session_until_it_expires() {
    let key = MasterKey::generate();
    let s = SessionId::new();
    let v = seal_cookie(&key, s, 1_000, &req());
    assert_eq!(open_cookie(&key, s, 1_000, &v), Some(req()));
    assert_eq!(open_cookie(&key, s, 1_000 + LIFETIME_SECS, &v), Some(req()));
    assert_eq!(open_cookie(&key, s, 1_001 + LIFETIME_SECS, &v), None);
}

#[test]
fn a_cookie_opens_for_no_other_session() {
    let key = MasterKey::generate();
    let v = seal_cookie(&key, SessionId::new(), 1_000, &req());
    assert_eq!(open_cookie(&key, SessionId::new(), 1_000, &v), None);
}

#[test]
fn a_chosen_marker_opens_for_its_session_until_it_expires() {
    let key = MasterKey::generate();
    let s = SessionId::new();
    let v = seal_chosen(&key, s, 1_000, &req());
    assert_eq!(open_chosen(&key, s, 1_000, &v), Some(req()));
    assert_eq!(
        open_chosen(&key, s, 1_000 + CHOSEN_LIFETIME_SECS, &v),
        Some(req())
    );
    assert_eq!(open_chosen(&key, s, 1_001 + CHOSEN_LIFETIME_SECS, &v), None);
}

#[test]
fn a_chosen_marker_opens_for_no_other_session() {
    let key = MasterKey::generate();
    let v = seal_chosen(&key, SessionId::new(), 1_000, &req());
    assert_eq!(open_chosen(&key, SessionId::new(), 1_000, &v), None);
}

/// A cookie value never opens as a chosen marker, and vice versa — the
/// two labels are independent purposes, not two encodings of one.
#[test]
fn a_cookie_value_does_not_open_as_a_chosen_marker_or_the_reverse() {
    let key = MasterKey::generate();
    let s = SessionId::new();
    let cookie_value = seal_cookie(&key, s, 1_000, &req());
    let chosen_value = seal_chosen(&key, s, 1_000, &req());
    assert_eq!(open_chosen(&key, s, 1_000, &cookie_value), None);
    assert_eq!(open_cookie(&key, s, 1_000, &chosen_value), None);
}

#[test]
fn a_changed_payload_or_tag_does_not_open() {
    let key = MasterKey::generate();
    let s = SessionId::new();
    let v = seal_cookie(&key, s, 1_000, &req());
    let (body, tag) = v.split_once('.').unwrap();

    let mut other = req();
    other.state = Some("different".into());
    let changed_body = Base64UrlUnpadded::encode_string(
        &serde_json::to_vec(&Payload {
            exp: 1_000 + LIFETIME_SECS,
            req: other,
        })
        .unwrap(),
    );
    assert_eq!(
        open_cookie(&key, s, 1_000, &format!("{changed_body}.{tag}")),
        None
    );

    let mut bad_tag = tag.to_owned();
    bad_tag.replace_range(..1, if tag.starts_with('A') { "B" } else { "A" });
    assert_eq!(
        open_cookie(&key, s, 1_000, &format!("{body}.{bad_tag}")),
        None
    );
}

#[test]
fn garbage_does_not_open() {
    let key = MasterKey::generate();
    let s = SessionId::new();
    assert_eq!(open_cookie(&key, s, 1_000, ""), None);
    assert_eq!(open_cookie(&key, s, 1_000, "not-a-value"), None);
    assert_eq!(open_chosen(&key, s, 1_000, "a.b"), None);
}
