use super::*;

fn headers_with_cookie(raw: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, HeaderValue::from_str(raw).expect("static"));
    h
}

fn cookie_header(h: &HeaderMap) -> Option<&str> {
    h.get(header::COOKIE).and_then(|v| v.to_str().ok())
}

#[test]
fn host_prefixed_cookie_becomes_plain() {
    let mut h = headers_with_cookie("__Host-sui_id_session=abc123");
    rewrite_incoming(&mut h);
    assert_eq!(cookie_header(&h), Some("sui_id_session=abc123"));
}

/// The fault table's own row: a plain `sui_id_session` is not a
/// session -- dropped, not passed through.
#[test]
fn a_plain_un_prefixed_cookie_of_ours_is_dropped() {
    let mut h = headers_with_cookie("sui_id_session=planted");
    rewrite_incoming(&mut h);
    assert_eq!(cookie_header(&h), None);
}

/// Same property, but beside the real cookie -- in both orders, since
/// an attacker chooses the order.
#[test]
fn a_planted_plain_cookie_beside_the_real_one_is_dropped_either_order() {
    let mut h = headers_with_cookie("sui_id_session=planted; __Host-sui_id_session=real");
    rewrite_incoming(&mut h);
    assert_eq!(cookie_header(&h), Some("sui_id_session=real"));

    let mut h = headers_with_cookie("__Host-sui_id_session=real; sui_id_session=planted");
    rewrite_incoming(&mut h);
    assert_eq!(cookie_header(&h), Some("sui_id_session=real"));
}

#[test]
fn a_cookie_that_is_not_ours_passes_through_untouched() {
    let mut h = headers_with_cookie("some_other_cookie=value");
    rewrite_incoming(&mut h);
    assert_eq!(cookie_header(&h), Some("some_other_cookie=value"));
}

/// A proxy may forward more than one `Cookie` header; a session
/// carried in the second one is not lost.
#[test]
fn a_cookie_in_a_second_header_is_not_lost() {
    let mut h = HeaderMap::new();
    h.append(
        header::COOKIE,
        HeaderValue::from_str("a=1").expect("static"),
    );
    h.append(
        header::COOKIE,
        HeaderValue::from_str("__Host-sui_id_session=real").expect("static"),
    );
    rewrite_incoming(&mut h);
    let result = cookie_header(&h).expect("some cookies remain");
    assert!(result.contains("a=1"));
    assert!(result.contains("sui_id_session=real"));
}

/// A header that cannot be read as text is dropped as a whole -- it
/// does not abort reading the other headers, and whatever it held, a
/// plain, un-prefixed cookie of ours in a later header is still
/// dropped, not passed on to every later reader of the `Cookie`
/// header (not only this layer's own, single-header `cookie_header`
/// helper above).
#[test]
fn a_header_that_is_not_text_is_dropped_not_fatal() {
    let mut h = HeaderMap::new();
    h.append(
        header::COOKIE,
        HeaderValue::from_bytes(b"\xffnot-text")
            .expect("an opaque byte sequence is still a valid header value"),
    );
    h.append(
        header::COOKIE,
        HeaderValue::from_str("sui_id_session=planted").expect("static"),
    );
    rewrite_incoming(&mut h);
    let remaining: Vec<&str> = h
        .get_all(header::COOKIE)
        .into_iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        !remaining
            .iter()
            .any(|v| v.contains("sui_id_session=planted")),
        "a plain sui_id_session must not survive, whatever the first header held: {remaining:?}"
    );
}

#[test]
fn mixed_cookies_each_handled_on_their_own_terms() {
    let mut h = headers_with_cookie(
        "other=1; __Host-sui_id_csrf=tok; sui_id_lang=en; __Host-sui_id_session=sess",
    );
    rewrite_incoming(&mut h);
    let result = cookie_header(&h).expect("some cookies remain");
    assert!(result.contains("other=1"));
    assert!(result.contains("sui_id_csrf=tok"));
    assert!(!result.contains("__Host-"));
    // `sui_id_lang` arrived without the `__Host-` prefix: it is one of
    // ours, so it is dropped, same as any other plain `sui_id_*` cookie.
    assert!(!result.contains("sui_id_lang"));
    assert!(result.contains("sui_id_session=sess"));
}

#[test]
fn outgoing_cookie_of_ours_gets_the_host_prefix_and_forced_attributes() {
    let mut h = HeaderMap::new();
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("sui_id_session=abc; Path=/oauth2/consent; HttpOnly; SameSite=Lax")
            .expect("static"),
    );
    rewrite_outgoing(&mut h);
    let values: Vec<&str> = h
        .get_all(header::SET_COOKIE)
        .into_iter()
        .map(|v| v.to_str().expect("ascii"))
        .collect();
    assert_eq!(values.len(), 1);
    let v = values[0];
    assert!(v.starts_with("__Host-sui_id_session=abc"));
    assert!(v.contains("Secure"));
    assert!(v.contains("Path=/"));
    assert!(!v.contains("Path=/oauth2/consent"));
    assert!(v.contains("HttpOnly"));
    assert!(v.contains("SameSite=Lax"));
}

/// The fault table's own row: a clearing `Set-Cookie` (`Max-Age=0`) at
/// the handler's own narrower path still gets rewritten to `Path=/`,
/// matching the `Path=/` the browser actually holds the cookie under.
#[test]
fn clearing_a_narrow_path_cookie_still_clears_at_path_slash() {
    let mut h = HeaderMap::new();
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("sui_id_fed_state=; Path=/auth/federated; Max-Age=0")
            .expect("static"),
    );
    rewrite_outgoing(&mut h);
    let v = h
        .get(header::SET_COOKIE)
        .expect("one cookie")
        .to_str()
        .expect("ascii");
    assert!(v.starts_with("__Host-sui_id_fed_state="));
    assert!(v.contains("Path=/"));
    assert!(!v.contains("Path=/auth/federated"));
    assert!(v.contains("Max-Age=0"));
}

#[test]
fn a_domain_attribute_on_one_of_ours_is_dropped() {
    let mut h = HeaderMap::new();
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("sui_id_csrf=tok; Path=/; Domain=example.org").expect("static"),
    );
    rewrite_outgoing(&mut h);
    let v = h
        .get(header::SET_COOKIE)
        .expect("one cookie")
        .to_str()
        .expect("ascii");
    assert!(!v.to_ascii_lowercase().contains("domain="));
}

#[test]
fn a_set_cookie_that_is_not_ours_passes_through_untouched() {
    let mut h = HeaderMap::new();
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("third_party=value; Path=/").expect("static"),
    );
    rewrite_outgoing(&mut h);
    let v = h
        .get(header::SET_COOKIE)
        .expect("one cookie")
        .to_str()
        .expect("ascii");
    assert_eq!(v, "third_party=value; Path=/");
}

#[test]
fn multiple_set_cookie_headers_are_each_rewritten_independently() {
    let mut h = HeaderMap::new();
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("sui_id_session=a; Path=/").expect("static"),
    );
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("sui_id_csrf=b; Path=/").expect("static"),
    );
    h.append(
        header::SET_COOKIE,
        HeaderValue::from_str("other=c; Path=/").expect("static"),
    );
    rewrite_outgoing(&mut h);
    let values: Vec<&str> = h
        .get_all(header::SET_COOKIE)
        .into_iter()
        .map(|v| v.to_str().expect("ascii"))
        .collect();
    assert_eq!(values.len(), 3);
    assert!(
        values
            .iter()
            .any(|v| v.starts_with("__Host-sui_id_session=a"))
    );
    assert!(values.iter().any(|v| v.starts_with("__Host-sui_id_csrf=b")));
    assert!(values.contains(&"other=c; Path=/"));
}
