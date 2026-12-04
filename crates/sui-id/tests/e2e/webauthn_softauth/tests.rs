use super::base64url_nopad;

#[test]
fn base64url_nopad_matches_the_rfc_4648_test_vector() {
    // "foobar" needs no padding in standard base64 either, so this
    // vector exercises the encoder without also needing a separate
    // no-padding-specific case.
    assert_eq!(base64url_nopad(b"foobar"), "Zm9vYmFy");
}

#[test]
fn base64url_nopad_omits_padding_where_standard_base64_would_need_it() {
    // "any carnal pleasure." -> one padding `=` in standard base64;
    // base64url must omit it.
    assert_eq!(
        base64url_nopad(b"any carnal pleasure."),
        "YW55IGNhcm5hbCBwbGVhc3VyZS4"
    );
}
