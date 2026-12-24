use super::form_sent;
use axum::http::Method;

#[test]
fn a_sent_form_outside_the_sign_in_steps_is_form_sent() {
    assert!(form_sent(
        &Method::POST,
        "/me/security/sessions/revoke-all-others"
    ));
}

#[test]
fn a_sign_in_steps_post_is_never_form_sent() {
    assert!(!form_sent(&Method::POST, "/admin/login"));
    assert!(!form_sent(&Method::POST, "/admin/login/mfa"));
    assert!(!form_sent(&Method::POST, "/admin/login/webauthn/complete"));
}

#[test]
fn a_get_is_never_form_sent() {
    assert!(!form_sent(&Method::GET, "/me/security/sessions"));
}
