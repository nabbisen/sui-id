use super::*;

/// Control: `smtp-relay-password-never-in-stored-error-text`'s own
/// limit. `redact_smtp_error` only folds `\r\n` and truncates --
/// `wasm_smtp::error::AuthError::Rejected` (the one AUTH-failure
/// variant this crate's `login` call can return) carries no client
/// credential field, only the server's own reply text, so an
/// ordinary rejection never reaches here with a password in it.
/// This proves what this function does NOT add: if the configured
/// relay's own reply text happened to contain something
/// secret-shaped, this function has no pattern that would strip it
/// -- `last_error` is a plaintext column, unlike `payload_enc`.
#[test]
fn it_strips_crlf_and_truncates_but_has_no_credential_pattern() {
    let server_echoed = "535 5.7.8 rejected for user 'bob' password 'hunter2'\r\nsecond line";
    let got = redact_smtp_error(server_echoed);
    assert_eq!(
        got,
        "535 5.7.8 rejected for user 'bob' password 'hunter2'  second line"
    );
    assert!(!got.contains('\r') && !got.contains('\n'));

    let long = "x".repeat(250);
    assert_eq!(redact_smtp_error(&long), format!("{}…", "x".repeat(200)));
}
