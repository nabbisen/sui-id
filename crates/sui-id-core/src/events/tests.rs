use super::*;

/// Review fix round 1, E6: every `EmailVerificationRefusalReason`
/// has exactly one note -- there is no state, as the old
/// `Option<token_id>` / `Option<String>` pair admitted, for which
/// `SecurityEvent::note` has nothing (or two things) to say. No
/// mutation is attached: the type itself removes the impossible
/// states, so there is nothing a one-line edit could still reach.
#[test]
fn email_verification_refused_note_is_exact_per_reason() {
    let user_id = UserId::new();
    let cases = [
        (
            EmailVerificationRefusalReason::Directory,
            "reason=directory",
        ),
        (
            EmailVerificationRefusalReason::NoAddress,
            "reason=no_address",
        ),
        (
            EmailVerificationRefusalReason::AlreadyVerified,
            "reason=already_verified",
        ),
        (
            EmailVerificationRefusalReason::SmtpOff,
            "reason=smtp_unconfigured",
        ),
        (
            EmailVerificationRefusalReason::Outstanding(3),
            "outstanding=3",
        ),
    ];
    for (reason, expected) in cases {
        let ev = SecurityEvent::EmailVerificationRefused { user_id, reason };
        assert_eq!(ev.note().as_deref(), Some(expected));
        // RFC 104 D4: a refusal is `Denied`, not the retired `Failure`.
        assert!(matches!(ev.outcome(), Outcome::Denied));
    }
}

#[test]
fn email_verification_issued_note_names_the_token() {
    let user_id = UserId::new();
    let token_id = EmailVerificationTokenId::new();
    let ev = SecurityEvent::EmailVerificationIssued { user_id, token_id };
    assert_eq!(ev.note(), Some(format!("token_id={token_id}")));
    assert!(matches!(ev.outcome(), Outcome::Ok));
}
