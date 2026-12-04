use super::*;
use sui_id_i18n::Locale;

/// Fix round F4 (text pinned again by fix round G1, after the `sent`
/// message stopped naming an address): `user_detail_flash` picks the
/// right text for each of the three outcomes
/// `users_email_change`/`users_email_change_cancel` can redirect
/// with, and shows nothing for an unrecognized or absent `flash`
/// value. Mutation: drop the `"mail_failed"` arm -- it then falls
/// through to `_ => return None`, and this test's `assert!(flash
/// .is_some())` for that case fails.
#[test]
fn user_detail_flash_covers_each_redirect_outcome() {
    let en = Locale::En.strings();

    let sent = user_detail_flash(
        &UserDetailQuery {
            flash: "sent".into(),
        },
        en,
    )
    .expect("sent has a flash");
    assert_eq!(sent.kind, FlashKind::Info);
    assert_eq!(sent.text, en.user_detail_email_change_sent_flash);

    let mail_failed = user_detail_flash(
        &UserDetailQuery {
            flash: "mail_failed".into(),
        },
        en,
    )
    .expect("mail_failed has a flash");
    assert_eq!(mail_failed.kind, FlashKind::Error);
    assert_eq!(
        mail_failed.text,
        en.user_detail_email_change_mail_failed_flash
    );

    let cancelled = user_detail_flash(
        &UserDetailQuery {
            flash: "cancelled".into(),
        },
        en,
    )
    .expect("cancelled has a flash");
    assert_eq!(cancelled.kind, FlashKind::Info);
    assert_eq!(cancelled.text, en.user_detail_email_change_cancelled_flash);

    assert!(
        user_detail_flash(&UserDetailQuery::default(), en).is_none(),
        "no flash query param shows nothing"
    );
    assert!(
        user_detail_flash(
            &UserDetailQuery {
                flash: "not-a-real-outcome".into(),
            },
            en
        )
        .is_none(),
        "an unrecognized value shows nothing"
    );
}
