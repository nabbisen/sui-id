//! A federated second-factor attempt, right or wrong, names the
//! account it belongs to -- and so the account's own
//! `/me/security/overview` page shows it, in its own recent-activity
//! list, the same way a local sign-in attempt already does.

use super::common::*;
use super::r096_b1_stage12b::{drive_to_federated_mfa_with_next, get_admin_csrf, post_mfa_code};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::build_router;
use tower::ServiceExt;

async fn totp_code_for_step_offset(secret: &[u8], offset: i64) -> String {
    let step = chrono::Utc::now().timestamp() / 30 + offset;
    format!(
        "{:06}",
        sui_id_core::totp::code_for_step(secret, step).await
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_federated_second_factor_appears_on_the_accounts_own_page() {
    let mut state = test_app();
    complete_setup_and_login(&state).await;
    let setup = drive_to_federated_mfa_with_next(&mut state, "").await;
    let admin_csrf = get_admin_csrf(&state, &setup).await;

    // A code well outside the accepted window: wrong, not stale-valid.
    let wrong = totp_code_for_step_offset(&setup.totp_secret, 1000).await;
    let rejected = post_mfa_code(&state, &setup, &wrong, &admin_csrf).await;
    assert_ne!(
        rejected.status(),
        StatusCode::SEE_OTHER,
        "a wrong code must not sign in"
    );

    let right = totp_code_for_step_offset(&setup.totp_secret, 0).await;
    let promoted = post_mfa_code(&state, &setup, &right, &admin_csrf).await;
    assert_eq!(
        promoted.status(),
        StatusCode::SEE_OTHER,
        "the right code signs in"
    );
    let session = extract_set_cookie(promoted.headers(), "sui_id_session").expect("session cookie");

    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/overview")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("overview page");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // RFC 104 D7: a person's own page shows a label and an outcome, never
    // the event's code -- `auth.federation.mfa_rejected` and
    // `auth.federation.mfa_success` share one label ("Some events come in
    // pairs that share a label... the outcome tells them apart"), so the
    // row this test is about is the one with that label *and* the
    // Refused word, not merely a page that contains the label at all
    // (the right-code row right after it shares the same label with Done
    // instead). The default locale is Japanese (`Locale::default()`), so
    // both words come from `Strings`, never a hardcoded English literal.
    let t = sui_id_i18n::Locale::default().strings();
    let label = t
        .audit_event_label("auth.federation.mfa_rejected")
        .expect("auth.federation.mfa_rejected has a label");
    assert_eq!(
        Some(label),
        t.audit_event_label("auth.federation.mfa_success"),
        "this test's own premise: the pair shares one label"
    );
    assert!(
        body.matches(label).count() >= 2,
        "both the rejected and the accepted attempt must appear: {body}"
    );
    let rejected_row = body
        .split("<tr>")
        .find(|row| row.contains(label) && row.contains(t.outcome_refused));
    let rejected_row = rejected_row.unwrap_or_else(|| {
        panic!(
            "the earlier wrong attempt must be on this account's own page, \
             labelled and marked Refused: {body}"
        )
    });
    // RFC 104 D7, fix round 1 evidence item 7: the row's own code must
    // never sit beside its label -- the comment above already claimed
    // this, but nothing checked it, so a regression that put the raw
    // code back on the page would still pass.
    assert!(
        !rejected_row.contains("auth.federation.mfa_rejected"),
        "the row must show the label only, never the event's own code: {rejected_row}"
    );
}
