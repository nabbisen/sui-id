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
    assert!(
        body.contains("auth.federation.mfa_rejected"),
        "the earlier wrong attempt must be on this account's own page: {body}"
    );
}
