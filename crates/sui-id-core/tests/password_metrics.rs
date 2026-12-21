//! RFC 006 fix round ("before the preparation", 2026-12-21):
//! `observe_argon2`, the one metric this crate wires directly against
//! `sui_id_store::global_metrics()` (it has no per-request `AppState` to
//! thread a local registry through, unlike the HTTP-layer wiring tested
//! at the `sui-id` crate's e2e level). Its own integration-test binary,
//! same reasoning as `outbox_metrics.rs`: no unrelated test shares this
//! process, so `LOCK` plus an exact sample-count delta is enough.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use sui_id_core::password::{DUMMY_PHC, hash_password, verify_password};
use sui_id_store::metrics::Metrics;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ensure_global_metrics() {
    if sui_id_store::global_metrics().is_none() {
        let m = Metrics::new().expect("metrics");
        sui_id_store::set_global_metrics(m);
    }
}

fn argon2_sample_count() -> u64 {
    sui_id_store::global_metrics()
        .expect("installed by ensure_global_metrics")
        .argon2_verify_duration_seconds
        .get_sample_count()
}

#[tokio::test]
async fn a_correct_verification_observes_one_argon2_sample() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let phc = hash_password("correct horse battery staple")
        .await
        .expect("hash");

    let before = argon2_sample_count();
    verify_password("correct horse battery staple", &phc)
        .await
        .expect("verify");

    assert_eq!(
        argon2_sample_count(),
        before + 1,
        "a real verification must observe exactly one sample"
    );
}

#[tokio::test]
async fn a_wrong_password_still_observes_one_argon2_sample() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();
    let phc = hash_password("correct horse battery staple")
        .await
        .expect("hash");

    let before = argon2_sample_count();
    let err = verify_password("wrong password", &phc).await;

    assert!(err.is_err(), "sanity: this is the mismatch path");
    assert_eq!(
        argon2_sample_count(),
        before + 1,
        "a mismatch must still observe exactly one sample -- it's the same choke point"
    );
}

#[tokio::test]
async fn the_dummy_verify_for_an_unknown_or_locked_account_still_observes_one_sample() {
    let _guard = LOCK.lock().await;
    ensure_global_metrics();

    let before = argon2_sample_count();
    let err = verify_password("whatever an attacker tries", DUMMY_PHC).await;

    assert!(err.is_err(), "sanity: DUMMY_PHC never matches");
    assert_eq!(
        argon2_sample_count(),
        before + 1,
        "the constant-time dummy path for an unknown or locked account is the same choke point"
    );
}
