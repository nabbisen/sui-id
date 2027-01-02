use super::*;
use crate::security::SecurityLevel;

#[tokio::test]
async fn hash_then_verify_roundtrips() {
    let pw = "correct horse battery staple";
    let phc = hash_password(pw).await.expect("hash");
    verify_password(pw, &phc).await.expect("verify");
}

/// 0.103.0 stage 1 Part B item 5: a new hash keeps the same Argon2id
/// parameters as before the `argon2` 0.5 -> 0.6 bump -- 64 MiB, 2
/// passes, 1 lane, spelled out in the PHC string itself.
#[tokio::test]
async fn a_new_hash_keeps_its_argon2id_parameters() {
    let phc = hash_password("correct horse battery staple")
        .await
        .expect("hash");
    assert!(
        phc.starts_with("$argon2id$v=19$m=65536,t=2,p=1$"),
        "unexpected Argon2id parameters in {phc}"
    );
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let phc = hash_password("a-very-strong-password").await.expect("hash");
    let r = verify_password("not the right password", &phc).await;
    assert!(matches!(r, Err(CoreError::InvalidCredentials)));
}

#[tokio::test]
async fn malformed_stored_hash_returns_password_error() {
    let r = verify_password("anything", "this is not phc").await;
    assert!(matches!(r, Err(CoreError::Password)));
}

// ---------- RFC 126 D4: the concurrency bound ----------

#[test]
fn concurrency_bound_is_derived_and_capped() {
    assert_eq!(concurrency_bound(1), 2);
    assert_eq!(concurrency_bound(4), 8);
    assert_eq!(concurrency_bound(8), 16);
    assert_eq!(
        concurrency_bound(100),
        16,
        "the ceiling must cap a many-core box"
    );
}

/// A white-box check, deliberately: a wall-clock timing test of the live
/// semaphore cannot tell "the semaphore is missing" from "Argon2's own
/// memory-bandwidth contention slowed 24 concurrent hashes down anyway" —
/// both produce the same slower-than-baseline signal on real hardware. This
/// asks the semaphore itself. It is also immune to other tests concurrently
/// holding permits: requesting one more than the derived bound can never
/// succeed regardless of what else is currently held, because the total
/// never reaches that number in the first place.
#[tokio::test]
async fn the_semaphore_never_grants_more_than_its_derived_bound_at_once() {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let bound = concurrency_bound(cores);
    let oversubscribed = hash_semaphore().try_acquire_many((bound + 1) as u32);
    assert!(
        oversubscribed.is_err(),
        "requesting {} permits (one more than the derived bound {bound}) succeeded — \
         the semaphore is not bounding concurrency to what RFC 126 D4 states",
        bound + 1
    );
}

#[test]
fn policy_rejects_short_passwords_at_standard_level() {
    let min = SecurityLevel::Standard.password_min_len();
    let r = check_password_policy("short", min);
    assert!(matches!(r, Err(CoreError::PasswordTooShort { .. })));
}

#[test]
fn policy_accepts_standard_minimum_length() {
    let min = SecurityLevel::Standard.password_min_len();
    // "a-perfectly-" = 12 chars — exactly at the Standard floor
    check_password_policy("a-perfectly-", min).expect("policy");
}

#[test]
fn policy_accepts_reasonable_length_password() {
    let min = SecurityLevel::Standard.password_min_len();
    check_password_policy("a-perfectly-reasonable-pass", min).expect("policy");
}

/// In Development mode, 8-char passwords (e.g. "changeme") must be accepted.
/// This ensures the dev-mode relaxation works correctly without touching
/// the Standard-level path.
#[test]
fn policy_accepts_dev_password_at_development_level() {
    let min = SecurityLevel::Development.password_min_len();
    check_password_policy("changeme", min).expect("dev-mode 8-char password");
}

/// Passwords shorter than the Development floor are still rejected.
#[test]
fn policy_rejects_too_short_even_at_development_level() {
    let min = SecurityLevel::Development.password_min_len();
    let r = check_password_policy("short", min);
    assert!(matches!(r, Err(CoreError::PasswordTooShort { .. })));
}

/// Standard-level must reject a Development-only password.
#[test]
fn standard_rejects_development_password() {
    let min = SecurityLevel::Standard.password_min_len();
    let r = check_password_policy("changeme", min); // 8 chars < 12
    assert!(matches!(r, Err(CoreError::PasswordTooShort { .. })));
}

/// RFC 151 §3: the refusal carries the actual minimum, not just a
/// variant tag -- an HTTP handler reads this to localize the message.
#[test]
fn the_too_short_refusal_carries_the_minimum_it_was_checked_against() {
    let r = check_password_policy("short", 16);
    match r {
        Err(CoreError::PasswordTooShort { min_len }) => assert_eq!(min_len, 16),
        other => panic!("expected PasswordTooShort{{ min_len: 16 }}, got {other:?}"),
    }
}

#[test]
fn policy_rejects_a_password_over_the_256_character_ceiling() {
    let r = check_password_policy(&"a".repeat(257), 12);
    assert!(matches!(
        r,
        Err(CoreError::PasswordTooLong { max_len: 256 })
    ));
}

#[test]
fn policy_accepts_a_password_exactly_at_the_256_character_ceiling() {
    check_password_policy(&"a".repeat(256), 12).expect("exactly 256 is accepted");
}

// ---------- property-based tests (v0.13.0) ----------
//
// Two invariants for the password-hash path:
//
//   1. verify_password(p, hash(p)) succeeds.
//   2. verify_password(other, hash(p)) fails.
//
// Argon2id is intentionally slow (production parameters target tens
// of ms per call), so we cap proptest cases tight — under 30 — to
// keep `cargo test` from blowing past a reasonable budget.
//
// RFC 126: `hash_password`/`verify_password` are `async fn` now (the
// semaphore permit and `spawn_blocking` hop live behind that boundary), but
// `proptest!`'s case closures are synchronous — `block_on` bridges the two
// rather than pulling in an async-proptest dependency for three properties.

use proptest::prelude::*;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f)
}

proptest! {
    #![proptest_config(ProptestConfig {
        // Argon2id at production parameters is ~80 ms per hash. Each
        // property does 1-2 hashes per case. We cap aggressively at
        // 4 cases per property — enough to demonstrate the property,
        // tight enough to keep `cargo test --lib` snappy. Operators
        // who want broader coverage can override at runtime via
        // `PROPTEST_CASES=128 cargo test`.
        cases: 4,
        ..ProptestConfig::default()
    })]

    #[test]
    fn verify_succeeds_for_any_round_trip(
        // ASCII-only; Argon2 itself accepts arbitrary bytes but the
        // sui-id setup endpoint won't, so the realistic input space
        // is the printable ASCII range.
        password in "[ -~]{12,64}",
    ) {
        let hash = block_on(hash_password(&password)).expect("hash");
        prop_assert!(block_on(verify_password(&password, &hash)).is_ok());
    }

    #[test]
    fn verify_fails_on_any_distinct_password(
        password in "[ -~]{12,64}",
        other in "[ -~]{12,64}",
    ) {
        prop_assume!(password != other);
        let hash = block_on(hash_password(&password)).expect("hash");
        prop_assert!(block_on(verify_password(&other, &hash)).is_err());
    }

    #[test]
    fn hashes_differ_across_invocations_for_same_password(
        password in "[ -~]{12,64}",
    ) {
        // Argon2id with a random salt should produce a distinct
        // hash every time. If this were not true, two users
        // with the same password would share a hash and the
        // database would leak that fact. This property guards
        // against an accidental zero-salt regression.
        let h1 = block_on(hash_password(&password)).expect("hash 1");
        let h2 = block_on(hash_password(&password)).expect("hash 2");
        prop_assert_ne!(h1, h2);
    }
}
