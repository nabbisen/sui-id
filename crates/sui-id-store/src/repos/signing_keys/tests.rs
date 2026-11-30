#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use sui_id_shared::ids::SigningKeyId;

fn key_at(now: DateTime<Utc>, created_secs_ago: i64) -> SigningKeyRow {
    SigningKeyRow {
        id: SigningKeyId::new(),
        algorithm: "EdDSA".into(),
        private_key_enc: vec![],
        public_key: vec![],
        created_at: now - Duration::seconds(created_secs_ago),
    }
}

// k1: a single key signs immediately, however old or new.
#[test]
fn k1_a_single_key_always_signs() {
    let now = Utc::now();
    let only = key_at(now, 0);
    let keys = vec![only.clone()];
    assert_eq!(choose_signer(&keys, now).id, only.id);
}

// k2: the newest key old enough to sign (>= JWKS_MAX_AGE_SECS) wins over
// an even older one.
#[test]
fn k2_the_newest_old_enough_key_signs() {
    let now = Utc::now();
    let old = key_at(now, JWKS_MAX_AGE_SECS + 1000);
    let mid = key_at(now, JWKS_MAX_AGE_SECS + 1);
    let keys = vec![old.clone(), mid.clone()];
    assert_eq!(choose_signer(&keys, now).id, mid.id);
}

// k3: a key newer than JWKS_MAX_AGE_SECS is skipped; the next-oldest
// qualifying key signs instead.
#[test]
fn k3_a_too_new_key_is_skipped_for_the_one_behind_it() {
    let now = Utc::now();
    let qualifies = key_at(now, JWKS_MAX_AGE_SECS);
    let too_new = key_at(now, 10);
    let keys = vec![qualifies.clone(), too_new.clone()];
    assert_eq!(choose_signer(&keys, now).id, qualifies.id);
}

// k4: the exact-boundary case — created_at == now - JWKS_MAX_AGE_SECS
// already qualifies (`<=`, not `<`).
#[test]
fn k4_exactly_jwks_max_age_old_already_qualifies() {
    let now = Utc::now();

    // A key clearly old enough to qualify under any correct reading,
    // alongside one at exactly the boundary and newer: if the boundary
    // key qualifies (`<=`, correct), it wins as the newer of the two;
    // if it does not (`<`, the off-by-one this guards), the older key
    // wins instead — the fallback-to-oldest path never masks this,
    // since there are two keys that both qualify or might not.
    let clearly_qualifies = key_at(now, JWKS_MAX_AGE_SECS * 10);
    let exact = key_at(now, JWKS_MAX_AGE_SECS);
    let keys = vec![clearly_qualifies.clone(), exact.clone()];
    assert_eq!(
        choose_signer(&keys, now).id,
        exact.id,
        "exactly JWKS_MAX_AGE_SECS old must already qualify (`<=`, not `<`)"
    );

    // One second younger must not qualify: the older key wins instead.
    let one_second_short = key_at(now, JWKS_MAX_AGE_SECS - 1);
    let older_fallback = key_at(now, JWKS_MAX_AGE_SECS + 1000);
    let keys = vec![one_second_short, older_fallback.clone()];
    assert_eq!(choose_signer(&keys, now).id, older_fallback.id);
}

// k5: when none qualifies (a fresh install with only its first key, not
// yet old enough), the oldest key signs anyway — there is always a
// signer.
#[test]
fn k5_a_fresh_install_signs_with_its_only_key_immediately() {
    let now = Utc::now();
    let brand_new = key_at(now, 0);
    let keys = vec![brand_new.clone()];
    assert_eq!(choose_signer(&keys, now).id, brand_new.id);

    // Two keys, neither old enough: the oldest of the two signs.
    let newer_still = key_at(now, 5);
    let older_but_still_too_new = key_at(now, 50);
    let keys = vec![newer_still, older_but_still_too_new.clone()];
    assert_eq!(choose_signer(&keys, now).id, older_but_still_too_new.id);
}

// k6: derive_state's three outcomes on one three-key set.
#[test]
fn k6_derive_state_classifies_signing_published_and_retired() {
    let now = Utc::now();
    let retired = key_at(now, JWKS_MAX_AGE_SECS * 3);
    let signing = key_at(now, JWKS_MAX_AGE_SECS + 10);
    let publishing = key_at(now, 10);
    let keys = vec![retired.clone(), signing.clone(), publishing.clone()];

    assert_eq!(
        derive_state(&keys, signing.id, now),
        sui_id_shared::api::SigningKeyState::Signing
    );
    match derive_state(&keys, publishing.id, now) {
        sui_id_shared::api::SigningKeyState::PublishedNotYetSigning { starts_signing_at } => {
            assert_eq!(
                starts_signing_at,
                publishing.created_at + Duration::seconds(JWKS_MAX_AGE_SECS)
            );
        }
        other => panic!("expected PublishedNotYetSigning, got {other:?}"),
    }
    match derive_state(&keys, retired.id, now) {
        sui_id_shared::api::SigningKeyState::Retired { retired_at } => {
            assert_eq!(
                retired_at,
                signing.created_at + Duration::seconds(JWKS_MAX_AGE_SECS)
            );
        }
        other => panic!("expected Retired, got {other:?}"),
    }
}

// k7: with two retired keys, each one's own `retired_at` is its own
// successor's — not the final signer's, which would wrongly collapse
// both to the same moment.
#[test]
fn k7_each_retired_key_has_its_own_successor_not_the_signers_moment() {
    let now = Utc::now();
    let oldest_retired = key_at(now, JWKS_MAX_AGE_SECS * 4);
    let middle_retired = key_at(now, JWKS_MAX_AGE_SECS * 2);
    let signing = key_at(now, JWKS_MAX_AGE_SECS + 10);
    let keys = vec![
        oldest_retired.clone(),
        middle_retired.clone(),
        signing.clone(),
    ];

    match derive_state(&keys, oldest_retired.id, now) {
        sui_id_shared::api::SigningKeyState::Retired { retired_at } => {
            assert_eq!(
                retired_at,
                middle_retired.created_at + Duration::seconds(JWKS_MAX_AGE_SECS),
                "the oldest key's own successor is the middle one, not the signer"
            );
        }
        other => panic!("expected Retired, got {other:?}"),
    }
    match derive_state(&keys, middle_retired.id, now) {
        sui_id_shared::api::SigningKeyState::Retired { retired_at } => {
            assert_eq!(
                retired_at,
                signing.created_at + Duration::seconds(JWKS_MAX_AGE_SECS)
            );
        }
        other => panic!("expected Retired, got {other:?}"),
    }
}

// k8: choose_signer and derive_state never disagree — exactly the key
// choose_signer names is the one derive_state calls Signing, for any
// set and any key in it.
#[test]
fn k8_choose_signer_and_derive_state_agree() {
    let now = Utc::now();
    let a = key_at(now, JWKS_MAX_AGE_SECS * 5);
    let b = key_at(now, JWKS_MAX_AGE_SECS * 2);
    let c = key_at(now, 1);
    let keys = vec![a.clone(), b.clone(), c.clone()];
    let signer_id = choose_signer(&keys, now).id;

    for k in &keys {
        let is_signing = matches!(
            derive_state(&keys, k.id, now),
            sui_id_shared::api::SigningKeyState::Signing
        );
        assert_eq!(
            is_signing,
            k.id == signer_id,
            "derive_state's Signing must agree with choose_signer for {:?}",
            k.id
        );
    }
}

// RFC 152's closure condition, stated as one property (architect, closure
// assessment): "a signing-key rotation cannot fail a sign-in at a relying
// party that caches the JWKS as sui-id tells it to". A relying party that
// fetched the JWKS at `f` may use it until `f + JWKS_MAX_AGE_SECS`. Every
// token signed in that window must be signed by a key the fetch contained:
// one created at or before `f`. Checked over rotation schedules that include
// two rotations inside one cache lifetime, every 7 s of fetch and sign time.
#[test]
fn a_jwks_cached_as_sui_id_says_verifies_every_token_signed_while_it_is_fresh() {
    let t0 = DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
        .expect("fixed instant")
        .with_timezone(&Utc);
    let schedules: [&[i64]; 4] = [&[0], &[0, 1000], &[0, 1000, 1100], &[0, 10, 20, 400, 401]];
    for created in schedules {
        let all: Vec<SigningKeyRow> = created
            .iter()
            .map(|&c| SigningKeyRow {
                id: SigningKeyId::new(),
                algorithm: "EdDSA".into(),
                private_key_enc: vec![],
                public_key: vec![],
                created_at: t0 + Duration::seconds(c),
            })
            .collect();
        let existing_at = |t: DateTime<Utc>| -> Vec<SigningKeyRow> {
            all.iter().filter(|k| k.created_at <= t).cloned().collect()
        };
        for f_secs in (0..2000).step_by(7) {
            let f = t0 + Duration::seconds(f_secs);
            let fetched = existing_at(f);
            for ds in (0..JWKS_MAX_AGE_SECS).step_by(7) {
                let s = f + Duration::seconds(ds);
                let at_s = existing_at(s);
                let signer = choose_signer(&at_s, s);
                assert!(
                    fetched.iter().any(|k| k.id == signer.id),
                    "schedule {created:?}: a token signed at +{}s is signed by a key \
                     created at +{}s, absent from the JWKS fetched at +{f_secs}s \
                     and still fresh",
                    f_secs + ds,
                    (signer.created_at - t0).num_seconds(),
                );
            }
        }
    }
}
