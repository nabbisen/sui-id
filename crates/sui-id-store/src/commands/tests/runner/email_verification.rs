use super::*;
use crate::models::{EmailVerificationTokenRow, Role, UserSource};
use crate::repos::email_verification_tokens;
use sha2::{Digest, Sha256};
use sui_id_shared::ids::EmailVerificationTokenId;

// ── U42 — self-service email verification (RFC 101 R3 D1/D5) ───────────

async fn seed_verifiable_user(db: &Database, email: &str) -> UserId {
    let mut user = a_user();
    user.source = UserSource::Local;
    user.role = Role::User;
    user.email = Some(email.into());
    user.email_normalized = Some(sui_id_shared::normalize_email(email));
    let id = user.id;
    repos::users::create(db, &user).await.expect("create user");
    id
}

async fn insert_token(
    db: &Database,
    user_id: UserId,
    address_normalized: &str,
    expires_at: chrono::DateTime<Utc>,
) -> EmailVerificationTokenId {
    let id = EmailVerificationTokenId::new();
    let now = Utc::now();
    let row = EmailVerificationTokenRow {
        id,
        user_id,
        token_hash: Sha256::digest(uuid::Uuid::new_v4().as_bytes()).to_vec(),
        address_normalized: address_normalized.into(),
        issued_at: now,
        expires_at,
        consumed_at: None,
        revoked_at: None,
        requester_ip: None,
    };
    email_verification_tokens::insert(db, &row)
        .await
        .expect("insert token");
    id
}

#[tokio::test]
async fn u42_verifies_the_current_address_and_records_the_token_id() {
    let db = fresh_db();
    let user_id = seed_verifiable_user(&db, "alice@test.invalid").await;
    let token_id = insert_token(
        &db,
        user_id,
        "alice@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;
    let before = audit_rows(&db).await;

    let now = Utc::now();
    verify_email(&db, user_id, token_id, now)
        .await
        .expect("verify")
        .into_inner();

    let row = repos::users::get(&db, user_id).await.expect("get");
    assert!(row.email_is_verified(), "the address is now verified");

    let tail = repos::audit::recent(&db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(tail.action, "auth.email.verified");
    assert_eq!(
        tail.note.as_deref(),
        Some(format!("token_id={token_id}").as_str())
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    record_exactly_once_coverage("U42");
}

/// Mutation: drop the `user_id` check from the guarded `UPDATE`.
#[tokio::test]
async fn u42_refuses_another_accounts_token_and_leaves_it_consumable() {
    let db = fresh_db();
    let owner = seed_verifiable_user(&db, "owner@test.invalid").await;
    let other = seed_verifiable_user(&db, "other@test.invalid").await;
    let token_id = insert_token(
        &db,
        owner,
        "owner@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;

    let now = Utc::now();
    let result = verify_email(&db, other, token_id, now).await;
    assert!(result.is_err(), "another account's token must be refused");

    let other_row = repos::users::get(&db, other).await.expect("get other");
    assert!(!other_row.email_is_verified());

    // Control: the token is still consumable by the account it was
    // actually issued for.
    verify_email(&db, owner, token_id, now)
        .await
        .expect("owner can still consume it");
    let owner_row = repos::users::get(&db, owner).await.expect("get owner");
    assert!(owner_row.email_is_verified());
}

/// The `user_id` and address-match clauses turn out to be redundant with
/// each other for two *simultaneously live* accounts, given `idx_users_
/// email_normalized`'s uniqueness: distinct live accounts can never
/// share a current address, so whichever account's address matches the
/// token's stored one is necessarily its real owner. They stop being
/// redundant once an address is reassigned: this is the case the
/// `user_id` clause alone catches, found while verifying the previous
/// test's own mutation-sensitivity (removing just the `user_id` clause
/// left that test green, because the address clause alone already
/// covered its scenario).
///
/// Mutation: drop the `user_id` check from the guarded `UPDATE`, leaving
/// only the address-match subquery.
#[tokio::test]
async fn u42_a_token_is_not_inherited_by_whoever_the_address_is_reassigned_to() {
    let db = fresh_db();
    let old_owner = seed_verifiable_user(&db, "shared@test.invalid").await;
    let token_id = insert_token(
        &db,
        old_owner,
        "shared@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;

    // The address moves off `old_owner` (freeing it in the unique index)
    // and onto a second, unrelated account, which is now the address's
    // only rightful holder.
    repos::users::update_email(
        &db,
        old_owner,
        Some("old-owner-new@test.invalid"),
        Utc::now(),
    )
    .await
    .expect("old_owner moves away");
    let new_holder = seed_verifiable_user(&db, "shared@test.invalid").await;

    let result = verify_email(&db, new_holder, token_id, Utc::now()).await;
    assert!(
        result.is_err(),
        "a token issued to a different, since-vacated account must not be \
         usable by whoever the address is reassigned to"
    );
    let new_holder_row = repos::users::get(&db, new_holder).await.expect("get");
    assert!(!new_holder_row.email_is_verified());
}

/// Mutation: drop the `address_normalized` comparison from the guarded
/// `UPDATE`.
#[tokio::test]
async fn u42_guard_refuses_when_the_address_has_changed() {
    let db = fresh_db();
    let user_id = seed_verifiable_user(&db, "old@test.invalid").await;
    let token_id = insert_token(
        &db,
        user_id,
        "old@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;

    repos::users::update_email(&db, user_id, Some("new@test.invalid"), Utc::now())
        .await
        .expect("change address");

    let result = verify_email(&db, user_id, token_id, Utc::now()).await;
    assert!(
        result.is_err(),
        "a link for a stale address must be refused"
    );

    let row = repos::users::get(&db, user_id).await.expect("get");
    assert!(!row.email_is_verified());
}

/// Mutation: skip setting `consumed_at`.
#[tokio::test]
async fn u42_refuses_a_replay() {
    let db = fresh_db();
    let user_id = seed_verifiable_user(&db, "alice@test.invalid").await;
    let token_id = insert_token(
        &db,
        user_id,
        "alice@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;

    verify_email(&db, user_id, token_id, Utc::now())
        .await
        .expect("first use succeeds");

    let replay = verify_email(&db, user_id, token_id, Utc::now()).await;
    assert!(replay.is_err(), "a consumed token must not be usable again");
}

/// Mutation: skip revoking the user's other outstanding tokens.
#[tokio::test]
async fn u42_revokes_the_users_other_outstanding_links_on_success() {
    let db = fresh_db();
    let user_id = seed_verifiable_user(&db, "alice@test.invalid").await;
    let used = insert_token(
        &db,
        user_id,
        "alice@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;
    let other = insert_token(
        &db,
        user_id,
        "alice@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;

    verify_email(&db, user_id, used, Utc::now())
        .await
        .expect("verify");

    let result = verify_email(&db, user_id, other, Utc::now()).await;
    assert!(
        result.is_err(),
        "the user's other outstanding link must have been revoked"
    );
}

/// Mutation: the sealed-command runner's existing fault-injection pattern
/// (RFC 094 M2a).
#[tokio::test]
async fn u42_injected_failure_before_append_rolls_back_the_verification() {
    let db = fresh_db();
    let user_id = seed_verifiable_user(&db, "alice@test.invalid").await;
    let token_id = insert_token(
        &db,
        user_id,
        "alice@test.invalid",
        Utc::now() + TimeDelta::hours(24),
    )
    .await;
    let before_audit = latest_audit_action(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = verify_email(&db, user_id, token_id, Utc::now()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let row = repos::users::get(&db, user_id).await.expect("get");
    assert!(!row.email_is_verified(), "the verification rolled back");
    assert_eq!(latest_audit_action(&db).await, before_audit);

    // Control: the same call, with no failure injected, really does
    // verify — and the token survived the rollback, so it is still
    // usable.
    verify_email(&db, user_id, token_id, Utc::now())
        .await
        .expect("the control succeeds");
    let row = repos::users::get(&db, user_id).await.expect("get");
    assert!(row.email_is_verified());
    record_rollback_coverage("U42");
}
