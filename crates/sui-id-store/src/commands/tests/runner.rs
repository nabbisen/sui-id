use super::*;
use crate::crypto::MasterKey;
use crate::models::{EmailOutboxRow, EmailOutboxState, SessionRow, UserRow};
use crate::repos;
use crate::{Database, StoreError};
use chrono::{DateTime, TimeDelta, Utc};

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

/// The authorizing admin's `UserId` in tests that call `create_user` or
/// the U38/U39 display-name/language commands — not a real `AdminActor`
/// (this crate can't name that type), just the `UserId` its
/// caller-discipline contract asks for. RFC 155 D2/R2: `class_a_body`
/// now resolves this id's role and factor from the database, so (unlike
/// before RFC 155) it must be a real row — [`an_admin_session`]'s,
/// factor and all, with its session discarded.
async fn an_admin(db: &Database) -> UserId {
    an_admin_session(db).await.0
}

fn a_user() -> UserRow {
    UserRow {
        email_verified_address: None,
        id: UserId::new(),
        username: format!("user-{}", uuid::Uuid::new_v4()),
        display_name: None,
        email: None,
        email_normalized: None,
        email_verified_at: None,
        preferred_lang: None,
        is_admin: false,
        role: crate::models::Role::User,
        is_disabled: false,
        is_deleted: false,
        last_login_at: None,
        user_uuid: uuid::Uuid::new_v4(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        failed_login_count: 0,
        locked_until: None,
        source: crate::models::UserSource::Local,
        external_stable_id: None,
    }
}

fn a_client() -> crate::models::ClientRow {
    crate::models::ClientRow {
        id: ClientId::new(),
        name: format!("client-{}", uuid::Uuid::new_v4()),
        confidential: false,
        secret_hash: None,
        redirect_uris: vec!["https://example.com/cb".into()],
        // RFC 152 D9 (Q6a): an empty list no longer means "permit any"
        // (and the live schema now refuses one outright) -- broad
        // enough that no existing test relying on an unrestricted
        // client needs its own scope list.
        allowed_scopes: "openid profile email offline_access".into(),
        post_logout_redirect_uris: vec![],
        is_disabled: false,
        is_deleted: false,
        consent_policy: crate::models::ConsentPolicy::default(),
        registered_via: crate::models::RegistrationSource::default(),
        logo_uri: None,
        homepage_uri: None,
        privacy_policy_uri: None,
        tos_uri: None,
        token_endpoint_auth_method: None,
        grant_types: None,
        response_types: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

async fn latest_audit_action(db: &Database) -> Option<String> {
    repos::audit::recent(db, 1)
        .await
        .expect("audit tail")
        .into_iter()
        .next()
        .map(|row| row.action)
}

/// RFC 094 M2a criterion 3 (exactly-once evidence): the full audit-log row
/// count, so a happy-path test can assert the count grows by exactly one,
/// not merely that the latest row's action matches -- two rows with the
/// same action would pass the latter check and should not pass this one.
async fn audit_rows(db: &Database) -> i64 {
    db.with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?))
        .await
        .expect("count")
}

async fn seed_active_session(db: &Database, user_id: UserId) -> sui_id_shared::ids::SessionId {
    let id = sui_id_shared::ids::SessionId::new();
    // One clock read: a session is never signed in after it was created.
    let now = Utc::now();
    repos::sessions::insert(
        db,
        &SessionRow {
            id,
            user_id,
            expires_at: Utc::now() + TimeDelta::hours(1),
            created_at: now,
            revoked_at: None,
            auth_methods: vec![],
            last_step_up_at: None,
            last_step_up_method: None,
            last_used_at: None,
            authenticated_at: now,
            authenticated_by: crate::models::SignInTimeSource::Credential,
        },
    )
    .await
    .expect("seed session");
    id
}

/// An administrator with a live session and a held second factor (RFC
/// 155 D2: the product's normal state) and a fresh step-up proof (RFC
/// 102 B4) -- the acting side of a step-up-gated command, and of any
/// other command this crate's tests run as an administrator. RFC 154
/// D1/D2: the session also carries a fresh password proof, exactly as a
/// real password sign-in marks one (L01), so a test asserting step-up
/// freshness from the password side alone is unaffected by the factor
/// this adds.
async fn an_admin_session(db: &Database) -> (UserId, sui_id_shared::ids::SessionId) {
    an_admin_session_stepped_up_at(db, Utc::now()).await
}

/// Same as [`an_admin_session`], but the proof's instant is the caller's
/// to choose: asserting the evidence's age against a constant (`0`) that
/// a regression could also produce is not a real check (0.99.0 stage 1
/// follow-up, item 1) -- a caller that wants a non-zero, non-constant age
/// seeds here at a fixed `t` and passes `t + TimeDelta::seconds(7)` as the
/// command's `now`.
async fn an_admin_session_stepped_up_at(
    db: &Database,
    at: DateTime<Utc>,
) -> (UserId, sui_id_shared::ids::SessionId) {
    let (admin_id, id) = an_admin_session_without_second_factor_stepped_up_at(db, at).await;
    give_second_factor(db, admin_id, id, at).await;
    (admin_id, id)
}

/// RFC 155 D7: seed a confirmed TOTP secret directly, the way RFC 115 D6
/// already does for seeded credentials -- this is provisioning a starting
/// condition, not an administrator's own enrolment choice, so it bypasses
/// U12/U13's commands the same way dev-mode seeding bypasses U01's.
///
/// RFC 102 B4/154 D1: once an account holds a factor, a password-only
/// proof no longer counts as fresh -- `session_step_up_evidence_within_tx`
/// asks for the factor's own method. Re-stamping the session's step-up
/// as `totp` at the same instant `at` keeps every caller's freshness
/// arithmetic (`at`, `at + N seconds`) meaning what it said before this
/// function existed, the same way a real TOTP challenge during sign-in
/// would have stamped it.
async fn give_second_factor(
    db: &Database,
    user_id: UserId,
    session_id: sui_id_shared::ids::SessionId,
    at: DateTime<Utc>,
) {
    repos::user_totp::upsert_pending(db, user_id, b"test-fixture-totp-secret-placeholder")
        .await
        .expect("seed totp");
    db.with_conn(move |c| {
        c.execute(
            "UPDATE user_totp SET enabled = 1 WHERE user_id = ?1",
            [user_id.to_string()],
        )?;
        repos::sessions::record_step_up_within_tx(c, session_id, "totp", at)
    })
    .await
    .expect("enable seeded totp and re-stamp step-up");
}

/// An administrator with a live session and **no** second factor -- the
/// exception to [`an_admin_session`]'s now-normal state, for a test whose
/// own point is the no-factor administrator: a step-up-freshness
/// transition from password-only to stale (RFC 154 D1/D3), or a factor's
/// own first enrolment (U12/U15 refuse re-enrolling over an existing
/// factor, so a test of enrolment itself must start with none).
async fn an_admin_session_without_second_factor(
    db: &Database,
) -> (UserId, sui_id_shared::ids::SessionId) {
    an_admin_session_without_second_factor_stepped_up_at(db, Utc::now()).await
}

/// Same as [`an_admin_session_without_second_factor`], but the proof's
/// instant is the caller's to choose -- see
/// [`an_admin_session_stepped_up_at`].
async fn an_admin_session_without_second_factor_stepped_up_at(
    db: &Database,
    at: DateTime<Utc>,
) -> (UserId, sui_id_shared::ids::SessionId) {
    let mut admin = a_user();
    admin.is_admin = true;
    admin.role = crate::models::Role::Admin;
    repos::users::create(db, &admin)
        .await
        .expect("create admin");
    let id = a_session_for_stepped_up_at(db, admin.id, at).await;
    (admin.id, id)
}

/// A live, password-fresh session for a user row the caller already
/// created (and already gave whatever role it needs) -- the shared tail
/// of [`an_admin_session_without_second_factor_stepped_up_at`], split out
/// for a test that must seed its own admin row directly (RFC 155's
/// commit-layer check needs the *acting* identity to be a real row with
/// `Role::Admin`, which a test asserting an exact admin count cannot get
/// from a second, separate admin without inflating that count -- see
/// `user_admin.rs`'s U05 last-admin-guard tests, which act *as* the
/// admin under test instead of through an uncounted third party).
async fn a_session_for_stepped_up_at(
    db: &Database,
    user_id: UserId,
    at: DateTime<Utc>,
) -> sui_id_shared::ids::SessionId {
    let id = sui_id_shared::ids::SessionId::new();
    let now = Utc::now();
    repos::sessions::insert(
        db,
        &SessionRow {
            id,
            user_id,
            expires_at: now + TimeDelta::hours(1),
            created_at: now,
            revoked_at: None,
            auth_methods: vec![],
            last_step_up_at: Some(at),
            last_step_up_method: Some("password".to_owned()),
            last_used_at: None,
            authenticated_at: now,
            authenticated_by: crate::models::SignInTimeSource::Credential,
        },
    )
    .await
    .expect("seed admin session");
    id
}

/// A step-up-fresh actor, same shape as [`an_admin_session`], but
/// deliberately *not* given the `Admin` role: for a command whose own
/// test asserts an exact admin count (the U05 last-admin-guard tests),
/// so the acting session does not itself become a row that count has to
/// account for. `sui-id-store` never checks the actor's role — the
/// authorization decision ("is this actor allowed to act at all") is
/// `sui-id-core`'s, resolved before the command is ever called.
async fn an_actor_session(db: &Database) -> (UserId, sui_id_shared::ids::SessionId) {
    an_actor_session_stepped_up_at(db, Utc::now()).await
}

/// Same as [`an_actor_session`], but the proof's instant is the caller's
/// to choose -- see [`an_admin_session_stepped_up_at`].
async fn an_actor_session_stepped_up_at(
    db: &Database,
    at: DateTime<Utc>,
) -> (UserId, sui_id_shared::ids::SessionId) {
    let actor = a_user();
    repos::users::create(db, &actor)
        .await
        .expect("create actor");
    let id = sui_id_shared::ids::SessionId::new();
    let now = Utc::now();
    repos::sessions::insert(
        db,
        &SessionRow {
            id,
            user_id: actor.id,
            expires_at: now + TimeDelta::hours(1),
            created_at: now,
            revoked_at: None,
            auth_methods: vec![],
            last_step_up_at: Some(at),
            last_step_up_method: Some("password".to_owned()),
            last_used_at: None,
            authenticated_at: now,
            authenticated_by: crate::models::SignInTimeSource::Credential,
        },
    )
    .await
    .expect("seed actor session");
    (actor.id, id)
}

/// RFC 094 M2a's structural gate (`scripts/check-m2a-rollback-coverage.sh`,
/// gate G20) reads this file after the test run completes: a command id
/// lands here only when the rollback test written for it calls this,
/// which every test below does only *after* its own assertions (the
/// mutation is absent, and no audit row was appended) have already
/// passed. An id that merely appears in a test's name or a comment proves
/// nothing and is not what the gate reads — see the dispatch this closes,
/// `rfcs/handoffs/094-transactional-audit/
/// m2a-rollback-coverage-2026-10-02.md`.
pub(crate) fn record_rollback_coverage(command_id: &str) {
    record_coverage(command_id, "rfc094-rollback-coverage.txt");
}

/// RFC 094 M2a criterion 3 (exactly-once evidence, the gate's second
/// registry — same shrink-only exemption discipline as the rollback one,
/// extended by `rfcs/handoffs/094-transactional-audit/
/// m2a-exit-criteria-divergence-2026-10-03.md` §3). A command id lands
/// here only when its happy-path test asserts the audit tail grew by
/// exactly one row and calls this afterward — never from a name or a
/// comment.
pub(crate) fn record_exactly_once_coverage(command_id: &str) {
    record_coverage(command_id, "rfc094-exactly-once-coverage.txt");
}

fn record_coverage(command_id: &str, file_name: &str) {
    use std::io::Write as _;
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().expect("coverage lock");
    let path = format!(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/{}"),
        file_name
    );
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open coverage file");
    writeln!(f, "{command_id}").expect("write coverage");
}

mod chain_integrity;
mod client_app_identity;
mod client_lifecycle;
mod client_metadata;
mod client_persistence;
mod client_update_form;
mod client_update_merged;
mod consent;
mod credential_lockout;
mod dynamic_registration;
mod email_change;
mod email_verification;
mod federation;
mod federation_provider;
mod key_rotation;
mod lockout;
mod login;
mod master_key;
mod metrics;
mod mfa;
mod passwords;
mod pending_settings;
mod policy_markers;
mod provisioning;
mod recovery;
mod refresh;
mod registration_token;
mod server_settings;
mod sessions;
mod setup;
mod user_admin;
