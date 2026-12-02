//! Review fix round 1 (H1): `gc::run_once` now calls
//! `pending_settings_change::purge_expired` (previously wired to
//! nothing, despite its doc comment's false "Called at startup" claim —
//! the same shape of retention gap `r094_cycle_j_stage10_fix_round_gc`
//! fixed for `password_reset_tokens`). An unpurged row matters beyond
//! tidiness here: K08 (master-key rotation) now deletes, rather than
//! refuses, a `pending_settings_change` row the old key cannot open —
//! relying on this GC cycle to keep that table from accumulating rows
//! no caller will ever act on again. This proves the wiring
//! behaviourally: an expired row is removed, and an unexpired one
//! survives the same GC cycle.

use chrono::Duration;
use sui_id_shared::ids::{PendingChangeId, SessionId};
use sui_id_store::repos::pending_settings_change::{self, PendingSettingsChangeRow};

use super::common::*;

fn row(
    actor_id: sui_id_shared::ids::UserId,
    payload_enc: Vec<u8>,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> PendingSettingsChangeRow {
    let now = chrono::Utc::now();
    PendingSettingsChangeRow {
        id: PendingChangeId::new(),
        session_id: SessionId::new(),
        actor_id,
        intent: "smtp_password_change".into(),
        payload_enc,
        summary: "held finding R GC fixture".into(),
        csrf_token: "csrf-placeholder".into(),
        expires_at,
        created_at: now,
    }
}

#[tokio::test]
async fn gc_removes_an_expired_pending_settings_change_and_keeps_an_unexpired_one() {
    let state = test_app();
    let session = complete_setup_and_login(&state).await;
    let user = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("find user");
    let _ = session;

    let now = chrono::Utc::now();
    let payload_enc = sui_id_store::crypto::seal(
        state.db.key(),
        b"pending-settings-payload-placeholder",
        pending_settings_change::AAD,
    )
    .expect("seal payload");
    let expired = row(user.id, payload_enc.clone(), now - Duration::minutes(1));
    let live = row(user.id, payload_enc, now + Duration::minutes(10));
    pending_settings_change::insert(&state.db, &expired)
        .await
        .expect("insert expired");
    pending_settings_change::insert(&state.db, &live)
        .await
        .expect("insert live");

    sui_id::gc::run_once(&state).await;

    let remaining: Vec<String> = state
        .db
        .with_conn(|c| {
            let mut stmt = c.prepare("SELECT id FROM pending_settings_change ORDER BY id")?;
            let ids = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ids)
        })
        .await
        .expect("query");

    assert_eq!(
        remaining,
        vec![live.id.to_string()],
        "the expired row must be gone and the live one must survive the same GC cycle"
    );
}
