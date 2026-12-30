//! Review round 2, item 3: `resolve_logout_app_identity` must surface
//! a genuine failure to read the `clients` table as `Err`, never fold
//! it into the ordinary "unknown app" outcome -- that would tell an
//! app's developer to look for a registration mistake that is not
//! there.

use super::*;
use sui_id_shared::ids::ClientId;
use sui_id_store::crypto::MasterKey;
use sui_id_store::models::{ClientRow, ConsentPolicy, RegistrationSource};

fn fresh_db() -> Database {
    Database::open_in_memory(MasterKey::generate()).expect("db")
}

fn client_row(registered_via: RegistrationSource) -> ClientRow {
    let now = chrono::Utc::now();
    ClientRow {
        id: ClientId::new(),
        name: "test".into(),
        confidential: false,
        secret_hash: None,
        redirect_uris: vec!["https://rp.test/cb".into()],
        allowed_scopes: "openid".into(),
        post_logout_redirect_uris: vec![],
        is_disabled: false,
        is_deleted: false,
        consent_policy: ConsentPolicy::None,
        registered_via,
        logo_uri: None,
        homepage_uri: None,
        privacy_policy_uri: None,
        tos_uri: None,
        token_endpoint_auth_method: None,
        grant_types: None,
        response_types: None,
        created_at: now,
        updated_at: now,
    }
}

/// Fault: fold every error into the ordinary "unknown app" outcome
/// (`Err(_) => Ok(None)`, i.e. the pre-round-2 shape). A `clients`
/// table that cannot be read must surface as `Err`, both for a token's
/// own `aud` and for a bare `client_id`.
#[tokio::test]
async fn an_unreadable_clients_table_is_an_error_never_unknown_app() {
    let db = fresh_db();
    let client = client_row(RegistrationSource::Admin);
    sui_id_store::repos::clients::create(&db, &client)
        .await
        .expect("seed client");

    db.with_conn(|c| Ok(c.execute_batch("ALTER TABLE clients RENAME TO clients_gone")?))
        .await
        .expect("break clients table");

    let aud = client.id.to_string();
    let err = resolve_logout_app_identity(&db, Some(&aud), None)
        .await
        .expect_err("an unreadable clients table must surface as Err, not unknown app");
    assert!(
        matches!(err, CoreError::Store(sui_id_store::StoreError::Db(_))),
        "{err:?}"
    );

    let err = resolve_logout_app_identity(&db, None, Some(&aud))
        .await
        .expect_err("same, for the bare client_id path");
    assert!(
        matches!(err, CoreError::Store(sui_id_store::StoreError::Db(_))),
        "{err:?}"
    );
}

/// Control: a genuinely unknown id (the table reads fine, the row
/// just is not there) is still the ordinary `Ok(None)` -- round 2 only
/// changes what an *unreadable table* means, not a legitimately
/// missing client.
#[tokio::test]
async fn a_merely_unknown_client_id_is_still_ok_none() {
    let db = fresh_db();
    let unknown = ClientId::new().to_string();
    assert!(
        resolve_logout_app_identity(&db, None, Some(&unknown))
            .await
            .expect("a missing row is not a DB error")
            .is_none()
    );
    assert!(
        resolve_logout_app_identity(&db, Some(&unknown), None)
            .await
            .expect("a missing row is not a DB error")
            .is_none()
    );
}
