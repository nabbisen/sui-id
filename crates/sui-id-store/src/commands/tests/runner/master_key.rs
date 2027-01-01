use super::*;

// ── K07 (retired RFC 100 `0.94.0` P2) and K08 — master-key re-seal ────────
//
// RFC 094 cycle J stage 4. `reseal_master_key` (K07) moved here from the
// bare, downstream `sui_id_core::oidc::key_rotation::rotate_master_key`.
// RFC 100 `0.94.0` P2 retired K07 once the live rotation moved onto K08
// (built beside it in P1 §2, the same work plus the pending
// `master_key_rotation` row): every test below that was K07's own, and
// is not already covered by a dedicated K08 test, is ported onto K08
// rather than dropped, so the coverage it existed for (all six tables
// actually re-sealed, the sentinel moving with the data, the busy-WAL
// refusal's exact wording) does not disappear with the command it used
// to go through.

async fn seed_a_signing_key(db: &Database) -> SigningKeyId {
    let id = SigningKeyId::new();
    repos::signing_keys::insert_with_plaintext(
        db,
        id,
        "ed25519",
        b"plaintext-signing-key",
        b"public-key-placeholder",
    )
    .await
    .expect("seed signing key");
    id
}

/// Moved from `sui-id-core::oidc::key_rotation::tests` with
/// `RotationReport` itself (RFC 094 cycle J stage 4) -- pure arithmetic,
/// no database needed.
#[test]
fn rotation_report_total_sums_columns() {
    let r = crate::commands::RotationReport {
        signing_keys: 1,
        refresh_tokens: 5,
        user_totp_secrets: 3,
        user_totp_recovery_codes: 3,
        user_webauthn_credentials: 2,
        smtp_config: 1,
        email_outbox_rows: 0,
        other_sealed_rows: 7,
        rows_deleted_as_unopenable: 0,
        federation_provider_secrets_left: 0,
    };
    assert_eq!(r.total(), 22);
}

/// Review fix round 1 (H1): `total()` must not count a row deleted
/// instead of resealed, or a `federation_provider` row left untouched
/// -- neither was actually resealed under the new key.
#[test]
fn rotation_report_total_excludes_deleted_and_left_rows() {
    let r = crate::commands::RotationReport {
        signing_keys: 1,
        refresh_tokens: 0,
        user_totp_secrets: 0,
        user_totp_recovery_codes: 0,
        user_webauthn_credentials: 0,
        smtp_config: 0,
        email_outbox_rows: 0,
        other_sealed_rows: 0,
        rows_deleted_as_unopenable: 4,
        federation_provider_secrets_left: 2,
    };
    assert_eq!(r.total(), 1);
}

/// **Added at review, cycle J stage 4, 2026-11-04, by the architect.**
/// **Ported from K07 to K08, RFC 100 `0.94.0` P2, when K07 was
/// retired** -- the regression this guards against is exactly as live
/// on K08's own re-seal, the only one left.
///
/// K08 re-seals **six** tables (the same six K07 always did). Every
/// other test in this file and in `crates/sui-id/tests/e2e/
/// key_rotation.rs` seeds at most two of them — `signing_keys`, and
/// `smtp_config` in the e2e case — so the other four re-sealed zero
/// rows in every test that existed, and nothing noticed when a
/// `reseal_all` call was missing.
///
/// Measured, not assumed, against K07 when this was written: replacing
/// `repos::refresh_tokens::reseal_all(...)` with `0` in
/// `commands::reseal_master_key` left **2212 tests passing, 0 failing**,
/// `cargo test --workspace` exit 0, and the local gate matrix 48/48. The
/// consequence is not cosmetic — `cli.rs` renames the old key file to
/// `.bak.<stamp>` as soon as this command commits, so rows left under the
/// old key are rows the configured key file can no longer open.
///
/// This test seeds one row in each of the six tables (seven counts: the
/// TOTP secret and its recovery codes are re-sealed and counted
/// separately) and pins every count. Delete any one `reseal_all` call and
/// it fails on that count by name.
#[tokio::test]
async fn k08_reseals_every_one_of_the_six_tables() {
    let db = fresh_db();

    // 1 — signing_keys
    seed_a_signing_key(&db).await;

    // A user and a client: the rows below carry foreign keys to them.
    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");
    let client = a_client();
    repos::clients::create(&db, &client)
        .await
        .expect("create client");

    // 2 — refresh_tokens
    let token_id = sui_id_shared::RefreshTokenId::generate();
    let refresh_row = crate::models::RefreshTokenRow {
        id: token_id.clone(),
        user_id: user.id,
        client_id: client.id,
        scope: "openid".into(),
        expires_at: Utc::now() + TimeDelta::hours(1),
        revoked_at: None,
        created_at: Utc::now(),
        auth_methods: vec![],
        family_id: sui_id_shared::FamilyId::root_of(&token_id),
        auth_time: Some(Utc::now()),
    };
    let raw = sui_id_shared::RawRefreshToken::from_untrusted(uuid::Uuid::new_v4().to_string());
    repos::refresh_tokens::insert(&db, &refresh_row, &raw)
        .await
        .expect("seed refresh token");

    // 3 and 4 — user_totp: the secret and the recovery codes are two
    // separately sealed columns, and K07 counts them separately.
    repos::user_totp::upsert_pending(&db, user.id, b"totp-secret-placeholder")
        .await
        .expect("seed totp secret");
    repos::user_totp::set_recovery_codes(&db, user.id, br#"["recovery-code-1"]"#)
        .await
        .expect("seed recovery codes");

    // 5 — user_webauthn_credentials
    repos::user_webauthn_credentials::create(
        &db,
        &crate::models::UserWebauthnCredentialRow {
            id: sui_id_shared::ids::WebauthnCredentialId::new(),
            user_id: user.id,
            credential_id: format!("cred-{}", uuid::Uuid::new_v4()).into_bytes(),
            passkey_enc: vec![],
            nickname: "review-added passkey".into(),
            created_at: Utc::now(),
            last_used_at: None,
        },
        b"passkey-json-placeholder",
    )
    .await
    .expect("seed passkey");

    // 6 — smtp_config
    let now = Utc::now();
    repos::smtp_config::upsert(
        &db,
        &crate::models::SmtpConfigRow {
            enabled: true,
            host: "smtp.test".into(),
            port: 587,
            tls_mode: crate::models::SmtpTlsMode::StartTls,
            username: Some("user".into()),
            password_enc: Some(
                crate::crypto::seal(
                    db.key(),
                    b"smtp-password-placeholder",
                    repos::smtp_config::SMTP_PASSWORD_AAD,
                )
                .expect("seal smtp password"),
            ),
            from_address: "noreply@example.test".into(),
            from_name: None,
            base_url: "https://idp.test".into(),
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("seed smtp config");

    // 7 — email_outbox
    repos::email_outbox::enqueue(
        &db,
        EmailOutboxRow {
            id: sui_id_shared::ids::EmailOutboxId::new(),
            state: EmailOutboxState::Queued,
            template: "forgot_password".into(),
            recipient_enc: crate::crypto::seal(
                db.key(),
                b"someone@example.test",
                repos::email_outbox::RECIPIENT_AAD,
            )
            .expect("seal recipient"),
            payload_enc: crate::crypto::seal(
                db.key(),
                br#"{"token":"placeholder"}"#,
                repos::email_outbox::PAYLOAD_AAD,
            )
            .expect("seal payload"),
            attempt_count: 0,
            next_attempt_at: now,
            last_error: None,
            locale: None,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .expect("seed outbox row");

    let new_key = MasterKey::generate();
    let report = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-six-tables".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal")
    .into_inner();

    // Every count pinned by name, so a missing `reseal_all` names itself.
    assert_eq!(report.signing_keys, 1, "signing_keys not re-sealed");
    assert_eq!(report.refresh_tokens, 1, "refresh_tokens not re-sealed");
    assert_eq!(
        report.user_totp_secrets, 1,
        "user_totp secret not re-sealed"
    );
    assert_eq!(
        report.user_totp_recovery_codes, 1,
        "user_totp recovery codes not re-sealed"
    );
    assert_eq!(
        report.user_webauthn_credentials, 1,
        "user_webauthn_credentials not re-sealed"
    );
    assert_eq!(report.smtp_config, 1, "smtp_config not re-sealed");
    assert_eq!(report.email_outbox_rows, 1, "email_outbox not re-sealed");
    assert_eq!(report.total(), 7, "all seven sealed columns accounted for");
}

/// Held finding R: the five columns [`crate::sealed_columns::
/// SEALED_COLUMNS`] added beyond the original six, resealed and probed
/// through the registry itself (the same loop K08 and the startup key
/// check both run over) rather than any hand-named list — the sibling
/// `k08_reseals_every_one_of_the_six_tables` already covers the
/// original six the same way. Seeds one row in each of the five, under
/// the key this rotation treats as `old_key` (the normal case: each row
/// was sealed by the immediately-prior rotation, or never rotated),
/// rotates, and asserts: the four delete-on-failure columns re-seal
/// (`other_sealed_rows == 4`) and open under the new key but not the
/// old one; `federation_provider` is left untouched, still opening
/// under the *old* key and counted in `federation_provider_secrets_
/// left` (review fix round 1, H1 -- before that fix this column was
/// resealed here same as the other four). Mutation: comment out any one
/// of the four delete-on-failure `SEALED_COLUMNS` entries (or revert
/// its `reseal_all` to a no-op) and this fails on `other_sealed_rows`
/// or on the matching `open(new_key, ...)` below, the same way the
/// sibling test fails on a dropped legacy column.
#[tokio::test]
async fn k08_reseals_every_registered_sealed_column() {
    let db = fresh_db();
    let now = Utc::now();

    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");

    // 8 — pending_settings_change.payload_enc. No foreign key at all
    // (migration's own `CREATE TABLE` has none) — an arbitrary session/
    // actor id is fine.
    let payload_plain = b"pending-settings-payload-placeholder";
    let payload_enc =
        crate::crypto::seal(db.key(), payload_plain, repos::pending_settings_change::AAD)
            .expect("seal pending settings payload");
    repos::pending_settings_change::insert(
        &db,
        &repos::pending_settings_change::PendingSettingsChangeRow {
            id: sui_id_shared::ids::PendingChangeId::new(),
            session_id: sui_id_shared::ids::SessionId::new(),
            actor_id: user.id,
            intent: "smtp_password_change".into(),
            payload_enc,
            summary: "held finding R fixture".into(),
            csrf_token: "csrf-placeholder".into(),
            expires_at: now + TimeDelta::minutes(10),
            created_at: now,
        },
    )
    .await
    .expect("seed pending settings change");

    // 9 — federation_provider.client_secret_enc.
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let provider_row = crate::models::FederationProviderRow {
        id: provider_id,
        slug: format!("held-r-{}", uuid::Uuid::new_v4()),
        display_name: "Held finding R provider".into(),
        issuer: "https://held-r.example".into(),
        client_id: "client-held-r".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: crate::models::ProvisionMode::LinkOnly,
        enabled: false,
        allowed_origins: "https://held-r.example".into(),
        config_version: 0,
        activation_generation: 0,
        validation_status: crate::models::ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: None,
    };
    repos::federation_provider::create(&db, &provider_row, Some("federation-secret-placeholder"))
        .await
        .expect("seed federation provider");

    // A federation_link row: federation_mfa_pending's own `FOREIGN KEY
    // (user_id, provider_id) REFERENCES federation_link` (migration
    // 0047) requires one to exist before a pending row can name this
    // pair.
    db.with_conn(move |conn| {
        repos::federation_link::insert_within_tx(
            conn,
            &crate::models::FederationLinkRow {
                user_id: user.id,
                provider_id,
                upstream_sub: format!("sub-{}", uuid::Uuid::new_v4()),
                upstream_email: None,
                linked_at: now,
                last_seen_at: now,
            },
        )
    })
    .await
    .expect("seed federation link");

    // 10 — federation_login_attempt.pkce_verifier_sealed. `insert`
    // seals internally.
    repos::federation_login_attempt::insert(
        &db,
        provider_id,
        0,
        0,
        [0xAAu8; 32],
        [0xBBu8; 32],
        [0xCCu8; 32],
        b"pkce-verifier-placeholder",
        "https://held-r.example/callback".into(),
        None,
        None,
        now,
    )
    .await
    .expect("seed federation login attempt");

    // 11 — federation_mfa_pending.continuation_sealed.
    let mfa_pending_id = sui_id_shared::ids::FederationMfaPendingId::new();
    let mfa_expires_at = now + TimeDelta::seconds(300);
    let continuation_aad =
        repos::federation_mfa_pending::build_aad(mfa_pending_id, provider_id, 0, 0, user.id);
    let continuation_sealed =
        crate::crypto::seal(db.key(), b"", &continuation_aad).expect("seal continuation");
    db.with_conn(move |conn| {
        repos::federation_mfa_pending::insert_within_tx(
            conn,
            &crate::models::FederationMfaPendingRow {
                id: mfa_pending_id,
                provider_id,
                provider_config_version: 0,
                provider_activation_generation: 0,
                user_id: user.id,
                continuation_sealed: Some(continuation_sealed),
                next_path: None,
                browser_binding_sha256: [0xDDu8; 32],
                csrf_binding_sha256: [0xEEu8; 32],
                failure_count: 0,
                status: crate::models::FederationMfaPendingStatus::Pending,
                created_at: now,
                expires_at: mfa_expires_at,
            },
        )
    })
    .await
    .expect("seed federation mfa pending");

    // 12 — federation_webauthn_ceremony.ceremony_state_sealed.
    // `pending_expires_at` must equal the parent row's own `expires_at`
    // for the composite FOREIGN KEY (migration 0047) to resolve.
    let ceremony_aad =
        repos::federation_webauthn_ceremony::build_aad(mfa_pending_id, provider_id, 0, 0, user.id);
    let ceremony_state_sealed =
        crate::crypto::seal(db.key(), b"ceremony-state-placeholder", &ceremony_aad)
            .expect("seal ceremony state");
    db.with_conn(move |conn| {
        repos::federation_webauthn_ceremony::insert_or_replace_within_tx(
            conn,
            &crate::models::FederationWebauthnCeremonyRow {
                id: sui_id_shared::ids::FederationWebauthnCeremonyId::new(),
                pending_id: mfa_pending_id,
                provider_id,
                provider_config_version: 0,
                provider_activation_generation: 0,
                user_id: user.id,
                ceremony_state_sealed,
                rp_id: "held-r.example".into(),
                origin: "https://held-r.example".into(),
                created_at: now,
                pending_expires_at: mfa_expires_at,
                expires_at: now + TimeDelta::seconds(60),
            },
        )
    })
    .await
    .expect("seed federation webauthn ceremony");

    let old_key_copy = crate::crypto::MasterKey::from_bytes(*db.key().as_bytes());
    let new_key = MasterKey::generate();
    let report = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-held-finding-r".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal")
    .into_inner();

    assert_eq!(
        report.other_sealed_rows, 4,
        "all four delete-on-failure held-finding-R columns not re-sealed"
    );
    assert_eq!(
        report.rows_deleted_as_unopenable, 0,
        "every row here opened under old_key; none should be deleted"
    );
    assert_eq!(
        report.federation_provider_secrets_left, 1,
        "federation_provider's secret must be left, not resealed"
    );
    assert_eq!(report.signing_keys, 0, "no legacy column seeded here");
    assert_eq!(report.total(), 4, "nothing but the four re-sealed columns");

    // The four delete-on-failure columns open under the new key and not
    // under the old one -- `SEALED_COLUMNS`'s own `first_for_key_check`,
    // not a hand-written re-read, so this exercises the exact function
    // the startup key check itself calls.
    const RESEALED_HELD_FINDING_R_TABLES: &[&str] = &[
        "pending_settings_change",
        "federation_login_attempt",
        "federation_mfa_pending",
        "federation_webauthn_ceremony",
    ];
    for column in crate::sealed_columns::SEALED_COLUMNS
        .iter()
        .filter(|c| RESEALED_HELD_FINDING_R_TABLES.contains(&c.table))
    {
        let table = column.table;
        let check = column.first_for_key_check;
        let (enc, aad) = db
            .with_conn(move |conn| Ok(check(conn)?))
            .await
            .expect("read sealed column")
            .unwrap_or_else(|| panic!("{table} has no row to check"));
        assert!(
            crate::crypto::open(&new_key, &enc, &aad).is_ok(),
            "{table} does not open under the new key"
        );
        assert!(
            crate::crypto::open(&old_key_copy, &enc, &aad).is_err(),
            "{table} still opens under the old key"
        );
    }

    // `federation_provider` is the opposite: review fix round 1 (H1)
    // leaves it exactly as stored, so it still opens under the *old*
    // key and not the new one. `reconcile_federation_provider` (C23,
    // `sui-id`'s own startup) is what re-seals it, at the next start --
    // out of reach of this K08-only test.
    let (fp_enc, fp_aad) = db
        .with_conn(move |conn| Ok(repos::federation_provider::first_for_key_check(conn)?))
        .await
        .expect("read federation_provider secret")
        .expect("federation_provider has no row to check");
    assert!(
        crate::crypto::open(&old_key_copy, &fp_enc, &fp_aad).is_ok(),
        "federation_provider's secret no longer opens under the old key"
    );
    assert!(
        crate::crypto::open(&new_key, &fp_enc, &fp_aad).is_err(),
        "federation_provider's secret was resealed by K08, but C23 should do that instead"
    );
}

/// **Review fix round 1 (H1).** Before this fix, every held-finding-R
/// `reseal_all` propagated `StoreError::Crypto` via `?` on a row the
/// rotation's `old_key` could not open -- correct for the original
/// eight columns, but these five were never resealed before `0.97.0`,
/// so a deployment that rotated even once before this stage can hold a
/// row sealed under a key *older* than `old_key`. That made the very
/// first post-upgrade rotation abort, every time, on an already-
/// unopenable row -- the regression this test is named for.
///
/// Seeds one row in each of the five held-finding-R columns, then
/// re-seals each one in place under `ancient_key` -- a key distinct
/// from both this rotation's `old_key` (`db.key()`) and its `new_key`
/// -- before calling K08. Asserts rotation now **succeeds**: every row
/// the four delete-on-failure columns held is gone
/// (`rows_deleted_as_unopenable == 3`, not 4 -- `federation_webauthn_
/// ceremony`'s own row is removed by `federation_mfa_pending`'s cascade
/// before its `reseal_all` runs, so it never counts a deletion of its
/// own; `ceremonies_left` confirms the row is gone either way),
/// `federation_provider`'s secret is left in place and counted
/// (`federation_provider_secrets_left == 1`), and every original
/// (legacy) column, seeded under the real `old_key`, still re-seals
/// normally.
///
/// Mutation: revert any one of the four delete-on-failure columns'
/// `reseal_all` to propagate `crypto::open`'s error again (the pre-fix
/// behavior) and this fails with a `StoreError::Crypto` from
/// `reseal_master_key_for_rotation` instead of succeeding.
#[tokio::test]
async fn k08_succeeds_despite_a_held_finding_r_row_under_an_even_older_key() {
    let db = fresh_db();
    let now = Utc::now();
    let ancient_key = MasterKey::generate();

    let user = a_user();
    repos::users::create(&db, &user).await.expect("create user");

    // An original column too, sealed under the real `old_key` -- this
    // rotation must still re-seal it normally, undisturbed by the four
    // held-finding-R rows aborting nothing.
    let signing_key_id = seed_a_signing_key(&db).await;

    // pending_settings_change.payload_enc
    let pending_id = sui_id_shared::ids::PendingChangeId::new();
    let payload_enc_old = crate::crypto::seal(
        db.key(),
        b"pending-settings-payload-placeholder",
        repos::pending_settings_change::AAD,
    )
    .expect("seal pending settings payload under old_key");
    repos::pending_settings_change::insert(
        &db,
        &repos::pending_settings_change::PendingSettingsChangeRow {
            id: pending_id,
            session_id: sui_id_shared::ids::SessionId::new(),
            actor_id: user.id,
            intent: "smtp_password_change".into(),
            payload_enc: payload_enc_old,
            summary: "H1 fixture".into(),
            csrf_token: "csrf-placeholder".into(),
            expires_at: now + TimeDelta::minutes(10),
            created_at: now,
        },
    )
    .await
    .expect("seed pending settings change");
    let payload_enc_ancient = crate::crypto::seal(
        &ancient_key,
        b"pending-settings-payload-placeholder",
        repos::pending_settings_change::AAD,
    )
    .expect("seal pending settings payload under ancient_key");
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE pending_settings_change SET payload_enc = ?1 WHERE id = ?2",
            crate::sql::params![payload_enc_ancient, pending_id.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("age pending settings change under ancient_key");

    // federation_provider.client_secret_enc
    let provider_id = sui_id_shared::ids::FederationProviderId::new();
    let provider_row = crate::models::FederationProviderRow {
        id: provider_id,
        slug: format!("h1-{}", uuid::Uuid::new_v4()),
        display_name: "H1 fixture provider".into(),
        issuer: "https://h1-fixture.example".into(),
        client_id: "client-h1-fixture".into(),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: crate::models::ProvisionMode::LinkOnly,
        enabled: false,
        allowed_origins: "https://h1-fixture.example".into(),
        config_version: 0,
        activation_generation: 0,
        validation_status: crate::models::ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: None,
    };
    repos::federation_provider::create(&db, &provider_row, Some("federation-secret-placeholder"))
        .await
        .expect("seed federation provider");
    let fp_secret_enc_ancient = crate::crypto::seal(
        &ancient_key,
        b"federation-secret-placeholder",
        repos::federation_provider::AAD,
    )
    .expect("seal federation secret under ancient_key");
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE federation_provider SET client_secret_enc = ?1 WHERE id = ?2",
            crate::sql::params![fp_secret_enc_ancient, provider_id.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("age federation provider secret under ancient_key");

    db.with_conn(move |conn| {
        repos::federation_link::insert_within_tx(
            conn,
            &crate::models::FederationLinkRow {
                user_id: user.id,
                provider_id,
                upstream_sub: format!("sub-{}", uuid::Uuid::new_v4()),
                upstream_email: None,
                linked_at: now,
                last_seen_at: now,
            },
        )
    })
    .await
    .expect("seed federation link");

    // federation_login_attempt.pkce_verifier_sealed
    let login_attempt = repos::federation_login_attempt::insert(
        &db,
        provider_id,
        0,
        0,
        [0xAAu8; 32],
        [0xBBu8; 32],
        [0xCCu8; 32],
        b"pkce-verifier-placeholder",
        "https://h1-fixture.example/callback".into(),
        None,
        None,
        now,
    )
    .await
    .expect("seed federation login attempt");
    let login_attempt_aad = repos::federation_login_attempt::build_aad(
        login_attempt.id,
        provider_id,
        login_attempt.provider_config_version,
        login_attempt.provider_activation_generation,
    );
    let login_attempt_enc_ancient = crate::crypto::seal(
        &ancient_key,
        b"pkce-verifier-placeholder",
        &login_attempt_aad,
    )
    .expect("seal pkce verifier under ancient_key");
    let login_attempt_id = login_attempt.id;
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE federation_login_attempt SET pkce_verifier_sealed = ?1 WHERE id = ?2",
            crate::sql::params![login_attempt_enc_ancient, login_attempt_id.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("age federation login attempt under ancient_key");

    // federation_mfa_pending.continuation_sealed
    let mfa_pending_id = sui_id_shared::ids::FederationMfaPendingId::new();
    let mfa_expires_at = now + TimeDelta::seconds(300);
    let continuation_aad =
        repos::federation_mfa_pending::build_aad(mfa_pending_id, provider_id, 0, 0, user.id);
    let continuation_sealed_ancient =
        crate::crypto::seal(&ancient_key, b"", &continuation_aad).expect("seal continuation");
    db.with_conn(move |conn| {
        repos::federation_mfa_pending::insert_within_tx(
            conn,
            &crate::models::FederationMfaPendingRow {
                id: mfa_pending_id,
                provider_id,
                provider_config_version: 0,
                provider_activation_generation: 0,
                user_id: user.id,
                continuation_sealed: Some(continuation_sealed_ancient),
                next_path: None,
                browser_binding_sha256: [0xDDu8; 32],
                csrf_binding_sha256: [0xEEu8; 32],
                failure_count: 0,
                status: crate::models::FederationMfaPendingStatus::Pending,
                created_at: now,
                expires_at: mfa_expires_at,
            },
        )
    })
    .await
    .expect("seed federation mfa pending under ancient_key");

    // federation_webauthn_ceremony.ceremony_state_sealed
    let ceremony_aad =
        repos::federation_webauthn_ceremony::build_aad(mfa_pending_id, provider_id, 0, 0, user.id);
    let ceremony_state_sealed_ancient =
        crate::crypto::seal(&ancient_key, b"ceremony-state-placeholder", &ceremony_aad)
            .expect("seal ceremony state under ancient_key");
    db.with_conn(move |conn| {
        repos::federation_webauthn_ceremony::insert_or_replace_within_tx(
            conn,
            &crate::models::FederationWebauthnCeremonyRow {
                id: sui_id_shared::ids::FederationWebauthnCeremonyId::new(),
                pending_id: mfa_pending_id,
                provider_id,
                provider_config_version: 0,
                provider_activation_generation: 0,
                user_id: user.id,
                ceremony_state_sealed: ceremony_state_sealed_ancient,
                rp_id: "h1-fixture.example".into(),
                origin: "https://h1-fixture.example".into(),
                created_at: now,
                pending_expires_at: mfa_expires_at,
                expires_at: now + TimeDelta::seconds(60),
            },
        )
    })
    .await
    .expect("seed federation webauthn ceremony under ancient_key");

    let new_key = MasterKey::generate();
    let report = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-h1-even-older-key".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("rotation must succeed despite an even-older-key row")
    .into_inner();

    // Three, not four: `SEALED_COLUMNS` reseals `federation_mfa_pending`
    // before `federation_webauthn_ceremony`, so this row's parent is
    // already deleted (and cascades the ceremony row away with it, see
    // `migration 0047`'s `ON DELETE CASCADE`) by the time the
    // ceremony's own `reseal_all` runs -- it finds no row left to
    // count as deleted itself. The end state is identical either way:
    // `ceremonies_left` below confirms the row is gone regardless of
    // which deletion removed it.
    assert_eq!(
        report.rows_deleted_as_unopenable, 3,
        "pending_settings_change, federation_login_attempt and federation_mfa_pending's \
         rows, unopenable under old_key, must be deleted"
    );
    assert_eq!(
        report.federation_provider_secrets_left, 1,
        "federation_provider's unopenable secret must be left, not deleted or refused"
    );
    assert_eq!(
        report.signing_keys, 1,
        "the original column, seeded under the real old_key, must still re-seal normally"
    );

    for (table, id_col, id_val) in [
        ("pending_settings_change", "id", pending_id.to_string()),
        (
            "federation_login_attempt",
            "id",
            login_attempt_id.to_string(),
        ),
        ("federation_mfa_pending", "id", mfa_pending_id.to_string()),
    ] {
        let remaining: i64 = db
            .with_conn(move |conn| {
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {id_col} = ?1"),
                    crate::sql::params![id_val],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .await
            .expect("count remaining row");
        assert_eq!(remaining, 0, "{table}'s unopenable row must be deleted");
    }
    // `federation_webauthn_ceremony` has no row of its own left either,
    // via the cascade off its deleted `federation_mfa_pending` parent.
    let ceremonies_left: i64 = db
        .with_conn(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM federation_webauthn_ceremony WHERE pending_id = ?1",
                crate::sql::params![mfa_pending_id.to_string()],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .await
        .expect("count remaining ceremonies");
    assert_eq!(
        ceremonies_left, 0,
        "the ceremony row must be gone too, via cascade off its deleted parent"
    );

    // The signing key opens under the new key -- this rotation's one
    // legacy row was undisturbed by the four deletions above it.
    let signing_key_row = repos::signing_keys::list_published(&db)
        .await
        .expect("read signing keys")
        .into_iter()
        .find(|r| r.id == signing_key_id)
        .expect("signing key row must still exist");
    assert!(
        crate::crypto::open(
            &new_key,
            &signing_key_row.private_key_enc,
            repos::signing_keys::SIGNING_KEY_AAD,
        )
        .is_ok(),
        "the legacy signing_keys row must still re-seal under the new key"
    );
}

/// **Review fix round 1 (H1).** The mirror image of the test above: an
/// *original* (always-refuse) column's row, sealed under a key older
/// than this rotation's `old_key`, must still make the whole rotation
/// refuse -- deleting it the way the five held-finding-R columns now
/// do would silently destroy an original column's data, which none of
/// those five ever held.
///
/// Mutation: change `signing_keys::reseal_all` to delete-on-failure
/// instead of refusing (the held-finding-R columns' own shape) and
/// this test fails: rotation succeeds instead of refusing.
#[tokio::test]
async fn k08_still_refuses_an_original_column_row_under_an_even_older_key() {
    let db = fresh_db();
    let ancient_key = MasterKey::generate();

    let signing_key_id = seed_a_signing_key(&db).await;
    let private_key_enc_ancient = crate::crypto::seal(
        &ancient_key,
        b"plaintext-signing-key",
        repos::signing_keys::SIGNING_KEY_AAD,
    )
    .expect("seal signing key under ancient_key");
    db.with_conn(move |conn| {
        conn.execute(
            "UPDATE signing_keys SET private_key_enc = ?1 WHERE id = ?2",
            crate::sql::params![private_key_enc_ancient, signing_key_id.to_string()],
        )?;
        Ok(())
    })
    .await
    .expect("age signing key under ancient_key");

    let new_key = MasterKey::generate();
    let err = match crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-h1-original-column-refuses".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    {
        Ok(_) => panic!("rotation must still refuse on an original column it cannot open"),
        Err(e) => e,
    };
    assert!(
        matches!(err, StoreError::Crypto),
        "expected StoreError::Crypto, got {err:?}"
    );

    // The row itself must be untouched -- refusing means refusing,
    // not deleting-then-refusing.
    let still_there = repos::signing_keys::list_published(&db)
        .await
        .expect("read signing keys")
        .into_iter()
        .find(|r| r.id == signing_key_id)
        .expect("the refused row must still exist, unmodified");
    assert!(
        crate::crypto::open(
            &ancient_key,
            &still_there.private_key_enc,
            repos::signing_keys::SIGNING_KEY_AAD,
        )
        .is_ok(),
        "the refused row must still open under ancient_key, exactly as seeded"
    );
}

// ── `0.91.0` stage 1, addendum A2 — the reseal is durable on return ───────
//
// `fresh_db()` above is `Database::open_in_memory`, which is not in WAL
// mode at all -- it cannot exercise a checkpoint. These two open a real
// **file** database instead, the same way
// `federation_provider.rs`'s `c17_reads_guard_at_only_after_it_holds_the_
// write_lock` does, so there is a real `-wal` file to observe.

fn wal_path_for(db_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = db_path.as_os_str().to_owned();
    name.push("-wal");
    std::path::PathBuf::from(name)
}

/// The `busy` branch: a second, independent connection holds a read
/// transaction open on the same file across the call, so SQLite cannot
/// complete `wal_checkpoint(TRUNCATE)` -- measured directly, not assumed:
/// without the held transaction this same body observes `busy = 0` and
/// the call succeeds (every other test in this file proves that side).
/// Ported from K07 to K08 at its retirement (RFC 100 `0.94.0` P2):
/// `StoreError::RotationNotDurable`'s own wording, asserted here, is
/// shared by both commands and untouched by the retirement.
#[tokio::test]
async fn k08_refuses_as_not_durable_when_another_connection_holds_the_wal_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a2-busy.db");
    let db = Database::open(&path, MasterKey::generate()).expect("open file db");
    seed_a_signing_key(&db).await;

    // A second, raw connection to the same file, with an open read
    // transaction -- not through `Database`, which serializes every
    // access onto one connection and could not hold this open
    // independently of the call under test.
    let second = crate::sql::Connection::open(&path).expect("second connection");
    second
        .execute_batch("BEGIN; SELECT * FROM signing_keys;")
        .expect("open a read transaction on the second connection");

    let new_key = MasterKey::generate();
    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-busy".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    let Err(err) = result else {
        panic!("busy checkpoint must surface as an error");
    };
    let text = err.to_string();
    for must in [
        "re-seal committed",
        "now sealed under the new key",
        "key files were not touched",
    ] {
        assert!(text.contains(must), "error must say {must:?}: {text}");
    }
    assert!(
        !text.to_lowercase().contains("retry"),
        "a second rotation would start from the wrong key, so the error must not invite one: {text}"
    );

    second.execute_batch("ROLLBACK;").ok();

    // And the reseal really did commit, despite the checkpoint refusing:
    // the audit row is there.
    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("admin.master_key.resealed"),
        "the transaction committed even though the checkpoint did not"
    );
}

// ── K08 and the master-key sentinel (RFC 100 stage 1, 0.93.0; ported from
// K07 at its retirement, RFC 100 `0.94.0` P2) ─────────────────────────────
//
// The sentinel moves with the data, in K08's one transaction, so it always
// names the key the data is sealed under. A rewrite after the rotation
// (the stage-1 return's first approach) let a crash between the commit and
// the key-file swap leave the sentinel under the old key over data sealed
// under the new: the startup check would then pass, over data it could not
// read.

async fn sentinel_of(db: &Database) -> crate::master_key_check::SentinelRow {
    db.with_conn(|conn| Ok(crate::master_key_check::read_sentinel(conn)?))
        .await
        .expect("with_conn")
        .expect("a sentinel row")
}

#[tokio::test]
async fn k08_reseals_the_sentinel_with_the_data_in_one_transaction() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    crate::master_key_check::ensure_sentinel_written(&db, db.key())
        .await
        .expect("sentinel");
    let old_fingerprint = crate::crypto::fingerprint(db.key());
    assert_eq!(sentinel_of(&db).await.key_fingerprint, old_fingerprint);

    let new_key = MasterKey::generate();
    crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-sentinel-1".into(),
            old_fingerprint: old_fingerprint.clone(),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal");

    let after = sentinel_of(&db).await;
    assert_eq!(after.key_fingerprint, crate::crypto::fingerprint(&new_key));
    assert!(crate::master_key_check::sentinel_opens(
        &new_key,
        &after.sealed
    ));
    assert!(
        !crate::master_key_check::sentinel_opens(db.key(), &after.sealed),
        "the key rotated from must no longer open it"
    );
}

#[tokio::test]
async fn k08_writes_a_sentinel_under_the_new_key_when_none_exists() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let new_key = MasterKey::generate();
    crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-sentinel-2".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal");
    let after = sentinel_of(&db).await;
    assert!(crate::master_key_check::sentinel_opens(
        &new_key,
        &after.sealed
    ));
}

#[tokio::test]
async fn k08_refuses_and_changes_nothing_when_the_sentinel_is_not_the_old_keys() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    // A sentinel sealed under a third key: the key being rotated from is
    // not the key this database records.
    let stranger = MasterKey::generate();
    crate::master_key_check::ensure_sentinel_written(&db, &stranger)
        .await
        .expect("sentinel");
    let sentinel_before = sentinel_of(&db).await;
    let signing_before = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    let audit_before = audit_rows(&db).await;

    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &MasterKey::generate(),
        RotationRecord {
            rotation_id: "r-k08-sentinel-3".into(),
            // The record's own fingerprint still matches `db.key()` --
            // K08's pre-check passes; the sentinel's own content is what
            // disagrees, and that is what must abort it.
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    assert!(
        result.is_err(),
        "a sentinel the old key cannot open aborts K08"
    );

    let sentinel_after = sentinel_of(&db).await;
    assert_eq!(sentinel_after.sealed, sentinel_before.sealed);
    assert_eq!(
        sentinel_after.key_fingerprint,
        sentinel_before.key_fingerprint
    );
    let signing_after = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    assert_eq!(
        signing_after.private_key_enc, signing_before.private_key_enc,
        "the signing key was not resealed"
    );
    assert_eq!(audit_rows(&db).await, audit_before, "no audit row");
}

// ── K08 — master-key re-seal, for a journalled rotation ─────────────────
//
// RFC 100 `0.94.0` P1 §2. Built as a function the live rotation does
// not call yet.

use crate::master_key_rotation::{RotationDisposition, RotationRecord};

fn remove_after_verified() -> RotationDisposition {
    RotationDisposition::RemoveAfterVerified {
        verification_reference: "verified-by-test".into(),
    }
}

async fn row_for(db: &Database) -> Option<crate::master_key_rotation::MasterKeyRotationRow> {
    db.with_conn(crate::master_key_rotation::read_within_tx)
        .await
        .expect("read")
}

#[tokio::test]
async fn k08_reseal_for_rotation_appends_exactly_one_audit_row_and_writes_the_row() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let before = audit_rows(&db).await;

    let new_key = MasterKey::generate();
    let record = RotationRecord {
        rotation_id: "r-k08-1".into(),
        old_fingerprint: crate::crypto::fingerprint(db.key()),
        backup_filename: "key.pre-rotation".into(),
        disposition: remove_after_verified(),
    };
    let report = crate::commands::reseal_master_key_for_rotation(&db, &new_key, record)
        .await
        .expect("reseal for rotation")
        .into_inner();
    assert_eq!(report.signing_keys, 1);

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("admin.master_key.resealed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");

    let row = row_for(&db).await.expect("row written");
    assert_eq!(row.rotation_id, "r-k08-1");
    assert_eq!(
        row.state,
        crate::master_key_rotation::RotationState::DbCommittedPendingActivation
    );
    record_exactly_once_coverage("K08");
}

/// A pending row already exists (seeded directly -- see the module
/// doc below on why a real double call cannot produce this on one
/// `Database` handle) when K08 is asked to start a second rotation: it
/// must refuse before touching anything, not merely before committing.
#[tokio::test]
async fn k08_refuses_while_a_row_is_already_pending_and_changes_nothing() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let old_key_copy = crate::crypto::MasterKey::from_bytes(*db.key().as_bytes());
    let decoy_key = MasterKey::generate();
    db.with_conn({
        let old_key_copy = crate::crypto::MasterKey::from_bytes(*old_key_copy.as_bytes());
        let decoy_key = crate::crypto::MasterKey::from_bytes(*decoy_key.as_bytes());
        move |c| {
            crate::master_key_rotation::insert_pending_within_tx(
                c,
                &RotationRecord {
                    rotation_id: "r-k08-pending".into(),
                    old_fingerprint: crate::crypto::fingerprint(&old_key_copy),
                    backup_filename: "key.pre-rotation".into(),
                    disposition: remove_after_verified(),
                },
                &old_key_copy,
                &decoy_key,
                chrono::Utc::now(),
            )
        }
    })
    .await
    .expect("seed a pending row directly");

    let signing_before = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    let audit_before = audit_rows(&db).await;

    let new_key = MasterKey::generate();
    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-second".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::AlreadyPending
        ))
    ));

    let signing_after = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    assert_eq!(
        signing_after.private_key_enc, signing_before.private_key_enc,
        "no reseal happened"
    );
    assert_eq!(audit_rows(&db).await, audit_before, "no audit row");
    let row = row_for(&db).await.expect("the seeded row is untouched");
    assert_eq!(row.rotation_id, "r-k08-pending");
}

#[tokio::test]
async fn k08_refuses_on_old_fingerprint_mismatch_and_changes_nothing() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let signing_before = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    let audit_before = audit_rows(&db).await;

    let new_key = MasterKey::generate();
    let wrong_old_key = MasterKey::generate();
    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-mismatch".into(),
            old_fingerprint: crate::crypto::fingerprint(&wrong_old_key),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::OldFingerprintMismatch
        ))
    ));

    let signing_after = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    assert_eq!(
        signing_after.private_key_enc, signing_before.private_key_enc,
        "no reseal happened"
    );
    assert_eq!(audit_rows(&db).await, audit_before, "no audit row");
    assert!(row_for(&db).await.is_none(), "no row written");
}

/// "A failpoint between the reseal and the row insert" (RFC 100
/// `0.94.0` P1 §5): the row insert's own refusal, reached only after
/// every `reseal_all` call in the closure already ran, rolls the
/// reseal back too -- proving both are in the one transaction, not
/// two. Mechanism: seed a pending row directly (bypassing K08 itself),
/// so the reseal succeeds and the *insert* step is what fails.
#[tokio::test]
async fn k08_a_failure_between_the_reseal_and_the_row_insert_rolls_back_the_reseal_too() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let old_key_copy = crate::crypto::MasterKey::from_bytes(*db.key().as_bytes());
    let decoy_key = MasterKey::generate();
    db.with_conn({
        let old_key_copy = crate::crypto::MasterKey::from_bytes(*old_key_copy.as_bytes());
        let decoy_key = crate::crypto::MasterKey::from_bytes(*decoy_key.as_bytes());
        move |c| {
            crate::master_key_rotation::insert_pending_within_tx(
                c,
                &RotationRecord {
                    rotation_id: "r-already-there".into(),
                    old_fingerprint: crate::crypto::fingerprint(&old_key_copy),
                    backup_filename: "key.pre-rotation".into(),
                    disposition: remove_after_verified(),
                },
                &old_key_copy,
                &decoy_key,
                chrono::Utc::now(),
            )
        }
    })
    .await
    .expect("seed a pending row directly");

    let signing_before = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    let audit_before = audit_rows(&db).await;

    let new_key = MasterKey::generate();
    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-blocked".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    assert!(
        result.is_err(),
        "the row insert refuses: a row is already pending"
    );

    let signing_after = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    assert_eq!(
        signing_after.private_key_enc, signing_before.private_key_enc,
        "the reseal that ran before the insert must be rolled back too"
    );
    assert_eq!(audit_rows(&db).await, audit_before, "no audit row");
    record_rollback_coverage("K08");
}

/// "A failpoint... between the insert and the commit" (RFC 100
/// `0.94.0` P1 §5): RFC 094's own established shape, `fail_before_next_
/// append`, fires after the whole closure (reseal, then the row
/// insert) has run, right before the Class-A runner's own append and
/// commit.
#[tokio::test]
async fn k08_a_failure_between_the_insert_and_the_commit_rolls_back_everything() {
    let db = fresh_db();
    seed_a_signing_key(&db).await;
    let signing_before = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    let audit_before = audit_rows(&db).await;

    db.fault_injector().fail_before_next_append();
    let new_key = MasterKey::generate();
    let result = crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-failpoint".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    let signing_after = repos::signing_keys::signer(&db, Utc::now())
        .await
        .expect("active");
    assert_eq!(
        signing_after.private_key_enc, signing_before.private_key_enc,
        "the reseal must not have committed"
    );
    assert_eq!(audit_rows(&db).await, audit_before, "no audit row");
    assert!(row_for(&db).await.is_none(), "no row written");
}

#[tokio::test]
async fn k08_leaves_the_wal_checkpointed_to_zero_bytes_on_return() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a2-k08.db");
    let db = Database::open(&path, MasterKey::generate()).expect("open file db");
    seed_a_signing_key(&db).await;

    let new_key = MasterKey::generate();
    crate::commands::reseal_master_key_for_rotation(
        &db,
        &new_key,
        RotationRecord {
            rotation_id: "r-k08-durable".into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal");

    let wal_len = std::fs::metadata(wal_path_for(&path))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(
        wal_len, 0,
        "the -wal file must be checkpointed to zero bytes"
    );
}

// ── K05 — master-key rotation completion ─────────────────────────────────
//
// RFC 100 `0.94.0` P1 §3. Built as a function the live rotation does
// not call yet.

async fn seed_a_pending_rotation(db: &Database, rotation_id: &str) -> MasterKey {
    seed_a_signing_key(db).await;
    let new_key = MasterKey::generate();
    crate::commands::reseal_master_key_for_rotation(
        db,
        &new_key,
        RotationRecord {
            rotation_id: rotation_id.into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition: remove_after_verified(),
        },
    )
    .await
    .expect("reseal for rotation");
    new_key
}

#[tokio::test]
async fn k05_completes_a_pending_row_and_appends_exactly_one_audit_row() {
    let db = fresh_db();
    seed_a_pending_rotation(&db, "r-k05-1").await;
    let before = audit_rows(&db).await;

    let audited = crate::commands::complete_master_key_rotation(&db, "r-k05-1".into())
        .await
        .expect("complete")
        .expect("something changed");
    let () = audited.into_inner();

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("admin.master_key.rotated")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    let row = row_for(&db).await.expect("row");
    assert_eq!(
        row.state,
        crate::master_key_rotation::RotationState::Complete
    );
    assert!(row.completed_at.is_some());
    record_exactly_once_coverage("K05");
}

#[tokio::test]
async fn k05_run_twice_is_idempotent_with_no_duplicate_event() {
    let db = fresh_db();
    seed_a_pending_rotation(&db, "r-k05-twice").await;

    let first = crate::commands::complete_master_key_rotation(&db, "r-k05-twice".into())
        .await
        .expect("first complete");
    assert!(first.is_some());
    let after_first = audit_rows(&db).await;

    let second = crate::commands::complete_master_key_rotation(&db, "r-k05-twice".into())
        .await
        .expect("second complete");
    assert!(second.is_none(), "the second call reports no change");
    assert_eq!(
        audit_rows(&db).await,
        after_first,
        "no duplicate admin.master_key.rotated"
    );
}

#[tokio::test]
async fn k05_refuses_for_an_unknown_rotation_id() {
    let db = fresh_db();
    let before = audit_rows(&db).await;
    let result =
        crate::commands::complete_master_key_rotation(&db, "no-such-rotation".into()).await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::NoRow
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
}

#[tokio::test]
async fn k05_refuses_for_a_different_rotation_id_and_changes_nothing() {
    let db = fresh_db();
    seed_a_pending_rotation(&db, "r-k05-real").await;
    let before = audit_rows(&db).await;

    let result = crate::commands::complete_master_key_rotation(&db, "r-k05-wrong".into()).await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::RotationIdMismatch
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
    let row = row_for(&db).await.expect("row");
    assert_eq!(
        row.state,
        crate::master_key_rotation::RotationState::DbCommittedPendingActivation,
        "the real row was not completed"
    );
}

#[tokio::test]
async fn k05_a_failure_before_the_append_rolls_back_the_completion() {
    let db = fresh_db();
    seed_a_pending_rotation(&db, "r-k05-failpoint").await;
    let before_audit = audit_rows(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::complete_master_key_rotation(&db, "r-k05-failpoint".into()).await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(audit_rows(&db).await, before_audit, "no audit row");
    let row = row_for(&db).await.expect("row");
    assert_eq!(
        row.state,
        crate::master_key_rotation::RotationState::DbCommittedPendingActivation,
        "the row must not have been marked complete"
    );
    record_rollback_coverage("K05");
}

#[tokio::test]
async fn k05_leaves_the_wal_checkpointed_to_zero_bytes_on_return() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a2-k05.db");
    let db = Database::open(&path, MasterKey::generate()).expect("open file db");
    let new_key = seed_a_pending_rotation(&db, "r-k05-durable").await;
    let _ = new_key;

    crate::commands::complete_master_key_rotation(&db, "r-k05-durable".into())
        .await
        .expect("complete")
        .expect("something changed");

    let wal_len = std::fs::metadata(wal_path_for(&path))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(
        wal_len, 0,
        "the -wal file must be checkpointed to zero bytes"
    );
}

// ── K09/K10 — custody of a pre-rotation backup (RFC 100 `0.94.0` P3) ─────

fn retain_until(review_at: chrono::DateTime<Utc>) -> RotationDisposition {
    RotationDisposition::RetainUntil {
        review_at,
        custody_reference: "ops-team".into(),
    }
}

/// A rotation taken all the way to `Complete` -- K09/K10 both act on a
/// finished rotation's own row, never a pending one.
async fn seed_a_completed_rotation(
    db: &Database,
    rotation_id: &str,
    disposition: RotationDisposition,
) {
    seed_a_signing_key(db).await;
    let new_key = MasterKey::generate();
    crate::commands::reseal_master_key_for_rotation(
        db,
        &new_key,
        RotationRecord {
            rotation_id: rotation_id.into(),
            old_fingerprint: crate::crypto::fingerprint(db.key()),
            backup_filename: "key.pre-rotation".into(),
            disposition,
        },
    )
    .await
    .expect("reseal for rotation");
    crate::commands::complete_master_key_rotation(db, rotation_id.into())
        .await
        .expect("complete")
        .expect("something changed");
}

#[tokio::test]
async fn k09_removes_a_remove_after_verified_backup_and_appends_exactly_one_audit_row() {
    let db = fresh_db();
    seed_a_completed_rotation(&db, "r-k09-1", remove_after_verified()).await;
    let before = audit_rows(&db).await;

    crate::commands::remove_master_key_backup(&db, "verified-by-test".into(), "1000:alice".into())
        .await
        .expect("remove");

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("admin.master_key.backup_removed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    let row = row_for(&db).await.expect("row");
    assert!(row.backup_removed_at.is_some());
    record_exactly_once_coverage("K09");
}

#[tokio::test]
async fn k09_refuses_when_no_row() {
    let db = fresh_db();
    let before = audit_rows(&db).await;
    let result =
        crate::commands::remove_master_key_backup(&db, "verified-by-test".into(), "0:root".into())
            .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::NoRow
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
}

#[tokio::test]
async fn k09_a_failure_before_the_append_rolls_back_the_removal() {
    let db = fresh_db();
    seed_a_completed_rotation(&db, "r-k09-failpoint", remove_after_verified()).await;
    let before_audit = audit_rows(&db).await;

    db.fault_injector().fail_before_next_append();
    let result =
        crate::commands::remove_master_key_backup(&db, "verified-by-test".into(), "0:root".into())
            .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(audit_rows(&db).await, before_audit, "no audit row");
    let row = row_for(&db).await.expect("row");
    assert!(
        row.backup_removed_at.is_none(),
        "the row must not have been marked removed"
    );
    record_rollback_coverage("K09");
}

#[tokio::test]
async fn k10_renews_a_retain_until_backup_and_appends_exactly_one_audit_row() {
    let db = fresh_db();
    let now = chrono::Utc::now();
    seed_a_completed_rotation(
        &db,
        "r-k10-1",
        retain_until(now + chrono::TimeDelta::days(10)),
    )
    .await;
    let before = audit_rows(&db).await;

    let new_review_at = now + chrono::TimeDelta::days(200);
    crate::commands::renew_master_key_backup(&db, new_review_at, "new-ops-team".into())
        .await
        .expect("renew");

    assert_eq!(
        latest_audit_action(&db).await.as_deref(),
        Some("admin.master_key.backup_renewed")
    );
    assert_eq!(audit_rows(&db).await, before + 1, "exactly one event");
    let row = row_for(&db).await.expect("row");
    match row.disposition {
        RotationDisposition::RetainUntil {
            review_at,
            custody_reference,
        } => {
            assert_eq!(review_at.timestamp(), new_review_at.timestamp());
            assert_eq!(custody_reference, "new-ops-team");
        }
        other => panic!("expected RetainUntil, got {other:?}"),
    }
    record_exactly_once_coverage("K10");
}

#[tokio::test]
async fn k10_refuses_when_no_row() {
    let db = fresh_db();
    let before = audit_rows(&db).await;
    let result = crate::commands::renew_master_key_backup(
        &db,
        chrono::Utc::now() + chrono::TimeDelta::days(30),
        "ops-team".into(),
    )
    .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::NoRow
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
}

#[tokio::test]
async fn k10_refuses_for_remove_after_verified_and_changes_nothing() {
    let db = fresh_db();
    seed_a_completed_rotation(&db, "r-k10-wrong-kind", remove_after_verified()).await;
    let before = audit_rows(&db).await;
    let result = crate::commands::renew_master_key_backup(
        &db,
        chrono::Utc::now() + chrono::TimeDelta::days(30),
        "ops-team".into(),
    )
    .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::RenewalRequiresRetainUntil
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
}

#[tokio::test]
async fn k10_refuses_when_the_new_review_at_is_not_in_the_future_and_changes_nothing() {
    let db = fresh_db();
    let now = chrono::Utc::now();
    seed_a_completed_rotation(
        &db,
        "r-k10-past",
        retain_until(now + chrono::TimeDelta::days(10)),
    )
    .await;
    let before = audit_rows(&db).await;
    let result = crate::commands::renew_master_key_backup(
        &db,
        now - chrono::TimeDelta::days(1),
        "ops-team".into(),
    )
    .await;
    assert!(matches!(
        result,
        Err(StoreError::RotationRefused(
            crate::errors::RotationRefusal::RenewalNotInFuture
        ))
    ));
    assert_eq!(audit_rows(&db).await, before, "no audit row");
}

#[tokio::test]
async fn k10_a_failure_before_the_append_rolls_back_the_renewal() {
    let db = fresh_db();
    let now = chrono::Utc::now();
    seed_a_completed_rotation(
        &db,
        "r-k10-failpoint",
        retain_until(now + chrono::TimeDelta::days(10)),
    )
    .await;
    let before_audit = audit_rows(&db).await;

    db.fault_injector().fail_before_next_append();
    let result = crate::commands::renew_master_key_backup(
        &db,
        now + chrono::TimeDelta::days(200),
        "new-ops-team".into(),
    )
    .await;
    assert!(result.is_err(), "injected failure must surface as Err");

    assert_eq!(audit_rows(&db).await, before_audit, "no audit row");
    let row = row_for(&db).await.expect("row");
    match row.disposition {
        RotationDisposition::RetainUntil {
            custody_reference, ..
        } => assert_eq!(
            custody_reference, "ops-team",
            "the renewal must not have committed"
        ),
        other => panic!("expected RetainUntil, got {other:?}"),
    }
    record_rollback_coverage("K10");
}
