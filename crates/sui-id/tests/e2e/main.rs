//! End-to-end test of the full OIDC flow against the in-process router.
//!
//! Boots an `AppState` with an in-memory SQLite database, completes setup,
//! registers a client, drives an Authorization Code + PKCE flow, exchanges
//! the code, calls userinfo with the resulting Bearer token, and rotates a
//! refresh token. Negative cases verify that PKCE failure, redirect-uri
//! mismatch, and replayed codes are rejected.
//!
//! ## Layout
//!
//! Per-feature integration tests live under `tests/e2e/<theme>.rs` and
//! are wired in here as modules so they share a single integration test
//! binary (one `cargo test -p sui-id --test e2e` invocation runs all of
//! them) and a single set of helpers in `tests/e2e/common.rs`.
//!
//! Adding a new theme:
//!   1. Create `tests/e2e/<your_theme>.rs`.
//!   2. Add a `mod <your_theme>;` line below.
//!   3. Use helpers from `super::common::*` rather than duplicating them.

// This whole binary is integration-test code: unwrap()/expect()/panic!() on
// setup and assertion steps is normal here and a failure is exactly the
// panic we want (`cargo test` reports it as a test failure).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod common;
mod tls_mock;
mod webauthn_softauth;

mod acr_amr;
mod audit_csv_export;
mod auth_flow_integrity;
mod authorize_locale;
mod backup;
mod backup_checks;
mod clients_edit;
mod cookie_secure_flows;
mod csrf;
mod csrf_sweep;
mod dashboard;
mod dev_mode;
mod email_forgot;
mod email_pwd_change;
mod error_page_locale;
mod federation_fail_closed;
mod federation_mfa_history;
mod form_origin_check;
mod held_finding_r_gc;
mod hibp;
mod host_cookie_prefix_flow;
mod i18n_auth_flow;
mod i18n_basic;
mod i18n_me_security;
mod i18n_phase2;
mod introspection;
mod key_rotation;
mod ldap_returning_signin;
mod lockout;
mod logout_jwks;
mod make_0_103_0_dependency_fixture;
mod me_security;
mod metrics_boundary;
mod metrics_listener;
mod metrics_session_validity;
mod metrics_wiring;
mod mfa;
mod must_attempt_descriptor_coverage;
mod n2b_account_menu;
mod n2b_signed_out;
mod n2c_account_chrome;
mod n2e_choice_and_match;
mod no_shared_e2e_ports;
mod o1_startup_key_check;
mod o2a_cli_registry;
mod o2b_docs_use_new_forms;
mod o2b_init_and_first_run;
mod oidc_flow;
mod passkey_registration_notice;
mod password_change;
mod password_min_len;
mod q2_navigation;
mod q3_help_and_dashboard;
mod q3b_hibp_mode;
mod q4_app_form;
mod q5_lists;
mod r071_last_admin_safeguard;
mod r094_cycle_i_u20_revoke_idempotent;
mod r094_cycle_j_stage10_fix_round_gc;
mod r094_cycle_j_stage10_r1_must_attempt;
mod r094_m2a_c15_dynamic_register;
mod r094_m2a_consent_policy_persistence;
mod r094_m2b_wave4_stage1_client_lifecycle;
mod r094_m2b_wave4_stage2_client_update_form;
mod r094_m2b_wave4_stage3_client_metadata;
mod r094_m2b_wave4_stage4_cors_cache;
mod r095_m3_stage1_registration_validation;
mod r095_m3_stage1b_loopback_port_matching;
mod r095_m3_stage2_field_rules;
mod r095_m3_stage3_response;
mod r095_m3_stage4a_persistence;
mod r095_m3_stage4b_enforce_matrix;
mod r095_m3_stage5_browser_presentation;
mod r096_a_harness;
mod r096_a_stage3a_jwks;
mod r096_a_stage4a_verify;
mod r096_a_stage9_well_known;
mod r096_b1_stage10b_f03_scope;
mod r096_b1_stage12a;
mod r096_b1_stage12b;
mod r096_b1_stage4;
mod r096_b1_stage5;
mod r096_b1_stage6a;
mod r096_b1_stage6b;
mod r096_b1_stage6c;
mod r096_b1_stage6e;
mod r096_b1_stage7;
mod r096_b2_stage3_preflight;
mod r096_b2_stage4_c17_enable_disable;
mod r096_b2_stage4_c17_scope;
mod r096_b2_stage5_admin_surface;
mod r096_b2_stage5b_login_buttons;
mod r096_b2_stage6_c18_c20_scope;
mod r096_b2_stage6_delete_and_unlink;
mod r096_b2_stage6b_fixture_host;
mod r097_stage4_logout;
mod r101_r3;
mod r101_series2;
mod r102_stage1;
mod r102_stage2;
mod r102_stage3;
mod r102_stage4;
mod r102_stage6;
mod r102_stage7;
mod r103_reset_mfa;
mod r103_stage1;
mod r103_stage2;
mod r103_stage3;
mod r103_stage4;
mod r103_stage5;
mod r104_closure_item3;
mod r104_stage1_commit3_labels;
mod r104_stage1_fix_round1_evidence8_deleted_marks;
mod r104_stage1_fix_round1_evidence9_audit_log_gaps;
mod r104_stage1_fix_round1_evidence9_dashboard_card;
mod r105_escaping;
mod r106_backup_restore_hardening;
mod r108_c10_endings;
mod r108_c10_offsite_next_and_refusal_link;
mod r108_c10_root_landing;
mod r108_c1_c2_c3_confirm_actions;
mod r108_c4_result_notices;
mod r108_c5_next_redirect;
mod r108_c6_true_refusal_link;
mod r108_c7_passkey_origin;
mod r108_c8_error_fallback;
mod r108_c9_form_sweep;
mod r108_not_saved_notice;
mod r112;
mod r112_stage2;
mod r115_stage1;
mod r115_stage2;
mod r115_stage3;
mod r118;
mod r11_login_failure;
mod r120;
mod r120_routes;
mod r121;
mod r122;
mod r122_routes;
mod r123;
mod r123_d4_token_endpoint;
mod r124_stage2;
mod r126;
mod r134_step1_egress_client;
mod r134_step2_endpoint_origins;
mod r134_step3_validating_resolver;
mod r136_step1_self_registered_marker;
mod r140_stage1_app_identity;
mod r142_stage4_preview_upgrade;
mod r142_stage5_pre_migration_backup;
mod r143_no_ca_certificates;
mod r147_log_output;
mod r147_n1;
mod r147_n1_consent_on_create;
mod r150_r0_backup_env_key;
mod r150_r1_identity;
mod r150_r2_rename;
mod r150_stage3_language_lists;
mod r152_q6_prompt_reauth;
mod r152_q6a_sign_in_time;
mod r152_q6b_federated_freshness;
mod r152_q6c_select_account;
mod r152_q8_discovery_claims;
mod r153_r6_continue_page;
mod r154_stage2_federated_step_up;
mod r155_console_checks;
mod r155_d3_setup_deployment;
mod r155_seed_enabled_scope;
mod r156_routes;
mod r_pre_release_repair2_passphrase_echo;
mod r_pre_release_repair3_smtp_settings_staging;
mod r_pre_release_repairs_fix_round_1;
mod refresh_theft;
mod request_id;
mod rfc030_033_035;
mod rfc6749_error_format;
mod scope_logout;
mod sec_headers;
mod session_limits;
mod settings;
mod setup_wizard;
mod sign_in_return_path;
mod step_up_totp;
mod step_up_webauthn;
mod user_identity_invariants;
