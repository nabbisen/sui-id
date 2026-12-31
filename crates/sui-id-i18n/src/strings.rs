//! Translatable string table.
//!
//! Adding a new translatable text means adding a field here. The
//! exhaustive struct literal in each `static STRINGS_*` constant
//! (see [`crate::ja`], [`crate::en`]) then fails to compile until
//! every locale supplies a value, which is what gives us
//! "translation completeness" as a compile-time guarantee.

/// All translatable UI strings.
///
/// Keep field names descriptive — the field name is what shows up
/// at every call site, and `t.login_button_submit` is much easier
/// to grep for than `t.s127`.
///
/// Group fields by area with section comments. When a string has
/// variable interpolation, expose it as a method below the struct
/// (`impl Strings { pub fn n_outstanding_tokens(...) }`) rather
/// than as a field.
pub struct Strings {
    // ---- Generic UI ----
    pub button_save: &'static str,
    pub button_cancel: &'static str,
    pub button_back: &'static str,
    pub button_edit: &'static str,
    pub button_view_detail: &'static str,
    pub button_continue: &'static str,
    pub button_delete: &'static str,
    pub danger_zone_title: &'static str,
    pub button_create: &'static str,
    pub button_confirm: &'static str,
    pub button_test: &'static str,
    pub badge_enabled: &'static str,
    pub badge_disabled: &'static str,
    pub badge_ok: &'static str,
    pub badge_warn: &'static str,
    pub badge_error: &'static str,
    pub label_optional: &'static str,
    pub label_required: &'static str,
    pub muted_none: &'static str,

    // ---- Language native names (RFC 051) ----
    // RFC 150 stage 3 (language-lists addition): the language picker no
    // longer names a locale by hand -- it reads `Locale::ALL` and labels
    // each with `Locale::native_name()` (`pages/common.rs`'s
    // `language_choices`), so `locale_native_ja`/`locale_native_en`/
    // `locale_native_zh_hans` were removed as dead fields.
    /// Name of the Traditional Chinese locale in the current locale's language.
    /// Used by the language picker once zh-Hant translations are complete.
    pub locale_native_zh_hant: &'static str,

    // ---- Lifetime formatting (RFC 051) ----
    // Used by fmt_lifetime() to render durations like "30 days (2592000s)".
    pub fmt_lifetime_days: fn(i64, i64) -> String,
    pub fmt_lifetime_hours: fn(i64, i64) -> String,
    pub fmt_lifetime_minutes: fn(i64, i64) -> String,

    // ---- Settings: Auth extensions (RFC 051; editable, RFC 151) ----
    pub settings_auth_min_length_value: fn(usize) -> String,
    /// RFC 151 §3: always shown under the minimum-length field,
    /// administrator or auditor alike. Takes the floor (`12`), not a
    /// runtime value -- it states a fixed property of the setting, not
    /// its current value.
    pub settings_auth_min_length_hint: fn(usize) -> String,
    /// Shown only in dev mode, beneath the hint above. Takes dev
    /// mode's own fixed minimum (`8`).
    pub settings_auth_min_length_dev_note: fn(usize) -> String,
    /// A refused save's flash, re-rendering the tab. `(floor, ceiling)`.
    pub settings_auth_min_length_flash_invalid: fn(usize, usize) -> String,
    pub settings_auth_recovery_codes_label: &'static str,
    pub settings_auth_recovery_codes_value: fn(usize) -> String,
    pub settings_auth_mfa_note_prefix: &'static str,
    pub settings_auth_mfa_note_suffix: &'static str,

    // ---- Settings: Logs extensions (RFC 051) ----
    pub settings_logs_lede: &'static str,
    pub settings_logs_kv_format: &'static str,
    pub settings_logs_kv_filter: &'static str,
    pub settings_logs_audit_link_prefix: &'static str,
    pub settings_logs_audit_link_suffix: &'static str,

    // ---- Settings: Advanced/Other extensions (RFC 051) ----
    pub settings_advanced_lede: &'static str,
    pub settings_advanced_storage_note_prefix: &'static str,
    pub settings_advanced_storage_note_suffix: &'static str,
    pub settings_advanced_users_count: fn(usize) -> String,
    pub settings_advanced_clients_count: fn(usize) -> String,

    // ---- Settings: Email extensions (RFC 051) ----
    pub settings_email_enable_checkbox: &'static str,
    pub settings_email_enable_hint: &'static str,
    /// RFC 144 (Refresh, §3): visible hint, not a placeholder — shown
    /// when a password is already stored (renamed from
    /// settings_email_password_placeholder_change).
    pub settings_email_password_hint_change: &'static str,
    /// Shown when no password is stored yet (renamed from
    /// settings_email_password_placeholder_none).
    pub settings_email_password_hint_none: &'static str,
    pub settings_email_base_url_hint: &'static str,
    pub settings_email_save_button: &'static str,
    pub settings_email_test_section: &'static str,
    pub settings_email_test_lede: &'static str,

    // ---- Navigation ----
    pub nav_dashboard: &'static str,
    pub nav_users: &'static str,
    pub nav_signing_keys: &'static str,
    /// RFC 096-B2 S5.
    pub nav_federation_providers: &'static str,
    pub nav_audit: &'static str,
    pub nav_settings: &'static str,
    pub nav_profile: &'static str,
    /// Nav label for the consolidated self-service security surface
    /// (RFC 055, v0.44.0). Replaces the use of `nav_profile` which
    /// pointed to the legacy `/admin/profile` single page.
    pub nav_apps: &'static str,
    pub nav_my_account: &'static str,
    pub settings_tab_general: &'static str,
    pub settings_tab_advanced: &'static str,
    pub me_overview_last_login: &'static str,
    pub me_overview_first_login: &'static str,
    pub nav_security: &'static str,
    pub nav_logout: &'static str,
    pub a11y_skip_to_main: &'static str,
    pub nav_aria_main: &'static str,
    /// RFC 149 §1/§2: the sidebar's six group headings.
    pub nav_group_overview: &'static str,
    pub nav_group_people: &'static str,
    pub nav_group_applications: &'static str,
    pub nav_group_sign_in: &'static str,
    pub nav_group_security: &'static str,
    pub nav_group_system: &'static str,
    /// RFC 149 §1: items with no pre-existing label to reuse. The
    /// others reuse `nav_dashboard`/`nav_users`/`nav_apps`/
    /// `nav_federation_providers`/`nav_signing_keys`/`nav_audit`/
    /// `settings_tab_general`/`settings_tab_email`/`settings_tab_logs`.
    pub nav_item_sign_in_settings: &'static str,
    pub nav_item_sessions_and_lockout: &'static str,
    pub nav_item_about_this_server: &'static str,
    /// RFC 149 §2: the narrow-screen fold's `<summary>` label.
    pub nav_menu_toggle: &'static str,

    // ---- Theme toggle (RFC 050; RFC 149 §3: in the account menu) ----
    pub theme_toggle_group: &'static str,
    pub theme_toggle_light: &'static str,
    pub theme_toggle_auto: &'static str,
    pub theme_toggle_dark: &'static str,

    // ---- Status words (RFC 052) ----
    // Single source of truth for the status badges that previously
    // duplicated their text+class assignment across 24+ call sites.
    // Used via `components::status_badge(t, kind)`.
    pub status_active: &'static str,
    pub status_disabled: &'static str,
    pub status_deleted: &'static str,
    pub status_admin: &'static str,
    pub status_on: &'static str,
    pub status_off: &'static str,
    pub status_in_use: &'static str,
    pub status_retired: &'static str,
    pub status_published: &'static str,
    pub status_pending: &'static str,
    pub status_healthy: &'static str,
    pub status_unhealthy: &'static str,
    pub status_unknown: &'static str,
    /// RFC 136 D2: marks a client whose `registered_via` is `'dynamic'` —
    /// it registered itself through a protocol endpoint, not an
    /// administrator. Shown only on that marker; an administrator-created
    /// client gets no badge at all (its creation is not news to the
    /// administrator who did it).
    pub status_self_registered: &'static str,
    /// RFC 095 M3 stage 4a §5: marks a client row whose
    /// `token_endpoint_auth_method` is `NULL` — never recorded (a row that
    /// predates migration `0049`, or an administrator-created client,
    /// which is never asked). Shown only on that marker, the same shape as
    /// `status_self_registered` — a recorded method gets no badge here.
    /// Must never be confused with `client_secret_basic`: this exists
    /// specifically so "unrecorded" cannot be misread as a default value.
    pub status_auth_method_unrecorded: &'static str,
    /// RFC 095 M3 stage 4b §0.2: marks a client row whose
    /// `token_endpoint_auth_method` holds a value outside the closed set
    /// — present, but unparseable, which only a database changed from
    /// outside the application can produce.
    pub status_auth_method_unrecognized: &'static str,

    // ---- Outcome badges (RFC 104 D2/D3) ----
    // One source of truth for an audit row's outcome word, previously
    // duplicated across three pages. See
    // `sui_id_web::components::badges::outcome_badge`.
    pub outcome_done: &'static str,
    pub outcome_refused: &'static str,
    pub outcome_failed: &'static str,
    pub outcome_active: &'static str,
    pub outcome_inactive: &'static str,

    // ---- A session's sign-in method (RFC 104 §5c) ----
    // One source of truth for the factor words a session list shows,
    // previously English-only and, for `Fed`, undifferentiated between
    // a directory sign-in and one through an identity provider (both
    // set `AuthMethod::Fed` -- see its own doc comment). Which one it
    // was is told apart by `authenticated_by`, not stored twice.
    // See `sui_id::http::handlers::describe_auth_methods`.
    pub auth_method_password: &'static str,
    pub auth_method_totp: &'static str,
    pub auth_method_recovery_code: &'static str,
    pub auth_method_passkey: &'static str,
    pub auth_method_directory: &'static str,
    pub auth_method_identity_provider: &'static str,

    // ---- Empty placeholders (RFC 052) ----
    // For rendering "no value" / "any" / "fallback" cells consistently.
    // The em-dash `empty_dash` replaces the ASCII `-` previously used,
    // because U+2014 renders consistently across CJK and Latin fonts
    // and is unambiguous (the ASCII hyphen could be confused with a
    // real value).
    pub empty_dash: &'static str,
    pub empty_any: &'static str,
    pub empty_none: &'static str,
    pub empty_falls_back_redirect_uris: &'static str,
    pub empty_no_email: &'static str,
    pub empty_not_set: &'static str,

    // ---- Copy-to-clipboard button (RFC 053) ----
    // The clipboard button reads `copy_button_label` for its idle text
    // and `copy_button_label_done` for its post-click confirmation. The
    // aria-label / title attributes are built from
    // `copy_button_aria_template`, where `{noun}` is replaced with one
    // of the `copy_noun_*` strings at the call site.
    pub copy_button_label: &'static str,
    pub copy_button_label_done: &'static str,
    pub copy_button_aria_template: &'static str,
    pub copy_noun_client_id: &'static str,
    pub copy_noun_client_secret: &'static str,
    pub copy_noun_jwks_uri: &'static str,
    pub copy_noun_redirect_uri: &'static str,
    pub copy_noun_audit_row_id: &'static str,
    pub copy_noun_setup_token: &'static str,
    pub copy_noun_recovery_code: &'static str,
    pub copy_noun_passkey_id: &'static str,

    // ---- Login ----
    pub signed_out_flash: &'static str,
    pub login_title: &'static str,
    pub login_username_label: &'static str,
    pub login_password_label: &'static str,
    pub login_submit: &'static str,
    pub login_passkey_button: &'static str,
    /// Shown when a non-admin user attempts to log in directly to the
    /// admin panel (not via the OIDC flow). The session is not established.
    pub login_no_admin_access: &'static str,
    pub login_passkey_primary: &'static str,
    pub login_forgot_password_link: &'static str,
    /// Shown in the link's place when no mail can be sent: the form
    /// it leads to does not exist then.
    pub login_forgot_password_ask_admin: &'static str,
    pub login_invalid_credentials: &'static str,
    pub login_account_locked: &'static str,
    pub login_reset_ok_banner: &'static str,
    /// RFC 096-B1 stage 6e: the bounded map's generic bucket, for every
    /// `fed_error` value — known or unrecognised — that is not one of the
    /// three more specific messages below. By far the largest bucket (a
    /// transport, token, signature, claims, or validation failure during
    /// the federation handshake): see `handlers::federation::fed_error_
    /// message`'s own doc comment for the full membership and why each
    /// value lands here rather than getting its own message.
    pub login_fed_retry: &'static str,
    /// A provider- or account-level issue only an administrator can act
    /// on: the provider is disabled, its configuration has drifted, its
    /// discovery document names a disallowed origin, or the sign-in
    /// commit itself failed for a reason already uniform with every other
    /// post-identification failure (RFC 102 L04). Fix round R1 (2026-10-12
    /// review): worded as "this account or provider" rather than "right
    /// now", because `signin_failed` can mean the user's own account is
    /// disabled or deleted, not merely that the provider is temporarily
    /// unavailable -- the old wording's "right now" implied a transient,
    /// external condition that is not true for every member.
    pub login_fed_contact_admin: &'static str,
    /// RFC 096 `:714-715`'s oracle concern, directly: shown for both
    /// `email_collision` and `link_required` alike, so a caller cannot
    /// tell "this upstream identity collided with a local account" apart
    /// from "this upstream identity simply has no link yet" — the pair
    /// stage 5 already made the *decision* generic for; this is the
    /// matching *message*. Fix round R1 (2026-10-12 review): reworded to
    /// say nothing about whether a local account exists. The prior
    /// wording ("your account could not be automatically linked")
    /// asserted an account that `link_required` does not have -- true
    /// for `email_collision` (an account exists, unlinked) but false for
    /// `link_required` (no account was ever matched), which is the
    /// second half of the project's own philosophy failing in the one
    /// string this stage exists to add. The new wording ("this sign-in
    /// could not be linked to a local account automatically") is true of
    /// both: an existing account that was not auto-linked, and no
    /// account to link to at all, read the same sentence without either
    /// being told something false about their own case.
    pub login_fed_link_required: &'static str,
    /// Shown for the `unverified_email` `fed_error` bucket (RFC 096 P3).
    /// sui-id keeps only `verified_email: Option<…>`
    /// (`http/identity_capability.rs`), so at render time it cannot tell
    /// an absent email claim from one the provider sent but marked
    /// unverified — the text must be true in both cases, so it claims
    /// only that no verified email arrived, not that the provider said
    /// anything about verification (N2d, 2026-11-18).
    pub login_fed_no_verified_email: &'static str,
    /// RFC 152 D2 (Q6b) §3: a relying party asked for a fresh sign-in,
    /// sui-id asked this provider for one, and it did not confirm it.
    /// Unlike every other federated-failure bucket, this points at
    /// another way to sign in or trying again, not at an administrator
    /// — the provider itself is not necessarily misconfigured.
    pub login_fed_not_confirmed_fresh: &'static str,

    // ---- select_account (RFC 152 D3, Q6c) ----
    pub select_account_title: &'static str,
    /// Prefix shown before the account's display name on the
    /// *Continue* button: `"{select_account_continue_as} {name}"`.
    pub select_account_continue_as: &'static str,
    pub select_account_switch: &'static str,
    /// `{name}`-templated, the same `.replace` precedent as
    /// [`Self::login_federation_button`].
    pub select_account_switch_signs_out: &'static str,
    pub select_account_different_account_notice: &'static str,

    /// RFC 096-B2 S5b: the divider label above the federation-provider
    /// buttons group, same `divider-with-label` shape the passkey option
    /// already uses above the password form.
    pub login_federation_divider: &'static str,
    /// RFC 096-B2 S5b: one federation-provider's own "Sign in with …"
    /// button label, a `{name}`-templated string (`pages/me_security/
    /// overview.rs:75`'s own `.replace` precedent) filled in with the
    /// provider's `display_name`.
    pub login_federation_button: &'static str,
    /// RFC 152 D2 (Q6): shown on `/admin/login` when `reauth=1` means a
    /// pre-existing session is not being forwarded straight through — a
    /// `{name}`-templated string, filled in with the requesting
    /// client's validated name, the same `.replace` precedent as
    /// [`Self::login_federation_button`].
    pub login_reauth_notice: &'static str,
    /// The sign-in page, after a form was sent with no live session.
    pub login_not_saved_notice: &'static str,

    // ---- Setup wizard ----
    pub setup_step_welcome: &'static str,
    pub setup_step_admin: &'static str,
    pub setup_step_done: &'static str,
    pub setup_welcome_title: &'static str,
    pub setup_welcome_lede: &'static str,
    pub setup_welcome_lede2: &'static str,
    pub setup_welcome_begin: &'static str,
    pub setup_admin_title: &'static str,
    pub setup_admin_lede: &'static str,
    pub setup_admin_token_label: &'static str,
    pub setup_admin_token_hint: &'static str,
    pub setup_admin_username_label: &'static str,
    pub setup_admin_email_label: &'static str,
    pub setup_admin_email_hint: &'static str,
    pub setup_admin_display_label: &'static str,
    pub setup_admin_password_label: &'static str,
    /// RFC 151 §3: takes the minimum (the floor at setup time, always
    /// 12) as an argument -- no translation writes the number itself.
    pub setup_admin_password_hint: fn(usize) -> String,
    pub setup_admin_confirm_label: &'static str,
    pub setup_admin_submit: &'static str,
    pub setup_done_title: &'static str,
    pub setup_done_lede: &'static str,
    pub setup_done_next_steps_title: &'static str,
    pub setup_done_next_step_register_clients: &'static str,
    /// RFC 155's interim check, F5/F7: the next-step line naming that
    /// the admin console needs two-factor authentication, with the same
    /// verb ("set up") its button uses.
    pub setup_done_next_step_two_factor: &'static str,
    pub setup_done_next_step_review_settings: &'static str,
    /// RFC 155's option C (`0.100.0`): names the two console settings
    /// (by the console's own existing headings) the wizard used to ask
    /// for and no longer does, with no value shown -- `/setup/done`
    /// needs no sign-in, and a value here would leak the HIBP mode to
    /// anyone. Each path arg is `sui_id_web::layout::nav_path(item, t)`
    /// (RFC 155's F5-F10 check, F11), so a renamed *or regrouped* menu
    /// item renames the sentence -- not just a renamed one. Args, in
    /// order: the language setting's label, its path; the breach-check
    /// setting's label, its path.
    pub setup_done_console_settings_note: fn(&str, &str, &str, &str) -> String,
    /// RFC 155 D2/D3: the done page's one button, retargeted from the
    /// admin console to `/me/security/overview` -- the same page and
    /// the same line D2 sends every factor-less console request to
    /// (RFC 155's interim check, F5) -- since the console refuses a
    /// console account with no factor and the wizard's administrator
    /// never has one yet.
    pub setup_done_set_up_two_factor: &'static str,
    pub setup_not_complete_title: &'static str,
    pub setup_not_complete_lede: &'static str,
    pub setup_password_mismatch: &'static str,
    pub setup_already_initialized: &'static str,
    pub setup_invalid_token: &'static str,
    /// Flash text shown at every entry point that refuses a new
    /// password under HIBP `Block` mode (the setup wizard,
    /// self-service change, and forgot-password/admin-link
    /// completion) -- not merely the setup wizard, despite the
    /// name this field had before the 0.100.0 fix round.
    pub password_breach_blocked: &'static str,
    /// Generic fallback flash text for an otherwise-unmapped
    /// setup-wizard error (e.g. an internal storage failure).
    pub setup_generic_failure: &'static str,

    // ---- Step-up auth ----
    pub step_up_title: &'static str,
    pub step_up_lede: &'static str,
    /// RFC 154 §3.6: names the action the person is about to confirm,
    /// read from the return-path table (`step_up_action_*` below) and
    /// shown as its own line — never composed grammatically into
    /// [`Self::step_up_lede`], whose sentence structure is each
    /// locale's own and would not survive splicing a noun phrase in.
    pub step_up_action_lede: fn(&str) -> String,
    pub step_up_code_label: &'static str,
    pub step_up_code_hint: &'static str,
    pub step_up_code_invalid: &'static str,
    pub step_up_passkey_alt: &'static str,
    pub step_up_passkey_button: &'static str,
    /// RFC 154 §3.6, the generic fallback: shown when `?return_to=` did
    /// not match any entry in the table (an invalid or unlisted path) —
    /// never [`Self::step_up_action_sign_out_everywhere`]'s wording, even
    /// though both collapse to the same `/me/security` redirect.
    pub step_up_action_generic: &'static str,
    /// Sign out every other session (`/me/security`'s own action).
    pub step_up_action_sign_out_everywhere: &'static str,
    pub step_up_action_manage_mfa: &'static str,
    pub step_up_action_manage_passkeys: &'static str,
    pub step_up_action_change_own_email: &'static str,
    pub step_up_action_disable_user: &'static str,
    pub step_up_action_delete_user: &'static str,
    /// RFC 156 D3.
    pub step_up_action_change_user_role: &'static str,
    pub step_up_action_reset_user_mfa: &'static str,
    pub step_up_action_issue_recovery_link: &'static str,
    pub step_up_action_rename_user: &'static str,
    pub step_up_action_change_user_email: &'static str,
    pub step_up_action_release_username: &'static str,
    pub step_up_action_unlink_federation: &'static str,
    pub step_up_action_delete_client: &'static str,
    pub step_up_action_manage_client: &'static str,
    pub step_up_action_disable_client: &'static str,
    pub step_up_action_enable_client: &'static str,
    pub step_up_action_rotate_client_secret: &'static str,
    pub step_up_action_delete_signing_key: &'static str,
    pub step_up_action_rotate_signing_key: &'static str,
    pub step_up_action_enable_federation_provider: &'static str,
    pub step_up_action_disable_federation_provider: &'static str,
    pub step_up_action_delete_federation_provider: &'static str,
    pub step_up_action_change_hibp_mode: &'static str,
    /// `0.99.0` stage 1 §3.3.
    pub step_up_action_change_idle_timeout: &'static str,
    pub step_up_action_change_max_sessions: &'static str,
    pub step_up_action_change_password_min_len: &'static str,
    pub step_up_action_confirm_email_settings: &'static str,
    /// RFC 154 D1: label of the password field on the step-up page, shown
    /// to an account with no second factor.
    pub step_up_password_label: &'static str,
    pub step_up_password_hint: &'static str,
    pub step_up_password_invalid: &'static str,
    /// RFC 154 stage 2 §3.3: button label for one linked, enabled
    /// provider on the `StepUpView::Provider` page. The argument is the
    /// provider's own display name.
    pub step_up_federated_sign_in_with: fn(&str) -> String,
    /// RFC 154 stage 2 §3.3: shown instead of any button when the
    /// account's federated-step-up account has no linked provider left
    /// enabled.
    pub step_up_federated_none_available: &'static str,
    /// RFC 154 stage 2 §3.3's `not_confirmed_fresh` reason sentence. The
    /// argument is the provider's own display name.
    pub step_up_federated_reason_not_confirmed_fresh: fn(&str) -> String,
    /// RFC 154 stage 2 §3.3's `other_identity` reason sentence. The
    /// argument is the provider's own display name.
    pub step_up_federated_reason_other_identity: fn(&str) -> String,
    /// RFC 154 stage 2 §3.3's `provider_unavailable` reason sentence. The
    /// argument is the provider's own display name. `other_session` has
    /// no sentence at all (dispatch §3.3: "it belongs to someone else's
    /// attempt"), so there is no field for it.
    pub step_up_federated_reason_provider_unavailable: fn(&str) -> String,
    /// Stage 2 review fix round F1's `not_completed` reason sentence: the
    /// provider returned an error response, or the callback's own attempt
    /// could not be claimed (expired, already used, or the wrong
    /// browser) -- neither is one of checks 1-3, only an exchange that
    /// never completed. The argument is the provider's own display name.
    pub step_up_federated_reason_not_completed: fn(&str) -> String,

    // ---- MFA challenge (login flow) ----
    pub mfa_challenge_title: &'static str,
    pub mfa_challenge_lede: &'static str,
    pub mfa_challenge_code_label: &'static str,
    pub mfa_challenge_submit: &'static str,
    pub mfa_challenge_passkey_alt: &'static str,
    pub mfa_challenge_passkey_button: &'static str,
    pub mfa_challenge_shell_title: &'static str,
    /// Flash shown when the submitted TOTP / recovery code does
    /// not verify. Same text covers both factors so the UI
    /// doesn't leak which one the user got wrong.
    pub mfa_challenge_failed_flash: &'static str,
    /// RFC 096-B1 stage 12b: shown instead of
    /// [`mfa_challenge_failed_flash`] only for a federated continuation
    /// bound to WebAuthn that received a code submission instead
    /// (`RejectedReason::MethodMismatch`, direction 2) -- the generic
    /// flash's "try again, or use a recovery code" is actively wrong
    /// here, since neither remedy can succeed. Safe to be this specific
    /// because the row is already bound (RFC 096 `:741-743`); it names
    /// the one actionable fact about this submission, not about whether
    /// the account or row exists.
    pub mfa_challenge_method_mismatch_flash: &'static str,

    // ---- Profile / self-service security (v0.29.1) ----
    pub profile_subtitle_template: &'static str,
    pub profile_recovery_save_now: &'static str,
    pub profile_recovery_save_lede: &'static str,
    /// RFC 149 §3 / Q3 §1 layer 1: the MFA tab's own purpose line.
    pub me_mfa_lede: &'static str,
    pub profile_mfa_section: &'static str,
    pub profile_mfa_totp_card_title: &'static str,
    pub profile_mfa_status_label: &'static str,
    pub profile_mfa_status_enabled: &'static str,
    pub profile_mfa_status_not_configured: &'static str,
    pub profile_mfa_regenerate_codes: &'static str,
    pub profile_mfa_disable_confirm: &'static str,
    pub profile_mfa_disable_button: &'static str,
    pub profile_mfa_enroll_lede: &'static str,
    pub profile_mfa_enroll_apps_note: &'static str,
    pub profile_mfa_enroll_button: &'static str,
    /// Flash shown after MFA enrolment completes successfully.
    /// Pinned in audit-friendly wording: "now enabled" reads as a
    /// state assertion that doubles as confirmation the action
    /// landed.
    pub profile_passkeys_section: &'static str,
    pub profile_passkeys_lede: &'static str,
    pub profile_passkeys_th_name: &'static str,
    pub profile_passkeys_th_registered: &'static str,
    pub profile_passkeys_th_last_used: &'static str,
    pub profile_passkeys_last_used_never: &'static str,
    pub profile_passkeys_delete_confirm: &'static str,
    pub profile_passkeys_delete_button: &'static str,
    pub profile_passkeys_empty: &'static str,
    pub profile_passkeys_register_section: &'static str,
    pub profile_passkeys_nickname_label: &'static str,
    pub profile_passkeys_nickname_hint: &'static str,
    /// RFC 154 D1: label of the current-password field on the shared
    /// step-up page, shown to any account with no second factor —
    /// adding one, or any other gated action. (RFC 102 B7 named this for
    /// adding a factor specifically; D1 widened it to every gate.)
    pub factor_add_password_label: &'static str,
    /// Hint under that field.
    pub factor_add_password_hint: &'static str,
    /// Uniform failure when the step-up page's password proof fails.
    pub factor_add_reauth_failed: &'static str,
    /// The directory could not be reached to confirm the password.
    pub factor_add_reauth_unavailable: &'static str,
    pub profile_passkeys_register_button: &'static str,
    pub profile_lang_section: &'static str,
    pub profile_lang_lede: &'static str,
    pub profile_lang_field_label: &'static str,
    /// Flash shown after a successful TOTP enrolment confirmation.
    pub profile_mfa_enrolled_flash: &'static str,
    /// Flash shown after recovery codes are regenerated.
    pub profile_recovery_regenerated_flash: &'static str,

    // ---- MFA setup (TOTP enrollment) ----
    pub mfa_setup_shell_title: &'static str,
    pub mfa_setup_title: &'static str,
    pub mfa_setup_lede: &'static str,
    pub mfa_setup_steps_title: &'static str,
    pub mfa_setup_step1: &'static str,
    pub mfa_setup_step2: &'static str,
    pub mfa_setup_step3: &'static str,
    pub mfa_setup_qr_card_title: &'static str,
    pub mfa_setup_secret_label: &'static str,
    pub mfa_setup_otpauth_summary: &'static str,
    pub mfa_setup_verify_card_title: &'static str,
    pub mfa_setup_code_label: &'static str,
    pub mfa_setup_code_hint: &'static str,
    pub mfa_setup_confirm_button: &'static str,

    // ---- Forgot password ----
    pub forgot_password_title: &'static str,
    pub forgot_password_lede: &'static str,
    pub forgot_password_email_label: &'static str,
    pub forgot_password_submit: &'static str,
    pub forgot_password_sent_title: &'static str,
    pub forgot_password_sent_lede: &'static str,
    pub forgot_password_sent_lede2: &'static str,
    /// RFC 124 D7: a route forward for the caller whose address is not
    /// registered, without revealing which caller that is — equally true
    /// whether or not the address matched an account. RFC 101 §6.5 (R3's
    /// dispatch §3.5) folded in a second, equally unrevealing cause: an
    /// unverified address on a real account is refused the same way, so
    /// this names both causes without distinguishing them.
    pub forgot_password_sent_lede3: &'static str,
    pub reset_password_title: &'static str,
    pub reset_password_lede: &'static str,
    pub reset_password_new_label: &'static str,
    /// RFC 151 §3: takes the minimum this request's `handlers::
    /// password_min_len` returned -- 8 in dev mode, else the current
    /// setting. No translation writes the number itself.
    pub reset_password_new_hint: fn(usize) -> String,
    /// RFC 103 D10: label of the reset-code field on `/reset-password`. The
    /// page's script fills and hides it from the link's fragment; without
    /// JavaScript the user pastes the code from the email.
    pub reset_password_token_label: &'static str,
    /// Hint under that field.
    pub reset_password_token_hint: &'static str,
    pub reset_password_confirm_label: &'static str,
    pub reset_password_submit: &'static str,
    pub reset_password_invalid_title: &'static str,
    pub reset_password_invalid_lede: &'static str,
    pub reset_password_invalid_request_again: &'static str,
    /// RFC 118 D4: the page a completed reset renders. Its lockout sentences
    /// are shown only to the holder of a token that was just consumed.
    pub reset_done_title: &'static str,
    pub reset_done_lede: &'static str,
    /// Sign-in had been refused after repeated failures, and that is cleared.
    pub reset_done_lockout_cleared: &'static str,
    /// Why a further refusal soon is worth noticing.
    pub reset_done_lockout_watch: &'static str,
    /// Before and after the time a second-factor lock lifts. A time, never a
    /// count.
    pub reset_done_second_factor_before: &'static str,
    pub reset_done_second_factor_after: &'static str,
    pub password_mismatch_flash: &'static str,
    pub reset_password_failed_flash: &'static str,
    /// RFC 151 §3: the policy refusal, naming the minimum that was
    /// actually checked against (`CoreError::PasswordTooShort`).
    pub password_too_short_flash: fn(usize) -> String,
    /// The fixed 256-character ceiling's own refusal
    /// (`CoreError::PasswordTooLong`) -- not a setting, so not
    /// parameterized; only localized.
    pub password_too_long_flash: fn(usize) -> String,
    /// RFC 097 M5 stage 2 part 4 fix dispatch item 1: an optional
    /// email field that does not look like an address
    /// (`CoreError::InvalidEmailAddress`). `0.100.0` conformance
    /// follow-up (F3): the one wording for this refusal, at every site
    /// that writes or sends to an address and finds it unshaped --
    /// the admin create-user form, the setup wizard, and both
    /// self-service and administrator-driven email change. Says what
    /// is expected, not just that the check failed.
    pub invalid_email_address_flash: &'static str,
    /// Common navigational link from forgot-password / reset-password
    /// flows back to the login screen. Reused across multiple
    /// auth-flow views.
    pub back_to_login: &'static str,

    // ---- /verify-email (RFC 101 R3 F1) ----
    pub verify_email_signed_in_title: &'static str,
    /// "This confirms that `<address>` is yours. Password reset links
    /// will be sent here." The argument is the account's current
    /// address — read fresh from the session, never from the token.
    pub verify_email_signed_in_lede: fn(&str) -> String,
    /// Review fix round 1 (E4): this page's own label for the pasted
    /// code field. The mail carries no "reset code" — reusing
    /// `reset_password_token_label` names the wrong flow.
    pub verify_email_code_label: &'static str,
    pub verify_email_confirm_button: &'static str,
    pub verify_email_signed_out_title: &'static str,
    /// "Sign in first, then open the link in the email again. It
    /// works until it expires." No address shown signed out.
    pub verify_email_signed_out_lede: &'static str,
    pub verify_email_signed_out_sign_in_link: &'static str,
    pub verify_email_invalid_title: &'static str,
    pub verify_email_invalid_lede: &'static str,
    pub verify_email_wrong_account_title: &'static str,
    pub verify_email_wrong_account_lede: &'static str,
    pub verify_email_address_changed_title: &'static str,
    pub verify_email_address_changed_lede: &'static str,
    pub verify_email_success_title: &'static str,
    pub verify_email_success_lede: &'static str,
    pub verify_email_back_to_account: &'static str,

    // ---- /me/security/email/change, /confirm-email-change (RFC 101
    //      series 2, R4) ----
    pub me_email_change_form_title: &'static str,
    pub me_email_change_form_label: &'static str,
    pub me_email_change_form_button: &'static str,
    pub me_email_change_refused_same_address: &'static str,
    pub me_email_change_refused_too_many: &'static str,
    /// RFC 001 requirement 6 (0.100.0 fix round): SMTP is unconfigured
    /// or disabled, so the confirmation mail an email change depends
    /// on cannot be sent.
    pub me_email_change_refused_smtp_off: &'static str,
    /// `0.100.0` conformance follow-up, fix round (G1): the same refusal
    /// as `me_email_change_refused_smtp_off`, but for a viewer whose role
    /// is administrator -- the one reader who can fix it, so it points
    /// them at the setting instead of telling them to ask themselves.
    pub me_email_change_refused_smtp_off_admin: &'static str,
    pub me_email_change_confirm_title: &'static str,
    /// "A confirmation link will be sent to `<new>`." (dispatch §3.3).
    pub me_email_change_confirm_lede: fn(&str) -> String,
    /// "Your current address, `<current>`, stays in effect until you
    /// open that link while signed in. Password reset links go to it
    /// until then." (dispatch §3.3).
    pub me_email_change_confirm_current_stays: fn(&str) -> String,
    /// Replaces [`Self::me_email_change_confirm_current_stays`] when
    /// there is no current address (dispatch §3.3).
    pub me_email_change_confirm_no_current: &'static str,
    pub me_email_change_confirm_button: &'static str,
    pub me_email_change_confirm_cancel: &'static str,
    pub me_overview_email_change_button: &'static str,
    /// "Change to `<new>` waiting for confirmation, until `<expires>`"
    /// (dispatch §3.7). Two arguments: new address, then the
    /// formatted expiry.
    pub me_overview_email_pending_change: fn(&str, &str) -> String,
    pub me_overview_email_pending_cancel_button: &'static str,
    pub confirm_email_change_signed_in_title: &'static str,
    /// "This changes the email address on your account from
    /// `<current>` to `<new>`. Password reset links will be sent to
    /// `<new>`." (dispatch §3.4). Two arguments: current, then new.
    pub confirm_email_change_signed_in_lede: fn(&str, &str) -> String,
    /// "There is no change waiting on this account." (dispatch §3.4,
    /// signed in with no live request).
    pub confirm_email_change_no_live_request: &'static str,
    pub confirm_email_change_address_taken_title: &'static str,
    pub confirm_email_change_address_taken_lede: &'static str,
    pub confirm_email_change_success_title: &'static str,
    /// Names the new address the account now has.
    pub confirm_email_change_success_lede: fn(&str) -> String,

    // ---- Settings hub ----
    pub settings_title: &'static str,
    pub settings_lede: &'static str,
    pub settings_tab_basic: &'static str,
    pub settings_tab_logs: &'static str,
    pub settings_tab_email: &'static str,
    pub settings_tab_other: &'static str,
    pub settings_basic_section: &'static str,
    pub settings_basic_oidc_section: &'static str,
    pub settings_basic_issuer: &'static str,
    pub settings_basic_listen_addr: &'static str,
    pub settings_basic_cookie_secure: &'static str,
    pub settings_basic_trusted_proxies: &'static str,
    pub settings_basic_trusted_proxies_none: &'static str,
    pub settings_basic_default_lang: &'static str,
    pub settings_basic_default_lang_hint: &'static str,
    pub settings_basic_save: &'static str,
    pub settings_basic_saved: &'static str,

    // ---- Profile ----
    pub profile_title: &'static str,
    pub profile_username_label: &'static str,
    pub profile_email_label: &'static str,
    pub profile_display_name_label: &'static str,
    pub profile_lang_label: &'static str,
    pub profile_lang_hint: &'static str,
    pub profile_lang_browser_default: &'static str,
    pub profile_save: &'static str,
    pub profile_saved: &'static str,

    // ---- Password change ----
    pub password_change_title: &'static str,
    pub password_change_lede: &'static str,
    pub password_change_current_label: &'static str,
    pub password_change_new_label: &'static str,
    /// Hint shown under the new-password input. Reminds the user
    /// that a long passphrase beats a short complicated string. RFC
    /// 151 §3: takes the minimum this request's `handlers::
    /// password_min_len` returned.
    pub password_change_new_hint: fn(usize) -> String,
    pub password_change_confirm_label: &'static str,
    pub password_change_revoke_others_label: &'static str,
    /// Hint shown under the "sign out other sessions" checkbox.
    pub password_change_revoke_others_hint: &'static str,
    pub password_change_submit: &'static str,
    pub password_change_wrong_current: &'static str,
    pub password_change_done_flash: &'static str,
    /// RFC 144 N2e §2: shown by `/static/password-match.js` once a
    /// confirmation field has content and matches the field it
    /// confirms. Never sent anywhere; the comparison runs in the page.
    pub password_match_yes: &'static str,
    /// Same as [`Self::password_match_yes`], for the non-matching case.
    pub password_match_not_yet: &'static str,

    // ---- /me/security (self-service security page) ----
    pub me_security_title: &'static str,
    /// Lede line; rendered as `<strong>{username}</strong> {me_security_signed_in_as_suffix}`.
    pub me_security_signed_in_as_suffix: &'static str,
    pub me_security_admin_link: &'static str,
    pub me_security_mfa_section: &'static str,
    pub me_security_mfa_status_label: &'static str,
    pub me_security_mfa_status_enabled: &'static str,
    pub me_security_mfa_factor_totp: &'static str,
    /// Format string fragment; the call site interpolates the
    /// passkey count via `format!("{n} {label}")`.
    pub me_security_mfa_factor_passkey_n: &'static str,
    pub me_security_mfa_disabled_title: &'static str,
    pub me_security_mfa_disabled_lede: &'static str,
    pub me_security_mfa_manage: &'static str,
    // ---- Self-service MFA tab extensions (RFC 055, 056) ----
    pub me_security_mfa_recovery_section_label: &'static str,
    pub me_security_mfa_recovery_codes_remaining: fn(usize) -> String,
    /// Success banner shown after `POST /me/security/language` (RFC 057).
    pub me_security_language_saved_banner: &'static str,

    // ---- Aria-label nav landmarks (RFC 054, v0.44.0) ----
    // Short navigation cues announced by screen readers. Distinct
    // from the visible labels so the announcement names the
    // landmark's purpose without being redundant with on-page text.
    pub setup_steps_aria: &'static str,
    pub me_security_tabs_aria: &'static str,
    pub me_security_password_change_link: &'static str,
    pub me_security_sessions_section: &'static str,
    pub me_security_sessions_lede: &'static str,
    pub me_security_sessions_th_started: &'static str,
    pub me_security_sessions_th_expires: &'static str,
    pub me_security_sessions_th_factors: &'static str,
    pub me_security_sessions_current_badge: &'static str,
    pub me_security_sessions_revoke: &'static str,
    pub me_security_sessions_revoke_confirm: &'static str,
    pub me_security_sessions_revoke_all_others: &'static str,
    pub me_security_sessions_revoke_all_others_confirm: &'static str,
    // RFC 108 C4: ?msg= flashes on this page, following the
    // ?passkey_notice= pattern.
    pub me_sessions_revoked_one_notice: &'static str,
    pub me_sessions_revoked_others_notice: &'static str,
    pub me_sessions_no_other_sessions_notice: &'static str,
    pub me_sessions_unknown_notice: &'static str,
    pub me_security_activity_section: &'static str,
    pub me_security_activity_lede: &'static str,
    pub me_security_activity_th_when: &'static str,
    pub me_security_activity_th_event: &'static str,
    pub me_security_activity_th_result: &'static str,
    pub me_security_activity_th_note: &'static str,

    // ---- Email subjects (notifications) ----
    pub email_subject_password_reset: &'static str,
    pub email_subject_password_changed: &'static str,
    pub email_greeting_suffix: &'static str,
    pub email_password_reset_intro: &'static str,
    pub email_password_reset_link_label: &'static str,
    pub email_password_reset_disregard: &'static str,
    /// RFC 103 D10: the line before the reset code in the email, for a
    /// reader whose browser does not run the page's script. The argument is
    /// the reset page's URL.
    pub email_password_reset_token_hint: fn(&str) -> String,
    pub email_password_changed_intro: &'static str,
    pub email_password_changed_security_warning: &'static str,
    pub email_password_changed_link_security: &'static str,
    /// RFC 101 R3: the verification-link mail's subject.
    pub email_subject_verify_email: &'static str,
    /// What the link is for, which account it is for (the argument is the
    /// username), that it works for 24 hours, and that it takes effect only
    /// when opened while signed in to that account (RFC 101 R3's dispatch
    /// §3.3).
    pub email_verify_email_intro: fn(&str) -> String,
    pub email_verify_email_link_label: &'static str,
    /// Review fix round 1 (E4): without JavaScript, the link's
    /// fragment never reaches the form, and the mail carried no code
    /// to paste in instead. Mirrors `email_password_reset_token_hint`;
    /// the argument is the `/verify-email` page's own URL.
    pub email_verify_email_token_hint: fn(&str) -> String,
    pub email_verify_email_disregard: &'static str,

    // ---- Email change mail (RFC 101 series 2, R4/R5) ----
    /// The confirmation mail's subject, sent to the *new* address.
    pub email_change_subject_confirm: &'static str,
    /// What the link is for, which account it is for (the argument is
    /// the username), that it works for 24 hours, and that it takes
    /// effect only when opened while signed in to that account
    /// (dispatch §3.3, mirroring `email_verify_email_intro`).
    pub email_change_confirm_intro: fn(&str) -> String,
    pub email_change_confirm_link_label: &'static str,
    /// Subject of the mail sent to the new address when it is already
    /// in use by another account (dispatch §3.3's enumeration-safe
    /// branch).
    pub email_change_in_use_subject: &'static str,
    /// Says the address is already in use and nothing changed. The
    /// argument is the username of the account that asked.
    pub email_change_in_use_body: fn(&str) -> String,
    /// Shared subject for both notices to the *previous* address
    /// (dispatch §3.3 and §3.4 reuse one event name; this reuses one
    /// subject for the same reason).
    pub email_change_notice_subject: &'static str,
    /// The request-time notice body when the account holder asked for
    /// the change themselves. The argument is the username.
    pub email_change_notice_requested_body_self: fn(&str) -> String,
    /// The request-time notice body when an administrator started the
    /// change (R5). The argument is the username.
    pub email_change_notice_requested_body_admin: fn(&str) -> String,
    /// The confirm-time notice body: the change has taken effect. The
    /// argument is the username.
    pub email_change_notice_changed_body: fn(&str) -> String,
    /// "If it was not you: sign in, cancel it from your account page,
    /// and change your password. If you cannot sign in, ask an
    /// administrator for a recovery link." Appended to both notices.
    pub email_change_notice_recovery_sentence: &'static str,

    // ---- Errors / generic (RFC 042 extended) ----
    pub error_generic_title: &'static str,
    pub error_generic_lede: &'static str,
    pub error_not_found_title: &'static str,
    pub error_not_found_lede: &'static str,
    pub error_internal: &'static str,
    pub error_internal_lede: &'static str,
    pub error_too_many_requests_label: &'static str,
    pub error_too_many_requests_lede: &'static str,
    pub error_request_id_label: &'static str,
    pub error_back_home: &'static str,
    // Aliases used in locale files from prior sessions — kept for compatibility.

    // ---- Audit log labels ----
    pub audit_title: &'static str,
    pub audit_col_when: &'static str,
    pub audit_col_actor: &'static str,
    pub audit_col_action: &'static str,
    pub audit_col_target: &'static str,
    pub audit_col_outcome: &'static str,
    pub audit_col_note: &'static str,
    // ---- Settings tab (RFC 023 renames "Other" → "Advanced") ----

    // ---- Audit event labels (RFC 104 D1) ----
    // One field per live or retired event name (`registry::event_meaning`'s
    // own two closed lists), bound to both by
    // `tests::every_registered_and_retired_event_has_a_label_in_every_locale`.
    pub audit_event_auth_login_success: &'static str,
    pub audit_event_auth_login_failure: &'static str,
    pub audit_event_auth_lockout: &'static str,
    pub audit_event_auth_login_password_ok_mfa_required: &'static str,
    pub audit_event_auth_mfa_success: &'static str,
    pub audit_event_auth_mfa_failure: &'static str,
    pub audit_event_auth_mfa_lockout: &'static str,
    pub audit_event_auth_password_changed_self: &'static str,
    pub audit_event_auth_password_reset_requested: &'static str,
    pub audit_event_auth_password_reset_email_sent: &'static str,
    pub audit_event_auth_password_reset_email_failed: &'static str,
    pub audit_event_auth_password_reset_throttled: &'static str,
    pub audit_event_auth_password_reset_completed: &'static str,
    pub audit_event_auth_email_verification_requested: &'static str,
    pub audit_event_auth_email_verification_email_sent: &'static str,
    pub audit_event_auth_email_verification_email_failed: &'static str,
    pub audit_event_auth_email_verified: &'static str,
    pub audit_event_auth_email_change_requested: &'static str,
    pub audit_event_auth_email_change_email_sent: &'static str,
    pub audit_event_auth_email_change_email_failed: &'static str,
    pub audit_event_auth_email_change_notice_sent: &'static str,
    pub audit_event_auth_email_change_notice_failed: &'static str,
    pub audit_event_auth_email_changed: &'static str,
    pub audit_event_auth_email_change_cancelled: &'static str,
    pub audit_event_auth_refresh_rotated: &'static str,
    pub audit_event_auth_refresh_theft_detected: &'static str,
    pub audit_event_auth_session_revoked: &'static str,
    pub audit_event_auth_sessions_revoked: &'static str,
    pub audit_event_auth_consent_granted: &'static str,
    pub audit_event_auth_consent_revoked: &'static str,
    pub audit_event_auth_mfa_factor_added: &'static str,
    pub audit_event_auth_mfa_factor_removed: &'static str,
    pub audit_event_auth_mfa_factor_renamed: &'static str,
    pub audit_event_auth_step_up_success: &'static str,
    pub audit_event_auth_step_up_failure: &'static str,
    pub audit_event_auth_step_up_session_revoked: &'static str,
    pub audit_event_auth_step_up_federated_refused: &'static str,
    pub audit_event_auth_federation_signin_success: &'static str,
    pub audit_event_auth_federation_provisioned: &'static str,
    pub audit_event_auth_federation_mfa_required: &'static str,
    pub audit_event_auth_federation_mfa_success: &'static str,
    pub audit_event_auth_federation_mfa_rejected: &'static str,
    pub audit_event_auth_federation_mfa_exhausted: &'static str,
    pub audit_event_auth_federation_mfa_invalidated: &'static str,
    pub audit_event_auth_federation_signin_denied: &'static str,
    pub audit_event_auth_federation_signin_upstream_failure: &'static str,
    pub audit_event_auth_federation_takeover_blocked: &'static str,
    pub audit_event_auth_federation_link_required: &'static str,
    pub audit_event_auth_smtp_config_changed: &'static str,
    pub audit_event_auth_tokens_ended_at_upgrade: &'static str,
    pub audit_event_user_create: &'static str,
    pub audit_event_user_disable: &'static str,
    pub audit_event_user_enable: &'static str,
    pub audit_event_user_delete: &'static str,
    pub audit_event_user_role_change: &'static str,
    pub audit_event_user_display_name_change: &'static str,
    pub audit_event_user_language_change: &'static str,
    pub audit_event_user_username_change: &'static str,
    pub audit_event_user_username_release: &'static str,
    pub audit_event_user_email_change_requested: &'static str,
    pub audit_event_user_email_change_cancelled: &'static str,
    pub audit_event_user_recovery_link_issued: &'static str,
    pub audit_event_mfa_admin_reset: &'static str,
    pub audit_event_admin_user_unlock: &'static str,
    pub audit_event_client_create: &'static str,
    pub audit_event_client_update: &'static str,
    pub audit_event_client_update_form: &'static str,
    pub audit_event_client_disable: &'static str,
    pub audit_event_client_enable: &'static str,
    pub audit_event_client_delete: &'static str,
    pub audit_event_client_rotate_secret: &'static str,
    pub audit_event_client_dev_secret_set: &'static str,
    pub audit_event_client_app_identity_changed: &'static str,
    pub audit_event_client_scope_list_made_explicit: &'static str,
    pub audit_event_client_dynamic_register: &'static str,
    pub audit_event_client_registration_token_created: &'static str,
    pub audit_event_client_registration_token_revoked: &'static str,
    pub audit_event_signing_key_rotate: &'static str,
    pub audit_event_signing_key_delete: &'static str,
    pub audit_event_admin_master_key_resealed: &'static str,
    pub audit_event_admin_master_key_rotated: &'static str,
    pub audit_event_admin_master_key_backup_removed: &'static str,
    pub audit_event_admin_master_key_backup_renewed: &'static str,
    pub audit_event_admin_setup_completed: &'static str,
    pub audit_event_settings_pending_change_created: &'static str,
    pub audit_event_settings_pending_change_applied: &'static str,
    pub audit_event_settings_pending_change_cancelled: &'static str,
    pub audit_event_settings_pending_change_binding_failed: &'static str,
    pub audit_event_settings_default_language_changed: &'static str,
    pub audit_event_settings_hibp_mode_changed: &'static str,
    pub audit_event_settings_idle_timeout_changed: &'static str,
    pub audit_event_settings_max_sessions_changed: &'static str,
    pub audit_event_settings_metrics_token_rotated: &'static str,
    pub audit_event_settings_password_min_len_changed: &'static str,
    pub audit_event_federation_provider_created: &'static str,
    pub audit_event_federation_provider_policy_updated: &'static str,
    pub audit_event_federation_provider_removed_from_configuration: &'static str,
    pub audit_event_federation_provider_display_name_changed: &'static str,
    pub audit_event_federation_provider_enabled: &'static str,
    pub audit_event_federation_provider_disabled: &'static str,
    pub audit_event_federation_provider_deleted: &'static str,
    pub audit_event_federation_link_deleted: &'static str,
    pub audit_event_audit_chain_verification_failed: &'static str,
    pub audit_event_oauth2_exchange_code_user_revoked: &'static str,
    pub audit_event_token_introspect: &'static str,
    pub audit_event_token_revoke: &'static str,
    pub audit_event_user_create_warned_hibp: &'static str,
    pub audit_event_user_reset_password: &'static str,
    pub audit_event_mfa_disable: &'static str,
    pub audit_event_webauthn_credential_delete: &'static str,
    pub audit_event_setup_create_initial_admin: &'static str,
    pub audit_event_federation_provider_allowed_origins_changed: &'static str,
    pub audit_event_auth_sessions_bulk_revoke_self: &'static str,
    pub audit_event_settings_first_run_opened: &'static str,
    // ---- Help, layer 2: on request (RFC 149 §3 / Q3 §1) ----
    /// The *Learn more* link's label, shared by every help block.
    pub help_learn_more: &'static str,
    /// Signing keys: rotation.
    pub help_about_rotation: &'static str,
    /// RFC 152 D5 (Q7): takes `JWKS_MAX_AGE_SECS / 60`, so the number
    /// of minutes it names is always the constant's own value, never
    /// hand-written.
    pub help_rotation_body: fn(i64) -> String,
    /// Sessions and lockout: session limits.
    pub help_about_session_limits: &'static str,
    pub help_session_limits_body: &'static str,
    /// Sessions and lockout: lockout.
    pub help_about_lockout: &'static str,
    pub help_lockout_body: &'static str,
    /// Sign-in settings: the minimum password length.
    pub help_about_min_length: &'static str,
    pub help_min_length_body: &'static str,
    /// Sign-in settings: two-step verification.
    pub help_about_two_step: &'static str,
    pub help_two_step_body: &'static str,
    /// Email: SMTP and TLS.
    pub help_about_smtp_tls: &'static str,
    pub help_smtp_tls_body: &'static str,
    /// Federation providers: what "requires review" means.
    pub help_about_requires_review: &'static str,
    pub help_requires_review_body: &'static str,
    /// Audit log: the chain check.
    pub help_about_chain_check: &'static str,
    pub help_chain_check_body: &'static str,
    /// About this server: the storage paths.
    pub help_about_storage_paths: &'static str,
    pub help_storage_paths_body: &'static str,
    /// The app form (RFC 149 Q4): what a redirect URI is.
    pub help_about_redirect_uri: &'static str,
    pub help_redirect_uri_body: &'static str,
    /// The app form (RFC 149 Q4): additional scopes, for an operator's
    /// own API.
    pub help_about_additional_scopes: &'static str,
    pub help_additional_scopes_body: &'static str,
    // ---- Admin: Dashboard (RFC 029) ----
    pub dashboard_title: &'static str,
    pub dashboard_lede: &'static str,
    pub dashboard_stat_users: &'static str,
    pub dashboard_stat_clients: &'static str,
    pub dashboard_stat_sessions: &'static str,
    pub dashboard_stat_service_status: &'static str,
    pub dashboard_stat_service_ok: &'static str,
    pub dashboard_activity_title: &'static str,
    pub dashboard_activity_period: &'static str,
    // ---- Admin: Dashboard extensions (RFC 051) ----
    pub dashboard_greeting: fn(&str) -> String,
    pub dashboard_aria_stats: &'static str,
    pub dashboard_aria_action_required: &'static str,
    pub dashboard_action_required_title: &'static str,
    pub dashboard_activity_success: &'static str,
    pub dashboard_activity_failure: &'static str,
    pub dashboard_activity_hover_hint: &'static str,
    pub dashboard_oidc_endpoint_discovery: &'static str,
    pub dashboard_oidc_endpoint_jwks: &'static str,
    pub dashboard_sparkline_aria: &'static str,
    pub dashboard_sparkline_tooltip: fn(&str, i64, i64) -> String,
    // ---- Admin: Dashboard operator prompts (RFC 031) ----
    pub dashboard_warn_smtp: &'static str,
    pub dashboard_warn_hibp: &'static str,
    pub dashboard_warn_cookie_insecure: &'static str,
    /// RFC 155 D8: counts auditors too (not just administrators), and
    /// says *two-factor authentication*, never *MFA*.
    pub dashboard_warn_console_no_factor: fn(usize) -> String,
    pub dashboard_warn_old_signing_key: fn(i64) -> String,
    pub dashboard_warn_outbox_stuck: fn(usize) -> String,
    /// The dashboard's sign-in chart ranges (RFC 149 Q3's review: these
    /// were Japanese whatever the reader's language).
    pub dashboard_range_24h: &'static str,
    pub dashboard_range_7d: &'static str,
    pub dashboard_range_30d: &'static str,
    /// System → Email's connection test result (Q3's review: hard-coded
    /// Japanese in the handler).
    pub settings_email_test_passed: &'static str,
    pub settings_email_test_failed: fn(&str) -> String,
    /// Fix round 1, item 2: `email_confirm_post`'s own flash used to be
    /// fixed English regardless of the viewer's language.
    pub settings_email_saved: &'static str,
    pub dashboard_warn_pending_resets: fn(usize) -> String,
    // ---- RFC 149 §2 / Q3 §2: the first-run path (replaces the old
    // three-item "getting started" checklist) ----
    pub dashboard_gs_title: &'static str,
    pub dashboard_gs_done: &'static str,
    pub dashboard_gs_step1: &'static str,
    pub dashboard_gs_step2: &'static str,
    pub dashboard_gs_step3: &'static str,
    pub dashboard_gs_step4: &'static str,
    pub dashboard_gs_step5: &'static str,
    pub dashboard_gs_status_done: &'static str,
    pub dashboard_gs_status_recommended: &'static str,
    pub dashboard_gs_status_optional: &'static str,
    // ---- RFC 149 §3 / Q3 §3: two more dashboard action items ----
    pub dashboard_warn_backup_overdue: fn(&str, &str) -> String,
    pub dashboard_warn_federation_requires_review: fn(usize) -> String,
    // ---- Admin: User detail page (RFC 035) ----
    pub user_detail_back: &'static str,
    pub user_detail_auth_section: &'static str,
    pub user_detail_totp_label: &'static str,
    pub user_detail_passkeys_label: &'static str,
    pub user_detail_sessions_section: &'static str,
    pub user_detail_sessions_th_started: &'static str,
    pub user_detail_sessions_th_expires: &'static str,
    pub user_detail_sessions_th_factors: &'static str,
    pub user_detail_activity_section: &'static str,
    /// "Showing the newest {n}." RFC 149 Q5 §1: no page lists this
    /// one user's full history (the audit log's own filter matches
    /// an action-name prefix, not a user), so this excerpt names
    /// itself as one with no "view all" link to give.
    pub user_detail_activity_caption: fn(usize) -> String,
    /// Description paragraph inside the user-detail danger zone.
    pub user_detail_danger_zone_body: &'static str,
    pub role_admin: &'static str,
    pub role_auditor: &'static str,
    pub role_user: &'static str,
    pub user_detail_role_section: &'static str,
    pub user_detail_role_change: &'static str,
    pub user_detail_role_saved: &'static str,
    pub user_detail_role_last_admin: &'static str,
    // ---- Identity edit (RFC 150 §1) ----
    pub user_detail_identity_section: &'static str,
    pub user_detail_display_name_label: &'static str,
    pub user_detail_language_label: &'static str,
    /// RFC 150 §1a's exact wording: a directory (LDAP) user's name and
    /// email come from the directory, refreshed on every sign-in.
    pub user_detail_display_name_ldap_note: &'static str,
    pub user_detail_language_no_preference: &'static str,
    /// Shown when the display-name change committed but the language
    /// change did not (or the reverse) — RFC 150 R1's two-transaction
    /// form never merges the two commands, so this case is real.
    pub user_detail_identity_partial_failure: &'static str,
    // ---- Rename and retired names (RFC 150 §2) ----
    /// Link on the user's page opening the rename page. Not shown for
    /// a directory (LDAP) user.
    pub user_detail_rename_link: &'static str,
    pub rename_page_title: &'static str,
    pub rename_new_username_label: &'static str,
    /// Always shown (RFC 149 §3's first layer).
    pub rename_note_old_name_stops: &'static str,
    /// Always shown, second item.
    pub rename_note_apps_receive_new_name: &'static str,
    /// The `?` control's accessible name (RFC 149 §3's second layer).
    pub help_about_rename_methods: &'static str,
    /// The `?` control's body text.
    pub help_rename_methods_body: &'static str,
    pub rename_submit_button: &'static str,
    /// RFC 150 §2's exact wording: a refusal because the name is
    /// reserved (retired, not free) names where to release it.
    pub rename_reserved_error: &'static str,
    /// RFC 150 R2 review, D4: a refusal because the name is already
    /// held by a live or deleted user (not reserved) — also used by
    /// the create-user page (D6: a typed error, not an English
    /// literal).
    pub username_in_use_error: &'static str,
    /// RFC 150 R2 review, D1: a rename submitted with an empty (or
    /// all-whitespace) name.
    pub rename_empty_error: &'static str,

    // ---- Admin email change (RFC 101 series 2, R5; RFC 150 §3) ----
    /// Link on the user's page opening the admin change-email form. Not
    /// shown for a directory (LDAP) user.
    pub user_detail_email_change_link: &'static str,
    /// `0.100.0` conformance follow-up (F2): shown in place of
    /// [`Self::user_detail_email_change_link`] with SMTP off -- names
    /// the administrator's own fix, not the account holder's.
    pub user_detail_email_change_unavailable_smtp_off: &'static str,
    /// "Change to `<new>` waiting for confirmation, until `<expires>`",
    /// the same shape as the person's own overview page. Two
    /// arguments: new address, then the formatted expiry.
    pub user_detail_email_pending_change: fn(&str, &str) -> String,
    pub user_detail_email_pending_cancel_button: &'static str,
    pub admin_email_change_form_title: &'static str,
    pub admin_email_change_form_label: &'static str,
    pub admin_email_change_form_button: &'static str,
    pub admin_email_change_confirm_title: &'static str,
    /// "A confirmation link will be sent to `<new>`. The address
    /// changes only when `<username>` opens it while signed in. Until
    /// then, `<current>` stays in effect." (dispatch §3.6). Three
    /// arguments, in that order: new address, username, current
    /// address.
    pub admin_email_change_confirm_lede: fn(&str, &str, &str) -> String,
    /// Shown when there is no current address to name in
    /// [`Self::admin_email_change_confirm_lede`].
    pub admin_email_change_confirm_no_current: fn(&str, &str) -> String,
    pub admin_email_change_confirm_button: &'static str,
    pub admin_email_change_confirm_cancel: &'static str,
    /// "If `<username>` cannot sign in, issue a recovery link first."
    /// (dispatch §3.6), with a link to the user's own page (which
    /// carries the recovery-link action, RFC 103).
    pub admin_email_change_cannot_sign_in_notice: fn(&str) -> String,
    /// `0.100.0` conformance follow-up (F1): `RequestChangeOutcome::RefusedDirectory`
    /// on the administrator's own form -- names the account being
    /// acted on, since the administrator is not the one whose address
    /// this is.
    pub admin_email_change_refused_directory: fn(&str) -> String,
    /// `0.100.0` conformance follow-up (F1): `RequestChangeOutcome::RefusedSameAddress`
    /// on the administrator's own form, same reason as
    /// [`Self::admin_email_change_refused_directory`].
    pub admin_email_change_refused_same_address: fn(&str) -> String,
    /// `0.100.0` conformance follow-up (F1): `RequestChangeOutcome::RefusedSmtpOff`
    /// on the administrator's own form -- names what the administrator
    /// can do (set up outgoing mail), not "ask your administrator",
    /// since the reader already is one.
    pub admin_email_change_refused_smtp_off: fn(&str) -> String,
    /// Link from the user's page to the admin page's own account.
    pub user_detail_email_change_recovery_link: &'static str,
    /// Shown on the user's page after an administrator's
    /// `POST /admin/users/{id}/email-change` commits — identical for a
    /// free or already-in-use address, the same enumeration-safety
    /// reason as the person's own flash. Fix round G1: names no
    /// address -- that would otherwise travel through the redirect's
    /// URL (access logs, proxy logs, browser history) and, read back
    /// unescaped-but-untrusted from the query string, let a crafted
    /// link put arbitrary text on a real administrator page. The
    /// pending-change row on the same page already shows the address,
    /// read from the database.
    pub user_detail_email_change_sent_flash: &'static str,
    pub user_detail_email_change_cancelled_flash: &'static str,
    /// Fix round F4: shown on the user's page when the mail that
    /// `user_detail_email_change_sent_flash` would otherwise announce
    /// could not actually be sent -- before this fix, the admin form
    /// gave no indication either way.
    pub user_detail_email_change_mail_failed_flash: &'static str,

    /// Link from the user list page to the Retired Names page.
    pub nav_retired_names_link: &'static str,
    pub retired_names_page_title: &'static str,
    pub retired_names_empty: &'static str,
    pub retired_names_th_username: &'static str,
    pub retired_names_th_last_holder: &'static str,
    pub retired_names_th_retired_at: &'static str,
    pub retired_names_release_link: &'static str,
    pub release_confirm_title: &'static str,
    pub release_confirm_last_holder_label: &'static str,
    pub release_confirm_retired_at_label: &'static str,
    /// RFC 150 §5, as corrected.
    pub release_confirm_warning_external: &'static str,
    /// RFC 150 §5, as corrected.
    pub release_confirm_warning_app_keys: &'static str,
    pub release_confirm_button: &'static str,
    // ---- Settings: common sections (RFC 029 second pass) ----
    pub settings_page_title_template: &'static str, // "{tab} — Settings"
    /// RFC 156 D1: shown on the Basic/Authentication tab when a setup-step
    /// request lands here because the first-run window has closed.
    pub settings_setup_moved_notice: &'static str,
    // Basic tab sections
    pub settings_basic_description: &'static str,
    // Settings: Basic extensions (RFC 051)
    pub settings_basic_kv_issuer: &'static str,
    pub settings_basic_kv_listen: &'static str,
    pub settings_basic_kv_cookie_secure: &'static str,
    pub settings_basic_kv_trusted_proxies: &'static str,
    // Security tab sections
    /// RFC 149 §1: the page's own lede, naming what it actually holds
    /// — it no longer shares `settings_basic_description`.
    pub settings_security_lede: &'static str,
    pub settings_security_session_section: &'static str,
    pub settings_security_session_lede: &'static str,
    pub settings_security_idle_timeout_label: &'static str,
    pub settings_security_max_sessions_label: &'static str,
    pub settings_security_lockout_section: &'static str,
    pub settings_security_headers_section: &'static str,
    // ---- Settings: Security extensions (RFC 051) ----
    pub settings_security_idle_timeout_hint: &'static str,
    pub settings_security_max_sessions_hint: &'static str,
    // `0.99.0` stage 1 §3.3: weakening either session-limit setting
    // (idle timeout off or longer; session cap off or higher) redirects
    // here instead of saving directly.
    pub settings_security_idle_timeout_confirm_title: &'static str,
    pub settings_security_idle_timeout_confirm_identity: fn(&str, &str) -> String,
    /// The argument is [`sui_id_core::session::SESSION_LIFETIME_HOURS`],
    /// so the sentence states the same number that module enforces.
    pub settings_security_idle_timeout_confirm_impact_to_off: fn(i64) -> String,
    pub settings_security_idle_timeout_confirm_impact_longer: &'static str,
    pub settings_security_idle_timeout_confirm_scope_note: &'static str,
    pub settings_security_idle_timeout_confirm_button: &'static str,
    pub settings_security_max_sessions_confirm_title: &'static str,
    pub settings_security_max_sessions_confirm_identity: fn(&str, &str) -> String,
    /// Fix round F4 (`0.99.0` stage 1): split from the one sentence this
    /// field used to cover both cases with, the same reason the idle
    /// timeout's own to-off case gets
    /// [`Self::settings_security_idle_timeout_confirm_impact_to_off`]
    /// instead of its "longer" sentence — "Off" can be misread as "no
    /// sessions", and "more" understates "any number".
    pub settings_security_max_sessions_confirm_impact_to_off: &'static str,
    pub settings_security_max_sessions_confirm_impact_higher: &'static str,
    pub settings_security_max_sessions_confirm_scope_note: &'static str,
    pub settings_security_max_sessions_confirm_button: &'static str,
    pub settings_security_lockout_hint_1: &'static str,
    pub settings_security_lockout_hint_2_pre: &'static str,
    pub settings_security_lockout_hint_2_post: &'static str,
    pub settings_security_headers_perm_policy_label: &'static str,
    pub settings_security_headers_hint: &'static str,
    pub settings_security_cors_token_label: &'static str,
    pub settings_security_cors_public_label: &'static str,
    // Authentication tab sections
    /// RFC 149 §1: likewise its own lede, not `settings_basic_description`.
    pub settings_authentication_lede: &'static str,
    pub settings_auth_password_section: &'static str,
    // Password breach check (RFC 149 Q3b)
    pub settings_auth_hibp_section: &'static str,
    pub settings_auth_hibp_off_label: &'static str,
    pub settings_auth_hibp_off_desc: &'static str,
    pub settings_auth_hibp_warn_label: &'static str,
    pub settings_auth_hibp_warn_desc: &'static str,
    pub settings_auth_hibp_block_label: &'static str,
    pub settings_auth_hibp_block_desc: &'static str,
    pub settings_auth_hibp_dev_note: &'static str,
    pub settings_auth_hibp_invalid: &'static str,
    pub settings_auth_hibp_confirm_title: &'static str,
    pub settings_auth_hibp_confirm_identity: fn(&str, &str) -> String,
    pub settings_auth_hibp_confirm_impact_to_warn: &'static str,
    pub settings_auth_hibp_confirm_impact_to_off: &'static str,
    pub settings_auth_hibp_confirm_scope_note: &'static str,
    pub settings_auth_hibp_confirm_button: &'static str,
    // `0.99.0` stage 1 §3.3: lowering the password minimum redirects
    // here instead of saving directly.
    pub settings_auth_password_min_len_confirm_title: &'static str,
    pub settings_auth_password_min_len_confirm_identity: fn(&str, &str) -> String,
    /// The argument is the new minimum length.
    pub settings_auth_password_min_len_confirm_impact: fn(i64) -> String,
    pub settings_auth_password_min_len_confirm_scope_note: &'static str,
    pub settings_auth_password_min_len_confirm_button: &'static str,
    pub settings_auth_mfa_section: &'static str,
    pub settings_auth_oidc_section: &'static str,
    // Logs tab sections
    pub settings_logs_output_section: &'static str,
    pub settings_logs_audit_section: &'static str,
    // Other/Advanced tab sections
    pub settings_advanced_build_section: &'static str,
    pub settings_advanced_storage_section: &'static str,
    pub settings_advanced_record_counts: &'static str,
    // ---- Confirmation screens' optional reason field (RFC 045; renamed
    // from disable_reason_* by RFC 144, N2a review F5 — the field is
    // shared by every confirmation with an optional reason, not only
    // disabling a user) ----
    pub optional_reason_label: &'static str,
    pub optional_reason_hint: &'static str,
    // ---- Administrator-issued recovery links (RFC 103) ----
    pub copy_noun_recovery_link: &'static str,
    pub copy_noun_recovery_token: &'static str,
    pub confirm_recovery_link_title: &'static str,
    pub confirm_recovery_link_impact: &'static str,
    pub confirm_recovery_link_reversibility: &'static str,
    pub confirm_recovery_link_button: &'static str,
    pub recovery_link_handover: &'static str,
    pub recovery_reason_label: &'static str,
    pub recovery_reason_hint: &'static str,
    pub recovery_link_issued_title: &'static str,
    pub recovery_link_issued_once: &'static str,
    pub recovery_link_url_label: &'static str,
    pub recovery_link_url_aria: &'static str,
    pub recovery_link_token_label: &'static str,
    pub recovery_link_token_hint: &'static str,
    pub recovery_link_token_aria: &'static str,
    pub recovery_link_expires_label: &'static str,
    pub recovery_link_invalidated_label: &'static str,
    pub recovery_link_back: &'static str,
    pub recovery_refused_title: &'static str,
    pub recovery_refused_unchanged: &'static str,
    pub recovery_refused_reason_required: &'static str,
    pub recovery_refused_reason_too_long: &'static str,
    pub recovery_refused_reason_control: &'static str,
    pub recovery_refused_target_unknown: &'static str,
    pub recovery_refused_target_self: &'static str,
    pub recovery_refused_target_admin: &'static str,
    pub recovery_refused_target_non_local: &'static str,
    /// RFC 103 T10 (`0.93.0` O7 §0): the target has a federation link,
    /// distinct from [`Self::recovery_refused_target_non_local`] since
    /// such an account's own `source` says local.
    pub recovery_refused_target_federated: &'static str,
    pub recovery_refused_target_disabled: &'static str,
    pub recovery_refused_target_deleted: &'static str,
    pub recovery_refused_throttled: &'static str,

    // ---- /me/security tabs (RFC 040) ----
    pub me_tab_overview: &'static str,
    pub me_tab_password: &'static str,
    pub me_tab_apps: &'static str,
    pub me_apps_title: &'static str,
    pub me_apps_intro: &'static str,
    pub me_apps_granted_on: &'static str,
    pub me_apps_last_used: &'static str,
    pub me_apps_never_used: &'static str,
    pub me_apps_revoke_button: &'static str,
    pub me_apps_revoked: &'static str,
    pub me_apps_empty: &'static str,
    pub me_tab_mfa: &'static str,
    pub me_tab_passkey: &'static str,
    pub me_tab_sessions: &'static str,
    pub me_tab_language: &'static str,
    // Overview tab
    /// RFC 149 §3 / Q3 §1 layer 1: the page's own purpose line.
    pub me_overview_lede: &'static str,
    /// RFC 155 D2/D8: the account page's own line, in place of *"Open
    /// admin console →"*, for a console account (Admin or Auditor) with
    /// no second factor. Says *admin console* and *two-factor
    /// authentication*, and nothing else for either (D8).
    pub me_overview_console_needs_factor: &'static str,
    /// RFC 155 D4: appended to the MFA-disable and passkey-delete
    /// confirmations for a console account (Admin or Auditor) when the
    /// removal would leave it with none. A plain user's confirmation
    /// never shows this -- removal is unconditionally allowed either
    /// way (D4), this only says what happens next for an account the
    /// console door (D2) would then refuse.
    pub me_console_removal_warning: &'static str,
    pub me_overview_section_status: &'static str,
    pub me_overview_section_activity: &'static str,
    /// RFC 108 C4: `?msg=password_changed`, following the
    /// `?passkey_notice=` pattern.
    pub me_overview_password_changed_notice: &'static str,
    /// "Showing the newest {n}." RFC 149 Q5 §1: no page lists this
    /// account's full history (the audit log is admin-only, and this
    /// page is reachable by any signed-in user).
    pub me_overview_activity_caption: fn(usize) -> String,
    /// v0.48.2: status row label for "MFA (TOTP)" — was a hardcoded
    /// English literal in pages/me_security/overview.rs.
    pub me_overview_label_mfa_totp: &'static str,
    /// v0.48.2: status row label for "Passkeys" — was a hardcoded
    /// English literal in the same place.
    pub me_overview_label_passkeys: &'static str,
    /// v0.48.2: empty-state copy for the "Recent activity" panel.
    /// Pre-v0.48.2 this slot mistakenly used
    /// `me_security_sessions_lede` (which describes "other active
    /// sessions"), reading as nonsense in context.
    pub me_overview_no_recent_events: &'static str,
    // Account-page recovery event line (RFC 103 5b)
    pub me_overview_recovery_issued_by_admin: &'static str,
    pub me_overview_recovery_issued_by_operator: &'static str,
    pub me_overview_recovery_completed_self: &'static str,
    pub me_overview_recovery_completed_by_admin: &'static str,
    pub me_overview_recovery_completed_by_operator: &'static str,
    // Account-page email verification (RFC 101 R3 F5)
    pub me_overview_label_email: &'static str,
    pub me_overview_email_state_verified: &'static str,
    pub me_overview_email_state_not_verified: &'static str,
    pub me_overview_email_state_directory: &'static str,
    pub me_overview_email_state_no_address: &'static str,
    pub me_overview_email_send_link_button: &'static str,
    /// Shown with the button, SMTP on: password reset needs a verified
    /// address, from this release.
    pub me_overview_email_not_verified_smtp_on: &'static str,
    /// Shown instead of the button, SMTP off: verification needs mail
    /// this server cannot send.
    pub me_overview_email_not_verified_smtp_off: &'static str,
    /// `0.100.0` conformance follow-up, fix round (G1): the same notice
    /// as `me_overview_email_not_verified_smtp_off`, but for a viewer
    /// whose role is administrator -- the one reader who can fix it, so
    /// it points them at the setting instead of telling them to ask
    /// themselves.
    pub me_overview_email_not_verified_smtp_off_admin: &'static str,
    /// `POST /me/security/email/verification` succeeded. The argument is
    /// the address the link was sent to.
    pub me_overview_email_sent_flash: fn(&str) -> String,
    pub me_overview_email_send_failed_flash: &'static str,
    /// RFC 101 R3 fix round E1: the outstanding-link cap refused a new
    /// request. Not a failure -- the existing links still work. The
    /// argument is the address they were sent to.
    pub me_overview_email_refused_outstanding_flash: fn(&str) -> String,
    pub me_overview_email_already_verified_flash: &'static str,
    pub me_overview_email_refused_directory_flash: &'static str,
    /// Fix round F2: an administrator's `POST /admin/users/{id}/
    /// email-change` named their own account. The `GET` already
    /// redirects them to their own security page before this; this is
    /// the form's own refusal text for the `POST`.
    pub me_overview_email_refused_own_account_flash: &'static str,
    /// `POST /me/security/email/change` committed (RFC 101 series 2,
    /// R4): shown identically whether the address was free or already
    /// in use by another account (dispatch §3.3's enumeration-safety
    /// requirement) — the argument is the new address.
    pub me_overview_email_change_sent_flash: fn(&str) -> String,
    pub me_overview_email_change_cancelled_flash: &'static str,
    /// v0.48.2: aria-label for the setup-wizard welcome screen's
    /// language picker (`<nav>` containing 3 language links).
    pub setup_welcome_lang_picker_label: &'static str,
    // Passkey tab
    /// RFC 149 §3 / Q3 §1 layer 1: the passkey tab's own purpose line.
    pub me_passkey_lede: &'static str,
    pub me_passkey_origin_warning: &'static str,
    pub me_passkey_section_title: &'static str,
    pub me_passkey_button_rename: &'static str,
    pub me_passkey_nickname_label: &'static str,
    // `0.99.0` stage 1 §3.4: the registration completion's three
    // outcomes, read by the list page from `?passkey_notice=`.
    pub me_passkey_added_notice: &'static str,
    /// The "proof lapsed" outcome: true that trying again now will work,
    /// since the person has just stepped up to reach this page at all.
    /// Fix round F3: no longer shared with "refused" -- see
    /// [`Self::me_passkey_refused_notice`], whose own promise does not
    /// hold here.
    pub me_passkey_not_added_notice: &'static str,
    /// The "ceremony refused" outcome (the completion's own refusal, or
    /// the registration ceremony failing before it ever reaches the
    /// completion endpoint — `sui-id-web`'s passkey page renders the same
    /// text for the latter, client-side). Fix round F3: does not promise
    /// "adding it again now will work" the way
    /// [`Self::me_passkey_not_added_notice`] does — a failing
    /// authenticator fails again.
    pub me_passkey_refused_notice: &'static str,
    // Language tab
    pub me_language_title: &'static str,
    pub me_language_lede: &'static str,
    pub me_language_use_default: &'static str,
    pub me_language_saved_flash: &'static str,

    // ---- Dashboard recent events (RFC 043) ----
    pub dashboard_recent_events_title: &'static str,
    pub dashboard_recent_events_empty: &'static str,
    pub dashboard_recent_events_view_all: &'static str,
    /// "Showing the newest {n}." RFC 149 Q5 §1: an excerpt says it is
    /// one, so it is never mistaken for the whole list this card's
    /// own "View all" link leads to.
    pub dashboard_recent_events_caption: fn(usize) -> String,

    // ---- Settings: page titles (RFC 039) ----
    pub settings_title_email: &'static str,

    // ---- Settings: auth tab body (RFC 039) ----
    pub settings_auth_min_length_label: &'static str,
    pub settings_auth_hash_algorithm_label: &'static str,
    pub settings_auth_mfa_totp: &'static str,
    pub settings_auth_mfa_passkey: &'static str,
    pub settings_auth_mfa_recovery_label: &'static str,
    pub settings_auth_access_token_ttl: &'static str,
    pub settings_auth_id_token_ttl: &'static str,
    pub settings_auth_refresh_token_ttl: &'static str,
    pub settings_auth_refresh_rotate: &'static str,
    pub settings_auth_refresh_theft: &'static str,
    pub settings_auth_pkce_required: &'static str,

    // ---- Settings: logs tab body (RFC 039) ----
    pub settings_logs_recent_24h: &'static str,
    pub settings_logs_chain_broken_note: &'static str,
    pub settings_logs_chain_ok_note: &'static str,

    // ---- Settings: advanced tab body (RFC 039) ----
    pub settings_advanced_version_label: &'static str,
    pub settings_advanced_schema_label: &'static str,
    pub settings_advanced_server_time_label: &'static str,
    pub settings_advanced_db_file_label: &'static str,
    pub settings_advanced_key_file_label: &'static str,
    pub settings_advanced_manage_link: &'static str,

    // ---- Settings: email tab body (RFC 039) ----
    pub settings_email_lede: &'static str,
    pub settings_email_smtp_section: &'static str,
    pub settings_email_enable_label: &'static str,
    pub settings_email_host_label: &'static str,
    pub settings_email_port_label: &'static str,
    pub settings_email_port_hint: &'static str,
    pub settings_email_tls_label: &'static str,
    pub settings_email_tls_implicit: &'static str,
    pub settings_email_username_label: &'static str,
    pub settings_email_from_addr_label: &'static str,
    pub settings_email_from_name_label: &'static str,
    pub settings_email_base_url_label: &'static str,
    pub settings_email_test_button: &'static str,
    pub settings_email_test_hint: &'static str,

    // ---- OIDC consent screen (RFC 038) ----
    pub consent_title: &'static str,
    pub consent_app_wants_access: &'static str,
    pub consent_scope_openid: &'static str,
    pub consent_scope_profile: &'static str,
    pub consent_scope_email: &'static str,
    pub consent_scope_offline_access: &'static str,
    pub consent_scope_openid_desc: &'static str,
    pub consent_scope_profile_desc: &'static str,
    pub consent_scope_email_desc: &'static str,
    pub consent_scope_offline_access_desc: &'static str,
    pub consent_approve: &'static str,
    pub consent_deny: &'static str,
    // RFC 140 stage 1: privacy-policy and terms-of-service links.
    pub consent_legal_links_intro: &'static str,
    pub consent_privacy_policy_link: &'static str,
    pub consent_tos_link: &'static str,
    pub consent_policy_label: &'static str,
    pub consent_policy_none: &'static str,
    pub consent_policy_first_time: &'static str,
    pub consent_policy_always: &'static str,

    // ---- RP-initiated logout confirmation (RFC 097 stage 4 §2) ----
    // RFC 097 stage 4 §1: shown only when the request's app proof falls
    // short of "end at once" -- no token, a forged one, or one naming a
    // different app or person -- and a session is live to ask.
    pub logout_confirm_title: &'static str,
    /// `{app}`-templated, the same `.replace` precedent as
    /// [`Self::select_account_switch_signs_out`]. Shown only when the
    /// app is known.
    pub logout_confirm_app_asked: &'static str,
    /// `{name}`-templated. Always shown: the account a forged or
    /// mismatched token names may not be whose browser this is.
    pub logout_confirm_signed_in_as: &'static str,
    pub logout_confirm_everywhere: &'static str,
    pub logout_confirm_submit: &'static str,
    /// A link to sui-id's own start page, not a button: declining asks
    /// nothing of the server.
    pub logout_confirm_stay_signed_in: &'static str,

    // ---- Admin: Users (RFC 029) ----
    pub users_title: &'static str,
    pub users_lede: &'static str,
    pub users_create_section: &'static str,
    pub users_create_button: &'static str,
    pub users_table_section: &'static str,
    pub users_table_th_status: &'static str,
    pub users_table_th_mfa: &'static str,
    pub users_is_admin_label: &'static str,
    // ---- Admin: Users extensions (RFC 051) ----
    /// "Showing {from}–{to} of {total}." RFC 149 Q5 §1: a full list
    /// states its total and which rows are on this page, always —
    /// never only a count of rows the page happened to render.
    pub users_count_caption: fn(i64, i64, i64) -> String,
    pub users_label_username: &'static str,
    pub users_label_display_name: &'static str,
    pub users_label_email: &'static str,
    pub users_create_password_note: &'static str,

    // ---- Admin: Client edit (RFC 051) ----
    pub client_edit_title: &'static str,
    pub client_edit_basic_section: &'static str,
    pub client_edit_basic_note: &'static str,
    /// RFC 156 D5, amended `0.99.0` stage 1 §3.2: shown when the edit
    /// save's one transaction (C02, C03 and C10 together) finds the
    /// session's step-up already lapsed -- nothing has been saved.
    pub client_edit_lapsed_notice: &'static str,
    /// RFC 156 D5 fix round F2: shown when creating a client's step-up
    /// lapses before C01 runs -- nothing was created.
    pub client_create_lapsed_notice: &'static str,
    /// RFC 156 D5 fix round F3: the clickable text in a step-up lapse
    /// notice (editing or creating a client) linking to the step-up
    /// confirmation page, opened in a new tab so the typed form is
    /// never lost.
    pub step_up_confirm_link_label: &'static str,
    /// Format string fragment following `step_up_confirm_link_label`;
    /// the call site interpolates the form's own submit-button label
    /// (`button_save` or `clients_button_register`).
    pub step_up_confirm_link_suffix: fn(&str) -> String,
    pub client_edit_new_secret_label: &'static str,
    /// RFC 108 C1: the danger-zone link to the rotate-secret confirm
    /// page — shown only for a confidential client (R3).
    pub client_rotate_secret_button: &'static str,
    pub client_edit_label_client_id: &'static str,
    pub client_edit_label_kind: &'static str,
    pub client_edit_label_status: &'static str,
    // RFC 149 Q4 §3: "the dates" among the fields that exist only
    // after creation.
    pub client_edit_label_created_at: &'static str,
    pub client_edit_label_updated_at: &'static str,

    // ---- Admin: Clients (RFC 029) ----
    pub clients_title: &'static str,
    pub clients_lede: &'static str,
    pub clients_create_section: &'static str,
    pub clients_table_section: &'static str,
    pub clients_secret_once_banner: &'static str,
    pub clients_table_th_name: &'static str,
    pub clients_table_th_kind: &'static str,
    pub clients_table_th_status: &'static str,
    pub clients_single_realm_note: &'static str,
    /// RFC 108 C1 (V7): the list row's own action, translated — a
    /// fixed-English literal before this.
    pub clients_disable_button: &'static str,
    pub clients_enable_button: &'static str,
    // ---- Clients page extensions (RFC 051) ----
    pub clients_table_th_client_id: &'static str,
    /// "Showing {from}–{to} of {total}." Same rule as
    /// `users_count_caption` (RFC 149 Q5 §1).
    pub clients_count_caption: fn(i64, i64, i64) -> String,
    pub clients_label_app_name: &'static str,
    pub clients_label_confidential_checkbox: &'static str,
    pub clients_button_register: &'static str,
    // ---- Clients page: application-identity links (RFC 140 stage 1) ----
    pub clients_label_homepage_uri: &'static str,
    pub clients_label_privacy_policy_uri: &'static str,
    pub clients_label_tos_uri: &'static str,
    // ---- The app form (RFC 149 Q4) ----
    pub clients_section_about: &'static str,
    pub clients_section_redirect_uris: &'static str,
    pub clients_label_post_logout_uris: &'static str,
    pub clients_section_scopes: &'static str,
    /// RFC 149 Q4's review: an app whose stored scope list is empty
    /// permits any scope; the form cannot show that as checkboxes.
    /// "Redirect URI {n}" — the row's own accessible name; `n` is
    /// 1-based, recomputed from the row's position every render.
    pub clients_uri_redirect_label: fn(usize) -> String,
    pub clients_uri_post_logout_label: fn(usize) -> String,
    /// Same text as `clients_uri_redirect_label`/`clients_uri_post_logout_label`,
    /// as a `{n}` template instead of a function -- `uri-rows.js` has no
    /// localized strings of its own, so a row it adds in place gets its
    /// accessible name by substituting into this instead.
    pub clients_uri_redirect_label_template: &'static str,
    pub clients_uri_post_logout_label_template: &'static str,
    pub clients_uri_empty_suffix: &'static str,
    pub clients_button_add_another: &'static str,
    pub clients_button_remove: &'static str,
    pub clients_scope_openid_desc: &'static str,
    pub clients_scope_profile_desc: &'static str,
    pub clients_scope_email_desc: &'static str,
    pub clients_scope_offline_access_desc: &'static str,
    pub clients_label_additional_scopes: &'static str,
    pub clients_hint_additional_scopes: &'static str,
    pub clients_error_additional_scope_syntax: fn(&str) -> String,
    pub clients_error_additional_scope_is_standard: fn(&str) -> String,
    pub clients_error_additional_scope_near_miss: fn(&str, &str) -> String,
    pub clients_error_name_required: &'static str,
    pub clients_error_redirect_uri_not_url: &'static str,
    pub clients_error_redirect_uri_scheme: &'static str,
    pub clients_error_redirect_uri_fragment: &'static str,

    // ---- Admin: Audit log (RFC 029) ----
    pub audit_lede: &'static str,
    // ---- Audit log enhancements (RFC 033) ----
    pub audit_chain_ok: &'static str,
    pub audit_chain_broken: &'static str,
    pub audit_filter_label: &'static str,
    /// RFC 144 (Refresh, §3): visible hint, not a vanishing placeholder.
    pub audit_filter_hint: &'static str,
    pub audit_export_csv: &'static str,
    // ---- Audit log extensions (RFC 051) ----
    /// "{total} matching entries, up to {per_page} shown per page."
    /// RFC 149 Q5 §1/§3: the count of what *matches*, not of what one
    /// page happened to render — the bug this stage's own return
    /// found and fixed (it used to count the rendered rows).
    pub audit_entry_count_caption: fn(i64, usize) -> String,
    // ---- Pagination (RFC 149 Q5 §1/§2): shared by users, apps, and the
    // audit log's own "older"/"newer" seq-cursor nav. ----
    pub pager_previous: &'static str,
    pub pager_next: &'static str,
    pub audit_filter_button: &'static str,
    pub audit_chain_broken_note: fn(i64) -> String,
    pub audit_chain_ok_note: fn(usize, usize) -> String,
    // ---- Audit chain: could-not-verify outcome (RFC 121) ----
    pub audit_chain_could_not_verify: &'static str,
    pub audit_chain_could_not_verify_note: fn(&str) -> String,

    // ---- Admin: Signing keys (RFC 029) ----
    pub signing_keys_title: &'static str,
    pub signing_keys_lede: &'static str,
    pub signing_keys_rotate_section: &'static str,
    pub signing_keys_rotate_button: &'static str,
    pub signing_keys_table_section: &'static str,
    pub signing_keys_th_algorithm: &'static str,
    pub signing_keys_th_status: &'static str,
    pub signing_keys_th_created: &'static str,
    /// RFC 152 D5 (Q7): the column shows whichever moment matters for
    /// a row's own derived state — nothing for the signer, when a
    /// publishing key starts signing, or when a retired key stopped.
    pub signing_keys_th_moment: &'static str,
    pub signing_keys_in_use_badge: &'static str,
    /// RFC 152 D5 (Q7): a key published in JWKS but not yet old enough
    /// to sign with.
    pub signing_keys_publishing_badge: &'static str,
    // ---- Signing keys extensions (RFC 051) ----
    pub signing_keys_count_caption: fn(usize) -> String,
    pub signing_keys_th_key_id: &'static str,
    // ---- Dangerous operation confirmation screens (RFC 030) ----
    pub confirm_cancel: &'static str,
    pub badge_recoverable: &'static str,
    pub badge_not_recoverable: &'static str,
    // disable user
    pub confirm_disable_title: &'static str,
    pub confirm_disable_impact: &'static str,
    pub confirm_disable_reversibility: &'static str,
    pub confirm_disable_button: &'static str,
    // enable user (undo disable)
    pub confirm_enable_title: &'static str,
    pub confirm_enable_button: &'static str,
    // delete user
    pub confirm_delete_user_title: &'static str,
    pub confirm_delete_user_impact: &'static str,
    pub confirm_delete_user_reversibility: &'static str,
    pub confirm_delete_user_button: &'static str,
    // role change (RFC 156 D3)
    pub confirm_role_change_title: &'static str,
    pub confirm_role_change_impact_to_admin: &'static str,
    pub confirm_role_change_impact_to_auditor: &'static str,
    pub confirm_role_change_impact_to_user: &'static str,
    pub confirm_role_change_button: &'static str,
    /// RFC 155 D8: shown as the confirm screen's own `notice` paragraph
    /// when promoting an account with no second factor into a console
    /// role (Admin or Auditor). The promotion is not refused -- an
    /// administrator cannot enrol a factor for someone else.
    pub confirm_role_change_target_no_factor: fn(&str) -> String,
    // reset MFA
    pub confirm_reset_mfa_title: &'static str,
    pub confirm_reset_mfa_impact: &'static str,
    pub confirm_reset_mfa_reversibility: &'static str,
    pub confirm_reset_mfa_button: &'static str,
    // delete client
    pub confirm_delete_client_title: &'static str,
    pub confirm_delete_client_impact: &'static str,
    pub confirm_delete_client_reversibility: &'static str,
    pub confirm_delete_client_button: &'static str,
    // disable/enable client (RFC 108 C1): disabling revokes the app's
    // refresh tokens; enabling again does not restore them, so both
    // pages say so.
    pub confirm_disable_client_title: &'static str,
    pub confirm_disable_client_impact: &'static str,
    pub confirm_disable_client_reversibility: &'static str,
    pub confirm_disable_client_button: &'static str,
    pub confirm_enable_client_title: &'static str,
    pub confirm_enable_client_impact: &'static str,
    pub confirm_enable_client_button: &'static str,
    /// RFC 108 C1: shown only when enabling a self-registered app that
    /// still has redirect addresses on file — an administrator did not
    /// choose them, the app did.
    pub confirm_enable_client_redirects: fn(&str) -> String,
    // rotate client secret (RFC 108 C1)
    pub confirm_rotate_client_secret_title: &'static str,
    pub confirm_rotate_client_secret_impact: &'static str,
    pub confirm_rotate_client_secret_reversibility: &'static str,
    pub confirm_rotate_client_secret_button: &'static str,
    // delete signing key
    pub confirm_delete_signing_key_title: &'static str,
    pub confirm_delete_signing_key_impact: &'static str,
    /// RFC 152 D5 (Q7): shown only when a token this key signed could
    /// still be unexpired — `{at}` is that moment, computed from when
    /// the key stopped signing plus the longer of the two configured
    /// token lifetimes.
    pub confirm_delete_signing_key_valid_until: fn(&str) -> String,
    pub confirm_delete_signing_key_reversibility: &'static str,
    pub confirm_delete_signing_key_button: &'static str,
    // RFC 088: auditor 403 and client read-only mode
    pub error_403_auditor_title: &'static str,
    pub error_403_auditor_body: &'static str,
    pub client_detail_readonly_title: &'static str,
    // RFC 108 C6: the role-neutral 403, true for every kind of person who
    // is not an auditor denied a write (a plain user or a disabled
    // account reaching any admin route at all).
    pub error_403_title: &'static str,
    pub error_403_body: &'static str,
    /// RFC 097 stage 2 §2.A: a `POST` refused because the
    /// browser's own `Sec-Fetch-Site` header said it came from another
    /// website.
    pub error_403_cross_site_body: &'static str,
    // RFC 090: signing-key rotation confirm
    pub confirm_rotate_signing_key_title: &'static str,
    pub confirm_rotate_signing_key_impact: &'static str,
    /// `0.93.0` O6 §4 item 3: everything the sentence says *after* the
    /// count (already pluralized for it) -- the count itself is
    /// rendered separately, as its own prominent element, never built
    /// in Rust (replaces the old `"({} active key{} will become
    /// retired)"`).
    pub confirm_rotate_signing_key_count_suffix: fn(usize) -> String,
    /// `0.93.0` O6 §4 item 2: zero gets its own wording, appended to
    /// the lead sentence -- there is no count to make prominent.
    pub confirm_rotate_signing_key_count_zero: &'static str,
    pub confirm_rotate_signing_key_reversibility: &'static str,
    pub confirm_rotate_signing_key_button: &'static str,
    // RFC 090: email settings pending-change confirm
    pub confirm_email_settings_title: &'static str,
    pub confirm_email_settings_impact: &'static str,
    pub confirm_email_settings_button: &'static str,
    // Fix round 1, item 2: one label per line of the settings list --
    // built fresh at view time from the pending change's own decrypted,
    // non-secret fields, never a single summary sentence that can omit
    // a field someone changed, or a string rendered once at creation
    // time and carried forward (which could go stale if the viewer's
    // language differs from the submitter's).
    pub confirm_email_settings_server_label: &'static str,
    pub confirm_email_settings_encryption_label: &'static str,
    pub confirm_email_settings_username_label: &'static str,
    pub confirm_email_settings_sender_label: &'static str,
    pub confirm_email_settings_mail_label: &'static str,
    /// No port number -- the server/port line already states the actual
    /// port; a fixed number here could name a different one (fix round
    /// 1, item 2: `mail.old.example:2525 (STARTTLS (587))` named two).
    pub confirm_email_settings_tls_implicit: &'static str,
    pub confirm_email_settings_tls_starttls: &'static str,
    pub confirm_email_settings_no_username: &'static str,
    pub confirm_email_settings_enabled: &'static str,
    pub confirm_email_settings_disabled: &'static str,
    /// Exactly one of these four appears after the settings list --
    /// chosen by `sui_id_store::models::choose_smtp_password_note`.
    /// Never the password itself.
    pub confirm_email_settings_new_password: &'static str,
    pub confirm_email_settings_keeps_password: &'static str,
    pub confirm_email_settings_keeps_password_no_send: &'static str,
    pub confirm_email_settings_no_password: &'static str,
    /// Fix round 1, item 1: shown on `/admin/settings/email` instead of
    /// the confirm page, whenever the pending change's id was expired,
    /// already used, missing, or malformed -- the same sentence for all
    /// four, so nothing more is disclosed than a plain "it didn't work".
    /// Fix round 2, item 1: must stay true even when the id was already
    /// consumed by a successful save -- it does not claim the change was
    /// never saved, only that this confirmation itself can no longer be
    /// used, and points at the form below for what is in effect now.
    pub confirm_email_settings_unusable_notice: &'static str,
    // RFC 091: LoginContext copy
    pub login_title_admin: &'static str,
    pub login_body_admin: &'static str,
    pub login_title_self_service: &'static str,
    pub login_body_self_service: &'static str,
    pub login_body_oidc: &'static str,
    // RFC 092: ThemeToggle noscript note
    pub theme_noscript_note: &'static str,
    // RFC 092: EmptyState per-list copy
    pub empty_users: &'static str,
    pub empty_users_cta: &'static str,
    pub empty_clients: &'static str,
    pub empty_clients_cta: &'static str,
    pub empty_signing_keys: &'static str,
    /// RFC 147 §2: the empty state's next step — there should always be
    /// one, since setup creates it; this names the doc that says so.
    pub empty_signing_keys_cta: &'static str,
    pub empty_audit: &'static str,
    /// RFC 104 fix round 2, item 4: a filter or a `before`/`after`
    /// cursor matching nothing is not the same claim as an empty
    /// table with neither -- "none yet" says there has never been one;
    /// this page has rows, just not ones this filter/cursor matches.
    pub empty_audit_no_match: &'static str,
    // RFC 092: error summary heading
    pub error_summary_heading: &'static str,
    // RFC 092: copy field noun
    // RFC 008: dynamic client registration
    pub dynamic_reg_token_issued_flash: &'static str,
    pub dynamic_reg_token_revoked_flash: &'static str,
    pub dynamic_reg_registered_flash: &'static str,
    pub dynamic_reg_token_invalid: &'static str,
    pub dynamic_reg_token_expired: &'static str,
    pub scope_catalog_created_flash: &'static str,
    pub scope_catalog_deleted_flash: &'static str,

    // ---- Admin: Federation providers (RFC 096-B2 S5) ----
    pub federation_providers_title: &'static str,
    pub federation_providers_lede: &'static str,
    pub federation_providers_th_name: &'static str,
    pub federation_providers_th_issuer: &'static str,
    pub federation_providers_th_state: &'static str,
    pub federation_providers_th_review: &'static str,
    pub federation_providers_th_last_checked: &'static str,
    pub federation_providers_th_linked_users: &'static str,
    pub federation_providers_state_enabled: &'static str,
    pub federation_providers_state_disabled: &'static str,
    pub federation_providers_review_validated: &'static str,
    pub federation_providers_review_requires_review: &'static str,
    pub federation_providers_never_checked: &'static str,
    pub federation_providers_linked_yes: &'static str,
    pub federation_providers_linked_no: &'static str,
    /// Row note for a stored, disabled provider with no matching
    /// `[[federation_providers]]` config block (the C25 case) — no
    /// Enable action is offered, because it could only fail.
    pub federation_providers_not_configured_note: &'static str,
    pub federation_providers_check_and_enable_button: &'static str,
    pub federation_providers_check_only_button: &'static str,
    pub federation_providers_disable_button: &'static str,
    pub empty_federation_providers: &'static str,
    /// RFC 147 §2: the empty state's next step — a provider is only
    /// added through a `[[federation_providers]]` block and a restart.
    pub empty_federation_providers_cta: &'static str,
    // Enable-confirm page.
    pub federation_providers_enable_confirm_title: &'static str,
    pub federation_providers_enable_confirm_body: &'static str,
    pub federation_providers_check_passed_flash: &'static str,
    // Disable-confirm page.
    pub federation_providers_disable_confirm_title: &'static str,
    pub federation_providers_disable_confirm_body: &'static str,
    // Flashes shown on the list page after a redirect.
    pub federation_providers_enabled_flash: &'static str,
    pub federation_providers_disabled_flash: &'static str,
    pub federation_providers_already_disabled_flash: &'static str,
    // `CheckAndEnableError`/`DisableFederationProviderError` refusals
    // (`sui_id::federation_preflight`/`sui_id_store::commands`) — each
    // names the reason and the next step. `StepUpRequired` is
    // intercepted and redirected before either confirm page would ever
    // render `fed_err_step_up_lapsed`; it is translated anyway so the
    // exhaustive match in `handlers/admin/federation_providers.rs`
    // compiles against a fully translated set.
    pub fed_err_not_found: &'static str,
    pub fed_err_storage: &'static str,
    pub fed_err_not_disabled: &'static str,
    /// Delete refused because the provider is still enabled (S7 review: the
    /// check flow's `fed_err_not_disabled` says "to check it again", which is
    /// wrong for a delete).
    pub fed_err_delete_still_enabled: &'static str,
    pub fed_err_not_in_configuration: &'static str,
    pub fed_err_policy_not_recorded: &'static str,
    pub fed_err_transport: &'static str,
    pub fed_err_discovery: &'static str,
    pub fed_err_jwks: &'static str,
    pub fed_err_auth_method_unsupported: &'static str,
    pub fed_err_no_common_algorithm: &'static str,
    pub fed_err_changed_during_check: &'static str,
    pub fed_err_changed_since_check: &'static str,
    pub fed_err_check_too_old: &'static str,
    pub fed_err_step_up_lapsed: &'static str,

    // `0.93.0` O6 §3: one sentence per typed cause `PreflightError`/
    // `CheckAndEnableError` now carries (`federation_preflight.rs`'s
    // `DiscoveryError`/`JwksError`/`TransportCause`), rendered by
    // `handlers/admin/federation_providers.rs`'s `discovery_cause_text`/
    // `jwks_cause_text`/`transport_cause_text` — an exhaustive match, so
    // a new variant there fails to compile until it has a sentence here
    // too. Each names what failed and, where there is one, what to do;
    // none shows a raw upstream-supplied string, a URL, or an address
    // (only a field name sui-id itself chose, or a host/origin/class
    // sui-id already parsed and bounded).
    pub fed_cause_invalid_issuer: &'static str,
    pub fed_cause_not_absolute: fn(&str) -> String,
    pub fed_cause_not_https: fn(&str) -> String,
    pub fed_cause_has_userinfo: fn(&str) -> String,
    pub fed_cause_has_query: fn(&str) -> String,
    pub fed_cause_has_fragment: fn(&str) -> String,
    pub fed_cause_noncanonical: fn(&str) -> String,
    pub fed_cause_origin_not_allowed: fn(&str, &str) -> String,
    pub fed_cause_issuer_mismatch: &'static str,
    pub fed_cause_response_types_missing_code: &'static str,
    pub fed_cause_grant_types_missing_auth_code: &'static str,
    pub fed_cause_code_challenge_missing_s256: &'static str,
    pub fed_cause_auth_response_iss_not_true: &'static str,
    pub fed_cause_subject_types_missing_public: &'static str,
    /// `BoundsError::WrongStatus`, shared by discovery and JWKS: the
    /// status code (a number, never upstream text).
    pub fed_cause_bounds_status: fn(u16) -> String,
    /// `BoundsError::MissingContentType`/`WrongContentType`: never the
    /// upstream's content-type value itself.
    pub fed_cause_bounds_content_type: &'static str,
    /// `BoundsError::TooLarge`: the byte limit.
    pub fed_cause_bounds_too_large: fn(usize) -> String,
    /// `BoundsError::TooManyMembers`/`ArrayTooLong`/`StringTooLong`: the limit.
    pub fed_cause_bounds_structure: fn(usize) -> String,
    /// Shared by `DiscoveryError::TooDeep` and `JwksError::TooDeep`.
    pub fed_cause_too_deep: fn(usize) -> String,
    /// Shared by `DiscoveryError::DuplicateMember` and
    /// `JwksError::DuplicateMember`.
    pub fed_cause_duplicate_member: &'static str,
    /// Shared by `DiscoveryError::NotJson` and `JwksError::NotJson`.
    pub fed_cause_not_json: &'static str,
    pub fed_cause_jwks_not_object: &'static str,
    pub fed_cause_jwks_no_keys: &'static str,
    pub fed_cause_jwks_too_many_keys: fn(usize) -> String,
    pub fed_cause_jwks_key_not_object: &'static str,
    pub fed_cause_jwks_duplicate_kid: &'static str,
    pub fed_cause_no_ca_certificates: &'static str,
    /// Host, the count it answered with, and the cap (`MAX_ANSWERS`).
    pub fed_cause_dns_over_cap: fn(&str, usize, usize) -> String,
    /// Host, and the denied range's class's own localized label
    /// (`dns_class_*`, below) — never the IANA registry row name.
    pub fed_cause_dns_denied: fn(&str, &str) -> String,
    // RFC 149 §4 / Q3 §4: one label per `DeniedPrefixClass` variant, an
    // exhaustive match (`dns_class_label`,
    // `handlers/admin/federation_providers.rs`) so a new variant cannot
    // compile without one.
    pub dns_class_private_network: &'static str,
    pub dns_class_loopback: &'static str,
    pub dns_class_link_local: &'static str,
    pub dns_class_documentation: &'static str,
    pub dns_class_broadcast_or_unspecified: &'static str,
    pub dns_class_translation_or_tunnel: &'static str,
    pub dns_class_reserved_for_special_use: &'static str,
    pub fed_cause_tls: &'static str,
    pub fed_cause_timeout: &'static str,
    pub fed_cause_unreachable: &'static str,
    /// `PreflightError::NoJwksUri`: the discovery document is otherwise
    /// valid, but names no `jwks_uri`.
    pub fed_cause_no_jwks_uri: &'static str,
    /// `PreflightError::NoUsableKey`: the JWKS document is otherwise
    /// valid, but none of its keys works for an algorithm both sides
    /// support.
    pub fed_cause_no_usable_key: &'static str,

    // ---- Admin: federation provider delete (RFC 096-B2 S6, C18) ----
    pub federation_providers_delete_button: &'static str,
    pub confirm_delete_federation_provider_title: &'static str,
    /// `0.93.0` O6 §4 item 2: zero has its own wording ("No user signs
    /// in through this provider"), never "0 users ...".
    pub confirm_delete_federation_provider_impact_zero: &'static str,
    /// Everything the sentence says *after* the count (already
    /// pluralized for it) — a function, not a template, so English can
    /// pluralize "user"/"users" correctly (RFC 096-B2 S5's own
    /// `signing_keys_count_caption` precedent for a counted caption).
    /// The count itself is rendered separately, as its own prominent
    /// element (replaces the old full-sentence
    /// `confirm_delete_federation_provider_impact`).
    pub confirm_delete_federation_provider_impact_suffix: fn(usize) -> String,
    pub confirm_delete_federation_provider_reversibility: &'static str,
    pub federation_providers_deleted_flash: &'static str,
    /// Precondition 3 (A3 as narrowed 2026-11-12):
    /// `federation_provider_admin::DeleteProviderError::StillConfigured`.
    pub fed_err_still_configured: &'static str,

    // ---- Admin: user detail, federated sign-in section (RFC 096-B2 S6, C20) ----
    pub user_detail_federation_section: &'static str,
    pub user_detail_federation_th_provider: &'static str,
    pub user_detail_federation_th_linked: &'static str,
    pub user_detail_federation_th_last_used: &'static str,
    pub user_detail_federation_unlink_button: &'static str,
    pub user_detail_federation_empty: &'static str,
    pub confirm_unlink_federation_title: &'static str,
    /// `{user}`/`{provider}` template (the `.replace` precedent,
    /// `pages/me_security/overview.rs:75`).
    pub confirm_unlink_federation_impact: &'static str,
    /// States plainly that unlinking does not end already-open sessions
    /// (the admin UI "must not let an administrator assume otherwise").
    pub confirm_unlink_federation_sessions_note: &'static str,
    /// The link text to that user's own detail page, where their
    /// sessions are shown.
    pub confirm_unlink_federation_sessions_link: &'static str,
    /// `UnlinkFederationProviderError::NotFound`: the link was already
    /// removed (another request, or a stale page).
    pub fed_err_link_not_found: &'static str,

    // ---- `0.93.0` O7: the unlink page states its consequence truthfully ----
    /// A noun phrase for "can still sign in with ...", never pluralized
    /// (each is named once, never counted).
    pub sign_in_method_password: &'static str,
    pub sign_in_method_passkey: &'static str,
    pub sign_in_method_other_federation: &'static str,
    pub sign_in_method_directory: &'static str,
    /// Join already-localized method noun phrases into one list, the
    /// locale's own way (never a fixed comma-and-"and" built in Rust).
    /// Always at least one element.
    pub join_sign_in_methods: fn(&[String]) -> String,
    /// At least one other way in remains: `{methods}` is
    /// [`Self::join_sign_in_methods`]'s own output.
    pub confirm_unlink_federation_methods_remain: fn(&str) -> String,
    /// `{user}` template (the same `.replace` precedent as
    /// [`Self::confirm_unlink_federation_impact`]): no other way in
    /// remains at all.
    pub confirm_unlink_federation_no_methods_remain: &'static str,
    /// Heading over the three follow-up actions, shown only when no
    /// other way in remains.
    pub confirm_unlink_federation_offer_heading: &'static str,
    pub confirm_unlink_federation_offer_disable_link: &'static str,
    pub confirm_unlink_federation_offer_disable_text: &'static str,
    pub confirm_unlink_federation_offer_delete_link: &'static str,
    pub confirm_unlink_federation_offer_delete_text: &'static str,
    pub confirm_unlink_federation_offer_recovery_link_link: &'static str,
    pub confirm_unlink_federation_offer_recovery_link_text: &'static str,

    // ---- RFC 153, R6: the continue page ----
    /// Shown when the destination's registered client was found.
    /// `{name}` is the client's own registered name, never a raw
    /// query value (RFC 153 D3).
    pub continue_heading_named: fn(&str) -> String,
    /// Shown when no registered client could be named for the
    /// destination -- never the raw `client_id` itself.
    pub continue_heading_unnamed: &'static str,
    pub continue_body: &'static str,
    pub continue_link: &'static str,

    // ---- RFC 108, C10/F4: the admin-panel refusal's own way out ----
    /// Shown only alongside [`Self::login_no_admin_access`] -- the
    /// account was refused the admin destination it asked for, so the
    /// refusal page links to signing in for no particular destination
    /// instead, landing on the account's own page (RFC 108 §3, C10).
    pub login_own_account_link: &'static str,
}

impl Strings {
    /// RFC 104 D1: the label for a registered or retired event's recorded
    /// action name, in this locale. `None` for a name neither list knows --
    /// never reached for a name `registry::event_meaning` resolves, since
    /// `every_registered_and_retired_event_has_a_label_in_every_locale`
    /// binds the two lists to this match, in both directions, for every
    /// locale in `Locale::ALL`.
    pub fn audit_event_label(&self, action: &str) -> Option<&'static str> {
        Some(match action {
            "auth.login.success" => self.audit_event_auth_login_success,
            "auth.login.failure" => self.audit_event_auth_login_failure,
            "auth.lockout" => self.audit_event_auth_lockout,
            "auth.login.password_ok_mfa_required" => {
                self.audit_event_auth_login_password_ok_mfa_required
            }
            "auth.mfa.success" => self.audit_event_auth_mfa_success,
            "auth.mfa.failure" => self.audit_event_auth_mfa_failure,
            "auth.mfa.lockout" => self.audit_event_auth_mfa_lockout,
            "auth.password.changed_self" => self.audit_event_auth_password_changed_self,
            "auth.password.reset_requested" => self.audit_event_auth_password_reset_requested,
            "auth.password.reset_email_sent" => self.audit_event_auth_password_reset_email_sent,
            "auth.password.reset_email_failed" => self.audit_event_auth_password_reset_email_failed,
            "auth.password.reset_throttled" => self.audit_event_auth_password_reset_throttled,
            "auth.password.reset_completed" => self.audit_event_auth_password_reset_completed,
            "auth.email.verification_requested" => {
                self.audit_event_auth_email_verification_requested
            }
            "auth.email.verification_email_sent" => {
                self.audit_event_auth_email_verification_email_sent
            }
            "auth.email.verification_email_failed" => {
                self.audit_event_auth_email_verification_email_failed
            }
            "auth.email.verified" => self.audit_event_auth_email_verified,
            "auth.email.change_requested" => self.audit_event_auth_email_change_requested,
            "auth.email.change_email_sent" => self.audit_event_auth_email_change_email_sent,
            "auth.email.change_email_failed" => self.audit_event_auth_email_change_email_failed,
            "auth.email.change_notice_sent" => self.audit_event_auth_email_change_notice_sent,
            "auth.email.change_notice_failed" => self.audit_event_auth_email_change_notice_failed,
            "auth.email.changed" => self.audit_event_auth_email_changed,
            "auth.email.change_cancelled" => self.audit_event_auth_email_change_cancelled,
            "auth.refresh.rotated" => self.audit_event_auth_refresh_rotated,
            "auth.refresh.theft_detected" => self.audit_event_auth_refresh_theft_detected,
            "auth.session.revoked" => self.audit_event_auth_session_revoked,
            "auth.sessions.revoked" => self.audit_event_auth_sessions_revoked,
            "auth.consent.granted" => self.audit_event_auth_consent_granted,
            "auth.consent.revoked" => self.audit_event_auth_consent_revoked,
            "auth.mfa.factor_added" => self.audit_event_auth_mfa_factor_added,
            "auth.mfa.factor_removed" => self.audit_event_auth_mfa_factor_removed,
            "auth.mfa.factor_renamed" => self.audit_event_auth_mfa_factor_renamed,
            "auth.step_up.success" => self.audit_event_auth_step_up_success,
            "auth.step_up.failure" => self.audit_event_auth_step_up_failure,
            "auth.step_up.session_revoked" => self.audit_event_auth_step_up_session_revoked,
            "auth.step_up.federated_refused" => self.audit_event_auth_step_up_federated_refused,
            "auth.federation.signin.success" => self.audit_event_auth_federation_signin_success,
            "auth.federation.provisioned" => self.audit_event_auth_federation_provisioned,
            "auth.federation.mfa_required" => self.audit_event_auth_federation_mfa_required,
            "auth.federation.mfa_success" => self.audit_event_auth_federation_mfa_success,
            "auth.federation.mfa_rejected" => self.audit_event_auth_federation_mfa_rejected,
            "auth.federation.mfa_exhausted" => self.audit_event_auth_federation_mfa_exhausted,
            "auth.federation.mfa_invalidated" => self.audit_event_auth_federation_mfa_invalidated,
            "auth.federation.signin.denied" => self.audit_event_auth_federation_signin_denied,
            "auth.federation.signin.upstream_failure" => {
                self.audit_event_auth_federation_signin_upstream_failure
            }
            "auth.federation.takeover_blocked" => self.audit_event_auth_federation_takeover_blocked,
            "auth.federation.link_required" => self.audit_event_auth_federation_link_required,
            "auth.smtp_config.changed" => self.audit_event_auth_smtp_config_changed,
            "auth.tokens.ended_at_upgrade" => self.audit_event_auth_tokens_ended_at_upgrade,
            "user.create" => self.audit_event_user_create,
            "user.disable" => self.audit_event_user_disable,
            "user.enable" => self.audit_event_user_enable,
            "user.delete" => self.audit_event_user_delete,
            "user.role_change" => self.audit_event_user_role_change,
            "user.display_name_change" => self.audit_event_user_display_name_change,
            "user.language_change" => self.audit_event_user_language_change,
            "user.username_change" => self.audit_event_user_username_change,
            "user.username_release" => self.audit_event_user_username_release,
            "user.email_change_requested" => self.audit_event_user_email_change_requested,
            "user.email_change_cancelled" => self.audit_event_user_email_change_cancelled,
            "user.recovery_link.issued" => self.audit_event_user_recovery_link_issued,
            "mfa.admin_reset" => self.audit_event_mfa_admin_reset,
            "admin.user.unlock" => self.audit_event_admin_user_unlock,
            "client.create" => self.audit_event_client_create,
            "client.update" => self.audit_event_client_update,
            "client.update_form" => self.audit_event_client_update_form,
            "client.disable" => self.audit_event_client_disable,
            "client.enable" => self.audit_event_client_enable,
            "client.delete" => self.audit_event_client_delete,
            "client.rotate_secret" => self.audit_event_client_rotate_secret,
            "client.dev_secret_set" => self.audit_event_client_dev_secret_set,
            "client.app_identity_changed" => self.audit_event_client_app_identity_changed,
            "client.scope_list.made_explicit" => self.audit_event_client_scope_list_made_explicit,
            "client.dynamic_register" => self.audit_event_client_dynamic_register,
            "client.registration_token.created" => {
                self.audit_event_client_registration_token_created
            }
            "client.registration_token.revoked" => {
                self.audit_event_client_registration_token_revoked
            }
            "signing_key.rotate" => self.audit_event_signing_key_rotate,
            "signing_key.delete" => self.audit_event_signing_key_delete,
            "admin.master_key.resealed" => self.audit_event_admin_master_key_resealed,
            "admin.master_key.rotated" => self.audit_event_admin_master_key_rotated,
            "admin.master_key.backup_removed" => self.audit_event_admin_master_key_backup_removed,
            "admin.master_key.backup_renewed" => self.audit_event_admin_master_key_backup_renewed,
            "admin.setup.completed" => self.audit_event_admin_setup_completed,
            "settings.pending_change.created" => self.audit_event_settings_pending_change_created,
            "settings.pending_change.applied" => self.audit_event_settings_pending_change_applied,
            "settings.pending_change.cancelled" => {
                self.audit_event_settings_pending_change_cancelled
            }
            "settings.pending_change.binding_failed" => {
                self.audit_event_settings_pending_change_binding_failed
            }
            "settings.default_language.changed" => {
                self.audit_event_settings_default_language_changed
            }
            "settings.hibp_mode.changed" => self.audit_event_settings_hibp_mode_changed,
            "settings.idle_timeout.changed" => self.audit_event_settings_idle_timeout_changed,
            "settings.max_sessions.changed" => self.audit_event_settings_max_sessions_changed,
            "settings.metrics_token.rotated" => self.audit_event_settings_metrics_token_rotated,
            "settings.password_min_len.changed" => {
                self.audit_event_settings_password_min_len_changed
            }
            "federation.provider.created" => self.audit_event_federation_provider_created,
            "federation.provider.policy_updated" => {
                self.audit_event_federation_provider_policy_updated
            }
            "federation.provider.removed_from_configuration" => {
                self.audit_event_federation_provider_removed_from_configuration
            }
            "federation.provider.display_name_changed" => {
                self.audit_event_federation_provider_display_name_changed
            }
            "federation.provider.enabled" => self.audit_event_federation_provider_enabled,
            "federation.provider.disabled" => self.audit_event_federation_provider_disabled,
            "federation.provider.deleted" => self.audit_event_federation_provider_deleted,
            "federation.link.deleted" => self.audit_event_federation_link_deleted,
            "audit.chain.verification_failed" => self.audit_event_audit_chain_verification_failed,
            "oauth2.exchange_code.user_revoked" => {
                self.audit_event_oauth2_exchange_code_user_revoked
            }
            "token.introspect" => self.audit_event_token_introspect,
            "token.revoke" => self.audit_event_token_revoke,
            "user.create_warned_hibp" => self.audit_event_user_create_warned_hibp,
            "user.reset_password" => self.audit_event_user_reset_password,
            "mfa.disable" => self.audit_event_mfa_disable,
            "webauthn.credential.delete" => self.audit_event_webauthn_credential_delete,
            "setup.create_initial_admin" => self.audit_event_setup_create_initial_admin,
            "federation.provider.allowed_origins_changed" => {
                self.audit_event_federation_provider_allowed_origins_changed
            }
            "auth.sessions.bulk_revoke_self" => self.audit_event_auth_sessions_bulk_revoke_self,
            "settings.first_run.opened" => self.audit_event_settings_first_run_opened,
            _ => return None,
        })
    }
}
