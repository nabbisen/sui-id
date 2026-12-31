//! English (`en`) translation table and date/number formatters.
//!
//! **Translator guide:**
//! Edit the string values between `\"…\"` only. Do not rename field names.
//! Every field must be present — the compiler enforces completeness.
//! After editing, run `cargo test -p sui-id-i18n` to confirm all tests pass.

use crate::formatters::{Formatters, fmt_count_shared, fmt_time_shared};
use crate::strings::Strings;
use chrono::{DateTime, Datelike, Utc};

// ── Strings ──────────────────────────────────────────────────────────────────

pub static STRINGS_EN: Strings = Strings {
    // Generic UI
    button_save: "Save",
    button_cancel: "Cancel",
    button_back: "Back",
    button_continue: "Continue",
    button_delete: "Delete",
    danger_zone_title: "Danger Zone",
    button_create: "Create",
    button_confirm: "Confirm",
    button_test: "Test",
    badge_enabled: "Enabled",
    badge_disabled: "Disabled",
    badge_ok: "OK",
    badge_warn: "Warning",
    badge_error: "Error",
    label_optional: "(optional)",
    label_required: "(required)",
    muted_none: "(none)",

    // Language native names (RFC 051) — identical across all locales.
    locale_native_zh_hant: "中文（繁體）",

    // Lifetime formatting (RFC 051)
    fmt_lifetime_days: |n, secs| format!("{n} d ({secs}s)"),
    fmt_lifetime_hours: |n, secs| format!("{n} h ({secs}s)"),
    fmt_lifetime_minutes: |n, secs| format!("{n} m ({secs}s)"),

    // Settings: Auth extensions (RFC 051)
    settings_auth_min_length_value: |n| format!("{n} characters"),
    settings_auth_min_length_hint: |floor| {
        format!(
            "Applies to every new password: a reset, a change, a recovery link. Existing \
         passwords keep working, and meet the new minimum at their next change. It \
         cannot be set below {floor}."
        )
    },
    settings_auth_min_length_dev_note: |dev_floor| {
        format!("Dev mode uses {dev_floor} characters, whatever this says.")
    },
    settings_auth_min_length_flash_invalid: |floor, ceiling| {
        format!("The minimum must be between {floor} and {ceiling} characters.")
    },
    settings_auth_recovery_codes_label: "Recovery codes (per enrollment)",
    settings_auth_recovery_codes_value: |n| format!("{n} codes"),
    settings_auth_mfa_note_prefix: "Enabled per user. See ",
    settings_auth_mfa_note_suffix: " for details.",

    // Settings: Logs extensions (RFC 051)
    settings_logs_lede: "Log output settings and audit log status.",
    settings_logs_kv_format: "Format",
    settings_logs_kv_filter: "Filter",
    settings_logs_audit_link_prefix: "For detailed history see ",
    settings_logs_audit_link_suffix: ".",

    // Settings: Advanced/Other extensions (RFC 051)
    settings_advanced_lede: "Build, schema, and storage details.",
    settings_advanced_storage_note_prefix: "The database is a single SQLite file. The master key is read from the key file only when the environment variable ",
    settings_advanced_storage_note_suffix: " is not set.",
    settings_advanced_users_count: |n| format!("{n} users "),
    settings_advanced_clients_count: |n| format!("{n} clients "),

    // Settings: Email extensions (RFC 051)
    settings_email_enable_checkbox: "Enable email",
    settings_email_enable_hint: "When disabled, forgot-password and other mail-sending endpoints are unavailable.",
    settings_email_password_hint_change: "Enter only to change the stored password; leave it blank to keep the current one.",
    settings_email_password_hint_none: "Leave blank if the SMTP server needs no authentication.",
    settings_email_base_url_hint: "No longer used for reset links: they are built from the issuer URL (server.issuer).",
    settings_email_save_button: "Save settings",
    settings_email_test_section: "Connection test",
    settings_email_test_lede: "Attempts a connection and authentication to the SMTP server using current settings. No email is sent.",

    // Navigation
    nav_dashboard: "Dashboard",
    nav_users: "Users",
    nav_signing_keys: "Signing keys",
    nav_federation_providers: "Federation providers",
    nav_audit: "Audit log",
    nav_settings: "Settings",
    nav_profile: "Profile",
    nav_apps: "Apps",
    nav_my_account: "My account",
    settings_tab_general: "General",
    settings_tab_advanced: "Advanced",
    me_overview_last_login: "You last signed in on {date}.",
    me_overview_first_login: "Welcome — this is your first sign-in.",
    nav_security: "Security",
    nav_logout: "Sign out",
    a11y_skip_to_main: "Skip to main content",
    nav_aria_main: "Main navigation",
    nav_group_overview: "Overview",
    nav_group_people: "People",
    nav_group_applications: "Applications",
    nav_group_sign_in: "Sign-in",
    nav_group_security: "Security",
    nav_group_system: "System",
    nav_item_sign_in_settings: "Sign-in settings",
    nav_item_sessions_and_lockout: "Sessions and lockout",
    nav_item_about_this_server: "About this server",
    nav_menu_toggle: "Menu",

    // Theme toggle (RFC 050; RFC 149 §3: in the account menu)
    theme_toggle_group: "Theme",
    theme_toggle_light: "Light",
    theme_toggle_auto: "Auto",
    theme_toggle_dark: "Dark",

    // Status words (RFC 052)
    status_active: "Active",
    status_disabled: "Disabled",
    status_deleted: "Deleted",
    status_admin: "Admin",
    status_on: "On",
    status_off: "Off",
    status_in_use: "In use",
    status_retired: "Retired",
    status_published: "Published",
    status_pending: "Pending",
    status_healthy: "Healthy",
    status_unhealthy: "Unhealthy",
    status_unknown: "Unknown",
    status_self_registered: "Self-registered",
    status_auth_method_unrecorded: "Auth method unrecorded",
    status_auth_method_unrecognized: "Auth method unrecognized",

    outcome_done: "Done",
    outcome_refused: "Refused",
    outcome_failed: "Failed",
    outcome_active: "Active",
    outcome_inactive: "Inactive",

    auth_method_password: "Password",
    auth_method_totp: "Authenticator app",
    auth_method_recovery_code: "Recovery code",
    auth_method_passkey: "Passkey",
    auth_method_directory: "Directory",
    auth_method_identity_provider: "Identity provider",

    // Empty placeholders (RFC 052)
    empty_dash: "—",
    empty_any: "(any)",
    empty_none: "(none)",
    empty_falls_back_redirect_uris: "(falls back to redirect_uris)",
    empty_no_email: "(no email)",
    empty_not_set: "(not set)",

    // Copy-to-clipboard button (RFC 053)
    copy_button_label: "📋 Copy",
    copy_button_label_done: "✓ Copied",
    copy_button_aria_template: "Copy {noun}",
    copy_noun_client_id: "Client ID",
    copy_noun_client_secret: "client secret",
    copy_noun_jwks_uri: "JWKS URI",
    copy_noun_redirect_uri: "redirect URI",
    copy_noun_audit_row_id: "audit row ID",
    copy_noun_setup_token: "setup token",
    copy_noun_recovery_code: "recovery code",
    copy_noun_passkey_id: "passkey ID",

    // Login
    signed_out_flash: "You are signed out.",
    login_title: "Sign in",
    login_username_label: "Username",
    login_password_label: "Password",
    login_submit: "Sign in",
    login_passkey_button: "Sign in with passkey",
    login_no_admin_access: "This account does not have access to the admin console.",
    login_passkey_primary: "Sign in with passkey",
    login_forgot_password_link: "Forgot your password?",
    login_forgot_password_ask_admin: "Forgot your password? Ask an administrator for a recovery link.",
    login_invalid_credentials: "The username or password is incorrect.",
    login_account_locked: "Your account is temporarily locked. Please try again later.",
    login_reset_ok_banner: "Your password has been reset. Please sign in with the new password.",
    login_fed_retry: "Sign-in could not be completed. Please try again.",
    login_fed_contact_admin: "Sign-in could not be completed for this account or provider. Contact an administrator.",
    login_fed_link_required: "This sign-in could not be linked to a local account automatically. Contact an administrator.",
    login_fed_no_verified_email: "Your identity provider did not send a verified email address, which is needed to create your account here. Contact your administrator.",
    login_fed_not_confirmed_fresh: "Your sign-in provider did not confirm a new sign-in. Sign in another way, or try again.",

    select_account_title: "Choose an account",
    select_account_continue_as: "Continue as",
    select_account_switch: "Sign in as someone else",
    select_account_switch_signs_out: "Signing in as someone else signs {name} out of every app that uses sui-id in this browser.",
    select_account_different_account_notice: "You signed in as a different account.",
    login_federation_divider: "or",
    login_federation_button: "Sign in with {name}",
    login_reauth_notice: "{name} asks you to sign in again.",
    login_not_saved_notice: "You were not signed in, so what you sent was not saved. Sign in, then do it again.",

    // Setup wizard
    setup_step_welcome: "Welcome",
    setup_step_admin: "Create admin",
    setup_step_done: "Done",
    setup_welcome_title: "Welcome to sui-id",
    setup_welcome_lede: "This server has not been initialized yet. Setup will only take a few minutes.",
    setup_welcome_lede2: "On the next screen you create the first administrator account.",
    setup_welcome_begin: "Begin setup",
    setup_admin_title: "Create the administrator account",
    setup_admin_lede: "Enter the details for the new administrator account.",
    setup_admin_token_label: "Setup token",
    setup_admin_token_hint: "Printed once in the startup log",
    setup_admin_username_label: "Username",
    setup_admin_email_label: "Email address (optional)",
    setup_admin_email_hint: "Used for notifications and password resets. You can change it later.",
    setup_admin_display_label: "Display name (optional)",
    setup_admin_password_label: "Password",
    setup_admin_password_hint: |n| format!("At least {n} characters."),
    setup_admin_confirm_label: "Password (confirm)",
    setup_admin_submit: "Create administrator",
    setup_done_title: "Setup complete",
    setup_done_lede: "The administrator account has been created and the initial signing key issued.",
    setup_done_next_steps_title: "Next steps",
    setup_done_next_step_register_clients: "Register an OIDC app.",
    setup_done_next_step_two_factor: "The admin console needs two-factor authentication on your account. Set it up first, with an authenticator app or a passkey.",
    setup_done_next_step_review_settings: "Your dashboard lists what to set up next.",
    setup_done_console_settings_note: |default_lang,
                                       default_lang_path,
                                       hibp_section,
                                       hibp_section_path| {
        format!(
            "\"{default_lang}\" is under {default_lang_path}, and \"{hibp_section}\" is under \
             {hibp_section_path}, once you've set up two-factor authentication."
        )
    },
    setup_done_set_up_two_factor: "Set up two-factor authentication",
    setup_not_complete_title: "Setup is not complete",
    setup_not_complete_lede: "The administrator account has not been created yet. Please start setup from the beginning.",
    setup_password_mismatch: "The password and the confirmation do not match.",
    setup_already_initialized: "The server is already initialized.",
    setup_invalid_token: "This setup link is not valid. The server prints a new link each time it starts. Open the newest one.",
    password_breach_blocked: "This password appears in a known breach. Please choose a different one.",
    setup_generic_failure: "Setup failed. Please review the form and try again.",

    // Step-up auth
    step_up_title: "Re-authenticate",
    step_up_lede: "Before performing this security-sensitive action, please confirm your identity. This makes sure the request comes from you, and not from someone using this browser. You won't be asked again for five minutes.",
    step_up_action_lede: |action| format!("You're about to {action}."),
    step_up_code_label: "Confirmation code",
    step_up_code_hint: "The six-digit code from your authenticator app.",
    step_up_code_invalid: "That code is not valid. Please try again.",
    step_up_passkey_alt: "Or re-authenticate with a passkey:",
    step_up_passkey_button: "Re-authenticate with passkey",
    step_up_action_generic: "continue",
    step_up_action_sign_out_everywhere: "sign out every other session",
    step_up_action_manage_mfa: "manage two-factor authentication",
    step_up_action_manage_passkeys: "manage your passkeys",
    step_up_action_change_own_email: "change your recovery email address",
    step_up_action_disable_user: "disable this user's account",
    step_up_action_change_user_role: "change this user's role",
    step_up_action_delete_user: "delete this user's account",
    step_up_action_reset_user_mfa: "reset this user's two-factor authentication",
    step_up_action_issue_recovery_link: "issue this user a recovery link",
    step_up_action_rename_user: "rename this user's account",
    step_up_action_change_user_email: "change this user's recovery email address",
    step_up_action_release_username: "release this retired username",
    step_up_action_unlink_federation: "unlink this user from the federation provider",
    step_up_action_delete_client: "delete this OAuth app",
    step_up_action_manage_client: "manage this OAuth app",
    step_up_action_disable_client: "disable this app",
    step_up_action_enable_client: "enable this app",
    step_up_action_rotate_client_secret: "rotate this app's secret",
    step_up_action_delete_signing_key: "delete this signing key",
    step_up_action_rotate_signing_key: "rotate the signing key",
    step_up_action_enable_federation_provider: "enable this federation provider",
    step_up_action_disable_federation_provider: "disable this federation provider",
    step_up_action_delete_federation_provider: "delete this federation provider",
    step_up_action_change_hibp_mode: "change the password-breach-check mode",
    step_up_action_change_idle_timeout: "change the idle session timeout",
    step_up_action_change_max_sessions: "change the concurrent session cap",
    step_up_action_change_password_min_len: "lower the minimum password length",
    step_up_action_confirm_email_settings: "confirm the email settings change",
    step_up_password_label: "Current password",
    step_up_password_hint: "Enter your current password to continue.",
    step_up_password_invalid: "We could not confirm it is you. Check your password and try again.",
    step_up_federated_sign_in_with: |provider| format!("Sign in again with {provider}"),
    step_up_federated_none_available: "None of the services you sign in with is available right now, so this can't be confirmed. Ask an administrator.",
    step_up_federated_reason_not_confirmed_fresh: |provider| {
        format!(
            "{provider} did not confirm a new sign-in, so this can't be confirmed. Try again, or ask an administrator."
        )
    },
    step_up_federated_reason_other_identity: |provider| {
        format!(
            "You signed in to {provider} as a different account. Sign in again with the account you use here."
        )
    },
    step_up_federated_reason_provider_unavailable: |provider| {
        format!("{provider} can't be reached right now. Try again later.")
    },
    step_up_federated_reason_not_completed: |provider| {
        format!(
            "The sign-in with {provider} was not completed, so this can't be confirmed. Try again."
        )
    },

    // MFA challenge (login flow)
    mfa_challenge_shell_title: "Verification required",
    mfa_challenge_title: "Verification code",
    mfa_challenge_lede: "Enter the 6-digit code from your authenticator app, or one of your recovery codes.",
    mfa_challenge_code_label: "Code",
    mfa_challenge_submit: "Verify",
    mfa_challenge_passkey_alt: "Or sign in with a passkey:",
    mfa_challenge_passkey_button: "Sign in with passkey",
    mfa_challenge_failed_flash: "Verification failed. Try again, or use a recovery code.",
    mfa_challenge_method_mismatch_flash: "This sign-in is waiting for your passkey, not a code. Use the passkey option below.",

    // Profile / self-service security (v0.29.1)
    profile_subtitle_template: "Security settings for {username}",
    profile_recovery_save_now: "Save these recovery codes now. They will not be shown again.",
    profile_recovery_save_lede: "Each code can be used once. Keep them somewhere safe. If you lose access to your authenticator app, you can enter any one of these codes in place of the 6-digit code to sign in.",
    me_mfa_lede: "Set up or remove your own two-factor authentication: an authenticator app (TOTP) and recovery codes.",
    profile_mfa_section: "Two-factor authentication",
    profile_mfa_totp_card_title: "Authenticator app (TOTP)",
    profile_mfa_status_label: "Status:",
    profile_mfa_status_enabled: "Enabled",
    profile_mfa_status_not_configured: "Not configured",
    profile_mfa_regenerate_codes: "Regenerate recovery codes",
    profile_mfa_disable_confirm: "Disable authenticator-app two-factor authentication?",
    profile_mfa_disable_button: "Disable TOTP",
    profile_mfa_enroll_lede: "When enabled, sign-in will additionally require a 6-digit code from your authenticator app.",
    profile_mfa_enroll_apps_note: "Any standards-compliant TOTP app will work (Aegis / FreeOTP / Google Authenticator / 1Password and others).",
    profile_mfa_enroll_button: "Set up TOTP",
    profile_passkeys_section: "Passkeys",
    profile_passkeys_lede: "Passkeys are hardware-backed credentials stored on your phone, PC, security key, or password manager. They never leave the device. You can register more than one — we recommend at least two as a backup.",
    profile_passkeys_th_name: "Name",
    profile_passkeys_th_registered: "Registered",
    profile_passkeys_th_last_used: "Last used",
    profile_passkeys_last_used_never: "(never used)",
    profile_passkeys_delete_confirm: "Delete this passkey? You will no longer be able to sign in with it.",
    profile_passkeys_delete_button: "Delete",
    profile_passkeys_empty: "No passkeys registered.",
    profile_passkeys_register_section: "Register a new passkey",
    profile_passkeys_nickname_label: "Nickname",
    profile_passkeys_nickname_hint: "e.g. YubiKey 5C / MacBook Touch ID",
    factor_add_password_label: "Current password",
    factor_add_password_hint: "Enter your current password to add your first second factor.",
    factor_add_reauth_failed: "We could not confirm it is you. Check your password and try again.",
    factor_add_reauth_unavailable: "Your password could not be checked with your directory right now. Try again later.",
    profile_passkeys_register_button: "Register passkey",
    profile_lang_section: "Display language",
    profile_lang_lede: "The language sui-id uses for screens after sign-in. \"Browser default\" follows your browser's Accept-Language setting.",
    profile_lang_field_label: "Language",
    profile_mfa_enrolled_flash: "Two-factor authentication is now enabled.",
    profile_recovery_regenerated_flash: "Recovery codes regenerated. Save the new ones — the old ones no longer work.",

    // MFA setup (TOTP enrollment)
    mfa_setup_shell_title: "Set up two-factor authentication",
    mfa_setup_title: "Set up two-factor authentication",
    mfa_setup_lede: "Link an authenticator app to sui-id.",
    mfa_setup_steps_title: "Steps",
    mfa_setup_step1: "Open your authenticator app and scan the QR code below. To type the secret instead, copy it from the field below.",
    mfa_setup_step2: "Enter the 6-digit code shown by the app in the form below to verify the link.",
    mfa_setup_step3: "After confirmation, sui-id will issue 8 single-use recovery codes. Save them somewhere safe.",
    mfa_setup_qr_card_title: "QR code and secret",
    mfa_setup_secret_label: "Secret:",
    mfa_setup_otpauth_summary: "otpauth URI (advanced)",
    mfa_setup_verify_card_title: "Verify",
    mfa_setup_code_label: "Verification code",
    mfa_setup_code_hint: "The 6-digit code shown by your app",
    mfa_setup_confirm_button: "Confirm and enable",

    // Forgot password
    forgot_password_title: "Forgot your password",
    forgot_password_lede: "Enter your registered email address. If an account exists, we'll send you a reset link.",
    forgot_password_email_label: "Email address",
    forgot_password_submit: "Send reset link",
    forgot_password_sent_title: "Request received",
    forgot_password_sent_lede: "If an account exists for the address you provided, we have sent a reset link.",
    forgot_password_sent_lede2: "The link is valid for 30 minutes. If you don't see it, check your spam folder.",
    forgot_password_sent_lede3: "A link is sent only to an address that has been verified on its account page. If yours is not verified, or nothing arrives, ask your administrator for a recovery link.",
    reset_password_title: "Reset your password",
    reset_password_lede: "Enter your new password twice.",
    reset_password_new_label: "New password",
    reset_password_new_hint: |n| format!("At least {n} characters."),
    reset_password_token_label: "Reset code",
    reset_password_token_hint: "Paste the reset code from the email if this field is empty.",
    reset_password_confirm_label: "Confirm again",
    reset_password_submit: "Change password",
    reset_password_invalid_title: "This link is no longer valid",
    reset_password_invalid_lede: "The reset link has expired, has already been used, or is invalid.",
    reset_password_invalid_request_again: "Request a new link",
    reset_done_title: "Your password is set",
    reset_done_lede: "You can now sign in with it. Every other session for this account was signed out.",
    reset_done_lockout_cleared: "Sign-in for this account had been refused after repeated failed attempts. That is cleared.",
    reset_done_lockout_watch: "If you are refused again soon, someone may be trying passwords for your account. Wait a few minutes and try again.",
    reset_done_second_factor_before: "Sign-in that needs a second factor is paused until ",
    reset_done_second_factor_after: ". This reset does not change that.",
    password_mismatch_flash: "The password and the confirmation do not match.",
    reset_password_failed_flash: "Password reset failed. Please try again.",
    password_too_short_flash: |n| format!("The password must be at least {n} characters."),
    password_too_long_flash: |n| format!("The password is too long: at most {n} characters."),
    invalid_email_address_flash: "Enter an address like name@example.com.",
    back_to_login: "Back to log in",

    verify_email_signed_in_title: "Confirm your email address",
    verify_email_signed_in_lede: |address| {
        format!("This confirms that {address} is yours. Password reset links will be sent here.")
    },
    verify_email_code_label: "Verification code",
    verify_email_confirm_button: "Confirm",
    verify_email_signed_out_title: "Sign in to confirm your email address",
    verify_email_signed_out_lede: "Sign in first, then open the link in the email again. It works until it expires.",
    verify_email_signed_out_sign_in_link: "Sign in",
    verify_email_invalid_title: "This link no longer works",
    verify_email_invalid_lede: "This link has expired or was already used. Ask for a new one from your account page.",
    verify_email_wrong_account_title: "Wrong account",
    verify_email_wrong_account_lede: "This link was sent for a different account. Sign out, sign in as the account that asked for it, then open the link again.",
    verify_email_address_changed_title: "Address no longer on this account",
    verify_email_address_changed_lede: "This link was for an address that is no longer on this account. Ask for a new one from your account page.",
    verify_email_success_title: "Email address verified",
    verify_email_success_lede: "Your email address is now verified. Password reset links can be sent here.",
    verify_email_back_to_account: "Back to your account",

    // /me/security/email/change, /confirm-email-change (RFC 101 series 2, R4)
    me_email_change_form_title: "Change your email address",
    me_email_change_form_label: "New email address",
    me_email_change_form_button: "Continue",
    me_email_change_refused_same_address: "That is already your address.",
    me_email_change_refused_too_many: "Too many requests in the last 24 hours. Try again later.",
    me_email_change_refused_smtp_off: "Changing your email needs to send a confirmation mail, which this server is not configured to send. Ask your administrator.",
    me_email_change_refused_smtp_off_admin: "Changing your email needs to send a confirmation mail, which this server is not configured to send. Set up outgoing mail under System \u{2192} Email first.",
    me_email_change_confirm_title: "Confirm this change",
    me_email_change_confirm_lede: |new_address| {
        format!("A confirmation link will be sent to {new_address}.")
    },
    me_email_change_confirm_current_stays: |current| {
        format!(
            "Your current address, {current}, stays in effect until you open that link while \
             signed in. Password reset links go to it until then."
        )
    },
    me_email_change_confirm_no_current: "Nothing changes until you open that link while signed in.",
    me_email_change_confirm_button: "Send confirmation link",
    me_email_change_confirm_cancel: "Cancel",
    me_overview_email_change_button: "Change email",
    me_overview_email_pending_change: |new_address, expires| {
        format!("Change to {new_address} waiting for confirmation, until {expires}")
    },
    me_overview_email_pending_cancel_button: "Cancel",
    confirm_email_change_signed_in_title: "Confirm your new email address",
    confirm_email_change_signed_in_lede: |current, new_address| {
        format!(
            "This changes the email address on your account from {current} to {new_address}. \
             Password reset links will be sent to {new_address}."
        )
    },
    confirm_email_change_no_live_request: "There is no change waiting on this account.",
    confirm_email_change_address_taken_title: "This address can no longer be used",
    confirm_email_change_address_taken_lede: "Ask for a change to a different one from your account page.",
    confirm_email_change_success_title: "Email address changed",
    confirm_email_change_success_lede: |new_address| {
        format!("Your email address is now {new_address}, and it is verified.")
    },

    // Settings hub
    settings_title: "Settings",
    settings_lede: "Review the current effective configuration.",
    settings_tab_basic: "Basic",
    settings_tab_logs: "Logs",
    settings_tab_email: "Email",
    settings_tab_other: "Other",
    settings_basic_section: "Basic",
    settings_basic_oidc_section: "OIDC public endpoints",
    settings_basic_issuer: "Issuer",
    settings_basic_listen_addr: "Listen address",
    settings_basic_cookie_secure: "Cookie Secure flag",
    settings_basic_trusted_proxies: "Trusted proxies",
    settings_basic_trusted_proxies_none: "(none — peer IP is trusted directly)",
    settings_basic_default_lang: "Server default language",
    settings_basic_save: "Save",
    settings_basic_saved: "Server settings updated.",

    // Profile
    profile_title: "Profile",
    profile_username_label: "Username",
    profile_email_label: "Email address",
    profile_display_name_label: "Display name",
    profile_lang_label: "Display language",
    profile_lang_hint: "Choose \"Browser default\" to follow your browser's language setting.",
    profile_lang_browser_default: "Browser default",
    profile_save: "Save",
    profile_saved: "Profile updated.",

    // Password change
    password_change_title: "Change password",
    password_change_lede: "Enter your current password, and the new password twice.",
    password_change_current_label: "Current password",
    password_change_new_label: "New password",
    password_change_new_hint: |n| {
        format!(
            "At least {n} characters. A long random passphrase is safer than a short \
         complicated one."
        )
    },
    password_change_confirm_label: "New password (confirm)",
    password_change_revoke_others_label: "Sign out other browsers / apps after changing the password",
    password_change_revoke_others_hint: "Recommended. Existing sessions and refresh tokens are invalidated; you will need to sign in again with the new password.",
    password_change_submit: "Change password",
    password_change_wrong_current: "Current password is incorrect.",
    password_change_done_flash: "Password changed.",
    password_match_yes: "The passwords match.",
    password_match_not_yet: "The passwords do not match yet.",

    // /me/security
    me_security_title: "Account security",
    me_security_signed_in_as_suffix: " is currently signed in.",
    me_security_admin_link: "Open admin console →",
    me_security_mfa_section: "Two-factor authentication",
    me_security_mfa_status_label: "Status:",
    me_security_mfa_status_enabled: "enabled",
    me_security_mfa_factor_totp: "authenticator app",
    me_security_mfa_factor_passkey_n: "{n} passkey(s)",
    me_security_mfa_disabled_title: "Two-factor authentication is disabled.",
    me_security_mfa_disabled_lede: "This account is currently protected by a password alone. Registering a passkey or an authenticator app is strongly recommended.",
    me_security_mfa_manage: "Manage factors",
    // Self-service MFA tab extensions (RFC 055, 056)
    me_security_mfa_recovery_section_label: "Recovery codes",
    me_security_mfa_recovery_codes_remaining: |n| format!("{n} remaining"),
    me_security_language_saved_banner: "Language preference saved.",
    setup_steps_aria: "Setup steps",
    me_security_tabs_aria: "Security sections",
    me_security_password_change_link: "Change password",
    me_security_sessions_section: "Where you are signed in",
    me_security_sessions_lede: "Each row is one browser session. Pressing Revoke immediately signs that browser out. The row marked \"current session\" is the one you are using now.",
    me_security_sessions_th_started: "Started",
    me_security_sessions_th_expires: "Expires",
    me_security_sessions_th_factors: "Factors",
    me_security_sessions_current_badge: "current session",
    me_security_sessions_revoke: "Revoke",
    me_security_sessions_revoke_confirm: "Sign out this session?",
    me_security_sessions_revoke_all_others: "Sign out all other sessions",
    me_security_sessions_revoke_all_others_confirm: "Sign out all sessions except the current one?",
    me_sessions_revoked_one_notice: "That session was signed out.",
    me_sessions_revoked_others_notice: "Your other sessions were signed out.",
    me_sessions_no_other_sessions_notice: "You had no other sessions to sign out.",
    me_sessions_unknown_notice: "That session was not found. It may already be signed out.",
    me_security_activity_section: "Recent activity",
    me_security_activity_lede: "Authentication and administrative events for your account. If you don't recognise something here, change your password and sign out other sessions immediately.",
    me_security_activity_th_when: "When",
    me_security_activity_th_event: "Event",
    me_security_activity_th_result: "Result",
    me_security_activity_th_note: "Note",

    // Email subjects/bodies
    email_subject_password_reset: "Reset your password — sui-id",
    email_subject_password_changed: "Your password was changed — sui-id",
    email_greeting_suffix: "",
    email_password_reset_intro: "We received a password-reset request for your sui-id account. Use the link below within 30 minutes to set a new password.",
    email_password_reset_link_label: "Reset your password",
    email_password_reset_disregard: "If you didn't request this, you can ignore this email.",
    email_password_reset_token_hint: |page| {
        format!("If the link does not work, open {page} and enter this reset code:")
    },
    email_password_changed_intro: "The password for your sui-id account was changed.",
    email_password_changed_security_warning: "If you didn't do this, please revoke other sessions immediately and contact support.",
    email_password_changed_link_security: "security settings",
    email_subject_verify_email: "Verify your email address — sui-id",
    email_verify_email_intro: |username| {
        format!(
            "This confirms the email address on your sui-id account \"{username}\". The link below \
             works for 24 hours, and takes effect only when you open it while signed in to that \
             account."
        )
    },
    email_verify_email_link_label: "Verify your email address",
    email_verify_email_token_hint: |page| {
        format!("If the link does not work, open {page} and enter this verification code:")
    },
    email_verify_email_disregard: "If you didn't request this, you can ignore this email.",

    // Email change mail (RFC 101 series 2, R4/R5)
    email_change_subject_confirm: "Confirm your new email address — sui-id",
    email_change_confirm_intro: |username| {
        format!(
            "This confirms a new email address for your sui-id account \"{username}\". The link \
             below works for 24 hours, and takes effect only when you open it while signed in to \
             that account."
        )
    },
    email_change_confirm_link_label: "Confirm this email address",
    email_change_in_use_subject: "This address is already in use — sui-id",
    email_change_in_use_body: |username| {
        format!(
            "A change to this address was requested for the sui-id account \"{username}\", but \
             it is already in use by another account. Nothing was changed."
        )
    },
    email_change_notice_subject: "Your email address change — sui-id",
    email_change_notice_requested_body_self: |username| {
        format!(
            "You asked to change the email address on your sui-id account \"{username}\". This \
             address stays in effect until the change is confirmed."
        )
    },
    email_change_notice_requested_body_admin: |username| {
        format!(
            "An administrator asked to change the email address on your sui-id account \
             \"{username}\". This address stays in effect until the change is confirmed."
        )
    },
    email_change_notice_changed_body: |username| {
        format!("The email address on your sui-id account \"{username}\" was changed.")
    },
    email_change_notice_recovery_sentence: "If it was not you: sign in, cancel it from your account page, and change your password. If you cannot sign in, ask an administrator for a recovery link.",

    // Errors
    error_generic_title: "Error",
    error_not_found_title: "Page not found",
    error_not_found_lede: "The page you were looking for doesn't exist or has moved.",
    error_internal: "An unexpected error occurred.",
    error_too_many_requests_label: "Too many requests. Please wait a moment before trying again.",

    // Audit
    audit_title: "Audit log",
    audit_col_when: "When",
    audit_col_actor: "Actor",
    audit_col_action: "Action",
    audit_col_target: "Target",
    audit_col_outcome: "Outcome",
    audit_col_note: "Note",

    // Settings tab (RFC 023: "Other" renamed to "Advanced")

    // Audit event labels (RFC 002 § D)
    audit_event_auth_login_success: "Sign-in",
    audit_event_auth_login_failure: "Sign-in",
    audit_event_auth_lockout: "Sign-in; account now locked",
    audit_event_auth_login_password_ok_mfa_required: "Password accepted; second step asked for",
    audit_event_auth_mfa_success: "Second sign-in step",
    audit_event_auth_mfa_failure: "Second sign-in step",
    audit_event_auth_mfa_lockout: "Second sign-in step; account now locked",
    audit_event_auth_password_changed_self: "Password changed",
    audit_event_auth_password_reset_requested: "Password reset asked for",
    audit_event_auth_password_reset_email_sent: "Sending a password reset email",
    audit_event_auth_password_reset_email_failed: "Sending a password reset email",
    audit_event_auth_password_reset_throttled: "Password reset asked for; too many already",
    audit_event_auth_password_reset_completed: "Password set through a reset or recovery link",
    audit_event_auth_email_verification_requested: "Asking for an email verification link",
    audit_event_auth_email_verification_email_sent: "Sending an email verification link",
    audit_event_auth_email_verification_email_failed: "Sending an email verification link",
    audit_event_auth_email_verified: "Email address verified",
    audit_event_auth_email_change_requested: "Asking to change the email address",
    audit_event_auth_email_change_email_sent: "Sending a message to the new email address",
    audit_event_auth_email_change_email_failed: "Sending a message to the new email address",
    audit_event_auth_email_change_notice_sent: "Sending a notice to the previous email address",
    audit_event_auth_email_change_notice_failed: "Sending a notice to the previous email address",
    audit_event_auth_email_changed: "Email address changed",
    audit_event_auth_email_change_cancelled: "Email address change cancelled",
    audit_event_auth_refresh_rotated: "App stayed signed in",
    audit_event_auth_refresh_theft_detected: "Reuse of an old app sign-in; app signed out",
    audit_event_auth_session_revoked: "Signed out of one session",
    audit_event_auth_sessions_revoked: "Signed out of several sessions",
    audit_event_auth_consent_granted: "App allowed to use the account",
    audit_event_auth_consent_revoked: "App no longer allowed to use the account",
    audit_event_auth_mfa_factor_added: "Second sign-in method added",
    audit_event_auth_mfa_factor_removed: "Second sign-in method removed",
    audit_event_auth_mfa_factor_renamed: "Passkey renamed",
    audit_event_auth_step_up_success: "Confirming it's you",
    audit_event_auth_step_up_failure: "Confirming it's you",
    audit_event_auth_step_up_session_revoked: "Confirming it's you; signed out after too many tries",
    audit_event_auth_step_up_federated_refused: "Confirming it's you through an identity provider",
    audit_event_auth_federation_signin_success: "Sign-in through an identity provider",
    audit_event_auth_federation_provisioned: "First sign-in through an identity provider; account created",
    audit_event_auth_federation_mfa_required: "Identity provider accepted; second step asked for",
    audit_event_auth_federation_mfa_success: "Second sign-in step, after an identity provider",
    audit_event_auth_federation_mfa_rejected: "Second sign-in step, after an identity provider",
    audit_event_auth_federation_mfa_exhausted: "Second sign-in step, after an identity provider; too many tries",
    audit_event_auth_federation_mfa_invalidated: "Second sign-in step, after an identity provider; no longer valid",
    audit_event_auth_federation_signin_denied: "Sign-in through an identity provider",
    audit_event_auth_federation_signin_upstream_failure: "Reaching an identity provider for a sign-in",
    audit_event_auth_federation_takeover_blocked: "Sign-in through an identity provider, with another account's email address",
    audit_event_auth_federation_link_required: "Sign-in through an identity provider, by someone not linked to an account",
    audit_event_auth_smtp_config_changed: "Mail server settings changed",
    audit_event_auth_tokens_ended_at_upgrade: "Older app sign-ins ended by the upgrade",
    audit_event_user_create: "User created",
    audit_event_user_disable: "User disabled",
    audit_event_user_enable: "User enabled",
    audit_event_user_delete: "User deleted",
    audit_event_user_role_change: "User's role changed",
    audit_event_user_display_name_change: "User's display name changed",
    audit_event_user_language_change: "User's language changed",
    audit_event_user_username_change: "Username changed",
    audit_event_user_username_release: "Username made available again",
    audit_event_user_email_change_requested: "Asking to change a user's email address",
    audit_event_user_email_change_cancelled: "User's email address change cancelled",
    audit_event_user_recovery_link_issued: "Recovery link issued",
    audit_event_mfa_admin_reset: "User's second sign-in methods removed",
    audit_event_admin_user_unlock: "Account unlocked",
    audit_event_client_create: "App created",
    audit_event_client_update: "App's name or redirect URIs changed",
    audit_event_client_update_form: "App's scopes, sign-out URIs or consent setting changed",
    audit_event_client_disable: "App disabled",
    audit_event_client_enable: "App enabled",
    audit_event_client_delete: "App deleted",
    audit_event_client_rotate_secret: "App's secret replaced",
    audit_event_client_dev_secret_set: "App's secret set by development mode",
    audit_event_client_app_identity_changed: "App's links changed",
    audit_event_client_scope_list_made_explicit: "App's empty scope list filled in by the upgrade",
    audit_event_client_dynamic_register: "App registered itself",
    audit_event_client_registration_token_created: "App registration token issued",
    audit_event_client_registration_token_revoked: "App registration token revoked",
    audit_event_signing_key_rotate: "New signing key created",
    audit_event_signing_key_delete: "Signing key deleted",
    audit_event_admin_master_key_resealed: "Stored secrets sealed under a new master key",
    audit_event_admin_master_key_rotated: "Master key rotation completed",
    audit_event_admin_master_key_backup_removed: "Old master key's backup removed",
    audit_event_admin_master_key_backup_renewed: "Old master key's backup kept longer",
    audit_event_admin_setup_completed: "First administrator created",
    audit_event_settings_pending_change_created: "Settings change waiting for confirmation",
    audit_event_settings_pending_change_applied: "Settings change confirmed",
    audit_event_settings_pending_change_cancelled: "Settings change cancelled",
    audit_event_settings_pending_change_binding_failed: "Confirming a settings change",
    audit_event_settings_default_language_changed: "Default language changed",
    audit_event_settings_hibp_mode_changed: "Breached-password check changed",
    audit_event_settings_idle_timeout_changed: "Idle sign-out time changed",
    audit_event_settings_max_sessions_changed: "Session limit changed",
    audit_event_settings_metrics_token_rotated: "Metrics token replaced",
    audit_event_settings_password_min_len_changed: "Minimum password length changed",
    audit_event_federation_provider_created: "Federation provider added from the configuration",
    audit_event_federation_provider_policy_updated: "Federation provider's settings replaced from the configuration; provider now off",
    audit_event_federation_provider_removed_from_configuration: "Federation provider turned off; no longer in the configuration",
    audit_event_federation_provider_display_name_changed: "Federation provider's name changed",
    audit_event_federation_provider_enabled: "Federation provider turned on",
    audit_event_federation_provider_disabled: "Federation provider turned off",
    audit_event_federation_provider_deleted: "Federation provider deleted",
    audit_event_federation_link_deleted: "User unlinked from an identity provider",
    audit_event_audit_chain_verification_failed: "Checking the audit log",
    audit_event_oauth2_exchange_code_user_revoked: "App sign-in for a disabled or deleted account",
    audit_event_token_introspect: "App asked whether a token is valid",
    audit_event_token_revoke: "App ended a token",
    audit_event_user_create_warned_hibp: "User created; password found in a breach",
    audit_event_user_reset_password: "Password set by an administrator",
    audit_event_mfa_disable: "Authenticator app removed",
    audit_event_webauthn_credential_delete: "Passkey removed",
    audit_event_setup_create_initial_admin: "First administrator created",
    audit_event_federation_provider_allowed_origins_changed: "Federation provider's allowed addresses changed",
    audit_event_auth_sessions_bulk_revoke_self: "Signed out of all other sessions",
    audit_event_settings_first_run_opened: "First-run settings opened",

    // Help, layer 2: on request (RFC 149 §3 / Q3 §1)
    help_learn_more: "Learn more",
    help_about_rotation: "About rotation",
    help_rotation_body: |minutes| {
        format!(
            "Rotating creates a new key, published in JWKS right away but not signed with for {minutes} minutes, so relying parties have time to fetch it first. The key it replaces keeps signing until then, and stays in JWKS afterward so tokens it already signed still verify. Delete a retired key only once every token it signed has expired — the longer of the access-token and ID-token lifetimes, set under [tokens] in the configuration — or those tokens fail at every application."
        )
    },
    help_about_session_limits: "About session limits",
    help_session_limits_body: "The idle timeout ends a session after it sits unused for this long; 0 disables it. The concurrent-session cap evicts the oldest session, first, once a person holds more sessions than this; 0 disables the cap.",
    help_about_lockout: "About lockout",
    help_lockout_body: "Failed sign-in attempts lock an account for a progressively longer time, capped at this value, so repeated failures never lock someone out forever. An administrator can clear a lockout immediately with \"sui-id admin user unlock\".",
    help_about_min_length: "About the minimum length",
    help_min_length_body: "Every new password — set at account creation, a reset, or a self-service change — must be at least this many characters. It can be raised up to 128 and never set below 12; in dev mode it is always 8, regardless of this setting.",
    help_about_two_step: "About two-factor authentication",
    help_two_step_body: "Two-factor authentication (an authenticator app, or a passkey) is turned on per account from that person's own account page, not here as a server-wide switch. Recovery codes, issued at enrollment, let someone sign in if they lose their second factor.",
    help_about_smtp_tls: "About SMTP and TLS",
    help_smtp_tls_body: "STARTTLS (587) starts in plain text and upgrades to TLS; implicit TLS (465) is encrypted from the first byte. sui-id sends two kinds of email from this address: a password-reset link, and a notice when a password has been changed.",
    help_about_requires_review: "About \"Requires review\"",
    help_requires_review_body: "A provider needs review whenever it has not been enabled through a passed check: when it is first added, after its trust policy changes, and after it is disabled. Check and enable runs every check, and enables the provider only if all of them pass. Check only runs the same checks and changes nothing.",
    help_about_chain_check: "About the chain check",
    help_chain_check_body: "Each row's hash covers its own content and the previous row's hash, so the rows form a chain. This check recomputes the links of the most recent rows and reports the first that does not match, which reveals a row changed or removed outside sui-id. It is not proof against someone who can write to the database: they could recompute every link after the row they changed.",
    help_about_storage_paths: "About the storage paths",
    help_storage_paths_body: "The database holds every account and setting, and the master key decrypts the secrets in it: from SUI_ID_MASTER_KEY when that is set, otherwise from the key file shown here. Back up with sui-id backup create, which takes a consistent copy while the server runs and includes the key file, so add --encrypt before the backup leaves this host. A copy of the database file without its key loses every secret in it.",
    help_about_redirect_uri: "About redirect URIs",
    help_redirect_uri_body: "After sign-in, sui-id sends the user back only to an address listed here. It must match exactly — except a public app's own loopback address, where the port may differ. Add one for each place your app receives the sign-in, for example the live site and a test site.",
    help_about_additional_scopes: "About additional scopes",
    help_additional_scopes_body: "Only for scopes your own API checks — sui-id does not act on them itself, beyond including them in the access token your app receives.",

    // Admin: Dashboard (RFC 029)
    dashboard_title: "Dashboard",
    dashboard_lede: "System overview and recent activity.",
    dashboard_stat_users: "Users",
    dashboard_stat_clients: "Apps",
    dashboard_stat_sessions: "Active sessions",
    dashboard_stat_service_status: "Service status",
    dashboard_stat_service_ok: "Running",
    dashboard_activity_title: "Sign-in activity",
    dashboard_activity_period: "Period",
    // Dashboard extensions (RFC 051)
    dashboard_greeting: |u| format!("Hello, {u}."),
    dashboard_aria_stats: "Statistics",
    dashboard_aria_action_required: "Operator action required",
    dashboard_action_required_title: "Action required",
    dashboard_activity_success: "Success",
    dashboard_activity_failure: "Failure",
    dashboard_activity_hover_hint: "Hover a bucket to see its details.",
    dashboard_oidc_endpoint_discovery: "Discovery",
    dashboard_oidc_endpoint_jwks: "JWKS",
    dashboard_sparkline_aria: "Sign-in activity sparkline",
    dashboard_sparkline_tooltip: |label, success, failure| {
        format!("{label} : success {success} / failure {failure}")
    },

    // Dashboard operator prompts (RFC 031)
    dashboard_warn_smtp: "Forgot-password email is disabled. Configure SMTP in System → Email to enable it.",
    dashboard_warn_hibp: "Password breach checking is off. Turn it on from",
    dashboard_warn_cookie_insecure: "Cookie Secure flag is off. In production, set cookie_secure = true under [server] in the configuration file.",
    dashboard_warn_console_no_factor: |n| {
        format!(
            "{n} administrator or auditor account(s) without two-factor authentication. \
             They can sign in, but cannot use the admin console until they set it up."
        )
    },
    dashboard_warn_old_signing_key: |age| {
        format!("Oldest signing key is {age} days old — rotation recommended.")
    },
    dashboard_warn_outbox_stuck: |n| format!("{n} email(s) have been queued for over an hour."),
    dashboard_range_24h: "Last 24 hours",
    dashboard_range_7d: "Last 7 days",
    dashboard_range_30d: "Last 30 days",
    settings_email_test_passed: "The SMTP connection test passed.",
    settings_email_test_failed: |e| format!("The SMTP connection test failed: {e}"),
    settings_email_saved: "Email settings saved.",
    dashboard_warn_pending_resets: |n| format!("{n} password-reset link(s) outstanding."),
    dashboard_gs_title: "Getting started",
    dashboard_gs_done: "Getting started: done",
    dashboard_gs_step1: "Protect your administrator account",
    dashboard_gs_step2: "Set up email (password reset and recovery need it)",
    dashboard_gs_step3: "Add your first app",
    dashboard_gs_step4: "Review sign-in and session settings",
    dashboard_gs_step5: "Add a federation provider",
    dashboard_gs_status_done: "Done",
    dashboard_gs_status_recommended: "Recommended",
    dashboard_gs_status_optional: "Optional",
    dashboard_warn_backup_overdue: |review_at, custody_reference| {
        format!(
            "A kept pre-rotation master-key backup is past its review date ({review_at}), under custody reference {custody_reference:?}. Settle it with `sui-id admin master-key backup remove` (once retired or re-encrypted) or `sui-id admin master-key backup renew`."
        )
    },
    dashboard_warn_federation_requires_review: |n| {
        format!("{n} federation provider(s) require review before they can be enabled.")
    },

    // Admin: Users (RFC 029)
    users_title: "Users",
    users_lede: "Create and manage user accounts.",
    users_create_section: "Add a new user",
    users_create_button: "Create user",
    users_table_section: "User list",
    users_table_th_status: "Status",
    users_table_th_mfa: "Two-factor",
    users_is_admin_label: "Grant admin privileges",
    // Users extensions (RFC 051)
    users_count_caption: |from, to, total| format!("Showing {from}\u{2013}{to} of {total}."),
    users_label_username: "Username",
    users_label_display_name: "Display name (optional)",
    users_label_email: "Email address (optional)",
    users_create_password_note: "No password is set here. After you create the account you will issue a recovery link, and the user chooses their own password when they open it.",

    // Admin: Clients (RFC 029)
    // Admin: Client edit (RFC 051)
    client_edit_title: "Edit app",
    client_edit_basic_section: "Basic information",
    client_edit_basic_note: "Client ID, kind (confidential/public) and client secret are fixed at creation. To change these, delete the app and register a new one.",
    client_edit_lapsed_notice: "Your confirmation expired before saving.",
    client_create_lapsed_notice: "Your confirmation expired before creating this app.",
    step_up_confirm_link_label: "Confirm it's you",
    step_up_confirm_link_suffix: |button| {
        format!(" in the new tab, then come back here and press {button}.")
    },
    client_edit_new_secret_label: "New client secret (shown once):",
    client_rotate_secret_button: "Rotate secret",
    client_edit_label_client_id: "Client ID",
    client_edit_label_kind: "Kind",
    client_edit_label_status: "Status",
    client_edit_label_created_at: "Created",
    client_edit_label_updated_at: "Last changed",

    // Admin: Clients (RFC 029)
    clients_title: "Apps",
    clients_lede: "Register and manage OIDC apps.",
    clients_create_section: "Add an app",
    clients_table_section: "Registered apps",
    clients_secret_once_banner: "The client secret is shown only once. Save it somewhere safe.",
    clients_table_th_name: "Name",
    clients_table_th_kind: "Type",
    clients_table_th_status: "Status",
    clients_single_realm_note: "sui-id is a single-realm IdP. All users can access all apps. Scopes restrict what information an app can request, not which users can log in.",
    clients_disable_button: "Disable",
    clients_enable_button: "Enable",
    // Clients page extensions (RFC 051)
    clients_table_th_client_id: "Client ID",
    clients_count_caption: |from, to, total| format!("Showing {from}\u{2013}{to} of {total}."),
    clients_label_app_name: "Application name",
    clients_label_confidential_checkbox: "Confidential client (issues a client secret)",
    clients_button_register: "Register",

    // Clients page: application-identity links (RFC 140 stage 1)
    clients_label_homepage_uri: "Homepage URL (optional)",
    clients_label_privacy_policy_uri: "Privacy policy URL (optional)",
    clients_label_tos_uri: "Terms of service URL (optional)",

    // The app form (RFC 149 Q4)
    clients_section_about: "About the app",
    clients_section_redirect_uris: "Where users return after signing in",
    clients_label_post_logout_uris: "Post-logout redirect URIs (optional)",
    clients_section_scopes: "What the app may ask for",
    clients_uri_redirect_label: |n| format!("Redirect URI {n}"),
    clients_uri_post_logout_label: |n| format!("Post-logout URI {n}"),
    clients_uri_redirect_label_template: "Redirect URI {n}",
    clients_uri_post_logout_label_template: "Post-logout URI {n}",
    clients_uri_empty_suffix: ", empty",
    clients_button_add_another: "Add another",
    clients_button_remove: "Remove",
    clients_scope_openid_desc: "Required: identifies the user to the app.",
    clients_scope_profile_desc: "The user's name and display name.",
    clients_scope_email_desc: "The user's email address, and whether it is verified.",
    clients_scope_offline_access_desc: "Lets the app stay signed in without asking again (a refresh token).",
    clients_label_additional_scopes: "Additional scopes",
    clients_hint_additional_scopes: "Only for scopes your own API checks. Separate them with spaces.",
    clients_error_additional_scope_syntax: |tok| format!("\"{tok}\" is not a valid scope token."),
    clients_error_additional_scope_is_standard: |standard| {
        format!("\"{standard}\" has its own checkbox above. Tick it instead.")
    },
    clients_error_additional_scope_near_miss: |typed, standard| {
        format!(
            "\"{typed}\" looks like the standard scope \"{standard}\". Tick {standard} above instead, or check the spelling."
        )
    },
    clients_error_name_required: "Name must not be empty.",
    clients_error_redirect_uri_not_url: "Not a valid URL.",
    clients_error_redirect_uri_scheme: "Must start with https:// (http:// is allowed only for localhost, 127.0.0.1 or ::1, while testing).",
    clients_error_redirect_uri_fragment: "Must not contain a # fragment.",

    // Admin: Audit log (RFC 029)
    audit_lede: "Administrative operation history (newest first).",

    // Audit log enhancements (RFC 033)
    audit_chain_ok: "Audit chain verified.",
    audit_chain_broken: "Audit chain integrity check failed — investigate immediately.",
    audit_filter_label: "Filter by event",
    audit_filter_hint: "e.g. auth.login",
    audit_export_csv: "Export CSV",
    // Audit log extensions (RFC 051)
    audit_entry_count_caption: |total, per_page| {
        format!("{total} matching entries, up to {per_page} shown per page.")
    },
    pager_previous: "\u{2190} Previous",
    pager_next: "Next \u{2192}",
    audit_filter_button: "Filter",
    audit_chain_broken_note: |seq| {
        format!("Mismatch detected at seq={seq}. Investigate immediately.")
    },
    audit_chain_ok_note: |checked, legacy| {
        format!("Last {checked} rows inspected. Legacy unhashed rows (pre-v0.17): {legacy}")
    },
    // Audit chain: could-not-verify outcome (RFC 121)
    audit_chain_could_not_verify: "Audit chain could not be verified.",
    audit_chain_could_not_verify_note: |detail| {
        format!(
            "The check itself did not complete ({detail}). This is not the same as no problem \
             found — investigate the cause before trusting either answer."
        )
    },

    // Admin: Signing keys (RFC 029)
    signing_keys_title: "Signing keys",
    signing_keys_lede: "Ed25519 signing keys for JWT issuance.",
    signing_keys_rotate_section: "Key rotation",
    signing_keys_rotate_button: "Rotate signing key",
    signing_keys_table_section: "All keys",
    signing_keys_th_algorithm: "Algorithm",
    signing_keys_th_status: "Status",
    signing_keys_th_created: "Created",
    signing_keys_th_moment: "Since",
    signing_keys_in_use_badge: "(active)",
    signing_keys_publishing_badge: "Publishing",
    // Signing keys extensions (RFC 051)
    signing_keys_count_caption: |n| format!("{n} registered."),
    signing_keys_th_key_id: "Key ID",

    // Dangerous operation confirmation screens (RFC 030)
    confirm_cancel: "Cancel",
    badge_recoverable: "Recoverable",
    badge_not_recoverable: "Not recoverable",
    confirm_disable_title: "Disable user?",
    confirm_disable_impact: "This user will be unable to sign in until re-enabled.",
    confirm_disable_reversibility: "This can be undone from the user list.",
    confirm_disable_button: "Disable user",
    confirm_enable_title: "Re-enable user?",
    confirm_enable_button: "Enable user",
    confirm_delete_user_title: "Delete user?",
    confirm_delete_user_impact: "This user will be permanently removed from the user list. Their audit history is preserved.",
    confirm_delete_user_reversibility: "This cannot be undone from the admin console.",
    confirm_delete_user_button: "Delete user",
    confirm_role_change_title: "Change this user's role?",
    confirm_role_change_impact_to_admin: "Full administrative capability: can read and change every admin surface, including other accounts' roles.",
    confirm_role_change_impact_to_auditor: "Read-only access to every admin surface, including the audit log. Cannot change anything.",
    confirm_role_change_impact_to_user: "Self-service access only. Loses every admin surface, including the audit log.",
    confirm_role_change_button: "Change role",
    confirm_role_change_target_no_factor: |username| {
        format!(
            "{username} has no two-factor authentication yet. They can use the admin console once they set it up."
        )
    },
    confirm_reset_mfa_title: "Reset two-factor authentication?",
    confirm_reset_mfa_impact: "The user's TOTP authenticator and all passkeys will be removed. They will need to re-enrol at next sign-in.",
    confirm_reset_mfa_reversibility: "The user can re-enrol after this action.",
    confirm_reset_mfa_button: "Reset two-factor",
    confirm_delete_client_title: "Delete app?",
    confirm_delete_client_impact: "This app will be permanently removed. All active sessions and refresh tokens issued to it will be revoked.",
    confirm_delete_client_reversibility: "This cannot be undone.",
    confirm_delete_client_button: "Delete app",
    confirm_disable_client_title: "Disable this app?",
    confirm_disable_client_impact: "Disabling revokes this app's refresh tokens; nobody can sign in through it until it is enabled again. An access token already issued still works until it expires.",
    confirm_disable_client_reversibility: "The app can be enabled again, but its revoked refresh tokens do not come back.",
    confirm_disable_client_button: "Disable app",
    confirm_enable_client_title: "Enable this app?",
    confirm_enable_client_impact: "People can sign in through this app. If it had any refresh tokens revoked while disabled, enabling does not restore them.",
    confirm_enable_client_button: "Enable app",
    confirm_enable_client_redirects: |uris| format!("This app sends people to: {uris}"),
    confirm_rotate_client_secret_title: "Rotate this app's secret?",
    confirm_rotate_client_secret_impact: "A new secret will be issued. The current secret stops working immediately — update it wherever the app is configured.",
    confirm_rotate_client_secret_reversibility: "This cannot be undone. The previous secret will no longer work.",
    confirm_rotate_client_secret_button: "Rotate secret",
    confirm_delete_signing_key_title: "Delete signing key?",
    confirm_delete_signing_key_impact: "Tokens signed by this key that have not yet expired will fail verification immediately.",
    confirm_delete_signing_key_valid_until: |at| {
        format!("A token it signed may still be valid until {at}.")
    },
    confirm_delete_signing_key_reversibility: "This cannot be undone. Only delete keys whose tokens have all expired.",
    confirm_delete_signing_key_button: "Delete signing key",
    error_403_auditor_title: "Read-only access",
    error_403_auditor_body: "Your account has read-only (auditor) access. This action requires administrator privileges.",
    error_403_title: "Access denied",
    error_403_body: "You do not have permission to view this page.",
    error_403_cross_site_body: "This form was sent from another website, so sui-id did nothing with it. If you meant to do this, open sui-id and do it there.",
    client_detail_readonly_title: "App details",
    confirm_rotate_signing_key_title: "Rotate signing key",
    confirm_rotate_signing_key_impact: "A new signing key will be issued. Existing tokens signed with the previous key remain valid until they expire.",
    confirm_rotate_signing_key_count_suffix: |n| {
        if n == 1 {
            "active key will become retired.".to_owned()
        } else {
            "active keys will become retired.".to_owned()
        }
    },
    confirm_rotate_signing_key_count_zero: "No active keys will become retired.",
    confirm_rotate_signing_key_reversibility: "This cannot be undone. The previous key will be retired.",
    confirm_rotate_signing_key_button: "Rotate key",
    confirm_email_settings_title: "Confirm email settings",
    confirm_email_settings_impact: "These settings will be saved:",
    confirm_email_settings_button: "Save settings",
    confirm_email_settings_server_label: "Server",
    confirm_email_settings_encryption_label: "Encryption",
    confirm_email_settings_username_label: "User name",
    confirm_email_settings_sender_label: "Sender",
    confirm_email_settings_mail_label: "Mail",
    confirm_email_settings_tls_implicit: "Implicit TLS",
    confirm_email_settings_tls_starttls: "STARTTLS",
    confirm_email_settings_no_username: "none",
    confirm_email_settings_enabled: "enabled",
    confirm_email_settings_disabled: "disabled",
    confirm_email_settings_new_password: "The new password will be stored.",
    confirm_email_settings_keeps_password: "The stored password stays, and sui-id will send it to this server.",
    confirm_email_settings_keeps_password_no_send: "The stored password stays.",
    confirm_email_settings_no_password: "No password is stored.",
    confirm_email_settings_unusable_notice: "This confirmation has expired or was already used. The form below shows the settings now in effect. If your change is not there, enter it again.",
    login_title_admin: "Sign in to manage sui-id",
    login_body_admin: "Use an administrator or auditor account.",
    login_title_self_service: "Sign in to manage your security",
    login_body_self_service: "Manage two-factor authentication, passkeys, sessions, and password.",
    login_body_oidc: "sui-id will verify your identity for this application.",
    theme_noscript_note: "The theme follows your device's setting.",
    empty_users: "No users yet.",
    empty_users_cta: "Create first user",
    empty_clients: "No applications registered yet.",
    empty_clients_cta: "Register first application",
    empty_signing_keys: "No signing keys found. This should not happen -- one is created \
        automatically when setup completes.",
    empty_signing_keys_cta: "Signing key rotation",
    empty_audit: "No audit events yet.",
    empty_audit_no_match: "No audit events match.",
    error_summary_heading: "Please fix the following:",
    dynamic_reg_token_issued_flash: "Registration token issued.",
    dynamic_reg_token_revoked_flash: "Registration token revoked.",
    dynamic_reg_registered_flash: "App registered successfully.",
    dynamic_reg_token_invalid: "Registration token is invalid, exhausted, or expired.",
    dynamic_reg_token_expired: "Registration token has expired.",
    scope_catalog_created_flash: "Scope created.",
    scope_catalog_deleted_flash: "Scope deleted.",
    button_edit: "Edit",
    button_view_detail: "View details",

    // Admin: User detail (RFC 035)
    user_detail_back: "← Back to users",
    user_detail_auth_section: "Authentication",
    user_detail_totp_label: "Authenticator app (TOTP):",
    user_detail_passkeys_label: "Passkeys:",
    user_detail_sessions_section: "Active sessions",
    user_detail_sessions_th_started: "Started",
    user_detail_sessions_th_expires: "Expires",
    user_detail_sessions_th_factors: "Factors",
    user_detail_activity_section: "Recent activity",
    user_detail_activity_caption: |n| format!("Showing the newest {n}."),
    user_detail_danger_zone_body: "These actions affect this user's access and may be permanent. Each leads to a confirmation step.",
    role_admin: "Admin",
    role_auditor: "Auditor",
    role_user: "User",
    user_detail_role_section: "Access role",
    user_detail_role_change: "Change role",
    user_detail_role_saved: "Role updated.",
    user_detail_role_last_admin: "This is the only administrator who can sign in, so the role cannot be changed. Make somebody else an administrator first, or enable one who is disabled.",
    user_detail_identity_section: "Identity",
    user_detail_display_name_label: "Display name",
    user_detail_language_label: "Language",
    user_detail_display_name_ldap_note: "This person's name and email come from your directory, and are updated each time they sign in. Change them there.",
    user_detail_language_no_preference: "No preference set",
    user_detail_identity_partial_failure: "The display name was saved, but the language change failed. Check this page's current values and try again.",
    user_detail_rename_link: "Rename…",
    rename_page_title: "Rename this person's sign-in name",
    rename_new_username_label: "New username",
    rename_note_old_name_stops: "The old name stops working now. Tell this person their new sign-in name.",
    rename_note_apps_receive_new_name: "Applications given the profile scope will receive the new name.",
    help_about_rename_methods: "About authenticator apps and passkeys",
    help_rename_methods_body: "Authenticator apps and passkeys go on showing the old name, and still work.",
    rename_submit_button: "Rename",
    rename_reserved_error: "This name was used before and is reserved. An administrator can release it from People → Retired names.",
    username_in_use_error: "This name is already in use.",
    rename_empty_error: "Enter a name.",

    // Admin email change (RFC 101 series 2, R5; RFC 150 §3)
    user_detail_email_change_link: "Change email",
    user_detail_email_change_unavailable_smtp_off: "Set up outgoing mail under System \u{2192} Email before changing this address.",
    user_detail_email_pending_change: |new_address, expires| {
        format!("Change to {new_address} waiting for confirmation, until {expires}")
    },
    user_detail_email_pending_cancel_button: "Cancel",
    admin_email_change_form_title: "Change this user's email address",
    admin_email_change_form_label: "New email address",
    admin_email_change_form_button: "Continue",
    admin_email_change_confirm_title: "Confirm this change",
    admin_email_change_confirm_lede: |new_address, username, current| {
        format!(
            "A confirmation link will be sent to {new_address}. The address changes only when \
             {username} opens it while signed in. Until then, {current} stays in effect."
        )
    },
    admin_email_change_confirm_no_current: |new_address, username| {
        format!(
            "A confirmation link will be sent to {new_address}. The address changes only when \
             {username} opens it while signed in."
        )
    },
    admin_email_change_confirm_button: "Send confirmation link",
    admin_email_change_confirm_cancel: "Cancel",
    admin_email_change_cannot_sign_in_notice: |username| {
        format!("If {username} cannot sign in, issue a recovery link first.")
    },
    admin_email_change_refused_directory: |username| {
        format!("{username}'s address is managed by the directory, and is not verified here.")
    },
    admin_email_change_refused_same_address: |username| {
        format!("That is already {username}'s address.")
    },
    admin_email_change_refused_smtp_off: |username| {
        format!(
            "Changing {username}'s email needs to send a confirmation mail, which this server \
             is not configured to send. Set up outgoing mail under System \u{2192} Email first."
        )
    },
    user_detail_email_change_recovery_link: "Issue recovery link",
    user_detail_email_change_sent_flash: "A confirmation link was sent. The change waits for the person to confirm it.",
    user_detail_email_change_cancelled_flash: "The pending email change was cancelled.",
    user_detail_email_change_mail_failed_flash: "The confirmation link could not be sent, so nothing is pending. Check the mail settings, then try again.",

    nav_retired_names_link: "Retired names",
    retired_names_page_title: "Retired names",
    retired_names_empty: "No names are currently retired.",
    retired_names_th_username: "Username",
    retired_names_th_last_holder: "Last held by",
    retired_names_th_retired_at: "Retired at",
    retired_names_release_link: "Release…",
    release_confirm_title: "Release this username",
    release_confirm_last_holder_label: "Last held by",
    release_confirm_retired_at_label: "Retired at",
    release_confirm_warning_external: "Anything outside sui-id that still refers to this name will then refer to the next person given it.",
    release_confirm_warning_app_keys: "An app that keys accounts on the username would treat the next holder as the old one.",
    release_confirm_button: "Release",

    // Settings section keys
    settings_page_title_template: "Settings",
    settings_setup_moved_notice: "Setup is complete. This setting is changed here.",
    settings_basic_description: "Review the current effective configuration. To change values, edit sui-id.toml and restart.",
    // Settings: Basic extensions (RFC 051)
    settings_basic_default_lang_hint: "Used as a fallback when no per-user preference is set, no language cookie is set, and the browser's Accept-Language matches no supported language. Applies to every page, including this console.",
    settings_basic_kv_issuer: "Issuer",
    settings_basic_kv_listen: "Listen address",
    settings_basic_kv_cookie_secure: "Cookie Secure flag",
    settings_basic_kv_trusted_proxies: "Trusted proxies",
    settings_security_lede: "Session limits, security headers, and CORS.",
    settings_security_session_section: "Session limits",
    settings_security_session_lede: "Idle timeout and concurrent session cap. Both default to 0 (disabled); opt in per your policy.",
    settings_security_idle_timeout_label: "Idle timeout (seconds)",
    settings_security_max_sessions_label: "Max concurrent sessions per user",
    settings_security_lockout_section: "Account lockout",
    settings_security_headers_section: "Security headers",
    // Settings: Security extensions (RFC 051)
    settings_security_idle_timeout_hint: "0 disables. 0 < N ≤ 2,592,000 (= 30 days).",
    settings_security_max_sessions_hint: "0 disables. 1 ≤ N ≤ 1000. When exceeded, the oldest session is auto-revoked (FIFO).",
    settings_security_idle_timeout_confirm_title: "Weaken the idle session timeout?",
    settings_security_idle_timeout_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_idle_timeout_confirm_impact_to_off: |hours| {
        format!(
            "Idle sessions are no longer signed out; a session then ends {hours} hours after the sign-in."
        )
    },
    settings_security_idle_timeout_confirm_impact_longer: "An unattended session stays usable for longer.",
    settings_security_idle_timeout_confirm_scope_note: "This applies to every session from now on, including ones already open.",
    settings_security_idle_timeout_confirm_button: "Weaken it",
    settings_security_max_sessions_confirm_title: "Weaken the concurrent session cap?",
    settings_security_max_sessions_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_max_sessions_confirm_impact_to_off: "There is no longer a limit: one account may keep any number of sessions open at once.",
    settings_security_max_sessions_confirm_impact_higher: "One account may keep more sessions open at once.",
    settings_security_max_sessions_confirm_scope_note: "This applies to every account from now on.",
    settings_security_max_sessions_confirm_button: "Weaken it",
    settings_security_lockout_hint_1: "Cap on progressive backoff. Failed-attempt lockout time will never exceed this value.",
    settings_security_lockout_hint_2_pre: "Administrators can clear a lockout at any time via the ",
    settings_security_lockout_hint_2_post: " command.",
    settings_security_headers_perm_policy_label: "Permissions-Policy (minimal)",
    settings_security_headers_hint: "All admin pages return the headers above. /oauth2/* public endpoints omit some headers where the protocol requires it.",
    settings_security_cors_token_label: "Token endpoint dynamic allow-list (origins of registered redirect_uris)",
    settings_security_cors_public_label: "Discovery / JWKS / userinfo open to all origins (*)",
    settings_authentication_lede: "Password policy, multi-factor authentication, and OAuth 2.1 / OIDC tokens.",
    settings_auth_password_section: "Password",
    settings_auth_hibp_section: "Password breach check",
    settings_auth_hibp_off_label: "Off",
    settings_auth_hibp_off_desc: "No check; no request leaves this server.",
    settings_auth_hibp_warn_label: "Warn (recommended)",
    settings_auth_hibp_warn_desc: "Checks, records a match in the audit log, and accepts the password.",
    settings_auth_hibp_block_label: "Block",
    settings_auth_hibp_block_desc: "Refuses a password found in a breach.",
    settings_auth_hibp_dev_note: "Dev mode starts this at Off, so a local trial makes no outside request. You can still change it until the server restarts.",
    settings_auth_hibp_invalid: "Not a recognised breach-check mode.",
    settings_auth_hibp_confirm_title: "Lower the password breach check?",
    settings_auth_hibp_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_auth_hibp_confirm_impact_to_warn: "Passwords found in a breach will be accepted — still recorded in the audit log, but no longer refused.",
    settings_auth_hibp_confirm_impact_to_off: "Passwords will no longer be checked against known breaches at all.",
    settings_auth_hibp_confirm_scope_note: "This applies to every password set from now on. It does not re-check passwords already in use.",
    settings_auth_hibp_confirm_button: "Lower it",
    settings_auth_password_min_len_confirm_title: "Lower the minimum password length?",
    settings_auth_password_min_len_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_auth_password_min_len_confirm_impact: |len| {
        format!(
            "New passwords may be shorter, down to {len} characters. Existing passwords are not affected."
        )
    },
    settings_auth_password_min_len_confirm_scope_note: "This applies to every password set from now on. It does not shorten or re-check passwords already in use.",
    settings_auth_password_min_len_confirm_button: "Lower it",
    settings_auth_mfa_section: "Two-factor authentication",
    settings_auth_oidc_section: "OIDC / token settings",
    settings_logs_output_section: "Log output",
    settings_logs_audit_section: "Audit log hash-chain",
    settings_advanced_build_section: "Build info",
    settings_advanced_storage_section: "Storage",
    settings_advanced_record_counts: "Record counts",

    // OIDC consent screen (RFC 038)
    consent_title: "Authorize access",
    consent_app_wants_access: "wants access to:",
    consent_scope_openid: "Verify your identity",
    consent_scope_profile: "Your profile (name, language)",
    consent_scope_email: "Your email address",
    consent_scope_offline_access: "Stay signed in (refresh tokens)",
    consent_scope_openid_desc: "Confirms your sign-in and provides a unique identifier.",
    consent_scope_profile_desc: "Name, preferred language, and timezone.",
    consent_scope_email_desc: "Email address and whether it has been verified.",
    consent_scope_offline_access_desc: "Keeps the app signed in on your behalf when you are not present.",
    consent_approve: "Allow",
    consent_deny: "Deny",
    consent_legal_links_intro: "Before continuing, review:",
    consent_privacy_policy_link: "Privacy Policy",
    consent_tos_link: "Terms of Service",
    consent_policy_label: "Consent policy",
    consent_policy_none: "None (skip consent screen)",
    consent_policy_first_time: "First time only",
    consent_policy_always: "Always prompt",

    // RP-initiated logout confirmation (RFC 097 stage 4 §2)
    logout_confirm_title: "Sign out of sui-id?",
    logout_confirm_app_asked: "{app} asked sui-id to sign you out.",
    logout_confirm_signed_in_as: "You are signed in as {name}.",
    logout_confirm_everywhere: "This signs you out on all your devices.",
    logout_confirm_submit: "Sign out",
    logout_confirm_stay_signed_in: "Stay signed in",

    // Settings: page titles (RFC 039)
    settings_title_email: "Settings — Email",
    // Settings: auth tab body (RFC 039)
    settings_auth_min_length_label: "Minimum length",
    settings_auth_hash_algorithm_label: "Hash algorithm",
    settings_auth_mfa_totp: "TOTP (authenticator app)",
    settings_auth_mfa_passkey: "WebAuthn (passkey)",
    settings_auth_mfa_recovery_label: "Recovery codes per enrollment",
    settings_auth_access_token_ttl: "Access token lifetime",
    settings_auth_id_token_ttl: "ID token lifetime",
    settings_auth_refresh_token_ttl: "Refresh token lifetime",
    settings_auth_refresh_rotate: "Refresh token rotation",
    settings_auth_refresh_theft: "Refresh theft detection (family revoke)",
    settings_auth_pkce_required: "PKCE required (all clients, all flows)",
    // Settings: logs tab body (RFC 039)
    settings_logs_recent_24h: "Events in the last 24 hours",
    settings_logs_chain_broken_note: "Hash-chain mismatch detected. Investigate immediately.",
    settings_logs_chain_ok_note: "Hash-chain integrity OK.",
    // Settings: advanced tab body (RFC 039)
    settings_advanced_version_label: "sui-id version",
    settings_advanced_schema_label: "Schema version",
    settings_advanced_server_time_label: "Server time",
    settings_advanced_db_file_label: "Database file",
    settings_advanced_key_file_label: "Master key file",
    settings_advanced_manage_link: "Manage →",
    // Settings: email tab body (RFC 039)
    settings_email_lede: "SMTP settings for password-reset and change notification emails.",
    settings_email_smtp_section: "SMTP connection",
    settings_email_enable_label: "Enable email delivery",
    settings_email_host_label: "SMTP host",
    settings_email_port_label: "Port",
    settings_email_port_hint: "587 (STARTTLS) or 465 (implicit TLS) are common.",
    settings_email_tls_label: "TLS mode",
    settings_email_tls_implicit: "Implicit TLS (465)",
    settings_email_username_label: "Username (optional)",
    settings_email_from_addr_label: "From address",
    settings_email_from_name_label: "From display name (optional)",
    settings_email_base_url_label: "Public base URL",
    settings_email_test_button: "Test connection",
    settings_email_test_hint: "Attempts SMTP connection with current settings. No mail is sent.",

    // Error pages (RFC 042)
    error_generic_lede: "We could not process the request.",
    error_request_id_label: "Request ID",
    error_back_home: "Back to home",

    // RFC 042
    error_internal_lede: "Something went wrong. Please contact the server administrator.",

    // RFC 042
    error_too_many_requests_lede: "Please wait a moment and try again.",

    dashboard_recent_events_title: "Recent important events",

    dashboard_recent_events_empty: "No important events.",

    dashboard_recent_events_view_all: "View all →",
    dashboard_recent_events_caption: |n| format!("Showing the newest {n}."),

    // /me/security tabs (RFC 040)
    me_tab_overview: "Overview",
    me_tab_password: "Password",
    me_tab_apps: "Apps",
    me_apps_title: "Authorized applications",
    me_apps_intro: "Apps that can sign in as you. Revoke access at any time.",
    me_apps_granted_on: "Granted",
    me_apps_last_used: "Last used",
    me_apps_never_used: "Never used",
    me_apps_revoke_button: "Revoke access",
    me_apps_revoked: "Access revoked. The app will need to ask for permission again.",
    me_apps_empty: "You have not authorized any applications.",
    me_tab_mfa: "Two-factor",
    me_tab_passkey: "Passkeys",
    me_tab_sessions: "Sessions",
    me_tab_language: "Language",
    me_overview_lede: "Your account, at a glance: two-factor authentication, passkeys, active sessions, and recent activity.",
    me_overview_console_needs_factor: "The admin console needs two-factor authentication on your account. Set it up below with an authenticator app or a passkey.",
    me_console_removal_warning: "The admin console will then ask you to set up two-factor authentication again.",
    me_overview_section_status: "Security status",
    me_overview_section_activity: "Recent activity",
    me_overview_password_changed_notice: "Your password was changed.",
    me_overview_activity_caption: |n| format!("Showing the newest {n}."),
    me_overview_label_mfa_totp: "Two-factor (TOTP)",
    me_overview_label_passkeys: "Passkeys",
    me_overview_no_recent_events: "No recent activity to display.",

    // Account-page recovery event line (RFC 103 5b)
    me_overview_recovery_issued_by_admin: "An administrator issued you an account-recovery link on {date}.",
    me_overview_recovery_issued_by_operator: "The host operator issued you an account-recovery link on {date}.",
    me_overview_recovery_completed_self: "You reset your password using an emailed link on {date}.",
    me_overview_recovery_completed_by_admin: "Your password was reset on {date}, using a link an administrator issued.",
    me_overview_recovery_completed_by_operator: "Your password was reset on {date}, using a link the host operator issued.",
    me_overview_label_email: "Email address",
    me_overview_email_state_verified: "Verified",
    me_overview_email_state_not_verified: "Not verified",
    me_overview_email_state_directory: "Managed by your directory",
    me_overview_email_state_no_address: "No email address on this account",
    me_overview_email_send_link_button: "Send verification link",
    me_overview_email_not_verified_smtp_on: "Password reset links are sent only to a verified address.",
    me_overview_email_not_verified_smtp_off: "Verification needs email, which this server does not send. Ask your administrator if you need to recover your account.",
    me_overview_email_not_verified_smtp_off_admin: "Verification needs email, which this server does not send. Set up outgoing mail under System \u{2192} Email to enable it.",
    me_overview_email_sent_flash: |address| {
        format!("A link was sent to {address}. It works for 24 hours.")
    },
    me_overview_email_send_failed_flash: "The link could not be sent. Try again later, or ask your administrator.",
    me_overview_email_refused_outstanding_flash: |address| {
        format!(
            "Links already sent to {address} still work. Use the newest one. You can ask for \
             another when they expire, 24 hours after each was sent."
        )
    },
    me_overview_email_already_verified_flash: "Your email address is already verified.",
    me_overview_email_refused_directory_flash: "This address is managed by your directory, and is not verified here.",
    me_overview_email_refused_own_account_flash: "You can't start an administrator-initiated change on your own account. Use your own account's security settings instead.",
    me_overview_email_change_sent_flash: |new_address| {
        format!("A confirmation link was sent to {new_address}.")
    },
    me_overview_email_change_cancelled_flash: "The pending email change was cancelled.",
    setup_welcome_lang_picker_label: "Language picker",
    me_passkey_lede: "The passkeys registered to your own account — add or remove them here.",
    me_passkey_origin_warning: "Passkeys require HTTPS or localhost.",
    me_passkey_section_title: "Registered passkeys",
    me_passkey_button_rename: "Rename",
    me_passkey_nickname_label: "Nickname",
    me_passkey_added_notice: "Passkey added.",
    me_passkey_not_added_notice: "The passkey was not added. Your authenticator may still hold it — you can remove it there if needed — and adding it again now will work.",
    me_passkey_refused_notice: "The passkey was not added. Your authenticator may still hold it; you can remove it there if needed. Try again, or use a different authenticator.",
    me_language_title: "Display language",
    me_language_lede: "Set your preferred language. If not set, your browser settings or the server default will be used.",
    me_language_use_default: "System default (Cookie / Accept-Language)",
    me_language_saved_flash: "Language preference saved.",

    optional_reason_label: "Reason (optional)",

    optional_reason_hint: "Recorded in the audit log so future administrators can understand the context.",

    // Administrator-issued recovery links (RFC 103)
    copy_noun_recovery_link: "recovery link",
    copy_noun_recovery_token: "recovery token",
    confirm_recovery_link_title: "Issue a recovery link?",
    confirm_recovery_link_impact: "A single-use link, valid for 30 minutes, will be created. The user opens it and chooses their own password; you will not see or set it. Any earlier link for this user stops working. Their second factor, if any, is still required at sign-in.",
    confirm_recovery_link_reversibility: "The link cannot be recalled once handed over. Issuing another link, or disabling the user, makes it stop working.",
    confirm_recovery_link_button: "Issue recovery link",
    recovery_link_handover: "Give the link to the person through a channel that authenticates them, such as a call-back to a number already on record, or in person. Never send it to an address or number the requester supplies in the same request. Hand it over immediately: it expires in 30 minutes.",
    recovery_reason_label: "Reason (required)",
    recovery_reason_hint: "Recorded in the audit log. One line, at most 200 characters.",
    recovery_link_issued_title: "Recovery link issued",
    recovery_link_issued_once: "This is the only time the link is shown. Copy it now: leaving this page does not let you see it again.",
    recovery_link_url_label: "Link",
    recovery_link_url_aria: "Recovery link",
    recovery_link_token_label: "Token",
    recovery_link_token_hint: "If a mail or chat program drops the link's fragment (the part after #), the user can paste this token on the reset page instead.",
    recovery_link_token_aria: "Recovery token",
    recovery_link_expires_label: "Expires",
    recovery_link_invalidated_label: "Earlier links invalidated",
    recovery_link_back: "Back to the user",
    recovery_refused_title: "Recovery link not issued",
    recovery_refused_unchanged: "Nothing was changed.",
    recovery_refused_reason_required: "A reason is required.",
    recovery_refused_reason_too_long: "The reason is too long: at most 200 characters, and at most 512 bytes.",
    recovery_refused_reason_control: "The reason must not contain control characters such as a newline or tab.",
    recovery_refused_target_unknown: "There is no such user.",
    recovery_refused_target_self: "You cannot issue a recovery link for your own account. Change your password on your security page, or use the forgot-password page.",
    recovery_refused_target_admin: "Administrators cannot be recovered from the admin console. Ask the operator to run sui-id admin issue-recovery-link on the host.",
    recovery_refused_target_non_local: "This account signs in through a directory or an upstream provider, so its password is not managed here.",
    recovery_refused_target_federated: "This account is linked to a federation provider and signs in through it, not a local password. Unlink it first, or issue a recovery link after it is unlinked.",
    recovery_refused_target_disabled: "This user is disabled. Enable the account first.",
    recovery_refused_target_deleted: "This user has been deleted.",
    recovery_refused_throttled: "You have issued the most recovery links allowed in one hour. Try again later.",

    // RFC 096-B2 S5: federation-provider admin surface.
    federation_providers_title: "Federation providers",
    federation_providers_lede: "See each upstream identity provider's state, and enable or disable it.",
    federation_providers_th_name: "Name",
    federation_providers_th_issuer: "Issuer",
    federation_providers_th_state: "State",
    federation_providers_th_review: "Review status",
    federation_providers_th_last_checked: "Enabled after a check at",
    federation_providers_th_linked_users: "Linked users",
    federation_providers_state_enabled: "Enabled",
    federation_providers_state_disabled: "Disabled",
    federation_providers_review_validated: "Validated",
    federation_providers_review_requires_review: "Requires review",
    federation_providers_never_checked: "—",
    federation_providers_linked_yes: "Yes",
    federation_providers_linked_no: "No",
    federation_providers_not_configured_note: "No configuration block names this provider. Restore it and restart sui-id to enable it again, or delete it.",
    federation_providers_check_and_enable_button: "Check and enable",
    federation_providers_check_only_button: "Check only",
    federation_providers_disable_button: "Disable",
    empty_federation_providers: "No federation providers are configured yet. Add one in the \
        configuration file, then restart sui-id.",
    empty_federation_providers_cta: "Configuration reference",
    federation_providers_enable_confirm_title: "Check and enable this federation provider",
    federation_providers_enable_confirm_body: "sui-id will contact the upstream now, check its discovery document and signing keys, and enable the provider only if every check passes.",
    federation_providers_check_passed_flash: "Every check passed.",
    federation_providers_disable_confirm_title: "Disable this federation provider",
    federation_providers_disable_confirm_body: "Federated sign-in through this provider stops now. Sign-ins already in progress end. Users keep their links.",
    federation_providers_enabled_flash: "The provider was checked and enabled.",
    federation_providers_disabled_flash: "The provider was disabled.",
    federation_providers_already_disabled_flash: "The provider was already disabled.",
    fed_err_not_found: "This provider no longer exists. Reload the list.",
    fed_err_storage: "The provider could not be updated. Try again, and check the server log if it persists.",
    fed_err_not_disabled: "This provider is already enabled. Disable it first to check it again.",
    fed_err_delete_still_enabled: "This provider is still enabled. Disable it first, then delete it.",
    fed_err_not_in_configuration: "No [[federation_providers]] block names this provider. Add one, then restart sui-id.",
    fed_err_policy_not_recorded: "This provider's trust policy has not been recorded yet. Restart sui-id, and check the server log if it persists.",
    fed_err_transport: "The upstream identity provider could not be reached. Check this host's network, DNS, and CA certificates, then check the server log.",
    fed_err_discovery: "The upstream's discovery document was refused. Check the server log for the reason.",
    fed_err_jwks: "The upstream's signing keys were refused, or none of them is usable. Check the server log for the reason.",
    fed_err_auth_method_unsupported: "The upstream does not accept this provider's client authentication method. Check client_secret_env against the upstream's client registration.",
    fed_err_no_common_algorithm: "The upstream does not sign with any algorithm this provider accepts. Add one it supports to id_token_algs, then restart sui-id.",
    fed_err_changed_during_check: "The provider changed while the check was running. Run the check again.",
    fed_err_changed_since_check: "The provider changed since the check. Run it again.",
    fed_err_check_too_old: "The check is more than 10 minutes old. Run it again.",
    fed_err_step_up_lapsed: "Your identity confirmation expired while the check ran. Confirm it again, then run the check again.",

    fed_cause_invalid_issuer: "The provider's configured issuer or allowed_origins is not acceptable: the issuer must be an absolute https URL on a public host name, and each allowed origin a canonical https origin. Check the provider's configuration block.",
    fed_cause_not_absolute: |field| {
        format!(
            "The upstream's discovery document's {field} is not an absolute URL. This cannot be used."
        )
    },
    fed_cause_not_https: |field| {
        format!(
            "The upstream's discovery document's {field} is not https. This provider only uses https endpoints."
        )
    },
    fed_cause_has_userinfo: |field| {
        format!(
            "The upstream's discovery document's {field} carries a username or password. This is not allowed."
        )
    },
    fed_cause_has_query: |field| {
        format!(
            "The upstream's discovery document's {field} carries a query string. This is not allowed."
        )
    },
    fed_cause_has_fragment: |field| {
        format!(
            "The upstream's discovery document's {field} carries a fragment. This is not allowed."
        )
    },
    fed_cause_noncanonical: |field| {
        format!(
            "The upstream's discovery document's {field} is not a canonical URL. This cannot be used."
        )
    },
    fed_cause_origin_not_allowed: |field, origin| {
        format!(
            "The upstream's discovery document puts its {field} on {origin}, which this provider's \
         allowed_origins does not list. If you trust that origin, add it to allowed_origins and \
         restart sui-id."
        )
    },
    fed_cause_issuer_mismatch: "The upstream's discovery document's issuer does not match the configured issuer exactly. Check both against the upstream's own documentation.",
    fed_cause_response_types_missing_code: "The upstream's discovery document does not list \"code\" among its response types. sui-id only uses the authorization code flow.",
    fed_cause_grant_types_missing_auth_code: "The upstream's discovery document lists grant types but omits \"authorization_code\". sui-id only uses the authorization code flow.",
    fed_cause_code_challenge_missing_s256: "The upstream's discovery document does not list \"S256\" among its PKCE code challenge methods. sui-id requires S256.",
    fed_cause_auth_response_iss_not_true: "The upstream's discovery document does not confirm that it sends an \"iss\" parameter on the authorization response. sui-id requires it.",
    fed_cause_subject_types_missing_public: "The upstream's discovery document does not list \"public\" among its subject types. sui-id requires public subjects.",
    fed_cause_bounds_status: |code| {
        format!("The upstream answered with HTTP status {code}; sui-id accepts only 200 OK here.")
    },
    fed_cause_bounds_content_type: "The upstream's response does not declare itself as JSON (its Content-Type is missing or another type).",
    fed_cause_bounds_too_large: |limit| {
        format!("The upstream's response is larger than sui-id reads ({limit} bytes).")
    },
    fed_cause_bounds_structure: |limit| {
        format!(
            "The upstream's response has more members, items or characters in one place than sui-id allows ({limit})."
        )
    },
    fed_cause_too_deep: |limit| {
        format!(
            "The upstream's response nests deeper than sui-id allows ({limit} levels). This is not a usable document."
        )
    },
    fed_cause_duplicate_member: "The upstream's response repeats a field name. This is not a usable document.",
    fed_cause_not_json: "The upstream's response is not JSON.",
    fed_cause_jwks_not_object: "The upstream's signing-key document is JSON, but its root is not an object.",
    fed_cause_jwks_no_keys: "The upstream's signing-key document has no \"keys\" array.",
    fed_cause_jwks_too_many_keys: |limit| {
        format!("The upstream's signing-key document has more than {limit} keys.")
    },
    fed_cause_jwks_key_not_object: "One of the upstream's signing keys is not an object.",
    fed_cause_jwks_duplicate_kid: "Two of the upstream's signing keys share the same key ID.",
    fed_cause_no_ca_certificates: "This host has no CA certificates to verify TLS with. Install a CA certificate bundle and restart sui-id.",
    fed_cause_dns_over_cap: |host, count, cap| {
        format!("{host} answered with {count} addresses; sui-id accepts at most {cap}.")
    },
    fed_cause_dns_denied: |host, reason| {
        format!("{host} resolves to an address sui-id never connects to ({reason}).")
    },
    dns_class_private_network: "a private network address",
    dns_class_loopback: "a loopback address",
    dns_class_link_local: "a link-local address",
    dns_class_documentation: "a documentation/example address",
    dns_class_broadcast_or_unspecified: "a broadcast or unspecified address",
    dns_class_translation_or_tunnel: "an IPv4/IPv6 translation or tunnelling address",
    dns_class_reserved_for_special_use: "an address reserved for a specific protocol purpose",
    fed_cause_tls: "The TLS handshake with the upstream failed. Check this host's CA certificates and the upstream's certificate.",
    fed_cause_timeout: "The request to the upstream timed out. Check this host's network and the upstream's availability.",
    fed_cause_unreachable: "The upstream could not be reached. Check this host's network and DNS, and see the server log.",
    fed_cause_no_jwks_uri: "The upstream's discovery document names no jwks_uri. Its signing keys cannot be found.",
    fed_cause_no_usable_key: "None of the upstream's signing keys is usable for an algorithm both sides support. Check the server log for the reason.",

    federation_providers_delete_button: "Delete",
    confirm_delete_federation_provider_title: "Delete this federation provider",
    confirm_delete_federation_provider_impact_zero: "No user signs in through this provider.",
    confirm_delete_federation_provider_impact_suffix: |n| {
        if n == 1 {
            "user will no longer be able to sign in through this provider; their sui-id \
             account remains."
                .to_owned()
        } else {
            "users will no longer be able to sign in through this provider; their sui-id \
             accounts remain."
                .to_owned()
        }
    },
    confirm_delete_federation_provider_reversibility: "This cannot be undone.",
    federation_providers_deleted_flash: "The provider was deleted.",
    fed_err_still_configured: "A [[federation_providers]] block still names this provider. \
         Remove it and restart sui-id first, or it would be created again on restart.",

    user_detail_federation_section: "Federated sign-in",
    user_detail_federation_th_provider: "Provider",
    user_detail_federation_th_linked: "Linked",
    user_detail_federation_th_last_used: "Last used",
    user_detail_federation_unlink_button: "Unlink",
    user_detail_federation_empty: "No federated sign-in methods linked.",
    confirm_unlink_federation_title: "Unlink this federated sign-in",
    confirm_unlink_federation_impact: "{user} will no longer be able to sign in through \
         {provider}. The link cannot be made again from the admin UI: this release has no \
         way to re-link a user.",
    confirm_unlink_federation_sessions_note: "Sessions already open, and tokens already \
         issued to applications, stay valid — unlinking does not end them. To end them, \
         disable the account on this user's page.",
    confirm_unlink_federation_sessions_link: "Go to this user's page",
    fed_err_link_not_found: "This link no longer exists; reload the page.",
    sign_in_method_password: "their password",
    sign_in_method_passkey: "a passkey",
    sign_in_method_other_federation: "another federation provider",
    sign_in_method_directory: "their organization's directory",
    join_sign_in_methods: |methods| match methods {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [init @ .., last] => format!("{}, and {last}", init.join(", ")),
    },
    confirm_unlink_federation_methods_remain: |methods| {
        format!("Their account remains, and they can still sign in with {methods}.")
    },
    confirm_unlink_federation_no_methods_remain: "{user} has no other way to sign in. After \
         this, they cannot sign in at all. To give them access again, issue a recovery link \
         from their page.",
    confirm_unlink_federation_offer_heading: "What you can do next",
    confirm_unlink_federation_offer_disable_link: "Disable this user",
    confirm_unlink_federation_offer_disable_text: ": ends open sessions and the tokens \
         already issued to applications.",
    confirm_unlink_federation_offer_delete_link: "Delete this user",
    confirm_unlink_federation_offer_delete_text: ": removes the account and its personal data.",
    confirm_unlink_federation_offer_recovery_link_link: "Issue a recovery link",
    confirm_unlink_federation_offer_recovery_link_text: ": after unlinking, gives them access \
         again, with a password they choose. While the link exists, a recovery link is refused.",

    continue_heading_named: |name| format!("Continuing to {name}"),
    continue_heading_unnamed: "Continuing to the application",
    continue_body: "If this page does not move on by itself, select Continue.",
    continue_link: "Continue",

    login_own_account_link: "Sign in to your own account instead",
};

// ── Formatters ───────────────────────────────────────────────────────────────

const EN_MONTHS: &[&str] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn en_fmt_date(dt: DateTime<Utc>) -> String {
    format!(
        "{} {} {}",
        dt.day(),
        EN_MONTHS[(dt.month() - 1) as usize],
        dt.year()
    )
}

fn en_fmt_date_time(dt: DateTime<Utc>) -> String {
    format!("{} {}", en_fmt_date(dt), fmt_time_shared(dt))
}

fn en_fmt_relative(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - at).num_seconds();
    if secs < 0 {
        return "just now".into();
    }
    if secs < 60 {
        let s = if secs == 1 { "second" } else { "seconds" };
        return format!("{secs} {s} ago");
    }
    let mins = secs / 60;
    if mins < 60 {
        let s = if mins == 1 { "minute" } else { "minutes" };
        return format!("{mins} {s} ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        let s = if hours == 1 { "hour" } else { "hours" };
        return format!("{hours} {s} ago");
    }
    let days = hours / 24;
    if days < 30 {
        let s = if days == 1 { "day" } else { "days" };
        return format!("{days} {s} ago");
    }
    let months = days / 30;
    if months < 12 {
        let s = if months == 1 { "month" } else { "months" };
        return format!("{months} {s} ago");
    }
    let years = months / 12;
    let s = if years == 1 { "year" } else { "years" };
    format!("{years} {s} ago")
}

/// English date and number formatters.
pub static FORMATTERS_EN: Formatters = Formatters {
    fmt_date: en_fmt_date,
    fmt_time: fmt_time_shared,
    fmt_date_time: en_fmt_date_time,
    fmt_relative: en_fmt_relative,
    fmt_count: fmt_count_shared,
};

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
