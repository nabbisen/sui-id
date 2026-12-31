//! Chinese Simplified (`zh-Hans`) translation table and date/number formatters.
//!
//! **Translator guide:**
//! Edit the string values between `\"…\"` only. Do not rename field names.
//! Every field must be present — the compiler enforces completeness.
//! After editing, run `cargo test -p sui-id-i18n` to confirm all tests pass.
//!
//! Target: Mainland Simplified Chinese (zh-Hans / zh-CN).
//! Use standard Mainland Mandarin conventions and Simplified script (简体).

use crate::formatters::{Formatters, fmt_count_shared, fmt_time_shared};
use crate::strings::Strings;
use chrono::{DateTime, Datelike, Utc};

// ── Strings ──────────────────────────────────────────────────────────────────

pub static STRINGS_ZH_HANS: Strings = Strings {
    // Generic UI
    button_save: "保存",
    button_cancel: "取消",
    button_back: "返回",
    button_continue: "继续",
    button_delete: "删除",
    danger_zone_title: "危险操作",
    button_create: "创建",
    button_confirm: "确认",
    button_test: "测试",
    badge_enabled: "已启用",
    badge_disabled: "已禁用",
    badge_ok: "正常",
    badge_warn: "警告",
    badge_error: "错误",
    label_optional: "（可选）",
    label_required: "（必填）",
    muted_none: "（无）",

    // Language native names (RFC 051) — identical across all locales.
    locale_native_zh_hant: "中文（繁体）",

    // Lifetime formatting (RFC 051)
    fmt_lifetime_days: |n, secs| format!("{n} 天 ({secs}s)"),
    fmt_lifetime_hours: |n, secs| format!("{n} 小时 ({secs}s)"),
    fmt_lifetime_minutes: |n, secs| format!("{n} 分钟 ({secs}s)"),

    // Settings: Auth extensions (RFC 051)
    settings_auth_min_length_value: |n| format!("{n} 个字符"),
    settings_auth_min_length_hint: |floor| {
        format!(
            "适用于每个新密码：重置、修改、恢复链接。现有密码仍然可以使用，并在下次修改时满足新的最小值。\
         不能设置为低于 {floor}。"
        )
    },
    settings_auth_min_length_dev_note: |dev_floor| {
        format!("开发模式下始终使用 {dev_floor} 个字符，与此设置无关。")
    },
    settings_auth_min_length_flash_invalid: |floor, ceiling| {
        format!("最小长度必须在 {floor} 到 {ceiling} 个字符之间。")
    },
    settings_auth_recovery_codes_label: "恢复码（每次注册）",
    settings_auth_recovery_codes_value: |n| format!("{n} 个"),
    settings_auth_mfa_note_prefix: "按用户启用。详情请参见 ",
    settings_auth_mfa_note_suffix: "。",

    // Settings: Logs extensions (RFC 051)
    settings_logs_lede: "日志输出设置与审计日志状态。",
    settings_logs_kv_format: "Format",
    settings_logs_kv_filter: "Filter",
    settings_logs_audit_link_prefix: "详细历史请参见 ",
    settings_logs_audit_link_suffix: "。",

    // Settings: Advanced/Other extensions (RFC 051)
    settings_advanced_lede: "构建信息、模式与存储。",
    settings_advanced_storage_note_prefix: "数据库为单一 SQLite 文件。主密钥仅在环境变量 ",
    settings_advanced_storage_note_suffix: " 未设置时才从密钥文件读取。",
    settings_advanced_users_count: |n| format!("{n} 名 "),
    settings_advanced_clients_count: |n| format!("{n} 个 "),

    // Settings: Email extensions (RFC 051)
    settings_email_enable_checkbox: "启用邮件功能",
    settings_email_enable_hint: "关闭时，忘记密码等邮件发送端点不可用。",
    settings_email_password_hint_change: "仅在需要修改已保存的密码时填写；留空则保留当前密码。",
    settings_email_password_hint_none: "如果 SMTP 服务器不需要认证，请留空。",
    settings_email_base_url_hint: "已不再用于重置链接：链接由 Issuer URL (server.issuer) 生成。",
    settings_email_save_button: "保存设置",
    settings_email_test_section: "连接测试",
    settings_email_test_lede: "使用当前设置尝试连接并认证 SMTP 服务器。不会发送邮件。",

    // Navigation
    nav_dashboard: "仪表盘",
    nav_users: "用户",
    nav_signing_keys: "签名密钥",
    nav_federation_providers: "联合身份提供方",
    nav_audit: "审计日志",
    nav_settings: "设置",
    nav_profile: "个人资料",
    nav_apps: "应用",
    nav_my_account: "我的账户",
    settings_tab_general: "通用",
    settings_tab_advanced: "高级",
    me_overview_last_login: "您上次登录时间：{date}。",
    me_overview_first_login: "欢迎 — 这是您的首次登录。",
    nav_security: "安全",
    nav_logout: "退出登录",
    a11y_skip_to_main: "跳转到主要内容",
    nav_aria_main: "主导航",
    nav_group_overview: "概览",
    nav_group_people: "用户",
    nav_group_applications: "应用程序",
    nav_group_sign_in: "登录",
    nav_group_security: "安全",
    nav_group_system: "系统",
    nav_item_sign_in_settings: "登录设置",
    nav_item_sessions_and_lockout: "会话与锁定",
    nav_item_about_this_server: "关于此服务器",
    nav_menu_toggle: "菜单",

    // Theme toggle (RFC 050; RFC 149 §3: in the account menu)
    theme_toggle_group: "主题",
    theme_toggle_light: "浅色",
    theme_toggle_auto: "自动",
    theme_toggle_dark: "深色",

    // Status words (RFC 052)
    status_active: "启用",
    status_disabled: "已禁用",
    status_deleted: "已删除",
    status_admin: "管理员",
    status_on: "开",
    status_off: "关",
    status_in_use: "使用中",
    status_retired: "已退役",
    status_published: "已发布",
    status_pending: "待处理",
    status_healthy: "正常",
    status_unhealthy: "异常",
    status_unknown: "未知",
    status_self_registered: "自行注册",
    status_auth_method_unrecorded: "认证方式未记录",
    status_auth_method_unrecognized: "认证方式无法识别",

    outcome_done: "完成",
    outcome_refused: "拒绝",
    outcome_failed: "失败",
    outcome_active: "有效",
    outcome_inactive: "无效",

    auth_method_password: "密码",
    auth_method_totp: "身份验证器应用",
    auth_method_recovery_code: "恢复代码",
    auth_method_passkey: "通行密钥",
    auth_method_directory: "目录",
    auth_method_identity_provider: "身份提供方",

    // Empty placeholders (RFC 052)
    empty_dash: "—",
    empty_any: "（全部）",
    empty_none: "（无）",
    empty_falls_back_redirect_uris: "（回退到 redirect_uris）",
    empty_no_email: "（无邮箱）",
    empty_not_set: "（未设置）",

    // Copy-to-clipboard button (RFC 053)
    copy_button_label: "📋 复制",
    copy_button_label_done: "✓ 已复制",
    copy_button_aria_template: "复制 {noun}",
    copy_noun_client_id: "Client ID",
    copy_noun_client_secret: "客户端密钥",
    copy_noun_jwks_uri: "JWKS URI",
    copy_noun_redirect_uri: "重定向 URI",
    copy_noun_audit_row_id: "审计条目 ID",
    copy_noun_setup_token: "初始化令牌",
    copy_noun_recovery_code: "恢复码",
    copy_noun_passkey_id: "通行密钥 ID",

    // Login
    signed_out_flash: "您已退出登录。",
    login_title: "登录",
    login_username_label: "用户名",
    login_password_label: "密码",
    login_submit: "登录",
    login_passkey_button: "使用通行密钥登录",
    login_no_admin_access: "此帐户无权访问管理控制台。",
    login_passkey_primary: "使用通行密钥登录",
    login_forgot_password_link: "忘记密码？",
    login_forgot_password_ask_admin: "忘记密码？请向管理员索取恢复链接。",
    login_invalid_credentials: "用户名或密码不正确。",
    login_account_locked: "您的账户暂时被锁定，请稍后再试。",
    login_reset_ok_banner: "密码已重置，请使用新密码登录。",
    login_fed_retry: "无法完成登录，请重试。",
    login_fed_contact_admin: "无法为此账户或提供方完成登录，请联系管理员。",
    login_fed_link_required: "此次登录无法自动关联到本地账户，请联系管理员。",
    login_fed_no_verified_email: "身份提供方未发送已验证的电子邮箱，因此无法在此创建您的账户。请联系管理员。",
    login_fed_not_confirmed_fresh: "您的登录提供方未确认新的登录。请使用其他方式登录，或重试。",

    select_account_title: "选择账户",
    select_account_continue_as: "继续使用:",
    select_account_switch: "使用其他账户登录",
    select_account_switch_signs_out: "使用其他账户登录会使 {name} 退出此浏览器中所有使用 sui-id 的应用。",
    select_account_different_account_notice: "您已使用其他账户登录。",
    login_federation_divider: "或",
    login_federation_button: "使用 {name} 登录",
    login_reauth_notice: "{name} 要求您重新登录。",
    login_not_saved_notice: "您当时未登录，因此提交的内容未保存。请登录后重新操作。",

    // Setup wizard
    setup_step_welcome: "欢迎",
    setup_step_admin: "创建管理员",
    setup_step_done: "完成",
    setup_welcome_title: "欢迎使用 sui-id",
    setup_welcome_lede: "此服务器尚未初始化，初始设置只需几分钟。",
    setup_welcome_lede2: "下一步将创建第一个管理员账户。",
    setup_welcome_begin: "开始设置",
    setup_admin_title: "创建管理员账户",
    setup_admin_lede: "请输入新管理员账户的详细信息。",
    setup_admin_token_label: "初始令牌",
    setup_admin_token_hint: "仅在启动日志中打印一次",
    setup_admin_username_label: "用户名",
    setup_admin_email_label: "邮箱地址（可选）",
    setup_admin_email_hint: "用于通知和密码重置，可以稍后更改。",
    setup_admin_display_label: "显示名称（可选）",
    setup_admin_password_label: "密码",
    setup_admin_password_hint: |n| format!("{n} 个字符或以上"),
    setup_admin_confirm_label: "确认密码",
    setup_admin_submit: "创建管理员",
    setup_done_title: "设置完成",
    setup_done_lede: "管理员账户已创建，初始签名密钥已生成。",
    setup_done_next_steps_title: "后续步骤",
    setup_done_next_step_register_clients: "注册 OIDC 应用。",
    setup_done_next_step_two_factor: "管理控制台需要您账户的双重认证。请先使用认证器应用或通行密钥设置。",
    setup_done_next_step_review_settings: "接下来需要设置的内容会列在仪表板上。",
    setup_done_console_settings_note: |default_lang,
                                       default_lang_path,
                                       hibp_section,
                                       hibp_section_path| {
        format!(
            "“{default_lang}”在 {default_lang_path}，“{hibp_section}”在 {hibp_section_path}。\
             设置双重认证后即可更改。"
        )
    },
    setup_done_set_up_two_factor: "设置双重认证",
    setup_not_complete_title: "设置未完成",
    setup_not_complete_lede: "管理员账户尚未创建，请从头开始设置。",
    setup_password_mismatch: "密码与确认密码不一致。",
    setup_already_initialized: "服务器已经初始化。",
    setup_invalid_token: "此设置链接无效。服务器每次启动都会打印一个新链接，请打开最新的那个。",
    password_breach_blocked: "此密码出现在已知数据泄露中，请选择其他密码。",
    setup_generic_failure: "设置失败，请检查表单并重试。",

    // Step-up auth
    step_up_title: "重新验证身份",
    step_up_lede: "执行此安全敏感操作之前，请确认您的身份。这样可以确保该请求来自您本人，而不是使用此浏览器的其他人。确认后 5 分钟内不会再次要求验证。",
    step_up_action_lede: |action| format!("您即将执行以下操作：{action}"),
    step_up_code_label: "确认码",
    step_up_code_hint: "认证器应用的 6 位验证码。",
    step_up_code_invalid: "验证码无效，请重试。",
    step_up_passkey_alt: "或使用通行密钥重新验证：",
    step_up_passkey_button: "使用通行密钥重新验证",
    step_up_action_generic: "继续操作",
    step_up_action_sign_out_everywhere: "退出所有其他会话",
    step_up_action_manage_mfa: "管理双重认证",
    step_up_action_manage_passkeys: "管理您的通行密钥",
    step_up_action_change_own_email: "更改您的恢复电子邮件地址",
    step_up_action_disable_user: "停用此用户的账户",
    step_up_action_change_user_role: "更改此用户的角色",
    step_up_action_delete_user: "删除此用户的账户",
    step_up_action_reset_user_mfa: "重置此用户的双重认证",
    step_up_action_issue_recovery_link: "为此用户发出恢复链接",
    step_up_action_rename_user: "重命名此用户的账户",
    step_up_action_change_user_email: "更改此用户的恢复电子邮件地址",
    step_up_action_release_username: "释放此已停用的用户名",
    step_up_action_unlink_federation: "取消此用户与联合登录提供方的关联",
    step_up_action_delete_client: "删除此 OAuth 应用",
    step_up_action_manage_client: "管理此 OAuth 应用",
    step_up_action_disable_client: "停用此应用",
    step_up_action_enable_client: "启用此应用",
    step_up_action_rotate_client_secret: "轮换此应用的密钥",
    step_up_action_delete_signing_key: "删除此签名密钥",
    step_up_action_rotate_signing_key: "轮换签名密钥",
    step_up_action_enable_federation_provider: "启用此联合登录提供方",
    step_up_action_disable_federation_provider: "停用此联合登录提供方",
    step_up_action_delete_federation_provider: "删除此联合登录提供方",
    step_up_action_change_hibp_mode: "更改密码泄露检查模式",
    step_up_action_change_idle_timeout: "更改空闲会话超时",
    step_up_action_change_max_sessions: "更改并发会话数上限",
    step_up_action_change_password_min_len: "降低密码最小长度",
    step_up_action_confirm_email_settings: "确认电子邮件设置的更改",
    step_up_password_label: "当前密码",
    step_up_password_hint: "请输入您的当前密码以继续。",
    step_up_password_invalid: "无法确认是您本人操作。请检查密码后重试。",
    step_up_federated_sign_in_with: |provider| format!("通过 {provider} 重新登录"),
    step_up_federated_none_available: "您用于登录的服务目前都不可用，因此无法确认。请联系管理员。",
    step_up_federated_reason_not_confirmed_fresh: |provider| {
        format!("{provider} 未确认新的登录，因此无法确认。请重试，或联系管理员。")
    },
    step_up_federated_reason_other_identity: |provider| {
        format!("您在 {provider} 上登录的是另一个账户。请使用此处所用的账户重新登录。")
    },
    step_up_federated_reason_provider_unavailable: |provider| {
        format!("目前无法连接到 {provider}。请稍后再试。")
    },
    step_up_federated_reason_not_completed: |provider| {
        format!("与 {provider} 的登录未完成，因此无法确认。请重试。")
    },

    // MFA challenge (login flow)
    mfa_challenge_shell_title: "需要验证",
    mfa_challenge_title: "验证码",
    mfa_challenge_lede: "请输入认证器应用的 6 位验证码，或其中一个恢复码。",
    mfa_challenge_code_label: "验证码",
    mfa_challenge_submit: "验证",
    mfa_challenge_passkey_alt: "或使用通行密钥登录：",
    mfa_challenge_passkey_button: "使用通行密钥登录",
    mfa_challenge_failed_flash: "验证失败，请重试或使用恢复码。",
    mfa_challenge_method_mismatch_flash: "此次登录正在等待您的通行密钥验证，请使用下方的通行密钥选项。",

    // Profile / self-service security
    profile_subtitle_template: "{username} 的安全设置",
    profile_recovery_save_now: "立即保存这些恢复码，它们不会再次显示。",
    profile_recovery_save_lede: "每个恢复码只能使用一次，请妥善保存。如果无法访问认证器应用，可以用任意一个恢复码代替 6 位验证码登录。",
    me_mfa_lede: "设置或移除你自己的双重认证：身份验证器应用（TOTP）和恢复代码。",
    profile_mfa_section: "双重认证",
    profile_mfa_totp_card_title: "认证器应用（TOTP）",
    profile_mfa_status_label: "状态：",
    profile_mfa_status_enabled: "已启用",
    profile_mfa_status_not_configured: "未配置",
    profile_mfa_regenerate_codes: "重新生成恢复码",
    profile_mfa_disable_confirm: "禁用认证器应用双重认证？",
    profile_mfa_disable_button: "禁用 TOTP",
    profile_mfa_enroll_lede: "启用后，登录时还需要认证器应用的 6 位验证码。",
    profile_mfa_enroll_apps_note: "任何标准 TOTP 应用均可使用（Aegis / FreeOTP / Google Authenticator / 1Password 等）。",
    profile_mfa_enroll_button: "设置 TOTP",
    profile_passkeys_section: "通行密钥",
    profile_passkeys_lede: "通行密钥是存储在手机、电脑、安全密钥或密码管理器中的硬件凭证，永不离开设备。可注册多个，建议至少两个作为备份。",
    profile_passkeys_th_name: "名称",
    profile_passkeys_th_registered: "注册时间",
    profile_passkeys_th_last_used: "最后使用",
    profile_passkeys_last_used_never: "（从未使用）",
    profile_passkeys_delete_confirm: "删除此通行密钥？删除后将无法再用它登录。",
    profile_passkeys_delete_button: "删除",
    profile_passkeys_empty: "未注册通行密钥。",
    profile_passkeys_register_section: "注册新通行密钥",
    profile_passkeys_nickname_label: "昵称",
    profile_passkeys_nickname_hint: "例如：YubiKey 5C / MacBook Touch ID",
    factor_add_password_label: "当前密码",
    factor_add_password_hint: "要添加第一个第二因素，请输入当前密码。",
    factor_add_reauth_failed: "无法确认您的身份。请检查密码后重试。",
    factor_add_reauth_unavailable: "目前无法通过目录验证您的密码，请稍后重试。",
    profile_passkeys_register_button: "注册通行密钥",
    profile_lang_section: "显示语言",
    profile_lang_lede: "sui-id 登录后使用的语言。浏览器默认将根据浏览器的 Accept-Language 设置自动选择。",
    profile_lang_field_label: "语言",
    profile_mfa_enrolled_flash: "双重认证已启用。",
    profile_recovery_regenerated_flash: "恢复码已重新生成，请保存新恢复码——旧的已失效。",

    // MFA setup (TOTP enrollment)
    mfa_setup_shell_title: "设置双重认证",
    mfa_setup_title: "设置双重认证",
    mfa_setup_lede: "将认证器应用与 sui-id 关联。",
    mfa_setup_steps_title: "步骤",
    mfa_setup_step1: "打开认证器应用，扫描下方二维码。如需手动输入密钥，请从下方字段复制。",
    mfa_setup_step2: "在下方表单中输入应用显示的 6 位验证码以完成关联。",
    mfa_setup_step3: "确认后，sui-id 将生成 8 个一次性恢复码，请妥善保存。",
    mfa_setup_qr_card_title: "二维码与密钥",
    mfa_setup_secret_label: "密钥：",
    mfa_setup_otpauth_summary: "otpauth URI（高级）",
    mfa_setup_verify_card_title: "验证",
    mfa_setup_code_label: "验证码",
    mfa_setup_code_hint: "应用显示的 6 位验证码",
    mfa_setup_confirm_button: "确认并启用",

    // Forgot password
    forgot_password_title: "忘记密码",
    forgot_password_lede: "请输入注册时使用的邮箱地址，如果账户存在，我们将发送重置链接。",
    forgot_password_email_label: "邮箱地址",
    forgot_password_submit: "发送重置链接",
    forgot_password_sent_title: "请求已收到",
    forgot_password_sent_lede: "如果您提供的地址存在账户，我们已发送重置链接。",
    forgot_password_sent_lede2: "链接有效期为 30 分钟，如果收件箱中没有，请检查垃圾邮件文件夹。",
    forgot_password_sent_lede3: "链接只会发送到已在账户页面验证过的地址。如果您的地址尚未验证，或没有收到邮件，请联系管理员获取恢复链接。",
    reset_password_title: "重置密码",
    reset_password_lede: "请输入两次新密码。",
    reset_password_new_label: "新密码",
    reset_password_new_hint: |n| format!("{n} 个字符或以上"),
    reset_password_token_label: "重置码",
    reset_password_token_hint: "如果此栏为空，请粘贴邮件中的重置码。",
    reset_password_confirm_label: "确认密码",
    reset_password_submit: "更改密码",
    reset_password_invalid_title: "此链接已失效",
    reset_password_invalid_lede: "重置链接已过期、已被使用或无效。",
    reset_password_invalid_request_again: "重新申请链接",
    reset_done_title: "密码已设置",
    reset_done_lede: "现在可以用新密码登录。此账户的其他会话均已退出。",
    reset_done_lockout_cleared: "此账户曾因多次失败尝试而被拒绝登录，现已解除。",
    reset_done_lockout_watch: "如果不久后再次被拒绝，可能有人正在尝试您账户的密码。请等待几分钟后重试。",
    reset_done_second_factor_before: "需要第二因素的登录已暂停，直到 ",
    reset_done_second_factor_after: "。此次重置不会解除该暂停。",
    password_mismatch_flash: "密码与确认密码不一致。",
    reset_password_failed_flash: "密码重置失败，请重试。",
    password_too_short_flash: |n| format!("密码必须至少为 {n} 个字符。"),
    password_too_long_flash: |n| format!("密码过长（最多 {n} 个字符）。"),
    invalid_email_address_flash: "请输入类似 name@example.com 的地址。",
    back_to_login: "返回登录",

    verify_email_signed_in_title: "确认邮箱地址",
    verify_email_signed_in_lede: |address| {
        format!("这将确认 {address} 属于您。此后密码重置链接将发送到此地址。")
    },
    verify_email_code_label: "验证码",
    verify_email_confirm_button: "确认",
    verify_email_signed_out_title: "请先登录以确认邮箱地址",
    verify_email_signed_out_lede: "请先登录，然后再次打开邮件中的链接。该链接在过期前始终有效。",
    verify_email_signed_out_sign_in_link: "登录",
    verify_email_invalid_title: "此链接已失效",
    verify_email_invalid_lede: "此链接已过期或已被使用。请在账户页面重新获取一个。",
    verify_email_wrong_account_title: "账户不匹配",
    verify_email_wrong_account_lede: "此链接是发送给另一个账户的。请先登出，使用请求该链接的账户登录，然后再次打开链接。",
    verify_email_address_changed_title: "该地址已不在此账户上",
    verify_email_address_changed_lede: "此链接对应的地址已不在此账户上。请在账户页面重新获取一个。",
    verify_email_success_title: "邮箱地址已验证",
    verify_email_success_lede: "您的邮箱地址现已验证。此后密码重置链接可以发送到此地址。",
    verify_email_back_to_account: "返回账户页面",

    // /me/security/email/change, /confirm-email-change (RFC 101 series 2, R4)
    me_email_change_form_title: "更改邮箱地址",
    me_email_change_form_label: "新邮箱地址",
    me_email_change_form_button: "继续",
    me_email_change_refused_same_address: "这已经是您当前的地址。",
    me_email_change_refused_too_many: "过去24小时内请求过多，请稍后再试。",
    me_email_change_refused_smtp_off: "更改邮箱需要发送确认邮件，但此服务器未配置邮件发送。请联系管理员。",
    me_email_change_refused_smtp_off_admin: "更改邮箱需要发送确认邮件，但此服务器未配置邮件发送。请先在 系统 → 邮件 中配置。",
    me_email_change_confirm_title: "确认此更改",
    me_email_change_confirm_lede: |new_address| format!("确认链接将发送到 {new_address}。"),
    me_email_change_confirm_current_stays: |current| {
        format!(
            "在您登录状态下打开该链接之前，当前地址 {current} 将继续有效。在此之前，密码重置链接仍会发送到该地址。"
        )
    },
    me_email_change_confirm_no_current: "在您登录状态下打开该链接之前，不会有任何更改。",
    me_email_change_confirm_button: "发送确认链接",
    me_email_change_confirm_cancel: "取消",
    me_overview_email_change_button: "更改邮箱",
    me_overview_email_pending_change: |new_address, expires| {
        format!("正在等待确认更改为 {new_address}，截止 {expires}")
    },
    me_overview_email_pending_cancel_button: "取消",
    confirm_email_change_signed_in_title: "确认您的新邮箱地址",
    confirm_email_change_signed_in_lede: |current, new_address| {
        format!(
            "此操作会将账户的邮箱地址从 {current} 更改为 {new_address}。密码重置链接之后将发送到 {new_address}。"
        )
    },
    confirm_email_change_no_live_request: "此账户没有待确认的更改。",
    confirm_email_change_address_taken_title: "此地址已不可用",
    confirm_email_change_address_taken_lede: "请从您的账户页面申请更改为另一个地址。",
    confirm_email_change_success_title: "邮箱地址已更改",
    confirm_email_change_success_lede: |new_address| {
        format!("您的邮箱地址现在是 {new_address}，并已通过验证。")
    },

    // Settings hub
    settings_title: "设置",
    settings_lede: "查看当前有效配置。",
    settings_tab_basic: "基本",
    settings_tab_logs: "日志",
    settings_tab_email: "邮件",
    settings_tab_other: "其他",
    settings_basic_section: "基本信息",
    settings_basic_oidc_section: "OIDC 公开端点",
    settings_basic_issuer: "颁发者",
    settings_basic_listen_addr: "监听地址",
    settings_basic_cookie_secure: "Cookie Secure 标志",
    settings_basic_trusted_proxies: "可信代理",
    settings_basic_trusted_proxies_none: "（无 — 直接信任对端 IP）",
    settings_basic_default_lang: "服务器默认语言",
    settings_basic_save: "保存",
    settings_basic_saved: "服务器设置已更新。",

    // Profile
    profile_title: "个人资料",
    profile_username_label: "用户名",
    profile_email_label: "邮箱地址",
    profile_display_name_label: "显示名称",
    profile_lang_label: "显示语言",
    profile_lang_hint: "选择浏览器默认将根据浏览器语言设置自动选择。",
    profile_lang_browser_default: "浏览器默认",
    profile_save: "保存",
    profile_saved: "个人资料已更新。",

    // Password change
    password_change_title: "修改密码",
    password_change_lede: "请输入当前密码以及两次新密码。",
    password_change_current_label: "当前密码",
    password_change_new_label: "新密码",
    password_change_new_hint: |n| format!("{n} 个字符或以上。长随机密码短语比短复杂密码更安全。"),
    password_change_confirm_label: "确认新密码",
    password_change_revoke_others_label: "修改密码后退出其他浏览器/应用",
    password_change_revoke_others_hint: "推荐。现有会话和刷新令牌将失效，需用新密码重新登录。",
    password_change_submit: "修改密码",
    password_change_wrong_current: "当前密码不正确。",
    password_change_done_flash: "密码已修改。",
    password_match_yes: "两次输入的密码一致。",
    password_match_not_yet: "两次输入的密码尚不一致。",

    // /me/security
    me_security_title: "账户安全",
    me_security_signed_in_as_suffix: " 当前已登录。",
    me_security_admin_link: "打开管理控制台 →",
    me_security_mfa_section: "双重认证",
    me_security_mfa_status_label: "状态：",
    me_security_mfa_status_enabled: "已启用",
    me_security_mfa_factor_totp: "认证器应用",
    me_security_mfa_factor_passkey_n: "{n} 个通行密钥",
    me_security_mfa_disabled_title: "双重认证已禁用。",
    me_security_mfa_disabled_lede: "此账户当前仅受密码保护，强烈建议注册通行密钥或认证器应用。",
    me_security_mfa_manage: "管理认证因素",
    // Self-service MFA tab extensions (RFC 055, 056)
    me_security_mfa_recovery_section_label: "恢复码",
    me_security_mfa_recovery_codes_remaining: |n| format!("剩余 {n} 个"),
    me_security_language_saved_banner: "语言偏好已保存。",
    setup_steps_aria: "设置步骤",
    me_security_tabs_aria: "安全选项卡",
    me_security_password_change_link: "修改密码",
    me_security_sessions_section: "登录位置",
    me_security_sessions_lede: "每行代表一个浏览器会话。点击撤销会立即退出该浏览器。标有当前会话的是您正在使用的。",
    me_security_sessions_th_started: "开始时间",
    me_security_sessions_th_expires: "过期时间",
    me_security_sessions_th_factors: "认证因素",
    me_security_sessions_current_badge: "当前会话",
    me_security_sessions_revoke: "撤销",
    me_security_sessions_revoke_confirm: "退出此会话？",
    me_security_sessions_revoke_all_others: "退出所有其他会话",
    me_security_sessions_revoke_all_others_confirm: "退出除当前会话以外的所有会话？",
    me_sessions_revoked_one_notice: "已退出该会话。",
    me_sessions_revoked_others_notice: "已退出您的其他会话。",
    me_sessions_no_other_sessions_notice: "没有其他会话可退出。",
    me_sessions_unknown_notice: "未找到该会话，可能已经退出。",
    me_security_activity_section: "近期活动",
    me_security_activity_lede: "您账户的认证和管理事件。如有不认识的记录，请立即修改密码并退出其他会话。",
    me_security_activity_th_when: "时间",
    me_security_activity_th_event: "事件",
    me_security_activity_th_result: "结果",
    me_security_activity_th_note: "备注",

    // Email subjects/bodies
    email_subject_password_reset: "重置密码 — sui-id",
    email_subject_password_changed: "您的密码已更改 — sui-id",
    email_greeting_suffix: "，您好",
    email_password_reset_intro: "我们收到了您的 sui-id 账户密码重置请求，请在 30 分钟内使用以下链接设置新密码。",
    email_password_reset_link_label: "重置密码",
    email_password_reset_disregard: "如果不是您本人操作，请忽略此邮件。",
    email_password_reset_token_hint: |page| {
        format!("如果链接无法打开，请访问 {page} 并输入以下重置码：")
    },
    email_password_changed_intro: "您的 sui-id 账户密码已被更改。",
    email_password_changed_security_warning: "如果不是您本人操作，请立即撤销其他会话并联系管理员。",
    email_password_changed_link_security: "安全设置",
    email_subject_verify_email: "验证您的邮箱地址 — sui-id",
    email_verify_email_intro: |username| {
        format!(
            "此邮件用于验证您 sui-id 账户“{username}”的邮箱地址。以下链接 24 小时内有效，且仅在您以该账户\
             身份登录后打开时才会生效。"
        )
    },
    email_verify_email_link_label: "验证邮箱地址",
    email_verify_email_token_hint: |page| {
        format!("如果链接无法使用，请打开 {page} 并输入此验证码：")
    },
    email_verify_email_disregard: "如果不是您本人操作，请忽略此邮件。",

    // Email change mail (RFC 101 series 2, R4/R5)
    email_change_subject_confirm: "确认您的新邮箱地址 — sui-id",
    email_change_confirm_intro: |username| {
        format!(
            "此链接用于确认 sui-id 账户“{username}”的新邮箱地址。该链接24小时内有效，且只有在您以该账户登录状态下打开时才会生效。"
        )
    },
    email_change_confirm_link_label: "确认此邮箱地址",
    email_change_in_use_subject: "此地址已被使用 — sui-id",
    email_change_in_use_body: |username| {
        format!(
            "有人为 sui-id 账户“{username}”申请将邮箱更改为此地址，但该地址已被另一个账户使用。未进行任何更改。"
        )
    },
    email_change_notice_subject: "您的邮箱地址更改通知 — sui-id",
    email_change_notice_requested_body_self: |username| {
        format!("您申请更改 sui-id 账户“{username}”的邮箱地址。在更改被确认之前，此地址仍然有效。")
    },
    email_change_notice_requested_body_admin: |username| {
        format!(
            "管理员申请更改 sui-id 账户“{username}”的邮箱地址。在更改被确认之前，此地址仍然有效。"
        )
    },
    email_change_notice_changed_body: |username| {
        format!("sui-id 账户“{username}”的邮箱地址已被更改。")
    },
    email_change_notice_recovery_sentence: "如果不是您本人操作：请登录并在账户页面取消此更改，然后修改密码。如果无法登录，请管理员发行恢复链接。",

    // Errors
    error_generic_title: "错误",
    error_not_found_title: "页面未找到",
    error_not_found_lede: "您查找的页面不存在或已被移动。",
    error_internal: "发生了意外错误。",
    error_too_many_requests_label: "请求过多，请稍等片刻后重试。",

    // Audit
    audit_title: "审计日志",
    audit_col_when: "时间",
    audit_col_actor: "操作者",
    audit_col_action: "操作",
    audit_col_target: "对象",
    audit_col_outcome: "结果",
    audit_col_note: "备注",

    // 设置选项卡（RFC 023：将"其他"重命名为"高级"）

    // 审计事件标签（RFC 002 § D）
    audit_event_auth_login_success: "登录",
    audit_event_auth_login_failure: "登录",
    audit_event_auth_lockout: "登录；账户已锁定",
    audit_event_auth_login_password_ok_mfa_required: "密码已确认；要求双重认证",
    audit_event_auth_mfa_success: "双重认证",
    audit_event_auth_mfa_failure: "双重认证",
    audit_event_auth_mfa_lockout: "双重认证；账户已锁定",
    audit_event_auth_password_changed_self: "密码已更改",
    audit_event_auth_password_reset_requested: "请求重置密码",
    audit_event_auth_password_reset_email_sent: "发送重置密码邮件",
    audit_event_auth_password_reset_email_failed: "发送重置密码邮件",
    audit_event_auth_password_reset_throttled: "请求重置密码；次数过多",
    audit_event_auth_password_reset_completed: "通过重置或恢复链接设置密码",
    audit_event_auth_email_verification_requested: "请求邮箱验证链接",
    audit_event_auth_email_verification_email_sent: "发送邮箱验证链接",
    audit_event_auth_email_verification_email_failed: "发送邮箱验证链接",
    audit_event_auth_email_verified: "邮箱地址已验证",
    audit_event_auth_email_change_requested: "请求更改邮箱地址",
    audit_event_auth_email_change_email_sent: "向新邮箱地址发送通知",
    audit_event_auth_email_change_email_failed: "向新邮箱地址发送通知",
    audit_event_auth_email_change_notice_sent: "向原邮箱地址发送通知",
    audit_event_auth_email_change_notice_failed: "向原邮箱地址发送通知",
    audit_event_auth_email_changed: "邮箱地址已更改",
    audit_event_auth_email_change_cancelled: "邮箱地址更改已取消",
    audit_event_auth_refresh_rotated: "应用保持登录",
    audit_event_auth_refresh_theft_detected: "重用旧的应用登录凭证；应用已登出",
    audit_event_auth_session_revoked: "注销了一个会话",
    audit_event_auth_sessions_revoked: "注销了多个会话",
    audit_event_auth_consent_granted: "允许应用使用账户",
    audit_event_auth_consent_revoked: "撤销应用使用账户的许可",
    audit_event_auth_mfa_factor_added: "添加双重认证方式",
    audit_event_auth_mfa_factor_removed: "移除双重认证方式",
    audit_event_auth_mfa_factor_renamed: "通行密钥已重命名",
    audit_event_auth_step_up_success: "确认身份",
    audit_event_auth_step_up_failure: "确认身份",
    audit_event_auth_step_up_session_revoked: "确认身份；多次失败后已登出",
    audit_event_auth_step_up_federated_refused: "通过身份提供方确认身份",
    audit_event_auth_federation_signin_success: "通过身份提供方登录",
    audit_event_auth_federation_provisioned: "首次通过身份提供方登录；账户已创建",
    audit_event_auth_federation_mfa_required: "身份提供方已接受；要求双重认证",
    audit_event_auth_federation_mfa_success: "身份提供方之后的双重认证",
    audit_event_auth_federation_mfa_rejected: "身份提供方之后的双重认证",
    audit_event_auth_federation_mfa_exhausted: "身份提供方之后的双重认证；次数过多",
    audit_event_auth_federation_mfa_invalidated: "身份提供方之后的双重认证；已失效",
    audit_event_auth_federation_signin_denied: "通过身份提供方登录",
    audit_event_auth_federation_signin_upstream_failure: "为登录联系身份提供方",
    audit_event_auth_federation_takeover_blocked: "通过身份提供方登录，邮箱地址与另一账户相符",
    audit_event_auth_federation_link_required: "通过身份提供方登录，尚未关联账户",
    audit_event_auth_smtp_config_changed: "邮件服务器设置已更改",
    audit_event_auth_tokens_ended_at_upgrade: "升级结束了旧版应用登录",
    audit_event_user_create: "用户已创建",
    audit_event_user_disable: "用户已禁用",
    audit_event_user_enable: "用户已启用",
    audit_event_user_delete: "用户已删除",
    audit_event_user_role_change: "用户角色已更改",
    audit_event_user_display_name_change: "用户显示名称已更改",
    audit_event_user_language_change: "用户语言已更改",
    audit_event_user_username_change: "用户名已更改",
    audit_event_user_username_release: "用户名重新可用",
    audit_event_user_email_change_requested: "请求更改用户的邮箱地址",
    audit_event_user_email_change_cancelled: "用户的邮箱地址更改已取消",
    audit_event_user_recovery_link_issued: "恢复链接已发出",
    audit_event_mfa_admin_reset: "移除用户的全部双重认证方式",
    audit_event_admin_user_unlock: "账户已解锁",
    audit_event_client_create: "应用已创建",
    audit_event_client_update: "应用的名称或重定向URI已更改",
    audit_event_client_update_form: "应用的授权范围、登出URI或同意设置已更改",
    audit_event_client_disable: "应用已禁用",
    audit_event_client_enable: "应用已启用",
    audit_event_client_delete: "应用已删除",
    audit_event_client_rotate_secret: "应用的密钥已更新",
    audit_event_client_dev_secret_set: "开发模式设置了应用的密钥",
    audit_event_client_app_identity_changed: "应用的链接已更改",
    audit_event_client_scope_list_made_explicit: "升级补全了应用的空授权范围列表",
    audit_event_client_dynamic_register: "应用自行注册",
    audit_event_client_registration_token_created: "应用注册令牌已发出",
    audit_event_client_registration_token_revoked: "应用注册令牌已撤销",
    audit_event_signing_key_rotate: "新签名密钥已创建",
    audit_event_signing_key_delete: "签名密钥已删除",
    audit_event_admin_master_key_resealed: "以新主密钥重新封存存储的密钥材料",
    audit_event_admin_master_key_rotated: "主密钥轮换已完成",
    audit_event_admin_master_key_backup_removed: "旧主密钥的备份已删除",
    audit_event_admin_master_key_backup_renewed: "延长旧主密钥备份的保留期限",
    audit_event_admin_setup_completed: "首位管理员已创建",
    audit_event_settings_pending_change_created: "设置更改等待确认",
    audit_event_settings_pending_change_applied: "设置更改已确认",
    audit_event_settings_pending_change_cancelled: "设置更改已取消",
    audit_event_settings_pending_change_binding_failed: "确认设置更改",
    audit_event_settings_default_language_changed: "默认语言已更改",
    audit_event_settings_hibp_mode_changed: "密码泄露检查设置已更改",
    audit_event_settings_idle_timeout_changed: "闲置登出时间已更改",
    audit_event_settings_max_sessions_changed: "会话数量上限已更改",
    audit_event_settings_metrics_token_rotated: "指标令牌已更新",
    audit_event_settings_password_min_len_changed: "密码最小长度已更改",
    audit_event_federation_provider_created: "从配置文件添加联合身份提供方",
    audit_event_federation_provider_policy_updated: "从配置文件替换联合身份提供方的设置；提供方已停用",
    audit_event_federation_provider_removed_from_configuration: "联合身份提供方已停用；已从配置文件移除",
    audit_event_federation_provider_display_name_changed: "联合身份提供方的名称已更改",
    audit_event_federation_provider_enabled: "联合身份提供方已启用",
    audit_event_federation_provider_disabled: "联合身份提供方已停用",
    audit_event_federation_provider_deleted: "联合身份提供方已删除",
    audit_event_federation_link_deleted: "用户与身份提供方的关联已解除",
    audit_event_audit_chain_verification_failed: "审计日志校验",
    audit_event_oauth2_exchange_code_user_revoked: "为已禁用或已删除账户进行的应用登录",
    audit_event_token_introspect: "应用查询令牌是否有效",
    audit_event_token_revoke: "应用终止了令牌",
    audit_event_user_create_warned_hibp: "用户已创建；密码存在于泄露数据中",
    audit_event_user_reset_password: "管理员设置了密码",
    audit_event_mfa_disable: "身份验证器应用已移除",
    audit_event_webauthn_credential_delete: "通行密钥已移除",
    audit_event_setup_create_initial_admin: "首位管理员已创建",
    audit_event_federation_provider_allowed_origins_changed: "联合身份提供方的允许来源已更改",
    audit_event_auth_sessions_bulk_revoke_self: "注销了其他所有会话",
    audit_event_settings_first_run_opened: "打开了首次运行设置",

    // 帮助，第二层：按需显示 (RFC 149 §3 / Q3 §1)
    help_learn_more: "了解更多",
    help_about_rotation: "关于轮换",
    help_rotation_body: |minutes| {
        format!(
            "轮换会创建一个新密钥，它会立即发布到 JWKS，但在{minutes}分钟内不会用于签名，以便依赖方先取到它。在此之前仍由当前密钥签名，之后它退役并保留在 JWKS 中，因此由它签名的令牌仍可验证。请在退役密钥签名的所有令牌都过期后再删除它（自停止签名起，经过访问令牌与 ID 令牌有效期中较长的一个，两者均在配置的 [tokens] 中设定）——过早删除会使这些令牌在所有应用中验证失败。"
        )
    },
    help_about_session_limits: "关于会话限制",
    help_session_limits_body: "空闲超时会在会话闲置达到此时长后将其结束；设为 0 可禁用。并发会话上限会在某人持有的活动会话数超过此值时，优先淘汰最旧的会话；设为 0 可禁用该上限。",
    help_about_lockout: "关于锁定",
    help_lockout_body: "连续登录失败会使账户被锁定逐步变长的时间，但不会超过此值，因此反复失败也不会造成永久锁定。管理员可使用「sui-id admin user unlock」立即解除锁定。",
    help_about_min_length: "关于最小长度",
    help_min_length_body: "每个新密码——无论是在创建账户、重置密码，还是自助修改密码时设置——都必须达到此字符数。该值最高可提高到 128，且不能低于 12；在开发模式下，无论此设置如何，始终为 8。",
    help_about_two_step: "关于双重认证",
    help_two_step_body: "双重认证（身份验证器应用或通行密钥）由本人在自己的账户页面开启，而不是在此处作为服务器级别的开关设置。注册时签发的恢复代码可在丢失第二因素时用于登录。",
    help_about_smtp_tls: "关于 SMTP 与 TLS",
    help_smtp_tls_body: "STARTTLS（587）以明文开始并升级为 TLS；隐式 TLS（465）从第一个字节起就是加密的。sui-id 从此地址发送两类邮件：密码重置链接，以及密码已更改的通知。",
    help_about_requires_review: "关于「需要审核」",
    help_requires_review_body: "提供方在通过检查并被启用之前一直处于「待审核」：刚添加时、信任策略更改后、被停用后都是如此。「检查并启用」会运行全部检查，只有全部通过才会启用。「仅检查」运行相同的检查，不做任何更改。",
    help_about_chain_check: "关于链校验",
    help_chain_check_body: "每一行的哈希由该行内容和上一行的哈希计算得出，因此各行连成一条链。此检查重新计算最近各行的链接，并报告第一个不匹配的行，从而发现在 sui-id 之外被修改或删除的行。但它无法防范能够写入数据库的人：他们可以重新计算被修改行之后的所有链接。",
    help_about_storage_paths: "关于存储路径",
    help_storage_paths_body: "数据库保存所有账户和设置，其中的机密由主密钥解密：设置了 SUI_ID_MASTER_KEY 时从中读取，否则从此处显示的密钥文件读取。请使用 sui-id backup create 备份：它在服务器运行时也能得到一致的副本，并包含密钥文件，因此在备份离开本机之前请加上 --encrypt。没有密钥的数据库文件副本会丢失其中的所有机密。",
    help_about_redirect_uri: "什么是 Redirect URI",
    help_redirect_uri_body: "登录后，sui-id 只会把用户带回此处登记的地址。地址通常要求完全匹配，唯一例外是公开应用自身的回环地址，其端口号可以不同。请为应用接收登录结果的每一个位置各添加一条，例如正式站点和测试站点。",
    help_about_additional_scopes: "关于附加权限范围",
    help_additional_scopes_body: "只填写你自己的 API 会检查的权限范围。sui-id 本身不会解释这些值，只会把它们包含在应用收到的访问令牌中。",

    // Admin: 仪表盘 (RFC 029)
    dashboard_title: "仪表盘",
    dashboard_lede: "系统概览和近期活动。",
    dashboard_stat_users: "用户",
    dashboard_stat_clients: "应用",
    dashboard_stat_sessions: "活跃会话",
    dashboard_stat_service_status: "服务状态",
    dashboard_stat_service_ok: "运行中",
    dashboard_activity_title: "登录活动",
    dashboard_activity_period: "时间范围",
    // Dashboard extensions (RFC 051)
    dashboard_greeting: |u| format!("您好，{u}。"),
    dashboard_aria_stats: "统计",
    dashboard_aria_action_required: "需要操作员处理",
    dashboard_action_required_title: "需要处理",
    dashboard_activity_success: "成功",
    dashboard_activity_failure: "失败",
    dashboard_activity_hover_hint: "悬停查看每个时间段的详细信息。",
    dashboard_oidc_endpoint_discovery: "Discovery",
    dashboard_oidc_endpoint_jwks: "JWKS",
    dashboard_sparkline_aria: "登录活动迷你图",
    dashboard_sparkline_tooltip: |label, success, failure| {
        format!("{label} : 成功 {success} / 失败 {failure}")
    },

    // 仪表盘：操作员提示 (RFC 031)
    dashboard_warn_smtp: "密码重置邮件已禁用，请在 系统 → 邮件 中配置 SMTP。",
    dashboard_warn_hibp: "密码泄露检查已关闭。可在以下位置开启：",
    dashboard_warn_cookie_insecure: "Cookie Secure 标志已关闭。生产环境请在配置文件的 [server] 中设置 cookie_secure = true。",
    dashboard_warn_console_no_factor: |n| {
        format!(
            "有 {n} 个管理员或审计员账户未设置双重认证。他们可以登录，但在设置之前无法使用管理控制台。"
        )
    },
    dashboard_warn_old_signing_key: |age| format!("最早的签名密钥已存在{age}天 — 建议轮换。"),
    dashboard_warn_outbox_stuck: |n| format!("{n}封邮件已排队超过一小时。"),
    dashboard_range_24h: "过去 24 小时",
    dashboard_range_7d: "过去 7 天",
    dashboard_range_30d: "过去 30 天",
    settings_email_test_passed: "SMTP 连接测试成功。",
    settings_email_test_failed: |e| format!("SMTP 连接测试失败：{e}"),
    settings_email_saved: "邮件设置已保存。",
    dashboard_warn_pending_resets: |n| format!("{n}个未使用的密码重置链接。"),
    dashboard_gs_title: "快速入门",
    dashboard_gs_done: "快速入门：已完成",
    dashboard_gs_step1: "保护您的管理员账户",
    dashboard_gs_step2: "设置邮件（密码重置和找回账户需要）",
    dashboard_gs_step3: "添加您的第一个应用",
    dashboard_gs_step4: "查看登录和会话设置",
    dashboard_gs_step5: "添加联合登录提供方",
    dashboard_gs_status_done: "已完成",
    dashboard_gs_status_recommended: "推荐",
    dashboard_gs_status_optional: "可选",
    dashboard_warn_backup_overdue: |review_at, custody_reference| {
        format!(
            "保留的轮换前主密钥备份已超过其审查日期（{review_at}），保管参考为 {custody_reference:?}。请使用 `sui-id admin master-key backup remove`（在已停用或已重新加密后）或 `sui-id admin master-key backup renew` 处理。"
        )
    },
    dashboard_warn_federation_requires_review: |n| {
        format!("有 {n} 个联合登录提供方在启用前需要审核。")
    },

    // Admin: 用户管理 (RFC 029)
    users_title: "用户管理",
    users_lede: "创建和管理用户账户。",
    users_create_section: "添加新用户",
    users_create_button: "创建用户",
    users_table_section: "用户列表",
    users_table_th_status: "状态",
    users_table_th_mfa: "双重认证",
    users_is_admin_label: "授予管理员权限",
    // Users extensions (RFC 051)
    users_count_caption: |from, to, total| format!("共 {total} 名中，显示第 {from}–{to} 名。"),
    users_label_username: "用户名",
    users_label_display_name: "显示名（可选）",
    users_label_email: "邮箱地址（可选）",
    users_create_password_note: "此处不设置密码。创建账户后，您将签发一个恢复链接，用户打开该链接时自行设置密码。",

    // Admin: 客户端管理 (RFC 029)
    // Admin: 客户端编辑 (RFC 051)
    client_edit_title: "编辑应用",
    client_edit_basic_section: "基本信息",
    client_edit_basic_note: "Client ID、类型（confidential/public）和 client secret 在创建时固定。如需修改，请删除后重新注册。",
    client_edit_lapsed_notice: "保存前您的身份确认已过期。",
    client_create_lapsed_notice: "创建此应用前您的身份确认已过期。",
    step_up_confirm_link_label: "确认身份",
    step_up_confirm_link_suffix: |button| {
        format!("，在新标签页中操作，完成后返回此页并点击「{button}」。")
    },
    client_edit_new_secret_label: "新的 client secret（仅此页面显示一次）：",
    client_rotate_secret_button: "轮换密钥",
    client_edit_label_client_id: "Client ID",
    client_edit_label_kind: "类型",
    client_edit_label_status: "状态",
    client_edit_label_created_at: "创建时间",
    client_edit_label_updated_at: "最近更改",

    // Admin: 客户端管理 (RFC 029)
    clients_title: "应用管理",
    clients_lede: "注册和管理 OIDC 应用。",
    clients_create_section: "添加应用",
    clients_table_section: "已注册应用",
    clients_secret_once_banner: "客户端密钥仅显示一次，请立即保存到安全位置。",
    clients_table_th_name: "名称",
    clients_table_th_kind: "类型",
    clients_table_th_status: "状态",
    clients_single_realm_note: "sui-id 是单域 IdP，所有用户均可访问所有应用。权限范围限制应用可请求的信息，而非限制哪些用户可以登录。",
    clients_disable_button: "停用",
    clients_enable_button: "启用",
    // Clients page extensions (RFC 051)
    clients_table_th_client_id: "Client ID",
    clients_count_caption: |from, to, total| format!("共 {total} 个中，显示第 {from}–{to} 个。"),
    clients_label_app_name: "应用名称",
    clients_label_confidential_checkbox: "Confidential client（发放 client secret）",
    clients_button_register: "注册",

    // Clients page: application-identity links (RFC 140 stage 1)
    clients_label_homepage_uri: "主页 URL（可选）",
    clients_label_privacy_policy_uri: "隐私政策 URL（可选）",
    clients_label_tos_uri: "服务条款 URL（可选）",

    // The app form (RFC 149 Q4)
    clients_section_about: "关于此应用",
    clients_section_redirect_uris: "登录后返回的位置",
    clients_label_post_logout_uris: "Post-logout redirect URIs（可选）",
    clients_section_scopes: "应用可以请求的信息",
    clients_uri_redirect_label: |n| format!("Redirect URI {n}"),
    clients_uri_post_logout_label: |n| format!("Post-logout URI {n}"),
    clients_uri_redirect_label_template: "Redirect URI {n}",
    clients_uri_post_logout_label_template: "Post-logout URI {n}",
    clients_uri_empty_suffix: "（未填写）",
    clients_button_add_another: "再添加一个",
    clients_button_remove: "删除",
    clients_scope_openid_desc: "必需：让应用识别该用户。",
    clients_scope_profile_desc: "用户的姓名和显示名称。",
    clients_scope_email_desc: "用户的邮箱地址，以及是否已验证。",
    clients_scope_offline_access_desc: "让应用无需再次请求即可保持登录状态（刷新令牌）。",
    clients_label_additional_scopes: "附加权限范围",
    clients_hint_additional_scopes: "仅用于你自己的 API 会检查的权限范围，以空格分隔。",
    clients_error_additional_scope_syntax: |tok| format!("“{tok}”不是合法的权限范围令牌。"),
    clients_error_additional_scope_is_standard: |standard| {
        format!("“{standard}”已有对应的复选框，请在上方勾选它。")
    },
    clients_error_additional_scope_near_miss: |typed, standard| {
        format!("“{typed}”看起来像标准权限范围“{standard}”。请在上方勾选 {standard}，或检查拼写。")
    },
    clients_error_name_required: "名称不能为空。",
    clients_error_redirect_uri_not_url: "不是合法的 URL。",
    clients_error_redirect_uri_scheme: "必须以 https:// 开头（http:// 仅在测试时允许用于 localhost、127.0.0.1 或 ::1）。",
    clients_error_redirect_uri_fragment: "不能包含 # 片段。",

    // Admin: 审计日志 (RFC 029)
    audit_lede: "管理操作历史（最新在前）。",

    // 审计日志增强 (RFC 033)
    audit_chain_ok: "审计链完整性正常。",
    audit_chain_broken: "审计链完整性检查失败，请立即调查。",
    audit_filter_label: "按事件筛选",
    audit_filter_hint: "例如：auth.login",
    audit_export_csv: "导出 CSV",
    // Audit log extensions (RFC 051)
    audit_entry_count_caption: |total, per_page| {
        format!("共 {total} 条匹配记录（每页最多显示 {per_page} 条）。")
    },
    pager_previous: "← 上一页",
    pager_next: "下一页 →",
    audit_filter_button: "筛选",
    audit_chain_broken_note: |seq| format!("在 seq={seq} 处检测到不一致，请立即调查。"),
    audit_chain_ok_note: |checked, legacy| {
        format!("已检查最近 {checked} 行。遗留（v0.17 之前）未哈希行：{legacy}")
    },
    // 审计链：无法验证的结果 (RFC 121)
    audit_chain_could_not_verify: "无法验证审计链。",
    audit_chain_could_not_verify_note: |detail| {
        format!(
            "检查本身未能完成（{detail}）。这与「未发现问题」不同——请先调查原因，不要将其视为任何一种结论。"
        )
    },

    // Admin: 签名密钥 (RFC 029)
    signing_keys_title: "签名密钥",
    signing_keys_lede: "用于签发 JWT 的 Ed25519 密钥管理。",
    signing_keys_rotate_section: "密钥轮换",
    signing_keys_rotate_button: "轮换签名密钥",
    signing_keys_table_section: "所有密钥",
    signing_keys_th_algorithm: "算法",
    signing_keys_th_status: "状态",
    signing_keys_th_created: "创建时间",
    signing_keys_th_moment: "时间",
    signing_keys_in_use_badge: "（使用中）",
    signing_keys_publishing_badge: "发布中",
    // Signing keys extensions (RFC 051)
    signing_keys_count_caption: |n| format!("已登记 {n} 个。"),
    signing_keys_th_key_id: "Key ID",

    // 危险操作确认页面 (RFC 030)
    confirm_cancel: "取消",
    badge_recoverable: "可恢复",
    badge_not_recoverable: "不可恢复",
    confirm_disable_title: "禁用用户？",
    confirm_disable_impact: "此用户将无法登录，直到重新启用为止。",
    confirm_disable_reversibility: "可从用户列表中撤销此操作。",
    confirm_disable_button: "禁用用户",
    confirm_enable_title: "重新启用用户？",
    confirm_enable_button: "启用用户",
    confirm_delete_user_title: "删除用户？",
    confirm_delete_user_impact: "此用户将从用户列表中永久删除，审计历史记录将予以保留。",
    confirm_delete_user_reversibility: "无法通过管理控制台撤销此操作。",
    confirm_delete_user_button: "删除用户",
    confirm_role_change_title: "更改此用户的角色？",
    confirm_role_change_impact_to_admin: "拥有完整的管理权限：可以读取和更改所有管理功能，包括其他账户的角色。",
    confirm_role_change_impact_to_auditor: "对所有管理功能(包括审计日志)仅有只读访问权限,无法更改任何内容。",
    confirm_role_change_impact_to_user: "仅有自助服务访问权限,将失去包括审计日志在内的所有管理功能。",
    confirm_role_change_button: "更改角色",
    confirm_role_change_target_no_factor: |username| {
        format!("{username} 尚未设置双重认证。设置后即可使用管理控制台。")
    },
    confirm_reset_mfa_title: "重置双重认证？",
    confirm_reset_mfa_impact: "该用户的 TOTP 认证器和所有通行密钥将被删除，下次登录时需要重新注册。",
    confirm_reset_mfa_reversibility: "操作后用户可重新注册。",
    confirm_reset_mfa_button: "重置双重认证",
    confirm_delete_client_title: "删除应用？",
    confirm_delete_client_impact: "此应用将被永久删除，颁发给它的所有活跃会话和刷新令牌将被撤销。",
    confirm_delete_client_reversibility: "此操作无法撤销。",
    confirm_delete_client_button: "删除应用",
    confirm_disable_client_title: "停用此应用？",
    confirm_disable_client_impact: "停用会撤销此应用的刷新令牌；在重新启用之前，任何人都无法通过此应用登录。已颁发的访问令牌在过期前仍然有效。",
    confirm_disable_client_reversibility: "可以重新启用该应用，但被撤销的刷新令牌不会恢复。",
    confirm_disable_client_button: "停用应用",
    confirm_enable_client_title: "启用此应用？",
    confirm_enable_client_impact: "人们可以通过此应用登录。如果该应用在停用期间有刷新令牌被撤销，启用并不会恢复这些令牌。",
    confirm_enable_client_button: "启用应用",
    confirm_enable_client_redirects: |uris| format!("此应用会将用户发送到：{uris}"),
    confirm_rotate_client_secret_title: "轮换此应用的密钥？",
    confirm_rotate_client_secret_impact: "将签发新密钥。当前密钥会立即失效——请同步更新应用的配置。",
    confirm_rotate_client_secret_reversibility: "此操作无法撤销，旧密钥将不再可用。",
    confirm_rotate_client_secret_button: "轮换密钥",
    confirm_delete_signing_key_title: "删除签名密钥？",
    confirm_delete_signing_key_impact: "由此密钥签名且尚未过期的令牌将立即验证失败。",
    confirm_delete_signing_key_valid_until: |at| {
        format!("此密钥签名的令牌可能在 {at} 之前仍然有效。")
    },
    confirm_delete_signing_key_reversibility: "此操作无法撤销，请仅在所有令牌均已过期后删除。",
    confirm_delete_signing_key_button: "删除签名密钥",
    error_403_auditor_title: "只读访问",
    error_403_auditor_body: "您的账户具有只读（审计员）访问权限。此操作需要管理员权限。",
    error_403_title: "拒绝访问",
    error_403_body: "您没有权限查看此页面。",
    error_403_cross_site_body: "此表单是从其他网站提交的，因此 sui-id 未执行任何操作。如果这是您想要的操作，请打开 sui-id 并在其中执行。",
    client_detail_readonly_title: "应用详情",
    confirm_rotate_signing_key_title: "轮换签名密钥",
    confirm_rotate_signing_key_impact: "将颁发新的签名密钥。使用旧密钥签名的现有令牌在过期前仍然有效。",
    confirm_rotate_signing_key_count_suffix: |_n| "个有效签名密钥将被停用。".to_owned(),
    confirm_rotate_signing_key_count_zero: "没有需要停用的有效签名密钥。",
    confirm_rotate_signing_key_reversibility: "此操作无法撤销。旧密钥将被停用。",
    confirm_rotate_signing_key_button: "轮换密钥",
    confirm_email_settings_title: "确认邮件设置",
    confirm_email_settings_impact: "以下设置将被保存：",
    confirm_email_settings_button: "保存设置",
    confirm_email_settings_server_label: "服务器",
    confirm_email_settings_encryption_label: "加密方式",
    confirm_email_settings_username_label: "用户名",
    confirm_email_settings_sender_label: "发件人",
    confirm_email_settings_mail_label: "邮件",
    confirm_email_settings_tls_implicit: "隐式 TLS",
    confirm_email_settings_tls_starttls: "STARTTLS",
    confirm_email_settings_no_username: "无",
    confirm_email_settings_enabled: "启用",
    confirm_email_settings_disabled: "禁用",
    confirm_email_settings_new_password: "新密码将被保存。",
    confirm_email_settings_keeps_password: "已保存的密码保持不变，sui-id 会将其发送到此服务器。",
    confirm_email_settings_keeps_password_no_send: "已保存的密码保持不变。",
    confirm_email_settings_no_password: "没有已保存的密码。",
    confirm_email_settings_unusable_notice: "此确认已过期或已被使用。下面的表单显示当前生效的设置。如果您的更改不在其中，请重新输入。",
    login_title_admin: "登录以管理 sui-id",
    login_body_admin: "请使用管理员或审计员账户。",
    login_title_self_service: "登录以管理您的安全设置",
    login_body_self_service: "管理双重认证、通行密钥、会话和密码。",
    login_body_oidc: "sui-id 将为此应用程序验证您的身份。",
    theme_noscript_note: "主题跟随设备设置。",
    empty_users: "暂无用户。",
    empty_users_cta: "创建第一个用户",
    empty_clients: "暂无已注册的应用程序。",
    empty_clients_cta: "注册第一个应用程序",
    empty_signing_keys: "未找到签名密钥。这不应该发生 -- 设置完成后会自动创建一个。",
    empty_signing_keys_cta: "签名密钥轮换",
    empty_audit: "暂无审计事件。",
    empty_audit_no_match: "没有匹配的审计事件。",
    error_summary_heading: "请修正以下问题：",
    dynamic_reg_token_issued_flash: "注册令牌已签发。",
    dynamic_reg_token_revoked_flash: "注册令牌已撤销。",
    dynamic_reg_registered_flash: "应用注册成功。",
    dynamic_reg_token_invalid: "注册令牌无效、已耗尽或已过期。",
    dynamic_reg_token_expired: "注册令牌已过期。",
    scope_catalog_created_flash: "范围已创建。",
    scope_catalog_deleted_flash: "范围已删除。",
    button_edit: "编辑",
    button_view_detail: "查看详情",

    // Admin: 用户详情 (RFC 035)
    user_detail_back: "← 返回用户列表",
    user_detail_auth_section: "认证",
    user_detail_totp_label: "认证器应用 (TOTP)：",
    user_detail_passkeys_label: "通行密钥：",
    user_detail_sessions_section: "活跃会话",
    user_detail_sessions_th_started: "开始时间",
    user_detail_sessions_th_expires: "过期时间",
    user_detail_sessions_th_factors: "认证因素",
    user_detail_activity_section: "近期活动",
    user_detail_activity_caption: |n| format!("显示最新 {n} 条。"),
    user_detail_danger_zone_body: "这些操作会影响此用户的访问权限，可能无法撤销。每项操作都需要确认步骤。",
    role_admin: "管理员",
    role_auditor: "审计员",
    role_user: "用户",
    user_detail_role_section: "访问角色",
    user_detail_role_change: "更改角色",
    user_detail_role_saved: "角色已更新。",
    user_detail_role_last_admin: "此人是唯一能够登录的管理员，因此无法更改权限。请先将其他人设为管理员，或启用一个已停用的管理员。",
    user_detail_identity_section: "身份信息",
    user_detail_display_name_label: "显示名称",
    user_detail_language_label: "语言",
    user_detail_display_name_ldap_note: "此人的姓名和电子邮件来自目录，每次登录时都会更新。请在目录中修改。",
    user_detail_language_no_preference: "未设置偏好",
    user_detail_identity_partial_failure: "显示名称已保存，但语言更改失败。请检查此页面的当前值后重试。",
    user_detail_rename_link: "重命名…",
    rename_page_title: "重命名此用户的登录名",
    rename_new_username_label: "新用户名",
    rename_note_old_name_stops: "旧名称将立即失效。请告知此人其新的登录名。",
    rename_note_apps_receive_new_name: "已获得 profile 作用域的应用程序将收到新名称。",
    help_about_rename_methods: "关于身份验证器应用和通行密钥",
    help_rename_methods_body: "身份验证器应用和通行密钥会继续显示旧名称，并仍可正常使用。",
    rename_submit_button: "重命名",
    rename_reserved_error: "该名称之前已被使用，目前已保留。管理员可以从「用户 → 已保留的用户名」释放该名称。",
    username_in_use_error: "该名称已被使用。",
    rename_empty_error: "请输入名称。",

    // Admin email change (RFC 101 series 2, R5; RFC 150 §3)
    user_detail_email_change_link: "更改邮箱",
    user_detail_email_change_unavailable_smtp_off: "更改此地址前，请先在 系统 → 邮件 中配置邮件发送。",
    user_detail_email_pending_change: |new_address, expires| {
        format!("正在等待确认更改为 {new_address}，截止 {expires}")
    },
    user_detail_email_pending_cancel_button: "取消",
    admin_email_change_form_title: "更改此用户的邮箱地址",
    admin_email_change_form_label: "新邮箱地址",
    admin_email_change_form_button: "继续",
    admin_email_change_confirm_title: "确认此更改",
    admin_email_change_confirm_lede: |new_address, username, current| {
        format!(
            "确认链接将发送到 {new_address}。只有当 {username} 在登录状态下打开该链接时，地址才会更改。在此之前，{current} 仍然有效。"
        )
    },
    admin_email_change_confirm_no_current: |new_address, username| {
        format!(
            "确认链接将发送到 {new_address}。只有当 {username} 在登录状态下打开该链接时，地址才会更改。"
        )
    },
    admin_email_change_confirm_button: "发送确认链接",
    admin_email_change_confirm_cancel: "取消",
    admin_email_change_cannot_sign_in_notice: |username| {
        format!("如果 {username} 无法登录，请先为其发行恢复链接。")
    },
    admin_email_change_refused_directory: |username| {
        format!("{username} 的地址由目录管理，无法在此处验证。")
    },
    admin_email_change_refused_same_address: |username| format!("这已经是 {username} 的地址。"),
    admin_email_change_refused_smtp_off: |username| {
        format!(
            "更改 {username} 的邮箱需要发送确认邮件，但此服务器未配置邮件发送。请先在 系统 → 邮件 中配置。"
        )
    },
    user_detail_email_change_recovery_link: "发行恢复链接",
    user_detail_email_change_sent_flash: "确认链接已发送。变更将在对方确认后生效。",
    user_detail_email_change_cancelled_flash: "已取消待确认的邮箱更改。",
    user_detail_email_change_mail_failed_flash: "确认链接发送失败，因此没有待处理的更改。请检查邮件设置后重试。",

    nav_retired_names_link: "已保留的用户名",
    retired_names_page_title: "已保留的用户名",
    retired_names_empty: "目前没有已保留的用户名。",
    retired_names_th_username: "用户名",
    retired_names_th_last_holder: "最后持有者",
    retired_names_th_retired_at: "保留时间",
    retired_names_release_link: "释放…",
    release_confirm_title: "释放此用户名",
    release_confirm_last_holder_label: "最后持有者",
    release_confirm_retired_at_label: "保留时间",
    release_confirm_warning_external: "sui-id 之外仍引用此名称的任何内容，之后都会指向下一个获得该名称的人。",
    release_confirm_warning_app_keys: "以用户名作为账户标识的应用会把下一位持有者当作原持有者。",
    release_confirm_button: "释放",

    // 设置页面分区键
    settings_page_title_template: "设置",
    settings_setup_moved_notice: "设置已完成。此设置请在此处更改。",
    settings_basic_description: "查看当前有效配置。如需修改，请编辑 sui-id.toml 并重启。",
    // Settings: Basic extensions (RFC 051)
    settings_basic_default_lang_hint: "当未设置用户偏好、未设置语言 Cookie，且浏览器的 Accept-Language 不匹配受支持的语言时，使用此值作为回退。适用于包括本控制台在内的每个页面。",
    settings_basic_kv_issuer: "Issuer",
    settings_basic_kv_listen: "监听地址",
    settings_basic_kv_cookie_secure: "Cookie Secure 标志",
    settings_basic_kv_trusted_proxies: "受信代理",
    settings_security_lede: "会话限制、安全响应头和 CORS。",
    settings_security_session_section: "会话限制",
    settings_security_session_lede: "空闲超时和每用户并发会话上限，均默认为 0（禁用），按需启用。",
    settings_security_idle_timeout_label: "空闲超时（秒）",
    settings_security_max_sessions_label: "每用户最大并发会话数",
    settings_security_lockout_section: "账户锁定",
    settings_security_headers_section: "安全响应头",
    // Settings: Security extensions (RFC 051)
    settings_security_idle_timeout_hint: "0 表示禁用。0 < N ≤ 2,592,000（= 30 天）。",
    settings_security_max_sessions_hint: "0 表示禁用。1 ≤ N ≤ 1000。超过时自动撤销最旧的会话（FIFO）。",
    settings_security_idle_timeout_confirm_title: "要弱化空闲会话超时吗?",
    settings_security_idle_timeout_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_idle_timeout_confirm_impact_to_off: |hours| {
        format!("空闲会话将不再被自动登出；会话将在登录 {hours} 小时后结束。")
    },
    settings_security_idle_timeout_confirm_impact_longer: "未被操作的会话将可用更长时间。",
    settings_security_idle_timeout_confirm_scope_note: "此设置适用于此后的所有会话，包括已经打开的会话。",
    settings_security_idle_timeout_confirm_button: "弱化并保存",
    settings_security_max_sessions_confirm_title: "要弱化并发会话数上限吗?",
    settings_security_max_sessions_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_max_sessions_confirm_impact_to_off: "不再有限制：单个账户可同时保持任意数量的会话处于开启状态。",
    settings_security_max_sessions_confirm_impact_higher: "单个账户可同时保持更多会话处于开启状态。",
    settings_security_max_sessions_confirm_scope_note: "此设置适用于此后的所有账户。",
    settings_security_max_sessions_confirm_button: "弱化并保存",
    settings_security_lockout_hint_1: "渐进式回退的上限值。失败累计时间不会超过该值。",
    settings_security_lockout_hint_2_pre: "管理员随时可通过 ",
    settings_security_lockout_hint_2_post: " 命令解锁。",
    settings_security_headers_perm_policy_label: "Permissions-Policy（最小）",
    settings_security_headers_hint: "所有管理页面均返回上述响应头。/oauth2/* 公开端点会按协议要求省略部分头。",
    settings_security_cors_token_label: "Token 端点的动态允许列表（已注册 redirect_uris 的来源）",
    settings_security_cors_public_label: "Discovery / JWKS / userinfo 公开允许（*）",
    settings_authentication_lede: "密码策略、多因素认证和 OAuth 2.1 / OIDC 令牌。",
    settings_auth_password_section: "密码",
    settings_auth_hibp_section: "密码泄露检查",
    settings_auth_hibp_off_label: "关闭",
    settings_auth_hibp_off_desc: "不检查；本服务器也不会发出任何请求。",
    settings_auth_hibp_warn_label: "警告（推荐）",
    settings_auth_hibp_warn_desc: "进行检查，命中时记录到审计日志，但仍接受该密码。",
    settings_auth_hibp_block_label: "阻止",
    settings_auth_hibp_block_desc: "拒绝在泄露数据中找到的密码。",
    settings_auth_hibp_dev_note: "开发模式启动时此项为关闭，因此本地试用不会向外部发出请求。在服务器重启之前，你仍可以在此修改它。",
    settings_auth_hibp_invalid: "无法识别的泄露检查模式。",
    settings_auth_hibp_confirm_title: "要降低密码泄露检查的强度吗？",
    settings_auth_hibp_confirm_identity: |old, new| format!("{old} → {new}"),
    settings_auth_hibp_confirm_impact_to_warn: "在泄露数据中找到的密码将被接受——仍会记录到审计日志，但不再被拒绝。",
    settings_auth_hibp_confirm_impact_to_off: "将完全不再与已知泄露数据进行比对。",
    settings_auth_hibp_confirm_scope_note: "此更改适用于此后设置的每一个密码，不会对已在使用的密码重新检查。",
    settings_auth_hibp_confirm_button: "降低并保存",
    settings_auth_password_min_len_confirm_title: "要降低密码最小长度吗?",
    settings_auth_password_min_len_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_auth_password_min_len_confirm_impact: |len| {
        format!("新密码最短可低至 {len} 个字符。现有密码不受影响。")
    },
    settings_auth_password_min_len_confirm_scope_note: "此设置适用于此后设置的所有密码，不会缩短或重新检查现有密码。",
    settings_auth_password_min_len_confirm_button: "降低并保存",
    settings_auth_mfa_section: "双重认证",
    settings_auth_oidc_section: "OIDC / 令牌设置",
    settings_logs_output_section: "日志输出",
    settings_logs_audit_section: "审计日志哈希链",
    settings_advanced_build_section: "构建信息",
    settings_advanced_storage_section: "存储",
    settings_advanced_record_counts: "记录数量",

    // OIDC 授权同意页面 (RFC 038)
    consent_title: "授权访问",
    consent_app_wants_access: "请求访问以下内容：",
    consent_scope_openid: "验证您的身份",
    consent_scope_profile: "您的个人资料（姓名、语言）",
    consent_scope_email: "您的邮箱地址",
    consent_scope_offline_access: "保持登录状态（刷新令牌）",
    consent_scope_openid_desc: "确认您的登录并提供唯一标识符。",
    consent_scope_profile_desc: "名称、首选语言和时区。",
    consent_scope_email_desc: "电子邮件地址及其验证状态。",
    consent_scope_offline_access_desc: "允许应用在您不在时代表您保持登录状态。",
    consent_approve: "允许",
    consent_deny: "拒绝",
    consent_legal_links_intro: "继续前，请查看:",
    consent_privacy_policy_link: "隐私政策",
    consent_tos_link: "服务条款",
    consent_policy_label: "同意策略",
    consent_policy_none: "无（跳过同意页面）",
    consent_policy_first_time: "仅首次询问",
    consent_policy_always: "每次询问",

    // RP 发起的退出登录确认 (RFC 097 stage 4 §2)
    logout_confirm_title: "退出 sui-id 登录？",
    logout_confirm_app_asked: "{app} 要求 sui-id 将您退出登录。",
    logout_confirm_signed_in_as: "您正以 {name} 身份登录。",
    logout_confirm_everywhere: "这会使您在所有设备上退出登录。",
    logout_confirm_submit: "退出登录",
    logout_confirm_stay_signed_in: "保持登录",

    // 设置: 页面标题 (RFC 039)
    settings_title_email: "设置 — 邮件",
    // 设置: 认证选项卡正文 (RFC 039)
    settings_auth_min_length_label: "最小长度",
    settings_auth_hash_algorithm_label: "哈希算法",
    settings_auth_mfa_totp: "TOTP（认证器应用）",
    settings_auth_mfa_passkey: "WebAuthn（通行密钥）",
    settings_auth_mfa_recovery_label: "每次注册的恢复码数量",
    settings_auth_access_token_ttl: "访问令牌有效期",
    settings_auth_id_token_ttl: "ID 令牌有效期",
    settings_auth_refresh_token_ttl: "刷新令牌有效期",
    settings_auth_refresh_rotate: "刷新令牌轮换",
    settings_auth_refresh_theft: "刷新令牌盗用检测（系列失效）",
    settings_auth_pkce_required: "强制 PKCE（所有客户端、所有流程）",
    // 设置: 日志选项卡正文 (RFC 039)
    settings_logs_recent_24h: "过去 24 小时的事件",
    settings_logs_chain_broken_note: "检测到哈希链不一致，请立即调查。",
    settings_logs_chain_ok_note: "哈希链完整性正常。",
    // 设置: 高级选项卡正文 (RFC 039)
    settings_advanced_version_label: "sui-id 版本",
    settings_advanced_schema_label: "数据库模式版本",
    settings_advanced_server_time_label: "服务器时间",
    settings_advanced_db_file_label: "数据库文件",
    settings_advanced_key_file_label: "主密钥文件",
    settings_advanced_manage_link: "管理 →",
    // 设置: 邮件选项卡正文 (RFC 039)
    settings_email_lede: "用于密码重置和更改通知邮件的 SMTP 设置。",
    settings_email_smtp_section: "SMTP 连接",
    settings_email_enable_label: "启用邮件发送",
    settings_email_host_label: "SMTP 主机",
    settings_email_port_label: "端口",
    settings_email_port_hint: "587（STARTTLS）或 465（隐式 TLS）较为常见。",
    settings_email_tls_label: "TLS 模式",
    settings_email_tls_implicit: "隐式 TLS（465）",
    settings_email_username_label: "用户名（可选）",
    settings_email_from_addr_label: "发件人地址",
    settings_email_from_name_label: "发件人显示名称（可选）",
    settings_email_base_url_label: "公开 Base URL",
    settings_email_test_button: "测试连接",
    settings_email_test_hint: "使用当前设置尝试连接 SMTP 服务器，不会发送邮件。",

    // 错误页面 (RFC 042)
    error_generic_lede: "无法处理该请求。",
    error_request_id_label: "请求 ID",
    error_back_home: "返回首页",

    // RFC 042
    error_internal_lede: "发生了问题，请联系服务器管理员。",

    // RFC 042
    error_too_many_requests_lede: "请稍候片刻后再试。",

    dashboard_recent_events_title: "最近的重要事件",

    dashboard_recent_events_empty: "暂无重要事件。",

    dashboard_recent_events_view_all: "查看全部 →",
    dashboard_recent_events_caption: |n| format!("显示最新 {n} 条。"),

    // /me/security 选项卡 (RFC 040)
    me_tab_overview: "概览",
    me_tab_password: "密码",
    me_tab_apps: "应用",
    me_apps_title: "已授权应用",
    me_apps_intro: "可以代表您登录的应用。您可以随时撤销访问权限。",
    me_apps_granted_on: "授权时间",
    me_apps_last_used: "上次使用",
    me_apps_never_used: "从未使用",
    me_apps_revoke_button: "撤销访问",
    me_apps_revoked: "访问已撤销。该应用需要再次请求权限。",
    me_apps_empty: "您尚未授权任何应用。",
    me_tab_mfa: "双重认证",
    me_tab_passkey: "通行密钥",
    me_tab_sessions: "会话",
    me_tab_language: "语言",
    me_overview_lede: "你的账户概览：双重认证、通行密钥、活动会话以及最近的活动记录。",
    me_overview_console_needs_factor: "管理控制台需要您账户的双重认证。请在下方使用认证器应用或通行密钥设置。",
    me_console_removal_warning: "删除后，再次使用管理控制台时将需要重新设置双重认证。",
    me_overview_section_status: "安全状态",
    me_overview_section_activity: "最近活动",
    me_overview_password_changed_notice: "密码已修改。",
    me_overview_activity_caption: |n| format!("显示最新 {n} 条。"),
    me_overview_label_mfa_totp: "双重认证（TOTP）",
    me_overview_label_passkeys: "通行密钥",
    me_overview_no_recent_events: "暂无最近活动记录。",

    // Account-page recovery event line (RFC 103 5b)
    me_overview_recovery_issued_by_admin: "管理员于 {date} 为您签发了账号恢复链接。",
    me_overview_recovery_issued_by_operator: "运维人员于 {date} 为您签发了账号恢复链接。",
    me_overview_recovery_completed_self: "您于 {date} 使用邮件中的链接重置了密码。",
    me_overview_recovery_completed_by_admin: "您的密码已于 {date} 使用管理员签发的链接重置。",
    me_overview_recovery_completed_by_operator: "您的密码已于 {date} 使用运维人员签发的链接重置。",
    me_overview_label_email: "邮箱地址",
    me_overview_email_state_verified: "已验证",
    me_overview_email_state_not_verified: "未验证",
    me_overview_email_state_directory: "由目录服务管理",
    me_overview_email_state_no_address: "此账户未设置邮箱地址",
    me_overview_email_send_link_button: "发送验证链接",
    me_overview_email_not_verified_smtp_on: "密码重置链接只会发送到已验证的邮箱地址。",
    me_overview_email_not_verified_smtp_off: "验证需要发送邮件，但此服务器未配置邮件发送。如需恢复账户，请联系管理员。",
    me_overview_email_not_verified_smtp_off_admin: "验证需要发送邮件，但此服务器未配置邮件发送。请在 系统 → 邮件 中配置。",
    me_overview_email_sent_flash: |address| format!("链接已发送至 {address}，24 小时内有效。"),
    me_overview_email_send_failed_flash: "链接发送失败，请稍后重试，或联系管理员。",
    me_overview_email_refused_outstanding_flash: |address| {
        format!(
            "已发送至 {address} 的链接仍然有效，请使用最新的一个。每个链接在发送后 24 小时过期，\
             过期后可以再次请求。"
        )
    },
    me_overview_email_already_verified_flash: "您的邮箱地址已经验证过了。",
    me_overview_email_refused_directory_flash: "此地址由目录管理，无法在此处验证。",
    me_overview_email_refused_own_account_flash: "不能对自己的账户发起管理员发起的更改。请改用您自己账户的安全设置。",
    me_overview_email_change_sent_flash: |new_address| format!("确认链接已发送到 {new_address}。"),
    me_overview_email_change_cancelled_flash: "已取消待确认的邮箱更改。",
    setup_welcome_lang_picker_label: "语言选择",
    me_passkey_lede: "已在你账户中注册的通行密钥——可在此添加或移除。",
    me_passkey_origin_warning: "通行密钥需要 HTTPS 或 localhost。",
    me_passkey_section_title: "已注册的通行密钥",
    me_passkey_button_rename: "重命名",
    me_passkey_nickname_label: "昵称",
    me_passkey_added_notice: "通行密钥已添加。",
    me_passkey_not_added_notice: "通行密钥未添加。您的认证器可能仍保留着它——如有需要可在那里将其移除——现在再次添加将会成功。",
    me_passkey_refused_notice: "通行密钥未添加。您的认证器可能仍保留着它；如有需要可在那里将其移除。请重试，或使用其他认证器。",
    me_language_title: "显示语言",
    me_language_lede: "设置您的首选语言。未设置时将使用浏览器设置或服务器默认值。",
    me_language_use_default: "系统默认（Cookie / Accept-Language）",
    me_language_saved_flash: "语言偏好已保存。",

    optional_reason_label: "原因（可选）",

    optional_reason_hint: "将记录在审计日志中，便于未来管理员了解背景。",

    // Administrator-issued recovery links (RFC 103)
    copy_noun_recovery_link: "恢复链接",
    copy_noun_recovery_token: "恢复令牌",
    confirm_recovery_link_title: "要签发账号恢复链接吗？",
    confirm_recovery_link_impact: "将创建一个一次性、有效期 30 分钟的链接。用户打开链接后自行设置密码；您不会看到也不会设置该密码。此用户之前的链接将失效。如果该用户设置了第二因素，登录时仍然需要。",
    confirm_recovery_link_reversibility: "链接交出后无法收回。签发另一个链接，或停用该用户，可使此链接失效。",
    confirm_recovery_link_button: "签发恢复链接",
    recovery_link_handover: "请通过能够确认对方身份的渠道交付链接，例如回拨到已登记的号码，或当面交付。切勿发送到请求者在同一请求中提供的地址或号码。请立即交付：链接 30 分钟后失效。",
    recovery_reason_label: "理由（必填）",
    recovery_reason_hint: "将记录在审计日志中。单行，最多 200 个字符。",
    recovery_link_issued_title: "恢复链接已签发",
    recovery_link_issued_once: "链接只显示这一次。请立即复制：离开此页面后将无法再次查看。",
    recovery_link_url_label: "链接",
    recovery_link_url_aria: "恢复链接",
    recovery_link_token_label: "令牌",
    recovery_link_token_hint: "如果邮件或聊天程序去掉了链接的片段（# 之后的部分），用户可以在重置页面粘贴此令牌。",
    recovery_link_token_aria: "恢复令牌",
    recovery_link_expires_label: "有效期至",
    recovery_link_invalidated_label: "已失效的先前链接",
    recovery_link_back: "返回用户",
    recovery_refused_title: "未签发恢复链接",
    recovery_refused_unchanged: "未做任何更改。",
    recovery_refused_reason_required: "必须填写理由。",
    recovery_refused_reason_too_long: "理由过长：最多 200 个字符，且最多 512 字节。",
    recovery_refused_reason_control: "理由不能包含换行或制表符等控制字符。",
    recovery_refused_target_unknown: "没有这个用户。",
    recovery_refused_target_self: "不能为自己的账号签发恢复链接。请在安全页面修改密码，或使用“忘记密码”页面。",
    recovery_refused_target_admin: "无法通过管理控制台恢复管理员账号。请让运维人员在主机上运行 sui-id admin issue-recovery-link。",
    recovery_refused_target_non_local: "此账号通过目录服务或上游提供方登录，其密码不在此处管理。",
    recovery_refused_target_federated: "此账号已关联联合身份提供方，通过该提供方登录，而非本地密码。请先取消关联，再在取消关联后签发恢复链接。",
    recovery_refused_target_disabled: "此用户已被停用。请先启用该账号。",
    recovery_refused_target_deleted: "此用户已被删除。",
    recovery_refused_throttled: "您在一小时内签发的恢复链接已达上限。请稍后再试。",

    // RFC 096-B2 S5：联合身份提供方管理页面。
    federation_providers_title: "联合身份提供方",
    federation_providers_lede: "查看每个上游身份提供方的状态，并启用或停用它。",
    federation_providers_th_name: "名称",
    federation_providers_th_issuer: "发行方",
    federation_providers_th_state: "状态",
    federation_providers_th_review: "审核状态",
    federation_providers_th_last_checked: "启用时的检查时间",
    federation_providers_th_linked_users: "已关联用户",
    federation_providers_state_enabled: "已启用",
    federation_providers_state_disabled: "已停用",
    federation_providers_review_validated: "已验证",
    federation_providers_review_requires_review: "待审核",
    federation_providers_never_checked: "—",
    federation_providers_linked_yes: "有",
    federation_providers_linked_no: "无",
    federation_providers_not_configured_note: "没有配置块指向此提供方。恢复配置并重启 sui-id 后即可重新启用，或者删除它。",
    federation_providers_check_and_enable_button: "检查并启用",
    federation_providers_check_only_button: "仅检查",
    federation_providers_disable_button: "停用",
    empty_federation_providers: "尚未配置任何联合身份提供方。在配置文件中添加一个，然后重启 sui-id。",
    empty_federation_providers_cta: "配置参考",
    federation_providers_enable_confirm_title: "检查并启用此联合身份提供方",
    federation_providers_enable_confirm_body: "sui-id 现在将联系上游，检查其发现文档和签名密钥，只有全部检查通过才会启用该提供方。",
    federation_providers_check_passed_flash: "所有检查均已通过。",
    federation_providers_disable_confirm_title: "停用此联合身份提供方",
    federation_providers_disable_confirm_body: "通过此提供方的联合登录将立即停止。正在进行中的登录会结束。用户的关联关系会保留。",
    federation_providers_enabled_flash: "已检查并启用该提供方。",
    federation_providers_disabled_flash: "该提供方已停用。",
    federation_providers_already_disabled_flash: "该提供方此前已停用。",
    fed_err_not_found: "此提供方已不存在。请重新加载列表。",
    fed_err_storage: "无法更新该提供方。请重试；如果问题持续，请查看服务器日志。",
    fed_err_not_disabled: "此提供方已启用。请先停用后再重新检查。",
    fed_err_delete_still_enabled: "此提供方仍处于启用状态。请先停用，然后再删除。",
    fed_err_not_in_configuration: "没有 [[federation_providers]] 配置块指向此提供方。请添加后重启 sui-id。",
    fed_err_policy_not_recorded: "此提供方的信任策略尚未记录。请重启 sui-id；如果问题持续，请查看服务器日志。",
    fed_err_transport: "无法连接上游身份提供方。请检查此主机的网络、DNS 和 CA 证书，并查看服务器日志。",
    fed_err_discovery: "上游的发现文档被拒绝。具体原因请查看服务器日志。",
    fed_err_jwks: "上游的签名密钥被拒绝，或没有可用的密钥。具体原因请查看服务器日志。",
    fed_err_auth_method_unsupported: "上游不接受此提供方的客户端认证方式。请核对 client_secret_env 与上游的客户端注册信息。",
    fed_err_no_common_algorithm: "上游没有使用此提供方接受的任何算法进行签名。请将其支持的算法添加到 id_token_algs 后重启 sui-id。",
    fed_err_changed_during_check: "检查运行期间该提供方发生了变化。请重新运行检查。",
    fed_err_changed_since_check: "检查完成后该提供方发生了变化。请重新运行。",
    fed_err_check_too_old: "该检查已超过 10 分钟。请重新运行。",
    fed_err_step_up_lapsed: "检查运行期间您的身份确认已过期。请重新确认身份，然后再次运行检查。",

    fed_cause_invalid_issuer: "该提供方配置的issuer或allowed_origins不被接受：issuer必须是公共主机名上的绝对https URL，每个allowed origin必须是规范形式的https源。请检查该提供方的配置块。",
    fed_cause_not_absolute: |field| format!("上游发现文档的{field}不是绝对URL，无法使用。"),
    fed_cause_not_https: |field| {
        format!("上游发现文档的{field}不是https。此提供方仅使用https端点。")
    },
    fed_cause_has_userinfo: |field| {
        format!("上游发现文档的{field}带有用户名或密码，不允许这样做。")
    },
    fed_cause_has_query: |field| format!("上游发现文档的{field}带有查询字符串，不允许这样做。"),
    fed_cause_has_fragment: |field| format!("上游发现文档的{field}带有片段，不允许这样做。"),
    fed_cause_noncanonical: |field| format!("上游发现文档的{field}不是规范URL，无法使用。"),
    fed_cause_origin_not_allowed: |field, origin| {
        format!(
            "上游发现文档将其{field}设置为{origin}，但此提供方的allowed_origins未列出该源。\
         如果您信任该源，请将其加入allowed_origins并重启sui-id。"
        )
    },
    fed_cause_issuer_mismatch: "上游发现文档的issuer与配置的issuer不完全一致。请对照上游自己的文档核实两者。",
    fed_cause_response_types_missing_code: "上游发现文档的response_types未包含\"code\"。sui-id仅使用授权码流程。",
    fed_cause_grant_types_missing_auth_code: "上游发现文档的grant_types遗漏了\"authorization_code\"。sui-id仅使用授权码流程。",
    fed_cause_code_challenge_missing_s256: "上游发现文档的code_challenge_methods未包含\"S256\"。sui-id要求使用S256。",
    fed_cause_auth_response_iss_not_true: "上游发现文档未确认它会在授权响应中发送\"iss\"参数，而sui-id要求必须如此。",
    fed_cause_subject_types_missing_public: "上游发现文档的subject_types未包含\"public\"。sui-id要求支持public主体类型。",
    fed_cause_bounds_status: |code| format!("上游返回了HTTP状态码{code}；此处sui-id只接受200 OK。"),
    fed_cause_bounds_content_type: "上游的响应没有声明为JSON（缺少Content-Type或为其他类型）。",
    fed_cause_bounds_too_large: |limit| {
        format!("上游的响应超过了sui-id的读取上限（{limit}字节）。")
    },
    fed_cause_bounds_structure: |limit| {
        format!("上游的响应在某一处包含的成员、元素或字符数超过了sui-id的上限（{limit}）。")
    },
    fed_cause_too_deep: |limit| {
        format!("上游的响应嵌套层数超过了sui-id允许的深度（{limit}层），无法作为有效文档使用。")
    },
    fed_cause_duplicate_member: "上游的响应中存在重复的字段名，无法作为有效文档使用。",
    fed_cause_not_json: "上游的响应不是JSON。",
    fed_cause_jwks_not_object: "上游的签名密钥文档是JSON，但其根不是对象。",
    fed_cause_jwks_no_keys: "上游的签名密钥文档没有\"keys\"数组。",
    fed_cause_jwks_too_many_keys: |limit| format!("上游的签名密钥文档包含的密钥超过了{limit}个。"),
    fed_cause_jwks_key_not_object: "上游的某个签名密钥不是对象。",
    fed_cause_jwks_duplicate_kid: "上游的两个签名密钥共用了同一个密钥ID。",
    fed_cause_no_ca_certificates: "此主机没有用于验证TLS的CA证书。请安装CA证书包并重启sui-id。",
    fed_cause_dns_over_cap: |host, count, cap| {
        format!("{host}返回了{count}个地址，而sui-id最多只接受{cap}个。")
    },
    fed_cause_dns_denied: |host, reason| {
        format!("{host}解析到了一个sui-id从不连接的地址（{reason}）。")
    },
    dns_class_private_network: "私有网络地址",
    dns_class_loopback: "环回地址",
    dns_class_link_local: "链路本地地址",
    dns_class_documentation: "文档/示例用地址",
    dns_class_broadcast_or_unspecified: "广播或未指定地址",
    dns_class_translation_or_tunnel: "IPv4/IPv6 转换或隧道用地址",
    dns_class_reserved_for_special_use: "为特定协议用途保留的地址",
    fed_cause_tls: "与上游的TLS握手失败。请检查此主机的CA证书和上游的证书。",
    fed_cause_timeout: "对上游的请求超时。请检查此主机的网络状况以及上游的可用性。",
    fed_cause_unreachable: "无法连接到上游。请检查此主机的网络和DNS，并查看服务器日志。",
    fed_cause_no_jwks_uri: "上游发现文档未指定jwks_uri，无法找到其签名密钥。",
    fed_cause_no_usable_key: "上游的签名密钥中没有一个可用于双方都支持的算法。详情请查看服务器日志。",

    federation_providers_delete_button: "删除",
    confirm_delete_federation_provider_title: "删除此联合身份提供方",
    confirm_delete_federation_provider_impact_zero: "没有用户通过此提供方登录。",
    confirm_delete_federation_provider_impact_suffix: |_n| {
        "名用户将无法再通过此提供方登录；他们的 sui-id 账户仍会保留。".to_owned()
    },
    confirm_delete_federation_provider_reversibility: "此操作无法撤销。",
    federation_providers_deleted_flash: "该提供方已删除。",
    fed_err_still_configured: "仍有 [[federation_providers]] 配置块指向此提供方。请先移除该配置块并重启 sui-id；否则重启后会被重新创建。",

    user_detail_federation_section: "联合身份登录",
    user_detail_federation_th_provider: "提供方",
    user_detail_federation_th_linked: "关联时间",
    user_detail_federation_th_last_used: "上次使用",
    user_detail_federation_unlink_button: "取消关联",
    user_detail_federation_empty: "尚未关联任何联合身份登录方式。",
    confirm_unlink_federation_title: "取消此联合身份登录关联",
    confirm_unlink_federation_impact: "{user} 将无法再通过 {provider} 登录。此版本无法重新关联，因此无法在管理界面中恢复此关联。",
    confirm_unlink_federation_sessions_note: "已打开的会话和已向应用签发的令牌仍然有效 —— 取消关联不会结束它们。如需结束，请在此用户的页面上停用该账户。",
    confirm_unlink_federation_sessions_link: "前往此用户的页面",
    fed_err_link_not_found: "此关联已不存在，请重新加载页面。",
    sign_in_method_password: "密码",
    sign_in_method_passkey: "通行密钥",
    sign_in_method_other_federation: "另一个联合身份提供方",
    sign_in_method_directory: "所在组织的目录服务",
    join_sign_in_methods: |methods| match methods {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a}和{b}"),
        [init @ .., last] => format!("{}和{last}", init.join("、")),
    },
    confirm_unlink_federation_methods_remain: |methods| {
        format!("其账户仍会保留，仍可使用{methods}登录。")
    },
    confirm_unlink_federation_no_methods_remain: "{user} 没有其他登录方式。此操作之后，将完全无法登录。如需恢复访问，请在该用户的页面签发恢复链接。",
    confirm_unlink_federation_offer_heading: "接下来您可以",
    confirm_unlink_federation_offer_disable_link: "停用此用户",
    confirm_unlink_federation_offer_disable_text: "：结束已打开的会话和已向应用签发的令牌。",
    confirm_unlink_federation_offer_delete_link: "删除此用户",
    confirm_unlink_federation_offer_delete_text: "：删除账户及其个人数据。",
    confirm_unlink_federation_offer_recovery_link_link: "签发恢复链接",
    confirm_unlink_federation_offer_recovery_link_text: "：解除关联后，让对方以自选密码重新获得访问权限。关联存在期间，无法签发恢复链接。",

    continue_heading_named: |name| format!("正在跳转到 {name}"),
    continue_heading_unnamed: "正在跳转到应用程序",
    continue_body: "如果此页面没有自动跳转，请选择继续。",
    continue_link: "继续",

    login_own_account_link: "改为登录您自己的账户",
};

// ── Formatters ───────────────────────────────────────────────────────────────

fn zh_hans_fmt_date(dt: DateTime<Utc>) -> String {
    format!("{}年{}月{}日", dt.year(), dt.month(), dt.day())
}

fn zh_hans_fmt_date_time(dt: DateTime<Utc>) -> String {
    format!("{} {}", zh_hans_fmt_date(dt), fmt_time_shared(dt))
}

fn zh_hans_fmt_relative(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - at).num_seconds();
    if secs < 0 {
        return "刚刚".into();
    }
    if secs < 60 {
        return format!("{secs} 秒前");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins} 分钟前");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours} 小时前");
    }
    let days = hours / 24;
    if days < 30 {
        return format!("{days} 天前");
    }
    let months = days / 30;
    if months < 12 {
        return format!("{months} 个月前");
    }
    let years = months / 12;
    format!("{years} 年前")
}

/// Chinese Simplified (zh-Hans) date and number formatters.
pub static FORMATTERS_ZH_HANS: Formatters = Formatters {
    fmt_date: zh_hans_fmt_date,
    fmt_time: fmt_time_shared,
    fmt_date_time: zh_hans_fmt_date_time,
    fmt_relative: zh_hans_fmt_relative,
    fmt_count: fmt_count_shared,
};

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
