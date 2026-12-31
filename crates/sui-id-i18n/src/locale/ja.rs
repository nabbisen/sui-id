//! Japanese (`ja`) translation table and date/number formatters.
//!
//! **Translator guide:**
//! Edit the string values between `\"…\"` only. Do not rename field names.
//! Every field must be present — the compiler enforces completeness.
//! After editing, run `cargo test -p sui-id-i18n` to confirm all tests pass.

use crate::formatters::{Formatters, fmt_count_shared, fmt_time_shared};
use crate::strings::Strings;
use chrono::{DateTime, Datelike, Utc};

// ── Strings ──────────────────────────────────────────────────────────────────

pub static STRINGS_JA: Strings = Strings {
    // Generic UI
    button_save: "保存",
    button_cancel: "キャンセル",
    button_back: "戻る",
    button_continue: "続行",
    button_delete: "削除",
    danger_zone_title: "危険な操作",
    button_create: "作成",
    button_confirm: "確認",
    button_test: "テスト",
    badge_enabled: "有効",
    badge_disabled: "無効",
    badge_ok: "正常",
    badge_warn: "警告",
    badge_error: "エラー",
    label_optional: "(任意)",
    label_required: "(必須)",
    muted_none: "(なし)",

    // Language native names (RFC 051) — identical across all locales.
    locale_native_zh_hant: "中文（繁体）",

    // Lifetime formatting (RFC 051)
    fmt_lifetime_days: |n, secs| format!("{n} 日 ({secs}s)"),
    fmt_lifetime_hours: |n, secs| format!("{n} 時間 ({secs}s)"),
    fmt_lifetime_minutes: |n, secs| format!("{n} 分 ({secs}s)"),

    // Settings: Auth extensions (RFC 051)
    settings_auth_min_length_value: |n| format!("{n} 文字"),
    settings_auth_min_length_hint: |floor| {
        format!(
            "すべての新しいパスワード（再設定、変更、リカバリーリンク）に適用されます。既存のパスワードは\
         そのまま使用でき、次回の変更時に新しい最小値を満たします。{floor} 未満には設定できません。"
        )
    },
    settings_auth_min_length_dev_note: |dev_floor| {
        format!("開発モードでは、この設定にかかわらず {dev_floor} 文字が使用されます。")
    },
    settings_auth_min_length_flash_invalid: |floor, ceiling| {
        format!("最小値は {floor} 文字から {ceiling} 文字の間で指定してください。")
    },
    settings_auth_recovery_codes_label: "リカバリーコード（登録ごと）",
    settings_auth_recovery_codes_value: |n| format!("{n} 件"),
    settings_auth_mfa_note_prefix: "ユーザー個別に有効化します。詳細は ",
    settings_auth_mfa_note_suffix: " を参照してください。",

    // Settings: Logs extensions (RFC 051)
    settings_logs_lede: "ログ出力設定と監査ログの状態。",
    settings_logs_kv_format: "Format",
    settings_logs_kv_filter: "Filter",
    settings_logs_audit_link_prefix: "詳細な履歴は ",
    settings_logs_audit_link_suffix: " を参照してください。",

    // Settings: Advanced/Other extensions (RFC 051)
    settings_advanced_lede: "ビルド情報・スキーマ・ストレージ。",
    settings_advanced_storage_note_prefix: "DB は単一の SQLite ファイル、マスターキーは環境変数 ",
    settings_advanced_storage_note_suffix: " が指定されない場合のみキーファイルから読み込まれます。",
    settings_advanced_users_count: |n| format!("{n} 名 "),
    settings_advanced_clients_count: |n| format!("{n} 件 "),

    // Settings: Email extensions (RFC 051)
    settings_email_enable_checkbox: "メール機能を有効化",
    settings_email_enable_hint: "オフの場合、forgot-password などのメール送信エンドポイントは無効になります。",
    settings_email_password_hint_change: "変更する場合のみ入力してください。空欄のままにすると現在のパスワードを維持します。",
    settings_email_password_hint_none: "SMTP サーバーが認証を必要としない場合は空欄のままにしてください。",
    settings_email_base_url_hint: "リセットリンクには使われなくなりました。リンクは Issuer URL (server.issuer) から作られます。",
    settings_email_save_button: "設定を保存",
    settings_email_test_section: "接続テスト",
    settings_email_test_lede: "現在の設定で SMTP サーバーへの接続と認証を試みます。メールは送信されません。",

    // Navigation
    nav_dashboard: "ダッシュボード",
    nav_users: "ユーザー",
    nav_signing_keys: "署名キー",
    nav_federation_providers: "フェデレーションプロバイダー",
    nav_audit: "監査ログ",
    nav_settings: "設定",
    nav_profile: "プロフィール",
    nav_apps: "アプリ",
    nav_my_account: "マイアカウント",
    settings_tab_general: "一般",
    settings_tab_advanced: "詳細",
    me_overview_last_login: "最終サインイン: {date}。",
    me_overview_first_login: "ようこそ — 初めてのサインインです。",
    nav_security: "セキュリティ",
    nav_logout: "サインアウト",
    a11y_skip_to_main: "メインコンテンツへスキップ",
    nav_aria_main: "メインナビゲーション",
    nav_group_overview: "概要",
    nav_group_people: "ユーザー管理",
    nav_group_applications: "アプリケーション",
    nav_group_sign_in: "サインイン",
    nav_group_security: "セキュリティ",
    nav_group_system: "システム",
    nav_item_sign_in_settings: "サインイン設定",
    nav_item_sessions_and_lockout: "セッションとロックアウト",
    nav_item_about_this_server: "このサーバーについて",
    nav_menu_toggle: "メニュー",

    // Theme toggle (RFC 050; RFC 149 §3: in the account menu)
    theme_toggle_group: "テーマ",
    theme_toggle_light: "ライト",
    theme_toggle_auto: "自動",
    theme_toggle_dark: "ダーク",

    // Status words (RFC 052)
    status_active: "有効",
    status_disabled: "無効",
    status_deleted: "削除済み",
    status_admin: "管理者",
    status_on: "オン",
    status_off: "オフ",
    status_in_use: "使用中",
    status_retired: "引退",
    status_published: "公開中",
    status_pending: "保留中",
    status_healthy: "正常",
    status_unhealthy: "異常",
    status_unknown: "不明",
    status_self_registered: "自己登録",
    status_auth_method_unrecorded: "認証方式未記録",
    status_auth_method_unrecognized: "認証方式不明",

    outcome_done: "完了",
    outcome_refused: "拒否",
    outcome_failed: "失敗",
    outcome_active: "有効",
    outcome_inactive: "無効",

    auth_method_password: "パスワード",
    auth_method_totp: "認証アプリ",
    auth_method_recovery_code: "リカバリーコード",
    auth_method_passkey: "パスキー",
    auth_method_directory: "ディレクトリ",
    auth_method_identity_provider: "ID プロバイダー",

    // Empty placeholders (RFC 052)
    empty_dash: "—",
    empty_any: "（すべて）",
    empty_none: "（なし）",
    empty_falls_back_redirect_uris: "（redirect_uris にフォールバック）",
    empty_no_email: "（メールアドレスなし）",
    empty_not_set: "（未設定）",

    // Copy-to-clipboard button (RFC 053)
    copy_button_label: "📋 コピー",
    copy_button_label_done: "✓ コピー済み",
    copy_button_aria_template: "{noun} をコピー",
    copy_noun_client_id: "クライアント ID",
    copy_noun_client_secret: "クライアントシークレット",
    copy_noun_jwks_uri: "JWKS URI",
    copy_noun_redirect_uri: "リダイレクト URI",
    copy_noun_audit_row_id: "監査行 ID",
    copy_noun_setup_token: "セットアップトークン",
    copy_noun_recovery_code: "リカバリーコード",
    copy_noun_passkey_id: "パスキー ID",

    // Login
    signed_out_flash: "サインアウトしました。",
    login_title: "サインイン",
    login_username_label: "ユーザー名",
    login_password_label: "パスワード",
    login_submit: "サインイン",
    login_passkey_button: "パスキーでサインイン",
    login_no_admin_access: "このアカウントには管理コンソールへのアクセス権がありません。",
    login_passkey_primary: "パスキーでサインイン",
    login_forgot_password_link: "パスワードをお忘れですか?",
    login_forgot_password_ask_admin: "パスワードをお忘れの場合は、管理者に復旧リンクの発行を依頼してください。",
    login_invalid_credentials: "ユーザー名またはパスワードが正しくありません。",
    login_account_locked: "アカウントは一時的にロックされています。しばらく待ってから再度お試しください。",
    login_reset_ok_banner: "パスワードを再設定しました。新しいパスワードでサインインしてください。",
    login_fed_retry: "サインインを完了できませんでした。もう一度お試しください。",
    login_fed_contact_admin: "このアカウントまたはプロバイダーでサインインを完了できませんでした。管理者にお問い合わせください。",
    login_fed_link_required: "このサインインをローカルアカウントに自動的にリンクできませんでした。管理者にお問い合わせください。",
    login_fed_no_verified_email: "ID プロバイダーから確認済みのメールアドレスが届かなかったため、ここでアカウントを作成できませんでした。管理者にお問い合わせください。",
    login_fed_not_confirmed_fresh: "サインインプロバイダーが新しいサインインを確認できませんでした。別の方法でサインインするか、もう一度お試しください。",

    select_account_title: "アカウントを選択",
    select_account_continue_as: "次のアカウントで続ける:",
    select_account_switch: "別のアカウントでサインイン",
    select_account_switch_signs_out: "別のアカウントでサインインすると、このブラウザで sui-id を使うすべてのアプリから {name} がサインアウトします。",
    select_account_different_account_notice: "別のアカウントでサインインしました。",
    login_federation_divider: "または",
    login_federation_button: "{name} でサインイン",
    login_reauth_notice: "{name} がもう一度サインインするよう求めています。",
    login_not_saved_notice: "サインインしていなかったため、送信した内容は保存されていません。サインインしてから、もう一度操作してください。",

    // Setup wizard
    setup_step_welcome: "ようこそ",
    setup_step_admin: "管理者作成",
    setup_step_done: "完了",
    setup_welcome_title: "sui-id へようこそ",
    setup_welcome_lede: "このサーバーはまだ初期化されていません。数分で完了するセットアップを始めましょう。",
    setup_welcome_lede2: "次の画面で最初の管理者アカウントを作成します。",
    setup_welcome_begin: "セットアップを始める",
    setup_admin_title: "管理者アカウントの作成",
    setup_admin_lede: "新しい管理者アカウントの情報を入力してください。",
    setup_admin_token_label: "セットアップトークン",
    setup_admin_token_hint: "起動ログに 1 度だけ出力された値",
    setup_admin_username_label: "ユーザー名",
    setup_admin_email_label: "メールアドレス(任意)",
    setup_admin_email_hint: "通知やパスワードリセットに使用します。後から変更できます。",
    setup_admin_display_label: "表示名(任意)",
    setup_admin_password_label: "パスワード",
    setup_admin_password_hint: |n| format!("{n} 文字以上"),
    setup_admin_confirm_label: "パスワード(確認)",
    setup_admin_submit: "管理者を作成",
    setup_done_title: "セットアップ完了",
    setup_done_lede: "管理者アカウントの作成と初期署名キーの発行が完了しました。",
    setup_done_next_steps_title: "次のステップ",
    setup_done_next_step_register_clients: "OIDC アプリを登録する。",
    setup_done_next_step_two_factor: "管理コンソールの利用にはアカウントの 2 段階認証が必要です。先に認証アプリやパスキーで設定してください。",
    setup_done_next_step_review_settings: "次に設定することは、ダッシュボードに一覧で表示されます。",
    setup_done_console_settings_note: |default_lang,
                                       default_lang_path,
                                       hibp_section,
                                       hibp_section_path| {
        format!(
            "「{default_lang}」は {default_lang_path}、「{hibp_section}」は {hibp_section_path} に\
             あります。2 段階認証を設定した後に変更できます。"
        )
    },
    setup_done_set_up_two_factor: "2 段階認証を設定する",
    setup_not_complete_title: "セットアップは完了していません",
    setup_not_complete_lede: "管理者アカウントの作成がまだ完了していません。セットアップを最初から始めてください。",
    setup_password_mismatch: "パスワードと確認用パスワードが一致しません。",
    setup_already_initialized: "サーバーは既に初期化されています。",
    setup_invalid_token: "このセットアップリンクは無効です。サーバーは起動するたびに新しいリンクを出力します。最新のものを開いてください。",
    password_breach_blocked: "このパスワードは過去のデータ漏洩で確認されています。別のものを選んでください。",
    setup_generic_failure: "セットアップに失敗しました。フォームを確認して再度お試しください。",

    // Step-up auth
    step_up_title: "再認証",
    step_up_lede: "セキュリティ上重要な操作を行う前に、本人確認をお願いします。これは、このブラウザを使う別の人物ではなく、あなた自身からのリクエストであることを確認するためです。確認後 5 分間は再度本人確認を求められません。",
    step_up_action_lede: |action| format!("次の操作を行います: {action}"),
    step_up_code_label: "確認コード",
    step_up_code_hint: "認証アプリの 6 桁コード。",
    step_up_code_invalid: "コードが正しくありません。もう一度入力してください。",
    step_up_passkey_alt: "または、パスキーで再認証:",
    step_up_passkey_button: "パスキーで再認証",
    step_up_action_generic: "操作を続行",
    step_up_action_sign_out_everywhere: "他のすべてのセッションをサインアウト",
    step_up_action_manage_mfa: "2 段階認証の管理",
    step_up_action_manage_passkeys: "パスキーの管理",
    step_up_action_change_own_email: "回復用メールアドレスの変更",
    step_up_action_disable_user: "このユーザーのアカウントを無効化",
    step_up_action_change_user_role: "このユーザーのロールを変更",
    step_up_action_delete_user: "このユーザーのアカウントを削除",
    step_up_action_reset_user_mfa: "このユーザーの 2 段階認証をリセット",
    step_up_action_issue_recovery_link: "このユーザーにリカバリーリンクを発行",
    step_up_action_rename_user: "このユーザーのアカウント名を変更",
    step_up_action_change_user_email: "このユーザーの回復用メールアドレスを変更",
    step_up_action_release_username: "この使用済みユーザー名を解放",
    step_up_action_unlink_federation: "このユーザーのフェデレーションプロバイダーとの連携を解除",
    step_up_action_delete_client: "このOAuthアプリを削除",
    step_up_action_manage_client: "このOAuthアプリを管理",
    step_up_action_disable_client: "このアプリを無効化",
    step_up_action_enable_client: "このアプリを有効化",
    step_up_action_rotate_client_secret: "このアプリのシークレットをローテーション",
    step_up_action_delete_signing_key: "この署名鍵を削除",
    step_up_action_rotate_signing_key: "署名鍵をローテーション",
    step_up_action_enable_federation_provider: "このフェデレーションプロバイダーを有効化",
    step_up_action_disable_federation_provider: "このフェデレーションプロバイダーを無効化",
    step_up_action_delete_federation_provider: "このフェデレーションプロバイダーを削除",
    step_up_action_change_hibp_mode: "パスワード漏洩チェックのモードを変更",
    step_up_action_change_idle_timeout: "アイドルセッションタイムアウトを変更",
    step_up_action_change_max_sessions: "同時セッション数の上限を変更",
    step_up_action_change_password_min_len: "パスワードの最小文字数を下げる",
    step_up_action_confirm_email_settings: "メール設定の変更を確認",
    step_up_password_label: "現在のパスワード",
    step_up_password_hint: "続行するには現在のパスワードを入力してください。",
    step_up_password_invalid: "本人確認ができませんでした。パスワードを確認して再度お試しください。",
    step_up_federated_sign_in_with: |provider| format!("{provider} で再度サインインする"),
    step_up_federated_none_available: "サインインに使用できるサービスが現在どれも利用できないため、確認できません。管理者にお問い合わせください。",
    step_up_federated_reason_not_confirmed_fresh: |provider| {
        format!(
            "{provider} が新しいサインインを確認できなかったため、確認できません。もう一度試すか、管理者にお問い合わせください。"
        )
    },
    step_up_federated_reason_other_identity: |provider| {
        format!(
            "{provider} に別のアカウントでサインインしました。ここで使用しているアカウントで再度サインインしてください。"
        )
    },
    step_up_federated_reason_provider_unavailable: |provider| {
        format!("{provider} に現在接続できません。しばらくしてからもう一度お試しください。")
    },
    step_up_federated_reason_not_completed: |provider| {
        format!(
            "{provider} でのサインインが完了しなかったため、確認できません。もう一度お試しください。"
        )
    },

    // MFA challenge (login flow)
    mfa_challenge_shell_title: "確認が必要",
    mfa_challenge_title: "確認コード",
    mfa_challenge_lede: "認証アプリの 6 桁コード、またはリカバリーコードを入力してください。",
    mfa_challenge_code_label: "コード",
    mfa_challenge_submit: "確認",
    mfa_challenge_passkey_alt: "または、パスキーでサインイン:",
    mfa_challenge_passkey_button: "パスキーでサインイン",
    mfa_challenge_failed_flash: "確認に失敗しました。コードを再入力するか、リカバリーコードをお試しください。",
    mfa_challenge_method_mismatch_flash: "このログインはパスキーでの確認を待っています。下のパスキーのオプションをお使いください。",

    // Profile / self-service security (v0.29.1)
    profile_subtitle_template: "{username} のセキュリティ設定",
    profile_recovery_save_now: "リカバリーコードを今すぐ保存してください。再表示はされません。",
    profile_recovery_save_lede: "各コードは 1 度だけ使えます。安全な場所に保管してください。認証アプリへのアクセスを失った場合、6 桁コードの代わりにこのいずれかを入力してサインインできます。",
    me_mfa_lede: "自分自身の 2 段階認証（認証アプリ・TOTP）とリカバリーコードを設定・解除します。",
    profile_mfa_section: "2 段階認証",
    profile_mfa_totp_card_title: "認証アプリ(TOTP)",
    profile_mfa_status_label: "状態:",
    profile_mfa_status_enabled: "有効",
    profile_mfa_status_not_configured: "未設定",
    profile_mfa_regenerate_codes: "リカバリーコード再生成",
    profile_mfa_disable_confirm: "認証アプリによる 2 段階認証を無効化しますか?",
    profile_mfa_disable_button: "TOTP を無効化",
    profile_mfa_enroll_lede: "有効化すると、サインイン時に認証アプリの 6 桁コードが必要になります。",
    profile_mfa_enroll_apps_note: "標準準拠の TOTP アプリならどれでも利用できます(Aegis / FreeOTP / Google Authenticator / 1Password など)。",
    profile_mfa_enroll_button: "TOTP を設定",
    profile_passkeys_section: "パスキー",
    profile_passkeys_lede: "パスキーは、スマートフォン・PC・セキュリティキー・パスワードマネージャに保存されるハードウェア裏付け資格情報です。デバイスから外に出ません。複数登録できます — バックアップとして 2 つ以上登録しておくことを推奨します。",
    profile_passkeys_th_name: "名前",
    profile_passkeys_th_registered: "登録日",
    profile_passkeys_th_last_used: "最終使用",
    profile_passkeys_last_used_never: "(未使用)",
    profile_passkeys_delete_confirm: "このパスキーを削除しますか? このパスキーでのサインインができなくなります。",
    profile_passkeys_delete_button: "削除",
    profile_passkeys_empty: "パスキーは未登録です。",
    profile_passkeys_register_section: "新しいパスキーを登録",
    profile_passkeys_nickname_label: "ニックネーム",
    profile_passkeys_nickname_hint: "例: YubiKey 5C / MacBook Touch ID",
    factor_add_password_label: "現在のパスワード",
    factor_add_password_hint: "最初の 2 要素目を追加するには、現在のパスワードを入力してください。",
    factor_add_reauth_failed: "本人確認ができませんでした。パスワードを確認して、もう一度お試しください。",
    factor_add_reauth_unavailable: "現在、ディレクトリでパスワードを確認できません。しばらくしてからお試しください。",
    profile_passkeys_register_button: "パスキーを登録",
    profile_lang_section: "表示言語",
    profile_lang_lede: "サインイン後の画面で使用する言語。「ブラウザに従う」を選ぶとブラウザの設定 (Accept-Language) に応じて自動選択されます。",
    profile_lang_field_label: "言語",
    profile_mfa_enrolled_flash: "2 段階認証を有効化しました。",
    profile_recovery_regenerated_flash: "リカバリーコードを再生成しました。新しいコードを保存してください — 古いものは無効になりました。",

    // MFA setup (TOTP enrollment)
    mfa_setup_shell_title: "2 段階認証の設定",
    mfa_setup_title: "2 段階認証の設定",
    mfa_setup_lede: "認証アプリと sui-id を関連付けます。",
    mfa_setup_steps_title: "手順",
    mfa_setup_step1: "認証アプリを開き、下の QR コードを読み取ってください。手入力する場合は秘密鍵をペーストしてください。",
    mfa_setup_step2: "アプリに表示される 6 桁コードを以下のフォームに入力して確認してください。",
    mfa_setup_step3: "設定完了後、1 度だけ使えるリカバリーコードが 8 個発行されます。安全な場所に保管してください。",
    mfa_setup_qr_card_title: "QR コードと秘密鍵",
    mfa_setup_secret_label: "秘密鍵:",
    mfa_setup_otpauth_summary: "otpauth URI(上級者向け)",
    mfa_setup_verify_card_title: "確認",
    mfa_setup_code_label: "確認コード",
    mfa_setup_code_hint: "アプリに表示されている 6 桁コード",
    mfa_setup_confirm_button: "確認して有効化",

    // Forgot password
    forgot_password_title: "パスワードを忘れた場合",
    forgot_password_lede: "登録したメールアドレスを入力してください。アカウントが存在する場合、リセット用のリンクをお送りします。",
    forgot_password_email_label: "メールアドレス",
    forgot_password_submit: "リセットリンクを送信",
    forgot_password_sent_title: "リクエストを受け付けました",
    forgot_password_sent_lede: "アカウントが存在する場合、ご指定のメールアドレスにリセットリンクをお送りしています。",
    forgot_password_sent_lede2: "リンクは 30 分間有効です。届かない場合は迷惑メールフォルダもご確認ください。",
    forgot_password_sent_lede3: "リンクは、アカウントページで確認済みのアドレスにのみ送信されます。アドレスが未確認の場合、または届かない場合は、管理者に復旧用リンクの発行を依頼してください。",
    reset_password_title: "パスワードの再設定",
    reset_password_lede: "新しいパスワードを 2 回入力してください。",
    reset_password_new_label: "新しいパスワード",
    reset_password_new_hint: |n| format!("{n} 文字以上"),
    reset_password_token_label: "リセットコード",
    reset_password_token_hint: "この欄が空の場合は、メールに記載されたリセットコードを貼り付けてください。",
    reset_password_confirm_label: "確認のためもう一度",
    reset_password_submit: "パスワードを変更",
    reset_password_invalid_title: "このリンクは無効です",
    reset_password_invalid_lede: "リセットリンクが期限切れ、すでに使用済み、または無効です。",
    reset_password_invalid_request_again: "再度リクエストする",
    reset_done_title: "パスワードを設定しました",
    reset_done_lede: "新しいパスワードでサインインできます。このアカウントの他のセッションはすべてサインアウトされました。",
    reset_done_lockout_cleared: "このアカウントは、繰り返しの失敗によりサインインが拒否されていました。その制限は解除されました。",
    reset_done_lockout_watch: "しばらくしてもう一度拒否される場合は、誰かがあなたのアカウントのパスワードを試している可能性があります。数分待ってからもう一度お試しください。",
    reset_done_second_factor_before: "二要素認証を伴うサインインは、",
    reset_done_second_factor_after: " まで一時停止されています。このリセットではその停止は解除されません。",
    password_mismatch_flash: "パスワードと確認用パスワードが一致しません。",
    reset_password_failed_flash: "パスワードの再設定に失敗しました。もう一度お試しください。",
    password_too_short_flash: |n| format!("パスワードは {n} 文字以上にしてください。"),
    password_too_long_flash: |n| format!("パスワードが長すぎます（最大 {n} 文字）。"),
    invalid_email_address_flash: "name@example.com のような形式で入力してください。",
    back_to_login: "ログインに戻る",

    verify_email_signed_in_title: "メールアドレスの確認",
    verify_email_signed_in_lede: |address| {
        format!(
            "{address} がご本人のものであることを確認します。以後、パスワードリセットのリンクはこちらに送信されます。"
        )
    },
    verify_email_code_label: "確認コード",
    verify_email_confirm_button: "確認する",
    verify_email_signed_out_title: "メールアドレスを確認するにはサインインしてください",
    verify_email_signed_out_lede: "まずサインインしてから、メール内のリンクをもう一度開いてください。リンクは期限が切れるまで有効です。",
    verify_email_signed_out_sign_in_link: "サインイン",
    verify_email_invalid_title: "このリンクは使用できません",
    verify_email_invalid_lede: "このリンクは期限切れ、または既に使用されています。アカウントページから新しいリンクをリクエストしてください。",
    verify_email_wrong_account_title: "アカウントが一致しません",
    verify_email_wrong_account_lede: "このリンクは別のアカウント宛てに送信されたものです。サインアウトし、リンクをリクエストしたアカウントでサインインしてから、リンクを再度開いてください。",
    verify_email_address_changed_title: "このアカウントにはもう設定されていないアドレスです",
    verify_email_address_changed_lede: "このリンクは、このアカウントにはもう設定されていないアドレス宛てのものです。アカウントページから新しいリンクをリクエストしてください。",
    verify_email_success_title: "メールアドレスが確認されました",
    verify_email_success_lede: "メールアドレスが確認されました。以後、パスワードリセットのリンクはこちらに送信できます。",
    verify_email_back_to_account: "アカウントページに戻る",

    // /me/security/email/change, /confirm-email-change (RFC 101 series 2, R4)
    me_email_change_form_title: "メールアドレスを変更",
    me_email_change_form_label: "新しいメールアドレス",
    me_email_change_form_button: "続ける",
    me_email_change_refused_same_address: "それは現在のアドレスと同じです。",
    me_email_change_refused_too_many: "過去24時間のリクエストが多すぎます。しばらくしてから再度お試しください。",
    me_email_change_refused_smtp_off: "メールアドレスの変更には確認メールの送信が必要ですが、このサーバーはメールを送信するよう設定されていません。管理者に連絡してください。",
    me_email_change_refused_smtp_off_admin: "メールアドレスの変更には確認メールの送信が必要ですが、このサーバーはメールを送信するよう設定されていません。先に システム → メール で送信メールを設定してください。",
    me_email_change_confirm_title: "この変更を確認",
    me_email_change_confirm_lede: |new_address| {
        format!("確認用のリンクを {new_address} に送信します。")
    },
    me_email_change_confirm_current_stays: |current| {
        format!(
            "現在のアドレス {current} は、署名入りの状態でそのリンクを開くまで有効です。それまでパスワード再設定リンクもこのアドレスに送られます。"
        )
    },
    me_email_change_confirm_no_current: "署名入りの状態でそのリンクを開くまで、何も変更されません。",
    me_email_change_confirm_button: "確認リンクを送信",
    me_email_change_confirm_cancel: "キャンセル",
    me_overview_email_change_button: "メールアドレスを変更",
    me_overview_email_pending_change: |new_address, expires| {
        format!("{new_address} への変更が確認待ちです（期限: {expires}）")
    },
    me_overview_email_pending_cancel_button: "キャンセル",
    confirm_email_change_signed_in_title: "新しいメールアドレスを確認",
    confirm_email_change_signed_in_lede: |current, new_address| {
        format!(
            "この操作でアカウントのメールアドレスを {current} から {new_address} に変更します。パスワード再設定リンクは今後 {new_address} に送られます。"
        )
    },
    confirm_email_change_no_live_request: "このアカウントには確認待ちの変更はありません。",
    confirm_email_change_address_taken_title: "このアドレスは使用できません",
    confirm_email_change_address_taken_lede: "アカウントページから別のアドレスへの変更を申請してください。",
    confirm_email_change_success_title: "メールアドレスを変更しました",
    confirm_email_change_success_lede: |new_address| {
        format!("メールアドレスは {new_address} になり、確認済みです。")
    },

    // Settings hub
    settings_title: "設定",
    settings_lede: "現在の有効な設定の確認。",
    settings_tab_basic: "基本",
    settings_tab_logs: "ログ",
    settings_tab_email: "メール",
    settings_tab_other: "その他",
    settings_basic_section: "基本",
    settings_basic_oidc_section: "OIDC 公開エンドポイント",
    settings_basic_issuer: "Issuer",
    settings_basic_listen_addr: "Listen address",
    settings_basic_cookie_secure: "Cookie Secure フラグ",
    settings_basic_trusted_proxies: "Trusted proxies",
    settings_basic_trusted_proxies_none: "(なし — peer の IP を直接信頼)",
    settings_basic_default_lang: "サーバーデフォルト言語",
    settings_basic_save: "保存",
    settings_basic_saved: "サーバー設定を更新しました。",

    // Profile
    profile_title: "プロフィール",
    profile_username_label: "ユーザー名",
    profile_email_label: "メールアドレス",
    profile_display_name_label: "表示名",
    profile_lang_label: "表示言語",
    profile_lang_hint: "ブラウザのデフォルトを使用するには「ブラウザに従う」を選択してください。",
    profile_lang_browser_default: "ブラウザに従う",
    profile_save: "保存",
    profile_saved: "プロフィールを更新しました。",

    // Password change
    password_change_title: "パスワードの変更",
    password_change_lede: "現在のパスワードと、新しいパスワードを 2 回入力してください。",
    password_change_current_label: "現在のパスワード",
    password_change_new_label: "新しいパスワード",
    password_change_new_hint: |n| {
        format!("{n} 文字以上。短く複雑なパスワードよりも、長くランダムなフレーズの方が安全です。")
    },
    password_change_confirm_label: "新しいパスワード(確認)",
    password_change_revoke_others_label: "パスワード変更後、他のブラウザ/アプリをサインアウトする",
    password_change_revoke_others_hint: "推奨。既存のセッションやリフレッシュトークンが無効化され、新しいパスワードでの再サインインが必要になります。",
    password_change_submit: "パスワードを変更",
    password_change_wrong_current: "現在のパスワードが正しくありません。",
    password_change_done_flash: "パスワードを変更しました。",
    password_match_yes: "入力したパスワードが一致しています。",
    password_match_not_yet: "入力したパスワードがまだ一致していません。",

    // /me/security
    me_security_title: "アカウントセキュリティ",
    me_security_signed_in_as_suffix: " としてサインイン中。",
    me_security_admin_link: "管理コンソールを開く →",
    me_security_mfa_section: "2 段階認証",
    me_security_mfa_status_label: "状態:",
    me_security_mfa_status_enabled: "有効",
    me_security_mfa_factor_totp: "認証アプリ",
    me_security_mfa_factor_passkey_n: "パスキー {n} 件",
    me_security_mfa_disabled_title: "2 段階認証が無効です。",
    me_security_mfa_disabled_lede: "現在このアカウントはパスワードのみで保護されています。パスキーまたは認証アプリの登録を強く推奨します。",
    me_security_mfa_manage: "認証手段を管理",
    // Self-service MFA tab extensions (RFC 055, 056)
    me_security_mfa_recovery_section_label: "リカバリーコード",
    me_security_mfa_recovery_codes_remaining: |n| format!("残り {n} 件"),
    me_security_language_saved_banner: "言語設定を保存しました。",
    setup_steps_aria: "セットアップ手順",
    me_security_tabs_aria: "セキュリティ設定タブ",
    me_security_password_change_link: "パスワードを変更",
    me_security_sessions_section: "サインイン中の場所",
    me_security_sessions_lede: "1 行が 1 つのブラウザセッションです。Revoke を押すとそのブラウザは即座にサインアウトされます。「current session」とマークされているのは現在使用中のセッションです。",
    me_security_sessions_th_started: "開始日時",
    me_security_sessions_th_expires: "期限",
    me_security_sessions_th_factors: "要素",
    me_security_sessions_current_badge: "current session",
    me_security_sessions_revoke: "Revoke",
    me_security_sessions_revoke_confirm: "このセッションをサインアウトしますか?",
    me_security_sessions_revoke_all_others: "他のすべてのセッションをサインアウト",
    me_security_sessions_revoke_all_others_confirm: "現在のセッション以外をすべてサインアウトしますか?",
    me_sessions_revoked_one_notice: "そのセッションをサインアウトしました。",
    me_sessions_revoked_others_notice: "他のセッションをすべてサインアウトしました。",
    me_sessions_no_other_sessions_notice: "サインアウトする他のセッションはありませんでした。",
    me_sessions_unknown_notice: "そのセッションは見つかりませんでした。すでにサインアウトされている可能性があります。",
    me_security_activity_section: "最近のアクティビティ",
    me_security_activity_lede: "あなたのアカウントに関わる認証および管理イベントです。心当たりのない操作がある場合は、すぐにパスワードを変更し、他のセッションをサインアウトしてください。",
    me_security_activity_th_when: "日時",
    me_security_activity_th_event: "イベント",
    me_security_activity_th_result: "結果",
    me_security_activity_th_note: "備考",

    // Email subjects/bodies
    email_subject_password_reset: "パスワードのリセット — sui-id",
    email_subject_password_changed: "パスワードが変更されました — sui-id",
    email_greeting_suffix: "様",
    email_password_reset_intro: "sui-id でパスワードリセットの依頼を受け付けました。以下のリンクから 30 分以内に新しいパスワードを設定してください。",
    email_password_reset_link_label: "パスワードを再設定する",
    email_password_reset_disregard: "このメールに心当たりがない場合は無視してください。",
    email_password_reset_token_hint: |page| {
        format!("リンクが開けない場合は、{page} を開いて次のリセットコードを入力してください:")
    },
    email_password_changed_intro: "sui-id のあなたのアカウントのパスワードが変更されました。",
    email_password_changed_security_warning: "心当たりがない場合は、すぐに他のセッションを取り消し、サポートに連絡してください。",
    email_password_changed_link_security: "セキュリティ設定",
    email_subject_verify_email: "メールアドレスの確認 — sui-id",
    email_verify_email_intro: |username| {
        format!(
            "これは sui-id アカウント「{username}」のメールアドレスを確認するためのものです。以下のリンクは 24 時間有効で、\
             そのアカウントにサインインした状態で開いた場合にのみ有効になります。"
        )
    },
    email_verify_email_link_label: "メールアドレスを確認する",
    email_verify_email_token_hint: |page| {
        format!("リンクが機能しない場合は、{page} を開いて次の確認コードを入力してください：")
    },
    email_verify_email_disregard: "このメールに心当たりがない場合は無視してください。",

    // Email change mail (RFC 101 series 2, R4/R5)
    email_change_subject_confirm: "新しいメールアドレスの確認 — sui-id",
    email_change_confirm_intro: |username| {
        format!(
            "sui-id アカウント「{username}」の新しいメールアドレスを確認します。以下のリンクは24時間有効で、そのアカウントに署名入りの状態で開いた場合のみ有効になります。"
        )
    },
    email_change_confirm_link_label: "このメールアドレスを確認",
    email_change_in_use_subject: "このアドレスは既に使用されています — sui-id",
    email_change_in_use_body: |username| {
        format!(
            "sui-id アカウント「{username}」からこのアドレスへの変更が要求されましたが、既に別のアカウントで使用されています。変更は行われませんでした。"
        )
    },
    email_change_notice_subject: "メールアドレス変更のお知らせ — sui-id",
    email_change_notice_requested_body_self: |username| {
        format!(
            "sui-id アカウント「{username}」のメールアドレス変更を申請しました。変更が確認されるまで、このアドレスは有効なままです。"
        )
    },
    email_change_notice_requested_body_admin: |username| {
        format!(
            "管理者が sui-id アカウント「{username}」のメールアドレス変更を申請しました。変更が確認されるまで、このアドレスは有効なままです。"
        )
    },
    email_change_notice_changed_body: |username| {
        format!("sui-id アカウント「{username}」のメールアドレスが変更されました。")
    },
    email_change_notice_recovery_sentence: "ご本人でない場合: サインインしてアカウントページから変更を取り消し、パスワードを変更してください。サインインできない場合は、管理者にリカバリーリンクの発行を依頼してください。",

    // Errors
    error_generic_title: "エラー",
    error_not_found_title: "ページが見つかりません",
    error_not_found_lede: "お探しのページは存在しないか、移動された可能性があります。",
    error_internal: "予期しないエラーが発生しました。",
    error_too_many_requests_label: "リクエストが多すぎます。しばらく待ってから再度お試しください。",

    // Audit
    audit_title: "監査ログ",
    audit_col_when: "日時",
    audit_col_actor: "実行者",
    audit_col_action: "操作",
    audit_col_target: "対象",
    audit_col_outcome: "結果",
    audit_col_note: "備考",

    // 設定タブ (RFC 023: "その他" → "詳細")

    // 監査イベントラベル (RFC 002 § D)
    audit_event_auth_login_success: "サインイン",
    audit_event_auth_login_failure: "サインイン",
    audit_event_auth_lockout: "サインイン；アカウントをロック",
    audit_event_auth_login_password_ok_mfa_required: "パスワード確認済み；2 段階認証を要求",
    audit_event_auth_mfa_success: "2 段階認証",
    audit_event_auth_mfa_failure: "2 段階認証",
    audit_event_auth_mfa_lockout: "2 段階認証；アカウントをロック",
    audit_event_auth_password_changed_self: "パスワード変更",
    audit_event_auth_password_reset_requested: "パスワードリセットを要求",
    audit_event_auth_password_reset_email_sent: "パスワードリセットメールの送信",
    audit_event_auth_password_reset_email_failed: "パスワードリセットメールの送信",
    audit_event_auth_password_reset_throttled: "パスワードリセットを要求；件数超過",
    audit_event_auth_password_reset_completed: "リセットまたは復旧リンクでパスワードを設定",
    audit_event_auth_email_verification_requested: "メール確認リンクを要求",
    audit_event_auth_email_verification_email_sent: "メール確認リンクの送信",
    audit_event_auth_email_verification_email_failed: "メール確認リンクの送信",
    audit_event_auth_email_verified: "メールアドレスを確認",
    audit_event_auth_email_change_requested: "メールアドレス変更を要求",
    audit_event_auth_email_change_email_sent: "新しいメールアドレスへの通知送信",
    audit_event_auth_email_change_email_failed: "新しいメールアドレスへの通知送信",
    audit_event_auth_email_change_notice_sent: "以前のメールアドレスへの通知送信",
    audit_event_auth_email_change_notice_failed: "以前のメールアドレスへの通知送信",
    audit_event_auth_email_changed: "メールアドレス変更",
    audit_event_auth_email_change_cancelled: "メールアドレス変更を取消",
    audit_event_auth_refresh_rotated: "アプリのサインインを維持",
    audit_event_auth_refresh_theft_detected: "古いアプリサインインの再利用；アプリをサインアウト",
    audit_event_auth_session_revoked: "1つのセッションをサインアウト",
    audit_event_auth_sessions_revoked: "複数のセッションをサインアウト",
    audit_event_auth_consent_granted: "アプリにアカウント利用を許可",
    audit_event_auth_consent_revoked: "アプリのアカウント利用許可を取消",
    audit_event_auth_mfa_factor_added: "2 段階認証の方法を追加",
    audit_event_auth_mfa_factor_removed: "2 段階認証の方法を削除",
    audit_event_auth_mfa_factor_renamed: "パスキーの名前を変更",
    audit_event_auth_step_up_success: "本人確認",
    audit_event_auth_step_up_failure: "本人確認",
    audit_event_auth_step_up_session_revoked: "本人確認；試行回数超過でサインアウト",
    audit_event_auth_step_up_federated_refused: "ID プロバイダーによる本人確認",
    audit_event_auth_federation_signin_success: "ID プロバイダー経由のサインイン",
    audit_event_auth_federation_provisioned: "ID プロバイダー経由の初回サインイン；アカウント作成",
    audit_event_auth_federation_mfa_required: "ID プロバイダーが承認；2 段階認証を要求",
    audit_event_auth_federation_mfa_success: "ID プロバイダー後の 2 段階認証",
    audit_event_auth_federation_mfa_rejected: "ID プロバイダー後の 2 段階認証",
    audit_event_auth_federation_mfa_exhausted: "ID プロバイダー後の 2 段階認証；試行回数超過",
    audit_event_auth_federation_mfa_invalidated: "ID プロバイダー後の 2 段階認証；無効化",
    audit_event_auth_federation_signin_denied: "ID プロバイダー経由のサインイン",
    audit_event_auth_federation_signin_upstream_failure: "サインインのための ID プロバイダーへの接続",
    audit_event_auth_federation_takeover_blocked: "ID プロバイダー経由のサインイン、別アカウントのメールアドレスと一致",
    audit_event_auth_federation_link_required: "ID プロバイダー経由のサインイン、未連携のアカウント",
    audit_event_auth_smtp_config_changed: "メールサーバー設定を変更",
    audit_event_auth_tokens_ended_at_upgrade: "アップグレードにより古いアプリサインインを終了",
    audit_event_user_create: "ユーザー作成",
    audit_event_user_disable: "ユーザーを無効化",
    audit_event_user_enable: "ユーザーを有効化",
    audit_event_user_delete: "ユーザー削除",
    audit_event_user_role_change: "ユーザーの役割を変更",
    audit_event_user_display_name_change: "ユーザーの表示名を変更",
    audit_event_user_language_change: "ユーザーの言語を変更",
    audit_event_user_username_change: "ユーザー名を変更",
    audit_event_user_username_release: "ユーザー名を再利用可能に",
    audit_event_user_email_change_requested: "ユーザーのメールアドレス変更を要求",
    audit_event_user_email_change_cancelled: "ユーザーのメールアドレス変更を取消",
    audit_event_user_recovery_link_issued: "復旧リンクを発行",
    audit_event_mfa_admin_reset: "ユーザーの 2 段階認証方法をすべて削除",
    audit_event_admin_user_unlock: "アカウントのロックを解除",
    audit_event_client_create: "アプリ作成",
    audit_event_client_update: "アプリの名前またはリダイレクトURIを変更",
    audit_event_client_update_form: "アプリのスコープ、サインアウトURIまたは同意設定を変更",
    audit_event_client_disable: "アプリを無効化",
    audit_event_client_enable: "アプリを有効化",
    audit_event_client_delete: "アプリ削除",
    audit_event_client_rotate_secret: "アプリのシークレットを更新",
    audit_event_client_dev_secret_set: "開発モードでアプリのシークレットを設定",
    audit_event_client_app_identity_changed: "アプリのリンクを変更",
    audit_event_client_scope_list_made_explicit: "アップグレードによりアプリの空のスコープ一覧を補完",
    audit_event_client_dynamic_register: "アプリの自己登録",
    audit_event_client_registration_token_created: "アプリ登録トークンを発行",
    audit_event_client_registration_token_revoked: "アプリ登録トークンを取消",
    audit_event_signing_key_rotate: "新しい署名鍵を作成",
    audit_event_signing_key_delete: "署名鍵を削除",
    audit_event_admin_master_key_resealed: "新しいマスターキーで保存データを再封印",
    audit_event_admin_master_key_rotated: "マスターキーのローテーション完了",
    audit_event_admin_master_key_backup_removed: "旧マスターキーのバックアップを削除",
    audit_event_admin_master_key_backup_renewed: "旧マスターキーのバックアップ保持期間を延長",
    audit_event_admin_setup_completed: "初回管理者を作成",
    audit_event_settings_pending_change_created: "確認待ちの設定変更",
    audit_event_settings_pending_change_applied: "設定変更を確認",
    audit_event_settings_pending_change_cancelled: "設定変更を取消",
    audit_event_settings_pending_change_binding_failed: "設定変更の確認",
    audit_event_settings_default_language_changed: "既定の言語を変更",
    audit_event_settings_hibp_mode_changed: "漏洩パスワードチェックの設定を変更",
    audit_event_settings_idle_timeout_changed: "アイドルサインアウト時間を変更",
    audit_event_settings_max_sessions_changed: "セッション上限数を変更",
    audit_event_settings_metrics_token_rotated: "メトリクストークンを更新",
    audit_event_settings_password_min_len_changed: "パスワードの最小長を変更",
    audit_event_federation_provider_created: "設定ファイルからフェデレーションプロバイダーを追加",
    audit_event_federation_provider_policy_updated: "設定ファイルからフェデレーションプロバイダーの設定を置換；プロバイダーを無効化",
    audit_event_federation_provider_removed_from_configuration: "フェデレーションプロバイダーを無効化；設定ファイルから削除",
    audit_event_federation_provider_display_name_changed: "フェデレーションプロバイダーの表示名を変更",
    audit_event_federation_provider_enabled: "フェデレーションプロバイダーを有効化",
    audit_event_federation_provider_disabled: "フェデレーションプロバイダーを無効化",
    audit_event_federation_provider_deleted: "フェデレーションプロバイダーを削除",
    audit_event_federation_link_deleted: "ユーザーと ID プロバイダーの連携を解除",
    audit_event_audit_chain_verification_failed: "監査ログの検証",
    audit_event_oauth2_exchange_code_user_revoked: "無効化または削除済みアカウントへのアプリサインイン",
    audit_event_token_introspect: "アプリがトークンの有効性を照会",
    audit_event_token_revoke: "アプリがトークンを終了",
    audit_event_user_create_warned_hibp: "ユーザー作成；パスワードが漏洩データに該当",
    audit_event_user_reset_password: "管理者によるパスワード設定",
    audit_event_mfa_disable: "認証アプリを削除",
    audit_event_webauthn_credential_delete: "パスキーを削除",
    audit_event_setup_create_initial_admin: "初回管理者を作成",
    audit_event_federation_provider_allowed_origins_changed: "フェデレーションプロバイダーの許可アドレスを変更",
    audit_event_auth_sessions_bulk_revoke_self: "他のすべてのセッションをサインアウト",
    audit_event_settings_first_run_opened: "初回起動設定を開いた",

    // ヘルプ・レイヤー2: 要求時に表示 (RFC 149 §3 / Q3 §1)
    help_learn_more: "詳しく見る",
    help_about_rotation: "ローテーションについて",
    help_rotation_body: |minutes| {
        format!(
            "ローテーションすると新しい鍵が作られ、JWKS にはすぐ公開されますが、相手先が先に取得できるよう{minutes}分間は署名に使われません。それまでは現在の鍵が署名を続け、その後も JWKS に残るため、署名済みのトークンは引き続き検証できます。退役した鍵を削除するのは、それで署名されたトークンがすべて期限切れになってから（署名を終えた時点からアクセストークンと ID トークンの有効期間の長いほう、どちらも設定の [tokens] で指定）にしてください — 早く削除すると、それらのトークンはどのアプリでも検証に失敗します。"
        )
    },
    help_about_session_limits: "セッション制限について",
    help_session_limits_body: "アイドルタイムアウトは、これだけの時間使用されなかったセッションを終了します。0で無効になります。同時セッション数の上限は、この数を超えて保持された場合に最も古いセッションから順に失効させます。0で上限が無効になります。",
    help_about_lockout: "ロックアウトについて",
    help_lockout_body: "サインイン失敗が続くとアカウントは段階的に長くロックされますが、この値を上限として、繰り返しの失敗で永久にロックされることはありません。管理者は「sui-id admin user unlock」で即座にロックアウトを解除できます。",
    help_about_min_length: "最小文字数について",
    help_min_length_body: "新しいパスワード（アカウント作成時、リセット時、セルフサービスでの変更時のいずれも）は、この文字数以上である必要があります。最大128まで引き上げ可能で、12未満には設定できません。開発モードではこの設定に関わらず常に8です。",
    help_about_two_step: "2 段階認証について",
    help_two_step_body: "2 段階認証（認証アプリまたはパスキー）は、サーバー全体の切り替えとしてではなく、本人が自分のアカウントページから有効にします。登録時に発行されるリカバリーコードを使うと、2つ目の要素を紛失した場合でもサインインできます。",
    help_about_smtp_tls: "SMTPとTLSについて",
    help_smtp_tls_body: "STARTTLS（587）は平文で始まり TLS に切り替わります。暗黙的 TLS（465）は最初のバイトから暗号化されます。sui-id がこのアドレスから送るメールは 2 種類です。パスワード再設定のリンクと、パスワードが変更されたときのお知らせです。",
    help_about_requires_review: "「レビュー待ち」について",
    help_requires_review_body: "プロバイダーは、確認に合格して有効化されるまで「レビュー待ち」です。追加した直後、信頼ポリシーを変更した後、無効化した後も同じです。「確認して有効化」はすべての確認を実行し、すべて合格した場合にのみ有効化します。「確認のみ」は同じ確認を実行するだけで、何も変更しません。",
    help_about_chain_check: "チェーンチェックについて",
    help_chain_check_body: "各行のハッシュはその行の内容と直前の行のハッシュから計算されるため、行は鎖のようにつながっています。この検査は直近の行のつながりを計算し直し、一致しない最初の行を報告します。これで sui-id の外で変更・削除された行がわかります。ただし、データベースに書き込める人に対する証明にはなりません。その人は、変更した行より後のつながりをすべて計算し直せるからです。",
    help_about_storage_paths: "保存先パスについて",
    help_storage_paths_body: "データベースにはすべてのアカウントと設定が入っており、その中の秘密情報はマスターキーで復号されます。マスターキーは SUI_ID_MASTER_KEY が設定されていればそこから、なければここに表示された鍵ファイルから読み込まれます。バックアップには sui-id backup create を使ってください。サーバーの稼働中でも整合したコピーを取り、鍵ファイルも含むため、このホストの外へ持ち出す前に --encrypt を付けてください。鍵のないデータベースファイルのコピーでは、秘密情報はすべて失われます。",
    help_about_redirect_uri: "Redirect URI とは",
    help_redirect_uri_body: "サインイン後、sui-id はここに登録されたアドレスにのみユーザーを戻します。基本的に完全一致で照合されますが、パブリックアプリ自身のループバックアドレスだけはポート番号が異なっても構いません。本番サイトとテストサイトなど、アプリがサインインを受け取る場所ごとに 1 つずつ追加してください。",
    help_about_additional_scopes: "追加スコープについて",
    help_additional_scopes_body: "自分のAPIが確認するスコープのみを入力してください。sui-id 自身はこれらのスコープを解釈せず、アプリが受け取るアクセストークンに含めるだけです。",

    // Admin: ダッシュボード (RFC 029)
    dashboard_title: "ダッシュボード",
    dashboard_lede: "システムの概要と最近のアクティビティ。",
    dashboard_stat_users: "ユーザー",
    dashboard_stat_clients: "アプリ",
    dashboard_stat_sessions: "アクティブセッション",
    dashboard_stat_service_status: "サービス状態",
    dashboard_stat_service_ok: "稼働中",
    dashboard_activity_title: "サインイン活動",
    dashboard_activity_period: "期間",
    // Dashboard extensions (RFC 051)
    dashboard_greeting: |u| format!("こんにちは、{u} さん。"),
    dashboard_aria_stats: "統計情報",
    dashboard_aria_action_required: "対応が必要な項目",
    dashboard_action_required_title: "対応が必要",
    dashboard_activity_success: "成功",
    dashboard_activity_failure: "失敗",
    dashboard_activity_hover_hint: "ホバーで各バケットの詳細を表示。",
    dashboard_oidc_endpoint_discovery: "Discovery",
    dashboard_oidc_endpoint_jwks: "JWKS",
    dashboard_sparkline_aria: "サインイン活動のスパークライン",
    dashboard_sparkline_tooltip: |label, success, failure| {
        format!("{label} : 成功 {success} / 失敗 {failure}")
    },

    // ダッシュボード：オペレータープロンプト (RFC 031)
    dashboard_warn_smtp: "パスワードリセットメールが無効です。システム → メール で SMTP を設定してください。",
    dashboard_warn_hibp: "パスワード漏洩チェックがオフです。次から変更できます：",
    dashboard_warn_cookie_insecure: "Cookie Secure フラグがオフです。本番環境では、設定ファイルの [server] で cookie_secure = true にしてください。",
    dashboard_warn_console_no_factor: |n| {
        format!(
            "2 段階認証が未設定の管理者または監査者が {n} 件あります。サインインはできますが、設定するまで管理コンソールは使えません。"
        )
    },
    dashboard_warn_old_signing_key: |age| {
        format!("最も古い署名鍵は{age}日経過 — ローテーション推奨。")
    },
    dashboard_warn_outbox_stuck: |n| format!("{n}件のメールが1時間以上送信待ち。"),
    dashboard_range_24h: "過去 24 時間",
    dashboard_range_7d: "過去 7 日間",
    dashboard_range_30d: "過去 30 日間",
    settings_email_test_passed: "SMTP 接続テストが成功しました。",
    settings_email_test_failed: |e| format!("SMTP 接続テストに失敗しました: {e}"),
    settings_email_saved: "メール設定を保存しました。",
    dashboard_warn_pending_resets: |n| format!("未使用のパスワードリセットリンク{n}件。"),
    dashboard_gs_title: "はじめに",
    dashboard_gs_done: "はじめに: 完了",
    dashboard_gs_step1: "管理者アカウントを保護する",
    dashboard_gs_step2: "メールを設定する（パスワードリセットとリカバリーに必要）",
    dashboard_gs_step3: "最初のアプリを追加する",
    dashboard_gs_step4: "サインインとセッションの設定を確認する",
    dashboard_gs_step5: "フェデレーションプロバイダーを追加する",
    dashboard_gs_status_done: "完了",
    dashboard_gs_status_recommended: "推奨",
    dashboard_gs_status_optional: "任意",
    dashboard_warn_backup_overdue: |review_at, custody_reference| {
        format!(
            "保持されているローテーション前のマスターキーのバックアップがレビュー期限（{review_at}）を過ぎています（カストディ参照: {custody_reference:?}）。`sui-id admin master-key backup remove`（破棄済みまたは再暗号化済みの場合）または `sui-id admin master-key backup renew` で対応してください。"
        )
    },
    dashboard_warn_federation_requires_review: |n| {
        format!("{n}件のフェデレーションプロバイダーが、有効化前にレビューを必要としています。")
    },

    // Admin: ユーザー管理 (RFC 029)
    users_title: "ユーザー管理",
    users_lede: "ユーザーアカウントの作成と管理。",
    users_create_section: "新しいユーザーを追加",
    users_create_button: "ユーザーを作成",
    users_table_section: "ユーザー一覧",
    users_table_th_status: "状態",
    users_table_th_mfa: "2 段階認証",
    users_is_admin_label: "管理者権限を付与する",
    // Users extensions (RFC 051)
    users_count_caption: |from, to, total| format!("{total} 名中 {from}–{to} 名を表示中。"),
    users_label_username: "ユーザー名",
    users_label_display_name: "表示名（任意）",
    users_label_email: "メールアドレス（任意）",
    users_create_password_note: "ここではパスワードを設定しません。アカウントを作成したあと、復旧リンクを発行します。ユーザー本人がそのリンクを開いて自分のパスワードを決めます。",

    // Admin: クライアント編集 (RFC 051)
    client_edit_title: "アプリを編集",
    client_edit_basic_section: "基本情報",
    client_edit_basic_note: "Client ID・種別（confidential/public）・client secret は作成時に固定されます。これらを変更したい場合は削除して登録し直してください。",
    client_edit_lapsed_notice: "保存前に本人確認が失効しました。",
    client_create_lapsed_notice: "このアプリを作成する前に本人確認が失効しました。",
    step_up_confirm_link_label: "本人確認を行う",
    step_up_confirm_link_suffix: |button| {
        format!("を新しいタブで行い、このページに戻って「{button}」を押してください。")
    },
    client_edit_new_secret_label: "新しい client secret（このページでのみ表示）：",
    client_rotate_secret_button: "シークレットをローテーション",
    client_edit_label_client_id: "Client ID",
    client_edit_label_kind: "種別",
    client_edit_label_status: "状態",
    client_edit_label_created_at: "作成日時",
    client_edit_label_updated_at: "最終更新",

    // Admin: クライアント管理 (RFC 029)
    clients_title: "アプリ管理",
    clients_lede: "OIDC アプリの登録と管理。",
    clients_create_section: "アプリを追加",
    clients_table_section: "登録済みアプリ",
    clients_secret_once_banner: "クライアント Secret は今だけ表示されます。安全な場所に保存してください。",
    clients_table_th_name: "名前",
    clients_table_th_kind: "種別",
    clients_table_th_status: "状態",
    clients_single_realm_note: "sui-id は単一レルム IdP です。すべてのユーザーがすべてのアプリを利用できます。スコープはユーザーを制限するのではなく、アプリが要求できる情報の範囲を制限します。",
    clients_disable_button: "無効化",
    clients_enable_button: "有効化",
    // Clients page extensions (RFC 051)
    clients_table_th_client_id: "クライアント ID",
    clients_count_caption: |from, to, total| format!("{total} 件中 {from}–{to} 件を表示中。"),
    clients_label_app_name: "アプリケーション名",
    clients_label_confidential_checkbox: "Confidential client（client secret を発行する）",
    clients_button_register: "登録",

    // Clients page: application-identity links (RFC 140 stage 1)
    clients_label_homepage_uri: "ホームページ URL（任意）",
    clients_label_privacy_policy_uri: "プライバシーポリシー URL（任意）",
    clients_label_tos_uri: "利用規約 URL（任意）",

    // The app form (RFC 149 Q4)
    clients_section_about: "アプリについて",
    clients_section_redirect_uris: "サインイン後に戻る先",
    clients_label_post_logout_uris: "Post-logout redirect URIs（任意）",
    clients_section_scopes: "アプリが要求できる情報",
    clients_uri_redirect_label: |n| format!("Redirect URI {n}"),
    clients_uri_post_logout_label: |n| format!("Post-logout URI {n}"),
    clients_uri_redirect_label_template: "Redirect URI {n}",
    clients_uri_post_logout_label_template: "Post-logout URI {n}",
    clients_uri_empty_suffix: "（未入力）",
    clients_button_add_another: "もう1つ追加",
    clients_button_remove: "削除",
    clients_scope_openid_desc: "必須：アプリにユーザーを識別させます。",
    clients_scope_profile_desc: "ユーザーの名前と表示名。",
    clients_scope_email_desc: "ユーザーのメールアドレスと、確認済みかどうか。",
    clients_scope_offline_access_desc: "再度のサインインなしでアプリをサインイン状態に保ちます（リフレッシュトークン）。",
    clients_label_additional_scopes: "追加スコープ",
    clients_hint_additional_scopes: "自分のAPIが確認するスコープのみ。スペースで区切ってください。",
    clients_error_additional_scope_syntax: |tok| {
        format!("「{tok}」は正しいスコープトークンではありません。")
    },
    clients_error_additional_scope_is_standard: |standard| {
        format!("「{standard}」は上のチェックボックスにあります。そちらにチェックしてください。")
    },
    clients_error_additional_scope_near_miss: |typed, standard| {
        format!(
            "「{typed}」は標準スコープ「{standard}」に似ています。上の {standard} にチェックするか、スペルを確認してください。"
        )
    },
    clients_error_name_required: "名前を入力してください。",
    clients_error_redirect_uri_not_url: "正しいURLではありません。",
    clients_error_redirect_uri_scheme: "https:// で始まる必要があります（http:// はテスト用の localhost、127.0.0.1、::1 の場合のみ許可されます）。",
    clients_error_redirect_uri_fragment: "# フラグメントを含めることはできません。",

    // Admin: 監査ログ (RFC 029)
    audit_lede: "管理操作の履歴（新しい順）。",

    // 監査ログ強化 (RFC 033)
    audit_chain_ok: "監査チェーンは正常です。",
    audit_chain_broken: "監査チェーンの整合性チェックに失敗しました。早急に調査してください。",
    audit_filter_label: "イベントで絞り込む",
    audit_filter_hint: "例: auth.login",
    audit_export_csv: "CSV でエクスポート",
    // Audit log extensions (RFC 051)
    audit_entry_count_caption: |total, per_page| {
        format!("一致する {total} 件（1 ページあたり最大 {per_page} 件）。")
    },
    pager_previous: "← 前へ",
    pager_next: "次へ →",
    audit_filter_button: "フィルター",
    audit_chain_broken_note: |seq| format!("seq={seq} で不一致を検出。すぐに調査してください。"),
    audit_chain_ok_note: |checked, legacy| {
        format!("末尾 {checked} 行を検査。レガシー(v0.17 以前)未ハッシュ行: {legacy}")
    },
    // 監査チェーン: 検証不能という結果 (RFC 121)
    audit_chain_could_not_verify: "監査チェーンを検証できませんでした。",
    audit_chain_could_not_verify_note: |detail| {
        format!(
            "検査そのものが完了しませんでした（{detail}）。「問題なし」とは異なります。\
             どちらとも判断せず、まず原因を調査してください。"
        )
    },

    // Admin: 署名キー (RFC 029)
    signing_keys_title: "署名キー",
    signing_keys_lede: "JWT 署名用 Ed25519 キーの管理。",
    signing_keys_rotate_section: "キーローテーション",
    signing_keys_rotate_button: "署名キーをローテーション",
    signing_keys_table_section: "全キー",
    signing_keys_th_algorithm: "アルゴリズム",
    signing_keys_th_status: "状態",
    signing_keys_th_created: "作成日",
    signing_keys_th_moment: "日時",
    signing_keys_in_use_badge: "(使用中)",
    signing_keys_publishing_badge: "公開中",
    // Signing keys extensions (RFC 051)
    signing_keys_count_caption: |n| format!("{n} 件登録。"),
    signing_keys_th_key_id: "Key ID",

    // 危険操作の確認画面 (RFC 030)
    confirm_cancel: "キャンセル",
    badge_recoverable: "復旧可能",
    badge_not_recoverable: "不可逆",
    confirm_disable_title: "ユーザーを停止しますか？",
    confirm_disable_impact: "このユーザーは再有効化されるまでサインインできなくなります。",
    confirm_disable_reversibility: "ユーザー一覧から元に戻せます。",
    confirm_disable_button: "ユーザーを停止",
    confirm_enable_title: "ユーザーを再有効化しますか？",
    confirm_enable_button: "ユーザーを有効化",
    confirm_delete_user_title: "ユーザーを削除しますか？",
    confirm_delete_user_impact: "このユーザーはユーザー一覧から完全に削除されます。監査履歴は保持されます。",
    confirm_delete_user_reversibility: "管理コンソールからは元に戻せません。",
    confirm_delete_user_button: "ユーザーを削除",
    confirm_role_change_title: "このユーザーのロールを変更しますか？",
    confirm_role_change_impact_to_admin: "完全な管理権限を持ちます。他のアカウントのロールを含め、すべての管理機能を読み取り・変更できます。",
    confirm_role_change_impact_to_auditor: "すべての管理機能(監査ログを含む)への読み取り専用アクセスになります。何も変更できません。",
    confirm_role_change_impact_to_user: "セルフサービスのみのアクセスになります。監査ログを含め、すべての管理機能を失います。",
    confirm_role_change_button: "ロールを変更",
    confirm_role_change_target_no_factor: |username| {
        format!(
            "{username} はまだ 2 段階認証を設定していません。設定すれば管理コンソールを使えるようになります。"
        )
    },
    confirm_reset_mfa_title: "2 段階認証をリセットしますか？",
    confirm_reset_mfa_impact: "ユーザーの TOTP 認証アプリとすべてのパスキーが削除されます。次回サインイン時に再登録が必要になります。",
    confirm_reset_mfa_reversibility: "この操作後、ユーザーは再登録できます。",
    confirm_reset_mfa_button: "2 段階認証をリセット",
    confirm_delete_client_title: "アプリを削除しますか？",
    confirm_delete_client_impact: "このアプリは完全に削除されます。このアプリに発行されたすべてのセッションとリフレッシュトークンが失効します。",
    confirm_delete_client_reversibility: "この操作は元に戻せません。",
    confirm_delete_client_button: "アプリを削除",
    confirm_disable_client_title: "このアプリを無効化しますか?",
    confirm_disable_client_impact: "無効化すると、このアプリのリフレッシュトークンが取り消され、再度有効化されるまで誰もこのアプリでサインインできなくなります。すでに発行されたアクセストークンは有効期限が切れるまで引き続き機能します。",
    confirm_disable_client_reversibility: "アプリは再度有効化できますが、取り消されたリフレッシュトークンは復元されません。",
    confirm_disable_client_button: "アプリを無効化",
    confirm_enable_client_title: "このアプリを有効化しますか?",
    confirm_enable_client_impact: "このアプリを通じてサインインできるようになります。無効化中にリフレッシュトークンが取り消されていた場合でも、有効化はそれらを復元しません。",
    confirm_enable_client_button: "アプリを有効化",
    confirm_enable_client_redirects: |uris| {
        format!("このアプリは次の送信先にユーザーを送ります: {uris}")
    },
    confirm_rotate_client_secret_title: "このアプリのシークレットをローテーションしますか?",
    confirm_rotate_client_secret_impact: "新しいシークレットが発行されます。現在のシークレットは直ちに使用できなくなります — アプリの設定も更新してください。",
    confirm_rotate_client_secret_reversibility: "この操作は取り消せません。以前のシークレットは使用できなくなります。",
    confirm_rotate_client_secret_button: "シークレットをローテーション",
    confirm_delete_signing_key_title: "署名キーを削除しますか？",
    confirm_delete_signing_key_impact: "このキーで署名されたまだ有効期限が切れていないトークンは即座に検証に失敗します。",
    confirm_delete_signing_key_valid_until: |at| {
        format!("このキーで署名されたトークンは {at} まで有効な場合があります。")
    },
    confirm_delete_signing_key_reversibility: "この操作は元に戻せません。トークンがすべて期限切れになった後にのみ削除してください。",
    confirm_delete_signing_key_button: "署名キーを削除",
    error_403_auditor_title: "読み取り専用アクセス",
    error_403_auditor_body: "お使いのアカウントは読み取り専用（監査者）アクセスです。この操作には管理者権限が必要です。",
    error_403_title: "アクセスが拒否されました",
    error_403_body: "このページを表示する権限がありません。",
    error_403_cross_site_body: "このフォームは別のウェブサイトから送信されたため、sui-idでは何も実行されませんでした。意図した操作であれば、sui-idを開いてそこで実行してください。",
    client_detail_readonly_title: "アプリの詳細",
    confirm_rotate_signing_key_title: "署名鍵のローテーション",
    confirm_rotate_signing_key_impact: "新しい署名鍵が発行されます。以前の鍵で署名されたトークンは有効期限まで引き続き有効です。",
    confirm_rotate_signing_key_count_suffix: |_n| "個の有効な署名鍵が失効します。".to_owned(),
    confirm_rotate_signing_key_count_zero: "失効する有効な署名鍵はありません。",
    confirm_rotate_signing_key_reversibility: "この操作は元に戻せません。以前の鍵は廃止されます。",
    confirm_rotate_signing_key_button: "鍵をローテーション",
    confirm_email_settings_title: "メール設定の確認",
    confirm_email_settings_impact: "以下の設定が保存されます：",
    confirm_email_settings_button: "設定を保存",
    confirm_email_settings_server_label: "サーバー",
    confirm_email_settings_encryption_label: "暗号化方式",
    confirm_email_settings_username_label: "ユーザー名",
    confirm_email_settings_sender_label: "送信者",
    confirm_email_settings_mail_label: "メール",
    confirm_email_settings_tls_implicit: "暗黙的TLS",
    confirm_email_settings_tls_starttls: "STARTTLS",
    confirm_email_settings_no_username: "なし",
    confirm_email_settings_enabled: "有効",
    confirm_email_settings_disabled: "無効",
    confirm_email_settings_new_password: "新しいパスワードが保存されます。",
    confirm_email_settings_keeps_password: "保存済みのパスワードはそのまま残り、このサーバーに送信されます。",
    confirm_email_settings_keeps_password_no_send: "保存済みのパスワードはそのまま残ります。",
    confirm_email_settings_no_password: "保存されているパスワードはありません。",
    confirm_email_settings_unusable_notice: "この確認は期限切れか、すでに使用されています。下のフォームは現在有効な設定です。変更が反映されていなければ、もう一度入力してください。",
    login_title_admin: "sui-id の管理にサインイン",
    login_body_admin: "管理者または監査者アカウントを使用してください。",
    login_title_self_service: "セキュリティ管理にサインイン",
    login_body_self_service: "2 段階認証、パスキー、セッション、パスワードを管理します。",
    login_body_oidc: "sui-id がこのアプリケーションのためにあなたの本人確認を行います。",
    theme_noscript_note: "テーマは端末の設定に従います。",
    empty_users: "まだユーザーがいません。",
    empty_users_cta: "最初のユーザーを作成",
    empty_clients: "まだアプリケーションが登録されていません。",
    empty_clients_cta: "最初のアプリケーションを登録",
    empty_signing_keys: "署名鍵が見つかりません。これは通常起こりません -- \
        セットアップ完了時に自動的に作成されるはずです。",
    empty_signing_keys_cta: "署名鍵のローテーション",
    empty_audit: "まだ監査イベントがありません。",
    empty_audit_no_match: "一致する監査イベントがありません。",
    error_summary_heading: "以下を修正してください：",
    dynamic_reg_token_issued_flash: "登録トークンを発行しました。",
    dynamic_reg_token_revoked_flash: "登録トークンを無効にしました。",
    dynamic_reg_registered_flash: "アプリを登録しました。",
    dynamic_reg_token_invalid: "登録トークンが無効、使い切り、または期限切れです。",
    dynamic_reg_token_expired: "登録トークンの有効期限が切れています。",
    scope_catalog_created_flash: "スコープを作成しました。",
    scope_catalog_deleted_flash: "スコープを削除しました。",
    button_edit: "編集",
    button_view_detail: "詳細を表示",

    // Admin: ユーザー詳細 (RFC 035)
    user_detail_back: "← ユーザー一覧へ",
    user_detail_auth_section: "認証",
    user_detail_totp_label: "認証アプリ (TOTP):",
    user_detail_passkeys_label: "パスキー:",
    user_detail_sessions_section: "アクティブセッション",
    user_detail_sessions_th_started: "開始日時",
    user_detail_sessions_th_expires: "期限",
    user_detail_sessions_th_factors: "認証方式",
    user_detail_activity_section: "最近のアクティビティ",
    user_detail_activity_caption: |n| format!("最新 {n} 件を表示中。"),
    user_detail_danger_zone_body: "これらの操作はユーザーのアクセスに影響し、取り消せない場合があります。各操作には確認が必要です。",
    role_admin: "管理者",
    role_auditor: "監査者",
    role_user: "ユーザー",
    user_detail_role_section: "アクセス権限",
    user_detail_role_change: "ロール変更",
    user_detail_role_saved: "ロールを更新しました。",
    user_detail_role_last_admin: "サインインできる管理者はこの人だけなので、権限を変更できません。先に、ほかの人を管理者にするか、無効になっている管理者を有効にしてください。",
    user_detail_identity_section: "本人情報",
    user_detail_display_name_label: "表示名",
    user_detail_language_label: "言語",
    user_detail_display_name_ldap_note: "この人物の氏名とメールアドレスはディレクトリから取得され、サインインごとに更新されます。変更はディレクトリ側で行ってください。",
    user_detail_language_no_preference: "指定なし",
    user_detail_identity_partial_failure: "表示名は保存されましたが、言語の変更に失敗しました。このページの現在の値を確認し、再度お試しください。",
    user_detail_rename_link: "名前を変更…",
    rename_page_title: "このユーザーのサインイン名を変更",
    rename_new_username_label: "新しいユーザー名",
    rename_note_old_name_stops: "古い名前は今すぐ使用できなくなります。新しいサインイン名をこの人に伝えてください。",
    rename_note_apps_receive_new_name: "profile スコープを許可されたアプリケーションには新しい名前が渡されます。",
    help_about_rename_methods: "認証アプリとパスキーについて",
    help_rename_methods_body: "認証アプリとパスキーは引き続き古い名前を表示し、問題なく機能します。",
    rename_submit_button: "名前を変更",
    rename_reserved_error: "この名前は以前使用されており、予約済みです。管理者は「ユーザー管理 → 予約済みの名前」からこの名前を解放できます。",
    username_in_use_error: "この名前は既に使用されています。",
    rename_empty_error: "名前を入力してください。",

    // Admin email change (RFC 101 series 2, R5; RFC 150 §3)
    user_detail_email_change_link: "メールアドレスを変更",
    user_detail_email_change_unavailable_smtp_off: "このアドレスを変更する前に、システム → メール で送信メールを設定してください。",
    user_detail_email_pending_change: |new_address, expires| {
        format!("{new_address} への変更が確認待ちです（期限: {expires}）")
    },
    user_detail_email_pending_cancel_button: "キャンセル",
    admin_email_change_form_title: "このユーザーのメールアドレスを変更",
    admin_email_change_form_label: "新しいメールアドレス",
    admin_email_change_form_button: "続ける",
    admin_email_change_confirm_title: "この変更を確認",
    admin_email_change_confirm_lede: |new_address, username, current| {
        format!(
            "確認用のリンクを {new_address} に送信します。{username} が署名入りの状態でそのリンクを開いた場合のみアドレスが変更されます。それまで {current} が有効です。"
        )
    },
    admin_email_change_confirm_no_current: |new_address, username| {
        format!(
            "確認用のリンクを {new_address} に送信します。{username} が署名入りの状態でそのリンクを開いた場合のみアドレスが変更されます。"
        )
    },
    admin_email_change_confirm_button: "確認リンクを送信",
    admin_email_change_confirm_cancel: "キャンセル",
    admin_email_change_cannot_sign_in_notice: |username| {
        format!("{username} がサインインできない場合は、先にリカバリーリンクを発行してください。")
    },
    admin_email_change_refused_directory: |username| {
        format!(
            "{username} のアドレスはディレクトリによって管理されており、ここでは確認できません。"
        )
    },
    admin_email_change_refused_same_address: |username| {
        format!("それは既に {username} のアドレスです。")
    },
    admin_email_change_refused_smtp_off: |username| {
        format!(
            "{username} のメールアドレスを変更するには確認メールの送信が必要ですが、このサーバーはメールを送信するよう設定されていません。先に システム → メール で送信メールを設定してください。"
        )
    },
    user_detail_email_change_recovery_link: "リカバリーリンクを発行",
    user_detail_email_change_sent_flash: "確認リンクを送信しました。本人が確認するまで変更は保留されます。",
    user_detail_email_change_cancelled_flash: "保留中のメールアドレス変更をキャンセルしました。",
    user_detail_email_change_mail_failed_flash: "確認リンクを送信できなかったため、保留中の変更はありません。メール設定を確認してから再度お試しください。",

    nav_retired_names_link: "予約済みの名前",
    retired_names_page_title: "予約済みの名前",
    retired_names_empty: "現在予約されている名前はありません。",
    retired_names_th_username: "ユーザー名",
    retired_names_th_last_holder: "最後の保持者",
    retired_names_th_retired_at: "予約日時",
    retired_names_release_link: "解放…",
    release_confirm_title: "このユーザー名を解放",
    release_confirm_last_holder_label: "最後の保持者",
    release_confirm_retired_at_label: "予約日時",
    release_confirm_warning_external: "sui-id の外部でこの名前をまだ参照しているものは、次にこの名前が与えられた人を指すようになります。",
    release_confirm_warning_app_keys: "ユーザー名でアカウントを識別するアプリは、次の保持者を元の保持者として扱います。",
    release_confirm_button: "解放",

    // 設定セクションキー
    settings_page_title_template: "設定",
    settings_setup_moved_notice: "セットアップは完了しています。この設定はここで変更します。",
    settings_basic_description: "現在の有効な設定を確認します。値を変更するには sui-id.toml を編集して再起動してください。",
    // Settings: Basic extensions (RFC 051)
    settings_basic_default_lang_hint: "ユーザーごとの設定がなく、言語クッキーもなく、ブラウザの Accept-Language がサポート対象の言語と一致しない場合のフォールバックとして使用されます。このコンソールを含む、すべてのページに適用されます。",
    settings_basic_kv_issuer: "Issuer",
    settings_basic_kv_listen: "Listen address",
    settings_basic_kv_cookie_secure: "Cookie Secure フラグ",
    settings_basic_kv_trusted_proxies: "Trusted proxies",
    settings_security_lede: "セッション制限、セキュリティヘッダー、CORS。",
    settings_security_session_section: "セッション制限",
    settings_security_session_lede: "アイドルタイムアウトと同時セッション数の上限。どちらも 0 で無効（デフォルト）、運用ポリシーに応じて設定します。",
    settings_security_idle_timeout_label: "アイドルタイムアウト（秒）",
    settings_security_max_sessions_label: "1 ユーザーあたり最大同時セッション数",
    settings_security_lockout_section: "アカウントロックアウト",
    settings_security_headers_section: "セキュリティヘッダー",
    // Settings: Security extensions (RFC 051)
    settings_security_idle_timeout_hint: "0 = 無効。0 < N ≤ 2,592,000 (= 30 日)。",
    settings_security_max_sessions_hint: "0 = 無効。1 ≤ N ≤ 1000。超過時は最も古いセッションが自動 revoke (FIFO)。",
    settings_security_idle_timeout_confirm_title: "アイドルタイムアウトを弱めますか?",
    settings_security_idle_timeout_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_idle_timeout_confirm_impact_to_off: |hours| {
        format!(
            "アイドルセッションは自動でサインアウトされなくなります。セッションは、サインインから {hours} 時間後に終了します。"
        )
    },
    settings_security_idle_timeout_confirm_impact_longer: "操作されていないセッションがより長く利用可能になります。",
    settings_security_idle_timeout_confirm_scope_note: "これは今後のすべてのセッションに適用され、既に開いているセッションも含まれます。",
    settings_security_idle_timeout_confirm_button: "弱めて保存する",
    settings_security_max_sessions_confirm_title: "同時セッション数の上限を弱めますか?",
    settings_security_max_sessions_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_security_max_sessions_confirm_impact_to_off: "上限がなくなります。1 つのアカウントがいくつでもセッションを同時に開いたままにできるようになります。",
    settings_security_max_sessions_confirm_impact_higher: "1 つのアカウントが同時に開けるセッション数が増えます。",
    settings_security_max_sessions_confirm_scope_note: "これは今後のすべてのアカウントに適用されます。",
    settings_security_max_sessions_confirm_button: "弱めて保存する",
    settings_security_lockout_hint_1: "段階的バックオフの上限値。プログレッシブな失敗時間が積み重なってもこの値を超えません。",
    settings_security_lockout_hint_2_pre: "管理者は ",
    settings_security_lockout_hint_2_post: " コマンドでいつでも解除できます。",
    settings_security_headers_perm_policy_label: "Permissions-Policy（最小）",
    settings_security_headers_hint: "管理コンソールはすべて上記ヘッダーを返します。/oauth2/* 系の公開エンドポイントは仕様上の必要に応じて一部省略します。",
    settings_security_cors_token_label: "Token endpoint の動的許可（登録 redirect_uris の origin）",
    settings_security_cors_public_label: "Discovery / JWKS / userinfo の公開許可（*）",
    settings_authentication_lede: "パスワードポリシー、多要素認証、OAuth 2.1 / OIDC トークン。",
    settings_auth_password_section: "パスワード",
    settings_auth_hibp_section: "パスワード漏洩チェック",
    settings_auth_hibp_off_label: "オフ",
    settings_auth_hibp_off_desc: "チェックを行わない。このサーバーから外部へのリクエストも発生しない。",
    settings_auth_hibp_warn_label: "警告（推奨）",
    settings_auth_hibp_warn_desc: "チェックを行い、一致があれば監査ログに記録するが、パスワードはそのまま受け付ける。",
    settings_auth_hibp_block_label: "ブロック",
    settings_auth_hibp_block_desc: "漏洩データで見つかったパスワードを拒否する。",
    settings_auth_hibp_dev_note: "開発モードでは最初はオフになっており、ローカルでの試用で外部へリクエストが送られることはありません。サーバーを再起動するまでは、ここで変更できます。",
    settings_auth_hibp_invalid: "認識できない漏洩チェックのモードです。",
    settings_auth_hibp_confirm_title: "パスワード漏洩チェックを弱めますか？",
    settings_auth_hibp_confirm_identity: |old, new| format!("{old} → {new}"),
    settings_auth_hibp_confirm_impact_to_warn: "漏洩データで見つかったパスワードも受け付けられるようになります。監査ログへの記録は続きますが、拒否はされません。",
    settings_auth_hibp_confirm_impact_to_off: "漏洩データとの照合自体が行われなくなります。",
    settings_auth_hibp_confirm_scope_note: "この変更は今後設定されるすべてのパスワードに適用されます。既存のパスワードを再チェックするものではありません。",
    settings_auth_hibp_confirm_button: "弱めて保存する",
    settings_auth_password_min_len_confirm_title: "パスワードの最小文字数を下げますか?",
    settings_auth_password_min_len_confirm_identity: |old, new| format!("{old} \u{2192} {new}"),
    settings_auth_password_min_len_confirm_impact: |len| {
        format!(
            "新しいパスワードは最短 {len} 文字まで短くできるようになります。既存のパスワードには影響しません。"
        )
    },
    settings_auth_password_min_len_confirm_scope_note: "これは今後設定されるすべてのパスワードに適用されます。既存のパスワードを短縮したり再チェックしたりすることはありません。",
    settings_auth_password_min_len_confirm_button: "下げて保存する",
    settings_auth_mfa_section: "2 段階認証",
    settings_auth_oidc_section: "OIDC / トークン設定",
    settings_logs_output_section: "ログ出力",
    settings_logs_audit_section: "監査ログ ハッシュチェーン",
    settings_advanced_build_section: "ビルド情報",
    settings_advanced_storage_section: "ストレージ",
    settings_advanced_record_counts: "レコード数",

    // OIDC 同意画面 (RFC 038)
    consent_title: "アクセスを許可しますか？",
    consent_app_wants_access: "が以下にアクセスを求めています：",
    consent_scope_openid: "本人確認",
    consent_scope_profile: "プロフィール（名前・言語）",
    consent_scope_email: "メールアドレス",
    consent_scope_offline_access: "ログイン状態を維持（リフレッシュトークン）",
    consent_scope_openid_desc: "サインインを確認し、固有IDを提供します。",
    consent_scope_profile_desc: "名前、言語設定、タイムゾーン。",
    consent_scope_email_desc: "メールアドレスと確認状況。",
    consent_scope_offline_access_desc: "不在中もアプリが代理でサインインを維持します。",
    consent_approve: "許可",
    consent_deny: "拒否",
    consent_legal_links_intro: "続行する前に、こちらをご確認ください:",
    consent_privacy_policy_link: "プライバシーポリシー",
    consent_tos_link: "利用規約",
    consent_policy_label: "同意ポリシー",
    consent_policy_none: "なし（同意画面をスキップ）",
    consent_policy_first_time: "初回のみ",
    consent_policy_always: "毎回確認",

    // RP主導のサインアウト確認 (RFC 097 stage 4 §2)
    logout_confirm_title: "sui-id からサインアウトしますか？",
    logout_confirm_app_asked: "{app} が sui-id にあなたのサインアウトを求めました。",
    logout_confirm_signed_in_as: "{name} としてサインインしています。",
    logout_confirm_everywhere: "これにより、すべてのデバイスでサインアウトします。",
    logout_confirm_submit: "サインアウト",
    logout_confirm_stay_signed_in: "サインインを続ける",

    // 設定: ページタイトル (RFC 039)
    settings_title_email: "設定 — メール",
    // 設定: 認証タブ本文 (RFC 039)
    settings_auth_min_length_label: "最小文字数",
    settings_auth_hash_algorithm_label: "ハッシュアルゴリズム",
    settings_auth_mfa_totp: "TOTP（認証アプリ）",
    settings_auth_mfa_passkey: "WebAuthn（パスキー）",
    settings_auth_mfa_recovery_label: "登録ごとのリカバリーコード数",
    settings_auth_access_token_ttl: "Access token 有効期限",
    settings_auth_id_token_ttl: "ID token 有効期限",
    settings_auth_refresh_token_ttl: "Refresh token 有効期限",
    settings_auth_refresh_rotate: "Refresh ローテーション",
    settings_auth_refresh_theft: "Refresh 盗難検知（ファミリー失効）",
    settings_auth_pkce_required: "PKCE 必須（全 client・全 flow）",
    // 設定: ログタブ本文 (RFC 039)
    settings_logs_recent_24h: "直近 24 時間のイベント",
    settings_logs_chain_broken_note: "ハッシュチェーンの不一致を検出しました。早急に調査してください。",
    settings_logs_chain_ok_note: "ハッシュチェーンは正常です。",
    // 設定: 詳細タブ本文 (RFC 039)
    settings_advanced_version_label: "sui-id バージョン",
    settings_advanced_schema_label: "スキーマバージョン",
    settings_advanced_server_time_label: "サーバ時刻",
    settings_advanced_db_file_label: "DB ファイル",
    settings_advanced_key_file_label: "マスターキーファイル",
    settings_advanced_manage_link: "管理 →",
    // 設定: メールタブ本文 (RFC 039)
    settings_email_lede: "パスワードリセットや変更通知メールの SMTP 設定。",
    settings_email_smtp_section: "SMTP 接続",
    settings_email_enable_label: "メール送信を有効化",
    settings_email_host_label: "SMTP ホスト",
    settings_email_port_label: "ポート",
    settings_email_port_hint: "587（STARTTLS）または 465（暗黙 TLS）が一般的です。",
    settings_email_tls_label: "TLS モード",
    settings_email_tls_implicit: "暗黙 TLS（465）",
    settings_email_username_label: "ユーザー名（任意）",
    settings_email_from_addr_label: "送信元アドレス",
    settings_email_from_name_label: "送信元表示名（任意）",
    settings_email_base_url_label: "公開 Base URL",
    settings_email_test_button: "接続をテスト",
    settings_email_test_hint: "現在の設定で SMTP サーバーへの接続を試みます。メールは送信されません。",

    // エラーページ (RFC 042)
    error_generic_lede: "リクエストを処理できませんでした。",
    error_request_id_label: "リクエスト ID",
    error_back_home: "ホームへ戻る",

    // RFC 042
    error_internal_lede: "問題が発生しました。サーバー管理者にお問い合わせください。",

    // RFC 042
    error_too_many_requests_lede: "しばらく時間をおいてから、もう一度お試しください。",

    dashboard_recent_events_title: "最近の重要イベント",

    dashboard_recent_events_empty: "重要なイベントはありません。",

    dashboard_recent_events_view_all: "全件を見る →",
    dashboard_recent_events_caption: |n| format!("最新 {n} 件を表示中。"),

    // /me/security タブ (RFC 040)
    me_tab_overview: "概要",
    me_tab_password: "パスワード",
    me_tab_apps: "アプリ",
    me_apps_title: "認証済みアプリ",
    me_apps_intro: "あなたとしてサインインできるアプリ。いつでも取り消せます。",
    me_apps_granted_on: "許可日",
    me_apps_last_used: "最終使用",
    me_apps_never_used: "未使用",
    me_apps_revoke_button: "アクセスを取り消す",
    me_apps_revoked: "アクセスを取り消しました。アプリは再度許可を求める必要があります。",
    me_apps_empty: "認証済みのアプリはありません。",
    me_tab_mfa: "2 段階認証",
    me_tab_passkey: "パスキー",
    me_tab_sessions: "セッション",
    me_tab_language: "言語",
    me_overview_lede: "ご自身のアカウントの概要：2 段階認証、パスキー、アクティブなセッション、最近のアクティビティ。",
    me_overview_console_needs_factor: "管理コンソールの利用にはアカウントの 2 段階認証が必要です。下の認証アプリやパスキーで設定してください。",
    me_console_removal_warning: "削除すると、管理コンソールの利用時に再度 2 段階認証の設定が必要になります。",
    me_overview_section_status: "セキュリティ状態",
    me_overview_section_activity: "最近のアクティビティ",
    me_overview_password_changed_notice: "パスワードを変更しました。",
    me_overview_activity_caption: |n| format!("最新 {n} 件を表示中。"),
    me_overview_label_mfa_totp: "2 段階認証（TOTP）",
    me_overview_label_passkeys: "パスキー",
    me_overview_no_recent_events: "最近の操作はまだ記録されていません。",

    // Account-page recovery event line (RFC 103 5b)
    me_overview_recovery_issued_by_admin: "{date} に、管理者があなたのアカウント復旧リンクを発行しました。",
    me_overview_recovery_issued_by_operator: "{date} に、運用担当者があなたのアカウント復旧リンクを発行しました。",
    me_overview_recovery_completed_self: "{date} に、メールで送られたリンクを使ってパスワードをリセットしました。",
    me_overview_recovery_completed_by_admin: "{date} に、管理者が発行したリンクを使ってパスワードがリセットされました。",
    me_overview_recovery_completed_by_operator: "{date} に、運用担当者が発行したリンクを使ってパスワードがリセットされました。",
    me_overview_label_email: "メールアドレス",
    me_overview_email_state_verified: "確認済み",
    me_overview_email_state_not_verified: "未確認",
    me_overview_email_state_directory: "ディレクトリによって管理されています",
    me_overview_email_state_no_address: "このアカウントにはメールアドレスが設定されていません",
    me_overview_email_send_link_button: "確認リンクを送信",
    me_overview_email_not_verified_smtp_on: "パスワードリセットのリンクは、確認済みのアドレスにのみ送信されます。",
    me_overview_email_not_verified_smtp_off: "確認にはメール送信が必要ですが、このサーバーはメールを送信しません。アカウントの復旧が必要な場合は管理者に連絡してください。",
    me_overview_email_not_verified_smtp_off_admin: "確認にはメール送信が必要ですが、このサーバーはメールを送信しません。システム → メール で送信メールを設定してください。",
    me_overview_email_sent_flash: |address| {
        format!("{address} にリンクを送信しました。24 時間有効です。")
    },
    me_overview_email_send_failed_flash: "リンクを送信できませんでした。しばらくしてから再度お試しいただくか、管理者にお問い合わせください。",
    me_overview_email_refused_outstanding_flash: |address| {
        format!(
            "{address} にすでに送信済みのリンクがあり、まだ有効です。最新のものをお使いください。\
             各リンクは送信から 24 時間で期限切れとなり、その後に新しいリンクを依頼できます。"
        )
    },
    me_overview_email_already_verified_flash: "このメールアドレスはすでに確認済みです。",
    me_overview_email_refused_directory_flash: "このアドレスはディレクトリによって管理されており、ここでは確認できません。",
    me_overview_email_refused_own_account_flash: "自分自身のアカウントに対して管理者としての変更を開始することはできません。自分のアカウントのセキュリティ設定を使用してください。",
    me_overview_email_change_sent_flash: |new_address| {
        format!("確認リンクを {new_address} に送信しました。")
    },
    me_overview_email_change_cancelled_flash: "保留中のメールアドレス変更をキャンセルしました。",
    setup_welcome_lang_picker_label: "言語選択",
    me_passkey_lede: "ご自身のアカウントに登録されたパスキーです。ここから追加・削除できます。",
    me_passkey_origin_warning: "パスキーは HTTPS または localhost 上でのみ使用できます。",
    me_passkey_section_title: "登録済みパスキー",
    me_passkey_button_rename: "名前を変更",
    me_passkey_nickname_label: "ニックネーム",
    me_passkey_added_notice: "パスキーを追加しました。",
    me_passkey_not_added_notice: "パスキーは追加されませんでした。認証器に残っている場合があります。必要であればそこから削除でき、今すぐ再度追加すれば成功します。",
    me_passkey_refused_notice: "パスキーは追加されませんでした。認証器に残っている場合があります。必要であればそこから削除できます。もう一度お試しいただくか、別の認証器をお使いください。",
    me_language_title: "表示言語",
    me_language_lede: "優先言語を設定します。未設定の場合はブラウザ設定またはサーバー既定値が使用されます。",
    me_language_use_default: "システム既定（Cookie / Accept-Language）",
    me_language_saved_flash: "言語設定を保存しました。",

    optional_reason_label: "理由（任意）",

    optional_reason_hint: "監査ログに記録されます。将来の管理者が経緯を確認できます。",

    // Administrator-issued recovery links (RFC 103)
    copy_noun_recovery_link: "復旧リンク",
    copy_noun_recovery_token: "復旧トークン",
    confirm_recovery_link_title: "アカウント復旧リンクを発行しますか？",
    confirm_recovery_link_impact: "一度だけ使える、有効期間 30 分のリンクが作成されます。ユーザーはこのリンクを開いて自分でパスワードを決めます。あなたがパスワードを見たり設定したりすることはありません。このユーザーの以前のリンクは無効になります。第二要素が設定されている場合、サインイン時には引き続き必要です。",
    confirm_recovery_link_reversibility: "リンクは、渡した後に取り消すことはできません。別のリンクを発行するか、ユーザーを無効化すると、このリンクは使えなくなります。",
    confirm_recovery_link_button: "復旧リンクを発行",
    recovery_link_handover: "リンクは、本人であることを確認できる手段で渡してください。たとえば、登録済みの番号への折り返し電話や、直接の手渡しです。依頼と同時に相手が示したアドレスや番号には送らないでください。有効期間は 30 分なので、すぐに渡してください。",
    recovery_reason_label: "理由（必須）",
    recovery_reason_hint: "監査ログに記録されます。1 行で、200 文字以内。",
    recovery_link_issued_title: "復旧リンクを発行しました",
    recovery_link_issued_once: "リンクが表示されるのはこの 1 回だけです。今すぐコピーしてください。このページを離れると再表示できません。",
    recovery_link_url_label: "リンク",
    recovery_link_url_aria: "復旧リンク",
    recovery_link_token_label: "トークン",
    recovery_link_token_hint: "メールやチャットのアプリがリンクの # 以降（フラグメント）を削除した場合は、リセット画面にこのトークンを貼り付けてもらってください。",
    recovery_link_token_aria: "復旧トークン",
    recovery_link_expires_label: "有効期限",
    recovery_link_invalidated_label: "無効にした以前のリンク",
    recovery_link_back: "ユーザーに戻る",
    recovery_refused_title: "復旧リンクを発行しませんでした",
    recovery_refused_unchanged: "何も変更されていません。",
    recovery_refused_reason_required: "理由の入力が必要です。",
    recovery_refused_reason_too_long: "理由が長すぎます。200 文字以内、かつ 512 バイト以内にしてください。",
    recovery_refused_reason_control: "理由に改行やタブなどの制御文字を含めることはできません。",
    recovery_refused_target_unknown: "そのユーザーは存在しません。",
    recovery_refused_target_self: "自分自身の復旧リンクは発行できません。セキュリティ設定でパスワードを変更するか、パスワードをお忘れの場合のページを使ってください。",
    recovery_refused_target_admin: "管理者アカウントは管理コンソールから復旧できません。ホスト上で運用担当者に sui-id admin issue-recovery-link を実行してもらってください。",
    recovery_refused_target_non_local: "このアカウントはディレクトリまたは外部プロバイダー経由でサインインするため、パスワードはここでは管理されません。",
    recovery_refused_target_federated: "このアカウントはフェデレーションプロバイダーにリンクされており、ローカルパスワードではなくそのプロバイダー経由でサインインします。先にリンクを解除してから、解除後に回復リンクを発行してください。",
    recovery_refused_target_disabled: "このユーザーは無効化されています。先にアカウントを有効化してください。",
    recovery_refused_target_deleted: "このユーザーは削除されています。",
    recovery_refused_throttled: "1 時間に発行できる復旧リンクの上限に達しました。しばらくしてからもう一度お試しください。",

    // RFC 096-B2 S5: フェデレーションプロバイダー管理コンソール。
    federation_providers_title: "フェデレーションプロバイダー",
    federation_providers_lede: "各アップストリームの ID プロバイダーの状態を確認し、有効化または無効化します。",
    federation_providers_th_name: "名前",
    federation_providers_th_issuer: "発行者",
    federation_providers_th_state: "状態",
    federation_providers_th_review: "レビュー状況",
    federation_providers_th_last_checked: "有効化時の確認日時",
    federation_providers_th_linked_users: "連携ユーザー",
    federation_providers_state_enabled: "有効",
    federation_providers_state_disabled: "無効",
    federation_providers_review_validated: "確認済み",
    federation_providers_review_requires_review: "レビュー待ち",
    federation_providers_never_checked: "—",
    federation_providers_linked_yes: "あり",
    federation_providers_linked_no: "なし",
    federation_providers_not_configured_note: "このプロバイダーを指す設定ブロックがありません。設定を復元して sui-id を再起動すると再度有効化できます。または削除することもできます。",
    federation_providers_check_and_enable_button: "確認して有効化",
    federation_providers_check_only_button: "確認のみ",
    federation_providers_disable_button: "無効化",
    empty_federation_providers: "フェデレーションプロバイダーはまだ設定されていません。設定ファイルに \
        追加してから、sui-id を再起動してください。",
    empty_federation_providers_cta: "設定リファレンス",
    federation_providers_enable_confirm_title: "このフェデレーションプロバイダーを確認して有効化",
    federation_providers_enable_confirm_body: "sui-id は今すぐアップストリームに接続し、ディスカバリードキュメントと署名キーを確認します。すべての確認に合格した場合のみプロバイダーを有効化します。",
    federation_providers_check_passed_flash: "すべての確認に合格しました。",
    federation_providers_disable_confirm_title: "このフェデレーションプロバイダーを無効化",
    federation_providers_disable_confirm_body: "このプロバイダーを通じたフェデレーションサインインは今すぐ停止します。進行中のサインインは終了します。ユーザーの連携情報は保持されます。",
    federation_providers_enabled_flash: "プロバイダーを確認し、有効化しました。",
    federation_providers_disabled_flash: "プロバイダーを無効化しました。",
    federation_providers_already_disabled_flash: "プロバイダーは既に無効化されていました。",
    fed_err_not_found: "このプロバイダーはもう存在しません。一覧を再読み込みしてください。",
    fed_err_storage: "プロバイダーを更新できませんでした。もう一度お試しください。問題が続く場合はサーバーログを確認してください。",
    fed_err_not_disabled: "このプロバイダーは既に有効です。再確認するには先に無効化してください。",
    fed_err_delete_still_enabled: "このプロバイダーはまだ有効です。先に無効化してから削除してください。",
    fed_err_not_in_configuration: "このプロバイダーを指す [[federation_providers]] ブロックがありません。追加して sui-id を再起動してください。",
    fed_err_policy_not_recorded: "このプロバイダーの信頼ポリシーはまだ記録されていません。sui-id を再起動してください。問題が続く場合はサーバーログを確認してください。",
    fed_err_transport: "アップストリームの ID プロバイダーに接続できませんでした。このホストのネットワーク、DNS、CA 証明書を確認し、サーバーログも確認してください。",
    fed_err_discovery: "アップストリームのディスカバリードキュメントが拒否されました。理由はサーバーログを確認してください。",
    fed_err_jwks: "アップストリームの署名キーが拒否されたか、利用できる署名キーがありません。理由はサーバーログを確認してください。",
    fed_err_auth_method_unsupported: "アップストリームはこのプロバイダーのクライアント認証方式を受け付けません。client_secret_env の設定をアップストリームのクライアント登録と照合してください。",
    fed_err_no_common_algorithm: "アップストリームはこのプロバイダーが受け付けるアルゴリズムで署名していません。対応するアルゴリズムを id_token_algs に追加して sui-id を再起動してください。",
    fed_err_changed_during_check: "確認の実行中にプロバイダーが変更されました。確認をもう一度実行してください。",
    fed_err_changed_since_check: "確認後にプロバイダーが変更されました。もう一度実行してください。",
    fed_err_check_too_old: "確認から 10 分以上経過しています。もう一度実行してください。",
    fed_err_step_up_lapsed: "確認の実行中に本人確認が失効しました。再度本人確認を行い、確認をもう一度実行してください。",

    fed_cause_invalid_issuer: "プロバイダーに設定されたissuerまたはallowed_originsが受け付けられません。issuerは公開ホスト名上の絶対https URL、各allowed originは正規形のhttpsオリジンである必要があります。プロバイダーの設定ブロックを確認してください。",
    fed_cause_not_absolute: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}が絶対URLではありません。これは使用できません。"
        )
    },
    fed_cause_not_https: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}がhttpsではありません。このプロバイダーはhttpsエンドポイントのみを使用します。"
        )
    },
    fed_cause_has_userinfo: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}にユーザー名またはパスワードが含まれています。これは許可されません。"
        )
    },
    fed_cause_has_query: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}にクエリ文字列が含まれています。これは許可されません。"
        )
    },
    fed_cause_has_fragment: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}にフラグメントが含まれています。これは許可されません。"
        )
    },
    fed_cause_noncanonical: |field| {
        format!(
            "アップストリームのディスカバリー文書の{field}が正規のURLではありません。これは使用できません。"
        )
    },
    fed_cause_origin_not_allowed: |field, origin| {
        format!(
            "アップストリームのディスカバリー文書は{field}を{origin}に置いていますが、このプロバイダーのallowed_originsにはそのオリジンがありません。\
         このオリジンを信頼する場合は、allowed_originsに追加してsui-idを再起動してください。"
        )
    },
    fed_cause_issuer_mismatch: "アップストリームのディスカバリー文書のissuerが設定されたissuerと完全に一致しません。両方をアップストリームの公開情報と照合してください。",
    fed_cause_response_types_missing_code: "アップストリームのディスカバリー文書のresponse_typesに\"code\"が含まれていません。sui-idは認可コードフローのみを使用します。",
    fed_cause_grant_types_missing_auth_code: "アップストリームのディスカバリー文書のgrant_typesに\"authorization_code\"が含まれていません。sui-idは認可コードフローのみを使用します。",
    fed_cause_code_challenge_missing_s256: "アップストリームのディスカバリー文書のcode_challenge_methodsに\"S256\"が含まれていません。sui-idはS256を必須としています。",
    fed_cause_auth_response_iss_not_true: "アップストリームのディスカバリー文書は、認可レスポンスに\"iss\"パラメータを送ることを確認していません。sui-idはこれを必須としています。",
    fed_cause_subject_types_missing_public: "アップストリームのディスカバリー文書のsubject_typesに\"public\"が含まれていません。sui-idはpublicサブジェクトを必須としています。",
    fed_cause_bounds_status: |code| {
        format!(
            "アップストリームはHTTPステータス{code}を返しました。ここでsui-idが受け付けるのは200 OKのみです。"
        )
    },
    fed_cause_bounds_content_type: "アップストリームの応答はJSONであると宣言していません（Content-Typeがないか、別の種類です）。",
    fed_cause_bounds_too_large: |limit| {
        format!("アップストリームの応答がsui-idの読み取り上限（{limit}バイト）を超えています。")
    },
    fed_cause_bounds_structure: |limit| {
        format!(
            "アップストリームの応答の一か所に含まれるメンバー・要素・文字の数が、sui-idの上限（{limit}）を超えています。"
        )
    },
    fed_cause_too_deep: |limit| {
        format!(
            "アップストリームの応答がsui-idの許容する深さ（{limit}階層）を超えてネストしています。これは有効な文書として使用できません。"
        )
    },
    fed_cause_duplicate_member: "アップストリームの応答にフィールド名の重複があります。これは有効な文書として使用できません。",
    fed_cause_not_json: "アップストリームの応答がJSONではありません。",
    fed_cause_jwks_not_object: "アップストリームの署名鍵文書はJSONですが、ルートがオブジェクトではありません。",
    fed_cause_jwks_no_keys: "アップストリームの署名鍵文書に\"keys\"配列がありません。",
    fed_cause_jwks_too_many_keys: |limit| {
        format!("アップストリームの署名鍵文書に{limit}個を超える鍵があります。")
    },
    fed_cause_jwks_key_not_object: "アップストリームの署名鍵のいずれかがオブジェクトではありません。",
    fed_cause_jwks_duplicate_kid: "アップストリームの署名鍵のうち2つが同じ鍵IDを共有しています。",
    fed_cause_no_ca_certificates: "このホストにはTLSを検証するCA証明書がありません。CA証明書バンドルをインストールしてsui-idを再起動してください。",
    fed_cause_dns_over_cap: |host, count, cap| {
        format!(
            "{host}は{count}個のアドレスを返しましたが、sui-idが受け付けるのは最大{cap}個までです。"
        )
    },
    fed_cause_dns_denied: |host, reason| {
        format!("{host}はsui-idが接続しないアドレスに解決されます（{reason}）。")
    },
    dns_class_private_network: "プライベートネットワークアドレス",
    dns_class_loopback: "ループバックアドレス",
    dns_class_link_local: "リンクローカルアドレス",
    dns_class_documentation: "ドキュメント・サンプル用アドレス",
    dns_class_broadcast_or_unspecified: "ブロードキャストまたは未指定アドレス",
    dns_class_translation_or_tunnel: "IPv4/IPv6変換またはトンネリング用アドレス",
    dns_class_reserved_for_special_use: "特定のプロトコル用に予約されたアドレス",
    fed_cause_tls: "アップストリームとのTLSハンドシェイクに失敗しました。このホストのCA証明書とアップストリームの証明書を確認してください。",
    fed_cause_timeout: "アップストリームへのリクエストがタイムアウトしました。このホストのネットワークとアップストリームの可用性を確認してください。",
    fed_cause_unreachable: "アップストリームに到達できませんでした。このホストのネットワークとDNSを確認し、サーバーログも確認してください。",
    fed_cause_no_jwks_uri: "アップストリームのディスカバリー文書にjwks_uriが指定されていません。署名鍵を見つけられません。",
    fed_cause_no_usable_key: "アップストリームの署名鍵のうち、両者が対応するアルゴリズムで使用できるものがありません。詳細はサーバーログを確認してください。",

    federation_providers_delete_button: "削除",
    confirm_delete_federation_provider_title: "このフェデレーションプロバイダーを削除",
    confirm_delete_federation_provider_impact_zero: "このプロバイダー経由でサインインするユーザーはいません。",
    confirm_delete_federation_provider_impact_suffix: |_n| {
        "人のユーザーがこのプロバイダー経由でサインインできなくなります。sui-id アカウント自体は残ります。".to_owned()
    },
    confirm_delete_federation_provider_reversibility: "この操作は取り消せません。",
    federation_providers_deleted_flash: "プロバイダーを削除しました。",
    fed_err_still_configured: "このプロバイダーを指す [[federation_providers]] ブロックがまだ存在します。先にブロックを削除して sui-id を再起動してください。削除しないと再起動時に再作成されます。",

    user_detail_federation_section: "フェデレーションサインイン",
    user_detail_federation_th_provider: "プロバイダー",
    user_detail_federation_th_linked: "連携日時",
    user_detail_federation_th_last_used: "最終利用",
    user_detail_federation_unlink_button: "連携解除",
    user_detail_federation_empty: "連携されたフェデレーションサインインはありません。",
    confirm_unlink_federation_title: "このフェデレーションサインインを解除",
    confirm_unlink_federation_impact: "{user} は {provider} 経由でサインインできなくなります。このリリースには再連携の手段がないため、管理コンソールから連携を元に戻すことはできません。",
    confirm_unlink_federation_sessions_note: "すでに開いているセッションと、アプリケーションに発行済みのトークンは有効なままです — 連携解除ではこれらは終了しません。終了するには、このユーザーのページでアカウントを無効化してください。",
    confirm_unlink_federation_sessions_link: "このユーザーのページへ",
    fed_err_link_not_found: "この連携は既に存在しません。ページを再読み込みしてください。",
    sign_in_method_password: "パスワード",
    sign_in_method_passkey: "パスキー",
    sign_in_method_other_federation: "別のフェデレーションプロバイダー",
    sign_in_method_directory: "組織のディレクトリ",
    join_sign_in_methods: |methods| methods.join("、"),
    confirm_unlink_federation_methods_remain: |methods| {
        format!("アカウントは残り、{methods}でサインインできます。")
    },
    confirm_unlink_federation_no_methods_remain: "{user} には他のサインイン方法がありません。この操作の後、まったくサインインできなくなります。再度アクセスできるようにするには、本人のページから回復リンクを発行してください。",
    confirm_unlink_federation_offer_heading: "次にできること",
    confirm_unlink_federation_offer_disable_link: "このユーザーを無効化",
    confirm_unlink_federation_offer_disable_text: "：開いているセッションとアプリケーションに発行済みのトークンを終了します。",
    confirm_unlink_federation_offer_delete_link: "このユーザーを削除",
    confirm_unlink_federation_offer_delete_text: "：アカウントとその個人データを削除します。",
    confirm_unlink_federation_offer_recovery_link_link: "回復リンクを発行",
    confirm_unlink_federation_offer_recovery_link_text: "：連携を解除した後に、本人が選ぶパスワードで再度アクセスできるようにします。連携が残っている間は回復リンクを発行できません。",

    continue_heading_named: |name| format!("{name} に戻ります"),
    continue_heading_unnamed: "アプリケーションに戻ります",
    continue_body: "このページが自動的に進まない場合は、続行を選択してください。",
    continue_link: "続行",

    login_own_account_link: "代わりにご自身のアカウントにサインイン",
};

// ── Formatters ───────────────────────────────────────────────────────────────

const JA_MONTHS: &[&str] = &[
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12",
];

fn ja_fmt_date(dt: DateTime<Utc>) -> String {
    format!(
        "{}年{}月{}日",
        dt.year(),
        JA_MONTHS[(dt.month() - 1) as usize],
        dt.day()
    )
}

fn ja_fmt_date_time(dt: DateTime<Utc>) -> String {
    format!("{} {}", ja_fmt_date(dt), fmt_time_shared(dt))
}

fn ja_fmt_relative(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - at).num_seconds();
    if secs < 0 {
        return "たった今".into();
    }
    if secs < 60 {
        return format!("{secs} 秒前");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins} 分前");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours} 時間前");
    }
    let days = hours / 24;
    if days < 30 {
        return format!("{days} 日前");
    }
    let months = days / 30;
    if months < 12 {
        return format!("{months} ヶ月前");
    }
    let years = months / 12;
    format!("{years} 年前")
}

/// Japanese (ja) date and number formatters.
pub static FORMATTERS_JA: Formatters = Formatters {
    fmt_date: ja_fmt_date,
    fmt_time: fmt_time_shared,
    fmt_date_time: ja_fmt_date_time,
    fmt_relative: ja_fmt_relative,
    fmt_count: fmt_count_shared,
};

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
