//! Settings security tab (RFC 065).

use super::*;
use crate::layout::{Chrome, NavItem, Shell};

pub struct SettingsSecurityData {
    pub max_lockout_label: String,
    pub hsts_enabled: bool,
    pub csp_enabled: bool,
    pub x_frame_deny: bool,
    pub permissions_policy_minimal: bool,
    pub cors_token_dynamic_from_clients: bool,
    pub cors_public_endpoints_open: bool,
    /// v0.25.0 — current value in seconds, 0 = disabled.
    pub idle_session_timeout_secs: i64,
    /// v0.25.0 — current cap, 0 = disabled.
    pub max_concurrent_sessions: i64,
    /// CSRF token for the inline edit forms. Empty string is
    /// tolerated (forms no-op without it) but production callers
    /// should always pass a real token.
    pub csrf_token: String,
    /// RFC 088: false for auditors → render static rows instead of form.
    pub can_write: bool,
    /// RFC 144 (Refresh, §4): the signed-in administrator's name, for
    /// the account menu.
    pub username: String,
}

pub fn render_settings_security(
    data: SettingsSecurityData,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let SettingsSecurityData {
            max_lockout_label,
            hsts_enabled,
            csp_enabled,
            x_frame_deny,
            permissions_policy_minimal,
            cors_token_dynamic_from_clients,
            cors_public_endpoints_open,
            idle_session_timeout_secs,
            max_concurrent_sessions,
            csrf_token,
            can_write,
            username,
        } = data;
        let csrf_for_idle = csrf_token.clone();
        let csrf_for_cap = csrf_token.clone();
        // RFC 088 / RFC 108 C9: an auditor can view this page but never
        // submit it -- a visible `Save` button that always 403s is
        // exactly the "dead button" the RFC's guard looks for, same as
        // `authentication.rs`'s own two gated rows.
        let off_label = |n: i64| {
            if n == 0 {
                t.status_off.to_owned()
            } else {
                n.to_string()
            }
        };
        let idle_timeout_row = if can_write {
            view! {
                <form method="post" action="/admin/settings/security/idle-timeout" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_for_idle />
                    <div class="field">
                        <label for="idle-timeout" class="field__label">
                            {t.settings_security_idle_timeout_label}
                        </label>
                        <input id="idle-timeout" name="secs" type="number"
                               min="0" max="2592000"
                               value=idle_session_timeout_secs.to_string() />
                        <span class="field__hint">
                            {t.settings_security_idle_timeout_hint}
                        </span>
                    </div>
                    <div>
                        <button type="submit">{t.button_save}</button>
                    </div>
                </form>
            }
            .into_any()
        } else {
            view! {
                <div class="table-wrap">
                    <table>
                        <tbody>
                            {kv_text(t.settings_security_idle_timeout_label, off_label(idle_session_timeout_secs))}
                        </tbody>
                    </table>
                </div>
            }
            .into_any()
        };
        let max_sessions_row = if can_write {
            view! {
                <form method="post" action="/admin/settings/security/max-sessions" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_for_cap />
                    <div class="field">
                        <label for="max-sessions" class="field__label">
                            {t.settings_security_max_sessions_label}
                        </label>
                        <input id="max-sessions" name="cap" type="number"
                               min="0" max="1000"
                               value=max_concurrent_sessions.to_string() />
                        <span class="field__hint">
                            {t.settings_security_max_sessions_hint}
                        </span>
                    </div>
                    <div>
                        <button type="submit">{t.button_save}</button>
                    </div>
                </form>
            }
            .into_any()
        } else {
            view! {
                <div class="table-wrap">
                    <table>
                        <tbody>
                            {kv_text(t.settings_security_max_sessions_label, off_label(max_concurrent_sessions))}
                        </tbody>
                    </table>
                </div>
            }
            .into_any()
        };
        let session_forms = view! {
            <section class="section">
                <h2 class="section__title">
                    {t.settings_security_session_section}
                    {crate::components::help_details(
                        t,
                        t.help_about_session_limits.to_string(),
                        t.help_session_limits_body,
                        crate::github_doc_url!("docs/src/guides/operators/session-policy.md"),
                    )}
                </h2>
                <p class="muted">
                    {t.settings_security_session_lede}
                </p>
                <div class="card">{idle_timeout_row}</div>
                <div class="card">{max_sessions_row}</div>
            </section>
        };
        view! {
            <Shell title=NavItem::SessionsAndLockout.label(t).to_string() nav=Chrome::Console{username, item: NavItem::SessionsAndLockout} lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <div>
                        <p class="page-header__group">{NavItem::SessionsAndLockout.group().label(t)}</p>
                        <h1 class="page-header__title">{NavItem::SessionsAndLockout.label(t)}</h1>
                        <p class="page-header__lede">
                            {t.settings_security_lede}
                        </p>
                    </div>
                </header>
                {flash_banner(flash)}

                <div class="card">
                    <h3 class="card__title">
                        {t.settings_security_lockout_section}
                        {crate::components::help_details(
                            t,
                            t.help_about_lockout.to_string(),
                            t.help_lockout_body,
                            concat!(
                                crate::github_doc_url!("docs/src/guides/operators/authentication-hardening.md"),
                                "#account-lockout",
                            ),
                        )}
                    </h3>
                    <div class="table-wrap">
                        <table>
                            <tbody>
                                {kv_code(t.settings_security_lockout_section, max_lockout_label)}
                            </tbody>
                        </table>
                    </div>
                    <p class="muted mt-2-mb-0">
                        {t.settings_security_lockout_hint_1}
                        " "
                        {t.settings_security_lockout_hint_2_pre}
                        <span class="code">"sui-id admin user unlock"</span>
                        {t.settings_security_lockout_hint_2_post}
                    </p>
                </div>

                <div class="card">
                    <h3 class="card__title">{t.settings_security_headers_section}</h3>
                    <div class="table-wrap">
                        <table>
                            <tbody>
                                {kv_bool_badge(t, "HSTS (Strict-Transport-Security)", hsts_enabled)}
                                {kv_bool_badge(t, "Content-Security-Policy", csp_enabled)}
                                {kv_bool_badge(t, "X-Frame-Options: DENY", x_frame_deny)}
                                {kv_bool_badge(t, t.settings_security_headers_perm_policy_label, permissions_policy_minimal)}
                            </tbody>
                        </table>
                    </div>
                    <p class="muted mt-2-mb-0">
                        {t.settings_security_headers_hint}
                    </p>
                </div>

                <div class="card">
                    <h3 class="card__title">"CORS"</h3>
                    <div class="table-wrap">
                        <table>
                            <tbody>
                                {kv_bool_badge(t, t.settings_security_cors_token_label, cors_token_dynamic_from_clients)}
                                {kv_bool_badge(t, t.settings_security_cors_public_label, cors_public_endpoints_open)}
                            </tbody>
                        </table>
                    </div>
                </div>
                {session_forms}
            </Shell>
        }
    })
}
