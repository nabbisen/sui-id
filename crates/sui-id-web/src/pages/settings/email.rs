//! Settings email tab (RFC 065).

use super::*;
use crate::layout::{Chrome, NavItem, Shell};

pub struct SettingsEmailData {
    pub configured: bool,
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub tls_mode: String,
    pub username: String,
    pub has_password: bool,
    pub from_address: String,
    pub from_name: String,
    pub base_url: String,
    /// RFC 088: false for auditors → render static rows instead of form.
    pub can_write: bool,
    /// RFC 144 (Refresh, §4): the signed-in administrator's own name,
    /// for the account menu — distinct from `username` above, which is
    /// the SMTP account's own username.
    pub admin_username: String,
}

pub fn render_settings_email(
    data: SettingsEmailData,
    csrf_token: String,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let SettingsEmailData {
            configured: _,
            enabled,
            host,
            port,
            tls_mode,
            username,
            has_password,
            from_address,
            from_name,
            base_url,
            can_write,
            admin_username,
        } = data;
        let csrf_save = csrf_token.clone();
        let csrf_test = csrf_token.clone();
        let port_str = port.to_string();
        let host_ro = host.clone();
        let username_ro = username.clone();
        let tls_mode_ro = tls_mode.clone();
        let from_address_ro = from_address.clone();
        let from_name_ro = from_name.clone();
        let base_url_ro = base_url.clone();
        // RFC 144 (Refresh, §3): visible hint, not a placeholder that
        // vanishes while typing — and the one case (has_password)
        // tells a reader something a static hint couldn't.
        let pw_hint = if has_password {
            t.settings_email_password_hint_change
        } else {
            t.settings_email_password_hint_none
        };
        let enabled_attr = if enabled { Some("checked") } else { None };
        let tls_implicit = if tls_mode == "implicit" {
            Some("selected")
        } else {
            None
        };
        let tls_starttls = if tls_mode == "starttls" {
            Some("selected")
        } else {
            None
        };
        // RFC 088 / RFC 108 C9: an auditor views this page but can
        // never submit it -- a visible `Save`/`Send test email` button
        // that always 403s is a dead button, the same gating
        // `authentication.rs` already does for its own forms.
        let smtp_row = if can_write {
            view! {
                <form method="post" action="/admin/settings/email" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_save />
                    <div class="field">
                        <label class="field__label">
                            <input type="checkbox" name="enabled" value="on" checked=enabled_attr />
                            " "{t.settings_email_enable_checkbox}
                        </label>
                        <span class="field__hint">
                            {t.settings_email_enable_hint}
                        </span>
                    </div>
                    <div class="field">
                        <label for="host" class="field__label">{t.settings_email_host_label}</label>
                        <input id="host" name="host" type="text" required=true value=host />
                    </div>
                    <div class="field">
                        <label for="port" class="field__label">{t.settings_email_port_label}</label>
                        <input id="port" name="port" type="number" min="1" max="65535"
                               required=true value=port_str />
                        <span class="field__hint">{t.settings_email_port_hint}</span>
                    </div>
                    <div class="field">
                        <label for="tls_mode" class="field__label">{t.settings_email_tls_label}</label>
                        <select id="tls_mode" name="tls_mode">
                            <option value="starttls" selected=tls_starttls>"STARTTLS (587)"</option>
                            <option value="implicit" selected=tls_implicit>{t.settings_email_tls_implicit}</option>
                        </select>
                    </div>
                    <div class="field">
                        <label for="username" class="field__label">{t.settings_email_username_label}</label>
                        <input id="username" name="username" type="text"
                               autocomplete="off" value=username />
                    </div>
                    <div class="field">
                        <label for="password" class="field__label">{t.settings_auth_password_section}</label>
                        <input id="password" name="password" type="password"
                               autocomplete="off" aria-describedby="password-hint" />
                        <span id="password-hint" class="field__hint">{pw_hint}</span>
                    </div>
                    <hr class="divider" />
                    <div class="field">
                        <label for="from_address" class="field__label">{t.settings_email_from_addr_label}</label>
                        <input id="from_address" name="from_address" type="email"
                               required=true value=from_address />
                    </div>
                    <div class="field">
                        <label for="from_name" class="field__label">{t.settings_email_from_name_label}</label>
                        <input id="from_name" name="from_name" type="text" value=from_name />
                    </div>
                    <div class="field">
                        <label for="base_url" class="field__label">{t.settings_email_base_url_label}</label>
                        <input id="base_url" name="base_url" type="url"
                               required=true value=base_url
                               aria-describedby="base_url-hint" />
                        <span id="base_url-hint" class="field__hint">
                            {t.settings_email_base_url_hint}
                        </span>
                    </div>
                    <button type="submit">{t.settings_email_save_button}</button>
                </form>
            }
            .into_any()
        } else {
            view! {
                <div class="table-wrap">
                    <table>
                        <tbody>
                            {kv_bool_badge(t, t.settings_email_enable_checkbox, enabled)}
                            {kv_code(t.settings_email_host_label, host_ro)}
                            {kv_text(t.settings_email_port_label, port_str)}
                            {kv_text(t.settings_email_tls_label, tls_mode_ro)}
                            {kv_code(t.settings_email_username_label, username_ro)}
                            {kv_code(t.settings_email_from_addr_label, from_address_ro)}
                            {kv_text(t.settings_email_from_name_label, from_name_ro)}
                            {kv_code(t.settings_email_base_url_label, base_url_ro)}
                        </tbody>
                    </table>
                </div>
            }
            .into_any()
        };
        // RFC 108 C9 (fix round 2, G2): an auditor can never submit this
        // card either -- leave the whole card out, not just its button,
        // so there is nothing here that reads as an offer to them.
        let test_card = can_write.then(|| {
            view! {
                <div class="card">
                    <h3 class="card__title">{t.settings_email_test_section}</h3>
                    <p class="muted">
                        {t.settings_email_test_lede}
                    </p>
                    <form method="post" action="/admin/settings/email/test" class="stack">
                        <input type="hidden" name="_csrf" value=csrf_test />
                        <button type="submit" class="secondary">{t.settings_email_test_button}</button>
                    </form>
                </div>
            }
        });

        view! {
            <Shell title=NavItem::Email.label(t).to_string() nav=Chrome::Console{username: admin_username, item: NavItem::Email} lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <div>
                        <p class="page-header__group">{NavItem::Email.group().label(t)}</p>
                        <h1 class="page-header__title">{NavItem::Email.label(t)}</h1>
                        <p class="page-header__lede">
                            {t.settings_email_lede}
                        </p>
                    </div>
                </header>
                {flash_banner(flash)}

                <div class="card">
                    <h3 class="card__title">
                        {t.settings_email_smtp_section}
                        {crate::components::help_details(
                            t,
                            t.help_about_smtp_tls.to_string(),
                            t.help_smtp_tls_body,
                            concat!(
                                crate::github_doc_url!("docs/src/guides/operators/email.md"),
                                "#configuring-smtp",
                            ),
                        )}
                    </h3>
                    {smtp_row}
                </div>

                {test_card}
            </Shell>
        }
    })
}
