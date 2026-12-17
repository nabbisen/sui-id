//! /me/security passkey (RFC 065).

use super::super::auth::PasskeyDescriptor;
use super::*;
use crate::layout::{Chrome, Shell};

pub struct MePasskeyData {
    pub shell: MeShellData,
    pub passkeys: Vec<PasskeyDescriptor>,
    /// False = origin is plain HTTP on a non-localhost host → show warning.
    pub origin_eligible: bool,
    /// RFC 155 D4: whether the authenticator app is enabled too -- if
    /// not, deleting the one remaining passkey leaves no factor.
    pub totp_enabled: bool,
    pub csrf_token: String,
}

pub fn render_me_passkey(
    data: MePasskeyData,
    flash: Option<Flash>,
    _is_dev: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let tabs = me_security_tabs(MeTab::Passkey, lang);
        let MePasskeyData {
            shell,
            passkeys,
            origin_eligible,
            totp_enabled,
            csrf_token,
        } = data;
        let can_read_admin = shell.role.can_read_admin();
        let passkey_count = passkeys.len();
        let warning = (!origin_eligible).then(|| {
            view! {
                <div class="banner banner--warning" role="alert">
                    {t.me_passkey_origin_warning}
                </div>
            }
        });
        let rows: Vec<_> = passkeys.iter().map(|p| {
            let cred_id = p.id.clone();
            let nick = p.nickname.clone();
            let nick2 = p.nickname.clone();
            let csrf = csrf_token.clone();
            let delete_action = format!("/me/security/passkeys/{}/delete", cred_id);
            let rename_input_id = format!("rename-nickname-{cred_id}");
            let rename_hint_id = format!("rename-nickname-{cred_id}-hint");
            let rename_hint_id_for_span = rename_hint_id.clone();
            // RFC 155 D4: deleting *this* passkey leaves only the other
            // passkeys and the authenticator app, through D7's own
            // combination (holds_a_factor), not a fresh copy of the `||`.
            let would_have_no_factor_after_delete =
                !sui_id_store::repos::users::holds_a_factor(totp_enabled, passkey_count - 1);
            let delete_confirm_text = if can_read_admin && would_have_no_factor_after_delete {
                format!(
                    "{} {}",
                    t.profile_passkeys_delete_confirm, t.me_console_removal_warning
                )
            } else {
                t.profile_passkeys_delete_confirm.to_owned()
            };
            let delete_onsubmit = format!(
                "return confirm('{}');",
                delete_confirm_text.replace('\'', "\\'")
            );
            view! {
                <tr>
                    <td>
                        <strong>{nick}</strong>
                        <br/>
                        <span class="muted text-small">
                            {t.profile_passkeys_th_registered} ": " {p.created_at.format("%Y/%m/%d").to_string()}
                        </span>
                    </td>
                    <td>
                        <details>
                            <summary class="button secondary text-small">
                                {t.me_passkey_button_rename}
                            </summary>
                            <form method="post"
                                  action={format!("/me/security/passkeys/{cred_id}/rename")}
                                  class="mt-2">
                                <input type="hidden" name="_csrf" value=csrf.clone()/>
                                <div class="row">
                                    <input type="text" name="nickname" id=rename_input_id
                                           required=true maxlength="64"
                                           aria-describedby=rename_hint_id
                                           class="flex-1"/>
                                    <button type="submit">{t.button_save}</button>
                                </div>
                                <span id=rename_hint_id_for_span class="field__hint">
                                    {t.profile_passkeys_nickname_hint}
                                </span>
                            </form>
                        </details>
                    </td>
                    <td>
                        <form method="post" action=delete_action onsubmit=delete_onsubmit>
                            <input type="hidden" name="_csrf" value=csrf/>
                            <button type="submit" class="button danger"
                                    aria-label={format!("{} {nick2}", t.button_delete)}>
                                {t.button_delete}
                            </button>
                        </form>
                    </td>
                </tr>
            }
        }).collect();
        view! {
            <Shell title=t.me_passkey_section_title.to_string() nav=Chrome::for_person(shell.username, shell.role, shell.holds_second_factor) lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <h1 class="page-header__title">{t.me_passkey_section_title}</h1>
                    <p class="page-header__lede">{t.me_passkey_lede}</p>
                </header>
                {tabs}
                {flash_banner(flash)}
                {warning}
                <div class="stack mt-4">
                    {if rows.is_empty() {
                        empty_state(EmptyStateData {
                            message: t.profile_passkeys_empty.into(),
                            hint: None,
                            action: None,
                            compact: false,
                        }).into_any()
                    } else {
                        view! {
                            <div class="table-wrap">
                                <table><tbody>{rows}</tbody></table>
                            </div>
                        }.into_any()
                    }}
                    {origin_eligible.then(|| view! {
                        <section class="card">
                            <h3 class="card__title">{t.profile_passkeys_register_section}</h3>
                            <div id="passkey-register-error" class="banner banner--warning" role="alert" hidden=true>
                                {t.me_passkey_refused_notice}
                            </div>
                            <form id="passkey-register-form" method="post"
                                  action="/me/security/passkeys/register/start" class="stack">
                                <input type="hidden" name="_csrf" value=csrf_token.clone()/>
                                <div class="field">
                                    <label for="pk-nickname" class="field__label">
                                        {t.profile_passkeys_nickname_label}
                                    </label>
                                    <input id="pk-nickname" name="nickname" type="text" required=true
                                           maxlength="64"
                                           aria-describedby="pk-nickname-hint" />
                                    <span id="pk-nickname-hint" class="field__hint">{t.profile_passkeys_nickname_hint}</span>
                                </div>
                                <div>
                                    <button type="submit">{t.profile_passkeys_register_button}</button>
                                </div>
                            </form>
                        </section>
                    })}
                    <script src="/static/webauthn.js"></script>
                </div>
            </Shell>
        }
    })
}
