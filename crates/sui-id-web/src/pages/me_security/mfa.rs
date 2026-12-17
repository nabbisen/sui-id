//! /me/security mfa (RFC 065).

use super::*;
use crate::layout::{Chrome, Shell};

pub struct MeMfaData {
    pub shell: MeShellData,
    pub totp_enabled: bool,
    pub passkey_count: usize,
    pub recovery_codes_remaining: usize,
    /// Recovery codes shown once after enrollment or regeneration.
    /// Wrapped in an `<ol>` and prominent banner; this is the only
    /// chance to copy them since the server only stores hashes.
    pub fresh_recovery_codes: Option<Vec<String>>,
    pub csrf_token: String,
}

pub fn render_me_mfa(
    data: MeMfaData,
    flash: Option<Flash>,
    _is_dev: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let tabs = me_security_tabs(MeTab::Mfa, lang);
        let MeMfaData {
            shell,
            totp_enabled,
            passkey_count,
            recovery_codes_remaining,
            fresh_recovery_codes,
            csrf_token,
        } = data;
        // Recovery codes banner — shown once, immediately after enrollment
        // or regeneration. The server only keeps hashes; if the user
        // doesn't save these codes now, they're unrecoverable.
        let recovery_block = fresh_recovery_codes.map(|codes| {
            let lis: Vec<_> = codes
                .into_iter()
                .map(|c| view! { <li><span class="code">{c}</span></li> })
                .collect();
            view! {
                <div class="flash warn" role="status">
                    <div class="stack-tight">
                        <strong>{t.profile_recovery_save_now}</strong>
                        <p class="muted">{t.profile_recovery_save_lede}</p>
                        <ol>{lis}</ol>
                    </div>
                </div>
            }
        });
        // RFC 155 D4: disabling the authenticator app leaves this
        // account with only its passkeys -- simulate that state (totp
        // disabled, the same passkey_count already shown above) through
        // D7's own combination, not a fresh copy of the `||`.
        let would_have_no_factor_after_disable =
            !sui_id_store::repos::users::holds_a_factor(false, passkey_count);
        let mfa_disable_confirm_text =
            if shell.role.can_read_admin() && would_have_no_factor_after_disable {
                format!(
                    "{} {}",
                    t.profile_mfa_disable_confirm, t.me_console_removal_warning
                )
            } else {
                t.profile_mfa_disable_confirm.to_owned()
            };
        let mfa_disable_onsubmit = format!(
            "return confirm('{}');",
            mfa_disable_confirm_text.replace('\'', "\\'")
        );
        let csrf_for_enroll = csrf_token.clone();
        let csrf_for_disable = csrf_token.clone();
        let csrf_for_regen = csrf_token.clone();
        view! {
            <Shell title=t.me_tab_mfa.to_string() nav=Chrome::for_person(shell.username, shell.role, shell.holds_second_factor) lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <h1 class="page-header__title">{t.me_tab_mfa}</h1>
                    <p class="page-header__lede">{t.me_mfa_lede}</p>
                </header>
                {tabs}
                {flash_banner(flash)}
                {recovery_block}
                <div class="stack mt-4">
                    // TOTP card
                    <section class="card">
                        <h2 class="card__title">{t.profile_mfa_totp_card_title}</h2>
                        <div class="table-wrap">
                            <table>
                                <tbody>
                                    {kv_bool_badge(t, t.me_security_mfa_status_label, totp_enabled)}
                                    {totp_enabled.then(|| kv_row(
                                        t.me_security_mfa_recovery_section_label,
                                        (t.me_security_mfa_recovery_codes_remaining)(recovery_codes_remaining),
                                    ))}
                                </tbody>
                            </table>
                        </div>
                        <div class="row mt-3">
                            {if totp_enabled {
                                view! {
                                    <>
                                    <form method="post" action="/me/security/mfa/recovery-codes/regenerate"
                                          class="inline-el">
                                        <input type="hidden" name="_csrf" value=csrf_for_regen />
                                        <button type="submit" class="secondary">{t.profile_mfa_regenerate_codes}</button>
                                    </form>
                                    <form method="post" action="/me/security/mfa/disable"
                                          class="inline-el"
                                          onsubmit=mfa_disable_onsubmit>
                                        <input type="hidden" name="_csrf" value=csrf_for_disable />
                                        <button type="submit" class="danger">{t.profile_mfa_disable_button}</button>
                                    </form>
                                    </>
                                }.into_any()
                            } else {
                                view! {
                                    <form method="post" action="/me/security/mfa/enroll/start" class="stack">
                                        <input type="hidden" name="_csrf" value=csrf_for_enroll />
                                        <div>
                                            <button type="submit">{t.profile_mfa_enroll_button}</button>
                                        </div>
                                    </form>
                                }.into_any()
                            }}
                        </div>
                    </section>
                    // Passkeys summary
                    <section class="card">
                        <h2 class="card__title">{t.me_passkey_section_title}</h2>
                        <div class="table-wrap">
                            <table>
                                <tbody>
                                    {kv_row(t.profile_passkeys_section, passkey_count.to_string())}
                                </tbody>
                            </table>
                        </div>
                        <p class="mt-3">
                            <a href="/me/security/passkeys" class="button secondary">{t.me_tab_passkey}</a>
                        </p>
                    </section>
                </div>
            </Shell>
        }
    })
}
