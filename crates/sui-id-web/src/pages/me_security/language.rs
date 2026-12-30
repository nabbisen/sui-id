//! /me/security language (RFC 065).

use super::*;
use crate::layout::{Chrome, Shell};

pub struct MeLanguageData {
    pub shell: MeShellData,
    pub current_preferred_lang: Option<String>,
    pub csrf_token: String,
    /// True when the page was rendered immediately after a successful
    /// POST. The view shows a localised success banner (RFC 057).
    pub just_saved: bool,
}

pub fn render_me_language(
    data: MeLanguageData,
    flash: Option<Flash>,
    _is_dev: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let tabs = me_security_tabs(MeTab::Language, lang);
        let MeLanguageData {
            shell,
            current_preferred_lang,
            csrf_token,
            just_saved,
        } = data;
        let cur = current_preferred_lang.clone().unwrap_or_default();
        let default_checked = cur.is_empty();
        let radios: Vec<_> = language_choices(&cur)
            .into_iter()
            .map(|(value, label)| {
                let checked_against = value.clone();
                let cur = cur.clone();
                view! {
                    <label class="row row-gap2-center">
                        <input type="radio" name="locale" value=value.clone()
                               checked=move || cur == checked_against/>
                        {label}
                    </label>
                }
            })
            .collect();
        view! {
            <Shell title=t.me_language_title.to_string() nav=Chrome::for_person(shell.username, shell.role, shell.holds_second_factor) lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <h1 class="page-header__title">{t.me_language_title}</h1>
                    <p class="page-header__lede">{t.me_language_lede}</p>
                </header>
                {tabs}
                {flash_banner(flash)}
                {just_saved.then(|| view! {
                    <div class="banner banner--success mt-3" role="status">
                        {t.me_security_language_saved_banner}
                    </div>
                })}
                <div class="card mt-4">
                    <form method="post" action="/me/security/language" class="stack">
                        <input type="hidden" name="_csrf" value=csrf_token/>
                        <div class="field">
                            <div class="stack gap-2">
                                <label class="row row-gap2-center">
                                    <input type="radio" name="locale" value=""
                                           checked=default_checked/>
                                    {t.me_language_use_default}
                                </label>
                                {radios}
                            </div>
                        </div>
                        <div>
                            <button type="submit">{t.button_save}</button>
                        </div>
                    </form>
                </div>
            </Shell>
        }
    })
}
