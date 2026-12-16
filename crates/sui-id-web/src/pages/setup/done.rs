use crate::layout::{NavItem, nav_path};
use crate::pages::common::render;
use leptos::prelude::*;

use super::setup_step_indicator;

/// Step 3 of 3 — completion.
pub fn render_setup_done(initialized: bool, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        if initialized {
            view! {
                <crate::layout::AuthShell title=t.setup_done_title.to_string() lang=lang>
                    {setup_step_indicator(2, lang)}
                    <h1>{t.setup_done_title}</h1>
                    <p class="muted">{t.setup_done_lede}</p>
                    <div class="card card--callout">
                        <h3 class="card__title">{t.setup_done_next_steps_title}</h3>
                        <ul class="muted ul-indent">
                            <li>{t.setup_done_next_step_two_factor}</li>
                            <li>{(t.setup_done_console_settings_note)(
                                t.settings_basic_default_lang,
                                &nav_path(NavItem::General, t),
                                t.settings_auth_hibp_section,
                                &nav_path(NavItem::SignInSettings, t),
                            )}</li>
                            <li>{t.setup_done_next_step_register_clients}</li>
                            <li>{t.setup_done_next_step_review_settings}</li>
                        </ul>
                    </div>
                    <p class="mt-4">
                        <a href="/me/security/overview" class="button">{t.setup_done_set_up_two_factor}</a>
                    </p>
                </crate::layout::AuthShell>
            }
            .into_any()
        } else {
            view! {
                <crate::layout::AuthShell title=t.setup_not_complete_title.to_string() lang=lang>
                    {setup_step_indicator(0, lang)}
                    <h1>{t.setup_not_complete_title}</h1>
                    <p class="muted">{t.setup_not_complete_lede}</p>
                    <p class="mt-4">
                        <a href="/setup" class="button">{t.setup_welcome_begin}</a>
                    </p>
                </crate::layout::AuthShell>
            }
            .into_any()
        }
    })
}
