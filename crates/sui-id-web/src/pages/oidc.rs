//! Page renderers for the "oidc" screen domain (RFC 065).

use super::common::*;
use leptos::prelude::*;
use sui_id_store::models::RegistrationSource;

pub struct ConsentData {
    pub client_name: String,
    pub requested_scopes: Vec<String>,
    pub csrf_token: String,
    /// RFC 008: optional application logo URL. For a dynamically
    /// registered client it is never fetched *by construction*: the
    /// `registered_via` gate in `render_consent` drops it before it reaches
    /// the page. For an admin-registered client it is emitted as `<img
    /// src>`; it is not fetched today only because `img-src 'self' data:`
    /// in `sui_id::http::security_headers` blocks the cross-origin load —
    /// a header in another crate, not a property of this field.
    pub logo_uri: Option<String>,
    /// RFC 008: optional application home-page URL.
    pub homepage_uri: Option<String>,
    /// RFC 140 stage 1: optional privacy-policy and terms-of-service
    /// URLs. Gated the same way as `homepage_uri`, in this renderer —
    /// never rendered for a dynamically registered client.
    pub privacy_policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    /// RFC 008; gate added RFC 095 M3 stage 5: how this client was
    /// registered. RFC 095 `:269-270` forbids the consent screen from
    /// emitting any automatic request for a dynamically registered
    /// `logo_uri` — the value is retained for operator/protocol inspection
    /// only. Typed rather than a `bool` so a call site can't pass an
    /// inverted flag unnoticed.
    pub registered_via: RegistrationSource,
}

pub fn render_consent(data: ConsentData, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        let client_name = data.client_name.clone();
        // RFC-MI-070: each scope item renders as a .consent-scope-item block
        // with a bold short label and a muted description sentence.
        // The raw scope slug is kept as a <code> tag for developer context.
        // Unmapped scopes fall back to the raw slug with no description.
        let scope_items: Vec<_> = data
            .requested_scopes
            .iter()
            .map(|s| {
                let (label, desc): (&'static str, Option<&'static str>) = match s.as_str() {
                    "openid" => (t.consent_scope_openid, Some(t.consent_scope_openid_desc)),
                    "profile" => (t.consent_scope_profile, Some(t.consent_scope_profile_desc)),
                    "email" => (t.consent_scope_email, Some(t.consent_scope_email_desc)),
                    "offline_access" => (
                        t.consent_scope_offline_access,
                        Some(t.consent_scope_offline_access_desc),
                    ),
                    _ => ("—", None),
                };
                let scope_str = s.clone();
                view! {
                    <li class="consent-scope-item">
                        <span class="consent-scope-item__title">{label}</span>
                        {desc.map(|d| view! {
                            <span class="consent-scope-item__desc">{d}</span>
                        })}
                        <code class="text-caption muted">{scope_str}</code>
                    </li>
                }
            })
            .collect();

        // RFC 008: application identity — logo and homepage link.
        // RFC 095 M3 stage 5: a dynamically registered client's logo must
        // never be emitted (`:269-270`) — gated here, in the renderer,
        // rather than by the caller, so the next caller of `render_consent`
        // cannot silently re-break it by forgetting the check.
        let logo_uri = match data.registered_via {
            RegistrationSource::Admin => data.logo_uri.clone(),
            RegistrationSource::Dynamic => None,
        };
        // RFC 094 M2b wave 4 stage 4: the same gate `logo_uri` already has,
        // just above — a dynamically registered client's homepage link
        // must never be emitted either, or a registrant-supplied URL
        // becomes the consent screen's most prominent link (it renders as
        // `<a href>` wrapping the client name).
        let homepage_uri = match data.registered_via {
            RegistrationSource::Admin => data.homepage_uri.clone(),
            RegistrationSource::Dynamic => None,
        };
        // RFC 140 stage 1: the same gate, for the two links stage 1
        // adds. Neither was rendered at all before this round, so there
        // is no prior behaviour to preserve for a dynamically
        // registered client here — only the rule to apply consistently
        // with `logo_uri`/`homepage_uri`'s own gate.
        let privacy_policy_uri = match data.registered_via {
            RegistrationSource::Admin => data.privacy_policy_uri.clone(),
            RegistrationSource::Dynamic => None,
        };
        let tos_uri = match data.registered_via {
            RegistrationSource::Admin => data.tos_uri.clone(),
            RegistrationSource::Dynamic => None,
        };
        let client_name_display = client_name.clone();

        let csrf = data.csrf_token.clone();
        view! {
            <crate::layout::AuthShell title=t.consent_title.to_string() lang=lang>
                // RFC-MI-070: .consent-card overrides the auth-card max-width to
                // give the scope list comfortable reading room (32rem vs 28rem).
                <div class="auth-card consent-card">
                    // RFC 008: show app logo if provided.
                    {logo_uri.map(|uri| view! {
                        <div class="consent-app-logo">
                            <img src=uri alt=client_name_display.clone()
                                 class="consent-app-logo__img" />
                            <p class="text-caption muted">{"App logo provided by the application"}</p>
                        </div>
                    })}
                    <h1>{t.consent_title}</h1>
                    <p class="consent-intro">
                        // RFC 008: wrap client name in a link to homepage if available.
                        {match homepage_uri {
                            Some(hp) => view! {
                                <><a href=hp target="_blank" rel="noopener noreferrer">
                                    <strong>{client_name}</strong>
                                </a>
                                " " {t.consent_app_wants_access}</>
                            }.into_any(),
                            None => view! {
                                <><strong>{client_name}</strong>
                                " " {t.consent_app_wants_access}</>
                            }.into_any(),
                        }}
                    </p>
                    <ul class="consent-scope-list">
                        {scope_items}
                    </ul>
                    // RFC 140 stage 1: privacy-policy and terms-of-service
                    // links, beside the scope list where a user deciding
                    // whether to grant access can reach them. Gated above,
                    // same as `logo_uri`/`homepage_uri`.
                    {(privacy_policy_uri.is_some() || tos_uri.is_some()).then(|| view! {
                        <p class="consent-legal-links text-caption muted">
                            {t.consent_legal_links_intro}" "
                            {privacy_policy_uri.map(|uri| view! {
                                <a href=uri target="_blank" rel="noopener noreferrer">
                                    {t.consent_privacy_policy_link}
                                </a>
                            })}
                            {tos_uri.map(|uri| view! {
                                <a href=uri target="_blank" rel="noopener noreferrer">
                                    {t.consent_tos_link}
                                </a>
                            })}
                        </p>
                    })}
                    // RFC: deny must not be a small text link — both Approve and
                    // Deny are POST forms with equal-weight buttons, so the user
                    // can make an informed choice using the keyboard.
                    <div class="row gap-2">
                        <form method="post" action="/oauth2/consent">
                            <input type="hidden" name="_csrf" value=csrf.clone() />
                            <input type="hidden" name="decision" value="approve" />
                            <button type="submit">{t.consent_approve}</button>
                        </form>
                        <form method="post" action="/oauth2/consent">
                            <input type="hidden" name="_csrf" value=csrf />
                            <input type="hidden" name="decision" value="deny" />
                            <button type="submit" class="secondary">{t.consent_deny}</button>
                        </form>
                    </div>
                </div>
            </crate::layout::AuthShell>
        }
    })
}

/// RFC 152 D3 (Q6c): `prompt=select_account`'s own two-choice page.
pub struct SelectAccountData {
    /// The signed-in account's display name (falling back to its
    /// username), shown on the *Continue as …* button.
    pub account_name: String,
    pub csrf_token: String,
    /// `select_account login` only (Q6c item 6): true when a sign-in
    /// just completed as a *different* account than the one this
    /// request was for — the page is shown again, for the new
    /// account, with a notice saying so.
    pub different_account_notice: bool,
}

pub fn render_select_account(data: SelectAccountData, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        let account_name = data.account_name.clone();
        let csrf = data.csrf_token.clone();
        let continue_label = format!("{} {account_name}", t.select_account_continue_as);
        view! {
            <crate::layout::AuthShell title=t.select_account_title.to_string() lang=lang>
                <div class="auth-card">
                    <h1>{t.select_account_title}</h1>
                    {data.different_account_notice.then(|| view! {
                        <div class="flash warn" role="status">
                            {t.select_account_different_account_notice}
                        </div>
                    })}
                    <div class="stack">
                        <form method="post" action="/oauth2/select_account">
                            <input type="hidden" name="_csrf" value=csrf.clone() />
                            <input type="hidden" name="decision" value="continue" />
                            <button type="submit">{continue_label}</button>
                        </form>
                        <form method="post" action="/oauth2/select_account">
                            <input type="hidden" name="_csrf" value=csrf />
                            <input type="hidden" name="decision" value="switch" />
                            <button type="submit" class="secondary">
                                {t.select_account_switch}
                            </button>
                        </form>
                    </div>
                    <p class="text-caption muted">
                        {t.select_account_switch_signs_out.replace("{name}", &account_name)}
                    </p>
                </div>
            </crate::layout::AuthShell>
        }
    })
}

/// RFC 097 stage 4 §2/§8.1: the one page both `GET /oauth2/logout` and
/// its button (`POST /oauth2/logout/confirm`) use for the *ask* outcome
/// of the decision function in `sui-id`'s `oidc.rs` — no app proof good
/// enough to end the session at once, but a browser session to ask.
pub struct LogoutConfirmData {
    /// The signed-in session's own account, display name or username —
    /// what the account menu shows. Always shown: a forged or
    /// mismatched token may name someone else's account.
    pub account_name: String,
    pub csrf_token: String,
    /// The app's name, only when its identity carries proof (a verified
    /// `id_token_hint`) or it is one an administrator added and named
    /// by a bare `client_id` — never a self-registered app's bare,
    /// unproven `client_id` (RFC 095 rules 8/9).
    pub app_name: Option<String>,
    /// The request's own parameters, echoed back as hidden fields so
    /// the confirm handler re-derives the return address from them
    /// rather than trusting a value this page computed earlier.
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<String>,
}

pub fn render_logout_confirm(data: LogoutConfirmData, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        let csrf = data.csrf_token.clone();
        let id_token_hint = data.id_token_hint.clone();
        let post_logout_redirect_uri = data.post_logout_redirect_uri.clone();
        let state = data.state.clone();
        let client_id = data.client_id.clone();
        view! {
            <crate::layout::AuthShell title=t.logout_confirm_title.to_string() lang=lang>
                <div class="auth-card">
                    <h1>{t.logout_confirm_title}</h1>
                    {data.app_name.clone().map(|app| view! {
                        <p>{t.logout_confirm_app_asked.replace("{app}", &app)}</p>
                    })}
                    <p>{t.logout_confirm_signed_in_as.replace("{name}", &data.account_name)}</p>
                    <p class="text-caption muted">{t.logout_confirm_everywhere}</p>
                    <div class="row gap-2">
                        <form method="post" action="/oauth2/logout/confirm">
                            <input type="hidden" name="_csrf" value=csrf />
                            {id_token_hint.map(|v| view! {
                                <input type="hidden" name="id_token_hint" value=v />
                            })}
                            {post_logout_redirect_uri.map(|v| view! {
                                <input type="hidden" name="post_logout_redirect_uri" value=v />
                            })}
                            {state.map(|v| view! {
                                <input type="hidden" name="state" value=v />
                            })}
                            {client_id.map(|v| view! {
                                <input type="hidden" name="client_id" value=v />
                            })}
                            <button type="submit">{t.logout_confirm_submit}</button>
                        </form>
                    </div>
                    <p>
                        <a href="/">{t.logout_confirm_stay_signed_in}</a>
                    </p>
                </div>
            </crate::layout::AuthShell>
        }
    })
}

#[cfg(test)]
mod tests;
