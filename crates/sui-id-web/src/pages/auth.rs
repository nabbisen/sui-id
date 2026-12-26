//! Page renderers for the "auth" screen domain (RFC 065).

use super::common::*;
use crate::layout::{Chrome, Shell};
use leptos::prelude::*;
// RFC-MI-060: import the me_security tab helpers so render_password_change
// can render the route-tab strip that the other five /me/security/* pages
// already carry (deferred from RFC-MI-022).
use super::me_security::{EmailVerificationDisplay, MeTab, me_security_tabs};

/// RFC 096-B2 S5b: one enabled federation provider, as the login page
/// needs it — its route `slug` and the operator-chosen `display_name`
/// for its button's label. Nothing else about the provider (its trust
/// policy least of all) belongs on a page an end user, not an
/// administrator, sees.
#[derive(Clone)]
pub struct LoginFederationProvider {
    pub slug: String,
    pub display_name: String,
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Context that drives login-page copy (RFC 091 / v2.3 §4).
///
/// Derived in the handler from the `?next=` parameter; never from
/// user-supplied query params that haven't been validated.
#[derive(Debug, Clone)]
pub enum LoginContext {
    /// An explicit destination under the admin panel.
    AdminPanel,
    /// User is signing in to authorise an OIDC client.
    /// `client_name` comes from the *validated* client record.
    OidcAuthorize { client_name: String },
    /// User is signing in to manage their own security settings.
    SelfService,
    /// No destination was asked for (RFC 108 C10/R12): the page speaks
    /// to whoever is reading it, so it says only "Sign in" and names no
    /// role -- never `AdminPanel`'s "Use an administrator or auditor
    /// account", which presumes a destination that was never given.
    Generic,
}

#[allow(clippy::too_many_arguments)]
pub fn render_login(
    flash: Option<Flash>,
    next: Option<String>,
    lang: sui_id_i18n::Locale,
    // When true, renders a passkey sign-in button above the password form (RFC 034).
    show_passkey_option: bool,
    // RFC 091: context-aware copy. RFC 108 C10: required -- every caller
    // now names its own context explicitly, so one cannot be forgotten.
    context: LoginContext,
    // RFC 096-B2 S5b: every enabled federation provider, already ordered
    // by `display_name` by the caller. Empty means no group and no
    // divider at all -- cycle L's own "the login screen does not offer a
    // disabled provider at all" protection, now true for a real reason.
    federation_providers: Vec<LoginFederationProvider>,
    // RFC 152 D3 (Q6c) item 6, `select_account login` only: the account
    // this sign-in must be for, shown as fixed text rather than an
    // editable field. Purely cosmetic — the caller never trusts this
    // page to enforce the binding; `/oauth2/authorize`'s own check of
    // the returning session does that.
    fixed_username: Option<String>,
    // RFC 108 C10, stage 1 check fix round F4: true only for the
    // admin-panel refusal (`login_no_admin_access`) -- a way out that
    // signs in for no particular destination, landing on the same
    // account's own page instead of retrying the admin one.
    show_own_account_link: bool,
    // Whether a reset can be sent by mail. Without mail, /forgot-password
    // answers 404, so the page must not link to it.
    reset_by_mail: bool,
) -> String {
    render(move || {
        let next_value = next.clone().unwrap_or_default();
        let t = lang.strings();
        let fixed_username = fixed_username.clone();
        let next_query = next.clone().filter(|n| !n.is_empty());
        let federation_group = (!federation_providers.is_empty()).then(|| {
            let buttons: Vec<_> = federation_providers
                .iter()
                .map(|p| {
                    let href = match &next_query {
                        Some(n) => {
                            format!("/auth/federated/{}/start?next={}", p.slug, url_encode(n))
                        }
                        None => format!("/auth/federated/{}/start", p.slug),
                    };
                    let label = t.login_federation_button.replace("{name}", &p.display_name);
                    view! {
                        <a href=href class="button">{label}</a>
                    }
                })
                .collect();
            view! {
                <div class="divider-with-label" aria-hidden="true">
                    <span>{t.login_federation_divider}</span>
                </div>
                <div class="stack">{buttons}</div>
            }
        });
        let (page_title, page_body): (&'static str, Option<String>) = match &context {
            LoginContext::AdminPanel => (t.login_title_admin, Some(t.login_body_admin.to_owned())),
            LoginContext::Generic => (t.login_title, None),
            LoginContext::OidcAuthorize { client_name } => {
                // RFC 091 trusted-name invariant: client_name came from the
                // validated client record, never from a raw query param.
                (
                    t.login_title,
                    Some(format!("{} {client_name}", t.login_body_oidc)),
                )
            }
            LoginContext::SelfService => (
                t.login_title_self_service,
                Some(t.login_body_self_service.to_owned()),
            ),
        };
        let body_clone = page_body.clone();
        view! {
            <crate::layout::AuthShell title=page_title.to_string() lang=lang>
                <h1>{page_title}</h1>
                {body_clone.map(|b| view! { <p class="muted">{b}</p> })}
                {flash_banner(flash)}
                {show_passkey_option.then(|| view! {
                    <form id="passkey-login-form" method="post"
                          action="/admin/login/webauthn/start" class="stack">
                        <button type="submit">{t.login_passkey_primary}</button>
                    </form>
                    <div class="divider-with-label" aria-hidden="true">
                        <span>"or"</span>
                    </div>
                })}
                <form method="post" action="/admin/login" class="stack">
                    <input type="hidden" name="next" value=next_value />
                    {match &fixed_username {
                        Some(u) => view! {
                            <input type="hidden" name="username" value=u.clone() />
                            <input type="hidden" name="fixed_username" value=u.clone() />
                            <div class="field">
                                <span class="field__label">{t.login_username_label}</span>
                                <p class="text-emphasis">{u.clone()}</p>
                            </div>
                        }.into_any(),
                        None => view! {
                            <div class="field">
                                <label for="username" class="field__label">{t.login_username_label}</label>
                                <input id="username" name="username" type="text"
                                       required=true autocomplete="username"
                                       autofocus=true />
                            </div>
                        }.into_any(),
                    }}
                    <div class="field">
                        <label for="password" class="field__label">{t.login_password_label}</label>
                        <input id="password" name="password" type="password"
                               required=true autocomplete="current-password" />
                    </div>
                    <button type="submit">{t.login_submit}</button>
                </form>
                <p class="muted auth-meta-link">
                    {if reset_by_mail {
                        view! { <a href="/forgot-password">{t.login_forgot_password_link}</a> }.into_any()
                    } else {
                        view! { {t.login_forgot_password_ask_admin} }.into_any()
                    }}
                </p>
                {show_own_account_link.then(|| view! {
                    <p class="muted auth-meta-link">
                        <a href="/admin/login?next=%2Fme%2Fsecurity">{t.login_own_account_link}</a>
                    </p>
                })}
                {federation_group}
                {show_passkey_option.then(|| view! {
                    <script src="/static/webauthn.js"></script>
                })}
            </crate::layout::AuthShell>
        }
    })
}

// ---------- MFA challenge ----------

pub fn render_mfa_challenge(
    flash: Option<Flash>,
    csrf_token: String,
    has_passkey: bool,
    lang: sui_id_i18n::Locale,
    // RFC 096-B1 stage 12b: `Some` only for a federated continuation
    // (`FED_MFA_PENDING_COOKIE` present). The row's own CSRF-binding
    // value, rendered into a hidden field rather than left for the
    // browser to send the cookie back unprompted -- `repos::
    // federation_mfa_pending`'s own module doc states why the cookie
    // itself, `HttpOnly`, can never be the presented value.
    fed_csrf: Option<String>,
) -> String {
    render(move || {
        let t = lang.strings();
        let csrf_for_totp = csrf_token.clone();
        let csrf_for_pk = csrf_token.clone();
        let fed_csrf_field = fed_csrf.clone().map(|v| {
            view! { <input type="hidden" name="fed_csrf" value=v /> }
        });
        let passkey_block = if has_passkey {
            view! {
                <hr class="divider" />
                <p class="muted">{t.mfa_challenge_passkey_alt}</p>
                <form id="passkey-auth-form" method="post"
                      action="/admin/login/webauthn/start" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_for_pk />
                    <button type="submit" class="secondary">{t.mfa_challenge_passkey_button}</button>
                </form>
                <script src="/static/webauthn.js"></script>
            }
            .into_any()
        } else {
            {
                let _: () = view! { <></> };
                ().into_any()
            }
        };
        view! {
            <crate::layout::AuthShell title=t.mfa_challenge_shell_title.to_string() lang=lang>
                <h1>{t.mfa_challenge_title}</h1>
                {flash_banner(flash)}
                <p class="muted">{t.mfa_challenge_lede}</p>
                <form method="post" action="/admin/login/mfa" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_for_totp />
                    {fed_csrf_field}
                    <div class="field">
                        <label for="code" class="field__label">{t.mfa_challenge_code_label}</label>
                        <input id="code" name="code" type="text"
                               required=true autocomplete="one-time-code"
                               inputmode="text" autofocus=true />
                    </div>
                    <button type="submit">{t.mfa_challenge_submit}</button>
                </form>
                {passkey_block}
            </crate::layout::AuthShell>
        }
    })
}

// ---------- profile (MFA settings) ----------

pub struct PasskeyDescriptor {
    pub id: String,
    pub nickname: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub struct MfaSetupData {
    /// otpauth:// URI for the QR code
    pub otpauth_uri: String,
    /// Pre-rendered SVG of the QR code (full <svg>...</svg> string).
    pub qr_svg: String,
    /// Base32-encoded secret string for users who would rather type it
    /// in than scan the QR code.
    pub secret_b32: String,
    /// RFC 144 (Refresh, §4): the signed-in user's name, for the
    /// account menu.
    pub username: String,
    /// RFC 144 N2c: decides whether the chrome offers the console
    /// links — see [`crate::layout::Chrome::for_person`].
    pub role: sui_id_store::models::Role,
    /// RFC 155 D2: `Chrome::for_person`'s other half of the same
    /// predicate. Usually `false` here (this page's whole point is
    /// enrolling a first factor), but not always: an account that
    /// already holds a passkey can still reach this page to add TOTP.
    pub holds_second_factor: bool,
}

pub fn render_mfa_setup(
    data: MfaSetupData,
    flash: Option<Flash>,
    csrf_token: String,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let MfaSetupData {
            otpauth_uri,
            qr_svg,
            secret_b32,
            username,
            role,
            holds_second_factor,
        } = data;
        view! {
            <Shell title=t.mfa_setup_shell_title.to_string() nav=Chrome::for_person(username, role, holds_second_factor) lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <div>
                        <h1 class="page-header__title">{t.mfa_setup_title}</h1>
                        <p class="page-header__lede">{t.mfa_setup_lede}</p>
                    </div>
                </header>
                {flash_banner(flash)}

                <div class="card">
                    <h3 class="card__title">{t.mfa_setup_steps_title}</h3>
                    <ol>
                        <li>{t.mfa_setup_step1}</li>
                        <li>{t.mfa_setup_step2}</li>
                        <li>{t.mfa_setup_step3}</li>
                    </ol>
                </div>

                <div class="card">
                    <h3 class="card__title">{t.mfa_setup_qr_card_title}</h3>
                    <div inner_html=qr_svg class="qr-display"></div>
                    <p>{t.mfa_setup_secret_label}<span class="code ml-1">{secret_b32}</span></p>
                    <details>
                        <summary class="muted">{t.mfa_setup_otpauth_summary}</summary>
                        <p><span class="code">{otpauth_uri}</span></p>
                    </details>
                </div>

                <div class="card">
                    <h3 class="card__title">{t.mfa_setup_verify_card_title}</h3>
                    <form method="post" action="/me/security/mfa/enroll/confirm" class="stack">
                        <input type="hidden" name="_csrf" value=csrf_token />
                        <div class="field">
                            <label for="code" class="field__label">{t.mfa_setup_code_label}</label>
                            <input id="code" name="code" type="text" required=true
                                   autocomplete="one-time-code" inputmode="text" autofocus=true />
                            <span class="field__hint">{t.mfa_setup_code_hint}</span>
                        </div>
                        <div>
                            <button type="submit">{t.mfa_setup_confirm_button}</button>
                        </div>
                    </form>
                </div>
            </Shell>
        }
    })
}

// ---------- dashboard ----------

/// One bucket of the login-activity sparkline as the renderer
/// wants it: pre-formatted display label, plus the two raw counts.
/// The renderer doesn't need to know the bucket spacing or the
/// range — that's the caller's job.
pub struct PasswordChangeData {
    pub username: String,
    /// RFC 144 N2c: decides whether the chrome offers the console
    /// links — see [`crate::layout::Chrome::for_person`].
    pub role: sui_id_store::models::Role,
    /// RFC 155 D2: `Chrome::for_person`'s other half of the same
    /// predicate.
    pub holds_second_factor: bool,
    /// Pre-filled checked value of "sign out other sessions". The
    /// caller hands it in so a re-render after a validation error
    /// keeps the user's previous choice.
    pub revoke_others_default: bool,
    /// RFC 151 §3: the minimum this request's `handlers::
    /// password_min_len` returned -- 8 in dev mode, else the current
    /// setting.
    pub password_min_length: usize,
}

pub fn render_password_change(
    data: PasswordChangeData,
    flash: Option<Flash>,
    csrf_token: String,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let PasswordChangeData {
            username,
            role,
            holds_second_factor,
            revoke_others_default,
            password_min_length,
        } = data;
        let revoke_attr = if revoke_others_default {
            Some("")
        } else {
            None
        };
        let username_for_nav = username.clone();
        view! {
            // RFC 149 §1: one of the person's own pages, so no sidebar
            // item is current. Tab strip added (deferred from RFC-MI-022).
            <Shell title=t.password_change_title.to_owned() nav=Chrome::for_person(username_for_nav, role, holds_second_factor) lang=lang csrf_token=csrf_token.clone()>
                {me_security_tabs(MeTab::Password, lang)}
                <header class="page-header">
                    <div>
                        <h1 class="page-header__title">{t.password_change_title}</h1>
                        <p class="page-header__lede">
                            <strong>{username}</strong>{t.me_security_signed_in_as_suffix}
                        </p>
                    </div>
                </header>
                {flash_banner(flash)}

                <div class="card card--narrow">
                    <form method="post" action="/me/security/password"
                          autocomplete="off" class="stack">
                        <input type="hidden" name="_csrf" value=csrf_token />

                        <div class="field">
                            <label for="current_password" class="field__label">{t.password_change_current_label}</label>
                            <input type="password" id="current_password" name="current_password"
                                   required autocomplete="current-password" />
                        </div>

                        <div class="field">
                            <label for="new_password" class="field__label">{t.password_change_new_label}</label>
                            <input type="password" id="new_password" name="new_password"
                                   required autocomplete="new-password" minlength=password_min_length.to_string() />
                            <span class="field__hint">{(t.password_change_new_hint)(password_min_length)}</span>
                        </div>

                        <div class="field">
                            <label for="confirm_password" class="field__label">{t.password_change_confirm_label}</label>
                            <input type="password" id="confirm_password" name="confirm_password"
                                   required autocomplete="new-password" minlength=password_min_length.to_string()
                                   data-confirms="new_password"
                                   aria-describedby="confirm-password-match-status" />
                            {password_match_status(t, "confirm-password-match-status")}
                        </div>

                        <div class="field">
                            <label class="row gap-2">
                                <input type="checkbox" name="revoke_others" value="1"
                                       checked=revoke_attr />
                                <span>{t.password_change_revoke_others_label}</span>
                            </label>
                            <span class="field__hint">{t.password_change_revoke_others_hint}</span>
                        </div>

                        <div class="form-actions">
                            <button type="submit">{t.password_change_submit}</button>
                            <a href="/me/security/overview" class="button secondary">{t.button_cancel}</a>
                        </div>
                    </form>
                </div>
                <script src="/static/password-match.js"></script>
            </Shell>
        }
    })
}

// ---------- /admin/settings/* (v0.20.3) ----------
//
// Five read-only tabs surfacing the current effective configuration.
// Each tab is its own route; this view module just renders the
// shell + 5-tab strip + the tab body. The strip is intentionally
// styled with the same `.app-nav__link` vocabulary as the main nav,
// so the visual treatment is consistent: hover, focus ring, and the
// `aria-current="page"` pill all behave the same.

/// One linked, enabled provider the federated step-up page can offer as a
/// button (RFC 154 stage 2 §3.3).
pub struct StepUpFederatedProvider {
    pub slug: String,
    pub display_name: String,
}

/// Which proof the step-up page asks for (RFC 154 D1/§3.6): a second
/// factor for an account that has one, a password for an account that
/// doesn't, or — for a federated account with no second factor — one
/// button per linked, enabled provider (RFC 154 stage 2, D4/D5).
pub enum StepUpView {
    SecondFactor {
        has_passkey: bool,
        has_totp: bool,
    },
    Password,
    Provider {
        providers: Vec<StepUpFederatedProvider>,
    },
}

pub fn render_step_up(
    return_to: &str,
    action: &str,
    csrf_token: String,
    view_kind: StepUpView,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
) -> String {
    let return_to = return_to.to_owned();
    let action = action.to_owned();
    render(move || {
        let t = lang.strings();
        let return_to_for_input = return_to.clone();
        let action_lede = (t.step_up_action_lede)(&action);
        let body = match &view_kind {
            StepUpView::SecondFactor {
                has_passkey,
                has_totp,
            } => {
                let csrf_for_passkey = csrf_token.clone();
                let return_to_for_passkey = return_to.clone();
                // RFC 154 §3.7: never offer a form for a factor the
                // account doesn't have.
                let passkey_block = if *has_passkey {
                    view! {
                        <hr class="divider" />
                        <p class="muted">{format!("{}:", t.step_up_passkey_alt)}</p>
                        <form id="step-up-passkey-form" method="post"
                              action="/me/security/step-up/webauthn/start"
                              class="stack">
                            <input type="hidden" name="_csrf" value=csrf_for_passkey />
                            <input type="hidden" name="return_to" value=return_to_for_passkey />
                            <button type="submit" class="secondary">{t.step_up_passkey_button}</button>
                        </form>
                        <script src="/static/step-up-webauthn.js"></script>
                    }
                    .into_any()
                } else {
                    {
                        let _: () = view! { <></> };
                        ().into_any()
                    }
                };
                let code_block = if *has_totp {
                    view! {
                        <form method="post" action="/me/security/step-up"
                              autocomplete="off" class="stack">
                            <input type="hidden" name="_csrf" value=csrf_token.clone() />
                            <input type="hidden" name="return_to" value=return_to_for_input.clone() />
                            <div class="field">
                                <label for="code" class="field__label">{t.step_up_code_label}</label>
                                <input id="code" name="code" type="text"
                                       required=true
                                       autocomplete="one-time-code"
                                       inputmode="text"
                                       autofocus=true />
                                <span class="field__hint">{t.step_up_code_hint}</span>
                            </div>
                            <div class="row">
                                <button type="submit">{t.button_confirm}</button>
                                <a href="/me/security" class="button secondary">{t.button_cancel}</a>
                            </div>
                        </form>
                    }
                    .into_any()
                } else {
                    view! {
                        <div class="row">
                            <a href="/me/security" class="button secondary">{t.button_cancel}</a>
                        </div>
                    }
                    .into_any()
                };
                view! {
                    {code_block}
                    {passkey_block}
                }
                .into_any()
            }
            StepUpView::Password => view! {
                <form method="post" action="/me/security/step-up"
                      autocomplete="off" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_token.clone() />
                    <input type="hidden" name="return_to" value=return_to_for_input.clone() />
                    <div class="field">
                        <label for="password" class="field__label">{t.step_up_password_label}</label>
                        <input id="password" name="password" type="password"
                               required=true
                               autocomplete="current-password"
                               autofocus=true />
                        <span class="field__hint">{t.step_up_password_hint}</span>
                    </div>
                    <div class="row">
                        <button type="submit">{t.button_confirm}</button>
                        <a href="/me/security" class="button secondary">{t.button_cancel}</a>
                    </div>
                </form>
            }
            .into_any(),
            StepUpView::Provider { providers } => {
                if providers.is_empty() {
                    view! {
                        <p class="field__hint">{t.step_up_federated_none_available}</p>
                        <div class="row">
                            <a href="/me/security" class="button secondary">{t.button_cancel}</a>
                        </div>
                    }
                    .into_any()
                } else {
                    let buttons: Vec<_> = providers
                        .iter()
                        .map(|p| {
                            let action = format!("/me/security/step-up/federated/{}", p.slug);
                            let label = (t.step_up_federated_sign_in_with)(&p.display_name);
                            let csrf_for_provider = csrf_token.clone();
                            let return_to_for_provider = return_to_for_input.clone();
                            view! {
                                <form method="post" action=action class="stack">
                                    <input type="hidden" name="_csrf" value=csrf_for_provider />
                                    <input type="hidden" name="return_to" value=return_to_for_provider />
                                    <button type="submit">{label}</button>
                                </form>
                            }
                        })
                        .collect();
                    view! {
                        <div class="stack">{buttons}</div>
                        <div class="row">
                            <a href="/me/security" class="button secondary">{t.button_cancel}</a>
                        </div>
                    }
                    .into_any()
                }
            }
        };
        view! {
            <Shell title=t.step_up_title.to_string() nav=Chrome::Bare lang=lang csrf_token=csrf_token.clone()>
                <div class="auth-page">
                    <div class="auth-card">
                        <h1>{t.step_up_title}</h1>
                        <p class="muted">{t.step_up_lede}</p>
                        <p class="muted">{action_lede}</p>
                        {flash_banner(flash)}
                        {body}
                    </div>
                </div>
            </Shell>
        }
    })
}

// ---------- /forgot-password & /reset-password (v0.22.0) ----------

pub fn render_forgot_password(
    csrf_token: String,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <crate::layout::AuthShell title=t.forgot_password_title.to_string() lang=lang>
                <h1>{t.forgot_password_title}</h1>
                <p class="muted">{t.forgot_password_lede}</p>
                {flash_banner(flash)}
                <form method="post" action="/forgot-password" class="stack">
                    <input type="hidden" name="_csrf" value=csrf_token />
                    <div class="field">
                        <label for="email" class="field__label">{t.forgot_password_email_label}</label>
                        <input id="email" name="email" type="email"
                               required=true autocomplete="email" autofocus=true />
                    </div>
                    <div class="row">
                        <button type="submit">{t.forgot_password_submit}</button>
                        <a href="/admin/login" class="button secondary">{t.back_to_login}</a>
                    </div>
                </form>
            </crate::layout::AuthShell>
        }
    })
}

pub fn render_forgot_password_sent(lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <crate::layout::AuthShell title=t.forgot_password_sent_title.to_string() lang=lang>
                <h1>{t.forgot_password_sent_title}</h1>
                <p class="muted">{t.forgot_password_sent_lede}</p>
                <p class="muted">{t.forgot_password_sent_lede2}</p>
                <p class="muted">{t.forgot_password_sent_lede3}</p>
                <p class="mt-4">
                    <a href="/admin/login" class="button">{t.back_to_login}</a>
                </p>
            </crate::layout::AuthShell>
        }
    })
}

pub fn render_reset_password(
    token: String,
    csrf_token: String,
    flash: Option<Flash>,
    lang: sui_id_i18n::Locale,
    password_min_length: usize,
) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <crate::layout::AuthShell title=t.reset_password_title.to_string() lang=lang>
                <h1>{t.reset_password_title}</h1>
                <p class="muted">{t.reset_password_lede}</p>
                {flash_banner(flash)}
                <form method="post" action="/reset-password" class="stack" autocomplete="off">
                    <input type="hidden" name="_csrf" value=csrf_token />
                    // RFC 103 D10: the reset code arrives in the link's fragment,
                    // which the server never sees. `reset-password.js` copies it
                    // into this field and hides the field; without JavaScript the
                    // user pastes the code from the email.
                    <div class="field" id="reset-token-field">
                        <label for="reset-token" class="field__label">{t.reset_password_token_label}</label>
                        <input id="reset-token" name="token" type="text" required=true
                               value=token autocomplete="off" spellcheck="false"
                               aria-describedby="reset-token-hint" />
                        <span id="reset-token-hint" class="field__hint">{t.reset_password_token_hint}</span>
                    </div>
                    <div class="field">
                        <label for="password" class="field__label">{t.reset_password_new_label}</label>
                        <input id="password" name="password" type="password"
                               required=true minlength=password_min_length.to_string()
                               autocomplete="new-password" autofocus=true />
                        <span class="field__hint">{(t.reset_password_new_hint)(password_min_length)}</span>
                    </div>
                    <div class="field">
                        <label for="confirm_password" class="field__label">{t.reset_password_confirm_label}</label>
                        <input id="confirm_password" name="confirm_password" type="password"
                               required=true minlength=password_min_length.to_string()
                               autocomplete="new-password"
                               data-confirms="password"
                               aria-describedby="confirm-password-match-status" />
                        {password_match_status(t, "confirm-password-match-status")}
                    </div>
                    <button type="submit">{t.reset_password_submit}</button>
                </form>
                <script src="/static/reset-password.js"></script>
                <script src="/static/password-match.js"></script>
            </crate::layout::AuthShell>
        }
    })
}

/// What the page a completed reset renders may say (RFC 118 D4). **No count and
/// no source**: a page handed only these two fields cannot show either.
#[derive(Debug, Clone, Copy)]
pub struct ResetDoneData {
    /// Sign-in had been refused after repeated failures, and that is cleared.
    pub lockout_cleared: bool,
    /// A second-factor lock was live and is kept; when it lifts.
    pub second_factor_lock_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// The response to a completion that consumed its token. Nothing renders this
/// page without one: its only caller is the `Ok` arm of `POST /reset-password`.
pub fn render_reset_password_done(data: ResetDoneData, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        let cleared = data.lockout_cleared.then(|| {
            view! {
                <p data-lockout="cleared">{t.reset_done_lockout_cleared}</p>
                <p class="muted">{t.reset_done_lockout_watch}</p>
            }
        });
        let kept = data.second_factor_lock_until.map(|until| {
            view! {
                <p data-lockout="second-factor">
                    {t.reset_done_second_factor_before}
                    <strong>{fmt_time(until)}</strong>
                    {t.reset_done_second_factor_after}
                </p>
            }
        });
        view! {
            <crate::layout::AuthShell title=t.reset_done_title.to_string() lang=lang>
                <div id="reset-done">
                    <h1>{t.reset_done_title}</h1>
                    <p class="muted">{t.reset_done_lede}</p>
                    {cleared}
                    {kept}
                    <p class="mt-4">
                        <a href="/admin/login" class="button">{t.back_to_login}</a>
                    </p>
                </div>
            </crate::layout::AuthShell>
        }
    })
}

pub fn render_reset_password_invalid(lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <crate::layout::AuthShell title=t.reset_password_invalid_title.to_string() lang=lang>
                <h1>{t.reset_password_invalid_title}</h1>
                <p class="muted">{t.reset_password_invalid_lede}</p>
                <p class="mt-4">
                    <a href="/forgot-password" class="button">{t.reset_password_invalid_request_again}</a>
                </p>
            </crate::layout::AuthShell>
        }
    })
}

/// `GET /verify-email`, signed in (RFC 101 R3's dispatch §3.4): names
/// the account's *current* address — not the token's, which the
/// `POST` compares it against — and offers one Confirm button.
/// `verify-email.js` (mirroring `reset-password.js`) moves the link's
/// fragment token into the hidden field before submit.
///
/// Review fix round 1 (E7): a confirm form the page could not
/// honour — no address, already verified, or a directory account —
/// promised what cannot happen (an empty-address sentence, or
/// "expired or already used" for a link U42 itself revoked). `display`
/// is the account's own current state; only [`EmailVerificationDisplay::
/// NotVerified`] shows the form.
pub fn render_verify_email_signed_in(
    display: EmailVerificationDisplay,
    current_address: String,
    token: String,
    csrf_token: String,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let notice = match display {
            EmailVerificationDisplay::NoAddress => Some(t.me_overview_email_state_no_address),
            EmailVerificationDisplay::Verified => Some(t.me_overview_email_already_verified_flash),
            EmailVerificationDisplay::Directory => {
                Some(t.me_overview_email_refused_directory_flash)
            }
            EmailVerificationDisplay::NotVerified { .. } => None,
        };
        let body = if let Some(notice) = notice {
            view! {
                <p class="muted">{notice}</p>
                <p class="mt-4">
                    <a href="/me/security" class="button">{t.verify_email_back_to_account}</a>
                </p>
            }
            .into_any()
        } else {
            view! {
                <p class="muted">{(t.verify_email_signed_in_lede)(&current_address)}</p>
                <form method="post" action="/verify-email" class="stack" autocomplete="off">
                    <input type="hidden" name="_csrf" value=csrf_token />
                    <div class="field" id="verify-email-token-field">
                        <label for="verify-email-token" class="field__label">{t.verify_email_code_label}</label>
                        <input id="verify-email-token" name="token" type="text" required=true
                               value=token autocomplete="off" spellcheck="false" />
                    </div>
                    <button type="submit">{t.verify_email_confirm_button}</button>
                </form>
                <script src="/static/verify-email.js"></script>
            }
            .into_any()
        };
        view! {
            <crate::layout::AuthShell title=t.verify_email_signed_in_title.to_string() lang=lang>
                <h1>{t.verify_email_signed_in_title}</h1>
                {body}
            </crate::layout::AuthShell>
        }
    })
}

/// `GET /verify-email`, signed out. No address, no token field: the
/// token never carries through sign-in (D1's 2026-12-01 amendment), so
/// there's nothing this page can usefully hold onto. The email's link
/// stays valid — the user opens it again once signed in.
pub fn render_verify_email_signed_out(lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <crate::layout::AuthShell title=t.verify_email_signed_out_title.to_string() lang=lang>
                <h1>{t.verify_email_signed_out_title}</h1>
                <p class="muted">{t.verify_email_signed_out_lede}</p>
                <p class="mt-4">
                    <a href="/admin/login" class="button">{t.verify_email_signed_out_sign_in_link}</a>
                </p>
            </crate::layout::AuthShell>
        }
    })
}

/// What `POST /verify-email` renders (RFC 101 R3's dispatch §3.4,
/// steps 2-5). `InvalidOrExpired` covers an unknown, expired,
/// consumed or revoked token alike — the dispatch names no reason to
/// tell those apart on the page.
#[derive(Debug, Clone, Copy)]
pub enum VerifyEmailOutcome {
    Verified,
    InvalidOrExpired,
    WrongAccount,
    AddressChanged,
}

pub fn render_verify_email_result(
    outcome: VerifyEmailOutcome,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let (title, lede) = match outcome {
            VerifyEmailOutcome::Verified => {
                (t.verify_email_success_title, t.verify_email_success_lede)
            }
            VerifyEmailOutcome::InvalidOrExpired => {
                (t.verify_email_invalid_title, t.verify_email_invalid_lede)
            }
            VerifyEmailOutcome::WrongAccount => (
                t.verify_email_wrong_account_title,
                t.verify_email_wrong_account_lede,
            ),
            VerifyEmailOutcome::AddressChanged => (
                t.verify_email_address_changed_title,
                t.verify_email_address_changed_lede,
            ),
        };
        view! {
            <crate::layout::AuthShell title=title.to_string() lang=lang>
                <h1>{title}</h1>
                <p class="muted">{lede}</p>
                <p class="mt-4">
                    <a href="/me/security" class="button">{t.verify_email_back_to_account}</a>
                </p>
            </crate::layout::AuthShell>
        }
    })
}

/// `GET /confirm-email-change`, signed in (RFC 101 series 2, R4,
/// dispatch §3.4). `live` names the live request's current and new
/// address (read fresh, at most one), `None` when there is nothing
/// waiting on this account — not an error, just nothing to confirm.
/// `confirm-email-change.js` (mirroring `verify-email.js`) moves the
/// link's fragment token into the hidden field before submit.
pub fn render_confirm_email_change_signed_in(
    live: Option<(String, String)>,
    token: String,
    csrf_token: String,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let body = match &live {
            None => view! {
                <p class="muted">{t.confirm_email_change_no_live_request}</p>
                <p class="mt-4">
                    <a href="/me/security" class="button">{t.verify_email_back_to_account}</a>
                </p>
            }
            .into_any(),
            Some((current, new_address)) => view! {
                <p class="muted">{(t.confirm_email_change_signed_in_lede)(current, new_address)}</p>
                <form method="post" action="/confirm-email-change" class="stack" autocomplete="off">
                    <input type="hidden" name="_csrf" value=csrf_token />
                    <div class="field" id="confirm-email-change-token-field">
                        <label for="confirm-email-change-token" class="field__label">{t.verify_email_code_label}</label>
                        <input id="confirm-email-change-token" name="token" type="text" required=true
                               value=token.clone() autocomplete="off" spellcheck="false" />
                    </div>
                    <button type="submit">{t.verify_email_confirm_button}</button>
                </form>
                <script src="/static/confirm-email-change.js"></script>
            }
            .into_any(),
        };
        view! {
            <crate::layout::AuthShell title=t.confirm_email_change_signed_in_title.to_string() lang=lang>
                <h1>{t.confirm_email_change_signed_in_title}</h1>
                {body}
            </crate::layout::AuthShell>
        }
    })
}

/// What `POST /confirm-email-change` renders (dispatch §3.4 step 1-3).
/// `InvalidOrExpired` and `WrongAccount` reuse `/verify-email`'s own
/// pages verbatim (dispatch: "R3's... refusal page"); only the
/// address-taken and success outcomes are new.
#[derive(Debug, Clone, Copy)]
pub enum ConfirmEmailChangeOutcome {
    Changed,
    InvalidOrExpired,
    WrongAccount,
    AddressTaken,
}

pub fn render_confirm_email_change_result(
    outcome: ConfirmEmailChangeOutcome,
    new_address: Option<String>,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let (title, lede) = match outcome {
            ConfirmEmailChangeOutcome::Changed => (
                t.confirm_email_change_success_title,
                (t.confirm_email_change_success_lede)(new_address.as_deref().unwrap_or_default()),
            ),
            ConfirmEmailChangeOutcome::InvalidOrExpired => (
                t.verify_email_invalid_title,
                t.verify_email_invalid_lede.to_string(),
            ),
            ConfirmEmailChangeOutcome::WrongAccount => (
                t.verify_email_wrong_account_title,
                t.verify_email_wrong_account_lede.to_string(),
            ),
            ConfirmEmailChangeOutcome::AddressTaken => (
                t.confirm_email_change_address_taken_title,
                t.confirm_email_change_address_taken_lede.to_string(),
            ),
        };
        view! {
            <crate::layout::AuthShell title=title.to_string() lang=lang>
                <h1>{title}</h1>
                <p class="muted">{lede}</p>
                <p class="mt-4">
                    <a href="/me/security" class="button">{t.verify_email_back_to_account}</a>
                </p>
            </crate::layout::AuthShell>
        }
    })
}
