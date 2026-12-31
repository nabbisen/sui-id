//! /me/security overview (RFC 065).

use super::*;
use crate::layout::{Chrome, Shell};

pub struct MeOverviewData {
    pub shell: MeShellData,
    pub totp_enabled: bool,
    pub passkey_count: usize,
    pub active_session_count: usize,
    pub recent_events: Vec<MeAuditEntry>,
    pub csrf_token: String,
    /// RFC 074: timestamp of the user's previous successful login.
    /// None = no prior login recorded (first login, or pre-migration row).
    pub last_login_at: Option<chrono::DateTime<chrono::Utc>>,
    /// RFC 103 5b: the user's own most recent recovery-link event, if any.
    pub recovery_event: Option<MeRecoveryEvent>,
    /// RFC 101 R3 (F5): the account's address and its verification state.
    pub email: Option<String>,
    pub email_verification: EmailVerificationDisplay,
    /// RFC 101 series 2 (R4): the account's pending email change, if
    /// any. `None` when there is no live request.
    pub pending_email_change: Option<PendingEmailChangeDisplay>,
    /// Set by `POST /me/security/email/verification`'s own render of this
    /// same page (RFC 101 R3's dispatch §3.3): what happened to the
    /// request. `None` on an ordinary `GET`.
    pub flash: Option<Flash>,
    /// `0.100.0` conformance follow-up (F2): whether the server can send
    /// mail at all. With this `false`, the "Change email" button is not
    /// offered (whatever `email_verification` or `pending_email_change`
    /// say) -- `request_change` would refuse it immediately regardless.
    pub smtp_enabled: bool,
}

/// The account's email-verification state, as the overview page shows it
/// (RFC 101 R3's dispatch §3.6). Computed by the handler from
/// `UserRow::email_is_verified`, `UserRow::source`, and the server's SMTP
/// configuration — never read directly off `email_verified_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailVerificationDisplay {
    Verified,
    /// `smtp_enabled` decides whether the *Send verification link* button
    /// and its sentence, or the "needs email" sentence, render.
    NotVerified {
        smtp_enabled: bool,
    },
    /// A directory (LDAP) user: the address is the directory's.
    Directory,
    NoAddress,
}

/// A pending email change, as the overview page and the admin user page
/// both show it (dispatch §3.7/§3.6): the new address and when the
/// request expires. Never carries the token.
#[derive(Debug, Clone)]
pub struct PendingEmailChangeDisplay {
    pub new_address: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// RFC 104 D7: label and outcome only — no `note`, so no later change
/// can show it here by mistake. A person's own page is not an
/// admin/auditor surface (D6).
pub struct MeAuditEntry {
    pub at: chrono::DateTime<chrono::Utc>,
    pub action: String,
    pub result: String,
}

/// The signed-in user's own most recent recovery-link event (RFC 103 5b):
/// when an administrator- or operator-issued link was created for them, or
/// when their password was last reset through a link of any origin. Never
/// carries a token, a reason, or a name — only what kind of actor and when.
#[derive(Debug, Clone, Copy)]
pub enum MeRecoveryEvent {
    IssuedByAdmin(chrono::DateTime<chrono::Utc>),
    IssuedByOperator(chrono::DateTime<chrono::Utc>),
    CompletedSelfService(chrono::DateTime<chrono::Utc>),
    CompletedByAdmin(chrono::DateTime<chrono::Utc>),
    CompletedByOperator(chrono::DateTime<chrono::Utc>),
}

pub fn render_me_overview(
    data: MeOverviewData,
    _is_dev: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let tabs = me_security_tabs(MeTab::Overview, lang);
        let last_login_at = data.last_login_at;
        let MeOverviewData {
            shell,
            totp_enabled,
            passkey_count,
            active_session_count,
            recent_events,
            recovery_event,
            email,
            email_verification,
            pending_email_change,
            flash,
            smtp_enabled,
            ..
        } = data;
        let event_rows: Vec<_> = recent_events
            .iter()
            .map(|e| {
                // RFC 104 D7: label and outcome only.
                let badge = match sui_id_store::registry::event_meaning(&e.action) {
                    Some(meaning) => crate::components::badges::outcome_badge(
                        t,
                        meaning.outcome.displayed(&e.result),
                    )
                    .into_any(),
                    None => view! { <span class="badge">{e.result.clone()}</span> }.into_any(),
                };
                let label = t
                    .audit_event_label(&e.action)
                    .map(str::to_owned)
                    .unwrap_or_else(|| e.action.clone());
                view! {
                    <tr>
                        <td><time>{e.at.format("%Y/%m/%d %H:%M").to_string()}</time></td>
                        <td>{label}</td>
                        <td>{badge}</td>
                    </tr>
                }
            })
            .collect();
        // RFC 074: anti-phishing last-login line.
        let last_login_line = match last_login_at {
            Some(ts) => {
                let date = fmt_time(ts);
                let text = t.me_overview_last_login.replace("{date}", &date);
                view! { <p class="muted text-caption">{text}</p> }.into_any()
            }
            None => {
                view! { <p class="muted text-caption">{t.me_overview_first_login}</p> }.into_any()
            }
        };
        // RFC 103 5b: the account-page recovery-link line. `None` renders
        // nothing — a user with no such event sees no line at all.
        let recovery_event_line = recovery_event.map(|e| {
            let (template, at) = match e {
                MeRecoveryEvent::IssuedByAdmin(at) => (t.me_overview_recovery_issued_by_admin, at),
                MeRecoveryEvent::IssuedByOperator(at) => {
                    (t.me_overview_recovery_issued_by_operator, at)
                }
                MeRecoveryEvent::CompletedSelfService(at) => {
                    (t.me_overview_recovery_completed_self, at)
                }
                MeRecoveryEvent::CompletedByAdmin(at) => {
                    (t.me_overview_recovery_completed_by_admin, at)
                }
                MeRecoveryEvent::CompletedByOperator(at) => {
                    (t.me_overview_recovery_completed_by_operator, at)
                }
            };
            let text = template.replace("{date}", &fmt_time(at));
            view! { <p class="muted text-caption">{text}</p> }
        });
        // RFC 101 R3 (F5): address + verification-state row, and the
        // conditional button/sentence beneath it. `email_verification` is
        // computed by the handler from `UserRow::email_is_verified`, never
        // read off `email_verified_at` here.
        let csrf_for_email_verification = data.csrf_token.clone();
        let email_row_value = match (&email, email_verification) {
            (None, _) => {
                view! { <span class="muted">{t.me_overview_email_state_no_address}</span> }
                    .into_any()
            }
            (Some(addr), state) => {
                let (badge_text, badge_cls) = match state {
                    EmailVerificationDisplay::Verified => {
                        (t.me_overview_email_state_verified, "badge badge--ok")
                    }
                    EmailVerificationDisplay::NotVerified { .. } => {
                        (t.me_overview_email_state_not_verified, "badge")
                    }
                    EmailVerificationDisplay::Directory => {
                        (t.me_overview_email_state_directory, "badge")
                    }
                    EmailVerificationDisplay::NoAddress => {
                        unreachable!("matched on the None arm above")
                    }
                };
                view! {
                    <>
                    <span>{addr.clone()}</span>{" "}<span class=badge_cls>{badge_text}</span>
                    </>
                }
                .into_any()
            }
        };
        let email_action = match email_verification {
            EmailVerificationDisplay::NotVerified { smtp_enabled: true } => Some(
                view! {
                    <div class="row mt-2">
                        <form method="post" action="/me/security/email/verification" class="inline-el">
                            <input type="hidden" name="_csrf" value=csrf_for_email_verification />
                            <button type="submit" class="secondary">{t.me_overview_email_send_link_button}</button>
                        </form>
                        <p class="muted text-caption">{t.me_overview_email_not_verified_smtp_on}</p>
                    </div>
                }
                .into_any(),
            ),
            EmailVerificationDisplay::NotVerified { smtp_enabled: false } => {
                // G1: the one reader who can act on this -- an
                // administrator looking at their own account -- is
                // pointed at the setting instead of told to ask someone
                // else, who would just be themselves.
                let text = if shell.role == sui_id_store::models::Role::Admin {
                    t.me_overview_email_not_verified_smtp_off_admin
                } else {
                    t.me_overview_email_not_verified_smtp_off
                };
                Some(view! { <p class="muted text-caption">{text}</p> }.into_any())
            }
            EmailVerificationDisplay::Verified
            | EmailVerificationDisplay::Directory
            | EmailVerificationDisplay::NoAddress => None,
        };
        // RFC 101 series 2 (R4, dispatch §3.7): "Change email" is not
        // offered for a directory user; verification of the current
        // address stays available while a change is pending (D2: the
        // current address is still authoritative until confirmed), so
        // this is additive to `email_action` above, never a replacement
        // for it.
        let csrf_for_email_change_cancel = data.csrf_token.clone();
        let email_change_row = match (email_verification, pending_email_change) {
            (EmailVerificationDisplay::Directory, _) => None,
            (_, Some(pending)) => Some(
                view! {
                    <div class="row mt-2">
                        <p class="muted text-caption">
                            {(t.me_overview_email_pending_change)(
                                &pending.new_address,
                                &fmt_time(pending.expires_at),
                            )}
                        </p>
                        <form method="post" action="/me/security/email/change/cancel" class="inline-el">
                            <input type="hidden" name="_csrf" value=csrf_for_email_change_cancel />
                            <button type="submit" class="secondary">{t.me_overview_email_pending_cancel_button}</button>
                        </form>
                    </div>
                }
                .into_any(),
            ),
            // F2: with SMTP off, `request_change` would refuse the button
            // immediately, so it is not offered -- the line explains why
            // and names the fix. G1: for an administrator -- the one
            // reader who can act on it -- that fix is naming the
            // setting, not telling them to ask themselves.
            (_, None) if !smtp_enabled => {
                let text = if shell.role == sui_id_store::models::Role::Admin {
                    t.me_email_change_refused_smtp_off_admin
                } else {
                    t.me_email_change_refused_smtp_off
                };
                Some(
                    view! {
                        <div class="row mt-2">
                            <p class="muted text-caption">{text}</p>
                        </div>
                    }
                    .into_any(),
                )
            }
            (_, None) => Some(
                view! {
                    <div class="row mt-2">
                        <a href="/me/security/email/change" class="button secondary">
                            {t.me_overview_email_change_button}
                        </a>
                    </div>
                }
                .into_any(),
            ),
        };
        view! {
            <Shell title=t.me_tab_overview.to_string() nav=Chrome::for_person(shell.username, shell.role, shell.holds_second_factor) lang=lang csrf_token=data.csrf_token.clone()>
                <header class="page-header">
                    <h1 class="page-header__title">{t.me_tab_overview}</h1>
                    <p class="page-header__lede">{t.me_overview_lede}</p>
                    {last_login_line}
                    {recovery_event_line}
                </header>
                {flash_banner(flash)}
                {tabs}
                <div class="stack mt-4">
                    <section class="card">
                        <h2 class="card__title">{t.me_overview_section_status}</h2>
                        // RFC 155 D2/D8: "where the console link was" --
                        // a console account (Admin or Auditor) with a
                        // factor gets the real link; one without gets
                        // D8's own line instead, naming the section
                        // below where they set it up.
                        {if shell.role.can_read_admin() {
                            if shell.holds_second_factor {
                                view! {
                                    <p class="mt-2">
                                        <a href="/admin" class="button secondary">
                                            {t.me_security_admin_link}
                                        </a>
                                    </p>
                                }.into_any()
                            } else {
                                view! {
                                    <p class="muted mt-2">{t.me_overview_console_needs_factor}</p>
                                    <p class="mt-2">
                                        <a href="/me/security/mfa" class="button secondary">{t.me_tab_mfa}</a>
                                        <a href="/me/security/passkeys" class="button secondary">{t.me_tab_passkey}</a>
                                    </p>
                                }.into_any()
                            }
                        } else {
                            let _: () = view! { <></> };
                            ().into_any()
                        }}
                        <div class="table-wrap">
                            <table>
                                <tbody>
                                    {kv_row(t.me_overview_label_email, email_row_value)}
                                    {kv_bool_badge(t, t.me_overview_label_mfa_totp, totp_enabled)}
                                    {kv_row(t.me_overview_label_passkeys, passkey_count.to_string())}
                                    {kv_row(t.me_security_sessions_section,
                                            active_session_count.to_string())}
                                </tbody>
                            </table>
                        </div>
                        {email_action}
                        {email_change_row}
                    </section>
                    <section class="card">
                        <h2 class="card__title">{t.me_overview_section_activity}</h2>
                        {if event_rows.is_empty() {
                            view! { <p class="muted">{t.me_overview_no_recent_events}</p> }.into_any()
                        } else {
                            // RFC 149 Q5 §1: an excerpt says it is one.
                            let caption = (t.me_overview_activity_caption)(event_rows.len());
                            view! {
                                <>
                                <p class="muted mb-2">{caption}</p>
                                <div class="table-wrap">
                                    <table><tbody>{event_rows}</tbody></table>
                                </div>
                                </>
                            }.into_any()
                        }}
                    </section>
                </div>
            </Shell>
        }
    })
}

/// `GET /me/security/email/change` (RFC 101 series 2, R4, dispatch
/// §3.3): the form that collects the new address, behind a fresh
/// step-up. Submitting goes to the confirm screen below, which writes
/// nothing — the real request is `POST /me/security/email/change`.
pub struct MeEmailChangeFormData {
    pub shell: MeShellData,
    pub csrf_token: String,
    /// Set when the form re-renders after a refusal (invalid address,
    /// same as the current one, too many requests) — the GET handler
    /// passes `None`.
    pub flash: Option<Flash>,
}

pub fn render_me_email_change_form(
    data: MeEmailChangeFormData,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let body = view! {
            <form method="post" action="/me/security/email/change/confirm" class="stack mt-4">
                <input type="hidden" name="_csrf" value=data.csrf_token.clone() />
                <label>
                    {t.me_email_change_form_label}
                    <input type="email" name="new_address" required=true />
                </label>
                <div class="row gap-2">
                    <button type="submit" class="btn">{t.me_email_change_form_button}</button>
                    <a href="/me/security" class="button secondary">{t.me_email_change_confirm_cancel}</a>
                </div>
            </form>
        };
        view! {
            <Shell title=t.me_email_change_form_title.to_string()
                   nav=Chrome::for_person(data.shell.username.clone(), data.shell.role, data.shell.holds_second_factor)
                   lang=lang csrf_token=data.csrf_token.clone()>
                <div class="auth-card max-w-card">
                    <h1>{t.me_email_change_form_title}</h1>
                    {flash_banner(data.flash.clone())}
                    {body}
                </div>
            </Shell>
        }
    })
}

/// `POST /me/security/email/change/confirm` (dispatch §3.3): writes
/// nothing — the new address travels through as a hidden field, and
/// the real submit is this screen's own form action.
pub struct MeEmailChangeConfirmData {
    pub shell: MeShellData,
    pub new_address: String,
    pub current_address: Option<String>,
    pub csrf_token: String,
}

pub fn render_me_email_change_confirm(
    data: MeEmailChangeConfirmData,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let impact = match &data.current_address {
            Some(current) => (t.me_email_change_confirm_current_stays)(current),
            None => t.me_email_change_confirm_no_current.to_string(),
        };
        let screen = crate::pages::confirm::confirm_screen(
            crate::pages::confirm::ConfirmScreenData {
                title: t.me_email_change_confirm_title.to_string(),
                identity: data.new_address.clone(),
                impact: Some(impact),
                impact_count: None,
                impact_link: None,
                settings_list: None,
                badge: None,
                reversibility_text: None,
                action_url: "/me/security/email/change".to_string(),
                csrf_token: data.csrf_token.clone(),
                extra_hidden: vec![("new_address".to_string(), data.new_address.clone())],
                include_reason_field: false,
                reason_required: false,
                notice: None,
                button_label: t.me_email_change_confirm_button.to_string(),
                button_danger: false,
                cancel_url: "/me/security".to_string(),
            },
            lang,
        );
        view! {
            <Shell title=t.me_email_change_confirm_title.to_string()
                   nav=Chrome::for_person(data.shell.username.clone(), data.shell.role, data.shell.holds_second_factor)
                   lang=lang csrf_token=data.csrf_token.clone()>
                {screen}
            </Shell>
        }
    })
}
