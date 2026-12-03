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
    /// Set by `POST /me/security/email/verification`'s own render of this
    /// same page (RFC 101 R3's dispatch §3.3): what happened to the
    /// request. `None` on an ordinary `GET`.
    pub flash: Option<Flash>,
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

pub struct MeAuditEntry {
    pub at: chrono::DateTime<chrono::Utc>,
    pub action: String,
    pub result: String,
    pub note: Option<String>,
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
            flash,
            ..
        } = data;
        let event_rows: Vec<_> = recent_events
            .iter()
            .map(|e| {
                let badge = match e.result.as_str() {
                    "ok" => view! { <span class="badge badge--ok">{"ok"}</span> }.into_any(),
                    "fail" | "denied" => {
                        view! { <span class="badge badge--danger">{e.result.clone()}</span> }
                            .into_any()
                    }
                    other => view! { <span class="badge">{other.to_string()}</span> }.into_any(),
                };
                view! {
                    <tr>
                        <td><time>{e.at.format("%Y/%m/%d %H:%M").to_string()}</time></td>
                        <td><code>{e.action.clone()}</code></td>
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
            EmailVerificationDisplay::NotVerified { smtp_enabled: false } => Some(
                view! { <p class="muted text-caption">{t.me_overview_email_not_verified_smtp_off}</p> }
                    .into_any(),
            ),
            EmailVerificationDisplay::Verified
            | EmailVerificationDisplay::Directory
            | EmailVerificationDisplay::NoAddress => None,
        };
        view! {
            <Shell title=t.me_tab_overview.to_string() nav=Chrome::for_person(shell.username, shell.role) lang=lang csrf_token=data.csrf_token.clone()>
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
