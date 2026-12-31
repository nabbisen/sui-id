//! Page renderers for the "users" screen domain (RFC 065).

use super::audit::{AUDIT_COLUMNS, audit_row_view, audit_table_head};
use super::common::*;
use super::confirm::{ConfirmScreenData, ImpactLink, ReversibilityKind, confirm_screen};
use super::me_security::{EmailVerificationDisplay, PendingEmailChangeDisplay};
use crate::components::empty_state;
use crate::layout::{Chrome, NavItem, Shell};
use leptos::prelude::*;
use sui_id_shared::api::UserSummary;

fn user_row_view(
    t: &'static sui_id_i18n::Strings,
    u: UserSummary,
    current_user: String,
) -> impl IntoView {
    let id_str = u.id.to_string();
    let is_self = u.username == current_user;
    let is_deleted = u.is_deleted;
    let is_disabled = u.is_disabled;
    let is_admin = u.is_admin;
    let mfa_enabled = u.mfa_enabled;

    let status_view = if is_deleted {
        crate::components::status_badge(t, crate::components::StatusKind::Deleted).into_any()
    } else if is_disabled {
        crate::components::status_badge(t, crate::components::StatusKind::Disabled).into_any()
    } else if is_admin {
        crate::components::status_badge(t, crate::components::StatusKind::Admin).into_any()
    } else {
        crate::components::status_badge(t, crate::components::StatusKind::Active).into_any()
    };

    let mfa_cell = if mfa_enabled {
        view! { <td>{crate::components::status_badge(t, crate::components::StatusKind::On)}</td> }
            .into_any()
    } else {
        view! { <td><span class="muted">{t.status_off}</span></td> }.into_any()
    };

    let detail_cell = if is_self {
        view! { <td><span class="muted">"(you)"</span></td> }.into_any()
    } else if is_deleted {
        view! { <td><span class="muted">{t.empty_dash}</span></td> }.into_any()
    } else {
        let detail_url = format!("/admin/users/{id_str}");
        view! { <td><a href=detail_url class="button secondary">{t.button_view_detail}</a></td> }
            .into_any()
    };

    view! {
        <tr>
            <td><span class="code">{u.username}</span></td>
            <td>{status_view}</td>
            {mfa_cell}
            {detail_cell}
        </tr>
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_users(
    can_write: bool,
    users: Vec<UserSummary>,
    page_info: crate::components::pager::OffsetPageInfo,
    flash: Option<Flash>,
    current_user: String,
    csrf_token: String,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let (from, to) = page_info.range();
        let total = page_info.total;
        let nav_username = current_user.clone();
        let pager = crate::components::pager::offset_pager_view(t, "/admin/users", &page_info);
        let rows: Vec<_> = users
            .into_iter()
            .map(|u| user_row_view(t, u, current_user.clone()))
            .collect();
        view! {
            <Shell title=t.users_title.to_string() nav=Chrome::Console{username: nav_username, item: NavItem::Users} dev_mode=dev_mode lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <div>
                        <h1 class="page-header__title">{t.users_title}</h1>
                        <p class="page-header__lede">
                            {t.users_lede}
                            " "
                            {(t.users_count_caption)(from, to, total)}
                        </p>
                    </div>
                    // RFC 071: add button only for admins (auditors can view, not create).
                    {can_write.then(|| view! {
                        <div class="page-header__actions">
                            <a href="/admin/users/new" class="button">
                                <span class="button__icon" aria-hidden="true">"+"</span>{t.users_create_section}
                            </a>
                        </div>
                    })}
                </header>
                {flash_banner(flash)}

                // RFC 150 §2 / RFC 147: findable from the people list.
                <p class="mb-4">
                    <a href="/admin/users/retired-names">{t.nav_retired_names_link}</a>
                </p>

                <section>
                    <h2>{t.users_table_section}</h2>
                    <div class="table-wrap">
                        {if rows.is_empty() {
                            empty_state(t.empty_users,
                                if can_write { Some(("/admin/users/new", t.empty_users_cta)) } else { None })
                            .into_any()
                        } else {
                            view! {
                                <table>
                                    <thead>
                                        <tr>
                                            <th>{t.login_username_label}</th>
                                            <th>{t.users_table_th_status}</th>
                                            <th>{t.users_table_th_mfa}</th>
                                            <th></th>
                                        </tr>
                                    </thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            }.into_any()
                        }}
                    </div>
                    {pager}
                </section>

            </Shell>
        }
    })
}

// ---------- users/new ----------

pub fn render_users_new(
    flash: Option<Flash>,
    csrf_token: String,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
    username: String,
) -> String {
    render(move || {
        let t = lang.strings();
        view! {
            <Shell title=t.users_create_section.to_string() nav=Chrome::Console{username, item: NavItem::Users} dev_mode=dev_mode lang=lang csrf_token=csrf_token.clone()>
                <header class="page-header">
                    <div>
                        <h1 class="page-header__title">{t.users_create_section}</h1>
                    </div>
                    <div class="page-header__actions">
                        <a href="/admin/users" class="button secondary">{t.button_cancel}</a>
                    </div>
                </header>
                {flash_banner(flash)}
                <div class="card">
                    <form method="post" action="/admin/users" class="stack">
                        <input type="hidden" name="_csrf" value=csrf_token />
                        <div class="field">
                            <label for="u-name" class="field__label">{t.users_label_username}</label>
                            <input id="u-name" name="username" type="text"
                                   required=true autocomplete="off" />
                        </div>
                        <div class="field">
                            <label for="u-disp" class="field__label">{t.users_label_display_name}</label>
                            <input id="u-disp" name="display_name" type="text" autocomplete="off" />
                        </div>
                        <div class="field">
                            <label for="u-email" class="field__label">{t.users_label_email}</label>
                            <input id="u-email" name="email" type="email" autocomplete="off" />
                        </div>
                        <p class="muted">{t.users_create_password_note}</p>
                        <label class="row gap-2">
                            <input name="is_admin" type="checkbox" value="true" />
                            <span>{t.users_is_admin_label}</span>
                        </label>
                        <div class="form-actions">
                            <button type="submit">{t.users_create_button}</button>
                            <a href="/admin/users" class="button secondary">{t.button_cancel}</a>
                        </div>
                    </form>
                </div>
            </Shell>
        }
    })
}

// ---------- clients ----------

pub struct UserDetailData {
    pub user_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    /// RFC 150 §3 / RFC 101 series 2 (R5): the address's verification
    /// state, the same display the person's own overview page uses.
    pub email_verification: EmailVerificationDisplay,
    /// The account's pending email change, if any (dispatch §3.6).
    pub pending_email_change: Option<PendingEmailChangeDisplay>,
    pub is_admin: bool,
    /// RFC 150 §1a: a directory (LDAP) user's display name is read-only
    /// here — it is refreshed from the directory on every sign-in.
    pub is_local: bool,
    pub preferred_lang: Option<String>,
    /// RFC 071: explicit role for display and the role-change form.
    pub role: sui_id_store::models::Role,
    /// This user is an administrator, and no other administrator can
    /// currently sign in (neither deleted nor disabled) -- the
    /// role-change section shows the explanatory sentence instead of
    /// the form, since any attempt would only be refused.
    pub is_only_signinable_admin: bool,
    pub is_disabled: bool,
    /// Whether to offer "Issue recovery link" (RFC 103): a local, active user
    /// who is not an administrator and not the viewer. Display only; U37
    /// re-reads and enforces every rule in its transaction.
    pub can_issue_recovery: bool,
    pub totp_enabled: bool,
    pub passkey_count: usize,
    pub sessions: Vec<UserDetailSession>,
    pub recent_audit: Vec<sui_id_shared::api::AuditLogEntryDto>,
    /// RFC 096-B2 S6 §B: this user's federation links, for the
    /// "Federated sign-in" section.
    pub federated_links: Vec<UserDetailFederatedLink>,
    pub dev_mode: bool,
    pub csrf_token: String,
    /// RFC 144 (Refresh, §4): the signed-in administrator's own name,
    /// for the account menu — distinct from `username` above, which
    /// names the user this page is about.
    pub admin_username: String,
    /// RFC 150 §1: set only when the identity-edit form's own POST
    /// handler re-renders this page directly after a partial failure
    /// (the display-name change committed, the language change did
    /// not, or the reverse) — the GET handler always passes `None`.
    pub flash: Option<Flash>,
    /// `0.100.0` conformance follow-up (F2): whether the server can send
    /// mail at all. With this `false`, "Change email" is not offered --
    /// `request_change` would refuse it immediately regardless.
    pub smtp_enabled: bool,
}

pub struct UserDetailSession {
    pub started: chrono::DateTime<chrono::Utc>,
    pub expires: chrono::DateTime<chrono::Utc>,
    pub factors: String,
}

/// RFC 096-B2 S6 §B: one row of the user-detail "Federated sign-in"
/// section — the provider's own `display_name` and `id` (for the
/// Unlink link's own URL), and when the link was made/last used.
pub struct UserDetailFederatedLink {
    pub provider_id: String,
    pub provider_display_name: String,
    pub linked_at: chrono::DateTime<chrono::Utc>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
}

pub fn render_user_detail(
    can_write: bool,
    data: UserDetailData,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let badge = if data.is_disabled {
            crate::components::status_badge(t, crate::components::StatusKind::Disabled).into_any()
        } else if data.is_admin {
            crate::components::status_badge(t, crate::components::StatusKind::Admin).into_any()
        } else {
            crate::components::status_badge(t, crate::components::StatusKind::Active).into_any()
        };

        let display = data.display_name.clone().unwrap_or_default();
        let email = data.email.clone().unwrap_or_default();
        let username = data.username.clone();
        let uid = data.user_id.clone();
        let totp_badge = if data.totp_enabled {
            view! { <span class="badge badge--ok">{t.profile_mfa_status_enabled}</span> }.into_any()
        } else {
            view! { <span class="muted">{t.profile_mfa_status_not_configured}</span> }.into_any()
        };

        let session_rows: Vec<_> = data
            .sessions
            .iter()
            .map(|s| {
                let started = fmt_time(s.started);
                let expires = fmt_time(s.expires);
                let factors = s.factors.clone();
                view! {
                    <tr>
                        <td class="muted">{started}</td>
                        <td class="muted">{expires}</td>
                        <td>{factors}</td>
                    </tr>
                }
            })
            .collect();

        let audit_rows: Vec<_> = data
            .recent_audit
            .iter()
            .map(|e| audit_row_view(t, e.clone()))
            .collect();

        // RFC 096-B2 S6 §B: Unlink is admin-only; an auditor sees the
        // same rows with no action column at all (same shape the
        // federation-providers list already uses for its own actions).
        let federated_link_rows: Vec<_> = data
            .federated_links
            .iter()
            .map(|l| {
                let linked_at = fmt_time(l.linked_at);
                let last_seen_at = fmt_time(l.last_seen_at);
                let unlink_cell = if can_write {
                    let unlink_url = format!(
                        "/admin/users/{uid}/federation/{}/unlink-confirm",
                        l.provider_id
                    );
                    view! {
                        <td>
                            <a href=unlink_url class="button secondary">
                                {t.user_detail_federation_unlink_button}
                            </a>
                        </td>
                    }
                    .into_any()
                } else {
                    view! { <td></td> }.into_any()
                };
                view! {
                    <tr>
                        <td>{l.provider_display_name.clone()}</td>
                        <td class="muted">{linked_at}</td>
                        <td class="muted">{last_seen_at}</td>
                        {unlink_cell}
                    </tr>
                }
            })
            .collect();

        let disable_confirm_url = format!("/admin/users/{uid}/disable-confirm");
        let delete_confirm_url = format!("/admin/users/{uid}/delete-confirm");
        let holds_a_factor =
            sui_id_store::repos::users::holds_a_factor(data.totp_enabled, data.passkey_count);
        let reset_mfa_confirm_url = format!("/admin/users/{uid}/mfa-reset-confirm");
        let recovery_link_confirm_url = format!("/admin/users/{uid}/recovery-link-confirm");
        let admin_username = data.admin_username.clone();

        view! {
            <Shell title=username.clone() nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=data.dev_mode lang=lang
                   csrf_token=data.csrf_token.clone()>
                <div class="mb-3">
                    <a href="/admin/users" class="muted">{t.user_detail_back}</a>
                </div>

                <header class="page-header">
                    <div>
                        <h1 class="page-header__title">
                            <span class="code">{username.clone()}</span>
                            " " {badge}
                        </h1>
                        {(!display.is_empty()).then(|| view! {
                            <p class="page-header__lede">{display.clone()}</p>
                        })}
                        {(!email.is_empty()).then(|| {
                            let (badge_text, badge_cls) = match data.email_verification {
                                EmailVerificationDisplay::Verified => {
                                    (Some(t.me_overview_email_state_verified), "badge badge--ok")
                                }
                                EmailVerificationDisplay::NotVerified { .. } => {
                                    (Some(t.me_overview_email_state_not_verified), "badge")
                                }
                                EmailVerificationDisplay::Directory => {
                                    (Some(t.me_overview_email_state_directory), "badge")
                                }
                                EmailVerificationDisplay::NoAddress => (None, "badge"),
                            };
                            view! {
                                <p class="muted text-caption">
                                    {email.clone()}{" "}
                                    {badge_text.map(|txt| view! { <span class=badge_cls>{txt}</span> }.into_any())}
                                </p>
                            }
                        })}
                        // RFC 101 series 2 (R5, dispatch §3.6): not offered for a
                        // directory user, and only to a writer. F2: not offered
                        // with SMTP off either -- `request_change` would refuse
                        // it immediately -- and the line names the fix.
                        {(can_write
                            && !matches!(data.email_verification, EmailVerificationDisplay::Directory)
                            && !data.smtp_enabled)
                            .then(|| view! {
                                <div class="row mt-2">
                                    <p class="muted text-caption">{t.user_detail_email_change_unavailable_smtp_off}</p>
                                </div>
                            })}
                        {(can_write
                            && !matches!(data.email_verification, EmailVerificationDisplay::Directory)
                            && data.smtp_enabled)
                            .then(|| {
                            let uid_for_change = uid.clone();
                            view! {
                                <div class="row mt-2">
                                    <a href=format!("/admin/users/{uid_for_change}/email-change") class="button secondary">
                                        {t.user_detail_email_change_link}
                                    </a>
                                </div>
                            }
                        })}
                        {data.pending_email_change.clone().map(|pending| {
                            let uid_for_cancel = uid.clone();
                            let csrf_for_cancel = data.csrf_token.clone();
                            view! {
                                <div class="row mt-2">
                                    <p class="muted text-caption">
                                        {(t.user_detail_email_pending_change)(&pending.new_address, &fmt_time(pending.expires_at))}
                                    </p>
                                    {can_write.then(|| view! {
                                        <form method="post" action=format!("/admin/users/{uid_for_cancel}/email-change/cancel") class="inline-el">
                                            <input type="hidden" name="_csrf" value=csrf_for_cancel />
                                            <button type="submit" class="secondary">{t.user_detail_email_pending_cancel_button}</button>
                                        </form>
                                    })}
                                </div>
                            }
                        })}
                    </div>
                </header>

                {flash_banner(data.flash.clone())}

                <section class="card mb-4">
                    <h2 class="card__title">{t.user_detail_auth_section}</h2>
                    <div class="table-wrap">
                        <table>
                            <tbody>
                                {kv_row(t.user_detail_totp_label, totp_badge)}
                                {kv_text(t.user_detail_passkeys_label, data.passkey_count.to_string())}
                            </tbody>
                        </table>
                    </div>
                </section>

                <section class="mb-4">
                    <h2>{t.user_detail_sessions_section}</h2>
                    <div class="table-wrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>{t.user_detail_sessions_th_started}</th>
                                    <th>{t.user_detail_sessions_th_expires}</th>
                                    <th>{t.user_detail_sessions_th_factors}</th>
                                </tr>
                            </thead>
                            {if session_rows.is_empty() {
                                view! {
                                    <tbody><tr><td colspan="3" class="muted center-pad-4">
                                        {t.muted_none}
                                    </td></tr></tbody>
                                }.into_any()
                            } else {
                                view! { <tbody>{session_rows}</tbody> }.into_any()
                            }}
                        </table>
                    </div>
                </section>

                <section class="mb-4">
                    <h2>{t.user_detail_federation_section}</h2>
                    <div class="table-wrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>{t.user_detail_federation_th_provider}</th>
                                    <th>{t.user_detail_federation_th_linked}</th>
                                    <th>{t.user_detail_federation_th_last_used}</th>
                                    <th></th>
                                </tr>
                            </thead>
                            {if federated_link_rows.is_empty() {
                                view! {
                                    <tbody><tr><td colspan="4" class="muted center-pad-4">
                                        {t.user_detail_federation_empty}
                                    </td></tr></tbody>
                                }.into_any()
                            } else {
                                view! { <tbody>{federated_link_rows}</tbody> }.into_any()
                            }}
                        </table>
                    </div>
                </section>

                <section>
                    <h2>{t.user_detail_activity_section}</h2>
                    // RFC 149 Q5 §1: an excerpt says it is one -- no
                    // page lists this one user's full history to link to.
                    <p class="muted mb-2">{(t.user_detail_activity_caption)(data.recent_audit.len())}</p>
                    <div class="table-wrap">
                        <table>
                            {audit_table_head(t)}
                            {if audit_rows.is_empty() {
                                view! {
                                    <tbody><tr><td colspan=AUDIT_COLUMNS.to_string() class="muted center-pad-4">
                                        {t.muted_none}
                                    </td></tr></tbody>
                                }.into_any()
                            } else {
                                view! { <tbody>{audit_rows}</tbody> }.into_any()
                            }}
                        </table>
                    </div>
                </section>

                // RFC 150 §1: identity section -- values always shown (an
                // auditor sees them too); the editable form is admin-only.
                <section class="form-section">
                    <h2 class="form-section__title">{t.user_detail_identity_section}</h2>
                    {if can_write {
                        let uid_for_identity = uid.clone();
                        let csrf_for_identity = data.csrf_token.clone();
                        let is_local = data.is_local;
                        let current_display_name = display.clone();
                        let cur_lang = data.preferred_lang.clone().unwrap_or_default();
                        let no_preference_checked = cur_lang.is_empty();
                        let language_radios: Vec<_> = language_choices(&cur_lang)
                            .into_iter()
                            .map(|(value, label)| {
                                let checked_against = value.clone();
                                let cur_lang = cur_lang.clone();
                                view! {
                                    <label class="row row-gap2-center">
                                        <input type="radio" name="language" value=value.clone()
                                               checked=move || cur_lang == checked_against/>
                                        {label}
                                    </label>
                                }
                            })
                            .collect();
                        view! {
                            <form method="post"
                                  action=format!("/admin/users/{}/identity", uid_for_identity)
                                  class="form-actions">
                                <input type="hidden" name="_csrf" value=csrf_for_identity />
                                {if is_local {
                                    view! {
                                        <label>
                                            {t.user_detail_display_name_label}
                                            <input type="text" name="display_name"
                                                   value=current_display_name.clone() />
                                        </label>
                                    }.into_any()
                                } else {
                                    view! {
                                        <p class="muted">{t.user_detail_display_name_ldap_note}</p>
                                    }.into_any()
                                }}
                                <div class="stack gap-2">
                                    <label class="row row-gap2-center">
                                        <input type="radio" name="language" value=""
                                               checked=no_preference_checked/>
                                        {t.user_detail_language_no_preference}
                                    </label>
                                    {language_radios}
                                </div>
                                <button type="submit">{t.button_save}</button>
                            </form>
                        }.into_any()
                    } else {
                        let display_value = if display.is_empty() {
                            t.muted_none.into_any()
                        } else {
                            display.clone().into_any()
                        };
                        let language_value = data
                            .preferred_lang
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .and_then(sui_id_i18n::Locale::parse)
                            .map(|l| l.native_name().into_any())
                            .unwrap_or_else(|| t.user_detail_language_no_preference.into_any());
                        view! {
                            <div class="table-wrap">
                                <table>
                                    <tbody>
                                        {kv_row(t.user_detail_display_name_label, display_value)}
                                        {kv_row(t.user_detail_language_label, language_value)}
                                    </tbody>
                                </table>
                            </div>
                        }.into_any()
                    }}
                </section>

                // RFC 150 §2: rename, admin-only and never for a
                // directory user (a directory rename would be
                // silently overwritten at the user's next sign-in).
                {(can_write && data.is_local).then(|| {
                    let rename_url = format!("/admin/users/{uid}/rename");
                    view! {
                        <p class="mb-4">
                            <a href=rename_url>{t.user_detail_rename_link}</a>
                        </p>
                    }
                })}

                // RFC-MI-051 danger zone; RFC 071: hidden for auditors.
                {can_write.then(|| {
                    // RFC 071: role-change section (above the danger zone so the
                    // flow is: identity → security → access → danger).
                    let current_role = data.role;
                    let uid_for_role = uid.clone();
                    let is_only_signinable_admin = data.is_only_signinable_admin;
                    view! {
                        <section class="form-section">
                            <h2 class="form-section__title">{t.user_detail_role_section}</h2>
                            // Show the explanation instead of a form
                            // that can only ever be refused.
                            {if is_only_signinable_admin {
                                view! {
                                    <p>{t.user_detail_role_last_admin}</p>
                                }
                                .into_any()
                            } else {
                                view! {
                            // RFC 156 D3: the role form is a `GET` to the
                            // confirmation screen (`?role=<selected>`), not a
                            // direct `POST` — the proof comes before any
                            // mutation, and `users_role_confirm_get` checks
                            // RFC 071's last-admin safeguard before ever
                            // asking for one.
                            <form method="get"
                                  action=format!("/admin/users/{}/role-confirm", uid_for_role)
                                  class="form-actions">
                                <select name="role" aria-label=t.user_detail_role_section>
                                    <option value="admin"
                                        selected=move || current_role == sui_id_store::models::Role::Admin>
                                        {t.role_admin}
                                    </option>
                                    <option value="auditor"
                                        selected=move || current_role == sui_id_store::models::Role::Auditor>
                                        {t.role_auditor}
                                    </option>
                                    <option value="user"
                                        selected=move || current_role == sui_id_store::models::Role::User>
                                        {t.role_user}
                                    </option>
                                </select>
                                <button type="submit">{t.user_detail_role_change}</button>
                            </form>
                                }
                                .into_any()
                            }}
                        </section>

                        <section class="danger-zone">
                            <h2 class="danger-zone__title">
                                "⚠ " {t.danger_zone_title}
                            </h2>
                            <p class="danger-zone__body">{t.user_detail_danger_zone_body}</p>
                            <div class="form-actions">
                                {data.can_issue_recovery.then(|| view! {
                                    <a href=recovery_link_confirm_url class="button secondary">
                                        {t.confirm_recovery_link_button}
                                    </a>
                                })}
                                {holds_a_factor.then(|| view! {
                                    <a href=reset_mfa_confirm_url class="button secondary">
                                        {t.confirm_reset_mfa_button}
                                    </a>
                                })}
                                <a href=disable_confirm_url class="button secondary">
                                    {if data.is_disabled { t.confirm_enable_button } else { t.confirm_disable_button }}
                                </a>
                                <a href=delete_confirm_url class="button danger">
                                    {t.button_delete}
                                </a>
                            </div>
                        </section>
                    }
                })}
            </Shell>
        }
    })
}

// ── Unlink confirm (RFC 096-B2 S6, C20) ─────────────────────────────────

pub struct ConfirmUnlinkFederationData {
    pub user_id: String,
    pub username: String,
    pub provider_id: String,
    pub provider_display_name: String,
    pub csrf_token: String,
    pub flash: Option<Flash>,
    /// RFC 144 (Refresh, §4): the signed-in administrator's own name,
    /// for the account menu — distinct from `username` above.
    pub admin_username: String,
    /// `0.93.0` O7 §1: every other way this user can sign in, besides
    /// the link about to be removed — decides whether the page names
    /// what remains or states plainly that nothing does.
    pub methods: sui_id_store::repos::users::SignInMethods,
}

pub fn render_confirm_unlink_federation(
    data: ConfirmUnlinkFederationData,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let flash = data.flash;
        let lead = t
            .confirm_unlink_federation_impact
            .replace("{user}", &data.username)
            .replace("{provider}", &data.provider_display_name);
        // `0.93.0` O7 §2: name what remains, or say plainly that
        // nothing does — never the old unconditional "their other
        // sign-in methods remain", which was false for a
        // federation-only user.
        let methods = data.methods;
        let consequence = if methods.any() {
            let mut names = Vec::new();
            if methods.password {
                names.push(t.sign_in_method_password.to_owned());
            }
            if methods.passkeys {
                names.push(t.sign_in_method_passkey.to_owned());
            }
            if methods.other_links {
                names.push(t.sign_in_method_other_federation.to_owned());
            }
            if methods.directory {
                names.push(t.sign_in_method_directory.to_owned());
            }
            (t.confirm_unlink_federation_methods_remain)(&(t.join_sign_in_methods)(&names))
        } else {
            t.confirm_unlink_federation_no_methods_remain
                .replace("{user}", &data.username)
        };
        let impact = format!("{lead} {consequence}");
        let identity = format!("{} — {}", data.username, data.provider_display_name);
        let user_url = format!("/admin/users/{}", data.user_id);
        // `0.93.0` O6 §4 item 4: the sessions consequence, with its
        // link to disable the account, joins the impact area -- it is
        // part of what the action does, not a footnote after the form.
        let impact_link = Some(ImpactLink {
            text: t.confirm_unlink_federation_sessions_note.to_owned(),
            href: user_url.clone(),
            link_text: t.confirm_unlink_federation_sessions_link.to_owned(),
        });
        let admin_username = data.admin_username.clone();
        let body = confirm_screen(
            ConfirmScreenData {
                title: t.confirm_unlink_federation_title.into(),
                identity,
                impact: Some(impact),
                impact_count: None,
                impact_link,
                settings_list: None,
                // Irreversible: C19 is withdrawn (RFC 096 A1) and this
                // release has no way to re-link, so nothing in the product
                // can undo an unlink (S6 review).
                badge: Some(ReversibilityKind::Irreversible),
                reversibility_text: None,
                action_url: format!(
                    "/admin/users/{}/federation/{}/unlink",
                    data.user_id, data.provider_id
                ),
                csrf_token: data.csrf_token.clone(),
                extra_hidden: vec![],
                include_reason_field: false,
                reason_required: false,
                notice: None,
                button_label: t.user_detail_federation_unlink_button.into(),
                button_danger: true,
                cancel_url: user_url.clone(),
            },
            lang,
        );
        // `0.93.0` O7 §2: when nothing else lets this user sign in,
        // offer the follow-up actions the owner chose -- each a link to
        // its own existing confirm page, nothing a POST here. Shown
        // only in that case: an account that still has a way in needs
        // no such offer.
        let offer = (!methods.any()).then(|| {
            let disable_url = format!("/admin/users/{}/disable-confirm", data.user_id);
            let delete_url = format!("/admin/users/{}/delete-confirm", data.user_id);
            let recovery_url = format!("/admin/users/{}/recovery-link-confirm", data.user_id);
            view! {
                <h2>{t.confirm_unlink_federation_offer_heading}</h2>
                <p>
                    <a href=disable_url>{t.confirm_unlink_federation_offer_disable_link}</a>
                    {t.confirm_unlink_federation_offer_disable_text}
                </p>
                <p>
                    <a href=delete_url>{t.confirm_unlink_federation_offer_delete_link}</a>
                    {t.confirm_unlink_federation_offer_delete_text}
                </p>
                <p>
                    <a href=recovery_url>{t.confirm_unlink_federation_offer_recovery_link_link}</a>
                    {t.confirm_unlink_federation_offer_recovery_link_text}
                </p>
            }
        });
        view! {
            <Shell
                title=t.confirm_unlink_federation_title.to_string()
                nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                dev_mode=dev_mode
                lang=lang
                csrf_token=data.csrf_token.clone()
            >
                {flash_banner(flash)}
                {body}
                {offer}
            </Shell>
        }
    })
}

// ── RFC 150 §2: rename ──────────────────────────────────────────────────

pub struct RenameUserData {
    pub user_id: String,
    pub username: String,
    pub csrf_token: String,
    pub admin_username: String,
    /// Set when the page re-renders after a refused submission (the
    /// name was reserved, or another refusal) — the GET handler
    /// passes `None`.
    pub flash: Option<Flash>,
}

pub fn render_rename_user(
    data: RenameUserData,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let admin_username = data.admin_username.clone();
        let action_url = format!("/admin/users/{}/rename", data.user_id);
        view! {
            <Shell title=t.rename_page_title.to_string()
                   nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=dev_mode lang=lang csrf_token=data.csrf_token.clone()>
                <div class="auth-card max-w-card">
                    <h1>{t.rename_page_title}</h1>
                    <p><strong>{data.username.clone()}</strong></p>
                    {flash_banner(data.flash.clone())}
                    <p class="confirm-impact">{t.rename_note_old_name_stops}</p>
                    <p class="confirm-impact">
                        {t.rename_note_apps_receive_new_name}
                        {crate::components::help_details(
                            t,
                            t.help_about_rename_methods.to_string(),
                            t.help_rename_methods_body,
                            crate::github_doc_url!("docs/src/guides/dangerous-operations.md"),
                        )}
                    </p>
                    <form method="post" action=action_url class="stack mt-4">
                        <input type="hidden" name="_csrf" value=data.csrf_token.clone() />
                        <label>
                            {t.rename_new_username_label}
                            <input type="text" name="new_username" required=true />
                        </label>
                        <div class="row gap-2">
                            <button type="submit" class="btn">{t.rename_submit_button}</button>
                            <a href=format!("/admin/users/{}", data.user_id) class="button secondary">
                                {t.confirm_cancel}
                            </a>
                        </div>
                    </form>
                </div>
            </Shell>
        }
    })
}

// ── RFC 101 series 2 (R5): admin email change, RFC 150 §3 ───────────────

/// `GET /admin/users/{id}/email-change` (dispatch §3.6): behind a
/// fresh step-up, same as the rename form.
pub struct AdminEmailChangeFormData {
    pub user_id: String,
    pub username: String,
    pub csrf_token: String,
    pub admin_username: String,
    pub flash: Option<Flash>,
}

pub fn render_admin_email_change_form(
    data: AdminEmailChangeFormData,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let admin_username = data.admin_username.clone();
        let action_url = format!("/admin/users/{}/email-change/confirm", data.user_id);
        view! {
            <Shell title=t.admin_email_change_form_title.to_string()
                   nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=dev_mode lang=lang csrf_token=data.csrf_token.clone()>
                <div class="auth-card max-w-card">
                    <h1>{t.admin_email_change_form_title}</h1>
                    <p><strong>{data.username.clone()}</strong></p>
                    {flash_banner(data.flash.clone())}
                    <form method="post" action=action_url class="stack mt-4">
                        <input type="hidden" name="_csrf" value=data.csrf_token.clone() />
                        <label>
                            {t.admin_email_change_form_label}
                            <input type="email" name="new_address" required=true />
                        </label>
                        <div class="row gap-2">
                            <button type="submit" class="btn">{t.admin_email_change_form_button}</button>
                            <a href=format!("/admin/users/{}", data.user_id) class="button secondary">
                                {t.admin_email_change_confirm_cancel}
                            </a>
                        </div>
                    </form>
                </div>
            </Shell>
        }
    })
}

/// `POST /admin/users/{id}/email-change/confirm` (dispatch §3.6):
/// writes nothing — the real submit is this screen's own form action.
pub struct AdminEmailChangeConfirmData {
    pub user_id: String,
    pub username: String,
    pub new_address: String,
    pub current_address: Option<String>,
    pub csrf_token: String,
    pub admin_username: String,
}

pub fn render_admin_email_change_confirm(
    data: AdminEmailChangeConfirmData,
    dev_mode: bool,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let admin_username = data.admin_username.clone();
        let impact = match &data.current_address {
            Some(current) => {
                (t.admin_email_change_confirm_lede)(&data.new_address, &data.username, current)
            }
            None => (t.admin_email_change_confirm_no_current)(&data.new_address, &data.username),
        };
        // Dispatch §3.6: "If `{username}` cannot sign in, issue a
        // recovery link first", with a link to the user's own page.
        let recovery_notice = {
            let user_url = format!("/admin/users/{}", data.user_id);
            view! {
                <p class="muted text-caption">
                    {(t.admin_email_change_cannot_sign_in_notice)(&data.username)}{" "}
                    <a href=user_url>{t.user_detail_email_change_recovery_link}</a>
                </p>
            }
        };
        let screen = crate::pages::confirm::confirm_screen(
            crate::pages::confirm::ConfirmScreenData {
                title: t.admin_email_change_confirm_title.to_string(),
                identity: data.new_address.clone(),
                impact: Some(impact),
                impact_count: None,
                impact_link: None,
                settings_list: None,
                badge: None,
                reversibility_text: None,
                action_url: format!("/admin/users/{}/email-change", data.user_id),
                csrf_token: data.csrf_token.clone(),
                extra_hidden: vec![("new_address".to_string(), data.new_address.clone())],
                include_reason_field: false,
                reason_required: false,
                notice: None,
                button_label: t.admin_email_change_confirm_button.to_string(),
                button_danger: false,
                cancel_url: format!("/admin/users/{}", data.user_id),
            },
            lang,
        );
        view! {
            <Shell title=t.admin_email_change_confirm_title.to_string()
                   nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=dev_mode lang=lang csrf_token=data.csrf_token.clone()>
                {screen}
                {recovery_notice}
            </Shell>
        }
    })
}

// ── RFC 150 §2: retired names ────────────────────────────────────────────

pub struct RetiredNameRow {
    pub username: String,
    pub last_holder_id: String,
    pub retired_at: chrono::DateTime<chrono::Utc>,
}

pub struct RetiredNamesData {
    pub rows: Vec<RetiredNameRow>,
    pub can_write: bool,
    pub csrf_token: String,
    pub admin_username: String,
    pub dev_mode: bool,
}

pub fn render_retired_names(data: RetiredNamesData, lang: sui_id_i18n::Locale) -> String {
    render(move || {
        let t = lang.strings();
        let admin_username = data.admin_username.clone();
        let can_write = data.can_write;
        let rows: Vec<_> = data
            .rows
            .iter()
            .map(|r| {
                let username = r.username.clone();
                let retired_at = fmt_time(r.retired_at);
                let release_cell = if can_write {
                    let url = format!(
                        "/admin/users/retired-names/{}/release-confirm",
                        urlencode_segment(&username)
                    );
                    view! {
                        <td><a href=url class="button secondary">{t.retired_names_release_link}</a></td>
                    }
                    .into_any()
                } else {
                    view! { <td></td> }.into_any()
                };
                view! {
                    <tr>
                        <td class="code">{username}</td>
                        <td class="muted">{r.last_holder_id.clone()}</td>
                        <td class="muted">{retired_at}</td>
                        {release_cell}
                    </tr>
                }
            })
            .collect();
        view! {
            <Shell title=t.retired_names_page_title.to_string()
                   nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=data.dev_mode lang=lang csrf_token=data.csrf_token.clone()>
                <div class="mb-3">
                    <a href="/admin/users" class="muted">{t.user_detail_back}</a>
                </div>
                <header class="page-header">
                    <h1 class="page-header__title">{t.retired_names_page_title}</h1>
                </header>
                <section>
                    <div class="table-wrap">
                        {if rows.is_empty() {
                            empty_state(t.retired_names_empty, None).into_any()
                        } else {
                            view! {
                                <table>
                                    <thead>
                                        <tr>
                                            <th>{t.retired_names_th_username}</th>
                                            <th>{t.retired_names_th_last_holder}</th>
                                            <th>{t.retired_names_th_retired_at}</th>
                                            <th></th>
                                        </tr>
                                    </thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            }.into_any()
                        }}
                    </div>
                </section>
            </Shell>
        }
    })
}

/// `username` can contain characters a raw path segment must not
/// (`/`, `?`, `#`); percent-encode it the same way a browser's own
/// form submission would, so a link built from one survives the round
/// trip Axum's path extractor decodes on the way back in.
fn urlencode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ── RFC 150 §2: release confirmation ─────────────────────────────────────

pub struct ReleaseUsernameConfirmData {
    pub username: String,
    pub last_holder_id: String,
    pub retired_at: chrono::DateTime<chrono::Utc>,
    pub csrf_token: String,
    pub admin_username: String,
    pub dev_mode: bool,
}

pub fn render_release_username_confirm(
    data: ReleaseUsernameConfirmData,
    lang: sui_id_i18n::Locale,
) -> String {
    render(move || {
        let t = lang.strings();
        let admin_username = data.admin_username.clone();
        let retired_at = fmt_time(data.retired_at);
        let body = confirm_screen(
            ConfirmScreenData {
                title: t.release_confirm_title.into(),
                identity: data.username.clone(),
                impact: Some(format!(
                    "{}: {}  ·  {}: {retired_at}",
                    t.release_confirm_last_holder_label,
                    data.last_holder_id,
                    t.release_confirm_retired_at_label,
                )),
                impact_count: None,
                impact_link: None,
                settings_list: None,
                badge: None,
                reversibility_text: None,
                action_url: format!(
                    "/admin/users/retired-names/{}/release",
                    urlencode_segment(&data.username)
                ),
                csrf_token: data.csrf_token.clone(),
                extra_hidden: vec![],
                include_reason_field: false,
                reason_required: false,
                notice: Some(format!(
                    "{} {}",
                    t.release_confirm_warning_external, t.release_confirm_warning_app_keys
                )),
                button_label: t.release_confirm_button.into(),
                button_danger: true,
                cancel_url: "/admin/users/retired-names".into(),
            },
            lang,
        );
        view! {
            <Shell title=t.release_confirm_title.to_string()
                   nav=Chrome::Console{username: admin_username, item: NavItem::Users}
                   dev_mode=data.dev_mode lang=lang csrf_token=data.csrf_token.clone()>
                {body}
            </Shell>
        }
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
