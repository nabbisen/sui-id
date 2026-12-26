//! RFC 108 C9 (0.101.0 stage 1 check, fix round F5): "the guard must be
//! the one the RFC describes." The architect's own check found the
//! guard this file held before short of C9's seven numbered points --
//! it planted four groups of faults at once and 1070 e2e tests, with
//! that guard among them, stayed green. This rewrite follows all
//! seven:
//!
//! 1. Signs in as an administrator, an auditor and an ordinary user,
//!    and walks every page each can reach from their own entry point.
//! 2. Submits every form as rendered -- filling a required typed or
//!    chosen field with a plausible value, leaving an optional one
//!    empty -- not just the hidden/submit-only forms the old guard
//!    limited itself to. A short, named list of forms this crawl
//!    cannot fill the way a person would (a real WebAuthn/TOTP
//!    ceremony, a real SMTP connection) is skipped explicitly, with
//!    its reason, in [`EXCLUDED_FORM_ACTIONS`].
//! 3. A linked or submitted page answering 400 or above fails the
//!    test (`status_is_a_failure`), not skipped.
//! 4. A redirect to `/me/security/step-up` is never treated as a
//!    success: [`give_fresh_step_up`] refreshes the session's proof
//!    and the same request is retried once.
//! 5. The list of page routes this crawl must reach comes from
//!    `contracts/threat-model.toml`'s own `browser-application`
//!    boundary -- the same file G24 already keeps in step with the
//!    router -- filtered to `GET` under `/admin` or `/me`. A route
//!    not reached is on [`EXCLUDED_PAGES`], with its reason; one on
//!    neither list fails ([`every_known_page_is_reached_or_excluded`]).
//! 6. Seeds a second session, a retired name, a federation provider
//!    (one enabled, one disabled, so both confirm routes are linked),
//!    a second signing key, and an app without a secret (R3).
//! 7. Destructive or server-wide forms are sorted to run last within
//!    the administrator's own crawl, so one submission cannot hide
//!    a sibling's dead button by consuming its target first.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use sui_id::{AppState, build_router};
use sui_id_core::admin::CreateUserSpec;
use sui_id_core::password::hash_password;
use sui_id_shared::ids::{ClientId, FederationProviderId, SigningKeyId, UserId};
use sui_id_store::models::{
    ClientRow, ConsentPolicy, FederationProviderRow, ProvisionMode, RegistrationSource,
    TokenEndpointAuthMethod, ValidationStatus,
};
use sui_id_store::repos::{clients, federation_provider};
use tower::ServiceExt;

// ============================================================
// Seeding (F5 point 6)
// ============================================================

async fn seed_client(
    state: &AppState,
    name: &str,
    is_disabled: bool,
    confidential: bool,
) -> ClientId {
    let id = ClientId::new();
    let now = Utc::now();
    let row = ClientRow {
        id,
        name: name.into(),
        confidential,
        secret_hash: if confidential {
            Some(
                hash_password("a-plausible-client-secret-00")
                    .await
                    .expect("hash"),
            )
        } else {
            None
        },
        redirect_uris: vec!["https://rp.test/cb".into()],
        allowed_scopes: "openid".into(),
        post_logout_redirect_uris: vec![],
        is_disabled,
        is_deleted: false,
        consent_policy: ConsentPolicy::default(),
        registered_via: RegistrationSource::default(),
        logo_uri: None,
        homepage_uri: None,
        privacy_policy_uri: None,
        tos_uri: None,
        token_endpoint_auth_method: Some(TokenEndpointAuthMethod::ClientSecretPost),
        grant_types: None,
        response_types: None,
        created_at: now,
        updated_at: now,
    };
    clients::create(&state.db, &row).await.expect("seed client");
    id
}

fn federation_provider_row(issuer: &str, slug: &str, enabled: bool) -> FederationProviderRow {
    let now = Utc::now();
    FederationProviderRow {
        id: FederationProviderId::new(),
        slug: slug.into(),
        display_name: "F5 Guard Provider".into(),
        issuer: issuer.into(),
        client_id: format!("client-{slug}"),
        client_secret_enc: None,
        scopes: "openid email".into(),
        provision_mode: ProvisionMode::LinkOnly,
        enabled,
        allowed_origins: String::new(),
        config_version: 0,
        activation_generation: 0,
        validation_status: ValidationStatus::RequiresReview,
        evidence_config_version: None,
        evidence_activation_generation: None,
        evidence_policy_digest: None,
        evidence_observed_at: None,
        evidence_metadata_fingerprint: None,
        evidence_jwks_fingerprint: None,
        created_at: now,
        updated_at: now,
        id_token_algs: Some("RS256".into()),
    }
}

async fn seed_federation_provider(
    state: &AppState,
    issuer: &str,
    slug: &str,
    enabled: bool,
) -> FederationProviderId {
    let row = federation_provider_row(issuer, slug, enabled);
    let id = row.id;
    if enabled {
        // `create` (RFC 096-B2 S2a) has no way to insert an already-
        // enabled row at all -- migration 0051's own `CHECK` only
        // admits one validated through a real C17 preflight. This
        // guard has no need of a real mock upstream just to seed a
        // page to crawl, so it uses the test-only insert that already
        // satisfies the `CHECK` with fixed evidence bytes.
        federation_provider::create_enabled_for_test(&state.db, &row, None)
            .await
            .expect("seed enabled provider");
    } else {
        federation_provider::create(&state.db, &row, None)
            .await
            .expect("seed provider");
    }
    id
}

/// `is_configured` (`FederationProviderSummary`) comes from the
/// server's own static config, not the database row -- a provider
/// registered in the database alone offers no "Enable" link at all
/// (`federation_providers.rs`'s `p.is_configured` gate). Matches the
/// disabled provider's own slug/issuer so its enable-confirm page is
/// linked for this crawl to reach.
fn add_matching_federation_provider_config(state: &mut AppState, issuer: &str, slug: &str) {
    let mut cfg = (*state.config).clone();
    cfg.federation_providers
        .push(sui_id::config::FederationProviderConfig {
            slug: slug.into(),
            display_name: "F5 Guard Provider".into(),
            issuer: issuer.into(),
            client_id: format!("client-{slug}"),
            client_secret_env: String::new(),
            scopes: "openid email".into(),
            provision_mode: "link_only".into(),
            enabled: true,
            allowed_origins: Vec::new(),
            id_token_algs: vec!["RS256".into()],
        });
    state.config = std::sync::Arc::new(cfg);
}

async fn seed_retired_username(state: &AppState, username: &str, last_holder: UserId) {
    let username = username.to_owned();
    let now = Utc::now();
    state
        .db
        .with_conn(move |c| {
            sui_id_store::repos::retired_usernames::insert_within_tx(c, &username, last_holder, now)
        })
        .await
        .expect("seed retired username");
}

/// Two keys, both already older than [`JWKS_MAX_AGE_SECS`] and far
/// enough apart that `choose_signer` picks the newer of the two as
/// signer and `derive_state` resolves the older one to `Retired` --
/// the only state [`crates/sui-id-web/src/pages/signing_keys.rs`]
/// offers a delete link for. Two fresh keys created moments apart
/// (what a plain `insert_with_plaintext` would give) are both too
/// young for either to retire the other.
async fn seed_retired_signing_key(state: &AppState) {
    use sui_id_store::repos::signing_keys::{JWKS_MAX_AGE_SECS, insert_with_plaintext_at};
    let now = Utc::now();
    let threshold = chrono::Duration::seconds(JWKS_MAX_AGE_SECS);
    insert_with_plaintext_at(
        &state.db,
        SigningKeyId::new(),
        "EdDSA",
        b"r108-c9-f5-retired-signing-key-seed-material",
        b"r108-c9-f5-retired-signing-key-public-0",
        now - threshold * 4,
    )
    .await
    .expect("seed retired signing key");
    insert_with_plaintext_at(
        &state.db,
        SigningKeyId::new(),
        "EdDSA",
        b"r108-c9-f5-successor-signing-key-seed-material",
        b"r108-c9-f5-successor-signing-key-public",
        now - threshold * 2,
    )
    .await
    .expect("seed successor signing key");
}

/// A second session for `username`/`password` -- the login is driven
/// through the real router so the row looks like any other session,
/// not inserted by hand.
async fn seed_second_session(state: &AppState, username: &str, password: &str) {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={}",
                    urlencode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("second login");
    assert!(
        resp.status().is_redirection(),
        "seed_second_session: login for {username} must redirect, got {}",
        resp.status()
    );
}

// ============================================================
// A minimal, Leptos-SSR-shaped form/link scanner. Not a general HTML
// parser: double-quoted attributes, no nesting of the tags it looks
// for, matching this project's own SSR output.
// ============================================================

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(&tag[start..start + end])
}

/// A boolean attribute Leptos SSR renders bare, with no following
/// space (`checked>`, `required/>`), so `split_whitespace` alone
/// would see one token glued to the tag's own closing `>` and never
/// match it.
fn has_attr(tag: &str, name: &str) -> bool {
    tag.split_whitespace().any(|w| {
        let w = w.trim_end_matches('>').trim_end_matches('/');
        w == name || w.starts_with(&format!("{name}="))
    })
}

fn tag_slice(s: &str, start: usize) -> &str {
    let end = s[start..]
        .find('>')
        .map(|i| start + i + 1)
        .unwrap_or(s.len());
    &s[start..end]
}

#[derive(Debug, Clone)]
struct Field {
    name: String,
    kind: String,
    value: String,
    required: bool,
    /// For checkbox/radio: whether this row is pre-checked.
    checked_or_selected: bool,
}

#[derive(Debug, Clone)]
struct FoundForm {
    action: String,
    fields: Vec<Field>,
    button_text: String,
}

fn extract_select_fields(body: &str, out: &mut Vec<Field>) {
    let mut rest = body;
    while let Some(start) = rest.find("<select") {
        let open_tag = tag_slice(rest, start);
        let Some(name) = attr(open_tag, "name") else {
            rest = &rest[start + open_tag.len()..];
            continue;
        };
        let required = has_attr(open_tag, "required");
        let body_start = start + open_tag.len();
        let close_rel = rest[body_start..].find("</select>");
        let close = close_rel.map(|i| body_start + i).unwrap_or(rest.len());
        let select_body = &rest[body_start..close];
        let mut chosen: Option<String> = None;
        let mut first: Option<String> = None;
        let mut ir = select_body;
        while let Some(s) = ir.find("<option") {
            let tag = tag_slice(ir, s);
            ir = &ir[s + tag.len()..];
            let value = attr(tag, "value").unwrap_or("").to_owned();
            if first.is_none() {
                first = Some(value.clone());
            }
            if has_attr(tag, "selected") {
                chosen = Some(value);
            }
        }
        out.push(Field {
            name: name.to_owned(),
            kind: "select".into(),
            value: chosen.or(first).unwrap_or_default(),
            required,
            checked_or_selected: true,
        });
        rest = &rest[close.saturating_add("</select>".len()).min(rest.len())..];
        if close == rest.len() && close_rel.is_none() {
            break;
        }
    }
}

fn extract_textarea_fields(body: &str, out: &mut Vec<Field>) {
    let mut rest = body;
    while let Some(start) = rest.find("<textarea") {
        let open_tag = tag_slice(rest, start);
        let Some(name) = attr(open_tag, "name") else {
            rest = &rest[start + open_tag.len()..];
            continue;
        };
        let required = has_attr(open_tag, "required");
        let body_start = start + open_tag.len();
        let close_rel = rest[body_start..].find("</textarea>");
        let close = close_rel.map(|i| body_start + i).unwrap_or(rest.len());
        let value = rest[body_start..close].trim().to_owned();
        out.push(Field {
            name: name.to_owned(),
            kind: "textarea".into(),
            value,
            required,
            checked_or_selected: true,
        });
        rest = &rest[close.saturating_add("</textarea>".len()).min(rest.len())..];
        if close == rest.len() && close_rel.is_none() {
            break;
        }
    }
}

fn extract_forms(html: &str) -> Vec<FoundForm> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<form") {
        let open_tag = tag_slice(rest, start);
        let body_start = start + open_tag.len();
        let close_rel = rest[body_start..].find("</form>");
        let close = close_rel.map(|i| body_start + i).unwrap_or(rest.len());
        let body = &rest[body_start..close];
        let method = attr(open_tag, "method")
            .unwrap_or("get")
            .to_ascii_lowercase();
        if method == "post" {
            let action = attr(open_tag, "action").unwrap_or("").to_owned();
            let mut fields = Vec::new();
            let mut ir = body;
            while let Some(s) = ir.find("<input") {
                let tag = tag_slice(ir, s);
                ir = &ir[s + tag.len()..];
                let Some(name) = attr(tag, "name") else {
                    continue;
                };
                let typ = attr(tag, "type").unwrap_or("text").to_owned();
                let value = attr(tag, "value").unwrap_or("").to_owned();
                let required = has_attr(tag, "required");
                let checked =
                    matches!(typ.as_str(), "checkbox" | "radio") && has_attr(tag, "checked");
                fields.push(Field {
                    name: name.to_owned(),
                    kind: typ,
                    value,
                    required,
                    checked_or_selected: checked,
                });
            }
            extract_select_fields(body, &mut fields);
            extract_textarea_fields(body, &mut fields);
            // A form can carry more than one `<button type="submit">`
            // -- this project's own progressive-enhancement rows (add/
            // remove a redirect URI) post back with `formnovalidate`,
            // distinct from the form's actual primary action, which
            // never carries it. The primary button's own `name=value`
            // is a field like any other; a person clicking "add" or
            // "remove" instead is a different, non-final submission
            // this crawl has no reason to drive.
            let mut buttons = Vec::new();
            let mut br = body;
            while let Some(bs) = br.find("<button") {
                let open = tag_slice(br, bs);
                let be = bs + open.len();
                let bclose = br[be..]
                    .find("</button>")
                    .map(|i| be + i)
                    .unwrap_or(br.len());
                let text = br[be..bclose]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let name = attr(open, "name").unwrap_or("").to_owned();
                let value = attr(open, "value").unwrap_or("").to_owned();
                let formnovalidate = has_attr(open, "formnovalidate");
                buttons.push((name, value, text, formnovalidate));
                br = &br[bclose.saturating_add("</button>".len()).min(br.len())..];
                if bclose == br.len() {
                    break;
                }
            }
            let primary = buttons
                .iter()
                .find(|(.., formnovalidate)| !formnovalidate)
                .or_else(|| buttons.first());
            let button_text = primary.map(|(_, _, t, _)| t.clone()).unwrap_or_default();
            if let Some((name, value, _, _)) = primary
                && !name.is_empty()
            {
                fields.push(Field {
                    name: name.clone(),
                    kind: "submit".into(),
                    value: value.clone(),
                    required: false,
                    checked_or_selected: true,
                });
            }
            out.push(FoundForm {
                action,
                fields,
                button_text,
            });
        }
        rest = &rest[close.saturating_add("</form>".len()).min(rest.len())..];
        if close == rest.len() && close_rel.is_none() {
            break;
        }
    }
    out
}

/// A `method="get"` form is still a page a person reaches by clicking
/// a button, not an `<a href>` -- RFC 108 C9's role-confirm GET form
/// (a select plus "Change role") is exactly this shape. Returns each
/// such form's action with its already-selected values as a query
/// string, the same place a submit with no changes would land.
fn extract_get_form_links(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<form") {
        let open_tag = tag_slice(rest, start);
        let body_start = start + open_tag.len();
        let close_rel = rest[body_start..].find("</form>");
        let close = close_rel.map(|i| body_start + i).unwrap_or(rest.len());
        let body = &rest[body_start..close];
        let method = attr(open_tag, "method")
            .unwrap_or("get")
            .to_ascii_lowercase();
        if method == "get"
            && let Some(action) = attr(open_tag, "action")
        {
            let mut fields = Vec::new();
            let mut ir = body;
            while let Some(s) = ir.find("<input") {
                let tag = tag_slice(ir, s);
                ir = &ir[s + tag.len()..];
                let Some(name) = attr(tag, "name") else {
                    continue;
                };
                let typ = attr(tag, "type").unwrap_or("text").to_owned();
                let value = attr(tag, "value").unwrap_or("").to_owned();
                let checked =
                    matches!(typ.as_str(), "checkbox" | "radio") && has_attr(tag, "checked");
                fields.push(Field {
                    name: name.to_owned(),
                    kind: typ,
                    value,
                    required: false,
                    checked_or_selected: checked,
                });
            }
            extract_select_fields(body, &mut fields);
            let query: Vec<String> = fields
                .iter()
                .filter_map(|f| match f.kind.as_str() {
                    "checkbox" | "radio" => f
                        .checked_or_selected
                        .then(|| format!("{}={}", f.name, utf8_encode(&f.value))),
                    "select" => Some(format!("{}={}", f.name, utf8_encode(&f.value))),
                    "hidden" => Some(format!("{}={}", f.name, utf8_encode(&f.value))),
                    _ => (!f.value.is_empty())
                        .then(|| format!("{}={}", f.name, utf8_encode(&f.value))),
                })
                .collect();
            out.push(if query.is_empty() {
                action.to_owned()
            } else {
                format!("{action}?{}", query.join("&"))
            });
        }
        rest = &rest[close.saturating_add("</form>".len()).min(rest.len())..];
        if close == rest.len() && close_rel.is_none() {
            break;
        }
    }
    out
}

fn extract_links(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<a ") {
        let tag = tag_slice(rest, start);
        if let Some(href) = attr(tag, "href") {
            out.push(href.to_owned());
        }
        rest = &rest[start + tag.len()..];
    }
    out
}

/// Normalizes a path's UUID-shaped segments to `{id}`, so two rows of
/// the same kind of thing produce one dedup key.
fn normalize_ids(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').collect();
    segs.iter()
        .enumerate()
        .map(|(i, seg)| {
            if seg.len() == 36 && seg.chars().filter(|c| *c == '-').count() == 4 {
                "{id}".to_owned()
            } else if i > 0 && segs[i - 1] == "retired-names" {
                // The contract's own placeholder for this one route --
                // a username, not a UUID (threat-model.toml's own
                // `{username}` segment).
                "{username}".to_owned()
            } else {
                (*seg).to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

// ============================================================
// F5 point 5: the authoritative page list, read from the contract
// file G24 already keeps in step with the router -- not duplicated
// here by hand.
// ============================================================

fn known_admin_and_me_get_pages() -> Vec<String> {
    let text = std::fs::read_to_string(
        super::r120_routes::repo_root().join("contracts/threat-model.toml"),
    )
    .expect("read contracts/threat-model.toml");
    let value: toml::Value = toml::from_str(&text).expect("parse contracts/threat-model.toml");
    let boundaries = value
        .get("boundary")
        .and_then(|b| b.as_array())
        .expect("threat-model.toml has a [[boundary]] array");
    let browser = boundaries
        .iter()
        .find(|b| b.get("id").and_then(|v| v.as_str()) == Some("browser-application"))
        .expect("threat-model.toml has the browser-application boundary");
    let entry_points = browser
        .get("entry_points")
        .and_then(|v| v.as_array())
        .expect("browser-application boundary has entry_points");
    entry_points
        .iter()
        .filter_map(|v| v.as_str())
        .filter_map(|s| s.strip_prefix("GET "))
        .filter(|path| path.starts_with("/admin") || path.starts_with("/me"))
        .map(str::to_owned)
        .collect()
}

/// Routes the crawl below never follows, each with why -- F5 point 5's
/// "a page not reached is on a list, with its reason."
const EXCLUDED_PAGES: &[(&str, &str)] = &[
    (
        "/admin/login",
        "a signed-in session is forwarded away from the sign-in page \
         (RFC 108 C10); none of the three role-crawls below ever has an \
         unauthenticated moment in which a page could link to it",
    ),
    (
        "/admin/login/mfa",
        "reachable only between a password step and a completed second \
         factor, before any session exists -- the same reason as \
         /admin/login",
    ),
    (
        "/admin/settings",
        "a redirect-only hub (`settings::index_redirect`); the sidebar \
         itself links straight to each sub-page, never to this one",
    ),
    (
        "/me/security",
        "a redirect-only hub (`me_security::security_redirect`), the \
         same shape as /admin/settings",
    ),
    (
        "/admin/users/{id}/email-change",
        "offered only when the server has SMTP configured \
         (`user_detail_email_change_link`'s own condition); this crawl \
         deliberately leaves SMTP off rather than drive a real \
         outbound connection (see EXCLUDED_FORM_ACTIONS)",
    ),
    (
        "/me/security/email/change",
        "the same SMTP-configured condition as \
         /admin/users/{id}/email-change",
    ),
    (
        "/admin/settings/email/confirm",
        "only reachable by submitting /admin/settings/email, which this \
         crawl deliberately never does (EXCLUDED_FORM_ACTIONS: a real \
         outbound SMTP connection attempt)",
    ),
    (
        "/admin/users/{user_id}/federation/{provider_id}/unlink-confirm",
        "offered only for a user with a confirmed federation link; no \
         such link is seeded here (r096_b2_stage6 already covers the \
         unlink flow end to end)",
    ),
];

fn status_is_a_failure(status: StatusCode) -> bool {
    status.as_u16() >= 400
}

// ============================================================
// Form-filling (F5 point 2): a field with a non-empty rendered
// `value` is submitted unchanged -- a person retyping nothing they
// didn't have to. A required field rendered empty gets a plausible,
// named value below. An optional field rendered empty is omitted,
// the same as a browser never sending an unchecked checkbox or an
// untouched text input a person chose to skip.
// ============================================================

struct FillContext<'a> {
    /// `(field name, password)` for the typed self-password-change
    /// form -- the one password this crawl is allowed to know.
    current_password: &'a str,
    unique: usize,
}

fn fill_value(field: &Field, ctx: &mut FillContext) -> Option<String> {
    match field.kind.as_str() {
        "hidden" | "submit" => Some(field.value.clone()),
        "checkbox" | "radio" => field.checked_or_selected.then(|| field.value.clone()),
        "select" => Some(field.value.clone()),
        _ => {
            if !field.value.is_empty() {
                return Some(field.value.clone());
            }
            if field.kind == "password" {
                return Some(match field.name.as_str() {
                    "current_password" => ctx.current_password.to_owned(),
                    "new_password" | "confirm_password" => "f5-guard-new-password-1".to_owned(),
                    _ => return None,
                });
            }
            // A client's first redirect URI row carries no HTML
            // `required` attribute (the client-only "at least one
            // row" rule isn't expressed that way), but an empty one
            // is refused server-side -- a person filling this form in
            // would never leave the one row it starts with blank.
            if field.name.starts_with("redirect_uri_") || field.name.starts_with("post_logout_uri_")
            {
                ctx.unique += 1;
                return Some(format!("https://f5-guard.rp.test/cb/{}", ctx.unique));
            }
            if !field.required {
                return None;
            }
            ctx.unique += 1;
            Some(match field.name.as_str() {
                "username" => format!("f5-guard-user-{}", ctx.unique),
                "new_username" => format!("f5-guard-renamed-{}", ctx.unique),
                "display_name" | "name" => "F5 Guard".to_owned(),
                "email" | "new_address" => format!("f5-guard-{}@example.test", ctx.unique),
                "secs" | "cap" | "password_min_len" | "port" => "8".to_owned(),
                _ => format!("f5-guard-value-{}", ctx.unique),
            })
        }
    }
}

/// Forms this crawl deliberately never submits, each with why -- the
/// same discipline F5 point 5 asks of pages, applied to forms: a real
/// WebAuthn/TOTP ceremony or an outbound SMTP connection is not a
/// value a person simply types, and changing the signed-in account's
/// own role risks demoting the only administrator mid-crawl.
const EXCLUDED_FORM_ACTIONS: &[(&str, &str)] = &[
    (
        "/me/security/mfa/enroll/start",
        "a real TOTP enrolment ceremony, not a value a person types; \
         covered end to end in r096_b1 and r155's own tests",
    ),
    (
        "/me/security/mfa/enroll/confirm",
        "completes the ceremony started above",
    ),
    (
        "/me/security/passkeys/register/start",
        "a real WebAuthn ceremony, not a form a person fills in",
    ),
    (
        "/me/security/passkeys/register/complete",
        "completes the ceremony started above",
    ),
    (
        "/admin/settings/email",
        "a real outbound SMTP connection attempt, not a value a person \
         types; covered by this settings page's own dedicated tests",
    ),
    (
        "/admin/settings/email/test",
        "a real outbound SMTP connection attempt",
    ),
    (
        "/me/security/step-up",
        "a real second-factor proof, not a value this crawl can type; \
         the gate itself is exercised end to end by r156_routes's own \
         tests, and `give_fresh_step_up` already stands in for it \
         everywhere this crawl needs a fresh session",
    ),
];

fn excluded_form_reason(action: &str) -> Option<&'static str> {
    EXCLUDED_FORM_ACTIONS
        .iter()
        .find(|(pat, _)| normalize_ids(action) == *pat)
        .map(|(_, reason)| *reason)
}

// ============================================================
// A tiny cookie jar + GET/POST client, shared by all three role
// crawls below.
// ============================================================

struct Client<'a> {
    state: &'a AppState,
    router: axum::Router,
    jar: HashMap<String, String>,
}

fn jar_header(jar: &HashMap<String, String>) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn absorb_set_cookie(jar: &mut HashMap<String, String>, headers: &axum::http::HeaderMap) {
    for v in headers.get_all(header::SET_COOKIE) {
        let Ok(raw) = v.to_str() else { continue };
        let Some((pair, _)) = raw.split_once(';') else {
            continue;
        };
        if let Some((name, value)) = pair.split_once('=') {
            jar.insert(name.to_owned(), value.to_owned());
        }
    }
}

struct Resp {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

impl Client<'_> {
    fn new<'a>(state: &'a AppState, session: &str) -> Client<'a> {
        let mut jar = HashMap::new();
        jar.insert("sui_id_session".to_owned(), session.to_owned());
        Client {
            state,
            router: build_router(state.clone()),
            jar,
        }
    }

    async fn get(&mut self, path: &str) -> Resp {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::COOKIE, jar_header(&self.jar))
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("GET");
        absorb_set_cookie(&mut self.jar, resp.headers());
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        Resp {
            status,
            location,
            body,
        }
    }

    async fn post(&mut self, action: &str, body: &str) -> Resp {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(action)
                    .header(header::COOKIE, jar_header(&self.jar))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .body(Body::from(body.to_owned()))
                    .expect("req"),
            )
            .await
            .expect("POST");
        absorb_set_cookie(&mut self.jar, resp.headers());
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        Resp {
            status,
            location,
            body,
        }
    }

    /// F5 point 4: a redirect to step-up is never a success. Give the
    /// session a fresh proof and retry the same request once.
    async fn give_fresh_step_up(&mut self) {
        refresh_step_up(self.state, self.jar.get("sui_id_session").expect("session")).await;
    }
}

fn is_step_up_redirect(resp: &Resp) -> bool {
    resp.status.is_redirection()
        && resp
            .location
            .as_deref()
            .is_some_and(|l| l.starts_with("/me/security/step-up"))
}

/// 0.101.0 stage 4, RFC 108 B1: every control each role can reach is
/// guarded above, but nothing ever walked the one page a person who is
/// NOT signed in can reach -- `/admin/login` itself, and whatever it
/// links to. This is the leg that should have caught the sign-in
/// page's own dead "Forgot your password?" link before it shipped.
/// Carries no session cookie; follows a link regardless of prefix
/// (`crawl` above only ever follows `/admin` or `/me`, and
/// `/forgot-password` is neither).
async fn crawl_signed_out(state: &AppState, broken: &mut Vec<String>) {
    let router = build_router(state.clone());
    let mut seen: HashSet<String> = HashSet::new();
    let mut todo: Vec<String> = vec!["/admin/login".to_owned()];
    while let Some(path) = todo.pop() {
        let key = path.split(['?', '#']).next().unwrap_or(&path).to_owned();
        if seen.contains(&key) || key.contains("logout") || seen.len() > 50 {
            continue;
        }
        seen.insert(key.clone());
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&path)
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("GET");
        let status = resp.status();
        if status.is_redirection() {
            if let Some(loc) = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                todo.push(loc.to_owned());
            }
            continue;
        }
        if status_is_a_failure(status) {
            broken.push(format!(
                "{status} | signed out, reached from /admin/login -> {key} \
                 -- a linked page answering 400 or above fails the test \
                 (RFC 108 B1, stage 4)"
            ));
            continue;
        }
        if status != StatusCode::OK {
            continue;
        }
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        for href in extract_links(&body) {
            // A federation start link needs a live upstream to answer
            // at all -- the same reason EXCLUDED_FORM_ACTIONS never
            // drives a real WebAuthn/TOTP/SMTP attempt. r096_b1 and
            // r096_b2 already cover that leg end to end.
            if href.starts_with('/') && !href.starts_with("/auth/federated") {
                todo.push(href);
            }
        }
    }
}

/// A page+form crawl from `entry_points`, reachable to this one
/// actor. Returns the set of distinct GET pages reached and the
/// distinct forms found on them.
async fn crawl(
    client: &mut Client<'_>,
    entry_points: &[&str],
    seen: &mut HashSet<String>,
    broken: &mut Vec<String>,
) -> Vec<(String, String, FoundForm)> {
    let mut todo: Vec<String> = entry_points.iter().map(|s| s.to_string()).collect();
    let mut forms: Vec<(String, String, FoundForm)> = Vec::new();
    // Local to this call, not `seen` (shared across every role's crawl,
    // for F5 point 5's own final report): the same URL renders
    // different content -- and different links -- per role (the
    // clients list's "View" link shows only for an auditor, "Edit"
    // only for an admin), so a page one role already visited still
    // needs fetching again, under its own role, for the next.
    let mut visited: HashSet<String> = HashSet::new();
    while let Some(path) = todo.pop() {
        let key = path.split(['?', '#']).next().unwrap_or(&path).to_owned();
        if visited.contains(&key)
            || key.contains("logout")
            || !(key.starts_with("/admin") || key.starts_with("/me"))
        {
            continue;
        }
        visited.insert(key.clone());
        seen.insert(key.clone());
        if visited.len() > 300 {
            break;
        }
        let mut resp = client.get(&path).await;
        if is_step_up_redirect(&resp) {
            client.give_fresh_step_up().await;
            resp = client.get(&path).await;
        }
        if resp.status.is_redirection() {
            if let Some(loc) = resp.location {
                todo.push(loc);
            }
            continue;
        }
        if status_is_a_failure(resp.status) {
            broken.push(format!(
                "{} | linked page {key} answers {} -- a linked page answering \
                 400 or above fails the test (RFC 108 C9, F5 point 3)",
                resp.status, resp.status
            ));
            continue;
        }
        if resp.status != StatusCode::OK {
            continue;
        }
        for href in extract_links(&resp.body) {
            if !href.is_empty() {
                todo.push(href);
            }
        }
        for href in extract_get_form_links(&resp.body) {
            todo.push(href);
        }
        for f in extract_forms(&resp.body) {
            let dedup_key = format!(
                "{}|{}",
                normalize_ids(&f.action),
                f.button_text.to_ascii_lowercase()
            );
            if forms.iter().any(|(k, ..)| *k == dedup_key) {
                continue;
            }
            forms.push((dedup_key, key.clone(), f));
        }
    }
    forms
}

/// Destructive or server-wide actions run last (F5 point 7), so one
/// submission cannot consume or disturb a sibling form's own target
/// before the sibling gets its turn.
fn destructive_last(forms: &mut [(String, String, FoundForm)]) {
    forms.sort_by_key(|(k, ..)| {
        (
            k.contains("logout"),
            // Turning the second factor off closes the console to this
            // session (RFC 155 D2): everything after it would bounce.
            k.contains("mfa/disable"),
            k.contains("revoke-all")
                || k.contains("/delete")
                || k.contains("disabled")
                || k.contains("federation-providers")
                || k.contains("retired-names"),
            k.contains("idle-timeout")
                || k.contains("max-sessions")
                || k.contains("password-min-len")
                || k.contains("hibp-mode")
                || k.contains("settings/basic")
                || k.contains("signing-keys/rotate"),
        )
    });
}

/// `(field name, a guaranteed-strongest value, a guaranteed-weakest
/// value)` for each of the four settings RFC 102 §3.3 only redirects
/// to a `-confirm` page on a weakening (see `classify_off_is_weakest`
/// and `classify_password_min_len_change`/`classify_hibp_mode_change`
/// in `sui-id-store/src/models.rs`).
fn ratchet_values(action: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match action {
        // Not "1": the strengthen leg takes effect immediately
        // (`classify_off_is_weakest`'s `Strengthened` branch), and an
        // idle timeout or session cap that tight would evict this
        // very crawl's own active session before the weaken leg ever
        // runs. Any value above zero is already stronger than the
        // product's own default (0 = off/uncapped), so a large,
        // self-safe one still proves the strengthen button live.
        "/admin/settings/security/idle-timeout" => Some(("secs", "3600", "0")),
        "/admin/settings/security/max-sessions" => Some(("cap", "50", "0")),
        "/admin/settings/authentication/password-min-len" => {
            Some(("password_min_len", "128", "12"))
        }
        "/admin/settings/authentication/hibp-mode" => Some(("hibp_mode", "block", "off")),
        _ => None,
    }
}

async fn submit_forms(
    client: &mut Client<'_>,
    forms: &[(String, String, FoundForm)],
    current_password: &str,
    seen: &mut HashSet<String>,
    broken: &mut Vec<String>,
) {
    let mut ctx = FillContext {
        current_password,
        unique: 0,
    };
    for (key, page, f) in forms {
        if let Some(reason) = excluded_form_reason(&f.action) {
            let _ = reason; // documented above; nothing to submit
            continue;
        }
        // RFC 102 §3.3's own split: a strengthening (or no-op) setting
        // change saves immediately; only a weakening redirects to its
        // own `-confirm` page. Whatever this run's real default is,
        // ratcheting it to its strongest value first, as a throwaway
        // submission, guarantees the submission this crawl actually
        // measures is a genuine weakening -- otherwise reaching the
        // four settings' own confirm pages would depend on a default
        // this crawl has no business assuming (F5 point 5).
        if let Some((field_name, strengthen, _)) = ratchet_values(&f.action) {
            // A radio group (e.g. hibp_mode's off/warn/block) contributes
            // one `Field` per option under the SAME name; overriding "by
            // name" without deduping would emit the ratchet field once
            // per option instead of once for the group.
            let mut ratchet_emitted = false;
            let strengthen_pairs: Vec<String> = f
                .fields
                .iter()
                .filter_map(|field| {
                    if field.name == field_name {
                        if ratchet_emitted {
                            return None;
                        }
                        ratchet_emitted = true;
                        Some(format!("{field_name}={strengthen}"))
                    } else {
                        fill_value(field, &mut ctx)
                            .map(|v| format!("{}={}", field.name, utf8_encode(&v)))
                    }
                })
                .collect();
            let strengthen_resp = client.post(&f.action, &strengthen_pairs.join("&")).await;
            if status_is_a_failure(strengthen_resp.status) {
                broken.push(format!(
                    "{} | {key} (strengthen leg) | on {page} -> {}",
                    strengthen_resp.status, f.action
                ));
            }
        }
        let mut pairs = Vec::new();
        let mut ratchet_emitted = false;
        for field in &f.fields {
            if let Some((field_name, _, weaken)) = ratchet_values(&f.action)
                && field.name == field_name
            {
                if !ratchet_emitted {
                    pairs.push(format!("{field_name}={weaken}"));
                    ratchet_emitted = true;
                }
                continue;
            }
            if let Some(v) = fill_value(field, &mut ctx) {
                pairs.push(format!("{}={}", field.name, utf8_encode(&v)));
            }
        }
        let body = pairs.join("&");
        let mut resp = client.post(&f.action, &body).await;
        if is_step_up_redirect(&resp) {
            client.give_fresh_step_up().await;
            resp = client.post(&f.action, &body).await;
        }
        let mut ok = matches!(
            resp.status,
            StatusCode::OK | StatusCode::SEE_OTHER | StatusCode::FOUND
        ) && !is_step_up_redirect(&resp);
        // RFC 102's two-step settings/security confirm pattern: the
        // first POST only redirects to a `-confirm` page, whose own
        // (simple) form actually commits the change. Following that
        // redirect here both proves the first step is a live button
        // and reaches the confirm page itself (F5 point 5).
        let mut location = resp.location.clone();
        let mut hops = 0;
        let mut last_status = resp.status;
        let mut last_action = f.action.clone();
        while ok {
            let Some(loc) = location.clone() else { break };
            if !loc.contains("-confirm") || hops >= 3 {
                break;
            }
            hops += 1;
            let path = loc.split(['?', '#']).next().unwrap_or(&loc).to_owned();
            seen.insert(path.clone());
            let mut next = client.get(&loc).await;
            if is_step_up_redirect(&next) {
                client.give_fresh_step_up().await;
                next = client.get(&loc).await;
            }
            if next.status != StatusCode::OK {
                ok = !status_is_a_failure(next.status);
                last_status = next.status;
                last_action = loc.clone();
                break;
            }
            // Every page's own chrome carries a "Sign out" form too --
            // picking just "the first form on the page" would submit
            // that instead of the confirm page's own. The confirm
            // page's primary form posts back to the same route it
            // was reached at (RFC 102's own convention), so match on
            // that rather than position.
            let want = normalize_ids(&path);
            let candidates = extract_forms(&next.body);
            let Some(confirm_form) = candidates
                .iter()
                .find(|cf| normalize_ids(&cf.action) == want)
                .or_else(|| candidates.iter().find(|cf| cf.action != "/admin/logout"))
                .cloned()
            else {
                break;
            };
            let confirm_body: String = confirm_form
                .fields
                .iter()
                .filter_map(|field| {
                    fill_value(field, &mut ctx)
                        .map(|v| format!("{}={}", field.name, utf8_encode(&v)))
                })
                .collect::<Vec<_>>()
                .join("&");
            let mut confirm_resp = client.post(&confirm_form.action, &confirm_body).await;
            if is_step_up_redirect(&confirm_resp) {
                client.give_fresh_step_up().await;
                confirm_resp = client.post(&confirm_form.action, &confirm_body).await;
            }
            ok = matches!(
                confirm_resp.status,
                StatusCode::OK | StatusCode::SEE_OTHER | StatusCode::FOUND
            ) && !is_step_up_redirect(&confirm_resp);
            last_status = confirm_resp.status;
            last_action = confirm_form.action.clone();
            location = confirm_resp.location;
        }
        // Where the answer leads is part of the answer: a console action
        // that lands outside the console was refused, and a landing page
        // that fails is a dead end.
        if ok && let Some(loc) = location.clone() {
            let bounced = loc.starts_with("/admin/login")
                || (f.action.starts_with("/admin") && !loc.starts_with("/admin"));
            let mut landed = client.get(&loc).await;
            if is_step_up_redirect(&landed) {
                client.give_fresh_step_up().await;
                landed = client.get(&loc).await;
            }
            if bounced || status_is_a_failure(landed.status) {
                ok = false;
                last_status = landed.status;
            }
        }
        if !ok {
            broken.push(format!(
                "{last_status} | {key} | on {page} -> {last_action} | location={}",
                location.as_deref().unwrap_or("")
            ));
        }
    }
}

// ============================================================
// The test itself
// ============================================================

#[tokio::test]
async fn every_control_each_role_can_reach_behaves() {
    let mut state = test_app();

    // ---- seeding (F5 point 6) ----
    let (admin_session, admin_secret) = complete_setup_and_login_with_secret(&state).await;
    let admin = sui_id_store::repos::users::find_by_username(&state.db, USERNAME)
        .await
        .expect("admin user");

    seed_client(&state, "r108-c9-enabled-client", false, true).await;
    seed_client(&state, "r108-c9-disabled-client", true, true).await;
    let no_secret_client = seed_client(&state, "r108-c9-no-secret-client", false, false).await;
    seed_federation_provider(&state, "https://f5-guard-enabled.example", "f5-en", true).await;
    seed_federation_provider(&state, "https://f5-guard-disabled.example", "f5-dis", false).await;
    add_matching_federation_provider_config(
        &mut state,
        "https://f5-guard-disabled.example",
        "f5-dis",
    );
    // A disabled, *unconfigured* provider is the only shape that
    // offers Delete at all ("a provider that is disabled and has no
    // configuration block offers Delete, which nothing else does") --
    // distinct from the disabled-but-configured one above, which
    // offers Enable instead and no Delete.
    seed_federation_provider(
        &state,
        "https://f5-guard-unconfigured.example",
        "f5-unconf",
        false,
    )
    .await;
    seed_retired_signing_key(&state).await;

    let admin_actor = admin_actor_on_session(admin.id, &admin_session);
    let retired_holder = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        CreateUserSpec {
            username: "f5-guard-retired-holder",
            display_name: Some("F5 Guard Retired Holder"),
            email: None,
            is_admin: false,
        },
        "a-password-strong-enough-f5-1",
    )
    .await
    .expect("create retired-name holder");
    seed_retired_username(&state, "f5-guard-old-name", retired_holder.id).await;
    // So the administrator's crawl reaches mfa-reset-confirm and
    // recovery-link-confirm on a real target's own detail page --
    // both gated on that target's own state, not the viewer's.
    let retired_holder_session = login_simple(
        &state,
        "f5-guard-retired-holder",
        "a-password-strong-enough-f5-1",
    )
    .await;
    enroll_mfa_for(&state, &retired_holder_session).await;

    const AUDITOR_PASSWORD: &str = "a-password-strong-enough-f5-2";
    let auditor = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        CreateUserSpec {
            username: "f5-guard-auditor",
            display_name: Some("F5 Guard Auditor"),
            email: None,
            is_admin: true,
        },
        AUDITOR_PASSWORD,
    )
    .await
    .expect("create auditor account");
    state
        .db
        .with_conn(move |c| {
            Ok(c.execute(
                "UPDATE users SET role = 'auditor' WHERE id = ?1",
                [auditor.id.to_string()],
            )?)
        })
        .await
        .expect("demote to auditor");

    const USER_PASSWORD: &str = "a-password-strong-enough-f5-3";
    let _ordinary = create_user_with_password(
        &state.db,
        &state.clock,
        &admin_actor,
        CreateUserSpec {
            username: "f5-guard-user",
            display_name: Some("F5 Guard User"),
            email: None,
            is_admin: false,
        },
        USER_PASSWORD,
    )
    .await
    .expect("create ordinary user account");

    // A second session each, for the per-session revoke forms.
    seed_second_session(&state, "f5-guard-auditor", AUDITOR_PASSWORD).await;
    seed_second_session(&state, "f5-guard-user", USER_PASSWORD).await;
    let admin_second_session = login_with_totp(&state, USERNAME, PASSWORD, &admin_secret).await;
    let _ = admin_second_session;

    // ---- log in each role through the real router ----
    let auditor_session = login_simple(&state, "f5-guard-auditor", AUDITOR_PASSWORD).await;
    let user_session = login_simple(&state, "f5-guard-user", USER_PASSWORD).await;

    // The seeding above already spent most of the "login" rate-limit
    // bucket's fixed window (RFC 108 C9's crawl shares it across
    // `/admin/login` and `/me/security/password`, both keyed on the
    // test harness's one fallback IP, 127.0.0.1 -- real wall-clock
    // time, not `state.clock`, which this app always uses
    // `SystemClock` for). Each of the three roles below submits its
    // own password-change form; without this, the window never has
    // room for all three in the few real seconds a crawl takes.
    state.limiters = AppState::new(
        state.db.clone(),
        (*state.config).clone(),
        SETUP_TOKEN.into(),
        state.mailer.clone(),
        state.hibp_client.clone(),
        state.caches.clone(),
    )
    .limiters;

    let mut seen_all: HashSet<String> = HashSet::new();
    let mut broken: Vec<String> = Vec::new();

    // ---- signed out (RFC 108 B1, stage 4) ----
    crawl_signed_out(&state, &mut broken).await;

    // ---- auditor ----
    {
        // RFC 155 D2: a console role (admin OR auditor) without a
        // second factor is refused on any admin read, redirected to
        // `/me/security/overview` instead. Enrolled here, right
        // before this crawl starts (not earlier, alongside login) --
        // the admin's own crawl above already swept every user's
        // `mfa-reset` link, the auditor's account included, so
        // enrolling any earlier would just have it reset again.
        enroll_mfa_for(&state, &auditor_session).await;
        let mut client = Client::new(&state, &auditor_session);
        let mut forms = crawl(
            &mut client,
            &["/admin", "/me/security/overview", "/me/security/step-up"],
            &mut seen_all,
            &mut broken,
        )
        .await;
        destructive_last(&mut forms);
        submit_forms(
            &mut client,
            &forms,
            AUDITOR_PASSWORD,
            &mut seen_all,
            &mut broken,
        )
        .await;
    }

    // ---- ordinary user ----
    {
        let mut client = Client::new(&state, &user_session);
        let mut forms = crawl(
            &mut client,
            &["/me/security/overview", "/me/security/step-up"],
            &mut seen_all,
            &mut broken,
        )
        .await;
        destructive_last(&mut forms);
        submit_forms(
            &mut client,
            &forms,
            USER_PASSWORD,
            &mut seen_all,
            &mut broken,
        )
        .await;
    }

    // ---- administrator ----
    {
        let mut client = Client::new(&state, &admin_session);
        let mut forms = crawl(
            &mut client,
            &["/admin", "/me/security/overview", "/me/security/step-up"],
            &mut seen_all,
            &mut broken,
        )
        .await;

        assert!(
            forms.iter().any(|(k, ..)| k.contains("rotate-secret")),
            "the administrator's crawl must reach the seeded client's \
             rotate-secret confirm form"
        );
        // R3: a client with no secret is never offered rotate-secret.
        let no_secret_prefix = format!("/admin/clients/{no_secret_client}/rotate-secret");
        assert!(
            !forms
                .iter()
                .any(|(.., f)| f.action.starts_with(&no_secret_prefix)),
            "a client without a secret must not expose a rotate-secret form"
        );
        // R3: opened by address anyway, the confirm page itself refuses
        // rather than showing a form that could never succeed. Before
        // `submit_forms` below, which can leave the admin's own session
        // invalidated by a later destructive form -- a fresh step-up
        // first and one retry, the same as every other probe in this
        // crawl (F5 point 4), since a step-up redirect is not the
        // refusal this assertion is about.
        client.give_fresh_step_up().await;
        let direct_path = format!("/admin/clients/{no_secret_client}/rotate-secret-confirm");
        let mut direct = client.get(&direct_path).await;
        if is_step_up_redirect(&direct) {
            client.give_fresh_step_up().await;
            direct = client.get(&direct_path).await;
        }
        assert!(
            status_is_a_failure(direct.status),
            "the confirm page for a client without a secret must refuse, got {}",
            direct.status
        );

        destructive_last(&mut forms);
        submit_forms(&mut client, &forms, PASSWORD, &mut seen_all, &mut broken).await;
    }

    assert!(
        broken.is_empty(),
        "dead buttons or failing pages found:\n{}",
        broken.join("\n")
    );

    // ---- F5 point 5: every known page is reached, or excluded with a reason ----
    let known = known_admin_and_me_get_pages();
    let normalized_seen: HashSet<String> = seen_all.iter().map(|p| normalize_ids(p)).collect();
    let mut unaccounted = Vec::new();
    for route in &known {
        let reached = normalized_seen.contains(route);
        let excluded = EXCLUDED_PAGES.iter().any(|(p, _)| p == route);
        if !reached && !excluded {
            unaccounted.push(route.clone());
        }
    }
    assert!(
        unaccounted.is_empty(),
        "page route(s) on neither the reached set nor EXCLUDED_PAGES: {unaccounted:?}"
    );
}

/// A plain username+password login through the real router, for an
/// account with no second factor -- returns the session cookie.
async fn login_simple(state: &AppState, username: &str, password: &str) -> String {
    let resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={username}&password={}",
                    urlencode(password)
                )))
                .expect("req"),
        )
        .await
        .expect("login");
    assert!(
        resp.status().is_redirection(),
        "login_simple: {username} must redirect, got {}",
        resp.status()
    );
    extract_set_cookie(resp.headers(), "sui_id_session").expect("login_simple: session cookie set")
}
