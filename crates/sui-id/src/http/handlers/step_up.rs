//! Step-up challenge endpoints.
//!
//! Mounted at `/me/security/step-up`. The user can satisfy the gate
//! either by entering a TOTP / recovery code, or by completing a
//! WebAuthn assertion against a registered passkey:
//!
//! - `GET  /me/security/step-up?return_to=<path>` — render the
//!   challenge page (TOTP form + WebAuthn button when applicable).
//! - `POST /me/security/step-up` — verify a TOTP / recovery code,
//!   touch `sessions.last_step_up_at`, redirect back to `return_to`.
//! - `POST /me/security/step-up/webauthn/start` — begin a WebAuthn
//!   ceremony; returns the challenge JSON for the browser.
//! - `POST /me/security/step-up/webauthn/finish` — verify the
//!   browser's assertion, touch `sessions.last_step_up_at`, redirect
//!   back to `return_to`.
//!
//! ## return_to validation
//!
//! `return_to` is a relative path on this origin. The handler
//! refuses anything else: not URL-shaped query strings (`http:` /
//! `https:` / `//` / `\\`), not protocol-relative URLs, not
//! arbitrary `?return_to=https://attacker.example/`. On any
//! suspicious input we silently fall back to `/me/security` —
//! never bouncing the user off-site after a successful auth is
//! the security guarantee.
//!
//! ## What we don't do
//!
//! - We do *not* offer "remember this device for 30 days". The
//!   freshness window is short (5 minutes) by design: it gates
//!   the *next* sensitive action, not a class of devices. If we
//!   wanted long-lived per-device trust we'd need a per-device
//!   token, an "untrust this device" UI, and a binding policy —
//!   all of which are independent features the simple step-up
//!   model can be extended into later if we have a need.

use crate::errors::HttpError;
use crate::handlers::{AppStateExt, SessionContext, enforce_csrf};
use crate::{csrf, handlers::admin::with_csrf_cookie};
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sui_id_core::errors::CoreError;
use sui_id_shared::ids::WebauthnPendingId;
use sui_id_web::{Flash, FlashKind};

/// Cookie name used to ferry the WebAuthn pending-ceremony id back
/// to the finish endpoint. HTTP-only and short-lived (5 minutes,
/// matching the pending row's TTL); cleared on success or failure.
const WEBAUTHN_STEP_UP_COOKIE: &str = "sui_id_step_up_webauthn_pending";

/// Safe default when `?return_to=` doesn't resolve to a known
/// [`crate::handlers::StepUpTarget`].
const FALLBACK_RETURN_TO: &str = "/me/security";

/// Resolve a `?return_to=` parameter to a redirect target and the
/// localized name of what it returns to (RFC 154 §3.6, replacing RFC
/// 089's flat allowlist; fix round F1 replaced the table this matched
/// against with [`crate::handlers::StepUpTarget`] itself).
///
/// The name is decided from the *parsed* target, before any fallback
/// collapse — so a genuine `/me/security` (the sign-out-everywhere
/// action) and an invalid or unrecognised `return_to` both end up
/// redirecting to `/me/security`, but are never given the same name: the
/// former names its real action; the latter gets the generic
/// [`sui_id_i18n::Strings::step_up_action_generic`], never borrowing
/// another action's wording for a path it didn't ask to return to.
fn resolve_return_target(raw: &str, t: &'static sui_id_i18n::Strings) -> (String, &'static str) {
    match crate::handlers::StepUpTarget::parse(raw) {
        Some(target) => (target.path(), target.action(t)),
        None => (FALLBACK_RETURN_TO.to_owned(), t.step_up_action_generic),
    }
}

/// Like [`resolve_return_target`], parsed-and-validated, without a name —
/// for the WebAuthn start/finish endpoints, which never render a page and
/// so have no action name to show.
fn sanitise_return_to(raw: &str) -> String {
    crate::handlers::StepUpTarget::parse(raw)
        .map(|target| target.path())
        .unwrap_or_else(|| FALLBACK_RETURN_TO.to_owned())
}

#[derive(Debug, Deserialize)]
pub struct ReturnToQuery {
    #[serde(default)]
    pub return_to: String,
    /// RFC 154 stage 2 §3.3: set by a refused federated step-up's own
    /// redirect (`handlers/federation.rs`'s `step_up_refused_redirect`).
    /// One of `not_confirmed_fresh`/`other_identity`/`provider_unavailable`/
    /// `not_completed` (review fix round F1) -- `other_session`'s own
    /// refusal redirects to the bare page instead, so that reason never
    /// reaches here.
    #[serde(default)]
    pub fed_step_up_error: Option<String>,
    #[serde(default)]
    pub fed_step_up_provider: Option<String>,
}

/// RFC 154 stage 2 §3.3's reason sentence for a refused federated
/// step-up, localized and naming the provider. `None` for an unknown
/// token (never produced by this binary's own redirects, but a GET is
/// client-controlled) so the page falls back to its ordinary view
/// rather than rendering a blank or misleading flash.
fn federated_refusal_flash(
    t: &sui_id_i18n::Strings,
    reason: &str,
    provider_name: &str,
) -> Option<sui_id_web::Flash> {
    let text = match reason {
        "not_confirmed_fresh" => (t.step_up_federated_reason_not_confirmed_fresh)(provider_name),
        "other_identity" => (t.step_up_federated_reason_other_identity)(provider_name),
        "provider_unavailable" => (t.step_up_federated_reason_provider_unavailable)(provider_name),
        "not_completed" => (t.step_up_federated_reason_not_completed)(provider_name),
        _ => return None,
    };
    Some(sui_id_web::Flash {
        kind: sui_id_web::FlashKind::Error,
        text,
    })
}

/// Which view [`get`]/[`post`] render for `user_id` right now — re-derived
/// from live account state each time (RFC 154 D1/D3: never trust a client-
/// supplied hint about which proof is expected).
///
/// `pub(crate)`, not private: RFC 154 stage 2 §3.2's federated step-up
/// start (`handlers/federation.rs`) calls this too, rather than checking
/// `user_has_mfa` on its own -- `no_other_handler_reimplements_the_rule`
/// (this module's own guard test) requires every "does this account have
/// a second factor" decision to go through step_up.rs's own callers list,
/// and this is the one that already answers it.
pub(crate) async fn step_up_view_kind(
    app: &crate::state::AppState,
    user_id: sui_id_shared::ids::UserId,
) -> Result<sui_id_web::StepUpView, HttpError> {
    use sui_id_core::step_up::FirstFactorProof;
    let has_second_factor = sui_id_core::step_up::user_has_mfa(&app.db, user_id)
        .await
        .map_err(HttpError::html)?;
    if has_second_factor {
        let has_passkey = sui_id_core::webauthn::has_credentials(&app.db, user_id)
            .await
            .map_err(HttpError::html)?;
        let has_totp = sui_id_store::repos::user_totp::get(&app.db, user_id)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?
            .map(|r| r.enabled)
            .unwrap_or(false);
        return Ok(sui_id_web::StepUpView::SecondFactor {
            has_passkey,
            has_totp,
        });
    }
    let proof = sui_id_core::step_up::first_factor_proof(&app.db, user_id)
        .await
        .map_err(HttpError::html)?;
    if proof == FirstFactorProof::Unavailable {
        // RFC 154 stage 2 §3.2/§3.3: federated, no second factor -- one
        // button per linked provider that is still enabled. A linked but
        // disabled provider is not offered (§3.3's own rule); an empty
        // result after that filter is still `Provider { providers: [] }`,
        // not a different variant -- the page's own "none available"
        // message is the empty-list case, not a third `StepUpView` arm.
        let links = sui_id_store::repos::federation_link::list_for_user(&app.db, user_id)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;
        let mut providers = Vec::with_capacity(links.len());
        for link in links {
            let provider = sui_id_store::repos::federation_provider::get(&app.db, link.provider_id)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            if provider.enabled {
                providers.push(sui_id_web::StepUpFederatedProvider {
                    slug: provider.slug,
                    display_name: provider.display_name,
                });
            }
        }
        return Ok(sui_id_web::StepUpView::Provider { providers });
    }
    Ok(sui_id_web::StepUpView::Password)
}

pub async fn get(
    state_ext: AppStateExt,
    ctx: SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    Query(q): Query<ReturnToQuery>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    let t = lang.strings();
    let (return_to, action) = resolve_return_target(&q.return_to, t);
    let token = csrf::ensure_token(&jar);
    let view_kind = step_up_view_kind(&app, ctx.user_id).await?;
    let flash = q.fed_step_up_error.as_deref().and_then(|reason| {
        federated_refusal_flash(t, reason, q.fed_step_up_provider.as_deref().unwrap_or(""))
    });
    let html =
        sui_id_web::render_step_up(&return_to, action, token.clone(), view_kind, flash, lang);
    let resp = Html(html).into_response();
    Ok(with_csrf_cookie(resp, &app, &token))
}

#[derive(Debug, Deserialize)]
pub struct StepUpForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub code: Option<SecretString>,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub return_to: String,
}

pub async fn post(
    state_ext: AppStateExt,
    ctx: SessionContext,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: CookieJar,
    axum::Form(form): axum::Form<StepUpForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let t = lang.strings();
    let (return_to, action) = resolve_return_target(&form.return_to, t);
    let view_kind = step_up_view_kind(&app, ctx.user_id).await?;

    match view_kind {
        sui_id_web::StepUpView::SecondFactor {
            has_passkey,
            has_totp,
        } => {
            // Rate-limited here, exactly once. The password branch below
            // rate-limits inside `first_factor_proof_decision` instead —
            // never both, or the same POST would count twice against the
            // limiter.
            crate::handlers::enforce_rate_limit(
                &app.limiters,
                &app.clock,
                crate::handlers::RateLimitKey::StepUp,
                ip,
                crate::handlers::ErrorAs::Html,
            )?;
            post_code(
                &app,
                &ctx,
                &return_to,
                action,
                has_passkey,
                has_totp,
                &form,
                &jar,
                lang,
            )
            .await
        }
        sui_id_web::StepUpView::Password => {
            post_password(&app, &ctx, ip, &return_to, action, &form, &jar, lang).await
        }
        sui_id_web::StepUpView::Provider { providers } => {
            // Reached directly: the Provider view's own buttons post to
            // `POST /me/security/step-up/federated/{slug}`, never here.
            // No proof to accept, so no credential check and no rate
            // limit.
            let token = csrf::ensure_token(&jar);
            let html = sui_id_web::render_step_up(
                &return_to,
                action,
                token.clone(),
                sui_id_web::StepUpView::Provider { providers },
                None,
                lang,
            );
            let resp = (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response();
            Ok(with_csrf_cookie(resp, &app, &token))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn post_code(
    app: &crate::state::AppState,
    ctx: &SessionContext,
    return_to: &str,
    action: &str,
    has_passkey: bool,
    has_totp: bool,
    form: &StepUpForm,
    jar: &CookieJar,
    lang: sui_id_i18n::Locale,
) -> Result<Response, HttpError> {
    let t = lang.strings();
    let code = form
        .code
        .as_ref()
        .map(ExposeSecret::expose_secret)
        .unwrap_or("");

    match sui_id_core::step_up::verify_totp_code(
        &app.db,
        &app.clock,
        ctx.user_id,
        ctx.session_id,
        code,
        return_to,
    )
    .await
    {
        Ok(()) => {
            // The CSRF cookie was valid; rotate the in-process
            // token but don't burn a fresh one — the sensitive
            // action that follows will use its own CSRF check.
            Ok(Redirect::to(return_to).into_response())
        }
        Err(err) => {
            if matches!(err, CoreError::InvalidCredentials) {
                // A wrong code: count it on this session (L06).
                record_failure(app, ctx).await;
            } else if matches!(err, CoreError::Unauthenticated) {
                // L05 lost a guard: the code was already used by a
                // concurrent step-up, or the session ended meanwhile. Not a
                // wrong factor, not counted (A9); an expected race.
                tracing::warn!(
                    user_id = %ctx.user_id,
                    "step-up with a correct code did not commit: a guard was lost"
                );
            } else {
                // A storage or internal failure on the success path is not a
                // wrong factor and is not counted (RFC 102 A9). The user sees
                // the same response as a wrong code; the cause goes to the log.
                tracing::error!(
                    user_id = %ctx.user_id,
                    error = %err,
                    detail = ?err,
                    "step-up verification failed for a reason other than a wrong code"
                );
            }
            let token = csrf::ensure_token(jar);
            let flash = Flash {
                kind: FlashKind::Error,
                text: t.step_up_code_invalid.into(),
            };
            let html = sui_id_web::render_step_up(
                return_to,
                action,
                token.clone(),
                sui_id_web::StepUpView::SecondFactor {
                    has_passkey,
                    has_totp,
                },
                Some(flash),
                lang,
            );
            let resp = (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response();
            Ok(with_csrf_cookie(resp, app, &token))
        }
    }
}

/// RFC 154 D1: the password branch for an account with no second factor.
/// `first_factor_proof_decision` verifies the password (or, for a
/// directory account, re-binds it) and runs L06 on a wrong one; on
/// success this only records the step-up proof — the credential check
/// already happened.
#[allow(clippy::too_many_arguments)]
async fn post_password(
    app: &crate::state::AppState,
    ctx: &SessionContext,
    ip: std::net::IpAddr,
    return_to: &str,
    action: &str,
    form: &StepUpForm,
    jar: &CookieJar,
    lang: sui_id_i18n::Locale,
) -> Result<Response, HttpError> {
    use crate::handlers::FirstFactorProofDecision;
    let t = lang.strings();
    let password = form.password.as_ref().map(ExposeSecret::expose_secret);
    let decision = match crate::handlers::first_factor_proof_decision(
        app,
        ctx,
        ip,
        crate::handlers::ErrorAs::Html,
        password,
    )
    .await
    {
        Ok(d) => d,
        Err(resp) => return Ok(resp),
    };
    match decision {
        FirstFactorProofDecision::Verified => {
            sui_id_core::step_up::complete_password_step_up(
                &app.db,
                &app.clock,
                ctx.user_id,
                ctx.session_id,
                return_to,
            )
            .await
            .map_err(HttpError::html)?;
            Ok(Redirect::to(return_to).into_response())
        }
        FirstFactorProofDecision::WrongPassword => Ok(render_password_retry(
            app,
            jar,
            return_to,
            action,
            t.step_up_password_invalid,
            axum::http::StatusCode::BAD_REQUEST,
            lang,
        )),
        // The directory, not the password, is the problem here — a 503,
        // not the 400 a wrong password gets.
        FirstFactorProofDecision::DirectoryUnavailable => Ok(render_password_retry(
            app,
            jar,
            return_to,
            action,
            t.factor_add_reauth_unavailable,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            lang,
        )),
        FirstFactorProofDecision::Unavailable => {
            // `step_up_view_kind` already routed a federated account to
            // `Provider` before this branch could run; kept only so this
            // match stays exhaustive against a future `FirstFactorProof`
            // variant. No live provider list to re-derive here, so the
            // defensive fallback is the empty list -- the page's own
            // "none available" message, never reached in practice.
            let token = csrf::ensure_token(jar);
            let html = sui_id_web::render_step_up(
                return_to,
                action,
                token.clone(),
                sui_id_web::StepUpView::Provider {
                    providers: Vec::new(),
                },
                None,
                lang,
            );
            let resp = (axum::http::StatusCode::BAD_REQUEST, Html(html)).into_response();
            Ok(with_csrf_cookie(resp, app, &token))
        }
    }
}

fn render_password_retry(
    app: &crate::state::AppState,
    jar: &CookieJar,
    return_to: &str,
    action: &str,
    message: &'static str,
    status: axum::http::StatusCode,
    lang: sui_id_i18n::Locale,
) -> Response {
    let token = csrf::ensure_token(jar);
    let flash = Flash {
        kind: FlashKind::Error,
        text: message.into(),
    };
    let html = sui_id_web::render_step_up(
        return_to,
        action,
        token.clone(),
        sui_id_web::StepUpView::Password,
        Some(flash),
        lang,
    );
    let resp = (status, Html(html)).into_response();
    with_csrf_cookie(resp, app, &token)
}

/// Run L06 for a wrong factor on this session. A failure to record it is
/// logged and does not change the response.
async fn record_failure(app: &crate::state::AppState, ctx: &SessionContext) {
    match sui_id_core::step_up::record_step_up_failure(
        &app.db,
        &app.clock,
        ctx.user_id,
        ctx.session_id,
    )
    .await
    {
        Ok(outcome) if outcome.session_revoked => tracing::warn!(
            user_id = %ctx.user_id,
            count = outcome.count,
            "step-up failure threshold reached; session revoked"
        ),
        Ok(_) => {}
        Err(e) => tracing::error!(
            user_id = %ctx.user_id,
            error = %e,
            detail = ?e,
            "could not record a failed step-up"
        ),
    }
}

// ---------- WebAuthn step-up ----------

#[derive(Debug, Deserialize)]
pub struct WebauthnStartForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub return_to: String,
}

#[derive(Debug, Serialize)]
pub struct WebauthnStartResponse {
    /// JSON the browser hands to navigator.credentials.get(). We
    /// pass it as a string field so the client doesn't have to know
    /// our internal representation: it just JSON.parse()s this.
    pub challenge_json: String,
}

/// Begin a WebAuthn step-up ceremony. The handler stamps a short-
/// lived HTTP-only cookie with the pending row id; the browser
/// hands back the assertion to `webauthn_finish`, which reads the
/// pending id from the same cookie. We don't return the pending id
/// in the JSON because we don't want the browser to be able to
/// re-bind to a different ceremony's id.
pub async fn webauthn_start(
    state_ext: AppStateExt,
    ctx: SessionContext,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    jar: CookieJar,
    axum::Form(form): axum::Form<WebauthnStartForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::StepUp,
        ip,
        crate::handlers::ErrorAs::Json,
    )?;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let _return_to = sanitise_return_to(&form.return_to); // validated for the
    // finish redirect, no
    // direct use here

    let started = sui_id_core::step_up::start_webauthn(
        &app.db,
        &app.clock,
        &app.config.server.issuer,
        ctx.user_id,
    )
    .await
    .map_err(HttpError::html)?;

    let pending_cookie = {
        let mut c = Cookie::new(WEBAUTHN_STEP_UP_COOKIE, started.pending_id.to_string());
        c.set_path("/");
        c.set_http_only(true);
        c.set_same_site(SameSite::Lax);
        c.set_secure(app.config.server.cookie_secure);
        c.set_max_age(cookie::time::Duration::minutes(5));
        c
    };
    let jar = jar.add(pending_cookie);
    let body = WebauthnStartResponse {
        challenge_json: started.challenge_json,
    };
    Ok((jar, Json(body)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct WebauthnFinishForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    /// The PublicKeyCredential JSON from navigator.credentials.get(),
    /// stringified by the client.
    pub credential: SecretString,
    #[serde(default)]
    pub return_to: String,
}

pub async fn webauthn_finish(
    state_ext: AppStateExt,
    ctx: SessionContext,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    jar: CookieJar,
    axum::Form(form): axum::Form<WebauthnFinishForm>,
) -> Result<Response, HttpError> {
    let State(app) = state_ext;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::StepUp,
        ip,
        crate::handlers::ErrorAs::Json,
    )?;
    enforce_csrf(&jar, Some(&form.csrf))?;
    let return_to = sanitise_return_to(&form.return_to);

    // Pull the pending id from the cookie. If it's missing or
    // malformed we treat the whole ceremony as failed and ask the
    // user to start over — same shape as webauthn-rs failures.
    let pending_id_str = jar
        .get(WEBAUTHN_STEP_UP_COOKIE)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| HttpError::html(CoreError::InvalidCredentials))?;
    let pending_id: WebauthnPendingId = pending_id_str
        .parse()
        .map_err(|_| HttpError::html(CoreError::InvalidCredentials))?;

    let result = sui_id_core::step_up::finish_webauthn(
        &app.db,
        &app.clock,
        &app.config.server.issuer,
        ctx.user_id,
        ctx.session_id,
        pending_id,
        form.credential.expose_secret(),
        &return_to,
    )
    .await;

    // Always clear the pending cookie — success and failure alike
    // burn the ceremony.
    let cleared = {
        let mut c = Cookie::new(WEBAUTHN_STEP_UP_COOKIE, "");
        c.set_path("/");
        c.set_http_only(true);
        c.set_same_site(SameSite::Lax);
        c.set_secure(app.config.server.cookie_secure);
        c.set_max_age(cookie::time::Duration::seconds(0));
        c
    };
    let jar = jar.add(cleared);

    match result {
        Ok(()) => Ok((jar, Redirect::to(&return_to)).into_response()),
        Err(err) => {
            if matches!(err, CoreError::InvalidCredentials) {
                // A failed assertion: count it on this session (L06).
                record_failure(&app, &ctx).await;
            } else if matches!(err, CoreError::Unauthenticated) {
                // L05 lost a guard (the ceremony already consumed, or the
                // session ended meanwhile). Not counted (A9).
                tracing::warn!(
                    user_id = %ctx.user_id,
                    "WebAuthn step-up with a verified assertion did not commit: a guard was lost"
                );
            } else {
                // Not a wrong factor; not counted (RFC 102 A9).
                tracing::error!(
                    user_id = %ctx.user_id,
                    error = %err,
                    detail = ?err,
                    "WebAuthn step-up failed for a reason other than a failed assertion"
                );
            }
            // 400 with a JSON error so the client-side script can
            // surface it ("再認証に失敗しました。もう一度お試しください。")
            // without the page navigating away.
            let resp = (
                axum::http::StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "step_up_failed"})),
            )
                .into_response();
            Ok((jar, resp).into_response())
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "step_up/tests.rs"]
mod tests;
