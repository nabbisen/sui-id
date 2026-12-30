//! OIDC and OAuth 2.0 protocol endpoints.

use crate::errors::HttpError;
use crate::handlers::AppStateExt;
use axum::Form;
use axum::Json;
use axum::extract::Query;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64ct::{Base64, Encoding};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use sui_id_core::authorize::{
    self, AuthorizeParams, CodeExchangeRequest, CredentialChannel, IssuanceContext,
    RefreshExchangeRequest,
};
use sui_id_core::discovery::Discovery;
use sui_id_core::errors::{CoreError, CoreResult, ProtocolError};
use sui_id_core::jwks;
use sui_id_shared::RawRefreshToken;
use sui_id_shared::ids::ClientId;
use sui_id_store::models::ConsentPolicy;
use sui_id_store::repos::users;
use sui_id_web::{pages::ConsentData, render_consent};

// ---------- discovery & JWKS ----------

pub async fn discovery(state_ext: AppStateExt) -> impl IntoResponse {
    let axum::extract::State(app) = state_ext;
    Json(Discovery::build(app.issuer()))
}

pub async fn jwks(state_ext: AppStateExt) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    let body = jwks::build(&app.db)
        .await
        .map_err(|e| HttpError::api(CoreError::from(e)))?;
    let mut resp = Json(body).into_response();
    // RFC 152 D5 (Q7): the same `JWKS_MAX_AGE_SECS` `choose_signer`
    // reads — a rotated key is not old enough to sign until relying
    // parties have had this long to fetch it, so this header's own
    // number must never drift from that one. A formatted decimal is
    // always valid ASCII, so parsing cannot fail here.
    #[allow(clippy::expect_used)]
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        format!(
            "public, max-age={}",
            sui_id_store::repos::signing_keys::JWKS_MAX_AGE_SECS
        )
        .parse()
        .unwrap_or_else(|_| "no-store".parse().expect("static")),
    );
    Ok(resp)
}

// ---------- /authorize ----------

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    /// RFC 152 D1 (Q6). Space-separated; validated against
    /// [`sui_id_core::discovery::PROMPT_VALUES_HONOURED`].
    pub prompt: Option<String>,
    /// RFC 152 D1 (Q6). A non-negative integer, as a string so a
    /// non-numeric submission reaches this handler's own `invalid_request`
    /// redirect instead of axum's bare 422 (the same reasoning
    /// `PasswordMinLenForm` already uses).
    pub max_age: Option<String>,
    /// RFC 152 D2 (Q6, §4).
    pub id_token_hint: Option<String>,
    /// OIDC Core §3.1.2.1. Not supported — rejected in phase "D1" with
    /// `request_not_supported`.
    pub request: Option<String>,
    /// OIDC Core §3.1.2.1. Not supported — rejected with
    /// `request_uri_not_supported`.
    pub request_uri: Option<String>,
    /// OIDC Core §5.5. Not supported — rejected with `invalid_request`
    /// (D7/Q8 names no plan to add it).
    pub claims: Option<String>,
    /// The re-authentication marker (RFC 152 D2, Q6), present only when
    /// this request is a `next` this same handler built. See
    /// [`crate::reauth_state`].
    pub sui_id_reauth: Option<String>,
    /// The chosen-account marker (RFC 152 D3, Q6c), present only when
    /// `POST /oauth2/select_account`'s own *Continue* built this `next`.
    /// See [`crate::select_account_state`].
    pub sui_id_chosen: Option<String>,
}

/// `GET /oauth2/authorize`. Four-phase flow:
///
/// **Phase 1 — client validation (before login).**
/// Validates `client_id` and `redirect_uri` against the database.
/// On failure: renders an HTML error page and stops — we must never
/// redirect to an untrusted `redirect_uri` (RFC 6749 §4.1.2.1).
///
/// **Phase "D1" (RFC 152, Q6) — every other parameter, before the
/// session is looked at.** `request`/`request_uri`/`claims` are
/// refused; `prompt` and `max_age` are parsed and validated;
/// `id_token_hint`, if present, is verified (but not yet matched
/// against who signs in — that needs phase 2's session). Every
/// failure here redirects (never an HTML error): `redirect_uri` is
/// already confirmed valid by phase 1.
///
/// **Phase 2 — authentication and freshness.**
/// If the user has no session, or `prompt=login`/`max_age` demands a
/// sign-in newer than any this session has proven, redirects to
/// `/admin/login?next=...` (with `reauth=1` and a sealed marker when a
/// fresh sign-in is specifically what's missing). `prompt=none`
/// forbids ever doing that: refused with `login_required` instead. On
/// return, execution continues at phase 3.
///
/// **Phase 3 — request validation, consent, and code issuance.**
/// Validates `response_type`, PKCE, and scope. On failure: redirects
/// to `redirect_uri?error=...&state=...` (RFC 6749 §4.1.2.1). The
/// `redirect_uri` is already confirmed valid at this point.
pub async fn authorize(
    state_ext: AppStateExt,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    Query(q): Query<AuthorizeQuery>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    let jar = axum_extra::extract::cookie::CookieJar::from_headers(&headers);

    // ── Phase 1: validate client + redirect_uri BEFORE any login redirect.
    // Showing the error here avoids asking the user to authenticate only to
    // land on an error page they cannot resolve.
    let client_id = ClientId::from_str(&q.client_id).map_err(|_| {
        HttpError::html(CoreError::Protocol {
            code: ProtocolError::InvalidClient,
            description: "client_id is not a valid identifier".into(),
        })
    })?;
    authorize::validate_client_and_redirect_uri(&app.db, client_id, &q.redirect_uri)
        .await
        .map_err(|e| {
            tracing::warn!(
                client_id = %q.client_id,
                redirect_uri = %q.redirect_uri,
                error = %e,
                "authorize: client or redirect_uri rejected (HTML error, no redirect)"
            );
            HttpError::html(e)
        })?;

    // ── Phase "D1": every other parameter, redirect on refusal.
    if q.request.is_some() {
        return Ok(protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::RequestNotSupported,
                description: "the request parameter is not supported".into(),
            },
        ));
    }
    if q.request_uri.is_some() {
        return Ok(protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::RequestUriNotSupported,
                description: "the request_uri parameter is not supported".into(),
            },
        ));
    }
    if q.claims.is_some() {
        return Ok(protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::InvalidRequest,
                description: "the claims parameter is not supported".into(),
            },
        ));
    }
    let prompt_values: Vec<&str> = q
        .prompt
        .as_deref()
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    for v in &prompt_values {
        if !sui_id_core::discovery::PROMPT_VALUES_HONOURED.contains(v) {
            return Ok(protocol_error_redirect(
                &q.redirect_uri,
                q.state.as_deref(),
                CoreError::Protocol {
                    code: ProtocolError::InvalidRequest,
                    description: format!("unsupported prompt value: {v}"),
                },
            ));
        }
    }
    if prompt_values.contains(&"none") && prompt_values.len() > 1 {
        return Ok(protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::InvalidRequest,
                description: "prompt=none must not be combined with any other prompt value".into(),
            },
        ));
    }
    let max_age: Option<i64> = match q.max_age.as_deref() {
        None => None,
        Some(s) => match s.parse::<i64>() {
            Ok(n) if n >= 0 => Some(n),
            _ => {
                return Ok(protocol_error_redirect(
                    &q.redirect_uri,
                    q.state.as_deref(),
                    CoreError::Protocol {
                        code: ProtocolError::InvalidRequest,
                        description: "max_age must be a non-negative integer".into(),
                    },
                ));
            }
        },
    };
    let hint_claims: Option<sui_id_core::tokens::PresentedIdTokenClaims> = match &q.id_token_hint {
        None => None,
        Some(hint) => {
            match sui_id_core::tokens::verify_id_token_cached(&app.caches, &app.clock, hint, true)
                .await
            {
                Ok(claims) => Some(claims),
                Err(_) => {
                    return Ok(protocol_error_redirect(
                        &q.redirect_uri,
                        q.state.as_deref(),
                        CoreError::Protocol {
                            code: ProtocolError::InvalidRequest,
                            description: "id_token_hint does not verify".into(),
                        },
                    ));
                }
            }
        }
    };
    let login_required_redirect = |description: &str| {
        protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::LoginRequired,
                description: description.to_owned(),
            },
        )
    };

    // ── Phase 2: ensure the user is authenticated, and fresh enough.
    // Read once (two reads can disagree), and kept at full precision: a
    // sign-in earlier in the same second as this request is earlier.
    let now = app.clock.now();
    let session = resolve_session(&app, &headers)
        .await
        .map_err(HttpError::html)?;
    let reauth_request_now = crate::reauth_state::ReauthRequest {
        client_id: q.client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        state: q.state.clone(),
        nonce: q.nonce.clone(),
        code_challenge: q.code_challenge.clone(),
        expect_user_id: None,
    };
    let matched_marker: Option<(
        chrono::DateTime<chrono::Utc>,
        crate::reauth_state::ReauthRequest,
    )> = q.sui_id_reauth.as_deref().and_then(|v| {
        crate::reauth_state::open(app.db.key(), now, v)
            .filter(|(_, req)| reauth_request_now.matches_request(req))
    });
    let matched_marker_t = matched_marker.as_ref().map(|(t, _)| *t);
    let marker_expect_user_id = matched_marker
        .as_ref()
        .and_then(|(_, req)| req.expect_user_id.as_deref())
        .and_then(|s| s.parse::<sui_id_shared::ids::UserId>().ok());
    // RFC 152 D1: the moment a sign-in must be at or after, if freshness
    // is being asked for at all. Once a marker is in flight for this
    // exact request, its own `T` governs — that is what keeps this a
    // round trip of one, not a loop. Without one yet, `max_age` is
    // checked against the live session's own `authenticated_at`
    // (satisfied without ever minting a marker, if already within the
    // window); `prompt=login` is deliberately *not* checked this way —
    // comparing against `now` here would let a session authenticated
    // in the same second trivially satisfy it, when `prompt=login`
    // means "ask again", unconditionally, not "ask again unless already
    // fresh this instant". `fresh_needed_without_marker_yet` below is
    // what actually forces it.
    //
    // RFC 152 D3 (Q6c) item 6: `select_account login` defers the forced
    // sign-in to the choice page's own *Continue* — there is a choice
    // to make before asking again, unlike bare `prompt=login`, which
    // has nothing to show first. The select_account block below mints
    // its own marker (bound to the account) once *Continue* is chosen.
    let fresh_needed_without_marker_yet = matched_marker_t.is_none()
        && prompt_values.contains(&"login")
        && !prompt_values.contains(&"select_account");
    // A `max_age` too large to subtract from `now` covers all of time, so
    // it asks for nothing: checked arithmetic, never a panic on a request.
    let required_t: Option<chrono::DateTime<chrono::Utc>> = match matched_marker_t {
        Some(t) => Some(t),
        None => max_age.and_then(|ma| {
            chrono::Duration::try_seconds(ma).and_then(|d| now.checked_sub_signed(d))
        }),
    };
    // RFC 152 D2 (Q6b) §4: on the marker path (returning from a sign-in
    // *this* request specifically asked for), a session also needs a
    // trusted source -- `authenticated_at >= T` alone is not enough,
    // because a federated sign-in whose provider sent no `auth_time`
    // (`authenticated_by` is `provider_reported`/`provider_unreported`)
    // can read newer than the truth. The plain `max_age` path (no
    // marker, within its own window) accepts any source, as D2 says --
    // that case never reaches this check at all, since nothing here
    // reads `session.4` unless `on_marker_path` is true.
    let on_marker_path = matched_marker_t.is_some();
    let (session_id, session_user, session_auth_methods, session_authenticated_at) =
        if fresh_needed_without_marker_yet {
            if prompt_values.contains(&"none") {
                return Ok(login_required_redirect(
                    "prompt=none forbids the fresh sign-in this request needs",
                ));
            }
            return Ok(send_to_login(&app, &q, now));
        } else if let Some(t) = required_t {
            match &session {
                Some((sid, uid, methods, authed_at, by))
                    if *authed_at >= t && (!on_marker_path || by.meets_a_fresh_requirement()) =>
                {
                    (*sid, *uid, methods.clone(), *authed_at)
                }
                _ => {
                    if prompt_values.contains(&"none") {
                        return Ok(login_required_redirect(
                            "prompt=none forbids the fresh sign-in this request needs",
                        ));
                    }
                    return Ok(send_to_login(&app, &q, now));
                }
            }
        } else {
            match session {
                Some((sid, uid, methods, authed_at, _by)) => (sid, uid, methods, authed_at),
                None => {
                    if prompt_values.contains(&"none") {
                        return Ok(login_required_redirect("no session"));
                    }
                    let qs = build_query_string(&q);
                    let next = format!("/oauth2/authorize?{qs}");
                    let encoded = utf8_percent_encode(&next, NON_ALPHANUMERIC).to_string();
                    return Ok(
                        Redirect::to(&format!("/admin/login?next={encoded}")).into_response()
                    );
                }
            }
        };
    // Stage 5 fix 1: going to an app is use. `prompt=none` is the
    // exception -- the app sent it on its own, with nobody there, and
    // must not be able to keep a session alive by polling silently.
    if !prompt_values.contains(&"none") {
        let _ = sui_id_core::session::touch_last_used(&app.db, &app.clock, session_id).await;
    }
    if let Some(claims) = &hint_claims
        && claims.sub.parse::<sui_id_shared::ids::UserId>().ok() != Some(session_user)
    {
        return Ok(login_required_redirect(
            "id_token_hint does not match the signed-in user",
        ));
    }

    // ── Phase 3: validate the remaining request parameters and issue the code.
    // redirect_uri is confirmed valid from Phase 1; RFC 6749 §4.1.2.1 allows
    // (and expects) error responses to be delivered via redirect from this point.
    let scope = q.scope.clone().unwrap_or_else(|| "openid".into());
    let params = AuthorizeParams {
        client_id,
        redirect_uri: q.redirect_uri.clone(),
        response_type: q.response_type.clone(),
        scope,
        state: q.state.clone(),
        nonce: q.nonce.clone(),
        code_challenge: q.code_challenge.clone(),
        code_challenge_method: q.code_challenge_method.clone(),
    };

    let accepted = match authorize::begin_authorization(&app.db, params).await {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(
                client_id = %q.client_id,
                error = %e,
                "authorize: request parameters rejected (redirecting with error)"
            );
            // Redirect the error back to the RP — the redirect_uri is trusted.
            return Ok(protocol_error_redirect(
                &q.redirect_uri,
                q.state.as_deref(),
                e,
            ));
        }
    };

    // RFC 152 D3 (Q6c): `prompt=select_account`'s own two-choice page —
    // shown before the consent gate, since which account is signed in
    // decides which account's own consent (if any) applies.
    if prompt_values.contains(&"select_account") {
        let select_req = crate::select_account_state::SelectAccountRequest {
            client_id: accepted.params.client_id.to_string(),
            redirect_uri: accepted.params.redirect_uri.clone(),
            scope: accepted.params.scope.clone(),
            state: accepted.params.state.clone(),
            nonce: accepted.params.nonce.clone(),
            code_challenge: accepted.params.code_challenge.clone(),
            code_challenge_method: accepted.params.code_challenge_method.clone(),
            prompt: q.prompt.clone(),
        };
        let chosen_ok = q.sui_id_chosen.as_deref().is_some_and(|v| {
            crate::select_account_state::open_chosen(app.db.key(), session_id, now.timestamp(), v)
                .as_ref()
                == Some(&select_req)
        });
        // `select_account login` only (item 6): a fresh sign-in for the
        // exact account this request's own marker named counts as the
        // choice having been confirmed too, without a separate chosen
        // marker ever being minted.
        let reauth_confirmed_same_user = marker_expect_user_id == Some(session_user);
        let different_account = marker_expect_user_id.is_some_and(|u| u != session_user);
        // *Sign in as someone else* is `login`'s path (RFC 152 D3): the
        // fresh sign-in it sent the user through *is* the choice. Reaching
        // here with a matched marker means the session already met it
        // (the marker path above sends anyone else to sign in), so an
        // unbound marker skips the page. Asking again would offer the user
        // the account they have just signed in to, as if they had not
        // chosen it (architect's review of Q6c).
        let switched_by_signing_in = matched_marker_t.is_some() && marker_expect_user_id.is_none();

        if !chosen_ok && !reauth_confirmed_same_user && !switched_by_signing_in {
            let user = sui_id_store::repos::users::get(&app.db, session_user)
                .await
                .map_err(|e| HttpError::html(CoreError::from(e)))?;
            let account_name = user.username.clone();
            let secure = app.config.server.cookie_secure;
            let cookie_value = crate::select_account_state::seal_cookie(
                app.db.key(),
                session_id,
                now.timestamp(),
                &select_req,
            );
            let csrf_tok = crate::csrf::ensure_token(&jar);
            let html = sui_id_web::render_select_account(
                sui_id_web::pages::SelectAccountData {
                    account_name,
                    csrf_token: csrf_tok.clone(),
                    different_account_notice: different_account,
                },
                lang,
            );
            let cookie_val = crate::select_account_state::cookie(cookie_value, secure).to_string();
            let csrf_cookie_val = crate::csrf::csrf_cookie(csrf_tok, secure).to_string();
            let mut resp = axum::response::Response::new(axum::body::Body::from(html));
            *resp.status_mut() = axum::http::StatusCode::OK;
            resp.headers_mut().append(
                axum::http::header::SET_COOKIE,
                axum::http::HeaderValue::from_str(&cookie_val)
                    .map_err(|_| HttpError::html(CoreError::Internal))?,
            );
            resp.headers_mut().append(
                axum::http::header::SET_COOKIE,
                axum::http::HeaderValue::from_str(&csrf_cookie_val)
                    .map_err(|_| HttpError::html(CoreError::Internal))?,
            );
            resp.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
            );
            return Ok(resp);
        }
    }

    // Consent gate (RFC 038) — look up client to check consent_policy.
    let client_for_consent = sui_id_store::repos::clients::get(&app.db, accepted.params.client_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let scope = accepted.params.scope.clone();
    // RFC 152 D1 (Q6 §5): `prompt=consent` always shows the screen,
    // regardless of the client's own policy or any prior grant.
    let needs_consent = prompt_values.contains(&"consent")
        || match client_for_consent.consent_policy {
            ConsentPolicy::None => false,
            ConsentPolicy::Always => true,
            ConsentPolicy::FirstTime => {
                let stored = sui_id_store::repos::user_consent::get(
                    &app.db,
                    session_user,
                    client_for_consent.id,
                )
                .await
                .unwrap_or(None);
                !matches!(
                    stored,
                    Some(row)
                        if sui_id_store::repos::user_consent::covers(&row.granted_scopes, &scope)
                )
            }
        };

    if needs_consent && prompt_values.contains(&"none") {
        return Ok(protocol_error_redirect(
            &q.redirect_uri,
            q.state.as_deref(),
            CoreError::Protocol {
                code: ProtocolError::ConsentRequired,
                description: "prompt=none forbids showing the consent screen this request needs"
                    .into(),
            },
        ));
    }

    if needs_consent {
        // The parameters the answer needs travel in a signed cookie bound to
        // this session. It carries no user and no authentication methods: both
        // come from the session that answers (RFC 120 D1-D3).
        let secure = app.config.server.cookie_secure;
        let state_value = crate::consent_state::seal(
            app.db.key(),
            session_id,
            app.clock.now().timestamp(),
            &crate::consent_state::ConsentRequest {
                client_id: accepted.params.client_id.to_string(),
                redirect_uri: accepted.params.redirect_uri.clone(),
                scope: scope.clone(),
                state: accepted.params.state.clone(),
                nonce: accepted.params.nonce.clone(),
                code_challenge: accepted.params.code_challenge.clone(),
                code_challenge_method: accepted.params.code_challenge_method.clone(),
            },
        );

        let scopes: Vec<String> = scope.split_whitespace().map(|s| s.to_string()).collect();
        let csrf_tok = crate::csrf::ensure_token(&jar);
        let consent_html = render_consent(
            ConsentData {
                client_name: client_for_consent.name.clone(),
                requested_scopes: scopes,
                csrf_token: csrf_tok.clone(),
                // RFC 008: application identity from ClientRow.
                logo_uri: client_for_consent.logo_uri.clone(),
                homepage_uri: client_for_consent.homepage_uri.clone(),
                privacy_policy_uri: client_for_consent.privacy_policy_uri.clone(),
                tos_uri: client_for_consent.tos_uri.clone(),
                // RFC 095 M3 stage 5: the renderer, not this handler, decides
                // whether the logo may be shown — pass the provenance through.
                registered_via: client_for_consent.registered_via.clone(),
            },
            lang,
        );

        let cookie_val = crate::consent_state::cookie(state_value, secure).to_string();
        let csrf_cookie_val = crate::csrf::csrf_cookie(csrf_tok, secure).to_string();
        let mut resp = axum::response::Response::new(axum::body::Body::from(consent_html));
        *resp.status_mut() = axum::http::StatusCode::OK;
        resp.headers_mut().append(
            axum::http::header::SET_COOKIE,
            axum::http::HeaderValue::from_str(&cookie_val)
                .map_err(|_| HttpError::html(CoreError::Internal))?,
        );
        resp.headers_mut().append(
            axum::http::header::SET_COOKIE,
            axum::http::HeaderValue::from_str(&csrf_cookie_val)
                .map_err(|_| HttpError::html(CoreError::Internal))?,
        );
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        return Ok(resp);
    }

    let redirect = authorize::complete_authorization(
        &app.db,
        &app.clock,
        session_user,
        &session_auth_methods,
        session_authenticated_at,
        accepted,
    )
    .await
    .map_err(HttpError::html)?;

    let mut url = redirect.redirect_uri;
    let sep = if url.contains('?') { '&' } else { '?' };
    url.push(sep);
    url.push_str("code=");
    url.push_str(&utf8_percent_encode(&redirect.code, NON_ALPHANUMERIC).to_string());
    if let Some(s) = redirect.state {
        url.push_str("&state=");
        url.push_str(&utf8_percent_encode(&s, NON_ALPHANUMERIC).to_string());
    }
    Ok(Redirect::to(&url).into_response())
}

/// Send the user to sign in because this exact request specifically
/// needs a fresh one (RFC 152 D2, Q6): a sealed marker, binding `now`
/// as `T` and the request's own identity, travels in `next` as
/// [`crate::reauth_state::QUERY_PARAM`], and `reauth=1` tells
/// `/admin/login`'s `GET` handler to show the sign-in form rather than
/// forward a session straight through, even if one is already live.
fn send_to_login(
    app: &crate::AppState,
    q: &AuthorizeQuery,
    now: chrono::DateTime<chrono::Utc>,
) -> Response {
    send_to_login_as(app, q, now, None)
}

/// Like [`send_to_login`], but the marker also binds `expect_user_id`
/// (RFC 152 D3, Q6c item 6: `select_account login`'s own *Continue*,
/// which must re-authenticate the *same* account, not just anyone).
fn send_to_login_as(
    app: &crate::AppState,
    q: &AuthorizeQuery,
    now: chrono::DateTime<chrono::Utc>,
    expect_user_id: Option<sui_id_shared::ids::UserId>,
) -> Response {
    let req = crate::reauth_state::ReauthRequest {
        client_id: q.client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        state: q.state.clone(),
        nonce: q.nonce.clone(),
        code_challenge: q.code_challenge.clone(),
        expect_user_id: expect_user_id.map(|u| u.to_string()),
    };
    let marker = crate::reauth_state::seal(app.db.key(), now, now, &req);
    let mut qs = build_query_string(q);
    qs.push('&');
    qs.push_str(crate::reauth_state::QUERY_PARAM);
    qs.push('=');
    qs.push_str(&utf8_percent_encode(&marker, NON_ALPHANUMERIC).to_string());
    let next = format!("/oauth2/authorize?{qs}");
    let encoded = utf8_percent_encode(&next, NON_ALPHANUMERIC).to_string();
    Redirect::to(&format!("/admin/login?next={encoded}&reauth=1")).into_response()
}

/// Stage 5 fix 1: `sui_id_core::session::resolve_row` is the one place
/// that decides whether a session is good -- idle-timeout included --
/// so this no longer reads the `sessions` table itself. `Ok(None)`
/// means nobody is signed in (no cookie, a cookie that is not an ID,
/// or `CoreError::Unauthenticated`); any other `Err` is a genuine
/// failure to read the session, which the caller must show as the
/// ordinary error page, never as "nobody is signed in".
async fn resolve_session(
    app: &crate::AppState,
    headers: &HeaderMap,
) -> CoreResult<
    Option<(
        sui_id_shared::ids::SessionId,
        sui_id_shared::ids::UserId,
        Vec<sui_id_shared::AuthMethod>,
        chrono::DateTime<chrono::Utc>,
        sui_id_store::models::SignInTimeSource,
    )>,
> {
    use axum_extra::extract::cookie::CookieJar;
    use sui_id_shared::ids::SessionId;
    let jar = CookieJar::from_headers(headers);
    let Some(raw) = jar
        .get(crate::handlers::SESSION_COOKIE)
        .map(|c| c.value().to_string())
    else {
        return Ok(None);
    };
    let Ok(id) = SessionId::from_str(&raw) else {
        return Ok(None);
    };
    let session = match sui_id_core::session::resolve_row(&app.db, &app.clock, id).await {
        Ok(row) => row,
        Err(CoreError::Unauthenticated) => return Ok(None),
        Err(other) => return Err(other),
    };
    Ok(Some((
        session.id,
        session.user_id,
        session.auth_methods,
        session.authenticated_at,
        session.authenticated_by,
    )))
}

/// Build an RFC 6749 §4.1.2.1 error redirect response.
///
/// Used when `client_id` and `redirect_uri` have been confirmed valid
/// (Phase 1 succeeded) but a request-level parameter failed (Phase 3).
/// The `state` parameter, if present, must be echoed back verbatim.
fn protocol_error_url(
    redirect_uri: &str,
    state: Option<&str>,
    err: sui_id_core::errors::CoreError,
) -> String {
    let (code_str, description) = match err {
        sui_id_core::errors::CoreError::Protocol { code, description } => {
            (code.as_str(), description)
        }
        other => ("server_error", other.to_string()),
    };
    let mut url = format!("{redirect_uri}?error={code_str}");
    url.push_str("&error_description=");
    url.push_str(&utf8_percent_encode(&description, NON_ALPHANUMERIC).to_string());
    if let Some(s) = state {
        url.push_str("&state=");
        url.push_str(&utf8_percent_encode(s, NON_ALPHANUMERIC).to_string());
    }
    url
}

/// `authorize`'s own call sites (a GET handler, outside any form's
/// redirect chain): unchanged, still a plain 303.
fn protocol_error_redirect(
    redirect_uri: &str,
    state: Option<&str>,
    err: sui_id_core::errors::CoreError,
) -> Response {
    Redirect::to(&protocol_error_url(redirect_uri, state, err)).into_response()
}

fn build_query_string(q: &AuthorizeQuery) -> String {
    let mut parts: Vec<(&str, String)> = vec![
        ("client_id", q.client_id.clone()),
        ("redirect_uri", q.redirect_uri.clone()),
        ("response_type", q.response_type.clone()),
        ("code_challenge", q.code_challenge.clone()),
        ("code_challenge_method", q.code_challenge_method.clone()),
    ];
    if let Some(s) = &q.scope {
        parts.push(("scope", s.clone()));
    }
    if let Some(s) = &q.state {
        parts.push(("state", s.clone()));
    }
    if let Some(n) = &q.nonce {
        parts.push(("nonce", n.clone()));
    }
    // RFC 152 D1 (Q6): these three must survive the round trip through
    // `next` — on return, phase "D1" parses and `prompt`/`max_age`'s
    // freshness decision re-runs, and `id_token_hint`'s sub is matched
    // against whoever just signed in. `request`/`request_uri`/`claims`
    // are not here: every request carrying one is already refused
    // before `next` is ever built.
    if let Some(p) = &q.prompt {
        parts.push(("prompt", p.clone()));
    }
    if let Some(m) = &q.max_age {
        parts.push(("max_age", m.clone()));
    }
    if let Some(h) = &q.id_token_hint {
        parts.push(("id_token_hint", h.clone()));
    }
    parts
        .into_iter()
        .map(|(k, v)| format!("{k}={}", utf8_percent_encode(&v, NON_ALPHANUMERIC)))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------- /token ----------

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<SecretString>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<SecretString>,
    pub code_verifier: Option<SecretString>,
    pub refresh_token: Option<SecretString>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub scope: Option<String>,
}

pub async fn token(
    state_ext: AppStateExt,
    crate::handlers::ClientIp(ip): crate::handlers::ClientIp,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    crate::handlers::enforce_rate_limit(
        &app.limiters,
        &app.clock,
        crate::handlers::RateLimitKey::Token,
        ip,
        crate::handlers::ErrorAs::OAuth,
    )?;

    let basic = parse_basic_auth(&headers);
    let (header_client, header_secret) = match basic {
        Some((c, s)) => (Some(c), Some(s)),
        None => (None, None),
    };
    let client_id_raw = header_client
        .or_else(|| form.client_id.clone())
        .ok_or_else(|| {
            HttpError::oauth(CoreError::Protocol {
                code: ProtocolError::InvalidClient,
                description: "client_id is required".into(),
            })
        })?;
    let client_id = ClientId::from_str(&client_id_raw).map_err(|_| {
        HttpError::oauth(CoreError::Protocol {
            code: ProtocolError::InvalidClient,
            description: "client_id is not a valid identifier".into(),
        })
    })?;
    let form_secret = form
        .client_secret
        .as_ref()
        .map(|s| s.expose_secret().to_owned());

    // RFC 095 M3 stage 4b §5: RFC 6749 §2.3.1 forbids presenting more than
    // one client authentication method in a single request. Rejected
    // here, unconditionally, before either grant is reached -- needs no
    // stored column and does not depend on anything else in this stage.
    // This handler never constructs `CredentialChannel::Both` -- the
    // rejection below happens before a channel is chosen at all, so core's
    // channel check (`authorize::authenticate_client`) never receives it
    // either. The variant exists only so the type can represent and be
    // matched against the case this comment is about, not because
    // anything in this codebase produces it.
    if header_secret.is_some() && form_secret.is_some() {
        return Err(HttpError::oauth(CoreError::Protocol {
            code: ProtocolError::InvalidClient,
            description: "client_secret must not be presented both via the \
                           Authorization: Basic header and the request body"
                .into(),
        }));
    }
    let client_secret_channel = if header_secret.is_some() {
        CredentialChannel::Basic
    } else {
        // Arbitrary when neither arrived -- `client_secret` below is then
        // `None`, and `authenticate_client` never consults this value in
        // that case (see `CredentialChannel`'s own doc comment).
        CredentialChannel::Body
    };
    let client_secret = header_secret.or(form_secret);

    let lifetimes = app.token_lifetimes();
    let issuer = app.issuer().to_owned();
    let ctx = IssuanceContext {
        issuer: &issuer,
        lifetimes,
    };

    let set = match form.grant_type.as_str() {
        "authorization_code" => {
            let code = form
                .code
                .ok_or_else(|| {
                    HttpError::oauth(CoreError::Protocol {
                        code: ProtocolError::InvalidRequest,
                        description: "code is required".into(),
                    })
                })?
                .expose_secret()
                .to_owned();
            let redirect_uri = form.redirect_uri.ok_or_else(|| {
                HttpError::oauth(CoreError::Protocol {
                    code: ProtocolError::InvalidRequest,
                    description: "redirect_uri is required".into(),
                })
            })?;
            let code_verifier = form
                .code_verifier
                .ok_or_else(|| {
                    HttpError::oauth(CoreError::Protocol {
                        code: ProtocolError::InvalidRequest,
                        description: "code_verifier is required (PKCE)".into(),
                    })
                })?
                .expose_secret()
                .to_owned();
            authorize::exchange_code(
                &app.db,
                &app.clock,
                ctx,
                CodeExchangeRequest {
                    code,
                    redirect_uri,
                    client_id,
                    client_secret,
                    client_secret_channel,
                    code_verifier,
                },
            )
            .await
            .map_err(HttpError::oauth)?
        }
        "refresh_token" => {
            let refresh_token = form
                .refresh_token
                .ok_or_else(|| {
                    HttpError::oauth(CoreError::Protocol {
                        code: ProtocolError::InvalidRequest,
                        description: "refresh_token is required".into(),
                    })
                })?
                .expose_secret()
                .to_owned();
            authorize::exchange_refresh(
                &app.db,
                &app.clock,
                ctx,
                RefreshExchangeRequest {
                    refresh_token: RawRefreshToken::from_untrusted(refresh_token),
                    client_id,
                    client_secret,
                    client_secret_channel,
                },
            )
            .await
            .map_err(HttpError::oauth)?
        }
        other => {
            return Err(HttpError::oauth(CoreError::Protocol {
                code: ProtocolError::UnsupportedGrantType,
                description: format!("unsupported grant_type: {other}"),
            }));
        }
    };

    let resp = TokenResponse {
        access_token: set.access_token,
        token_type: "Bearer",
        expires_in: set.access_expires_in,
        // expose() is the single, intentional plaintext egress point for
        // the refresh token — immediately after it is inserted into the DB
        // and before it is handed to the client. The RawRefreshToken is
        // dropped at end of this scope.
        refresh_token: set.refresh_token.expose().to_owned(),
        id_token: set.id_token,
        scope: None,
    };

    // RFC 006: count token issuances.
    if let Some(m) = app.metric() {
        m.token_issued(sui_id_store::metrics::token_kind::ACCESS);
        m.token_issued(sui_id_store::metrics::token_kind::REFRESH);
        if resp.id_token.is_some() {
            m.token_issued(sui_id_store::metrics::token_kind::ID);
        }
    }

    // RFC 072: update last_used_at on the consent grant so /me/apps can
    // show "Last used: …". Best-effort — id_token is only present when
    // the user_id is known (authorization_code or refresh_token exchange
    // for a public/confidential client with openid scope). For exchanges
    // without an id_token (client_credentials, device_code — none shipped)
    // this is a no-op.
    if let Some(user_id) = set.user_id {
        let _ = sui_id_store::repos::user_consent::touch_last_used(
            &app.db,
            user_id,
            client_id,
            app.clock.now(),
        )
        .await;
    }
    let mut out = Json(resp).into_response();
    // Hardcoded ASCII literals, valid HeaderValue bytes by construction.
    #[allow(clippy::expect_used)]
    {
        out.headers_mut().insert(
            header::CACHE_CONTROL,
            "no-store".parse().expect("static header value"),
        );
        out.headers_mut().insert(
            header::PRAGMA,
            "no-cache".parse().expect("static header value"),
        );
    }
    Ok(out)
}

pub(crate) fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let body = raw.strip_prefix("Basic ")?;
    let mut buf = vec![0u8; body.len()];
    let n = Base64::decode(body, &mut buf).ok()?.len();
    buf.truncate(n);
    let s = String::from_utf8(buf).ok()?;
    let (id, secret) = s.split_once(':')?;
    Some((
        percent_decode(id).unwrap_or_else(|| id.to_owned()),
        percent_decode(secret).unwrap_or_else(|| secret.to_owned()),
    ))
}

fn percent_decode(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .ok()
        .map(|c| c.into_owned())
}

// ---------- /userinfo ----------

#[derive(Debug, Serialize)]
pub struct UserInfo {
    pub sub: String,
    /// RFC 152 D4 (Q8): returned only when the access token's granted
    /// scope includes `profile` — previously returned unconditionally,
    /// named in the CHANGELOG's own *Changed* as a behaviour change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// RFC 152 D4 (Q8): same `profile`-scope gate as
    /// `preferred_username`, plus the user having a display name set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Original-case email address. Returned only when the access token's
    /// granted scope includes `email` and the user has an email on record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether the email has been confirmed —
    /// `sui_id_store::models::UserRow::email_is_verified` (RFC 101 D1/D2):
    /// a verification link was consumed for the address currently on the
    /// account. Omitted entirely when `email` is not returned (OIDC
    /// convention).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

/// Standard OIDC userinfo endpoint. Authenticates via the Bearer access
/// token: we verify the JWT signature against our own JWKS, check expiry,
/// and look up the subject.
pub async fn userinfo(state_ext: AppStateExt, headers: HeaderMap) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| HttpError::api(CoreError::Unauthenticated))?;

    let claims = sui_id_core::tokens::verify_access_token_cached(&app.caches, &app.clock, raw)
        .await
        .map_err(HttpError::api)?;
    // RFC 7009: a revoked access token must stop being honoured at
    // protected endpoints. We consult the deny-list before serving.
    if sui_id_store::repos::revoked_access_tokens::is_revoked(&app.db, &claims.jti)
        .await
        .map_err(|e| HttpError::api(CoreError::from(e)))?
    {
        return Err(HttpError::api(CoreError::Unauthenticated));
    }
    let uid: sui_id_shared::ids::UserId = claims
        .sub
        .parse()
        .map_err(|_| HttpError::api(CoreError::Internal))?;
    let row = users::get(&app.db, uid)
        .await
        .map_err(|_| HttpError::api(CoreError::Unauthenticated))?;
    if row.is_disabled || row.is_deleted {
        return Err(HttpError::api(CoreError::Unauthenticated));
    }
    // OIDC Core §5.3.2 SHOULD: userinfo is per-user data and must
    // not be cached by intermediaries. Without `no-store` a CDN or
    // shared proxy could serve one user's claims to another.
    // Populate email claims when (a) the access token's scope includes
    // "email" and (b) the user has an email address on record.
    let scope_includes_email = claims.scope.split_whitespace().any(|s| s == "email");
    let (email_claim, email_verified_claim) = if scope_includes_email {
        match row.email.as_deref() {
            Some(addr) => {
                let verified = row.email_is_verified();
                (Some(addr.to_owned()), Some(verified))
            }
            None => (None, None),
        }
    } else {
        (None, None)
    };
    // RFC 152 D4 (Q8): preferred_username/name are profile claims —
    // gated on the granted scope like email already was, not returned
    // unconditionally.
    let scope_includes_profile = claims.scope.split_whitespace().any(|s| s == "profile");
    let (preferred_username_claim, name_claim) = if scope_includes_profile {
        (Some(row.username), row.display_name)
    } else {
        (None, None)
    };

    let mut resp = Json(UserInfo {
        sub: row.id.to_string(),
        preferred_username: preferred_username_claim,
        name: name_claim,
        email: email_claim,
        email_verified: email_verified_claim,
    })
    .into_response();
    // Hardcoded ASCII literal, valid HeaderValue bytes by construction.
    #[allow(clippy::expect_used)]
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("static header value"),
    );
    Ok(resp)
}

// ---------- /logout (RP-initiated).await ----------

/// Query parameters for the RP-initiated logout endpoint, per OpenID
/// Connect RP-Initiated Logout 1.0. Also the shape of the hidden
/// fields `POST /oauth2/logout/confirm`'s form echoes back (RFC 097
/// stage 4 §8.1: it re-derives the decision from these, never from a
/// ready address the page computed earlier), so [`decide_logout`]
/// takes the same input either way.
#[derive(Debug, Clone, Deserialize)]
pub struct LogoutParams {
    /// Optional ID Token previously issued to this RP. Verified
    /// against our JWKS; accepted even when expired (RP-Initiated
    /// Logout 1.0 §2) -- only its `sub` and `aud` matter here.
    pub id_token_hint: Option<String>,
    /// Where to send the user after logout. Must be registered for
    /// the app the hint or `client_id` names.
    pub post_logout_redirect_uri: Option<String>,
    /// Opaque value echoed back to the RP for CSRF protection.
    pub state: Option<String>,
    /// Optional `client_id`. Honoured only for an app an administrator
    /// added -- a self-registered one is never named by this alone
    /// (RFC 095 rules 8/9; [`sui_id_core::session::resolve_logout_app_identity`]).
    pub client_id: Option<String>,
}

/// One of RFC 097 stage 4 §1's three outcomes, with whatever
/// [`decide_logout`] already resolved so neither caller repeats the
/// work.
enum LogoutOutcome {
    /// The browser already proves this is the right person: end every
    /// session and every refresh token of theirs, then go, if a
    /// registered address resolved.
    EndAndGo {
        user_id: sui_id_shared::ids::UserId,
        redirect: Option<(String, Option<String>)>,
        app_name: Option<String>,
    },
    /// A session is live, but nothing yet proves this request is that
    /// same person agreeing: ask, naming the session's own account
    /// and, when known, the app.
    Ask {
        account_name: String,
        app_name: Option<String>,
    },
    /// No session to end. Go, if a registered address resolved,
    /// otherwise the ordinary "you are signed out" page. `revoke_for`
    /// names a person whose refresh tokens must still be revoked, even
    /// with no session: a trustworthy `id_token_hint` is proof enough
    /// on its own (fix round 1).
    NothingToEnd {
        redirect: Option<(String, Option<String>)>,
        app_name: Option<String>,
        revoke_for: Option<sui_id_shared::ids::UserId>,
    },
}

/// RFC 097 stage 4 §8.1: the one function `GET /oauth2/logout` and its
/// button, `POST /oauth2/logout/confirm`, both use -- from the request
/// and the browser's own session, read through the ordinary cookie
/// jar, to one of [`LogoutOutcome::EndAndGo`], [`LogoutOutcome::Ask`],
/// or [`LogoutOutcome::NothingToEnd`].
///
/// `agreed` is `true` only once the confirm button's own CSRF check has
/// passed -- that press *is* the person's agreement (§1: "the person
/// agrees"), so it ends the session the browser's cookie names even
/// without a matching token. `GET` never agrees on the caller's behalf
/// and always passes `false`.
///
/// Returns `Err` only for a genuine failure to read the session or the
/// account (fix round 1, item 5): "no such session, or no longer
/// valid" (`CoreError::Unauthenticated`) is the ordinary *nothing to
/// end* case below, but any other error -- a database that cannot be
/// read -- must reach the caller as the ordinary error page, never as
/// "you are signed out", since nothing was actually confirmed ended.
async fn decide_logout(
    app: &crate::state::AppState,
    jar: &axum_extra::extract::cookie::CookieJar,
    params: &LogoutParams,
    agreed: bool,
) -> Result<LogoutOutcome, CoreError> {
    let session = match jar
        .get(crate::handlers::SESSION_COOKIE)
        .and_then(|c| c.value().parse::<sui_id_shared::ids::SessionId>().ok())
    {
        Some(sid) => match sui_id_core::session::resolve(&app.db, &app.clock, sid).await {
            Ok(uid) => Some(uid),
            Err(CoreError::Unauthenticated) => None,
            Err(other) => return Err(other),
        },
        None => None,
    };

    let claims = match &params.id_token_hint {
        Some(token) => {
            match sui_id_core::tokens::verify_id_token_cached(&app.caches, &app.clock, token, true)
                .await
            {
                Ok(c) => Some(c),
                Err(_) => {
                    tracing::warn!("logout: id_token_hint failed signature verification");
                    None
                }
            }
        }
        None => None,
    };
    // A token that disagrees with an explicitly supplied `client_id`
    // names a different app than the caller claims; RFC 097 stage 4
    // §1 treats that the same as no token at all.
    let token_trustworthy = claims
        .as_ref()
        .is_some_and(|c| params.client_id.as_deref().is_none_or(|cid| cid == c.aud));
    if let Some(c) = &claims
        && !token_trustworthy
    {
        tracing::warn!(
            client_id = %c.aud,
            "logout: refused -- the id_token_hint names a different app than client_id"
        );
    }
    let token_aud = if token_trustworthy {
        claims.as_ref().map(|c| c.aud.as_str())
    } else {
        None
    };
    // Fix round 1, item 1: a token was sent but is not trustworthy
    // (forged, or disagreeing with `client_id`) -- that is no app at
    // all, never a fallback to the bare `client_id` the caller also
    // sent. `client_id` alone counts only when no token was sent.
    let explicit_client_id = if params.id_token_hint.is_none() {
        params.client_id.as_deref()
    } else {
        None
    };

    let identity =
        sui_id_core::session::resolve_logout_app_identity(&app.db, token_aud, explicit_client_id)
            .await;
    let app_name = identity.as_ref().map(|(c, _)| c.name.clone());
    let redirect = match &identity {
        Some((client, identity_proven)) => match params.post_logout_redirect_uri.as_deref() {
            Some(uri) => {
                match sui_id_core::session::resolve_post_logout_uri(client, uri, *identity_proven) {
                    Some(u) => Some((u, params.state.clone())),
                    None => {
                        tracing::warn!(
                            client_id = %client.id,
                            client_name = %client.name,
                            registered_via = client.registered_via.as_str(),
                            identity_proven,
                            "logout: refused post_logout_redirect_uri -- no match for this \
                             app's registered addresses"
                        );
                        None
                    }
                }
            }
            None => None,
        },
        None => None,
    };

    if let Some(uid) = session {
        let same_person =
            token_trustworthy && claims.as_ref().is_some_and(|c| c.sub == uid.to_string());
        if agreed || same_person {
            return Ok(LogoutOutcome::EndAndGo {
                user_id: uid,
                redirect,
                app_name,
            });
        }
        let account_name = sui_id_store::repos::users::get(&app.db, uid)
            .await
            .map_err(CoreError::from)?
            .username;
        return Ok(LogoutOutcome::Ask {
            account_name,
            app_name,
        });
    }

    // Fix round 1, item 6: no browser session to end, but a
    // trustworthy token still names a real person -- their refresh
    // tokens are revoked all the same, even with nothing to clear.
    let revoke_for = if token_trustworthy {
        claims
            .as_ref()
            .and_then(|c| c.sub.parse::<sui_id_shared::ids::UserId>().ok())
    } else {
        None
    };

    Ok(LogoutOutcome::NothingToEnd {
        redirect,
        app_name,
        revoke_for,
    })
}

/// `state`, percent-encoded and appended to `url`'s query string, same
/// as RP-Initiated Logout 1.0 has always required here.
fn append_state(url: &str, state: Option<&str>) -> String {
    let Some(state) = state else {
        return url.to_owned();
    };
    let mut url = url.to_owned();
    let sep = if url.contains('?') { '&' } else { '?' };
    url.push(sep);
    url.push_str("state=");
    url.push_str(&utf8_percent_encode(state, NON_ALPHANUMERIC).to_string());
    url
}

/// `GET /oauth2/logout`. RP-Initiated Logout 1.0, decided by RFC 097
/// stage 4 §1's rule: ends the person's own browser session only when
/// the request itself proves it is theirs; otherwise asks, or does
/// nothing. Every answer: `Cache-Control: no-store` (§8.1).
pub async fn logout(
    state_ext: AppStateExt,
    jar: axum_extra::extract::cookie::CookieJar,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    Query(params): Query<LogoutParams>,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    let had_session_cookie = jar.get(crate::handlers::SESSION_COOKIE).is_some();
    let outcome = decide_logout(&app, &jar, &params, false)
        .await
        .map_err(HttpError::html)?;
    // The session cookie is cleared only when the session was ended
    // just now, or was presented but was no longer valid -- never when
    // it is still live (`Ask`) or when none was ever presented.
    let clear = matches!(&outcome, LogoutOutcome::EndAndGo { .. })
        || (had_session_cookie && matches!(&outcome, LogoutOutcome::NothingToEnd { .. }));

    let mut resp = match outcome {
        LogoutOutcome::EndAndGo {
            user_id, redirect, ..
        } => {
            sui_id_core::session::logout_user(&app.db, &app.clock, user_id)
                .await
                .map_err(HttpError::html)?;
            match redirect {
                Some((url, state)) => {
                    Redirect::to(&append_state(&url, state.as_deref())).into_response()
                }
                None => crate::handlers::admin::render_signed_out_page(&app, lang)
                    .await
                    .into_response(),
            }
        }
        LogoutOutcome::Ask {
            account_name,
            app_name,
        } => render_logout_ask_page(&app, &jar, lang, account_name, app_name, &params),
        LogoutOutcome::NothingToEnd {
            redirect,
            revoke_for,
            ..
        } => {
            if let Some(uid) = revoke_for {
                sui_id_core::session::revoke_refresh_tokens_only(&app.db, uid)
                    .await
                    .map_err(HttpError::html)?;
            }
            match redirect {
                Some((url, state)) => {
                    Redirect::to(&append_state(&url, state.as_deref())).into_response()
                }
                None => crate::handlers::admin::render_signed_out_page(&app, lang)
                    .await
                    .into_response(),
            }
        }
    };

    if clear
        && let Ok(v) = axum::http::HeaderValue::from_str(
            &crate::handlers::clear_session_cookie(app.config.server.cookie_secure).to_string(),
        )
    {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

/// RFC 097 stage 4 §2: the *ask* outcome's own page, with a fresh CSRF
/// token and the request's own parameters carried as hidden fields for
/// the button to echo back.
fn render_logout_ask_page(
    app: &crate::state::AppState,
    jar: &axum_extra::extract::cookie::CookieJar,
    lang: sui_id_i18n::Locale,
    account_name: String,
    app_name: Option<String>,
    params: &LogoutParams,
) -> Response {
    let csrf_tok = crate::csrf::ensure_token(jar);
    let body = sui_id_web::render_logout_confirm(
        sui_id_web::LogoutConfirmData {
            account_name,
            csrf_token: csrf_tok.clone(),
            app_name,
            id_token_hint: params.id_token_hint.clone(),
            post_logout_redirect_uri: params.post_logout_redirect_uri.clone(),
            state: params.state.clone(),
            client_id: params.client_id.clone(),
        },
        lang,
    );
    let mut resp = (axum::http::StatusCode::OK, axum::response::Html(body)).into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(
        &crate::csrf::csrf_cookie(csrf_tok, app.config.server.cookie_secure).to_string(),
    ) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// The form the *ask* page's "Sign out" button posts: [`LogoutParams`]
/// echoed back in hidden fields, plus the CSRF field every state-
/// changing POST carries.
#[derive(Debug, Deserialize)]
pub struct LogoutConfirmForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<String>,
}

/// `POST /oauth2/logout/confirm`. The button the *ask* page's
/// [`logout`] outcome renders. Re-derives the decision, and the return
/// address, from the request's own parameters -- never from a ready
/// address the page computed earlier (§8.1) -- and, once past its own
/// CSRF check, counts as the person's agreement (§1). If the session
/// ended meanwhile, this answers as for nobody signed in, never with a
/// CSRF error: that check only compares the cookie and the form field,
/// neither of which depends on session state. Every answer:
/// `Cache-Control: no-store`.
pub async fn logout_confirm(
    state_ext: AppStateExt,
    jar: axum_extra::extract::cookie::CookieJar,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    axum::Form(form): axum::Form<LogoutConfirmForm>,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let params = LogoutParams {
        id_token_hint: form.id_token_hint,
        post_logout_redirect_uri: form.post_logout_redirect_uri,
        state: form.state,
        client_id: form.client_id,
    };
    let had_session_cookie = jar.get(crate::handlers::SESSION_COOKIE).is_some();
    let outcome = decide_logout(&app, &jar, &params, true)
        .await
        .map_err(HttpError::html)?;
    let clear = matches!(&outcome, LogoutOutcome::EndAndGo { .. })
        || (had_session_cookie && matches!(&outcome, LogoutOutcome::NothingToEnd { .. }));

    let mut resp = match outcome {
        LogoutOutcome::EndAndGo {
            user_id,
            redirect,
            app_name,
        } => {
            sui_id_core::session::logout_user(&app.db, &app.clock, user_id)
                .await
                .map_err(HttpError::html)?;
            match redirect {
                Some((url, state)) => crate::continue_or_redirect::continue_or_redirect(
                    &append_state(&url, state.as_deref()),
                    app_name.as_deref(),
                    lang,
                ),
                None => crate::handlers::admin::render_signed_out_page(&app, lang)
                    .await
                    .into_response(),
            }
        }
        // Unreachable: with `agreed = true`, `decide_logout` returns
        // `EndAndGo` whenever a session is live and `NothingToEnd`
        // otherwise -- never `Ask`. Handled anyway, the same as
        // `NothingToEnd` with no return address, because a `match`
        // over this enum must stay exhaustive as it grows.
        LogoutOutcome::Ask { .. } => crate::handlers::admin::render_signed_out_page(&app, lang)
            .await
            .into_response(),
        LogoutOutcome::NothingToEnd {
            redirect,
            app_name,
            revoke_for,
        } => {
            if let Some(uid) = revoke_for {
                sui_id_core::session::revoke_refresh_tokens_only(&app.db, uid)
                    .await
                    .map_err(HttpError::html)?;
            }
            match redirect {
                Some((url, state)) => crate::continue_or_redirect::continue_or_redirect(
                    &append_state(&url, state.as_deref()),
                    app_name.as_deref(),
                    lang,
                ),
                None => crate::handlers::admin::render_signed_out_page(&app, lang)
                    .await
                    .into_response(),
            }
        }
    };

    if clear
        && let Ok(v) = axum::http::HeaderValue::from_str(
            &crate::handlers::clear_session_cookie(app.config.server.cookie_secure).to_string(),
        )
    {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

// ---------- /oauth2/consent (RFC 038) ----------

#[derive(Debug, serde::Deserialize)]
pub struct ConsentForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    /// "approve" or "deny"
    pub decision: String,
}

pub async fn consent_get(
    state_ext: AppStateExt,
    jar: axum_extra::extract::cookie::CookieJar,
) -> Result<Response, HttpError> {
    // The GET just re-renders the consent page if the cookie is present.
    // Usually users arrive here via POST-redirect, not direct GET.
    let _ = state_ext;
    let _ = jar;
    Ok(axum::response::Redirect::to("/").into_response())
}

/// `POST /oauth2/consent`: the answer to the consent screen.
///
/// The subject is the user of the session that answers, and the authentication
/// methods are that session's record (RFC 120 D1, D2). The cookie supplies the
/// request being answered and nothing else, and only if this server issued it
/// to this session (D3). A request without a live session is refused by the
/// extractor before this function runs.
pub async fn consent_post(
    state_ext: AppStateExt,
    crate::handlers::SessionContext {
        user_id,
        session_id,
    }: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: axum_extra::extract::cookie::CookieJar,
    axum::Form(form): axum::Form<ConsentForm>,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;

    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let secure = app.config.server.cookie_secure;
    let cs = jar
        .get(crate::consent_state::COOKIE)
        .and_then(|c| {
            crate::consent_state::open(
                app.db.key(),
                session_id,
                app.clock.now().timestamp(),
                c.value(),
            )
        })
        .ok_or_else(|| {
            HttpError::html(CoreError::BadRequest(
                "consent session expired or missing; restart the login flow".into(),
            ))
        })?;
    let client_id = cs.client_id.parse::<ClientId>().map_err(|_| {
        HttpError::html(CoreError::BadRequest(
            "invalid client_id in consent session".into(),
        ))
    })?;

    // The same check the authorize request passed before the screen was shown,
    // for either answer: the client may have changed since, and neither answer
    // redirects anywhere this check refuses.
    let client = authorize::validate_client_and_redirect_uri(&app.db, client_id, &cs.redirect_uri)
        .await
        .map_err(|e| {
            tracing::warn!(
                client_id = %cs.client_id,
                error = %e,
                "consent: client or redirect_uri rejected (HTML error, no redirect)"
            );
            HttpError::html(e)
        })?;

    // The state is consumed by an answer either way.
    let jar = jar.add(crate::consent_state::cleared(secure));

    // Handle deny.
    if form.decision != "approve" {
        let mut url = cs.redirect_uri.clone();
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str("error=access_denied");
        if let Some(s) = &cs.state {
            url.push_str("&state=");
            url.push_str(&url_encode(s));
        }
        // RFC 153 R6, E5: this destination is always the client's own
        // redirect_uri, so it always gets the continue page (D2) --
        // no `/oauth2/`-prefix check is needed, unlike E1-E4/E7.
        return Ok((
            jar,
            crate::continue_or_redirect::continue_or_redirect(&url, Some(&client.name), lang),
        )
            .into_response());
    }

    // The methods the code will describe are the ones this session recorded.
    let session_for_consent = sui_id_store::repos::sessions::get(&app.db, session_id)
        .await
        .map_err(|e| HttpError::html(CoreError::from(e)))?;
    let auth_methods = session_for_consent.auth_methods;
    let auth_time = session_for_consent.authenticated_at;

    // Store the consent grant.
    sui_id_store::commands::grant_consent(
        &app.db,
        user_id,
        client_id,
        cs.scope.clone(),
        app.clock.now(),
    )
    .await
    .map_err(|e| HttpError::html(CoreError::from(e)))?;

    let params = sui_id_core::authorize::AuthorizeParams {
        client_id,
        redirect_uri: cs.redirect_uri.clone(),
        response_type: "code".into(),
        scope: cs.scope.clone(),
        state: cs.state.clone(),
        nonce: cs.nonce.clone(),
        code_challenge: cs.code_challenge.clone(),
        code_challenge_method: cs.code_challenge_method.clone(),
    };

    let accepted = match sui_id_core::authorize::begin_authorization(&app.db, params).await {
        Ok(a) => a,
        Err(e) => {
            // The redirect target passed validation above, so a protocol error
            // can safely redirect to it.
            tracing::warn!(error = %e, "consent: begin_authorization rejected");
            // RFC 153 R6, E6b: a third exit from this handler the
            // dispatch's own grep missed -- its destination is also
            // always the client's redirect_uri, so it takes the same
            // chooser call as E5/E6.
            let url = protocol_error_url(&cs.redirect_uri, cs.state.as_deref(), e);
            return Ok((
                jar,
                crate::continue_or_redirect::continue_or_redirect(&url, Some(&client.name), lang),
            )
                .into_response());
        }
    };

    let redirect = sui_id_core::authorize::complete_authorization(
        &app.db,
        &app.clock,
        user_id,
        &auth_methods,
        auth_time,
        accepted,
    )
    .await
    .map_err(HttpError::html)?;

    let mut url = redirect.redirect_uri;
    let sep = if url.contains('?') { '&' } else { '?' };
    url.push(sep);
    url.push_str("code=");
    url.push_str(&url_encode(&redirect.code));
    if let Some(s) = redirect.state {
        url.push_str("&state=");
        url.push_str(&url_encode(&s));
    }

    // RFC 153 R6, E6.
    Ok((
        jar,
        crate::continue_or_redirect::continue_or_redirect(&url, Some(&client.name), lang),
    )
        .into_response())
}

// ---------- /oauth2/select_account (RFC 152 D3, Q6c) ----------

#[derive(Debug, serde::Deserialize)]
pub struct SelectAccountForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub decision: String,
}

/// The query string of the original request `sa` was sealed for,
/// without `response_type` (always `code`, added by the caller) or any
/// marker — just enough for `/oauth2/authorize` to see the same request
/// again.
fn select_account_authorize_query(
    sa: &crate::select_account_state::SelectAccountRequest,
) -> String {
    let mut qs = format!(
        "client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}&code_challenge_method={}",
        url_encode(&sa.client_id),
        url_encode(&sa.redirect_uri),
        url_encode(&sa.scope),
        url_encode(&sa.code_challenge),
        url_encode(&sa.code_challenge_method),
    );
    if let Some(s) = &sa.state {
        qs.push_str("&state=");
        qs.push_str(&url_encode(s));
    }
    if let Some(n) = &sa.nonce {
        qs.push_str("&nonce=");
        qs.push_str(&url_encode(n));
    }
    if let Some(p) = &sa.prompt {
        qs.push_str("&prompt=");
        qs.push_str(&url_encode(p));
    }
    qs
}

pub async fn select_account_post(
    state_ext: AppStateExt,
    crate::handlers::SessionContext {
        user_id,
        session_id,
    }: crate::handlers::SessionContext,
    crate::handlers::RequestLocale(lang): crate::handlers::RequestLocale,
    jar: axum_extra::extract::cookie::CookieJar,
    axum::Form(form): axum::Form<SelectAccountForm>,
) -> Result<Response, HttpError> {
    let axum::extract::State(app) = state_ext;

    crate::handlers::enforce_csrf(&jar, Some(&form.csrf))?;

    let secure = app.config.server.cookie_secure;
    let now = app.clock.now();
    let sa = jar
        .get(crate::select_account_state::COOKIE)
        .and_then(|c| {
            crate::select_account_state::open_cookie(
                app.db.key(),
                session_id,
                now.timestamp(),
                c.value(),
            )
        })
        .ok_or_else(|| {
            HttpError::html(CoreError::BadRequest(
                "select_account session expired or missing; restart the login flow".into(),
            ))
        })?;

    let jar = jar.add(crate::select_account_state::cleared(secure));
    let qs = select_account_authorize_query(&sa);

    if form.decision != "continue" {
        // "Sign in as someone else": Q6's own re-authentication marker,
        // not bound to any particular user — whoever signs in is shown
        // the choice page again for their own account.
        let req = crate::reauth_state::ReauthRequest {
            client_id: sa.client_id.clone(),
            redirect_uri: sa.redirect_uri.clone(),
            state: sa.state.clone(),
            nonce: sa.nonce.clone(),
            code_challenge: sa.code_challenge.clone(),
            expect_user_id: None,
        };
        let marker = crate::reauth_state::seal(app.db.key(), now, now, &req);
        let mut full_qs = qs;
        full_qs.push('&');
        full_qs.push_str(crate::reauth_state::QUERY_PARAM);
        full_qs.push('=');
        full_qs.push_str(&url_encode(&marker));
        let next = format!("/oauth2/authorize?{full_qs}");
        let encoded = url_encode(&next);
        return Ok((
            jar,
            Redirect::to(&format!("/admin/login?next={encoded}&reauth=1")),
        )
            .into_response());
    }

    let needs_login = sa
        .prompt
        .as_deref()
        .is_some_and(|p| p.split_whitespace().any(|v| v == "login"));

    if needs_login {
        // `select_account login` (item 6): continuing with the same
        // account still asks for the credential again — the marker also
        // binds the user, so a sign-in as someone else loops back to
        // this same choice page, for the new account, instead of
        // silently proceeding.
        let req = crate::reauth_state::ReauthRequest {
            client_id: sa.client_id.clone(),
            redirect_uri: sa.redirect_uri.clone(),
            state: sa.state.clone(),
            nonce: sa.nonce.clone(),
            code_challenge: sa.code_challenge.clone(),
            expect_user_id: Some(user_id.to_string()),
        };
        let marker = crate::reauth_state::seal(app.db.key(), now, now, &req);
        let mut full_qs = qs;
        full_qs.push('&');
        full_qs.push_str(crate::reauth_state::QUERY_PARAM);
        full_qs.push('=');
        full_qs.push_str(&url_encode(&marker));
        let next = format!("/oauth2/authorize?{full_qs}");
        let encoded = url_encode(&next);
        // The sign-in page shows this account's username fixed, not an
        // editable field — `fixed_username` is read by `login_get`.
        let user = sui_id_store::repos::users::get(&app.db, user_id)
            .await
            .map_err(|e| HttpError::html(CoreError::from(e)))?;
        return Ok((
            jar,
            Redirect::to(&format!(
                "/admin/login?next={encoded}&reauth=1&fixed_username={}",
                url_encode(&user.username)
            )),
        )
            .into_response());
    }

    // Plain `select_account` (no `login`): *Continue* just confirms the
    // choice — a chosen marker, bound to this session and this exact
    // request, lets `authorize` skip the page a second time.
    let marker =
        crate::select_account_state::seal_chosen(app.db.key(), session_id, now.timestamp(), &sa);
    let mut full_qs = qs;
    full_qs.push('&');
    full_qs.push_str(crate::select_account_state::CHOSEN_QUERY_PARAM);
    full_qs.push('=');
    full_qs.push_str(&url_encode(&marker));
    let next = format!("/oauth2/authorize?{full_qs}");
    // RFC 153 R6, E7: named from `sa.client_id` directly, the same
    // record `select_account_get` already validated to show this
    // page -- no need for E1-E4's `next`-parsing lookup.
    let client_name = match sa.client_id.parse::<ClientId>() {
        Ok(cid) => sui_id_store::repos::clients::get(&app.db, cid)
            .await
            .ok()
            .map(|c| c.name),
        Err(_) => None,
    };
    Ok((
        jar,
        crate::continue_or_redirect::continue_or_redirect(&next, client_name.as_deref(), lang),
    )
        .into_response())
}

fn url_encode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}
