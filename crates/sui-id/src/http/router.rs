//! Axum router construction.

use crate::AppState;
use crate::config::MetricsPlacement;
use crate::handlers::{admin, index, oidc, setup};
use crate::security_headers::SecurityHeaderConfig;
use axum::Router;
use axum::routing::{get, post};
use tower_http::trace::TraceLayer;

/// RFC 006: the router for `/metrics`'s own listener
/// when `metrics_listen_addr` is set -- that one route, and nothing else.
/// Carries the same outer layers (security headers, request id, access log)
/// as the main router, from the shared `with_common_layers`.
pub fn build_metrics_router(app: AppState) -> Router {
    let router = Router::new().route("/metrics", get(crate::handlers::metrics::metrics_get));
    with_common_layers(router, app)
}

pub fn build_router(app: AppState) -> Router {
    // Routes that emit fully-public bodies and want browsers from any
    // origin to be able to fetch them. We attach `cors::public_read`
    // here so the OPTIONS preflight is answered with `*`.
    let public_cors = axum::middleware::from_fn(crate::cors::public_read);

    // Token endpoint: per-origin allowlist driven by registered
    // redirect_uris. State-aware because it has to consult the
    // database on each request.
    let token_cors = axum::middleware::from_fn_with_state(app.clone(), crate::cors::token_endpoint);

    let public_routes = Router::new()
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/.well-known/jwks.json", get(oidc::jwks))
        .route("/oauth2/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .layer(public_cors);

    let token_routes = Router::new()
        .route(
            "/oauth2/token",
            post(oidc::token).layer(axum::middleware::from_fn(
                crate::oauth_wire_fallback::middleware,
            )),
        )
        // RFC 122 D3: the returned `client_secret` is shown once; this
        // response is unstorable, the same pattern `/reset-password` uses.
        // RFC 122 D4's own route-layer watcher (`r122_routes.rs`) scans
        // this exact `SetResponseHeaderLayer::overriding(CACHE_CONTROL,
        // "no-store")` text, so it must stay literally present, not
        // folded into a generic middleware -- the `Pragma` layer below is
        // chained onto it rather than replacing it with one.
        //
        // RFC 095 M3 stage 3, item 5: `Pragma: no-cache` added the same
        // way as `Cache-Control` above it, at the route rather than in
        // the handler -- the handler has several exit paths, and a
        // header added per-path is a header the next one added will miss.
        // The first `.layer` call's `NewError` is pinned to `Infallible`
        // explicitly; chaining two `MethodRouter::layer` calls without it
        // leaves that type unresolved until the whole chain is built.
        .route(
            "/oauth2/register",
            post(crate::handlers::dynamic_register::dynamic_register)
                .layer::<_, std::convert::Infallible>(
                    tower_http::set_header::SetResponseHeaderLayer::overriding(
                        axum::http::header::CACHE_CONTROL,
                        axum::http::HeaderValue::from_static("no-store"),
                    ),
                )
                .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::PRAGMA,
                    axum::http::HeaderValue::from_static("no-cache"),
                )),
        )
        .layer(token_cors);

    let router = Router::new()
        .route("/", get(index::root))
        .route("/healthz", get(index::healthz))
        .route("/setup", get(setup::welcome_get))
        .route(
            "/setup/admin",
            get(setup::admin_get).post(setup::admin_post),
        )
        .route("/setup/done", get(setup::done_get))
        // RFC 155's option C (`0.100.0`) retired these two steps: plain
        // redirects to the console pages that now own these settings, with
        // no extractor and no write (see `handlers::setup`'s own doc comment).
        .route("/setup/lang", get(setup::lang_get).post(setup::lang_post))
        .route("/setup/hibp", get(setup::hibp_get).post(setup::hibp_post))
        .merge(public_routes)
        .merge(token_routes)
        .route("/oauth2/authorize", get(oidc::authorize))
        .route("/oauth2/consent", post(oidc::consent_post)) // RFC 038: consent gate
        .route("/oauth2/select_account", post(oidc::select_account_post)) // RFC 152 D3 (Q6c): select_account
        .route("/oauth2/logout", get(oidc::logout))
        // RFC 097 stage 4 §8.1: the *ask* page's own "Sign out" button.
        .route("/oauth2/logout/confirm", post(oidc::logout_confirm))
        .route(
            "/oauth2/introspect",
            post(crate::handlers::oauth_token::introspect).layer(axum::middleware::from_fn(
                crate::oauth_wire_fallback::middleware,
            )),
        )
        .route(
            "/oauth2/revoke",
            post(crate::handlers::oauth_token::revoke).layer(axum::middleware::from_fn(
                crate::oauth_wire_fallback::middleware,
            )),
        )
        .route(
            "/admin/login",
            get(admin::login_get).post(admin::login_post),
        )
        .route(
            "/admin/login/mfa",
            get(admin::mfa_challenge_get).post(admin::mfa_challenge_post),
        )
        // RFC 004: federated sign-in routes
        .route(
            "/auth/federated/{slug}/start",
            get(crate::handlers::federation::federated_start),
        )
        .route(
            "/auth/federated/callback",
            get(crate::handlers::federation::federated_callback),
        )
        // RFC 096-B1 stage 5, RFC 096 `:700-701`: `/auth/federated/link`
        // and its unsigned pending-link cookie are removed, not reused.
        // ---------- forgot-password (since v0.22.0) ----------
        // Forgot-password lives under the public path, not /admin/*,
        // because the user is by definition not signed in. Both the
        // form and the post are publicly reachable; rate-limiting
        // and constant-time response handle abuse.
        .route(
            "/forgot-password",
            get(crate::handlers::forgot_password::forgot_password_get)
                .post(crate::handlers::forgot_password::forgot_password_post),
        )
        // RFC 103 stage 2: every response on this route is `no-store`. The
        // form re-shown after a password-policy refusal holds the reset
        // token in a field value, and no page here should be kept by a
        // browser or proxy cache.
        .route(
            "/reset-password",
            get(crate::handlers::forgot_password::reset_password_get)
                .post(crate::handlers::forgot_password::reset_password_post)
                .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                )),
        )
        // RFC 101 R3 (F1): the verification-link confirmation page, same
        // no-store treatment as /reset-password — the signed-in GET holds
        // the account's current address.
        .route(
            "/verify-email",
            get(crate::handlers::verify_email::verify_email_get)
                .post(crate::handlers::verify_email::verify_email_post)
                .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                )),
        )
        // RFC 101 series 2 (R4/R5, dispatch §3.4): same no-store
        // treatment as /verify-email — the signed-in GET holds the
        // account's current and new address.
        .route(
            "/confirm-email-change",
            get(crate::handlers::confirm_email_change::confirm_email_change_get)
                .post(crate::handlers::confirm_email_change::confirm_email_change_post)
                .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                )),
        )
        .route("/admin/logout", post(admin::logout))
        // RFC 055 (v0.44.0): /admin/profile consolidated onto /me/security/*.
        // GET stays as a 301 redirect to honour bookmarks; the POST
        // routes are removed entirely since their only callers were
        // the legacy `render_profile` forms.
        .route(
            "/admin/profile",
            get(crate::handlers::me_security::admin_profile_redirect),
        )
        .route(
            "/admin/login/webauthn/start",
            post(admin::webauthn_auth_start),
        )
        .route(
            "/admin/login/webauthn/complete",
            post(admin::webauthn_auth_complete),
        )
        .route("/admin", get(admin::dashboard))
        .route(
            "/admin/users",
            get(admin::users_get).post(admin::users_create),
        )
        .route("/admin/users/new", get(admin::users_new_get))
        .route("/admin/users/{id}", get(admin::users_detail_get))
        .route(
            "/admin/users/{id}/disabled",
            post(admin::users_set_disabled),
        )
        .route(
            "/admin/users/{id}/disable-confirm",
            get(admin::users_disable_confirm_get),
        )
        .route("/admin/users/{id}/delete", post(admin::users_delete))
        .route(
            "/admin/users/{id}/delete-confirm",
            get(admin::users_delete_confirm_get),
        )
        .route("/admin/users/{id}/mfa-reset", post(admin::users_mfa_reset))
        .route(
            "/admin/users/{id}/mfa-reset-confirm",
            get(admin::users_mfa_reset_confirm_get),
        )
        .route(
            "/admin/users/{id}/recovery-link",
            post(admin::users_recovery_link),
        )
        .route(
            "/admin/users/{id}/recovery-link-confirm",
            get(admin::users_recovery_link_confirm_get),
        )
        .route("/admin/users/{id}/role", post(admin::users_set_role))
        .route(
            "/admin/users/{id}/role-confirm",
            get(admin::users_role_confirm_get),
        )
        .route(
            "/admin/users/{id}/identity",
            post(admin::users_update_identity),
        )
        .route(
            "/admin/users/{id}/rename",
            get(admin::users_rename_get).post(admin::users_rename),
        )
        // RFC 101 series 2 (R5), RFC 150 §3.
        .route(
            "/admin/users/{id}/email-change",
            get(admin::users_email_change_get).post(admin::users_email_change),
        )
        .route(
            "/admin/users/{id}/email-change/confirm",
            post(admin::users_email_change_confirm_screen),
        )
        .route(
            "/admin/users/{id}/email-change/cancel",
            post(admin::users_email_change_cancel),
        )
        .route(
            "/admin/users/retired-names",
            get(admin::users_retired_names_get),
        )
        .route(
            "/admin/users/retired-names/{username}/release-confirm",
            get(admin::users_release_confirm_get),
        )
        .route(
            "/admin/users/retired-names/{username}/release",
            post(admin::users_release),
        )
        // RFC 122 D3: the POST here shows a freshly generated client secret
        // once; this route's whole response is unstorable, the same pattern
        // `/reset-password` uses.
        .route(
            "/admin/clients",
            get(admin::clients_get).post(admin::clients_create).layer(
                tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        .route("/admin/clients/new", get(admin::clients_new_get))
        .route(
            "/admin/clients/{id}/disabled",
            post(admin::clients_set_disabled),
        )
        .route("/admin/clients/{id}/delete", post(admin::clients_delete))
        .route(
            "/admin/clients/{id}/delete-confirm",
            get(admin::clients_delete_confirm_get),
        )
        .route(
            "/admin/clients/{id}/disable-confirm",
            get(admin::clients_disable_confirm_get),
        )
        .route(
            "/admin/clients/{id}/enable-confirm",
            get(admin::clients_enable_confirm_get),
        )
        .route(
            "/admin/clients/{id}/rotate-secret-confirm",
            get(admin::clients_rotate_secret_confirm_get),
        )
        .route(
            "/admin/clients/{id}/edit",
            get(admin::clients_edit_get).post(admin::clients_edit_post),
        )
        .route("/admin/clients/{id}", get(admin::clients_view_get))
        .route("/admin/signing-keys", get(admin::signing_keys_get))
        .route(
            "/admin/signing-keys/rotate-confirm",
            get(admin::signing_keys_rotate_confirm_get),
        )
        .route(
            "/admin/signing-keys/rotate",
            post(admin::signing_keys_rotate),
        )
        // RFC 122 D1/D3: the rotated secret is rendered directly from this
        // response (never a URL), which is unstorable at the router layer.
        .route(
            "/admin/clients/{id}/rotate-secret",
            post(admin::clients_rotate_secret_post).layer(
                tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        .route(
            "/admin/signing-keys/{id}/delete",
            post(admin::signing_keys_delete),
        )
        .route(
            "/admin/signing-keys/{id}/delete-confirm",
            get(admin::signing_keys_delete_confirm_get),
        )
        .route(
            "/admin/federation-providers",
            get(admin::federation_providers_get),
        )
        .route(
            "/admin/federation-providers/{id}/enable-confirm",
            get(admin::federation_providers_enable_confirm_get),
        )
        .route(
            "/admin/federation-providers/{id}/enable",
            post(admin::federation_providers_enable_post),
        )
        .route(
            "/admin/federation-providers/{id}/check",
            post(admin::federation_providers_check_post),
        )
        .route(
            "/admin/federation-providers/{id}/disable-confirm",
            get(admin::federation_providers_disable_confirm_get),
        )
        .route(
            "/admin/federation-providers/{id}/disable",
            post(admin::federation_providers_disable_post),
        )
        .route(
            "/admin/federation-providers/{id}/delete-confirm",
            get(admin::federation_providers_delete_confirm_get),
        )
        .route(
            "/admin/federation-providers/{id}/delete",
            post(admin::federation_providers_delete_post),
        )
        .route(
            "/admin/users/{user_id}/federation/{provider_id}/unlink-confirm",
            get(admin::users_unlink_federation_confirm_get),
        )
        .route(
            "/admin/users/{user_id}/federation/{provider_id}/unlink",
            post(admin::users_unlink_federation_post),
        )
        .route("/admin/audit", get(admin::audit_get))
        .route("/admin/audit.csv", get(admin::audit_csv_get))
        // ---------- settings (since v0.20.3) ----------
        .route(
            "/admin/settings",
            get(crate::handlers::settings::index_redirect),
        )
        .route(
            "/admin/settings/basic",
            get(crate::handlers::settings::basic_get),
        )
        .route(
            "/admin/settings/basic/lang",
            post(crate::handlers::settings::basic_lang_post),
        )
        .route(
            "/admin/settings/security",
            get(crate::handlers::settings::security_get),
        )
        .route(
            "/admin/settings/security/idle-timeout",
            post(crate::handlers::settings::idle_timeout_post),
        )
        .route(
            "/admin/settings/security/idle-timeout-confirm",
            get(crate::handlers::settings::idle_timeout_confirm_get)
                .post(crate::handlers::settings::idle_timeout_confirm_post),
        )
        .route(
            "/admin/settings/security/max-sessions",
            post(crate::handlers::settings::max_sessions_post),
        )
        .route(
            "/admin/settings/security/max-sessions-confirm",
            get(crate::handlers::settings::max_sessions_confirm_get)
                .post(crate::handlers::settings::max_sessions_confirm_post),
        )
        .route(
            "/admin/settings/authentication",
            get(crate::handlers::settings::authentication_get),
        )
        .route(
            "/admin/settings/authentication/password-min-len",
            post(crate::handlers::settings::password_min_len_post),
        )
        .route(
            "/admin/settings/authentication/password-min-len-confirm",
            get(crate::handlers::settings::password_min_len_confirm_get)
                .post(crate::handlers::settings::password_min_len_confirm_post),
        )
        .route(
            "/admin/settings/authentication/hibp-mode",
            post(crate::handlers::settings::hibp_mode_post),
        )
        .route(
            "/admin/settings/authentication/hibp-mode-confirm",
            get(crate::handlers::settings::hibp_mode_confirm_get)
                .post(crate::handlers::settings::hibp_mode_confirm_post),
        )
        .route(
            "/admin/settings/logs",
            get(crate::handlers::settings::logs_get),
        )
        .route(
            "/admin/settings/other",
            get(crate::handlers::settings::other_get),
        )
        .route(
            "/admin/settings/email",
            get(crate::handlers::settings::email_get).post(crate::handlers::settings::email_post),
        )
        .route(
            "/admin/settings/email/confirm",
            get(crate::handlers::settings::email_confirm_get)
                .post(crate::handlers::settings::email_confirm_post),
        )
        .route(
            "/admin/settings/email/test",
            post(crate::handlers::settings::email_test),
        )
        // ---------- self-service security (since v0.18.0) ----------
        // These routes require an authenticated session but do *not*
        // require admin privilege; they're for any signed-in user.
        // The handler enforces ownership: a user can only see and
        // revoke their own sessions.
        .route(
            "/me/security",
            get(crate::handlers::me_security::security_redirect),
        )
        .route(
            "/me/security/overview",
            get(crate::handlers::me_security::overview_get),
        )
        .route(
            "/me/security/email/verification",
            post(crate::handlers::me_security::email_verification_request),
        )
        // RFC 101 series 2 (R4, dispatch §3.3/§3.7).
        .route(
            "/me/security/email/change",
            get(crate::handlers::me_security::email_change_form_get)
                .post(crate::handlers::me_security::email_change_post),
        )
        .route(
            "/me/security/email/change/confirm",
            post(crate::handlers::me_security::email_change_confirm_screen_post),
        )
        .route(
            "/me/security/email/change/cancel",
            post(crate::handlers::me_security::email_change_cancel_post),
        )
        .route(
            "/me/security/mfa",
            get(crate::handlers::me_security::mfa_get),
        )
        .route(
            "/me/security/sessions",
            get(crate::handlers::me_security::sessions_tab_get),
        )
        .route(
            "/me/security/passkeys",
            get(crate::handlers::me_security::passkeys_get),
        )
        .route(
            "/me/security/passkeys/{id}/rename",
            post(crate::handlers::me_security::passkey_rename_post),
        )
        // MFA mutative routes (RFC 055, v0.44.0)
        // RFC 122 D3: each of the next three shows a TOTP secret/QR or
        // recovery codes once; unstorable at the router layer.
        .route(
            "/me/security/mfa/enroll/start",
            post(crate::handlers::me_security::mfa_enroll_start).layer(
                tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        .route(
            "/me/security/mfa/enroll/confirm",
            post(crate::handlers::me_security::mfa_enroll_confirm).layer(
                tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        .route(
            "/me/security/mfa/disable",
            post(crate::handlers::me_security::mfa_disable),
        )
        .route(
            "/me/security/mfa/recovery-codes/regenerate",
            post(crate::handlers::me_security::mfa_regenerate_recovery).layer(
                tower_http::set_header::SetResponseHeaderLayer::overriding(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        // Passkey mutative routes (RFC 055, v0.44.0)
        .route(
            "/me/security/passkeys/register/start",
            post(crate::handlers::me_security::passkey_register_start),
        )
        .route(
            "/me/security/passkeys/register/complete",
            post(crate::handlers::me_security::passkey_register_complete),
        )
        .route(
            "/me/security/passkeys/{id}/delete",
            post(crate::handlers::me_security::passkey_delete),
        )
        .route(
            "/me/security/language",
            get(crate::handlers::me_security::language_get)
                .post(crate::handlers::me_security::language_post),
        )
        .route("/me/apps", get(crate::handlers::me_security::me_apps_get))
        .route(
            "/me/apps/{client_id}/revoke",
            post(crate::handlers::me_security::me_apps_revoke),
        )
        .route(
            "/me/security/sessions/{id}/revoke",
            post(crate::handlers::me_security::revoke_one),
        )
        .route(
            "/me/security/sessions/revoke-all-others",
            post(crate::handlers::me_security::revoke_all_others),
        )
        .route(
            "/me/security/password",
            get(crate::handlers::me_security::password_change_get)
                .post(crate::handlers::me_security::password_change_post),
        )
        // ---------- step-up auth (since v0.21.0) ----------
        .route(
            "/me/security/step-up",
            get(crate::handlers::step_up::get).post(crate::handlers::step_up::post),
        )
        .route(
            "/me/security/step-up/webauthn/start",
            post(crate::handlers::step_up::webauthn_start),
        )
        .route(
            "/me/security/step-up/webauthn/finish",
            post(crate::handlers::step_up::webauthn_finish),
        )
        // RFC 154 stage 2 §3.2: federated step-up re-authentication.
        .route(
            "/me/security/step-up/federated/{slug}",
            post(crate::handlers::federation::start_federated_step_up),
        )
        .route("/static/{*path}", get(crate::assets::serve));

    // RFC 006: mount /metrics on the main listener only when it is enabled
    // and metrics_listen_addr is empty (P5). When disabled, the route is
    // not registered — returns 404, not an empty endpoint, so the
    // endpoint's existence is not leaked. When metrics_listen_addr is set,
    // /metrics is served only on its own listener (build_metrics_router)
    // and never falls back to this one, even with a valid token.
    let router = if matches!(
        app.config.server.metrics_placement(),
        Ok(MetricsPlacement::MainListener)
    ) {
        router.route("/metrics", get(crate::handlers::metrics::metrics_get))
    } else {
        router
    };

    with_common_layers(router, app)
}

fn with_common_layers(router: Router<AppState>, app: AppState) -> Router {
    let hsts_enabled = app.config.server.cookie_secure;
    let router = router
        // RFC 097 stage 2 §2.A: refuses a cross-site `POST` before it
        // reaches a handler. Innermost of the three below: when it
        // refuses, it returns its own marked response directly,
        // without calling `next` at all, so the two layers wrapping it
        // still get to act on that response on the way back out --
        // error_locale, just outside it, still renders the refusal
        // page in the person's own language.
        .layer(axum::middleware::from_fn(
            crate::cross_site_post::middleware,
        ))
        // RFC 042 §2: every HTML error page is rendered in the person's
        // own language, at the response edge. Outside cross_site_post
        // (so a refusal it short-circuits is still localized here) and
        // inside cookie_prefix (so by the time it copies the request's
        // cookies, cookie_prefix has already turned `__Host-sui_id_x`
        // back into the plain name it reads).
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::error_locale::middleware,
        ))
        // RFC 097 stage 2 §2.B: outermost of the three, so every
        // reader inside it -- error_locale's own copy of the request's
        // cookies included -- sees the plain names; `__Host-` applies
        // only when `cookie_secure` is on.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::cookie_prefix::middleware,
        ))
        .with_state(app.clone())
        // Security-headers middleware applies to *every* response,
        // including the OIDC public ones merged above. State-aware so
        // it can decide whether to emit HSTS based on cookie_secure.
        .layer(axum::middleware::from_fn_with_state(
            SecurityHeaderConfig {
                enable_hsts: hsts_enabled,
            },
            crate::security_headers::middleware,
        ));

    // RFC 016: mount TraceLayer only when access_log is enabled.
    // In dev mode the binary sets access_log = true so every request
    // is visible in the terminal. In production it is off by default
    // and opt-in via `log.access_log = true` in the config file.
    //
    // Security invariant: TraceLayer operates at the span level; it
    // does not log request/response bodies, cookies, or Authorization
    // headers. No secret value reaches any log sink through this layer.
    // The request span records the path, never the query: the default
    // span's `uri` field is the whole URI, and a query string can hold
    // a value as sensitive as anything a body or header would.
    let router = if app.config.log.access_log {
        router.layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<_>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    path = %request.uri().path(),
                    version = ?request.version(),
                )
            },
        ))
    } else {
        router
    };

    // Outside TraceLayer, so its lines carry the ID too (RFC 109).
    let router = router.layer(axum::middleware::from_fn(crate::request_id::middleware));

    // RFC 006 A2: the outermost layer of all, so the status it reads
    // back from `next.run` is exactly what the client receives — every
    // other layer above (error-locale, security-headers, TraceLayer)
    // has already finished rewriting the response by the time it gets
    // here. `MatchedPath` is still readable from the request
    // extensions at this depth (axum sets it as part of `Router::layer`
    // itself, not only inside the matched route's own handler).
    router.layer(axum::middleware::from_fn_with_state(
        app,
        crate::http_metrics::middleware,
    ))
}
