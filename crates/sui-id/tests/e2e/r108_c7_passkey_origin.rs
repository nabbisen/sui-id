//! RFC 108 C7: passkey registration on an IP-address issuer.
//!
//! `sui_id_core::webauthn::build` used to accept `http://127.0.0.1:...`
//! at its own transport check, then fail two lines later inside
//! `WebauthnBuilder` (a relying-party id cannot be a bare IP address),
//! surfacing to the person registering a passkey as a generic 500. The
//! passkeys page's own "can you register one here" banner made the same
//! mistake, so it never warned anyone first.
//!
//! **Mutation** (closure condition): revert `origin_eligible`'s
//! IP-literal check in `sui_id_core::webauthn` (treat `127.0.0.1`/`::1`
//! as eligible again, as the old string-prefix check did) and
//! `register_a_127_0_0_1_issuer_shows_ineligible_and_the_start_route_refuses_cleanly`
//! fails on its first assertion (the banner), then on its second (the
//! start route returns 500, not 400).

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::config::{Config, LogConfig, ServerConfig, StorageConfig, TokensConfig};
use sui_id::{AppState, build_router};
use sui_id_store::{Database, crypto::MasterKey};
use tower::ServiceExt;

/// Same shape as `common::app_over_db`, with an IP-literal issuer
/// instead of `https://idp.test`.
fn app_with_ip_issuer() -> AppState {
    let key = MasterKey::generate();
    let db = Database::open_in_memory(key).expect("open db");
    let cfg = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            issuer: "http://127.0.0.1:8801".into(),
            cookie_secure: false,
            trusted_proxies: Vec::new(),
            metrics_enabled: false,
            metrics_listen_addr: String::new(),
        },
        storage: StorageConfig {
            db_path: "/tmp/unused.sqlite".into(),
            key_file: "/tmp/unused.key".into(),
        },
        tokens: TokensConfig::default(),
        user_sources: Vec::new(),
        federation_providers: Vec::new(),
        log: LogConfig {
            format: "fmt".into(),
            filter: "off".into(),
            access_log: false,
            file: None,
        },
        security: sui_id::config::SecurityConfig::default(),
    };
    let mailer: std::sync::Arc<dyn sui_id_core::mail::MailSender> =
        std::sync::Arc::new(sui_id_core::mail::InMemoryMailSender::new());
    let hibp_client: std::sync::Arc<dyn sui_id_core::hibp::HibpClient> =
        std::sync::Arc::new(sui_id_core::hibp::test_support::InMemoryHibpClient::new());
    let caches = std::sync::Arc::new(sui_id_core::cache::Caches::new());
    AppState::new(db, cfg, SETUP_TOKEN.into(), mailer, hibp_client, caches)
}

#[tokio::test]
async fn register_a_127_0_0_1_issuer_shows_ineligible_and_the_start_route_refuses_cleanly() {
    let state = app_with_ip_issuer();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let router = build_router(state.clone());

    // The banner must not claim passkeys work here.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/passkeys")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("passkeys page");
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf =
        extract_set_cookie(resp.headers(), "sui_id_csrf").expect("csrf cookie on passkeys GET");
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    // RFC 108 closure, R7: the page's register form is `passkey-register-form`
    // (see `me_security/passkey.rs`); `register_passkey` and
    // `webauthn-register-form` name nothing on this page, so checking
    // their absence could never fail.
    assert!(
        !body.contains("id=\"passkey-register-form\""),
        "an ineligible origin must not offer the register control"
    );
    assert!(
        body.contains(
            sui_id_i18n::Locale::default()
                .strings()
                .me_passkey_origin_warning
        ),
        "an ineligible origin must say why"
    );

    // A hand-sent start request must be refused with a reason, not a
    // generic 500.
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/me/security/passkeys/register/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("sui_id_session={session}; sui_id_csrf={csrf}"),
                )
                .body(Body::from(format!("_csrf={csrf}&nickname=phone")))
                .expect("req"),
        )
        .await
        .expect("register start");
    assert_ne!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "an ineligible origin must be refused with a reason, not a generic 500"
    );
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// RFC 108 closure, R7's other direction: a host-name issuer offers
/// the control, with no warning banner at all.
#[tokio::test]
async fn register_on_a_host_name_issuer_offers_the_form_with_no_warning() {
    let state = test_app();
    let session = complete_setup_and_login_without_second_factor(&state).await;
    let resp = build_router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/me/security/passkeys")
                .header(header::COOKIE, format!("sui_id_session={session}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("passkeys page");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
    assert!(
        body.contains("id=\"passkey-register-form\""),
        "a host-name origin must offer the register control"
    );
    assert!(
        !body.contains(
            sui_id_i18n::Locale::default()
                .strings()
                .me_passkey_origin_warning
        ),
        "a host-name origin must give no reason, since there is nothing to warn about"
    );
}
