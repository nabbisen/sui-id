use super::*;

#[tokio::test]
async fn build_accepts_https_url() {
    let w = build("https://idp.example/").await.expect("build");
    let _ = w; // we just want it to construct without panicking.
}

#[tokio::test]
async fn build_accepts_https_with_port() {
    let w = build("https://idp.example:8443/").await.expect("build");
    let _ = w;
}

#[tokio::test]
async fn build_accepts_localhost_http() {
    let w = build("http://localhost:8080/")
        .await
        .expect("localhost http");
    let _ = w;
}

#[tokio::test]
async fn build_rejects_127_0_0_1_as_a_bare_ip_relying_party_id() {
    // RFC 108 C7: a relying-party id must be a domain string, never a
    // bare IP address — `127.0.0.1` used to pass this transport check
    // and only fail two lines later inside `WebauthnBuilder`, surfacing
    // to the person registering a passkey as a generic 500. It is now
    // rejected here, with a `ConfigError` naming the reason, the same
    // way every other misconfiguration this function catches is.
    let r = build("http://127.0.0.1:8801/").await;
    assert!(
        matches!(r, Err(CoreError::ConfigError(_))),
        "expected ConfigError, got: {r:?}"
    );
}

#[tokio::test]
async fn build_rejects_ipv6_loopback_as_a_bare_ip_relying_party_id() {
    let r = build("https://[::1]/").await;
    assert!(
        matches!(r, Err(CoreError::ConfigError(_))),
        "expected ConfigError, got: {r:?}"
    );
}

// RFC 011: http on a non-localhost host must be rejected at startup.
#[tokio::test]
async fn build_rejects_http_on_public_host() {
    let r = build("http://idp.example/").await;
    assert!(
        r.is_err(),
        "http on a non-localhost host must be rejected (RFC 011)"
    );
    let err = r.unwrap_err();
    assert!(
        matches!(err, CoreError::ConfigError(_)),
        "expected ConfigError, got: {err}"
    );
}

#[tokio::test]
async fn build_rejects_url_without_host() {
    // file:// has no host — webauthn-rs (and our wrapper) reject this.
    let r = build("file:///etc/passwd").await;
    assert!(r.is_err());
}
