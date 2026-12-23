use super::*;

struct StubBreached(u64);
#[async_trait::async_trait]
impl HibpClient for StubBreached {
    async fn check(&self, _password: &str) -> HibpCheckOutcome {
        HibpCheckOutcome::Breached { count: self.0 }
    }
}
struct StubClean;
#[async_trait::async_trait]
impl HibpClient for StubClean {
    async fn check(&self, _password: &str) -> HibpCheckOutcome {
        HibpCheckOutcome::NotBreached
    }
}
struct StubUnavailable;
#[async_trait::async_trait]
impl HibpClient for StubUnavailable {
    async fn check(&self, _password: &str) -> HibpCheckOutcome {
        HibpCheckOutcome::Unavailable
    }
}

#[tokio::test]
async fn parse_response_finds_match() {
    // Real-shape line for "P@ssw0rd" — SHA-1 of "P@ssw0rd"
    // is "21BD12DC183F740EE76F27B78EB39C8AD972A757", so the
    // first 5 chars are "21BD1" and the suffix is the rest.
    let body = "0001E1559DBC1641BCFD3A30E18AAB52CDA:1\r\n\
                    2DC183F740EE76F27B78EB39C8AD972A757:42\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:99\r\n";
    let result = parse_response(body, "2DC183F740EE76F27B78EB39C8AD972A757");
    assert_eq!(result, HibpCheckOutcome::Breached { count: 42 });
}

#[tokio::test]
async fn parse_response_returns_not_breached_on_no_match() {
    let body = "0001E1559DBC1641BCFD3A30E18AAB52CDA:1\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:99\r\n";
    let result = parse_response(body, "2DC183F740EE76F27B78EB39C8AD972A757");
    assert_eq!(result, HibpCheckOutcome::NotBreached);
}

#[tokio::test]
async fn parse_response_treats_zero_count_as_padding() {
    // Add-Padding lines have count 0; we treat a match with
    // count 0 as not-breached out of caution.
    let body = "2DC183F740EE76F27B78EB39C8AD972A757:0\r\n";
    let result = parse_response(body, "2DC183F740EE76F27B78EB39C8AD972A757");
    assert_eq!(result, HibpCheckOutcome::NotBreached);
}

#[tokio::test]
async fn parse_response_is_case_insensitive_on_suffix() {
    let body = "2dc183f740ee76f27b78eb39c8ad972a757:5\r\n";
    let result = parse_response(body, "2DC183F740EE76F27B78EB39C8AD972A757");
    assert_eq!(result, HibpCheckOutcome::Breached { count: 5 });
}

/// RFC 143 stage 2 part A: `HttpHibpClient` with no usable `reqwest::Client`
/// (the shape `new()` leaves it in when this host has no CA certificates)
/// must answer `Unavailable` directly, never attempt a request with no
/// client to send it on.
#[tokio::test]
async fn check_with_no_client_is_unavailable_not_a_panic() {
    let client = HttpHibpClient {
        client: None,
        endpoint: "https://api.pwnedpasswords.com/range".to_owned(),
        user_agent: "sui-id/test".to_owned(),
        timeout: Duration::from_secs(5),
    };
    let outcome = client.check("anything").await;
    assert_eq!(outcome, HibpCheckOutcome::Unavailable);
}

#[tokio::test]
async fn enforce_off_skips_check_entirely() {
    // Passing a "would-be-breached" stub but mode=Off must
    // not even consult the client.
    let stub = StubBreached(99);
    let result = enforce_hibp(HibpMode::Off, Some(&stub), "anything").await;
    assert_eq!(result, HibpEnforcement::Allowed);
}

#[tokio::test]
async fn enforce_warn_lets_breached_through_with_count() {
    let stub = StubBreached(42);
    let result = enforce_hibp(HibpMode::Warn, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::AllowedWithWarning { count: 42 });
}

#[tokio::test]
async fn enforce_block_refuses_breached() {
    let stub = StubBreached(42);
    let result = enforce_hibp(HibpMode::Block, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::Blocked { count: 42 });
}

#[tokio::test]
async fn enforce_warn_lets_clean_through() {
    let stub = StubClean;
    let result = enforce_hibp(HibpMode::Warn, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::Allowed);
}

#[tokio::test]
async fn enforce_block_lets_clean_through() {
    let stub = StubClean;
    let result = enforce_hibp(HibpMode::Block, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::Allowed);
}

#[tokio::test]
async fn enforce_warn_fail_open_when_unavailable() {
    let stub = StubUnavailable;
    let result = enforce_hibp(HibpMode::Warn, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::AllowedUnavailable);
}

#[tokio::test]
async fn enforce_block_fail_open_when_unavailable() {
    // Crucial: block mode must NOT block when the API is
    // unreachable. This is the documented fail-open policy.
    let stub = StubUnavailable;
    let result = enforce_hibp(HibpMode::Block, Some(&stub), "p").await;
    assert_eq!(result, HibpEnforcement::AllowedUnavailable);
}

#[tokio::test]
async fn enforce_hibp_or_reject_returns_bad_request_on_block() {
    let stub = StubBreached(7);
    let err = enforce_hibp_or_reject(HibpMode::Block, Some(&stub), "p")
        .await
        .expect_err("should reject");
    match err {
        CoreError::BadRequest(_) => {}
        other => panic!("expected BadRequest, got {:?}", other),
    }
}

/// RFC 097 stage 2 part 4 (`hibp`): drives `HttpHibpClient::check`'s real
/// HTTP path through `with_endpoint`/`with_timeout`, which no test called
/// before this module -- a raw TCP stand-in, hand-written HTTP/1.1
/// responses, no framework dependency this crate does not already have
/// (same shape as `ldap_source::tests::directory_stand_in`).
mod http_stand_in {
    use super::super::*;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    enum Reply {
        /// Accepts, reads the request, answers nothing, ever.
        Silent,
        /// Accepts, reads the request, writes one valid status line and
        /// headers (promising a 100,000-byte body), then writes one body
        /// byte every 50ms, forever -- the response never completes.
        Drip,
        /// A 302 to the given absolute URL.
        RedirectTo(String),
        /// A non-2xx status with a body that matches no real suffix line.
        NonSuccessWithBody(u16, &'static str),
        /// Counts a hit, then answers 200 with an empty body. Used as the
        /// redirect target.
        CountHit(Arc<AtomicUsize>),
        /// Records the request line (method + path, the part that could
        /// carry a password or a full hash) and answers 200 with a body
        /// that matches no suffix.
        CaptureRequestLine(Arc<Mutex<Option<String>>>),
    }

    /// Starts one stand-in, accepting exactly one connection, and returns
    /// its `http://host:port` endpoint (no trailing slash, matching
    /// `HttpHibpClient::new()`'s own `endpoint` field shape).
    async fn stand_in(reply: Reply) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request_line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            match reply {
                Reply::Silent => loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                },
                Reply::Drip => {
                    let headers =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n";
                    if socket.write_all(headers).await.is_err() {
                        return;
                    }
                    loop {
                        if socket.write_all(b"X").await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                Reply::RedirectTo(location) => {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
                Reply::NonSuccessWithBody(code, body) => {
                    let resp = format!(
                        "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
                Reply::CountHit(hits) => {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
                Reply::CaptureRequestLine(captured) => {
                    if let Ok(mut slot) = captured.lock() {
                        *slot = Some(request_line);
                    }
                    let body = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });
        format!("http://{addr}")
    }

    /// Control: `hibp-request-bounded-by-timeout`. A silent peer (accepts,
    /// never writes a byte) is caught by `reqwest`'s whole-request
    /// `.timeout()`, not merely a connect timeout.
    #[tokio::test]
    async fn a_silent_peer_is_bound_by_the_timeout() {
        let endpoint = stand_in(Reply::Silent).await;
        let client = HttpHibpClient::new()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_millis(300));
        let outcome = tokio::time::timeout(Duration::from_secs(2), client.check("x"))
            .await
            .expect("must not hang past the outer bound -- the test's own safety net");
        assert_eq!(outcome, HibpCheckOutcome::Unavailable);
    }

    /// Same control, the other half of part 3's rule (§0): a peer that
    /// keeps sending (one byte every 50ms, never a complete response)
    /// must be caught by the same whole-request bound, not just a per-read
    /// one -- `reqwest`'s `.timeout()` is documented as the former.
    #[tokio::test]
    async fn a_dripping_peer_is_bound_by_the_timeout() {
        let endpoint = stand_in(Reply::Drip).await;
        let client = HttpHibpClient::new()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_millis(300));
        let outcome = tokio::time::timeout(Duration::from_secs(2), client.check("x"))
            .await
            .expect("must not hang past the outer bound -- the test's own safety net");
        assert_eq!(outcome, HibpCheckOutcome::Unavailable);
    }

    /// Evidence for the `hibp-no-redirect-guard` residual: today's client
    /// sets no redirect policy, so `reqwest`'s default (follow up to 10
    /// redirects, `reqwest::redirect::Policy::default()`) applies --
    /// unlike `egress.rs`'s federation client, which calls
    /// `.redirect(Policy::none())` for the identical threat shape (a
    /// hostile or compromised peer redirecting us). Observed, not
    /// inferred: the redirect target really is requested.
    #[tokio::test]
    async fn a_redirect_is_followed_not_refused() {
        let hits = Arc::new(AtomicUsize::new(0));
        let target = stand_in(Reply::CountHit(hits.clone())).await;
        let primary = stand_in(Reply::RedirectTo(format!("{target}/next"))).await;
        let client = HttpHibpClient::new()
            .with_endpoint(primary)
            .with_timeout(Duration::from_secs(2));
        let _ = client.check("x").await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a redirect's target must have been requested exactly once, \
             proving reqwest's default policy is in effect, unrefused"
        );
    }

    /// Closes the `hibp-non-success-status-not-distinguished` residual:
    /// `check` now reads the status code before handing the body to
    /// `parse_response` -- a 503 whose body matches no suffix line (a
    /// plausible shape for a real outage/rate-limit page) must yield
    /// `Unavailable`, not `NotBreached`.
    #[tokio::test]
    async fn a_503_with_a_body_yields_unavailable_not_not_breached() {
        let endpoint = stand_in(Reply::NonSuccessWithBody(503, "Service Unavailable\r\n")).await;
        let client = HttpHibpClient::new()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(2));
        let outcome = client.check("x").await;
        assert_eq!(
            outcome,
            HibpCheckOutcome::Unavailable,
            "a non-2xx response must never be read as a clean range response, \
             matched body or not"
        );
    }

    /// A 429 (rate-limited) with no parseable body must also read as
    /// `Unavailable`, not as a parse-error edge case that happens to
    /// land on `NotBreached` by accident.
    #[tokio::test]
    async fn a_429_with_no_body_yields_unavailable() {
        let endpoint = stand_in(Reply::NonSuccessWithBody(429, "")).await;
        let client = HttpHibpClient::new()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(2));
        let outcome = client.check("x").await;
        assert_eq!(outcome, HibpCheckOutcome::Unavailable);
    }

    /// Control: `hibp-only-prefix-leaves-the-host`. The candidate password
    /// and its full 40-char SHA-1 never appear on the wire -- only the
    /// path, which must be exactly the 5-char prefix. SHA-1 of
    /// "P@ssw0rd" is "21BD12DC183F740EE76F27B78EB39C8AD972A757" (the same
    /// fixture `parse_response_finds_match` uses), so the prefix is
    /// "21BD1".
    #[tokio::test]
    async fn only_the_five_character_prefix_is_sent() {
        let captured = Arc::new(Mutex::new(None));
        let endpoint = stand_in(Reply::CaptureRequestLine(captured.clone())).await;
        let client = HttpHibpClient::new()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(2));
        let _ = client.check("P@ssw0rd").await;

        let line = captured
            .lock()
            .expect("lock")
            .clone()
            .expect("a request must have been received");
        assert!(
            line.contains("GET /21BD1 HTTP/1.1"),
            "the request line must carry exactly the 5-char prefix, and nothing else in the \
             path (a `/21BD1` substring would also match a longer prefix starting the same \
             way): {line}"
        );
        assert!(
            !line.contains("P@ssw0rd"),
            "the password itself must never appear on the wire: {line}"
        );
        assert!(
            !line.contains("21BD12DC183F740EE76F27B78EB39C8AD972A757"),
            "the full 40-char hash must never appear on the wire: {line}"
        );
    }
}

/// Control: `hibp-hash-zeroized-on-every-return`. Like RFC 134's Tier-2
/// toggles (`r134_step1_egress_client.rs`'s own doc comment), whether a
/// stack-local `String` was actually zeroed before its drop leaves no
/// runtime trace a safe Rust test can observe -- the source is the only
/// place this can be checked. `hex` is created once `check` commits to
/// hashing (after the `client` is `None` early return) and must be
/// zeroized on each of its three exits: the request-send error, the
/// body-read error, and the success/parse path.
#[test]
fn hex_is_zeroized_on_every_path_that_creates_it() {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/authn/hibp.rs"))
        .expect("read hibp.rs");
    let count = source.matches("hex.zeroize()").count();
    assert_eq!(
        count, 4,
        "expected exactly 4 call sites (send-error, non-2xx status, \
         body-read-error, success) -- found {count}; `check`'s own shape \
         changed, so this test (and the claim it backs) must be re-read \
         against the new code"
    );
}
