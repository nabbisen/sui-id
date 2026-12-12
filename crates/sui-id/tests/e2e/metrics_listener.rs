//! RFC 006: `/metrics` is served on
//! `metrics_listen_addr`, and only there, when that setting is non-empty.
//!
//! `metrics_boundary.rs` and `metrics_session_validity.rs` cover the route
//! itself on the main listener. This file covers the placement decision
//! (`ServerConfig::metrics_placement`), the two routers it chooses between,
//! and -- through the real binary -- that the two listeners are actually
//! wired to the routers the design calls for, not swapped or unbound.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use sui_id::{AppState, build_metrics_router, build_router};
use sui_id_store::metrics::Metrics;
use tower::ServiceExt;

fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Enables metrics with `metrics_listen_addr` set -- its own listener, not
/// the main one. The address itself is never bound here -- these are
/// in-process router tests, exercising only the placement decision and
/// the two routers' own route tables.
fn enable_metrics_on_its_own_listener(state: &mut AppState) {
    let mut cfg = (*state.config).clone();
    cfg.server.metrics_enabled = true;
    cfg.server.metrics_listen_addr = "127.0.0.1:0".into();
    state.config = Arc::new(cfg);
    state.metrics = Some(Metrics::new().expect("metrics"));
}

async fn response(
    router: axum::Router,
    path: &str,
    headers: &[(header::HeaderName, String)],
) -> axum::response::Response {
    let mut builder = Request::builder().method(Method::GET).uri(path);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let req = builder.body(Body::empty()).expect("req");
    router.oneshot(req).await.expect("response")
}

async fn request(
    router: axum::Router,
    path: &str,
    headers: &[(header::HeaderName, String)],
) -> StatusCode {
    response(router, path, headers).await.status()
}

/// With `metrics_listen_addr` set, the main router never falls back to
/// serving `/metrics`, read with a valid token. A 401 here would mean the
/// route is still mounted, just unauthenticated -- the stronger assertion.
#[tokio::test]
async fn the_main_router_404s_with_a_valid_token_when_its_own_address_is_set() {
    let mut state = test_app();
    enable_metrics_on_its_own_listener(&mut state);

    let token = "the-correct-scrape-token";
    let hash = sha256_hex(token);
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(hash), chrono::Utc::now())
        .await
        .expect("set metrics token");

    let status = request(
        build_router(state.clone()),
        "/metrics",
        &[(header::AUTHORIZATION, format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The own router has `/metrics` and nothing else.
#[tokio::test]
async fn the_own_router_requires_a_credential_and_serves_nothing_else() {
    let mut state = test_app();
    enable_metrics_on_its_own_listener(&mut state);

    let token = "the-correct-scrape-token";
    let hash = sha256_hex(token);
    sui_id_store::commands::rotate_metrics_token(&state.db, Some(hash), chrono::Utc::now())
        .await
        .expect("set metrics token");

    assert_eq!(
        request(build_metrics_router(state.clone()), "/metrics", &[]).await,
        StatusCode::UNAUTHORIZED,
        "no credential"
    );
    let with_token = response(
        build_metrics_router(state.clone()),
        "/metrics",
        &[(header::AUTHORIZATION, format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(with_token.status(), StatusCode::OK, "the valid token");
    // The own router carries the same outer layers as the main router
    // (`with_common_layers`), not just its one route: would fail if the
    // own router were built without them.
    for name in [
        "x-frame-options",
        "x-content-type-options",
        "content-security-policy",
        "x-request-id",
    ] {
        assert!(
            with_token.headers().contains_key(name),
            "own router response missing {name}: {:?}",
            with_token.headers()
        );
    }
    for path in ["/", "/admin/login", "/.well-known/openid-configuration"] {
        assert_eq!(
            request(build_metrics_router(state.clone()), path, &[]).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

// ── The wiring, through the real binary ─────────────────────────────────
//
// `no_shared_e2e_ports.rs` requires every literal port in this tree to be
// written by at most one test -- two tests in the same file sharing one
// would race exactly like two different files would. Both tests below
// spawn a real process, so each gets its own, disjoint port pair:
// 18960/18961 for `the_wiring_...`, 18962/18963 for
// `an_occupied_own_address_stops_startup`. Each pair's ports are each
// written more than once within that one test (the config, then the
// requests or the occupying bind that exercise it) -- `no_shared_e2e_
// ports.rs`'s own `INTRA_FILE_REWRITE` carries all four, the same shape
// as its existing `o2a_cli_registry.rs` entry.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_sui-id");

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }
    fn db(&self) -> PathBuf {
        self.dir.path().join("t.sqlite")
    }
    fn key(&self) -> PathBuf {
        self.dir.path().join("t.key")
    }
    /// A config with metrics enabled and its own listener at
    /// `metrics_port` (the main listener at `main_port`). The sample
    /// config's `[server]` table already carries both keys, commented
    /// out, as `false` / `""`; uncommenting and setting them in place
    /// keeps everything in that one table -- a second `[server]` block
    /// would be a duplicate key, invalid TOML. Each of this file's two
    /// tests that spawn a real process calls this with its own, distinct
    /// port pair -- never written to a config literal in this function's
    /// own source, so a reader greeping for a bind address finds it at
    /// the call site, where it is one test's own choice.
    fn config(&self, main_port: u16, metrics_port: u16) -> PathBuf {
        let sample = Command::new(BIN)
            .args(["config", "sample"])
            .output()
            .expect("sample");
        let text = String::from_utf8(sample.stdout)
            .expect("utf8")
            .replace("./sui-id.sqlite", &self.db().display().to_string())
            .replace("./sui-id.key", &self.key().display().to_string())
            .replace("127.0.0.1:8801", &format!("127.0.0.1:{main_port}"))
            .replace("#metrics_enabled = false", "metrics_enabled = true")
            .replace(
                "#metrics_listen_addr = \"\"",
                &format!("metrics_listen_addr = \"127.0.0.1:{metrics_port}\""),
            );
        let path = self.dir.path().join("cfg.toml");
        std::fs::write(&path, text).expect("config");
        path
    }
    fn create(&self, cfg: &Path) {
        let out = Command::new(BIN)
            .args([
                "admin",
                "user",
                "unlock",
                "--username",
                "nobody",
                "--config",
            ])
            .arg(cfg)
            .output()
            .expect("run");
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert!(self.db().exists());
        assert!(self.key().exists());
    }
    /// `sui-id admin metrics-token rotate`: the token lives in the
    /// database, never the config file (RFC 006, Implemented:
    /// Configuration); this is the one supported way to set it on a
    /// database `create` just opened, before the real server does.
    fn rotate_metrics_token(&self, cfg: &Path) -> String {
        let out = Command::new(BIN)
            .args(["admin", "metrics-token", "rotate", "--config"])
            .arg(cfg)
            .output()
            .expect("run");
        assert!(out.status.success(), "{}", stderr_of(&out));
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        stdout
            .lines()
            .skip_while(|l| !l.contains("shown ONCE"))
            .nth(2)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| panic!("could not find the token in:\n{stdout}"))
            .to_string()
    }
}

fn stderr_of(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Kills the wrapped child on drop, including an unwind through a failed
/// `assert_eq!` -- `std::process::Child` does not do this itself, and a
/// test that panics before an explicit `kill()` would otherwise leave the
/// real server running, holding its port for every later run (this bit
/// while developing the mutation below: an earlier failed run's process
/// was still bound to 18960 for the next one, masking the mutation's own
/// failure behind "Address already in use").
struct KillOnDrop(std::process::Child);

impl std::ops::Deref for KillOnDrop {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for KillOnDrop {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn drain(mut pipe: impl Read + Send + 'static) -> std::sync::Arc<std::sync::Mutex<Vec<u8>>> {
    let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let shared = buf.clone();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => shared.lock().expect("lock").extend_from_slice(&chunk[..n]),
            }
        }
    });
    buf
}

/// Waits (hang-guarded, 180s, see `o2a_cli_registry.rs`'s own comment on
/// the bound) until `predicate` is true of the child's combined stdout,
/// panicking with both streams if the child exits first or times out.
fn wait_for(
    child: &mut std::process::Child,
    out_buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    err_buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    predicate: impl Fn(&str) -> bool,
) -> String {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            panic!(
                "sui-id exited early ({status:?}): stdout={} stderr={}",
                String::from_utf8_lossy(&out_buf.lock().expect("lock")),
                String::from_utf8_lossy(&err_buf.lock().expect("lock")),
            );
        }
        let out_text = String::from_utf8_lossy(&out_buf.lock().expect("lock")).into_owned();
        if predicate(&out_text) {
            return out_text;
        }
        if start.elapsed() > Duration::from_secs(180) {
            let err_text = String::from_utf8_lossy(&err_buf.lock().expect("lock")).into_owned();
            let _ = child.kill();
            panic!("sui-id never satisfied the predicate: stdout={out_text} stderr={err_text}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Against one running process: the own address answers, the main one
/// answers 404 even with a valid token, and both stop on the same
/// signal. (An occupied own address is a separate scenario below -- it
/// must never reach this point.)
///
/// Would fail if the own listener were never bound, or if it served the
/// main router instead of its own: the main-listener assertion would see
/// 200 or 401 (still mounted) instead of 404, and the own-listener
/// assertions would see every main-router route answer instead of 404.
#[tokio::test]
async fn the_wiring_serves_each_router_on_its_own_address_and_stops_both_on_signal() {
    let home = Home::new();
    let cfg = home.config(18960, 18961);
    home.create(&cfg);
    let token = home.rotate_metrics_token(&cfg);

    let mut child = KillOnDrop(
        Command::new(BIN)
            .arg("serve")
            .arg("--config")
            .arg(&cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn"),
    );
    let out_buf = drain(child.stdout.take().expect("stdout"));
    let err_buf = drain(child.stderr.take().expect("stderr"));

    wait_for(&mut child, &out_buf, &err_buf, |out| {
        out.contains("sui-id listening") && out.contains("/metrics listening")
    });

    let client = reqwest::Client::new();

    // The main listener never falls back, even with the real token.
    let main_with_token = client
        .get("http://127.0.0.1:18960/metrics")
        .bearer_auth(&token)
        .send()
        .await
        .expect("main request");
    assert_eq!(main_with_token.status(), reqwest::StatusCode::NOT_FOUND);

    // The own listener serves /metrics, and nothing else.
    let own_no_cred = client
        .get("http://127.0.0.1:18961/metrics")
        .send()
        .await
        .expect("own request, no credential");
    assert_eq!(own_no_cred.status(), reqwest::StatusCode::UNAUTHORIZED);

    let own_with_token = client
        .get("http://127.0.0.1:18961/metrics")
        .bearer_auth(&token)
        .send()
        .await
        .expect("own request, with token");
    assert_eq!(own_with_token.status(), reqwest::StatusCode::OK);

    for path in ["/", "/admin/login", "/.well-known/openid-configuration"] {
        let r = client
            .get(format!("http://127.0.0.1:18961{path}"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("own listener, {path}: {e}"));
        assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
    }

    // One SIGTERM stops both listeners; the process exits 0, promptly.
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let sent = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM");
        assert!(sent.success(), "kill -TERM must itself succeed");

        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().expect("wait") {
                assert!(
                    status.success(),
                    "sui-id must exit 0 on SIGTERM: {status:?}"
                );
                break;
            }
            if start.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                panic!("sui-id did not exit within 30s of SIGTERM");
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Both listeners actually stopped, not just the process accepting
        // the signal: a connection attempt to either address now fails.
        assert!(
            std::net::TcpStream::connect("127.0.0.1:18960").is_err(),
            "the main listener must have stopped"
        );
        assert!(
            std::net::TcpStream::connect("127.0.0.1:18961").is_err(),
            "the own listener must have stopped"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
}

/// An occupied own address stops startup. Its own port pair (18962,
/// 18963), distinct from the wiring test's (18960, 18961) above -- both
/// spawn a real process, so sharing a port would race under parallel
/// test execution, the exact bug `no_shared_e2e_ports.rs` exists to
/// catch. 18963 is occupied directly, via the tuple form, not a second
/// `"127.0.0.1:18963"` literal.
#[tokio::test]
async fn an_occupied_own_address_stops_startup() {
    let occupying = std::net::TcpListener::bind(("127.0.0.1", 18963u16)).expect("occupy 18963");

    let home = Home::new();
    let cfg = home.config(18962, 18963);
    home.create(&cfg);

    let out = Command::new(BIN)
        .arg("serve")
        .arg("--config")
        .arg(&cfg)
        .output()
        .expect("run");
    assert!(!out.status.success(), "must not start: {out:?}");
    let err = stderr_of(&out);
    assert!(
        err.contains("binding server.metrics_listen_addr"),
        "the error must name the setting, not just the address: {err}"
    );
    assert!(err.contains("18963"), "{err}");

    drop(occupying);
}
