//! Request-id middleware (v0.12.0).
//!
//! Part of the integration test binary; helpers come from
//! [`super::common`].

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use sui_id::build_router;

use super::common::*;
use tower::ServiceExt;

// ---------- request-id middleware (v0.12.0) ----------

#[tokio::test]
async fn response_carries_a_generated_x_request_id_when_caller_omits_one() {
    let state = test_app();
    let router = build_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("healthz");
    let id = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id missing");
    // UUIDv4 is 36 characters with dashes.
    assert_eq!(id.len(), 36, "got: {id}");
    assert!(id.matches('-').count() == 4);
}

#[tokio::test]
async fn caller_supplied_x_request_id_is_echoed_back() {
    let state = test_app();
    let router = build_router(state);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("X-Request-Id", "client-trace-abc123")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("healthz");
    assert_eq!(
        resp.headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("client-trace-abc123")
    );
}

#[tokio::test]
async fn caller_supplied_x_request_id_thats_too_long_is_replaced() {
    let state = test_app();
    let router = build_router(state);
    // 100 bytes — well over our MAX_LEN of 64. Middleware should
    // discard and generate a UUID instead. (We use only safe chars
    // here to isolate the length check from the alphabet check;
    // some unsafe bytes are pre-rejected by the http crate before
    // they reach our code, which is the right kind of defence in
    // depth but not what this test is exercising.)
    let long_id = "a".repeat(100);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("X-Request-Id", long_id.clone())
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("healthz");
    let id = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id missing");
    assert_ne!(id, long_id, "long id should have been replaced");
    assert_eq!(id.len(), 36, "should be a UUID; got: {id}");
}

#[tokio::test]
async fn caller_supplied_x_request_id_with_unsafe_chars_is_replaced() {
    let state = test_app();
    let router = build_router(state);
    // Space is in the http-permitted range but in our reject set.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("X-Request-Id", "has spaces in it")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("healthz");
    let id = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id missing");
    assert!(!id.contains(' '));
    assert_eq!(id.len(), 36);
}

// ---------- RFC 109: one request has one ID ----------
//
// R1-R3 hold what RFC 109 §4 requires. R1 and R2 use a small router of
// their own — just [`sui_id::request_id::middleware`] over a
// test-only handler — so the overlap and the await points are under
// the test's own control rather than left to an incidental delay
// somewhere in real business logic. R3 drives the real app, since it
// is specifically about the paths that build a response (an error
// page, a JSON body) rather than about the middleware alone.

/// A handler that will not proceed past the barrier until a second
/// request has also reached it — overlap forced, not left to chance.
async fn r1_slow(
    axum::extract::State(barrier): axum::extract::State<std::sync::Arc<tokio::sync::Barrier>>,
) -> &'static str {
    barrier.wait().await;
    tracing::info!("handler midpoint");
    "ok"
}

fn r1_router() -> axum::Router {
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    axum::Router::new()
        .route("/slow", axum::routing::get(r1_slow))
        .with_state(barrier)
        .layer(axum::middleware::from_fn(sui_id::request_id::middleware))
}

#[tokio::test]
async fn r1_requests_forced_to_overlap_each_line_carries_exactly_one_id_and_its_own() {
    let router = r1_router();
    let captured = Captured::install();

    let req_a = Request::builder()
        .method(Method::GET)
        .uri("/slow")
        .header("X-Request-Id", "r1-request-aaaa")
        .body(Body::empty())
        .expect("req a");
    let req_b = Request::builder()
        .method(Method::GET)
        .uri("/slow")
        .header("X-Request-Id", "r1-request-bbbb")
        .body(Body::empty())
        .expect("req b");

    // Both requests reach the barrier — proving they really did
    // overlap — before either is allowed to log its own midpoint line
    // or return.
    let (resp_a, resp_b) =
        tokio::join!(router.clone().oneshot(req_a), router.clone().oneshot(req_b));
    let resp_a = resp_a.expect("a");
    let resp_b = resp_b.expect("b");
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(resp_b.status(), StatusCode::OK);
    assert_eq!(
        resp_a.headers().get("x-request-id").unwrap(),
        "r1-request-aaaa"
    );
    assert_eq!(
        resp_b.headers().get("x-request-id").unwrap(),
        "r1-request-bbbb"
    );

    let logged = captured.contents();
    let midpoints: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("handler midpoint"))
        .collect();
    assert_eq!(
        midpoints.len(),
        2,
        "one midpoint line per request:\n{logged}"
    );
    for line in &midpoints {
        let has_a = line.contains("r1-request-aaaa");
        let has_b = line.contains("r1-request-bbbb");
        assert!(
            has_a ^ has_b,
            "a midpoint line must carry exactly one request's own id, not both or neither: {line}"
        );
    }
    // RFC 109 closure, R1: the checks above ask only whether each line
    // names one request or the other -- never whether the two lines
    // name *different* ones. A middleware that logged both requests
    // under the first one's id would satisfy every assertion above,
    // and an operator would then follow someone else's request.
    for id in ["r1-request-aaaa", "r1-request-bbbb"] {
        assert_eq!(
            midpoints.iter().filter(|l| l.contains(id)).count(),
            1,
            "one midpoint line for {id}: {logged}"
        );
    }
    assert!(
        !logged
            .lines()
            .any(|l| l.contains("r1-request-aaaa") && l.contains("r1-request-bbbb")),
        "no line may name both overlapping requests:\n{logged}"
    );
}

/// A handler that logs once before an await and once after — proving
/// the id survives the await, not just the synchronous part of the
/// handler that ran before it.
async fn r2_after_await(
    axum::extract::State(barrier): axum::extract::State<std::sync::Arc<tokio::sync::Barrier>>,
) -> &'static str {
    tracing::info!("before the await");
    barrier.wait().await;
    tracing::info!("after the await");
    "ok"
}

#[tokio::test]
async fn r2_a_line_written_after_an_await_carries_the_id() {
    // RFC 109 closure: a barrier of one party releases the instant the
    // handler calls `.wait()` -- it never really suspends the task, so
    // this test could not have told "the id survives a real await" from
    // "the id survives two synchronous log lines." A second party, held
    // by the probe below until the handler's pre-await line is visible
    // and its post-await line is not, proves the suspension happened.
    // It fails when the span covers only what runs before the first
    // suspension. A guard held across the await does not fail it, since
    // on one thread the guard stays entered: `r1_…` above catches that.
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let router = axum::Router::new()
        .route("/after-await", axum::routing::get(r2_after_await))
        .with_state(barrier.clone())
        .layer(axum::middleware::from_fn(sui_id::request_id::middleware));
    let captured = Captured::install();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/after-await")
        .header("X-Request-Id", "r2-after-await-id")
        .body(Body::empty())
        .expect("req");

    let probe = async {
        let mut seen = false;
        for _ in 0..10_000 {
            let lines = captured.lines_for("r2-after-await-id");
            if lines.iter().any(|l| l.contains("before the await")) {
                assert!(
                    !lines.iter().any(|l| l.contains("after the await")),
                    "the handler must still be suspended at the barrier once its \
                     pre-await line appears, or the await never really yielded:\n{}",
                    lines.join("\n")
                );
                seen = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(seen, "the handler never logged its pre-await line");
        barrier.wait().await;
    };

    let (resp, ()) = tokio::join!(router.oneshot(req), probe);
    let resp = resp.expect("after-await");
    assert_eq!(resp.status(), StatusCode::OK);

    let logged = captured.lines_for("r2-after-await-id").join("\n");
    assert!(
        logged
            .lines()
            .any(|l| l.contains("before the await") && l.contains("r2-after-await-id")),
        "the line before the await carries the id:\n{logged}"
    );
    assert!(
        logged
            .lines()
            .any(|l| l.contains("after the await") && l.contains("r2-after-await-id")),
        "the line after the await also carries the id:\n{logged}"
    );
}

/// A handler whose own DB query logs from inside the closure that
/// actually runs on the `spawn_blocking` worker thread, not on the
/// async worker thread the handler itself started on.
async fn r2_store_query(
    axum::extract::State(state): axum::extract::State<sui_id::AppState>,
) -> &'static str {
    state
        .db
        .with_conn(|_conn| {
            tracing::info!("inside the store query");
            Ok(())
        })
        .await
        .expect("query");
    "ok"
}

#[tokio::test]
async fn r2_a_line_written_from_inside_a_store_query_carries_the_id() {
    let state = test_app();
    let router = axum::Router::new()
        .route("/store-query", axum::routing::get(r2_store_query))
        .with_state(state)
        .layer(axum::middleware::from_fn(sui_id::request_id::middleware));
    let captured = Captured::install();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/store-query")
        .header("X-Request-Id", "r2-store-query-id")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("store-query");
    assert_eq!(resp.status(), StatusCode::OK);

    let logged = captured.lines_for("r2-store-query-id").join("\n");
    assert!(
        logged.lines().any(|l| l.contains("inside the store query")),
        "the line from inside the spawn_blocking closure carries the id:\n{logged}"
    );
}

/// For each of an HTML error page, an unmatched address and a JSON
/// error, with an incoming id and without one: the body, the
/// `X-Request-Id` header and the log line all agree, and never on a
/// second, freshly-minted id (RFC 109 D2).
#[tokio::test]
async fn r3_html_error_json_error_and_unmatched_address_all_agree_on_one_id() {
    let state = test_app();
    enable_smtp(&state).await;

    async fn run(state: &sui_id::AppState, req: Request<Body>) -> (StatusCode, String, String) {
        let resp = build_router(state.clone())
            .oneshot(req)
            .await
            .expect("resp");
        let status = resp.status();
        let rid = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("every response carries X-Request-Id")
            .to_owned();
        let body = String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned();
        (status, body, rid)
    }

    fn with_id(
        mut builder: axum::http::request::Builder,
        incoming_id: Option<&str>,
    ) -> axum::http::request::Builder {
        if let Some(id) = incoming_id {
            builder = builder.header("X-Request-Id", id);
        }
        builder
    }

    for incoming in [Some("r3-incoming-id"), None] {
        let captured = Captured::install();

        // An HTML error page: a real `HttpError::html(...)` response
        // (a forgot-password POST whose CSRF token doesn't match any
        // cookie at all), not axum's own bare 404.
        let req = with_id(
            Request::builder()
                .method(Method::POST)
                .uri("/forgot-password")
                .header(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                ),
            incoming,
        )
        .body(Body::from(
            "_csrf=no-such-csrf-token&email=nobody%40example.com",
        ))
        .expect("req");
        let (status, body, rid) = run(&state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        if let Some(id) = incoming {
            assert_eq!(rid, id, "the incoming id is echoed back");
        }
        assert!(
            body.contains(&rid),
            "the HTML error page shows its own request's id:\n{body}"
        );
        let logged = captured.lines_for(&rid).join("\n");
        assert!(
            logged.contains("request failed"),
            "the log carries this request's id on the 'request failed' line:\n{logged}"
        );

        // An unmatched address: no route matches at all, so
        // `error_locale`'s own fallback renders the page — the one
        // path that used to mint a fresh id of its own.
        let req = with_id(
            Request::builder()
                .method(Method::GET)
                .uri("/no-such-route-anywhere"),
            incoming,
        )
        .body(Body::empty())
        .expect("req");
        let (status, body, rid) = run(&state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        if let Some(id) = incoming {
            assert_eq!(rid, id, "the incoming id is echoed back");
        }
        assert!(
            body.contains(&rid),
            "the unmatched-address page shows its own request's id, not a second one:\n{body}"
        );
        let logged = captured.lines_for(&rid).join("\n");
        assert!(
            logged.contains("request completed") && logged.contains("status=404"),
            "the log carries this request's id on its 404:\n{logged}"
        );

        // A JSON error: `/oauth2/userinfo` with no bearer token at all.
        let req = with_id(
            Request::builder()
                .method(Method::GET)
                .uri("/oauth2/userinfo"),
            incoming,
        )
        .body(Body::empty())
        .expect("req");
        let (status, body, rid) = run(&state, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        if let Some(id) = incoming {
            assert_eq!(rid, id, "the incoming id is echoed back");
        }
        assert!(
            body.contains(&format!("\"request_id\":\"{rid}\"")),
            "the JSON error body's own request_id field matches the header, not a second id:\n{body}"
        );
        let logged = captured.lines_for(&rid).join("\n");
        assert!(
            logged.contains("request failed"),
            "the log carries this request's id on the 'request failed' line:\n{logged}"
        );
    }
}

/// `request_id::middleware`'s own "request received"/"request
/// completed" lines carry the id regardless of how `TraceLayer` is
/// positioned relative to it — both spans nest around those lines
/// either way, so that pair alone would not catch the id layer moving
/// back inside `TraceLayer`. `tower_http`'s own `on_request`/
/// `on_response` lines are the ones that only carry the id when the
/// id layer sits outside `TraceLayer` (RFC 109 D1's layering note in
/// `router.rs`) -- check those specifically.
#[tokio::test]
async fn trace_layers_own_lines_carry_the_id_because_it_sits_outside_trace_layer() {
    let mut state = test_app();
    let mut config = (*state.config).clone();
    config.log.access_log = true;
    state.config = std::sync::Arc::new(config);
    let captured = Captured::install();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header("X-Request-Id", "trace-layer-own-line-id")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);

    let logged = captured.lines_for("trace-layer-own-line-id").join("\n");
    let trace_http_lines: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("tower_http::trace::on_request"))
        .collect();
    assert!(
        !trace_http_lines.is_empty(),
        "tower_http's own on_request line must be among this request's own lines:\n{logged}"
    );
}

/// `TraceLayer`'s
/// span records the request's path, never its query string -- a
/// marker placed only in the query must never reach any log line,
/// while the layer's own line is still present.
#[tokio::test]
async fn the_request_span_records_the_path_never_the_query() {
    let mut state = test_app();
    let mut config = (*state.config).clone();
    config.log.access_log = true;
    state.config = std::sync::Arc::new(config);
    let captured = Captured::install();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/reset-password?token=held-finding-marker-abc123")
        .header("X-Request-Id", "held-finding-query-id")
        .body(Body::empty())
        .expect("req");
    let resp = build_router(state.clone())
        .oneshot(req)
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);

    let logged = captured.lines_for("held-finding-query-id").join("\n");
    assert!(
        !logged.contains("held-finding-marker-abc123"),
        "a query-string marker must never reach any log line:\n{logged}"
    );
    assert!(
        logged.contains("path=/reset-password"),
        "the layer's own line, with the path, must still be present:\n{logged}"
    );
}

/// The same as `r2_a_line_written_from_inside_a_store_query_carries_the_id`
/// for the store's other two ways onto a blocking thread.
#[tokio::test]
async fn r2_a_line_written_from_inside_a_store_transaction_carries_the_id() {
    async fn both(
        axum::extract::State(state): axum::extract::State<sui_id::AppState>,
    ) -> &'static str {
        state
            .db
            .with_tx(|_tx| {
                tracing::info!("inside the transaction");
                Ok(())
            })
            .await
            .expect("transaction");
        state
            .db
            .with_tx_immediate(|_tx| {
                tracing::info!("inside the immediate transaction");
                Ok(())
            })
            .await
            .expect("immediate transaction");
        "ok"
    }
    let router = axum::Router::new()
        .route("/store-transactions", axum::routing::get(both))
        .with_state(test_app())
        .layer(axum::middleware::from_fn(sui_id::request_id::middleware));
    let captured = Captured::install();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/store-transactions")
        .header("X-Request-Id", "r2-store-transactions-id")
        .body(Body::empty())
        .expect("req");
    let resp = router.oneshot(req).await.expect("store-transactions");
    assert_eq!(resp.status(), StatusCode::OK);

    let logged = captured.lines_for("r2-store-transactions-id").join("\n");
    for line in ["inside the transaction", "inside the immediate transaction"] {
        assert!(
            logged.contains(line),
            "no line {line:?} with the id:\n{logged}"
        );
    }
}
