//! Lightweight Prometheus-compatible metrics. Built in-house to avoid an
//! extra dependency for what amounts to a few counters.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock, RwLock,
    },
    time::Instant,
};

use axum::{
    body::Body,
    extract::Request,
    http::{header, Response},
    middleware::Next,
};

/// Label pair (endpoint, status code) keyed into the counter map.
type CounterKey = (String, u16);

struct Registry {
    requests_total: HashMap<CounterKey, AtomicU64>,
    duration_ms_sum: HashMap<String, AtomicU64>,
    duration_ms_count: HashMap<String, AtomicU64>,
}

impl Registry {
    fn new() -> Self {
        Self {
            requests_total: HashMap::new(),
            duration_ms_sum: HashMap::new(),
            duration_ms_count: HashMap::new(),
        }
    }
}

fn registry() -> &'static RwLock<Registry> {
    static R: OnceLock<RwLock<Registry>> = OnceLock::new();
    R.get_or_init(|| RwLock::new(Registry::new()))
}

/// Normalise a request path into a low-cardinality label. Query strings
/// and unknown paths are collapsed so the metric space stays bounded.
fn label_for_path(p: &str) -> &'static str {
    match p {
        "/api/info" => "/api/info",
        "/api/register" => "/api/register",
        "/api/fresh" => "/api/fresh",
        "/api/payload" => "/api/payload",
        "/api/script" => "/api/script",
        "/api/report" => "/api/report",
        "/metrics" => "/metrics",
        _ => "other",
    }
}

fn bump_counter(key: CounterKey) {
    // Fast path: read lock + existing entry.
    {
        let reg = registry().read().unwrap();
        if let Some(c) = reg.requests_total.get(&key) {
            c.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    // Slow path: insert.
    let mut reg = registry().write().unwrap();
    reg.requests_total
        .entry(key)
        .or_insert_with(|| AtomicU64::new(0))
        .fetch_add(1, Ordering::Relaxed);
}

fn observe_duration(endpoint: &str, ms: u64) {
    {
        let reg = registry().read().unwrap();
        if let (Some(sum), Some(count)) = (
            reg.duration_ms_sum.get(endpoint),
            reg.duration_ms_count.get(endpoint),
        ) {
            sum.fetch_add(ms, Ordering::Relaxed);
            count.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let mut reg = registry().write().unwrap();
    reg.duration_ms_sum
        .entry(endpoint.to_string())
        .or_insert_with(|| AtomicU64::new(0))
        .fetch_add(ms, Ordering::Relaxed);
    reg.duration_ms_count
        .entry(endpoint.to_string())
        .or_insert_with(|| AtomicU64::new(0))
        .fetch_add(1, Ordering::Relaxed);
}

/// Axum middleware that records per-request counters and latency, and
/// appends an audit_log row. Audit writes are best-effort — failures are
/// logged but never propagate to the client response.
pub async fn track_request(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: Request,
    next: Next,
) -> Response<Body> {
    let endpoint = label_for_path(req.uri().path());
    let endpoint_owned = endpoint.to_string();
    let start = Instant::now();
    let resp = next.run(req).await;
    let ms = start.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    bump_counter((endpoint.to_string(), status));
    observe_duration(endpoint, ms);

    // Skip audit rows for metrics scrape to keep the table useful.
    if endpoint != "/metrics" && endpoint != "other" {
        let ip = addr.ip().to_string();
        let pool = state.db.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::db::audit::record(
                &pool,
                None,
                &endpoint_owned,
                &ip,
                status,
                None,
            )
            .await
            {
                tracing::warn!(error = ?e, "audit write failed");
            }
        });
    }

    resp
}

/// GET /metrics — Prometheus text exposition.
pub async fn get_metrics() -> Response<Body> {
    let reg = registry().read().unwrap();
    let mut out = String::with_capacity(1024);

    out.push_str("# HELP fresh_requests_total Total HTTP requests by endpoint and status.\n");
    out.push_str("# TYPE fresh_requests_total counter\n");
    for ((endpoint, status), v) in reg.requests_total.iter() {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "fresh_requests_total{{endpoint=\"{endpoint}\",status=\"{status}\"}} {}",
            v.load(Ordering::Relaxed)
        );
    }

    out.push_str("# HELP fresh_request_duration_ms_sum Sum of request durations (ms) per endpoint.\n");
    out.push_str("# TYPE fresh_request_duration_ms_sum counter\n");
    for (endpoint, v) in reg.duration_ms_sum.iter() {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "fresh_request_duration_ms_sum{{endpoint=\"{endpoint}\"}} {}",
            v.load(Ordering::Relaxed)
        );
    }

    out.push_str("# HELP fresh_request_duration_ms_count Number of requests with recorded duration per endpoint.\n");
    out.push_str("# TYPE fresh_request_duration_ms_count counter\n");
    for (endpoint, v) in reg.duration_ms_count.iter() {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "fresh_request_duration_ms_count{{endpoint=\"{endpoint}\"}} {}",
            v.load(Ordering::Relaxed)
        );
    }

    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
        .body(Body::from(out))
        .unwrap()
}
