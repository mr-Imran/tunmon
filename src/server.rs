use crate::model::{Snapshot, Verdict};
use crate::monitor::Shared;
use crate::store::Store;
use crate::util;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
pub struct App {
    pub shared: Shared,
    pub traffic: crate::traffic::SharedTraffic,
    /// When the traffic view was last asked for; the sampler slows down
    /// while nobody is looking.
    pub watched: Arc<std::sync::atomic::AtomicU64>,
    pub store: Arc<Store>,
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("../assets/dashboard.html")) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/history", get(history))
        .route("/api/traffic", get(traffic))
        .route("/api/site", get(site))
        .route("/icon.svg", get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml")], crate::gui::ICON_SVG) }))
        .route("/metrics", get(metrics))
        .with_state(app)
}

fn snapshot(app: &App) -> Arc<Snapshot> {
    app.shared.read().unwrap_or_else(|e| e.into_inner()).clone()
}

async fn status(State(app): State<App>) -> Json<Snapshot> {
    Json(snapshot(&app).as_ref().clone())
}

async fn traffic(State(app): State<App>) -> Json<crate::traffic::TrafficView> {
    app.watched.store(util::now(), std::sync::atomic::Ordering::Relaxed);
    Json(app.traffic.read().unwrap_or_else(|e| e.into_inner()).as_ref().clone())
}

#[derive(Deserialize)]
struct SiteQuery {
    host: String,
}

/// Everything the detail view shows about one site beyond its latest
/// check: a day of history in 15-minute slices, totals, and its events.
async fn site(State(app): State<App>, Query(q): Query<SiteQuery>) -> impl IntoResponse {
    const SLICES: u64 = 96;
    let now = util::now();
    let since = now.saturating_sub(86_400);
    let buckets = match app.store.site_buckets(&q.host, since, now, SLICES) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let checks: u64 = buckets.iter().map(|b| b.checks).sum();
    let failed: u64 = buckets.iter().map(|b| b.failed).sum();
    let timed: Vec<&crate::store::Bucket> = buckets.iter().filter(|b| b.avg_ms.is_some()).collect();
    let weight: u64 = timed.iter().map(|b| b.checks).sum();
    let avg_ms =
        (weight > 0).then(|| timed.iter().map(|b| b.avg_ms.unwrap_or(0.0) * b.checks as f64).sum::<f64>() / weight as f64);
    Json(serde_json::json!({
        "host": q.host,
        "since": since,
        "now": now,
        "slice_secs": 86_400 / SLICES,
        "buckets": buckets,
        "stats": {
            "checks": checks,
            "failed": failed,
            "avg_ms": avg_ms,
            "min_ms": buckets.iter().filter_map(|b| b.min_ms).min(),
            "max_ms": buckets.iter().filter_map(|b| b.max_ms).max(),
        },
        "events": app.store.events_for(&q.host, 12).unwrap_or_default(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<u32>,
}

async fn events(State(app): State<App>, Query(q): Query<EventsQuery>) -> impl IntoResponse {
    match app.store.recent_events(q.limit.unwrap_or(50).min(500)) {
        Ok(e) => Json(e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    host: String,
    hours: Option<u64>,
}

async fn history(State(app): State<App>, Query(q): Query<HistoryQuery>) -> impl IntoResponse {
    let since = util::now().saturating_sub(q.hours.unwrap_or(24).min(24 * 60) * 3600);
    match app.store.history(&q.host, since) {
        Ok(rows) => {
            let points: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|(ts, verdict, latency)| serde_json::json!({ "ts": ts, "verdict": verdict, "latency_ms": latency }))
                .collect();
            Json(points).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ")
}

pub fn prometheus(snap: &Snapshot) -> String {
    let mut out = String::new();
    let mut typed = |name: &str, kind: &str, help: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
            for l in lines {
                out.push_str(&l);
                out.push('\n');
            }
        }
    };
    let conn = |c: &crate::model::Connector| format!("connector=\"{}\",provider=\"{}\"", label(&c.key), label(&c.provider));
    let counter = |c: &crate::model::Connector, name: &str, v: Option<u64>| v.map(|v| format!("{name}{{{}}} {v}", conn(c)));
    let traffic = |pick: fn(&crate::model::Counters) -> Option<u64>, name: &str| -> Vec<String> {
        snap.connectors.iter().filter_map(|c| counter(c, name, c.traffic.as_ref().and_then(pick))).collect()
    };
    typed(
        "tunmon_connector_received_bytes_total",
        "counter",
        "Bytes received from the edge since the connector started.",
        traffic(|t| t.rx_bytes, "tunmon_connector_received_bytes_total"),
    );
    typed(
        "tunmon_connector_sent_bytes_total",
        "counter",
        "Bytes sent to the edge since the connector started.",
        traffic(|t| t.tx_bytes, "tunmon_connector_sent_bytes_total"),
    );
    typed(
        "tunmon_connector_requests_total",
        "counter",
        "Requests proxied since the connector started.",
        traffic(|t| Some(t.requests), "tunmon_connector_requests_total"),
    );
    typed(
        "tunmon_connector_request_errors_total",
        "counter",
        "Requests that failed at the origin since the connector started.",
        traffic(|t| Some(t.errors), "tunmon_connector_request_errors_total"),
    );
    let mut family = |name: &str, help: &str, lines: Vec<String>| typed(name, "gauge", help, lines);
    let host =
        |h: &crate::model::HostStatus| format!("host=\"{}\",provider=\"{}\"", label(&h.report.id), label(&h.report.provider));

    family(
        "tunmon_host_up",
        "1 unless the hostname is down.",
        snap.hosts.iter().map(|h| format!("tunmon_host_up{{{}}} {}", host(h), u8::from(h.state != Verdict::Down))).collect(),
    );
    family(
        "tunmon_host_state",
        "0 healthy, 1 degraded, 2 down, -1 unknown.",
        snap.hosts
            .iter()
            .map(|h| {
                let v = match h.state {
                    Verdict::Healthy => 0,
                    Verdict::Degraded => 1,
                    Verdict::Down => 2,
                    Verdict::Unknown => -1,
                };
                format!("tunmon_host_state{{{},cause=\"{}\"}} {v}", host(h), label(&h.report.cause))
            })
            .collect(),
    );
    family(
        "tunmon_host_latency_ms",
        "Time for a full request through the tunnel.",
        snap.hosts
            .iter()
            .filter_map(|h| h.report.latency_ms.map(|v| format!("tunmon_host_latency_ms{{{}}} {v}", host(h))))
            .collect(),
    );
    family(
        "tunmon_host_http_status",
        "HTTP status seen on the public hostname.",
        snap.hosts
            .iter()
            .filter_map(|h| h.report.http_status.map(|v| format!("tunmon_host_http_status{{{}}} {v}", host(h))))
            .collect(),
    );
    family(
        "tunmon_host_cert_days_left",
        "Days until the public certificate expires.",
        snap.hosts
            .iter()
            .filter_map(|h| h.report.cert_days_left.map(|v| format!("tunmon_host_cert_days_left{{{}}} {v}", host(h))))
            .collect(),
    );
    family(
        "tunmon_connector_running",
        "1 when the tunnel client process is running.",
        snap.connectors
            .iter()
            .map(|c| {
                format!(
                    "tunmon_connector_running{{connector=\"{}\",provider=\"{}\"}} {}",
                    label(&c.key),
                    label(&c.provider),
                    u8::from(c.running)
                )
            })
            .collect(),
    );
    family(
        "tunmon_connector_edge_connections",
        "Connections the tunnel client holds to the edge.",
        snap.connectors
            .iter()
            .filter_map(|c| {
                c.ready_connections.map(|n| {
                    format!(
                        "tunmon_connector_edge_connections{{connector=\"{}\",provider=\"{}\"}} {n}",
                        label(&c.key),
                        label(&c.provider)
                    )
                })
            })
            .collect(),
    );
    family(
        "tunmon_last_check_timestamp_seconds",
        "When the last round finished.",
        vec![format!("tunmon_last_check_timestamp_seconds {}", snap.generated_at)],
    );
    out
}

async fn metrics(State(app): State<App>) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], prometheus(&snapshot(&app)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Connector, HostStatus, Report};

    #[test]
    fn prometheus_text() {
        let report = Report {
            id: "a.example.com".into(),
            hostname: "a.example.com".into(),
            service: "http://localhost:1".into(),
            provider: "cloudflared".into(),
            connector_key: None,
            source: "discovered".into(),
            verdict: Verdict::Down,
            cause: "origin_down".into(),
            summary: "x".into(),
            hint: None,
            steps: vec![],
            http_status: Some(502),
            latency_ms: Some(90),
            origin_status: None,
            cert_days_left: Some(60),
            cert_issuer: None,
            ips: vec![],
            checked_at: 5,
        };
        let snap = Snapshot {
            generated_at: 5,
            interval_secs: 30,
            connectors: vec![Connector {
                provider: "cloudflared".into(),
                key: "t1".into(),
                running: true,
                ready_connections: Some(4),
                traffic: Some(crate::model::Counters {
                    rx_bytes: Some(1000),
                    tx_bytes: None,
                    requests: 7,
                    errors: 1,
                    active_requests: 0,
                }),
                ..Default::default()
            }],
            hosts: vec![HostStatus { report, state: Verdict::Down, since: 1, uptime_24h: None, timeline: vec![] }],
        };
        let text = prometheus(&snap);
        assert!(text.contains("tunmon_host_up{host=\"a.example.com\",provider=\"cloudflared\"} 0\n"));
        assert!(text.contains("tunmon_host_state{host=\"a.example.com\",provider=\"cloudflared\",cause=\"origin_down\"} 2\n"));
        assert!(text.contains("tunmon_host_http_status{host=\"a.example.com\",provider=\"cloudflared\"} 502\n"));
        assert!(text.contains("tunmon_connector_edge_connections{connector=\"t1\",provider=\"cloudflared\"} 4\n"));
        assert!(text.contains("# TYPE tunmon_host_up gauge\n"));
        assert!(text.contains("# TYPE tunmon_connector_received_bytes_total counter\n"));
        assert!(text.contains("tunmon_connector_received_bytes_total{connector=\"t1\",provider=\"cloudflared\"} 1000\n"));
        assert!(!text.contains("tunmon_connector_sent_bytes_total"), "unknown byte counts are left out");
        assert!(text.contains("tunmon_connector_requests_total{connector=\"t1\",provider=\"cloudflared\"} 7\n"));
        assert_eq!(label("a\"b\\c"), "a\\\"b\\\\c");
    }
}
