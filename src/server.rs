use crate::config::Config;
use crate::model::{Snapshot, Verdict};
use crate::monitor::Shared;
use crate::store::Store;
use crate::update::UpdateInfo;
use crate::util;
use axum::extract::{Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

/// Requests from the dashboard to the monitor loop.
#[derive(Debug)]
pub enum Ctl {
    /// Re-read the config file and rebuild the checkers.
    Reload,
    /// Run a round of checks now.
    Kick,
    /// Replace this process with the program at this path.
    Restart(PathBuf),
}

#[derive(Clone)]
pub struct App {
    pub ctl: tokio::sync::mpsc::Sender<Ctl>,
    pub config: Arc<RwLock<Arc<Config>>>,
    pub config_path: PathBuf,
    pub update: Arc<RwLock<UpdateInfo>>,
    pub resources: crate::resources::SharedResources,
    /// Running inside `tunmon gui` rather than as a service: it cannot
    /// restart itself without closing the window.
    pub embedded: bool,
    pub shared: Shared,
    pub traffic: crate::traffic::SharedTraffic,
    /// When the traffic view was last asked for; the sampler slows down
    /// while nobody is looking.
    pub watched: Arc<std::sync::atomic::AtomicU64>,
    /// The same, for the resources view.
    pub usage_watched: Arc<std::sync::atomic::AtomicU64>,
    pub store: Arc<Store>,
}

pub fn router(app: App) -> Router {
    let actions = Router::new()
        .route("/api/config", post(save_config))
        .route("/api/update/check", post(check_update))
        .route("/api/update/apply", post(apply_update))
        .route("/api/tunnel", post(tunnel_action))
        .route("/api/pause", post(pause_action))
        .layer(axum::middleware::from_fn(require_dashboard));
    Router::new()
        .merge(actions)
        .route("/api/about", get(about))
        .route("/api/config", get(get_config))
        .route("/api/update", get(get_update))
        .route("/api/resources", get(resources))
        .route("/", get(|| async { Html(include_str!("../assets/dashboard.html")) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/history", get(history))
        .route("/api/traffic", get(traffic))
        .route("/api/site", get(site))
        .route("/icon.svg", get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml")], crate::gui::ICON_SVG) }))
        .route("/metrics", get(metrics))
        .layer(axum::middleware::from_fn(local_only))
        .with_state(app)
}

/// Only answers requests addressed to an IP literal or `localhost`. A web
/// page using DNS rebinding reaches us under its own domain name, so this
/// keeps other websites in the browser from reading or driving the API.
async fn local_only(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if !host_allowed(host) {
        return (StatusCode::FORBIDDEN, "tunmon only answers on localhost or an IP address").into_response();
    }
    next.run(req).await
}

fn host_allowed(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
    };
    name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::IpAddr>().is_ok()
}

/// Actions need a header that a browser only lets a page send to its own
/// origin, and a matching Origin when one is present.
async fn require_dashboard(req: Request, next: Next) -> Response {
    let headers = req.headers();
    let marked = headers.get("x-tunmon").is_some_and(|v| v == "1");
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    let origin_ok = headers
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
        .is_none_or(|o| o.split_once("://").map(|(_, h)| h.trim_end_matches('/')) == Some(host));
    if req.method() != Method::POST || !marked || !origin_ok {
        return (StatusCode::FORBIDDEN, "actions are only accepted from the tunmon dashboard").into_response();
    }
    next.run(req).await
}

fn fail(status: StatusCode, msg: impl std::fmt::Display) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "error": msg.to_string() }))).into_response()
}

async fn about(State(app): State<App>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "version": crate::update::CURRENT,
        "embedded": app.embedded,
        "config_path": app.config_path,
        "repository": env!("CARGO_PKG_REPOSITORY"),
    }))
}

async fn resources(State(app): State<App>) -> Json<crate::resources::ResourceView> {
    app.usage_watched.store(util::now(), std::sync::atomic::Ordering::Relaxed);
    Json(app.resources.read().unwrap_or_else(|e| e.into_inner()).as_ref().clone())
}

async fn get_config(State(app): State<App>) -> Response {
    let exists = app.config_path.exists();
    let text = if exists {
        match std::fs::read_to_string(&app.config_path) {
            Ok(t) => t,
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, format!("reading {}: {e}", app.config_path.display())),
        }
    } else {
        crate::config::EXAMPLE.to_string()
    };
    let current = app.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(serde_json::json!({
        "path": app.config_path,
        "exists": exists,
        "text": text,
        "values": current.as_ref(),
        "ignored": current.ignored(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SaveConfig {
    text: Option<String>,
    changes: Option<serde_json::Map<String, serde_json::Value>>,
}

async fn save_config(State(app): State<App>, Json(body): Json<SaveConfig>) -> Response {
    let base = std::fs::read_to_string(&app.config_path).unwrap_or_else(|_| crate::config::EXAMPLE.to_string());
    let text = match (body.text, body.changes) {
        (Some(t), _) => match Config::parse(&t) {
            Ok(_) => t,
            Err(e) => return fail(StatusCode::BAD_REQUEST, format!("{e:#}")),
        },
        (None, Some(changes)) => match crate::config::apply_changes(&base, &changes) {
            Ok(t) => t,
            // TOML errors quote the file; the last line is the reason.
            Err(e) => {
                let text = format!("{e:#}");
                let reason = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(&text).trim().to_string();
                return fail(StatusCode::BAD_REQUEST, format!("those settings are not valid: {reason}"));
            }
        },
        (None, None) => return fail(StatusCode::BAD_REQUEST, "nothing to save"),
    };
    let new = match Config::parse(&text) {
        Ok(c) => c,
        Err(e) => return fail(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    if let Some(dir) = app.config_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = app.config_path.with_extension("toml.saving");
    if let Err(e) = std::fs::write(&tmp, &text).and_then(|_| std::fs::rename(&tmp, &app.config_path)) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, format!("saving {}: {e}", app.config_path.display()));
    }
    let old_listen = app.config.read().unwrap_or_else(|e| e.into_inner()).listen.clone();
    let _ = app.ctl.send(Ctl::Reload).await;
    Json(serde_json::json!({
        "ok": true,
        "restart_needed": new.listen != old_listen,
        "message": if new.listen != old_listen {
            format!("Saved. The new address {} takes effect when tunmon restarts.", new.listen)
        } else {
            "Saved and applied.".to_string()
        },
    }))
    .into_response()
}

async fn get_update(State(app): State<App>) -> Json<UpdateInfo> {
    Json(app.update.read().unwrap_or_else(|e| e.into_inner()).clone())
}

async fn check_update(State(app): State<App>) -> Json<UpdateInfo> {
    let info = crate::update::check().await;
    *app.update.write().unwrap_or_else(|e| e.into_inner()) = info.clone();
    Json(info)
}

async fn apply_update(State(app): State<App>) -> Response {
    let info = app.update.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(latest) = info.latest.filter(|_| info.available) else {
        return fail(StatusCode::BAD_REQUEST, "no newer version is known; check for updates first");
    };
    let path = match crate::update::apply(&latest).await {
        Ok(p) => p,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    };
    if app.embedded {
        return Json(serde_json::json!({
            "ok": true,
            "restarting": false,
            "message": format!("Updated to {latest}. Close and reopen tunmon to start using it."),
        }))
        .into_response();
    }
    let ctl = app.ctl.clone();
    tokio::spawn(async move {
        // Let this response reach the browser first.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let _ = ctl.send(Ctl::Restart(path)).await;
    });
    Json(serde_json::json!({ "ok": true, "restarting": true, "message": format!("Updated to {latest}. Restarting…") }))
        .into_response()
}

#[derive(Deserialize)]
struct TunnelAction {
    key: String,
    action: crate::control::Action,
}

async fn tunnel_action(State(app): State<App>, Json(body): Json<TunnelAction>) -> Response {
    let Some(conn) = snapshot(&app).connectors.iter().find(|c| c.key == body.key).cloned() else {
        return fail(StatusCode::NOT_FOUND, "that tunnel is no longer known");
    };
    let result = tokio::task::spawn_blocking(move || crate::control::perform(&conn, body.action)).await;
    match result {
        Ok(Ok(message)) => {
            let ctl = app.ctl.clone();
            tokio::spawn(async move {
                // Give the tunnel a moment to come up or go down, then re-check.
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let _ = ctl.send(Ctl::Kick).await;
            });
            Json(serde_json::json!({ "ok": true, "message": message })).into_response()
        }
        Ok(Err(e)) => fail(StatusCode::CONFLICT, format!("{e:#}")),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

fn snapshot(app: &App) -> Arc<Snapshot> {
    app.shared.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[derive(serde::Serialize)]
struct StatusView {
    #[serde(flatten)]
    snapshot: Snapshot,
    /// What the dashboard may offer for each connector, by key.
    controls: std::collections::HashMap<String, crate::control::Abilities>,
    /// Paused alerts: hostname (or `*` for every site) to when they resume.
    paused: std::collections::BTreeMap<String, u64>,
    paused_forever: u64,
}

async fn status(State(app): State<App>) -> Json<StatusView> {
    let snapshot = snapshot(&app).as_ref().clone();
    let controls = snapshot.connectors.iter().map(|c| (c.key.clone(), crate::control::abilities(c))).collect();
    // Read fresh, so a pause shows the moment it is set.
    let paused = app.store.paused(util::now()).unwrap_or_default();
    Json(StatusView { snapshot, controls, paused, paused_forever: crate::store::PAUSED_FOREVER })
}

#[derive(Deserialize)]
struct PauseAction {
    /// A hostname, or `*` for every site.
    host: String,
    /// Minutes to pause for; 0 until resumed; absent to resume now.
    minutes: Option<u64>,
}

async fn pause_action(State(app): State<App>, Json(body): Json<PauseAction>) -> Response {
    let host = body.host.trim();
    if host.is_empty() || host.len() > 300 {
        return fail(StatusCode::BAD_REQUEST, "which site?");
    }
    let now = util::now();
    let who = if host == "*" { "every site".to_string() } else { host.to_string() };
    let result = match body.minutes {
        None => app.store.resume(host).map(|_| format!("Alerts for {who} are back on.")),
        Some(0) => app
            .store
            .pause(host, crate::store::PAUSED_FOREVER)
            .map(|_| format!("Alerts for {who} are paused until you resume them.")),
        Some(m) => {
            let m = m.min(30 * 24 * 60);
            app.store.pause(host, now + m * 60).map(|_| format!("Alerts for {who} are paused for {}.", util::human_dur(m * 60)))
        }
    };
    match result {
        Ok(message) => Json(serde_json::json!({
            "ok": true,
            "message": message,
            "paused": app.store.paused(now).unwrap_or_default(),
        }))
        .into_response(),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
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
    fn only_local_hosts_are_answered() {
        for ok in ["127.0.0.1:7878", "localhost:7878", "[::1]:7878", "192.168.1.5:7878", "LOCALHOST", "10.0.0.2"] {
            assert!(host_allowed(ok), "{ok}");
        }
        for bad in ["evil.example.com:7878", "localhost.evil.com:7878", "", "127.0.0.1.nip.io:7878"] {
            assert!(!host_allowed(bad), "{bad}");
        }
    }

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
