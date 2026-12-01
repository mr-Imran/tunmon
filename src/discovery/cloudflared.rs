//! Finds cloudflared processes and reads their routes from the local
//! metrics server every cloudflared exposes (`/ready`, `/config`,
//! `/diag/tunnel`, `/metrics`). This works for dashboard-managed tunnels,
//! whose hostnames exist in no local file.

use super::Discovery;
use crate::model::{Connector, Counters, Route};
use crate::util;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

struct Proc {
    pid: u32,
    args: Vec<String>,
    unit: Option<String>,
    unit_user: bool,
    ports: Vec<SocketAddr>,
}

#[derive(Deserialize, Default)]
struct Ready {
    #[serde(rename = "readyConnections", default)]
    ready_connections: u32,
    #[serde(rename = "connectorId", default)]
    connector_id: Option<String>,
}

#[derive(Deserialize)]
struct ConfigResp {
    config: Option<ConfigBody>,
}

#[derive(Deserialize)]
struct ConfigBody {
    #[serde(default)]
    ingress: Option<Vec<Ingress>>,
}

#[derive(Deserialize, Clone)]
struct Ingress {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(rename = "originRequest", default)]
    origin_request: Option<OriginRequest>,
}

#[derive(Deserialize, Clone, Default)]
struct OriginRequest {
    #[serde(rename = "noTLSVerify", default)]
    no_tls_verify: Option<bool>,
    #[serde(rename = "httpHostHeader", default)]
    http_host_header: Option<String>,
}

#[derive(Deserialize)]
struct Diag {
    #[serde(rename = "tunnelID", default)]
    tunnel_id: Option<String>,
}

#[derive(Deserialize)]
struct Quick {
    #[serde(default)]
    hostname: String,
}

/// config.yml of a locally-managed tunnel.
#[derive(Deserialize, Default)]
struct LocalConfig {
    #[serde(default)]
    tunnel: Option<String>,
    #[serde(default)]
    ingress: Option<Vec<Ingress>>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(rename = "originRequest", default)]
    origin_request: Option<OriginRequest>,
}

struct Probe {
    ready: Ready,
    tunnel_id: Option<String>,
    ingress: Option<Vec<Ingress>>,
    quick_host: Option<String>,
    version: Option<String>,
    locations: Vec<String>,
    traffic: Option<Counters>,
}

pub async fn discover(d: &mut Discovery) {
    let procs = scan_procs();
    let client = util::local_client();

    // Where might each process serve metrics? Its own listening sockets
    // first, then --metrics, then cloudflared's default port range.
    let mut candidates: Vec<(SocketAddr, Option<usize>)> = Vec::new();
    for (i, p) in procs.iter().enumerate() {
        for a in &p.ports {
            candidates.push((*a, Some(i)));
        }
        if let Some(a) = metrics_arg(&p.args) {
            candidates.push((a, Some(i)));
        }
    }
    if procs.iter().any(|p| p.ports.is_empty()) {
        for port in 20241..=20245 {
            candidates.push((SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), None));
        }
    }
    let mut seen = HashSet::new();
    candidates.retain(|(a, _)| seen.insert(*a));

    let mut set = tokio::task::JoinSet::new();
    for (addr, idx) in candidates {
        let client = client.clone();
        set.spawn(async move { (addr, idx, probe(&client, addr).await) });
    }
    let mut probes = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok((addr, idx, Some(p))) = joined {
            probes.push((addr, idx, p));
        }
    }
    probes.sort_by_key(|(addr, _, _)| *addr);

    let mut claimed = vec![false; procs.len()];
    let mut connector_ids = HashSet::new();
    for (addr, idx, p) in probes {
        if let Some(id) = &p.ready.connector_id {
            if !connector_ids.insert(id.clone()) {
                continue;
            }
        }
        let proc = idx.map(|i| {
            claimed[i] = true;
            &procs[i]
        });
        let key = p.tunnel_id.clone().or_else(|| p.ready.connector_id.clone()).unwrap_or_else(|| format!("cloudflared@{addr}"));

        let mut routes = Vec::new();
        if let Some(host) = p.quick_host.as_ref().filter(|h| !h.is_empty()) {
            let service = proc.and_then(|pr| arg_value(&pr.args, "--url")).unwrap_or_else(|| "http://localhost:8080".into());
            routes.push(Route { ephemeral: true, ..base_route(host, None, &service, &key) });
        }
        if let Some(ingress) = &p.ingress {
            routes.extend(ingress_routes(ingress, None, &key));
            d.authoritative.insert(key.clone());
        }
        d.routes.extend(routes);
        d.connectors.push(Connector {
            provider: "cloudflared".into(),
            key,
            tunnel_id: p.tunnel_id,
            connector_id: p.ready.connector_id.clone(),
            pid: proc.map(|pr| pr.pid),
            unit: proc.and_then(|pr| pr.unit.clone()),
            unit_user: proc.map(|pr| pr.unit_user).unwrap_or(false),
            version: p.version,
            metrics: Some(addr.to_string()),
            running: true,
            ready_connections: Some(p.ready.ready_connections),
            edge_locations: p.locations,
            note: None,
            traffic: p.traffic,
        });
    }

    // Tunnel processes whose metrics server could not be reached: fall back
    // to the config file they were started with.
    for (i, p) in procs.iter().enumerate() {
        if claimed[i] || !p.args.iter().any(|a| a == "tunnel") {
            continue;
        }
        let local = load_local_config(arg_value(&p.args, "--config").map(PathBuf::from));
        let key = local.as_ref().and_then(|c| c.tunnel.clone()).unwrap_or_else(|| format!("cloudflared:pid{}", p.pid));
        if let Some(cfg) = &local {
            d.routes.extend(local_routes(cfg, &key));
        }
        d.connectors.push(Connector {
            provider: "cloudflared".into(),
            tunnel_id: local.as_ref().and_then(|c| c.tunnel.clone()),
            key,
            pid: Some(p.pid),
            unit: p.unit.clone(),
            unit_user: p.unit_user,
            running: true,
            note: Some("metrics endpoint not reachable; edge connection state unknown".into()),
            ..Default::default()
        });
    }

    if procs.is_empty() {
        if let Some(cfg) = load_local_config(None) {
            let key = cfg.tunnel.clone().unwrap_or_else(|| "cloudflared:config".into());
            let routes = local_routes(&cfg, &key);
            if !routes.is_empty() {
                d.routes.extend(routes);
                d.connectors.push(Connector {
                    provider: "cloudflared".into(),
                    tunnel_id: cfg.tunnel.clone(),
                    key,
                    running: false,
                    note: Some("from config.yml".into()),
                    ..Default::default()
                });
            }
        }
    }
}

fn base_route(hostname: &str, path: Option<&str>, service: &str, key: &str) -> Route {
    Route {
        hostname: hostname.to_string(),
        scheme: "https".into(),
        path: path.filter(|p| !p.is_empty()).map(str::to_string),
        service: service.to_string(),
        provider: "cloudflared".into(),
        connector_key: Some(key.to_string()),
        source: "discovered".into(),
        ..Default::default()
    }
}

fn ingress_routes(ingress: &[Ingress], defaults: Option<&OriginRequest>, key: &str) -> Vec<Route> {
    ingress
        .iter()
        .filter_map(|rule| {
            let hostname = rule.hostname.clone().unwrap_or_default();
            let service = rule.service.clone().unwrap_or_default();
            // The mandatory "everything else is a 404" rule is not a tunnel.
            if hostname.is_empty() && (service.is_empty() || service.starts_with("http_status:")) {
                return None;
            }
            let req = rule.origin_request.as_ref();
            let mut route = base_route(&hostname, rule.path.as_deref(), &service, key);
            route.no_tls_verify = req.and_then(|r| r.no_tls_verify).or(defaults.and_then(|r| r.no_tls_verify)).unwrap_or(false);
            route.host_header = req
                .and_then(|r| r.http_host_header.clone())
                .or_else(|| defaults.and_then(|r| r.http_host_header.clone()))
                .filter(|h| !h.is_empty());
            Some(route)
        })
        .collect()
}

fn local_routes(cfg: &LocalConfig, key: &str) -> Vec<Route> {
    let mut routes = ingress_routes(cfg.ingress.as_deref().unwrap_or(&[]), cfg.origin_request.as_ref(), key);
    if let (Some(host), Some(url)) = (&cfg.hostname, &cfg.url) {
        routes.push(base_route(host, None, url, key));
    }
    routes
}

fn load_local_config(explicit: Option<PathBuf>) -> Option<LocalConfig> {
    let mut paths: Vec<PathBuf> = explicit.into_iter().collect();
    let home = util::home().join(".cloudflared");
    paths.extend([
        home.join("config.yml"),
        home.join("config.yaml"),
        PathBuf::from("/etc/cloudflared/config.yml"),
        PathBuf::from("/etc/cloudflared/config.yaml"),
        PathBuf::from("/usr/local/etc/cloudflared/config.yml"),
    ]);
    paths.iter().find_map(|p| serde_yaml_ng::from_str(&std::fs::read_to_string(p).ok()?).ok())
}

async fn get_text(client: &reqwest::Client, addr: SocketAddr, path: &str) -> Option<String> {
    client.get(format!("http://{addr}{path}")).send().await.ok()?.text().await.ok()
}

async fn probe(client: &reqwest::Client, addr: SocketAddr) -> Option<Probe> {
    // /ready answers 503 with the same JSON body when there are no connections.
    let ready: Ready = serde_json::from_str(&get_text(client, addr, "/ready").await?).ok()?;
    let (config, diag, quick, metrics) = tokio::join!(
        get_text(client, addr, "/config"),
        get_text(client, addr, "/diag/tunnel"),
        get_text(client, addr, "/quicktunnel"),
        get_text(client, addr, "/metrics"),
    );
    let ingress = config.and_then(|t| serde_json::from_str::<ConfigResp>(&t).ok()).and_then(|c| c.config).and_then(|c| c.ingress);
    let tunnel_id = diag.and_then(|t| serde_json::from_str::<Diag>(&t).ok()).and_then(|d| d.tunnel_id);
    let quick_host = quick.and_then(|t| serde_json::from_str::<Quick>(&t).ok()).map(|q| q.hostname);
    let (version, locations) = metrics.as_deref().map(parse_metrics).unwrap_or_default();
    let traffic = metrics.as_deref().map(parse_counters);
    Some(Probe { ready, tunnel_id, ingress, quick_host, version, locations, traffic })
}

/// Value of a Prometheus label. The name must start right after `{` or `,`
/// so that `version` does not match inside `goversion`.
fn label<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let start = ["{", ","].iter().find_map(|sep| {
        let needle = format!("{sep}{name}=\"");
        line.find(&needle).map(|pos| pos + needle.len())
    })?;
    let end = line[start..].find('"')?;
    Some(&line[start..start + end])
}

fn parse_metrics(text: &str) -> (Option<String>, Vec<String>) {
    let mut version = None;
    let mut locations = Vec::new();
    for line in text.lines() {
        if line.starts_with("build_info{") {
            version = label(line, "version").map(str::to_string);
        } else if line.starts_with("cloudflared_tunnel_server_locations{") && line.trim_end().ends_with(" 1") {
            if let Some(loc) = label(line, "edge_location") {
                if !locations.iter().any(|l| l == loc) {
                    locations.push(loc.to_string());
                }
            }
        }
    }
    locations.sort();
    (version, locations)
}

/// Traffic counters from the metrics text. Byte counts come from the QUIC
/// transport, one series per edge connection, and are summed.
pub fn parse_counters(text: &str) -> Counters {
    let mut c = Counters::default();
    let value = |line: &str| line.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()).map(|v| v.max(0.0) as u64);
    for line in text.lines() {
        let Some(v) = value(line) else { continue };
        if line.starts_with("quic_client_receive_bytes{") {
            c.rx_bytes = Some(c.rx_bytes.unwrap_or(0) + v);
        } else if line.starts_with("quic_client_sent_bytes{") {
            c.tx_bytes = Some(c.tx_bytes.unwrap_or(0) + v);
        } else if line.starts_with("cloudflared_tunnel_total_requests ") {
            c.requests = v;
        } else if line.starts_with("cloudflared_tunnel_request_errors ") {
            c.errors = v;
        } else if line.starts_with("cloudflared_tunnel_concurrent_requests_per_tunnel ") {
            c.active_requests = v;
        }
    }
    c
}

/// Reads just the counters; cheap enough to call every couple of seconds.
pub async fn fetch_counters(client: &reqwest::Client, metrics_addr: &str) -> Option<Counters> {
    let text = client.get(format!("http://{metrics_addr}/metrics")).send().await.ok()?.text().await.ok()?;
    Some(parse_counters(&text))
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    args.iter().enumerate().find_map(|(i, a)| {
        if a == flag {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix(&prefix).map(str::to_string)
        }
    })
}

fn metrics_arg(args: &[String]) -> Option<SocketAddr> {
    let v = arg_value(args, "--metrics")?;
    let v = v.replace("localhost", "127.0.0.1");
    v.parse().ok().map(loopback_if_unspecified)
}

fn loopback_if_unspecified(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), a.port()),
        _ => a,
    }
}

/// `(unit, is_user_unit)` from a /proc/<pid>/cgroup line such as
/// `0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service`.
fn unit_from_cgroup(text: &str) -> (Option<String>, bool) {
    let path = text.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    let unit = path.rsplit('/').next().filter(|s| s.ends_with(".service") && !s.starts_with("user@"));
    (unit.map(str::to_string), path.contains("/user@"))
}

fn scan_procs() -> Vec<Proc> {
    let listeners = util::listeners();
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let base = entry.path();
        let comm = std::fs::read_to_string(base.join("comm")).unwrap_or_default();
        if comm.trim() != "cloudflared" {
            continue;
        }
        let args: Vec<String> = std::fs::read(base.join("cmdline"))
            .map(|b| b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
            .unwrap_or_default();
        let (unit, unit_user) = unit_from_cgroup(&std::fs::read_to_string(base.join("cgroup")).unwrap_or_default());

        // Match this process's socket inodes against listening sockets.
        // Unreadable for other users' processes; discovery then falls back
        // to the default metrics port range.
        let mut ports = Vec::new();
        if let Ok(fds) = std::fs::read_dir(base.join("fd")) {
            for fd in fds.flatten() {
                let Ok(link) = std::fs::read_link(fd.path()) else { continue };
                let link = link.to_string_lossy();
                let Some(inode) =
                    link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok())
                else {
                    continue;
                };
                for l in listeners.iter().filter(|l| l.inode == inode) {
                    ports.push(loopback_if_unspecified(SocketAddr::new(l.addr, l.port)));
                }
            }
        }
        ports.sort();
        ports.dedup();
        out.push(Proc { pid, args, unit, unit_user, ports });
    }
    out.sort_by_key(|p| p.pid);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_config_to_routes() {
        let json = r#"{"version":2,"config":{"ingress":[
            {"hostname":"a.example.com","path":null,"service":"http://localhost:3000",
             "originRequest":{"noTLSVerify":true,"httpHostHeader":"internal"}},
            {"hostname":"b.example.com","path":"^/api","service":"https://localhost:8443","originRequest":{"noTLSVerify":false,"httpHostHeader":""}},
            {"hostname":"","path":null,"service":"http_status:404","originRequest":{}}],
            "warp-routing":{}}}"#;
        let resp: ConfigResp = serde_json::from_str(json).unwrap();
        let routes = ingress_routes(&resp.config.unwrap().ingress.unwrap(), None, "t1");
        assert_eq!(routes.len(), 2, "the catch-all 404 rule is dropped");
        assert_eq!(routes[0].hostname, "a.example.com");
        assert!(routes[0].no_tls_verify);
        assert_eq!(routes[0].host_header.as_deref(), Some("internal"));
        assert_eq!(routes[1].path.as_deref(), Some("^/api"));
        assert_eq!(routes[1].host_header, None);
        assert_eq!(routes[1].id(), "b.example.com [^/api]");
    }

    #[test]
    fn local_yaml_to_routes() {
        let yaml = "tunnel: abc-123\ncredentials-file: /x.json\noriginRequest:\n  noTLSVerify: true\ningress:\n  - hostname: a.example.com\n    service: https://localhost:8443\n  - service: http_status:404\n";
        let cfg: LocalConfig = serde_yaml_ng::from_str(yaml).unwrap();
        let routes = local_routes(&cfg, "abc-123");
        assert_eq!(routes.len(), 1);
        assert!(routes[0].no_tls_verify, "top-level originRequest is the default");
        assert_eq!(cfg.tunnel.as_deref(), Some("abc-123"));
    }

    #[test]
    fn metrics_text() {
        let text = "build_info{goversion=\"go1.27\",revision=\"x\",type=\"\",version=\"2026.10.1\"} 1\n\
            cloudflared_tunnel_server_locations{connection_id=\"0\",edge_location=\"fra08\"} 1\n\
            cloudflared_tunnel_server_locations{connection_id=\"1\",edge_location=\"ams04\"} 1\n\
            cloudflared_tunnel_server_locations{connection_id=\"2\",edge_location=\"fra08\"} 1\n\
            cloudflared_tunnel_server_locations{connection_id=\"3\",edge_location=\"sin01\"} 0\n";
        let (version, locations) = parse_metrics(text);
        assert_eq!(version.as_deref(), Some("2026.10.1"));
        assert_eq!(locations, vec!["ams04", "fra08"]);
    }

    #[test]
    fn traffic_counters() {
        let text = "# HELP quic_client_receive_bytes Number of bytes\n\
            quic_client_receive_bytes{conn_index=\"0\"} 4.121551e+06\n\
            quic_client_receive_bytes{conn_index=\"1\"} 1000\n\
            quic_client_sent_bytes{conn_index=\"0\"} 3.5714084e+07\n\
            cloudflared_tunnel_total_requests 6702\n\
            cloudflared_tunnel_request_errors 250\n\
            cloudflared_tunnel_concurrent_requests_per_tunnel 3\n";
        let c = parse_counters(text);
        assert_eq!(c.rx_bytes, Some(4_122_551));
        assert_eq!(c.tx_bytes, Some(35_714_084));
        assert_eq!((c.requests, c.errors, c.active_requests), (6702, 250, 3));
        // A tunnel on HTTP/2 has request counts but no byte counters.
        let c = parse_counters("cloudflared_tunnel_total_requests 5\n");
        assert_eq!((c.rx_bytes, c.tx_bytes, c.requests), (None, None, 5));
    }

    #[test]
    fn args_and_cgroups() {
        let args: Vec<String> =
            ["cloudflared", "tunnel", "--metrics", "localhost:9000", "--url=http://x:1"].iter().map(|s| s.to_string()).collect();
        assert_eq!(metrics_arg(&args), Some("127.0.0.1:9000".parse().unwrap()));
        assert_eq!(arg_value(&args, "--url").as_deref(), Some("http://x:1"));
        assert_eq!(
            unit_from_cgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/cloudflared-app.service\n"),
            (Some("cloudflared-app.service".into()), true)
        );
        assert_eq!(unit_from_cgroup("0::/system.slice/cloudflared.service\n"), (Some("cloudflared.service".into()), false));
        assert_eq!(unit_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"), (None, false));
    }
}
