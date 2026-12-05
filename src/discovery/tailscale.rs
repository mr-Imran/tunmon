//! Tailscale Funnel: hostnames on `*.ts.net` that tailscaled serves to the
//! public internet. Read with the `tailscale` command, which talks to the
//! local daemon; serve-only (tailnet-private) entries are left out.

use super::Discovery;
use crate::model::{Connector, Route};
use crate::util::Proc;
use serde_json::Value;
use std::time::Duration;

async fn tailscale_json(args: &[&str]) -> Option<Value> {
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::process::Command::new("tailscale").args(args).stdin(std::process::Stdio::null()).output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub async fn discover(procs: &[Proc], d: &mut Discovery) {
    let Some(daemon) = procs.iter().find(|p| p.comm == "tailscaled") else { return };
    let (status, serve) = tokio::join!(tailscale_json(&["status", "--json"]), tailscale_json(&["serve", "status", "--json"]));
    let running = status.as_ref().and_then(|s| s["BackendState"].as_str()) == Some("Running");
    let name = status
        .as_ref()
        .and_then(|s| s["Self"]["DNSName"].as_str())
        .map(|n| n.trim_end_matches('.').to_string())
        .filter(|n| !n.is_empty());
    let key = format!("tailscale@{}", name.as_deref().unwrap_or("this-machine"));

    let routes = serve.as_ref().map(|s| routes(s, &key)).unwrap_or_default();
    if serve.is_some() {
        d.authoritative.insert(key.clone());
    }
    // Without Funnel there is nothing public to watch.
    if routes.is_empty() {
        return;
    }
    d.routes.extend(routes);
    d.connectors.push(Connector {
        provider: "tailscale".into(),
        key,
        pid: Some(daemon.pid),
        unit: daemon.unit.clone(),
        unit_user: daemon.unit_user,
        version: status.as_ref().and_then(|s| s["Version"].as_str()).map(|v| v.split('-').next().unwrap_or(v).to_string()),
        running: true,
        // Logged out or stopped: tailscaled is up but nothing reaches it.
        ready_connections: if running { None } else { Some(0) },
        note: (!running).then(|| "tailscale is not connected (run: tailscale up)".to_string()),
        ..Default::default()
    });
}

/// Funnel routes from `tailscale serve status --json`. Foreground sessions
/// (`tailscale funnel 3000` left running in a terminal) carry their own config.
fn routes(serve: &Value, key: &str) -> Vec<Route> {
    let mut configs = vec![serve];
    if let Some(fg) = serve["Foreground"].as_object() {
        configs.extend(fg.values());
    }
    let mut out = Vec::new();
    for cfg in configs {
        let Some(web) = cfg["Web"].as_object() else { continue };
        for (host_port, site) in web {
            if cfg["AllowFunnel"][host_port].as_bool() != Some(true) {
                continue;
            }
            let (host, port) = match host_port.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().ok()),
                None => (host_port.as_str(), None),
            };
            let Some(handlers) = site["Handlers"].as_object() else { continue };
            for (path, h) in handlers {
                let service = match h["Proxy"].as_str() {
                    Some(p) if p.chars().all(|c| c.is_ascii_digit()) => format!("http://127.0.0.1:{p}"),
                    Some(p) if !p.contains("://") => format!("http://{p}"),
                    Some(p) => p.to_string(),
                    // Files and fixed text are served by tailscaled itself.
                    None => String::new(),
                };
                out.push(Route {
                    hostname: host.to_string(),
                    scheme: "https".into(),
                    port: port.filter(|p| *p != 443),
                    path: Some(path.clone()).filter(|p| p != "/" && !p.is_empty()),
                    service,
                    provider: "tailscale".into(),
                    connector_key: Some(key.to_string()),
                    source: "discovered".into(),
                    ..Default::default()
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn funnel_entries_only() {
        let json = r#"{
          "TCP": {"443": {"HTTPS": true}, "8443": {"HTTPS": true}},
          "Web": {
            "box.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}, "/docs": {"Path": "/srv/docs"}}},
            "box.tail1234.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9000"}}}
          },
          "AllowFunnel": {"box.tail1234.ts.net:443": true},
          "Foreground": {"abc": {
            "Web": {"box.tail1234.ts.net:10000": {"Handlers": {"/": {"Proxy": "8080"}}}},
            "AllowFunnel": {"box.tail1234.ts.net:10000": true}}}
        }"#;
        let mut r = routes(&serde_json::from_str(json).unwrap(), "tailscale@box");
        r.sort_by_key(|r| (r.port, r.path.clone()));
        assert_eq!(r.len(), 3, "the tailnet-only :8443 entry is skipped");
        assert_eq!(
            (r[0].hostname.as_str(), r[0].service.as_str(), r[0].path.as_deref()),
            ("box.tail1234.ts.net", "http://127.0.0.1:3000", None)
        );
        assert_eq!((r[1].path.as_deref(), r[1].service.as_str()), (Some("/docs"), ""));
        assert_eq!((r[2].port, r[2].service.as_str()), (Some(10000), "http://127.0.0.1:8080"));
    }
}
