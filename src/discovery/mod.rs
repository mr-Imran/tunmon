pub mod caddy;
pub mod cloudflared;
pub mod frp;
pub mod localtunnel;
pub mod nginx;
pub mod ngrok;
pub mod tailscale;

use crate::config::Config;
use crate::model::{Connector, Route};
use crate::store::Store;
use crate::util;
use std::collections::HashSet;

#[derive(Default, Debug)]
pub struct Discovery {
    pub connectors: Vec<Connector>,
    pub routes: Vec<Route>,
    /// Connector keys whose full route list was read, so a remembered route
    /// missing from it was genuinely removed rather than just not seen.
    pub authoritative: HashSet<String>,
}

impl Discovery {
    pub fn connector(&self, key: Option<&String>) -> Option<&Connector> {
        key.and_then(|k| self.connectors.iter().find(|c| &c.key == k))
    }
}

pub async fn discover(cfg: &Config, store: Option<&Store>) -> Discovery {
    let mut d = Discovery::default();
    if cfg.discovery.cloudflared {
        cloudflared::discover(&mut d).await;
    }
    if cfg.discovery.ngrok {
        ngrok::discover(&cfg.discovery.ngrok_api, &mut d).await;
    }
    let dc = &cfg.discovery;
    let mut names = Vec::new();
    for (on, list) in [
        (dc.tailscale, &["tailscaled"][..]),
        (dc.frp, &["frpc"][..]),
        (dc.localtunnel, &["node", "lt"][..]),
        (dc.caddy, &["caddy"][..]),
        (dc.nginx, &["nginx"][..]),
    ] {
        if on {
            names.extend_from_slice(list);
        }
    }
    if !names.is_empty() {
        // One pass over /proc serves every provider below.
        let procs = tokio::task::spawn_blocking(move || util::procs_named(&names)).await.unwrap_or_default();
        if dc.tailscale {
            tailscale::discover(&procs, &mut d).await;
        }
        if dc.frp {
            frp::discover(&procs, &mut d).await;
        }
        if dc.localtunnel {
            localtunnel::discover(&procs, &mut d);
        }
        // Web servers last: when a tunnel already covers a hostname, the
        // tunnel is how visitors reach it.
        if dc.caddy {
            caddy::discover(&dc.caddy_api, &procs, &mut d).await;
        }
        if dc.nginx {
            nginx::discover(&procs, &mut d);
        }
    }
    dedupe(&mut d);
    if let Some(store) = store {
        merge_remembered(&mut d, store, cfg.forget_after_days.saturating_mul(86_400), util::now());
    }
    apply_targets(&mut d, cfg);
    d.routes.sort_by(|a, b| a.hostname.cmp(&b.hostname).then(a.id().cmp(&b.id())));
    d
}

/// A hostname that could be reached from the internet: has a dot, no
/// wildcard or regex, and is not an IP address or a local-only name.
pub(crate) fn public_name(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const LOCAL: &[&str] = &[".local", ".localhost", ".lan", ".internal", ".test", ".home.arpa", ".invalid", ".example", ".home"];
    !h.is_empty()
        && h.contains('.')
        && !h.contains(['*', '~', '$', '/', ':'])
        && h.parse::<std::net::IpAddr>().is_err()
        && !LOCAL.iter().any(|s| h.ends_with(s))
}

fn dedupe(d: &mut Discovery) {
    let mut seen = HashSet::new();
    d.routes.retain(|r| seen.insert(r.id()));
    let mut seen = HashSet::new();
    d.connectors.retain(|c| seen.insert(c.key.clone()));
}

/// Routes seen on earlier runs whose connector has disappeared are kept, so
/// "cloudflared is no longer running" shows up as a finding, not as silence.
fn merge_remembered(d: &mut Discovery, store: &Store, forget_after: u64, now: u64) {
    let live_ids: HashSet<String> = d.routes.iter().map(|r| r.id()).collect();
    let live_keys: HashSet<String> = d.connectors.iter().map(|c| c.key.clone()).collect();

    for known in store.known_routes().unwrap_or_default() {
        let id = known.route.id();
        if live_ids.contains(&id) {
            continue;
        }
        let key = known.connector.key.clone();
        if d.authoritative.contains(&key) || now.saturating_sub(known.last_seen) > forget_after {
            let _ = store.forget(&id);
            continue;
        }
        if live_keys.contains(&key) {
            // Connector is up but its routes could not be read this round.
            continue;
        }
        if !d.connectors.iter().any(|c| c.key == key) {
            let mut c = known.connector.clone();
            c.running = false;
            c.pid = None;
            c.metrics = None;
            c.ready_connections = None;
            c.edge_locations.clear();
            c.traffic = None;
            c.note = Some(format!("last seen {} ago", util::human_dur(now.saturating_sub(known.last_seen))));
            d.connectors.push(c);
        }
        let mut route = known.route;
        route.source = "remembered".into();
        d.routes.push(route);
    }

    for route in d.routes.iter().filter(|r| r.source == "discovered" && !r.ephemeral) {
        if let Some(conn) = d.connector(route.connector_key.as_ref()) {
            // Keys of cloudflared processes without a tunnel id change on
            // every restart, so those cannot be recognised later.
            if conn.tunnel_id.is_some() || conn.provider != "cloudflared" {
                let _ = store.remember(route, conn, now);
            }
        }
    }
}

fn apply_targets(d: &mut Discovery, cfg: &Config) {
    for t in &cfg.target {
        if t.hostname.is_empty() {
            continue;
        }
        if t.ignore {
            d.routes.retain(|r| !r.hostname.eq_ignore_ascii_case(&t.hostname));
            continue;
        }
        if d.routes.iter().any(|r| r.hostname.eq_ignore_ascii_case(&t.hostname)) {
            continue;
        }
        d.routes.push(Route {
            hostname: t.hostname.clone(),
            scheme: "https".into(),
            service: t.origin.clone().unwrap_or_default(),
            provider: t.provider.clone().unwrap_or_else(|| "manual".into()),
            source: "manual".into(),
            ..Default::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: &str, key: &str) -> Route {
        Route {
            hostname: host.into(),
            scheme: "https".into(),
            service: "http://localhost:1".into(),
            provider: "cloudflared".into(),
            connector_key: Some(key.into()),
            source: "discovered".into(),
            ..Default::default()
        }
    }

    fn connector(key: &str) -> Connector {
        Connector {
            provider: "cloudflared".into(),
            key: key.into(),
            tunnel_id: Some(key.into()),
            running: true,
            ..Default::default()
        }
    }

    #[test]
    fn vanished_connector_is_remembered_as_not_running() {
        let store = Store::in_memory();
        let mut first =
            Discovery { connectors: vec![connector("t1")], routes: vec![route("a.example.com", "t1")], ..Default::default() };
        first.authoritative.insert("t1".into());
        merge_remembered(&mut first, &store, 1000, 100);

        let mut later = Discovery::default();
        merge_remembered(&mut later, &store, 1000, 200);
        assert_eq!(later.routes.len(), 1);
        assert_eq!(later.routes[0].source, "remembered");
        assert!(!later.connectors[0].running);

        let mut much_later = Discovery::default();
        merge_remembered(&mut much_later, &store, 1000, 5000);
        assert!(much_later.routes.is_empty(), "forgotten after the retention window");
    }

    #[test]
    fn route_removed_from_live_tunnel_is_forgotten() {
        let store = Store::in_memory();
        let mut first = Discovery {
            connectors: vec![connector("t1")],
            routes: vec![route("a.example.com", "t1"), route("b.example.com", "t1")],
            ..Default::default()
        };
        first.authoritative.insert("t1".into());
        merge_remembered(&mut first, &store, 1000, 100);

        let mut second =
            Discovery { connectors: vec![connector("t1")], routes: vec![route("a.example.com", "t1")], ..Default::default() };
        second.authoritative.insert("t1".into());
        merge_remembered(&mut second, &store, 1000, 110);
        assert_eq!(second.routes.len(), 1);
        assert_eq!(store.known_routes().unwrap().len(), 1);
    }

    #[test]
    fn public_names() {
        for ok in ["app.example.com", "xn--54b7fta0cc.xn--54b7fta0cc", "box.tail1234.ts.net"] {
            assert!(public_name(ok), "{ok}");
        }
        for no in ["localhost", "_", "*.example.com", "~^app", "10.0.0.1", "nas.local", "app.test", "intranet", ""] {
            assert!(!public_name(no), "{no}");
        }
    }

    #[test]
    fn targets_add_and_ignore() {
        let mut cfg = Config::default();
        cfg.target.push(crate::config::Target { hostname: "a.example.com".into(), ignore: true, ..Default::default() });
        cfg.target.push(crate::config::Target { hostname: "manual.example.com".into(), ..Default::default() });
        let mut d = Discovery { routes: vec![route("a.example.com", "t1"), route("b.example.com", "t1")], ..Default::default() };
        apply_targets(&mut d, &cfg);
        let hosts: Vec<&str> = d.routes.iter().map(|r| r.hostname.as_str()).collect();
        assert_eq!(hosts, vec!["b.example.com", "manual.example.com"]);
        assert_eq!(d.routes[1].source, "manual");
    }
}
