//! Caddy: reverse-proxied sites from the running server's admin API
//! (`localhost:2019/config/`), which holds the live config whether it came
//! from a Caddyfile or JSON.

use super::Discovery;
use crate::model::{Connector, Route};
use crate::util::{self, Proc};
use serde_json::Value;

pub async fn discover(api: &str, procs: &[Proc], d: &mut Discovery) {
    let Some(p) = procs.iter().find(|p| p.comm == "caddy") else { return };
    let api = api.trim_end_matches('/');
    let key = format!("caddy@{}", api.trim_start_matches("http://").trim_start_matches("https://"));
    let config: Option<Value> = match util::local_client().get(format!("{api}/config/")).send().await {
        Ok(r) if r.status().is_success() => r.json().await.ok(),
        _ => None,
    };
    // With the admin API turned off there is nothing to read.
    let Some(config) = config else { return };
    let routes = routes(&config, &key);
    // Read in full, so remembered sites missing from it were removed.
    d.authoritative.insert(key.clone());
    if routes.is_empty() {
        return;
    }
    d.routes.extend(routes);
    d.connectors.push(Connector {
        provider: "caddy".into(),
        key,
        pid: Some(p.pid),
        unit: p.unit.clone(),
        unit_user: p.unit_user,
        metrics: Some(api.to_string()),
        running: true,
        ..Default::default()
    });
}

/// The first `reverse_proxy` upstream under a list of handlers, looking
/// inside subroutes, which is where a Caddyfile puts them.
fn upstream(handlers: &Value) -> Option<(String, bool)> {
    for h in handlers.as_array()? {
        match h["handler"].as_str() {
            Some("reverse_proxy") => {
                let dial = h["upstreams"][0]["dial"].as_str()?.to_string();
                let tls = h["transport"]["tls"].is_object();
                return Some((dial, tls));
            }
            Some("subroute") => {
                for r in h["routes"].as_array().into_iter().flatten() {
                    if let Some(u) = upstream(&r["handle"]) {
                        return Some(u);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn routes(config: &Value, key: &str) -> Vec<Route> {
    let mut out = Vec::new();
    let Some(servers) = config["apps"]["http"]["servers"].as_object() else { return out };
    for server in servers.values() {
        let listen: Vec<&str> = server["listen"].as_array().into_iter().flatten().filter_map(|l| l.as_str()).collect();
        let http_only = !listen.is_empty() && listen.iter().all(|l| l.ends_with(":80"));
        let auto_https_off = server["automatic_https"]["disable"].as_bool() == Some(true);
        let scheme = if http_only || auto_https_off { "http" } else { "https" };
        for route in server["routes"].as_array().into_iter().flatten() {
            let Some((dial, tls)) = upstream(&route["handle"]) else { continue };
            if dial.contains('{') {
                continue; // placeholder upstreams are resolved per request
            }
            let service = if let Some(path) = dial.strip_prefix("unix/") {
                format!("unix:{path}")
            } else {
                format!("{}://{}", if tls { "https" } else { "http" }, dial)
            };
            let hosts = route["match"].as_array().into_iter().flatten().flat_map(|m| m["host"].as_array().into_iter().flatten());
            for host in hosts.filter_map(|h| h.as_str()).filter(|h| super::public_name(h)) {
                out.push(Route {
                    hostname: host.to_string(),
                    scheme: scheme.into(),
                    service: service.clone(),
                    provider: "caddy".into(),
                    connector_key: Some(key.to_string()),
                    no_tls_verify: tls,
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
    fn caddyfile_shaped_config() {
        // What `caddy adapt` makes of:
        //   app.example.com { reverse_proxy localhost:3000 }
        //   files.example.com { file_server }
        let json = r#"{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[
          {"match":[{"host":["app.example.com"]}],"handle":[{"handler":"subroute","routes":[
            {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"localhost:3000"}]}]}]}],"terminal":true},
          {"match":[{"host":["files.example.com"]}],"handle":[{"handler":"subroute","routes":[
            {"handle":[{"handler":"file_server"}]}]}],"terminal":true},
          {"match":[{"host":["localhost"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}]}]}
        ]}}}}}"#;
        let r = routes(&serde_json::from_str(json).unwrap(), "caddy@x");
        assert_eq!(r.len(), 1);
        assert_eq!(
            (r[0].hostname.as_str(), r[0].scheme.as_str(), r[0].service.as_str()),
            ("app.example.com", "https", "http://localhost:3000")
        );
    }
}
