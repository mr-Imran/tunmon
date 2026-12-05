//! frp: reads the proxies from each running frpc's config file (TOML, YAML,
//! JSON or the older INI format), and their live state from frpc's admin
//! API when one is configured.

use super::Discovery;
use crate::model::{Connector, Route};
use crate::util::{self, Proc};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, PartialEq)]
struct Proxy {
    name: String,
    kind: String,
    local: String,
    domains: Vec<String>,
    subdomain: Option<String>,
    remote_port: Option<u16>,
    plugin: Option<String>,
}

#[derive(Debug, Default)]
struct FrpConfig {
    server: String,
    admin: Option<(String, Option<(String, String)>)>,
    proxies: Vec<Proxy>,
}

const SYSTEM_CONFIGS: &[&str] =
    &["/etc/frp/frpc.toml", "/etc/frp/frpc.yaml", "/etc/frp/frpc.yml", "/etc/frp/frpc.json", "/etc/frp/frpc.ini"];

pub async fn discover(procs: &[Proc], d: &mut Discovery) {
    let mut seen = Vec::new();
    for p in procs.iter().filter(|p| p.comm == "frpc") {
        let path = p.path_arg(&["-c", "--config"]).or_else(|| {
            let cwd = p.cwd()?;
            ["frpc.toml", "frpc.yaml", "frpc.ini"].iter().map(|f| cwd.join(f)).find(|f| f.exists())
        });
        let Some(path) = path else { continue };
        if seen.contains(&path) {
            continue;
        }
        seen.push(path.clone());
        add(d, &path, Some(p)).await;
    }
    // A stopped frpc still has its config where systemd packages put it.
    if seen.is_empty() {
        if let Some(path) = SYSTEM_CONFIGS.iter().map(PathBuf::from).find(|p| p.exists()) {
            add(d, &path, None).await;
        }
    }
}

async fn add(d: &mut Discovery, path: &Path, proc: Option<&Proc>) {
    let key = format!("frpc:{}", path.display());
    let Some(cfg) = std::fs::read_to_string(path).ok().and_then(|t| parse(&t, path)) else {
        if let Some(p) = proc {
            d.connectors.push(Connector {
                provider: "frp".into(),
                key,
                pid: Some(p.pid),
                unit: p.unit.clone(),
                unit_user: p.unit_user,
                running: true,
                note: Some(format!("could not read {}", path.display())),
                ..Default::default()
            });
        }
        return;
    };
    let (routes, skipped) = routes(&cfg, &key);
    if routes.is_empty() && proc.is_none() {
        return;
    }

    let mut note = Vec::new();
    if skipped > 0 {
        note.push(format!(
            "{skipped} {} on subdomains or other types; add those as targets",
            if skipped == 1 { "proxy" } else { "proxies" }
        ));
    }
    let mut ready = None;
    if let (Some(_), Some((addr, auth))) = (proc, &cfg.admin) {
        if let Some(states) = admin_status(addr, auth.as_ref()).await {
            let running = states.values().filter(|s| s.0 == "running").count() as u32;
            ready = Some(running);
            for (name, (status, err)) in states.iter().filter(|(_, s)| s.0 != "running") {
                note.push(format!("{name}: {status}{}", if err.is_empty() { String::new() } else { format!(" ({err})") }));
            }
        }
    }
    d.authoritative.insert(key.clone());
    d.routes.extend(routes);
    d.connectors.push(Connector {
        provider: "frp".into(),
        key,
        pid: proc.map(|p| p.pid),
        unit: proc.and_then(|p| p.unit.clone()),
        unit_user: proc.is_some_and(|p| p.unit_user),
        metrics: cfg.admin.as_ref().map(|a| a.0.clone()),
        running: proc.is_some(),
        ready_connections: ready,
        edge_locations: vec![cfg.server.clone()].into_iter().filter(|s| !s.is_empty()).collect(),
        note: (!note.is_empty()).then(|| note.join("; ")),
        ..Default::default()
    });
}

/// `name -> (status, error)` from frpc's admin API.
async fn admin_status(addr: &str, auth: Option<&(String, String)>) -> Option<HashMap<String, (String, String)>> {
    let mut req = util::local_client().get(format!("http://{addr}/api/status"));
    if let Some((user, pass)) = auth {
        req = req.basic_auth(user, Some(pass));
    }
    let v: Value = req.send().await.ok()?.json().await.ok()?;
    let mut out = HashMap::new();
    for list in v.as_object()?.values() {
        for p in list.as_array().into_iter().flatten() {
            let name = p["name"].as_str().unwrap_or_default().to_string();
            let status = p["status"].as_str().unwrap_or_default().to_string();
            let err = p["err"].as_str().unwrap_or_default().to_string();
            out.insert(name, (status, err));
        }
    }
    Some(out)
}

fn routes(cfg: &FrpConfig, key: &str) -> (Vec<Route>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for p in &cfg.proxies {
        let local_tls = p.kind == "https" && p.plugin.is_none();
        let service = if p.local.is_empty() {
            String::new()
        } else if p.kind == "tcp" {
            format!("tcp://{}", p.local)
        } else {
            format!("{}://{}", if local_tls { "https" } else { "http" }, p.local)
        };
        let base = Route {
            service,
            provider: "frp".into(),
            connector_key: Some(key.to_string()),
            no_tls_verify: local_tls,
            source: "discovered".into(),
            ..Default::default()
        };
        match p.kind.as_str() {
            "http" | "https" if !p.domains.is_empty() => {
                for host in p.domains.iter().filter(|h| super::public_name(h)) {
                    out.push(Route { hostname: host.clone(), scheme: p.kind.clone(), ..base.clone() });
                }
            }
            "tcp" if p.remote_port.is_some() && !cfg.server.is_empty() => {
                out.push(Route { hostname: cfg.server.clone(), port: p.remote_port, scheme: "tcp".into(), ..base });
            }
            _ => skipped += 1,
        }
    }
    (out, skipped)
}

fn parse(text: &str, path: &Path) -> Option<FrpConfig> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let looks_ini = ext == "ini" || text.lines().any(|l| l.trim() == "[common]");
    if looks_ini {
        return Some(parse_ini(text));
    }
    let v: Value = match ext {
        "json" => serde_json::from_str(text).ok()?,
        "yaml" | "yml" => serde_yaml_ng::from_str(text).ok()?,
        _ => toml::from_str::<toml::Value>(text).ok().and_then(|t| serde_json::to_value(t).ok())?,
    };
    Some(parse_v1(&v))
}

/// The current format, shared by TOML, YAML and JSON.
fn parse_v1(v: &Value) -> FrpConfig {
    let s = |v: &Value| v.as_str().map(str::to_string);
    let web = &v["webServer"];
    let admin = web["port"].as_u64().filter(|p| *p > 0).map(|port| {
        let addr = s(&web["addr"]).filter(|a| !a.is_empty() && a != "0.0.0.0").unwrap_or_else(|| "127.0.0.1".into());
        let auth = s(&web["user"]).filter(|u| !u.is_empty()).map(|u| (u, s(&web["password"]).unwrap_or_default()));
        (format!("{addr}:{port}"), auth)
    });
    let proxies = v["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let ip = s(&p["localIP"]).unwrap_or_else(|| "127.0.0.1".into());
            Proxy {
                name: s(&p["name"]).unwrap_or_default(),
                kind: s(&p["type"]).unwrap_or_else(|| "tcp".into()),
                local: p["localPort"].as_u64().map(|port| format!("{ip}:{port}")).unwrap_or_default(),
                domains: p["customDomains"].as_array().into_iter().flatten().filter_map(s).collect(),
                subdomain: s(&p["subdomain"]),
                remote_port: p["remotePort"].as_u64().and_then(|p| u16::try_from(p).ok()),
                plugin: s(&p["plugin"]["type"]),
            }
        })
        .collect();
    FrpConfig { server: s(&v["serverAddr"]).unwrap_or_default(), admin, proxies }
}

/// The INI format frp used before 0.52.
fn parse_ini(text: &str) -> FrpConfig {
    let mut sections: Vec<(String, Map<String, Value>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Map::new()));
        } else if let (Some((k, v)), Some(sec)) = (line.split_once('='), sections.last_mut()) {
            sec.1.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
        }
    }
    let get = |m: &Map<String, Value>, k: &str| m.get(k).and_then(|v| v.as_str()).map(str::to_string).filter(|v| !v.is_empty());
    let mut cfg = FrpConfig::default();
    for (name, m) in &sections {
        if name == "common" {
            cfg.server = get(m, "server_addr").unwrap_or_default();
            if let Some(port) = get(m, "admin_port") {
                let addr = get(m, "admin_addr").filter(|a| a != "0.0.0.0").unwrap_or_else(|| "127.0.0.1".into());
                let auth = get(m, "admin_user").map(|u| (u, get(m, "admin_pwd").unwrap_or_default()));
                cfg.admin = Some((format!("{addr}:{port}"), auth));
            }
            continue;
        }
        let ip = get(m, "local_ip").unwrap_or_else(|| "127.0.0.1".into());
        cfg.proxies.push(Proxy {
            name: name.clone(),
            kind: get(m, "type").unwrap_or_else(|| "tcp".into()),
            local: get(m, "local_port").map(|p| format!("{ip}:{p}")).unwrap_or_default(),
            domains: get(m, "custom_domains")
                .map(|d| d.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default(),
            subdomain: get(m, "subdomain"),
            remote_port: get(m, "remote_port").and_then(|p| p.parse().ok()),
            plugin: get(m, "plugin"),
        });
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_config() {
        let text = r#"
serverAddr = "frp.example.com"
serverPort = 7000
auth.token = "secret"
webServer.port = 7400
webServer.user = "admin"
webServer.password = "pw"

[[proxies]]
name = "web"
type = "http"
localPort = 3000
customDomains = ["app.example.com", "localhost"]

[[proxies]]
name = "ssh"
type = "tcp"
localIP = "192.168.1.5"
localPort = 22
remotePort = 6000

[[proxies]]
name = "sub"
type = "http"
localPort = 4000
subdomain = "demo"
"#;
        let cfg = parse(text, Path::new("frpc.toml")).unwrap();
        assert_eq!(cfg.admin, Some(("127.0.0.1:7400".into(), Some(("admin".into(), "pw".into())))));
        let (r, skipped) = routes(&cfg, "frpc:x");
        assert_eq!(skipped, 1);
        assert_eq!(r.len(), 2, "localhost is not a public name");
        assert_eq!(
            (r[0].hostname.as_str(), r[0].scheme.as_str(), r[0].service.as_str()),
            ("app.example.com", "http", "http://127.0.0.1:3000")
        );
        assert_eq!((r[1].id(), r[1].service.as_str()), ("frp.example.com:6000".to_string(), "tcp://192.168.1.5:22"));
    }

    #[test]
    fn ini_config() {
        let text = "[common]\nserver_addr = 203.0.113.7\nadmin_port = 7400\n\n[site]\ntype = https\nlocal_port = 8443\ncustom_domains = a.example.com, b.example.com\n";
        let cfg = parse(text, Path::new("/etc/frp/frpc.ini")).unwrap();
        assert_eq!(cfg.admin.as_ref().map(|a| a.0.as_str()), Some("127.0.0.1:7400"));
        let (r, _) = routes(&cfg, "frpc:x");
        assert_eq!(r.len(), 2);
        assert_eq!(
            (r[1].hostname.as_str(), r[1].service.as_str(), r[1].no_tls_verify),
            ("b.example.com", "https://127.0.0.1:8443", true)
        );
    }
}
