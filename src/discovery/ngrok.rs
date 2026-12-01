//! Reads tunnels from the ngrok agent's local API.

use super::Discovery;
use crate::model::{Connector, Route};
use serde::Deserialize;

#[derive(Deserialize)]
struct Tunnels {
    #[serde(default)]
    tunnels: Vec<Tunnel>,
}

#[derive(Deserialize)]
struct Tunnel {
    #[serde(default)]
    public_url: String,
    #[serde(default)]
    config: TunnelConfig,
}

#[derive(Deserialize, Default)]
struct TunnelConfig {
    #[serde(default)]
    addr: String,
}

pub async fn discover(api: &str, d: &mut Discovery) {
    let client = crate::util::local_client();
    let url = format!("{}/api/tunnels", api.trim_end_matches('/'));
    let Ok(resp) = client.get(&url).send().await else { return };
    let Ok(tunnels) = resp.json::<Tunnels>().await else { return };

    let key = format!("ngrok@{}", api.trim_start_matches("http://").trim_start_matches("https://"));
    let routes = routes(&tunnels, &key);
    d.connectors.push(Connector {
        provider: "ngrok".into(),
        key: key.clone(),
        metrics: Some(api.to_string()),
        running: true,
        ..Default::default()
    });
    d.authoritative.insert(key);
    d.routes.extend(routes);
}

/// ngrok accepts `8080`, `localhost:8080` and full URLs as the upstream.
fn normalize_addr(addr: &str) -> String {
    if addr.is_empty() {
        String::new()
    } else if addr.chars().all(|c| c.is_ascii_digit()) {
        format!("http://localhost:{addr}")
    } else if addr.contains("://") {
        addr.to_string()
    } else {
        format!("http://{addr}")
    }
}

fn routes(tunnels: &Tunnels, key: &str) -> Vec<Route> {
    tunnels
        .tunnels
        .iter()
        .filter_map(|t| {
            let url = reqwest::Url::parse(&t.public_url).ok()?;
            let scheme = match url.scheme() {
                "https" | "http" => url.scheme().to_string(),
                "tcp" | "tls" => "tcp".to_string(),
                _ => return None,
            };
            let mut service = normalize_addr(&t.config.addr);
            if scheme == "tcp" {
                service = service.replacen("http://", "tcp://", 1);
            }
            Some(Route {
                hostname: url.host_str()?.to_string(),
                port: url.port(),
                scheme,
                service,
                provider: "ngrok".into(),
                connector_key: Some(key.to_string()),
                ephemeral: true,
                source: "discovered".into(),
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_api_to_routes() {
        let json = r#"{"tunnels":[
            {"name":"web","public_url":"https://abc.ngrok-free.app","proto":"https","config":{"addr":"http://localhost:8080","inspect":true}},
            {"name":"ssh","public_url":"tcp://0.tcp.ngrok.io:12345","proto":"tcp","config":{"addr":"localhost:22"}},
            {"name":"short","public_url":"https://def.ngrok.app","proto":"https","config":{"addr":"3000"}}],"uri":"/api/tunnels"}"#;
        let routes = routes(&serde_json::from_str(json).unwrap(), "ngrok@127.0.0.1:4040");
        assert_eq!(routes.len(), 3);
        assert_eq!((routes[0].hostname.as_str(), routes[0].scheme.as_str()), ("abc.ngrok-free.app", "https"));
        assert_eq!(routes[0].service, "http://localhost:8080");
        assert_eq!((routes[1].scheme.as_str(), routes[1].port), ("tcp", Some(12345)));
        assert_eq!(routes[1].service, "tcp://localhost:22");
        assert_eq!(routes[2].service, "http://localhost:3000");
        assert!(routes.iter().all(|r| r.ephemeral));
    }
}
