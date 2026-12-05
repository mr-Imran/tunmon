//! localtunnel (`lt --port 3000`): a Node.js client. Its address is only
//! known in advance when it asks for a fixed `--subdomain`; otherwise the
//! random address it prints can be added as a target.

use super::Discovery;
use crate::model::{Connector, Route};
use crate::util::Proc;

/// Whether a node process is the localtunnel client.
fn is_localtunnel(p: &Proc) -> bool {
    p.args.iter().take(3).any(|a| {
        let base = a.rsplit('/').next().unwrap_or(a);
        base == "lt" || a.contains("/localtunnel/")
    })
}

pub fn discover(procs: &[Proc], d: &mut Discovery) {
    for p in procs.iter().filter(|p| (p.comm == "node" || p.comm == "lt") && is_localtunnel(p)) {
        let key = format!("localtunnel:pid{}", p.pid);
        let route = route(p, &key);
        let note = match &route {
            Some(_) => None,
            None => Some("random address; add it as a target to watch it".to_string()),
        };
        d.routes.extend(route);
        d.authoritative.insert(key.clone());
        d.connectors.push(Connector {
            provider: "localtunnel".into(),
            key,
            pid: Some(p.pid),
            unit: p.unit.clone(),
            unit_user: p.unit_user,
            running: true,
            note,
            ..Default::default()
        });
    }
}

fn route(p: &Proc, key: &str) -> Option<Route> {
    let sub = p.arg(&["--subdomain", "-s"]).filter(|s| !s.is_empty())?;
    let port = p.arg(&["--port", "-p"])?;
    let server = p.arg(&["--host", "-h"]).unwrap_or_else(|| "https://localtunnel.me".into());
    let server_host = reqwest::Url::parse(&server).ok()?.host_str()?.to_string();
    // The public server hands out names under loca.lt.
    let domain = if server_host == "localtunnel.me" { "loca.lt".to_string() } else { server_host };
    let local_host = p.arg(&["--local-host", "-l"]).unwrap_or_else(|| "localhost".into());
    let scheme = if p.args.iter().any(|a| a == "--local-https") { "https" } else { "http" };
    Some(Route {
        hostname: format!("{sub}.{domain}"),
        scheme: "https".into(),
        service: format!("{scheme}://{local_host}:{port}"),
        provider: "localtunnel".into(),
        connector_key: Some(key.to_string()),
        no_tls_verify: p.args.iter().any(|a| a == "--allow-invalid-cert"),
        ephemeral: true,
        source: "discovered".into(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(args: &[&str]) -> Proc {
        Proc { pid: 7, comm: "node".into(), args: args.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn subdomain_gives_a_route() {
        let p = proc(&["node", "/usr/local/bin/lt", "--port", "3000", "--subdomain", "myapp"]);
        assert!(is_localtunnel(&p));
        let r = route(&p, "k").unwrap();
        assert_eq!((r.hostname.as_str(), r.service.as_str()), ("myapp.loca.lt", "http://localhost:3000"));
        let random = proc(&["node", "/usr/lib/node_modules/localtunnel/bin/lt.js", "-p", "8080"]);
        assert!(is_localtunnel(&random));
        assert!(route(&random, "k").is_none());
        assert!(!is_localtunnel(&proc(&["node", "server.js", "--port", "3000"])));
    }
}
