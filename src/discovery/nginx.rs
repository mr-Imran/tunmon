//! nginx: reverse-proxied sites from the running server's config files,
//! following `include` the way nginx does. Static sites and anything
//! without a public-looking `server_name` are left out.

use super::Discovery;
use crate::model::{Connector, Route};
use crate::util::Proc;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
struct Directive {
    name: String,
    args: Vec<String>,
    block: Option<Vec<Directive>>,
}

const MAX_FILES: usize = 300;

pub fn discover(procs: &[Proc], d: &mut Discovery) {
    let Some(master) = procs.iter().find(|p| p.comm == "nginx" && p.args.first().is_some_and(|a| a.starts_with("nginx: master")))
    else {
        return;
    };
    // `nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf`
    let words: Vec<String> = master.args.iter().flat_map(|a| a.split_whitespace().map(str::to_string)).collect();
    let conf = crate::util::arg_value(&words, "-c").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/etc/nginx/nginx.conf"));
    let mut files = 0;
    let Some(tree) = load(&conf, conf.parent().unwrap_or(Path::new("/")), &mut files, 0) else { return };

    let key = "nginx".to_string();
    let routes = routes(&tree, &key);
    d.authoritative.insert(key.clone());
    if routes.is_empty() {
        return;
    }
    d.routes.extend(routes);
    d.connectors.push(Connector {
        provider: "nginx".into(),
        key,
        pid: Some(master.pid),
        unit: master.unit.clone(),
        unit_user: master.unit_user,
        running: true,
        ..Default::default()
    });
}

fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.is_empty() {
            out.push(std::mem::take(cur));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '#' if cur.is_empty() => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '"' | '\'' if cur.is_empty() => {
                let mut s = String::new();
                while let Some(n) = chars.next() {
                    if n == '\\' {
                        if let Some(e) = chars.next() {
                            s.push(e);
                        }
                    } else if n == c {
                        break;
                    } else {
                        s.push(n);
                    }
                }
                out.push(s);
            }
            '{' | '}' | ';' => {
                flush(&mut cur, &mut out);
                out.push(c.to_string());
            }
            c if c.is_whitespace() => flush(&mut cur, &mut out),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut out);
    out
}

fn parse(tokens: &[String], pos: &mut usize) -> Vec<Directive> {
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    while *pos < tokens.len() {
        let t = &tokens[*pos];
        *pos += 1;
        match t.as_str() {
            ";" => {
                if !cur.is_empty() {
                    let name = cur.remove(0);
                    out.push(Directive { name, args: std::mem::take(&mut cur), block: None });
                }
            }
            "{" => {
                let block = parse(tokens, pos);
                let name = if cur.is_empty() { String::new() } else { cur.remove(0) };
                out.push(Directive { name, args: std::mem::take(&mut cur), block: Some(block) });
            }
            "}" => return out,
            _ => cur.push(t.clone()),
        }
    }
    out
}

/// `*` and `?` in the file-name part only, which is all nginx configs use.
fn glob(pattern: &Path) -> Vec<PathBuf> {
    let name = pattern.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !name.contains(['*', '?']) {
        return vec![pattern.to_path_buf()];
    }
    fn matches(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => matches(&p[1..], s) || (!s.is_empty() && matches(p, &s[1..])),
            (Some(b'?'), Some(_)) => matches(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => matches(&p[1..], &s[1..]),
            _ => false,
        }
    }
    let dir = pattern.parent().unwrap_or(Path::new("/"));
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches(name.as_bytes(), n.as_bytes())))
        .collect();
    out.sort();
    out
}

/// Parses a file with every `include` replaced by what it includes.
fn load(path: &Path, prefix: &Path, files: &mut usize, depth: u32) -> Option<Vec<Directive>> {
    if depth > 8 || *files >= MAX_FILES {
        return None;
    }
    *files += 1;
    let text = std::fs::read_to_string(path).ok()?;
    let mut pos = 0;
    let tree = parse(&tokenize(&text), &mut pos);
    Some(expand(tree, prefix, files, depth))
}

fn expand(tree: Vec<Directive>, prefix: &Path, files: &mut usize, depth: u32) -> Vec<Directive> {
    let mut out = Vec::new();
    for mut d in tree {
        if d.name == "include" && d.block.is_none() {
            if let Some(arg) = d.args.first() {
                let p = PathBuf::from(arg);
                let p = if p.is_absolute() { p } else { prefix.join(p) };
                for f in glob(&p) {
                    out.extend(load(&f, prefix, files, depth + 1).unwrap_or_default());
                }
            }
            continue;
        }
        if let Some(block) = d.block.take() {
            d.block = Some(expand(block, prefix, files, depth));
        }
        out.push(d);
    }
    out
}

fn blocks<'a>(tree: &'a [Directive], name: &'a str) -> impl Iterator<Item = &'a Directive> + 'a {
    tree.iter().filter(move |d| d.name == name && d.block.is_some())
}

fn routes(tree: &[Directive], key: &str) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    let mut tls_names: Vec<String> = Vec::new();
    for http in blocks(tree, "http") {
        let body = http.block.as_deref().unwrap_or(&[]);
        let upstreams: HashMap<&str, String> = blocks(body, "upstream")
            .filter_map(|u| {
                let first = u.block.as_ref()?.iter().find(|d| d.name == "server")?.args.first()?.clone();
                Some((u.args.first()?.as_str(), first))
            })
            .collect();
        for server in blocks(body, "server") {
            let s = server.block.as_deref().unwrap_or(&[]);
            let tls =
                s.iter().any(|d| d.name == "listen" && d.args.iter().any(|a| a == "ssl" || a == "quic" || a.ends_with("443")))
                    || s.iter().any(|d| d.name == "ssl_certificate");
            let names: Vec<String> = s
                .iter()
                .filter(|d| d.name == "server_name")
                .flat_map(|d| d.args.iter().cloned())
                .filter(|n| super::public_name(n))
                .map(|n| n.to_lowercase())
                .collect();
            if tls {
                tls_names.extend(names.iter().cloned());
            }
            // Prefer `location /`; otherwise the first location that proxies.
            let locations: Vec<&Directive> = blocks(s, "location").collect();
            let pass = |l: &&Directive| l.block.as_ref()?.iter().find(|d| d.name == "proxy_pass")?.args.first().cloned();
            let target = locations.iter().find(|l| l.args == ["/"]).and_then(pass).or_else(|| locations.iter().find_map(pass));
            let Some(service) = target.and_then(|t| service(&t, &upstreams)) else { continue };
            for name in names {
                if out.iter().any(|r| r.hostname == name) {
                    continue;
                }
                out.push(Route {
                    hostname: name,
                    scheme: "http".into(),
                    service: service.clone(),
                    provider: "nginx".into(),
                    connector_key: Some(key.to_string()),
                    source: "discovered".into(),
                    ..Default::default()
                });
            }
        }
    }
    // A name served over TLS in any server block is checked over https,
    // even when the block that proxies is the plain-http one.
    for r in &mut out {
        if tls_names.contains(&r.hostname) {
            r.scheme = "https".into();
        }
    }
    out
}

/// `proxy_pass` target as a service URL, with upstream names resolved.
fn service(target: &str, upstreams: &HashMap<&str, String>) -> Option<String> {
    if target.contains('$') {
        return None; // decided per request
    }
    let (scheme, rest) = target.split_once("://")?;
    if let Some(sock) = rest.strip_prefix("unix:") {
        return Some(format!("unix:{}", sock.split(':').next().unwrap_or(sock)));
    }
    let hostport = rest.split('/').next().unwrap_or(rest);
    let hostport = upstreams.get(hostport).cloned().unwrap_or_else(|| hostport.to_string());
    if let Some(sock) = hostport.strip_prefix("unix:") {
        return Some(format!("unix:{sock}"));
    }
    Some(format!("{scheme}://{hostport}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_from_config() {
        let text = r#"
events {}
http {
    upstream api_pool { server 127.0.0.1:4000 weight=2; server 127.0.0.1:4001; }
    # The usual pair: redirect on :80, proxy on :443.
    server {
        listen 80;
        server_name app.example.com www.example.com;
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl;
        server_name app.example.com www.example.com;
        location /static/ { root /srv; }
        location / { proxy_pass http://127.0.0.1:3000/; }
    }
    server {
        listen 80;
        server_name api.example.com;
        location /v1 { proxy_pass http://api_pool; }
    }
    server { listen 80 default_server; server_name _; location / { proxy_pass http://127.0.0.1:9; } }
    server { listen 80; server_name static.example.com; root /srv/www; }
    server { listen 80; server_name "dyn.example.com"; location / { proxy_pass http://$backend; } }
}
"#;
        let mut pos = 0;
        let tree = parse(&tokenize(text), &mut pos);
        let r = routes(&tree, "nginx");
        let got: Vec<(&str, &str, &str)> =
            r.iter().map(|r| (r.hostname.as_str(), r.scheme.as_str(), r.service.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("app.example.com", "https", "http://127.0.0.1:3000"),
                ("www.example.com", "https", "http://127.0.0.1:3000"),
                ("api.example.com", "http", "http://127.0.0.1:4000"),
            ]
        );
    }

    #[test]
    fn includes_and_globs() {
        let dir = std::env::temp_dir().join(format!("tunmon-nginx-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sites-enabled")).unwrap();
        std::fs::write(dir.join("nginx.conf"), "http { include sites-enabled/*; }").unwrap();
        std::fs::write(
            dir.join("sites-enabled/a"),
            "server { server_name a.example.com; location / { proxy_pass http://localhost:8080; } }",
        )
        .unwrap();
        std::fs::write(
            dir.join("sites-enabled/b.conf"),
            "server { server_name b.example.com; location / { proxy_pass http://unix:/run/app.sock:/; } }",
        )
        .unwrap();
        let mut files = 0;
        let tree = load(&dir.join("nginx.conf"), &dir, &mut files, 0).unwrap();
        let r = routes(&tree, "nginx");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].service, "http://localhost:8080");
        assert_eq!(r[1].service, "unix:/run/app.sock");
    }
}
