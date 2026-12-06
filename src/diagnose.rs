//! Turns raw facts into a verdict, a one-line reason and a suggested fix.
//! Rules run in the order a request travels: connector, DNS, TCP, TLS,
//! edge response, origin. The first broken stage is the cause.

use crate::check::{ConnectorFact, Facts, HttpOk, OriginErr, OriginErrKind, OriginFact, PublicDns, TlsErrKind};
use crate::config::{Config, Target};
use crate::model::{Connector, Report, Route, Step, StepStatus, Verdict};
use crate::util;

pub struct Diagnosis {
    pub verdict: Verdict,
    pub cause: &'static str,
    pub summary: String,
    pub hint: Option<String>,
}

fn diag(verdict: Verdict, cause: &'static str, summary: impl Into<String>, hint: Option<String>) -> Diagnosis {
    Diagnosis { verdict, cause, summary: summary.into(), hint }
}

fn down(cause: &'static str, summary: impl Into<String>, hint: impl Into<String>) -> Diagnosis {
    diag(Verdict::Down, cause, summary, Some(hint.into()))
}

fn start_hint(conn: Option<&Connector>, prog: &str) -> String {
    match conn.and_then(|c| c.unit.as_ref().map(|u| (u, c.unit_user))) {
        Some((unit, true)) => format!("Start it: systemctl --user start {unit}"),
        Some((unit, false)) => format!("Start it: sudo systemctl start {unit}"),
        None => format!("Start {prog} again."),
    }
}

/// Cloudflare's own error number (1xxx), from a plain-text or HTML error page.
fn cf_error_code(body: &str) -> Option<u32> {
    let lower = body.to_lowercase();
    for marker in ["error code: ", "cf-error-code\">", "error "] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(marker) {
            rest = &rest[pos + marker.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                if (1000..2000).contains(&n) {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn cf_status_meaning(status: u16) -> Option<&'static str> {
    Some(match status {
        520 => "the origin returned an empty or invalid response",
        521 => "the origin refused the connection",
        522 => "the connection to the origin timed out",
        523 => "the origin is unreachable",
        524 => "the origin took too long to answer",
        525 => "the TLS handshake with the origin failed",
        526 => "the origin's certificate is invalid",
        530 => "Cloudflare could not reach the origin",
        _ => return None,
    })
}

fn origin_err(f: &Facts) -> Option<(&str, &OriginErr)> {
    match &f.origin {
        OriginFact::Http { target, res: Err(e) } | OriginFact::Tcp { target, res: Err(e) } => Some((target, e)),
        _ => None,
    }
}

fn origin_problem(route: &Route, f: &Facts, cfg: &Config) -> Option<Diagnosis> {
    let (target, e) = origin_err(f)?;
    let host = route.id();
    Some(match e.kind {
        OriginErrKind::Refused => {
            let note = e.listening.clone().unwrap_or_else(|| "connection refused".into());
            let hint = if note.contains("only listening") {
                format!("The service is bound to a different address than {target}. Make it listen there, or change the service URL for {host}.")
            } else {
                format!("Start the service that should be on {target}, or correct the service URL for {host} in the tunnel config.")
            };
            down("origin_down", format!("{note} (origin {target})"), hint)
        }
        OriginErrKind::Timeout => down(
            "origin_timeout",
            format!("origin {target} did not answer within {}s", cfg.timeout_secs),
            "The local service is hung, overloaded or blocked by a firewall.",
        ),
        OriginErrKind::Dns => down(
            "origin_dns",
            format!("the origin host in {target} does not resolve"),
            format!("Fix the hostname in the service URL for {host}."),
        ),
        OriginErrKind::Tls => down(
            "origin_tls",
            format!("TLS to origin {target} failed: {}", e.msg),
            "If the service speaks plain HTTP, use http:// in the service URL. For a self-signed certificate, enable noTLSVerify on this route.",
        ),
        OriginErrKind::Other => down(
            "origin_error",
            format!("origin {target} failed: {}", e.msg),
            "Check the local service and its logs.",
        ),
    })
}

/// Verdict when the public side was not probed (wildcards, catch-alls).
fn origin_only(route: &Route, f: &Facts, cfg: &Config, target: Option<&Target>) -> Diagnosis {
    if let Some(p) = origin_problem(route, f, cfg) {
        return p;
    }
    let why = f.edge_skipped.clone().unwrap_or_default();
    match &f.origin {
        OriginFact::Http { target, res: Ok((status, _)) } if *status >= 500 => down(
            "app_error",
            format!("the service on {target} is returning HTTP {status}"),
            "The tunnel is fine; check the application's logs.",
        ),
        OriginFact::Http { res: Ok((status, _)), .. } => {
            let problem = f
                .origin_body
                .as_ref()
                .filter(|_| (200..300).contains(status))
                .and_then(|(body, cut)| crate::content::inspect(body, *cut, &route.hostname, target, cfg.detect_error_pages));
            match problem {
                Some(p) => down(p.cause, p.summary, p.hint),
                None => diag(Verdict::Healthy, "ok", format!("origin answers HTTP {status} ({why})"), None),
            }
        }
        OriginFact::Tcp { res: Ok(_), .. } => diag(Verdict::Healthy, "ok", format!("origin accepts connections ({why})"), None),
        OriginFact::Builtin(b) => diag(Verdict::Healthy, "ok", format!("served by the connector itself ({b})"), None),
        _ => diag(Verdict::Unknown, "not_checked", format!("nothing to check: {why}"), None),
    }
}

/// An HTTP 2xx is only healthy if its content is what it should be.
fn content_problem(route: &Route, h: &HttpOk, cfg: &Config, target: Option<&Target>) -> Option<crate::content::Problem> {
    if !(200..300).contains(&h.status) {
        return None;
    }
    crate::content::inspect(&h.body, h.body_truncated, &route.hostname, target, cfg.detect_error_pages)
}

fn ok_unless_content(route: &Route, h: &HttpOk, cfg: &Config, target: Option<&Target>) -> Diagnosis {
    match content_problem(route, h, cfg, target) {
        Some(p) => down(p.cause, p.summary, p.hint),
        None => diag(Verdict::Healthy, "ok", format!("HTTP {} in {} ms", h.status, h.ms), None),
    }
}

fn http_diagnosis(
    route: &Route,
    conn: Option<&Connector>,
    f: &Facts,
    h: &HttpOk,
    cfg: &Config,
    target: Option<&Target>,
) -> Diagnosis {
    let host = &route.hostname;
    let cf = route.provider == "cloudflared" || h.cf_ray;

    if let Some(err) = &h.ngrok_error {
        return match err.as_str() {
            "ERR_NGROK_8012" => origin_problem(route, f, cfg).unwrap_or_else(|| {
                down(
                    "origin_down",
                    "ngrok could not connect to the upstream service",
                    "Start the local service this tunnel forwards to.",
                )
            }),
            "ERR_NGROK_3200" => {
                down("tunnel_offline", "this ngrok endpoint is offline", "Start the ngrok agent for this endpoint.")
            }
            other => down(
                "ngrok_error",
                format!("ngrok returned {other} (HTTP {})", h.status),
                format!("See https://ngrok.com/docs/errors/{}", other.to_lowercase()),
            ),
        };
    }

    let code = cf_error_code(&h.body);
    if cf && code == Some(1016) {
        return down(
            "origin_dns",
            format!("Cloudflare cannot resolve the origin for {host} (error 1016)"),
            "The DNS record points at a tunnel or hostname that no longer exists. Re-create the route for this hostname.",
        );
    }
    if cf && (h.status == 530 || code == Some(1033)) {
        let hint = match (&f.connector, conn.and_then(|c| c.tunnel_id.as_ref())) {
            (ConnectorFact::Ready(_), Some(id)) => format!(
                "cloudflared here is connected (tunnel {id}), so the DNS record for {host} most likely points at a different tunnel. Its CNAME should be {id}.cfargotunnel.com."
            ),
            (ConnectorFact::Ready(_), None) => format!("The DNS record for {host} most likely points at a different tunnel than the one running here."),
            _ => start_hint(conn, "cloudflared"),
        };
        return down("tunnel_not_connected", format!("Cloudflare has no live connector for {host} (error 1033)"), hint);
    }

    // Requests stopped by Cloudflare before they reach the tunnel tell us
    // nothing about the app, so the local origin check decides.
    let gate = if (300..400).contains(&h.status) && h.location.as_deref().is_some_and(|l| l.contains("cloudflareaccess.com")) {
        Some("protected by Cloudflare Access")
    } else if h.cf_mitigated.is_some() {
        Some("Cloudflare is challenging automated requests")
    } else {
        None
    };
    if let Some(why) = gate {
        if let Some(p) = origin_problem(route, f, cfg) {
            return p;
        }
        let origin = match &f.origin {
            OriginFact::Http { res: Ok((s, _)), .. } => format!("origin answers HTTP {s}"),
            _ => "origin not verified".to_string(),
        };
        return diag(Verdict::Healthy, "gated", format!("{why}; {origin}"), None);
    }

    if let Some(expect) = target.and_then(|t| t.expect_status.as_ref()) {
        if expect.contains(&h.status) {
            return ok_unless_content(route, h, cfg, target);
        }
        if h.status < 500 {
            let list: Vec<String> = expect.iter().map(|s| s.to_string()).collect();
            return down(
                "unexpected_status",
                format!("returned HTTP {}, expected {}", h.status, list.join(" or ")),
                "The tunnel works; the application is not answering the way the config expects.",
            );
        }
    }

    if h.status >= 500 {
        if let Some(p) = origin_problem(route, f, cfg) {
            return p;
        }
        return match &f.origin {
            OriginFact::Http { target, res: Ok((s, _)) } if *s >= 500 => down(
                "app_error",
                format!("the service on {target} is returning HTTP {s}"),
                "The tunnel is fine; check the application's logs.",
            ),
            OriginFact::Http { target, res: Ok((s, _)) } => down(
                "origin_mismatch",
                format!("public URL returns HTTP {}, yet {target} answers HTTP {s} locally", h.status),
                format!(
                    "{} cannot use the origin the way this check can. Usual causes: the service URL says http:// but the app wants https:// (or the reverse), or {} runs as another user or in a container where `localhost` is a different machine.",
                    route.provider, route.provider
                ),
            ),
            _ => {
                let meaning = cf_status_meaning(h.status).filter(|_| cf).map(|m| format!(": {m}")).unwrap_or_default();
                down("http_error", format!("returns HTTP {}{meaning}", h.status), "Check the connector's logs and the local service.")
            }
        };
    }

    ok_unless_content(route, h, cfg, target)
}

/// `None` when the public side was not probed at all.
fn edge_diagnosis(
    route: &Route,
    conn: Option<&Connector>,
    f: &Facts,
    cfg: &Config,
    target: Option<&Target>,
) -> Option<Diagnosis> {
    if f.edge_skipped.is_some() {
        return None;
    }
    let dns = f.dns.as_ref()?;
    let host = &route.hostname;
    let tunnel_cname = conn.and_then(|c| c.tunnel_id.as_ref()).map(|id| format!("{id}.cfargotunnel.com"));

    if matches!(dns.public, Some(PublicDns::NxDomain | PublicDns::NoRecords)) {
        let hint = match (&route.provider[..], &tunnel_cname) {
            ("cloudflared", Some(cname)) => format!(
                "Create a proxied CNAME for {host} pointing at {cname} (or run: cloudflared tunnel route dns <tunnel> {host})."
            ),
            _ => format!("Create the DNS record for {host}."),
        };
        return Some(down("dns_missing", format!("{host} has no DNS record"), hint));
    }
    if let (Err(e), false) = (&dns.system, matches!(dns.public, Some(PublicDns::Ips(_)))) {
        return Some(down(
            "dns_failed",
            format!("{host} does not resolve: {e}"),
            "Check the DNS record and this machine's resolver.",
        ));
    }

    let ips = dns.authoritative_ips();
    let off_cloudflare = route.provider == "cloudflared" && !ips.is_empty() && !ips.iter().any(|ip| util::is_cloudflare_ip(*ip));

    let mut d = match (&f.tcp, &f.tls, &f.http) {
        (Some(Err(e)), _, _) => down(
            "edge_unreachable",
            format!("cannot connect to {host}: {e}"),
            "This machine could not reach the public endpoint. Check its internet connection and outbound firewall.",
        ),
        (_, Some(Err(e)), _) => {
            let (cause, what) = match e.kind {
                TlsErrKind::Expired => ("tls_expired", "the certificate has expired".to_string()),
                TlsErrKind::NameMismatch => ("tls_name_mismatch", format!("the certificate is not valid for {host}")),
                TlsErrKind::UnknownIssuer => {
                    ("tls_untrusted", "the certificate is not issued by a trusted authority".to_string())
                }
                TlsErrKind::Handshake => ("tls_failed", format!("TLS handshake failed: {}", e.msg)),
            };
            let hint = if route.provider == "cloudflared" && host.split('.').count() >= 4 {
                format!("Cloudflare's free Universal SSL covers only one subdomain level (*.example.com). If {host} is nested deeper, it needs an Advanced Certificate or a shallower name.")
            } else {
                "Check the certificate served for this hostname.".to_string()
            };
            down(cause, what, hint)
        }
        (_, _, Some(Err(e))) => down(
            "edge_request_failed",
            format!("request to {host} failed: {e}"),
            "The endpoint accepted the connection but did not answer the request.",
        ),
        (_, _, Some(Ok(h))) => http_diagnosis(route, conn, f, h, cfg, target),
        // No HTTP expected (raw TCP tunnel): reachable edge plus a live origin.
        (Some(Ok(_)), _, None) => {
            origin_problem(route, f, cfg).unwrap_or_else(|| diag(Verdict::Healthy, "ok", "accepting connections", None))
        }
        (None, _, None) => down("edge_unreachable", format!("no address to connect to for {host}"), "Check the DNS record."),
    };

    if off_cloudflare {
        let shown: Vec<String> = ips.iter().take(2).map(|ip| ip.to_string()).collect();
        let verdict = if d.verdict == Verdict::Healthy { Verdict::Degraded } else { Verdict::Down };
        let hint = match &tunnel_cname {
            Some(cname) => format!("Point the DNS record for {host} at {cname} with the Cloudflare proxy enabled."),
            None => format!("Point the DNS record for {host} at the tunnel, with the Cloudflare proxy enabled."),
        };
        return Some(diag(
            verdict,
            "dns_not_cloudflare",
            format!("{host} resolves to {}, which is not Cloudflare, so traffic is not using this tunnel", shown.join(", ")),
            Some(hint),
        ));
    }

    if d.verdict == Verdict::Healthy {
        if let Err(e) = &dns.system {
            d = diag(
                Verdict::Degraded,
                "local_dns",
                format!("{host} is reachable, but this machine's resolver cannot resolve it ({e})"),
                Some("Public DNS has the record. Check /etc/resolv.conf, a local DNS filter (Pi-hole, AdGuard) or a stale negative cache.".into()),
            );
        } else if let Some(days) =
            f.tls.as_ref().and_then(|t| t.as_ref().ok()).and_then(|t| t.days_left).filter(|d| *d < cfg.cert_warn_days)
        {
            d = diag(
                Verdict::Degraded,
                "cert_expiring",
                format!("certificate expires in {days} days"),
                Some("Renew the certificate, or check why automatic renewal has not happened.".into()),
            );
        } else if let Some(Ok(h)) = f.http.as_ref().filter(|h| h.as_ref().is_ok_and(|h| h.ms > cfg.slow_ms)) {
            let hint = match &f.origin {
                OriginFact::Http { res: Ok((_, oms)), .. } if *oms * 2 > h.ms => {
                    format!("The origin itself took {oms} ms locally, so the application is the slow part.")
                }
                OriginFact::Http { res: Ok((_, oms)), .. } => {
                    format!(
                        "The origin answered in {oms} ms locally, so the delay is on the network path, not in the application."
                    )
                }
                _ => "Compare with the local service's own response time.".to_string(),
            };
            d = diag(Verdict::Degraded, "slow", format!("slow response: {} ms (limit {} ms)", h.ms, cfg.slow_ms), Some(hint));
        }
    }
    Some(d)
}

pub fn diagnose(route: &Route, conn: Option<&Connector>, f: &Facts, cfg: &Config, target: Option<&Target>) -> Diagnosis {
    let prog = route.provider.as_str();
    let edge = edge_diagnosis(route, conn, f, cfg, target);
    match f.connector {
        ConnectorFact::NotRunning => {
            if edge.as_ref().is_some_and(|e| e.verdict == Verdict::Healthy) {
                return diag(
                    Verdict::Degraded,
                    "connector_missing",
                    format!("{} still answers, but the {prog} that served it from this machine is not running", route.id()),
                    Some(format!(
                        "If the tunnel now runs elsewhere: tunmon forget {}. Otherwise: {}",
                        route.hostname,
                        start_hint(conn, prog)
                    )),
                );
            }
            return down("connector_down", format!("{prog} is not running"), start_hint(conn, prog));
        }
        ConnectorFact::NoEdge => {
            let server = conn.and_then(|c| c.edge_locations.first()).map(String::as_str).unwrap_or("its server");
            return match prog {
                "frp" => down(
                    "connector_disconnected",
                    "frpc is running but none of its proxies are up",
                    format!("frpc cannot register with {server}. Check serverAddr, the auth token and that frps is running there; the exact error is in frpc's log."),
                ),
                "tailscale" => down("connector_disconnected", "tailscale is not connected", "Run: tailscale up"),
                _ => down(
                    "connector_disconnected",
                    format!("{prog} is running but has no connection to the edge"),
                    "Check this machine's internet access and that outbound port 7844 (TCP and UDP) is allowed, then look at the connector's logs.",
                ),
            };
        }
        _ => {}
    }
    edge.unwrap_or_else(|| origin_only(route, f, cfg, target))
}

fn step(name: &str, status: StepStatus, detail: impl Into<String>, ms: Option<u64>) -> Step {
    Step { name: name.to_string(), status, detail: detail.into(), ms }
}

fn steps(route: &Route, conn: Option<&Connector>, f: &Facts, cfg: &Config, target: Option<&Target>) -> Vec<Step> {
    use StepStatus::*;
    let mut out = Vec::new();

    if let Some(c) = conn {
        let mut who = Vec::new();
        if let Some(pid) = c.pid {
            who.push(format!("pid {pid}"));
        }
        if let Some(unit) = &c.unit {
            who.push(unit.clone());
        }
        let who = if who.is_empty() { String::new() } else { format!(" ({})", who.join(", ")) };
        let (status, detail) = match &f.connector {
            ConnectorFact::Ready(n) if c.ready_connections.is_some() => {
                let via =
                    if c.edge_locations.is_empty() { String::new() } else { format!(" via {}", c.edge_locations.join(", ")) };
                let what = if c.provider == "frp" { "proxies up" } else { "edge connections" };
                (Pass, format!("{} has {n} {what}{via}{who}", c.provider))
            }
            ConnectorFact::Ready(_) => (Pass, format!("{} is running{who}", c.provider)),
            ConnectorFact::NoEdge => {
                let what = match c.provider.as_str() {
                    "frp" => "no proxies up",
                    "tailscale" => "is not connected to the tailnet",
                    _ => "0 edge connections",
                };
                let verb = if c.provider == "tailscale" { "" } else { "has " };
                (Fail, format!("{} is running but {verb}{what}{who}", c.provider))
            }
            ConnectorFact::NotRunning => {
                let note = c.note.as_ref().map(|n| format!(" ({n})")).unwrap_or_default();
                (Fail, format!("{} is not running{note}", c.provider))
            }
            ConnectorFact::Opaque => (Warn, format!("{} is running{who}, but its status endpoint is not reachable", c.provider)),
            ConnectorFact::NotApplicable => (Skip, String::new()),
        };
        out.push(step("connector", status, detail, None));
    }

    if let Some(reason) = &f.edge_skipped {
        out.push(step("edge", Skip, reason.clone(), None));
    }

    if let Some(dns) = &f.dns {
        let list = |ips: &[std::net::IpAddr]| {
            let mut s: Vec<String> = ips.iter().take(3).map(|ip| ip.to_string()).collect();
            if ips.len() > 3 {
                s.push(format!("+{} more", ips.len() - 3));
            }
            s.join(", ")
        };
        let ips = dns.authoritative_ips();
        let cf = if !ips.is_empty() && ips.iter().all(|ip| util::is_cloudflare_ip(*ip)) { " (Cloudflare)" } else { "" };
        let (status, detail) = match (&dns.system, &dns.public) {
            (_, Some(PublicDns::NxDomain)) => (Fail, "NXDOMAIN: no such record".to_string()),
            (_, Some(PublicDns::NoRecords)) => (Fail, "the name exists but has no A or AAAA record".to_string()),
            (Err(e), Some(PublicDns::Ips(p))) => {
                (Warn, format!("local resolver failed ({e}); public DNS answers {}{cf}", list(p)))
            }
            (Err(e), _) => (Fail, e.clone()),
            (Ok(s), Some(PublicDns::Ips(p))) if !s.iter().any(|ip| p.contains(ip)) => {
                (Pass, format!("{}{cf}; local resolver answers {}", list(p), list(s)))
            }
            (Ok(s), _) => (Pass, format!("{}{cf}", list(s))),
        };
        out.push(step("dns", status, detail, Some(dns.ms)));
    }

    match &f.tcp {
        Some(Ok(t)) => out.push(step("tcp", Pass, format!("connected to {}", t.addr), Some(t.ms))),
        Some(Err(e)) => out.push(step("tcp", Fail, e.clone(), None)),
        None => {}
    }

    match &f.tls {
        Some(Ok(t)) => {
            let issuer = t.issuer.as_ref().map(|i| format!(" from {i}")).unwrap_or_default();
            match t.days_left {
                Some(d) if d < cfg.cert_warn_days => {
                    out.push(step("tls", Warn, format!("certificate{issuer} expires in {d} days"), Some(t.ms)))
                }
                Some(d) => out.push(step("tls", Pass, format!("valid certificate{issuer}, {d} days left"), Some(t.ms))),
                None => out.push(step("tls", Pass, format!("valid certificate{issuer}"), Some(t.ms))),
            }
        }
        Some(Err(e)) => out.push(step("tls", Fail, e.msg.clone(), None)),
        None => {}
    }

    match &f.http {
        Some(Ok(h)) => {
            let code = cf_error_code(&h.body).map(|c| format!(" (Cloudflare error {c})")).unwrap_or_default();
            let extra = match (&h.ngrok_error, &h.cf_mitigated, &h.location) {
                (Some(e), _, _) => format!(" ({e})"),
                (_, Some(m), _) => format!(" (cf-mitigated: {m})"),
                (_, _, Some(l)) if (300..400).contains(&h.status) => {
                    format!(" -> {}", l.split('?').next().unwrap_or(l))
                }
                _ => String::new(),
            };
            let content = content_problem(route, h, cfg, target);
            let status = if h.status >= 500 || h.ngrok_error.is_some() || content.is_some() {
                Fail
            } else if h.cf_mitigated.is_some() {
                Warn
            } else {
                Pass
            };
            let extra = match &content {
                Some(p) => format!(", but {}", p.summary.trim_start_matches("answers HTTP 200, but ")),
                None => extra,
            };
            out.push(step("edge", status, format!("HTTP {}{code}{extra}", h.status), Some(h.ms)));
        }
        Some(Err(e)) => out.push(step("edge", Fail, e.clone(), None)),
        None => {}
    }

    match &f.origin {
        OriginFact::Unchecked => {}
        OriginFact::Skipped(why) => out.push(step("origin", Skip, why.clone(), None)),
        OriginFact::Builtin(b) => out.push(step("origin", Pass, format!("{b}, served by {} itself", route.provider), None)),
        OriginFact::Http { target, res: Ok((s, ms)) } => {
            out.push(step("origin", if *s >= 500 { Fail } else { Pass }, format!("{target} answers HTTP {s}"), Some(*ms)))
        }
        OriginFact::Tcp { target, res: Ok(ms) } => {
            out.push(step("origin", Pass, format!("{target} accepts connections"), Some(*ms)))
        }
        OriginFact::Http { target, res: Err(e) } | OriginFact::Tcp { target, res: Err(e) } => {
            let detail = match (&e.kind, &e.listening) {
                (OriginErrKind::Refused, Some(note)) => format!("{target} refused the connection: {note}"),
                (OriginErrKind::Timeout, _) => format!("{target} did not answer in time"),
                _ => format!("{target}: {}", e.msg),
            };
            out.push(step("origin", Fail, detail, None));
        }
    }
    out
}

pub fn report(route: &Route, conn: Option<&Connector>, f: &Facts, cfg: &Config, target: Option<&Target>) -> Report {
    let d = diagnose(route, conn, f, cfg, target);
    let http = f.http.as_ref().and_then(|h| h.as_ref().ok());
    Report {
        id: route.id(),
        hostname: route.hostname.clone(),
        service: route.service.clone(),
        provider: route.provider.clone(),
        connector_key: route.connector_key.clone(),
        source: route.source.clone(),
        verdict: d.verdict,
        cause: d.cause.to_string(),
        summary: d.summary,
        hint: d.hint,
        steps: steps(route, conn, f, cfg, target),
        http_status: http.map(|h| h.status),
        latency_ms: http.map(|h| h.ms).or_else(|| f.tcp.as_ref().and_then(|t| t.as_ref().ok()).map(|t| t.ms)),
        origin_status: match &f.origin {
            OriginFact::Http { res: Ok((s, _)), .. } => Some(*s),
            _ => None,
        },
        cert_days_left: f.tls.as_ref().and_then(|t| t.as_ref().ok()).and_then(|t| t.days_left),
        cert_issuer: f.tls.as_ref().and_then(|t| t.as_ref().ok()).and_then(|t| t.issuer.clone()),
        ips: f.dns.as_ref().map(|d| d.authoritative_ips().iter().take(4).map(|ip| ip.to_string()).collect()).unwrap_or_default(),
        checked_at: util::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{DnsFact, TcpOk, TlsErr, TlsOk};
    use std::net::IpAddr;

    const TUNNEL: &str = "3f6c1d2e-8a4b-4c7d-9e21-5b0f7a6c4d18";

    fn route() -> Route {
        Route {
            hostname: "app.example.com".into(),
            scheme: "https".into(),
            service: "http://localhost:3000".into(),
            provider: "cloudflared".into(),
            connector_key: Some(TUNNEL.into()),
            source: "discovered".into(),
            ..Default::default()
        }
    }

    fn connector() -> Connector {
        Connector {
            provider: "cloudflared".into(),
            key: TUNNEL.into(),
            tunnel_id: Some(TUNNEL.into()),
            unit: Some("cloudflared-app.service".into()),
            unit_user: true,
            running: true,
            ready_connections: Some(4),
            ..Default::default()
        }
    }

    fn cf_ips() -> Vec<IpAddr> {
        vec!["104.16.132.229".parse().unwrap()]
    }

    /// Everything working: the baseline each test breaks one piece of.
    fn healthy() -> Facts {
        Facts {
            connector: ConnectorFact::Ready(4),
            edge_skipped: None,
            dns: Some(DnsFact { system: Ok(cf_ips()), public: Some(PublicDns::Ips(cf_ips())), ms: 5 }),
            tcp: Some(Ok(TcpOk { addr: "104.16.132.229:443".parse().unwrap(), ms: 10 })),
            tls: Some(Ok(TlsOk { days_left: Some(60), issuer: Some("Google Trust Services".into()), ms: 20 })),
            http: Some(Ok(HttpOk { status: 200, ms: 120, cf_ray: true, ..Default::default() })),
            origin: OriginFact::Http { target: "http://localhost:3000".into(), res: Ok((200, 3)) },
            origin_body: None,
        }
    }

    fn http(status: u16, body: &str) -> Option<Result<HttpOk, String>> {
        Some(Ok(HttpOk { status, ms: 100, cf_ray: true, body: body.into(), ..Default::default() }))
    }

    fn refused() -> OriginFact {
        OriginFact::Http {
            target: "http://localhost:3000".into(),
            res: Err(OriginErr {
                kind: OriginErrKind::Refused,
                msg: "connection refused".into(),
                listening: Some("nothing is listening on port 3000".into()),
            }),
        }
    }

    fn run(f: &Facts) -> Diagnosis {
        diagnose(&route(), Some(&connector()), f, &Config::default(), None)
    }

    #[test]
    fn all_good() {
        let d = run(&healthy());
        assert_eq!((d.verdict, d.cause), (Verdict::Healthy, "ok"));
        assert_eq!(d.summary, "HTTP 200 in 120 ms");
    }

    #[test]
    fn app_not_running_is_blamed_on_the_origin() {
        let mut f = healthy();
        f.http = http(502, "error code: 502");
        f.origin = refused();
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "origin_down"));
        assert_eq!(d.summary, "nothing is listening on port 3000 (origin http://localhost:3000)");
        assert!(d.hint.unwrap().starts_with("Start the service"));
    }

    #[test]
    fn service_bound_to_another_address() {
        let mut f = healthy();
        f.http = http(502, "");
        f.origin = OriginFact::Http {
            target: "http://localhost:3000".into(),
            res: Err(OriginErr {
                kind: OriginErrKind::Refused,
                msg: "refused".into(),
                listening: Some("port 3000 is only listening on 192.168.1.5".into()),
            }),
        };
        assert!(run(&f).hint.unwrap().contains("bound to a different address"));
    }

    #[test]
    fn error_1033_with_live_connector_points_at_dns() {
        let mut f = healthy();
        f.http = http(530, "error code: 1033");
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "tunnel_not_connected"));
        assert!(d.hint.unwrap().contains(&format!("{TUNNEL}.cfargotunnel.com")));
    }

    #[test]
    fn connector_states_come_first() {
        let mut f = healthy();
        f.connector = ConnectorFact::NotRunning;
        f.http = http(530, "error code: 1033");
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "connector_down"));
        assert_eq!(d.hint.as_deref(), Some("Start it: systemctl --user start cloudflared-app.service"));

        // Still answering means another machine serves it now.
        f.http = http(200, "");
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Degraded, "connector_missing"));

        f.connector = ConnectorFact::NoEdge;
        assert_eq!(run(&f).cause, "connector_disconnected");
    }

    #[test]
    fn dns_problems() {
        let mut f = healthy();
        f.dns = Some(DnsFact { system: Err("Name or service not known".into()), public: Some(PublicDns::NxDomain), ms: 5 });
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "dns_missing"));
        assert!(d.hint.unwrap().contains("cfargotunnel.com"));

        // Only this machine cannot resolve it: the tunnel itself is fine.
        let mut f = healthy();
        f.dns = Some(DnsFact { system: Err("timeout".into()), public: Some(PublicDns::Ips(cf_ips())), ms: 5 });
        assert_eq!((run(&f).verdict, run(&f).cause), (Verdict::Degraded, "local_dns"));

        // Record exists but bypasses Cloudflare.
        let mut f = healthy();
        let elsewhere: Vec<IpAddr> = vec!["203.0.113.9".parse().unwrap()];
        f.dns = Some(DnsFact { system: Ok(elsewhere.clone()), public: Some(PublicDns::Ips(elsewhere)), ms: 5 });
        assert_eq!((run(&f).verdict, run(&f).cause), (Verdict::Degraded, "dns_not_cloudflare"));
        f.http = http(502, "");
        assert_eq!(run(&f).verdict, Verdict::Down);
    }

    #[test]
    fn tls_problems() {
        let mut f = healthy();
        f.tls = Some(Err(TlsErr { kind: TlsErrKind::Expired, msg: "expired".into() }));
        f.http = None;
        assert_eq!(run(&f).cause, "tls_expired");

        let mut f = healthy();
        f.tls = Some(Ok(TlsOk { days_left: Some(3), issuer: None, ms: 1 }));
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Degraded, "cert_expiring"));
    }

    #[test]
    fn server_errors_are_attributed() {
        // The app itself fails.
        let mut f = healthy();
        f.http = http(500, "");
        f.origin = OriginFact::Http { target: "http://localhost:3000".into(), res: Ok((500, 3)) };
        assert_eq!(run(&f).cause, "app_error");

        // The app is fine locally, so the fault is between edge and app.
        f.http = http(502, "");
        f.origin = OriginFact::Http { target: "http://localhost:3000".into(), res: Ok((200, 3)) };
        assert_eq!(run(&f).cause, "origin_mismatch");

        // 4xx is the app talking, not a broken tunnel.
        f.http = http(404, "");
        assert_eq!(run(&f).verdict, Verdict::Healthy);
    }

    #[test]
    fn access_and_challenges_defer_to_the_origin() {
        let mut f = healthy();
        f.http = Some(Ok(HttpOk {
            status: 302,
            ms: 50,
            cf_ray: true,
            location: Some("https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com".into()),
            ..Default::default()
        }));
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Healthy, "gated"));
        f.origin = refused();
        assert_eq!(run(&f).cause, "origin_down");

        let mut f = healthy();
        f.http =
            Some(Ok(HttpOk { status: 403, ms: 50, cf_ray: true, cf_mitigated: Some("challenge".into()), ..Default::default() }));
        assert_eq!(run(&f).cause, "gated");
    }

    #[test]
    fn slow_and_expected_status() {
        let mut f = healthy();
        f.http = Some(Ok(HttpOk { status: 200, ms: 9000, cf_ray: true, ..Default::default() }));
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Degraded, "slow"));
        assert!(d.hint.unwrap().contains("network path"));

        let target = Target { hostname: "app.example.com".into(), expect_status: Some(vec![200]), ..Default::default() };
        let mut f = healthy();
        f.http = http(404, "");
        let d = diagnose(&route(), Some(&connector()), &f, &Config::default(), Some(&target));
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "unexpected_status"));
    }

    #[test]
    fn a_200_must_have_the_right_content() {
        let mut f = healthy();
        f.http = http(200, "<html><head><title>Welcome to nginx!</title></head>");
        let d = run(&f);
        assert_eq!((d.verdict, d.cause), (Verdict::Down, "default_page"));
        let edge =
            steps(&route(), Some(&connector()), &f, &Config::default(), None).into_iter().find(|s| s.name == "edge").unwrap();
        assert_eq!(edge.status, StepStatus::Fail);
        assert_eq!(edge.detail, "HTTP 200, but serves nginx's default welcome page instead of your app");

        let cfg = Config { detect_error_pages: false, ..Config::default() };
        assert_eq!(diagnose(&route(), Some(&connector()), &f, &cfg, None).verdict, Verdict::Healthy);

        let target = Target { hostname: "app.example.com".into(), expect_json: Some("status=ok".into()), ..Default::default() };
        f.http = http(200, r#"{"status":"degraded"}"#);
        let d = diagnose(&route(), Some(&connector()), &f, &Config::default(), Some(&target));
        assert_eq!(
            (d.verdict, d.cause, d.summary.as_str()),
            (Verdict::Down, "json_mismatch", "`status` is degraded, expected ok")
        );
        f.http = http(200, r#"{"status":"ok"}"#);
        assert_eq!(diagnose(&route(), Some(&connector()), &f, &Config::default(), Some(&target)).verdict, Verdict::Healthy);
    }

    #[test]
    fn unprobeable_routes_use_the_origin() {
        let mut r = route();
        r.hostname = "*.example.com".into();
        let mut f = Facts {
            connector: ConnectorFact::Ready(4),
            edge_skipped: r.edge_skip_reason().map(str::to_string),
            origin: OriginFact::Http { target: "http://localhost:3000".into(), res: Ok((200, 2)) },
            ..Default::default()
        };
        assert_eq!(diagnose(&r, Some(&connector()), &f, &Config::default(), None).verdict, Verdict::Healthy);
        f.origin_body = Some(("<title>500 Internal Server Error</title>".into(), false));
        assert_eq!(diagnose(&r, Some(&connector()), &f, &Config::default(), None).cause, "error_page");
        f.origin = refused();
        assert_eq!(diagnose(&r, Some(&connector()), &f, &Config::default(), None).cause, "origin_down");
    }

    #[test]
    fn ngrok_errors() {
        let mut r = route();
        r.provider = "ngrok".into();
        let mut f = healthy();
        f.http = Some(Ok(HttpOk { status: 502, ms: 50, ngrok_error: Some("ERR_NGROK_8012".into()), ..Default::default() }));
        f.origin = refused();
        assert_eq!(diagnose(&r, None, &f, &Config::default(), None).cause, "origin_down");
        f.http = Some(Ok(HttpOk { status: 404, ms: 50, ngrok_error: Some("ERR_NGROK_3200".into()), ..Default::default() }));
        assert_eq!(diagnose(&r, None, &f, &Config::default(), None).cause, "tunnel_offline");
    }

    #[test]
    fn cloudflare_error_codes() {
        assert_eq!(cf_error_code("error code: 1033"), Some(1033));
        assert_eq!(cf_error_code("<span class=\"cf-error-code\">1016</span>"), Some(1016));
        assert_eq!(cf_error_code("<title>Error 1033</title>"), Some(1033));
        assert_eq!(cf_error_code("error code: 502"), None);
        assert_eq!(cf_error_code("an error 12 occurred, error 1020"), Some(1020));
        assert_eq!(cf_error_code(""), None);
    }

    #[test]
    fn steps_follow_the_request_path() {
        let mut f = healthy();
        f.http = http(502, "");
        f.origin = refused();
        let r = report(&route(), Some(&connector()), &f, &Config::default(), None);
        let names: Vec<&str> = r.steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["connector", "dns", "tcp", "tls", "edge", "origin"]);
        assert_eq!(r.steps[4].status, StepStatus::Fail);
        assert_eq!(r.steps[5].detail, "http://localhost:3000 refused the connection: nothing is listening on port 3000");
        assert_eq!((r.http_status, r.latency_ms, r.cert_days_left), (Some(502), Some(100), Some(60)));
    }
}
