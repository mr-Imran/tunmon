//! Terminal output.

use crate::model::{Connector, HostStatus, Report, Step, StepStatus, Verdict};
use crate::util;
use std::fmt::Write;
use std::io::IsTerminal;

pub struct Style {
    color: bool,
}

impl Style {
    pub fn detect() -> Style {
        Style { color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }

    #[cfg(test)]
    pub fn plain() -> Style {
        Style { color: false }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn verdict(&self, v: Verdict, s: &str) -> String {
        match v {
            Verdict::Healthy => self.paint("32", s),
            Verdict::Degraded => self.paint("33", s),
            Verdict::Down => self.paint("1;31", s),
            Verdict::Unknown => self.dim(s),
        }
    }
}

fn mark(v: Verdict) -> &'static str {
    match v {
        Verdict::Healthy => "●",
        Verdict::Degraded => "▲",
        Verdict::Down => "✖",
        Verdict::Unknown => "?",
    }
}

fn step_line(st: &Style, s: &Step) -> String {
    let (sym, code) = match s.status {
        StepStatus::Pass => ("✔", "32"),
        StepStatus::Warn => ("▲", "33"),
        StepStatus::Fail => ("✖", "31"),
        StepStatus::Skip => ("–", "2"),
    };
    let ms = s.ms.map(|m| st.dim(&format!("  {m} ms"))).unwrap_or_default();
    format!("      {} {:<10}{}{ms}", st.paint(code, sym), s.name, s.detail)
}

pub fn connectors(st: &Style, list: &[Connector]) -> String {
    let mut out = String::new();
    for c in list {
        let mut parts = Vec::new();
        if let Some(id) = c.tunnel_id.as_ref().or(c.connector_id.as_ref()) {
            parts.push(format!("tunnel {}", id.get(..8).unwrap_or(id)));
        }
        match (c.running, c.ready_connections) {
            (false, _) => parts.push("not running".into()),
            (true, Some(n)) => parts.push(format!("{n} edge connections")),
            (true, None) => parts.push("running".into()),
        }
        if !c.edge_locations.is_empty() {
            parts.push(c.edge_locations.join(" "));
        }
        if let Some(pid) = c.pid {
            parts.push(format!("pid {pid}"));
        }
        if let Some(u) = &c.unit {
            parts.push(u.clone());
        }
        if let Some(v) = &c.version {
            parts.push(format!("v{v}"));
        }
        if let Some(n) = &c.note {
            parts.push(n.clone());
        }
        if let Some(t) = &c.traffic {
            if let (Some(rx), Some(tx)) = (t.rx_bytes, t.tx_bytes) {
                parts.push(format!("in {} / out {}", util::human_bytes(rx as f64), util::human_bytes(tx as f64)));
            }
            parts.push(format!("{} requests", util::human_count(t.requests)));
        }
        let ok = c.running && c.ready_connections != Some(0);
        let sym = if ok { st.paint("32", "●") } else { st.paint("1;31", "✖") };
        let _ = writeln!(out, "  {sym} {:<12}{}", c.provider, st.dim(&parts.join(" · ")));
    }
    out
}

/// One host: a headline, then the reason and the fix when something is off.
pub fn host(st: &Style, r: &Report, state: Option<&HostStatus>, verbose: bool) -> String {
    let mut out = String::new();
    let verdict = state.map(|s| s.state).unwrap_or(r.verdict);
    let target = if r.service.is_empty() { r.id.clone() } else { format!("{} {} {}", r.id, st.dim("→"), r.service) };
    let mut facts = Vec::new();
    if let Some(s) = r.http_status {
        facts.push(format!("HTTP {s}"));
    }
    if let Some(l) = r.latency_ms {
        facts.push(format!("{l} ms"));
    }
    if let Some(s) = state {
        facts.push(format!("for {}", util::human_dur(util::now().saturating_sub(s.since))));
        if let Some(u) = s.uptime_24h {
            facts.push(format!("{u:.1}% up 24h"));
        }
    }
    let _ = writeln!(
        out,
        "  {} {}  {}  {}",
        st.verdict(verdict, mark(verdict)),
        st.verdict(verdict, &format!("{:<8}", verdict.as_str().to_uppercase())),
        st.bold(&target),
        st.dim(&facts.join(" · "))
    );
    let troubled = r.verdict != Verdict::Healthy;
    if troubled {
        let _ = writeln!(out, "      {}", r.summary);
    }
    if troubled || verbose {
        for s in &r.steps {
            let _ = writeln!(out, "{}", step_line(st, s));
        }
    }
    if troubled {
        if let Some(h) = &r.hint {
            let _ = writeln!(out, "      {} {h}", st.paint("36", "fix:"));
        }
    }
    if state.is_some_and(|s| s.state != r.verdict && r.verdict != Verdict::Unknown) {
        let _ = writeln!(
            out,
            "      {}",
            st.dim(&format!("last check was {}; the state changes if that repeats", r.verdict.as_str()))
        );
    }
    out
}

pub fn tally(st: &Style, verdicts: &[Verdict]) -> String {
    let count = |v: Verdict| verdicts.iter().filter(|x| **x == v).count();
    let mut parts = Vec::new();
    for v in [Verdict::Healthy, Verdict::Degraded, Verdict::Down, Verdict::Unknown] {
        let n = count(v);
        if n > 0 {
            parts.push(st.verdict(v, &format!("{n} {}", v.as_str())));
        }
    }
    let noun = if verdicts.len() == 1 { "hostname" } else { "hostnames" };
    format!("  {} {noun}: {}", verdicts.len(), parts.join(", "))
}

pub fn reports(st: &Style, conns: &[Connector], reports: &[Report], verbose: bool) -> String {
    let mut out = String::new();
    if !conns.is_empty() {
        let _ = writeln!(out, "{}\n{}", st.bold("Connectors"), connectors(st, conns));
    }
    if reports.is_empty() {
        let _ = writeln!(out, "  No tunnelled hostnames found. Start a tunnel, or add [[target]] entries to the config.");
        return out;
    }
    let _ = writeln!(out, "{}", st.bold("Hostnames"));
    for r in reports {
        out.push_str(&host(st, r, None, verbose));
    }
    let verdicts: Vec<Verdict> = reports.iter().map(|r| r.verdict).collect();
    let _ = writeln!(out, "\n{}", tally(st, &verdicts));
    out
}

/// Live rates and 24-hour totals, as the daemon measured them.
pub fn traffic(st: &Style, view: &crate::traffic::TrafficView) -> String {
    let mut out = String::new();
    if view.connectors.is_empty() {
        return out;
    }
    let _ = writeln!(out, "{}", st.bold("Traffic"));
    let line = |c: &crate::traffic::ConnectorTraffic| {
        let mut now = Vec::new();
        let mut day = Vec::new();
        if c.bytes_known {
            now.push(format!("in {}/s", util::human_bytes(c.rx_rate)));
            now.push(format!("out {}/s", util::human_bytes(c.tx_rate)));
            day.push(format!("in {}", util::human_bytes(c.last_24h.rx_bytes as f64)));
            day.push(format!("out {}", util::human_bytes(c.last_24h.tx_bytes as f64)));
        }
        now.push(format!("{:.1} req/s", c.req_rate));
        day.push(format!("{} requests", util::human_count(c.last_24h.requests)));
        format!("{}  {}", now.join(" · "), st.dim(&format!("24h: {}", day.join(" · "))))
    };
    let width = view.connectors.iter().map(|c| c.label.chars().count()).max().unwrap_or(0).max(14);
    for c in &view.connectors {
        let _ = writeln!(out, "  {:<width$}  {}", c.label, line(c));
    }
    if view.connectors.len() > 1 {
        let _ = writeln!(out, "  {:<width$}  {}", st.bold("All connectors"), line(&view.total));
    }
    out
}

pub fn snapshot(st: &Style, snap: &crate::model::Snapshot, verbose: bool) -> String {
    let mut out = String::new();
    if !snap.connectors.is_empty() {
        let _ = writeln!(out, "{}\n{}", st.bold("Connectors"), connectors(st, &snap.connectors));
    }
    let _ = writeln!(out, "{}", st.bold("Hostnames"));
    for h in &snap.hosts {
        out.push_str(&host(st, &h.report, Some(h), verbose));
    }
    let verdicts: Vec<Verdict> = snap.hosts.iter().map(|h| h.state).collect();
    let age = util::human_dur(util::now().saturating_sub(snap.generated_at));
    let _ = writeln!(out, "\n{}  {}", tally(st, &verdicts), st.dim(&format!("checked {age} ago, every {}s", snap.interval_secs)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(verdict: Verdict) -> Report {
        Report {
            id: "a.example.com".into(),
            hostname: "a.example.com".into(),
            service: "http://localhost:3000".into(),
            provider: "cloudflared".into(),
            connector_key: None,
            source: "discovered".into(),
            verdict,
            cause: "origin_down".into(),
            summary: "nothing is listening on port 3000".into(),
            hint: Some("Start the service.".into()),
            steps: vec![Step { name: "origin".into(), status: StepStatus::Fail, detail: "refused".into(), ms: None }],
            http_status: Some(502),
            latency_ms: Some(90),
            origin_status: None,
            cert_days_left: None,
            cert_issuer: None,
            ips: vec![],
            checked_at: 0,
        }
    }

    #[test]
    fn healthy_hosts_are_one_line_unless_verbose() {
        let st = Style::plain();
        let text = host(&st, &report(Verdict::Healthy), None, false);
        assert_eq!(text.lines().count(), 1);
        assert!(
            text.contains("HEALTHY")
                && text.contains("a.example.com → http://localhost:3000")
                && text.contains("HTTP 502 · 90 ms")
        );
        assert_eq!(host(&st, &report(Verdict::Healthy), None, true).lines().count(), 2);
    }

    #[test]
    fn broken_hosts_explain_themselves() {
        let text = host(&Style::plain(), &report(Verdict::Down), None, false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("✖ DOWN"));
        assert_eq!(lines[1].trim(), "nothing is listening on port 3000");
        assert!(lines[2].contains("✖ origin") && lines[2].contains("refused"));
        assert_eq!(lines[3].trim(), "fix: Start the service.");
    }

    #[test]
    fn tallies() {
        let st = Style::plain();
        assert_eq!(tally(&st, &[Verdict::Healthy, Verdict::Healthy, Verdict::Down]), "  3 hostnames: 2 healthy, 1 down");
        assert_eq!(tally(&st, &[Verdict::Healthy]), "  1 hostname: 1 healthy");
    }
}
