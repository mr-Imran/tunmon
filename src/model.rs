use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Unknown,
    Healthy,
    Degraded,
    Down,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Unknown => "unknown",
            Verdict::Healthy => "healthy",
            Verdict::Degraded => "degraded",
            Verdict::Down => "down",
        }
    }

    pub fn parse(s: &str) -> Verdict {
        match s {
            "healthy" => Verdict::Healthy,
            "degraded" => Verdict::Degraded,
            "down" => Verdict::Down,
            _ => Verdict::Unknown,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum StepStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

/// One stage of the path a request takes: connector, dns, tcp, tls, edge, origin.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Step {
    pub name: String,
    pub status: StepStatus,
    pub detail: String,
    pub ms: Option<u64>,
}

/// Cumulative traffic counters of one connector since it started.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Counters {
    /// Bytes received from the edge: requests and uploads coming in.
    /// `None` when the connector does not report bytes (non-QUIC protocol).
    pub rx_bytes: Option<u64>,
    /// Bytes sent to the edge: responses going out.
    pub tx_bytes: Option<u64>,
    pub requests: u64,
    pub errors: u64,
    pub active_requests: u64,
}

/// A tunnel client process (cloudflared, ngrok agent, ...) on this machine.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Connector {
    pub provider: String,
    /// Stable identity: the tunnel id when known.
    pub key: String,
    pub tunnel_id: Option<String>,
    pub connector_id: Option<String>,
    pub pid: Option<u32>,
    pub unit: Option<String>,
    pub unit_user: bool,
    pub version: Option<String>,
    pub metrics: Option<String>,
    pub running: bool,
    pub ready_connections: Option<u32>,
    pub edge_locations: Vec<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub traffic: Option<Counters>,
}

/// One public hostname and the local service it is supposed to reach.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Route {
    /// Empty for a catch-all rule; may contain `*`.
    pub hostname: String,
    /// https | http | tcp
    pub scheme: String,
    pub port: Option<u16>,
    /// Ingress path regex, when the rule only covers part of the hostname.
    pub path: Option<String>,
    pub service: String,
    pub provider: String,
    pub connector_key: Option<String>,
    pub no_tls_verify: bool,
    pub host_header: Option<String>,
    /// Random hostnames (quick tunnels, ngrok) are never remembered.
    pub ephemeral: bool,
    /// discovered | remembered | manual
    pub source: String,
}

impl Route {
    pub fn id(&self) -> String {
        let host = match (self.hostname.as_str(), self.port) {
            ("", _) => "(catch-all)".to_string(),
            (h, Some(p)) => format!("{h}:{p}"),
            (h, None) => h.to_string(),
        };
        match &self.path {
            Some(p) => format!("{host} [{p}]"),
            None => host,
        }
    }

    /// Whether the public side can be probed with a plain request to `/`.
    pub fn edge_skip_reason(&self) -> Option<&'static str> {
        if self.hostname.is_empty() {
            Some("catch-all rule has no hostname to probe")
        } else if self.hostname.contains('*') {
            Some("wildcard hostname cannot be probed")
        } else if self.path.is_some() {
            Some("path-specific rule; public probe skipped")
        } else {
            None
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Report {
    pub id: String,
    pub hostname: String,
    pub service: String,
    pub provider: String,
    pub connector_key: Option<String>,
    pub source: String,
    pub verdict: Verdict,
    /// Machine-readable reason, e.g. `origin_down`.
    pub cause: String,
    pub summary: String,
    pub hint: Option<String>,
    pub steps: Vec<Step>,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub origin_status: Option<u16>,
    pub cert_days_left: Option<i64>,
    #[serde(default)]
    pub cert_issuer: Option<String>,
    /// Addresses the public hostname resolves to.
    #[serde(default)]
    pub ips: Vec<String>,
    pub checked_at: u64,
}

/// A report plus what the monitor knows about the host over time.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HostStatus {
    pub report: Report,
    /// Debounced state; this is what alerts fire on.
    pub state: Verdict,
    pub since: u64,
    pub uptime_24h: Option<f64>,
    /// 48 half-hour buckets, oldest first: 0 no data, 1 healthy, 2 degraded, 3 down.
    pub timeline: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Snapshot {
    pub generated_at: u64,
    pub interval_secs: u64,
    pub connectors: Vec<Connector>,
    pub hosts: Vec<HostStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Event {
    pub ts: u64,
    pub host: String,
    pub from: Verdict,
    pub to: Verdict,
    pub cause: String,
    pub summary: String,
    pub hint: Option<String>,
}
