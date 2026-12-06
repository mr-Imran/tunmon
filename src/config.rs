use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Seconds between check rounds in `daemon` and `watch`.
    pub interval_secs: u64,
    /// Per-request timeout.
    pub timeout_secs: u64,
    /// Consecutive bad rounds before a host is declared down/degraded.
    pub fail_threshold: u32,
    /// Address of the daemon's dashboard, API and /metrics.
    pub listen: String,
    /// DNS-over-HTTPS JSON endpoint used as a second opinion. Empty disables it.
    pub public_dns: String,
    /// Responses slower than this are reported as degraded.
    pub slow_ms: u64,
    /// Certificates closer to expiry than this are reported as degraded.
    pub cert_warn_days: i64,
    /// How long check history is kept.
    pub retention_days: u64,
    /// A hostname whose connector vanished is dropped after this many days.
    pub forget_after_days: u64,
    /// Seconds between traffic samples in the daemon.
    pub traffic_interval_secs: u64,
    /// Look for a new release once a day.
    pub check_updates: bool,
    /// Treat an HTTP 200 that is really an error page, or a web server's
    /// default page, as down.
    pub detect_error_pages: bool,
    pub discovery: Discovery,
    pub alerts: Alerts,
    pub target: Vec<Target>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub cloudflared: bool,
    pub ngrok: bool,
    pub ngrok_api: String,
    pub tailscale: bool,
    pub frp: bool,
    pub localtunnel: bool,
    pub caddy: bool,
    pub caddy_api: String,
    pub nginx: bool,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Alerts {
    /// Desktop notification through `notify-send`.
    pub desktop: bool,
    /// Slack, Discord or generic JSON webhooks.
    pub webhooks: Vec<String>,
    /// Shell command run on every alert, with TUNMON_* variables set.
    pub command: Option<String>,
    pub on_degraded: bool,
    pub on_recovery: bool,
    /// Alert when a site's responses stay slower than this (0 turns it off)...
    pub slow_alert_ms: u64,
    /// ...for at least this many minutes.
    pub slow_alert_minutes: u64,
    /// Alert when traffic reaches this many times its usual level (0 turns it off).
    pub traffic_spike_factor: u64,
}

/// Adds a hostname by hand, or overrides how a discovered one is checked.
#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Target {
    pub hostname: String,
    pub origin: Option<String>,
    pub path: Option<String>,
    pub expect_status: Option<Vec<u16>>,
    /// The page must contain this text.
    pub expect_text: Option<String>,
    /// The response must be JSON where `path` is truthy, or `path=value`.
    pub expect_json: Option<String>,
    /// Extra request headers, such as an API key for a health endpoint.
    pub headers: std::collections::BTreeMap<String, String>,
    pub ignore: bool,
    pub provider: Option<String>,
}

impl Target {
    /// Whether the body must be read to judge a response.
    pub fn wants_body(&self) -> bool {
        self.expect_text.as_deref().is_some_and(|t| !t.is_empty())
            || self.expect_json.as_deref().is_some_and(|j| !j.trim().is_empty())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interval_secs: 30,
            timeout_secs: 10,
            fail_threshold: 2,
            listen: "127.0.0.1:7878".into(),
            public_dns: "https://1.1.1.1/dns-query".into(),
            slow_ms: 3000,
            cert_warn_days: 14,
            retention_days: 14,
            forget_after_days: 7,
            traffic_interval_secs: 2,
            check_updates: true,
            detect_error_pages: true,
            discovery: Discovery::default(),
            alerts: Alerts::default(),
            target: Vec::new(),
        }
    }
}

impl Default for Discovery {
    fn default() -> Self {
        Discovery {
            cloudflared: true,
            ngrok: true,
            ngrok_api: "http://127.0.0.1:4040".into(),
            tailscale: true,
            frp: true,
            localtunnel: true,
            caddy: true,
            caddy_api: "http://localhost:2019".into(),
            nginx: true,
        }
    }
}

impl Default for Alerts {
    fn default() -> Self {
        Alerts {
            desktop: true,
            webhooks: Vec::new(),
            command: None,
            on_degraded: false,
            on_recovery: true,
            slow_alert_ms: 2000,
            slow_alert_minutes: 5,
            traffic_spike_factor: 10,
        }
    }
}

impl Config {
    pub fn default_path() -> PathBuf {
        crate::util::config_dir().join("config.toml")
    }

    /// An explicit path must exist; the default path is optional.
    pub fn load(explicit: Option<&Path>) -> Result<Config> {
        let path = match explicit {
            Some(p) => p.to_path_buf(),
            None => {
                let p = Self::default_path();
                if !p.exists() {
                    return Ok(Config::default());
                }
                p
            }
        };
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate().with_context(|| format!("checking {}", path.display()))?;
        Ok(cfg.normalized())
    }

    /// Validates config text the way `load` would, without touching disk.
    pub fn parse(text: &str) -> Result<Config> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg.normalized())
    }

    /// Mistakes serde cannot catch, reported at load time rather than as
    /// a failing check.
    fn validate(&self) -> Result<()> {
        for t in &self.target {
            for (name, value) in &t.headers {
                let lower = name.to_ascii_lowercase();
                if matches!(lower.as_str(), "host" | "connection" | "content-length" | "transfer-encoding") {
                    anyhow::bail!("target {}: the {name} header is set by tunmon itself", t.hostname);
                }
                hyper::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| anyhow::anyhow!("target {}: `{name}` is not a valid header name", t.hostname))?;
                hyper::header::HeaderValue::from_str(value)
                    .map_err(|_| anyhow::anyhow!("target {}: the value of {name} is not a valid header value", t.hostname))?;
            }
        }
        Ok(())
    }

    fn normalized(self) -> Config {
        let mut cfg = self;
        cfg.interval_secs = cfg.interval_secs.max(5);
        cfg.timeout_secs = cfg.timeout_secs.clamp(1, 120);
        cfg.fail_threshold = cfg.fail_threshold.max(1);
        cfg.traffic_interval_secs = cfg.traffic_interval_secs.clamp(1, 60);
        cfg.alerts.slow_alert_minutes = cfg.alerts.slow_alert_minutes.clamp(1, 1440);
        if cfg.alerts.traffic_spike_factor == 1 {
            cfg.alerts.traffic_spike_factor = 2;
        }
        cfg
    }

    /// Hostnames the user has told tunmon to leave alone.
    pub fn ignored(&self) -> Vec<String> {
        self.target.iter().filter(|t| t.ignore).map(|t| t.hostname.clone()).collect()
    }

    pub fn target_for(&self, hostname: &str) -> Option<&Target> {
        self.target.iter().find(|t| !hostname.is_empty() && t.hostname.eq_ignore_ascii_case(hostname))
    }
}

pub const EXAMPLE: &str = r#"# tunmon configuration. Every key is optional; these are the defaults.

interval_secs = 30        # seconds between check rounds
timeout_secs = 10         # per-request timeout
fail_threshold = 2        # bad rounds in a row before a host counts as down
listen = "127.0.0.1:7878" # dashboard, JSON API and Prometheus /metrics
public_dns = "https://1.1.1.1/dns-query"  # second-opinion resolver; "" disables
slow_ms = 3000            # slower responses are reported as degraded
cert_warn_days = 14       # warn when a certificate is this close to expiry
retention_days = 14       # check history kept this long
forget_after_days = 7     # drop hostnames whose connector has been gone this long
traffic_interval_secs = 2 # how often the daemon samples bandwidth
check_updates = true      # look for a new tunmon release once a day (asks GitHub)
detect_error_pages = true # an HTTP 200 showing an error page or a server's default page counts as down

[discovery]
cloudflared = true
ngrok = true
ngrok_api = "http://127.0.0.1:4040"
tailscale = true          # Tailscale Funnel
frp = true                # frpc and its config file
localtunnel = true        # lt --subdomain ...
caddy = true              # reverse-proxied sites, from Caddy's admin API
caddy_api = "http://localhost:2019"
nginx = true              # reverse-proxied sites, from nginx's config files

[alerts]
desktop = true            # notify-send
webhooks = []             # Slack, Discord or any endpoint accepting JSON
# command = "logger -t tunmon \"$TUNMON_HOST is $TUNMON_STATE: $TUNMON_SUMMARY\""
on_degraded = false
on_recovery = true
slow_alert_ms = 2000      # alert when responses stay slower than this...
slow_alert_minutes = 5    # ...for this many minutes (slow_alert_ms = 0 turns it off)
traffic_spike_factor = 10 # alert when traffic is this many times its usual level (0 = off)

# Override how a discovered hostname is checked:
# [[target]]
# hostname = "api.example.com"
# path = "/health"
# expect_status = [200]
# expect_text = "Sign in"            # the page must contain this text
# expect_json = "status=ok"          # JSON field (a.b.0.c) must equal a value, or just be truthy
# headers = { Authorization = "Bearer ..." }   # sent with every check of this hostname

# Stop monitoring a discovered hostname:
# [[target]]
# hostname = "scratch.example.com"
# ignore = true

# Monitor a hostname tunmon cannot discover (origin is optional):
# [[target]]
# hostname = "other.example.com"
# origin = "http://localhost:9000"
"#;

/// Applies settings from the dashboard to the config file text, keeping its
/// comments and layout, and returns the new text after validating it.
///
/// `changes` maps keys to values: top-level keys such as `interval_secs`,
/// `alerts.<key>`, and `ignored`, the full list of hostnames to skip.
pub fn apply_changes(text: &str, changes: &serde_json::Map<String, serde_json::Value>) -> Result<String> {
    use toml_edit::{value, Array, DocumentMut, Item, Table};
    let mut doc: DocumentMut = text.parse().context("the config file is not valid TOML")?;

    fn to_item(v: &serde_json::Value) -> Result<Item> {
        Ok(match v {
            serde_json::Value::Bool(b) => value(*b),
            serde_json::Value::Number(n) if n.is_u64() => value(n.as_u64().unwrap_or(0) as i64),
            serde_json::Value::Number(n) if n.is_i64() => value(n.as_i64().unwrap_or(0)),
            serde_json::Value::String(s) => value(s.as_str()),
            serde_json::Value::Array(items) => {
                let mut arr = Array::new();
                for i in items {
                    match i {
                        serde_json::Value::String(s) => arr.push(s.as_str()),
                        serde_json::Value::Number(n) if n.is_u64() => arr.push(n.as_u64().unwrap_or(0) as i64),
                        _ => anyhow::bail!("unsupported list item {i}"),
                    }
                }
                value(arr)
            }
            serde_json::Value::Null => Item::None,
            other => anyhow::bail!("unsupported value {other}"),
        })
    }

    for (key, v) in changes {
        if key == "ignored" {
            let wanted: Vec<String> = v
                .as_array()
                .context("`ignored` must be a list")?
                .iter()
                .filter_map(|h| h.as_str().map(|s| s.trim().to_lowercase()))
                .filter(|h| !h.is_empty())
                .collect();
            set_ignored(&mut doc, &wanted);
            continue;
        }
        let (table, field) = match key.split_once('.') {
            Some((t, f)) => (Some(t), f),
            None => (None, key.as_str()),
        };
        let item = to_item(v)?;
        match table {
            None => {
                if item.is_none() {
                    doc.remove(field);
                } else {
                    doc[field] = item;
                }
            }
            Some(t) => {
                if !doc.contains_key(t) {
                    doc[t] = Item::Table(Table::new());
                }
                let tbl = doc[t].as_table_mut().with_context(|| format!("`{t}` is not a table"))?;
                if item.is_none() {
                    tbl.remove(field);
                } else {
                    tbl[field] = item;
                }
            }
        }
    }
    let out = doc.to_string();
    Config::parse(&out).context("those settings are not valid")?;
    Ok(out)
}

fn set_ignored(doc: &mut toml_edit::DocumentMut, wanted: &[String]) {
    use toml_edit::{value, ArrayOfTables, Item, Table};
    if !doc.contains_key("target") {
        doc["target"] = Item::ArrayOfTables(ArrayOfTables::new());
    }
    let Some(targets) = doc["target"].as_array_of_tables_mut() else { return };
    let mut seen = Vec::new();
    // Update existing entries in place; drop ones that only existed to ignore.
    let mut keep = Vec::new();
    for t in targets.iter() {
        let host = t.get("hostname").and_then(|h| h.as_str()).unwrap_or("").to_lowercase();
        let ignore = wanted.contains(&host);
        seen.push(host.clone());
        let only_ignore = t.iter().all(|(k, _)| k == "hostname" || k == "ignore");
        keep.push(!(only_ignore && !ignore));
    }
    let mut i = 0;
    targets.retain(|_| {
        let k = keep[i];
        i += 1;
        k
    });
    for t in targets.iter_mut() {
        let host = t.get("hostname").and_then(|h| h.as_str()).unwrap_or("").to_lowercase();
        if wanted.contains(&host) {
            t["ignore"] = value(true);
        } else {
            t.remove("ignore");
        }
    }
    for host in wanted.iter().filter(|h| !seen.contains(h)) {
        let mut t = Table::new();
        t["hostname"] = value(host.as_str());
        t["ignore"] = value(true);
        targets.push(t);
    }
    if targets.is_empty() {
        doc.remove("target");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changes(json: &str) -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn edits_keep_comments_and_validate() {
        let out = apply_changes(
            EXAMPLE,
            &changes(r#"{"interval_secs": 60, "alerts.webhooks": ["https://example.com/hook"], "alerts.on_degraded": true}"#),
        )
        .unwrap();
        assert!(out.contains("# tunmon configuration."), "comments survive");
        assert!(out.contains("interval_secs = 60"));
        let cfg = Config::parse(&out).unwrap();
        assert_eq!(cfg.interval_secs, 60);
        assert_eq!(cfg.alerts.webhooks, vec!["https://example.com/hook".to_string()]);
        assert!(cfg.alerts.on_degraded);
        assert!(apply_changes(EXAMPLE, &changes(r#"{"interval_secs": "often"}"#)).is_err());
        assert!(apply_changes(EXAMPLE, &changes(r#"{"no_such_key": 1}"#)).is_err());
        let cleared = apply_changes(&out, &changes(r#"{"alerts.command": null}"#)).unwrap();
        assert!(Config::parse(&cleared).unwrap().alerts.command.is_none());
    }

    #[test]
    fn ignore_list_round_trips() {
        let base = "interval_secs = 30\n\n[[target]]\nhostname = \"api.example.com\"\npath = \"/health\"\n\n[[target]]\nhostname = \"old.example.com\"\nignore = true\n";
        let out = apply_changes(base, &changes(r#"{"ignored": ["api.example.com", "new.example.com"]}"#)).unwrap();
        let cfg = Config::parse(&out).unwrap();
        let mut ignored = cfg.ignored();
        ignored.sort();
        assert_eq!(ignored, vec!["api.example.com", "new.example.com"]);
        assert!(
            cfg.target.iter().any(|t| t.hostname == "api.example.com" && t.path.as_deref() == Some("/health")),
            "other settings kept"
        );
        assert!(!cfg.target.iter().any(|t| t.hostname == "old.example.com"), "an entry that only ignored is removed");
        let none = apply_changes(&out, &changes(r#"{"ignored": []}"#)).unwrap();
        let cfg = Config::parse(&none).unwrap();
        assert!(cfg.ignored().is_empty());
        assert_eq!(cfg.target.len(), 1);
    }

    #[test]
    fn example_parses_to_defaults() {
        let cfg: Config = toml::from_str(EXAMPLE).unwrap();
        let def = Config::default();
        assert_eq!(cfg.interval_secs, def.interval_secs);
        assert_eq!(cfg.listen, def.listen);
        assert_eq!(cfg.public_dns, def.public_dns);
        assert!(cfg.alerts.desktop && cfg.alerts.on_recovery && !cfg.alerts.on_degraded);
        assert!(cfg.target.is_empty());
    }

    #[test]
    fn target_checks_and_headers() {
        let ok =
            "[[target]]\nhostname = \"a.example.com\"\nexpect_json = \"status=ok\"\nheaders = { Authorization = \"Bearer x\" }\n";
        let cfg = Config::parse(ok).unwrap();
        assert!(cfg.target[0].wants_body());
        assert_eq!(cfg.target[0].headers["Authorization"], "Bearer x");
        assert!(cfg.detect_error_pages);
        assert!(Config::parse("[[target]]\nhostname = \"a\"\nheaders = { Host = \"x\" }\n").is_err());
        assert!(Config::parse("[[target]]\nhostname = \"a\"\nheaders = { \"bad name\" = \"x\" }\n").is_err());
        assert!(Config::parse("[[target]]\nhostname = \"a\"\nheaders = { X-Key = \"line\\nbreak\" }\n").is_err());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(toml::from_str::<Config>("intervall_secs = 3").is_err());
    }
}
