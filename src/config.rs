use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Clone, Debug)]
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
    pub discovery: Discovery,
    pub alerts: Alerts,
    pub target: Vec<Target>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub cloudflared: bool,
    pub ngrok: bool,
    pub ngrok_api: String,
}

#[derive(Deserialize, Clone, Debug)]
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
}

/// Adds a hostname by hand, or overrides how a discovered one is checked.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Target {
    pub hostname: String,
    pub origin: Option<String>,
    pub path: Option<String>,
    pub expect_status: Option<Vec<u16>>,
    pub ignore: bool,
    pub provider: Option<String>,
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
            discovery: Discovery::default(),
            alerts: Alerts::default(),
            target: Vec::new(),
        }
    }
}

impl Default for Discovery {
    fn default() -> Self {
        Discovery { cloudflared: true, ngrok: true, ngrok_api: "http://127.0.0.1:4040".into() }
    }
}

impl Default for Alerts {
    fn default() -> Self {
        Alerts { desktop: true, webhooks: Vec::new(), command: None, on_degraded: false, on_recovery: true }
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
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.interval_secs = cfg.interval_secs.max(5);
        cfg.timeout_secs = cfg.timeout_secs.clamp(1, 120);
        cfg.fail_threshold = cfg.fail_threshold.max(1);
        cfg.traffic_interval_secs = cfg.traffic_interval_secs.clamp(1, 60);
        Ok(cfg)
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

[discovery]
cloudflared = true
ngrok = true
ngrok_api = "http://127.0.0.1:4040"

[alerts]
desktop = true            # notify-send
webhooks = []             # Slack, Discord or any endpoint accepting JSON
# command = "logger -t tunmon \"$TUNMON_HOST is $TUNMON_STATE: $TUNMON_SUMMARY\""
on_degraded = false
on_recovery = true

# Override how a discovered hostname is checked:
# [[target]]
# hostname = "api.example.com"
# path = "/health"
# expect_status = [200]

# Stop monitoring a discovered hostname:
# [[target]]
# hostname = "scratch.example.com"
# ignore = true

# Monitor a hostname tunmon cannot discover (origin is optional):
# [[target]]
# hostname = "other.example.com"
# origin = "http://localhost:9000"
"#;

#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_unknown_keys() {
        assert!(toml::from_str::<Config>("intervall_secs = 3").is_err());
    }
}
