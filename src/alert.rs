use crate::config::Alerts;
use crate::model::{Event, Verdict};
use std::time::Duration;

/// Whether a state change is worth interrupting someone for.
pub fn should_alert(cfg: &Alerts, from: Verdict, to: Verdict) -> bool {
    match to {
        Verdict::Down => true,
        Verdict::Degraded => cfg.on_degraded,
        Verdict::Healthy => cfg.on_recovery && (from == Verdict::Down || (from == Verdict::Degraded && cfg.on_degraded)),
        Verdict::Unknown => false,
    }
}

/// Notices that are not a change of up/down state.
pub const SLOW: &str = "slow_response";
pub const FAST_AGAIN: &str = "fast_again";
pub const SPIKE: &str = "traffic_spike";
pub const SPIKE_OVER: &str = "traffic_normal";

fn title(e: &Event) -> String {
    match e.cause.as_str() {
        SLOW => return format!("{} is slow", e.host),
        FAST_AGAIN => return format!("{} is fast again", e.host),
        SPIKE => return format!("Traffic spike on {}", e.host),
        SPIKE_OVER => return format!("Traffic on {} is back to normal", e.host),
        _ => {}
    }
    match e.to {
        Verdict::Down => format!("{} is DOWN", e.host),
        Verdict::Degraded => format!("{} is degraded", e.host),
        Verdict::Healthy => format!("{} recovered", e.host),
        Verdict::Unknown => format!("{}: state unknown", e.host),
    }
}

fn body(e: &Event) -> String {
    match &e.hint {
        Some(hint) if e.to != Verdict::Healthy => format!("{}\n{hint}", e.summary),
        _ => e.summary.clone(),
    }
}

/// Slack and Discord want their own field; everything else gets the event
/// itself plus a `text` field, which most chat webhooks understand.
fn webhook_payload(url: &str, e: &Event) -> serde_json::Value {
    let text = format!("{}: {}", title(e), body(e));
    if url.contains("discord.com/api/webhooks") || url.contains("discordapp.com/api/webhooks") {
        serde_json::json!({ "content": text })
    } else if url.contains("hooks.slack.com") {
        serde_json::json!({ "text": text })
    } else {
        let mut v = serde_json::to_value(e).unwrap_or_default();
        if let Some(obj) = v.as_object_mut() {
            obj.insert("text".into(), text.into());
        }
        v
    }
}

/// A desktop notification through notify-send; silently skipped when there
/// is no notification service.
pub async fn desktop(title: &str, body: &str, urgent: bool) {
    let _ = tokio::process::Command::new("notify-send")
        .args(["-a", "tunmon", "-u", if urgent { "critical" } else { "normal" }, title, body])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await;
}

pub struct Alerter {
    cfg: Alerts,
    /// Created on the first webhook, which on a healthy setup is never.
    http: std::sync::OnceLock<reqwest::Client>,
}

impl Alerter {
    pub fn new(cfg: Alerts) -> Alerter {
        Alerter { cfg, http: Default::default() }
    }

    pub async fn send(&self, e: &Event) {
        if self.cfg.desktop {
            let urgency = if e.to == Verdict::Down { "critical" } else { "normal" };
            let _ = tokio::process::Command::new("notify-send")
                .args(["-a", "tunmon", "-u", urgency, &title(e), &body(e)])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .await;
        }
        for url in &self.cfg.webhooks {
            let http =
                self.http.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap_or_default());
            match http.post(url).json(&webhook_payload(url, e)).send().await {
                Ok(r) if !r.status().is_success() => eprintln!("tunmon: webhook answered HTTP {}", r.status()),
                Err(err) => eprintln!("tunmon: webhook failed: {err}"),
                _ => {}
            }
        }
        if let Some(cmd) = self.cfg.command.as_ref().filter(|c| !c.trim().is_empty()) {
            let res = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .env("TUNMON_HOST", &e.host)
                .env("TUNMON_STATE", e.to.as_str())
                .env("TUNMON_PREVIOUS", e.from.as_str())
                .env("TUNMON_CAUSE", &e.cause)
                .env("TUNMON_SUMMARY", &e.summary)
                .env("TUNMON_HINT", e.hint.as_deref().unwrap_or(""))
                .stdin(std::process::Stdio::null())
                .status()
                .await;
            if let Err(err) = res {
                eprintln!("tunmon: alert command failed: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(to: Verdict) -> Event {
        Event {
            ts: 1,
            host: "a.example.com".into(),
            from: Verdict::Healthy,
            to,
            cause: "origin_down".into(),
            summary: "nothing is listening on port 3000".into(),
            hint: Some("Start the service.".into()),
        }
    }

    #[test]
    fn alert_policy() {
        let cfg = Alerts::default();
        assert!(should_alert(&cfg, Verdict::Healthy, Verdict::Down));
        assert!(should_alert(&cfg, Verdict::Unknown, Verdict::Down));
        assert!(should_alert(&cfg, Verdict::Down, Verdict::Healthy));
        assert!(!should_alert(&cfg, Verdict::Healthy, Verdict::Degraded));
        assert!(!should_alert(&cfg, Verdict::Degraded, Verdict::Healthy), "no recovery for a state that never alerted");
        assert!(!should_alert(&cfg, Verdict::Unknown, Verdict::Healthy));
        let loud = Alerts { on_degraded: true, ..Alerts::default() };
        assert!(should_alert(&loud, Verdict::Healthy, Verdict::Degraded));
        assert!(should_alert(&loud, Verdict::Degraded, Verdict::Healthy));
        let quiet = Alerts { on_recovery: false, ..Alerts::default() };
        assert!(!should_alert(&quiet, Verdict::Down, Verdict::Healthy));
    }

    #[test]
    fn payload_shapes() {
        let e = event(Verdict::Down);
        let slack = webhook_payload("https://hooks.slack.com/services/x", &e);
        assert_eq!(slack["text"], "a.example.com is DOWN: nothing is listening on port 3000\nStart the service.");
        assert!(webhook_payload("https://discord.com/api/webhooks/1/x", &e)["content"].is_string());
        let generic = webhook_payload("https://example.com/hook", &e);
        assert_eq!(generic["host"], "a.example.com");
        assert_eq!(generic["to"], "down");
        assert!(generic["text"].is_string());
        assert_eq!(body(&event(Verdict::Healthy)), "nothing is listening on port 3000", "no fix hint on recovery");
    }
}
