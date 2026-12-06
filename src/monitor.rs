use crate::alert::{should_alert, Alerter};
use crate::check::Checker;
use crate::config::Config;
use crate::discovery::{self, Discovery};
use crate::model::{Event, HostStatus, Report, Snapshot, Verdict};
use crate::store::Store;
use crate::util;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::Semaphore;

const CONCURRENCY: usize = 16;

/// One round: find every route, check them all in parallel.
pub async fn run_cycle(cfg: &Config, store: Option<&Store>, checker: &Arc<Checker>) -> (Discovery, Vec<Report>) {
    let disc = discovery::discover(cfg, store).await;
    let sem = Arc::new(Semaphore::new(CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    for (i, route) in disc.routes.iter().cloned().enumerate() {
        let conn = disc.connector(route.connector_key.as_ref()).cloned();
        let checker = checker.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            (i, checker.check(&route, conn.as_ref()).await)
        });
    }
    let mut reports = Vec::with_capacity(disc.routes.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(r) = joined {
            reports.push(r);
        }
    }
    reports.sort_by_key(|(i, _)| *i);
    (disc, reports.into_iter().map(|(_, r)| r).collect())
}

/// Debounced state of one host. A single bad round is usually a blip, so a
/// host only changes to a worse state after `fail_threshold` rounds in a row.
#[derive(Debug, Clone)]
pub struct HostState {
    pub stable: Verdict,
    pub since: u64,
    pending: Verdict,
    streak: u32,
}

impl HostState {
    pub fn new(stable: Verdict, since: u64) -> HostState {
        HostState { stable, since, pending: stable, streak: 0 }
    }

    /// Feed one observation; returns `(from, to)` when the stable state changes.
    pub fn observe(&mut self, seen: Verdict, fail_threshold: u32, now: u64) -> Option<(Verdict, Verdict)> {
        if seen == Verdict::Unknown {
            return None;
        }
        if seen == self.stable {
            self.pending = seen;
            self.streak = 0;
            return None;
        }
        if seen == self.pending {
            self.streak += 1;
        } else {
            self.pending = seen;
            self.streak = 1;
        }
        // Recovery and the very first observation take effect at once.
        let needed = if seen == Verdict::Healthy || self.stable == Verdict::Unknown { 1 } else { fail_threshold };
        if self.streak < needed {
            return None;
        }
        let from = self.stable;
        self.stable = seen;
        self.since = now;
        self.streak = 0;
        Some((from, seen))
    }
}

/// Tracks whether a site has stayed slow long enough to be worth an alert.
#[derive(Debug, Default, Clone)]
pub struct SlowWatch {
    since: Option<u64>,
    sum_ms: u64,
    checks: u64,
    max_ms: u64,
    alerted: bool,
    fast_streak: u32,
}

#[derive(Debug, PartialEq)]
pub enum SlowNews {
    Slow { since: u64, avg_ms: u64, max_ms: u64 },
    FastAgain,
}

impl SlowWatch {
    /// Feed one check: `ms` is its response time, `up` whether the site
    /// answered at all. Down sites are the outage alert's business.
    pub fn observe(&mut self, ms: Option<u64>, up: bool, limit_ms: u64, after_secs: u64, now: u64) -> Option<SlowNews> {
        let Some(ms) = ms.filter(|_| up) else {
            *self = SlowWatch::default();
            return None;
        };
        if ms > limit_ms {
            self.fast_streak = 0;
            let since = *self.since.get_or_insert(now);
            self.sum_ms += ms;
            self.checks += 1;
            self.max_ms = self.max_ms.max(ms);
            if !self.alerted && self.checks >= 2 && now.saturating_sub(since) >= after_secs {
                self.alerted = true;
                return Some(SlowNews::Slow { since, avg_ms: self.sum_ms / self.checks, max_ms: self.max_ms });
            }
            return None;
        }
        if !self.alerted {
            *self = SlowWatch::default();
            return None;
        }
        // Two quick answers in a row before calling it over.
        self.fast_streak += 1;
        if self.fast_streak >= 2 {
            *self = SlowWatch::default();
            return Some(SlowNews::FastAgain);
        }
        None
    }
}

fn fmt_ms(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn slow_event(report: &Report, news: &SlowNews, limit_ms: u64, now: u64) -> Event {
    let (from, to, cause, summary, hint) = match news {
        SlowNews::Slow { since, avg_ms, max_ms } => {
            let origin = report.steps.iter().find(|s| s.name == "origin").and_then(|s| s.ms);
            let hint = match origin {
                Some(o) if o * 2 > limit_ms => {
                    format!("Your app itself is slow: it took {} when asked directly on this machine.", fmt_ms(o))
                }
                Some(o) => format!(
                    "Your app answers in {} when asked directly, so the delay is between visitors and this machine: the tunnel, the network or the edge.",
                    fmt_ms(o)
                ),
                None => "Check the app's load and logs, and this machine's network.".to_string(),
            };
            (
                Verdict::Healthy,
                Verdict::Degraded,
                crate::alert::SLOW,
                format!(
                    "responses have taken over {} for {} (average {}, slowest {})",
                    fmt_ms(limit_ms),
                    util::human_dur(now.saturating_sub(*since)),
                    fmt_ms(*avg_ms),
                    fmt_ms(*max_ms)
                ),
                Some(hint),
            )
        }
        SlowNews::FastAgain => (
            Verdict::Degraded,
            Verdict::Healthy,
            crate::alert::FAST_AGAIN,
            format!("responses are back under {} ({} now)", fmt_ms(limit_ms), report.latency_ms.map(fmt_ms).unwrap_or_default()),
            None,
        ),
    };
    Event { ts: now, host: report.id.clone(), from, to, cause: cause.into(), summary, hint }
}

pub type Shared = Arc<RwLock<Arc<Snapshot>>>;

pub struct Monitor {
    cfg: Arc<Config>,
    store: Arc<Store>,
    checker: Arc<Checker>,
    alerter: Alerter,
    states: HashMap<String, HostState>,
    shared: Shared,
    last_prune: u64,
    /// 24-hour figures per host, recomputed only now and then.
    day: HashMap<String, (u64, Option<f64>, Vec<u8>)>,
    slow: HashMap<String, SlowWatch>,
    /// Hosts whose alerts were paused in the previous round, to notice
    /// a pause ending.
    was_paused: std::collections::HashSet<String>,
}

/// How long a host's 24-hour summary is reused before it is recomputed.
const DAY_SUMMARY_TTL: u64 = 120;

impl Monitor {
    pub fn new(cfg: Arc<Config>, store: Arc<Store>, checker: Arc<Checker>, shared: Shared) -> Monitor {
        // Carry states over a restart so a host that was already down does
        // not alert a second time.
        let states = store
            .load_states()
            .unwrap_or_default()
            .into_iter()
            .map(|(host, verdict, since)| (host, HostState::new(verdict, since)))
            .collect();
        Monitor {
            alerter: Alerter::new(cfg.alerts.clone()),
            cfg,
            store,
            checker,
            states,
            shared,
            last_prune: 0,
            day: HashMap::new(),
            slow: HashMap::new(),
            was_paused: Default::default(),
        }
    }

    pub async fn tick(&mut self) {
        let (disc, reports) = run_cycle(&self.cfg, Some(&self.store), &self.checker).await;
        let now = util::now();
        let paused = self.store.paused(now).unwrap_or_default();
        let is_paused = |id: &str| crate::store::paused_until(&paused, id).is_some();
        let mut hosts = Vec::with_capacity(reports.len());
        let mut events = Vec::new();

        let rows: Vec<_> =
            reports.iter().map(|r| (r.id.as_str(), r.verdict, r.cause.as_str(), r.http_status, r.latency_ms)).collect();
        if let Err(e) = self.store.record_checks(now, &rows) {
            eprintln!("tunmon: could not record checks: {e}");
        }
        drop(rows);

        for report in reports {
            let state = self.states.entry(report.id.clone()).or_insert_with(|| HostState::new(Verdict::Unknown, now));
            let mut changed = false;
            if let Some((from, to)) = state.observe(report.verdict, self.cfg.fail_threshold, now) {
                changed = true;
                let _ = self.store.save_state(&report.id, to, now);
                // A host first seen healthy is not news.
                if !(from == Verdict::Unknown && to == Verdict::Healthy) {
                    let event = Event {
                        ts: now,
                        host: report.id.clone(),
                        from,
                        to,
                        cause: report.cause.clone(),
                        summary: report.summary.clone(),
                        hint: report.hint.clone(),
                    };
                    let send = should_alert(&self.cfg.alerts, from, to);
                    events.push((event, send));
                }
            }
            let alerts = &self.cfg.alerts;
            if is_paused(&report.id) {
                // Start over once the pause ends, so a slow spell during
                // maintenance does not alert the moment it is over.
                self.slow.remove(&report.id);
            } else if alerts.slow_alert_ms > 0 {
                let up = matches!(report.verdict, Verdict::Healthy | Verdict::Degraded);
                let watch = self.slow.entry(report.id.clone()).or_default();
                if let Some(news) =
                    watch.observe(report.latency_ms, up, alerts.slow_alert_ms, alerts.slow_alert_minutes * 60, now)
                {
                    let send = matches!(news, SlowNews::Slow { .. }) || alerts.on_recovery;
                    events.push((slow_event(&report, &news, alerts.slow_alert_ms, now), send));
                }
            }
            let (stable, since) = (state.stable, state.since);
            let fresh = self.day.get(&report.id).is_some_and(|(at, _, _)| !changed && now.saturating_sub(*at) < DAY_SUMMARY_TTL);
            if !fresh {
                let (uptime, timeline) = self.store.day_summary(&report.id, now);
                self.day.insert(report.id.clone(), (now, uptime, timeline));
            }
            let (uptime_24h, timeline) = self.day.get(&report.id).map(|(_, u, t)| (*u, t.clone())).unwrap_or_default();
            hosts.push(HostStatus { report, state: stable, since, uptime_24h, timeline });
        }

        // A pause that ends with the site still broken must not hide it:
        // whatever went wrong during maintenance is news now.
        for h in &hosts {
            let bad = h.state == Verdict::Down || (h.state == Verdict::Degraded && self.cfg.alerts.on_degraded);
            if bad && self.was_paused.contains(&h.report.id) && !is_paused(&h.report.id) {
                let event = Event {
                    ts: now,
                    host: h.report.id.clone(),
                    from: h.state,
                    to: h.state,
                    cause: h.report.cause.clone(),
                    summary: format!("still {} after the maintenance pause: {}", h.state.as_str(), h.report.summary),
                    hint: h.report.hint.clone(),
                };
                events.push((event, true));
            }
        }
        self.was_paused = hosts.iter().map(|h| h.report.id.clone()).filter(|id| is_paused(id)).collect();

        let live: std::collections::HashSet<&str> = hosts.iter().map(|h| h.report.id.as_str()).collect();
        self.states.retain(|id, _| live.contains(id.as_str()));
        self.day.retain(|id, _| live.contains(id.as_str()));
        self.slow.retain(|id, _| live.contains(id.as_str()));

        let snapshot = Snapshot { generated_at: now, interval_secs: self.cfg.interval_secs, connectors: disc.connectors, hosts };
        *self.shared.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(snapshot);

        for (event, send) in events {
            println!("{}: {} -> {} ({})", event.host, event.from.as_str(), event.to.as_str(), event.summary);
            let _ = self.store.record_event(&event);
            // Paused hosts keep their history; they just stay quiet.
            if send && !is_paused(&event.host) {
                self.alerter.send(&event).await;
            }
        }

        if now.saturating_sub(self.last_prune) > 3600 {
            self.last_prune = now;
            let _ = self.store.prune(now.saturating_sub(self.cfg.retention_days.saturating_mul(86_400)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Verdict::*;

    #[test]
    fn slow_alert_needs_a_sustained_slowdown() {
        let mut w = SlowWatch::default();
        let obs = |w: &mut SlowWatch, ms: u64, t: u64| w.observe(Some(ms), true, 2000, 300, t);
        assert_eq!(obs(&mut w, 2500, 0), None);
        assert_eq!(obs(&mut w, 2600, 150), None);
        assert_eq!(obs(&mut w, 900, 180), None, "one quick answer resets the clock");
        assert_eq!(obs(&mut w, 3000, 200), None);
        assert_eq!(obs(&mut w, 3000, 400), None);
        assert_eq!(obs(&mut w, 6000, 500), Some(SlowNews::Slow { since: 200, avg_ms: 4000, max_ms: 6000 }));
        assert_eq!(obs(&mut w, 6000, 530), None, "alerts once");
        assert_eq!(obs(&mut w, 500, 560), None, "one quick answer is not a recovery");
        assert_eq!(obs(&mut w, 2500, 590), None);
        assert_eq!(obs(&mut w, 500, 620), None);
        assert_eq!(obs(&mut w, 400, 650), Some(SlowNews::FastAgain));
        assert_eq!(w.observe(Some(9000), false, 2000, 300, 700), None, "a down site is not slow");
        assert!(w.since.is_none());
    }

    #[test]
    fn one_bad_round_is_not_an_outage() {
        let mut s = HostState::new(Healthy, 0);
        assert_eq!(s.observe(Down, 2, 10), None);
        assert_eq!(s.observe(Healthy, 2, 20), None);
        assert_eq!(s.stable, Healthy);
        assert_eq!(s.observe(Down, 2, 30), None, "streak restarted after the good round");
        assert_eq!(s.observe(Down, 2, 40), Some((Healthy, Down)));
        assert_eq!(s.since, 40);
    }

    #[test]
    fn recovery_is_immediate() {
        let mut s = HostState::new(Down, 0);
        assert_eq!(s.observe(Healthy, 3, 10), Some((Down, Healthy)));
    }

    #[test]
    fn first_observation_sets_the_state() {
        let mut s = HostState::new(Unknown, 0);
        assert_eq!(s.observe(Down, 3, 10), Some((Unknown, Down)));
        let mut s = HostState::new(Unknown, 0);
        assert_eq!(s.observe(Unknown, 3, 10), None);
        assert_eq!(s.observe(Healthy, 3, 20), Some((Unknown, Healthy)));
    }

    #[test]
    fn a_different_bad_state_restarts_the_count() {
        let mut s = HostState::new(Healthy, 0);
        assert_eq!(s.observe(Degraded, 2, 10), None);
        assert_eq!(s.observe(Down, 2, 20), None);
        assert_eq!(s.observe(Down, 2, 30), Some((Healthy, Down)));
        assert_eq!(s.observe(Unknown, 2, 40), None, "no data changes nothing");
        assert_eq!(s.stable, Down);
    }
}
