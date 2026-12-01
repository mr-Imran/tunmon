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
        }
    }

    pub async fn tick(&mut self) {
        let (disc, reports) = run_cycle(&self.cfg, Some(&self.store), &self.checker).await;
        let now = util::now();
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
                    events.push(Event {
                        ts: now,
                        host: report.id.clone(),
                        from,
                        to,
                        cause: report.cause.clone(),
                        summary: report.summary.clone(),
                        hint: report.hint.clone(),
                    });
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

        let live: std::collections::HashSet<&str> = hosts.iter().map(|h| h.report.id.as_str()).collect();
        self.states.retain(|id, _| live.contains(id.as_str()));
        self.day.retain(|id, _| live.contains(id.as_str()));

        let snapshot = Snapshot { generated_at: now, interval_secs: self.cfg.interval_secs, connectors: disc.connectors, hosts };
        *self.shared.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(snapshot);

        for event in events {
            println!("{}: {} -> {} ({})", event.host, event.from.as_str(), event.to.as_str(), event.summary);
            let _ = self.store.record_event(&event);
            if should_alert(&self.cfg.alerts, event.from, event.to) {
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
