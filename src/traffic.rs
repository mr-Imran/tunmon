//! Live bandwidth and traffic totals per connector.
//!
//! Connectors only expose cumulative counters. Sampling them every couple
//! of seconds gives rates for the live chart; the differences are added up
//! and written to the store once a minute for the 24-hour totals.

use crate::config::Config;
use crate::discovery::cloudflared;
use crate::model::Counters;
use crate::monitor::Shared;
use crate::store::Store;
use crate::util;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Samples kept for the live chart.
const WINDOW: usize = 150;
const FLUSH_EVERY: Duration = Duration::from_secs(60);
/// With nobody watching the live view, sample only this often: enough to
/// keep the totals right at a fraction of the work.
const IDLE_EVERY: Duration = Duration::from_secs(30);
/// A view request within this many seconds counts as someone watching.
const WATCH_WINDOW: u64 = 15;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Totals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub requests: u64,
    pub errors: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.rx_bytes += o.rx_bytes;
        self.tx_bytes += o.tx_bytes;
        self.requests += o.requests;
        self.errors += o.errors;
    }
    fn is_zero(&self) -> bool {
        *self == Totals::default()
    }
}

/// One sample: rates in bytes and requests per second.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub t: u64,
    pub rx: f64,
    pub tx: f64,
    pub rps: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ConnectorTraffic {
    pub key: String,
    pub label: String,
    pub hostnames: Vec<String>,
    /// False when the connector reports requests but not bytes.
    pub bytes_known: bool,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub req_rate: f64,
    pub active_requests: u64,
    /// Exact counters since the connector process started.
    pub since_start: Counters,
    /// What the daemon observed in the last 24 hours.
    pub last_24h: Totals,
    pub series: Vec<Point>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct TrafficView {
    pub generated_at: u64,
    pub interval_secs: u64,
    pub window_secs: u64,
    /// All connectors added together.
    pub total: ConnectorTraffic,
    pub connectors: Vec<ConnectorTraffic>,
}

pub type SharedTraffic = Arc<RwLock<Arc<TrafficView>>>;

/// Growth of a cumulative counter. A smaller value means the connector
/// restarted and counts from zero again.
fn delta(new: u64, old: u64) -> u64 {
    if new >= old {
        new - old
    } else {
        new
    }
}

#[derive(Default)]
pub struct Track {
    last: Option<(Instant, Counters)>,
    rate: Point,
    series: VecDeque<Point>,
    /// Observed since the last flush to the store.
    pending: Totals,
    stored_24h: Totals,
}

impl Track {
    pub fn update(&mut self, at: Instant, unix: u64, c: &Counters) {
        if let Some((prev_at, prev)) = &self.last {
            let secs = at.duration_since(*prev_at).as_secs_f64();
            if secs <= 0.0 {
                return;
            }
            let d = Totals {
                rx_bytes: delta(c.rx_bytes.unwrap_or(0), prev.rx_bytes.unwrap_or(0)),
                tx_bytes: delta(c.tx_bytes.unwrap_or(0), prev.tx_bytes.unwrap_or(0)),
                requests: delta(c.requests, prev.requests),
                errors: delta(c.errors, prev.errors),
            };
            self.pending.add(&d);
            self.rate =
                Point { t: unix, rx: d.rx_bytes as f64 / secs, tx: d.tx_bytes as f64 / secs, rps: d.requests as f64 / secs };
            self.series.push_back(self.rate);
            while self.series.len() > WINDOW {
                self.series.pop_front();
            }
        }
        self.last = Some((at, c.clone()));
    }

    /// The connector stopped answering: its rate is zero, not stale.
    fn idle(&mut self, unix: u64) {
        if self.last.is_some() {
            self.rate = Point { t: unix, ..Default::default() };
            self.series.push_back(self.rate);
            while self.series.len() > WINDOW {
                self.series.pop_front();
            }
        }
    }

    fn last_24h(&self) -> Totals {
        let mut t = self.stored_24h;
        t.add(&self.pending);
        t
    }
}

fn total_of(connectors: &[ConnectorTraffic]) -> ConnectorTraffic {
    let mut total = ConnectorTraffic { key: "total".into(), label: "All connectors".into(), ..Default::default() };
    let mut by_time: BTreeMap<u64, Point> = BTreeMap::new();
    let (mut rx, mut tx) = (0u64, 0u64);
    for c in connectors {
        total.bytes_known |= c.bytes_known;
        total.rx_rate += c.rx_rate;
        total.tx_rate += c.tx_rate;
        total.req_rate += c.req_rate;
        total.active_requests += c.active_requests;
        total.last_24h.add(&c.last_24h);
        total.since_start.requests += c.since_start.requests;
        total.since_start.errors += c.since_start.errors;
        total.since_start.active_requests += c.since_start.active_requests;
        rx += c.since_start.rx_bytes.unwrap_or(0);
        tx += c.since_start.tx_bytes.unwrap_or(0);
        total.hostnames.extend(c.hostnames.iter().cloned());
        for p in &c.series {
            let e = by_time.entry(p.t).or_insert(Point { t: p.t, ..Default::default() });
            e.rx += p.rx;
            e.tx += p.tx;
            e.rps += p.rps;
        }
    }
    if total.bytes_known {
        total.since_start.rx_bytes = Some(rx);
        total.since_start.tx_bytes = Some(tx);
    }
    total.series = by_time.into_values().collect();
    total
}

/// Samples every connector in the latest snapshot until the task is dropped.
pub async fn run(
    cfg: Arc<Config>,
    snapshots: Shared,
    store: Arc<Store>,
    out: SharedTraffic,
    watched: Arc<std::sync::atomic::AtomicU64>,
) {
    let client = util::local_client();
    let mut tracks: HashMap<String, Track> = HashMap::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(cfg.traffic_interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_flush = Instant::now();
    let mut last_sample: Option<Instant> = None;

    loop {
        ticker.tick().await;
        let watching = util::now().saturating_sub(watched.load(std::sync::atomic::Ordering::Relaxed)) <= WATCH_WINDOW;
        if !watching && last_sample.is_some_and(|t| t.elapsed() < IDLE_EVERY) {
            continue;
        }
        last_sample = Some(Instant::now());
        let snap = snapshots.read().unwrap_or_else(|e| e.into_inner()).clone();

        let mut set = tokio::task::JoinSet::new();
        for c in snap.connectors.iter().filter(|c| c.provider == "cloudflared") {
            let (key, addr, client) = (c.key.clone(), c.metrics.clone(), client.clone());
            set.spawn(async move {
                let counters = match addr {
                    Some(a) => cloudflared::fetch_counters(&client, &a).await,
                    None => None,
                };
                (key, counters)
            });
        }
        let mut sampled: HashMap<String, Option<Counters>> = HashMap::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((key, counters)) = joined {
                sampled.insert(key, counters);
            }
        }

        let (at, unix) = (Instant::now(), util::now());
        for (key, counters) in &sampled {
            let track = tracks.entry(key.clone()).or_insert_with(|| {
                let (rx_bytes, tx_bytes, requests, errors) =
                    store.traffic_sum(key, unix.saturating_sub(86_400)).unwrap_or_default();
                Track { stored_24h: Totals { rx_bytes, tx_bytes, requests, errors }, ..Default::default() }
            });
            match counters {
                Some(c) => track.update(at, unix, c),
                None => track.idle(unix),
            }
        }

        if last_flush.elapsed() >= FLUSH_EVERY {
            last_flush = Instant::now();
            for (key, track) in tracks.iter_mut() {
                if !track.pending.is_zero() {
                    let p = std::mem::take(&mut track.pending);
                    if let Err(e) = store.record_traffic(unix, key, p.rx_bytes, p.tx_bytes, p.requests, p.errors) {
                        eprintln!("tunmon: could not record traffic: {e}");
                    }
                }
                let (rx_bytes, tx_bytes, requests, errors) =
                    store.traffic_sum(key, unix.saturating_sub(86_400)).unwrap_or_default();
                track.stored_24h = Totals { rx_bytes, tx_bytes, requests, errors };
            }
            tracks.retain(|key, _| sampled.contains_key(key));
        }

        let mut connectors: Vec<ConnectorTraffic> = snap
            .connectors
            .iter()
            .filter_map(|c| {
                let track = tracks.get(&c.key)?;
                let current = track.last.as_ref().map(|(_, c)| c.clone()).unwrap_or_default();
                Some(ConnectorTraffic {
                    key: c.key.clone(),
                    label: c.unit.clone().unwrap_or_else(|| c.provider.clone()),
                    hostnames: snap
                        .hosts
                        .iter()
                        .filter(|h| h.report.connector_key.as_ref() == Some(&c.key))
                        .map(|h| h.report.id.clone())
                        .collect(),
                    bytes_known: current.rx_bytes.is_some(),
                    rx_rate: track.rate.rx,
                    tx_rate: track.rate.tx,
                    req_rate: track.rate.rps,
                    active_requests: current.active_requests,
                    since_start: current,
                    last_24h: track.last_24h(),
                    series: track.series.iter().copied().collect(),
                })
            })
            .collect();
        connectors.sort_by(|a, b| a.label.cmp(&b.label));

        let view = TrafficView {
            generated_at: unix,
            interval_secs: cfg.traffic_interval_secs,
            window_secs: cfg.traffic_interval_secs * WINDOW as u64,
            total: total_of(&connectors),
            connectors,
        };
        *out.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(view);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(rx: u64, tx: u64, requests: u64) -> Counters {
        Counters { rx_bytes: Some(rx), tx_bytes: Some(tx), requests, errors: 0, active_requests: 0 }
    }

    #[test]
    fn rates_come_from_counter_growth() {
        let mut t = Track::default();
        let start = Instant::now();
        t.update(start, 100, &counters(1000, 5000, 10));
        assert!(t.series.is_empty(), "one sample is not a rate yet");
        assert!(t.pending.is_zero(), "traffic before monitoring began is not counted");

        t.update(start + Duration::from_secs(2), 102, &counters(3000, 9000, 14));
        assert_eq!(t.rate, Point { t: 102, rx: 1000.0, tx: 2000.0, rps: 2.0 });
        assert_eq!(t.pending, Totals { rx_bytes: 2000, tx_bytes: 4000, requests: 4, errors: 0 });
        assert_eq!(t.series.len(), 1);
    }

    #[test]
    fn a_connector_restart_does_not_go_negative() {
        let mut t = Track::default();
        let start = Instant::now();
        t.update(start, 100, &counters(1_000_000, 1_000_000, 500));
        t.update(start + Duration::from_secs(2), 102, &counters(400, 800, 2));
        assert_eq!(t.pending, Totals { rx_bytes: 400, tx_bytes: 800, requests: 2, errors: 0 });
        assert_eq!(delta(5, 3), 2);
        assert_eq!(delta(3, 5), 3);
    }

    #[test]
    fn window_is_bounded_and_totals_include_unflushed() {
        let mut t = Track { stored_24h: Totals { rx_bytes: 10, tx_bytes: 20, requests: 1, errors: 0 }, ..Default::default() };
        let start = Instant::now();
        for i in 0..(WINDOW as u64 + 20) {
            t.update(start + Duration::from_secs(i * 2), 100 + i * 2, &counters(i * 100, i * 100, i));
        }
        assert_eq!(t.series.len(), WINDOW);
        assert_eq!(t.last_24h().rx_bytes, 10 + (WINDOW as u64 + 19) * 100);
        t.idle(999);
        assert_eq!(t.rate.rx, 0.0);
    }

    #[test]
    fn totals_add_connectors_by_timestamp() {
        let a = ConnectorTraffic {
            bytes_known: true,
            rx_rate: 10.0,
            last_24h: Totals { rx_bytes: 5, ..Default::default() },
            since_start: counters(100, 200, 3),
            series: vec![Point { t: 1, rx: 1.0, tx: 2.0, rps: 0.5 }, Point { t: 3, rx: 10.0, tx: 0.0, rps: 0.0 }],
            ..Default::default()
        };
        let b = ConnectorTraffic {
            bytes_known: true,
            rx_rate: 5.0,
            last_24h: Totals { rx_bytes: 7, ..Default::default() },
            since_start: counters(1, 2, 3),
            series: vec![Point { t: 3, rx: 4.0, tx: 1.0, rps: 1.0 }],
            ..Default::default()
        };
        let total = total_of(&[a, b]);
        assert_eq!(total.rx_rate, 15.0);
        assert_eq!(total.last_24h.rx_bytes, 12);
        assert_eq!(total.since_start.rx_bytes, Some(101));
        assert_eq!(total.since_start.requests, 6);
        assert_eq!(total.series, vec![Point { t: 1, rx: 1.0, tx: 2.0, rps: 0.5 }, Point { t: 3, rx: 14.0, tx: 1.0, rps: 1.0 }]);
    }
}
