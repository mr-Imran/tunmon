//! Live bandwidth and traffic totals per connector and per site, and the
//! traffic-spike alerts that watch them.
//!
//! Connectors only expose cumulative counters. Sampling them every couple
//! of seconds gives rates for the live chart; the differences are added up
//! and written to the store once a minute for the 24-hour totals.

use crate::alert::Alerter;
use crate::check::Origin;
use crate::config::Config;
use crate::discovery::cloudflared;
use crate::model::{Counters, Event, Verdict};
use crate::monitor::Shared;
use crate::sockdiag::{self, Sock};
use crate::store::Store;
use crate::util;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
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
    /// Bandwidth per site, measured on the connections to each site's app.
    /// Sites that share an app are one entry.
    #[serde(default)]
    pub sites: Vec<ConnectorTraffic>,
    #[serde(default)]
    pub sites_available: bool,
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
    /// A new track that knows what the store already holds for the last day.
    fn resume(store: &Store, key: &str, unix: u64) -> Track {
        let (rx_bytes, tx_bytes, requests, errors) = store.traffic_sum(key, unix.saturating_sub(86_400)).unwrap_or_default();
        Track { stored_24h: Totals { rx_bytes, tx_bytes, requests, errors }, ..Default::default() }
    }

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

/// Where a site's app listens, as seen from this machine.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Endpoint {
    /// An app on this machine: its connections are the ones accepted on this port.
    Local(u16),
    /// An app elsewhere on the network: the connections made to it.
    Remote(SocketAddr),
}

impl Endpoint {
    pub fn of(service: &str) -> Option<Endpoint> {
        let (host, port) = match Origin::parse(service) {
            Origin::Http(url) => {
                (url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string(), url.port_or_known_default()?)
            }
            Origin::Tcp { host, port } => (host, port),
            _ => return None,
        };
        if host.eq_ignore_ascii_case("localhost") {
            return Some(Endpoint::Local(port));
        }
        match host.parse::<IpAddr>().ok()? {
            ip if ip.is_loopback() || ip.is_unspecified() => Some(Endpoint::Local(port)),
            ip => Some(Endpoint::Remote(SocketAddr::new(ip, port))),
        }
    }

    fn label(&self) -> String {
        match self {
            Endpoint::Local(p) => format!("localhost:{p}"),
            Endpoint::Remote(a) => a.to_string(),
        }
    }
}

/// Adds up the bytes of every connection to one app. Connections come and
/// go, so it remembers each one's counters from the previous sample and
/// only counts the growth.
#[derive(Default)]
struct SiteMeter {
    seen: HashMap<u64, (u64, u64)>,
    primed: bool,
    total_in: u64,
    total_out: u64,
    open: u64,
}

impl SiteMeter {
    /// `(connection id, bytes into the app, bytes out of it)`, cumulative.
    fn feed(&mut self, conns: &[(u64, u64, u64)]) {
        let mut next = HashMap::with_capacity(conns.len());
        for &(id, bytes_in, bytes_out) in conns {
            // Connections already open when metering started are a baseline;
            // ones opened since then count in full.
            if self.primed {
                let (was_in, was_out) = self.seen.get(&id).copied().unwrap_or((0, 0));
                self.total_in += bytes_in.saturating_sub(was_in);
                self.total_out += bytes_out.saturating_sub(was_out);
            }
            next.insert(id, (bytes_in, bytes_out));
        }
        self.open = conns.len() as u64;
        self.seen = next;
        self.primed = true;
    }

    fn counters(&self) -> Counters {
        Counters {
            rx_bytes: Some(self.total_in),
            tx_bytes: Some(self.total_out),
            requests: 0,
            errors: 0,
            active_requests: self.open,
        }
    }
}

/// Groups open connections by the site endpoint they belong to.
fn by_endpoint(socks: &[Sock], wanted: &BTreeMap<Endpoint, Vec<String>>) -> HashMap<Endpoint, Vec<(u64, u64, u64)>> {
    let mut out: HashMap<Endpoint, Vec<(u64, u64, u64)>> = HashMap::new();
    for s in socks {
        // The app's own end of the connection: it received the requests.
        let local = Endpoint::Local(s.local.port());
        if wanted.contains_key(&local) {
            out.entry(local).or_default().push((s.cookie, s.received, s.sent));
        }
        // Our end of a connection to an app elsewhere: what we sent went in.
        let remote = Endpoint::Remote(s.remote);
        if wanted.contains_key(&remote) {
            out.entry(remote).or_default().push((s.cookie, s.sent, s.received));
        }
    }
    out
}

/// Normal traffic for one key: the 90th-percentile hour of the last week,
/// scaled to five minutes, so ordinary busy hours do not count as spikes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Baseline {
    pub bytes_5m: f64,
    pub requests_5m: f64,
}

/// Needs a day of history first; until then nothing counts as unusual.
pub fn baseline(first_seen: Option<u64>, hourly: &[(u64, u64, u64)], now: u64) -> Option<Baseline> {
    let first = first_seen?;
    if now.saturating_sub(first) < 86_400 {
        return None;
    }
    let from = first.max(now.saturating_sub(7 * 86_400)) / 3600;
    let to = now / 3600; // the current hour is left out
    let hours = to.saturating_sub(from) as usize;
    if hours == 0 {
        return None;
    }
    let mut bytes = vec![0u64; hours];
    let mut reqs = vec![0u64; hours];
    for &(h, b, r) in hourly {
        if h >= from && h < to {
            bytes[(h - from) as usize] = b;
            reqs[(h - from) as usize] = r;
        }
    }
    let p90 = |v: &mut Vec<u64>| {
        v.sort_unstable();
        v[((v.len() - 1) as f64 * 0.9).round() as usize] as f64
    };
    Some(Baseline { bytes_5m: p90(&mut bytes) / 12.0, requests_5m: p90(&mut reqs) / 12.0 })
}

/// Below these, five minutes of traffic is never called a spike.
const SPIKE_FLOOR_BYTES: f64 = 1_000_000.0;
const SPIKE_FLOOR_REQUESTS: f64 = 50.0;
const SPIKE_WINDOW: u64 = 300;

#[derive(Debug, PartialEq)]
pub enum Spike {
    Started { bytes: u64, requests: u64, ratio: f64, usual_bytes: f64, usual_requests: f64, by_requests: bool },
    Over,
}

/// Compares the last five minutes with the baseline. A spike starts above
/// `factor` times normal and ends below half of that, so it cannot flap.
pub fn spike_check(spiking: &mut bool, base: Baseline, bytes: u64, requests: u64, factor: f64) -> Option<Spike> {
    let usual_b = base.bytes_5m.max(SPIKE_FLOOR_BYTES);
    let usual_r = base.requests_5m.max(SPIKE_FLOOR_REQUESTS);
    let (rb, rr) = (bytes as f64 / usual_b, requests as f64 / usual_r);
    if !*spiking && (rb > factor || rr > factor) {
        *spiking = true;
        return Some(Spike::Started {
            bytes,
            requests,
            ratio: rb.max(rr),
            usual_bytes: base.bytes_5m,
            usual_requests: base.requests_5m,
            by_requests: rr > rb,
        });
    }
    if *spiking && rb < factor / 2.0 && rr < factor / 2.0 {
        *spiking = false;
        return Some(Spike::Over);
    }
    None
}

fn spike_event(host: &str, others: usize, spike: &Spike, now: u64) -> Event {
    let also = match others {
        0 => String::new(),
        1 => " (shared with 1 other site)".into(),
        n => format!(" (shared with {n} other sites)"),
    };
    let (from, to, cause, summary, hint) = match spike {
        Spike::Started { bytes, requests, ratio, usual_bytes, usual_requests, by_requests } => {
            let what = if *by_requests {
                format!(
                    "{} requests in 5 minutes, about {ratio:.0}× the usual {:.0}",
                    util::human_count(*requests),
                    usual_requests
                )
            } else {
                format!(
                    "{} in 5 minutes, about {ratio:.0}× the usual {}",
                    util::human_bytes(*bytes as f64),
                    util::human_bytes(*usual_bytes)
                )
            };
            (
                Verdict::Healthy,
                Verdict::Degraded,
                crate::alert::SPIKE,
                format!("{what}{also}"),
                Some("If you did not expect this (a launch, a backup, a link going around), look at the app's access log for the busiest addresses and paths. Behind Cloudflare, Security → Events shows who is sending it.".to_string()),
            )
        }
        Spike::Over => (
            Verdict::Degraded,
            Verdict::Healthy,
            crate::alert::SPIKE_OVER,
            format!("traffic is back near its usual level{also}"),
            None,
        ),
    };
    Event { ts: now, host: host.to_string(), from, to, cause: cause.into(), summary, hint }
}

/// Sites are metered this often, watched or not: each reading walks the
/// kernel's whole connection table, and tunnels keep their connections to
/// an app open, so a finer grain would cost more without counting more.
const SITE_EVERY: Duration = Duration::from_secs(10);

/// Samples every connector and site in the latest snapshot until the task is dropped.
pub async fn run(
    cfg: Arc<Config>,
    snapshots: Shared,
    store: Arc<Store>,
    out: SharedTraffic,
    watched: Arc<std::sync::atomic::AtomicU64>,
) {
    let client = util::local_client();
    let alerter = Alerter::new(cfg.alerts.clone());
    let mut tracks: HashMap<String, Track> = HashMap::new();
    let mut meters: HashMap<Endpoint, SiteMeter> = HashMap::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(cfg.traffic_interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_flush = Instant::now();
    let mut last_conn: Option<Instant> = None;
    let mut last_site: Option<Instant> = None;
    let mut conn_keys: HashSet<String> = HashSet::new();
    let mut site_keys: HashSet<String> = HashSet::new();
    let mut baselines: HashMap<String, (Instant, Option<Baseline>)> = HashMap::new();
    let mut spiking: HashMap<String, bool> = HashMap::new();
    let mut sites_dead = false;

    loop {
        ticker.tick().await;
        let watching = util::now().saturating_sub(watched.load(std::sync::atomic::Ordering::Relaxed)) <= WATCH_WINDOW;
        let due = |last: Option<Instant>, idle: Duration| watching || last.is_none_or(|t| t.elapsed() >= idle);
        let (do_conn, do_site) = (due(last_conn, IDLE_EVERY), last_site.is_none_or(|t| t.elapsed() >= SITE_EVERY) && !sites_dead);
        if !do_conn && !do_site {
            continue;
        }
        let snap = snapshots.read().unwrap_or_else(|e| e.into_inner()).clone();

        if do_conn {
            last_conn = Some(Instant::now());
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
                let track = tracks.entry(key.clone()).or_insert_with(|| Track::resume(&store, key, unix));
                match counters {
                    Some(c) => track.update(at, unix, c),
                    None => track.idle(unix),
                }
            }
            conn_keys = sampled.into_keys().collect();
        }

        // Which sites share which app.
        let mut endpoints: BTreeMap<Endpoint, Vec<String>> = BTreeMap::new();
        for h in &snap.hosts {
            if let Some(e) = Endpoint::of(&h.report.service) {
                endpoints.entry(e).or_default().push(h.report.id.clone());
            }
        }
        if do_site {
            last_site = Some(Instant::now());
            match tokio::task::spawn_blocking(sockdiag::tcp_sockets).await {
                Ok(Ok(socks)) => {
                    let grouped = by_endpoint(&socks, &endpoints);
                    let (at, unix) = (Instant::now(), util::now());
                    meters.retain(|e, _| endpoints.contains_key(e));
                    for e in endpoints.keys() {
                        let meter = meters.entry(e.clone()).or_default();
                        meter.feed(grouped.get(e).map(Vec::as_slice).unwrap_or(&[]));
                        let key = format!("site:{}", e.label());
                        let track = tracks.entry(key.clone()).or_insert_with(|| Track::resume(&store, &key, unix));
                        track.update(at, unix, &meter.counters());
                    }
                    site_keys = endpoints.keys().map(|e| format!("site:{}", e.label())).collect();
                }
                Ok(Err(e)) => {
                    eprintln!("tunmon: per-site traffic is unavailable: {e}");
                    sites_dead = true;
                }
                Err(_) => {}
            }
        }

        let unix = util::now();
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
            tracks.retain(|key, _| conn_keys.contains(key) || site_keys.contains(key));

            let factor = cfg.alerts.traffic_spike_factor as f64;
            if factor > 0.0 {
                let paused = store.paused(unix).unwrap_or_default();
                let keys: Vec<String> = tracks.keys().cloned().collect();
                for key in keys {
                    let stale = baselines.get(&key).is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(3600));
                    if stale {
                        let first = store.traffic_first(&key).ok().flatten();
                        let hourly =
                            store.traffic_hourly(&key, unix.saturating_sub(7 * 86_400), unix / 3600 * 3600).unwrap_or_default();
                        baselines.insert(key.clone(), (Instant::now(), baseline(first, &hourly, unix)));
                    }
                    let Some((_, Some(base))) = baselines.get(&key) else { continue };
                    let (rx, tx, requests, _) = store.traffic_sum(&key, unix.saturating_sub(SPIKE_WINDOW)).unwrap_or_default();
                    let state = spiking.entry(key.clone()).or_default();
                    let Some(news) = spike_check(state, *base, rx + tx, requests, factor) else { continue };
                    let (host, others) = match key.strip_prefix("site:") {
                        Some(_) => {
                            let ids = endpoints
                                .iter()
                                .find(|(e, _)| format!("site:{}", e.label()) == key)
                                .map(|(_, ids)| ids.as_slice());
                            match ids {
                                Some([first, rest @ ..]) => (first.clone(), rest.len()),
                                _ => (key.trim_start_matches("site:").to_string(), 0),
                            }
                        }
                        None => {
                            let c = snap.connectors.iter().find(|c| c.key == key);
                            (c.and_then(|c| c.unit.clone()).unwrap_or_else(|| "your tunnel".into()), 0)
                        }
                    };
                    let event = spike_event(&host, others, &news, unix);
                    println!("{}: {}", event.host, event.summary);
                    let _ = store.record_event(&event);
                    let quiet = crate::store::paused_until(&paused, &event.host).is_some();
                    if !quiet && (matches!(news, Spike::Started { .. }) || cfg.alerts.on_recovery) {
                        alerter.send(&event).await;
                    }
                }
                baselines.retain(|k, _| tracks.contains_key(k));
                spiking.retain(|k, _| tracks.contains_key(k));
            }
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

        let mut sites: Vec<ConnectorTraffic> = endpoints
            .iter()
            .filter_map(|(e, ids)| {
                let key = format!("site:{}", e.label());
                let track = tracks.get(&key)?;
                Some(ConnectorTraffic {
                    label: e.label(),
                    hostnames: ids.clone(),
                    bytes_known: true,
                    rx_rate: track.rate.rx,
                    tx_rate: track.rate.tx,
                    active_requests: meters.get(e).map(|m| m.open).unwrap_or(0),
                    last_24h: track.last_24h(),
                    // The dashboard has no per-site chart; leaving the
                    // history out keeps each refresh small.
                    key,
                    ..Default::default()
                })
            })
            .collect();
        let size = |c: &ConnectorTraffic| c.last_24h.rx_bytes + c.last_24h.tx_bytes;
        sites.sort_by(|a, b| size(b).cmp(&size(a)).then(a.label.cmp(&b.label)));

        let view = TrafficView {
            generated_at: unix,
            interval_secs: cfg.traffic_interval_secs,
            window_secs: cfg.traffic_interval_secs * WINDOW as u64,
            total: total_of(&connectors),
            connectors,
            sites,
            sites_available: !sites_dead,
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
    fn site_endpoints() {
        assert_eq!(Endpoint::of("http://localhost:3000"), Some(Endpoint::Local(3000)));
        assert_eq!(Endpoint::of("https://127.0.0.1"), Some(Endpoint::Local(443)));
        assert_eq!(Endpoint::of("http://[::1]:8080"), Some(Endpoint::Local(8080)));
        assert_eq!(Endpoint::of("tcp://localhost:22"), Some(Endpoint::Local(22)));
        assert_eq!(Endpoint::of("http://192.168.1.5:80"), Some(Endpoint::Remote("192.168.1.5:80".parse().unwrap())));
        assert_eq!(Endpoint::of("http://app:3000"), None, "a container name cannot be matched");
        assert_eq!(Endpoint::of("unix:/run/app.sock"), None);
        assert_eq!(Endpoint::of("http_status:404"), None);
    }

    #[test]
    fn site_meter_counts_growth_and_new_connections() {
        let mut m = SiteMeter::default();
        m.feed(&[(1, 1000, 5000)]);
        assert_eq!((m.total_in, m.total_out), (0, 0), "connections open before metering are a baseline");
        m.feed(&[(1, 1200, 9000), (2, 300, 700)]);
        assert_eq!((m.total_in, m.total_out), (500, 4700));
        m.feed(&[(2, 300, 1700)]);
        assert_eq!((m.total_in, m.total_out, m.open), (500, 5700, 1));
        m.feed(&[]);
        assert_eq!(m.counters().active_requests, 0);
    }

    #[test]
    fn sockets_are_grouped_by_app() {
        let sock = |cookie, local: &str, remote: &str, sent, received| Sock {
            cookie,
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            sent,
            received,
        };
        let socks = [
            sock(1, "127.0.0.1:3000", "127.0.0.1:50000", 900, 100), // app on :3000, its side
            sock(2, "127.0.0.1:50000", "127.0.0.1:3000", 100, 900), // the tunnel's side: not counted twice
            sock(3, "192.168.1.9:41000", "192.168.1.5:80", 40, 4000), // to an app on another machine
            sock(4, "127.0.0.1:9999", "127.0.0.1:41001", 1, 1),
        ];
        let mut wanted = BTreeMap::new();
        wanted.insert(Endpoint::Local(3000), vec!["a.example.com".to_string()]);
        wanted.insert(Endpoint::Remote("192.168.1.5:80".parse().unwrap()), vec!["b.example.com".to_string()]);
        let g = by_endpoint(&socks, &wanted);
        assert_eq!(g[&Endpoint::Local(3000)], vec![(1, 100, 900)]);
        assert_eq!(g[&Endpoint::Remote("192.168.1.5:80".parse().unwrap())], vec![(3, 40, 4000)]);
        assert_eq!(g.len(), 2);
    }

    #[test]
    fn baseline_needs_a_day_and_ignores_busy_hours() {
        let now = 10 * 86_400;
        assert_eq!(baseline(Some(now - 3600), &[], now), None, "still learning");
        assert_eq!(baseline(None, &[], now), None);
        // A week of 12 MB hours with a few 1 GB ones (under 10%).
        let from = (now - 7 * 86_400) / 3600;
        let hourly: Vec<(u64, u64, u64)> =
            (from..now / 3600).map(|h| (h, if h % 24 == 0 { 1_000_000_000 } else { 12_000_000 }, 120)).collect();
        let b = baseline(Some(0), &hourly, now).unwrap();
        assert_eq!(b, Baseline { bytes_5m: 1_000_000.0, requests_5m: 10.0 });
        let quiet = baseline(Some(now - 2 * 86_400), &[], now).unwrap();
        assert_eq!(quiet.bytes_5m, 0.0, "missing hours count as zero");
    }

    #[test]
    fn spikes_start_high_and_end_low() {
        let base = Baseline { bytes_5m: 2_000_000.0, requests_5m: 10.0 };
        let mut on = false;
        assert_eq!(spike_check(&mut on, base, 15_000_000, 20, 10.0), None, "7.5× is not a spike");
        let Some(Spike::Started { ratio, by_requests, .. }) = spike_check(&mut on, base, 30_000_000, 20, 10.0) else { panic!() };
        assert!((ratio - 15.0).abs() < 1e-9 && !by_requests);
        assert_eq!(spike_check(&mut on, base, 30_000_000, 20, 10.0), None, "alerts once");
        assert_eq!(spike_check(&mut on, base, 12_000_000, 20, 10.0), None, "6× is still elevated");
        assert_eq!(spike_check(&mut on, base, 4_000_000, 20, 10.0), Some(Spike::Over));
        // An idle site: the floor decides, so a little traffic is no spike.
        let idle = Baseline { bytes_5m: 0.0, requests_5m: 0.0 };
        let mut on = false;
        assert_eq!(spike_check(&mut on, idle, 5_000_000, 100, 10.0), None);
        assert!(matches!(spike_check(&mut on, idle, 5_000_000, 900, 10.0), Some(Spike::Started { by_requests: true, .. })));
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
