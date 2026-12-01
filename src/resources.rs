//! CPU and memory: the whole machine, each tunnel client, the local apps
//! your sites point at, and tunmon itself. Read straight from /proc.

use crate::check::Origin;
use crate::monitor::Shared;
use crate::util;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// /proc reports CPU time in these units on every Linux architecture.
const TICKS_PER_SEC: f64 = 100.0;
const WINDOW: usize = 150;
const LIVE_EVERY: Duration = Duration::from_secs(2);
const IDLE_EVERY: Duration = Duration::from_secs(30);
/// Which process owns which port changes rarely; rescanning is the
/// expensive part, so it is reused for this long.
const PORT_MAP_TTL: Duration = Duration::from_secs(120);
const WATCH_WINDOW: u64 = 15;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct System {
    /// Share of all cores in use, 0 to 100.
    pub cpu_pct: f64,
    pub cores: u32,
    pub mem_total: u64,
    pub mem_used: u64,
    pub load: [f64; 3],
    pub uptime_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Proc {
    /// tunnel | app | tunmon
    pub kind: String,
    pub name: String,
    pub pid: Option<u32>,
    /// Share of one core; can pass 100 for multi-threaded programs.
    pub cpu_pct: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub threads: Option<u32>,
    pub running_secs: Option<u64>,
    /// Sites this process serves.
    pub sites: Vec<String>,
    /// Local port, for apps.
    pub port: Option<u16>,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub t: u64,
    pub cpu: f64,
    pub mem: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ResourceView {
    pub generated_at: u64,
    pub interval_secs: u64,
    pub window_secs: u64,
    pub system: System,
    pub processes: Vec<Proc>,
    pub series: Vec<Point>,
}

pub type SharedResources = Arc<RwLock<Arc<ResourceView>>>;

/// `(busy, total)` jiffies from the first line of /proc/stat.
fn parse_cpu_totals(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 4 {
        return None;
    }
    // idle + iowait count as not busy; guest time is already inside user.
    let total: u64 = v.iter().take(8).sum();
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some((total.saturating_sub(idle), total))
}

fn parse_meminfo(text: &str) -> (u64, u64) {
    let field = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|kb| kb * 1024)
    };
    let total = field("MemTotal:").unwrap_or(0);
    let available = field("MemAvailable:").unwrap_or(0);
    (total, total.saturating_sub(available))
}

/// `(cpu ticks, threads, start ticks after boot)` from /proc/<pid>/stat.
fn parse_pid_stat(text: &str) -> Option<(u64, u32, u64)> {
    // The command name may contain spaces and parentheses; fields resume
    // after the last ')'.
    let rest = &text[text.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // Counted from field 3 (state): utime 14, stime 15, threads 20, start 22.
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let threads: u32 = f.get(17)?.parse().ok()?;
    let start: u64 = f.get(19)?.parse().ok()?;
    Some((utime + stime, threads, start))
}

fn rss_of(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find(|l| l.starts_with("VmRSS:"))?.split_whitespace().nth(1)?.parse::<u64>().ok().map(|kb| kb * 1024)
}

/// The process name. The kernel cuts names at 15 characters, which can
/// leave half a bracket, as in `next-server (v1`; that part is dropped.
fn comm_of(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| tidy_name(s.trim()))
}

fn tidy_name(name: &str) -> String {
    match name.find(" (") {
        Some(i) if !name[i..].contains(')') => name[..i].to_string(),
        _ => name.to_string(),
    }
}

/// Listening port -> owning pid, for processes this user can inspect.
fn port_owners() -> HashMap<u16, u32> {
    let by_inode: HashMap<u64, u16> = util::listeners().into_iter().map(|l| (l.inode, l.port)).collect();
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else { continue };
            let link = link.to_string_lossy();
            if let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok()) {
                if let Some(port) = by_inode.get(&inode) {
                    out.entry(*port).or_insert(pid);
                }
            }
        }
    }
    out
}

/// Local ports the sites point at, with the sites using each.
fn local_ports(snap: &crate::model::Snapshot) -> BTreeMap<u16, Vec<String>> {
    let mut ports: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for h in &snap.hosts {
        let port = match Origin::parse(&h.report.service) {
            Origin::Http(url) if is_local(url.host_str().unwrap_or("")) => url.port_or_known_default(),
            Origin::Tcp { host, port } if is_local(&host) => Some(port),
            _ => None,
        };
        if let Some(p) = port {
            ports.entry(p).or_default().push(h.report.id.clone());
        }
    }
    ports
}

fn is_local(host: &str) -> bool {
    matches!(host.trim_matches(|c| c == '[' || c == ']'), "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

#[derive(Default)]
struct Sampler {
    cpu: Option<(Instant, u64, u64)>,
    procs: HashMap<u32, (Instant, u64)>,
    /// When the owners were last looked up, which ports were asked about,
    /// and what was found.
    ports: Option<(Instant, std::collections::BTreeSet<u16>, HashMap<u16, u32>)>,
    series: VecDeque<Point>,
}

impl Sampler {
    fn system(&mut self, at: Instant) -> System {
        let mut s =
            System { cores: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1), ..Default::default() };
        if let Some((busy, total)) = std::fs::read_to_string("/proc/stat").ok().as_deref().and_then(parse_cpu_totals) {
            if let Some((_, b0, t0)) = self.cpu {
                if total > t0 {
                    s.cpu_pct = (busy.saturating_sub(b0)) as f64 * 100.0 / (total - t0) as f64;
                }
            }
            self.cpu = Some((at, busy, total));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            (s.mem_total, s.mem_used) = parse_meminfo(&text);
        }
        if let Ok(text) = std::fs::read_to_string("/proc/loadavg") {
            let v: Vec<f64> = text.split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
            if v.len() == 3 {
                s.load = [v[0], v[1], v[2]];
            }
        }
        if let Some(up) =
            std::fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())
        {
            s.uptime_secs = up as u64;
        }
        s
    }

    fn process(&mut self, at: Instant, kind: &str, pid: u32, uptime: u64) -> Proc {
        let mut p = Proc { kind: kind.into(), pid: Some(pid), name: comm_of(pid).unwrap_or_default(), ..Default::default() };
        if let Some((ticks, threads, start)) =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).ok().as_deref().and_then(parse_pid_stat)
        {
            p.threads = Some(threads);
            p.running_secs = Some(uptime.saturating_sub((start as f64 / TICKS_PER_SEC) as u64));
            if let Some((t0, prev)) = self.procs.get(&pid) {
                let secs = at.duration_since(*t0).as_secs_f64();
                if secs > 0.0 {
                    p.cpu_pct = Some(ticks.saturating_sub(*prev) as f64 / TICKS_PER_SEC / secs * 100.0);
                }
            }
            self.procs.insert(pid, (at, ticks));
        }
        p.rss_bytes = rss_of(pid);
        p
    }

    fn sample(&mut self, snap: &crate::model::Snapshot) -> (System, Vec<Proc>) {
        let at = Instant::now();
        let system = self.system(at);
        let mut procs = Vec::new();

        for c in snap.connectors.iter() {
            let sites: Vec<String> = snap
                .hosts
                .iter()
                .filter(|h| h.report.connector_key.as_ref() == Some(&c.key))
                .map(|h| h.report.id.clone())
                .collect();
            let label = c.unit.clone().unwrap_or_else(|| c.provider.clone());
            match c.pid {
                Some(pid) if c.running => {
                    let mut p = self.process(at, "tunnel", pid, system.uptime_secs);
                    p.name = label;
                    p.sites = sites;
                    procs.push(p);
                }
                _ => procs.push(Proc {
                    kind: "tunnel".into(),
                    name: label,
                    sites,
                    note: Some(if c.running { "process details not readable".into() } else { "not running".into() }),
                    ..Default::default()
                }),
            }
        }

        let ports = local_ports(snap);
        // Rescan only when the list of ports changes, an owner exits, or the
        // map is old. A port with nothing on it is a valid answer and must
        // not trigger a rescan every sample.
        let wanted: std::collections::BTreeSet<u16> = ports.keys().copied().collect();
        let stale = self.ports.as_ref().is_none_or(|(t, asked, map)| {
            t.elapsed() > PORT_MAP_TTL
                || *asked != wanted
                || map.values().any(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists())
        });
        if stale && !wanted.is_empty() {
            self.ports = Some((at, wanted, port_owners()));
        }
        let owners = self.ports.as_ref().map(|(_, _, m)| m.clone()).unwrap_or_default();
        let listening: std::collections::HashSet<u16> = util::listeners().iter().map(|l| l.port).collect();
        // One row per process, even when it serves several ports.
        let mut by_pid: BTreeMap<u32, (Vec<u16>, Vec<String>)> = BTreeMap::new();
        for (port, sites) in &ports {
            match owners.get(port) {
                Some(pid) => {
                    let e = by_pid.entry(*pid).or_default();
                    e.0.push(*port);
                    e.1.extend(sites.iter().cloned());
                }
                None => {
                    let listening = listening.contains(port);
                    procs.push(Proc {
                        kind: "app".into(),
                        name: format!("port {port}"),
                        port: Some(*port),
                        sites: sites.clone(),
                        note: Some(if listening {
                            "run by another user or a container; usage not visible".into()
                        } else {
                            "nothing is running on this port".into()
                        }),
                        ..Default::default()
                    });
                }
            }
        }
        for (pid, (ports, sites)) in by_pid {
            let mut p = self.process(at, "app", pid, system.uptime_secs);
            p.port = ports.first().copied();
            if ports.len() > 1 {
                p.note = Some(format!("ports {}", ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")));
            }
            p.sites = sites;
            procs.push(p);
        }

        let mut me = self.process(at, "tunmon", std::process::id(), system.uptime_secs);
        me.name = "tunmon".into();
        procs.push(me);

        let live: std::collections::HashSet<u32> = procs.iter().filter_map(|p| p.pid).collect();
        self.procs.retain(|pid, _| live.contains(pid));

        let mem_pct = if system.mem_total > 0 { system.mem_used as f64 * 100.0 / system.mem_total as f64 } else { 0.0 };
        if self.cpu.is_some() {
            self.series.push_back(Point { t: util::now(), cpu: system.cpu_pct, mem: mem_pct });
            while self.series.len() > WINDOW {
                self.series.pop_front();
            }
        }
        (system, procs)
    }
}

pub async fn run(snapshots: Shared, watched: Arc<AtomicU64>, out: SharedResources) {
    let mut sampler = Sampler::default();
    let mut ticker = tokio::time::interval(LIVE_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last: Option<Instant> = None;
    loop {
        ticker.tick().await;
        let watching = util::now().saturating_sub(watched.load(Ordering::Relaxed)) <= WATCH_WINDOW;
        if !watching && last.is_some_and(|t| t.elapsed() < IDLE_EVERY) {
            continue;
        }
        last = Some(Instant::now());
        let snap = snapshots.read().unwrap_or_else(|e| e.into_inner()).clone();
        // /proc reads are quick but blocking; keep them off the async thread.
        let (sampler_back, system, processes) = tokio::task::spawn_blocking(move || {
            let (system, processes) = sampler.sample(&snap);
            (sampler, system, processes)
        })
        .await
        .unwrap_or_else(|_| (Sampler::default(), System::default(), Vec::new()));
        sampler = sampler_back;
        let view = ResourceView {
            generated_at: util::now(),
            interval_secs: LIVE_EVERY.as_secs(),
            window_secs: LIVE_EVERY.as_secs() * WINDOW as u64,
            system,
            processes,
            series: sampler.series.iter().copied().collect(),
        };
        *out.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(view);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_totals() {
        let stat = "cpu  100 5 50 800 20 0 5 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(parse_cpu_totals(stat), Some((160, 980)));
        assert_eq!(parse_cpu_totals("intr 1 2"), None);
    }

    #[test]
    fn memory() {
        let text = "MemTotal:       16000000 kB\nMemFree:  1000 kB\nMemAvailable:    6000000 kB\n";
        assert_eq!(parse_meminfo(text), (16_000_000 * 1024, 10_000_000 * 1024));
    }

    #[test]
    fn pid_stat_with_awkward_names() {
        let line = "4182 (cloud flared) (x)) S 1 4182 4182 0 -1 4194560 3000 0 0 0 250 150 0 0 20 0 21 0 9000 1000000 5000 18446744073709551615";
        assert_eq!(parse_pid_stat(line), Some((400, 21, 9000)));
        assert_eq!(parse_pid_stat("garbage"), None);
    }

    #[test]
    fn local_ports_from_sites() {
        use crate::model::{HostStatus, Report, Snapshot, Verdict};
        let host = |id: &str, service: &str| HostStatus {
            report: Report {
                id: id.into(),
                hostname: id.into(),
                service: service.into(),
                provider: "cloudflared".into(),
                connector_key: None,
                source: "discovered".into(),
                verdict: Verdict::Healthy,
                cause: "ok".into(),
                summary: String::new(),
                hint: None,
                steps: vec![],
                http_status: None,
                latency_ms: None,
                origin_status: None,
                cert_days_left: None,
                cert_issuer: None,
                ips: vec![],
                checked_at: 0,
            },
            state: Verdict::Healthy,
            since: 0,
            uptime_24h: None,
            timeline: vec![],
        };
        let snap = Snapshot {
            hosts: vec![
                host("a.example.com", "http://localhost:3000"),
                host("b.example.com", "http://127.0.0.1:3000"),
                host("c.example.com", "ssh://localhost"),
                host("d.example.com", "http://10.0.0.5:80"),
                host("e.example.com", "http_status:404"),
            ],
            ..Default::default()
        };
        let ports = local_ports(&snap);
        assert_eq!(ports.get(&3000).unwrap(), &vec!["a.example.com".to_string(), "b.example.com".to_string()]);
        assert_eq!(ports.get(&22).unwrap(), &vec!["c.example.com".to_string()]);
        assert_eq!(ports.len(), 2, "remote and built-in origins are skipped");
    }

    #[test]
    fn cut_off_names() {
        assert_eq!(tidy_name("next-server (v1"), "next-server");
        assert_eq!(tidy_name("worker (main)"), "worker (main)");
        assert_eq!(tidy_name("python"), "python");
    }

    #[test]
    fn samples_this_process() {
        let mut s = Sampler::default();
        let at = Instant::now();
        let p = s.process(at, "tunmon", std::process::id(), 1_000_000);
        assert!(p.rss_bytes.unwrap_or(0) > 0);
        assert!(p.threads.unwrap_or(0) >= 1);
        assert!(p.cpu_pct.is_none(), "a rate needs two samples");
        let sys = s.system(at);
        assert!(sys.mem_total > sys.mem_used && sys.cores >= 1);
    }
}
