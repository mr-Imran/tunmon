use crate::model::{Connector, Event, Route, Verdict};
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// A pause that lasts until it is resumed by hand.
pub const PAUSED_FOREVER: u64 = i64::MAX as u64;

/// When alerts for `host` resume, if they are paused: its own pause or the
/// one for every site, whichever ends later.
pub fn paused_until(paused: &std::collections::BTreeMap<String, u64>, host: &str) -> Option<u64> {
    match (paused.get(host), paused.get("*")) {
        (Some(a), Some(b)) => Some(*a.max(b)),
        (a, b) => a.or(b).copied(),
    }
}

/// History, events and remembered routes, in one SQLite file.
pub struct Store {
    conn: Mutex<Connection>,
}

/// A slice of one site's history: what its checks looked like in that time.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct Bucket {
    pub t: u64,
    pub checks: u64,
    pub failed: u64,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<u64>,
    pub min_ms: Option<u64>,
    /// Worst state in the slice: 1 healthy, 2 degraded, 3 down.
    pub level: u8,
}

pub struct KnownRoute {
    pub route: Route,
    pub connector: Connector,
    pub last_seen: u64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_default() -> Result<Store> {
        Self::open(&crate::util::data_dir().join("tunmon.db"))
    }

    #[cfg(test)]
    pub fn in_memory() -> Store {
        Self::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.busy_timeout(Duration::from_secs(3))?;
        // WAL lets `doctor` read while the daemon writes.
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        // Safe with WAL, and avoids a disk sync on every write.
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        // 512 kB of page cache is plenty for a few small tables.
        let _ = conn.pragma_update(None, "cache_size", -512);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS checks (
                ts INTEGER NOT NULL, host TEXT NOT NULL, verdict TEXT NOT NULL,
                cause TEXT NOT NULL, status INTEGER, latency_ms INTEGER);
             CREATE INDEX IF NOT EXISTS checks_host_ts ON checks (host, ts);
             CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL,
                from_verdict TEXT NOT NULL, to_verdict TEXT NOT NULL,
                cause TEXT NOT NULL, summary TEXT NOT NULL, hint TEXT);
             CREATE TABLE IF NOT EXISTS routes (
                id TEXT PRIMARY KEY, route TEXT NOT NULL, connector TEXT NOT NULL,
                last_seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS traffic (
                ts INTEGER NOT NULL, connector TEXT NOT NULL, rx INTEGER NOT NULL,
                tx INTEGER NOT NULL, requests INTEGER NOT NULL, errors INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS traffic_connector_ts ON traffic (connector, ts);
             CREATE TABLE IF NOT EXISTS host_state (
                host TEXT PRIMARY KEY, verdict TEXT NOT NULL, since INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS maintenance (host TEXT PRIMARY KEY, until INTEGER NOT NULL);",
        )?;
        Ok(Store { conn: Mutex::new(conn) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub fn record_check(
        &self,
        ts: u64,
        host: &str,
        verdict: Verdict,
        cause: &str,
        status: Option<u16>,
        latency: Option<u64>,
    ) -> Result<()> {
        self.db().execute(
            "INSERT INTO checks (ts, host, verdict, cause, status, latency_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts as i64, host, verdict.as_str(), cause, status, latency.map(|l| l as i64)],
        )?;
        Ok(())
    }

    /// One round of checks in a single transaction.
    pub fn record_checks(&self, ts: u64, rows: &[(&str, Verdict, &str, Option<u16>, Option<u64>)]) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO checks (ts, host, verdict, cause, status, latency_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (host, verdict, cause, status, latency) in rows {
                stmt.execute(params![ts as i64, host, verdict.as_str(), cause, status, latency.map(|l| l as i64)])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_event(&self, e: &Event) -> Result<()> {
        self.db().execute(
            "INSERT INTO events (ts, host, from_verdict, to_verdict, cause, summary, hint) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![e.ts as i64, e.host, e.from.as_str(), e.to.as_str(), e.cause, e.summary, e.hint],
        )?;
        Ok(())
    }

    pub fn recent_events(&self, limit: u32) -> Result<Vec<Event>> {
        let db = self.db();
        let mut stmt =
            db.prepare("SELECT ts, host, from_verdict, to_verdict, cause, summary, hint FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| {
            Ok(Event {
                ts: r.get::<_, i64>(0)? as u64,
                host: r.get(1)?,
                from: Verdict::parse(&r.get::<_, String>(2)?),
                to: Verdict::parse(&r.get::<_, String>(3)?),
                cause: r.get(4)?,
                summary: r.get(5)?,
                hint: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// (ts, verdict, latency) for one host since `since`, oldest first.
    pub fn history(&self, host: &str, since: u64) -> Result<Vec<(u64, Verdict, Option<u64>)>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT ts, verdict, latency_ms FROM checks WHERE host = ?1 AND ts >= ?2 ORDER BY ts")?;
        let rows = stmt.query_map(params![host, since as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                Verdict::parse(&r.get::<_, String>(1)?),
                r.get::<_, Option<i64>>(2)?.map(|l| l as u64),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Share of the last 24h the host was not down, and a 48-bucket timeline
    /// holding the worst state seen in each half hour.
    pub fn day_summary(&self, host: &str, now: u64) -> (Option<f64>, Vec<u8>) {
        const BUCKETS: usize = 48;
        const SPAN: u64 = 86_400;
        let start = now.saturating_sub(SPAN);
        let mut timeline = vec![0u8; BUCKETS];
        let (mut total, mut up) = (0i64, 0i64);
        // Aggregated inside SQLite: 48 rows come back instead of thousands.
        let db = self.db();
        let query = db.prepare_cached(
            "SELECT MIN((ts - ?2) * 48 / 86400, 47),
                    MAX(CASE verdict WHEN 'healthy' THEN 1 WHEN 'degraded' THEN 2 WHEN 'down' THEN 3 ELSE 0 END),
                    SUM(verdict IN ('healthy', 'degraded')),
                    SUM(verdict IN ('healthy', 'degraded', 'down'))
             FROM checks WHERE host = ?1 AND ts >= ?2 GROUP BY 1",
        );
        if let Ok(mut stmt) = query {
            let rows = stmt.query_map(params![host, start as i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            });
            if let Ok(rows) = rows {
                for (bucket, level, ok, counted) in rows.flatten() {
                    if let Some(slot) = timeline.get_mut(bucket.max(0) as usize) {
                        *slot = level as u8;
                    }
                    up += ok;
                    total += counted;
                }
            }
        }
        let uptime = (total > 0).then(|| up as f64 * 100.0 / total as f64);
        (uptime, timeline)
    }

    /// One site's history since `since`, in `count` equal slices. Empty
    /// slices are left out.
    pub fn site_buckets(&self, host: &str, since: u64, now: u64, count: u64) -> Result<Vec<Bucket>> {
        let span = now.saturating_sub(since).max(1);
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT MIN((ts - ?2) * ?3 / ?4, ?3 - 1), COUNT(*), SUM(verdict = 'down'),
                    AVG(latency_ms), MAX(latency_ms), MIN(latency_ms),
                    MAX(CASE verdict WHEN 'healthy' THEN 1 WHEN 'degraded' THEN 2 WHEN 'down' THEN 3 ELSE 0 END)
             FROM checks WHERE host = ?1 AND ts >= ?2 GROUP BY 1 ORDER BY 1",
        )?;
        let rows = stmt.query_map(params![host, since as i64, count as i64, span as i64], |r| {
            Ok(Bucket {
                t: since + (r.get::<_, i64>(0)?.max(0) as u64) * span / count,
                checks: r.get::<_, i64>(1)? as u64,
                failed: r.get::<_, i64>(2)? as u64,
                avg_ms: r.get(3)?,
                max_ms: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                min_ms: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                level: r.get::<_, i64>(6)? as u8,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn events_for(&self, host: &str, limit: u32) -> Result<Vec<Event>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT ts, host, from_verdict, to_verdict, cause, summary, hint FROM events WHERE host = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![host, limit], |r| {
            Ok(Event {
                ts: r.get::<_, i64>(0)? as u64,
                host: r.get(1)?,
                from: Verdict::parse(&r.get::<_, String>(2)?),
                to: Verdict::parse(&r.get::<_, String>(3)?),
                cause: r.get(4)?,
                summary: r.get(5)?,
                hint: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn prune(&self, older_than: u64) -> Result<()> {
        let db = self.db();
        db.execute("DELETE FROM checks WHERE ts < ?1", [older_than as i64])?;
        db.execute("DELETE FROM events WHERE ts < ?1", [older_than as i64])?;
        db.execute("DELETE FROM traffic WHERE ts < ?1", [older_than as i64])?;
        Ok(())
    }

    /// Pauses alerts for `host` (or `*`, every site) until `until`.
    pub fn pause(&self, host: &str, until: u64) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO maintenance (host, until) VALUES (?1, ?2)",
            params![host, until.min(PAUSED_FOREVER) as i64],
        )?;
        Ok(())
    }

    /// Ends a pause early. Returns whether there was one.
    pub fn resume(&self, host: &str) -> Result<bool> {
        Ok(self.db().execute("DELETE FROM maintenance WHERE host = ?1", [host])? > 0)
    }

    pub fn resume_all(&self) -> Result<usize> {
        Ok(self.db().execute("DELETE FROM maintenance", [])?)
    }

    /// Pauses still running at `now`, host to end time. Ended ones are removed.
    pub fn paused(&self, now: u64) -> Result<std::collections::BTreeMap<String, u64>> {
        let db = self.db();
        db.execute("DELETE FROM maintenance WHERE until <= ?1", [now as i64])?;
        let mut stmt = db.prepare_cached("SELECT host, until FROM maintenance")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Traffic observed for one connector over one flush period.
    pub fn record_traffic(&self, ts: u64, connector: &str, rx: u64, tx: u64, requests: u64, errors: u64) -> Result<()> {
        self.db().execute(
            "INSERT INTO traffic (ts, connector, rx, tx, requests, errors) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts as i64, connector, rx as i64, tx as i64, requests as i64, errors as i64],
        )?;
        Ok(())
    }

    /// `(rx, tx, requests, errors)` summed for one connector since `since`.
    pub fn traffic_sum(&self, connector: &str, since: u64) -> Result<(u64, u64, u64, u64)> {
        let row = self.db().query_row(
            "SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0), COALESCE(SUM(requests), 0), COALESCE(SUM(errors), 0)
             FROM traffic WHERE connector = ?1 AND ts >= ?2",
            params![connector, since as i64],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
        )?;
        Ok((row.0 as u64, row.1 as u64, row.2 as u64, row.3 as u64))
    }

    /// When traffic for this key was first recorded.
    pub fn traffic_first(&self, connector: &str) -> Result<Option<u64>> {
        let ts: Option<i64> =
            self.db().query_row("SELECT MIN(ts) FROM traffic WHERE connector = ?1", [connector], |r| r.get(0))?;
        Ok(ts.map(|t| t as u64))
    }

    /// `(hour, bytes in + out, requests)` per hour in `[since, until)`;
    /// hours without traffic are missing.
    pub fn traffic_hourly(&self, connector: &str, since: u64, until: u64) -> Result<Vec<(u64, u64, u64)>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT ts / 3600, SUM(rx + tx), SUM(requests) FROM traffic
             WHERE connector = ?1 AND ts >= ?2 AND ts < ?3 GROUP BY ts / 3600",
        )?;
        let rows = stmt.query_map(params![connector, since as i64, until as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn remember(&self, route: &Route, connector: &Connector, now: u64) -> Result<()> {
        self.db().execute(
            "INSERT INTO routes (id, route, connector, last_seen) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET route = ?2, connector = ?3, last_seen = ?4",
            params![route.id(), serde_json::to_string(route)?, serde_json::to_string(connector)?, now as i64],
        )?;
        Ok(())
    }

    pub fn known_routes(&self) -> Result<Vec<KnownRoute>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT route, connector, last_seen FROM routes")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (route, connector, last_seen) = row?;
            if let (Ok(route), Ok(connector)) = (serde_json::from_str(&route), serde_json::from_str(&connector)) {
                out.push(KnownRoute { route, connector, last_seen: last_seen as u64 });
            }
        }
        Ok(out)
    }

    /// Forget remembered routes whose id contains `pattern`. Returns the ids removed.
    pub fn forget_matching(&self, pattern: &str) -> Result<Vec<String>> {
        let ids: Vec<String> = self.known_routes()?.into_iter().map(|k| k.route.id()).filter(|id| id.contains(pattern)).collect();
        for id in &ids {
            self.forget(id)?;
        }
        Ok(ids)
    }

    pub fn forget(&self, id: &str) -> Result<()> {
        let db = self.db();
        db.execute("DELETE FROM routes WHERE id = ?1", [id])?;
        db.execute("DELETE FROM host_state WHERE host = ?1", [id])?;
        Ok(())
    }

    pub fn load_states(&self) -> Result<Vec<(String, Verdict, u64)>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT host, verdict, since FROM host_state")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, Verdict::parse(&r.get::<_, String>(1)?), r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn save_state(&self, host: &str, verdict: Verdict, since: u64) -> Result<()> {
        self.db().execute(
            "INSERT INTO host_state (host, verdict, since) VALUES (?1, ?2, ?3)
             ON CONFLICT(host) DO UPDATE SET verdict = ?2, since = ?3",
            params![host, verdict.as_str(), since as i64],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_summary_buckets_and_uptime() {
        let s = Store::in_memory();
        let now = 1_000_000;
        s.record_check(now - 86_000, "a", Verdict::Healthy, "ok", Some(200), Some(10)).unwrap();
        s.record_check(now - 100, "a", Verdict::Down, "origin_down", Some(502), Some(10)).unwrap();
        s.record_check(now - 50, "a", Verdict::Healthy, "ok", Some(200), Some(10)).unwrap();
        s.record_check(now - 10, "a", Verdict::Degraded, "slow", Some(200), Some(9000)).unwrap();
        s.record_check(now - 90_000, "a", Verdict::Down, "old", None, None).unwrap();
        let (uptime, timeline) = s.day_summary("a", now);
        assert_eq!(uptime, Some(75.0));
        assert_eq!(timeline.len(), 48);
        assert_eq!(timeline[0], 1);
        assert_eq!(timeline[47], 3, "worst state wins inside a bucket");
        assert_eq!(s.day_summary("nobody", now).0, None);
    }

    #[test]
    fn remember_and_forget() {
        let s = Store::in_memory();
        let route = Route { hostname: "a.example.com".into(), ..Default::default() };
        let conn = Connector { key: "t1".into(), ..Default::default() };
        s.remember(&route, &conn, 5).unwrap();
        s.remember(&route, &conn, 9).unwrap();
        let known = s.known_routes().unwrap();
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].last_seen, 9);
        assert_eq!(s.forget_matching("a.example").unwrap(), vec!["a.example.com".to_string()]);
        assert!(s.known_routes().unwrap().is_empty());
    }

    #[test]
    fn site_history_in_slices() {
        let s = Store::in_memory();
        s.record_check(1000, "a", Verdict::Healthy, "ok", Some(200), Some(100)).unwrap();
        s.record_check(1010, "a", Verdict::Down, "origin_down", Some(502), Some(300)).unwrap();
        s.record_check(1900, "a", Verdict::Healthy, "ok", Some(200), None).unwrap();
        s.record_check(1500, "b", Verdict::Healthy, "ok", Some(200), Some(5)).unwrap();
        let b = s.site_buckets("a", 1000, 2000, 10).unwrap();
        assert_eq!(b.len(), 2, "empty slices are left out");
        assert_eq!(
            b[0],
            Bucket { t: 1000, checks: 2, failed: 1, avg_ms: Some(200.0), max_ms: Some(300), min_ms: Some(100), level: 3 }
        );
        assert_eq!((b[1].t, b[1].checks, b[1].avg_ms, b[1].level), (1900, 1, None, 1));
        assert!(s.site_buckets("nobody", 0, 10, 4).unwrap().is_empty());
    }

    #[test]
    fn events_per_site() {
        let s = Store::in_memory();
        for (ts, host) in [(1, "a"), (2, "b"), (3, "a")] {
            s.record_event(&Event {
                ts,
                host: host.into(),
                from: Verdict::Healthy,
                to: Verdict::Down,
                cause: "x".into(),
                summary: "y".into(),
                hint: None,
            })
            .unwrap();
        }
        let e = s.events_for("a", 10).unwrap();
        assert_eq!(e.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![3, 1]);
    }

    #[test]
    fn traffic_sums_respect_the_window() {
        let s = Store::in_memory();
        s.record_traffic(100, "t1", 10, 100, 1, 0).unwrap();
        s.record_traffic(200, "t1", 20, 200, 2, 1).unwrap();
        s.record_traffic(200, "t2", 5, 5, 5, 5).unwrap();
        assert_eq!(s.traffic_sum("t1", 0).unwrap(), (30, 300, 3, 1));
        assert_eq!(s.traffic_sum("t1", 150).unwrap(), (20, 200, 2, 1));
        assert_eq!(s.traffic_sum("nobody", 0).unwrap(), (0, 0, 0, 0));
    }

    #[test]
    fn hourly_traffic() {
        let s = Store::in_memory();
        s.record_traffic(3600, "k", 10, 5, 2, 0).unwrap();
        s.record_traffic(3700, "k", 1, 1, 1, 0).unwrap();
        s.record_traffic(3 * 3600 + 5, "k", 100, 0, 0, 0).unwrap();
        s.record_traffic(3700, "other", 999, 0, 0, 0).unwrap();
        assert_eq!(s.traffic_first("k").unwrap(), Some(3600));
        assert_eq!(s.traffic_first("none").unwrap(), None);
        assert_eq!(s.traffic_hourly("k", 0, 4 * 3600).unwrap(), vec![(1, 17, 3), (3, 100, 0)]);
        assert_eq!(s.traffic_hourly("k", 0, 3 * 3600).unwrap().len(), 1);
    }

    #[test]
    fn maintenance_pauses() {
        let s = Store::in_memory();
        s.pause("a.example.com", 200).unwrap();
        s.pause("b.example.com", PAUSED_FOREVER).unwrap();
        let p = s.paused(100).unwrap();
        assert_eq!(paused_until(&p, "a.example.com"), Some(200));
        assert_eq!(paused_until(&p, "c.example.com"), None);
        assert_eq!(s.paused(300).unwrap().len(), 1, "an ended pause is dropped");
        s.pause("*", 500).unwrap();
        let p = s.paused(300).unwrap();
        assert_eq!(paused_until(&p, "c.example.com"), Some(500));
        assert_eq!(paused_until(&p, "b.example.com"), Some(PAUSED_FOREVER));
        assert!(s.resume("*").unwrap());
        assert!(!s.resume("*").unwrap());
        assert_eq!(s.resume_all().unwrap(), 1);
    }

    #[test]
    fn states_round_trip() {
        let s = Store::in_memory();
        s.save_state("a", Verdict::Down, 5).unwrap();
        s.save_state("a", Verdict::Healthy, 9).unwrap();
        assert_eq!(s.load_states().unwrap(), vec![("a".to_string(), Verdict::Healthy, 9)]);
    }
}
