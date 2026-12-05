// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Timers and schedules of apps (`env.TIMERS`, the control API `/v1/apps/{name}/timers`) on the
//! VPS: the rules are `uno-timers` (shared with the seL4 node's manager, docs/TIMERS_NODE.md);
//! here is their keeper — the book behind a mutex, kept on disk (`<state>/timers.json`, written
//! whole and renamed in place) after every change, so a restart of the gateway loses none.
//!
//! An app deployed on a node that keeps its apps' timers itself (`caps=timers`) has its timers
//! there: what this front still kept of it is handed to the node once (`Core::timers_hand_over`)
//! and meanwhile **parked** here — still on disk, never fired, not in the book.
//!
//! An app deleted while its node's timers could not go with it (no link, or the app not loaded on
//! the node then) leaves them in the node's store under its account and name; this front notes the
//! pair (`<state>/timers-node-drop.json`) and has them dropped before a new app of that account and
//! name runs on the node (`Core::node_timers_leftover`).
//!
//! The headers `x-uno-spark-timer*` and `x-uno-spark-attempt` are removed from requests that come
//! from the internet (`Core::dispatch_full`), so an app may trust them.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub use uno_timers::{Cron, Due, H_ATTEMPT, H_TIMER, H_TIMER_AT, Limits, Timer};
use uno_timers::Book;

pub struct TimerStore {
    file: Option<PathBuf>,
    pub limits: Limits,
    book: Mutex<Inner>,
    /// Woken when a timer is set, so the scheduler need not wait for its tick.
    pub changed: Condvar,
}

struct Inner {
    book: Book,
    /// Apps whose timers their node keeps, with the record this front still has of each
    /// (`uno_timers::AppTimers` JSON) until the node took it.
    parked: BTreeMap<String, Vec<u8>>,
    /// (app, account) of deleted apps whose timers may be left on the node.
    drops: BTreeSet<(String, u64)>,
}

/// Next to the timers' file: the deleted apps whose timers may be left on the node.
fn drops_file(timers: &std::path::Path) -> PathBuf {
    timers.with_file_name("timers-node-drop.json")
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl TimerStore {
    /// `file`: where the timers are kept (`None`: in memory only, for tests).
    pub fn open(file: Option<PathBuf>, limits: Limits) -> Result<TimerStore, String> {
        let book = match &file {
            Some(f) => match std::fs::read(f) {
                Ok(b) => Book::from_json(&b).map_err(|e| format!("{}: {e}", f.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Book::default(),
                Err(e) => return Err(format!("{}: {e}", f.display())),
            },
            None => Book::default(),
        };
        let drops = match file.as_ref().map(|f| drops_file(f)) {
            Some(f) => match std::fs::read(&f) {
                Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", f.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
                Err(e) => return Err(format!("{}: {e}", f.display())),
            },
            None => BTreeSet::new(),
        };
        Ok(TimerStore { file, limits, book: Mutex::new(Inner { book, parked: BTreeMap::new(), drops }), changed: Condvar::new() })
    }

    /// App `app` of `account` is deleted and its timers on the node may be left there.
    pub fn node_drop_later(&self, app: &str, account: u64) {
        let mut g = self.book.lock().unwrap();
        if g.drops.insert((app.to_string(), account)) {
            self.save_drops(&g);
        }
    }

    /// Are timers of a deleted app of `account` named `app` perhaps left on the node?
    pub fn node_drop_due(&self, app: &str, account: u64) -> bool {
        self.book.lock().unwrap().drops.contains(&(app.to_string(), account))
    }

    /// They were dropped on the node.
    pub fn node_dropped(&self, app: &str, account: u64) {
        let mut g = self.book.lock().unwrap();
        if g.drops.remove(&(app.to_string(), account)) {
            self.save_drops(&g);
        }
    }

    fn save_drops(&self, inner: &Inner) {
        let Some(f) = &self.file else { return };
        let f = drops_file(f);
        let tmp = f.with_extension("json.tmp");
        let r = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut w = std::fs::File::create(&tmp)?;
            w.write_all(&serde_json::to_vec(&inner.drops).unwrap_or_default())?;
            w.sync_all()?;
            std::fs::rename(&tmp, &f)
        })();
        if let Err(e) = r {
            eprintln!("[spark-serve] timers: could not write {}: {e}", f.display());
        }
    }

    fn save(&self, inner: &Inner) {
        let Some(f) = &self.file else { return };
        let bytes = if inner.parked.is_empty() {
            inner.book.to_json()
        } else {
            // the parked records are kept with the rest: a restart parks them again
            let mut all: serde_json::Map<String, Value> = serde_json::from_slice(&inner.book.to_json()).unwrap_or_default();
            for (app, rec) in &inner.parked {
                if let Ok(v) = serde_json::from_slice::<Value>(rec) {
                    all.insert(app.clone(), v);
                }
            }
            serde_json::to_vec(&all).unwrap_or_default()
        };
        let tmp = f.with_extension("json.tmp");
        let r = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut w = std::fs::File::create(&tmp)?;
            w.write_all(&bytes)?;
            w.sync_all()?;
            std::fs::rename(&tmp, f)
        })();
        if let Err(e) = r {
            eprintln!("[spark-serve] timers: could not write {}: {e}", f.display());
        }
    }

    /// How many timers there are, all apps together (`/healthz`).
    pub fn count(&self) -> usize {
        let g = self.book.lock().unwrap();
        g.book.count() + g.parked.values().filter_map(|r| serde_json::from_slice::<uno_timers::AppTimers>(r).ok()).map(|a| a.timers.len()).sum::<usize>()
    }

    /// The app's timers are gone with it.
    pub fn drop_app(&self, app: &str) {
        let mut g = self.book.lock().unwrap();
        let parked = g.parked.remove(app).is_some();
        if g.book.drop_app(app) || parked {
            self.save(&g);
        }
    }

    /// The apps this front has timers of, fired here or parked.
    pub fn apps(&self) -> Vec<String> {
        let g = self.book.lock().unwrap();
        let mut v: Vec<String> = g.book.apps().map(String::from).chain(g.parked.keys().cloned()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// The app's record (`uno_timers::AppTimers` JSON), fired here or parked.
    pub fn record(&self, app: &str) -> Option<Vec<u8>> {
        let g = self.book.lock().unwrap();
        g.parked.get(app).cloned().or_else(|| g.book.app_json(app))
    }

    /// Its node keeps the app's timers: they are not fired here any more (still kept on disk).
    pub fn park(&self, app: &str) {
        let mut g = self.book.lock().unwrap();
        if let Some(rec) = g.book.app_json(app) {
            g.book.drop_app(app);
            g.parked.insert(app.to_string(), rec);
        }
    }

    /// The app is no longer on such a node: its parked timers are fired here again.
    pub fn unpark(&self, app: &str) {
        let mut g = self.book.lock().unwrap();
        if let Some(rec) = g.parked.remove(app) {
            if let Err(e) = g.book.load_app(app, &rec) {
                eprintln!("[spark-serve] timers of {app}: {e}");
            }
        }
    }

    /// How many apps' records are parked (`/healthz`).
    pub fn parked_count(&self) -> usize {
        self.book.lock().unwrap().parked.len()
    }

    /// Is the app's record parked?
    pub fn parked(&self, app: &str) -> bool {
        self.book.lock().unwrap().parked.contains_key(app)
    }

    /// The routes of `env.TIMERS` and of the control API: [`uno_timers::Book::api`].
    pub fn api(&self, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8], now: u64) -> (u16, Value) {
        let mut g = self.book.lock().unwrap();
        let a = g.book.api(&self.limits, account, app, free, method, path, body, now);
        if a.changed.is_some() {
            self.save(&g);
            drop(g);
            if a.status == 201 {
                self.changed.notify_all();
            }
        }
        (a.status, a.json)
    }

    /// The calls to make now, at most `max`, at most one per app, marked under way and written
    /// down before they are made (at least once). `free(account)`: the gap of its plan.
    pub fn take_due(&self, now: u64, max: usize, free: impl Fn(u64) -> bool) -> Vec<Due> {
        let mut g = self.book.lock().unwrap();
        let out = g.book.take_due(&self.limits, now, max, free);
        if !out.is_empty() {
            self.save(&g);
        }
        out
    }

    /// The end of a call by a timer: `status` of the app's answer. Answers what to note in the
    /// app's log, if anything.
    pub fn finish(&self, d: &Due, status: u16, now: u64) -> Option<String> {
        let mut g = self.book.lock().unwrap();
        let (changed, note) = g.book.finish(&self.limits, d, status, now);
        if changed {
            self.save(&g);
        }
        note
    }

    /// Waits until a timer is set or `max` passes.
    pub fn wait(&self, max: Duration) {
        let g = self.book.lock().unwrap();
        let _ = self.changed.wait_timeout(g, max);
    }
}

/// `env.TIMERS` inside an app: the gateway's binding (`spark_gw::timers`) asks here.
impl spark_gw::timers::Timers for TimerStore {
    fn handle(&self, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
        self.api(account, app, free, method, path, body, now_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_timers::days_from_civil;

    // 2026-10-30 21:55:00 UTC, a Friday.
    const T0: u64 = 1_793_397_300_000;

    fn limits() -> Limits {
        Limits { max_free: 3, max_paid: 100, gap_free_s: 60, gap_paid_s: 1, retries: 3 }
    }

    fn at(y: i64, m: u32, d: u32, h: u64, mi: u64) -> u64 {
        (days_from_civil(y, m, d) as u64 * 86_400 + h * 3600 + mi * 60) * 1000
    }

    fn set(s: &TimerStore, app: &str, free: bool, body: &str) -> (u16, Value) {
        s.api(1, app, free, "POST", "/v1/timers", body.as_bytes(), T0)
    }

    #[test]
    fn set_list_delete_and_the_plans_ceiling() {
        let s = TimerStore::open(None, limits()).unwrap();
        let (st, v) = set(&s, "bot", true, r#"{"in_s": 60, "path": "/tick", "id": "a"}"#);
        assert_eq!((st, v["next_at"].as_u64(), v["method"].as_str()), (201, Some(T0 + 60_000), Some("POST")), "{v}");
        assert_eq!(set(&s, "bot", true, r#"{"cron": "*/5 * * * *", "id": "b"}"#).0, 201);
        assert_eq!(set(&s, "bot", true, r#"{"at": 1793397400000}"#).0, 201);
        let (st, v) = set(&s, "bot", true, r#"{"in_s": 1}"#);
        assert_eq!((st, v["error"].as_str()), (429, Some("limit")), "Free keeps 3: {v}");
        assert_eq!(set(&s, "bot", true, r#"{"in_s": 5, "id": "a"}"#).0, 201, "the same id replaces, within the ceiling");
        let (_, v) = s.api(1, "bot", true, "GET", "/v1/timers", b"", T0);
        assert_eq!(v["timers"].as_array().unwrap().len(), 3);
        assert_eq!(v["limits"]["min_gap_s"], 60);
        assert_eq!(s.api(2, "bot", true, "GET", "/v1/timers/a", b"", T0).0, 404, "another account sees nothing");
        assert_eq!(s.api(1, "bot", true, "DELETE", "/v1/timers/a", b"", T0).0, 200);
        assert_eq!(s.api(1, "bot", true, "GET", "/v1/timers/a", b"", T0).0, 404);
        for bad in [r#"{}"#, r#"{"in_s": 1, "cron": "* * * * *"}"#, r#"{"cron": "nope"}"#, r#"{"in_s": -1}"#, r#"{"in_s": 1, "path": "tick"}"#, r#"{"in_s": 1, "method": "TRACE"}"#, r#"{"in_s": 1, "id": "a b"}"#, "[]"] {
            assert_eq!(set(&s, "bot2", false, bad).0, 400, "{bad}");
        }
        assert_eq!(set(&s, "_run", false, r#"{"in_s": 1}"#).0, 403);
    }

    #[test]
    fn firing_retries_gap_and_restart() {
        let dir = std::env::temp_dir().join(format!("spark-timers-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("timers.json");
        let s = TimerStore::open(Some(file.clone()), limits()).unwrap();
        set(&s, "bot", true, r#"{"in_s": 0, "id": "once"}"#);
        set(&s, "bot", true, r#"{"cron": "* * * * *", "id": "every"}"#);
        let d = s.take_due(T0, 8, |_| true);
        assert_eq!(d.iter().map(|d| d.timer.id.as_str()).collect::<Vec<_>>(), ["once"]);
        assert!(s.take_due(T0 + 1, 8, |_| true).is_empty(), "one call of an app at a time");
        // The gateway dies during the call: the attempt was written down, the timer comes back.
        let s = TimerStore::open(Some(file.clone()), limits()).unwrap();
        let d = s.take_due(T0 + 60_000, 8, |_| true);
        assert_eq!((d.len(), d[0].timer.id.as_str(), d[0].timer.attempts), (1, "once", 2), "{d:?}");
        // 503: tried again later; the gap of Free holds the schedule back meanwhile.
        assert!(s.finish(&d[0], 503, T0 + 60_000).unwrap().contains("attempt 3 of 3"));
        assert!(s.take_due(T0 + 90_000, 8, |_| true).is_empty(), "Free: a minute between calls");
        let d = s.take_due(T0 + 120_000, 8, |_| true);
        assert_eq!(d[0].timer.id, "every", "{d:?}");
        assert_eq!(d[0].timer.for_ms, at(2026, 10, 30, 21, 56));
        assert_eq!(s.finish(&d[0], 200, T0 + 120_000), None);
        let (_, v) = s.api(1, "bot", true, "GET", "/v1/timers/every", b"", T0);
        assert_eq!(v["next_at"].as_u64(), Some(at(2026, 10, 30, 21, 58)), "a missed minute is not fired twice: {v}");
        // The last attempt of "once" fails too: given up and gone.
        let d = s.take_due(T0 + 600_000, 8, |_| true);
        assert_eq!(d[0].timer.id, "once");
        assert!(s.finish(&d[0], 500, T0 + 600_000).unwrap().contains("given up"));
        assert_eq!(s.api(1, "bot", true, "GET", "/v1/timers/once", b"", T0).0, 404);
        // Paid: a second's gap; the app's timers go with the app.
        set(&s, "pay", false, r#"{"in_s": 0, "id": "x"}"#);
        set(&s, "pay", false, r#"{"in_s": 0, "id": "y"}"#);
        let d = s.take_due(T0 + 600_000, 8, |_| false);
        assert_eq!(d.iter().map(|d| (d.app.as_str(), d.timer.id.as_str())).collect::<Vec<_>>(), [("pay", "x")]);
        s.drop_app("pay");
        // Parked (its node keeps the app's timers now): not fired, still on disk, back when unparked.
        set(&s, "moved", false, r#"{"in_s": 0, "id": "m"}"#);
        s.park("moved");
        assert!(s.parked("moved") && s.record("moved").is_some() && s.apps().contains(&"moved".to_string()));
        assert!(s.take_due(T0 + 700_000, 8, |_| false).iter().all(|d| d.app != "moved"));
        let again = TimerStore::open(Some(file.clone()), limits()).unwrap();
        assert!(again.record("moved").is_some(), "a parked record is kept on disk");
        s.unpark("moved");
        assert_eq!(s.take_due(T0 + 700_000, 8, |_| false).iter().map(|d| d.app.as_str()).collect::<Vec<_>>(), ["moved"]);
        s.park("moved");
        s.drop_app("moved");
        assert!(s.record("moved").is_none() && TimerStore::open(Some(file.clone()), limits()).unwrap().record("moved").is_none());
        assert_eq!(s.api(1, "pay", false, "GET", "/v1/timers", b"", T0).1["timers"].as_array().unwrap().len(), 0);
        // A deleted app's timers left on its node: noted per account, kept across a restart.
        s.node_drop_later("gone", 1);
        assert!(s.node_drop_due("gone", 1) && !s.node_drop_due("gone", 2));
        let again = TimerStore::open(Some(file.clone()), limits()).unwrap();
        assert!(again.node_drop_due("gone", 1));
        again.node_dropped("gone", 1);
        assert!(!TimerStore::open(Some(file.clone()), limits()).unwrap().node_drop_due("gone", 1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
