// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Usage per account and app, for the review after the hackathon (no money is charged).
//!
//! Counters in memory; every `SPARK_USAGE_S` (60 s) and at shutdown the change since the last
//! write goes to `<state>/usage/usage-<UTC date>.jsonl`, one line per app that had traffic:
//!
//! ```json
//! {"ts":"2026-10-18T10:01:00.000Z","period_s":60,"account":101,"app":"hello","calls":42,"ok":40,
//!  "errors":2,"cpu_limit":1,"wall_limit":0,"status_5xx":0,"cpu_us":81234,"wall_us":120345,
//!  "egress_bytes":5120,"rejected":3}
//! ```
//!
//! `run_builds`: builds of new code for `POST /v1/run` (all of an account's inline code is the app
//! `_run`; docs/RUN_INLINE.md).
//! `calls`: invocations that reached customer code (as the gateway bills them). `errors`: those
//! that ended with a platform error (CPU or wall limit, crash, out of memory). `status_5xx`: the
//! app answered 5xx itself. `rejected`: refused before any code ran (rate, busy, disabled,
//! concurrency, too large).

use serde::Serialize;
use spark_gw::HttpOut;
use spark_proto::Outcome;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Counters {
    pub calls: u64,
    pub ok: u64,
    pub errors: u64,
    pub cpu_limit: u64,
    pub wall_limit: u64,
    pub status_5xx: u64,
    pub cpu_us: u64,
    pub wall_us: u64,
    pub egress_bytes: u64,
    pub rejected: u64,
    /// Builds of new code for `POST /v1/run` (app `_run`); each also costs `SPARK_RUN_BUILD_WEIGHT`
    /// calls of the month in the gateway's meter.
    pub run_builds: u64,
    /// Linux runs of `POST /v1/run` with `cmd` (app `_run`) handed to the account's Uno machines;
    /// each also costs one call of the month in the gateway's meter. The machine itself is paid
    /// to Uno by the account (docs/RUN_LINUX.md).
    pub machine_runs: u64,
}

impl Counters {
    fn minus(&self, o: &Counters) -> Counters {
        Counters {
            calls: self.calls - o.calls,
            ok: self.ok - o.ok,
            errors: self.errors - o.errors,
            cpu_limit: self.cpu_limit - o.cpu_limit,
            wall_limit: self.wall_limit - o.wall_limit,
            status_5xx: self.status_5xx - o.status_5xx,
            cpu_us: self.cpu_us - o.cpu_us,
            wall_us: self.wall_us - o.wall_us,
            egress_bytes: self.egress_bytes - o.egress_bytes,
            rejected: self.rejected - o.rejected,
            run_builds: self.run_builds - o.run_builds,
            machine_runs: self.machine_runs - o.machine_runs,
        }
    }
    fn is_zero(&self) -> bool {
        *self == Counters::default()
    }
}

type Key = (u64, String);

pub struct Usage {
    dir: PathBuf,
    now: Mutex<HashMap<Key, Counters>>,
    written: Mutex<HashMap<Key, Counters>>,
    last_flush_ms: Mutex<u64>,
}

impl Usage {
    pub fn new(dir: PathBuf) -> Usage {
        Usage { dir, now: Mutex::new(HashMap::new()), written: Mutex::new(HashMap::new()), last_flush_ms: Mutex::new(crate::util::now_ms()) }
    }

    /// One invocation the gateway handled.
    pub fn record(&self, account: u64, app: &str, out: &HttpOut) {
        let mut m = self.now.lock().unwrap();
        let c = m.entry((account, app.to_string())).or_default();
        let Some(outcome) = out.outcome else {
            // Refused by the gateway before any code ran (concurrency, size, monthly quota).
            c.rejected += 1;
            return;
        };
        if outcome == Outcome::Unavailable {
            c.rejected += 1;
            return;
        }
        c.calls += 1;
        let u = out.usage.unwrap_or_default();
        c.cpu_us += u.cpu_us;
        c.wall_us += u.wall_us;
        c.egress_bytes += out.egress_bytes;
        match outcome {
            Outcome::Ok if out.error_code.is_none() => {
                c.ok += 1;
                if out.status >= 500 {
                    c.status_5xx += 1;
                }
            }
            Outcome::CpuLimit => {
                c.errors += 1;
                c.cpu_limit += 1;
            }
            Outcome::WallLimit => {
                c.errors += 1;
                c.wall_limit += 1;
            }
            _ => c.errors += 1,
        }
    }

    /// What the seL4 node's own HTTPS entry served of an app since the last sync
    /// (docs/EDGE_CELLS.md, limits): its calls as if they had come through here; refused there
    /// (rate, the month's calls, switched off) or with no cell is `rejected`, as here.
    pub fn record_edge(&self, account: u64, app: &str, u: &spark_proto::EdgeUse) {
        let mut m = self.now.lock().unwrap();
        let c = m.entry((account, app.to_string())).or_default();
        c.calls += u.calls;
        c.ok += u.ok;
        c.errors += u.errors + u.cpu_limit;
        c.cpu_limit += u.cpu_limit;
        c.wall_limit += u.wall_limit;
        c.status_5xx += u.status_5xx;
        c.cpu_us += u.cpu_us;
        c.wall_us += u.wall_us;
        c.egress_bytes += u.egress_bytes;
        c.rejected += u.rate_limited + u.quota + u.off + u.unavailable;
    }

    /// Bytes of a streamed answer, counted when it ends (docs/STREAMING.md).
    pub fn add_egress(&self, account: u64, app: &str, bytes: u64) {
        self.now.lock().unwrap().entry((account, app.to_string())).or_default().egress_bytes += bytes;
    }

    /// Refused by the front (rate, busy, disabled).
    pub fn reject(&self, account: u64, app: &str) {
        self.now.lock().unwrap().entry((account, app.to_string())).or_default().rejected += 1;
    }

    /// A build of new code for `POST /v1/run`.
    pub fn run_build(&self, account: u64, app: &str) {
        self.now.lock().unwrap().entry((account, app.to_string())).or_default().run_builds += 1;
    }

    /// A Linux run of `POST /v1/run` the Uno API took.
    pub fn machine_run(&self, account: u64, app: &str) {
        self.now.lock().unwrap().entry((account, app.to_string())).or_default().machine_runs += 1;
    }

    pub fn totals(&self, account: u64) -> Vec<(String, Counters)> {
        let mut v: Vec<_> = self.now.lock().unwrap().iter().filter(|((a, _), _)| *a == account).map(|((_, n), c)| (n.clone(), c.clone())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    pub fn app(&self, account: u64, app: &str) -> Counters {
        self.now.lock().unwrap().get(&(account, app.to_string())).cloned().unwrap_or_default()
    }

    /// Append what changed since the last flush. Returns the lines written.
    pub fn flush(&self) -> Result<usize, String> {
        let now_ms = crate::util::now_ms();
        let snapshot = self.now.lock().unwrap().clone();
        let mut written = self.written.lock().unwrap();
        let mut last = self.last_flush_ms.lock().unwrap();
        let period_s = (now_ms.saturating_sub(*last) + 500) / 1000;
        let ts = crate::util::iso_ms(now_ms);
        let mut text = String::new();
        let mut keys: Vec<&Key> = snapshot.keys().collect();
        keys.sort();
        for k in keys {
            let d = snapshot[k].minus(written.get(k).unwrap_or(&Counters::default()));
            if d.is_zero() {
                continue;
            }
            let mut v = serde_json::to_value(&d).unwrap();
            let o = v.as_object_mut().unwrap();
            o.insert("ts".into(), ts.clone().into());
            o.insert("period_s".into(), period_s.into());
            o.insert("account".into(), k.0.into());
            o.insert("app".into(), k.1.clone().into());
            text += &serde_json::to_string(&v).unwrap();
            text.push('\n');
        }
        let lines = text.lines().count();
        if lines > 0 {
            let p = self.dir.join(format!("usage-{}.jsonl", crate::util::date(now_ms)));
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            f.write_all(text.as_bytes()).and_then(|_| f.sync_data()).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        *written = snapshot;
        *last = now_ms;
        Ok(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_node_entry_counts_as_calls_of_the_app() {
        let u = Usage::new(std::env::temp_dir().join("spark-usage-edge-test-unused"));
        let e = spark_proto::EdgeUse { deploy: 1, calls: 10, ok: 7, cpu_limit: 1, errors: 2, wall_limit: 1, status_5xx: 1, cpu_us: 500, wall_us: 900, egress_bytes: 77, rate_limited: 3, quota: 2, off: 1, unavailable: 1 };
        u.record_edge(5, "a", &e);
        u.record_edge(5, "a", &e);
        let c = u.app(5, "a");
        assert_eq!((c.calls, c.ok, c.errors, c.cpu_limit, c.wall_limit, c.status_5xx), (20, 14, 6, 2, 2, 2));
        assert_eq!((c.cpu_us, c.wall_us, c.egress_bytes, c.rejected), (1000, 1800, 154, 14));
    }
}
