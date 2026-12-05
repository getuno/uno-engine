// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The last lines of each app's log, in memory (`GET /v1/apps/<name>/logs`): one line per
//! request (time, method, path, status, CPU, platform error), then what the app printed and the
//! trap, if any. Hackathon participants see their errors here.

use spark_gw::HttpOut;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// A line longer than this is cut.
pub const LINE_MAX: usize = 2000;

pub struct Logs {
    cap: usize,
    apps: Mutex<HashMap<String, VecDeque<String>>>,
}

fn cut(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.len() <= LINE_MAX {
        return s;
    }
    let mut end = LINE_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

fn level(l: u8) -> &'static str {
    match l {
        0 => "debug",
        1 => "info",
        2 => "warn",
        _ => "error",
    }
}

impl Logs {
    pub fn new(cap: usize) -> Logs {
        Logs { cap: cap.max(1), apps: Mutex::new(HashMap::new()) }
    }

    pub fn push(&self, app: &str, lines: impl IntoIterator<Item = String>) {
        let mut m = self.apps.lock().unwrap();
        let q = m.entry(app.to_string()).or_default();
        for l in lines {
            for part in l.split('\n') {
                if q.len() == self.cap {
                    q.pop_front();
                }
                q.push_back(cut(part));
            }
        }
    }

    /// One request and what it printed.
    pub fn request(&self, app: &str, method: &str, path: &str, out: &HttpOut, ms: f64) {
        let ts = crate::util::now_iso();
        let cpu = out.usage.map(|u| format!(" cpu {:.1}ms", u.cpu_us as f64 / 1000.0)).unwrap_or_default();
        let err = out.error_code.map(|c| format!(" error={c}")).unwrap_or_default();
        let mut lines = vec![format!("{ts} {method} {path} -> {} {ms:.1}ms{cpu}{err}", out.status)];
        for (l, text) in &out.logs {
            for t in text.lines() {
                lines.push(format!("  [{}] {t}", level(*l)));
            }
        }
        if let Some(t) = &out.trap {
            lines.push(format!("  [trap] {}", t.trim()));
        }
        self.push(app, lines);
    }

    /// One request the seL4 node's own HTTPS entry served (docs/EDGE_CELLS.md, logs): as
    /// [`Logs::request`], at the time the node saw it, marked `(node)`.
    pub fn edge(&self, app: &str, l: &spark_proto::EdgeLog) {
        let ts = crate::util::iso_ms(l.at_ns / 1_000_000);
        let (status, err) = match l.outcome {
            spark_proto::Outcome::Ok => (l.status, String::new()),
            o => {
                let (st, code) = spark_gw::platform_answer(o);
                (st, format!(" error={code}"))
            }
        };
        let mut lines = vec![format!("{ts} {} {} -> {status} {:.1}ms cpu {:.1}ms{err} (node)", l.method, l.path, l.wall_us as f64 / 1000.0, l.cpu_us as f64 / 1000.0)];
        for (lv, text) in &l.lines {
            for t in text.lines() {
                lines.push(format!("  [{}] {t}", level(*lv)));
            }
        }
        if let Some(t) = &l.trap {
            lines.push(format!("  [trap] {}", t.trim()));
        }
        self.push(app, lines);
    }

    pub fn note(&self, app: &str, text: &str) {
        self.push(app, [format!("{} [spark] {text}", crate::util::now_iso())]);
    }

    pub fn tail(&self, app: &str, n: usize) -> Vec<String> {
        let m = self.apps.lock().unwrap();
        m.get(app).map(|q| q.iter().skip(q.len().saturating_sub(n)).cloned().collect()).unwrap_or_default()
    }

    pub fn remove(&self, app: &str) {
        self.apps.lock().unwrap().remove(app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_of_the_node_entry_reads_as_one_of_ours() {
        let l = Logs::new(10);
        let mut e = spark_proto::EdgeLog {
            deploy: 1,
            at_ns: 1_800_000_000_123_000_000,
            method: "POST".into(),
            path: "/x?y=1".into(),
            outcome: spark_proto::Outcome::Ok,
            status: 201,
            wall_us: 1500,
            cpu_us: 700,
            lines: vec![(1, "hello\nworld".into())],
            trap: None,
        };
        l.edge("a", &e);
        e.outcome = spark_proto::Outcome::CpuLimit;
        e.lines.clear();
        e.trap = Some("cpu time limit\n".into());
        l.edge("a", &e);
        let t = l.tail("a", 10);
        assert_eq!(t[0], "2027-01-15T08:00:00.123Z POST /x?y=1 -> 201 1.5ms cpu 0.7ms (node)");
        assert_eq!(&t[1..3], ["  [info] hello", "  [info] world"]);
        assert!(t[3].ends_with("-> 503 1.5ms cpu 0.7ms error=cpu_limit (node)"), "{}", t[3]);
        assert_eq!(t[4], "  [trap] cpu time limit");
    }

    #[test]
    fn ring_keeps_the_last_lines_and_cuts_long_ones() {
        let l = Logs::new(3);
        l.push("a", (0..5).map(|i| i.to_string()));
        assert_eq!(l.tail("a", 10), ["2", "3", "4"]);
        assert_eq!(l.tail("a", 1), ["4"]);
        assert!(l.tail("b", 5).is_empty());
        l.push("a", ["é".repeat(5000)]);
        let last = l.tail("a", 1).pop().unwrap();
        assert!(last.len() <= LINE_MAX + 3 && last.ends_with('…'));
    }
}
