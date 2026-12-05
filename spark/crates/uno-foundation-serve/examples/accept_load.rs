// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Load for the §18 benchmarks (M1_SPEC §18 "Measurements"): many threads of `POST /v1/spaces/{space}/op`
//! against a running node, every op with its own id; per-op latency (p50/p99/p999/max) and ops/s.
//!
//!   cargo run --release -p uno-foundation-serve --example accept_load -- \
//!       BASE TICKET_FILE SPACE KIND THREADS SECONDS [VALUE_BYTES]
//!
//! - TICKET_FILE: one ticket per line, `account<TAB>ticket` (the account the ticket owns);
//!   thread i uses line i % n.
//! - KIND: `update` — the builtin on the thread's own `accounts/<account>` row (a simple op);
//!   `transfer` — the bank op from the account to the next one in the file (an op with code);
//!   `kv` — a KV `put` of VALUE_BYTES bytes under a fresh key (space `kv:<account>`).
//! Prints one JSON line. Only 200s count toward the latency; other answers are counted by status.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn pct(v: &[u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 7 {
        eprintln!("usage: accept_load BASE TICKET_FILE SPACE update|transfer|kv THREADS SECONDS [VALUE_BYTES]");
        std::process::exit(2);
    }
    let base = a[1].trim_end_matches('/').trim_end_matches("/v1").to_string();
    let tickets: Vec<(String, String)> = std::fs::read_to_string(&a[2])
        .expect("ticket file")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (u, t) = l.split_once('\t').expect("account<TAB>ticket");
            (u.to_string(), t.trim().to_string())
        })
        .collect();
    let space = a[3].clone();
    let kind = a[4].clone();
    let threads: usize = a[5].parse().expect("threads");
    let secs: f64 = a[6].parse().expect("seconds");
    let vbytes: usize = a.get(7).and_then(|v| v.parse().ok()).unwrap_or(1000);
    let tickets = Arc::new(tickets);
    let stop = Arc::new(AtomicBool::new(false));
    let run_id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|i| {
            let (base, space, kind, tickets, stop) = (base.clone(), space.clone(), kind.clone(), tickets.clone(), stop.clone());
            std::thread::spawn(move || {
                let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).max_idle_connections_per_host(4).build();
                let (me, tk) = &tickets[i % tickets.len()];
                let (next, _) = &tickets[(i + 1) % tickets.len()];
                let value = "v".repeat(vbytes);
                let mut lat = Vec::with_capacity(1 << 16);
                let mut other: BTreeMap<u16, u64> = BTreeMap::new();
                let mut seq = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    seq += 1;
                    let id = format!("L{run_id}-{i}-{seq}");
                    let (sp, body) = match kind.as_str() {
                        "update" => (space.clone(), serde_json::json!({"op": "update", "args": {"table": "accounts", "id": me, "set": {"n": seq}}, "id": id})),
                        "transfer" => (space.clone(), serde_json::json!({"op": "transfer", "args": {"from": me, "to": next, "amount": 1}, "id": id})),
                        "kv" => (format!("kv:{me}"), serde_json::json!({"op": "put", "args": {"ns": "load", "key": id, "value": value}, "id": id})),
                        k => panic!("unknown kind {k}"),
                    };
                    let t = Instant::now();
                    let r = agent
                        .post(&format!("{base}/v1/spaces/{sp}/op"))
                        .set("authorization", &format!("Bearer {tk}"))
                        .set("content-type", "application/json")
                        .send_string(&body.to_string());
                    let us = t.elapsed().as_micros() as u64;
                    match r {
                        Ok(resp) => {
                            let st = resp.status();
                            let _ = resp.into_string();
                            if st == 200 {
                                lat.push(us);
                            } else {
                                *other.entry(st).or_default() += 1;
                            }
                        }
                        Err(ureq::Error::Status(st, resp)) => {
                            let _ = resp.into_string();
                            *other.entry(st).or_default() += 1;
                        }
                        Err(_) => *other.entry(0).or_default() += 1,
                    }
                }
                (lat, other)
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs_f64(secs));
    stop.store(true, Ordering::Relaxed);
    let mut lat = Vec::new();
    let mut other: BTreeMap<u16, u64> = BTreeMap::new();
    for h in hs {
        let (l, o) = h.join().unwrap();
        lat.extend(l);
        for (k, v) in o {
            *other.entry(k).or_default() += v;
        }
    }
    let el = t0.elapsed().as_secs_f64();
    lat.sort_unstable();
    let out = serde_json::json!({
        "kind": kind, "threads": threads, "seconds": (el * 10.0).round() / 10.0, "ok": lat.len(),
        "ops_per_s": (lat.len() as f64 / el).round(),
        "p50_us": pct(&lat, 0.5), "p99_us": pct(&lat, 0.99), "p999_us": pct(&lat, 0.999), "max_us": lat.last().copied().unwrap_or(0),
        "other": other,
    });
    println!("{out}");
}
