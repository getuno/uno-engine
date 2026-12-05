// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-gw linkcheck <dir>`: what the gateway ↔ cell system link does when things go wrong
//! (docs/NET_PHASE2.md §7). Runs against a seL4 cell system on the network — in QEMU, started by
//! `cell-system/scripts/netcheck.py faults`, which sets the environment below.
//!
//! The gateway under test is the real one (`spark_gw::remote`); it reaches the system through a
//! small TCP proxy in this process that can cut the connection at a chosen moment, change a byte,
//! go silent, and that records what the gateway sent. Clients without the key talk to the system
//! directly.
//!
//!   SPARK_LINKCHECK_SYSTEM   host:port of the system's link port (default 127.0.0.1:41500)
//!   SPARK_LINKCHECK_PROXY    host:port for the proxy to listen on (default 127.0.0.1:41502)
//!   SPARK_LINK_KEY           the link key file
//!   SPARK_LINK_CONSOLE       file with the system's console (QEMU's serial log), for the lines the
//!                            system itself prints about each event
//!   SPARK_LINKCHECK_BROKER   1: the image is a test build whose broker can be told to fault or hang
//!                            (cell-system SPARK_LINK_TEST=1); without it those two checks are
//!                            reported as not run

use super::{Report, call, dev_signed, has_log, mock_server, results, services, spark};
use serde_json::json;
use spark_core::vfs::Bundle;
use spark_gw::plan::Plan;
use spark_gw::{Gateway, HttpOut};
use spark_link::client::Client;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const REC_TEST_FAULT: u8 = 0x7e;
const REC_TEST_HANG: u8 = 0x7f;

#[derive(Default)]
struct Ctl {
    upstream: String,
    conns: Mutex<Vec<TcpStream>>,
    /// Cut every connection once this many more bytes went from the gateway to the system (0: off).
    cut_after: AtomicU64,
    cuts: AtomicU64,
    flip_c2s: AtomicBool,
    flip_s2c: AtomicBool,
    flips: AtomicU64,
    /// Forward nothing in either direction, keep the connections open: a path that went silent.
    hold: AtomicBool,
    /// What the gateway sent on each connection (the first 64 KiB): a session to replay.
    recorded: Mutex<Vec<Vec<u8>>>,
}

impl Ctl {
    fn cut(&self) {
        for s in self.conns.lock().unwrap().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
        self.cuts.fetch_add(1, Ordering::SeqCst);
    }
}

fn pump(ctl: Arc<Ctl>, mut from: TcpStream, mut to: TcpStream, c2s: bool, rec: usize) {
    let mut buf = vec![0u8; 16 << 10];
    let mut seen = 0u64;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if ctl.hold.load(Ordering::SeqCst) {
            continue;
        }
        seen += n as u64;
        if c2s {
            let mut r = ctl.recorded.lock().unwrap();
            let room = (64usize << 10).saturating_sub(r[rec].len());
            r[rec].extend_from_slice(&buf[..n.min(room)]);
        }
        // only past the handshake: a changed handshake is a failed handshake, checked elsewhere
        let flip = if c2s { &ctl.flip_c2s } else { &ctl.flip_s2c };
        if seen > 200 && flip.swap(false, Ordering::SeqCst) {
            buf[n / 2] ^= 0x10;
            ctl.flips.fetch_add(1, Ordering::SeqCst);
        }
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
        if c2s {
            let left = ctl.cut_after.load(Ordering::SeqCst);
            if left > 0 {
                if left <= n as u64 {
                    ctl.cut_after.store(0, Ordering::SeqCst);
                    ctl.cut();
                    break;
                }
                ctl.cut_after.store(left - n as u64, Ordering::SeqCst);
            }
        }
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}

fn proxy(listen: &str, upstream: &str) -> Arc<Ctl> {
    let ctl = Arc::new(Ctl { upstream: upstream.to_string(), ..Default::default() });
    let l = TcpListener::bind(listen).unwrap_or_else(|e| panic!("proxy on {listen}: {e}"));
    let c = ctl.clone();
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = TcpStream::connect(&c.upstream) else { continue };
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let rec = {
                let mut r = c.recorded.lock().unwrap();
                r.push(Vec::new());
                r.len() - 1
            };
            c.conns.lock().unwrap().extend([client.try_clone().unwrap(), server.try_clone().unwrap()]);
            let (c1, c2) = (c.clone(), c.clone());
            let (a, b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || pump(c1, a, b, true, rec));
            std::thread::spawn(move || pump(c2, server, client, false, rec));
        }
    });
    ctl
}

/// What a client without the session keys gets back: (bytes received, seconds until the system
/// closed the connection or `wait` ran out, closed by the system).
fn outsider(system: &str, send: &[u8], wait: Duration) -> (usize, f64, bool) {
    let t = Instant::now();
    let Ok(mut s) = TcpStream::connect(system) else { return (0, 0.0, false) };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = s.write_all(send);
    let (mut got, mut closed) = (0usize, false);
    let mut buf = [0u8; 4096];
    while t.elapsed() < wait {
        match s.read(&mut buf) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(n) => got += n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => {
                closed = true; // reset
                break;
            }
        }
    }
    (got, t.elapsed().as_secs_f64(), closed)
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut v)).expect("/dev/urandom");
    v
}

struct Console(Option<String>);
impl Console {
    fn text(&self) -> String {
        self.0.as_ref().and_then(|p| std::fs::read(p).ok()).map(|b| String::from_utf8_lossy(&b).replace('\r', "")).unwrap_or_default()
    }
    fn count(&self, needle: &str) -> usize {
        self.text().matches(needle).count()
    }
    /// Wait until the console has more than `before` lines with `needle`. Without a console file
    /// the check is skipped (true).
    fn more(&self, needle: &str, before: usize, wait: Duration) -> bool {
        if self.0.is_none() {
            return true;
        }
        let t = Instant::now();
        loop {
            if self.count(needle) > before {
                return true;
            }
            if t.elapsed() > wait {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn kv(gw: &Gateway, name: &str) -> HttpOut {
    call(gw, name, json!([{"op": "kv_incr", "key": "hits"}]))
}
fn hits(o: &HttpOut) -> Option<i64> {
    results(o).first().and_then(|r| r["ok"].as_i64())
}
fn link_error(o: &HttpOut) -> String {
    o.logs.iter().filter(|(l, _)| *l == 3).map(|(_, t)| t.clone()).collect::<Vec<_>>().join(" | ")
}
/// Requests until one is answered: (attempts, the answer). The first after a lost link may be the
/// one that finds it lost.
fn until_ok(gw: &Gateway, name: &str, wait: Duration) -> (u32, HttpOut) {
    let t = Instant::now();
    let mut n = 0;
    loop {
        n += 1;
        let o = kv(gw, name);
        if o.status == 200 || t.elapsed() > wait {
            return (n, o);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

pub fn linkcheck(dir: &Path) -> bool {
    let env = |k: &str, d: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| d.to_string());
    let system = env("SPARK_LINKCHECK_SYSTEM", "127.0.0.1:41500");
    let proxy_addr = env("SPARK_LINKCHECK_PROXY", "127.0.0.1:41502");
    let broker_tests = env("SPARK_LINKCHECK_BROKER", "0") == "1";
    let console = Console(std::env::var("SPARK_LINK_CONSOLE").ok());
    let key_text = std::fs::read_to_string(std::env::var("SPARK_LINK_KEY").expect("SPARK_LINK_KEY")).expect("read the link key");
    let key = spark_link::parse_key(&key_text).expect("link key: 64 hex digits");
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e}", dir.join(n).display()));
    let srv = mock_server();
    let slow = format!("http://{srv}/slow");
    let tmp = std::env::temp_dir().join(format!("spark-linkcheck-{}", std::process::id()));
    let mut rep = Report { rows: Vec::new() };
    let tcg = |mut s: spark_gw::exec::Spark| {
        s.dev_cpu_ms = Some(60_000);
        s
    };
    let stats = |gw: &Gateway| gw.cell_stats().into_iter().collect::<HashMap<String, u64>>();
    let ctl = proxy(&proxy_addr, &system);

    // --- the gateway under test, through the proxy
    let gw = Gateway::new_remote(services(vec![srv], tmp.clone()), &format!("link:{proxy_addr}"))
        .map(dev_signed)
        .unwrap_or_else(|e| panic!("connect to the cell system at {system} through the proxy: {e}"));
    eprintln!("[linkcheck] system: {}", gw.system_label());
    let hostfns = read("hostfns.cwasm");
    let d = gw.deploy(tcg(spark("free-bot", 1, Plan::Free)), &hostfns, Bundle::empty());
    let o = kv(&gw, "free-bot");
    let st = stats(&gw);
    rep.check(
        "baseline: handshake with the key, deploy, a request, counters",
        d.is_ok() && o.status == 200 && hits(&o) == Some(1) && st.get("gateway_link_connects") == Some(&1),
        format!("deploy {d:?}; status {} hits {:?}; connects {:?}", o.status, hits(&o), st.get("gateway_link_connects")),
    );

    // --- link diagnostics in Stats (netlog/linkstat.h): every PD counts, the window maxima reset on read
    {
        std::thread::sleep(Duration::from_millis(500)); /* a few waker ticks and netlog periods into the new window */
        let st1 = stats(&gw);
        let g = |st: &HashMap<String, u64>, k: &str| st.get(k).copied();
        let moving = |k: &str| g(&st, k).zip(g(&st1, k)).is_some_and(|(a, b)| b > a);
        let sane = |k: &str, max: u64| g(&st1, k).is_some_and(|v| v <= max);
        let ok = moving("nl_iters")
            && moving("bk_events")
            && g(&st1, "bk_rx_pkts").is_some_and(|v| v > 0)
            && g(&st1, "nl_tx_pkts").is_some_and(|v| v > 0)
            && g(&st1, "mg_busy_us").is_some_and(|v| v > 0)
            && g(&st1, "mg_wake_max").is_some_and(|v| v > 0)
            && g(&st1, "mg_epoch").is_some_and(|v| v >= 2)
            && g(&st1, "bk_epoch").is_some_and(|v| v >= 1)
            && g(&st1, "nl_epoch").is_some_and(|v| v >= 1)
            && sane("bk_rx_wait_max", 10_000_000)
            && sane("nl_tx_wait_max", 10_000_000)
            && sane("bk_wake_max", 10_000_000)
            && sane("nl_gap_max", 10_000_000)
            && g(&st1, "nl_tx_room_min").is_some_and(|v| v <= 64);
        rep.check(
            "link diagnostics: nl_*, bk_*, mg_* keys in Stats, counters move, epochs follow the reads, waits and gaps under 10 s",
            ok,
            format!(
                "nl_iters {:?}→{:?} bk_events {:?}→{:?} bk_rx_pkts {:?} nl_tx_pkts {:?} mg_busy_us {:?} mg_wake_max {:?} epochs mg {:?} bk {:?} nl {:?}; max: bk_rx_wait {:?} nl_tx_wait {:?} bk_wake {:?} nl_gap {:?} bk_gap {:?} mg_busy {:?} nl_tx_room_min {:?}",
                g(&st, "nl_iters"), g(&st1, "nl_iters"), g(&st, "bk_events"), g(&st1, "bk_events"),
                g(&st1, "bk_rx_pkts"), g(&st1, "nl_tx_pkts"), g(&st1, "mg_busy_us"), g(&st1, "mg_wake_max"),
                g(&st1, "mg_epoch"), g(&st1, "bk_epoch"), g(&st1, "nl_epoch"),
                g(&st1, "bk_rx_wait_max"), g(&st1, "nl_tx_wait_max"), g(&st1, "bk_wake_max"), g(&st1, "nl_gap_max"),
                g(&st1, "bk_gap_max"), g(&st1, "mg_busy_max"), g(&st1, "nl_tx_room_min")
            ),
        );
    }

    // --- a client without the key gets nothing
    {
        let before = console.count("closed without an answer");
        let a = outsider(&system, &random(64), Duration::from_secs(4));
        let b = outsider(&system, b"GET / HTTP/1.0\r\nHost: x\r\n\r\n", Duration::from_secs(9));
        let (_, m1) = spark_link::Initiator::new(&[0x5a; 32], random(32).try_into().unwrap()).expect("message 1");
        let c = outsider(&system, &m1, Duration::from_secs(4));
        let d = outsider(&system, &random(4096), Duration::from_secs(4));
        let said = console.more("closed without an answer", before, Duration::from_secs(3));
        let o = kv(&gw, "free-bot");
        let ok = [a, c, d].iter().all(|r| r.0 == 0 && r.2 && r.1 < 3.0)
            && b.0 == 0
            && b.2
            && (4.0..8.5).contains(&b.1)
            && said
            && o.status == 200
            && stats(&gw).get("gateway_link_connects") == Some(&1);
        rep.check(
            "a client without the key: 64 random bytes, a handshake under another key, 4 KiB of garbage → 0 bytes back, closed at once; an HTTP request → 0 bytes, closed after 5 s; the gateway's session untouched",
            ok,
            format!(
                "random: {} bytes, closed {} after {:.1} s; other key: {} bytes, {} {:.1} s; 4 KiB: {} bytes, {} {:.1} s; http: {} bytes, {} {:.1} s; console line {said}; gateway {}",
                a.0, a.2, a.1, c.0, c.2, c.1, d.0, d.2, d.1, b.0, b.2, b.1, o.status
            ),
        );
    }

    // --- one changed bit inside the authenticated stream, each direction
    for (dir_name, flag, line) in [
        ("gateway → system", &ctl.flip_c2s, "a record that fails authentication"),
        ("system → gateway", &ctl.flip_s2c, "broker: session "),
    ] {
        let c0 = stats(&gw).get("gateway_link_connects").copied().unwrap_or(0);
        let before = console.count(line);
        let flips = ctl.flips.load(Ordering::SeqCst);
        flag.store(true, Ordering::SeqCst);
        let first = kv(&gw, "free-bot");
        let (n, o) = until_ok(&gw, "free-bot", Duration::from_secs(60));
        let c1 = stats(&gw).get("gateway_link_connects").copied().unwrap_or(0);
        let said = console.more(line, before, Duration::from_secs(3));
        rep.check(
            &format!("garbage in the stream ({dir_name}: one bit changed): the session ends, the gateway reconnects, the next request is served"),
            ctl.flips.load(Ordering::SeqCst) == flips + 1 && o.status == 200 && c1 == c0 + 1 && said,
            format!(
                "request during the change: {} {}; served again after {n} more; connects {c0} → {c1}; console line {said}",
                first.status,
                link_error(&first)
            ),
        );
    }

    // --- the link drops in the middle of an invocation
    {
        let st0 = stats(&gw);
        let before = console.count("broker: session over");
        let (o, took) = std::thread::scope(|s| {
            let gw_ref = &gw;
            let ops = json!([{"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}]);
            let h = s.spawn(move || {
                let t = Instant::now();
                (call(gw_ref, "free-bot", ops), t.elapsed())
            });
            std::thread::sleep(Duration::from_millis(500));
            ctl.cut();
            h.join().unwrap()
        });
        let said = console.more("broker: session over", before, Duration::from_secs(3));
        let (n, o2) = until_ok(&gw, "free-bot", Duration::from_secs(60));
        let st1 = stats(&gw);
        let g = |m: &HashMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
        let ok = o.status == 503
            && took < Duration::from_secs(10)
            && o2.status == 200
            && n == 1
            && said
            && g(&st1, "gateway_link_connects") == g(&st0, "gateway_link_connects") + 1
            && g(&st1, "cells_destroyed") > g(&st0, "cells_destroyed")
            && g(&st1, "cells_created") == g(&st1, "cells_destroyed") + g(&st1, "cells_live");
        rep.check(
            "the link drops in the middle of an invocation: that request fails (503, not repeated), its cell is destroyed, the next request is served on a new session",
            ok,
            format!(
                "interrupted: {} after {:.1} s ({}); next: {} at attempt {n}; cells created {} destroyed {} → {} live {}; connects {} → {}",
                o.status,
                took.as_secs_f64(),
                link_error(&o),
                o2.status,
                g(&st1, "cells_created"),
                g(&st0, "cells_destroyed"),
                g(&st1, "cells_destroyed"),
                g(&st1, "cells_live"),
                g(&st0, "gateway_link_connects"),
                g(&st1, "gateway_link_connects")
            ),
        );
    }

    // --- the link drops in the middle of an artifact upload
    {
        // tens of megabytes: the Go guest if this build has it, else a bundle of random bytes
        let (code, bundle, what) = match std::fs::read(dir.join("go-hello.cwasm")) {
            Ok(b) if b.len() > (16 << 20) => (b, Bundle::empty(), "go-hello.cwasm".to_string()),
            _ => {
                let bdir = tmp.join("big-bundle");
                std::fs::create_dir_all(&bdir).unwrap();
                std::fs::write(bdir.join("big.bin"), random(24 << 20)).unwrap();
                std::fs::write(bdir.join("hello.txt"), b"hello").unwrap();
                (hostfns.clone(), spark_gw::bundle_from_dir(&bdir).expect("bundle"), "a 24 MiB bundle".to_string())
            }
        };
        let size = code.len().max(24 << 20) as f64 / 1048576.0;
        let st0 = stats(&gw);
        let cuts = ctl.cuts.load(Ordering::SeqCst);
        ctl.cut_after.store(8 << 20, Ordering::SeqCst);
        let t = Instant::now();
        let d = gw.deploy(tcg(spark("big-app", 7, Plan::Plus)), &code, bundle);
        let took = t.elapsed();
        let o = kv(&gw, "free-bot");
        let st1 = stats(&gw);
        let g = |m: &HashMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
        // The manager's longest stretch of CPU while the artifact came in (window: since st0).
        // Hashing goes chunk by chunk and the staging pages are mapped as the chunks need them,
        // so nothing holds the broker (lower priority) for long: ~1 ms per 256 KiB chunk on
        // hardware; under TCG everything is 30-100x slower, hence the slack.
        let busy = g(&st1, "mg_busy_max");
        rep.check(
            "while tens of MiB are staged, the manager never holds the CPU for long (mg_busy_max under 20 ms in the emulator, ~1 ms on hardware; hashing and page mapping are per chunk)",
            busy > 0 && busy < 20_000 && g(&st1, "mg_hash_n") > 1,
            format!(
                "mg_busy_max {busy} us (op {}); mg_hash_max {} us, mg_hash_n {}, mg_hash_us {}; mg_stage_max {} us, mg_stage_n {}; mg_con_max {} us; bk_gap_max {} us",
                g(&st1, "mg_busy_op"),
                g(&st1, "mg_hash_max"),
                g(&st1, "mg_hash_n"),
                g(&st1, "mg_hash_us"),
                g(&st1, "mg_stage_max"),
                g(&st1, "mg_stage_n"),
                g(&st1, "mg_con_max"),
                g(&st1, "bk_gap_max")
            ),
        );
        rep.check(
            "the link drops in the middle of an artifact upload (8 MiB into tens of MiB): the gateway reconnects and uploads again, the deploy succeeds, earlier deploys still answer",
            d.is_ok()
                && ctl.cuts.load(Ordering::SeqCst) == cuts + 1
                && g(&st1, "gateway_link_connects") == g(&st0, "gateway_link_connects") + 1
                && g(&st1, "artifacts") == g(&st0, "artifacts") + 1
                && o.status == 200,
            format!(
                "{what} ({size:.0} MiB): deploy {d:?} in {:.1} s; cuts {} → {}; connects {} → {}; artifacts {} → {}; free-bot {}",
                took.as_secs_f64(),
                cuts,
                ctl.cuts.load(Ordering::SeqCst),
                g(&st0, "gateway_link_connects"),
                g(&st1, "gateway_link_connects"),
                g(&st0, "artifacts"),
                g(&st1, "artifacts"),
                o.status
            ),
        );
    }

    // --- a recorded session played again
    {
        let recorded = ctl.recorded.lock().unwrap().iter().find(|r| r.len() > 200).cloned().unwrap_or_default();
        let c0 = stats(&gw).get("gateway_link_connects").copied().unwrap_or(0);
        let before = console.count("a replay");
        let r = outsider(&system, &recorded, Duration::from_secs(9));
        let said = console.more("a replay", before, Duration::from_secs(3));
        let o = kv(&gw, "free-bot");
        let c1 = stats(&gw).get("gateway_link_connects").copied().unwrap_or(0);
        rep.check(
            "a recorded session played again (the gateway's own bytes: handshake and records): the system answers the handshake (64 bytes) and nothing after it, closes; the live session is not displaced",
            recorded.len() > 200 && r.0 == 64 && r.2 && r.1 < 8.0 && said && o.status == 200 && c1 == c0,
            format!(
                "replayed {} bytes: {} bytes back, closed {} after {:.1} s; console line {said}; gateway {} connects {c0} → {c1}",
                recorded.len(),
                r.0,
                r.2,
                r.1,
                o.status
            ),
        );
    }

    // --- two gateways at once
    {
        let tmp2 = tmp.join("second");
        let second = Gateway::new_remote(services(vec![srv], tmp2), &format!("link:{system}")).map(dev_signed);
        match second {
            Err(e) => rep.check("two gateways at once", false, format!("the second gateway could not connect: {e}")),
            Ok(gw2) => {
                let d2 = gw2.deploy(tcg(spark("second-bot", 9, Plan::Free)), &hostfns, Bundle::empty());
                let a = kv(&gw2, "second-bot");
                // the first gateway finds out at its next request
                std::thread::sleep(Duration::from_millis(1200));
                let b = kv(&gw, "free-bot");
                let told = link_error(&b);
                // ... and takes the link back (not at once: it waits before it competes)
                let (n, c) = until_ok(&gw, "free-bot", Duration::from_secs(60));
                std::thread::sleep(Duration::from_millis(1200));
                let e = kv(&gw2, "second-bot");
                drop(gw2);
                let (_, f) = until_ok(&gw, "free-bot", Duration::from_secs(60));
                let st = stats(&gw);
                let g = |k: &str| st.get(k).copied().unwrap_or(0);
                rep.check(
                    "two gateways at once: the newer session wins, the older one is told why and fails its request cleanly, then takes the link back; no request is answered with the other gateway's data; the system's counters stay whole",
                    d2.is_ok()
                        && a.status == 200
                        && hits(&a) == Some(1)
                        && b.status == 503
                        && told.contains("another gateway")
                        && c.status == 200
                        && hits(&c).is_some_and(|h| h > 1)
                        && e.status == 503
                        && f.status == 200
                        && g("cells_created") == g("cells_destroyed") + g("cells_live")
                        && g("broker_bad_msgs") == 0,
                    format!(
                        "second: deploy {d2:?}, {} hits {:?}; first then: {} ({told}); first again after {n} tries: {} hits {:?}; second then: {} ({}); first: {}; cells {} = {} + {}",
                        a.status,
                        hits(&a),
                        b.status,
                        c.status,
                        hits(&c),
                        e.status,
                        link_error(&e),
                        f.status,
                        g("cells_created"),
                        g("cells_destroyed"),
                        g("cells_live")
                    ),
                );
            }
        }
    }

    // --- the path goes silent in the middle of an invocation
    {
        let dead: u64 = std::env::var("SPARK_LINK_DEAD_S").ok().and_then(|v| v.parse().ok()).unwrap_or(10);
        let (o, took) = std::thread::scope(|s| {
            let gw_ref = &gw;
            let ops = json!([{"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}, {"op": "fetch", "url": slow}]);
            let h = s.spawn(move || {
                let t = Instant::now();
                (call(gw_ref, "free-bot", ops), t.elapsed())
            });
            std::thread::sleep(Duration::from_millis(500));
            ctl.hold.store(true, Ordering::SeqCst);
            h.join().unwrap()
        });
        ctl.hold.store(false, Ordering::SeqCst);
        ctl.cut();
        let (n, o2) = until_ok(&gw, "free-bot", Duration::from_secs(60));
        let limit = Duration::from_secs(5 + dead + 8);
        rep.check(
            "the path goes silent in the middle of an invocation (connections stay open, nothing arrives): the gateway asks, gets no answer and gives the request up in bounded time; served again when the path is back",
            o.status == 503 && took >= Duration::from_secs(dead) && took < limit && o2.status == 200,
            format!(
                "silent: {} after {:.1} s (ping after 5 s of silence, dead {dead} s after it; {}); then {} at attempt {n}",
                o.status,
                took.as_secs_f64(),
                link_error(&o),
                o2.status
            ),
        );
    }

    // --- the broker PD dies: a fault, then a hang
    if !broker_tests {
        println!("\nNOT RUN: the broker fault and hang checks need a test image (SPARK_LINK_TEST=1, SPARK_LINKCHECK_BROKER=1)");
    } else {
        for (what, kind, line) in [
            ("faults (a write to address 8)", REC_TEST_FAULT, "broker: TEST: faulting"),
            ("hangs (spins forever)", REC_TEST_HANG, "broker: TEST: hanging"),
        ] {
            let st0 = stats(&gw);
            let g = |m: &HashMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
            let (b0, b1) = (console.count(line), console.count("broker: started again"));
            // Tell the broker to die in 8 s (a record only a test image knows, on a session of our
            // own), then give the link back to the gateway and have a request running by then.
            let armed = (|| -> std::io::Result<()> {
                let s = TcpStream::connect(&system)?;
                s.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut c = Client::connect(s, &key, random(32).try_into().unwrap())?;
                c.probe(Duration::from_secs(10))?;
                c.send_raw(kind, &8000u32.to_le_bytes())?;
                c.probe(Duration::from_secs(10))
            })();
            let t = Instant::now();
            let (n0, back) = until_ok(&gw, "free-bot", Duration::from_secs(7));
            let ops: Vec<_> = (0..40).map(|_| json!({"op": "fetch", "url": slow})).collect();
            let o = call(&gw, "free-bot", json!(ops));
            let took = t.elapsed();
            let died = console.more(line, b0, Duration::from_secs(3));
            let (n, o2) = until_ok(&gw, "free-bot", Duration::from_secs(90));
            let again = console.more("broker: started again", b1, Duration::from_secs(3));
            let st1 = stats(&gw);
            rep.check(
                &format!("the broker {what} while a request is running: the manager stays up, stops and restarts the broker (5 s without a heartbeat), the request fails, the gateway reconnects and is served; artifacts are still on the machine"),
                armed.is_ok()
                    && back.status == 200
                    && o.status == 503
                    && died
                    && again
                    && o2.status == 200
                    && g(&st1, "broker_restarts") == g(&st0, "broker_restarts") + 1
                    && g(&st1, "artifacts") == g(&st0, "artifacts")
                    && g(&st1, "cells_created") == g(&st1, "cells_destroyed") + g(&st1, "cells_live"),
                format!(
                    "armed {armed:?}; gateway back at attempt {n0}: {}; running request: {} after {:.1} s ({}); console: died {died}, started again {again}; served again at attempt {n}: {}; broker_restarts {} → {}; artifacts {} → {}; cells {} = {} + {}",
                    back.status,
                    o.status,
                    took.as_secs_f64(),
                    link_error(&o),
                    o2.status,
                    g(&st0, "broker_restarts"),
                    g(&st1, "broker_restarts"),
                    g(&st0, "artifacts"),
                    g(&st1, "artifacts"),
                    g(&st1, "cells_created"),
                    g(&st1, "cells_destroyed"),
                    g(&st1, "cells_live")
                ),
            );
        }
    }

    // --- after all of it: the system as a whole
    {
        let o = call(&gw, "free-bot", json!([{"op": "kv_get", "key": "hits"}, {"op": "fetch", "url": format!("http://{srv}/echo")}]));
        let _ = has_log(&o, 1, "");
        let ok_fetch = results(&o).get(1).is_some_and(|r| r["ok"]["status"] == 200);
        gw.undeploy("free-bot");
        gw.undeploy("big-app");
        let st = stats(&gw);
        let g = |k: &str| st.get(k).copied().unwrap_or(0);
        rep.check(
            "afterwards: a request with a host call is served, every cell is gone after undeploy, the pool is whole, the manager saw no bad message from the broker",
            o.status == 200 && ok_fetch && g("cells_live") == 0 && g("pool_free_bytes") == g("pool_bytes") && g("broker_bad_msgs") == 0,
            format!(
                "request {}; cells live {}; pool {} of {} free; broker_bad_msgs {}; artifacts {}; link connects {}",
                o.status,
                g("cells_live"),
                g("pool_free_bytes"),
                g("pool_bytes"),
                g("broker_bad_msgs"),
                g("artifacts"),
                g("gateway_link_connects")
            ),
        );
    }

    println!("\n| link check | result | detail |\n|---|---|---|");
    let mut all = true;
    for (name, ok, detail) in &rep.rows {
        all &= ok;
        println!("| {name} | {} | {} |", if *ok { "PASS" } else { "FAIL" }, detail.replace('|', "/").replace('\n', " "));
    }
    let _ = std::fs::remove_dir_all(tmp);
    all
}
