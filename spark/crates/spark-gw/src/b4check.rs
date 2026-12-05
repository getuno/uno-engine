// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-gw b4check <dir>`: the control channel's cases of docs/NODE_ACCEPTANCE.md §B4 that need
//! a live node and a gateway that comes and goes (docs/CONTROL_CHANNEL.md §5.6, the three cases of
//! the step 4 review). Runs under `cell-system/scripts/netcheck.py gw <image> -- b4check <dir>`,
//! which gives it the link (`SPARK_CELL`), the link keys and the node's console (`SERVECHECK_SERIAL`).
//! `<dir>` holds `hostfns.cwasm` (cell-system/scripts/make-artifacts.sh).
//!
//! The node keeps one session at a time, so every gateway here is a child process of this one
//! (`spark-gw b4worker <mode> <dir>`), and this process never connects itself: it starts them,
//! kills them and reads the node's console.
//!
//!   idle    a session without requests for SPARK_B4_IDLE_S (120 s): not torn — no new session and no
//!           "session over" on the node meanwhile, the same link at the gateway, the next call served
//!   kill    the gateway killed with SIGKILL: the node ends the session within 25 s (its kernel closed
//!           the socket, so the node hears the close), a new gateway gets a session and is served
//!   silent  the path goes silent without a FIN (a proxy here stops forwarding and keeps both
//!           connections open): within 25 s the node says "session over: nothing from the gateway:
//!           it does not answer" (CONTROL_CHANNEL.md §5.6: asked after 10 s, over 10 s later); a new
//!           gateway gets a session and is served
//!   h1      a call waiting on its host calls (fetches of a slow server), and meanwhile two requests
//!           of the same app of 10 MiB and 10 MiB − 100 KiB: both refused by the gateway at once,
//!           413 `too_large`, before anything goes to the node (the gateway's path is the
//!           invocation link: one cell message, CELL_MSG_MAX, 1 MiB; the 10 MiB bodies of S3b are
//!           the node's entry), the first call ends served and is not held by them, the node
//!           serves the next call and one of 1 MiB − 64 KiB
//!
//!   SPARK_B4_PARTS    which, comma-separated (default idle,kill,silent,h1)
//!   SPARK_B4_IDLE_S   the idle case's silence (default 120)
//!   SPARK_B4_PROXY    host:port for the silent case's proxy (default: the link's port + 2)

use super::{Report, call, dev_signed, gateway_bare, mock_server, results, services, spark};
use serde_json::{Value, json};
use spark_core::vfs::Bundle;
use spark_gw::plan::Plan;
use spark_gw::{Gateway, HttpIn, HttpOut};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the node may take to say a session is over (by design 20 s: CONTROL_CHANNEL.md §5.6).
const OVER_WITHIN: Duration = Duration::from_secs(25);
const SILENT_WHY: &str = "nothing from the gateway: it does not answer";
const BIG: usize = 10 << 20;
/// A request through the gateway refused for its size is refused here at once (no upload to
/// the node): in so many ms at most.
const REFUSED_MS: u64 = 500;

// ---------------------------------------------------------------- the node's console

struct Console(Option<String>);

impl Console {
    fn lines(&self) -> Vec<String> {
        let text = self.0.as_ref().and_then(|p| std::fs::read(p).ok()).map(|b| String::from_utf8_lossy(&b).replace('\r', "")).unwrap_or_default();
        text.lines().map(str::to_string).collect()
    }
    /// The invocation link's session lines: (sessions begun, sessions over, the last "over" line).
    fn sessions(&self) -> (usize, usize, String) {
        let l = self.lines();
        let over: Vec<&String> = l.iter().filter(|x| x.starts_with("broker: session over:")).collect();
        let begun = l.iter().filter(|x| x.starts_with("broker: session ") && !x.starts_with("broker: session over:")).count();
        (begun, over.len(), over.last().map(|s| s.to_string()).unwrap_or_default())
    }
    fn last_begun(&self) -> String {
        self.lines().into_iter().rev().find(|x| x.starts_with("broker: session ") && !x.starts_with("broker: session over:")).unwrap_or_default()
    }
    /// Waits for more "session over" lines than `before`: how long it took and the line.
    fn over_after(&self, before: usize, t: Instant, wait: Duration) -> Option<(Duration, String)> {
        loop {
            let (_, n, last) = self.sessions();
            if n > before {
                return Some((t.elapsed(), last));
            }
            if t.elapsed() > wait {
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

// ---------------------------------------------------------------- the gateways: child processes

struct Worker {
    child: Child,
    lines: Receiver<String>,
}

impl Worker {
    fn spawn(mode: &str, dir: &Path, env: &[(&str, String)]) -> Worker {
        let exe = std::env::current_exe().expect("this binary");
        let mut cmd = Command::new(exe);
        cmd.args(["b4worker", mode]).arg(dir).stdout(Stdio::piped()).stderr(Stdio::inherit());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("start a gateway");
        let out = child.stdout.take().unwrap();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                println!("[b4worker] {l}");
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Worker { child, lines }
    }
    /// The worker's next line starting with `prefix` (its rest), or None in `wait`.
    fn wait(&self, prefix: &str, wait: Duration) -> Option<String> {
        let t = Instant::now();
        while let Some(left) = wait.checked_sub(t.elapsed()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    if let Some(rest) = l.strip_prefix(prefix) {
                        return Some(rest.trim().to_string());
                    }
                }
                Err(_) => return None,
            }
        }
        None
    }
    fn kill9(&mut self) {
        let _ = self.child.kill(); // SIGKILL on Unix
        let _ = self.child.wait();
    }
    fn finish(&mut self, wait: Duration) -> Option<i32> {
        let t = Instant::now();
        while t.elapsed() < wait {
            if let Ok(Some(s)) = self.child.try_wait() {
                return s.code();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.kill9();
        None
    }
}

fn parse(s: Option<String>) -> Value {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------- the silent path

/// A path that can go silent: while `hold` is set nothing is forwarded either way, and an end that
/// closes does not close the other one (a broken path carries no FIN).
#[derive(Default)]
struct Path2 {
    hold: AtomicBool,
    kept: Mutex<Vec<TcpStream>>,
}

fn pump(p: Arc<Path2>, mut from: TcpStream, mut to: TcpStream) {
    let mut buf = vec![0u8; 16 << 10];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if p.hold.load(Ordering::SeqCst) {
            continue;
        }
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    if p.hold.load(Ordering::SeqCst) {
        // the other side hears nothing at all, not even the close
        p.kept.lock().unwrap().push(to);
    } else {
        let _ = to.shutdown(std::net::Shutdown::Both);
    }
}

fn proxy(listen: &str, upstream: String) -> Arc<Path2> {
    let p = Arc::new(Path2::default());
    let l = TcpListener::bind(listen).unwrap_or_else(|e| panic!("proxy on {listen}: {e}"));
    let p2 = p.clone();
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = TcpStream::connect(&upstream) else { continue };
            let _ = (client.set_nodelay(true), server.set_nodelay(true));
            let (a, b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let (p3, p4) = (p2.clone(), p2.clone());
            std::thread::spawn(move || pump(p3, a, b));
            std::thread::spawn(move || pump(p4, server, client));
        }
    });
    p
}

// ---------------------------------------------------------------- the parent

pub fn b4check(dir: &Path) -> bool {
    let env = |k: &str, d: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| d.to_string());
    let link = std::env::var("SPARK_CELL").ok().filter(|v| !v.is_empty()).expect("b4check runs against a node: --cell remote link:HOST:PORT");
    let system = link.strip_prefix("link:").unwrap_or(&link).to_string();
    let port: u16 = system.rsplit(':').next().and_then(|p| p.parse().ok()).expect("the link's port");
    let proxy_addr = env("SPARK_B4_PROXY", &format!("127.0.0.1:{}", port + 2));
    let parts = env("SPARK_B4_PARTS", "idle,kill,silent,h1");
    let idle_s: u64 = env("SPARK_B4_IDLE_S", "120").parse().expect("SPARK_B4_IDLE_S: seconds");
    let console = Console(std::env::var("SPARK_LINK_CONSOLE").or_else(|_| std::env::var("SERVECHECK_SERIAL")).ok());
    let has = |p: &str| parts.split(',').any(|x| x.trim() == p);
    let mut rep = Report { rows: Vec::new() };
    let up = Duration::from_secs(120);
    if console.0.is_none() {
        rep.check("the node's console (SERVECHECK_SERIAL or SPARK_LINK_CONSOLE)", false, "not given: every case reads it");
    }

    if has("idle") {
        let mut w = Worker::spawn("idle", dir, &[("SPARK_B4_IDLE_S", idle_s.to_string())]);
        let ready = parse(w.wait("B4 READY", up));
        let (b0, o0, _) = console.sessions();
        let session = console.last_begun();
        let done = parse(w.wait("B4 IDLE-DONE", Duration::from_secs(idle_s + 120)));
        let (b1, o1, last) = console.sessions();
        let rc = w.finish(Duration::from_secs(30));
        let ok = ready["status"] == 200
            && done["status"] == 200
            && done["slept_s"].as_f64().is_some_and(|s| s >= idle_s as f64)
            && ready["connects"] == done["connects"]
            && done["streams"] == 1
            && b1 == b0
            && o1 == o0
            && rc == Some(0);
        rep.check(
            &format!("a session without requests for {idle_s} s is not torn (the gateway pings every 5 s): no new session and no \"session over\" on the node, the same link at the gateway, the next call served"),
            ok,
            format!(
                "before: {ready}; after {} s: {done}; node: {session:?}; sessions begun {b0} → {b1}, over {o0} → {o1}{}; exit {rc:?}",
                done["slept_s"],
                if o1 > o0 { format!(" ({last})") } else { String::new() }
            ),
        );
    }

    if has("kill") {
        let mut w = Worker::spawn("hold", dir, &[]);
        let ready = parse(w.wait("B4 READY", up));
        let (b0, o0, _) = console.sessions();
        let t = Instant::now();
        w.kill9();
        let over = console.over_after(o0, t, Duration::from_secs(40));
        let mut n = Worker::spawn("call", dir, &[]);
        let res = parse(n.wait("B4 RESULT", up));
        let rc = n.finish(Duration::from_secs(30));
        let (b1, _, _) = console.sessions();
        let within = over.as_ref().is_some_and(|(d, _)| *d <= OVER_WITHIN);
        rep.check(
            "the gateway killed with SIGKILL: the node ends its session within 25 s, a new gateway gets a session and is served",
            ready["status"] == 200 && within && res["status"] == 200 && b1 > b0 && rc == Some(0),
            format!(
                "held: {ready}; node: {}; new gateway: {res}, sessions begun {b0} → {b1} ({:?}); exit {rc:?}",
                over.as_ref().map(|(d, l)| format!("{l:?} {:.1} s after the kill", d.as_secs_f64())).unwrap_or_else(|| "no \"session over\" in 40 s".into()),
                console.last_begun()
            ),
        );
    }

    if has("silent") {
        let path = proxy(&proxy_addr, system.clone());
        let mut w = Worker::spawn("hold", dir, &[("SPARK_CELL", format!("link:{proxy_addr}"))]);
        let ready = parse(w.wait("B4 READY", up));
        let (b0, o0, _) = console.sessions();
        let t = Instant::now();
        path.hold.store(true, Ordering::SeqCst);
        let over = console.over_after(o0, t, Duration::from_secs(40));
        w.kill9();
        let mut n = Worker::spawn("call", dir, &[]);
        let res = parse(n.wait("B4 RESULT", up));
        let rc = n.finish(Duration::from_secs(30));
        let (b1, _, _) = console.sessions();
        let said = over.as_ref().is_some_and(|(d, l)| *d <= OVER_WITHIN && l.contains(SILENT_WHY));
        rep.check(
            "the path goes silent without a FIN (connections open, nothing arrives): within 25 s the node says \"session over: nothing from the gateway: it does not answer\", a new gateway gets a session and is served",
            ready["status"] == 200 && said && res["status"] == 200 && b1 > b0 && rc == Some(0),
            format!(
                "held through {proxy_addr}: {ready}; node: {}; new gateway: {res}, sessions begun {b0} → {b1} ({:?}); exit {rc:?}",
                over.as_ref().map(|(d, l)| format!("{l:?} {:.1} s after the path went silent", d.as_secs_f64())).unwrap_or_else(|| "no \"session over\" in 40 s".into()),
                console.last_begun()
            ),
        );
        drop(path.kept.lock().unwrap().drain(..));
    }

    if has("h1") {
        let mut w = Worker::spawn("h1", dir, &[]);
        let r = parse(w.wait("B4 RESULT", Duration::from_secs(300)));
        let rc = w.finish(Duration::from_secs(30));
        let refused = |b: &Value, ms: &Value| b["status"] == 413 && b["error"] == "too_large" && ms.as_u64().is_some_and(|ms| ms <= REFUSED_MS);
        let big_ok = |b: &Value| refused(b, &json!(b["ended_ms"].as_u64().zip(b["sent_ms"].as_u64()).map(|(e, s)| e.saturating_sub(s))));
        let first = &r["first"];
        let ok = r["warm"] == 200
            && first["status"] == 200
            && first["fetches_ok"] == first["fetches"]
            && big_ok(&r["big"][0])
            && big_ok(&r["big"][1])
            // not held by them: its 8 fetches of 300 ms, and no more than 1.5 s on top
            && first["ended_ms"].as_u64().is_some_and(|ms| ms < 8 * 300 + 1500)
            && r["after"] == 200
            && refused(&r["alone"], &r["alone"]["ms"])
            && r["fits"] == 200
            && rc == Some(0);
        rep.check(
            "a call waiting on its host calls, and meanwhile two requests of the same app of 10 MiB and 10 MiB − 100 KiB: both refused by the gateway at once (413 too_large, nothing sent to the node), the first call ends served and is not held by them, the node serves the next one and one of 1 MiB − 64 KiB",
            ok,
            format!("{r}; exit {rc:?}"),
        );
    }

    println!("\n| b4 check | result | detail |\n|---|---|---|");
    let mut all = !rep.rows.is_empty();
    for (name, ok, detail) in &rep.rows {
        all &= ok;
        println!("| {name} | {} | {} |", if *ok { "PASS" } else { "FAIL" }, detail.replace('|', "/").replace('\n', " "));
    }
    all
}

// ---------------------------------------------------------------- a gateway (child process)

fn stat(gw: &Gateway) -> HashMap<String, u64> {
    gw.cell_stats().into_iter().collect()
}

fn say(what: &str, v: Value) {
    println!("{what} {v}");
    let _ = std::io::stdout().flush();
}

fn text(o: &HttpOut) -> String {
    let mut t = String::from_utf8_lossy(&o.body).chars().take(300).collect::<String>();
    for (_, l) in &o.logs {
        t.push_str(" | ");
        t.push_str(l);
    }
    if let Some(tr) = &o.trap {
        t.push_str(" | trap: ");
        t.push_str(tr);
    }
    t
}

/// `spark-gw b4worker <idle|hold|call|h1> <dir>`: one gateway against `SPARK_CELL`, for [`b4check`].
pub fn worker(mode: &str, dir: &Path) -> bool {
    let srv = mock_server();
    let tmp = std::env::temp_dir().join(format!("spark-b4-{}", std::process::id()));
    let gw = dev_signed(gateway_bare(services(vec![srv], tmp.clone())));
    let hostfns = std::fs::read(dir.join("hostfns.cwasm")).unwrap_or_else(|e| panic!("{}: {e}", dir.join("hostfns.cwasm").display()));
    let mut app = spark(&format!("b4-{mode}"), 41, Plan::Plus); // 25 rps: the H1 case makes 5 calls in a few seconds
    app.dev_cpu_ms = Some(60_000);
    let name = app.name.clone();
    let deployed = gw.deploy(app, &hostfns, Bundle::empty());
    let kv = |gw: &Gateway| call(gw, &name, json!([{"op": "kv_incr", "key": "hits"}]));
    let o = kv(&gw);
    let s = stat(&gw);
    let head = json!({
        "deploy": deployed.as_ref().map(|_| "ok".to_string()).unwrap_or_else(|e| e.clone()),
        "status": o.status,
        "connects": s.get("gateway_link_connects"),
        "streams": s.get("gateway_link_streams"),
    });
    let ok = match mode {
        "hold" => {
            say("B4 READY", head);
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        "call" => {
            say("B4 RESULT", head);
            o.status == 200
        }
        "idle" => {
            say("B4 READY", head);
            let idle: u64 = std::env::var("SPARK_B4_IDLE_S").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
            let t = Instant::now();
            std::thread::sleep(Duration::from_secs(idle));
            let slept = t.elapsed().as_secs_f64();
            let o2 = kv(&gw);
            let s2 = stat(&gw);
            let r = results(&o2).first().and_then(|r| r["ok"].as_i64());
            say(
                "B4 IDLE-DONE",
                json!({"status": o2.status, "hits": r, "slept_s": (slept * 10.0).round() / 10.0, "connects": s2.get("gateway_link_connects"), "streams": s2.get("gateway_link_streams")}),
            );
            o2.status == 200
        }
        "h1" => {
            let t0 = Instant::now();
            let ms = |t: Instant| t.duration_since(t0).as_millis() as u64;
            let fetches = 8;
            let ops: Vec<Value> = (0..fetches).map(|_| json!({"op": "fetch", "url": format!("http://{srv}/slow")})).collect();
            let big_body = |n: usize| {
                let head = br#"{"ops": [{"op": "kv_incr", "key": "big"}], "pad": ""#;
                let mut b = head.to_vec();
                b.resize(n - 2, b'x');
                b.extend_from_slice(b"\"}");
                b
            };
            let (first, big) = std::thread::scope(|sc| {
                let g = &gw;
                let n = &name;
                let a = sc.spawn(move || {
                    let o = call(g, n, json!(ops));
                    (o, Instant::now())
                });
                // the first call is in its host calls by now (8 × a 300 ms fetch)
                std::thread::sleep(Duration::from_millis(500));
                let bigs: Vec<_> = [BIG, BIG - (100 << 10)]
                    .into_iter()
                    .map(|size| {
                        let body = big_body(size);
                        sc.spawn(move || {
                            let t = Instant::now();
                            let o = g.handle(
                                n,
                                HttpIn { method: "POST".into(), url: format!("https://{n}.spark.local/big"), headers: vec![("Content-Type".into(), "application/json".into())], body },
                            );
                            (size, o, t, Instant::now())
                        })
                    })
                    .collect();
                let big: Vec<_> = bigs.into_iter().map(|h| h.join().unwrap()).collect();
                (a.join().unwrap(), big)
            });
            let (fo, fend) = first;
            let fr = results(&fo);
            let fetches_ok = fr.iter().filter(|r| r["ok"]["status"] == 200).count();
            let after = kv(&gw);
            // the same refusal with nothing else running
            let body = big_body(BIG);
            let t = Instant::now();
            let alone = gw.handle(&name, HttpIn { method: "POST".into(), url: format!("https://{name}.spark.local/big"), headers: vec![], body });
            let alone_ms = t.elapsed().as_millis() as u64;
            // under the cell's message: the node serves it
            let fits = gw.handle(
                &name,
                HttpIn { method: "POST".into(), url: format!("https://{name}.spark.local/big"), headers: vec![("Content-Type".into(), "application/json".into())], body: big_body((1 << 20) - (64 << 10)) },
            );
            let r = json!({
                "warm": o.status,
                "first": {"status": fo.status, "fetches": fetches, "fetches_ok": fetches_ok, "ended_ms": ms(fend), "text": if fo.status == 200 { String::new() } else { text(&fo) }},
                "big": big.iter().map(|(size, o, t, end)| json!({
                    "bytes": size, "status": o.status, "error": o.error_code, "sent_ms": ms(*t), "ended_ms": ms(*end), "text": text(o),
                })).collect::<Vec<_>>(),
                "after": after.status,
                "alone": {"status": alone.status, "error": alone.error_code, "ms": alone_ms},
                "fits": fits.status,
                "fits_text": if fits.status == 200 { String::new() } else { text(&fits) },
            });
            say("B4 RESULT", r);
            fo.status == 200 && after.status == 200
        }
        other => {
            eprintln!("b4worker: no mode {other:?} (idle, hold, call, h1)");
            false
        }
    };
    let _ = std::fs::remove_dir_all(tmp);
    ok
}
