// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The control channel's end with threads (`chan.rs`) over real TCP: a gateway and a node in one
//! process, each exchange in a thread of its own.

extern crate std;
use super::accept::{Accept, Proto};
use super::chan::{self, Backoff, Chan, Config, Connected, Stream};
use super::dial::{Auth, Dial, Via};
use super::kk::{self, StaticKey};
use super::mux::{self, service};
use super::*;
use std::format;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::string::{String, ToString};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use std::vec;
use std::vec::Vec;

const NODE: [u8; 32] = [7; 32];
const GW: [u8; 32] = [9; 32];
const SHARED: [u8; 32] = [0x42; 32];
const LONG: Duration = Duration::from_secs(20);

fn public(secret: [u8; 32]) -> [u8; 32] {
    *StaticKey::from_secret(secret).public()
}

/// A message inside a stream: `u32 LE` length, then the bytes (as `spark-proto` frames a frame).
fn put(s: &mut impl Write, m: &[u8]) -> io::Result<()> {
    s.write_all(&(m.len() as u32).to_le_bytes())?;
    s.write_all(m)
}

fn get(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut n = [0u8; 4];
    s.read_exact(&mut n)?;
    let mut m = vec![0u8; u32::from_le_bytes(n) as usize];
    s.read_exact(&mut m)?;
    Ok(m)
}

/// Bytes anyone can make again, and what an upload of them must report: length and a sum.
fn payload(n: usize) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
}

fn digest(len: u64, sum: u64) -> Vec<u8> {
    [len.to_le_bytes(), sum.to_le_bytes()].concat()
}

/// What the test's node does and remembers.
#[derive(Default)]
struct NodeState {
    /// The node drops every new connection before the handshake (it is "down").
    refusing: AtomicBool,
    /// Sleep per 64 KiB of an upload read, in microseconds: a manager slower than the line.
    upload_us: AtomicU64,
    /// Messages of CONFIG streams, in the order they were read.
    config: Mutex<Vec<Vec<u8>>>,
    /// Requests of CALL streams, as (first 16 bytes, length).
    calls: Mutex<Vec<(Vec<u8>, usize)>>,
}

struct Node {
    addr: SocketAddr,
    state: Arc<NodeState>,
    /// Every connection that got past TCP: the session's handshake, or why there was none.
    accepted: mpsc::Receiver<Result<Proto, String>>,
    /// The node's end of every session.
    chans: mpsc::Receiver<Chan>,
}

/// One stream of a gateway, served as the test's node serves it.
fn serve_stream(mut s: Stream, state: &NodeState) -> io::Result<()> {
    match s.service() {
        service::CALL => {
            let m = get(&mut s)?;
            state.calls.lock().unwrap().push((m[..m.len().min(16)].to_vec(), m.len()));
            if m.starts_with(b"never") {
                // No answer: wait until the gateway gives the stream up.
                while !s.abandoned() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                return Ok(());
            }
            if m.starts_with(b"hold") {
                std::thread::sleep(Duration::from_millis(150));
            }
            put(&mut s, &[b"re:", &m[..m.len().min(64)]].concat())?;
            s.finish()
        }
        service::BULK => {
            let (mut len, mut sum) = (0u64, 0u64);
            let mut buf = vec![0u8; 64 << 10];
            loop {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                len += n as u64;
                sum += buf[..n].iter().map(|b| *b as u64).sum::<u64>();
                let us = state.upload_us.load(Ordering::Relaxed);
                if us > 0 {
                    std::thread::sleep(Duration::from_micros(us * n as u64 / (64 << 10)));
                }
            }
            put(&mut s, &digest(len, sum))?;
            s.finish()
        }
        service::CONFIG => {
            while let Ok(m) = get(&mut s) {
                state.config.lock().unwrap().push(m);
            }
            s.finish()
        }
        _ => {
            s.reset(mux::RESET_REFUSED);
            Ok(())
        }
    }
}

/// A node on a port of its own: every gateway that proves its key gets a session (`features`:
/// what this node's "image" can do), and `on_session` runs first in the session's thread.
fn node_with(features: u8, cfg: Config, on_session: impl Fn(&Chan) + Send + Sync + 'static) -> Node {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let state = Arc::new(NodeState::default());
    let (said, accepted) = mpsc::channel();
    let (give, chans) = mpsc::channel();
    let st = state.clone();
    let on_session = Arc::new(on_session);
    std::thread::spawn(move || {
        let key = StaticKey::from_secret(NODE);
        let gws = [public(GW)];
        for sock in l.incoming() {
            let Ok(sock) = sock else { return };
            if st.refusing.load(Ordering::Relaxed) {
                continue;
            }
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let keys = Accept { kk: Some((&key, &gws)), psk: Some(&SHARED), line: kk::LINE_CONTROL, features, boot_id: *b"boot0001" };
            let chan = match chan::accept(sock, &keys, cfg) {
                Ok((chan, proto)) => {
                    let _ = said.send(Ok(proto));
                    chan
                }
                Err(e) => {
                    let _ = said.send(Err(e.to_string()));
                    continue;
                }
            };
            let _ = give.send(chan.clone());
            let (st, on_session) = (st.clone(), on_session.clone());
            std::thread::spawn(move || {
                on_session(&chan);
                while let Ok(Some(s)) = chan.accept(None) {
                    let st = st.clone();
                    std::thread::spawn(move || serve_stream(s, &st));
                }
            });
        }
    });
    Node { addr, state, accepted, chans }
}

fn node(cfg: Config) -> Node {
    node_with(FEAT_MUX, cfg, |_| {})
}

fn open(addr: SocketAddr) -> impl FnMut() -> io::Result<TcpStream> {
    move || {
        let s = TcpStream::connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(s)
    }
}

fn gw_keys() -> Dial {
    Dial::keys(StaticKey::from_secret(GW), vec![public(NODE)], None)
}

/// The gateway's end of a new session with `node`.
fn gateway(node: &Node, cfg: Config) -> Chan {
    match chan::connect(&gw_keys(), open(node.addr), kk::LINE_CONTROL, cfg).unwrap() {
        Connected::Streams { chan, info, via } => {
            assert_eq!((info.boot_id, info.features, via), (*b"boot0001", FEAT_MUX, Via::Kk { node: 0 }));
            chan
        }
        Connected::Plain(_) => panic!("the node has streams"),
    }
}

/// One short exchange: a stream, a request, an answer.
fn call(chan: &Chan, m: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = chan.open(service::CALL, false, Some(LONG))?;
    put(&mut s, m)?;
    s.finish()?;
    get(&mut s)
}

/// An upload: a bulk stream, the bytes, the node's count of them.
fn upload(chan: &Chan, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = chan.open(service::BULK, true, Some(LONG))?;
    s.write_all(data)?;
    s.finish()?;
    get(&mut s)
}

fn sum(data: &[u8]) -> u64 {
    data.iter().map(|b| *b as u64).sum()
}

/// Wait until `ok` holds (the two ends finish a stream a moment apart).
fn eventually(what: &str, ok: impl Fn() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < LONG, "{what}: not within {LONG:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The reason for the channel, end to end: while 10 MiB go up to a node that reads them slower
/// than the line carries them, usage pulls in other threads are answered all the time — under the
/// one lock the gateway has today not one of them would be.
#[test]
fn a_ten_mib_upload_and_usage_pulls_at_once_over_tcp() {
    let node = node(Config::responder());
    node.state.upload_us.store(4000, Ordering::Relaxed);
    let gw = gateway(&node, Config::initiator());
    assert_eq!(node.accepted.recv_timeout(LONG).unwrap(), Ok(Proto::Kk { key: 0 }));

    let data = Arc::new(payload(10 << 20));
    let uploading = Arc::new(AtomicBool::new(true));
    let t0 = Instant::now();
    let pullers: Vec<_> = (0..3)
        .map(|k| {
            let (gw, uploading) = (gw.clone(), uploading.clone());
            std::thread::spawn(move || {
                let mut took = Vec::new();
                let mut i = 0u32;
                while uploading.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    let m = format!("usage {k}/{i}");
                    assert_eq!(call(&gw, m.as_bytes()).unwrap(), format!("re:{m}").into_bytes());
                    took.push(t.elapsed());
                    i += 1;
                }
                took
            })
        })
        .collect();
    let counted = upload(&gw, &data).unwrap();
    let upload_took = t0.elapsed();
    uploading.store(false, Ordering::Relaxed);
    assert_eq!(counted, digest(data.len() as u64, sum(&data)), "the upload arrived whole");

    let mut took: Vec<Duration> = pullers.into_iter().flat_map(|p| p.join().unwrap()).collect();
    took.sort();
    let median = took[took.len() / 2];
    assert!(upload_took >= Duration::from_millis(400), "the node read slowly: {upload_took:?}");
    assert!(took.len() >= 30, "{} pulls answered while the upload ran ({upload_took:?})", took.len());
    assert!(median < upload_took / 10, "a pull took {median:?} (median of {}) next to an upload of {upload_took:?}", took.len());

    // Nothing is left of any of it at either end.
    let node_chan = node.chans.recv_timeout(LONG).unwrap();
    eventually("all streams finished", || gw.stats().streams == 0 && node_chan.stats().streams == 0);
    let (g, n) = (gw.stats(), node_chan.stats());
    assert_eq!((g.buffered, n.buffered, g.refused, n.refused), (0, 0, 0, 0));
    assert_eq!((g.frames_out, g.frames_in), (n.frames_in, n.frames_out));
    assert!(gw.down().is_none() && node_chan.down().is_none());
}

/// Both ends open streams. The node's report (hello, state, usage — acknowledged on the same
/// stream) reaches a gateway that takes it; settings go down one stream in the order they were
/// written, whatever their size; a request the gateway does not wait to see answered arrives whole.
#[test]
fn the_node_reports_settings_keep_their_order_and_an_unawaited_request_arrives() {
    let (acked, ack) = mpsc::channel();
    let acked = Mutex::new(acked);
    let node = node_with(FEAT_MUX, Config::responder(), move |chan| {
        let mut report = chan.open(service::REPORT, false, None).unwrap();
        for m in [&b"Hello"[..], b"NodeState", b"NodeUsage 1"] {
            put(&mut report, m).unwrap();
        }
        let _ = acked.lock().unwrap().send(get(&mut report));
    });
    let gw = gateway(&node, Config { accept: true, ..Config::initiator() });

    let mut report = gw.accept(Some(LONG)).unwrap().expect("the node's report");
    assert_eq!((report.service(), report.id(), report.bulk()), (service::REPORT, 2, false));
    let said: Vec<Vec<u8>> = (0..3).map(|_| get(&mut report).unwrap()).collect();
    assert_eq!(said, [&b"Hello"[..], b"NodeState", b"NodeUsage 1"]);
    put(&mut report, b"NodeUsageAck 1").unwrap();
    assert_eq!(ack.recv_timeout(LONG).unwrap().unwrap(), b"NodeUsageAck 1");
    assert!(gw.accept(Some(Duration::from_millis(50))).unwrap().is_none(), "one report stream");

    // Settings: 300 messages down one stream, some over a window long, short exchanges between.
    let mut config = gw.open(service::CONFIG, false, None).unwrap();
    let mut sent = Vec::new();
    for i in 0..300u32 {
        let mut m = format!("EdgePolicy {i} ").into_bytes();
        m.resize(m.len() + if i % 50 == 7 { 300 << 10 } else { (i as usize * 37) % 900 }, b'.');
        put(&mut config, &m).unwrap();
        sent.push(m);
        if i % 60 == 0 {
            assert_eq!(call(&gw, b"between").unwrap(), b"re:between");
        }
    }
    config.finish().unwrap();
    eventually("the settings arrived", || node.state.config.lock().unwrap().len() == sent.len());
    assert!(*node.state.config.lock().unwrap() == sent, "in the order written");

    // A request of two windows written, finished and let go at once: the node still gets all of it.
    let big = payload(600 << 10);
    let mut fire = gw.open(service::CALL, false, None).unwrap();
    put(&mut fire, &big).unwrap();
    fire.finish().unwrap();
    drop(fire);
    eventually("the unawaited request arrived", || node.state.calls.lock().unwrap().iter().any(|c| c.1 == big.len()));
    // A stream dropped half way is an exchange given up, and the session goes on.
    let mut half = gw.open(service::CALL, false, None).unwrap();
    half.write_all(&[9, 0, 0]).unwrap();
    drop(half);
    assert_eq!(call(&gw, b"after").unwrap(), b"re:after");

    drop(config);
    drop(report);
    let node_chan = node.chans.recv_timeout(LONG).unwrap();
    eventually("all streams finished", || gw.stats().streams == 0 && node_chan.stats().streams == 0);
    assert!(gw.down().is_none() && node_chan.down().is_none());
}

/// A session has so many streams a side. More exchanges than that wait for their turn instead of
/// failing; a caller that will not wait is told; a stream the other end does not serve is refused
/// and nothing else notices.
#[test]
fn more_exchanges_than_streams_wait_and_a_stream_nobody_serves_is_refused() {
    let small = mux::Config { window: mux::WINDOW, max_streams: 4 };
    let (refused, refusal) = mpsc::channel();
    let refused = Mutex::new(refused);
    let node = node_with(FEAT_MUX, Config { mux: small, ..Config::responder() }, move |chan| {
        // This gateway takes no streams of the node.
        let mut report = chan.open(service::REPORT, false, None).unwrap();
        put(&mut report, b"Hello").unwrap();
        let _ = refused.lock().unwrap().send(get(&mut report).map_err(|e| e.kind()));
    });
    let gw = gateway(&node, Config { mux: small, ..Config::initiator() });
    assert_eq!(refusal.recv_timeout(LONG).unwrap(), Err(io::ErrorKind::ConnectionRefused));

    // Twelve exchanges of 150 ms each over four streams.
    let t = Instant::now();
    let held: Vec<_> = (0..12)
        .map(|i| {
            let gw = gw.clone();
            std::thread::spawn(move || call(&gw, format!("hold {i}").as_bytes()).unwrap())
        })
        .collect();
    eventually("four in flight", || gw.stats().streams == 4);
    let e = gw.open(service::CALL, false, Some(Duration::from_millis(20))).err().expect("no fifth stream");
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert!(e.to_string().contains("every stream of the session is busy"), "{e}");
    for (i, h) in held.into_iter().enumerate() {
        assert_eq!(h.join().unwrap(), format!("re:hold {i}").into_bytes());
    }
    assert!(t.elapsed() >= Duration::from_millis(3 * 150), "three rounds of four: {:?}", t.elapsed());
    // A service the node does not have.
    let mut odd = gw.open(77, false, None).unwrap();
    put(&mut odd, b"?").unwrap();
    assert_eq!(get(&mut odd).err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
    assert_eq!(call(&gw, b"still").unwrap(), b"re:still");
    assert_eq!(gw.stats().refused, 0, "refused by the application, not for the limit");
}

/// The session ends under what is in flight: every stream fails with the reason, at once. The
/// gateway dials again with growing pauses while the node is away, and what it repeats on the new
/// session works.
#[test]
fn a_lost_session_fails_what_was_in_flight_and_is_dialled_again_with_pauses() {
    let node = node(Config::responder());
    node.state.upload_us.store(20_000, Ordering::Relaxed);
    let gw = gateway(&node, Config::initiator());
    let node_chan = node.chans.recv_timeout(LONG).unwrap();
    assert_eq!(call(&gw, b"first").unwrap(), b"re:first");

    let data = Arc::new(payload(4 << 20));
    let (gw2, d2) = (gw.clone(), data.clone());
    let uploading = std::thread::spawn(move || upload(&gw2, &d2));
    let gw3 = gw.clone();
    let waiting = std::thread::spawn(move || call(&gw3, b"never answered"));
    eventually("both in flight", || gw.stats().streams == 2 && node_chan.stats().frames_in > 20);

    // The node goes away, and stays away for a while.
    node.state.refusing.store(true, Ordering::Relaxed);
    node_chan.kill("the test's node went away");
    let t = Instant::now();
    for lost in [uploading.join().unwrap().map(|_| ()), waiting.join().unwrap().map(|_| ())] {
        let e = lost.expect_err("in flight when the session ended");
        assert!(e.to_string().contains("the control channel's session ended"), "{e}");
    }
    assert!(t.elapsed() < Duration::from_secs(5), "told at once, not after a timeout: {:?}", t.elapsed());
    assert!(gw.wait_down(Some(LONG)) && !gw.displaced());
    let e = gw.open(service::CALL, false, None).err().expect("no stream on a dead session");
    assert!(e.to_string().contains("the control channel's session ended"), "{e}");
    assert!(call(&gw, b"x").is_err());

    // Dial again: pauses of 0.2 s, 0.4 s, ... (each within a fifth), until the node is back.
    let back = node.state.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(700));
        back.refusing.store(false, Ordering::Relaxed);
    });
    let mut backoff = Backoff::default();
    let mut pauses = Vec::new();
    let t = Instant::now();
    let gw = loop {
        match chan::connect(&gw_keys(), open(node.addr), kk::LINE_CONTROL, Config::initiator()) {
            Ok(Connected::Streams { chan, .. }) => break chan,
            Ok(Connected::Plain(_)) => panic!("the node has streams"),
            Err(_) => {
                let p = backoff.pause(false, pauses.len() as u32 * 7919);
                pauses.push(p);
                std::thread::sleep(p);
            }
        }
        assert!(t.elapsed() < LONG);
    };
    backoff.connected();
    assert!(pauses.len() >= 2 && pauses.len() <= 6, "{pauses:?}");
    for (i, p) in pauses.iter().enumerate() {
        let base = Duration::from_millis(200 << i);
        assert!(*p >= base * 4 / 5 && *p <= base * 6 / 5, "pause {i}: {p:?}");
    }
    // What was lost is done again, by whoever knows it can be.
    node.state.upload_us.store(0, Ordering::Relaxed);
    assert_eq!(call(&gw, b"again").unwrap(), b"re:again");
    assert_eq!(upload(&gw, &data).unwrap(), digest(data.len() as u64, sum(&data)));

    // Another gateway took the node: this one is told so, and waits longer before it tries.
    let node_chan = node.chans.recv_timeout(LONG).unwrap();
    node_chan.close(CLOSE_DISPLACED);
    assert!(gw.wait_down(Some(LONG)) && gw.displaced());
    let e = gw.down().unwrap();
    assert!(e.kind() == io::ErrorKind::ConnectionReset && e.to_string().contains("another gateway's session took its place"), "{e}");
    assert!(node_chan.wait_down(Some(LONG)) && !node_chan.displaced());
}

#[test]
fn the_pauses_between_attempts_grow_to_five_seconds_and_start_over_after_a_session() {
    let mut b = Backoff::default();
    let ms = |d: Duration| d.as_millis() as u64;
    // random % 401 == 200: exactly the base.
    let exact: Vec<u64> = (0..8).map(|_| ms(b.pause(false, 200))).collect();
    assert_eq!(exact, [200, 400, 800, 1600, 3200, 5000, 5000, 5000]);
    b.connected();
    assert_eq!(ms(b.pause(false, 0)), 160, "a fifth less at most");
    assert_eq!(ms(b.pause(false, 400)), 480, "a fifth more at most");
    // Displaced: two seconds at least, and the doubling goes on underneath.
    b.connected();
    assert_eq!(ms(b.pause(true, 200)), 2000);
    assert_eq!(ms(b.pause(false, 200)), 400);
    let mut b = Backoff::default();
    for _ in 0..6 {
        b.pause(false, 200);
    }
    assert_eq!(ms(b.pause(true, 200)), 5000, "never shorter than the pause already reached");
    for r in 0..2000u32 {
        let p = Backoff::default().pause(false, r.wrapping_mul(2_654_435_761));
        assert!(p >= Duration::from_millis(160) && p <= Duration::from_millis(240), "{p:?}");
    }
}

/// A peer that answers the handshake and then says nothing: the session is dead after
/// `dead_after`, and what waited on it is told. A node that is there answers the pings: an idle
/// session lives. A single exchange that gets no answer times out alone.
#[test]
fn a_silent_path_ends_the_session_and_a_silent_exchange_only_itself() {
    let quick = Config { ping_after: Some(Duration::from_millis(100)), dead_after: Some(Duration::from_millis(400)), ..Config::initiator() };

    // The handshake, then silence (everything is read, nothing is answered).
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let key = StaticKey::from_secret(NODE);
        let gws = [public(GW)];
        let (mut sock, _) = l.accept().unwrap();
        let mut m1 = [0u8; MSG1_LEN];
        sock.read_exact(&mut m1).unwrap();
        let keys = Accept { kk: Some((&key, &gws)), psk: None, line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: [0; 8] };
        let a = accept::accept(&keys, &m1, &[5; 32], || true).unwrap();
        sock.write_all(&a.msg2).unwrap();
        while sock.read(&mut [0u8; 4096]).is_ok_and(|n| n > 0) {}
    });
    let Connected::Streams { chan: dead, .. } = chan::connect(&gw_keys(), open(silent), kk::LINE_CONTROL, quick).unwrap() else { panic!("streams were agreed") };
    let t = Instant::now();
    let e = call(&dead, b"into the void").expect_err("nobody answers");
    assert!(e.kind() == io::ErrorKind::TimedOut && e.to_string().contains("the path is dead"), "{e}");
    assert!(t.elapsed() >= Duration::from_millis(300) && t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert!(dead.down().is_some() && !dead.displaced());

    // A real node: idle for three times `dead_after`, and still there.
    let node = node(Config::responder());
    let gw = gateway(&node, quick);
    std::thread::sleep(Duration::from_millis(1200));
    assert!(gw.down().is_none(), "{:?}", gw.down());
    assert_eq!(call(&gw, b"after the pause").unwrap(), b"re:after the pause");

    // One exchange the node never answers: its reader gives up, the session does not.
    let mut s = gw.open(service::CALL, false, None).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(150)));
    put(&mut s, b"never").unwrap();
    s.finish().unwrap();
    let t = Instant::now();
    assert_eq!(get(&mut s).err().map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
    assert!(t.elapsed() >= Duration::from_millis(140) && t.elapsed() < Duration::from_secs(10));
    assert_eq!(call(&gw, b"next").unwrap(), b"re:next");
    drop(s);
    let node_chan = node.chans.recv_timeout(LONG).unwrap();
    eventually("the unanswered stream is forgotten", || gw.stats().streams == 0 && node_chan.stats().streams == 0);
    assert!(gw.down().is_none());
}

/// Streams are offered, never assumed: a node from before them gives the gateway the session it
/// always had; a gateway from before them is not taken by a listener that only has streams; and a
/// recorded handshake gets message 2 and no session.
#[test]
fn a_peer_without_streams_gets_the_old_session_and_a_replay_gets_none() {
    // An old node: the plain frame stream, here an echo.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let old = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let key = StaticKey::from_secret(NODE);
        let gws = [public(GW)];
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let keys = Accept { kk: Some((&key, &gws)), psk: None, line: kk::LINE_CONTROL, features: 0, boot_id: *b"oldnode1" };
        let (mut tx, mut rx, _) = duplex::accept_any(sock, &keys).unwrap();
        let mut buf = [0u8; 64];
        while let Ok(n) = rx.read(&mut buf) {
            tx.write_all(&buf[..n]).unwrap();
        }
    });
    let Connected::Plain(d) = chan::connect(&gw_keys(), open(old), kk::LINE_CONTROL, Config::initiator()).unwrap() else { panic!("the node offered no streams") };
    assert_eq!((d.info.features, d.info.boot_id, d.via), (0, *b"oldnode1", Via::Kk { node: 0 }));
    let d = *d;
    let (mut tx, mut rx) = duplex::over(d.stream, d.session).unwrap();
    tx.write_all(b"as it always was").unwrap();
    let mut back = [0u8; 16];
    rx.read_exact(&mut back).unwrap();
    assert_eq!(&back, b"as it always was");

    // An old gateway at a listener that only has streams.
    let node = node(Config::responder());
    assert!(gw_keys().connect(open(node.addr), kk::LINE_CONTROL, 0).is_err());
    assert_eq!(node.accepted.recv_timeout(LONG).unwrap(), Err("the peer has no streams".to_string()));
    // The shared key carries the offer as well: streams over the old handshake.
    let Connected::Streams { chan, via, .. } = chan::connect(&Dial::shared(SHARED), open(node.addr), kk::LINE_CONTROL, Config::initiator()).unwrap() else { panic!("streams were agreed") };
    assert_eq!(via, Via::Nnpsk0);
    assert_eq!(node.accepted.recv_timeout(LONG).unwrap(), Ok(Proto::Nnpsk0));
    assert_eq!(call(&chan, b"psk").unwrap(), b"re:psk");

    // A recorded message 1, sent again: message 2 comes back, and then the sender has to prove
    // the session keys with a record — which it cannot.
    let (_, m1) = kk::Initiator::new(&StaticKey::from_secret(GW), &public(NODE), [3; 32], &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
    let mut replay = open(node.addr)().unwrap();
    replay.write_all(&m1).unwrap();
    let mut m2 = [0u8; MSG2_LEN];
    replay.read_exact(&mut m2).unwrap();
    replay.write_all(&[0, 40]).unwrap();
    replay.write_all(&[0x5a; 40]).unwrap();
    let said = node.accepted.recv_timeout(LONG).unwrap();
    assert!(said.as_ref().is_err_and(|e| e.contains("the first record does not authenticate")), "{said:?}");
    assert_eq!(replay.read(&mut [0u8; 8]).unwrap_or(0), 0, "dropped without another byte");
    assert!(node.chans.try_iter().count() == 1, "one session: the shared key's");
}

/// The node's end does not keep the session of a gateway that vanished without a word (no FIN:
/// its machine died, the path was cut) — nor does it give up one that is only listening.
#[test]
fn a_gateway_that_vanishes_is_given_up_by_the_node_and_one_that_only_listens_is_not() {
    let slow = Config::responder();
    assert_eq!((slow.ping_after, slow.dead_after), (Some(2 * crate::client::PING_AFTER), Some(4 * crate::client::PING_AFTER)));
    let node = node(Config { ping_after: Some(Duration::from_millis(150)), dead_after: Some(Duration::from_millis(450)), ..slow });

    // A gateway that proves its key and is never heard again; its socket stays as it is.
    let gw_key = StaticKey::from_secret(GW);
    let node_pub = public(NODE);
    let mut sock = open(node.addr)().unwrap();
    let auth = Auth::Keys { local: &gw_key, node: &node_pub, line: kk::LINE_CONTROL };
    let (mut sess, _) = dial::handshake(&mut sock, &auth, duplex::random32().unwrap(), FEAT_MUX).unwrap();
    let mut wire = Vec::new();
    sess.seal(REC_PING, &[0; 8], &mut wire).unwrap();
    sock.write_all(&wire).unwrap();
    let chan = node.chans.recv_timeout(LONG).unwrap();
    let t = Instant::now();
    assert!(chan.wait_down(Some(LONG)), "the session of a gateway that is gone stays for ever");
    assert!(chan.down().unwrap().to_string().contains("the path is dead"), "{:?}", chan.down());
    assert!(t.elapsed() >= Duration::from_millis(300), "{:?}", t.elapsed());
    // Before it gave up, the node asked: its answer to the first record, then pings.
    sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut heard = Vec::new();
    let _ = sock.read_to_end(&mut heard);
    assert!(heard.len() >= 2 * (2 + 1 + 8 + TAG_LEN), "a pong and at least one ping: {} bytes", heard.len());
    drop(sock);

    // A gateway that never pings and has nothing to say: the node asks, it answers, and the
    // session is there after several times the node's patience.
    let listener = Config { ping_after: None, dead_after: None, ..Config::initiator() };
    let gw = gateway(&node, listener);
    let chan = node.chans.recv_timeout(LONG).unwrap();
    assert!(!chan.wait_down(Some(Duration::from_millis(1500))), "{:?}", chan.down());
    assert_eq!(call(&gw, b"still here").unwrap(), b"re:still here");
}

/// What a peer with the keys can still do wrong ends the session, with the reason said: plain
/// data in a session with streams, a frame that is not one, a record changed on the way.
#[test]
fn a_peer_that_breaks_the_protocol_loses_the_session() {
    let node = node(Config::responder());
    let gw_key = StaticKey::from_secret(GW);
    let node_pub = public(NODE);
    let session = || {
        let mut sock = open(node.addr)().unwrap();
        let auth = Auth::Keys { local: &gw_key, node: &node_pub, line: kk::LINE_CONTROL };
        let (mut sess, _) = dial::handshake(&mut sock, &auth, duplex::random32().unwrap(), FEAT_MUX).unwrap();
        let mut wire = Vec::new();
        sess.seal(REC_PING, &[0; 8], &mut wire).unwrap();
        sock.write_all(&wire).unwrap();
        (sock, sess, node.chans.recv_timeout(LONG).unwrap())
    };
    let ended = |chan: &Chan| {
        assert!(chan.wait_down(Some(LONG)));
        chan.down().unwrap().to_string()
    };

    let (mut sock, mut sess, chan) = session();
    // The ping was answered: the session is live.
    let mut pong = [0u8; 2 + 1 + 8 + TAG_LEN];
    sock.read_exact(&mut pong).unwrap();
    let mut wire = Vec::new();
    sess.seal(REC_DATA, b"a frame as before streams", &mut wire).unwrap();
    sock.write_all(&wire).unwrap();
    assert!(ended(&chan).contains("a plain data record in a session with streams"));

    let (mut sock, mut sess, chan) = session();
    let mut wire = Vec::new();
    sess.seal(REC_MUX, &[0, 0, 0, 0, 0, 0, 1], &mut wire).unwrap();
    sock.write_all(&wire).unwrap();
    assert!(ended(&chan).contains("the peer broke the stream protocol: stream 0"));

    let (mut sock, mut sess, chan) = session();
    let mut wire = Vec::new();
    sess.seal(REC_MUX, &[1, 0, 0, 0, 0, 1, service::CALL, 7], &mut wire).unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    sock.write_all(&wire).unwrap();
    assert!(ended(&chan).contains("a record failed authentication"));
    // And a peer that just goes away (its answer read first: closing a socket with bytes unread
    // resets the connection instead of ending it).
    let (mut sock, _sess, chan) = session();
    sock.read_exact(&mut pong).unwrap();
    drop(sock);
    assert!(ended(&chan).contains("the peer closed the connection"));
}

/// Before a request is trusted to a session that sat idle, the gateway asks whether the node is
/// still there: a live one is not even asked when it has just been heard, a dead path is found
/// in the time the caller gives — long before the session's own watch would end it.
#[test]
fn a_probe_tells_a_live_path_from_a_dead_one_before_a_request_is_sent() {
    let patient = Config { ping_after: Some(Duration::from_secs(30)), dead_after: Some(Duration::from_secs(60)), ..Config::initiator() };

    let node = node(Config::responder());
    let gw = gateway(&node, patient);
    // Just heard (the handshake): nothing is asked.
    let t = Instant::now();
    gw.probe(Duration::from_secs(10), Duration::from_millis(1)).unwrap();
    assert!(t.elapsed() < Duration::from_millis(500));
    // Not heard for as long as it matters to the caller: asked, and it answers.
    std::thread::sleep(Duration::from_millis(30));
    gw.probe(Duration::from_millis(20), LONG).unwrap();
    gw.probe(Duration::ZERO, LONG).unwrap();
    assert_eq!(call(&gw, b"after the probes").unwrap(), b"re:after the probes");

    // The handshake, then silence.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let key = StaticKey::from_secret(NODE);
        let gws = [public(GW)];
        let (mut sock, _) = l.accept().unwrap();
        let mut m1 = [0u8; MSG1_LEN];
        sock.read_exact(&mut m1).unwrap();
        let keys = Accept { kk: Some((&key, &gws)), psk: None, line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: [0; 8] };
        let a = accept::accept(&keys, &m1, &[5; 32], || true).unwrap();
        sock.write_all(&a.msg2).unwrap();
        while sock.read(&mut [0u8; 4096]).is_ok_and(|n| n > 0) {}
    });
    let Connected::Streams { chan: dead, .. } = chan::connect(&gw_keys(), open(silent), kk::LINE_CONTROL, patient).unwrap() else { panic!("streams were agreed") };
    let t = Instant::now();
    let e = dead.probe(Duration::ZERO, Duration::from_millis(200)).expect_err("nobody answers");
    assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
    assert!(t.elapsed() >= Duration::from_millis(190) && t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    // The probe ends nothing by itself; its caller does.
    assert!(dead.down().is_none());
    dead.kill("the node does not answer");
    assert!(dead.probe(Duration::from_secs(10), LONG).is_err(), "a session that is over has no live path");
}

/// `flush` on a stream returns when all that was written on it has been taken for the socket —
/// however much that is, and although the node reads it slower than the line carries it. A stream
/// opened after that is behind those bytes on the wire.
#[test]
fn a_flushed_stream_has_nothing_left_behind_the_next_exchange() {
    let node = node(Config::responder());
    let gw = gateway(&node, Config::initiator());
    let mut settings = gw.open(service::CONFIG, false, Some(LONG)).unwrap();
    let big = payload(600 << 10); // more than two windows
    for round in 0..3u8 {
        put(&mut settings, &[&[round][..], &big[..]].concat()).unwrap();
        put(&mut settings, &[round, 0xff]).unwrap();
        settings.flush().unwrap();
        assert_eq!(gw.stats().buffered, 0, "round {round}: bytes still queued after flush");
        assert_eq!(call(&gw, &[b'c', round]).unwrap(), [b'r', b'e', b':', b'c', round]);
    }
    settings.finish().unwrap();
    settings.flush().unwrap();
    eventually("the node has read every setting", || node.state.config.lock().unwrap().len() == 6);
    let got = node.state.config.lock().unwrap();
    for round in 0..3u8 {
        assert_eq!((got[2 * round as usize].len(), &got[2 * round as usize + 1][..]), (1 + big.len(), &[round, 0xff][..]));
    }
    drop(got);
    // A stream the node has given up cannot be flushed: the caller learns it instead of waiting.
    let mut refused = gw.open(77, false, Some(LONG)).unwrap();
    put(&mut refused, b"x").unwrap();
    eventually("the node refused the stream", || refused.abandoned());
    assert!(refused.flush().is_err());
}
