// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The threadless sender ([`uno_repl::engine::Engine`]) against the real keeper over a socket on
//! localhost: a shuttle moves bytes between the engine's output and the socket, time is a number
//! the test advances. The same keeper the replicator talks to, so the wire is the same.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use uno_repl::chain::{self, GENESIS, Hash, Lsn};
use uno_repl::engine::{Config, Engine, Need, Out, Status};
use uno_repl::recv::{self, Server};
use sha2::Digest as _;
use uno_repl::sign::NodeKey;

const STREAM: &str = "node-engine";
const PSK: [u8; 32] = [7; 32];

fn node_key() -> NodeKey {
    NodeKey::from_seed(&[1; 32])
}
fn keeper_key() -> NodeKey {
    NodeKey::from_seed(&[2; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uno-repl-engine-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

struct Keeper {
    server: Arc<Server>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Keeper {
    fn start(dir: &PathBuf) -> Keeper {
        let mut cfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.clone());
        cfg.quiet = std::env::var("E2E_LOUD").is_err();
        cfg.read_timeout = Duration::from_millis(500);
        let server = Server::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, st2) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
        Keeper { server, addr, stop, thread: Some(thread) }
    }
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
    fn lsn(&self) -> Lsn {
        self.server.state(STREAM).map(|(l, _)| l).unwrap_or(0)
    }
}

fn config() -> Config {
    let mut c = Config::new(PSK, node_key(), keeper_key().public(), STREAM);
    c.read_timeout_ms = 2_000;
    c.backoff_max_ms = 400;
    c
}

/// The journal the owner answers `Need::Batch`/`Need::Anchor` from (a host's `store.log`).
struct Owner {
    journal: Vec<(String, Vec<u8>)>,
    /// `anchor(keeper)`: `Some((0, GENESIS))` when the journal keeps everything, `None` when it
    /// was checkpointed past the keeper.
    anchor: Box<dyn Fn(Lsn) -> Option<(Lsn, Hash)>>,
    seed: Option<(Lsn, Hash, Vec<u8>)>,
    ephemeral: u8,
    /// The seed is handed over in pieces (`give_seed_stream` + `Need::SeedData`), as the node's
    /// guardian reads it back from its journal.
    stream: Option<StreamSeed>,
}

#[derive(Default)]
struct StreamSeed {
    /// Bytes per answer.
    piece: usize,
    /// Pieces handed over, seeds announced.
    pieces: u64,
    announced: u64,
    /// The first answer at or past this offset is «gone» (once): the journal dropped the checkpoint.
    gone_at: Option<u64>,
    /// The first seed's bytes are answered with one bit flipped at this offset.
    flip_at: Option<u64>,
}

impl Owner {
    fn full(journal: Vec<(String, Vec<u8>)>) -> Owner {
        Owner { journal, anchor: Box::new(|_| Some((0, GENESIS))), seed: None, ephemeral: 0, stream: None }
    }
    fn answer(&mut self, e: &mut Engine, now: u64, need: Need) {
        match need {
            Need::Connect => {
                self.ephemeral = self.ephemeral.wrapping_add(1);
                let mut eph = [0x42u8; 32];
                eph[0] = self.ephemeral;
                e.connect(now, eph);
            }
            Need::Anchor { keeper } => {
                let a = (self.anchor)(keeper);
                e.give_anchor(now, a);
            }
            Need::Batch(l) => {
                let b = self.journal.get((l - 1) as usize).map(|(s, b)| (s.as_str(), b.as_slice()));
                e.give_batch(now, l, b);
            }
            Need::Seed => match self.stream.as_mut() {
                None => {
                    let s = self.seed.as_ref().map(|(l, h, b)| (*l, *h, b.as_slice()));
                    e.give_seed(now, s);
                }
                Some(st) => {
                    st.announced += 1;
                    let s = self.seed.as_ref().map(|(l, h, b)| (*l, *h, b.len() as u64, sha2::Sha256::digest(b).into()));
                    e.give_seed_stream(now, s);
                }
            },
            Need::SeedData { lsn, offset, max } => {
                let st = self.stream.as_mut().expect("a streamed seed");
                let (l, _, bytes) = self.seed.as_ref().expect("a seed");
                assert_eq!(lsn, *l);
                assert!(max >= 1 && offset < bytes.len() as u64, "asked for {max} bytes at {offset} of {}", bytes.len());
                if st.gone_at.is_some_and(|g| offset >= g) {
                    st.gone_at = None;
                    e.give_seed_data(now, lsn, offset, None);
                    return;
                }
                let at = offset as usize;
                let n = max.min(st.piece.max(1)).min(bytes.len() - at);
                let mut piece = bytes[at..at + n].to_vec();
                if let Some(f) = st.flip_at.filter(|f| (at as u64..(at + n) as u64).contains(f)) {
                    piece[f as usize - at] ^= 1;
                    st.flip_at = None;
                }
                st.pieces += 1;
                e.give_seed_data(now, lsn, offset, Some(&piece));
            }
        }
    }
}

/// Moves bytes both ways; the socket is opened on `Out::Data` after a `Need::Connect`, closed
/// on `Out::Close`. Returns when `done(engine)` or after `budget` wall time.
struct Shuttle {
    addr: SocketAddr,
    sock: Option<TcpStream>,
    now: u64,
    /// Bytes from the keeper are held back (a stalled link).
    hold: bool,
    /// The largest piece of output written at once (the node's tunnel: 64 KiB `Repl` segments).
    piece: usize,
    /// Output bytes taken per turn at most (a slow tunnel).
    budget: usize,
    /// The most needs answered in one turn.
    needs_max: usize,
}

impl Shuttle {
    fn new(addr: SocketAddr) -> Shuttle {
        Shuttle { addr, sock: None, now: 1_000, hold: false, piece: usize::MAX, budget: usize::MAX, needs_max: 0 }
    }

    /// One round: needs, output to the socket, input from the socket.
    fn turn(&mut self, e: &mut Engine, o: &mut Owner) {
        let mut guard = 0;
        while let Some(n) = e.poll(self.now) {
            o.answer(e, self.now, n);
            guard += 1;
            assert!(guard < 10_000, "the engine keeps asking");
        }
        self.needs_max = self.needs_max.max(guard);
        let mut taken = 0usize;
        while taken < self.budget {
            let Some(out) = e.take_output(self.piece.min(self.budget - taken)) else { break };
            match out {
                Out::Data(d) => {
                    taken += d.len();
                    if self.sock.is_none() {
                        let s = TcpStream::connect(self.addr).unwrap();
                        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
                        s.set_nodelay(true).unwrap();
                        self.sock = Some(s);
                    }
                    if let Err(err) = self.sock.as_mut().unwrap().write_all(&d) {
                        eprintln!("write: {err}");
                        self.sock = None;
                        e.on_closed(self.now);
                    }
                }
                Out::Close => {
                    self.sock = None;
                }
            }
        }
        if self.hold {
            return;
        }
        if let Some(s) = self.sock.as_mut() {
            let mut buf = [0u8; 65536];
            match s.read(&mut buf) {
                Ok(0) => {
                    self.sock = None;
                    e.on_closed(self.now);
                }
                Ok(n) => e.on_bytes(self.now, &buf[..n]),
                Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => {
                    self.sock = None;
                    e.on_closed(self.now);
                }
            }
        }
    }

    fn run_until(&mut self, e: &mut Engine, o: &mut Owner, budget: Duration, done: impl Fn(&Engine) -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < budget {
            self.turn(e, o);
            if done(e) {
                return true;
            }
            self.now += 1; // a millisecond per turn, roughly
        }
        false
    }
}

fn batches(n: usize) -> Vec<(String, Vec<u8>)> {
    (1..=n).map(|i| ("sp".to_string(), format!("batch {i}\n").into_bytes())).collect()
}

#[test]
fn streams_and_acks() {
    let dir = tmp("acks");
    let k = Keeper::start(&dir);
    let mut e = Engine::new(config(), 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()), "{:?}", e.status());
    assert_eq!(e.connects(), 1);
    for (s, b) in batches(3) {
        assert!(e.has_room(b.len()));
        e.push(&s, &b);
    }
    assert_eq!(e.last(), 3);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 3), "acked {} {:?} {:?}", e.acked(), e.status(), e.last_error());
    assert_eq!(k.lsn(), 3);
    let (_, head) = chain::fold(batches(3).iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    assert_eq!(e.head(), head);
    assert_eq!(k.server.state(STREAM).unwrap().1, head);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Large KV batch: a batch of a 1 MiB KV value (and one of the node journal's largest record,
/// 2 093 008 bytes) reaches the keeper whole, through the node's tunnel in 64 KiB segments — a repl
/// frame is a byte stream of Noise records, so its size is the frame's (`MAX_BATCH` 16 MiB), not a
/// message's; the keeper's copy holds the same bytes under the same chain. Then the same batches
/// once more to a keeper that has none of them: the catch-up from the node's journal.
#[test]
fn a_one_mib_value_batch_reaches_the_keeper_whole() {
    let big = |n: usize, seed: u8| (0..n).map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed)).collect::<Vec<u8>>();
    let j: Vec<(String, Vec<u8>)> = vec![
        ("kv:7".into(), b"small".to_vec()),
        ("kv:7".into(), big((1 << 20) + 1536, 1)),
        ("kv:7".into(), big(2_093_008, 2)),
        ("kv:7".into(), big((1 << 20) + 1536, 3)),
    ];
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let on_disk = |dir: &PathBuf| -> Vec<(String, Vec<u8>)> { uno_repl::copy::records(&dir.join(STREAM)).unwrap().map(|r| (r.space, r.batch)).collect() };

    // live: pushed as the node commits them
    let dir = tmp("onemib");
    let k = Keeper::start(&dir);
    let mut e = Engine::new(config(), 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    sh.piece = 64 << 10;
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()), "{:?}", e.status());
    for (s, b) in &j {
        assert!(e.has_room(b.len()));
        e.push(s, b);
    }
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(30), |e| e.acked() == last), "acked {} {:?} {:?}", e.acked(), e.status(), e.last_error());
    assert_eq!(k.server.state(STREAM).unwrap(), (last, head));
    assert!(on_disk(&dir) == j, "the keeper's copy holds the batches as the node wrote them");
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);

    // caught up from the journal (Need::Batch: the node reads them back from its Storage PD)
    let dir = tmp("onemib-catchup");
    let k = Keeper::start(&dir);
    let mut e = Engine::new(config(), last, head);
    let mut o = Owner::full(j.clone());
    let mut sh = Shuttle::new(k.addr);
    sh.piece = 64 << 10;
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(30), |e| e.is_synced() && k.lsn() == last), "keeper {} {:?} {:?}", k.lsn(), e.status(), e.last_error());
    assert_eq!(k.server.state(STREAM).unwrap(), (last, head));
    assert!(on_disk(&dir) == j);
    assert_eq!(e.seeds(), 0);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reconnects_after_a_break_and_resends_from_the_window() {
    let dir = tmp("break");
    let k = Keeper::start(&dir);
    let mut e = Engine::new(config(), 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()));
    for (s, b) in batches(2) {
        e.push(&s, &b);
    }
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 2));
    // The tunnel breaks; two more batches arrive meanwhile and wait in the window.
    sh.sock = None;
    let dropped_at = sh.now;
    e.on_closed(sh.now);
    assert_eq!(*e.status(), Status::Connecting);
    assert!(!e.is_connected());
    for (s, b) in batches(4).into_iter().skip(2) {
        e.push(&s, &b);
    }
    assert_eq!(e.last(), 4);
    // No reconnect before the backoff.
    let before = e.connects();
    sh.turn(&mut e, &mut o);
    assert_eq!(e.connects(), before);
    assert_eq!(e.next_deadline(), Some(dropped_at + 100), "retry at the backoff");
    sh.now = dropped_at + 100;
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 4), "acked {} {:?} {:?}", e.acked(), e.status(), e.last_error());
    assert_eq!(e.connects(), 2);
    assert_eq!(k.lsn(), 4);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn catches_a_keeper_up_from_the_journal() {
    let dir = tmp("catchup");
    let k = Keeper::start(&dir);
    // The node journaled 5 batches before the keeper ever saw it (or the keeper lost its disk).
    let j = batches(5);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    let mut o = Owner::full(j.clone());
    let mut sh = Shuttle::new(k.addr);
    // (`acked` is 5 from the start: the window takes the journal as acknowledged until the keeper says otherwise.)
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced() && k.lsn() == 5), "keeper {} {:?} {:?}", k.lsn(), e.status(), e.last_error());
    assert_eq!(k.server.state(STREAM).unwrap().1, head);
    e.push("sp", b"batch 6\n");
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 6));
    assert_eq!(k.lsn(), 6);
    assert_eq!(e.seeds(), 0);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reseeds_a_keeper_behind_a_checkpoint() {
    let dir = tmp("reseed");
    let k = Keeper::start(&dir);
    // The node's journal was checkpointed at lsn 5: nothing before it can be re-read; the keeper is empty.
    let j = batches(5);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    let snapshot = b"the whole store as of lsn 5".to_vec();
    let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: Some((last, head, snapshot)), ephemeral: 0, stream: None };
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()), "{:?} {:?}", e.status(), e.last_error());
    assert_eq!(e.seeds(), 1);
    assert_eq!(k.lsn(), 5);
    assert_eq!(k.server.state(STREAM).unwrap().1, head);
    e.push("sp", b"batch 6\n");
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 6), "acked {} {:?}", e.acked(), e.last_error());
    assert_eq!(k.lsn(), 6);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_seed_available_is_final() {
    let dir = tmp("noseed");
    let k = Keeper::start(&dir);
    let j = batches(3);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: None, ephemeral: 0, stream: None };
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_failed()));
    assert!(matches!(e.status(), Status::Failed(s) if s.contains("no snapshot")), "{:?}", e.status());
    assert!(!e.has_room(10));
    assert_eq!(e.poll(sh.now), None);
    assert_eq!(e.next_deadline(), None);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_strangers_keeper_key_is_final() {
    let dir = tmp("stranger");
    let k = Keeper::start(&dir);
    let mut cfg = config();
    cfg.keeper_pub = NodeKey::from_seed(&[9; 32]).public();
    let mut e = Engine::new(cfg, 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()));
    e.push("sp", b"x");
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_failed()));
    assert!(matches!(e.status(), Status::Failed(s) if s.contains("keeper signature")), "{:?}", e.status());
    assert_eq!(e.acked(), 0);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pings_when_quiet_and_gives_up_a_dead_link() {
    let dir = tmp("ping");
    let k = Keeper::start(&dir);
    let mut e = Engine::new(config(), 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()));
    // Quiet for a read timeout: a ping goes out; the keeper's pong comes back and the link lives on.
    let dl = e.next_deadline().unwrap();
    assert!(dl > sh.now);
    sh.now = dl;
    sh.turn(&mut e, &mut o);
    assert!(e.is_connected());
    assert_eq!(e.next_deadline(), Some(dl + 2_000), "a second silence would end the link");
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(300) {
        sh.turn(&mut e, &mut o); // the pong arrives
    }
    // From here the keeper's bytes are held back. Had the pong not come, this silence would drop
    // the link; it only pings again.
    sh.hold = true;
    sh.now = dl + 2_000;
    sh.turn(&mut e, &mut o);
    assert!(e.is_connected(), "{:?}", e.last_error());
    // The ping stays unanswered: the link is dropped, a retry is scheduled.
    sh.now = e.next_deadline().unwrap();
    sh.turn(&mut e, &mut o);
    assert!(!e.is_connected(), "second silence: dropped");
    assert_eq!(*e.status(), Status::Connecting);
    assert!(e.last_error().unwrap().contains("stopped answering"));
    assert!(sh.sock.is_none(), "Out::Close reached the shuttle");
    sh.hold = false;
    sh.now = e.next_deadline().unwrap();
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()));
    assert_eq!(e.connects(), 2);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wrong_link_key_never_connects() {
    let dir = tmp("psk");
    let k = Keeper::start(&dir);
    let mut cfg = config();
    cfg.psk = [8; 32];
    cfg.read_timeout_ms = 50;
    let mut e = Engine::new(cfg, 0, GENESIS);
    let mut o = Owner::full(Vec::new());
    let mut sh = Shuttle::new(k.addr);
    // The keeper says nothing to a stranger's msg1 and drops the socket (or stays silent until our
    // handshake timeout); either way the engine never gets a session and keeps retrying.
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.connects() >= 3), "{:?} {:?}", e.status(), e.last_error());
    let err = e.last_error().unwrap();
    assert!(err.contains("handshake") || err.contains("closed"), "{err}");
    assert!(!e.is_synced());
    assert_eq!(*e.status(), Status::Connecting);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review 11.11, HIGH-1 (d): the seed handed to the engine in pieces (the node's guardian reads
/// the checkpoint back from its journal) reaches the keeper as the same SEED + SEEDDATA frames —
/// the same keeper code takes it — and the engine never holds more than a couple of pieces,
/// whatever the snapshot's size.
#[test]
fn a_streamed_seed_reaches_the_keeper_and_is_never_held_whole() {
    let dir = tmp("streamseed");
    let k = Keeper::start(&dir);
    let j = batches(5);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    // 5 MiB + a tail, not a multiple of anything
    let snapshot: Vec<u8> = (0..(5usize << 20) + 12_345).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3]).collect();
    let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: Some((last, head, snapshot.clone())), ephemeral: 0, stream: Some(StreamSeed { piece: 300_000, ..Default::default() }) };
    let mut sh = Shuttle::new(k.addr);
    sh.piece = 64 << 10; // the node's tunnel segment
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(30), |e| e.is_synced()), "{:?} {:?}", e.status(), e.last_error());
    let st = o.stream.as_ref().unwrap();
    assert_eq!((e.seeds(), st.announced), (1, 1));
    assert_eq!(st.pieces, snapshot.len().div_ceil(300_000) as u64);
    assert_eq!(k.lsn(), 5);
    assert_eq!(k.server.state(STREAM).unwrap().1, head);
    // what the keeper holds is the snapshot, byte for byte
    let files = uno_repl::copy::segments(&dir.join(STREAM)).unwrap();
    let seed = uno_repl::copy::seed_in(&files).unwrap().expect("the copy starts from the seed");
    assert_eq!(seed.lsn, 5);
    assert!(seed.snapshot == snapshot, "the keeper's seed is the snapshot");
    // the stream goes on after it
    e.push("sp", b"batch 6\n");
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.acked() == 6), "acked {} {:?}", e.acked(), e.last_error());
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine asks for a piece only while little output waits: through a tunnel that takes
/// 64 KiB a turn it asks for a piece now and then instead of pulling the whole snapshot into its
/// buffer at once.
#[test]
fn a_streamed_seed_waits_for_the_tunnel() {
    let dir = tmp("streamwait");
    let k = Keeper::start(&dir);
    let j = batches(2);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    let snapshot = vec![0xA5u8; 6 << 20];
    let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: Some((last, head, snapshot)), ephemeral: 0, stream: Some(StreamSeed { piece: 1 << 20, ..Default::default() }) };
    let mut sh = Shuttle::new(k.addr);
    sh.piece = 64 << 10;
    sh.budget = 64 << 10;
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(60), |e| e.is_synced()), "{:?} {:?}", e.status(), e.last_error());
    assert_eq!(k.lsn(), 2);
    assert_eq!(o.stream.as_ref().unwrap().pieces, 6);
    // Anchor, Seed and one or two pieces in the busiest turn; never the six at once
    assert!(sh.needs_max <= 4, "{} needs answered in one turn", sh.needs_max);
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The journal dropped the seed's checkpoint half way (two newer ones were written), or handed
/// back bytes that are not the snapshot signed: nothing final — the connection is dropped, the
/// keeper keeps what it had, and the next connection seeds again from the start.
#[test]
fn a_streamed_seed_that_is_gone_or_wrong_starts_over() {
    for wrong in [false, true] {
        let dir = tmp(if wrong { "streamwrong" } else { "streamgone" });
        let k = Keeper::start(&dir);
        let j = batches(4);
        let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
        let mut e = Engine::new(config(), last, head);
        let snapshot: Vec<u8> = (0..3_000_000usize).map(|i| (i % 251) as u8).collect();
        let st = StreamSeed { piece: 200_000, gone_at: (!wrong).then_some(1_000_000), flip_at: wrong.then_some(2_999_000), ..Default::default() };
        let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: Some((last, head, snapshot.clone())), ephemeral: 0, stream: Some(st) };
        let mut sh = Shuttle::new(k.addr);
        assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(30), |e| e.is_synced()), "wrong={wrong}: {:?} {:?}", e.status(), e.last_error());
        let st = o.stream.as_ref().unwrap();
        assert_eq!(st.announced, 2, "wrong={wrong}: the seed was started twice");
        assert_eq!(e.seeds(), 1, "wrong={wrong}: and confirmed once");
        assert!(e.connects() >= 2);
        assert_eq!(k.lsn(), 4);
        let files = uno_repl::copy::segments(&dir.join(STREAM)).unwrap();
        assert!(uno_repl::copy::seed_in(&files).unwrap().expect("seeded").snapshot == snapshot, "wrong={wrong}");
        assert_eq!(k.server.refused.load(Ordering::Relaxed), 0, "wrong={wrong}: the keeper refused nothing");
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// An empty snapshot streamed: SEED and one empty SEEDDATA, no piece asked for.
#[test]
fn an_empty_streamed_seed() {
    let dir = tmp("streamempty");
    let k = Keeper::start(&dir);
    let j = batches(1);
    let (last, head) = chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut e = Engine::new(config(), last, head);
    let mut o = Owner { journal: Vec::new(), anchor: Box::new(|_| None), seed: Some((last, head, Vec::new())), ephemeral: 0, stream: Some(StreamSeed { piece: 10, ..Default::default() }) };
    let mut sh = Shuttle::new(k.addr);
    assert!(sh.run_until(&mut e, &mut o, Duration::from_secs(5), |e| e.is_synced()), "{:?} {:?}", e.status(), e.last_error());
    assert_eq!((e.seeds(), o.stream.as_ref().unwrap().pieces, k.lsn()), (1, 0, 1));
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
