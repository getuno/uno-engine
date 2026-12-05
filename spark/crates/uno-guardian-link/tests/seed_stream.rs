// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Review 11.11, HIGH-1 (d): a keeper with nothing is seeded from the node's journal, not from a
//! copy of the view in the guardian's heap. The node's sink stack (`MemStore` → `ReplSink` →
//! `LinkSink` → Storage PD on a block device), the copy's engine, a real keeper over a socket:
//! the view is hashed while its checkpoint streams to the device and then read back from it a
//! frame at a time as the tunnel takes it, while batches and checkpoints go on.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use uno_guardian_core::{JournalRead, Lsn, SnapshotRead};
use uno_guardian_link::repl::{Checkpoints, Copy, Need, NodeKey, Out, SeedSnap, Status, space_of_batch};
use uno_repl::chain::Hash;
use uno_repl::copy as keeper_copy;
use uno_repl::recv::{self, Server};

const STREAM: &str = "node-a";

struct Keeper {
    server: Arc<Server>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    dir: std::path::PathBuf,
}

impl Keeper {
    /// The keeper of `common::copy()`'s stream: its PSK and keys.
    fn start(name: &str) -> Keeper {
        let dir = std::env::temp_dir().join(format!("uno-guardian-seed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = recv::Config::new([7; 32], NodeKey::from_seed(&[2; 32]), vec![NodeKey::from_seed(&[1; 32]).public()], dir.clone());
        cfg.quiet = std::env::var("E2E_LOUD").is_err();
        cfg.read_timeout = Duration::from_millis(500);
        let server = Server::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, st2) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
        Keeper { server, addr, stop, thread: Some(thread), dir }
    }
    /// Stops the keeper; returns the seed its copy starts with.
    fn stop(mut self) -> keeper_copy::Seed {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
        let files = keeper_copy::segments(&self.dir.join(STREAM)).unwrap();
        let seed = keeper_copy::seed_in(&files).unwrap().expect("the copy starts with a seed");
        let _ = std::fs::remove_dir_all(&self.dir);
        seed
    }
}

/// The data loop's part for the copy, by hand: the engine's needs answered from the store, its
/// output to the keeper's socket (64 KiB at a time, as `Repl` segments are), the keeper's bytes
/// back. One piece of a seed per turn, so that the test can act between two.
struct Tunnel {
    addr: SocketAddr,
    sock: Option<TcpStream>,
    now: u64,
    /// Seeds announced: `(lsn, total, digest)`.
    seeds: Vec<(Lsn, u64, Hash)>,
    pieces: u64,
    /// The largest piece read back.
    piece_max: usize,
    gone: u64,
}

impl Tunnel {
    fn new(addr: SocketAddr) -> Tunnel {
        Tunnel { addr, sock: None, now: 1_000, seeds: Vec::new(), pieces: 0, piece_max: 0, gone: 0 }
    }

    fn turn(&mut self, node: &Node, copy: &Arc<Copy>) {
        let now = self.now;
        for _ in 0..1024 {
            let Some(need) = copy.with_engine(|e| e.poll(now)).flatten() else { break };
            match need {
                Need::Connect => {
                    copy.with_engine(|e| e.connect(now, [0x42; 32]));
                }
                Need::Anchor { keeper } => {
                    let a = copy.anchor(keeper);
                    copy.with_engine(|e| e.give_anchor(now, a));
                }
                Need::Batch(l) => match node.read_batch(l) {
                    JournalRead::Found(b) => {
                        copy.with_engine(|e| e.give_batch(now, l, Some((&space_of_batch(&b), &b))));
                    }
                    _ => {
                        copy.with_engine(|e| e.give_batch(now, l, None));
                    }
                },
                Need::Seed => {
                    copy.want_seed();
                    node.checkpoint_now().unwrap().expect("something to checkpoint");
                    let (l, h, snap) = copy.take_seed().expect("the checkpoint left a seed");
                    let SeedSnap::Journal { total, digest } = snap else { panic!("the node's journal reads back: the seed is not held") };
                    self.seeds.push((l, total, digest));
                    copy.with_engine(|e| e.give_seed_stream(now, Some((l, h, total, digest))));
                }
                Need::SeedData { lsn, offset, max } => match node.read_seed(lsn, offset, max) {
                    SnapshotRead::Found { data, .. } if !data.is_empty() => {
                        self.pieces += 1;
                        self.piece_max = self.piece_max.max(data.len());
                        copy.with_engine(|e| e.give_seed_data(now, lsn, offset, Some(&data)));
                        break;
                    }
                    SnapshotRead::NotYet => break,
                    _ => {
                        self.gone += 1;
                        copy.with_engine(|e| e.give_seed_data(now, lsn, offset, None));
                        break;
                    }
                },
            }
        }
        while let Some(out) = copy.with_engine(|e| e.take_output(64 << 10)).flatten() {
            match out {
                Out::Data(d) => {
                    if self.sock.is_none() {
                        let s = TcpStream::connect(self.addr).unwrap();
                        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
                        s.set_nodelay(true).unwrap();
                        self.sock = Some(s);
                    }
                    if self.sock.as_mut().unwrap().write_all(&d).is_err() {
                        self.sock = None;
                        copy.with_engine(|e| e.on_closed(now));
                    }
                }
                Out::Close => self.sock = None,
            }
        }
        if let Some(s) = self.sock.as_mut() {
            let mut buf = [0u8; 65536];
            match s.read(&mut buf) {
                Ok(0) => {
                    self.sock = None;
                    copy.with_engine(|e| e.on_closed(now));
                }
                Ok(n) => {
                    copy.with_engine(|e| e.on_bytes(now, &buf[..n]));
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => {
                    self.sock = None;
                    copy.with_engine(|e| e.on_closed(now));
                }
            }
        }
        self.now += 20;
    }

    fn run_until(&mut self, node: &Node, copy: &Arc<Copy>, what: &str, done: impl Fn(&Tunnel) -> bool) {
        let t = Instant::now();
        while !done(self) {
            assert!(t.elapsed() < Duration::from_secs(20), "{what}: not in 20 s — {:?}, {} pieces, {} gone, seeds {:?}", copy.status(), self.pieces, self.gone, self.seeds.iter().map(|s| (s.0, s.1)).collect::<Vec<_>>());
            self.turn(node, copy);
        }
    }
}

/// A node with a view of ~2.4 MiB whose journal no longer reaches back to batch 1 (a checkpoint,
/// a restart), its copy started.
fn node_with_a_view(dev: &SharedDev) -> (Node, Arc<Copy>) {
    let (node, _) = boot(dev);
    fill(&node, 0, 300, 8, 1000);
    node.checkpoint().unwrap().unwrap();
    drop(node);
    let (node, copy) = boot(dev);
    copy.start().expect("the copy starts");
    (node, copy)
}

fn synced(copy: &Arc<Copy>) -> bool {
    copy.status() == Some(Status::Synced) && copy.acked() == copy.chain_head().0
}

#[test]
fn a_keeper_is_seeded_from_the_device_while_the_journal_goes_on() {
    let dev = device(64);
    let (node, copy) = node_with_a_view(&dev);
    let k = Keeper::start("device");
    let mut t = Tunnel::new(k.addr);
    t.run_until(&node, &copy, "a first piece", |t| t.pieces >= 1);
    let (upto, total, digest) = t.seeds[0];
    assert!(total > 2 << 20, "a view of {total} bytes");
    // Batches while the seed is on its way; then a checkpoint: the seed's is the previous one now,
    // still on the device.
    fill(&node, 1_000_000, 3, 2, 300);
    t.run_until(&node, &copy, "a second piece", |t| t.pieces >= 2);
    assert_eq!(node.checkpoint().unwrap(), Some(upto + 3));
    fill(&node, 2_000_000, 2, 2, 300);
    t.run_until(&node, &copy, "the keeper has it all", |_| synced(&copy));
    assert_eq!((t.seeds.len(), t.gone), (1, 0), "one seed, read to its end");
    assert!(t.pieces >= 4, "{} pieces of at most {} bytes", t.pieces, t.piece_max);
    assert!(t.piece_max <= 1 << 20, "a piece of {} bytes", t.piece_max);
    assert_eq!(copy.with_engine(|e| e.seeds()), Some(1));
    assert_eq!(k.server.state(STREAM).unwrap(), copy.chain_head());
    assert_eq!(copy.chain_head().0, upto + 5);
    let seed = k.stop();
    assert_eq!((seed.lsn, seed.total, seed.digest), (upto, total, digest));
    assert_eq!(sha256(&seed.snapshot), digest, "the keeper holds the view as checkpointed");
}

#[test]
fn a_seed_overtaken_by_two_checkpoints_starts_over_from_a_new_one() {
    let dev = device(64);
    let (node, copy) = node_with_a_view(&dev);
    let k = Keeper::start("overtaken");
    let mut t = Tunnel::new(k.addr);
    t.run_until(&node, &copy, "a first piece", |t| t.pieces >= 1);
    let first = t.seeds[0];
    // Two checkpoints while the seed is on its way: the journal lets go of the seed's.
    for i in 0..2 {
        fill(&node, 1_000_000 + i * 100, 2, 2, 300);
        node.checkpoint().unwrap().unwrap();
    }
    t.run_until(&node, &copy, "the keeper has it all", |_| synced(&copy));
    assert_eq!((t.seeds.len(), t.gone), (2, 1), "the seed started over once");
    let (upto, total, digest) = t.seeds[1];
    assert_eq!(upto, first.0 + 4);
    assert_eq!(copy.failed(), None);
    assert_eq!(copy.with_engine(|e| e.seeds()), Some(1), "one seed reached the keeper");
    assert_eq!(k.server.state(STREAM).unwrap(), copy.chain_head());
    let seed = k.stop();
    assert_eq!((seed.lsn, seed.total, seed.digest), (upto, total, digest));
    assert_eq!(sha256(&seed.snapshot), digest);
}
