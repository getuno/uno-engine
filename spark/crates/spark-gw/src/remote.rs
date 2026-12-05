// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Talking to a cell system that is not in this process: a seL4 machine in QEMU, or the native
//! `spark-cell-sim`, both over one TCP byte stream of `spark-proto` frames (docs/S1D_E2E.md §4).
//!
//! The gateway stays the trusted side exactly as for the in-process cell: it runs no guest code,
//! executes every host call itself through the same [`GwIo`], stamps identity (the invocation id it
//! issued), and holds every secret. The cell system gets only a signed artifact, a read-only bundle
//! and, per invocation, a request plus answers to the host calls it asks for.
//!
//! The link is one of three (`--cell remote <addr>`):
//! * `link:HOST:PORT` — a seL4 machine on the network (docs/NET_PHASE2.md): TCP to the broker PD
//!   under the `spark-link` channel (Noise KK with the gateway's key in `SPARK_LINK_STATIC` and the
//!   node's public key in `SPARK_LINK_NODE_PUB`, and/or the older NNpsk0 with the shared key file in
//!   `SPARK_LINK_KEY` — docs/CONTROL_CHANNEL.md §3.4). This is the only
//!   kind that is reconnected: after a drop, a restart of the broker or a reboot of the machine the
//!   gateway connects again (backoff 0.2 … 5 s), uploads what the machine no longer has and
//!   registers its deploys again. For the cell system a session is a world of its own — it forgets
//!   every deploy when one ends — so the gateway is the one that remembers. An invocation that was
//!   running when the link went is not repeated: its caller gets `unavailable`.
//! * `unix:/path` — the emulator's serial line.
//! * `HOST:PORT` — plain TCP, the native `spark-cell-sim` on this machine.
//!
//! Connections: one. On a link without streams deploys, artifact uploads and invocations share it
//! one exchange at a time, under the link's lock. On the control channel with streams
//! (docs/CONTROL_CHANNEL.md §5: a `link:` node whose image has them; `SPARK_LINK_STREAMS=0` turns
//! the offer off) every exchange has a stream of its own and a number the gateway gives it — the
//! id of every frame on that stream, which the node writes into its answers: an upload, a deploy,
//! a usage pull and invocations are on the wire together, and the lock is held only to look at the
//! link's state, never while the node works. The node still runs one invocation at a time; what
//! waits, waits there, in the order it arrived. Admission (the meter) still enforces the tariff's
//! concurrency.
//!
//! Two ways to keep a reconnectable link: inline (`connect`: the request that finds the link down
//! reconnects, the CLI gateway and the suites) and in the background (`connect_background`: a
//! front's thread reconnects, requests meanwhile are refused at once — spark-serve).

use crate::exec::GwIo;
use spark_core::host::{Finished, HostIo};
use spark_link::chan::{self, Chan};
use spark_link::client::Client;
use spark_link::mux::{self, service};
use spark_proto::io::{read_frame, write_frame};
use spark_proto::{ArtifactKind, Frame, Outcome, Trace};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use std::time::Instant;

/// Reconciliation with a node that keeps what it holds across sessions (docs/CONTROL_CHANNEL.md §7).
mod recon;

const CHUNK: usize = 256 << 10;

/// What a deploy on the remote system looks like to the gateway.
#[derive(Clone, Copy)]
pub struct RemoteDeploy {
    pub id: u64,
    pub component: bool,
}

/// Everything the remote invocation produced, shaped like the in-process [`Finished`] plus the
/// logs (which the cell sends as frames) and the trusted-side trace.
pub struct RemoteDone {
    pub fin: Finished,
    pub logs: Vec<(u8, String)>,
    pub trace: Option<Trace>,
    pub runtime_init_us: u64,
    pub heap_bytes: u64,
}

/// An invocation slower than SLOW_CALL in all (the link's lock plus the exchange) leaves one line —
/// at most one a second — with where its time went: frames and timings only, no request data.
const SLOW_CALL: Duration = Duration::from_millis(200);
static SLOW_CALLS: AtomicU64 = AtomicU64::new(0);
/// Invocations slower than SLOW_CALL since start (the cell stats log, spark-serve).
pub fn slow_calls() -> u64 {
    SLOW_CALLS.load(Ordering::Relaxed)
}
fn slow_call(deploy: u64, waited: Duration, exchange: Duration, steps: &[(&'static str, u64, u64)], trace: Option<&Trace>) {
    static LAST_S: AtomicU64 = AtomicU64::new(0);
    if waited + exchange < SLOW_CALL {
        return;
    }
    SLOW_CALLS.fetch_add(1, Ordering::Relaxed);
    let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if LAST_S.swap(now_s, Ordering::Relaxed) == now_s {
        return;
    }
    let mut line = format!(
        "[spark-gw] slow call (deploy {deploy}): {} ms = lock {} ms + exchange {} ms;",
        (waited + exchange).as_millis(),
        waited.as_millis(),
        exchange.as_millis()
    );
    for (what, at, served) in steps {
        line.push_str(&format!(" {what} at {} ms", at / 1000));
        if *served > 0 {
            line.push_str(&format!(" (served in {} ms)", served / 1000));
        }
        line.push(',');
    }
    line.push_str(&format!(" done at {} ms", exchange.as_millis()));
    if let Some(t) = trace {
        line.push_str(&format!(
            "; cell system: dispatch {} ms (acquire {} ms{}), in the cell {} ms, {} host calls {} ms as the broker sees them",
            t.dispatch_us / 1000,
            t.acquire_us / 1000,
            if t.cold { ", cold" } else { "" },
            t.in_cell_us / 1000,
            t.hostcalls,
            t.hostcall_broker_us / 1000
        ));
    }
    eprintln!("{line}");
}

/// A deploy as the gateway registered it: enough to register it again on a new session.
#[derive(Clone)]
struct DeployRec {
    tenant: u64,
    /// The app's name and its signed manifest (docs/ARTIFACT_SIGNING.md): sent with the deploy and
    /// with every artifact the manifest names.
    app: Vec<u8>,
    signed: Arc<[u8]>,
    code: [u8; 32],
    bundle: Option<[u8; 32]>,
    mem_bytes: u64,
    max_cells: u32,
    warm_max: u32,
    idle_ms: u32,
    /// How the node's own HTTPS entry serves it (docs/EDGE_CELLS.md phase 1b): sent after the
    /// deploy on every session of a system that says `caps=edge`. None: not served there.
    edge: Option<EdgeRec>,
}

/// [`Frame::EdgePolicy`] of one deploy, less the clock (read when it is sent).
#[derive(Clone)]
pub struct EdgeRec {
    pub serve: bool,
    pub limits: spark_proto::InvokeLimits,
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    /// The app's secrets, for a system that holds them itself (`caps=seal`, docs/SECRETS_NODE.md):
    /// sealed to the node's key on every send. None: it has none.
    pub secrets: Option<crate::secrets::Secrets>,
}

/// [`Frame::EdgeKv`] of one account (GAPS D1): the plan's KV sizes and operations a request, and the
/// gateway's lease of its monthly KV quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeKvGrant {
    pub bytes: u64,
    pub value_max: u64,
    pub ops_per_call: u32,
    pub reads: u64,
    pub writes: u64,
}

/// Where and with what key a system is reached again: a `link:` system (key), or — in the
/// background mode only ([`RemoteCells::connect_background`]) — the native model over plain TCP
/// (no key; every new connection counts as a new boot).
#[derive(Clone)]
struct Target {
    addr: String,
    /// The link's keys (`link:`); `None`: plain TCP with the preamble.
    dial: Option<Arc<spark_link::dial::Dial>>,
    dead_after: Duration,
    /// Offer the node streams (`link:` only). A node from before them answers as it always did.
    streams: bool,
}

struct Conn {
    link: Option<Link>,
    /// `link:` only: this link can be opened again.
    target: Option<Target>,
    /// The machine's boot id from the handshake: a different one means its artifacts are gone.
    boot_id: [u8; 8],
    /// Artifacts staged on the machine in this boot.
    uploaded: HashSet<[u8; 32]>,
    /// The system answers `ArtifactOffer` (its `Hello` says `caps=offer`): ask before uploading.
    offer: bool,
    /// The system has its own HTTPS entry (`caps=edge`): it takes `EdgePolicy`.
    edge: bool,
    /// The system holds the apps' secrets (`caps=seal`): it takes `EdgeSecrets`.
    seal: bool,
    /// The node's secrets key in this session (`EdgeSealKey`); None — not asked, or not made yet.
    seal_pk: Option<[u8; 32]>,
    /// When [`RemoteCells::edge_seal_refresh`] asks again, and how long it waits after the next
    /// answer without a key (doubling from [`SEAL_ASK_FIRST`] to [`SEAL_ASK_MAX`]; a new session
    /// starts over).
    seal_ask_at: Instant,
    seal_ask_wait: Duration,
    /// The system keeps and fires its apps' timers itself (`caps=timers`, docs/TIMERS_NODE.md):
    /// it takes `EdgePlan`, `TimersApi` and `TimersImport`. Kept from the last `Hello` while the
    /// link is down: the timers are still the node's then, not this gateway's.
    timers: bool,
    /// It answers which apps to load before their timers (`caps=timers-due`, `spark_proto::CAP_TIMERS_DUE`).
    timers_due: bool,
    /// The apps' KV at the entry is the node's (`caps=kv`, GAPS D1): it takes `EdgeKv` and
    /// answers `EdgeKvUsage`.
    kv: bool,
    /// Its entry answers 503 for the apps this gateway's owner brings back after a reboot
    /// (`caps=coming`, docs/CONTROL_CHANNEL.md §12): it takes `EdgeComing`, answers `EdgeComingAsk`.
    coming: bool,
    /// The last `EdgeKv` per account (bytes, value_max, ops a request, reads, writes), sent again at
    /// the start of every session.
    kv_grants: BTreeMap<u64, EdgeKvGrant>,
    /// The plan per account for the node's timers (`EdgePlan`: Free or not), sent again at the
    /// start of every session.
    plans: BTreeMap<u64, bool>,
    /// The last grant per account at the node's entry (`EdgeGrant`: rps, calls; docs/EDGE_CELLS.md,
    /// limits): sent again at the start of every session, so a rebooted node does not refuse the
    /// account's requests until the gateway's next sync.
    grants: BTreeMap<u64, (u32, u64)>,
    /// Uploads an offer made unnecessary, and bytes not sent thereby (`/healthz`, the report).
    offers_hit: u64,
    offer_bytes_saved: u64,
    deploys: BTreeMap<u64, DeployRec>,
    /// Code and bundles of the registered deploys (kept only for a link that can be reopened).
    blobs: HashMap<[u8; 32], (ArtifactKind, Arc<Vec<u8>>)>,
    /// The deploys being registered right now (not yet in `deploys`), by their number. More than
    /// one only on a session with streams, where a deploy is made outside the lock.
    making: BTreeMap<u64, DeployRec>,
    /// Counts the sessions installed: what an exchange made outside the lock compares before it
    /// writes its result back (or its failure: another session's is not this one's).
    epoch: u64,
    last_io: Instant,
    retry_at: Instant,
    backoff: Duration,
    down_why: String,
    /// Mirrors `link.is_some()` for readers that must not wait for the lock (the fast refusal).
    up: Arc<AtomicBool>,
    /// Keep the bytes of registered deploys, to upload them again after the machine rebooted.
    /// Off in the background mode: there a reboot drops the deploys (their owner deploys them
    /// again from its own storage, on their next call) and the gateway holds no copies.
    keep_blobs: bool,
    /// Bumped whenever deploys were dropped here because the machine no longer has them.
    generation: Arc<AtomicU64>,
    /// The gateway's own deploys on the system (DATA_LINK.md §5.2 (6): `fnd-oprun` under
    /// `OPRUN_DEPLOY`, the module the guardian PD's custom ops run in). Registered on every
    /// session, after the apps' deploys; their bytes are kept whatever the mode — nobody else
    /// would deploy them again after a reboot.
    system_deploys: Vec<(u64, DeployRec)>,
    system_blobs: HashMap<[u8; 32], (ArtifactKind, Arc<Vec<u8>>)>,
    /// Why the last registration of a system deploy failed (`None`: all registered, or none asked).
    system_down: Option<String>,
    /// The reconciliation of this session with a node that keeps what it holds (`caps=keep`).
    recon: recon::Recon,
}

/// Bytes of the `CellIn::Invoke` the node's broker makes of this request for a cell (postcard,
/// spark_proto::cell): what it measures against the mailbox, `spark_bmsg::CELL_MSG_MAX`. Counted,
/// not encoded: a body of a megabyte is not copied to learn its size.
pub fn invoke_len(limits: &spark_proto::InvokeLimits, req: &spark_core::host::Request) -> usize {
    fn varint(n: u64) -> usize {
        (64 - (n | 1).leading_zeros() as usize).div_ceil(7)
    }
    fn bytes(n: usize) -> usize {
        varint(n as u64) + n
    }
    let env: usize = req.env.iter().map(|(k, v)| bytes(k.len()) + bytes(v.len())).sum();
    1 + varint(limits.cpu_us) + varint(limits.wall_us) + varint(limits.mem_bytes)
        + req.seed.len()
        + varint(req.realtime_ns)
        + varint(req.env.len() as u64) + env
        + bytes(req.head.len())
        + bytes(req.body.len())
}

pub struct RemoteCells {
    /// One byte stream to the system. A seL4 machine serves a single session, so deploys and
    /// invocations share it, serialized by this mutex; admission (the meter) still enforces the
    /// tariff's concurrency. The native sim accepts it the same way.
    conn: Mutex<Conn>,
    next_deploy: AtomicU64,
    next_inv: AtomicU64,
    /// Times the link was established (1: never reconnected).
    connects: AtomicU64,
    /// The system's `Hello` label (empty until the first connection in the background mode).
    system: Mutex<String>,
    pub max_cells: u32,
    /// Background mode: requests never (re)connect themselves — a link that is down refuses at
    /// once — and [`RemoteCells::maintain`], run by the owner's thread, keeps the link.
    background: bool,
    up: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    /// One reconnect at a time (`maintain` from more than one thread).
    reopening: AtomicBool,
    /// A session with streams: one upload at a time from this gateway. The node takes one at a
    /// time anyway; and the deploy that waited asks again whether its artifact is there by now
    /// (two deploys of one runtime send it once).
    uploading: Mutex<()>,
    /// One [`RemoteCells::set_system_deploy`] at a time: it registers outside the link's lock, and
    /// a second one of the same deploy must not be overtaken by the first (review 11.11, LOW-6).
    system_turn: Mutex<()>,
    /// The owner brings every app back after the node's reboot and says which
    /// ([`RemoteCells::edge_coming`]): the first frames of a session on a new boot tell the node
    /// that every miss at its entry is coming until the owner's list (docs/CONTROL_CHANNEL.md §12).
    coming_on: AtomicBool,
    /// Sessions on a boot of the system not seen before (this process's first one too).
    boots: AtomicU64,
    /// The node's capabilities as the last `Hello` gave them ([`Caps`]), read without the link's
    /// lock: the front's timers loop asks every second and would wait behind an exchange made
    /// under the lock (review 11.11).
    caps: AtomicU8,
}

/// Bits of [`RemoteCells::caps`]: as [`Conn`]'s flags of the same names.
struct Caps;
impl Caps {
    const EDGE: u8 = 1;
    const KV: u8 = 2;
    const TIMERS: u8 = 4;
    const TIMERS_DUE: u8 = 8;
    const COMING: u8 = 16;

    fn of(c: &Conn) -> u8 {
        (c.edge as u8 * Caps::EDGE) | (c.kv as u8 * Caps::KV) | (c.timers as u8 * Caps::TIMERS) | ((c.timers && c.timers_due) as u8 * Caps::TIMERS_DUE) | (c.coming as u8 * Caps::COMING)
    }
}

/// What the owner of a remote cell system sees of its link (`Gateway::link_status`).
#[derive(Clone, Debug, Default)]
pub struct LinkStatus {
    pub up: bool,
    /// Changes when the gateway dropped deploys because the machine lost them (a reboot, or a
    /// registration refused after a reconnect): every deploy made before must be made again.
    pub generation: u64,
    /// Times the link was established (0: never yet).
    pub connects: u64,
    pub system: String,
    /// Why it is down (or went down last).
    pub down_why: String,
    /// Uploads skipped because the machine had the artifact (`ArtifactOffer`), and their bytes.
    pub offers_hit: u64,
    pub offer_bytes_saved: u64,
}

/// The byte stream to a cell system: the authenticated channel to a machine on the network
/// (`link:host:port`), TCP (`host:port`, the native sim) or a Unix domain socket (`unix:/path`, the
/// QEMU serial line). The emulator link uses a private Unix socket: a TCP port on localhost can be
/// grabbed first by any local process that probes ports, and the system's one-time preamble + Hello
/// would then go to that process instead of the gateway.
pub enum Link {
    Tcp(TcpStream),
    Unix(UnixStream),
    Secure(Box<Client<TcpStream>>),
    /// The control channel with streams: no byte stream of its own — every exchange opens one
    /// ([`Sess`]), settings go down the session's one stream of them ([`Streams::tell`]).
    Streams(Box<Streams>),
}

/// Invocations in flight on one session with streams, at most. The node runs one at a time: the
/// rest wait there, in the order they came, their requests already across. More would only hold
/// more requests in the node's memory; and the streams of a session (16 from this end) must leave
/// room for the short exchanges.
const INVOKE_STREAMS: usize = 8;

/// Short exchanges (`CALL`: the timers API, usage, keys…) in flight on one session at most (review
/// 11.11): with [`INVOKE_STREAMS`] and the stream of settings they leave a stream of the 16 for
/// uploads, and a burst of them never takes the streams the clients' invocations need.
const CALL_STREAMS: usize = 6;

/// A counting gate: so many holders at a time ([`INVOKE_STREAMS`], [`CALL_STREAMS`]).
struct Slots {
    free: Mutex<usize>,
    cv: Condvar,
}
struct Slot(Arc<Slots>);
impl Slots {
    fn new(n: usize) -> Arc<Slots> {
        Arc::new(Slots { free: Mutex::new(n), cv: Condvar::new() })
    }

    fn take(self: &Arc<Slots>) -> Slot {
        let mut free = self.free.lock().unwrap();
        while *free == 0 {
            free = self.cv.wait(free).unwrap();
        }
        *free -= 1;
        Slot(self.clone())
    }

    /// [`Slots::take`], waiting `wait` at most.
    fn take_within(self: &Arc<Slots>, wait: Duration) -> io::Result<Slot> {
        let by = Instant::now() + wait;
        let mut free = self.free.lock().unwrap();
        while *free == 0 {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "every stream for short exchanges of the session is busy"));
            }
            free = self.cv.wait_timeout(free, left).unwrap().0;
        }
        *free -= 1;
        Ok(Slot(self.clone()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap() += 1;
        self.0.cv.notify_one();
    }
}

/// What was said on the stream of settings of a session with streams and is not on the wire yet.
///
/// Saying a setting never waits for the node: the frame is queued here and a thread of the
/// session writes the queue to the stream. So a node that takes its settings slowly (it reads
/// them between invocations, and holds 2 MiB of them at most) holds up nobody under the link's
/// lock, and is not taken for a lost link. What keeps the order — a setting, then the exchange
/// that relies on it — is the exchange: it starts when the settings said before it are on the
/// wire ([`Sess::settle`]).
struct Settings {
    q: Mutex<Told>,
    cv: Condvar,
}

#[derive(Default)]
struct Told {
    frames: VecDeque<Vec<u8>>,
    /// Bytes said and not yet taken by the stream.
    bytes: usize,
    /// Frames said so far, and how many of them are on the wire.
    said: u64,
    sent: u64,
    /// Why no more can be said: the stream, or the session, is over.
    dead: Option<(io::ErrorKind, String)>,
    /// The link's end of the session is gone: the writer stops.
    closed: bool,
    /// An exchange waited [`SETTLE_WAIT`] for the settings before it and went ahead of them;
    /// until the node takes some again, the next ones do not wait.
    stuck: bool,
}

/// How long an exchange waits for the settings said before it to be on the wire. The node reads
/// settings ahead of their turn, so this is reached only when it has 2 MiB of them waiting
/// behind one long invocation — and then the exchange would wait behind that invocation anyway.
const SETTLE_WAIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });
/// Settings said and not on the wire, at most. More than this (with the node's own 2 MiB and the
/// stream's window in front of it) is a node that takes no settings at all: the session is given up.
const SETTINGS_BACKLOG_MAX: usize = 8 << 20;
/// How long an answer on a stream of a short exchange or an upload may take to begin (and each
/// further piece of it to come). The node answers between invocations, so behind a queue of
/// long ones an answer takes minutes; a frame the node does not answer at all (one it does not
/// know) must not hold a thread — and the session's mark of being busy — for good.
const ANSWER_WAIT: Duration = Duration::from_secs(300);

impl Settings {
    fn new() -> Arc<Settings> {
        Arc::new(Settings { q: Mutex::new(Told::default()), cv: Condvar::new() })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Told> {
        self.q.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue one encoded frame. `Err`: the stream of settings is over, or the node takes none.
    fn say(&self, frame: Vec<u8>) -> io::Result<()> {
        let mut q = self.lock();
        if let Some((kind, why)) = &q.dead {
            return Err(io::Error::new(*kind, why.clone()));
        }
        if q.bytes + frame.len() > SETTINGS_BACKLOG_MAX {
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("the cell system takes no settings ({} bytes of them wait)", q.bytes)));
        }
        q.bytes += frame.len();
        q.said += 1;
        q.frames.push_back(frame);
        drop(q);
        self.cv.notify_all();
        Ok(())
    }

    fn close(&self) {
        self.lock().closed = true;
        self.cv.notify_all();
    }

    /// The session's thread for its settings: the queue, to the stream, in order. Ends with the
    /// stream (the node reset it, the session is over) or when the link lets the session go.
    fn write(&self, mut s: chan::Stream) {
        // Short waits: each is a look at whether the session has been let go.
        s.set_write_timeout(Some(Duration::from_millis(500)));
        let mut written = 0u64;
        let r: io::Result<()> = (|| loop {
            let next = {
                let mut q = self.lock();
                loop {
                    if q.closed {
                        return Ok(());
                    }
                    if !q.frames.is_empty() || q.sent < written {
                        break q.frames.pop_front();
                    }
                    q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner());
                }
            };
            let Some(frame) = next else {
                // Nothing more is waiting: what was written is to be on the wire.
                match s.flush() {
                    Ok(()) => {
                        let mut q = self.lock();
                        (q.sent, q.stuck) = (written, false);
                        drop(q);
                        self.cv.notify_all();
                    }
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                    Err(e) => return Err(e),
                }
                continue;
            };
            let mut off = 0;
            while off < frame.len() {
                match s.write(&frame[off..]) {
                    Ok(n) => off += n,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        if self.lock().closed {
                            return Ok(());
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            written += 1;
            self.lock().bytes -= frame.len();
        })();
        if let Err(e) = r {
            self.lock().dead = Some((e.kind(), format!("the stream of settings: {e}")));
            self.cv.notify_all();
        }
    }
}

/// A session with streams as an exchange uses it: cheap to clone, and used outside the link's
/// lock — whoever waits for the node holds nobody else up.
#[derive(Clone)]
struct Sess {
    chan: Chan,
    settings: Arc<Settings>,
    /// [`ANSWER_WAIT`] (shorter in a test).
    answer_wait: Duration,
    /// The numbers of this session's exchanges: the id of every frame of one stream, and of the
    /// node's answers on it. Never 0 (the id of the node's own frames).
    ids: Arc<AtomicU64>,
    slots: Arc<Slots>,
    /// [`CALL_STREAMS`] of them for short exchanges.
    calls: Arc<Slots>,
    /// Exchanges in flight outside the lock: while there are any the session is not probed (a
    /// node at work may be silent for longer than an idle one; the session's own watch decides).
    busy: Arc<AtomicU64>,
}

/// One exchange in flight (see [`Sess::busy`]).
struct Busy(Arc<AtomicU64>);
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Sess {
    fn new(chan: Chan) -> Sess {
        Sess { chan, settings: Settings::new(), answer_wait: ANSWER_WAIT, ids: Arc::new(AtomicU64::new(1)), slots: Slots::new(INVOKE_STREAMS), calls: Slots::new(CALL_STREAMS), busy: Arc::new(AtomicU64::new(0)) }
    }

    fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    fn busy(&self) -> Busy {
        self.busy.fetch_add(1, Ordering::AcqRel);
        Busy(self.busy.clone())
    }

    /// The settings said before now are on the wire before the exchange that starts now: a
    /// stream opened earlier would have its first frame ahead of them, and the node takes frames
    /// in the order of the wire. Waits [`SETTLE_WAIT`] at most (see there).
    fn settle(&self) {
        let set = &self.settings;
        let mut q = set.lock();
        let (upto, by) = (q.said, Instant::now() + SETTLE_WAIT);
        while q.sent < upto && q.dead.is_none() && !q.stuck {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                q.stuck = true;
                eprintln!(
                    "[spark-gw] the cell system has not taken its settings for {} s ({} of them, {} bytes, wait): requests go ahead of them until it does",
                    SETTLE_WAIT.as_secs(),
                    q.said - q.sent,
                    q.bytes
                );
                break;
            }
            q = set.cv.wait_timeout(q, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// A short exchange: `frames` on a stream of their own, the gateway's end of it, one frame back.
    /// Waits for its turn ([`CALL_STREAMS`]) as long as for an answer, and [`LINK_WRITE`] at most
    /// for the stream (there is one: the turns, the invocations' and the settings' leave one for
    /// uploads); either over — this exchange fails, the session goes on ([`Sess::fail`]).
    ///
    /// An `Invoke` first (only [`RemoteCells::dev_exchange`] sends one here: the signing checks'
    /// look for a deploy the cell system must not have) goes on a stream of the invocation service,
    /// as every invocation does: the node gives up a short exchange's stream that carries one
    /// (spark-bmsg `bridge/streams.rs`), and that look would see every deploy as there. Its
    /// gateway's end comes after the first answer (the end of an invocation's stream before its
    /// `Done` gives the invocation up).
    fn call(&self, frames: &[Frame]) -> io::Result<Frame> {
        let _busy = self.busy();
        let _turn = self.calls.take_within(self.answer_wait)?;
        self.settle();
        let id = self.next_id();
        let invoke = matches!(frames.first(), Some(Frame::Invoke { .. }));
        let mut s = self.chan.open(if invoke { service::INVOKE } else { service::CALL }, false, Some(LINK_WRITE))?;
        s.set_read_timeout(Some(self.answer_wait));
        for f in frames {
            write_frame(&mut s, id, f)?;
        }
        if !invoke {
            s.finish()?;
        }
        let a = answer(&mut s, id);
        if invoke {
            let _ = s.finish();
        }
        a
    }

    /// Why an exchange on a stream failed: with the session (it is over: the link is lost), or by
    /// itself (the node gave this stream up; the session and every other exchange go on).
    fn fail(&self, e: io::Error) -> Fail {
        if self.chan.down().is_some() { Fail::Link(e) } else { Fail::App(format!("the cell system gave the exchange up: {e}")) }
    }

    /// Stage one artifact over a stream of its own (`BULK`: its chunks go behind the short
    /// exchanges on the wire, and the node hands them to its manager between other work).
    /// `Ok(true)`: the machine had it already (its answer to the offer).
    fn upload(&self, offer: bool, hash: [u8; 32], kind: ArtifactKind, bytes: &[u8], signed: &[u8]) -> Result<bool, Fail> {
        let _busy = self.busy();
        self.settle();
        let id = self.next_id();
        let io = |e: io::Error| self.fail(e);
        let mut s = self.chan.open(service::BULK, true, None).map_err(io)?;
        s.set_read_timeout(Some(self.answer_wait));
        if offer {
            write_frame(&mut s, id, &Frame::ArtifactOffer { hash, len: bytes.len() as u64, kind, sig: signed.to_vec() }).map_err(io)?;
            match answer(&mut s, id).map_err(io)? {
                Frame::ArtifactStored { error: None, .. } => {
                    let _ = s.finish();
                    return Ok(true);
                }
                Frame::ArtifactStored { error: Some(e), .. } => {
                    let _ = s.finish();
                    return Err(Fail::App(String::from_utf8_lossy(&e).into_owned()));
                }
                Frame::ArtifactWanted { .. } => {}
                f => return Err(out_of_step(format!("expected ArtifactStored or ArtifactWanted, got {f:?}"))),
            }
        }
        write_frame(&mut s, id, &Frame::Artifact { hash, len: bytes.len() as u64, kind, sig: signed.to_vec() }).map_err(io)?;
        for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
            write_frame(&mut s, id, &Frame::ArtifactChunk { hash, offset: (i * CHUNK) as u64, data: chunk.to_vec() }).map_err(io)?;
        }
        s.finish().map_err(io)?;
        match answer(&mut s, id).map_err(io)? {
            Frame::ArtifactStored { error: None, .. } => Ok(false),
            Frame::ArtifactStored { error: Some(e), .. } => Err(Fail::App(String::from_utf8_lossy(&e).into_owned())),
            f => Err(out_of_step(format!("expected ArtifactStored, got {f:?}"))),
        }
    }
}

/// The one frame that answers exchange `id` on its stream.
fn answer(s: &mut chan::Stream, id: u64) -> io::Result<Frame> {
    let (fid, f) = read_frame(s)?;
    if fid != id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("an answer numbered {fid} on the stream of exchange {id}")));
    }
    Ok(f)
}

/// The gateway's end of a session with streams, under the link's lock.
pub struct Streams {
    sess: Sess,
    /// The number the frames of the stream of settings carry, once that stream is open: the
    /// frames that have no answer (`EdgePolicy`, `EdgeGrant`, `Undeploy`, …) go on one stream for
    /// the session's life, and the node takes them in the order they were said ([`Settings`]).
    config: Option<u64>,
    dead_after: Duration,
    /// What the node says by itself on the stream it opens, after its greeting (`recon.rs`).
    reports: Arc<recon::Inbox>,
}

impl Drop for Streams {
    fn drop(&mut self) {
        self.sess.settings.close();
    }
}

impl Streams {
    /// The node's greeting: the first frame on the stream the node opens itself.
    fn hello(&mut self) -> io::Result<(String, u32)> {
        let by = Instant::now() + LINK_CONNECT.max(self.dead_after);
        loop {
            let left = by.saturating_duration_since(Instant::now());
            let Some(mut s) = self.sess.chan.accept(Some(left))? else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no greeting from the cell system"));
            };
            if s.service() != service::REPORT {
                s.reset(mux::RESET_REFUSED);
                continue;
            }
            s.set_read_timeout(Some(left));
            return match read_frame(&mut s)? {
                (_, Frame::Hello { system, max_cells }) => {
                    // The stream is the node's for what it says of itself for as long as the
                    // session lives: its reports, to a gateway that asked for them (`recon.rs`).
                    // Whatever comes is read — a stream nobody reads fills, and the node's
                    // answers to everybody wait behind the frame that does not fit.
                    s.set_read_timeout(None);
                    let inbox = self.reports.clone();
                    let _ = std::thread::Builder::new().name("spark-link-report".into()).spawn(move || inbox.read(s));
                    self.config()?;
                    Ok((String::from_utf8_lossy(&system).into_owned(), max_cells))
                }
                (_, f) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("expected Hello, got {f:?}"))),
            };
        }
    }

    /// A frame that has no answer, on the stream of settings. It is said under the link's lock
    /// and never waits for the node there: the session's thread writes it ([`Settings`]). An
    /// exchange started after this is behind it on the wire ([`Sess::settle`]).
    fn tell(&mut self, f: &Frame) -> io::Result<()> {
        let id = self.config()?;
        self.sess.settings.say(spark_proto::encode(id, f))
    }

    /// The stream of settings, opened once a session — right after the greeting ([`Streams::hello`],
    /// review 11.11): then every stream of the session is free and opening never waits. Opened
    /// lazily, at the first setting, it could wait under the link's lock for a stream while
    /// invocations and short exchanges held all 16, and its timeout lost the link.
    fn config(&mut self) -> io::Result<u64> {
        if let Some(id) = self.config {
            return Ok(id);
        }
        let s = self.sess.chan.open(service::CONFIG, false, Some(LINK_WRITE))?;
        let set = self.sess.settings.clone();
        std::thread::Builder::new().name("spark-link-settings".into()).spawn(move || set.write(s))?;
        Ok(*self.config.insert(self.sess.next_id()))
    }
}

/// Where an exchange is made: on the one byte stream of a link without streams (under its lock:
/// one exchange at a time), or on a stream of its own.
enum Via<'a> {
    Plain(&'a mut Link),
    Streams(&'a Sess),
}

impl Via<'_> {
    /// `frames` out, their one answer back.
    fn call(&mut self, frames: &[Frame]) -> Result<Frame, Fail> {
        match self {
            Via::Plain(link) => {
                let link: &mut Link = link;
                for f in frames {
                    write_frame(link, 0, f)?;
                }
                Ok(read_frame(link)?.1)
            }
            Via::Streams(s) => s.call(frames).map_err(|e| s.fail(e)),
        }
    }

    /// Stage one artifact. `Ok(true)`: the machine had it already (its answer to the offer).
    fn upload(&mut self, offer: bool, hash: [u8; 32], kind: ArtifactKind, bytes: &[u8], signed: &[u8]) -> Result<bool, Fail> {
        let link: &mut Link = match self {
            Via::Streams(s) => return s.upload(offer, hash, kind, bytes, signed),
            Via::Plain(link) => link,
        };
        if offer {
            // Ask first (docs/SHARED_RUNTIME.md): a shared runtime is tens of MiB, and after a
            // restart of the gateway the machine has it already.
            write_frame(link, 0, &Frame::ArtifactOffer { hash, len: bytes.len() as u64, kind, sig: signed.to_vec() })?;
            match read_frame(link)? {
                (_, Frame::ArtifactStored { error: None, .. }) => return Ok(true),
                (_, Frame::ArtifactStored { error: Some(e), .. }) => return Err(Fail::App(String::from_utf8_lossy(&e).into_owned())),
                (_, Frame::ArtifactWanted { .. }) => {}
                (_, f) => return Err(out_of_step(format!("expected ArtifactStored or ArtifactWanted, got {f:?}"))),
            }
        }
        write_frame(link, 0, &Frame::Artifact { hash, len: bytes.len() as u64, kind, sig: signed.to_vec() })?;
        for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
            write_frame(link, 0, &Frame::ArtifactChunk { hash, offset: (i * CHUNK) as u64, data: chunk.to_vec() })?;
        }
        match read_frame(link)? {
            (_, Frame::ArtifactStored { error: None, .. }) => Ok(false),
            (_, Frame::ArtifactStored { error: Some(e), .. }) => Err(Fail::App(String::from_utf8_lossy(&e).into_owned())),
            (_, f) => Err(out_of_step(format!("expected ArtifactStored, got {f:?}"))),
        }
    }
}

/// What registering a deploy still has to stage, taken from the link's state under its lock.
struct Plan {
    /// The system answers `ArtifactOffer`: ask before uploading.
    offer: bool,
    uploads: Vec<([u8; 32], ArtifactKind, Arc<Vec<u8>>)>,
}

/// What a registration staged, to be written back into the link's state.
#[derive(Default)]
struct Staged {
    hashes: Vec<[u8; 32]>,
    offers_hit: u64,
    offer_bytes_saved: u64,
}

/// Stage what the deploy still needs and register it: the uploads of `plan`, then `DeploySigned`.
/// `one_at_a_time`: the gateway's gate for uploads on a session with streams.
fn register_via(via: &mut Via, id: u64, d: &DeployRec, plan: &Plan, staged: &mut Staged, one_at_a_time: Option<&Mutex<()>>) -> Result<(), Fail> {
    for (hash, kind, bytes) in &plan.uploads {
        let _turn = one_at_a_time.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        if via.upload(plan.offer, *hash, *kind, bytes, &d.signed)? {
            staged.offers_hit += 1;
            staged.offer_bytes_saved += bytes.len() as u64;
        }
        staged.hashes.push(*hash);
    }
    let deploy = Frame::DeploySigned {
        deploy: id,
        tenant: d.tenant,
        app: d.app.clone(),
        signed: d.signed.to_vec(),
        mem_bytes: d.mem_bytes,
        max_cells: d.max_cells,
        warm_max: d.warm_max,
        idle_ms: d.idle_ms,
    };
    match via.call(&[deploy])? {
        Frame::Deployed { error: None, .. } => Ok(()),
        Frame::Deployed { error: Some(e), .. } => Err(Fail::App(String::from_utf8_lossy(&e).into_owned())),
        f => Err(out_of_step(format!("expected Deployed, got {f:?}"))),
    }
}

fn no_byte_stream() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "a session with streams has no byte stream of its own")
}

impl Read for Link {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Tcp(s) => s.read(b),
            Link::Unix(s) => s.read(b),
            Link::Secure(s) => s.read(b),
            Link::Streams(_) => Err(no_byte_stream()),
        }
    }
}
impl Write for Link {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Link::Tcp(s) => s.write(b),
            Link::Unix(s) => s.write(b),
            Link::Secure(s) => s.write(b),
            Link::Streams(_) => Err(no_byte_stream()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Link::Tcp(s) => s.flush(),
            Link::Unix(s) => s.flush(),
            Link::Secure(s) => s.flush(),
            Link::Streams(_) => Ok(()),
        }
    }
}
impl Link {
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        match self {
            Link::Tcp(s) => s.set_read_timeout(t),
            Link::Unix(s) => s.set_read_timeout(t),
            // The channel keeps its own short timeout: silence makes it ask whether the system is
            // still there (spark_link::client), so a long invocation needs no long timeout.
            Link::Secure(_) => Ok(()),
            // So does the session with streams, in its own threads (spark_link::chan).
            Link::Streams(_) => Ok(()),
        }
    }

    /// How an exchange under the link's lock is made on this link.
    fn via(&mut self) -> Via<'_> {
        match self {
            Link::Streams(s) => Via::Streams(&s.sess),
            plain => Via::Plain(plain),
        }
    }

    /// A frame that has no answer.
    fn tell(&mut self, f: &Frame) -> io::Result<()> {
        match self {
            Link::Streams(s) => s.tell(f),
            plain => write_frame(plain, 0, f),
        }
    }
    /// The greeting has arrived: from here on answers take as long as the work behind them.
    fn greeted(&mut self) {
        if let Link::Secure(c) = self {
            c.answer_by = None;
        }
    }
}

/// How long the handshake (preamble + Hello) may take: a booting system under TCG takes seconds,
/// a wrong peer would otherwise hang the gateway forever.
const HANDSHAKE: Duration = Duration::from_secs(180);
/// `link:` — TCP connect and each step of the channel handshake (the system gives a connection 5 s).
const LINK_CONNECT: Duration = Duration::from_secs(5);
/// `link:` — a write that makes no progress for this long means the path is dead.
const LINK_WRITE: Duration = Duration::from_secs(30);
/// The node's secrets key asked again after an answer without one: first this long after, then
/// twice as long each time, at most [`SEAL_ASK_MAX`] (the sync asks every 5 s otherwise).
const SEAL_ASK_FIRST: Duration = Duration::from_secs(5);
const SEAL_ASK_MAX: Duration = Duration::from_secs(300);
/// `link:` — a link unused for this long is asked whether the system is still there before a request
/// is trusted to it (a request sent into a dead link is lost; a probe costs one round trip).
const IDLE_PROBE: Duration = Duration::from_secs(1);
const BACKOFF_MIN: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// After another gateway took the link: do not fight for it at once.
const DISPLACED_WAIT: Duration = Duration::from_secs(2);

fn connect(addr: &str) -> io::Result<Link> {
    let mut s = match addr.strip_prefix("unix:") {
        Some(path) => Link::Unix(UnixStream::connect(path)?),
        None => {
            let t = TcpStream::connect(addr)?;
            t.set_nodelay(true)?;
            Link::Tcp(t)
        }
    };
    s.set_read_timeout(Some(HANDSHAKE))?;
    sync_preamble(&mut s)?;
    Ok(s)
}

/// The link's keys from the environment (docs/CONTROL_CHANNEL.md §3.5): the gateway's own key file
/// in `SPARK_LINK_STATIC` with the node's public key in `SPARK_LINK_NODE_PUB` (Noise KK), and/or
/// the shared key file in `SPARK_LINK_KEY` (NNpsk0: the link as it was; next to the keys — the
/// fallback for a node whose image has none yet). Key files: 64 hex digits, readable by their
/// owner only.
fn link_dial(addr: &str) -> io::Result<Arc<spark_link::dial::Dial>> {
    if let Some(dial) = LINK_KEYS.lock().unwrap_or_else(|e| e.into_inner()).get(addr) {
        return Ok(dial.clone());
    }
    static SAID: std::sync::Once = std::sync::Once::new();
    let dial = spark_link::dial::Dial::from_env()?.remembering(link_kk_seen());
    SAID.call_once(|| eprintln!("[spark-gw] cell system link handshake: {}", dial.describe()));
    Ok(Arc::new(dial))
}

/// See [`link_kk_seen_file`].
static KK_SEEN: std::sync::OnceLock<Arc<spark_link::dial::KkSeen>> = std::sync::OnceLock::new();

/// Keep the node keys that have answered `KK` in `file` between runs of this process (review
/// 11.11, LOW-4; `spark_link::dial::KkSeen`): a node that has once answered `KK` to the control
/// line or the data line is never offered the shared key (`NNpsk0`) again — by either line, in
/// this run or a later one. Said before the first link is made (spark-serve: `<state>/link-kk-seen`);
/// without it the keys are kept for this run only. A node put back onto an image from before the
/// keys on purpose: remove the file. The file is written only when a `KK` session is made.
pub fn link_kk_seen_file(file: std::path::PathBuf) {
    let seen = Arc::new(spark_link::dial::KkSeen::open(file));
    if let Some(w) = seen.warning() {
        eprintln!("[spark-gw] WARNING: {w}");
    }
    if KK_SEEN.set(seen).is_err() {
        eprintln!("[spark-gw] link_kk_seen_file: said after the first link was made, not taken");
    }
}

/// The one [`spark_link::dial::KkSeen`] of this process: of the control line ([`link_dial`]) and
/// of the data line (`DataLink::new`).
pub fn link_kk_seen() -> Arc<spark_link::dial::KkSeen> {
    KK_SEEN.get_or_init(|| Arc::new(spark_link::dial::KkSeen::in_memory())).clone()
}

/// See [`node_reports_counted_file`].
static REPORTS_COUNTED: std::sync::OnceLock<Arc<recon::CountedFile>> = std::sync::OnceLock::new();

/// Keep the last report counted of each node in `file` between runs of this process
/// (docs/CONTROL_CHANNEL.md §2.2): it is written before the report's acknowledgement goes, so a
/// gateway that counted a report and stopped before the node had the acknowledgement does not
/// count it again in its next run. Said before the first link is made (spark-serve:
/// `<state>/node-reports-counted`); without it each link keeps the last report counted for this
/// run only, as before.
pub fn node_reports_counted_file(file: std::path::PathBuf) {
    let counted = Arc::new(recon::CountedFile::open(file));
    if let Some(w) = counted.warning() {
        eprintln!("[spark-gw] WARNING: {w}");
    }
    if REPORTS_COUNTED.set(counted).is_err() {
        eprintln!("[spark-gw] node_reports_counted_file: said twice, the second not taken");
    }
}

/// Of a link made now: the file of [`node_reports_counted_file`], or — not said — kept by that
/// link alone, for this run only (as before the file).
fn node_reports_counted() -> Arc<recon::CountedFile> {
    REPORTS_COUNTED.get().cloned().unwrap_or_else(|| Arc::new(recon::CountedFile::in_memory()))
}

/// See [`link_keys_for`].
static LINK_KEYS: Mutex<BTreeMap<String, Arc<spark_link::dial::Dial>>> = Mutex::new(BTreeMap::new());

/// The keys of the link to the cell system at `addr` (`HOST:PORT`, as after `link:`), given by
/// the program instead of the process environment; for that address they go before it. For a
/// process with links to several cell systems, each with keys of its own — the suites of the
/// crates above this one, where every test runs its own model of a node in the one process.
pub fn link_keys_for(addr: &str, dial: spark_link::dial::Dial) {
    LINK_KEYS.lock().unwrap_or_else(|e| e.into_inner()).insert(addr.to_string(), Arc::new(dial));
}

/// Which handshake made the link's session last (0: none yet): said when it changes.
static LINK_VIA: AtomicU64 = AtomicU64::new(0);

/// Open the authenticated channel: TCP, the Noise handshake, the first record.
fn open_secure(t: &Target) -> io::Result<(Link, [u8; 8])> {
    let dial = t.dial.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no link key"))?;
    // One connection per handshake tried: a node that does not know a handshake closes without a byte.
    let open = || {
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{}: no address", t.addr));
        for a in t.addr.to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, LINK_CONNECT) {
                Ok(s) => {
                    s.set_nodelay(true)?;
                    s.set_read_timeout(Some(LINK_CONNECT))?;
                    s.set_write_timeout(Some(LINK_WRITE))?;
                    if t.streams {
                        small_send_buffer(&s);
                    }
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    let said = |via: spark_link::dial::Via, streams: bool| {
        let n = match via {
            spark_link::dial::Via::Kk { node } => 1 + node as u64,
            spark_link::dial::Via::Nnpsk0 => u64::MAX >> 1,
        };
        let n = 2 * n + streams as u64;
        if LINK_VIA.swap(n, Ordering::Relaxed) != n {
            eprintln!("[spark-gw] cell system link: handshake of this session: {via}{}", if streams { ", with streams" } else { "" });
        }
        // Every session over the shared key is said, not only the first.
        if let Some(warning) = dial.warning(via) {
            eprintln!("[spark-gw] cell system link {}: {warning}", t.addr);
        }
    };
    let d = if t.streams {
        // Pings and the watch for a dead path are the session's own, in its threads.
        let cfg = chan::Config { dead_after: Some(t.dead_after), accept: true, write_stall: Some(LINK_WRITE), ..chan::Config::initiator() };
        match chan::connect(dial, open, spark_link::kk::LINE_CONTROL, cfg)? {
            chan::Connected::Streams { chan, info, via } => {
                said(via, true);
                let streams = Streams { sess: Sess::new(chan), config: None, dead_after: t.dead_after, reports: Arc::default() };
                return Ok((Link::Streams(Box::new(streams)), info.boot_id));
            }
            // A node from before streams: the session as it always was.
            chan::Connected::Plain(d) => *d,
        }
    } else {
        dial.connect(open, spark_link::kk::LINE_CONTROL, 0)?
    };
    said(d.via, false);
    let mut c = Client::over(d.stream, d.session, &d.hello)?;
    c.dead_after = t.dead_after;
    c.get_ref().set_read_timeout(Some(spark_link::client::PING_AFTER))?;
    let boot_id = c.boot_id;
    // The greeting comes from the cell manager, behind the end of the channel: it has to arrive.
    c.answer_by = Some(Instant::now() + LINK_CONNECT.max(t.dead_after));
    Ok((Link::Secure(Box::new(c)), boot_id))
}

/// The socket's send buffer, about one window of a stream: what the kernel already holds is ahead
/// of everything — a short exchange waits behind it, whatever the order the channel sends in
/// (docs/CONTROL_CHANNEL.md §5.5). Best effort.
fn small_send_buffer(s: &TcpStream) {
    use std::os::fd::AsRawFd;
    let bytes = mux::WINDOW as libc::c_int;
    // SAFETY: a socket option of an open socket, set from a value of the option's type.
    unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const bytes).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
}

/// `SPARK_LINK_STREAMS=0`: do not offer the node streams — the link as it was before them (one
/// exchange at a time). The way back if streams misbehave on a node, without another build.
fn offer_streams() -> bool {
    std::env::var("SPARK_LINK_STREAMS").map_or(true, |v| v.trim() != "0")
}

/// Open a target again: the channel for a `link:` system, plain TCP (preamble) for the model. The
/// boot id of a plain connection is unknown: a fresh random one, so it always counts as a new boot.
fn open_target(t: &Target) -> io::Result<(Link, [u8; 8])> {
    if t.dial.is_some() {
        return open_secure(t);
    }
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{}: no address", t.addr));
    for a in t.addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, LINK_CONNECT) {
            Ok(s) => {
                s.set_nodelay(true)?;
                s.set_write_timeout(Some(LINK_WRITE))?;
                let mut l = Link::Tcp(s);
                l.set_read_timeout(Some(LINK_CONNECT.max(t.dead_after)))?;
                sync_preamble(&mut l)?;
                let mut boot = [0u8; 8];
                std::fs::File::open("/dev/urandom")?.read_exact(&mut boot)?;
                return Ok((l, boot));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Discard bytes until the 8-byte [`spark_proto::PREAMBLE`] (boot/loader noise on a serial link
/// precedes it; a TCP sim sends it cleanly as the first bytes). Scans within a bounded window.
fn sync_preamble(s: &mut Link) -> io::Result<()> {
    let p = spark_proto::PREAMBLE;
    let mut window = [0u8; 8];
    let mut filled = 0usize;
    let mut scanned = 0usize;
    loop {
        let mut b = [0u8; 1];
        s.read_exact(&mut b)?;
        if filled < 8 {
            window[filled] = b[0];
            filled += 1;
        } else {
            window.rotate_left(1);
            window[7] = b[0];
        }
        if filled == 8 && window == p {
            return Ok(());
        }
        scanned += 1;
        if scanned > 1 << 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "no cell-system preamble within 64 KiB"));
        }
    }
}

/// Read the `Hello` the system sends first on every connection (after the preamble).
fn hello(s: &mut Link) -> io::Result<(String, u32)> {
    if let Link::Streams(st) = s {
        return st.hello();
    }
    match read_frame(s)? {
        (_, Frame::Hello { system, max_cells }) => Ok((String::from_utf8_lossy(&system).into_owned(), max_cells)),
        (_, f) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("expected Hello, got {f:?}"))),
    }
}

/// Why an exchange with the system gave no answer.
enum Fail {
    /// The link is unusable (an I/O error, a timeout, a frame out of step): it is dropped.
    Link(io::Error),
    /// The system answered, and the answer is "no".
    App(String),
}
impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Link(e)
    }
}
/// Does the system's greeting (`"node; caps=offer caps=edge …"`) name `cap`? A whole word, not a
/// part of one: `caps=timers` is not in `caps=timers-due` (review 11.11).
fn has_cap(system: &str, cap: &str) -> bool {
    system.split(|c: char| c.is_ascii_whitespace() || c == ';' || c == ',').any(|w| w == cap)
}

fn out_of_step(m: String) -> Fail {
    Fail::Link(io::Error::new(io::ErrorKind::InvalidData, m))
}

impl Conn {
    /// What registering `d` on this session still has to stage: its artifacts the machine does not
    /// have in this boot.
    fn plan(&self, d: &DeployRec) -> Result<Plan, Fail> {
        let mut uploads = Vec::new();
        for hash in [Some(d.code), d.bundle].into_iter().flatten() {
            if self.uploaded.contains(&hash) || uploads.iter().any(|(h, _, _)| *h == hash) {
                continue;
            }
            let Some((kind, bytes)) = self.blobs.get(&hash).or_else(|| self.system_blobs.get(&hash)).map(|(k, b)| (*k, b.clone())) else {
                return Err(Fail::App("the artifact of this deploy is no longer held by the gateway".into()));
            };
            uploads.push((hash, kind, bytes));
        }
        Ok(Plan { offer: self.offer, uploads })
    }

    /// What a registration staged on this session.
    fn staged(&mut self, s: Staged) {
        self.uploaded.extend(s.hashes);
        self.offers_hit += s.offers_hit;
        self.offer_bytes_saved += s.offer_bytes_saved;
    }

    /// Stage what the deploy needs and register it on the current session.
    fn register(&mut self, id: u64, d: &DeployRec) -> Result<(), Fail> {
        let plan = self.plan(d)?;
        let mut staged = Staged::default();
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        let r = register_via(&mut link.via(), id, d, &plan, &mut staged, None);
        self.staged(staged);
        r?;
        if let Some(e) = &d.edge {
            self.send_edge(id, e)?;
        }
        Ok(())
    }

    /// The deploy's policy at the node's entry, with the gateway's clock now. Only to a system
    /// that has an entry; no answer.
    fn send_edge(&mut self, id: u64, e: &EdgeRec) -> Result<(), Fail> {
        if !self.edge {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        let realtime_ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        link.tell(&Frame::EdgePolicy { deploy: id, serve: e.serve, limits: e.limits.clone(), realtime_ns, env: e.env.clone() })?;
        self.send_secrets(id, e)
    }

    /// The deploy's secrets sealed to the node's key, once the session has it (docs/SECRETS_NODE.md).
    /// Empty — none (the node forgets what it had). No answer.
    fn send_secrets(&mut self, id: u64, e: &EdgeRec) -> Result<(), Fail> {
        let Some(pk) = self.seal_pk.filter(|_| self.seal) else { return Ok(()) };
        let sealed = match &e.secrets {
            None => Vec::new(),
            Some(s) => s.sealed_for(&pk, id).unwrap_or_else(|| {
                eprintln!("[spark-gw] deploy {id}: its secrets do not fit a seal for the node ({} at most): sent none", spark_proto::EDGE_SEALED_MAX);
                Vec::new()
            }),
        };
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        link.tell(&Frame::EdgeSecrets { deploy: id, sealed })?;
        Ok(())
    }

    /// Ask the node for its secrets key (a system with `caps=seal`). Its fetch PD makes the key at
    /// boot and may not have yet: then it stays unknown and [`RemoteCells::edge_seal_refresh`]
    /// asks again. A key that is no X25519 point the gateway would seal to is taken as none.
    fn ask_seal_key(&mut self) -> Result<(), Fail> {
        if !self.seal || self.seal_pk.is_some() {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        let f = link.via().call(&[Frame::EdgeSealKey])?;
        self.seal_answer(f)
    }

    /// The node's answer to `EdgeSealKey`: its key, or none yet — then asked again later, each
    /// time later ([`Conn::seal_ask_wait`]): a node that has none or says one that is no key is not
    /// asked every sync for ever.
    fn seal_answer(&mut self, f: Frame) -> Result<(), Fail> {
        let r = match f {
            Frame::EdgeSealKeyReply { pk } => {
                self.seal_pk = <[u8; 32]>::try_from(pk.as_slice()).ok().filter(|k| k.iter().any(|b| *b != 0));
                Ok(())
            }
            f => Err(out_of_step(format!("expected EdgeSealKeyReply, got {f:?}"))),
        };
        if self.seal_pk.is_none() {
            self.seal_ask_at = Instant::now() + self.seal_ask_wait;
            self.seal_ask_wait = (self.seal_ask_wait * 2).min(SEAL_ASK_MAX);
        }
        r
    }

    /// Every deploy's secrets to the node, now that its key is known.
    fn send_all_secrets(&mut self) -> Result<(), Fail> {
        if self.seal_pk.is_none() {
            return Ok(());
        }
        let all: Vec<(u64, EdgeRec)> = self.deploys.iter().filter_map(|(id, d)| d.edge.clone().map(|e| (*id, e))).collect();
        all.iter().try_for_each(|(id, e)| self.send_secrets(*id, e))
    }

    /// An account's grant at the node's entry. Only to a system that has an entry; no answer.
    fn send_grant(&mut self, tenant: u64, rps: u32, calls: u64) -> Result<(), Fail> {
        if !self.edge {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        let now_ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        link.tell(&Frame::EdgeGrant { tenant, rps, calls, now_ns })?;
        Ok(())
    }

    /// `EdgeComing` frames (docs/CONTROL_CHANNEL.md §12), `MAX_PAIRS` names each, the first
    /// with `first`. Only to a system with `caps=coming`; no answer.
    fn send_coming(&mut self, first: bool, all: bool, names: &[Vec<u8>]) -> io::Result<()> {
        if !self.coming {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(io::ErrorKind::NotConnected.into()) };
        let mut first = first;
        let mut chunks = names.chunks(spark_proto::MAX_PAIRS).peekable();
        if chunks.peek().is_none() {
            return link.tell(&Frame::EdgeComing { first, all, names: Vec::new() });
        }
        for ch in chunks {
            link.tell(&Frame::EdgeComing { first, all, names: ch.to_vec() })?;
            first = false;
        }
        Ok(())
    }

    /// An account's KV at the node's entry. Only to a system with `caps=kv`; no answer.
    fn send_kv(&mut self, tenant: u64, g: EdgeKvGrant) -> Result<(), Fail> {
        if !self.kv {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        link.tell(&Frame::EdgeKv { tenant, bytes: g.bytes, value_max: g.value_max, ops_per_call: g.ops_per_call, reads: g.reads, writes: g.writes })?;
        Ok(())
    }

    /// An account's plan for the node's timers. Only to a system with `caps=timers`; no answer.
    fn send_plan(&mut self, tenant: u64, free: bool) -> Result<(), Fail> {
        if !self.timers {
            return Ok(());
        }
        let Some(link) = self.link.as_mut() else { return Err(Fail::Link(io::ErrorKind::NotConnected.into())) };
        link.tell(&Frame::EdgePlan { tenant, free })?;
        Ok(())
    }

    /// Register the gateway's own deploys on the session. A refusal is remembered and said, not
    /// fatal (the apps run; the guardian's custom ops fail until the next session); a link error is.
    fn register_system(&mut self) -> io::Result<()> {
        let mine: Vec<(u64, DeployRec)> = self.system_deploys.clone();
        self.system_down = None;
        for (id, d) in &mine {
            match self.register(*id, d) {
                Ok(()) => {}
                Err(Fail::Link(e)) => return Err(e),
                Err(Fail::App(e)) => {
                    eprintln!("[spark-gw] the gateway's deploy {} ({:#x}) was refused by the cell system: {e}", String::from_utf8_lossy(&d.app), id);
                    self.system_down = Some(e);
                }
            }
        }
        Ok(())
    }

    /// Drop the copies of artifacts nobody needs: kept are those of the deploys being made (a
    /// reconnect in the middle uploads them again) and — on a link that is opened again with the
    /// deploys registered anew (`keep_blobs`) — of the registered ones. A link that is never
    /// reopened needs no copies of what is registered; nor does the background mode, whose owner
    /// deploys again from its own storage after a reboot.
    fn sweep_blobs(&mut self) {
        let keep = self.target.is_some() && self.keep_blobs;
        let registered = self.deploys.values().filter(|_| keep);
        let used: HashSet<[u8; 32]> = registered.chain(self.making.values()).flat_map(|d| [Some(d.code), d.bundle]).flatten().collect();
        self.blobs.retain(|h, _| used.contains(h));
    }

    /// The link is gone: remember why, and when it may be tried again.
    fn lost(&mut self, e: &io::Error) {
        let Some(link) = self.link.take() else { return };
        let mut displaced = e.kind() == io::ErrorKind::ConnectionAborted;
        if let Link::Streams(s) = &link {
            // Whoever is on a stream of it outside the lock fails now, not at its own timeout.
            displaced |= s.sess.chan.displaced();
            s.sess.chan.kill(&e.to_string());
        }
        drop(link);
        self.up.store(false, Ordering::Release);
        self.down_why = e.to_string();
        let wait = if displaced { DISPLACED_WAIT } else { Duration::ZERO };
        self.retry_at = Instant::now() + wait;
        if self.target.is_some() {
            eprintln!("[spark-gw] cell system link lost: {e}");
        }
    }
}

/// `SPARK_LINK_DEAD_S`: only where the system is emulated — its manager can keep the CPU from the
/// broker (which answers the pings) for longer than a real machine ever does.
fn dead_after() -> Duration {
    let dead_s = std::env::var("SPARK_LINK_DEAD_S").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0);
    dead_s.map(Duration::from_secs).unwrap_or(spark_link::client::DEAD_AFTER)
}

impl RemoteCells {
    fn with(link: Option<Link>, target: Option<Target>, boot_id: [u8; 8], system: String, max_cells: u32, background: bool) -> RemoteCells {
        let now = Instant::now();
        let up = Arc::new(AtomicBool::new(link.is_some()));
        let generation = Arc::new(AtomicU64::new(0));
        let connects = link.is_some() as u64;
        let node = target.as_ref().map(|t| t.addr.clone());
        let r = RemoteCells {
            conn: Mutex::new(Conn {
                link,
                target,
                boot_id,
                uploaded: HashSet::new(),
                offer: has_cap(&system, spark_proto::CAP_OFFER),
                edge: has_cap(&system, spark_proto::CAP_EDGE),
                seal: has_cap(&system, spark_proto::CAP_SEAL),
                seal_pk: None,
                seal_ask_at: Instant::now(),
                seal_ask_wait: SEAL_ASK_FIRST,
                timers: has_cap(&system, spark_proto::CAP_EDGE) && has_cap(&system, spark_proto::CAP_TIMERS),
                timers_due: has_cap(&system, spark_proto::CAP_EDGE) && has_cap(&system, spark_proto::CAP_TIMERS_DUE),
                kv: has_cap(&system, spark_proto::CAP_EDGE) && has_cap(&system, spark_proto::CAP_KV),
                coming: has_cap(&system, spark_proto::CAP_EDGE) && has_cap(&system, spark_proto::CAP_COMING),
                kv_grants: BTreeMap::new(),
                plans: BTreeMap::new(),
                grants: BTreeMap::new(),
                offers_hit: 0,
                offer_bytes_saved: 0,
                deploys: BTreeMap::new(),
                blobs: HashMap::new(),
                making: BTreeMap::new(),
                epoch: 0,
                last_io: now,
                retry_at: now,
                backoff: BACKOFF_MIN,
                down_why: if connects == 0 { "not connected yet".into() } else { String::new() },
                up: up.clone(),
                keep_blobs: !background,
                generation: generation.clone(),
                system_deploys: Vec::new(),
                system_blobs: HashMap::new(),
                system_down: None,
                recon: recon::Recon::new(&system, node.as_deref(), node_reports_counted()),
            }),
            next_deploy: AtomicU64::new(1),
            next_inv: AtomicU64::new(1),
            connects: AtomicU64::new(connects),
            system: Mutex::new(system),
            max_cells,
            background,
            up,
            generation,
            reopening: AtomicBool::new(false),
            uploading: Mutex::new(()),
            system_turn: Mutex::new(()),
            coming_on: AtomicBool::new(false),
            boots: AtomicU64::new(0),
            caps: AtomicU8::new(0),
        };
        let caps = Caps::of(&r.conn.lock().unwrap());
        r.caps.store(caps, Ordering::Release);
        r
    }

    pub fn connect(addr: &str) -> io::Result<RemoteCells> {
        let (link, target, boot_id) = match addr.strip_prefix("link:") {
            Some(rest) => {
                let t = Target { addr: rest.to_string(), dial: Some(link_dial(rest)?), dead_after: dead_after(), streams: offer_streams() };
                let (link, boot_id) = open_secure(&t)?;
                (link, Some(t), boot_id)
            }
            None => (connect(addr)?, None, [0; 8]),
        };
        RemoteCells::greeted(link, target, boot_id)
    }

    /// The link is open: its greeting, and the cells behind it.
    fn greeted(mut link: Link, target: Option<Target>, boot_id: [u8; 8]) -> io::Result<RemoteCells> {
        let (system, max_cells) = hello(&mut link)?;
        link.greeted();
        link.set_read_timeout(None)?; // invocations can legitimately run long (wall limit 30 s … 5 min)
        let cells = RemoteCells::with(Some(link), target, boot_id, system, max_cells, false);
        cells.first_session();
        Ok(cells)
    }

    /// The background mode, for a front that must keep answering while the cell system is away
    /// (spark-serve with `SPARK_CELL=link:…`): nothing is connected here — [`RemoteCells::maintain`],
    /// called every few hundred ms by the owner's thread, connects, reconnects (backoff 0.2 … 5 s)
    /// and keeps an idle link checked. A request while the link is down is refused at once instead
    /// of waiting for a reconnect. After the machine rebooted (another boot id) its deploys are
    /// dropped and [`LinkStatus::generation`] changes: the owner deploys again what it needs, from
    /// its own storage, when it is next called — the gateway keeps no copies of artifacts.
    /// `link:HOST:PORT` (key file in `SPARK_LINK_KEY`, checked here) or `HOST:PORT` (the native
    /// model over plain TCP).
    pub fn connect_background(addr: &str) -> io::Result<RemoteCells> {
        let target = match addr.strip_prefix("link:") {
            Some(rest) => Target { addr: rest.to_string(), dial: Some(link_dial(rest)?), dead_after: dead_after(), streams: offer_streams() },
            None if addr.starts_with("unix:") => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "the emulator's serial line (unix:) is not kept in the background mode"));
            }
            None => Target { addr: addr.to_string(), dial: None, dead_after: dead_after(), streams: false },
        };
        let n = target.addr.to_socket_addrs().map(|a| a.count()).unwrap_or(0);
        if n == 0 && target.addr.rsplit_once(':').is_none_or(|(_, p)| p.parse::<u16>().is_err()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not HOST:PORT", target.addr)));
        }
        Ok(RemoteCells::with(None, Some(target), [0; 8], String::new(), 0, true))
    }

    /// Install a freshly opened link and make the new session what the old one was. Same boot:
    /// the artifacts are still on the machine and every deploy is registered again under its old
    /// number. Another boot: with copies of the artifacts (`keep_blobs`) they are uploaded again;
    /// without (background mode) the deploys are dropped and the generation changes.
    fn install(&self, c: &mut Conn, link: Link, boot_id: [u8; 8], system: String) -> Result<(), String> {
        c.recon.greeted(&system);
        self.connects.fetch_add(1, Ordering::Relaxed);
        c.offer = has_cap(&system, spark_proto::CAP_OFFER);
        c.edge = has_cap(&system, spark_proto::CAP_EDGE);
        c.seal = c.edge && has_cap(&system, spark_proto::CAP_SEAL);
        c.seal_pk = None; // a new session may be a new boot: a new key
        c.seal_ask_at = Instant::now();
        c.seal_ask_wait = SEAL_ASK_FIRST;
        c.timers = c.edge && has_cap(&system, spark_proto::CAP_TIMERS);
        c.timers_due = c.timers && has_cap(&system, spark_proto::CAP_TIMERS_DUE);
        c.kv = c.edge && has_cap(&system, spark_proto::CAP_KV);
        c.coming = c.edge && has_cap(&system, spark_proto::CAP_COMING);
        self.caps.store(Caps::of(c), Ordering::Release);
        *self.system.lock().unwrap() = system;
        let first = c.boot_id == [0; 8] && c.deploys.is_empty() && c.uploaded.is_empty();
        let new_boot = boot_id != c.boot_id;
        if boot_id != c.boot_id {
            if !first {
                eprintln!("[spark-gw] the cell system has booted anew: its artifacts are gone");
            }
            c.uploaded.clear();
            c.boot_id = boot_id;
            if !c.keep_blobs && !c.deploys.is_empty() {
                eprintln!("[spark-gw] {} deploys dropped: they are made again on their next call", c.deploys.len());
                c.deploys.clear();
                c.sweep_blobs();
                c.generation.fetch_add(1, Ordering::AcqRel);
            }
        }
        c.link = Some(link);
        c.epoch += 1;
        c.up.store(true, Ordering::Release);
        c.last_io = Instant::now();
        // The session's first frame, to a node that keeps what it holds: a reconciliation — the
        // deploys registered below are kept by it as they are (docs/CONTROL_CHANNEL.md §7).
        if let Err(Fail::Link(e)) = c.sync_begin(&self.next_deploy) {
            c.lost(&e);
            return Err(e.to_string());
        }
        // A new boot (or this process's first session): until the owner's list comes, every app
        // without a deploy there is coming — its entry answers 503, not 404 (§12).
        if new_boot {
            self.boots.fetch_add(1, Ordering::AcqRel);
        }
        if new_boot && self.coming_on.load(Ordering::Acquire) {
            if let Err(e) = c.send_coming(true, true, &[]) {
                c.lost(&e);
                return Err(e.to_string());
            }
        }
        if let Err(Fail::Link(e)) = c.ask_seal_key() {
            c.lost(&e);
            return Err(e.to_string());
        }
        let deploys: Vec<(u64, DeployRec)> = c.deploys.iter().map(|(k, v)| (*k, v.clone())).collect();
        let mut dropped = 0;
        for (id, d) in &deploys {
            match c.register(*id, d) {
                Ok(()) => {}
                Err(Fail::Link(e)) => {
                    c.lost(&e);
                    return Err(e.to_string());
                }
                Err(Fail::App(e)) => {
                    // The machine no longer takes a deploy it took before (it is out of memory for
                    // artifacts, say): requests for it fail until it is deployed again.
                    eprintln!("[spark-gw] deploy {id} could not be registered again: {e}");
                    c.deploys.remove(id);
                    dropped += 1;
                }
            }
        }
        if dropped > 0 {
            c.generation.fetch_add(1, Ordering::AcqRel);
        }
        c.sweep_blobs();
        if let Err(e) = c.register_system() {
            c.lost(&e);
            return Err(e.to_string());
        }
        let grants: Vec<(u64, (u32, u64))> = c.grants.iter().map(|(k, v)| (*k, *v)).collect();
        for (tenant, (rps, calls)) in grants {
            if let Err(Fail::Link(e)) = c.send_grant(tenant, rps, calls) {
                c.lost(&e);
                return Err(e.to_string());
            }
        }
        let plans: Vec<(u64, bool)> = c.plans.iter().map(|(k, v)| (*k, *v)).collect();
        for (tenant, free) in plans {
            if let Err(Fail::Link(e)) = c.send_plan(tenant, free) {
                c.lost(&e);
                return Err(e.to_string());
            }
        }
        let kv: Vec<(u64, EdgeKvGrant)> = c.kv_grants.iter().map(|(k, v)| (*k, *v)).collect();
        for (tenant, g) in kv {
            if let Err(Fail::Link(e)) = c.send_kv(tenant, g) {
                c.lost(&e);
                return Err(e.to_string());
            }
        }
        if let Err(Fail::Link(e)) = c.sync_installed() {
            c.lost(&e);
            return Err(e.to_string());
        }
        c.last_io = Instant::now();
        if !first {
            eprintln!("[spark-gw] cell system link is up again ({} deploys registered)", c.deploys.len());
        }
        Ok(())
    }

    /// The gateway's own deploy `id` (`app` under its signed manifest `signed`, code `cwasm`, no
    /// bundle): registered now if the link is up, and again at the start of every session. One
    /// cell at a time, kept warm, never idle-evicted (the manager's `idle_ms` 0 = its default).
    /// `Ok(true)`: registered now; `Ok(false)`: the link is down, it is registered when it comes
    /// up. `Err`: the system refused it (the link stays).
    ///
    /// Made as an app's deploy is (review 11.11, LOW-6): on a session with streams the upload and
    /// the registration go outside the link's lock, through the one queue of uploads
    /// (`uploading`) — invocations and the other exchanges go on meanwhile.
    pub fn set_system_deploy(&self, id: u64, app: &str, signed: &[u8], cwasm: &[u8], mem_bytes: u64) -> Result<bool, String> {
        let code = sha256(cwasm);
        let component = matches!(wasmtime::Engine::detect_precompiled(cwasm), Some(wasmtime::Precompiled::Component));
        let rec = DeployRec { tenant: 0, app: app.as_bytes().to_vec(), signed: signed.into(), code, bundle: None, mem_bytes, max_cells: 1, warm_max: 1, idle_ms: 0, edge: None };
        let _turn = self.system_turn.lock().unwrap_or_else(|e| e.into_inner());
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.system_deploys.retain(|(i, _)| *i != id);
        c.system_deploys.push((id, rec.clone()));
        c.system_blobs.insert(code, (if component { ArtifactKind::Component } else { ArtifactKind::Module }, Arc::new(cwasm.to_vec())));
        let used: HashSet<[u8; 32]> = c.system_deploys.iter().map(|(_, d)| d.code).collect();
        c.system_blobs.retain(|h, _| used.contains(h));
        if c.link.is_none() {
            return Ok(false);
        }
        let epoch = c.epoch;
        let r;
        (guard, r) = self.register_unlocked(guard, id, &rec);
        let c = &mut *guard;
        if c.epoch != epoch {
            // The session ended on the way; the next one registered it with the rest
            // (`register_system`: the record was in the table before the lock was let go).
            return match &c.system_down {
                Some(e) => Err(e.clone()),
                None => Ok(c.link.is_some()),
            };
        }
        match r {
            Ok(()) => {
                c.system_down = None;
                c.last_io = Instant::now();
                Ok(true)
            }
            Err(Fail::App(e)) => {
                c.system_down = Some(e.clone());
                Err(e)
            }
            // dropped by `register_unlocked`
            Err(Fail::Link(e)) => Err(io_err(e)),
        }
    }

    /// Whether every system deploy is registered on the current session (`None`: none asked).
    pub fn system_deploys_ok(&self) -> Option<Result<(), String>> {
        let c = self.conn.lock().unwrap();
        if c.system_deploys.is_empty() {
            return None;
        }
        Some(match &c.system_down {
            None if c.link.is_some() => Ok(()),
            None => Err("the link is down".into()),
            Some(e) => Err(e.clone()),
        })
    }

    /// Open the link again (inline, under the lock: the classic mode).
    fn reopen(&self, c: &mut Conn) -> Result<(), String> {
        let Some(t) = c.target.as_ref() else { return Err("this kind of link is not reopened".into()) };
        let (mut link, boot_id) = open_target(t).map_err(|e| e.to_string())?;
        let (system, _) = hello(&mut link).map_err(|e| e.to_string())?;
        link.greeted();
        self.install(c, link, boot_id, system)
    }

    /// Make sure there is a live link before a request is sent: probe one that sat idle, reopen one
    /// that is gone (not more often than the backoff allows; in the background mode never here).
    fn ensure(&self, c: &mut Conn) -> Result<(), String> {
        if let Some(Link::Secure(s)) = c.link.as_mut() {
            if c.last_io.elapsed() >= IDLE_PROBE {
                let wait = s.dead_after / 2;
                let _ = s.get_ref().set_read_timeout(Some(Duration::from_millis(250)));
                let r = s.probe(wait);
                let _ = s.get_ref().set_read_timeout(Some(spark_link::client::PING_AFTER));
                match r {
                    Ok(()) => c.last_io = Instant::now(),
                    Err(e) => c.lost(&e),
                }
            }
        }
        if let Some(Link::Streams(s)) = c.link.as_ref() {
            let chan = &s.sess.chan;
            let r = match chan.down() {
                Some(e) => Err(e),
                // Nobody is on a stream: nothing else would notice a path that died while the
                // session sat idle before the session's own watch does (`dead_after`). With
                // exchanges in flight that watch is the judge — a node at work may be slower to
                // answer a ping than `dead_after / 2`, and its session must not end for that.
                None if s.sess.busy.load(Ordering::Acquire) == 0 => chan.probe(IDLE_PROBE, s.dead_after / 2),
                None => Ok(()),
            };
            match r {
                Ok(()) => c.last_io = Instant::now(),
                Err(e) => c.lost(&e),
            }
        }
        if c.link.is_some() {
            return Ok(());
        }
        if c.target.is_none() {
            return Err(format!("cell system link: {}", c.down_why));
        }
        let now = Instant::now();
        if self.background || now < c.retry_at {
            return Err(format!("cell system link is down ({})", c.down_why));
        }
        match self.reopen(c) {
            Ok(()) => {
                c.backoff = BACKOFF_MIN;
                Ok(())
            }
            Err(e) => {
                c.link = None;
                c.up.store(false, Ordering::Release);
                c.retry_at = Instant::now() + c.backoff;
                c.backoff = (c.backoff * 2).min(BACKOFF_MAX);
                c.down_why = e.clone();
                Err(format!("cell system link: {e}"))
            }
        }
    }

    /// Background mode: one turn of keeping the link, for the owner's thread (every 100–500 ms).
    /// A link that is down is opened again when its backoff allows — the TCP connect and the
    /// handshake outside the lock, so requests keep being refused at once meanwhile; a link idle
    /// for a second is probed unless a request is using it (that request proves it alive or finds
    /// it dead itself). Returns whether the link is up.
    pub fn maintain(&self) -> bool {
        if !self.background {
            return self.up.load(Ordering::Acquire);
        }
        if self.up.load(Ordering::Acquire) {
            if let Ok(mut g) = self.conn.try_lock() {
                let c = &mut *g;
                if c.last_io.elapsed() >= IDLE_PROBE {
                    // `ensure` probes an idle link and does nothing else when it is fine.
                    let _ = self.ensure(c);
                }
            }
            return self.up.load(Ordering::Acquire);
        }
        if self.reopening.swap(true, Ordering::AcqRel) {
            return false;
        }
        let target = {
            let c = self.conn.lock().unwrap();
            (Instant::now() >= c.retry_at).then(|| c.target.clone()).flatten()
        };
        let r = target.map(|t| {
            open_target(&t).and_then(|(mut link, boot)| {
                let (system, _) = hello(&mut link)?;
                link.greeted();
                if t.dial.is_none() {
                    link.set_read_timeout(None)?;
                }
                Ok((link, boot, system))
            })
        });
        let up = match r {
            None => false,
            Some(r) => {
                let mut g = self.conn.lock().unwrap();
                let c = &mut *g;
                let r = r.map_err(|e| e.to_string()).and_then(|(link, boot, system)| self.install(c, link, boot, system));
                match r {
                    Ok(()) => {
                        c.backoff = BACKOFF_MIN;
                        true
                    }
                    Err(e) => {
                        c.link = None;
                        c.up.store(false, Ordering::Release);
                        c.retry_at = Instant::now() + c.backoff;
                        c.backoff = (c.backoff * 2).min(BACKOFF_MAX);
                        if c.down_why != e {
                            eprintln!("[spark-gw] cell system link: {e} (next attempt in {} ms)", (c.retry_at - Instant::now()).as_millis());
                        }
                        c.down_why = e;
                        false
                    }
                }
            }
        };
        self.reopening.store(false, Ordering::Release);
        up
    }

    /// The link as the owner sees it, without waiting for a request in flight.
    pub fn status(&self) -> LinkStatus {
        let (down_why, offers_hit, offer_bytes_saved) = match self.conn.try_lock() {
            Ok(c) => (c.down_why.clone(), c.offers_hit, c.offer_bytes_saved),
            Err(_) => (String::new(), 0, 0),
        };
        LinkStatus {
            up: self.up.load(Ordering::Acquire),
            generation: self.generation.load(Ordering::Acquire),
            connects: self.connects(),
            system: self.system(),
            down_why,
            offers_hit,
            offer_bytes_saved,
        }
    }

    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn system(&self) -> String {
        self.system.lock().unwrap().clone()
    }

    /// Background mode: refuse at once while the link is down.
    fn fast_refusal(&self) -> Result<(), String> {
        if self.background && !self.up.load(Ordering::Acquire) {
            return Err("cell system link is down (reconnecting)".into());
        }
        Ok(())
    }

    /// Times the link was established since the gateway started (1: never reconnected).
    pub fn connects(&self) -> u64 {
        self.connects.load(Ordering::Relaxed)
    }

    /// Stage code + bundle and register the deploy of app `app` under its signed manifest `signed`
    /// (which names exactly this code and bundle; the cell system checks). `mem_bytes` is the per-cell memory ceiling,
    /// `max_cells` the tariff concurrency. A link that drops on the way (in the middle of an upload,
    /// say) is opened again and the deploy made once more: nothing ran yet, so that is safe.
    pub fn deploy(
        &self,
        tenant: u64,
        app: &str,
        signed: &[u8],
        cwasm: &[u8],
        bundle_blob: Option<Vec<u8>>,
        component: bool,
        mem_bytes: u64,
        max_cells: u32,
        warm_max: u32,
        idle_ms: u32,
    ) -> Result<RemoteDeploy, String> {
        self.fast_refusal()?;
        let code = sha256(cwasm);
        let bundle = bundle_blob.as_ref().map(|b| sha256(b));
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.blobs
            .entry(code)
            .or_insert_with(|| (if component { ArtifactKind::Component } else { ArtifactKind::Module }, Arc::new(cwasm.to_vec())));
        if let (Some(h), Some(b)) = (bundle, bundle_blob) {
            c.blobs.entry(h).or_insert_with(|| (ArtifactKind::Bundle, Arc::new(b)));
        }
        // (taking over what the node holds: the node's own number of this very deploy)
        let id = c.held_number(tenant, app, signed, mem_bytes).unwrap_or_else(|| self.next_deploy.fetch_add(1, Ordering::Relaxed));
        let rec = DeployRec { tenant, app: app.as_bytes().to_vec(), signed: signed.into(), code, bundle, mem_bytes, max_cells, warm_max, idle_ms, edge: None };
        // While it is being made the deploy is in no table, but a reconnect in the middle must keep
        // its artifacts: the second attempt uploads them again.
        c.making.insert(id, rec.clone());
        let mut attempt = 0;
        let r = loop {
            attempt += 1;
            if let Err(e) = self.ensure(&mut guard) {
                break Err(e);
            }
            let r;
            (guard, r) = self.register_unlocked(guard, id, &rec);
            match r {
                Ok(()) => break Ok(RemoteDeploy { id, component }),
                Err(Fail::App(e)) => break Err(e),
                Err(Fail::Link(e)) => {
                    if attempt == 2 || guard.target.is_none() {
                        break Err(io_err(e));
                    }
                }
            }
        };
        let c = &mut *guard;
        c.making.remove(&id);
        if r.is_ok() {
            c.deploys.insert(id, rec);
            c.last_io = Instant::now();
        }
        c.sweep_blobs();
        r
    }

    /// Register a deploy on the session there is. On a session with streams outside the lock —
    /// an upload takes as long as it takes, and invocations, other deploys and the usage pulls go
    /// on meanwhile. A failure of the link is dealt with here (the link is dropped — unless it is
    /// another session's by now), and is the caller's to try again.
    fn register_unlocked<'a>(&'a self, mut guard: std::sync::MutexGuard<'a, Conn>, id: u64, rec: &DeployRec) -> (std::sync::MutexGuard<'a, Conn>, Result<(), Fail>) {
        let (sess, epoch) = match guard.link.as_ref() {
            Some(Link::Streams(s)) => (s.sess.clone(), guard.epoch),
            _ => {
                let r = guard.register(id, rec);
                if let Err(Fail::Link(e)) = &r {
                    guard.lost(e);
                }
                return (guard, r);
            }
        };
        let plan = match guard.plan(rec) {
            Ok(plan) => plan,
            Err(e) => return (guard, Err(e)),
        };
        drop(guard);
        let mut staged = Staged::default();
        let r = register_via(&mut Via::Streams(&sess), id, rec, &plan, &mut staged, Some(&self.uploading));
        let mut guard = self.conn.lock().unwrap();
        if guard.epoch != epoch {
            // The session it was made on is over, and the one there is now knows nothing of this
            // deploy (it was in no table when that session was set up): made again there.
            let r = match r {
                Err(Fail::App(e)) => Err(Fail::App(e)),
                _ => Err(Fail::Link(io::Error::new(io::ErrorKind::ConnectionReset, "the session ended while the deploy was being made"))),
            };
            return (guard, r);
        }
        guard.staged(staged);
        if let Err(Fail::Link(e)) = &r {
            guard.lost(e);
        }
        (guard, r)
    }

    /// An exchange made outside the lock on the session numbered `epoch` found that session over.
    fn lost_at(&self, epoch: u64, e: &io::Error) {
        let mut c = self.conn.lock().unwrap();
        if c.epoch == epoch {
            c.lost(e);
        }
    }

    /// One short exchange: `frames` out, their one answer in. `check`: what the system must be
    /// for it, looked at once the link is there. On a session with streams the exchange has a
    /// stream of its own and is made outside the lock.
    fn call(&self, frames: &[Frame], check: impl FnOnce(&Conn) -> Result<(), String>) -> Result<Frame, String> {
        self.call_at(frames, check).map(|(f, _)| f)
    }

    /// [`RemoteCells::call`], and the number of the session the answer came on (for
    /// [`RemoteCells::out_of_step`]).
    fn call_at(&self, frames: &[Frame], check: impl FnOnce(&Conn) -> Result<(), String>) -> Result<(Frame, u64), String> {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        self.ensure(c)?;
        check(c)?;
        let (sess, epoch) = match c.link.as_mut() {
            None => return Err("cell system link is down".into()),
            Some(Link::Streams(s)) => (s.sess.clone(), c.epoch),
            Some(link) => {
                let r = frames.iter().try_for_each(|f| write_frame(link, 0, f)).and_then(|()| read_frame(link));
                return match r {
                    Ok((_, f)) => {
                        c.last_io = Instant::now();
                        Ok((f, c.epoch))
                    }
                    Err(e) => {
                        c.lost(&e);
                        Err(e.to_string())
                    }
                };
            }
        };
        drop(guard);
        match sess.call(frames) {
            Ok(f) => Ok((f, epoch)),
            Err(e) => {
                if sess.chan.down().is_some() {
                    self.lost_at(epoch, &e);
                }
                Err(e.to_string())
            }
        }
    }

    /// The answer to an exchange made on the session numbered `epoch` was not the frame that
    /// answers it. On a link without streams that is a byte stream out of step: the session is
    /// not to be trusted with the next exchange either — that session, not the one there is by
    /// now. On a session with streams the answer came on the exchange's own stream under its own
    /// number: nothing is out of step, the node answered otherwise than this gateway expects, and
    /// every other exchange goes on.
    fn out_of_step(&self, epoch: u64, what: &str) {
        let mut c = self.conn.lock().unwrap();
        if c.epoch == epoch && !matches!(c.link, Some(Link::Streams(_))) {
            c.lost(&io::Error::new(io::ErrorKind::InvalidData, what));
        }
    }

    /// How the node's own HTTPS entry serves `deploy` (docs/EDGE_CELLS.md phase 1b): kept with the
    /// deploy and sent now and on every later session. A system without an entry ignores it (it is
    /// not sent). A link error is not this call's failure: the next session sends it.
    pub fn set_edge(&self, deploy: &RemoteDeploy, e: EdgeRec) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        let Some(rec) = c.deploys.get_mut(&deploy.id) else { return };
        rec.edge = Some(e.clone());
        if c.link.is_some() {
            if let Err(Fail::Link(err)) = c.send_edge(deploy.id, &e) {
                c.lost(&err);
            }
        }
    }

    /// New per-call limits for the deploy's policy at the node's entry (the console's lease says
    /// other limits than the tariff it was deployed with), and the hidden variables that carry
    /// the lease's other per-call limits (`vars`: name, value — set or replaced); the switch and
    /// the rest of env stay. Sent only when something changed, and again on every new session as
    /// the rest of the policy.
    pub fn set_edge_limits(&self, deploy: &RemoteDeploy, limits: spark_proto::InvokeLimits, vars: &[(&str, Vec<u8>)]) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        let Some(rec) = c.deploys.get_mut(&deploy.id) else { return };
        let Some(e) = rec.edge.as_mut() else { return };
        let mut changed = e.limits != limits;
        e.limits = limits;
        for (name, value) in vars {
            match e.env.iter_mut().find(|(n, _)| n.as_slice() == name.as_bytes()) {
                Some((_, v)) if v == value => {}
                Some((_, v)) => {
                    *v = value.clone();
                    changed = true;
                }
                None => {
                    e.env.push((name.as_bytes().to_vec(), value.clone()));
                    e.env.sort();
                    changed = true;
                }
            }
        }
        if !changed {
            return;
        }
        let e = e.clone();
        if c.link.is_some() {
            if let Err(Fail::Link(err)) = c.send_edge(deploy.id, &e) {
                c.lost(&err);
            }
        }
    }

    /// One control exchange with a system that has its own HTTPS entry: `f` out, its one answer in.
    fn edge_exchange(&self, f: &Frame) -> Result<Frame, String> {
        self.edge_exchange_at(f).map(|(f, _)| f)
    }

    fn edge_exchange_at(&self, f: &Frame) -> Result<(Frame, u64), String> {
        self.call_at(std::slice::from_ref(f), |c| if c.edge { Ok(()) } else { Err("the cell system has no HTTPS entry of its own".into()) })
    }

    /// The certificate request of the node's own TLS key (PKCS#10, DER; docs/EDGE_CELLS.md,
    /// certificate). Empty: the node has not made one yet. A new request after a reboot of the node
    /// (a new key) needs a new certificate.
    pub fn edge_csr(&self) -> Result<Vec<u8>, String> {
        match self.edge_exchange(&Frame::EdgeCsr)? {
            Frame::EdgeCsrReply { csr } => Ok(csr),
            other => Err(format!("expected EdgeCsrReply, got {other:?}")),
        }
    }

    /// Hand the node a certificate chain for its key (leaf first, DER). `Ok`: it went to the
    /// node's entry, which checks it and serves new connections with it; whether it took it shows
    /// in the stats (`edge_cert_installed`, `edge_cert_refused`, `edge_cert_leaf`).
    pub fn edge_cert(&self, chain: Vec<Vec<u8>>) -> Result<(), String> {
        match self.edge_exchange(&Frame::EdgeCert { chain })? {
            Frame::EdgeCertTaken { error: None } => Ok(()),
            Frame::EdgeCertTaken { error: Some(e) } => Err(String::from_utf8_lossy(&e).into_owned()),
            other => Err(format!("expected EdgeCertTaken, got {other:?}")),
        }
    }

    /// Account `tenant` at the node's entry (docs/EDGE_CELLS.md, limits): `rps` requests a second
    /// (bursts of `EDGE_BURST` × that) and `calls` more calls until the next grant (set, not added).
    /// Kept and sent again on every session; a link error is not this call's failure.
    pub fn edge_grant(&self, tenant: u64, rps: u32, calls: u64) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.grants.insert(tenant, (rps, calls));
        if c.link.is_some() {
            if let Err(Fail::Link(err)) = c.send_grant(tenant, rps, calls) {
                c.lost(&err);
            }
        }
    }

    /// Account `tenant`'s plan for its apps' timers on the node (`caps=timers`, docs/TIMERS_NODE.md):
    /// Free or paid — the ceilings there. Kept and sent again on every session; sent now only when
    /// it changed. A link error is not this call's failure.
    pub fn edge_plan(&self, tenant: u64, free: bool) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if c.plans.insert(tenant, free) == Some(free) || c.link.is_none() {
            return;
        }
        if let Err(Fail::Link(err)) = c.send_plan(tenant, free) {
            c.lost(&err);
        }
    }

    /// Account `tenant`'s KV at the node's entry (`caps=kv`, GAPS D1): the plan's sizes and
    /// operations a request, and the lease of its monthly KV reads and writes (set, not added).
    /// Kept and sent again on every session; a link error is not this call's failure.
    pub fn edge_kv(&self, tenant: u64, g: EdgeKvGrant) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.kv_grants.insert(tenant, g);
        if c.link.is_some() {
            if let Err(Fail::Link(err)) = c.send_kv(tenant, g) {
                c.lost(&err);
            }
        }
    }

    /// Are the apps' KV operations at the entry the node's to count (`caps=kv` with `caps=edge`)?
    pub fn has_kv(&self) -> bool {
        self.caps.load(Ordering::Acquire) & Caps::KV != 0
    }

    /// The KV operations of the entry's requests per deploy since the last time it was asked
    /// (handed over, counted from zero again). A system without `caps=kv`: none.
    pub fn edge_kv_usage(&self) -> Result<Vec<spark_proto::EdgeKvUse>, String> {
        if !self.has_kv() {
            return Ok(Vec::new());
        }
        match self.edge_exchange_at(&Frame::EdgeKvUsage)? {
            (Frame::EdgeKvUsageReply { items }, _) => Ok(items),
            (other, epoch) => {
                self.out_of_step(epoch, "expected EdgeKvUsageReply");
                Err(format!("expected EdgeKvUsageReply, got {other:?}"))
            }
        }
    }

    /// Does the system keep its apps' timers itself (`caps=timers` with `caps=edge` in its last
    /// `Hello`)? Then the timers of the apps deployed there are the node's, not this gateway's.
    pub fn has_timers(&self) -> bool {
        self.caps.load(Ordering::Acquire) & Caps::TIMERS != 0
    }

    /// Sessions so far on a boot of the system this gateway had not seen (its first one too).
    pub fn boots(&self) -> u64 {
        self.boots.load(Ordering::Acquire)
    }

    /// Does the node's entry answer 503 for the apps coming back after its reboot (`caps=coming`)?
    pub fn has_coming(&self) -> bool {
        self.caps.load(Ordering::Acquire) & Caps::COMING != 0
    }

    /// The owner brings every app back after the node's reboot and says which (§12): sessions on
    /// a new boot begin with "every miss is coming" until it does.
    pub fn set_coming(&self, on: bool) {
        self.coming_on.store(on, Ordering::Release);
    }

    /// Tell the node which apps are coming back (`first`: the list anew; `all`: every miss).
    /// `false`: the node does not take it (no `caps=coming`).
    pub fn edge_coming(&self, first: bool, all: bool, names: &[String]) -> Result<bool, String> {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.coming {
            return Ok(false);
        }
        let names: Vec<Vec<u8>> = names.iter().filter(|n| !n.is_empty() && n.len() <= spark_proto::COMING_NAME_MAX).map(|n| n.as_bytes().to_vec()).collect();
        if let Err(e) = c.send_coming(first, all, &names) {
            c.lost(&e);
            return Err(e.to_string());
        }
        c.last_io = Instant::now();
        Ok(true)
    }

    /// Which coming apps were asked for at the node's entry since the last ask, how many names its
    /// list holds and how many more deploys it has room for. `None`: no `caps=coming`.
    pub fn edge_coming_ask(&self) -> Result<Option<(Vec<String>, u32, u32)>, String> {
        if !self.has_coming() {
            return Ok(None);
        }
        match self.call_at(&[Frame::EdgeComingAsk], |c| if c.coming { Ok(()) } else { Err("the cell system takes no list of coming apps".into()) })?.0 {
            Frame::EdgeComingReply { asked, coming, room } => Ok(Some((asked.into_iter().map(|n| String::from_utf8_lossy(&n).into_owned()).collect(), coming, room))),
            other => Err(format!("expected EdgeComingReply, got {other:?}")),
        }
    }

    /// Does the node answer which apps to load before their timers (`caps=timers-due`)?
    pub fn has_timers_due(&self) -> bool {
        self.caps.load(Ordering::Acquire) & Caps::TIMERS_DUE != 0
    }

    /// The gateway's ask of the node which apps to load before their timers come
    /// (`uno_timers::due::Ask` JSON in, `Reply` JSON out). `Err`: no answer, or the node does not
    /// answer such asks.
    pub fn timers_due(&self, ask: &[u8]) -> Result<(u16, Vec<u8>), String> {
        if !self.has_timers_due() {
            return Err("the cell system does not answer which apps to load for their timers".into());
        }
        self.timers_exchange(&Frame::TimersApi { deploy: 0, free: false, method: "POST".into(), path: spark_proto::TIMERS_DUE_PATH.into(), body: ask.to_vec() })
    }

    /// One call of `env.TIMERS` (or the owner's API) for the app of `deploy`, answered by the node
    /// that keeps its timers: the status and the JSON as the node said them. `Err`: no answer (the
    /// link is down, or the system keeps no timers).
    pub fn timers_api(&self, deploy: u64, free: bool, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let f = Frame::TimersApi { deploy, free, method: method.into(), path: path.into(), body: body.to_vec() };
        self.timers_exchange(&f)
    }

    /// The app's timers as this gateway kept them (`uno_timers::AppTimers` JSON) handed to the node
    /// once (docs/TIMERS_NODE.md): 200 — taken, 409 — it has its own; either way the gateway's copy
    /// is done with. `Err`: no answer.
    pub fn timers_import(&self, deploy: u64, json: Vec<u8>) -> Result<u16, String> {
        self.timers_exchange(&Frame::TimersImport { deploy, json }).map(|(status, _)| status)
    }

    fn timers_exchange(&self, f: &Frame) -> Result<(u16, Vec<u8>), String> {
        if !self.has_timers() {
            return Err("the cell system keeps no timers".into());
        }
        match self.edge_exchange_at(f)? {
            (Frame::TimersApiReply { status, json }, _) => Ok((status, json)),
            (other, epoch) => {
                self.out_of_step(epoch, "expected TimersApiReply");
                Err(format!("expected TimersApiReply, got {other:?}"))
            }
        }
    }

    /// What the node's entry served per deploy since the last time it was asked: the node hands
    /// its counts over and starts again from zero (a reply lost on the way is calls not billed).
    /// With it, the last requests for the apps' logs and how many older ones did not fit.
    pub fn edge_usage(&self) -> Result<(Vec<spark_proto::EdgeUse>, Vec<spark_proto::EdgeLog>, u64), String> {
        match self.edge_exchange(&Frame::EdgeUsage)? {
            Frame::EdgeUsageReply { items, logs, logs_dropped } => Ok((items, logs, logs_dropped)),
            other => Err(format!("expected EdgeUsageReply, got {other:?}")),
        }
    }

    /// A session that does not know the node's secrets key yet asks for it again; once it has it,
    /// every deploy's secrets go to the node. Called with every sync (5 s); nothing to do on a
    /// system without `caps=seal` or with the key known. A link error is not this call's failure.
    ///
    /// On a session with streams the question goes outside the link's lock, as [`RemoteCells::call_at`]
    /// does (review 11.11): the node answers it after the calls ahead of it, and every invoke and
    /// deploy would wait for the lock meanwhile. A node that gives no key is asked each time later
    /// ([`Conn::seal_answer`]).
    pub fn edge_seal_refresh(&self) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if !c.seal || c.seal_pk.is_some() || c.link.is_none() || Instant::now() < c.seal_ask_at {
            return;
        }
        let (sess, epoch) = match c.link.as_ref() {
            Some(Link::Streams(s)) => (s.sess.clone(), c.epoch),
            _ => {
                // one exchange at a time on this link anyway: under the lock, as before
                let r = c.ask_seal_key().and_then(|()| c.send_all_secrets());
                match r {
                    Err(Fail::Link(e)) => c.lost(&e),
                    Err(Fail::App(e)) => eprintln!("[spark-gw] the node's secrets key: {e}"),
                    Ok(()) => {}
                }
                return;
            }
        };
        // no second question while this one is out
        c.seal_ask_at = Instant::now() + sess.answer_wait;
        drop(guard);
        let r = sess.call(&[Frame::EdgeSealKey]);
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        if c.epoch != epoch || c.link.is_none() || c.seal_pk.is_some() {
            return; // another session asks for its own
        }
        c.seal_ask_at = Instant::now();
        let r = match r {
            // an answer on its own stream that is not the key's: the node's, the session is fine
            Ok(f) => match c.seal_answer(f) {
                Err(Fail::Link(e)) => Err(Fail::App(e.to_string())),
                r => r,
            }
            .and_then(|()| c.send_all_secrets()),
            Err(e) => Err(sess.fail(e)),
        };
        match r {
            Err(Fail::Link(e)) => c.lost(&e),
            Err(Fail::App(e)) => {
                eprintln!("[spark-gw] the node's secrets key: {e}");
                if c.seal_pk.is_none() && Instant::now() >= c.seal_ask_at {
                    c.seal_ask_at = Instant::now() + c.seal_ask_wait;
                    c.seal_ask_wait = (c.seal_ask_wait * 2).min(SEAL_ASK_MAX);
                }
            }
            Ok(()) => {}
        }
    }

    /// Does the node hold the apps' secrets, and has this session its key? (`/healthz`, checks)
    pub fn seal_state(&self) -> (bool, bool) {
        let c = self.conn.lock().unwrap();
        (c.seal, c.seal_pk.is_some())
    }

    /// Does the system have its own HTTPS entry (`caps=edge` in its `Hello`)?
    pub fn has_edge(&self) -> bool {
        self.caps.load(Ordering::Acquire) & Caps::EDGE != 0
    }

    /// One invocation: send `Invoke`, serve the cell's host calls through `io`, collect the answer.
    /// On a link without streams the gateway holds the one connection for the invocation's
    /// duration; other invocations wait on the mutex, bounded by admission. On a session with
    /// streams the invocation has a stream of its own and nothing here waits for it: up to
    /// [`INVOKE_STREAMS`] are across at once, the node runs them one after the other.
    pub fn invoke(
        &self,
        deploy: &RemoteDeploy,
        limits: spark_proto::InvokeLimits,
        req: spark_core::host::Request,
        io: &mut GwIo,
    ) -> Result<RemoteDone, String> {
        self.fast_refusal()?;
        let asked = Instant::now();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut guard = self.conn.lock().unwrap();
            let c = &mut *guard;
            self.ensure(c)?;
            if !c.deploys.contains_key(&deploy.id) {
                return Err("this deploy is not registered on the cell system (it was refused after a reconnect)".into());
            }
            let (sess, epoch) = match c.link.as_mut() {
                None => return Err("cell system link is down".into()),
                Some(Link::Streams(s)) => (s.sess.clone(), c.epoch),
                Some(link) => {
                    let id = self.next_inv.fetch_add(1, Ordering::Relaxed);
                    return match self.exchange(link, id, false, deploy, limits, req, io, asked.elapsed()) {
                        Ok(done) => {
                            c.last_io = Instant::now();
                            Ok(done)
                        }
                        // Not repeated: the cell may have run part of the request (and made host calls).
                        Err(e) => {
                            c.lost(&e);
                            Err(io_err(e))
                        }
                    };
                }
            };
            drop(guard);
            let _busy = sess.busy();
            let _slot = sess.slots.take();
            sess.settle();
            let mut s = match sess.chan.open(service::INVOKE, false, None) {
                Ok(s) => s,
                Err(e) => {
                    // The session ended between the look at it and the stream: nothing was sent,
                    // so the request is as good as new — once more, on the session there is next.
                    self.lost_at(epoch, &e);
                    if attempt == 1 && !self.background {
                        continue;
                    }
                    return Err(io_err(e));
                }
            };
            return match self.exchange(&mut s, sess.next_id(), true, deploy, limits, req, io, asked.elapsed()) {
                Ok(done) => {
                    // The gateway's end of the stream; the node's came with `Done`.
                    let _ = s.finish();
                    Ok(done)
                }
                // Not repeated: the cell may have run part of the request (and made host calls).
                // The stream is let go of as it is: the node is told to give the invocation up.
                // The session is lost only if it is the session that failed.
                Err(e) => {
                    if sess.chan.down().is_some() {
                        self.lost_at(epoch, &e);
                    }
                    Err(io_err(e))
                }
            };
        }
    }

    /// The frames of one invocation over `conn` under the number `id`. `queued`: a stream of a
    /// session with streams — the node may have other invocations before this one, and the time
    /// it has run is counted from its first frame, not from the request.
    #[allow(clippy::too_many_arguments)]
    fn exchange<S: Read + Write>(
        &self,
        conn: &mut S,
        id: u64,
        queued: bool,
        deploy: &RemoteDeploy,
        limits: spark_proto::InvokeLimits,
        req: spark_core::host::Request,
        io: &mut GwIo,
        waited: Duration,
    ) -> io::Result<RemoteDone> {
        let step = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        let wall_us = limits.wall_us;
        let env: Vec<(Vec<u8>, Vec<u8>)> = req.env.iter().map(|(k, v)| (k.clone().into_bytes(), v.clone().into_bytes())).collect();
        write_frame(
            conn,
            id,
            &Frame::Invoke { deploy: deploy.id, limits, seed: req.seed, realtime_ns: req.realtime_ns, env, head: req.head, body: req.body },
        )?;

        let start = Instant::now();
        // For the wall clock of host calls. The node keeps the invocation's wall limit itself;
        // this one only keeps the gateway from working on a host call longer than the cell can
        // wait for it. Behind other invocations at the node the time until the first frame is
        // mostly theirs: counting it would cut this one's host calls short.
        let mut running = (!queued).then_some(start);
        let mut response = None;
        let mut logs = Vec::new();
        let mut error = None;
        let mut trace = None;
        let mut runtime_init_us = 0;
        let mut heap_bytes = 0;
        // Where a slow invocation spent its time (slow_call): (frame, at µs, host call served in µs).
        let mut steps: Vec<(&'static str, u64, u64)> = Vec::new();
        loop {
            let (fid, frame) = read_frame(conn)?;
            if fid != id {
                return Err(step(format!("frame for invocation {fid}, expected {id}")));
            }
            let running = *running.get_or_insert_with(Instant::now);
            match frame {
                Frame::HostCall { call_id, call } => {
                    // Same executor as the in-process cell (Sleep is a Local host call too);
                    // wall_left shortens as the invocation runs.
                    let elapsed = start.elapsed().as_micros() as u64;
                    let wall_left = wall_us.saturating_sub(running.elapsed().as_micros() as u64);
                    let result = io.call(call, wall_left);
                    steps.push(("host call", elapsed, start.elapsed().as_micros() as u64 - elapsed));
                    write_frame(conn, id, &Frame::HostCallResult { call_id, result })?;
                }
                Frame::Response { head, body } => {
                    steps.push(("response", start.elapsed().as_micros() as u64, 0));
                    response = Some((head, body))
                }
                Frame::Log { level, text } => logs.push((level, String::from_utf8_lossy(&text).into_owned())),
                Frame::Error { text } => error = Some(String::from_utf8_lossy(&text).into_owned()),
                Frame::CellInfo { runtime_init_us: ri, heap_bytes: hb } => {
                    runtime_init_us = ri;
                    heap_bytes = hb;
                }
                Frame::Trace(t) => trace = Some(t),
                Frame::Done { outcome, usage } => {
                    slow_call(deploy.id, waited, start.elapsed(), &steps, trace.as_ref());
                    let response = if outcome == Outcome::Ok { response } else { None };
                    return Ok(RemoteDone {
                        fin: Finished { outcome, usage, response, error },
                        logs,
                        trace,
                        runtime_init_us,
                        heap_bytes,
                    });
                }
                f => return Err(step(format!("unexpected frame from the cell: {f:?}"))),
            }
        }
    }

    /// Forget a deploy on the system: its cells are destroyed (no reply on the wire).
    pub fn undeploy(&self, deploy: u64) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        c.deploys.remove(&deploy);
        c.sweep_blobs();
        // A link that is down needs nothing: the next session starts without this deploy.
        if let Some(link) = c.link.as_mut() {
            match link.tell(&Frame::Undeploy { deploy }) {
                Ok(()) => c.last_io = Instant::now(),
                Err(e) => c.lost(&e),
            }
        }
    }

    /// Ask the system to evict the deploy's warm cell (no reply on the wire). The deploy stays
    /// registered here and there: its next invocation is a cold start.
    pub fn evict(&self, deploy: u64) {
        let mut guard = self.conn.lock().unwrap();
        let c = &mut *guard;
        // A link that is down needs nothing: a new session starts without cells.
        if let Some(link) = c.link.as_mut() {
            match link.tell(&Frame::Evict { deploy }) {
                Ok(()) => c.last_io = Instant::now(),
                Err(e) => c.lost(&e),
            }
        }
    }

    /// TESTS: the link as a compromised gateway would use it. The frames go to the cell system
    /// exactly as given, on the control path, and its one answer comes back — nothing the gateway
    /// itself would check, sign or remember is involved.
    pub fn dev_exchange(&self, frames: &[Frame]) -> Result<Frame, String> {
        self.call(frames, |_| Ok(()))
    }

    pub fn stats(&self) -> Vec<(String, u64)> {
        let r = self.call_at(&[Frame::Stats], |_| Ok(()));
        if let Ok((f, epoch)) = &r {
            if !matches!(f, Frame::StatsReply { .. }) {
                self.out_of_step(*epoch, "expected StatsReply");
            }
        }
        let c = self.conn.lock().unwrap();
        match r {
            Ok((Frame::StatsReply { items }, _)) => {
                let mut out: Vec<(String, u64)> =
                    items.into_iter().map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), v)).collect();
                if c.target.is_some() {
                    out.push(("gateway_link_connects".into(), self.connects()));
                    // 1: the session has streams (every exchange its own; invocations, uploads and
                    // the short exchanges together). 0: one exchange at a time.
                    out.push(("gateway_link_streams".into(), matches!(c.link, Some(Link::Streams(_))) as u64));
                    c.recon.stats(&mut out);
                }
                if !c.system_deploys.is_empty() {
                    out.push(("gateway_system_deploys_ok".into(), c.system_down.is_none() as u64));
                }
                out
            }
            Ok(_) | Err(_) => Vec::new(),
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> String {
    format!("cell system link: {e}")
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A cell system of one connection over plain TCP: preamble, `Hello`, then every artifact is
    /// stored and every deploy taken (`refuse` names an app that is not); the frames it saw come
    /// back when the connection ends.
    fn system(refuse: &'static str) -> (String, std::thread::JoinHandle<Vec<Frame>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: b"test system; sign_target=x86_64-unknown-none".to_vec(), max_cells: 4 }).unwrap();
            let mut seen = Vec::new();
            while let Ok((_, fr)) = read_frame(&mut s) {
                seen.push(fr.clone());
                match fr {
                    Frame::Artifact { hash, .. } => write_frame(&mut s, 0, &Frame::ArtifactStored { hash, error: None }).unwrap(),
                    Frame::DeploySigned { deploy, app, .. } => {
                        let error = (app == refuse.as_bytes()).then(|| b"no room for it".to_vec());
                        write_frame(&mut s, 0, &Frame::Deployed { deploy, error }).unwrap();
                    }
                    Frame::Stats => write_frame(&mut s, 0, &Frame::StatsReply { items: vec![(b"sign_target=x86_64-unknown-none".to_vec(), 1)] }).unwrap(),
                    _ => {}
                }
            }
            seen
        });
        (addr, h)
    }

    /// `invoke_len` is the size of the message the node's broker makes for the cell (postcard of
    /// `CellIn::Invoke`), across the widths of its numbers and lengths.
    #[test]
    fn invoke_len_is_the_size_of_the_cells_message() {
        use spark_proto::cell::CellIn;
        let lens = [0usize, 1, 127, 128, 16_383, 16_384, (1 << 21) - 1, 1 << 21];
        let nums = [0u64, 127, 128, 1 << 35, u64::MAX];
        for (i, &n) in lens.iter().enumerate() {
            let x = nums[i % nums.len()];
            let limits = spark_proto::InvokeLimits { cpu_us: x, wall_us: nums[(i + 1) % nums.len()], mem_bytes: 64 << 20 };
            let env: Vec<(String, String)> = (0..i * 40).map(|k| (format!("K{k}"), "v".repeat(k % 130))).collect();
            let req = spark_core::host::Request { head: vec![1; lens[(i + 3) % lens.len()] % 20_000], body: vec![2; n], seed: [9; 32], realtime_ns: x, env };
            let cell = CellIn::Invoke {
                limits: limits.clone(),
                seed: req.seed,
                realtime_ns: req.realtime_ns,
                env: req.env.iter().map(|(k, v)| (k.clone().into_bytes(), v.clone().into_bytes())).collect(),
                head: req.head.clone(),
                body: req.body.clone(),
            };
            assert_eq!(invoke_len(&limits, &req), spark_proto::head_to_bytes(&cell).len(), "body {n}, number {x}");
        }
    }

    #[test]
    fn the_gateways_own_deploy_is_registered_at_once_and_its_bytes_are_kept() {
        let (addr, sys) = system("nobody");
        let r = RemoteCells::connect(&addr).unwrap();
        let cwasm = b"\0asm-not-really-but-bytes".to_vec();
        assert_eq!(r.system_deploys_ok(), None);
        assert_eq!(r.set_system_deploy(spark_bmsg::OPRUN_DEPLOY, "fnd-oprun", b"signed", &cwasm, 64 << 20), Ok(true));
        assert_eq!(r.system_deploys_ok(), Some(Ok(())));
        // An app's deploy after it: the system blob is not swept with the app's (plain TCP keeps no copies).
        r.deploy(7, "app", b"signed-app", b"app-code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        {
            let c = r.conn.lock().unwrap();
            assert!(c.blobs.is_empty() && c.system_blobs.len() == 1 && c.system_deploys.len() == 1);
        }
        // The same id again replaces the record and its bytes.
        assert_eq!(r.set_system_deploy(spark_bmsg::OPRUN_DEPLOY, "fnd-oprun", b"signed2", b"v2", 64 << 20), Ok(true));
        assert_eq!(r.stats().iter().find(|(k, _)| k == "gateway_system_deploys_ok").map(|(_, v)| *v), Some(1));
        drop(r);
        let seen = sys.join().unwrap();
        let deploys: Vec<(u64, u64, Vec<u8>, u32, u32)> = seen.iter().filter_map(|f| match f {
            Frame::DeploySigned { deploy, tenant, app, max_cells, warm_max, .. } => Some((*deploy, *tenant, app.clone(), *max_cells, *warm_max)),
            _ => None,
        }).collect();
        assert_eq!(deploys[0], (spark_bmsg::OPRUN_DEPLOY, 0, b"fnd-oprun".to_vec(), 1, 1));
        assert_eq!((deploys[1].0, deploys[1].1), (1, 7));
        assert_eq!(deploys[2].0, spark_bmsg::OPRUN_DEPLOY);
        let uploads: Vec<[u8; 32]> = seen.iter().filter_map(|f| match f { Frame::Artifact { hash, .. } => Some(*hash), _ => None }).collect();
        assert_eq!(uploads, vec![sha256(&cwasm), sha256(b"app-code"), sha256(b"v2")]);
    }

    #[test]
    fn a_refused_system_deploy_is_said_and_the_apps_still_deploy() {
        let (addr, _sys) = system("fnd-oprun");
        let r = RemoteCells::connect(&addr).unwrap();
        assert_eq!(r.set_system_deploy(spark_bmsg::OPRUN_DEPLOY, "fnd-oprun", b"signed", b"code", 64 << 20), Err("no room for it".into()));
        assert_eq!(r.system_deploys_ok(), Some(Err("no room for it".into())));
        assert!(r.is_up());
        r.deploy(7, "app", b"signed-app", b"app-code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        assert_eq!(r.stats().iter().find(|(k, _)| k == "gateway_system_deploys_ok").map(|(_, v)| *v), Some(0));
    }

    /// A system of one connection whose `Hello` says `label`: deploys taken, `TimersApi` answered
    /// with its method and path back (status 201 for POST, else 200), `TimersImport` with the next
    /// of `imports` (then 500); the frames it saw come back when the connection ends.
    fn timers_system(label: &'static str, imports: Vec<u16>) -> (String, std::thread::JoinHandle<Vec<Frame>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: label.as_bytes().to_vec(), max_cells: 4 }).unwrap();
            let mut imports = imports.into_iter();
            let mut seen = Vec::new();
            while let Ok((_, fr)) = read_frame(&mut s) {
                seen.push(fr.clone());
                match fr {
                    Frame::Artifact { hash, .. } => write_frame(&mut s, 0, &Frame::ArtifactStored { hash, error: None }).unwrap(),
                    Frame::DeploySigned { deploy, .. } => write_frame(&mut s, 0, &Frame::Deployed { deploy, error: None }).unwrap(),
                    Frame::TimersApi { deploy, method, path, .. } => {
                        let json = serde_json::json!({"deploy": deploy, "method": method, "path": path}).to_string().into_bytes();
                        write_frame(&mut s, 0, &Frame::TimersApiReply { status: if method == "POST" { 201 } else { 200 }, json }).unwrap();
                    }
                    Frame::TimersImport { .. } => write_frame(&mut s, 0, &Frame::TimersApiReply { status: imports.next().unwrap_or(500), json: b"{}".to_vec() }).unwrap(),
                    Frame::EdgeKvUsage => {
                        let items = vec![spark_proto::EdgeKvUse { deploy: 1, reads: 3, writes: 2, refused: 1 }];
                        write_frame(&mut s, 0, &Frame::EdgeKvUsageReply { items }).unwrap()
                    }
                    _ => {}
                }
            }
            seen
        });
        (addr, h)
    }

    #[test]
    fn a_node_that_keeps_timers_gets_the_plans_the_calls_and_the_imports() {
        let (addr, sys) = timers_system("node; caps=edge caps=timers", vec![200, 409]);
        let r = RemoteCells::connect(&addr).unwrap();
        assert!(r.has_timers());
        let d = r.deploy(7, "bot", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        r.edge_plan(7, true);
        r.edge_plan(7, true); // the same plan again: nothing new to say
        r.edge_plan(7, false);
        let (st, json) = r.timers_api(d.id, false, "POST", "/v1/timers", br#"{"in_s":5}"#).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!((st, v["deploy"].as_u64(), v["path"].as_str()), (201, Some(d.id), Some("/v1/timers")));
        assert_eq!(r.timers_import(d.id, br#"{"account":7,"timers":[]}"#.to_vec()), Ok(200));
        assert_eq!(r.timers_import(d.id, b"{}".to_vec()), Ok(409));
        assert_eq!(r.timers_import(d.id, b"{}".to_vec()), Ok(500));
        drop(r);
        let seen = sys.join().unwrap();
        let plans: Vec<(u64, bool)> = seen.iter().filter_map(|f| match f { Frame::EdgePlan { tenant, free } => Some((*tenant, *free)), _ => None }).collect();
        assert_eq!(plans, [(7, true), (7, false)]);
        let api: Vec<(u64, bool, Vec<u8>)> = seen.iter().filter_map(|f| match f { Frame::TimersApi { deploy, free, body, .. } => Some((*deploy, *free, body.clone())), _ => None }).collect();
        assert_eq!(api, [(d.id, false, br#"{"in_s":5}"#.to_vec())]);
        assert_eq!(seen.iter().filter(|f| matches!(f, Frame::TimersImport { .. })).count(), 3);
    }

    /// GAPS D4: a node that keeps the timers of apps it has not deployed (`caps=timers-due`) is
    /// asked which to load (deploy 0 on its path); an older node is not asked at all.
    #[test]
    fn a_node_with_caps_timers_due_is_asked_which_apps_to_load() {
        let (addr, sys) = timers_system("node; caps=edge caps=timers caps=timers-due", vec![]);
        let r = RemoteCells::connect(&addr).unwrap();
        assert!(r.has_timers() && r.has_timers_due());
        let (st, json) = r.timers_due(br#"{"ahead_ms":120000}"#).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!((st, v["deploy"].as_u64(), v["path"].as_str()), (201, Some(0), Some(spark_proto::TIMERS_DUE_PATH))); // the fake answers POST so
        drop(r);
        let seen = sys.join().unwrap();
        assert!(seen.iter().any(|f| matches!(f, Frame::TimersApi { deploy: 0, body, .. } if body == br#"{"ahead_ms":120000}"#)));
        for label in ["old node; caps=edge caps=timers", "no entry; caps=timers caps=timers-due"] {
            let (addr, sys) = timers_system(label, vec![]);
            let r = RemoteCells::connect(&addr).unwrap();
            assert!(!r.has_timers_due(), "{label}");
            assert!(r.timers_due(b"{}").is_err(), "{label}");
            drop(r);
            let seen = sys.join().unwrap();
            assert!(!seen.iter().any(|f| matches!(f, Frame::TimersApi { .. })), "{label}: {seen:?}");
        }
    }

    /// GAPS D1: a node whose apps' KV at the entry is its own (`caps=kv`) gets each account's KV
    /// grant (and again on a new session) and hands its counts over; one without gets none of it.
    #[test]
    fn a_node_with_caps_kv_gets_the_kv_grants_and_gives_its_counts() {
        let g = EdgeKvGrant { bytes: 1 << 30, value_max: 1 << 20, ops_per_call: 10_000, reads: 5000, writes: 700 };
        let (addr, sys) = timers_system("node; caps=edge caps=timers caps=kv", vec![]);
        let r = RemoteCells::connect(&addr).unwrap();
        assert!(r.has_kv());
        r.edge_kv(7, g);
        r.edge_kv(7, EdgeKvGrant { reads: 4000, ..g });
        assert_eq!(r.edge_kv_usage().unwrap(), vec![spark_proto::EdgeKvUse { deploy: 1, reads: 3, writes: 2, refused: 1 }]);
        drop(r);
        let seen = sys.join().unwrap();
        let kv: Vec<(u64, u64, u32, u64)> = seen.iter().filter_map(|f| match f { Frame::EdgeKv { tenant, value_max, ops_per_call, reads, .. } => Some((*tenant, *value_max, *ops_per_call, *reads)), _ => None }).collect();
        assert_eq!(kv, [(7, 1 << 20, 10_000, 5000), (7, 1 << 20, 10_000, 4000)]);
        for label in ["old node; caps=edge caps=timers", "no entry; caps=kv"] {
            let (addr, sys) = timers_system(label, vec![]);
            let r = RemoteCells::connect(&addr).unwrap();
            assert!(!r.has_kv(), "{label}");
            r.edge_kv(7, g);
            assert_eq!(r.edge_kv_usage().unwrap(), vec![], "{label}");
            drop(r);
            let seen = sys.join().unwrap();
            assert!(!seen.iter().any(|f| matches!(f, Frame::EdgeKv { .. } | Frame::EdgeKvUsage)), "{label}: {seen:?}");
        }
    }

    #[test]
    fn a_system_without_caps_timers_is_sent_none_of_them() {
        for label in ["old node; caps=edge", "no entry; caps=timers"] {
            let (addr, sys) = timers_system(label, vec![]);
            let r = RemoteCells::connect(&addr).unwrap();
            assert!(!r.has_timers(), "{label}");
            let d = r.deploy(7, "bot", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
            r.edge_plan(7, true);
            assert!(r.timers_api(d.id, true, "GET", "/v1/timers", b"").is_err());
            assert!(r.timers_import(d.id, b"{}".to_vec()).is_err());
            drop(r);
            let seen = sys.join().unwrap();
            assert!(!seen.iter().any(|f| matches!(f, Frame::EdgePlan { .. } | Frame::TimersApi { .. } | Frame::TimersImport { .. })), "{label}: {seen:?}");
        }
    }

    /// A system of one connection that answers every `Invoke` by making the host calls `calls`
    /// in order (each a `HostCall` frame whole, as the manager sends one it gathered in parts),
    /// then `Done`. The results it got, per invocation, come back when the connection ends.
    fn calling_system(calls: Vec<spark_proto::HostCall>) -> (String, std::thread::JoinHandle<Vec<Vec<spark_proto::HostResult>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: b"node; caps=kv".to_vec(), max_cells: 4 }).unwrap();
            let mut got = Vec::new();
            while let Ok((id, fr)) = read_frame(&mut s) {
                match fr {
                    Frame::Artifact { hash, .. } => write_frame(&mut s, 0, &Frame::ArtifactStored { hash, error: None }).unwrap(),
                    Frame::DeploySigned { deploy, .. } => write_frame(&mut s, 0, &Frame::Deployed { deploy, error: None }).unwrap(),
                    Frame::Invoke { .. } => {
                        let mut results = Vec::new();
                        for (n, call) in calls.iter().enumerate() {
                            write_frame(&mut s, id, &Frame::HostCall { call_id: n as u32, call: call.clone() }).unwrap();
                            match read_frame(&mut s).unwrap() {
                                (rid, Frame::HostCallResult { call_id, result }) if rid == id && call_id == n as u32 => results.push(result),
                                f => panic!("expected the call's result, got {f:?}"),
                            }
                        }
                        got.push(results);
                        let usage = spark_proto::Usage::default();
                        write_frame(&mut s, id, &Frame::Done { outcome: Outcome::Ok, usage }).unwrap();
                    }
                    _ => {}
                }
            }
            got
        });
        (addr, h)
    }

    /// GAPS D1b: on the gateway's path a cell's `KvPut` of 1 MiB comes from the node as one
    /// `HostCall` frame over 1 MiB (the manager gathered the cell's parts, `pump`); the gateway
    /// runs it under the account's plan: written on Plus and read back whole; on Free (64 KiB)
    /// `TooLarge` and nothing written; a second invocation on the same link still works.
    #[test]
    fn a_host_call_over_one_mailbox_from_the_node_runs_under_the_plan() {
        use crate::fetch::FetchPolicy;
        use crate::plan::Plan;
        use spark_proto::{ErrCode, HostCall, HostReply};
        let mib: Vec<u8> = (0..1u32 << 20).map(|i| (i * 31 % 251) as u8).collect();
        let calls = vec![
            HostCall::KvPut { ns: b"kv".to_vec(), key: b"mib".to_vec(), value: mib.clone(), opts: vec![] },
            HostCall::KvGet { ns: b"kv".to_vec(), key: b"mib".to_vec() },
        ];
        let frame = spark_proto::encode(1, &Frame::HostCall { call_id: 0, call: calls[0].clone() });
        assert!(frame.len() > spark_bmsg::CELL_MSG_MAX && frame.len() <= spark_bmsg::CALL_MSG_MAX + 64);
        let (addr, sys) = calling_system(calls);
        let r = RemoteCells::connect(&addr).unwrap();
        let d = r.deploy(7, "kvapp", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        let limits = spark_proto::InvokeLimits { cpu_us: 1_000_000, wall_us: 10_000_000, mem_bytes: 64 << 20 };
        let req = || spark_core::host::Request { head: b"{}".to_vec(), body: vec![], seed: [0; 32], realtime_ns: 0, env: vec![] };
        for plan in [Plan::Plus, Plan::Free] {
            let mut io = crate::exec::parallel_fetch_tests::io(FetchPolicy::default(), plan);
            Arc::get_mut(&mut io.spark).unwrap().kv = vec!["kv".into()];
            let done = r.invoke(&d, limits.clone(), req(), &mut io).unwrap();
            assert_eq!(done.fin.outcome, Outcome::Ok, "{plan:?}");
        }
        drop(r);
        let got = sys.join().unwrap();
        assert_eq!(got.len(), 2);
        assert!(matches!(got[0][0], Ok(HostReply::Int(_))), "Plus: {:?}", got[0][0]);
        assert_eq!(got[0][1], Ok(HostReply::Bytes(mib)), "Plus reads the MiB back whole");
        assert_eq!(got[1][0], Err(ErrCode::TooLarge), "Free: over its 64 KiB");
        assert_eq!(got[1][1], Err(ErrCode::NotFound), "Free: nothing written (its own store)");
    }

    // ------------------------------------------------------------------ a session with streams

    /// A node with streams (docs/CONTROL_CHANNEL.md §5), sessions over the shared key: its
    /// greeting on a stream it opens itself; every stream the gateway opens is served by a thread
    /// of its own, which answers under the number the stream's frames carry. An artifact it has
    /// seen it holds for good (one boot). An `Invoke` whose body is `reset` gets its stream reset;
    /// every other one makes the host calls `calls`, then answers with its body.
    struct StreamNode {
        addr: String,
        /// What it saw, in the order of arrival: session, the stream's service, the frame's
        /// number, the frame (an artifact's chunks are not kept).
        seen: Arc<Mutex<Vec<Seen>>>,
        /// Invocations wait at the node while this is true.
        hold: Arc<(Mutex<bool>, Condvar)>,
        /// The node's end of every session made.
        chans: Arc<Mutex<Vec<Chan>>>,
        /// The session ends in the middle of the next upload (once).
        cut_upload: Arc<AtomicBool>,
        /// The stream of settings is not read while this is true.
        deaf: Arc<AtomicBool>,
        /// `EdgeSealKey` is answered (with no key: all zeros), and the gateway's own deploys
        /// (account 0) are, only once this is false.
        slow_key: Arc<AtomicBool>,
    }

    /// A frame the node saw: session, the stream's service, the frame's number, the frame.
    type Seen = (u64, u8, u64, Frame);

    const SHARED: [u8; spark_link::KEY_LEN] = [0x5a; spark_link::KEY_LEN];

    impl StreamNode {
        fn start(label: &'static str, calls: Vec<spark_proto::HostCall>) -> StreamNode {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let node = StreamNode {
                addr: l.local_addr().unwrap().to_string(),
                seen: Arc::default(),
                hold: Arc::new((Mutex::new(false), Condvar::new())),
                chans: Arc::default(),
                cut_upload: Arc::default(),
                deaf: Arc::default(),
                slow_key: Arc::default(),
            };
            let (seen, hold, chans, cut, deaf) = (node.seen.clone(), node.hold.clone(), node.chans.clone(), node.cut_upload.clone(), node.deaf.clone());
            let slow_key = node.slow_key.clone();
            let have: Arc<Mutex<HashSet<[u8; 32]>>> = Arc::default();
            std::thread::spawn(move || {
                for (n, sock) in l.incoming().enumerate() {
                    let sock = sock.unwrap();
                    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let keys = spark_link::accept::Accept { kk: None, psk: Some(&SHARED), line: spark_link::kk::LINE_CONTROL, features: spark_link::FEAT_MUX, boot_id: *b"bootid11" };
                    let Ok((chan, _)) = chan::accept(sock, &keys, chan::Config::responder()) else { continue };
                    chans.lock().unwrap().push(chan.clone());
                    let (seen, hold, have, calls, cut, deaf) = (seen.clone(), hold.clone(), have.clone(), calls.clone(), cut.clone(), deaf.clone());
                    let slow_key = slow_key.clone();
                    std::thread::spawn(move || {
                        let mut report = chan.open(service::REPORT, false, None).unwrap();
                        write_frame(&mut report, 0, &Frame::Hello { system: label.as_bytes().to_vec(), max_cells: 4 }).unwrap();
                        while let Ok(Some(s)) = chan.accept(None) {
                            let (seen, hold, have, calls, cut, chan, deaf) = (seen.clone(), hold.clone(), have.clone(), calls.clone(), cut.clone(), chan.clone(), deaf.clone());
                            let slow_key = slow_key.clone();
                            std::thread::spawn(move || {
                                let cut = || {
                                    let now = cut.swap(false, Ordering::AcqRel);
                                    if now {
                                        chan.kill("the test pulls the cable in the middle of an upload");
                                    }
                                    now
                                };
                                StreamNode::serve(s, n as u64 + 1, &seen, &hold, &have, &calls, &cut, &deaf, &slow_key)
                            });
                        }
                    });
                }
            });
            node
        }

        /// One stream of the gateway, to its end.
        #[allow(clippy::too_many_arguments)]
        fn serve(
            mut s: chan::Stream,
            session: u64,
            seen: &Mutex<Vec<Seen>>,
            hold: &(Mutex<bool>, Condvar),
            have: &Mutex<HashSet<[u8; 32]>>,
            calls: &[spark_proto::HostCall],
            cut: &dyn Fn() -> bool,
            deaf: &AtomicBool,
            slow_key: &AtomicBool,
        ) {
            let service = s.service();
            loop {
                while service == service::CONFIG && deaf.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let Ok((id, f)) = read_frame(&mut s) else { break };
                seen.lock().unwrap().push((session, service, id, f.clone()));
                let answer = match f {
                    Frame::ArtifactOffer { hash, .. } if have.lock().unwrap().contains(&hash) => Frame::ArtifactStored { hash, error: None },
                    Frame::ArtifactOffer { hash, .. } => Frame::ArtifactWanted { hash },
                    Frame::Artifact { hash, len, .. } => {
                        let mut got = 0;
                        while got < len {
                            match read_frame(&mut s) {
                                Ok((cid, Frame::ArtifactChunk { .. })) if cid == id && cut() => return,
                                Ok((cid, Frame::ArtifactChunk { data, .. })) if cid == id => got += data.len() as u64,
                                other => panic!("expected a chunk of the artifact, got {other:?}"),
                            }
                        }
                        have.lock().unwrap().insert(hash);
                        Frame::ArtifactStored { hash, error: None }
                    }
                    Frame::DeploySigned { deploy, tenant, .. } => {
                        while tenant == 0 && slow_key.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Frame::Deployed { deploy, error: None }
                    }
                    Frame::Stats => Frame::StatsReply { items: vec![(b"node_stat".to_vec(), 7)] },
                    Frame::EdgeUsage => Frame::EdgeUsageReply { items: vec![], logs: vec![], logs_dropped: 0 },
                    // A fetch PD that has made no key yet.
                    Frame::EdgeSealKey => {
                        while slow_key.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Frame::EdgeSealKeyReply { pk: vec![0; 32] }
                    }
                    // A node that answers otherwise than this gateway expects.
                    Frame::EdgeKvUsage => Frame::StatsReply { items: vec![] },
                    // A request it has no answer to: the stream stays as it is, as on a real
                    // node, until the gateway lets go of it.
                    Frame::EdgeCsr => {
                        while !s.abandoned() {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        return;
                    }
                    Frame::Invoke { body, .. } if body == b"reset" => return s.reset(mux::RESET_ERROR),
                    Frame::Invoke { body, .. } => {
                        let mut held = hold.0.lock().unwrap();
                        while *held {
                            held = hold.1.wait(held).unwrap();
                        }
                        drop(held);
                        for (n, call) in calls.iter().enumerate() {
                            if write_frame(&mut s, id, &Frame::HostCall { call_id: n as u32, call: call.clone() }).is_err() {
                                return;
                            }
                            match read_frame(&mut s) {
                                Ok((rid, Frame::HostCallResult { call_id, .. })) if rid == id && call_id == n as u32 => {}
                                _ => return,
                            }
                        }
                        let _ = write_frame(&mut s, id, &Frame::Response { head: b"{}".to_vec(), body });
                        Frame::Done { outcome: Outcome::Ok, usage: spark_proto::Usage::default() }
                    }
                    _ => continue, // a setting: no answer
                };
                if write_frame(&mut s, id, &answer).is_err() {
                    return;
                }
            }
            let _ = s.finish();
        }

        /// The gateway's side: a link to this node that offers streams, as `link:` makes it.
        fn gateway(&self) -> RemoteCells {
            let t = Target { addr: self.addr.clone(), dial: Some(Arc::new(spark_link::dial::Dial::shared(SHARED))), dead_after: Duration::from_secs(5), streams: true };
            let (link, boot_id) = open_secure(&t).unwrap();
            assert!(matches!(link, Link::Streams(_)));
            RemoteCells::greeted(link, Some(t), boot_id).unwrap()
        }

        fn hold(&self, on: bool) {
            *self.hold.0.lock().unwrap() = on;
            self.hold.1.notify_all();
        }

        /// What it saw so far that `pick` takes.
        fn saw<T>(&self, pick: impl Fn(&Seen) -> Option<T>) -> Vec<T> {
            self.seen.lock().unwrap().iter().filter_map(pick).collect()
        }

        /// The `n` frames of `session` — waited for: a stream's thread may be behind the gateway
        /// — per service, in the order they came on its streams: (number, the frame's name).
        /// Across services the order here is the order its threads got to them, not the wire's.
        fn frames(&self, session: u64, n: usize) -> BTreeMap<u8, Vec<(u64, String)>> {
            let by = Instant::now() + Duration::from_secs(10);
            loop {
                let of: Vec<(u8, u64, String)> = self.saw(|(s, service, id, f)| {
                    (*s == session).then(|| (*service, *id, format!("{f:?}").split([' ', '{', '(']).next().unwrap().to_string()))
                });
                if of.len() >= n {
                    assert_eq!(of.len(), n, "{of:?}");
                    let mut out: BTreeMap<u8, Vec<(u64, String)>> = BTreeMap::new();
                    of.into_iter().for_each(|(service, id, name)| out.entry(service).or_default().push((id, name)));
                    return out;
                }
                assert!(Instant::now() < by, "the node saw {} frames of session {session}, not {n}: {of:?}", of.len());
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Wait until it has seen `n` invocations.
        fn invocations(&self, n: usize) {
            let by = Instant::now() + Duration::from_secs(10);
            while self.saw(|(_, _, _, f)| matches!(f, Frame::Invoke { .. }).then_some(())).len() < n {
                assert!(Instant::now() < by, "the node saw fewer than {n} invocations");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn call_limits() -> spark_proto::InvokeLimits {
        spark_proto::InvokeLimits { cpu_us: 1_000_000, wall_us: 10_000_000, mem_bytes: 64 << 20 }
    }

    fn request(body: &[u8]) -> spark_core::host::Request {
        spark_core::host::Request { head: b"{}".to_vec(), body: body.to_vec(), seed: [0; 32], realtime_ns: 0, env: vec![] }
    }

    fn invoke(r: &RemoteCells, d: &RemoteDeploy, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut io = crate::exec::parallel_fetch_tests::io(crate::fetch::FetchPolicy::default(), crate::plan::Plan::Plus);
        let done = r.invoke(d, call_limits(), request(body), &mut io)?;
        Ok(done.fin.response.map(|(_, body)| body).unwrap_or_default())
    }

    /// GAPS U1, step 4: on a session with streams every exchange has a stream of its own and a
    /// number of its own on every frame — an upload on a bulk stream, a deploy and the stats each
    /// on a short one, an invocation with its host calls on its own; the settings all go down one
    /// stream, in the order they were said.
    #[test]
    fn on_a_session_with_streams_every_exchange_has_its_own_stream_and_number() {
        let node = StreamNode::start("node; caps=offer caps=edge caps=timers", vec![spark_proto::HostCall::KvGet { ns: b"kv".to_vec(), key: b"k".to_vec() }]);
        let r = node.gateway();
        assert_eq!((r.system(), r.max_cells), ("node; caps=offer caps=edge caps=timers".to_string(), 4));
        let code: Vec<u8> = (0..(600u32 << 10)).map(|i| (i % 251) as u8).collect();
        let d = r.deploy(7, "app", b"signed", &code, Some(b"bundle".to_vec()), false, 1 << 20, 1, 0, 1000).unwrap();
        r.set_edge(&d, EdgeRec { serve: true, limits: call_limits(), env: vec![], secrets: None });
        r.edge_grant(7, 5, 100);
        r.edge_plan(7, false);
        assert_eq!(invoke(&r, &d, b"hello").unwrap(), b"hello");
        // The same code under another deploy: the machine has it in this boot, nothing is offered.
        let d2 = r.deploy(7, "app2", b"signed2", &code, None, false, 1 << 20, 1, 0, 1000).unwrap();
        r.undeploy(d2.id);
        let stats = r.stats();
        let stat = |k: &str| stats.iter().find(|(n, _)| n == k).map(|(_, v)| *v);
        assert_eq!((stat("node_stat"), stat("gateway_link_streams"), stat("gateway_link_connects")), (Some(7), Some(1), Some(1)));
        assert_eq!(r.edge_usage().unwrap().2, 0);

        let seen = node.frames(1, 13);
        let names = |service: u8| seen[&service].iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>();
        assert_eq!(names(service::BULK), ["ArtifactOffer", "Artifact", "ArtifactOffer", "Artifact"]);
        assert_eq!(names(service::CALL), ["DeploySigned", "DeploySigned", "Stats", "EdgeUsage"]);
        assert_eq!(names(service::CONFIG), ["EdgePolicy", "EdgeGrant", "EdgePlan", "Undeploy"]);
        assert_eq!(names(service::INVOKE), ["Invoke"]);
        // The numbers: none is 0 (the node's own); an upload's offer and its artifact share one
        // (one stream); the settings share one; everything else has its own.
        let ids = |service: u8| seen[&service].iter().map(|(id, _)| *id).collect::<Vec<_>>();
        let (bulk, config) = (ids(service::BULK), ids(service::CONFIG));
        assert!(bulk[0] == bulk[1] && bulk[2] == bulk[3] && bulk[1] != bulk[2], "{bulk:?}");
        assert!(config.iter().all(|id| *id == config[0]), "{config:?}");
        let all: Vec<u64> = seen.values().flatten().map(|(id, _)| *id).collect();
        let distinct: HashSet<u64> = all.iter().copied().collect();
        assert!(!distinct.contains(&0) && distinct.len() == 2 + 4 + 1 + 1, "{all:?}");
        // Every stream has ended on both sides but the two that live as long as the session:
        // the node's greeting and the settings.
        let by = Instant::now() + Duration::from_secs(5);
        let chan = match r.conn.lock().unwrap().link.as_ref() {
            Some(Link::Streams(s)) => s.sess.chan.clone(),
            _ => panic!("not a session with streams"),
        };
        while chan.stats().streams != 2 {
            assert!(Instant::now() < by, "streams left open: {:?}", chan.stats());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The signing checks' look for a deploy past the gateway (`dev_exchange` of an `Invoke`): on a
    /// session with streams it goes on an invocation's stream, the only one the node takes an
    /// `Invoke` on (on a short exchange's stream the node gives the exchange up, and every deploy
    /// looked as if it were there: sel4check 124 on a KK image, 11.11).
    #[test]
    fn a_raw_invocation_goes_on_an_invocations_stream() {
        let node = StreamNode::start("node", vec![]);
        let r = node.gateway();
        let f = Frame::Invoke { deploy: 9_000_000_001, limits: call_limits(), seed: [0; 32], realtime_ns: 0, env: vec![], head: b"{}".to_vec(), body: b"probe".to_vec() };
        let a = r.dev_exchange(&[f]);
        assert!(matches!(&a, Ok(Frame::Response { body, .. }) if body == b"probe"), "{a:?}");
        assert_eq!(node.saw(|(_, service, _, f)| matches!(f, Frame::Invoke { .. }).then_some(*service)), [service::INVOKE]);
        // a short exchange is on its own stream as before
        assert!(matches!(r.dev_exchange(&[Frame::Stats]), Ok(Frame::StatsReply { .. })));
    }

    /// The gateway waits for nothing while the node works on an invocation: more invocations go
    /// across (they wait at the node), and so do a deploy with its upload, a setting and a usage
    /// pull. Before streams all of them waited for the first invocation's answer.
    #[test]
    fn an_invocation_at_the_node_does_not_hold_the_gateways_other_exchanges() {
        let node = StreamNode::start("node; caps=edge", vec![]);
        let r = Arc::new(node.gateway());
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        node.hold(true);
        let calls: Vec<_> = (0..3u8)
            .map(|n| {
                let (r, d) = (r.clone(), RemoteDeploy { id: d.id, component: false });
                std::thread::spawn(move || invoke(&r, &d, &[b'a' + n]))
            })
            .collect();
        node.invocations(3);
        let t = Instant::now();
        let d2 = r.deploy(7, "other", b"signed2", &vec![7u8; 300 << 10], None, false, 1 << 20, 1, 0, 1000).unwrap();
        r.edge_grant(7, 5, 100);
        assert!(r.stats().iter().any(|(k, v)| k == "node_stat" && *v == 7));
        assert_eq!(r.edge_usage().unwrap().2, 0);
        assert!(r.status().up && t.elapsed() < Duration::from_secs(5));
        assert!(calls.iter().all(|c| !c.is_finished()));
        node.hold(false);
        let mut answers: Vec<Vec<u8>> = calls.into_iter().map(|c| c.join().unwrap().unwrap()).collect();
        answers.sort();
        assert_eq!(answers, [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        assert_eq!(invoke(&r, &d2, b"z").unwrap(), b"z");
        assert_eq!(r.connects(), 1);
    }

    /// Review 11.11 (channel LOW-7): a capability is a whole word of the greeting.
    #[test]
    fn a_capability_is_a_whole_word_of_the_greeting() {
        let sys = "node; caps=offer caps=edge caps=timers-due";
        assert!(has_cap(sys, spark_proto::CAP_EDGE) && has_cap(sys, spark_proto::CAP_TIMERS_DUE));
        assert!(!has_cap(sys, spark_proto::CAP_TIMERS) && !has_cap(sys, spark_proto::CAP_SEAL));
        assert!(has_cap("node;caps=edge,caps=kv", spark_proto::CAP_KV));
    }

    /// Review 11.11 (channel MEDIUM-1). The sync asks a node without a secrets key for it again;
    /// on a session with streams the question waits for the node outside the link's lock — deploys,
    /// settings and other exchanges go on meanwhile — and a node that still has none is asked each
    /// time later (5, 10, 20… s, at most 5 min), not every sync for ever.
    #[test]
    fn asking_for_the_nodes_key_holds_nobody_up_and_a_node_without_one_is_asked_less_often() {
        let node = StreamNode::start("node; caps=edge caps=seal", vec![]);
        let r = Arc::new(node.gateway());
        let keys = || node.saw(|(_, _, _, f)| matches!(f, Frame::EdgeSealKey).then_some(())).len();
        r.edge_seal_refresh();
        assert_eq!(keys(), 1, "asked at the first sync");
        r.edge_seal_refresh();
        assert_eq!(keys(), 1, "no key: not again before its time");
        r.conn.lock().unwrap().seal_ask_at = Instant::now();
        node.slow_key.store(true, Ordering::Release);
        let asking = {
            let r = r.clone();
            std::thread::spawn(move || r.edge_seal_refresh())
        };
        let by = Instant::now() + Duration::from_secs(10);
        while keys() < 2 {
            assert!(Instant::now() < by, "the node was not asked again");
            std::thread::sleep(Duration::from_millis(5));
        }
        let t = Instant::now();
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        r.edge_grant(7, 5, 100);
        assert!(r.stats().iter().any(|(k, v)| k == "node_stat" && *v == 7));
        r.edge_seal_refresh();
        assert!(t.elapsed() < Duration::from_secs(5) && !asking.is_finished());
        assert_eq!(keys(), 2, "one question out at a time");
        node.slow_key.store(false, Ordering::Release);
        asking.join().unwrap();
        {
            let c = r.conn.lock().unwrap();
            assert!(c.seal_pk.is_none() && c.seal_ask_wait == Duration::from_secs(20), "{:?}", c.seal_ask_wait);
            assert!(c.seal_ask_at > Instant::now() + Duration::from_secs(9));
        }
        assert_eq!(invoke(&r, &d, b"z").unwrap(), b"z");
        assert!(r.status().up);
        assert_eq!(r.connects(), 1);
    }

    /// Review 11.11 (channel LOW-6): the gateway's own deploy (`fnd-oprun`) is made as an app's
    /// is — outside the link's lock, through the queue of uploads: a node slow to take it holds
    /// up no invocation, no other deploy, no short exchange; and it is registered in the end.
    #[test]
    fn the_gateways_own_deploy_at_a_slow_node_holds_nobody_up() {
        let node = StreamNode::start("node; caps=edge", vec![]);
        let r = Arc::new(node.gateway());
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        node.slow_key.store(true, Ordering::Release);
        let own = {
            let r = r.clone();
            std::thread::spawn(move || r.set_system_deploy(spark_bmsg::OPRUN_DEPLOY, "fnd-oprun", b"signed-own", b"oprun-code", 64 << 20))
        };
        let by = Instant::now() + Duration::from_secs(10);
        while node.saw(|(_, _, _, f)| matches!(f, Frame::DeploySigned { tenant: 0, .. }).then_some(())).is_empty() {
            assert!(Instant::now() < by, "the gateway's own deploy did not reach the node");
            std::thread::sleep(Duration::from_millis(5));
        }
        let t = Instant::now();
        assert_eq!(invoke(&r, &d, b"z").unwrap(), b"z");
        assert!(r.stats().iter().any(|(k, v)| k == "node_stat" && *v == 7));
        let d2 = r.deploy(7, "app2", b"signed2", b"code2", None, false, 1 << 20, 1, 0, 1000).unwrap();
        assert_eq!(invoke(&r, &d2, b"y").unwrap(), b"y");
        assert!(t.elapsed() < Duration::from_secs(5) && !own.is_finished(), "{:?}", t.elapsed());
        assert_eq!(r.system_deploys_ok(), Some(Ok(())), "not refused (yet): nothing is said against it");
        node.slow_key.store(false, Ordering::Release);
        assert_eq!(own.join().unwrap(), Ok(true));
        assert_eq!(r.system_deploys_ok(), Some(Ok(())));
        assert_eq!(r.connects(), 1);
        // its artifact went up once, as an app's does
        assert_eq!(node.saw(|(_, _, _, f)| matches!(f, Frame::Artifact { hash, .. } if *hash == sha256(b"oprun-code")).then_some(())).len(), 1);
    }

    /// Review 11.11 (channel MEDIUM-2, 3). Short exchanges take at most [`CALL_STREAMS`] streams of
    /// a session: a burst of them the node is slow to answer (the timers API, usage) leaves the
    /// clients' invocations their streams, and the rest wait for their turn and are answered; the
    /// stream of settings was opened with the greeting, so a setting said now waits for no stream.
    #[test]
    fn a_burst_of_short_exchanges_leaves_the_invocations_their_streams() {
        let node = StreamNode::start("node; caps=edge", vec![]);
        let r = Arc::new(node.gateway());
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        node.slow_key.store(true, Ordering::Release);
        let asks: Vec<_> = (0..10)
            .map(|_| {
                let r = r.clone();
                std::thread::spawn(move || r.call(&[Frame::EdgeSealKey], |_| Ok(())))
            })
            .collect();
        let keys = || node.saw(|(_, _, _, f)| matches!(f, Frame::EdgeSealKey).then_some(())).len();
        let by = Instant::now() + Duration::from_secs(10);
        while keys() < CALL_STREAMS {
            assert!(Instant::now() < by, "the node got {} of the exchanges", keys());
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(keys(), CALL_STREAMS, "the rest wait for their turn at the gateway");
        // every invocation has its stream meanwhile, and a setting goes at once
        let t = Instant::now();
        let calls: Vec<_> = (0..INVOKE_STREAMS as u8)
            .map(|n| {
                let (r, d) = (r.clone(), RemoteDeploy { id: d.id, component: false });
                std::thread::spawn(move || invoke(&r, &d, &[b'a' + n]))
            })
            .collect();
        r.edge_grant(7, 5, 100);
        let answers: Vec<Vec<u8>> = calls.into_iter().map(|c| c.join().unwrap().unwrap()).collect();
        assert!(t.elapsed() < Duration::from_secs(5) && answers.len() == INVOKE_STREAMS);
        assert!(asks.iter().all(|a| !a.is_finished()));
        node.slow_key.store(false, Ordering::Release);
        for a in asks {
            assert!(matches!(a.join().unwrap(), Ok(Frame::EdgeSealKeyReply { .. })));
        }
        assert_eq!(keys(), 10);
        assert!(r.status().up);
        assert_eq!(r.connects(), 1);
    }

    /// The session's end of the gateway's link, to look at and to set for a test.
    fn with_sess<T>(r: &RemoteCells, f: impl FnOnce(&mut Sess) -> T) -> T {
        match r.conn.lock().unwrap().link.as_mut() {
            Some(Link::Streams(s)) => f(&mut s.sess),
            _ => panic!("not a session with streams"),
        }
    }

    /// GAPS U1, review 2 (M1). A node reads its settings between invocations, so it may take
    /// them slowly. Saying a setting waits for nobody (it used to wait for the node under the
    /// link's lock, 30 s, and then gave the session up); a request waits a moment for the
    /// settings said before it, then goes ahead of them, and the next ones do not wait at all;
    /// the session stays. When the node reads again every setting arrives, in the order said,
    /// and requests are behind their settings again.
    #[test]
    fn a_node_slow_to_take_its_settings_holds_nobody_up_and_keeps_its_session() {
        let node = StreamNode::start("node; caps=edge", vec![]);
        let r = node.gateway();
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        node.deaf.store(true, Ordering::Release);
        // 1.2 MB of settings: more than the stream's window and its buffer take together.
        let t = Instant::now();
        for n in 0..40u8 {
            r.set_edge(&d, EdgeRec { serve: true, limits: call_limits(), env: vec![(b"K".to_vec(), vec![n; 30_000])], secrets: None });
        }
        assert!(t.elapsed() < Duration::from_secs(2), "saying a setting took {:?}", t.elapsed());
        let (said, sent, waiting) = with_sess(&r, |s| {
            let q = s.settings.lock();
            (q.said, q.sent, q.bytes)
        });
        assert!(said == 40 && sent < 40 && waiting > 500_000, "{said} said, {sent} on the wire, {waiting} bytes wait");
        let t = Instant::now();
        assert_eq!(invoke(&r, &d, b"a").unwrap(), b"a");
        assert!(t.elapsed() >= SETTLE_WAIT, "the first request waits for its settings: {:?}", t.elapsed());
        assert!(with_sess(&r, |s| s.settings.lock().stuck));
        let t = Instant::now();
        assert_eq!(invoke(&r, &d, b"b").unwrap(), b"b");
        assert!(r.stats().iter().any(|(k, v)| k == "node_stat" && *v == 7));
        assert!(t.elapsed() < SETTLE_WAIT, "the next ones do not: {:?}", t.elapsed());
        assert!(r.status().up);
        // The node reads its settings again.
        node.deaf.store(false, Ordering::Release);
        let by = Instant::now() + Duration::from_secs(10);
        let policies = || node.saw(|(_, _, _, f)| if let Frame::EdgePolicy { env, .. } = f { Some(env[0].1[0]) } else { None });
        while policies().len() < 40 {
            assert!(Instant::now() < by, "the node saw {} of the 40 settings", policies().len());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(policies(), (0..40u8).collect::<Vec<_>>());
        r.edge_grant(7, 5, 100);
        assert_eq!(invoke(&r, &d, b"c").unwrap(), b"c");
        let (said, sent, waiting, stuck) = with_sess(&r, |s| {
            let q = s.settings.lock();
            (q.said, q.sent, q.bytes, q.stuck)
        });
        assert_eq!((said, sent, waiting, stuck), (41, 41, 0, false));
        assert_eq!(r.connects(), 1, "one session all along");
    }

    /// GAPS U1, review 2 (LOW). A request the node never answers (a frame it does not know)
    /// ends by itself and leaves the session neither busy nor lost; an answer that is not the
    /// frame expected fails its own exchange, not the session — on a session with streams
    /// nothing is out of step by it.
    #[test]
    fn an_exchange_without_an_answer_or_with_a_wrong_one_fails_alone() {
        let node = StreamNode::start("node; caps=edge caps=kv", vec![]);
        let r = node.gateway();
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        with_sess(&r, |s| s.answer_wait = Duration::from_millis(300));
        // The test's node has no answer to a request for the certificate request.
        let t = Instant::now();
        let e = r.edge_csr().unwrap_err();
        assert!(e.contains("nothing came on the stream in time"), "{e}");
        assert!(t.elapsed() >= Duration::from_millis(300) && t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert_eq!(with_sess(&r, |s| s.busy.load(Ordering::Acquire)), 0);
        // And it answers a pull of the KV counts with another frame.
        let e = r.edge_kv_usage().unwrap_err();
        assert!(e.starts_with("expected EdgeKvUsageReply"), "{e}");
        assert!(r.status().up);
        assert_eq!(invoke(&r, &d, b"a").unwrap(), b"a");
        assert!(r.stats().iter().any(|(k, v)| k == "node_stat" && *v == 7));
        assert_eq!(r.connects(), 1, "one session all along");
    }

    /// Deploys are made together: two of one runtime send its bytes once (the second asks, and
    /// the machine has them by then). A session that ends in the middle of an upload: the deploy
    /// is made again on the next one — nothing ran yet — and its caller sees only that it took.
    #[test]
    fn deploys_together_upload_a_shared_artifact_once_and_a_cut_upload_is_made_again() {
        let node = StreamNode::start("node; caps=offer", vec![]);
        let r = Arc::new(node.gateway());
        let runtime: Arc<Vec<u8>> = Arc::new((0..(900u32 << 10)).map(|i| (i % 249) as u8).collect());
        let both: Vec<_> = (0..2u64)
            .map(|n| {
                let (r, runtime) = (r.clone(), runtime.clone());
                std::thread::spawn(move || r.deploy(7 + n, "app", b"signed", &runtime, Some(vec![n as u8; 100]), true, 1 << 20, 1, 0, 1000).map(|d| d.id))
            })
            .collect();
        let mut ids: Vec<u64> = both.into_iter().map(|t| t.join().unwrap().unwrap()).collect();
        ids.sort();
        assert_eq!(ids, [1, 2]);
        let uploads = |session: u64| node.saw(|(s, _, _, f)| match f {
            Frame::Artifact { hash, .. } if *s == session => Some(*hash),
            _ => None,
        });
        let hash = sha256(&runtime);
        assert_eq!(uploads(1).iter().filter(|h| **h == hash).count(), 1);
        assert_eq!(uploads(1).len(), 3);
        {
            let c = r.conn.lock().unwrap();
            assert_eq!((c.deploys.len(), c.making.len(), c.blobs.len(), c.uploaded.len()), (2, 0, 3, 3));
            assert!(c.offers_hit <= 1 && c.offer_bytes_saved == c.offers_hit * runtime.len() as u64);
        }

        node.cut_upload.store(true, Ordering::Release);
        let other = vec![3u8; 700 << 10];
        let d = r.deploy(9, "cut", b"signed", &other, None, false, 1 << 20, 1, 0, 1000).unwrap();
        assert_eq!((d.id, r.connects()), (3, 2));
        assert_eq!(uploads(2), [sha256(&other)]);
        // The new session has the three deploys, and serves them.
        assert_eq!(node.saw(|(s, _, _, f)| matches!(f, Frame::DeploySigned { .. } if *s == 2).then_some(())).len(), 3);
        assert_eq!(invoke(&r, &d, b"up").unwrap(), b"up");
        assert_eq!(r.conn.lock().unwrap().blobs.len(), 4);
    }

    /// One exchange that fails is one exchange: a stream the node resets fails its invocation
    /// and nothing else. A session that ends fails what was in flight on it; the next request
    /// makes a new session, the deploys and the settings are there again, and it is served.
    #[test]
    fn a_reset_stream_fails_one_exchange_and_a_lost_session_is_made_again() {
        let node = StreamNode::start("node; caps=edge", vec![]);
        let r = Arc::new(node.gateway());
        let d = r.deploy(7, "app", b"signed", b"code", None, false, 1 << 20, 1, 0, 1000).unwrap();
        r.set_edge(&d, EdgeRec { serve: true, limits: call_limits(), env: vec![], secrets: None });
        r.edge_grant(7, 5, 100);
        let reset = invoke(&r, &d, b"reset").unwrap_err();
        assert!(reset.starts_with("cell system link:"), "{reset}");
        assert!(r.is_up());
        assert_eq!(invoke(&r, &d, b"after").unwrap(), b"after");
        assert_eq!(r.connects(), 1);

        node.hold(true);
        let flying = {
            let (r, d) = (r.clone(), RemoteDeploy { id: d.id, component: false });
            std::thread::spawn(move || invoke(&r, &d, b"lost"))
        };
        node.invocations(3);
        node.chans.lock().unwrap()[0].kill("the test pulls the cable");
        assert!(flying.join().unwrap().is_err());
        node.hold(false);
        assert_eq!(invoke(&r, &d, b"again").unwrap(), b"again");
        assert_eq!(r.connects(), 2);
        // The new session was told what the old one knew, before the request: the deploy under
        // its old number (its artifact is still on the machine: no upload), its policy, the grant.
        let second = node.frames(2, 4);
        let names = |service: u8| second[&service].iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>();
        assert_eq!((names(service::CALL), names(service::CONFIG), names(service::INVOKE)), (vec!["DeploySigned"], vec!["EdgePolicy", "EdgeGrant"], vec!["Invoke"]));
        assert_eq!(node.saw(|(session, _, _, f)| matches!(f, Frame::DeploySigned { deploy, .. } if *deploy == d.id).then_some(*session)), [1, 2]);
    }

    /// The control channel's keys on the invocation line (docs/CONTROL_CHANNEL.md §3.4): a node
    /// whose image has them is dialled over KK, for the control line; a node from before them is
    /// reached with the shared key as it was; the node says which handshake made the session.
    #[test]
    fn the_invocation_line_is_dialled_with_the_links_keys_and_falls_back_to_the_shared_key() {
        use spark_link::accept::{Accept, Proto};
        use spark_link::dial::Dial;
        use spark_link::kk::{self, StaticKey};
        fn node(line: u8, secret: Option<[u8; 32]>, gateways: Vec<[u8; 32]>, shared: Option<[u8; spark_link::KEY_LEN]>) -> (String, std::sync::mpsc::Receiver<Proto>) {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap().to_string();
            let (said, protos) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let key = secret.map(StaticKey::from_secret);
                for s in l.incoming() {
                    let s = s.unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let cfg = Accept { kk: key.as_ref().map(|k| (k, &gateways[..])), psk: shared.as_ref(), line, features: 0, boot_id: *b"bootid07" };
                    let Ok((tx, mut rx, proto)) = spark_link::duplex::accept_any(s, &cfg) else { continue };
                    let tx = Arc::new(Mutex::new(tx));
                    let t2 = tx.clone();
                    rx.on_ping = Some(Box::new(move |echo| t2.lock().unwrap().pong(echo)));
                    write_frame(&mut *tx.lock().unwrap(), 0, &Frame::Hello { system: b"keyed system".to_vec(), max_cells: 4 }).unwrap();
                    let said = said.clone();
                    std::thread::spawn(move || {
                        // The gateway's first record (its probe) was read: it holds the session keys.
                        let ended = read_frame(&mut rx);
                        let _ = said.send(proto);
                        drop(ended);
                    });
                }
            });
            (addr, protos)
        }
        let shared = [0x42u8; spark_link::KEY_LEN];
        let (node_key, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let open = |addr: &str, dial: Dial| {
            // Streams are offered; these nodes have none: the session is made as it always was.
            let t = Target { addr: addr.to_string(), dial: Some(Arc::new(dial)), dead_after: Duration::from_secs(5), streams: true };
            let (mut link, boot_id) = open_secure(&t)?;
            let greeting = read_frame(&mut link).map(|(_, f)| f);
            Ok::<_, io::Error>((boot_id, matches!(greeting, Ok(Frame::Hello { ref system, .. }) if system == b"keyed system")))
        };
        let both = || Dial::keys(StaticKey::from_secret(gw), vec![public(node_key)], Some(shared));
        let said = |protos: &std::sync::mpsc::Receiver<Proto>| protos.recv_timeout(Duration::from_secs(5)).unwrap();

        // A node with the keys and, for the gateways from before, the shared key.
        let (new, new_said) = node(kk::LINE_CONTROL, Some(node_key), vec![public(gw)], Some(shared));
        assert_eq!(open(&new, both()).unwrap(), (*b"bootid07", true));
        assert_eq!(said(&new_said), Proto::Kk { key: 0 });
        assert_eq!(open(&new, Dial::shared(shared)).unwrap(), (*b"bootid07", true));
        assert_eq!(said(&new_said), Proto::Nnpsk0);
        // A node from before the keys: the same gateway reaches it with the shared key.
        let (old, old_said) = node(kk::LINE_CONTROL, None, vec![], Some(shared));
        assert_eq!(open(&old, both()).unwrap(), (*b"bootid07", true));
        assert_eq!(said(&old_said), Proto::Nnpsk0);
        // A node without the shared key: the keys or nothing.
        let (strict, strict_said) = node(kk::LINE_CONTROL, Some(node_key), vec![public(gw)], None);
        assert!(open(&strict, Dial::shared(shared)).is_err());
        assert!(open(&strict, Dial::keys(StaticKey::from_secret([1; 32]), vec![public(node_key)], None)).is_err());
        assert_eq!(open(&strict, both()).unwrap(), (*b"bootid07", true));
        assert_eq!(said(&strict_said), Proto::Kk { key: 0 });
        // The invocation line's handshake is of no use on the node's data line.
        let (data, data_said) = node(kk::LINE_DATA, Some(node_key), vec![public(gw)], None);
        assert!(open(&data, both()).is_err());
        assert!(data_said.try_recv().is_err() && strict_said.try_recv().is_err());
    }
}
