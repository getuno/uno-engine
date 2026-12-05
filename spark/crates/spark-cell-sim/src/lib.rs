// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-cell-sim`: a native model of the Spark cell system (docs/S1D_E2E.md §4).
//!
//! It plays the whole trusted-but-not-gateway side — broker + cell manager + the cell's runtime —
//! over one TCP stream of `spark-proto` frames, so the gateway's remote path and the wire protocol
//! are exercised end to end **without seL4**. The isolation seL4 gives (a cell per customer, its own
//! address space, kernel-enforced CPU budgets) is exactly what this does NOT model; the QEMU system
//! does. Everything about the protocol, host-call routing, deploys, artifacts and accounting is the
//! same here as there, which is the point: the gateway cannot tell the two apart.
//!
//! One connection = one "broker link". Deploys/artifacts arrive on it and register globally (the
//! manager is one machine); invocations run one at a time on the connection that carried them,
//! each in a fresh `spark-core` instance — the cell. Host calls the guest makes travel back to the
//! gateway as `HostCall` frames and block for the `HostCallResult`, exactly as a real cell blocks on
//! its broker. Concurrency is more connections, i.e. more cells, as on the real system.
//!
//! Warm cells and their eviction (docs/EVICTION.md) are modelled as bookkeeping, with the very
//! policy code the seL4 manager runs (`spark_proto::evict`): which deploy has a warm cell, when it
//! last served, how much of a pool of `SPARK_SIM_POOL_MB` (512, the QEMU system's) it holds — the
//! peak memory of its invocations, as a live cell gives nothing back. A deploy's idle time, the
//! gateway's `Evict` and a full pool evict as there, and `Trace::cold` and the counters say so.
//! What is NOT modelled is the memory itself: the instance is fresh for every invocation here, and
//! nothing is revoked or zeroed — that is the kernel's work and only the QEMU system shows it.
//!
//! Artifact storage (docs/SHARED_RUNTIME.md) is modelled as the seL4 manager keeps it: hashes
//! offered before upload (`ArtifactOffer`), a store of `SPARK_SIM_STORE_MB` (2048, the hackathon
//! image's `STORE_BITS` 31) in 2 MiB frames, and unreferenced artifacts freed least recently used
//! first when a new one does not fit (`spark_proto::store`, the policy the manager runs). A shared
//! runtime is loaded once and every deploy on it shares it.

pub mod data;
mod streams;
pub use streams::Counts as StreamCounts;

use spark_core::host::{Artifact, Clock, HostIo, Prepared, Request, Runner};
use spark_core::vfs::Bundle;
use spark_core::wt::CodePlacement;
use spark_proto::io::{read_frame, write_frame};
use spark_manifest::{Policy, Refusal, Replay, Staged, baked, open_own, trust_items};
use spark_proto::evict::{self, Warm, Why};
use spark_proto::store::{self, Frames, Lru};
use spark_proto::{ArtifactKind, ErrCode, Frame, HostCall, HostResult, InvokeLimits, Outcome, Trace};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

fn now_ns() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}
const CLOCK: Clock = Clock { now: now_ns, ticks_per_sec: 1_000_000_000 };

/// A staged deploy: the linked artifact (the cell's runnable program) and its kind.
struct Deploy {
    prepared: Prepared,
    tenant: u64,
    /// The app's name (its timers are kept by it, [`SimTimers`]).
    app: String,
    /// The artifacts it references (never freed while it is registered).
    code: [u8; 32],
    bundle: Option<[u8; 32]>,
    /// Idle time of its warm cell, µs (`evict::NEVER`: "Always on").
    idle: u64,
    /// What it is to a reconciliation (docs/CONTROL_CHANNEL.md §7), with the account and the
    /// name: the SHA-256 of its signed manifest and the per-cell memory it was given.
    sig: [u8; 32],
    mem_bytes: u64,
}

/// Cell slots of the model: the seL4 manager's `MAX_CELLS`.
const SLOTS: usize = 256;
/// How often the model looks at its clock for idle cells: the seL4 manager's waker period.
const SWEEP_MS: u64 = 100;

fn now_us() -> u64 {
    now_ns() / 1000
}

/// The model of the machine's cells (see the top of the file): the policy table, what each slot
/// holds of the pool, and which slots are serving (those are out of the table, so never victims).
struct Cells {
    warm: evict::Table<SLOTS>,
    held: [u64; SLOTS],
    busy: [bool; SLOTS],
    serials: u64,
    pool: u64,
    created: u64,
    destroyed: u64,
}

impl Cells {
    fn used(&self) -> u64 {
        self.held.iter().sum()
    }

    fn destroy(&mut self, k: usize) {
        self.held[k] = 0;
        self.busy[k] = false;
        self.destroyed += 1;
    }

    fn evict(&mut self, k: usize, why: Why) {
        if self.warm.evicted(k, why).is_some() {
            self.destroy(k);
        }
    }

    /// The deploy is going or replaced: its warm cell with it (not an eviction).
    fn drop_deploy(&mut self, deploy: u64) {
        if let Some(k) = self.warm.of(deploy) {
            self.warm.forget(k);
            self.destroy(k);
        }
    }

    /// The cell for a request of `deploy`: its warm one, or a new one in a free slot — evicting by
    /// the policy if every slot is taken. `(slot, cold)`, or `None`: no slot can be had.
    fn acquire(&mut self, deploy: u64) -> Option<(usize, bool)> {
        if let Some(k) = self.warm.of(deploy) {
            self.warm.forget(k);
            self.busy[k] = true;
            return Some((k, false));
        }
        let free = |c: &Cells| (0..SLOTS).find(|&k| !c.busy[k] && c.warm.get(k).is_none());
        let k = match free(self) {
            Some(k) => k,
            None => {
                let v = self.warm.victim(None)?;
                self.evict(v, Why::Pressure);
                v
            }
        };
        self.busy[k] = true;
        self.created += 1;
        self.serials += 1;
        Some((k, true))
    }

    /// The request of slot `k` is over and its cell now holds `held` bytes. If the pool cannot
    /// hold that, idle cells are evicted by the policy; false if even that is not enough — on the
    /// real system the cell would have been stopped when the pool ran dry, here it is refused
    /// after the fact. Otherwise the cell stays warm for `deploy`.
    fn release(&mut self, k: usize, deploy: u64, idle: u64, held: u64, keep: bool) -> bool {
        self.held[k] = self.held[k].max(held);
        while self.used() > self.pool {
            match self.warm.victim(Some(k)) {
                Some(v) => self.evict(v, Why::Pressure),
                None => break,
            }
        }
        let fits = self.used() <= self.pool;
        // One warm cell per deploy: a second connection's cell of the same deploy is not kept.
        if fits && keep && self.warm.of(deploy).is_none() {
            self.busy[k] = false;
            self.warm.put(k, Warm { deploy, serial: self.serials, idle, last: now_us() });
        } else {
            self.destroy(k);
        }
        fits
    }
}

struct Stored {
    bytes: Arc<[u8]>,
    kind: Staged,
    /// Storage frames its region holds.
    held: u64,
}

struct Loaded {
    artifact: Artifact,
    base: Option<Bundle>,
}

/// Global manager state, shared by every connection (one machine, one manager).
struct Manager {
    runner: Runner,
    artifacts: Mutex<HashMap<[u8; 32], Stored>>,
    /// Which unreferenced artifact goes first, and the storage frames (`spark_proto::store`).
    lru: Mutex<Lru>,
    frames: Mutex<Frames>,
    /// Code artifacts loaded (and a runtime package's base bundle), shared by their deploys.
    loaded: Mutex<HashMap<[u8; 32], Arc<Loaded>>>,
    /// Offers answered "stored" (uploads not needed), artifacts freed.
    offers_hit: AtomicU64,
    freed: AtomicU64,
    deploys: Mutex<HashMap<u64, Arc<Deploy>>>,
    /// Last deploy sequence per app, as in the seL4 manager (docs/ARTIFACT_SIGNING.md §5).
    replay: Mutex<Replay>,
    sign_verified: AtomicU64,
    sign_refused: AtomicU64,
    invocations: AtomicU64,
    cells: Mutex<Cells>,
    /// `SPARK_SIM_MAX_ARTIFACTS` (0: no limit): the seL4 manager holds 64 per boot.
    max_artifacts: usize,
    usage_log: bool,
    /// Link mode: the socket of the session in force (a newer one displaces it).
    session: Mutex<Option<TcpStream>>,
    sessions: AtomicU64,
    /// What a new session does to the deploys (docs/CONTROL_CHANNEL.md §7), as the seL4 manager
    /// keeps it: nothing, until its gateway's first frame says whether it reconciles.
    sync: Mutex<spark_proto::sync::Sync>,
    /// Sessions with streams (docs/CONTROL_CHANNEL.md §5.6): what was counted in all of them.
    streams: Arc<Mutex<streams::Counts>>,
    /// [`serve_listener_timers`]: the model keeps its apps' timers as a node with `caps=timers`
    /// does (docs/TIMERS_NODE.md) — the API, the plans, the import; it does not fire them.
    timers: Option<Mutex<SimTimers>>,
    /// [`SimHandle::entry_call`]: requests the model's entry served per deploy since the
    /// gateway's last `EdgeUsage` (its answer carries them, as the node's meter does).
    edge_calls: Mutex<HashMap<u64, u64>>,
    /// A model with an entry (`caps=coming`, docs/CONTROL_CHANNEL.md §12): the apps its gateway
    /// is bringing back after the model's start (its "boot"), as the node's manager keeps them.
    coming: Mutex<spark_proto::coming::Coming>,
    /// Deploys the model holds at most (the seL4 manager's `MAX_DEPLOYS`; a test sets fewer).
    max_deploys: std::sync::atomic::AtomicUsize,
}

/// The timers of the model's apps (`caps=timers`): the same book as the node's manager keeps, in
/// memory for the model's life (a node keeps it in its guardian's journal, across sessions).
#[derive(Default)]
pub struct SimTimers {
    pub book: uno_timers::Book,
    /// `EdgePlan`: Free or not, per account.
    pub plans: HashMap<u64, bool>,
    /// `TimersImport`s taken (200), and of them those added to timers the app had here already.
    pub imported: u64,
    pub import_kept_own: u64,
    /// The node's index of the records of apps not deployed here (`caps=timers-due`, as the node's
    /// manager keeps it): rebuilt from the book at each ask.
    pub sleeping: uno_timers::due::Sleeping,
    /// The gateway's asks which apps to load, and the records of apps it has no more deleted.
    pub due_asks: u64,
    pub dropped: u64,
    /// The model's clock (unix ms) when a test sets it; else the host's.
    pub now_ms: Option<u64>,
    /// [`SimHandle::fire_due`]: (app, timer id, the moment it was due) of each timer fired.
    pub fired: Vec<(String, String, u64)>,
}

impl SimTimers {
    fn now(&self) -> u64 {
        self.now_ms.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64))
    }
}

/// What a test sees of a model started by [`serve_listener_timers`].
#[derive(Clone)]
pub struct SimHandle(Arc<Manager>);

impl SimHandle {
    /// The model's timers, under their lock.
    pub fn timers<R>(&self, f: impl FnOnce(&mut SimTimers) -> R) -> R {
        f(&mut self.0.timers.as_ref().expect("a model with timers").lock().unwrap())
    }

    /// A request at the model's entry (a node's own HTTPS entry, `caps=edge`) for app `app` of
    /// account `tenant`: `false` if no deploy of it is here — the node's entry answers it
    /// `EDGE_NO_APP`, 404. Served (the app is not run): counted as one call for the gateway's next
    /// `EdgeUsage`.
    pub fn entry_call(&self, tenant: u64, app: &str) -> bool {
        self.entry_status(tenant, app) == 200
    }

    /// [`SimHandle::entry_call`] as the entry's status: 200 served, 503 (with `Retry-After`) an
    /// app the gateway is bringing back (`EdgeComing`, docs/CONTROL_CHANNEL.md §12) — noted for
    /// its `EdgeComingAsk` — and 404 `not_found` any other name.
    pub fn entry_status(&self, tenant: u64, app: &str) -> u16 {
        let deploy = self.0.deploys.lock().unwrap().iter().find(|(_, d)| d.tenant == tenant && d.app == app).map(|(k, _)| *k);
        let Some(deploy) = deploy else {
            return if self.0.coming.lock().unwrap().miss(app.as_bytes()) { 503 } else { 404 };
        };
        *self.0.edge_calls.lock().unwrap().entry(deploy).or_default() += 1;
        200
    }

    /// The deploys the model holds and their apps, in the order of their numbers (the order the
    /// gateway made them in).
    pub fn deploy_apps(&self) -> Vec<(u64, String)> {
        let mut d: Vec<(u64, String)> = self.0.deploys.lock().unwrap().iter().map(|(k, d)| (*k, d.app.clone())).collect();
        d.sort_unstable();
        d
    }

    /// What [`SimHandle::entry_status`] would answer, with nothing counted or noted.
    pub fn entry_peek(&self, tenant: u64, app: &str) -> u16 {
        if self.0.deploys.lock().unwrap().values().any(|d| d.tenant == tenant && d.app == app) {
            200
        } else if self.0.coming.lock().unwrap().is_coming(app.as_bytes()) {
            503
        } else {
            404
        }
    }

    /// The model holds at most `n` deploys (4096, the seL4 manager's ceiling, unless set).
    pub fn set_max_deploys(&self, n: usize) {
        self.0.max_deploys.store(n, Ordering::Relaxed);
    }

    /// Requests answered "coming" (503) so far, and names on the coming list now.
    pub fn coming(&self) -> (u64, usize) {
        let c = self.0.coming.lock().unwrap();
        (c.answered, c.len())
    }

    /// Link mode: sessions made so far.
    pub fn sessions(&self) -> u64 {
        self.0.sessions.load(Ordering::Relaxed)
    }

    /// What the model's reconciliations counted (docs/CONTROL_CHANNEL.md §7): sessions whose
    /// gateway did not reconcile (everything forgotten), reconciliations begun and ended, deploys
    /// kept, made and removed in them.
    pub fn sync(&self) -> spark_proto::sync::Stats {
        self.0.sync.lock().unwrap().stats
    }

    /// The numbers of the deploys the model holds now, in order.
    pub fn deploys(&self) -> Vec<u64> {
        let mut d: Vec<u64> = self.0.deploys.lock().unwrap().keys().copied().collect();
        d.sort_unstable();
        d
    }

    /// Cells made since the model started (a deploy kept by a reconciliation keeps its warm cell:
    /// its next call makes none).
    pub fn cells_created(&self) -> u64 {
        self.0.cells.lock().unwrap().created
    }

    /// Link mode: what the sessions with streams counted, all of them together.
    pub fn streams(&self) -> StreamCounts {
        *self.0.streams.lock().unwrap()
    }

    /// The model's timers due by `now_ms` of the apps deployed here fired — as the node's manager
    /// fires them: it can call only an app it has; the others wait in the book (the guardian's
    /// records) for the gateway to load them. Each answered 200 by the app; the fired ones are in
    /// [`SimTimers::fired`] and returned.
    pub fn fire_due(&self, now_ms: u64) -> Vec<(String, String, u64)> {
        let here: HashSet<(u64, String)> = self.0.deploys.lock().unwrap().values().map(|d| (d.tenant, d.app.clone())).collect();
        let mut t = self.0.timers.as_ref().expect("a model with timers").lock().unwrap();
        // the apps not here out of the book for the round, back after it
        let away: Vec<(String, Vec<u8>)> = t
            .book
            .apps()
            .filter(|a| t.book.app(a).is_some_and(|r| !here.contains(&(r.account, a.to_string()))))
            .map(|a| (a.to_string(), t.book.app_json(a).unwrap_or_default()))
            .collect();
        for (a, _) in &away {
            t.book.drop_app(a);
        }
        let plans = t.plans.clone();
        let due = t.book.take_due(&uno_timers::Limits::PRODUCT, now_ms, usize::MAX, |acc| plans.get(&acc).copied().unwrap_or(true));
        let mut out = Vec::new();
        for d in &due {
            t.book.finish(&uno_timers::Limits::PRODUCT, d, 200, now_ms);
            out.push((d.app.clone(), d.timer.id.clone(), d.timer.next_ms));
        }
        for (a, json) in away {
            let _ = t.book.load_app(&a, &json);
        }
        t.fired.extend(out.iter().cloned());
        out
    }
}

impl Manager {
    fn new() -> Arc<Manager> {
        Manager::with_timers(false)
    }

    fn with_timers(timers: bool) -> Arc<Manager> {
        let runner = Runner::new(&CodePlacement::Os).expect("engine");
        // One epoch ticker drives CPU/wall limits for every cell, as a watchdog PD would.
        let engine = runner.engine().clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(1));
            engine.increment_epoch();
        });
        let pool_mb = std::env::var("SPARK_SIM_POOL_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(512);
        let cells = Cells { warm: evict::Table::new(), held: [0; SLOTS], busy: [false; SLOTS], serials: 0, pool: pool_mb << 20, created: 0, destroyed: 0 };
        let mgr = Arc::new(Manager {
            runner,
            artifacts: Mutex::new(HashMap::new()),
            lru: Mutex::new(Lru::new()),
            frames: Mutex::new(Frames::new((std::env::var("SPARK_SIM_STORE_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(2048) << 20) / store::FRAME)),
            loaded: Mutex::new(HashMap::new()),
            offers_hit: AtomicU64::new(0),
            freed: AtomicU64::new(0),
            deploys: Mutex::new(HashMap::new()),
            replay: Mutex::new(Replay::new(1 << 20)),
            sign_verified: AtomicU64::new(0),
            sign_refused: AtomicU64::new(0),
            invocations: AtomicU64::new(0),
            cells: Mutex::new(cells),
            max_artifacts: std::env::var("SPARK_SIM_MAX_ARTIFACTS").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
            usage_log: std::env::var("SPARK_SIM_USAGE_LOG").is_ok_and(|v| v == "1"),
            session: Mutex::new(None),
            sessions: AtomicU64::new(0),
            sync: Mutex::new(spark_proto::sync::Sync::new()),
            streams: Arc::default(),
            timers: timers.then(|| Mutex::new(SimTimers::default())),
            edge_calls: Mutex::new(HashMap::new()),
            coming: Mutex::new(spark_proto::coming::Coming::new()),
            max_deploys: std::sync::atomic::AtomicUsize::new(4096),
        });
        // Idle cells go by the model's own clock, whether or not a gateway sends anything.
        let m = mgr.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(SWEEP_MS));
            let mut c = m.cells.lock().unwrap();
            let now = now_us();
            if c.warm.deadline().is_some_and(|d| d <= now) {
                c.warm.timer_wakes += 1;
                while let Some(k) = c.warm.expired(now) {
                    c.evict(k, Why::Idle);
                }
            }
        });
        mgr
    }
}

impl Manager {
    /// Room for an artifact of `len` bytes, as the seL4 manager makes it: fresh or freed frames,
    /// else the least recently used artifact no deploy references (whose frames can hold it) is
    /// freed. The frames the new region holds, or why there is no room.
    fn reserve(&self, len: u64) -> Result<u64, &'static str> {
        let n = store::frames(len);
        let referenced: std::collections::HashSet<[u8; 32]> = self.deploys.lock().unwrap().values().flat_map(|d| [Some(d.code), d.bundle]).flatten().collect();
        let mut arts = self.artifacts.lock().unwrap();
        let mut lru = self.lru.lock().unwrap();
        let mut frames = self.frames.lock().unwrap();
        loop {
            if self.max_artifacts == 0 || arts.len() < self.max_artifacts {
                if let Some(held) = frames.take(n) {
                    return Ok(held);
                }
            }
            let need = if self.max_artifacts > 0 && arts.len() >= self.max_artifacts { 1 } else { n };
            let Some(v) = lru.victim(need, |h| referenced.contains(h)) else { return Err("no room to stage the artifact") };
            lru.remove(&v);
            if let Some(a) = arts.remove(&v) {
                eprintln!("spark-cell-sim: freed {} ({} frames, no deploy uses it) for {len} bytes", short(&v), a.held);
                frames.give(a.held);
            }
            self.loaded.lock().unwrap().remove(&v);
            self.freed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Every deploy and its cells go; stored artifacts stay (they are named by their hash). What
    /// a session did at its start before the reconciliation, and still does for a gateway that
    /// does not reconcile.
    fn forget_everything(&self) {
        let gone: Vec<u64> = self.deploys.lock().unwrap().drain().map(|(k, _)| k).collect();
        let mut c = self.cells.lock().unwrap();
        for d in gone {
            c.drop_deploy(d);
        }
    }

    /// Link mode, as the seL4 manager on `SESSION`: the authenticated session in force is the only
    /// one (the previous gateway connection is cut). `keep`: nothing it holds is touched — the
    /// first frame of its gateway decides (docs/CONTROL_CHANNEL.md §7); without, an image from
    /// before that: a new world — every deploy and cell of the previous session goes.
    /// Called once the newcomer has proved the session keys ([`LinkSrv::first`]), not before.
    fn new_session(&self, sock: &TcpStream, proto: spark_link::accept::Proto, streams: bool, keep: bool) -> std::io::Result<()> {
        let mut cur = self.session.lock().unwrap();
        if let Some(old) = cur.take() {
            let _ = old.shutdown(std::net::Shutdown::Both);
        }
        if keep {
            self.sync.lock().unwrap().session();
        } else {
            self.forget_everything();
        }
        *cur = Some(sock.try_clone()?);
        let n = self.sessions.fetch_add(1, Ordering::Relaxed) + 1;
        let over = match proto {
            spark_link::accept::Proto::Kk { key } => format!("KK, gateway key {key}"),
            spark_link::accept::Proto::Nnpsk0 => "NNpsk0".to_string(),
        };
        let streams = if streams { ", with streams" } else { "" };
        let held = if keep { "what is held is kept until its gateway's first frame" } else { "deploys of the previous one dropped" };
        eprintln!("spark-cell-sim: session {n} (authenticated) over {over}{streams}; {held}");
        Ok(())
    }
}

/// `--link KEYFILE` and/or `--link-node KEYFILE --link-gw-pub KEYS`: the network build's channel
/// (docs/NET_PHASE2.md §5, docs/CONTROL_CHANNEL.md §3), responder side, with the boot id of this
/// process (a restart of the model is a reboot of the machine: artifacts gone). Like the broker, it
/// answers whichever handshake it holds keys for: `NNpsk0` with the shared key, `KK` with the
/// node's static key for the gateway keys given.
pub struct LinkCfg {
    key: Option<[u8; spark_link::KEY_LEN]>,
    keys: Option<(spark_link::kk::StaticKey, Vec<[u8; 32]>)>,
    boot_id: [u8; 8],
    /// The invocation line offers streams (docs/CONTROL_CHANNEL.md §5), as a node's image does.
    streams: bool,
    /// A new session keeps what is held (`caps=keep`, docs/CONTROL_CHANNEL.md §7).
    keep: bool,
}

impl LinkCfg {
    /// The shared key only; the boot id is this process's (fresh at every start).
    pub fn new(key: [u8; spark_link::KEY_LEN]) -> LinkCfg {
        LinkCfg { key: Some(key), keys: None, boot_id: urandom(), streams: true, keep: true }
    }

    /// The control channel's keys — the node's static secret and the gateway public keys it
    /// accepts — and the shared key next to them, if the "image" still has one.
    pub fn with_keys(shared: Option<[u8; spark_link::KEY_LEN]>, node: [u8; 32], gateways: Vec<[u8; 32]>) -> LinkCfg {
        LinkCfg { key: shared, keys: Some((spark_link::kk::StaticKey::from_secret(node), gateways)), boot_id: urandom(), streams: true, keep: true }
    }

    /// `false`: a node whose image is from before the streams — every session is the one frame
    /// stream it always was, whatever the gateway offers (`SPARK_SIM_STREAMS=0` for the binary).
    pub fn streams(mut self, on: bool) -> LinkCfg {
        self.streams = on;
        self
    }

    /// `false`: a node whose image is from before the reconciliation — every session starts with
    /// nothing held and its `Hello` has no `caps=keep` (`SPARK_SIM_KEEP=0` for the binary).
    pub fn keep(mut self, on: bool) -> LinkCfg {
        self.keep = on;
        self
    }

    /// What a listener of `line` accepts ([`spark_link::kk::LINE_CONTROL`], `LINE_DATA`).
    pub(crate) fn accept(&self, line: u8) -> spark_link::accept::Accept<'_> {
        // Streams are the invocation line's; the data line is one frame stream.
        let features = if self.streams && line == spark_link::kk::LINE_CONTROL { spark_link::FEAT_MUX } else { 0 };
        spark_link::accept::Accept { kk: self.keys.as_ref().map(|(k, g)| (k, &g[..])), psk: self.key.as_ref(), line, features, boot_id: self.boot_id }
    }

    fn describe(&self) -> &'static str {
        match (&self.keys, &self.key) {
            (Some(_), Some(_)) => "KK and NNpsk0",
            (Some(_), None) => "KK only",
            (None, _) => "NNpsk0",
        }
    }
}

fn urandom<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").expect("urandom"), &mut b).expect("urandom");
    b
}

/// One authenticated session over TCP: records in, the data of `REC_DATA` out as a byte stream;
/// pings answered; `close` (or EOF) ends it.
struct LinkSrv {
    stream: TcpStream,
    sess: spark_link::Session,
    /// The handshake that made the session.
    proto: spark_link::accept::Proto,
    /// Both ends have streams: the session's records are the multiplexer's ([`streams::MuxSrv`]).
    streams: bool,
    rec: spark_link::RecordBuf,
    plain: Vec<u8>,
    off: usize,
    out: Vec<u8>,
}

fn link_err(e: spark_link::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("link: {e:?}"))
}

impl LinkSrv {
    fn accept(mut stream: TcpStream, cfg: &LinkCfg) -> std::io::Result<LinkSrv> {
        use std::io::Read;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        let mut msg1 = [0u8; spark_link::MSG1_LEN];
        stream.read_exact(&mut msg1)?;
        // A peer without a key gets nothing at all, as from the broker.
        let a = spark_link::accept::accept(&cfg.accept(spark_link::kk::LINE_CONTROL), &msg1, &urandom(), || true).map_err(link_err)?;
        stream.write_all(&a.msg2)?;
        let streams = a.features & spark_link::FEAT_MUX != 0;
        Ok(LinkSrv { stream, sess: a.session, proto: a.proto, streams, rec: spark_link::RecordBuf::new(), plain: Vec::new(), off: 0, out: Vec::new() })
    }

    /// The initiator's first record, read and authenticated, still to be taken ([`Self::take`]).
    /// Message 1 proves nothing about who sends it now: whoever saw one on the wire can send it
    /// again and gets message 2 for it. Only a record sealed with the session keys shows a peer
    /// that made this handshake — so, as at the broker (docs/CONTROL_CHANNEL.md §5.1: `Pending`
    /// until the first record), a connection is a session, and displaces the one in force, only
    /// after this. It has the handshake's five seconds to come.
    fn first(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        let first = self.pull().map_err(|e| match e.kind() {
            std::io::ErrorKind::InvalidData => std::io::Error::new(e.kind(), "the first record does not authenticate: a replayed handshake"),
            _ => std::io::Error::new(e.kind(), format!("no first record after the handshake: {e}")),
        })?;
        self.stream.set_read_timeout(None)?;
        first.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the peer closed before its first record"))
    }

    fn send(&mut self, kind: u8, data: &[u8]) -> std::io::Result<()> {
        self.out.clear();
        self.sess.seal(kind, data, &mut self.out).map_err(link_err)?;
        self.stream.write_all(&self.out)
    }

    /// One record; false at the end of the session.
    fn record(&mut self) -> std::io::Result<bool> {
        match self.pull()? {
            Some((kind, data)) => self.take(kind, &data),
            None => Ok(false),
        }
    }

    /// One record read from the socket and authenticated; `None` when the peer closed.
    fn pull(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        use std::io::Read;
        let mut tmp = [0u8; 4096];
        loop {
            let want = self.rec.want();
            if want == 0 {
                break;
            }
            let n = self.stream.read(&mut tmp[..want.min(4096)])?;
            if n == 0 {
                return Ok(None);
            }
            self.rec.push(&tmp[..n]).map_err(link_err)?;
        }
        let body = self.rec.body().ok_or_else(|| link_err(spark_link::Error::Format))?;
        let (kind, data) = self.sess.open(body).map_err(link_err)?;
        let (kind, data) = (kind, data.to_vec());
        self.rec.clear();
        Ok(Some((kind, data)))
    }

    /// What a record of the session means; false at the end of the session.
    fn take(&mut self, kind: u8, data: &[u8]) -> std::io::Result<bool> {
        match kind {
            spark_link::REC_DATA => {
                if self.off == self.plain.len() {
                    self.plain.clear();
                    self.off = 0;
                }
                self.plain.extend_from_slice(data);
            }
            spark_link::REC_PING => self.send(spark_link::REC_PONG, data)?,
            spark_link::REC_CLOSE => return Ok(false),
            _ => {}
        }
        Ok(true)
    }
}

impl std::io::Read for LinkSrv {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.off == self.plain.len() {
            if !self.record()? {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.plain.len() - self.off);
        buf[..n].copy_from_slice(&self.plain[self.off..self.off + n]);
        self.off += n;
        Ok(n)
    }
}

impl Write for LinkSrv {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for chunk in buf.chunks(spark_link::MAX_DATA) {
            self.send(spark_link::REC_DATA, chunk)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

enum WireInner {
    Tcp(TcpStream),
    Link(LinkSrv),
    /// A session with streams: the frames of many streams as one byte stream, and back.
    Streams(Box<streams::MuxSrv>),
}

/// The byte stream of one gateway connection, shared by the control loop and the cell's host I/O
/// (one thread uses it at a time).
#[derive(Clone)]
struct Wire(Arc<Mutex<WireInner>>);

impl std::io::Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut *self.0.lock().unwrap() {
            WireInner::Tcp(s) => s.read(buf),
            WireInner::Link(s) => s.read(buf),
            WireInner::Streams(s) => s.read(buf),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut *self.0.lock().unwrap() {
            WireInner::Tcp(s) => s.write(buf),
            WireInner::Link(s) => s.write(buf),
            WireInner::Streams(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut *self.0.lock().unwrap() {
            WireInner::Tcp(s) => s.flush(),
            WireInner::Link(s) => s.flush(),
            WireInner::Streams(s) => s.flush(),
        }
    }
}

/// Host I/O of one cell: a host call becomes a frame to the gateway and blocks for the result,
/// exactly as a real cell blocks on its broker over shared memory. Logs and sleeps are frames too.
struct FrameIo {
    sock: Wire,
    inv_id: u64,
    next_call: u32,
    err: Option<String>,
}

impl FrameIo {
    fn roundtrip(&mut self, call: HostCall) -> HostResult {
        if self.err.is_some() {
            return Err(ErrCode::Internal);
        }
        let call_id = self.next_call;
        self.next_call += 1;
        if let Err(e) = write_frame(&mut self.sock, self.inv_id, &Frame::HostCall { call_id, call }) {
            self.err = Some(e.to_string());
            return Err(ErrCode::Internal);
        }
        match read_frame(&mut self.sock) {
            Ok((id, Frame::HostCallResult { call_id: cid, result })) if id == self.inv_id && cid == call_id => result,
            Ok((_, f)) => {
                self.err = Some(format!("expected HostCallResult, got {f:?}"));
                Err(ErrCode::Internal)
            }
            Err(e) => {
                self.err = Some(e.to_string());
                Err(ErrCode::Internal)
            }
        }
    }
}

impl HostIo for FrameIo {
    fn call(&mut self, call: HostCall, _wall_left_us: u64) -> HostResult {
        self.roundtrip(call)
    }
    fn log(&mut self, level: u8, text: &[u8]) {
        if self.err.is_none() {
            let _ = write_frame(&mut self.sock, self.inv_id, &Frame::Log { level, text: text.to_vec() });
        }
    }
    fn wait(&mut self, us: u64) {
        // A cell has no timer: the gateway waits for it (capped by the wall budget on its side).
        let _ = self.roundtrip(HostCall::Sleep { us });
    }
}

/// A hash for the log: its first 6 bytes in hex.
fn short(h: &[u8; 32]) -> String {
    h[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn err_bytes(e: &str) -> Option<Vec<u8>> {
    Some(e.as_bytes().to_vec())
}

fn staged(kind: ArtifactKind) -> Staged {
    match kind {
        ArtifactKind::Module => Staged::Module,
        ArtifactKind::Component => Staged::Component,
        ArtifactKind::Bundle => Staged::Bundle,
    }
}

/// Signature, manifest, this build's policy — the seL4 manager's `Signing::open`.
fn open_signed(mgr: &Manager, signed: &[u8]) -> Result<spark_manifest::Manifest, Refusal> {
    let r = open_own(signed);
    if r.is_ok() { &mgr.sign_verified } else { &mgr.sign_refused }.fetch_add(1, Ordering::Relaxed);
    r
}

fn refuse(mgr: &Manager, r: Refusal) -> String {
    mgr.sign_refused.fetch_add(1, Ordering::Relaxed);
    r.to_string()
}

/// Receive artifact bytes (announced under a verified manifest that names them); verify the hash
/// the gateway announced, then stage them.
fn recv_artifact(sock: &mut Wire, mgr: &Manager, id: u64, hash: [u8; 32], len: u64, kind: Staged, held: u64) -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    // Whatever goes wrong below, the frames go back (the seL4 manager drops the region).
    struct Room<'a>(&'a Manager, u64);
    impl Drop for Room<'_> {
        fn drop(&mut self) {
            if self.1 > 0 {
                self.0.frames.lock().unwrap().give(self.1);
            }
        }
    }
    let mut room = Room(mgr, held);
    let mut buf = vec![0u8; len as usize];
    let mut got = 0u64;
    while got < len {
        match read_frame(sock)? {
            (_, Frame::ArtifactChunk { hash: h, offset, data }) if h == hash => {
                let end = offset.checked_add(data.len() as u64).filter(|&e| e <= len);
                match end {
                    Some(e) => buf[offset as usize..e as usize].copy_from_slice(&data),
                    None => {
                        return write_frame(sock, id, &Frame::ArtifactStored { hash, error: err_bytes("chunk outside the artifact") });
                    }
                }
                got += data.len() as u64;
            }
            (_, f) => {
                return write_frame(sock, id, &Frame::ArtifactStored { hash, error: err_bytes(&format!("expected ArtifactChunk, got {f:?}")) });
            }
        }
    }
    let actual: [u8; 32] = Sha256::digest(&buf).into();
    if actual != hash {
        return write_frame(sock, id, &Frame::ArtifactStored { hash, error: err_bytes("artifact hash mismatch") });
    }
    room.1 = 0;
    mgr.artifacts.lock().unwrap().insert(hash, Stored { bytes: buf.into(), kind, held });
    mgr.lru.lock().unwrap().insert(hash, held);
    write_frame(sock, id, &Frame::ArtifactStored { hash, error: None })
}

/// Link a deploy's artifact + bundle into a runnable cell program (the cell manager stages code,
/// the cell runtime checks and links it on first use — modelled here with the real `Runner`).
/// Before that, the seL4 manager's `deploy_signed`, check for check: the signature again, the app
/// and account, the code and bundle the manifest names in the roles they were staged in, the
/// deploy sequence.
fn do_deploy(mgr: &Manager, deploy: u64, tenant: u64, app: &[u8], signed: &[u8], mem_bytes: u64, idle_ms: u32) -> Result<(), String> {
    let m = open_signed(mgr, signed).map_err(|r| r.to_string())?;
    m.is_for(tenant, app).map_err(|r| refuse(mgr, r))?;
    let arts = mgr.artifacts.lock().unwrap();
    let cwasm = match arts.get(&m.code) {
        Some(a) if a.kind == m.code_kind() => a.bytes.clone(),
        Some(_) => return Err(refuse(mgr, Refusal::Kind)),
        None => return Err("code artifact was not uploaded".into()),
    };
    let blob = match m.bundle {
        Some((h, _)) => match arts.get(&h) {
            Some(a) if a.kind == Staged::Bundle => Some(a.bytes.clone()),
            Some(_) => return Err(refuse(mgr, Refusal::Kind)),
            None => return Err("bundle artifact was not uploaded".into()),
        },
        None => None,
    };
    drop(arts);
    mgr.replay.lock().unwrap().admit(&m).map_err(|r| refuse(mgr, r))?;
    // In a reconciliation the deploy held under the number, named again as what it is, is kept
    // with its warm cell — as the seL4 manager keeps it (`deploy_signed`).
    let sig: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(signed).into()
    };
    let same = mgr.deploys.lock().unwrap().get(&deploy).is_some_and(|d| d.sig == sig && d.tenant == tenant && d.app.as_bytes() == app && d.mem_bytes == mem_bytes);
    if mgr.sync.lock().unwrap().keeps(deploy, same) {
        return Ok(());
    }
    {
        // The seL4 manager's ceiling (`MAX_DEPLOYS`): a new number past it is refused.
        let (d, max) = (mgr.deploys.lock().unwrap(), mgr.max_deploys.load(Ordering::Relaxed));
        if !d.contains_key(&deploy) && d.len() >= max {
            return Err(format!("deploy refused: this system holds {max} deploys already"));
        }
    }
    let bundle = match &blob {
        Some(blob) => Bundle::from_blob_copied(blob)?,
        None => Bundle::empty(),
    };
    {
        let mut lru = mgr.lru.lock().unwrap();
        lru.touch(&m.code);
        if let Some((h, _)) = m.bundle {
            lru.touch(&h);
        }
    }
    // The code artifact loaded once: a shared runtime (docs/SHARED_RUNTIME.md) serves every app of
    // its language from one load, as the seL4 cells map one code region.
    let cached = mgr.loaded.lock().unwrap().get(&m.code).cloned();
    let loaded = match cached {
        Some(l) => l,
        None => {
            // A runtime package: the cwasm, and the runtime's files under the app's — as the seL4
            // cell does with its code region.
            let (cw, base) = spark_core::package::split(&cwasm);
            // Native model: Wasmtime maps the artifact itself (Os placement). The seL4 cell instead
            // maps it read+execute from the deploy's code frames and uses `load_any_premapped`.
            let artifact = unsafe { mgr.runner.load_any_os(cw) }.map_err(|e| format!("load: {e:#}"))?;
            let base = match base {
                Some(b) => Some(Bundle::from_blob_copied(b)?),
                None => None,
            };
            let l = Arc::new(Loaded { artifact, base });
            mgr.loaded.lock().unwrap().insert(m.code, l.clone());
            l
        }
    };
    let bundle = spark_core::package::with_base(bundle, loaded.base.as_ref())?;
    let what = if matches!(loaded.artifact, Artifact::Module(_)) { "module" } else { "component" };
    let prepared = mgr.runner.prepare_any(&loaded.artifact, bundle).map_err(|e| format!("{what} rejected: {e}"))?;
    let d = Deploy { prepared, tenant, app: String::from_utf8_lossy(app).into_owned(), code: m.code, bundle: m.bundle.map(|b| b.0), idle: evict::idle_units(idle_ms as u64, 1000), sig, mem_bytes };
    // A redeploy under the same id replaces the old one and its warm cell.
    if mgr.deploys.lock().unwrap().insert(deploy, Arc::new(d)).is_some() {
        mgr.cells.lock().unwrap().drop_deploy(deploy);
    }
    mgr.sync.lock().unwrap().made(deploy);
    Ok(())
}

/// Run one invocation in a fresh cell instance, pumping its host calls back to the gateway. Which
/// cell that is — the deploy's warm one or a new one — is the model's bookkeeping (`Cells`).
fn do_invoke(sock: &mut Wire, mgr: &Manager, inv_id: u64, deploy: u64, limits: InvokeLimits, req: Request) -> std::io::Result<()> {
    let dep = mgr.deploys.lock().unwrap().get(&deploy).cloned();
    let Some(dep) = dep else {
        return write_frame(sock, inv_id, &Frame::Done { outcome: Outcome::Unavailable, usage: Default::default() });
    };
    mgr.invocations.fetch_add(1, Ordering::Relaxed);
    let Some((cell, cold)) = mgr.cells.lock().unwrap().acquire(deploy) else {
        write_frame(sock, inv_id, &Frame::Error { text: b"no free cell slot".to_vec() })?;
        return write_frame(sock, inv_id, &Frame::Done { outcome: Outcome::Unavailable, usage: Default::default() });
    };
    let io = FrameIo { sock: sock.clone(), inv_id, next_call: 0, err: None };
    let io = Box::new(io);
    let t0 = Instant::now();
    let fin = mgr.runner.invoke(&dep.prepared, io, CLOCK, limits, req);
    let in_cell_us = t0.elapsed().as_micros() as u64;
    let _ = dep.tenant;
    // The cell stays warm unless its deploy went away meanwhile or the machine cannot hold it.
    let (fits, cell_mem_bytes) = {
        let keep = mgr.deploys.lock().unwrap().get(&deploy).is_some_and(|d| Arc::ptr_eq(d, &dep));
        let mut c = mgr.cells.lock().unwrap();
        let mem = c.held[cell].max(fin.usage.mem_peak_bytes);
        (c.release(cell, deploy, dep.idle, mem, keep), mem)
    };
    if !fits {
        write_frame(sock, inv_id, &Frame::Error { text: b"the machine ran out of memory for cells".to_vec() })?;
        return write_frame(sock, inv_id, &Frame::Done { outcome: Outcome::Unavailable, usage: Default::default() });
    }

    write_frame(sock, inv_id, &Frame::CellInfo { runtime_init_us: 0, heap_bytes: fin.usage.mem_peak_bytes })?;
    write_frame(
        sock,
        inv_id,
        &Frame::Trace(Trace {
            cell: cell as u32,
            cold,
            dispatch_us: 0,
            acquire_us: 0,
            in_cell_us,
            hostcalls: fin.usage.hostcalls,
            hostcall_broker_us: 0,
            cell_mem_bytes,
        }),
    )?;
    if let Some(e) = &fin.error {
        write_frame(sock, inv_id, &Frame::Error { text: e.as_bytes().to_vec() })?;
    }
    if fin.outcome == Outcome::Ok {
        if let Some((head, body)) = &fin.response {
            write_frame(sock, inv_id, &Frame::Response { head: head.clone(), body: body.clone() })?;
        }
    }
    let mut usage = fin.usage;
    // No kernel accounting here: the cell's CPU is what the runtime measured, the guest plus the
    // start-up before it — the shape of the seL4 manager's figures (`Usage::start_cpu_us`).
    usage.cell_cpu_us = usage.cpu_us + usage.instantiate_us;
    if mgr.usage_log {
        // `SPARK_SIM_USAGE_LOG=1`: the machine time of every call (scripts/shared-cpu.sh).
        eprintln!("spark-cell-sim: usage deploy {deploy} cpu_us {} instantiate_us {} cell_cpu_us {}", usage.cpu_us, usage.instantiate_us, usage.cell_cpu_us);
    }
    write_frame(sock, inv_id, &Frame::Done { outcome: fin.outcome, usage })
}

/// One gateway connection, to its end — and the gateway is told that it is the end: the manager
/// keeps a handle of the session's socket (to cut it when a newer session comes), so the
/// connection is closed for the peer only when it is shut down.
fn serve(tcp: TcpStream, mgr: Arc<Manager>, link: Option<&LinkCfg>) -> std::io::Result<()> {
    let sock = tcp.try_clone()?;
    let end = serve_conn(tcp, mgr, link);
    let _ = sock.shutdown(std::net::Shutdown::Both);
    end
}

fn serve_conn(tcp: TcpStream, mgr: Arc<Manager>, link: Option<&LinkCfg>) -> std::io::Result<()> {
    tcp.set_nodelay(true)?;
    let mut sock = match link {
        // The seL4 system's network build: the channel, and a session is a world of its own.
        Some(cfg) => {
            let mut srv = LinkSrv::accept(tcp, cfg)?;
            let (kind, data) = srv.first()?;
            mgr.new_session(&srv.stream, srv.proto, srv.streams, cfg.keep)?;
            if srv.streams {
                let mut srv = streams::MuxSrv::new(srv, mgr.streams.clone());
                if !srv.on_record(kind, &data)? {
                    return Ok(());
                }
                Wire(Arc::new(Mutex::new(WireInner::Streams(Box::new(srv)))))
            } else {
                if !srv.take(kind, &data)? {
                    return Ok(());
                }
                Wire(Arc::new(Mutex::new(WireInner::Link(srv))))
            }
        }
        // Same handshake as the seL4 system's serial line: an 8-byte resync preamble, then Hello.
        None => {
            let mut tcp = tcp;
            tcp.write_all(&spark_proto::PREAMBLE)?;
            Wire(Arc::new(Mutex::new(WireInner::Tcp(tcp))))
        }
    };
    let keys = if baked::KEYS.is_empty() { "trusts NO artifact signing key" } else if baked::KEYS.iter().any(|k| k.test) { "artifact signing: TEST key" } else { "artifact signing: production keys" };
    let mut label = format!("spark-cell-sim (native model, {}-bit host; {keys}; {})", usize::BITS, spark_proto::CAP_OFFER);
    let keep = link.is_some_and(|cfg| cfg.keep);
    if keep {
        label.push_str(&format!(" {}", spark_proto::CAP_KEEP));
    }
    if mgr.timers.is_some() {
        label.push_str(&format!(" {} {} {} {}", spark_proto::CAP_EDGE, spark_proto::CAP_TIMERS, spark_proto::CAP_TIMERS_DUE, spark_proto::CAP_COMING));
    }
    // An upload already refused: its chunks are dropped, as the seL4 manager drops them.
    let mut rejected: Option<[u8; 32]> = None;
    // Every answer below carries the number of its request, as the seL4 manager's does: on a
    // session with streams that is the stream it goes back on (docs/CONTROL_CHANNEL.md §5.6); a
    // gateway on one frame stream numbers its requests 0 and gets 0 back, as before. `Hello` is
    // the model's own word: 0.
    write_frame(&mut sock, 0, &Frame::Hello { system: label.into_bytes(), max_cells: 4096 })?;
    loop {
        let (id, frame) = match read_frame(&mut sock) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        // The first frame of a session's gateway: not `SyncBegin` — a gateway from before the
        // reconciliation, which counts on a system that holds nothing (the seL4 manager's rule).
        if keep && mgr.sync.lock().unwrap().first(matches!(frame, Frame::SyncBegin { .. })) {
            eprintln!("spark-cell-sim: this session's gateway does not reconcile: everything held is forgotten");
            mgr.forget_everything();
        }
        match frame {
            Frame::SyncBegin { .. } if keep => {
                mgr.sync.lock().unwrap().begin();
                let mut held: Vec<spark_proto::SyncDeploy> =
                    mgr.deploys.lock().unwrap().iter().map(|(n, d)| spark_proto::SyncDeploy { deploy: *n, tenant: d.tenant, app: d.app.clone().into_bytes(), sig: d.sig, mem_bytes: d.mem_bytes }).collect();
                held.sort_by_key(|h| h.deploy);
                let mut room = spark_proto::SYNC_HELD_BYTES;
                held.retain(|h| {
                    let n = spark_proto::SYNC_DEPLOY_BYTES + h.app.len();
                    let fits = n <= room;
                    room = if fits { room - n } else { 0 };
                    fits
                });
                write_frame(&mut sock, id, &Frame::SyncHeld { held })?;
            }
            Frame::SyncEnd if keep => {
                let held: Vec<u64> = mgr.deploys.lock().unwrap().keys().copied().collect();
                let (kept, added, dropped) = match mgr.sync.lock().unwrap().end(held.into_iter()) {
                    Some((unnamed, counts)) => {
                        for d in unnamed {
                            if mgr.deploys.lock().unwrap().remove(&d).is_some() {
                                mgr.cells.lock().unwrap().drop_deploy(d);
                            }
                        }
                        counts
                    }
                    None => (0, 0, 0),
                };
                write_frame(&mut sock, id, &Frame::SyncDone { kept, added, dropped })?;
            }
            Frame::Artifact { hash, len, kind, sig } => {
                rejected = None;
                // Nothing is staged without a signed manifest that names these bytes in this role.
                let admitted = open_signed(&mgr, &sig).and_then(|m| {
                    m.admits(&hash, len, staged(kind)).inspect_err(|_| {
                        mgr.sign_refused.fetch_add(1, Ordering::Relaxed);
                    })
                });
                match admitted {
                    Ok(()) if len == 0 || len > (512 << 20) => {
                        rejected = Some(hash);
                        write_frame(&mut sock, id, &Frame::ArtifactStored { hash, error: err_bytes("artifact size out of range") })?;
                    }
                    Ok(()) if mgr.artifacts.lock().unwrap().get(&hash).is_some_and(|a| a.kind != staged(kind)) => {
                        rejected = Some(hash);
                        write_frame(&mut sock, id, &Frame::ArtifactStored { hash, error: err_bytes(Refusal::Kind.as_str()) })?;
                    }
                    // Already stored (an earlier session uploaded it): said once, the chunks dropped.
                    Ok(()) if mgr.artifacts.lock().unwrap().contains_key(&hash) => {
                        rejected = Some(hash);
                        mgr.lru.lock().unwrap().touch(&hash);
                        write_frame(&mut sock, id, &Frame::ArtifactStored { hash, error: None })?;
                    }
                    // Room in the store (`SPARK_SIM_STORE_MB`, and `SPARK_SIM_MAX_ARTIFACTS` regions
                    // if set): unreferenced artifacts are freed for it, least recently used first.
                    Ok(()) => match mgr.reserve(len) {
                        Ok(held) => recv_artifact(&mut sock, &mgr, id, hash, len, staged(kind), held)?,
                        Err(e) => {
                            rejected = Some(hash);
                            write_frame(&mut sock, id, &Frame::ArtifactStored { hash, error: err_bytes(e) })?;
                        }
                    },
                    Err(r) => {
                        rejected = Some(hash);
                        write_frame(&mut sock, id, &Frame::ArtifactStored { hash, error: err_bytes(r.as_str()) })?;
                    }
                }
            }
            // "Do you have it?" (docs/SHARED_RUNTIME.md): checked as an upload is, nothing staged.
            Frame::ArtifactOffer { hash, len, kind, sig } => {
                rejected = None;
                let admitted = open_signed(&mgr, &sig).and_then(|m| {
                    m.admits(&hash, len, staged(kind)).inspect_err(|_| {
                        mgr.sign_refused.fetch_add(1, Ordering::Relaxed);
                    })
                });
                let have = mgr.artifacts.lock().unwrap().get(&hash).map(|a| a.kind);
                let reply = match (admitted, have) {
                    (Err(r), _) => Frame::ArtifactStored { hash, error: err_bytes(r.as_str()) },
                    (Ok(()), Some(k)) if k != staged(kind) => Frame::ArtifactStored { hash, error: err_bytes(Refusal::Kind.as_str()) },
                    (Ok(()), Some(_)) => {
                        mgr.lru.lock().unwrap().touch(&hash);
                        mgr.offers_hit.fetch_add(1, Ordering::Relaxed);
                        eprintln!("spark-cell-sim: offer found {} (not sent again)", short(&hash));
                        Frame::ArtifactStored { hash, error: None }
                    }
                    (Ok(()), None) => Frame::ArtifactWanted { hash },
                };
                write_frame(&mut sock, id, &reply)?;
            }
            Frame::ArtifactChunk { hash, .. } if rejected == Some(hash) => {}
            // The unsigned deploy of the S1-D protocol: answered, never obeyed.
            Frame::Deploy { deploy, .. } => {
                refuse(&mgr, Refusal::Unsigned);
                write_frame(&mut sock, id, &Frame::Deployed { deploy, error: err_bytes("deploy refused: not signed") })?;
            }
            Frame::DeploySigned { deploy, tenant, app, signed, mem_bytes, idle_ms, .. } => {
                let error = do_deploy(&mgr, deploy, tenant, &app, &signed, mem_bytes, idle_ms).err().map(|e| e.into_bytes());
                write_frame(&mut sock, id, &Frame::Deployed { deploy, error })?;
            }
            Frame::Undeploy { deploy } => {
                if mgr.deploys.lock().unwrap().remove(&deploy).is_some() {
                    mgr.cells.lock().unwrap().drop_deploy(deploy);
                }
                mgr.sync.lock().unwrap().removed(deploy);
            }
            // The gateway's hint: the deploy's warm cell goes (one that is serving is not in the
            // table and is left alone), the deploy stays.
            Frame::Evict { deploy } => {
                let mut c = mgr.cells.lock().unwrap();
                if let Some(k) = c.warm.of(deploy) {
                    c.evict(k, Why::Asked);
                }
            }
            Frame::Invoke { deploy, limits, seed, realtime_ns, env, head, body } => {
                let env = env.into_iter().map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), String::from_utf8_lossy(&v).into_owned())).collect();
                let req = Request { head, body, seed, realtime_ns, env };
                do_invoke(&mut sock, &mgr, id, deploy, limits, req)?;
            }
            Frame::Stats => {
                let mut items = vec![
                    (b"invocations".to_vec(), mgr.invocations.load(Ordering::Relaxed)),
                    (b"deploys".to_vec(), mgr.deploys.lock().unwrap().len() as u64),
                    (b"artifacts".to_vec(), mgr.artifacts.lock().unwrap().len() as u64),
                    (b"artifacts_freed".to_vec(), mgr.freed.load(Ordering::Relaxed)),
                    (b"offers_hit".to_vec(), mgr.offers_hit.load(Ordering::Relaxed)),
                    (b"store_free_bytes".to_vec(), mgr.frames.lock().unwrap().free() * store::FRAME),
                ];
                {
                    // The model's cells, under the seL4 manager's names.
                    let c = mgr.cells.lock().unwrap();
                    let live = c.warm.len() as u64 + c.busy.iter().filter(|b| **b).count() as u64;
                    for (n, v) in [("pool_bytes", c.pool), ("pool_free_bytes", c.pool.saturating_sub(c.used())), ("cells_live", live), ("cells_created", c.created), ("cells_destroyed", c.destroyed)] {
                        items.push((n.as_bytes().to_vec(), v));
                    }
                    items.extend(c.warm.items().map(|(n, v)| (n.as_bytes().to_vec(), v)));
                }
                items.extend(trust_items(baked::KEYS, &Policy::OWN));
                items.push((b"sign_verified".to_vec(), mgr.sign_verified.load(Ordering::Relaxed)));
                items.push((b"sign_refused".to_vec(), mgr.sign_refused.load(Ordering::Relaxed)));
                write_frame(&mut sock, id, &Frame::StatsReply { items })?;
            }
            f @ (Frame::EdgePolicy { .. } | Frame::EdgeGrant { .. } | Frame::EdgeUsage | Frame::EdgeCsr | Frame::EdgePlan { .. } | Frame::TimersApi { .. } | Frame::TimersImport { .. } | Frame::EdgeComing { .. } | Frame::EdgeComingAsk)
                if mgr.timers.is_some() =>
            {
                if let Some(reply) = timers_frame(&mgr, f) {
                    write_frame(&mut sock, id, &reply)?;
                }
            }
            f => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("unexpected frame on the control path: {f:?}"))),
        }
    }
}

/// The control frames of a model with `caps=timers`: its entry is modelled only as far as
/// [`SimHandle::entry_call`] goes (policies and grants taken, its calls in `EdgeUsage`, no
/// certificate request), its timers are — as the node's manager answers.
fn timers_frame(mgr: &Manager, f: Frame) -> Option<Frame> {
    let mut t = mgr.timers.as_ref()?.lock().unwrap();
    let now = t.now();
    let reply = |status: u16, v: serde_json::Value| Some(Frame::TimersApiReply { status, json: v.to_string().into_bytes() });
    let owner = |deploy: u64| mgr.deploys.lock().unwrap().get(&deploy).map(|d| (d.tenant, d.app.clone()));
    match f {
        Frame::EdgeUsage => {
            let items = mgr.edge_calls.lock().unwrap().drain().map(|(deploy, calls)| spark_proto::EdgeUse { deploy, calls, ok: calls, ..Default::default() }).collect();
            Some(Frame::EdgeUsageReply { items, logs: vec![], logs_dropped: 0 })
        }
        Frame::EdgeCsr => Some(Frame::EdgeCsrReply { csr: vec![] }),
        Frame::EdgeGrant { .. } => {
            mgr.coming.lock().unwrap().granted();
            None
        }
        Frame::EdgeComing { first, all, names } => {
            mgr.coming.lock().unwrap().told(first, all, names.iter().map(|n| &n[..]));
            None
        }
        Frame::EdgeComingAsk => {
            let mut c = mgr.coming.lock().unwrap();
            let room = mgr.max_deploys.load(Ordering::Relaxed).saturating_sub(mgr.deploys.lock().unwrap().len()) as u32;
            Some(Frame::EdgeComingReply { asked: c.take_asked(), coming: c.len() as u32, room })
        }
        Frame::EdgePlan { tenant, free } => {
            t.plans.insert(tenant, free);
            None
        }
        Frame::TimersApi { deploy: 0, path, body, .. } if path == spark_proto::TIMERS_DUE_PATH => {
            let Ok(ask) = serde_json::from_slice::<uno_timers::due::Ask>(&body) else { return reply(400, serde_json::json!({"error": "bad_request", "code": "bad-arg", "message": "the ask does not read"})) };
            t.due_asks += 1;
            let here: HashSet<(u64, String)> = mgr.deploys.lock().unwrap().values().map(|d| (d.tenant, d.app.clone())).collect();
            let deployed = |a: u64, app: &str| here.contains(&(a, app.to_string()));
            // the index as the node's manager has it: the records of apps not here
            let t = &mut *t;
            t.sleeping.clear();
            for app in t.book.apps() {
                let acc = t.book.app(app).map_or(0, |r| r.account);
                if !deployed(acc, app) {
                    t.sleeping.insert(acc, app, t.book.next_due_of(app).unwrap_or(u64::MAX));
                }
            }
            for (acc, app) in t.sleeping.take_gone(&ask.gone, deployed) {
                if t.book.app(&app).is_some_and(|r| r.account == acc) && t.book.drop_app(&app) {
                    t.dropped += 1;
                }
            }
            let until = now.saturating_add(ask.ahead_ms);
            let keep = t.book.apps().filter_map(|a| Some((t.book.app(a)?.account, a, t.book.next_due_of(a)?))).filter(|(acc, a, n)| *n <= until && deployed(*acc, a)).map(|(acc, a, _)| (acc, a.to_string())).collect();
            let r = t.sleeping.reply(now, ask.ahead_ms, deployed, keep, true);
            Some(Frame::TimersApiReply { status: 200, json: serde_json::to_vec(&r).unwrap_or_default() })
        }
        Frame::TimersApi { deploy, free, method, path, body } => {
            let Some((tenant, app)) = owner(deploy) else { return reply(404, serde_json::json!({"error": "not_found", "code": "not-found", "message": "no such deploy"})) };
            // The app's deletion: all its timers go (the node's manager answers this itself).
            if method == "DELETE" && path == "/v1/timers" {
                t.book.drop_app(&app);
                return reply(200, serde_json::json!({"deleted": "all"}));
            }
            let a = t.book.api(&uno_timers::Limits::PRODUCT, tenant, &app, free, &method, &path, &body, now);
            Some(Frame::TimersApiReply { status: a.status, json: a.json.to_string().into_bytes() })
        }
        Frame::TimersImport { deploy, json } => {
            let Some((tenant, app)) = owner(deploy) else { return reply(404, serde_json::json!({"error": "not_found", "code": "not-found", "message": "no such deploy"})) };
            // Added to the app's own, as the node's manager does (`Book::merge_app`).
            let rec = serde_json::from_slice::<uno_timers::AppTimers>(&json).ok().filter(|r| r.account == tenant);
            let Some(rec) = rec else { return reply(400, serde_json::json!({"error": "bad_request", "code": "bad-arg", "message": "not this app's timers"})) };
            if t.book.app(&app).is_some() {
                t.import_kept_own += 1;
            }
            let free = t.plans.get(&tenant).copied().unwrap_or(true);
            let (taken, left) = t.book.merge_app(&uno_timers::Limits::PRODUCT, &app, rec, free);
            t.imported += 1;
            reply(200, serde_json::json!({"imported": taken, "not_taken": left}))
        }
        _ => None, // EdgePolicy, EdgeGrant: taken
    }
}

/// [`serve_listener`] of a model that keeps its apps' timers (`caps=timers caps=edge` in its
/// `Hello`), in a thread; the handle shows its timers to a test.
pub fn serve_listener_timers(listener: TcpListener) -> SimHandle {
    let mgr = Manager::with_timers(true);
    let h = SimHandle(mgr.clone());
    std::thread::spawn(move || accept_loop(listener, mgr, None));
    h
}

/// [`serve_listener_timers`] behind the authenticated link (`cfg`): a node with an entry whose
/// restart (a new model, a new `boot_id`) is a reboot to its gateway.
pub fn serve_listener_link_timers(listener: TcpListener, cfg: LinkCfg) -> SimHandle {
    let mgr = Manager::with_timers(true);
    let h = SimHandle(mgr.clone());
    let cfg: &'static LinkCfg = Box::leak(Box::new(cfg));
    std::thread::spawn(move || accept_loop(listener, mgr, Some(cfg)));
    h
}

/// [`serve_listener`] behind the authenticated link (`cfg`), in a thread; the handle shows a
/// test what the model saw of its sessions.
pub fn serve_listener_link(listener: TcpListener, cfg: LinkCfg) -> SimHandle {
    let mgr = Manager::new();
    let h = SimHandle(mgr.clone());
    let cfg: &'static LinkCfg = Box::leak(Box::new(cfg));
    std::thread::spawn(move || accept_loop(listener, mgr, Some(cfg)));
    h
}

/// Serve gateways on `listener` until the process ends: one model of the machine (one manager)
/// for every connection. The binary's whole work; spark-serve's tests run it in a thread.
pub fn serve_listener(listener: TcpListener, link: Option<&'static LinkCfg>) {
    accept_loop(listener, Manager::new(), link)
}

fn accept_loop(listener: TcpListener, mgr: Arc<Manager>, link: Option<&'static LinkCfg>) {
    for conn in listener.incoming() {
        match conn {
            Ok(sock) => {
                let mgr = mgr.clone();
                std::thread::spawn(move || {
                    if let Err(e) = serve(sock, mgr, link) {
                        eprintln!("connection ended: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
}

/// `spark-cell-sim [ADDR] [--link KEYFILE] [--link-node KEYFILE --link-gw-pub KEYS] [--data ADDR]
/// [--repl-node ADDR]`: the binary's `main`. `--link`: the shared key (NNpsk0). `--link-node`: the
/// node's static key file, `--link-gw-pub`: the gateway's public key(s) — 64 hex digits or a file,
/// two separated by a comma — for the KK handshake (docs/CONTROL_CHANNEL.md §3.5); with `--link` as
/// well the model answers both, like an image of the rollout's first step.
/// `--data`: the data link listener ([`data`]; the guardian behind it from `SPARK_SIM_GUARDIAN_URL`
/// and `SPARK_SIM_GUARDIAN_TOKEN_FILE`); `--repl-node`: where the data node connects as if to its
/// copy keeper. The same key file serves both links.
pub fn main_from_args(args: impl Iterator<Item = String>) {
    let mut addr = "127.0.0.1:7000".to_string();
    let (mut shared, mut node_key, mut gw_pubs) = (None, None, None);
    let (mut data_addr, mut node_addr) = (None, None);
    let mut args = args;
    while let Some(a) = args.next() {
        if a == "--link" {
            let path = args.next().unwrap_or_else(|| panic!("--link needs the key file"));
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
            shared = Some(spark_link::parse_key(&text).unwrap_or_else(|| panic!("{path}: not 64 hex digits")));
        } else if a == "--link-node" {
            let path = args.next().unwrap_or_else(|| panic!("--link-node needs the node's key file"));
            node_key = Some(spark_link::dial::read_key_file(&path, "the node's link key").unwrap_or_else(|e| panic!("{e}")));
        } else if a == "--link-gw-pub" {
            let keys = args.next().unwrap_or_else(|| panic!("--link-gw-pub needs the gateway's public key (64 hex digits or a file)"));
            gw_pubs = Some(spark_link::dial::parse_pubs(&keys).unwrap_or_else(|e| panic!("--link-gw-pub: {e}")));
        } else if a == "--data" {
            data_addr = Some(args.next().unwrap_or_else(|| panic!("--data needs HOST:PORT")));
        } else if a == "--repl-node" {
            node_addr = Some(args.next().unwrap_or_else(|| panic!("--repl-node needs HOST:PORT")));
        } else {
            addr = a;
        }
    }
    let link = match (shared, node_key, gw_pubs) {
        (shared, Some(node), Some(gws)) => Some(LinkCfg::with_keys(shared, node, gws)),
        (Some(key), None, None) => Some(LinkCfg::new(key)),
        (None, None, None) => None,
        _ => panic!("--link-node and --link-gw-pub go together"),
    };
    // `SPARK_SIM_STREAMS=0`: a node from before the streams (the gateway's old link, under test).
    let streams = std::env::var("SPARK_SIM_STREAMS").map_or(true, |v| v != "0");
    // `SPARK_SIM_KEEP=0`: a node from before the reconciliation (every session starts with nothing).
    let keep = std::env::var("SPARK_SIM_KEEP").map_or(true, |v| v != "0");
    let link: Option<&'static LinkCfg> = link.map(|l| &*Box::leak(Box::new(l.streams(streams).keep(keep))));
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    // Print the bound address (port 0 → OS picks one) so a harness can read it.
    println!("spark-cell-sim listening on {}{}", listener.local_addr().unwrap(), link.map_or(String::new(), |l| format!(" (spark-link channel: {})", l.describe())));
    if let Some(da) = data_addr {
        let hub = data::DataHub::new(data::DataCfg::from_env(node_addr.is_some()));
        let dl = TcpListener::bind(&da).unwrap_or_else(|e| panic!("bind {da}: {e}"));
        println!("spark-cell-sim data link on {} ({})", dl.local_addr().unwrap(), if hub.cfg.guardian_url.is_some() { "guardian: HTTP to SPARK_SIM_GUARDIAN_URL" } else { "no guardian" });
        if let Some(na) = node_addr {
            let nl = TcpListener::bind(&na).unwrap_or_else(|e| panic!("bind {na}: {e}"));
            println!("spark-cell-sim repl node listener on {}", nl.local_addr().unwrap());
            let h2 = hub.clone();
            std::thread::spawn(move || data::serve_repl_node(nl, h2));
        }
        std::thread::spawn(move || data::serve_data(dl, hub, link));
    } else if node_addr.is_some() {
        panic!("--repl-node needs --data");
    }
    serve_listener(listener, link);
}

#[cfg(test)]
mod link_tests {
    use super::*;
    use spark_link::accept::hello2_parse;
    use spark_link::client::Client;
    use spark_link::dial::{Dial, Via};
    use spark_link::kk::{self, StaticKey};
    use std::time::Duration;

    fn open(addr: std::net::SocketAddr) -> impl FnMut() -> std::io::Result<TcpStream> {
        move || {
            let s = TcpStream::connect(addr)?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            Ok(s)
        }
    }

    /// The model stands in for a node in the suites, so it takes the handshakes a node's image
    /// takes (docs/CONTROL_CHANNEL.md §3.4): `KK` with the gateway's key and, if the "image" has
    /// one, the old shared key — on the invocation line and on the data line, each for its own.
    #[test]
    fn the_model_answers_both_handshakes_on_both_lines_each_for_its_own_line() {
        let shared = [0x42u8; spark_link::KEY_LEN];
        let (node, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let model = |shared: Option<[u8; spark_link::KEY_LEN]>| {
            let cfg: &'static LinkCfg = Box::leak(Box::new(LinkCfg::with_keys(shared, node, vec![public(gw)])));
            let (inv, data_l) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
            let addrs = (inv.local_addr().unwrap(), data_l.local_addr().unwrap());
            std::thread::spawn(move || serve_listener(inv, Some(cfg)));
            let hub = data::DataHub::new(data::DataCfg::from_env(false));
            std::thread::spawn(move || data::serve_data(data_l, hub, Some(cfg)));
            (addrs, cfg)
        };
        let keys = |shared: Option<[u8; spark_link::KEY_LEN]>| Dial::keys(StaticKey::from_secret(gw), vec![public(node)], shared);
        // The greeting of whatever is behind the line, read over the session.
        let greeting = |dial: &Dial, addr, line| -> std::io::Result<(Via, [u8; 8], String)> {
            let d = dial.connect(open(addr), line, 0)?;
            let (via, boot_id) = (d.via, hello2_parse(&d.hello, 0).boot_id);
            let system = if line == kk::LINE_CONTROL {
                let mut c = Client::over(d.stream, d.session, &d.hello)?;
                match read_frame(&mut c)? {
                    (_, Frame::Hello { system, .. }) => system,
                    other => panic!("{other:?}"),
                }
            } else {
                let (_tx, mut rx) = spark_link::duplex::over(d.stream, d.session)?;
                match read_frame(&mut rx)? {
                    (_, Frame::Hello { system, .. }) => system,
                    other => panic!("{other:?}"),
                }
            };
            Ok((via, boot_id, String::from_utf8(system).unwrap()))
        };

        let ((inv, data_addr), cfg) = model(Some(shared));
        assert_eq!(cfg.describe(), "KK and NNpsk0");
        let (via, boot, system) = greeting(&keys(None), inv, kk::LINE_CONTROL).unwrap();
        assert!(via == Via::Kk { node: 0 } && boot == cfg.boot_id && system.starts_with("spark-cell-sim"), "{via:?} {system}");
        let (via, boot, system) = greeting(&keys(None), data_addr, kk::LINE_DATA).unwrap();
        assert!(via == Via::Kk { node: 0 } && boot == cfg.boot_id && !system.is_empty(), "{via:?} {system}");
        // A gateway from before the keys, on both lines.
        for (addr, line) in [(inv, kk::LINE_CONTROL), (data_addr, kk::LINE_DATA)] {
            let (via, boot, _) = greeting(&Dial::shared(shared), addr, line).unwrap();
            assert!(via == Via::Nnpsk0 && boot == cfg.boot_id);
        }
        // A handshake made for one line gets nothing on the other; nor does a stranger's key.
        assert!(greeting(&keys(None), inv, kk::LINE_DATA).is_err());
        assert!(greeting(&keys(None), data_addr, kk::LINE_CONTROL).is_err());
        let stranger = Dial::keys(StaticKey::from_secret([1; 32]), vec![public(node)], Some([1; spark_link::KEY_LEN]));
        assert!(greeting(&stranger, inv, kk::LINE_CONTROL).is_err());

        // A model whose "image" has no shared key: the keys or nothing; a gateway that still
        // carries the shared key next to its keys gets in over KK.
        let ((inv, data_addr), cfg) = model(None);
        assert_eq!(cfg.describe(), "KK only");
        assert!(greeting(&Dial::shared(shared), inv, kk::LINE_CONTROL).is_err());
        assert!(greeting(&Dial::shared(shared), data_addr, kk::LINE_DATA).is_err());
        assert_eq!(greeting(&keys(Some(shared)), inv, kk::LINE_CONTROL).unwrap().0, Via::Kk { node: 0 });
        assert_eq!(greeting(&keys(Some(shared)), data_addr, kk::LINE_DATA).unwrap().0, Via::Kk { node: 0 });
    }

    /// A model of a node with streams on its invocation line (or without: an image from before
    /// them), a gateway's session to it, and the model's counts.
    fn with_streams(on: bool) -> (spark_link::chan::Connected, Arc<Manager>) {
        let (connect, mgr) = model(on, true);
        (connect(), mgr)
    }

    /// A model of a node — with streams or from before them, keeping what it holds across
    /// sessions or from before that — and what opens a gateway's session to it, one after
    /// another (each displaces the one before, as at a node).
    fn model(streams: bool, keep: bool) -> (impl Fn() -> spark_link::chan::Connected, Arc<Manager>) {
        use spark_link::chan;
        let (node, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let cfg: &'static LinkCfg = Box::leak(Box::new(LinkCfg::with_keys(None, node, vec![public(gw)]).streams(streams).keep(keep)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mgr = Manager::new();
        let m = mgr.clone();
        std::thread::spawn(move || accept_loop(listener, m, Some(cfg)));
        let connect = move || {
            let dial = Dial::keys(StaticKey::from_secret(gw), vec![public(node)], None);
            // As the gateway: it takes the stream the node opens for its own frames.
            let cfg = chan::Config { accept: true, ..chan::Config::initiator() };
            chan::connect(&dial, open(addr), kk::LINE_CONTROL, cfg).unwrap()
        };
        (connect, mgr)
    }

    /// A new session does not make the model forget (docs/CONTROL_CHANNEL.md §7), as the seL4
    /// manager: its `Hello` says `caps=keep`, and the first frame of the session's gateway
    /// decides — `SyncBegin` opens a reconciliation (answered with what is held, ended by
    /// `SyncEnd`), anything else is a gateway from before it and everything held is forgotten.
    /// (Deploys kept and removed by a reconciliation need signed code: spark-serve's suite and
    /// the gateway's tests against a node of its own.)
    #[test]
    fn the_first_frame_of_a_session_says_whether_the_model_forgets() {
        use spark_link::chan::{Chan, Connected};
        use spark_link::mux::service;
        const WAIT: Option<Duration> = Some(Duration::from_secs(5));
        let (connect, mgr) = model(true, true);
        let stats = || mgr.sync.lock().unwrap().stats;
        let ask = |chan: &Chan, id: u64, f: Frame| {
            let mut s = chan.open(service::CALL, false, WAIT).unwrap();
            s.set_read_timeout(WAIT);
            write_frame(&mut s, id, &f).unwrap();
            s.finish().unwrap();
            read_frame(&mut s).unwrap()
        };
        let greeted = |chan: &Chan| {
            let mut report = chan.accept(WAIT).unwrap().expect("no stream from the model");
            report.set_read_timeout(WAIT);
            let (_, Frame::Hello { system, .. }) = read_frame(&mut report).unwrap() else { panic!("no Hello") };
            (String::from_utf8(system).unwrap(), report)
        };

        // A gateway that reconciles: nothing is forgotten, the answer is what is held (nothing yet).
        let Connected::Streams { chan, .. } = connect() else { panic!("the model offered no streams") };
        let (label, _report) = greeted(&chan);
        assert!(spark_proto::has_cap(&label, spark_proto::CAP_KEEP), "{label}");
        assert_eq!(ask(&chan, 1, Frame::SyncBegin { reports: false }), (1, Frame::SyncHeld { held: vec![] }));
        assert!(mgr.sync.lock().unwrap().is_open());
        assert!(matches!(ask(&chan, 2, Frame::Stats), (2, Frame::StatsReply { .. })));
        assert_eq!(ask(&chan, 3, Frame::SyncEnd), (3, Frame::SyncDone { kept: 0, added: 0, dropped: 0 }));
        // `SyncEnd` with no reconciliation open: all zero, nothing happens.
        assert_eq!(ask(&chan, 4, Frame::SyncEnd), (4, Frame::SyncDone { kept: 0, added: 0, dropped: 0 }));
        let s = stats();
        assert_eq!((s.wiped, s.begun, s.ended), (0, 1, 1));
        drop(chan);

        // The next session's gateway is from before the reconciliation: its first frame is not
        // `SyncBegin`, and the model forgets — once, not at every frame.
        let Connected::Streams { chan, .. } = connect() else { panic!("the model offered no streams") };
        let _hello = greeted(&chan);
        assert_eq!(stats().wiped, 0, "the session alone forgot something");
        assert!(matches!(ask(&chan, 1, Frame::Stats), (1, Frame::StatsReply { .. })));
        assert!(matches!(ask(&chan, 2, Frame::Stats), (2, Frame::StatsReply { .. })));
        assert_eq!(stats().wiped, 1);
        // `SyncBegin` later in such a session is a reconciliation all the same (of nothing).
        assert_eq!(ask(&chan, 3, Frame::SyncBegin { reports: false }), (3, Frame::SyncHeld { held: vec![] }));
        let s = stats();
        assert_eq!((s.wiped, s.begun, s.ended), (1, 2, 1));
        drop(chan);

        // A session lost with its reconciliation open: the next one begins again.
        let Connected::Streams { chan, .. } = connect() else { panic!("the model offered no streams") };
        let _hello = greeted(&chan);
        assert_eq!(ask(&chan, 1, Frame::SyncBegin { reports: false }), (1, Frame::SyncHeld { held: vec![] }));
        assert_eq!(ask(&chan, 2, Frame::SyncEnd), (2, Frame::SyncDone { kept: 0, added: 0, dropped: 0 }));
        let s = stats();
        assert_eq!((s.wiped, s.begun, s.ended), (1, 3, 2));
    }

    /// An image from before the reconciliation (`LinkCfg::keep(false)`, `SPARK_SIM_KEEP=0`): no
    /// `caps=keep` in its `Hello`, every session starts with nothing — a gateway does not send
    /// it `SyncBegin`, and one that did would find its session over.
    #[test]
    fn a_model_from_before_the_reconciliation_does_not_say_keep() {
        use spark_link::chan::Connected;
        use spark_link::mux::service;
        const WAIT: Option<Duration> = Some(Duration::from_secs(5));
        let (connect, mgr) = model(true, false);
        let Connected::Streams { chan, .. } = connect() else { panic!("the model offered no streams") };
        let mut report = chan.accept(WAIT).unwrap().expect("no stream from the model");
        report.set_read_timeout(WAIT);
        let (_, Frame::Hello { system, .. }) = read_frame(&mut report).unwrap() else { panic!("no Hello") };
        let label = String::from_utf8(system).unwrap();
        assert!(!spark_proto::has_cap(&label, spark_proto::CAP_KEEP), "{label}");
        assert!(spark_proto::has_cap(&label, spark_proto::CAP_OFFER), "{label}");
        let mut s = chan.open(service::CALL, false, WAIT).unwrap();
        s.set_read_timeout(WAIT);
        write_frame(&mut s, 1, &Frame::SyncBegin { reports: false }).unwrap();
        let _ = s.finish();
        assert!(read_frame(&mut s).is_err(), "a model that keeps nothing answered SyncBegin");
        let st = mgr.sync.lock().unwrap().stats;
        assert_eq!((st.wiped, st.begun), (0, 0));
    }

    /// The model takes a session with streams as a node does (docs/CONTROL_CHANNEL.md §5.6): its
    /// greeting on a stream of its own, every exchange on its stream under its number, the
    /// stream ended when the exchange is over; what is not an exchange ends its stream and
    /// nothing else. (Invocations and uploads that the model admits need signed code: they run
    /// through streams in spark-serve's suite, `the_cell_system_behind_a_link_with_streams`.)
    #[test]
    fn the_model_takes_a_session_with_streams_as_a_node_does() {
        use spark_link::chan::{Chan, Connected, Stream};
        use spark_link::mux::service;
        use std::io::Read;
        const WAIT: Option<Duration> = Some(Duration::from_secs(5));
        let (session, mgr) = with_streams(true);
        let Connected::Streams { chan, .. } = session else { panic!("the model offered no streams") };
        let counts = || *mgr.streams.lock().unwrap();
        let open = |chan: &Chan, sv: u8| {
            let mut s = chan.open(sv, sv == service::BULK, WAIT).unwrap();
            s.set_read_timeout(WAIT);
            s
        };
        // The end of the model's side: nothing more, and no error.
        let ended = |s: &mut Stream| {
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).map(|n| n == 0)
        };

        // The greeting: the first frame of the stream the model opens, numbered 0.
        let mut report = chan.accept(WAIT).unwrap().expect("no stream from the model");
        report.set_read_timeout(WAIT);
        assert_eq!(report.service(), service::REPORT);
        assert!(matches!(read_frame(&mut report).unwrap(), (0, Frame::Hello { .. })));

        // A short exchange: the answer under the request's number, then the stream's end.
        let stats = |chan: &Chan, id: u64| -> std::io::Result<Vec<(Vec<u8>, u64)>> {
            let mut s = open(chan, service::CALL);
            write_frame(&mut s, id, &Frame::Stats)?;
            s.finish()?;
            let items = match read_frame(&mut s)? {
                (got, Frame::StatsReply { items }) if got == id => items,
                other => return Err(std::io::Error::other(format!("{other:?}"))),
            };
            assert!(ended(&mut s)?, "more than the answer came on the stream");
            Ok(items)
        };
        assert!(stats(&chan, 1).unwrap().iter().any(|(k, _)| k == b"deploys"));
        // Several at once, said in one order and finished in another: each gets its own answer.
        let mut three: Vec<(u64, Stream)> = (10..13).map(|id| (id, open(&chan, service::CALL))).collect();
        for (id, s) in three.iter_mut().rev() {
            write_frame(s, *id, &Frame::Stats).unwrap();
        }
        for (id, s) in three.iter_mut() {
            s.finish().unwrap();
            assert!(matches!(read_frame(s).unwrap(), (got, Frame::StatsReply { .. }) if got == *id));
            assert!(ended(s).unwrap());
        }

        // An invocation's stream: its frames under the invocation's number, `Done` last, and
        // the stream is over — whoever waited behind it goes on.
        let mut inv = open(&chan, service::INVOKE);
        let invoke = Frame::Invoke { deploy: 404, limits: InvokeLimits { cpu_us: 1_000_000, wall_us: 10_000_000, mem_bytes: 64 << 20 }, seed: [0; 32], realtime_ns: 0, env: vec![], head: vec![], body: vec![] };
        write_frame(&mut inv, 20, &invoke).unwrap();
        assert!(matches!(read_frame(&mut inv).unwrap(), (20, Frame::Done { outcome: Outcome::Unavailable, .. })));
        assert!(ended(&mut inv).unwrap());
        stats(&chan, 21).unwrap();

        // Settings: one stream for the session's life, no answers, taken in their order.
        let mut config = open(&chan, service::CONFIG);
        for deploy in [1, 2, 3] {
            write_frame(&mut config, 30, &Frame::Undeploy { deploy }).unwrap();
            write_frame(&mut config, 30, &Frame::Evict { deploy }).unwrap();
        }
        stats(&chan, 31).unwrap();

        // An upload the model refuses (nothing signed names these bytes): refused once, under
        // the upload's number; the chunks that were already on their way are dropped, and the
        // stream ends when the gateway has said all of it.
        let mut up = open(&chan, service::BULK);
        let hash = [5u8; 32];
        write_frame(&mut up, 40, &Frame::ArtifactOffer { hash, len: 3000, kind: ArtifactKind::Module, sig: b"not signed".to_vec() }).unwrap();
        assert!(matches!(read_frame(&mut up).unwrap(), (40, Frame::ArtifactStored { error: Some(_), .. })));
        up.finish().unwrap();
        assert!(ended(&mut up).unwrap());
        let mut up = open(&chan, service::BULK);
        write_frame(&mut up, 41, &Frame::Artifact { hash, len: 3000, kind: ArtifactKind::Module, sig: b"not signed".to_vec() }).unwrap();
        for offset in [0, 1000, 2000] {
            write_frame(&mut up, 41, &Frame::ArtifactChunk { hash, offset, data: vec![1; 1000] }).unwrap();
        }
        up.finish().unwrap();
        assert!(matches!(read_frame(&mut up).unwrap(), (41, Frame::ArtifactStored { error: Some(_), .. })));
        assert!(ended(&mut up).unwrap());
        stats(&chan, 42).unwrap();
        assert_eq!((counts().failed, counts().refused, counts().unrouted), (0, 0, 0), "{:?}", counts());

        // What is not an exchange ends its stream, and only it.
        let not_an_exchange = |what: &str, sv: u8, frames: &[(u64, Frame)]| {
            let before = counts().failed;
            let mut s = open(&chan, sv);
            for (id, f) in frames {
                // The stream may be gone before all of it is said.
                let _ = write_frame(&mut s, *id, f);
            }
            let _ = s.finish();
            let mut all = Vec::new();
            let e = s.read_to_end(&mut all).expect_err(what);
            assert!(e.to_string().contains("reset the stream"), "{what}: {e}");
            assert_eq!(counts().failed, before + 1, "{what}");
            assert!(chan.down().is_none(), "{what}: the session ended ({:?})", chan.down());
        };
        let result = Frame::HostCallResult { call_id: 0, result: Ok(spark_proto::HostReply::Unit) };
        not_an_exchange("the number 0 is the model's own", service::CALL, &[(0, Frame::Stats)]);
        not_an_exchange("an invocation on a stream of short exchanges", service::CALL, &[(50, invoke.clone())]);
        not_an_exchange("a host call's result that answers nothing", service::CALL, &[(51, result.clone())]);
        not_an_exchange("an invocation's stream that does not start with one", service::INVOKE, &[(52, result)]);
        not_an_exchange("an invocation's stream is not for other requests", service::INVOKE, &[(53, Frame::Stats)]);
        // The first frame is answered (and with the gateway's side still open the stream stays);
        // the second is under another number.
        let mut s = open(&chan, service::CALL);
        write_frame(&mut s, 54, &Frame::Stats).unwrap();
        assert!(matches!(read_frame(&mut s).unwrap(), (54, Frame::StatsReply { .. })));
        write_frame(&mut s, 55, &Frame::Stats).unwrap();
        assert!(read_frame(&mut s).is_err());
        // A number another stream is using.
        let mut holder = open(&chan, service::CALL);
        write_frame(&mut holder, 56, &Frame::Stats).unwrap();
        assert!(matches!(read_frame(&mut holder).unwrap(), (56, Frame::StatsReply { .. })));
        not_an_exchange("a number in use", service::CALL, &[(56, Frame::Stats)]);
        holder.finish().unwrap();
        assert!(ended(&mut holder).unwrap());
        // Bytes that are no frame: a length no frame has; a frame cut by the stream's end.
        for (what, bytes) in [("a length no frame has", vec![0xffu8; 64]), ("the end inside a frame", spark_proto::encode(57, &Frame::Stats)[..9].to_vec())] {
            let before = counts().failed;
            let mut s = open(&chan, service::CALL);
            s.write_all(&bytes).unwrap();
            let _ = s.finish();
            assert!(read_frame(&mut s).is_err(), "{what}");
            assert_eq!(counts().failed, before + 1, "{what}");
        }
        // A service the model does not serve is refused.
        let mut s = open(&chan, 99);
        let _ = write_frame(&mut s, 58, &Frame::Stats);
        let e = read_frame(&mut s).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");
        assert_eq!(counts().refused, 1);

        // After all of that: the session is the same one, and answers.
        stats(&chan, 60).unwrap();
        assert!(chan.down().is_none());
        assert_eq!(mgr.sessions.load(Ordering::Relaxed), 1);
        assert_eq!(counts().failed, 9, "{:?}", counts());
        drop((config, report));

        // A model of a node from before the streams: the gateway that offers them gets the one
        // frame stream, as from an old image.
        let (session, _mgr) = with_streams(false);
        let Connected::Plain(d) = session else { panic!("streams from a model that has none") };
        let mut c = Client::over(d.stream, d.session, &d.hello).unwrap();
        assert!(matches!(read_frame(&mut c).unwrap(), (0, Frame::Hello { .. })));
        write_frame(&mut c, 0, &Frame::Stats).unwrap();
        assert!(matches!(read_frame(&mut c).unwrap(), (0, Frame::StatsReply { .. })));
    }

    /// A socket that keeps what the handshake wrote first: message 1, as anyone on the path
    /// sees it.
    struct Tap(TcpStream, Vec<u8>);

    impl std::io::Read for Tap {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Tap {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.1.extend_from_slice(buf);
            self.0.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    /// The model's session in force is displaced by a gateway that proves its session keys with
    /// a first record, as at the broker — not by a message 1 sent again by someone who saw it.
    #[test]
    fn a_replayed_handshake_does_not_displace_the_session_in_force() {
        use std::io::Read;
        let shared = [0x42u8; spark_link::KEY_LEN];
        let (node, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let cfg: &'static LinkCfg = Box::leak(Box::new(LinkCfg::with_keys(Some(shared), node, vec![public(gw)])));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mgr = Manager::new();
        let m = mgr.clone();
        std::thread::spawn(move || accept_loop(listener, m, Some(cfg)));
        let sessions = || mgr.sessions.load(Ordering::Relaxed);

        // A gateway's session, over each handshake in turn; what it wrote first is kept.
        let gw_key = StaticKey::from_secret(gw);
        let node_pub = public(node);
        let session = |auth: &spark_link::dial::Auth| {
            let mut tap = Tap(open(addr)().unwrap(), Vec::new());
            let (sess, hello) = spark_link::dial::handshake(&mut tap, auth, urandom(), 0).unwrap();
            let Tap(sock, msg1) = tap;
            assert_eq!(msg1.len(), spark_link::MSG1_LEN);
            let mut c = Client::over(sock, sess, &hello).unwrap();
            assert!(matches!(read_frame(&mut c).unwrap(), (0, Frame::Hello { .. })));
            (c, msg1)
        };
        let alive = |c: &mut Client<TcpStream>| {
            write_frame(c, 7, &Frame::Stats)?;
            match read_frame(c)? {
                (_, Frame::StatsReply { .. }) => Ok(()),
                other => Err(std::io::Error::other(format!("{other:?}"))),
            }
        };
        let auths = [spark_link::dial::Auth::Keys { local: &gw_key, node: &node_pub, line: kk::LINE_CONTROL }, spark_link::dial::Auth::Shared(&shared)];
        for (n, auth) in auths.iter().enumerate() {
            let (mut live, msg1) = session(auth);
            let before = sessions();
            assert_eq!(before, 2 * n as u64 + 1);

            // Message 1 again, from whoever saw it: the model answers it (it cannot tell), and
            // that is all — with nothing after it, and with a record that is not the session's.
            let mut silent = open(addr)().unwrap();
            silent.write_all(&msg1).unwrap();
            let mut msg2 = [0u8; spark_link::MSG2_LEN];
            silent.read_exact(&mut msg2).unwrap();
            let mut forged = open(addr)().unwrap();
            forged.write_all(&msg1).unwrap();
            forged.read_exact(&mut msg2).unwrap();
            let body = 1 + 8 + spark_link::TAG_LEN; // a ping's size, and not a byte of it ours
            let mut record = (body as u16).to_be_bytes().to_vec();
            record.resize(2 + body, 0x5a);
            forged.write_all(&record).unwrap();
            let mut end = [0u8; 1];
            assert!(matches!(forged.read(&mut end), Ok(0) | Err(_)), "a record that is not the session's gets an answer");
            alive(&mut live).unwrap();
            assert_eq!(sessions(), before, "a replayed message 1 became a session");

            // The gateway itself, connecting again, does displace it: one session in force.
            let (mut next, _) = session(auth);
            assert_eq!(sessions(), before + 1);
            assert!(alive(&mut live).is_err(), "two sessions in force");
            alive(&mut next).unwrap();
            drop(silent);
        }
    }

    /// The same on the data line: the gateway of the moment — the one the node's connections
    /// are tunnelled to — is replaced by a connection that proves its session keys, and by no
    /// message 1 sent again.
    #[test]
    fn a_replayed_handshake_does_not_take_the_data_line_from_its_gateway() {
        use std::io::Read;
        let (node_key, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let cfg: &'static LinkCfg = Box::leak(Box::new(LinkCfg::with_keys(None, node_key, vec![public(gw)])));
        let (data_l, node_l) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let (addr, node_addr) = (data_l.local_addr().unwrap(), node_l.local_addr().unwrap());
        let hub = data::DataHub::new(data::DataCfg::from_env(true));
        let h2 = hub.clone();
        std::thread::spawn(move || data::serve_repl_node(node_l, h2));
        std::thread::spawn(move || data::serve_data(data_l, hub, Some(cfg)));

        let gw_key = StaticKey::from_secret(gw);
        let node_pub = public(node_key);
        let auth = spark_link::dial::Auth::Keys { local: &gw_key, node: &node_pub, line: kk::LINE_DATA };
        let session = || {
            let mut tap = Tap(open(addr)().unwrap(), Vec::new());
            let (sess, _) = spark_link::dial::handshake(&mut tap, &auth, urandom(), 0).unwrap();
            let Tap(sock, msg1) = tap;
            let (tx, mut rx) = spark_link::duplex::over(sock, sess).unwrap();
            assert!(matches!(read_frame(&mut rx).unwrap(), (0, Frame::Hello { .. })));
            (tx, rx, msg1)
        };
        let (_tx, mut rx, msg1) = session();
        // The data node's connection, tunnelled to that gateway.
        let mut node = open(node_addr)().unwrap();
        let told = |node: &mut TcpStream, rx: &mut spark_link::duplex::Rx, what: &[u8]| -> std::io::Result<()> {
            node.write_all(what)?;
            match read_frame(rx)? {
                (_, Frame::Repl { data, .. }) if data == what => Ok(()),
                other => Err(std::io::Error::other(format!("{other:?}"))),
            }
        };
        told(&mut node, &mut rx, b"one").unwrap();

        // Message 1 again — with nothing after it, and with a record that is not the session's.
        let mut msg2 = [0u8; spark_link::MSG2_LEN];
        let mut silent = open(addr)().unwrap();
        silent.write_all(&msg1).unwrap();
        silent.read_exact(&mut msg2).unwrap();
        let mut forged = open(addr)().unwrap();
        forged.write_all(&msg1).unwrap();
        forged.read_exact(&mut msg2).unwrap();
        let body = 1 + 8 + spark_link::TAG_LEN;
        let mut record = (body as u16).to_be_bytes().to_vec();
        record.resize(2 + body, 0x5a);
        forged.write_all(&record).unwrap();
        let mut end = [0u8; 1];
        assert!(matches!(forged.read(&mut end), Ok(0) | Err(_)), "a record that is not the session's gets an answer");
        told(&mut node, &mut rx, b"two").expect("a replayed message 1 took the data line");

        // The gateway itself, connecting again, does take it: the node's connection of the old
        // one is closed, and the node comes again to the new one.
        let (_tx2, mut rx2, _) = session();
        assert!(matches!(node.read(&mut end), Ok(0) | Err(_)), "the node's connection outlived its gateway");
        let mut node = open(node_addr)().unwrap();
        told(&mut node, &mut rx2, b"three").unwrap();
        drop(silent);
    }
}
