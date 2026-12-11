// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark gateway, dev build (docs/S1_DESIGN.md §7–§9).
//!
//! What is here: the route table (name → module + Spark), admission by tariff (monthly calls,
//! concurrency), host-call execution with per-call limits, metering, and an in-process cell
//! (`spark_core::host::Runner`), the remote seL4 cell over `spark-proto` frames, and the link to
//! the product console: quota leases and usage batches (`console`, docs/S2_CONSOLE_LINK.md).
//! What is still to come in S2: the HTTP front with TLS on the edge and the route table pushed
//! by the console.

pub mod acme;
pub mod backends;
pub mod console;
pub mod data_link;
pub mod kv_http;
pub mod kv_link;
pub mod kv_move;
pub mod exec;
pub mod exit_ip;
pub mod fetch;
pub mod ip_rules;
pub mod meter;
pub mod plan;
pub mod remote;
pub mod secrets;
pub mod kv_batch;
pub mod timers;
pub mod uno_machines;
pub mod space_http;

/// Headroom a cell gets on top of the tariff's `mem_mb` so the runtime's own memory (engine,
/// snapshot, host-held bytes) is not charged against the guest's limit. The guest's linear memory
/// is still capped at `mem_mb` by the runtime's resource limiter inside the cell.
const CELL_RUNTIME_RESERVE: u64 = 192 << 20;
/// The guardian's op module as a deploy of the gateway's own (DATA_LINK.md §5.2 (6)): its name
/// (the manifest's app, tenant 0) and the cell's memory ceiling — the op's own linear memory
/// (`uno_guardian_link::port::OP_LIMITS`, 64 MiB) plus the runtime's footprint.
const OPRUN_APP: &str = "fnd-oprun";
const OPRUN_MEM: u64 = (64 << 20) + CELL_RUNTIME_RESERVE;
/// Idle cells of one deploy the cell system keeps warm (engine + module ready).
const WARM_POOL: u32 = 2;

/// How often a front calls [`Gateway::edge_sync`] (docs/EDGE_CELLS.md, limits): the node's counts
/// come into the meter, and each account's grant at the node's entry is renewed.
pub const EDGE_SYNC: Duration = Duration::from_secs(5);
/// The calls one grant gives an account at the node's entry: enough for four syncs at its full
/// rate, at least `EDGE_LEASE_MIN`, never more than it has left this period. A grant is set,
/// not added: what the node served between the sync's read and the new grant is the most the
/// account can go over by.
const EDGE_LEASE_MIN: u64 = 1000;

/// The calls one grant gives an account whose rate at the node's entry is `rps` (before what it
/// has left this period): four syncs at its full rate, at least `EDGE_LEASE_MIN`. Without a node
/// policy (`SPARK_NODE_DEBT_S`) this is all a node serves the account once its gateway is gone.
pub fn edge_lease(rps: u32) -> u64 {
    (rps as u64 * EDGE_SYNC.as_secs() * 4).max(EDGE_LEASE_MIN)
}
/// KV operations a call of the lease may make on average at the node's entry (GAPS D1): the KV
/// lease is the calls' times this, never more than the month has left. Spent before the next sync,
/// the KV is refused (`Limit`) until it — so it is generous; what goes over the month is at most
/// one lease.
const EDGE_KV_PER_CALL: u64 = 50;

use console::ConsoleLink;
use spark_manifest::{Manifest, Refusal, Replay, Role};
use console::ids::ConsoleIds;
use console::lease::{Deny, DenyKind};
use exec::{CallCounts, GwIo, IoStats, LogSink, Services, Spark, ThreadMeter};
use meter::{Meter, Reject};
use plan::{Plan, SparkLimits, limits};
use serde_json::{Value, json};
use spark_core::host::{Clock, Prepared, Runner};
use spark_core::vfs::Bundle;
use spark_core::wt::CodePlacement;
use spark_proto::{InvokeLimits, Outcome, ReqHead, RespHead, Usage};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_ns() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

pub const CLOCK: Clock = Clock { now: now_ns, ticks_per_sec: 1_000_000_000 };

fn urandom<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("urandom");
    b
}

/// 128-bit unpredictable value: makes secret placeholders impossible to forge from outside
/// (a webhook body cannot carry a placeholder that the gateway would expand).
fn nonce() -> String {
    urandom::<16>().iter().map(|x| format!("{x:02x}")).collect()
}

/// What the platform gives one invocation besides the request: the cell has no entropy and no
/// wall clock of its own.
#[derive(Clone, Copy, Debug)]
pub struct InvokeOpts {
    /// Key of the guest's `random_get` stream.
    pub seed: [u8; 32],
    /// Wall clock, ns since the Unix epoch.
    pub realtime_ns: u64,
}

impl InvokeOpts {
    pub fn fresh() -> InvokeOpts {
        let realtime_ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        InvokeOpts { seed: urandom(), realtime_ns }
    }
}

/// Public variables of a Spark, checked at deploy: they become the guest's WASI environment as is.
pub fn check_env(env: &HashMap<String, String>) -> Result<(), String> {
    // The variables travel with every invocation as a list of pairs; a longer list is one the cell
    // system does not decode.
    if env.len() > spark_proto::MAX_PAIRS {
        return Err(format!("{} variables, the limit is {}", env.len(), spark_proto::MAX_PAIRS));
    }
    let mut total = 0;
    for (k, v) in env {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            return Err(format!("variable {k:?}: names must be non-empty without '=' or NUL, values without NUL"));
        }
        total += k.len() + v.len() + 2;
    }
    if total > spark_core::wasi::MAX_ENV_BYTES {
        return Err(format!("variables take {total} bytes, the limit is {}", spark_core::wasi::MAX_ENV_BYTES));
    }
    Ok(())
}

/// DEV: build a bundle from a local folder (`uno spark dev`); the deploy service does the same
/// from the uploaded archive. Symlinks and special files are refused, not followed.
pub fn bundle_from_dir(root: &Path) -> Result<Bundle, String> {
    bundle_from_dir_at(root, InvokeOpts::fresh().realtime_ns)
}

/// [`bundle_from_dir`] with a given modification time: the same folder gives the same bundle bytes
/// (and hash), so a cell system stages it once however many deploys use it.
pub fn bundle_from_dir_at(root: &Path, mtime_ns: u64) -> Result<Bundle, String> {
    fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, Vec<u8>)>, bytes: &mut u64) -> Result<(), String> {
        let mut entries: Vec<_> = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.collect::<Result<_, _>>().map_err(|e| e.to_string())?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().into_string().map_err(|n| format!("{n:?}: file names must be UTF-8"))?;
            let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let meta = std::fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                walk(&e.path(), &path, out, bytes)?;
            } else if meta.is_file() {
                *bytes += meta.len();
                if *bytes > spark_core::vfs::MAX_BYTES {
                    return Err(format!("bundle is larger than {} MiB", spark_core::vfs::MAX_BYTES >> 20));
                }
                out.push((path, std::fs::read(e.path()).map_err(|e| e.to_string())?));
            } else {
                return Err(format!("{path}: symlinks and special files are not allowed in a bundle"));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, "", &mut files, &mut 0)?;
    Bundle::new(files.into_iter().map(|(p, d)| (p, Arc::<[u8]>::from(d))), mtime_ns)
}

pub struct HttpIn {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct HttpOut {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Platform error code (also sent as `X-Uno-Spark-Error`), `None` if the guest answered.
    pub error_code: Option<&'static str>,
    pub outcome: Option<Outcome>,
    pub usage: Option<Usage>,
    pub logs: Vec<(u8, String)>,
    /// Trap text: goes to the customer's own log only.
    pub trap: Option<String>,
    /// Remote cell system only: the trusted side's timings, and the cell runtime's own start-up
    /// time (µs, 0 when warm) and heap high-water (bytes).
    pub trace: Option<spark_proto::Trace>,
    pub cell_info: Option<(u64, u64)>,
    /// Bytes this invocation sent out, as metered: the response (headers and body) plus the
    /// outgoing `fetch` requests. 0 for a request that was not admitted.
    pub egress_bytes: u64,
    /// The body is not `body` but this stream, passed on as it arrives (docs/STREAMING.md).
    pub stream: Option<UpStream>,
}

/// Request header with which a guest's `fetch` asks for the answer's body as a stream, and the
/// answer header that carries the stream's token back: a guest that returns the answer (or puts
/// the token into its own answer's headers) has its client get the body as it arrives. Never
/// reaches the other server or the client.
pub const STREAM_HEADER: &str = "x-uno-spark-stream";

/// The body of an outgoing request, still arriving, for the front to pass on to the client.
pub struct UpStream {
    pub reader: Box<dyn Read + Send>,
    /// The account is on the Free tariff (the front's limit of streams at once).
    pub free: bool,
    /// The stream ends here, wherever it is (the request's own deadline is the same).
    pub deadline: std::time::Instant,
}

impl std::fmt::Debug for UpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpStream").field("free", &self.free).field("deadline", &self.deadline).finish_non_exhaustive()
    }
}

/// Streams a call opened (one at most), by token, until the call's answer claims one.
pub type StreamSlot = Arc<Mutex<Option<(String, UpStream)>>>;

impl HttpOut {
    fn platform(status: u16, code: &'static str) -> HttpOut {
        HttpOut {
            status,
            headers: vec![("X-Uno-Spark-Error".into(), code.into()), ("Content-Type".into(), "application/json".into())],
            body: json!({"error": code}).to_string().into_bytes(),
            error_code: Some(code),
            outcome: None,
            usage: None,
            logs: Vec::new(),
            trap: None,
            trace: None,
            cell_info: None,
            egress_bytes: 0,
            stream: None,
        }
    }

    /// The answer for a call the console link did not admit (docs/S2_CONSOLE_LINK.md §5).
    fn denied(d: &Deny) -> HttpOut {
        match d.kind {
            DenyKind::Exhausted => HttpOut::platform(429, "limit_exhausted"),
            DenyKind::Disabled => HttpOut::platform(403, "disabled"),
            DenyKind::Unavailable => {
                let mut o = HttpOut::platform(503, "unavailable");
                o.headers.push(("Retry-After".into(), d.retry_after_s.max(1).to_string()));
                o
            }
        }
    }

    /// Bytes of the response as the gateway hands it to the front: headers and body.
    fn wire_bytes(&self) -> u64 {
        (self.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + self.body.len()) as u64
    }
}

/// Status and headers of a guest response: JSON `{"status","headers"}` from a core module, a
/// postcard `RespHead` from a component. Status outside 100–599 → 200, as before.
fn response_head(head: &[u8], component: bool) -> Option<(u16, Vec<(String, String)>)> {
    if component {
        let h: RespHead = spark_proto::head_from_bytes(head)?;
        return Some((if (100..=599).contains(&h.status) { h.status } else { 200 }, h.headers));
    }
    let h = serde_json::from_slice::<Value>(head).ok()?;
    let status = h.get("status").and_then(|s| s.as_u64()).filter(|s| (100..=599).contains(s)).unwrap_or(200) as u16;
    let headers = h.get("headers").and_then(|x| serde_json::from_value::<Vec<(String, String)>>(x.clone()).ok()).unwrap_or_default();
    Some((status, headers))
}

/// The largest request a cell on the node takes through this gateway: its `Invoke` (limits, seed,
/// clock, variables, head and body, [`remote::invoke_len`]) is one message of the cell's mailbox,
/// which the node's broker refuses past this. The node's own entry takes bodies up to the tariff's
/// in parts; through the gateway a request goes whole.
pub const NODE_INVOKE_MAX: usize = spark_bmsg::CELL_MSG_MAX;

/// Where a deployed Spark's guest code runs: in this process, or in a cell on a remote cell
/// system (seL4 in QEMU, or `spark-cell-sim`). The gateway is the trusted side either way.
enum Backend {
    Local(Runner),
    Remote(remote::RemoteCells),
}

/// A deployed Spark as this gateway tracks it: its route metadata (`spark`) and how to run it.
enum Deployed {
    Local { prepared: Prepared, spark: Arc<Spark> },
    Remote { deploy: remote::RemoteDeploy, spark: Arc<Spark> },
}

/// An answer of `env.TIMERS` when the node that keeps an app's timers cannot be asked.
fn timers_unavailable(message: &str) -> Value {
    json!({"error": "unavailable", "code": "unavailable", "message": message})
}

/// The policy of `spark` at the node's own entry: the limits and public variables its every
/// call through this gateway gets (`invoke`).
fn edge_rec(spark: &Spark, serve: bool, ai: &dyn backends::Ai, machines: &uno_machines::UnoMachines, exit: Option<&exit_ip::ExitIp>) -> remote::EdgeRec {
    let mut env: Vec<(Vec<u8>, Vec<u8>)> = spark.env.iter().filter(|(k, _)| !k.starts_with(NODE_RESERVED)).map(|(k, v)| (k.clone().into_bytes(), v.clone().into_bytes())).collect();
    let mut secrets = spark.secrets.clone();
    secrets.drop_prefixed(NODE_RESERVED);
    // env.AI on the node (GAPS S5, docs/AI_NODE.md): the Spark's key as a secret of the model
    // gateway's host alone, never readable, its URL and default model as hidden variables. The
    // node makes the call through its fetch PD; the app's code never sees the key.
    if let Some(r) = spark.ai.then(|| ai.node_route(spark.account, &spark.name)).flatten() {
        let host = url_host(&r.base);
        if !host.is_empty() && secrets.insert(NODE_AI_KEY, secrets::Secret { value: r.key.into_bytes(), hosts: vec![host], readable: false }).is_ok() {
            env.push((NODE_AI_BASE.into(), r.base.trim_end_matches('/').as_bytes().to_vec()));
            env.push((NODE_AI_MODEL.into(), r.default_model.into_bytes()));
        }
    }
    // env.UNO on the node the same way: the owner's machine key as a secret of the Uno API's host
    // alone, the API's URL and the gateway's ceilings as hidden variables. No key: the node
    // refuses with `no_key`, as the gateway does.
    if let Some(m) = machines.node_route(spark.account) {
        let host = url_host(&m.base);
        if !host.is_empty() {
            let sealed = match m.key {
                Some(k) => secrets.insert(NODE_UNO_KEY, secrets::Secret { value: k.into_bytes(), hosts: vec![host], readable: false }).is_ok(),
                None => true,
            };
            if sealed {
                env.push((NODE_UNO_BASE.into(), m.base.into_bytes()));
                env.push((NODE_UNO_CAPS.into(), m.caps.to_text().into_bytes()));
            }
        }
    }
    // fetch on the node (GAPS S4): the plan's subrequests a call and requests at once, as on the
    // gateway's path; a node without it keeps Free's
    let l = limits(spark.plan);
    env.push((NODE_FETCH.into(), node_fetch(spark, &l)));
    // the plan's request body at the entry (GAPS S3b): the manager answers 413 by it before the
    // body goes to the cell; without it the node's own bound (10 MiB) holds
    env.push((NODE_BODY_MAX.into(), node_body_max(&l)));
    // Clean exit IP (GAPS S4): the route of the app's `exit_ip` country as the deploy's secret
    // only the node's fetch PD reads (never substituted, compared or shown), whether it is the
    // account's own address or Uno's shared one, and the guard's figures (the plan's daily
    // number); the node goes out through it itself. No route — the reason, which the node puts in
    // the app's log; no exit service here — the node says it has none (it never sends such a
    // request from its own address).
    if let Some(c) = &spark.exit_ip {
        env.push((NODE_EXIT_IP.into(), c.clone().into_bytes()));
        if let Some(x) = exit {
            match x.routes.route(spark.account, c) {
                Ok(r) => {
                    let v = match r.proxy_addr() {
                        std::net::SocketAddr::V4(a) if r.proxy_basic().is_empty() => Some(a.to_string()),
                        std::net::SocketAddr::V4(a) => Some(format!("{a} {}", r.proxy_basic())),
                        std::net::SocketAddr::V6(_) => None,
                    };
                    let sealed = v.is_some_and(|v| secrets.insert(&format!("{NODE_EXIT_ROUTE}{c}"), secrets::Secret { value: v.into_bytes(), hosts: Vec::new(), readable: false }).is_ok());
                    if sealed {
                        let l = x.guard.limits();
                        let figs = spark_exit_guard::Figures {
                            pool_day: if spark.plan == Plan::Free { l.pool_day_free } else { l.pool_day_paid },
                            pool_inflight: l.pool_inflight,
                            own_inflight: l.own_inflight,
                            fanout_hosts: l.fanout_hosts as u32,
                            fanout_window_ms: l.fanout_window.as_millis() as u64,
                            fanout_block_ms: l.fanout_block.as_millis() as u64,
                            pool_day_total: l.pool_day_total,
                        };
                        env.push((NODE_EXIT_ROUTES.into(), format!("{c} {}", if r.own { "own" } else { "pool" }).into_bytes()));
                        env.push((NODE_EXIT_GUARD.into(), figs.to_text().into_bytes()));
                    } else {
                        env.push((NODE_EXIT_NO.into(), format!("exit ip {c}: this address's proxy is one the node cannot reach (IPv6); the request was not sent").into_bytes()));
                    }
                }
                Err(no) => env.push((NODE_EXIT_NO.into(), no.line.into_bytes())),
            }
        }
    }
    env.sort();
    let secrets = (!secrets.is_empty()).then_some(secrets);
    remote::EdgeRec { serve, limits: call_limits(spark, &l), env, secrets }
}

/// `__UNO_FETCH` of a deploy: the subrequests a call of `l` (the tariff's, or the console lease's
/// with its `limits_patch`) and the plan's requests at once.
fn node_fetch(spark: &Spark, l: &SparkLimits) -> Vec<u8> {
    let parallel = if spark.plan == Plan::Free { plan::FETCH_PARALLEL_FREE } else { plan::FETCH_PARALLEL_PAID };
    format!("{} {parallel}", l.subrequests_per_call).into_bytes()
}

/// [`NODE_BODY_MAX`]'s value: the plan's `body_max` in bytes, as decimal text.
fn node_body_max(l: &SparkLimits) -> Vec<u8> {
    l.body_max.to_string().into_bytes()
}

/// The host of a base URL, lower case (no port, no path).
fn url_host(base: &str) -> String {
    base.split_once("://").map_or(base, |(_, rest)| rest).split(['/', ':', '?', '#']).next().unwrap_or("").to_ascii_lowercase()
}

/// Names of a deploy's variables and secrets on a node that are the system's, not the app's: the
/// node hides them from `env` (an app's own of these names are not sent).
pub const NODE_RESERVED: &str = "__UNO_";
/// `env.AI` on a node: the Spark's key (a secret of the model gateway's host), the gateway's base
/// URL and its default model (variables).
pub const NODE_AI_KEY: &str = "__UNO_AI";
pub const NODE_AI_BASE: &str = "__UNO_AI_BASE";
pub const NODE_AI_MODEL: &str = "__UNO_AI_MODEL";
/// `env.UNO` on a node: the owner's machine key (a secret of the Uno API's host), the API's base
/// URL and the gateway's ceilings (`uno_machine_rules::Caps::to_text`).
pub const NODE_UNO_KEY: &str = "__UNO_MACHINES";
pub const NODE_UNO_BASE: &str = "__UNO_MACHINES_BASE";
pub const NODE_UNO_CAPS: &str = "__UNO_MACHINES_CAPS";
/// fetch on a node: `"<subrequests a call> <requests at once>"` of the Spark's plan (variable).
pub const NODE_FETCH: &str = "__UNO_FETCH";
/// A deploy's request body at the node's entry at most, in bytes (the plan's `body_max`; the
/// manager reads it from the deploy's policy and answers 413 `too_large` by it).
pub const NODE_BODY_MAX: &str = "__UNO_BODY_MAX";
/// The Spark's Clean exit IP country (`exit_ip`) on a node (variable).
pub const NODE_EXIT_IP: &str = "__UNO_EXIT_IP";
/// The route of the exit address in a country: the secret `__UNO_EXIT_<CC>` (`a.b.c.d:port` and
/// the proxy's `Basic …`), the countries with their kind (`"DE own"` / `"DE pool"`), the guard's
/// figures (`spark_exit_guard::Figures::to_text`), the reason there is no route (variables).
pub const NODE_EXIT_ROUTE: &str = "__UNO_EXIT_";
pub const NODE_EXIT_ROUTES: &str = "__UNO_EXIT_ROUTES";
pub const NODE_EXIT_GUARD: &str = "__UNO_EXIT_GUARD";
pub const NODE_EXIT_NO: &str = "__UNO_EXIT_NO";

/// A call's limits from the tariff's (or the console lease's) `l`, as the gateway's own path sets
/// them; `dev_cpu_ms` (tests, the emulator) wins over the CPU limit.
fn call_limits(spark: &Spark, l: &SparkLimits) -> InvokeLimits {
    let cpu_ms = spark.dev_cpu_ms.unwrap_or(l.cpu_ms_per_call);
    InvokeLimits { cpu_us: cpu_ms * 1000, wall_us: l.wall_s_per_call * 1_000_000, mem_bytes: l.mem_mb << 20 }
}

/// The bundle as the artifact that is signed and uploaded; `None`: no files, no artifact.
fn bundle_blob(bundle: &Bundle) -> Option<Vec<u8>> {
    (bundle.entries() > 1).then(|| bundle.to_blob())
}

impl Deployed {
    fn spark(&self) -> &Arc<Spark> {
        match self {
            Deployed::Local { spark, .. } | Deployed::Remote { spark, .. } => spark,
        }
    }
    fn component(&self) -> bool {
        match self {
            Deployed::Local { prepared, .. } => prepared.is_component(),
            Deployed::Remote { deploy, .. } => deploy.component,
        }
    }
}

pub struct Gateway {
    backend: Backend,
    meter: Arc<Meter>,
    svc: Arc<Services>,
    /// The route table. Behind its own lock, held only to look a Spark up or to swap one in:
    /// a call takes the `Arc` and runs without it, so a deploy (load, check, link — outside the
    /// lock too) never waits for the calls in flight, and they never wait for it.
    sparks: RwLock<HashMap<String, Arc<Deployed>>>,
    /// The console link, if attached: quota from leases, usage out in batches. `None`: the local
    /// meter decides (dev, tests).
    console: Option<Arc<ConsoleLink>>,
    /// Console address of every deployed Spark (only with a console).
    console_ids: RwLock<HashMap<String, ConsoleIds>>,
    /// Whether the start-up CPU of a call (cold start) is charged to the customer on top of the
    /// guest's. `plan::CHARGE_START_CPU` unless a test sets it.
    charge_start_cpu: bool,
    /// DEV: who signs for [`Gateway::deploy`] (the suites' test key, held by the harness). `None`
    /// — as in production — only [`Gateway::deploy_signed`] deploys.
    dev_signer: Option<DevSigner>,
    /// Highest deploy sequence taken per app (docs/ARTIFACT_SIGNING.md §5).
    replay: Mutex<Replay>,
    /// Target the executor behind this gateway runs code for (asked once).
    sign_target: Mutex<Option<String>>,
    /// In-process cell only: the CPU a call is charged and limited by is its thread's CPU time
    /// (`CLOCK_THREAD_CPUTIME_ID`) instead of wall time minus host-call waits. Off by default
    /// (the suites' numbers stay as they were); a front that shares the machine with other work
    /// (builds, other calls) turns it on, so a busy host does not stop a call for CPU it never got.
    thread_cpu: bool,
    /// In-process cell: base bundles of shared runtime packages (docs/SHARED_RUNTIME.md), by the
    /// hash of their blob — parsed once, shared by every app of that runtime.
    bases: Mutex<HashMap<[u8; 32], Arc<Bundle>>>,
    /// The in-process cell's loaded code by its hash, when `SPARK_LOCAL_SHARE_CODE=1`: every app on
    /// the same artifact (a shared runtime) maps the code once, as a Linux host with one Wasmtime
    /// engine for many tenants would (the density bench, docs/DEMO_BENCH.md). Off: one load per deploy.
    codes: Mutex<HashMap<[u8; 32], spark_core::host::Artifact>>,
    /// Remote versions replaced by a newer deploy of their app: undeployed on the cell system as
    /// soon as no call in flight holds them ([`Gateway::reap`]). Without this every redeploy left
    /// its deploy (and its artifacts, which then could never be freed) registered there.
    retired: Mutex<Vec<Arc<Deployed>>>,
    /// Ceilings over every tariff's limits ([`CallCaps`]); none by default.
    caps: CallCaps,
    /// How long a streamed answer may run (docs/STREAMING.md); zero: no streams, the header is
    /// passed on like any other.
    stream_max: Duration,
    /// TESTS ONLY: an account's requests a second at the node's entry in place of its plan's.
    dev_edge_rps: Mutex<HashMap<u64, u32>>,
    /// With a console: the calls each account's grant at the node's entry was given, out of its
    /// lease (`console::Batch`); settled with what the node served at the next sync.
    edge_batches: Mutex<HashMap<u64, console::Batch>>,
}

/// One [`Gateway::edge_sync`]: what came into the meter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeSynced {
    /// Calls the node's entry served, counted now for their accounts.
    pub calls: u64,
    /// Requests it refused for the rate or the grant.
    pub refused: u64,
    /// Calls of deploys this gateway no longer knows (dropped: no account to charge).
    pub unknown: u64,
    /// Accounts granted.
    pub grants: usize,
    /// The requests the entry served, by app, for its log (`logs_dropped`: older ones the node
    /// had no room for).
    pub logs: Vec<(String, spark_proto::EdgeLog)>,
    pub logs_dropped: u64,
    /// What it served and refused per app (account, app, counts): for a front's own usage records.
    pub used: Vec<(u64, String, spark_proto::EdgeUse)>,
    /// The KV operations of its requests per app (account, app, counts; GAPS D1), counted now in
    /// the meter as the accounts' KV reads and writes.
    pub kv: Vec<(u64, String, spark_proto::EdgeKvUse)>,
}

/// The status and platform error code the gateway answers a call that ended with `o` (not `Ok`)
/// — the node's entry answers the same (edge/core `answer`).
pub fn platform_answer(o: Outcome) -> (u16, &'static str) {
    match o {
        Outcome::CpuLimit => (503, "cpu_limit"),
        Outcome::WallLimit => (504, "wall_limit"),
        Outcome::Oom => (500, "oom"),
        Outcome::Unavailable => (503, "unavailable"),
        _ => (500, "crashed"),
    }
}

/// Ceilings a front puts over the tariff limits of every call (spark-serve in front of a seL4
/// cell system, docs/SHARED_RUNTIME.md §8): the cell manager runs one call at a time, so a call
/// that waits long, or many of one account at once, hold up everyone's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallCaps {
    /// Wall time of a call, s (the tariff's `wall_s_per_call` if lower).
    pub wall_s: Option<u64>,
    /// Calls of one account at once (the tariff's `concurrency` if lower).
    pub concurrency: Option<u32>,
}

impl CallCaps {
    /// `l` under these ceilings.
    pub fn apply(&self, mut l: SparkLimits) -> SparkLimits {
        if let Some(w) = self.wall_s {
            l.wall_s_per_call = l.wall_s_per_call.min(w.max(1));
        }
        if let Some(c) = self.concurrency {
            l.concurrency = l.concurrency.min(c.max(1));
        }
        l
    }
}

/// DEV: puts a signature under a manifest. Lives outside this library (`spark-signer`): the
/// gateway holds no signing key and links no signing code.
pub type DevSigner = Box<dyn Fn(&Manifest) -> Vec<u8> + Send + Sync>;

const _: () = assert!(spark_manifest::ENVELOPE_LEN == spark_proto::SIGNED_LEN && spark_manifest::APP_MAX == spark_proto::APP_NAME_MAX);

/// Apps whose last deploy sequence one gateway remembers.
const REPLAY_APPS: usize = 1 << 20;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// DEV: a deploy sequence where no console assigns one — wall-clock µs, always above the last one
/// this process gave out.
pub fn dev_seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0);
    let mut last = LAST.load(Ordering::Relaxed);
    loop {
        let next = now.max(last + 1);
        match LAST.compare_exchange(last, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(l) => last = l,
        }
    }
}

impl Gateway {
    /// In-process cell. Starts the epoch ticker (1 ms) that lets the runtime enforce CPU and wall limits.
    pub fn new(svc: Services) -> Gateway {
        let runner = Runner::new(&CodePlacement::Os).expect("engine");
        let engine = runner.engine().clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(1));
                engine.increment_epoch();
            }
        });
        Gateway::with_backend(Backend::Local(runner), svc)
    }

    /// Remote cell system over `spark-proto` frames on a TCP stream (`--cell remote <addr>`).
    /// No local engine or epoch ticker: the cell enforces CPU, wall and memory. Everything else —
    /// admission, host-call execution, metering, secrets — is identical to the in-process path.
    pub fn new_remote(svc: Services, addr: &str) -> std::io::Result<Gateway> {
        let conn = remote::RemoteCells::connect(addr)?;
        Ok(Gateway::with_backend(Backend::Remote(conn), svc))
    }

    /// A remote cell system kept in the background (`remote::RemoteCells::connect_background`):
    /// returns at once, connected or not; the owner calls [`Gateway::link_maintain`] every few
    /// hundred ms. Fails only on settings (the address, the link key file).
    pub fn new_remote_background(svc: Services, addr: &str) -> std::io::Result<Gateway> {
        let conn = remote::RemoteCells::connect_background(addr)?;
        Ok(Gateway::with_backend(Backend::Remote(conn), svc))
    }

    /// One turn of keeping the link of a background remote system (no-op otherwise); whether it is up.
    pub fn link_maintain(&self) -> bool {
        match &self.backend {
            Backend::Local(_) => true,
            Backend::Remote(r) => r.maintain(),
        }
    }

    /// Whether calls can reach the cells now (always for the in-process cell); no lock taken.
    pub fn link_up(&self) -> bool {
        match &self.backend {
            Backend::Local(_) => true,
            Backend::Remote(r) => r.is_up(),
        }
    }

    /// Changes when the remote system lost the deploys made through this gateway (a reboot):
    /// a deploy made under another generation must be made again. 0 for the in-process cell.
    pub fn link_generation(&self) -> u64 {
        match &self.backend {
            Backend::Local(_) => 0,
            Backend::Remote(r) => r.generation(),
        }
    }

    /// The link to a remote cell system (`None`: the cell is in this process).
    pub fn link_status(&self) -> Option<remote::LinkStatus> {
        match &self.backend {
            Backend::Local(_) => None,
            Backend::Remote(r) => Some(r.status()),
        }
    }

    /// The owner deploys its apps from its own storage (spark-serve) and takes over what a node
    /// that keeps its deploys from session to session holds when this process starts
    /// (docs/CONTROL_CHANNEL.md §7, [`remote::RemoteCells::adopt_held`]). Said once, before the
    /// link is first kept; nothing for the in-process cell or a node that does not keep.
    pub fn link_adopt(&self) {
        if let Backend::Remote(r) = &self.backend {
            r.adopt_held();
        }
    }

    /// While the node's deploys are being taken over: the apps (account, name) it holds that are
    /// not deployed through this gateway yet — a `deploy_signed` of one of them as the node has
    /// it keeps it there as it is. `None`: nothing is being taken over.
    pub fn link_held(&self) -> Option<Vec<(u64, String)>> {
        match &self.backend {
            Backend::Local(_) => None,
            Backend::Remote(r) => r.held(),
        }
    }

    /// The owner has deployed what it wanted of what the node held: the node drops the rest.
    /// `false`: not now (the link is down) — to be said again on the next session.
    pub fn link_adopted(&self) -> bool {
        match &self.backend {
            Backend::Local(_) => true,
            Backend::Remote(r) => r.adopted(),
        }
    }

    fn with_backend(backend: Backend, svc: Services) -> Gateway {
        Gateway {
            backend,
            meter: Arc::new(Meter::default()),
            svc: Arc::new(svc),
            sparks: RwLock::new(HashMap::new()),
            console: None,
            console_ids: RwLock::new(HashMap::new()),
            charge_start_cpu: plan::CHARGE_START_CPU,
            dev_signer: None,
            replay: Mutex::new(Replay::new(REPLAY_APPS)),
            bases: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            retired: Mutex::new(Vec::new()),
            caps: CallCaps::default(),
            sign_target: Mutex::new(None),
            thread_cpu: false,
            stream_max: Duration::ZERO,
            dev_edge_rps: Mutex::new(HashMap::new()),
            edge_batches: Mutex::new(HashMap::new()),
        }
    }

    /// TESTS ONLY: `rps` requests a second at the node's entry for `account`, not its plan's.
    pub fn set_dev_edge_rps(&self, account: u64, rps: u32) {
        self.dev_edge_rps.lock().unwrap().insert(account, rps);
    }

    /// In-process cell: meter a call's CPU by its thread's CPU time (see the field). No effect
    /// on a remote cell system, which meters CPU itself.
    pub fn set_thread_cpu(&mut self, on: bool) {
        self.thread_cpu = on;
    }

    /// Ceilings over the tariff limits of every call from now on ([`CallCaps`]).
    pub fn set_call_caps(&mut self, caps: CallCaps) {
        self.caps = caps;
    }

    /// Let a guest's `fetch` hand its answer's body to the client as a stream lasting up to `max`
    /// (docs/STREAMING.md); zero turns streams off (the default). The front that turns it on
    /// passes `HttpOut::stream` on.
    pub fn set_stream_max(&mut self, max: Duration) {
        self.stream_max = max;
    }

    /// Label of the cell system (`in-process` locally, the system's `Hello` string remotely).
    pub fn system_label(&self) -> String {
        match &self.backend {
            Backend::Local(_) => "in-process".into(),
            Backend::Remote(r) => r.system(),
        }
    }

    /// Counters from a remote cell manager/broker (empty for the in-process cell).
    pub fn cell_stats(&self) -> Vec<(String, u64)> {
        match &self.backend {
            Backend::Local(_) => Vec::new(),
            Backend::Remote(r) => r.stats(),
        }
    }

    pub fn meter(&self) -> &Arc<Meter> {
        &self.meter
    }

    /// TESTS: the other position of the one switch (`plan::CHARGE_START_CPU`).
    pub fn set_charge_start_cpu(&mut self, on: bool) {
        self.charge_start_cpu = on;
    }

    /// From now on the monthly quota comes from console leases and usage goes to the console.
    /// Every Spark must have a console address (`console::ids`): the ones already deployed are
    /// checked here, later ones at deploy. A Spark without one is refused, not served unbilled.
    pub fn attach_console(&mut self, link: Arc<ConsoleLink>) -> Result<(), String> {
        let mut ids = HashMap::new();
        for (name, d) in self.sparks.read().unwrap().iter() {
            ids.insert(name.clone(), link.ids(d.spark().account, name).map_err(|e| e.to_string())?);
        }
        self.console_ids = RwLock::new(ids);
        self.console = Some(link);
        Ok(())
    }

    pub fn console(&self) -> Option<&Arc<ConsoleLink>> {
        self.console.as_ref()
    }

    /// DEV: install the suites' signer, so [`Gateway::deploy`] works on locally compiled artifacts.
    pub fn set_dev_signer(&mut self, signer: DevSigner) {
        self.dev_signer = Some(signer);
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.backend, Backend::Remote(_))
    }

    /// The largest body a call can have here, if it is lower than the tariff's: a Spark in a cell
    /// on the node takes a request of one cell message ([`NODE_INVOKE_MAX`], 1 MiB) with its head
    /// and variables. A front stops reading a body past it (413 `too_large` before the upload
    /// ends); a body just under it may still be refused by [`Gateway::handle`], whose measure
    /// includes the head. `None`: the Sparks run in this process.
    pub fn node_body_max(&self) -> Option<usize> {
        self.is_remote().then_some(NODE_INVOKE_MAX)
    }

    /// The target string a manifest must carry to run behind this gateway: this host's for the
    /// in-process cell, what the cell system announces (`sign_target=` in its counters) remotely.
    pub fn sign_target(&self) -> Result<String, String> {
        let mut cached = self.sign_target.lock().unwrap();
        if cached.is_none() {
            *cached = match &self.backend {
                Backend::Local(_) => Some(spark_manifest::OWN_TARGET.to_string()),
                Backend::Remote(r) => r.stats().iter().find_map(|(k, _)| k.strip_prefix(spark_manifest::TARGET_ITEM).map(str::to_string)),
            };
        }
        cached.clone().ok_or_else(|| "the cell system does not say which target it runs (no artifact signing: an old system?)".to_string())
    }

    /// The signing keys a remote cell system trusts, as it announces them (`sign_key=<id hex>`,
    /// `true` for a test key); `None` for the cell in this process or when the system does not say.
    pub fn cell_sign_keys(&self) -> Option<Vec<(String, bool)>> {
        let Backend::Remote(r) = &self.backend else { return None };
        let keys: Vec<(String, bool)> = r.stats().into_iter().filter_map(|(k, v)| k.strip_prefix("sign_key=").map(|id| (id.to_string(), v != 0))).collect();
        (!keys.is_empty()).then_some(keys)
    }

    /// TESTS: frames to the cell system exactly as a compromised gateway could send them, and its
    /// one answer (`None`: there is no cell system, the cell is in this process).
    pub fn dev_cell_exchange(&self, frames: &[spark_proto::Frame]) -> Option<Result<spark_proto::Frame, String>> {
        match &self.backend {
            Backend::Local(_) => None,
            Backend::Remote(r) => Some(r.dev_exchange(frames)),
        }
    }

    /// DEV: deploys a locally compiled artifact — makes its manifest here, has the harness's
    /// signer sign it ([`Gateway::set_dev_signer`]) and goes through [`Gateway::deploy_signed`]
    /// like any other. Without a dev signer (production) this refuses.
    pub fn deploy(&self, spark: Spark, cwasm: &[u8], bundle: Bundle) -> Result<(), String> {
        if self.dev_signer.is_none() {
            return Err("deploy refused: this gateway signs nothing; deploy the build service's signed manifest".into());
        }
        let target = self.sign_target()?;
        let component = matches!(wasmtime::Engine::detect_precompiled(cwasm), Some(wasmtime::Precompiled::Component));
        let blob = bundle_blob(&bundle).map(|b| (sha256(&b), b.len() as u64));
        let m = Manifest::new(spark.account, &spark.name, dev_seq(), component, sha256(cwasm), cwasm.len() as u64, blob, &target, spark_manifest::WASMTIME_VERSION, 0, spark_manifest::baked::MIN_EPOCH)
            .ok_or("deploy refused: the app name (1..=63 printable ASCII bytes) or an empty artifact does not fit a manifest")?;
        let signed = (self.dev_signer.as_ref().unwrap())(&m);
        self.deploy_signed(spark, &signed, cwasm, bundle)
    }

    /// The module the guardian PD's custom ops run in (DATA_LINK.md §5.2 (6)): `fnd-oprun`,
    /// deployed on the cell system under [`spark_bmsg::OPRUN_DEPLOY`] as the gateway's own deploy
    /// — registered at the start of every session, kept across the machine's reboots. `signed` is
    /// its manifest's envelope (the build service's, or [`Gateway::set_oprun`] in DEV), `cwasm`
    /// the artifact compiled for the system's target (`uno-policy-aot --cell`). `Ok(true)`: on the
    /// system now; `Ok(false)`: the link is down, registered when it comes up. Nothing to do with
    /// the cell in this process (`Err`).
    pub fn set_oprun_signed(&self, signed: &[u8], cwasm: &[u8]) -> Result<bool, String> {
        let Backend::Remote(conn) = &self.backend else { return Err("the guardian's ops run on a cell system; this gateway runs its cells in-process".into()) };
        if cwasm.is_empty() {
            return Err("fnd-oprun: an empty artifact".into());
        }
        conn.set_system_deploy(spark_bmsg::OPRUN_DEPLOY, OPRUN_APP, signed, cwasm, OPRUN_MEM)
    }

    /// DEV: [`Gateway::set_oprun_signed`] with a manifest made here and signed by the dev signer
    /// ([`Gateway::set_dev_signer`]), for the system's target.
    pub fn set_oprun(&self, cwasm: &[u8]) -> Result<bool, String> {
        let Some(signer) = self.dev_signer.as_ref() else { return Err("fnd-oprun: this gateway signs nothing; give the build service's signed manifest (FND_OPRUN_SIGNED)".into()) };
        let target = self.sign_target()?;
        let component = matches!(wasmtime::Engine::detect_precompiled(cwasm), Some(wasmtime::Precompiled::Component));
        let m = Manifest::new(0, OPRUN_APP, dev_seq(), component, sha256(cwasm), cwasm.len() as u64, None, &target, spark_manifest::WASMTIME_VERSION, 0, spark_manifest::baked::MIN_EPOCH).ok_or("fnd-oprun: an empty artifact")?;
        self.set_oprun_signed(&signer(&m), cwasm)
    }

    /// Whether the guardian's op module is on the cell system (`None`: not configured).
    pub fn oprun_status(&self) -> Option<Result<(), String>> {
        match &self.backend {
            Backend::Local(_) => None,
            Backend::Remote(r) => r.system_deploys_ok(),
        }
    }

    /// The gateway's own look at a signed manifest before anything is loaded or sent: the
    /// signature (same code and keys as the cell manager), the app and account, the bytes it is
    /// about to deploy, the deploy sequence. The executor repeats all of it — this is not what
    /// the cell's protection rests on (docs/ARTIFACT_SIGNING.md §4).
    fn check_signed(&self, spark: &Spark, signed: &[u8], cwasm: &[u8], blob: Option<&[u8]>) -> Result<Manifest, Refusal> {
        let m = match &self.backend {
            // The in-process cell: this process is the executor, so its policy applies here.
            Backend::Local(_) => spark_manifest::open_own(signed)?,
            // Target, Wasmtime and epoch are the cell system's to judge (it may be another machine).
            Backend::Remote(_) => spark_manifest::open(signed, spark_manifest::baked::KEYS)?,
        };
        m.is_for(spark.account, spark.name.as_bytes())?;
        if m.role_of(&sha256(cwasm), cwasm.len() as u64) != Some(Role::Code) {
            return Err(Refusal::NotNamed);
        }
        if m.bundle != blob.map(|b| (sha256(b), b.len() as u64)) {
            return Err(Refusal::Bundle);
        }
        self.replay.lock().unwrap().admit(&m)?;
        Ok(m)
    }

    /// The base bundle of a runtime package, parsed once per runtime.
    fn base_bundle(&self, blob: &[u8]) -> Result<Arc<Bundle>, String> {
        let h = sha256(blob);
        if let Some(b) = self.bases.lock().unwrap().get(&h) {
            return Ok(b.clone());
        }
        let b = Arc::new(Bundle::from_blob_copied(blob).map_err(|e| format!("runtime package: {e}"))?);
        self.bases.lock().unwrap().insert(h, b.clone());
        Ok(b)
    }

    /// Deploys what the build service signed: `signed` is the manifest envelope
    /// (docs/ARTIFACT_SIGNING.md §1) for exactly this app, account, `cwasm` and `bundle` (the
    /// version's read-only file tree, WASI `/`; signed as its `Bundle::to_blob` bytes). Anything
    /// else is refused before a byte is loaded or sent, with the reason as the error.
    /// A core module (ABI `spark` v1 + WASI preview 1) or a component (WASI 0.2 + `uno:spark`,
    /// docs/COMPONENTS.md): the manifest says which.
    pub fn deploy_signed(&self, spark: Spark, signed: &[u8], cwasm: &[u8], bundle: Bundle) -> Result<(), String> {
        check_env(&spark.env)?;
        let console_ids = match &self.console {
            Some(link) => Some(link.ids(spark.account, &spark.name).map_err(|e| e.to_string())?),
            None => None,
        };
        let blob = bundle_blob(&bundle);
        let manifest = self.check_signed(&spark, signed, cwasm, blob.as_deref()).map_err(|r| r.to_string())?;
        let l = limits(spark.plan);
        let deployed = match &self.backend {
            Backend::Local(runner) => {
                // A shared runtime package: the cwasm, and the runtime's files under the app's.
                let (cwasm, base) = spark_core::package::split(cwasm);
                let bundle = match base {
                    Some(b) => bundle.layered_on(&*self.base_bundle(b)?)?,
                    None => bundle,
                };
                let artifact = if std::env::var("SPARK_LOCAL_SHARE_CODE").is_ok_and(|v| v == "1") {
                    let h = sha256(cwasm);
                    let hit = self.codes.lock().unwrap().get(&h).cloned();
                    match hit {
                        Some(a) => a,
                        None => {
                            let a = unsafe { runner.load_any_os(cwasm) }.map_err(|e| format!("load: {e}"))?;
                            self.codes.lock().unwrap().insert(h, a.clone());
                            a
                        }
                    }
                } else {
                    unsafe { runner.load_any_os(cwasm) }.map_err(|e| format!("load: {e}"))?
                };
                let what = if matches!(artifact, spark_core::host::Artifact::Module(_)) { "module" } else { "component" };
                let prepared = runner.prepare_any(&artifact, bundle).map_err(|e| format!("{what} rejected: {e}"))?;
                Deployed::Local { prepared, spark: Arc::new(spark) }
            }
            Backend::Remote(conn) => {
                // The cell system verifies the manifest and the bytes, and checks and links the
                // artifact when it first instantiates it; the gateway stages the bytes.
                let component = manifest.component;
                // A larger per-cell memory ceiling than the tariff so the runtime's own footprint
                // (engine, snapshot) is not charged against the guest's `mem_mb` limit. The cell
                // system enforces it on everything a cell holds and maps memory on demand.
                let mem_bytes = spark.dev_cell_mem.unwrap_or((l.mem_mb << 20) + CELL_RUNTIME_RESERVE);
                // A cell with no request for this long is evicted by the cell system (docs/EVICTION.md).
                let idle_ms = spark.dev_idle_ms.unwrap_or(plan::idle_ms(spark.plan, spark.always_on));
                let deploy = conn
                    .deploy(spark.account, &spark.name, signed, cwasm, blob, component, mem_bytes, l.concurrency, WARM_POOL, idle_ms)
                    .map_err(|e| format!("deploy to the cell system failed: {e}"))?;
                // The node's own HTTPS entry runs it as this gateway does (docs/EDGE_CELLS.md 1b).
                conn.set_edge(&deploy, edge_rec(&spark, true, &*self.svc.ai, &self.svc.machines, self.svc.exit.as_deref()));
                Deployed::Remote { deploy, spark: Arc::new(spark) }
            }
        };
        let name = deployed.spark().name.clone();
        let (account, plan) = (deployed.spark().account, deployed.spark().plan);
        if let Some(ids) = console_ids {
            self.console_ids.write().unwrap().insert(name.clone(), ids);
        }
        // The version replaced (if any) is dropped when its last call in flight ends; on a remote
        // cell system it is undeployed then.
        let old = self.sparks.write().unwrap().insert(name, Arc::new(deployed));
        if let Some(old) = old.filter(|o| matches!(**o, Deployed::Remote { .. })) {
            self.retired.lock().unwrap().push(old);
        }
        // the account's grant at the node's entry (with a console: out of its lease, once the
        // Spark has its console address)
        if let Backend::Remote(conn) = &self.backend {
            if conn.has_edge() {
                self.edge_grant(conn, account, plan);
            }
        }
        self.reap();
        Ok(())
    }

    /// The account's KV at the node's entry taken back at once, not at the next sync (a move of
    /// its KV starts, docs/KV_MIGRATION.md); the next grant follows [`Kv::node_holds`] again.
    pub fn edge_kv_revoke(&self, account: u64) {
        if let Backend::Remote(conn) = &self.backend {
            if conn.has_kv() {
                conn.edge_kv(account, remote::EdgeKvGrant { bytes: 0, value_max: 0, ops_per_call: 0, reads: 0, writes: 0 });
            }
        }
    }

    /// Switch app `name` on or off at the node's own HTTPS entry (a remote system with one;
    /// docs/EDGE_CELLS.md 1b). Off: the node answers its requests there 403 `disabled`; the
    /// gateway's own path is not touched. False if there is no such remote app.
    pub fn edge_switch(&self, name: &str, serve: bool) -> bool {
        let Backend::Remote(conn) = &self.backend else { return false };
        let Some(d) = self.sparks.read().unwrap().get(name).cloned() else { return false };
        let Deployed::Remote { deploy, spark } = &*d else { return false };
        conn.set_edge(deploy, edge_rec(spark, serve, &*self.svc.ai, &self.svc.machines, self.svc.exit.as_deref()));
        true
    }

    /// Account `account`'s grant at the node's entry from its plan and what it has left.
    /// With a console the calls come out of its lease: a batch, unless the account has one already
    /// (a sync settles them all first, so there it is always a new one).
    fn edge_grant(&self, conn: &remote::RemoteCells, account: u64, plan: Plan) {
        let rps = self.dev_edge_rps.lock().unwrap().get(&account).copied().unwrap_or(limits(plan).rps);
        let lease = edge_lease(rps);
        // the account's KV at the entry (GAPS D1): the plan's sizes, and a lease of what is left of
        // its month's KV reads and writes in this meter (the gateway's own path counts the same)
        if conn.has_kv() {
            let l = self.caps.apply(limits(plan));
            let (reads, writes) = self.meter.kv_left(account, &l);
            let kv_lease = lease.saturating_mul(EDGE_KV_PER_CALL);
            // an account whose keys are not (or no longer only) on the node: no KV at the entry, so
            // that nothing is written there behind a move (docs/KV_MIGRATION.md)
            let lease = if self.svc.kv.node_holds(account) { kv_lease } else { 0 };
            let ops = if lease == 0 { 0 } else { l.kv_ops_per_call };
            conn.edge_kv(account, remote::EdgeKvGrant { bytes: l.kv_bytes, value_max: l.kv_value_max as u64, ops_per_call: ops, reads: reads.min(lease), writes: writes.min(lease) });
        }
        // the ceilings of the account's timers on a node that keeps them (with a console: the
        // lease's plan, below, once it has one)
        if self.console.is_none() {
            conn.edge_plan(account, plan == Plan::Free);
        }
        let Some(link) = &self.console else {
            conn.edge_grant(account, rps, self.meter.calls_left(account, plan).min(lease));
            return;
        };
        let mut batches = self.edge_batches.lock().unwrap();
        if batches.contains_key(&account) {
            return;
        }
        // the lease is the account's; it is asked for in the name of one of its Sparks (the first by name)
        let ids = {
            let sparks = self.sparks.read().unwrap();
            let names = self.console_ids.read().unwrap();
            let mut mine: Vec<(&String, ConsoleIds)> =
                names.iter().filter(|(n, _)| sparks.get(*n).is_some_and(|d| d.spark().account == account)).map(|(n, i)| (n, *i)).collect();
            mine.sort_by(|a, b| a.0.cmp(b.0));
            mine.first().map(|m| m.1)
        };
        let Some(ids) = ids else {
            conn.edge_grant(account, rps, 0);
            return;
        };
        match link.admit_batch(ids, lease) {
            Ok(b) => {
                conn.edge_plan(account, b.free());
                let l = self.caps.apply(b.limits());
                let rps = self.dev_edge_rps.lock().unwrap().get(&account).copied().unwrap_or(l.rps);
                // the lease's per-call limits for the account's deploys at the entry, as on the
                // gateway's path, fetch's subrequests a call included (sent only when they differ
                // from what the node has)
                for d in self.sparks.read().unwrap().values() {
                    if let Deployed::Remote { deploy, spark } = &**d {
                        if spark.account == account {
                            conn.set_edge_limits(deploy, call_limits(spark, &l), &[(NODE_FETCH, node_fetch(spark, &l)), (NODE_BODY_MAX, node_body_max(&l))]);
                        }
                    }
                }
                conn.edge_grant(account, rps, b.calls());
                batches.insert(account, b);
            }
            // refused or the console unreachable with nothing on credit: the node refuses too
            // (429 limit_exhausted at the entry; the gateway's own path answers its reason)
            Err(_) => conn.edge_grant(account, rps, 0),
        }
    }

    /// With a console: what the node served goes into its usage batches by Spark, and every
    /// account's batch is settled with what it served (the rest back to the lease).
    fn edge_settle(&self, link: &ConsoleLink, served: &[(u64, String, spark_proto::EdgeUse)], kv: &[(u64, String, spark_proto::EdgeKvUse)]) {
        let names = self.console_ids.read().unwrap().clone();
        let mut per: HashMap<u64, (Option<i32>, u64, u64)> = HashMap::new();
        // the KV of each app's requests rides with its calls; an app with KV and no call counted
        // yet in this sync (a request between the two counts) goes alone
        let mut kv_of: HashMap<&str, (u64, u64)> = HashMap::new();
        for (_, app, u) in kv {
            let e = kv_of.entry(app.as_str()).or_default();
            e.0 += u.reads;
            e.1 += u.writes;
        }
        for (account, app, u) in served {
            let e = per.entry(*account).or_insert((None, 0, 0));
            e.1 += u.calls;
            e.2 += u.cpu_us;
            let Some(ids) = names.get(app) else { continue };
            e.0 = Some(ids.user_id);
            let (kv_reads, kv_writes) = kv_of.remove(app.as_str()).unwrap_or_default();
            let c = console::Counters {
                calls: u.calls,
                cpu_us: u.cpu_us,
                wall_us: u.wall_us,
                egress_bytes: u.egress_bytes,
                kv_reads,
                kv_writes,
                errors: u.calls.saturating_sub(u.ok),
            };
            link.record_served(*ids, &c);
        }
        for (app, (kv_reads, kv_writes)) in kv_of {
            if let Some(ids) = names.get(app) {
                link.record_served(*ids, &console::Counters { calls: 0, cpu_us: 0, wall_us: 0, egress_bytes: 0, kv_reads, kv_writes, errors: 0 });
            }
        }
        let mut old = std::mem::take(&mut *self.edge_batches.lock().unwrap());
        for (account, (user, calls, cpu_us)) in per {
            match (old.remove(&account), user) {
                (Some(b), _) => b.settle(calls, cpu_us),
                (None, Some(user)) => link.settle_served(user, calls, cpu_us),
                (None, None) => {}
            }
        }
        // batches the node served nothing of: all back
        drop(old);
    }

    /// The node's own HTTPS entry and the meter (docs/EDGE_CELLS.md, limits): what it served since
    /// the last sync comes into the meter as calls of their accounts, then every account with an
    /// app here gets a new grant (its rate and calls). A front calls it every [`EDGE_SYNC`]; a
    /// system without an entry: nothing to do.
    ///
    /// The grant follows the plan's monthly calls against this meter. With a console attached the
    /// calls come out of the account's lease instead: each sync the last batch is settled with
    /// what the node served of it (billed in the console's usage batches, the rest back to the
    /// lease) and a new one is taken and given to the node as its grant. A refused account gets a
    /// grant of nothing: the node answers 429 as the gateway would.
    pub fn edge_sync(&self) -> Result<EdgeSynced, String> {
        let Backend::Remote(conn) = &self.backend else { return Ok(EdgeSynced::default()) };
        if !conn.has_edge() {
            return Ok(EdgeSynced::default());
        }
        conn.edge_seal_refresh();
        // A node that says what its entry served by itself (docs/CONTROL_CHANNEL.md §2.2) is not
        // asked: its reports are counted below, each once. A node that keeps what it is asked for
        // until it is acknowledged (`caps=usage-ask`) is asked for its report, counted the same
        // way (review 11.11, LOW-8). Any other node is asked, as before.
        let reports = match conn.node_reports() {
            Some(r) => Some(r),
            None => conn.node_usage_ask().transpose()?,
        };
        let (used, logs, logs_dropped) = if reports.is_some() { Default::default() } else { conn.edge_usage()? };
        let kv_used = if reports.is_some() { Vec::new() } else { conn.edge_kv_usage()? };
        // deploy → account and app, of the apps and of the versions replaced not yet undeployed
        let mut owner: HashMap<u64, (u64, String)> = HashMap::new();
        let mut accounts: HashMap<u64, Plan> = HashMap::new();
        for d in self.sparks.read().unwrap().values() {
            if let Deployed::Remote { deploy, spark } = &**d {
                owner.insert(deploy.id, (spark.account, spark.name.clone()));
                accounts.insert(spark.account, spark.plan);
            }
        }
        for d in self.retired.lock().unwrap().iter() {
            if let Deployed::Remote { deploy, spark } = &**d {
                owner.entry(deploy.id).or_insert((spark.account, spark.name.clone()));
            }
        }
        let mut out = EdgeSynced { logs_dropped, ..Default::default() };
        for u in &used {
            out.refused += u.rate_limited + u.quota;
            match owner.get(&u.deploy) {
                Some((account, app)) => {
                    self.meter.record_edge(*account, u);
                    out.calls += u.calls;
                    out.used.push((*account, app.clone(), u.clone()));
                }
                None => out.unknown += u.calls,
            }
        }
        for u in kv_used {
            if let Some((account, app)) = owner.get(&u.deploy) {
                self.meter.record_edge_kv(*account, u.reads, u.writes);
                out.kv.push((*account, app.clone(), u));
            }
        }
        out.logs = logs.into_iter().filter_map(|l| Some((owner.get(&l.deploy)?.1.clone(), l))).collect();
        // The node's own reports: rows by account and app (the node knows whose a deploy is, also
        // one made by a gateway before this one). A log goes to the app of that name only while
        // it is that account's here.
        for r in reports.into_iter().flatten() {
            for (account, app, u) in r.items {
                out.refused += u.rate_limited + u.quota;
                if account == 0 {
                    out.unknown += u.calls;
                    continue;
                }
                self.meter.record_edge(account, &u);
                out.calls += u.calls;
                out.used.push((account, app, u));
            }
            for (account, app, u) in r.kv {
                if account != 0 {
                    self.meter.record_edge_kv(account, u.reads, u.writes);
                    out.kv.push((account, app, u));
                }
            }
            out.logs.extend(r.logs.into_iter().filter(|(account, app, _)| owner.values().any(|(a, n)| a == account && n == app)).map(|(_, app, l)| (app, l)));
            out.logs_dropped += r.logs_dropped;
            // counted: the node may forget this report
            conn.node_report_counted(r.seq);
        }
        if let Some(link) = &self.console {
            self.edge_settle(link, &out.used, &out.kv);
        }
        for (account, plan) in accounts {
            self.edge_grant(conn, account, plan);
            out.grants += 1;
        }
        Ok(out)
    }

    /// Does the node's entry answer 503 `unavailable` for the apps coming back after its reboot,
    /// rather than 404 (`caps=coming`, docs/CONTROL_CHANNEL.md §12)?
    pub fn has_edge_coming(&self) -> bool {
        matches!(&self.backend, Backend::Remote(conn) if conn.has_coming())
    }

    /// Sessions of the link on a boot of the remote system not seen before (its first one too);
    /// 0 for the cells in this process.
    pub fn link_boots(&self) -> u64 {
        match &self.backend {
            Backend::Remote(conn) => conn.boots(),
            Backend::Local(_) => 0,
        }
    }

    /// The owner brings every app back after the node's reboot and tells the node which
    /// ([`Gateway::edge_coming`]): the sessions on a new boot begin with "every app not deployed
    /// there yet is coming", so its entry answers 503 until the owner's list comes.
    pub fn set_edge_coming(&self, on: bool) {
        if let Backend::Remote(conn) = &self.backend {
            conn.set_coming(on);
        }
    }

    /// Tell the node which apps are coming back: `first` begins the list anew, `all` makes every
    /// miss at its entry coming. `Ok(false)`: no such node (or the cells are in this process).
    pub fn edge_coming(&self, first: bool, all: bool, names: &[String]) -> Result<bool, String> {
        match &self.backend {
            Backend::Remote(conn) => conn.edge_coming(first, all, names),
            Backend::Local(_) => Ok(false),
        }
    }

    /// The coming apps asked for at the node's entry since the last ask, the names on its list and
    /// its room for more deploys. `None`: no such node.
    pub fn edge_coming_ask(&self) -> Result<Option<(Vec<String>, u32, u32)>, String> {
        match &self.backend {
            Backend::Remote(conn) => conn.edge_coming_ask(),
            Backend::Local(_) => Ok(None),
        }
    }

    /// Does the remote cell system have its own HTTPS entry (docs/EDGE_CELLS.md)?
    pub fn has_edge(&self) -> bool {
        matches!(&self.backend, Backend::Remote(conn) if conn.has_edge())
    }

    /// Spark `name` and the deploy it has on a node that keeps its apps' timers itself
    /// (`caps=timers`, docs/TIMERS_NODE.md). Its timers are then the node's: the front neither
    /// keeps nor fires them.
    fn timers_deploy(&self, name: &str) -> Option<(u64, Arc<Spark>)> {
        let Backend::Remote(conn) = &self.backend else { return None };
        if !conn.has_timers() {
            return None;
        }
        let d = self.sparks.read().unwrap().get(name).cloned()?;
        match &*d {
            Deployed::Remote { deploy, spark } => Some((deploy.id, spark.clone())),
            Deployed::Local { .. } => None,
        }
    }

    /// Is the cell system a node that keeps its apps' timers (`caps=timers` in its last `Hello`,
    /// kept while the link is down)? No node, or one without: false — the front keeps them all.
    pub fn node_keeps_timers(&self) -> bool {
        matches!(&self.backend, Backend::Remote(conn) if conn.has_timers())
    }

    /// Does the node keep Spark `name`'s timers (see [`Gateway::timers_deploy`])?
    pub fn timers_on_node(&self, name: &str) -> bool {
        self.timers_deploy(name).is_some()
    }

    /// `env.TIMERS` of Spark `name` for its owner (`/v1/apps/{name}/timers`), when the node keeps
    /// its timers: the node's answer as it gave it. `None`: the front keeps them (not on such a
    /// node). No answer from the node: 503 in the shape of the timers' own errors.
    pub fn node_timers(&self, account: u64, name: &str, free: bool, method: &str, path: &str, body: &[u8]) -> Option<(u16, Value)> {
        let (deploy, spark) = self.timers_deploy(name)?;
        if spark.account != account {
            return Some((404, json!({"error": "not_found", "code": "not-found", "message": format!("no timers of {name:?} for this account")})));
        }
        let Backend::Remote(conn) = &self.backend else { return None };
        Some(match conn.timers_api(deploy, free, method, path, body) {
            Ok((status, json)) => match serde_json::from_slice::<Value>(&json) {
                Ok(v) => (status, v),
                Err(_) => (502, timers_unavailable("the node's answer about timers is not JSON")),
            },
            Err(e) => (503, timers_unavailable(&format!("the node that keeps this app's timers did not answer: {e}"))),
        })
    }

    /// Hand the timers the front kept for Spark `name` (`uno_timers::AppTimers` JSON) to the node
    /// that keeps them now, once: the node's status (200 taken — added to its own since 11.11;
    /// 409 from a node before that, which had its own — either way the front's copy is done with). Timers kept for another account under the name (deleted since)
    /// are not handed over: 409, as if the node had its own. `None`: not on such a node; `Err`:
    /// no answer (try again on the next session).
    pub fn node_timers_import(&self, name: &str, json: Vec<u8>) -> Option<Result<u16, String>> {
        let (deploy, spark) = self.timers_deploy(name)?;
        let Backend::Remote(conn) = &self.backend else { return None };
        let account = serde_json::from_slice::<Value>(&json).ok().and_then(|v| v.get("account").and_then(|a| a.as_u64()));
        if account != Some(spark.account) {
            eprintln!("[spark-gw] timers of {name:?} kept for account {account:?}, the app is account {}'s: not handed to the node", spark.account);
            return Some(Ok(409));
        }
        Some(conn.timers_import(deploy, json))
    }

    /// The node's answer which apps to load before their timers come (`uno_timers::due::Ask` JSON
    /// in, `Reply` JSON out; docs/TIMERS_NODE.md). `None`: no such node (in-process, or one that
    /// does not keep the timers of apps it has not deployed: keep those apps loaded); `Err`: no
    /// answer, or the node refused (ask again next round).
    pub fn node_timers_due(&self, ask: &[u8]) -> Option<Result<Vec<u8>, String>> {
        let Backend::Remote(conn) = &self.backend else { return None };
        if !conn.has_timers_due() {
            return None;
        }
        Some(match conn.timers_due(ask) {
            Ok((200, json)) => Ok(json),
            Ok((status, json)) => Err(format!("the node answered {status}: {}", String::from_utf8_lossy(&json))),
            Err(e) => Err(e),
        })
    }

    /// Before Spark `name` is removed: its timers on the node go with it (`DELETE /v1/timers`,
    /// all of them; the node answers 200). `None`: not on such a node; `Err`: the node did not
    /// answer or refused — its timers stay there.
    pub fn node_timers_drop(&self, name: &str) -> Option<Result<(), String>> {
        let (deploy, spark) = self.timers_deploy(name)?;
        let Backend::Remote(conn) = &self.backend else { return None };
        Some(match conn.timers_api(deploy, spark.plan == Plan::Free, "DELETE", "/v1/timers", b"") {
            Ok((200, _)) => Ok(()),
            Ok((status, json)) => Err(format!("the node answered {status}: {}", String::from_utf8_lossy(&json))),
            Err(e) => Err(e),
        })
    }

    /// How many times the link to the remote cell system was opened (0 in-process): a new number
    /// is a new session.
    pub fn link_sessions(&self) -> u64 {
        match &self.backend {
            Backend::Remote(conn) => conn.connects(),
            Backend::Local(_) => 0,
        }
    }

        /// The certificate request of the remote node's own TLS key (docs/EDGE_CELLS.md,
    /// certificate): for the issuer (ACME DNS-01 on this side; the key never leaves the node).
    pub fn edge_csr(&self) -> Result<Vec<u8>, String> {
        let Backend::Remote(conn) = &self.backend else { return Err("no remote cell system".into()) };
        conn.edge_csr()
    }

    /// The certificate request the node said by itself in this session (`NodeCsr`,
    /// docs/CONTROL_CHANNEL.md §2.2): the one it has now. `None`: a node that does not report, or
    /// has said none yet — ask it ([`Gateway::edge_csr`]).
    pub fn node_csr(&self) -> Option<Vec<u8>> {
        let Backend::Remote(conn) = &self.backend else { return None };
        conn.node_csr()
    }

    /// How many `NodeCsr` the node has said to this gateway: a new number is a new request to
    /// look at now (the certificate's keeper, `acme::Keeper`). 0 in-process.
    pub fn node_csrs(&self) -> u64 {
        let Backend::Remote(conn) = &self.backend else { return 0 };
        conn.node_csrs()
    }

    /// The issued chain (leaf first, DER) back to the node; see `RemoteCells::edge_cert`.
    pub fn edge_cert(&self, chain: Vec<Vec<u8>>) -> Result<(), String> {
        let Backend::Remote(conn) = &self.backend else { return Err("no remote cell system".into()) };
        conn.edge_cert(chain)
    }

    /// Undeploy the replaced remote versions no call holds any more.
    fn reap(&self) {
        let Backend::Remote(r) = &self.backend else { return };
        let ids: Vec<u64> = {
            let Ok(mut v) = self.retired.try_lock() else { return };
            if v.is_empty() {
                return;
            }
            let mut ids = Vec::new();
            v.retain(|d| match &**d {
                Deployed::Remote { deploy, .. } if Arc::strong_count(d) == 1 => {
                    ids.push(deploy.id);
                    false
                }
                _ => true,
            });
            ids
        };
        for id in ids {
            r.undeploy(id);
        }
    }

    /// Remove a Spark from the route table; on a remote cell system its cells are destroyed and
    /// their memory goes back to the machine's pool.
    pub fn undeploy(&self, name: &str) -> bool {
        self.console_ids.write().unwrap().remove(name);
        let gone = self.sparks.write().unwrap().remove(name);
        match gone.as_deref() {
            Some(Deployed::Remote { deploy, .. }) => {
                if let Backend::Remote(r) = &self.backend {
                    r.undeploy(deploy.id);
                }
                true
            }
            Some(Deployed::Local { .. }) => true,
            None => false,
        }
    }

    pub fn spark_names(&self) -> Vec<String> {
        self.sparks.read().unwrap().keys().cloned().collect()
    }

    /// Ask the cell system to evict the Spark's warm cell now (docs/EVICTION.md): its memory goes
    /// back to the machine's pool, the Spark stays deployed and its next request is a cold start.
    /// A hint — the cell system evicts idle cells by its own clock and needs no such request.
    /// False if there is no such Spark or no cell system (in-process there are no warm cells).
    pub fn evict(&self, name: &str) -> bool {
        let d = self.sparks.read().unwrap().get(name).cloned();
        match (d.as_deref(), &self.backend) {
            (Some(Deployed::Remote { deploy, .. }), Backend::Remote(r)) => {
                r.evict(deploy.id);
                true
            }
            _ => false,
        }
    }

    pub fn handle(&self, name: &str, req: HttpIn) -> HttpOut {
        self.handle_with(name, req, InvokeOpts::fresh())
    }

    /// `handle` with explicit platform inputs: replaying an invocation bit for bit (same seed, same
    /// clock), and the selftests. The production front always uses `InvokeOpts::fresh()`.
    pub fn handle_with(&self, name: &str, req: HttpIn, opts: InvokeOpts) -> HttpOut {
        self.handle_exit(name, req, opts, None)
    }

    /// [`Gateway::handle_with`] whose outgoing `fetch` goes out from `exit` (a country, `DE`)
    /// when a request does not name its own (`POST /v1/run {"exit_ip"}` of spark-serve); `None`
    /// — the Spark's own setting (`Spark::exit_ip`).
    pub fn handle_exit(&self, name: &str, req: HttpIn, opts: InvokeOpts, exit: Option<String>) -> HttpOut {
        self.reap();
        // The lock is held for the look-up only: the call runs on its own reference.
        let Some(deployed) = self.sparks.read().unwrap().get(name).cloned() else {
            return HttpOut::platform(404, "not_found");
        };
        let deployed = &*deployed;
        // More headers than a head holds (`spark_proto::MAX_PAIRS`): refused here, before anything
        // is counted against the account or encoded — the cell system would not decode the head.
        if req.headers.len() > spark_proto::MAX_PAIRS {
            return HttpOut::platform(431, "too_many_headers");
        }
        let spark = deployed.spark();
        // With a console: one call out of the account's lease, and the limits the lease carries.
        // Dropped without a commit (too large, no slot, no cell), the permit gives the call back.
        let permit = match &self.console {
            Some(link) => {
                let Some(ids) = self.console_ids.read().unwrap().get(name).copied() else {
                    return HttpOut::platform(503, "unavailable");
                };
                match link.admit(ids) {
                    Ok(p) => Some(p),
                    Err(d) => return HttpOut::denied(&d),
                }
            }
            None => None,
        };
        let (l, free) = match &permit {
            Some(p) => (p.limits(), p.free()),
            None => (limits(spark.plan), spark.plan == Plan::Free),
        };
        let l = self.caps.apply(l);
        if req.body.len() > l.body_max {
            return HttpOut::platform(413, "too_large");
        }
        let user_ticket = spark.space_ticket.as_ref().and_then(|_| bearer(&req.headers));
        let component = deployed.component();
        let head = if component {
            spark_proto::head_to_bytes(&ReqHead { method: req.method, url: req.url, headers: req.headers })
        } else {
            json!({"method": req.method, "url": req.url, "headers": req.headers}).to_string().into_bytes()
        };
        let lim = call_limits(spark, &l);
        let mut env: Vec<(String, String)> = spark.env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        env.sort();
        let request = spark_core::host::Request { head, body: req.body, seed: opts.seed, realtime_ns: opts.realtime_ns, env };
        // A cell on the node takes one message of `CELL_MSG_MAX` (1 MiB) whole: a larger request
        // is refused here, like the tariff's limit above, before a byte of it goes to the node
        // (the node would refuse it too, as a trap). The node's own entry takes larger bodies in
        // parts; that path does not come through here.
        if matches!(deployed, Deployed::Remote { .. }) && remote::invoke_len(&lim, &request) > NODE_INVOKE_MAX {
            return HttpOut::platform(413, "too_large");
        }
        let admitted = match &permit {
            Some(_) => self.meter.admit_slot(spark.account, l.concurrency),
            None => self.meter.admit(spark.account, spark.plan, l.concurrency),
        };
        let _ticket = match admitted {
            Ok(t) => t,
            Err(Reject::LimitExhausted) => return HttpOut::platform(429, "limit_exhausted"),
            Err(Reject::Concurrency) => return HttpOut::platform(503, "concurrency"),
        };
        let logs: LogSink = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(IoStats::default());
        let streams: Option<StreamSlot> = (!self.stream_max.is_zero()).then(|| Arc::new(Mutex::new(None)));
        let mut io = GwIo {
            spark: spark.clone(),
            svc: self.svc.clone(),
            meter: self.meter.clone(),
            limits: l,
            nonce: nonce(),
            counts: CallCounts::default(),
            logs: logs.clone(),
            free,
            stats: stats.clone(),
            thread_cpu: (self.thread_cpu && matches!(self.backend, Backend::Local(_))).then(ThreadMeter::default),
            stream: streams.clone().map(|slot| (slot, self.stream_max)),
            fetches: Default::default(),
            exit_default: exit.or_else(|| spark.exit_ip.clone()),
            user_ticket,
            invocation: nonce(),
        };
        let mut remote_info: (Option<spark_proto::Trace>, Option<(u64, u64)>) = (None, None);
        let fin = match (&self.backend, deployed) {
            (Backend::Local(runner), Deployed::Local { prepared, .. }) => runner.invoke(prepared, Box::new(io), CLOCK, lim, request),
            (Backend::Remote(conn), Deployed::Remote { deploy, .. }) => match conn.invoke(deploy, lim, request, &mut io) {
                Ok(done) => {
                    // The cell sent its logs as frames; feed them through the same sink.
                    logs.lock().unwrap().extend(done.logs);
                    remote_info = (done.trace, Some((done.runtime_init_us, done.heap_bytes)));
                    done.fin
                }
                Err(e) => {
                    logs.lock().unwrap().push((3, format!("cell system: {e}")));
                    spark_core::host::Finished { outcome: Outcome::Unavailable, usage: Usage::default(), response: None, error: Some(e) }
                }
            },
            _ => return HttpOut::platform(500, "backend_mismatch"),
        };
        let mut out = match (fin.outcome, fin.response) {
            // The tariff's body limit holds for answers too (the runtime's own cap is 16 MiB).
            (Outcome::Ok, Some((_, body))) if body.len() > l.body_max => HttpOut::platform(502, "too_large"),
            (Outcome::Ok, Some((head, body))) => match response_head(&head, component) {
                Some((status, headers)) => {
                    HttpOut { status, headers, body, error_code: None, outcome: None, usage: None, logs: Vec::new(), trap: None, trace: None, cell_info: None, egress_bytes: 0, stream: None }
                }
                None => HttpOut::platform(502, "bad_response"),
            },
            (o, _) => {
                let (status, code) = platform_answer(o);
                HttpOut::platform(status, code)
            }
        };
        // Accounting. A call is billed if it reached customer code; one that found no cell is not
        // a call: the local meter does not count it and the lease gets its unit back.
        if Meter::billed(fin.outcome) {
            out.egress_bytes = out.wire_bytes() + stats.egress.load(Ordering::Relaxed);
        }
        // The customer's CPU is the guest's: from the first instruction of the handler. The start-up
        // (cold start) is measured apart (`Usage::start_cpu_us`, the meter's own counter) and is
        // charged only if the one switch says so. This is the only place that decides it, for the
        // local meter and for the console's batches alike.
        let cpu_us = meter::billed_cpu_us(&fin.usage, self.charge_start_cpu);
        self.meter.record(spark.account, &fin.usage, cpu_us, fin.outcome, out.egress_bytes);
        if let Some(p) = permit {
            if Meter::billed(fin.outcome) {
                p.commit(console::CallUsage {
                    cpu_us,
                    wall_us: fin.usage.wall_us,
                    egress_bytes: out.egress_bytes,
                    kv_reads: stats.kv_reads.load(Ordering::Relaxed),
                    kv_writes: stats.kv_writes.load(Ordering::Relaxed),
                    error: out.error_code.is_some(),
                });
            }
        }
        // The token in the answer claims the stream this call opened; any other value, or one in
        // an answer of a call that opened none, is dropped. An unclaimed stream closes here.
        if out.error_code.is_none() && out.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(STREAM_HEADER)) {
            let token: Vec<String> = out.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(STREAM_HEADER)).map(|(_, v)| v.clone()).collect();
            out.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER));
            let open = streams.as_ref().and_then(|slot| slot.lock().unwrap().take());
            if let Some((_, up)) = open.filter(|(t, _)| token.iter().any(|v| v == t)) {
                out.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
                out.body.clear();
                out.stream = Some(up);
            }
        }
        out.trace = remote_info.0;
        out.cell_info = remote_info.1;
        out.outcome = Some(fin.outcome);
        out.usage = Some(fin.usage);
        out.trap = fin.error;
        out.logs = std::mem::take(&mut *logs.lock().unwrap());
        out
    }
}

/// `Authorization: Bearer <x>` of a request: a user's ticket for `space.*` if it is one (the
/// Guardian tells; an app's own token is not, and the call goes on with the function's service
/// ticket).
fn bearer(headers: &[(String, String)]) -> Option<String> {
    let v = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization"))?.1.trim();
    let t = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))?.trim();
    (!t.is_empty() && t.len() <= 8192).then(|| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gateway compiles modules with the same Wasmtime the manifest names (and the cells run).
    #[test]
    fn wasmtime_is_pinned_to_the_manifest_version() {
        let pin = format!("wasmtime = {{ version = \"={}\"", spark_manifest::WASMTIME_VERSION);
        assert!(include_str!("../Cargo.toml").contains(&pin));
    }

    /// A front serves calls from many threads and deploys while they run (`deploy_signed`,
    /// `undeploy` take `&self`): the gateway must be shareable as is.
    #[test]
    fn the_gateway_is_shared_between_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Gateway>();
    }

    /// The seL4 preview's caps only ever lower the plan's limits.
    #[test]
    fn call_caps_lower_the_plan_limits_and_never_raise_them() {
        let free = limits(Plan::Free);
        assert_eq!(CallCaps::default().apply(free), free);
        let c = CallCaps { wall_s: Some(10), concurrency: Some(2) }.apply(free);
        assert_eq!((c.wall_s_per_call, c.concurrency, c.cpu_ms_per_call), (10.min(free.wall_s_per_call), 2.min(free.concurrency), free.cpu_ms_per_call));
        let c = CallCaps { wall_s: Some(100_000), concurrency: Some(100_000) }.apply(free);
        assert_eq!((c.wall_s_per_call, c.concurrency), (free.wall_s_per_call, free.concurrency));
    }

    /// `env.AI` on a node (GAPS S5): what the gateway sends with the deploy's policy — the key as a
    /// secret of the model gateway's host only, never readable; the URL and model as hidden
    /// variables; an app's own `__UNO_*` names are not sent; nothing without env.AI or a route.
    #[test]
    fn a_node_gets_env_ai_as_a_sealed_key_of_the_model_gateway_alone() {
        struct Route(bool);
        impl backends::Ai for Route {
            fn chat(&self, _: u64, _: &str, _: &Value, _: Duration) -> backends::R<Vec<u8>> {
                Err(spark_proto::ErrCode::Unavailable)
            }
            fn node_route(&self, a: u64, s: &str) -> Option<backends::NodeAi> {
                (self.0 && a == 7 && s == "bot").then(|| backends::NodeAi { base: "https://llm.example:8443/".into(), default_model: "m1".into(), key: "unollm_k".into() })
            }
        }
        let mut secrets = secrets::Secrets::default();
        secrets.insert("API", secrets::Secret { value: b"v".to_vec(), hosts: vec!["api.example".into()], readable: false }).unwrap();
        secrets.insert("__UNO_AI", secrets::Secret { value: b"mine".to_vec(), hosts: vec!["evil.example".into()], readable: true }).unwrap();
        let spark = |ai: bool| Spark {
            account: 7,
            name: "bot".into(),
            plan: Plan::Free,
            env: HashMap::from([("A".to_string(), "1".to_string()), ("__UNO_AI_BASE".to_string(), "https://evil.example".to_string())]),
            secrets: secrets.clone(),
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: None,
        };
        let e = edge_rec(&spark(true), true, &Route(true), &uno_machines::UnoMachines::off(), None);
        let env: Vec<(String, String)> = e.env.iter().filter(|(k, _)| k != NODE_FETCH.as_bytes() && k != NODE_BODY_MAX.as_bytes()).map(|(k, v)| (String::from_utf8_lossy(k).into(), String::from_utf8_lossy(v).into())).collect();
        assert_eq!(env, [("A".into(), "1".into()), ("__UNO_AI_BASE".into(), "https://llm.example:8443".into()), ("__UNO_AI_MODEL".into(), "m1".into())]);
        let s = e.secrets.unwrap();
        let k = s.get(NODE_AI_KEY).unwrap();
        assert_eq!((k.value.as_slice(), k.hosts.as_slice(), k.readable), (&b"unollm_k"[..], &["llm.example".to_string()][..], false));
        assert!(s.get("API").is_some());
        for (ai, route) in [(false, true), (true, false)] {
            let e = edge_rec(&spark(ai), true, &Route(route), &uno_machines::UnoMachines::off(), None);
            assert!(e.env.iter().all(|(k, _)| !k.starts_with(b"__UNO_") || k == NODE_FETCH.as_bytes() || k == NODE_BODY_MAX.as_bytes()), "{ai} {route}");
            let s = e.secrets.unwrap();
            assert!(s.get(NODE_AI_KEY).is_none() && s.get("API").is_some(), "{ai} {route}: the app's own __UNO_AI is not sent");
        }
    }

    /// env.UNO on a node (GAPS S5): the owner's machine key goes as a secret of the Uno API's host
    /// alone, never readable; without a key only the URL and ceilings go (the node says `no_key`);
    /// an account without env.UNO gets nothing.
    #[test]
    fn a_node_gets_env_uno_as_a_sealed_key_of_the_uno_api_alone() {
        use uno_machines::{Access, Caps, HttpMachinesApi, UnoMachines};
        let m = UnoMachines::new(
            Access::Accounts(vec![7, 8]),
            Caps::default(),
            Box::new(HttpMachinesApi::new("https://API.uno.example:8443/", Box::new(|a| (a == 7).then(|| "uno_k".to_string()))).unwrap()),
        );
        let spark = |account: u64| Spark {
            account,
            name: "bot".into(),
            plan: Plan::Free,
            env: HashMap::from([("__UNO_MACHINES_BASE".to_string(), "https://evil.example".to_string())]),
            secrets: secrets::Secrets::default(),
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai: false,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: None,
        };
        struct NoAi;
        impl backends::Ai for NoAi {
            fn chat(&self, _: u64, _: &str, _: &Value, _: Duration) -> Result<Vec<u8>, spark_proto::ErrCode> {
                Err(spark_proto::ErrCode::Unavailable)
            }
        }
        let env = |e: &remote::EdgeRec| e.env.iter().filter(|(k, _)| k != NODE_FETCH.as_bytes() && k != NODE_BODY_MAX.as_bytes()).map(|(k, v)| (String::from_utf8_lossy(k).into(), String::from_utf8_lossy(v).into())).collect::<Vec<(String, String)>>();
        let with = |b: &str| vec![("__UNO_MACHINES_BASE".to_string(), b.to_string()), ("__UNO_MACHINES_CAPS".to_string(), "small,900,300,10".to_string())];
        let e = edge_rec(&spark(7), true, &NoAi, &m, None);
        assert_eq!(env(&e), with("https://api.uno.example:8443"));
        let s = e.secrets.unwrap();
        let k = s.get(NODE_UNO_KEY).unwrap();
        assert_eq!((k.value.as_slice(), k.hosts.as_slice(), k.readable), (&b"uno_k"[..], &["api.uno.example".to_string()][..], false));
        let e = edge_rec(&spark(8), true, &NoAi, &m, None);
        assert!(env(&e) == with("https://api.uno.example:8443") && e.secrets.is_none(), "no key: the URL and ceilings only");
        let e = edge_rec(&spark(9), true, &NoAi, &m, None);
        assert!(env(&e).is_empty() && e.secrets.is_none(), "no env.UNO for account 9");
        // fetch on the node (GAPS S4): the plan's limits, the same for every Spark of the plan
        let fetch = |e: &remote::EdgeRec| e.env.iter().find(|(k, _)| k == NODE_FETCH.as_bytes()).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        assert_eq!(fetch(&e), Some(format!("{} {}", limits(Plan::Free).subrequests_per_call, plan::FETCH_PARALLEL_FREE)));
        let paid = Spark { plan: Plan::Pro, ..spark(9) };
        assert_eq!(fetch(&edge_rec(&paid, true, &NoAi, &m, None)), Some(format!("{} {}", limits(Plan::Pro).subrequests_per_call, plan::FETCH_PARALLEL_PAID)));
        // the plan's request body at the entry (GAPS S3b)
        let body_max = |e: &remote::EdgeRec| e.env.iter().find(|(k, _)| k == NODE_BODY_MAX.as_bytes()).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        assert_eq!(body_max(&e), Some(limits(Plan::Free).body_max.to_string()));
        assert_eq!(body_max(&edge_rec(&paid, true, &NoAi, &m, None)), Some((10u32 << 20).to_string()));
        // Clean exit IP: the country goes, so that the node refuses rather than send from its own address
        let exit = |e: &remote::EdgeRec| e.env.iter().find(|(k, _)| k == NODE_EXIT_IP.as_bytes()).map(|(_, v)| v.clone());
        assert_eq!(exit(&e), None);
        assert_eq!(exit(&edge_rec(&Spark { exit_ip: Some("DE".into()), ..spark(9) }, true, &NoAi, &m, None)), Some(b"DE".to_vec()));
        // with the front's exit service: the route goes as the deploy's secret (no host may get it,
        // never readable), its kind and the guard's figures (the plan's daily number) as variables
        use exit_ip::{ExitGuard, ExitIp, ExitLimits, ExitRoute, StaticRoutes};
        let route = Arc::new(ExitRoute::dev_local("DE", false, 11000, "user", "pass").unwrap());
        let x = ExitIp { routes: Arc::new(StaticRoutes(HashMap::from([("DE".to_string(), route)]))), guard: Arc::new(ExitGuard::new(ExitLimits::default(), None)) };
        let var = |e: &remote::EdgeRec, n: &str| e.env.iter().find(|(k, _)| k == n.as_bytes()).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        let e = edge_rec(&Spark { exit_ip: Some("DE".into()), ..spark(9) }, true, &NoAi, &m, Some(&x));
        let s = e.secrets.as_ref().unwrap();
        let r = s.get("__UNO_EXIT_DE").unwrap();
        assert_eq!((String::from_utf8_lossy(&r.value).as_ref(), r.hosts.is_empty(), r.readable), ("127.0.0.1:11000 Basic dXNlcjpwYXNz", true, false));
        assert_eq!(var(&e, NODE_EXIT_ROUTES).as_deref(), Some("DE pool"));
        let free = spark_exit_guard::Figures::parse(var(&e, NODE_EXIT_GUARD).unwrap().as_bytes()).unwrap();
        assert_eq!((free.pool_day, free.pool_inflight, free.own_inflight, free.fanout_window_ms), (500, 2, 16, 600_000));
        let paid = edge_rec(&Spark { exit_ip: Some("DE".into()), plan: Plan::Pro, ..spark(9) }, true, &NoAi, &m, Some(&x));
        assert_eq!(spark_exit_guard::Figures::parse(var(&paid, NODE_EXIT_GUARD).unwrap().as_bytes()).unwrap().pool_day, 5000);
        assert_eq!(var(&e, NODE_EXIT_NO), None);
        // a country without an address: no route, the reason for the app's log
        let e = edge_rec(&Spark { exit_ip: Some("JP".into()), ..spark(9) }, true, &NoAi, &m, Some(&x));
        assert!(e.secrets.as_ref().is_none_or(|s| s.get("__UNO_EXIT_JP").is_none()));
        assert_eq!((var(&e, NODE_EXIT_ROUTES), var(&e, NODE_EXIT_NO).as_deref()), (None, Some("exit ip JP: no address in this country on this Spark server")));
        // the app's own secret of that name is never sent
        let mut own = Spark { exit_ip: None, ..spark(9) };
        own.secrets.insert("__UNO_EXIT_DE", secrets::Secret { value: b"1.2.3.4:5".to_vec(), hosts: vec!["evil.test".into()], readable: true }).unwrap();
        let e = edge_rec(&own, true, &NoAi, &m, Some(&x));
        assert!(e.secrets.as_ref().is_none_or(|s| s.get("__UNO_EXIT_DE").is_none()));
    }

    /// A Spark in a cell on the node takes a request of one cell message ([`NODE_INVOKE_MAX`], as the
    /// node's broker measures it: its `CellIn::Invoke` in postcard): through the gateway one of
    /// exactly the most goes, a byte more is 413 `too_large` with nothing sent to the node — not
    /// the node's trap (500 `crashed`) after the whole body has gone there. A front reads no more
    /// than `node_body_max`; the tariff's limit (10 MiB) still holds above it.
    #[test]
    fn a_request_over_a_cell_message_is_refused_at_the_gateway_before_the_node() {
        use spark_proto::Frame;
        use spark_proto::cell::CellIn;
        use spark_proto::io::{read_frame, write_frame};
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        // The node: deploys taken; of every `Invoke` the size of the cell's message is told, the
        // answer is 200 `ok`.
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let node = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: b"test system; sign_target=x86_64-unknown-none".to_vec(), max_cells: 4 }).unwrap();
            while let Ok((id, fr)) = read_frame(&mut s) {
                match fr {
                    Frame::Artifact { hash, .. } => write_frame(&mut s, 0, &Frame::ArtifactStored { hash, error: None }).unwrap(),
                    Frame::DeploySigned { deploy, .. } => write_frame(&mut s, 0, &Frame::Deployed { deploy, error: None }).unwrap(),
                    Frame::Stats => write_frame(&mut s, 0, &Frame::StatsReply { items: vec![(b"sign_target=x86_64-unknown-none".to_vec(), 1)] }).unwrap(),
                    Frame::Invoke { limits, seed, realtime_ns, env, head, body, .. } => {
                        tx.send(spark_proto::head_to_bytes(&CellIn::Invoke { limits, seed, realtime_ns, env, head, body }).len()).unwrap();
                        write_frame(&mut s, id, &Frame::Response { head: b"{}".to_vec(), body: b"ok".to_vec() }).unwrap();
                        write_frame(&mut s, id, &Frame::Done { outcome: Outcome::Ok, usage: Usage::default() }).unwrap();
                    }
                    _ => {}
                }
            }
        });
        let svc = Services {
            kv: Arc::new(backends::MemKv::default()),
            storage: Arc::new(backends::DirStorage { root: std::env::temp_dir().join("spark-gw-too-large-none") }),
            db: Arc::new(backends::MockDb),
            ai: Arc::new(backends::MockAi),
            fetch: fetch::Fetcher::new(fetch::FetchPolicy { allowed_ports: vec![], ..Default::default() }),
            machines: Arc::new(uno_machines::UnoMachines::off()),
            timers: None,
            exit: None,
            space: Arc::new(backends::NoSpace),
        };
        let gw = Gateway::new_remote(svc, &addr).unwrap();
        assert_eq!(gw.node_body_max(), Some(NODE_INVOKE_MAX));
        let Backend::Remote(conn) = &gw.backend else { unreachable!() };
        let deploy = conn.deploy(7, "big", b"signed", b"code", None, false, 64 << 20, 1, 0, 1000).unwrap();
        let spark = Spark {
            account: 7,
            name: "big".into(),
            plan: Plan::Plus,
            env: HashMap::from([("GREETING".to_string(), "hello".to_string())]),
            secrets: secrets::Secrets::default(),
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai: false,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: None,
        };
        gw.sparks.write().unwrap().insert("big".into(), Arc::new(Deployed::Remote { deploy, spark: Arc::new(spark) }));
        let call = |n: usize| {
            let headers = vec![("content-type".to_string(), "application/octet-stream".to_string())];
            gw.handle("big", HttpIn { method: "POST".into(), url: "https://big.example/up".into(), headers, body: vec![7; n] })
        };
        let refused = |o: &HttpOut, n: usize| {
            assert_eq!((o.status, o.error_code), (413, Some("too_large")), "{n} bytes");
            assert_eq!(serde_json::from_slice::<Value>(&o.body).unwrap(), json!({"error": "too_large"}), "{n} bytes");
            assert!(o.outcome.is_none() && o.usage.is_none(), "{n} bytes: no call made, none billed");
        };
        // Near the most: it goes, and the node's measure of it says how much more fits.
        let near = NODE_INVOKE_MAX - 4096;
        let o = call(near);
        assert_eq!((o.status, o.body.as_slice()), (200, &b"ok"[..]));
        let room = NODE_INVOKE_MAX - rx.recv().unwrap();
        let o = call(near + room);
        assert_eq!(o.status, 200);
        assert_eq!(rx.recv().unwrap(), NODE_INVOKE_MAX, "exactly one cell message goes");
        // A byte more, 2 MiB, the tariff's 10 MiB: refused here, none of them at the node.
        for n in [near + room + 1, 2 << 20, limits(Plan::Plus).body_max] {
            refused(&call(n), n);
        }
        let o = call(10);
        assert_eq!(o.status, 200, "the link is as it was");
        assert!(rx.recv().unwrap() < 4096, "the next the node saw is the small one: the refused never went");
        // Above the tariff's limit: its own refusal, the same answer.
        refused(&call(limits(Plan::Plus).body_max + 1), 0);
        drop(gw);
        node.join().unwrap();
        assert!(rx.try_recv().is_err());
    }

    /// In this process a Spark takes the tariff's body (10 MiB): no lower limit for a front.
    #[test]
    fn sparks_in_this_process_have_no_lower_body_limit() {
        let svc = Services {
            kv: Arc::new(backends::MemKv::default()),
            storage: Arc::new(backends::DirStorage { root: std::env::temp_dir().join("spark-gw-too-large-none") }),
            db: Arc::new(backends::MockDb),
            ai: Arc::new(backends::MockAi),
            fetch: fetch::Fetcher::new(fetch::FetchPolicy { allowed_ports: vec![], ..Default::default() }),
            machines: Arc::new(uno_machines::UnoMachines::off()),
            timers: None,
            exit: None,
            space: Arc::new(backends::NoSpace),
        };
        assert_eq!(Gateway::new(svc).node_body_max(), None);
    }

    /// The variables of a Spark are a list of pairs in every invocation (`spark_proto::MAX_PAIRS`).
    #[test]
    fn more_variables_than_a_list_of_pairs_holds_are_refused_at_deploy() {
        let env = |n: usize| (0..n).map(|i| (format!("V{i}"), String::new())).collect::<HashMap<String, String>>();
        assert_eq!(check_env(&env(spark_proto::MAX_PAIRS)), Ok(()));
        let e = check_env(&env(spark_proto::MAX_PAIRS + 1)).unwrap_err();
        assert!(e.contains("257 variables"), "{e}");
    }
}
