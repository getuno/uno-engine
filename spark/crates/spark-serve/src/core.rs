// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The front's logic, free of HTTP plumbing (src/http.rs feeds it whole requests): routing by
//! `Host`, the control API, app invocations through the in-process gateway, the switches.

use crate::access::{Access, TokenEntry};
use crate::builder::{BuildError, BuildRequest, Builder};
use crate::config::{Config, KvMode};
use crate::kv::SnapKv;
use crate::limits::{BURST, Buckets, PerMinute, Slots};
use crate::logs::Logs;
use crate::store::{AppEnv, AppMeta, Lang, SecretRec, Store, Version};
use crate::timers::{self, TimerStore};
use crate::usage::Usage;
use crate::util::now_iso;
use serde_json::{Value, json};
use spark_core::vfs::Bundle;
use spark_gw::backends::{DirStorage, Kv, MockDb};
use spark_gw::exec::{Services, Spark};
use spark_gw::fetch::{FetchPolicy, Fetcher};
use spark_gw::plan::{Plan, limits};
use spark_gw::secrets::{Secret, Secrets};
use spark_gw::{Gateway, HttpIn, HttpOut, InvokeOpts};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// `POST /v1/run`: code in the request body, without a deploy (docs/RUN_INLINE.md).
pub(crate) mod linux;
mod run;
pub use run::code_hash as run_code_hash;
/// The demo key of the uno.place landings (`uno_demo`): the page's example only.
pub(crate) mod demo;

/// A request as the front got it, body read in full.
#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    /// `X-Forwarded-Proto` of the TLS proxy, else `http`.
    pub scheme: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.split('&').filter_map(|p| p.split_once('=').or(Some((p, "")))).find(|(k, _)| *k == name).map(|(_, v)| v)
    }
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(status: u16, v: Value) -> Resp {
        let mut body = serde_json::to_vec_pretty(&v).unwrap();
        body.push(b'\n');
        Resp { status, headers: vec![("Content-Type".into(), "application/json".into()), ("Cache-Control".into(), "no-store".into())], body }
    }
    /// An error of the front: `{"error": code, "message": text}` and `X-Uno-Spark-Error`, like
    /// the gateway's own.
    pub fn error(status: u16, code: &str, message: impl Into<String>) -> Resp {
        let mut r = Resp::json(status, json!({"error": code, "message": message.into()}));
        r.headers.push(("X-Uno-Spark-Error".into(), code.into()));
        r
    }
    pub fn text(status: u16, text: String) -> Resp {
        Resp { status, headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into()), ("Cache-Control".into(), "no-store".into())], body: text.into_bytes() }
    }
    fn retry_after(mut self, s: u64) -> Resp {
        self.headers.push(("Retry-After".into(), s.to_string()));
        self
    }
}

/// What the front sends back: a whole answer, or its head with the body still arriving.
pub struct Answer {
    pub resp: Resp,
    pub stream: Option<Streamed>,
}

impl From<Resp> for Answer {
    fn from(resp: Resp) -> Answer {
        Answer { resp, stream: None }
    }
}

/// A body passed on as it arrives (docs/STREAMING.md), holding its place among the account's streams.
pub struct Streamed {
    pub up: spark_gw::UpStream,
    pub account: u64,
    pub app: String,
    pub _ticket: StreamTicket,
}

/// Streams open now, per account and in all; the ticket gives its place back when dropped.
#[derive(Default)]
pub struct StreamCount {
    per_account: Mutex<HashMap<u64, u32>>,
}

pub struct StreamTicket {
    count: Arc<StreamCount>,
    account: u64,
}

impl StreamCount {
    fn take(self: &Arc<Self>, account: u64, account_max: u32, total_max: u32) -> Result<StreamTicket, &'static str> {
        let mut m = self.per_account.lock().unwrap();
        let total: u32 = m.values().sum();
        if total >= total_max {
            return Err("server");
        }
        let n = m.entry(account).or_default();
        if *n >= account_max {
            return Err("account");
        }
        *n += 1;
        Ok(StreamTicket { count: self.clone(), account })
    }

    pub fn open(&self) -> u32 {
        self.per_account.lock().unwrap().values().sum()
    }
}

impl Drop for StreamTicket {
    fn drop(&mut self) {
        let mut m = self.count.per_account.lock().unwrap();
        if let Some(n) = m.get_mut(&self.account) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.account);
            }
        }
    }
}

pub enum Route {
    Api,
    App(String),
    Other,
}

/// Subdomains no app may take.
pub const RESERVED: &[&str] = &[
    "api", "www", "admin", "app", "apps", "console", "dashboard", "docs", "doc", "mail", "smtp", "imap", "pop", "mx", "status", "static", "cdn", "assets", "auth", "login", "logout", "oauth", "sso", "account", "accounts",
    "billing", "pay", "spark", "sparks", "uno", "root", "ns", "ns1", "ns2", "dns", "ftp", "help", "support", "blog", "dev", "test", "staging", "stage", "prod", "internal", "localhost", "health", "healthz", "metrics",
    "proxy", "gateway", "gw", "kv", "files", "storage", "ai", "db", "admin-api", "security", "abuse", "postmaster", "hostmaster", "webmaster", "wpad", "autodiscover", "autoconfig", "_acme-challenge",
];

/// App names: 3–32 of `a-z 0-9 -`, a letter first, no `-` at the end or twice in a row, not
/// reserved. One DNS label, so `<name>.<domain>` is covered by the wildcard certificate.
pub fn check_name(n: &str) -> Result<(), String> {
    if !(3..=32).contains(&n.len()) {
        return Err("app names are 3 to 32 characters".into());
    }
    if !n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err("app names use only lowercase latin letters, digits and '-'".into());
    }
    if !n.as_bytes()[0].is_ascii_lowercase() || n.ends_with('-') || n.contains("--") {
        return Err("app names start with a letter, do not end with '-' and have no '--'".into());
    }
    if RESERVED.contains(&n) {
        return Err(format!("{n:?} is reserved"));
    }
    Ok(())
}

/// Variable names: what a shell and every SDK accept.
fn valid_var(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 64 && n != "_" && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn valid_host_pattern(h: &str) -> bool {
    let h = h.strip_prefix("*.").unwrap_or(h);
    !h.is_empty() && h.len() <= 253 && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

const SECRETS_MAX: usize = 32;
const SECRET_VALUE_MAX: usize = 4096;
/// Answer when a deploy waits this long for a build slot.
/// How long a deploy waits for a free builder before 503 builder_busy.
pub const BUILD_WAIT: Duration = Duration::from_secs(30);
/// A load that needs a build (see `Core::rebuild`) and found every builder busy.
const BUILDERS_BUSY: &str = "all builders are busy";
/// `Core::adopt_tick`: how long taking over what the cell system held may take in all (the node
/// serves everything it held meanwhile, and hands the usage of the apps not yet taken over only
/// afterwards), and how long it waits for an app that is in a call.
const ADOPT_MAX: Duration = Duration::from_secs(120);
const ADOPT_CALL_WAIT: Duration = Duration::from_secs(5);
/// Host copies are off (`SPARK_FALLBACK_COPIES=0`): the spare cells take apps on a shared runtime
/// only (an engine of its own or wasm has no code for this host).
const SPARE_OWN_ENGINE: &str = "spare cells: only apps on a shared runtime";
/// An app with an engine of its own whose host copy is not on disk yet (`spare_copies_tick` makes
/// it in the background; a call never builds). Passing.
const SPARE_NO_COPY: &str = "spare cells: no host copy of the app yet";
/// The guardian could not be asked to register an app's ceiling (the data link is down, or the
/// system has no guardian): the deploy or load answers 503, like a cell system that is away.
const CEILING_LINK: &str = "ceiling registry: cell system link";

/// The target a stored version was built for (from its signed manifest).
fn built_for(v: &Version) -> Option<String> {
    let m = v.envelope.get(spark_manifest::KEY_ID_LEN + spark_manifest::SIG_LEN..)?;
    spark_manifest::Manifest::decode(m).ok().map(|m| m.target().to_string())
}

/// The Wasmtime a stored version was compiled with (from its signed manifest). Code of another
/// version does not load in this binary's engine, and the cells refuse its manifest: after an
/// engine upgrade (13.12: 49.0.2 -> 50.0.4, GHSA-grwg-pjfq-cww7) every stored app is built again
/// from its source at its first load.
fn built_with(v: &Version) -> Option<String> {
    let m = v.envelope.get(spark_manifest::KEY_ID_LEN + spark_manifest::SIG_LEN..)?;
    spark_manifest::Manifest::decode(m).ok().map(|m| m.wasmtime().to_string())
}

/// `v` was compiled by another Wasmtime than this binary's.
fn other_engine(v: &Version) -> bool {
    built_with(v).as_deref() != Some(spark_manifest::WASMTIME_VERSION)
}

#[derive(Clone)]
struct App {
    meta: AppMeta,
    env: AppEnv,
    /// Why it could not be loaded (it answers 503 until it is deployed again).
    error: Option<String>,
}

impl App {
    /// Code of `POST /v1/run`: not listed, no address, not one of the account's apps.
    fn hidden(&self) -> bool {
        self.meta.run.is_some()
    }

    fn disk_bytes(&self) -> u64 {
        // A shared runtime is stored once for every app (`<state>/code/`), not per app.
        let code = if self.meta.shared_code { 0 } else { self.meta.code_bytes };
        code + self.meta.source_bytes + self.meta.bundle_bytes
    }
}

/// What the last round of [`Core::rewarm_all`] did (`/healthz` `rewarm`).
#[derive(Default)]
struct RewarmStats {
    rounds: u64,
    running: bool,
    /// Apps to bring back, deployed again, asked for at the node's entry (and so taken ahead),
    /// left to a call through this server, failed, over the node's room; how long it took.
    apps: u64,
    loaded: u64,
    asked: u64,
    busy: u64,
    failed: u64,
    over: u64,
    ms: u64,
}

/// Per app: calls hold `calls` shared, so an app is never unloaded under a call; loading,
/// unloading and replacing the version in the gateway take `swap`.
#[derive(Default)]
struct AppLock {
    calls: RwLock<()>,
    swap: Mutex<()>,
}

/// What `Core::timers_due_poll` keeps between asks: the records to tell the node of, and counts.
#[derive(Default)]
struct DuePoll {
    last: Option<Instant>,
    /// (account, app) of records of apps this server has not, for the next ask
    gone: Vec<(u64, String)>,
    asks: u64,
    loaded: u64,
    kept: u64,
    gone_sent: u64,
    errors: u64,
    last_error: Option<String>,
}

pub struct Core {
    pub cfg: Config,
    gw: Gateway,
    kv: Option<Arc<SnapKv>>,
    kv_service: Option<Arc<spark_gw::kv_http::HttpKv>>,
    /// `SPARK_KV_FROM=memory`: the apps' KV moving to the node account by account.
    kv_move: Option<Arc<spark_gw::kv_move::MovingKv>>,
    access: RwLock<Arc<Access>>,
    /// `SPARK_AUTH=uno`: Uno tokens checked at the console (`uno.rs`).
    uno: Option<crate::uno::UnoAuth>,
    apps: RwLock<HashMap<String, App>>,
    /// Names with a deploy or a change of variables under way, and whose: claimed before the
    /// build, so two accounts cannot race for a new name and one app is changed by one request
    /// at a time.
    claims: Mutex<HashMap<String, u64>>,
    /// Apps in the gateway now, their last call and the link generation they were deployed in. An
    /// app is loaded from disk on its first call (~70 MB of compiled code for JS, plus ~25 MB of
    /// files for Python), unloaded when idle for `SPARK_IDLE_UNLOAD_S` or when `SPARK_MAX_LOADED`
    /// others are newer. With a remote cell system an entry of an older generation is not loaded
    /// (the system rebooted and forgot it): its next call deploys it again from disk.
    resident: Mutex<HashMap<String, (Instant, u64)>>,
    /// Remote cell system: what the keeper last saw of the link (connects, and whether the target
    /// it announces is the one the builder compiles for).
    link_seen: Mutex<(u64, Option<String>)>,
    /// The addresses part of the fetch deny list (`FetchPolicy::deny_live`): this server's and
    /// the cell system's, replaced by `refresh_fetch_deny`.
    fetch_live: Arc<RwLock<Vec<spark_gw::fetch::DenyNet>>>,
    /// The data link to the cell system (`SPARK_CELL_DATA`), kept by `link_tick`.
    data_link: Option<Arc<spark_gw::data_link::DataLink>>,
    /// `SPARK_SPACES_FROM_DEPLOY` (GAPS D2): the guardian's internal entry the deploys' declared
    /// spaces are created through (host N's over HTTP, or the node's over the data link).
    spaces_gw: Option<Box<dyn crate::owners::Internal + Send + Sync>>,
    /// `SPARK_SPACE_URL=cell`: the data link's `connects` the apps' ceilings were last registered
    /// for (the guardian forgets them at every new session of the link; DATA_LINK.md §5.2 (6b)).
    ceilings_seen: AtomicU64,
    /// The link generation `rewarm_tick` last saw (`u64::MAX`: none yet), and the stretch of the
    /// link being up it last loaded apps for while calls were on the spare cells.
    rewarm_gen: AtomicU64,
    rewarm_back: Mutex<Option<Instant>>,
    /// `SPARK_REWARM_ALL`: the link's sessions on a new boot (`Gateway::link_boots`) the rounds
    /// of bringing every app back were made for, and what the rounds did.
    rewarm_boots: AtomicU64,
    rewarm_stats: Mutex<RewarmStats>,
    /// `adopt_tick` has taken over what the cell system held when this process started (or there
    /// was nothing to take over).
    adopt_done: AtomicBool,
    /// `cell_stats_tick`: the last counters read, the slow calls by then, the last baseline line.
    cell_stats: Mutex<Option<(Vec<(String, u64)>, u64, Instant)>>,
    locks: Mutex<HashMap<String, Arc<AppLock>>>,
    /// `SPARK_CELL_FALLBACK=local`: cells in this process for while the remote system is away.
    spare: Option<Spare>,
    builder: Box<dyn Builder>,
    store: Store,
    pub usage: Usage,
    pub logs: Logs,
    /// Requests a second per account, the plan's `rps` (token buckets).
    rps: Buckets,
    /// `SPARK_ACCOUNT_RPM`: an optional ceiling of requests a minute per account below the plan's.
    rpm: PerMinute,
    deploys: PerMinute,
    /// New codes built for `POST /v1/run` per account and minute.
    run_builds: PerMinute,
    /// When each code of `POST /v1/run` last ran (ms), for the per-account cache (`run.rs`).
    run_used: Mutex<HashMap<String, u64>>,
    pub calls: Arc<Slots>,
    builds: Arc<Slots>,
    pub draining: AtomicBool,
    started: Instant,
    /// Streamed answers open now (`SPARK_STREAMS_FREE`, `SPARK_STREAMS_PAID`, `SPARK_STREAMS_MAX`).
    pub streams: Arc<StreamCount>,
    /// The accounts' Uno AI keys, from the console's sign-in answers (`ai.rs`).
    pub ai_keys: Arc<crate::ai::AiKeys>,
    /// The accounts' Uno machine keys, the same way (`machines.rs`), and the Uno machines for
    /// `POST /v1/run` with `cmd` and the apps' `env.UNO` (docs/RUN_LINUX.md).
    pub machine_keys: Arc<crate::machines::MachineKeys>,
    machines: Arc<spark_gw::uno_machines::UnoMachines>,
    /// Timers and schedules of apps (`timers.rs`); `None` with `SPARK_TIMERS=off`.
    timers: Option<Arc<TimerStore>>,
    /// Clean exit IP of apps' `fetch` (`exit.rs`); `None` with `SPARK_EXIT_IP` off.
    exit: Option<Arc<spark_gw::exit_ip::ExitIp>>,
    /// Calls by timers under way (`SPARK_TIMERS_PARALLEL`).
    timer_calls: Arc<AtomicUsize>,
    /// Apps whose timers were offered to their node and not taken, with the link session it was in
    /// (`timers_hand_over`: once a session).
    timers_handed: Mutex<HashMap<String, u64>>,
    /// The asks of the node which apps to load before their timers come (`timers_due_poll`).
    due: Mutex<DuePoll>,
    due_running: AtomicBool,
    /// Linux runs waited for now (`SPARK_RUN_LINUX_INFLIGHT`).
    linux_runs: Arc<Slots>,
    /// When the Linux image was last built or installed without success (`linux_image_tick`).
    linux_retry: Mutex<Option<Instant>>,
    /// The landings' demo key (`demo.rs`, `SPARK_DEMO_ACCOUNT`); `None` — off.
    demo: Option<demo::Demo>,
}

/// Spare cells in this process (docs/FAILOVER.md): while the remote cell system has been away
/// for `SPARK_FALLBACK_AFTER_MS`, calls run here — the app's shared runtime compiled for this host
/// and its stored bundle, signed again (no build); back to the cell system once the link has been
/// steady for `SPARK_FALLBACK_BACK_S`. The KV and the apps' state are the gateway's either way.
struct Spare {
    gw: Gateway,
    on: AtomicBool,
    /// The keeper's view: since when the link has been down, or up, without a break.
    down_since: Mutex<Option<Instant>>,
    up_since: Mutex<Option<Instant>>,
    /// When the spare cells last took over (for healthz).
    since: Mutex<Option<Instant>>,
    switches: std::sync::atomic::AtomicU64,
    /// Calls served here while `on` was false: the link was already known to be down (the gap
    /// before `SPARK_FALLBACK_AFTER_MS`, or a cut too short to switch over), and of them the ones
    /// the cell system dropped in the middle of the exchange (made again here: GET/HEAD only).
    gap_calls: AtomicU64,
    gap_retries: AtomicU64,
    /// Apps loaded here and their last call.
    resident: Mutex<HashMap<String, Instant>>,
    /// Host copies on disk (`Store::write_spare`) of apps with an engine of their own, by name:
    /// at most `SPARK_FALLBACK_COPIES` / `SPARK_FALLBACK_COPIES_MB`, the least recently used go.
    copies: Mutex<HashMap<String, HostCopy>>,
    /// Apps whose copy is to be made, in order (`spare_want`; one per `spare_copies_tick`).
    wanted: Mutex<VecDeque<String>>,
    /// Versions whose host build failed for good (`name` → seq): not tried again until the app
    /// is deployed anew.
    failed: Mutex<HashMap<String, u64>>,
    /// A copy is being built now (one at a time).
    copying: AtomicBool,
    copies_built: AtomicU64,
}

/// A host copy of one version on disk: its size, and when it was last put into the spare cells
/// (or made) — the order copies go in when there are too many.
struct HostCopy {
    seq: u64,
    bytes: u64,
    used: Instant,
}

/// Holds a name claim; releases it on drop.
struct Claim<'a> {
    core: &'a Core,
    name: String,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.core.claims.lock().unwrap().remove(&self.name);
    }
}

/// `ai`: Uno AI is set up on this server (`SPARK_AI_URL`); each call pays with the account's key.
/// `space`: a Guardian is set up on this server (`SPARK_SPACE_URL`); the app's ceiling is its
/// deploy's `?ticket=`.
fn spark_of(m: &AppMeta, env: &AppEnv, plan: Plan, ai: bool, space: bool) -> Result<Spark, String> {
    let mut secrets = Secrets::default();
    for (k, s) in &env.secrets {
        secrets.insert(k, Secret { value: s.value.as_bytes().to_vec(), hosts: s.hosts.clone(), readable: s.readable })?;
    }
    Ok(Spark {
        account: m.account,
        name: m.name.clone(),
        plan,
        env: env.vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        secrets,
        // One KV namespace per account (`env.KV`); storage and databases are off in the preview.
        kv: vec!["default".into()],
        dbs: Vec::new(),
        storage: false,
        ai,
        dev_cpu_ms: None,
        dev_cell_mem: None,
        always_on: false,
        dev_idle_ms: None,
        // Code of `POST /v1/run` keeps its `env.KV` in the account's `_run`, apart from its apps.
        kv_space: m.run.as_ref().map(|_| run::KV_SPACE.to_string()),
        exit_ip: env.exit_ip.clone(),
        space_ticket: if space { m.ticket.clone() } else { None },
    })
}

/// Seq of a new version: wall-clock µs, above the current one.
fn next_seq(prev: u64) -> u64 {
    (crate::util::now_ms() * 1000).max(prev + 1)
}

const HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length"];

/// With `SPARK_AUTH=uno` an account number below this is an Uno `users.id`; organisers'
/// `spk_` tokens take numbers from here up, so the two never share apps.
pub const ORGANIZER_ACCOUNTS: u64 = 1 << 32;

const SPARK_TOKEN_HOWTO: &str = "Spark takes an Uno token limited to Spark, not the account key: with the account key call POST https://console.uno.place/api/v1/tokens {\"name\":\"spark\",\"scopes\":[\"spark:read\",\"spark:write\"],\"expires_in_days\":30} and send its \"token\" (uno_…) here";

fn organizer_accounts_apart(a: &Access, uno: bool) -> Result<(), String> {
    match a.accounts().find(|&n| uno && n < ORGANIZER_ACCOUNTS) {
        Some(n) => Err(format!("access file: account {n} is below {ORGANIZER_ACCOUNTS}; with SPARK_AUTH=uno those are Uno accounts — give organisers' tokens account={ORGANIZER_ACCOUNTS} and up")),
        None => Ok(()),
    }
}

/// The cell system's answer says the link went during the call (`remote.rs`: the frame exchange
/// failed, or the link was found down when the call reached it) — not a cell that refused or ran
/// out of memory, which answers `unavailable` too.
fn link_dropped(out: &HttpOut) -> bool {
    out.outcome == Some(spark_proto::Outcome::Unavailable) && out.trap.as_deref().is_some_and(|t| t.starts_with("cell system link"))
}

pub fn hop_by_hop(name: &str) -> bool {
    HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// The `cell stats` line: keys whose value changed since the previous window. Totals as the
/// difference (`cpu_ticks +30`); window maxima (`*_max`: the maximum since the previous Stats
/// read, reset on every read) and `mg_busy_op` (the code of the longest operation in that window)
/// as the value itself (`bk_gap_max =331438`): a difference of two maxima means nothing.
fn cell_stats_changes(before: &[(String, u64)], now: &[(String, u64)]) -> Vec<String> {
    let old: HashMap<&str, u64> = before.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    now.iter()
        .filter_map(|(k, v)| {
            let o = old.get(k.as_str()).copied().unwrap_or(0);
            if o == *v {
                return None;
            }
            Some(if k.ends_with("_max") || k == "mg_busy_op" {
                format!("{k} ={v}")
            } else {
                format!("{k} {}{}", if *v >= o { "+" } else { "-" }, v.abs_diff(o))
            })
        })
        .collect()
}

/// What apps may never fetch besides private ranges: the operator's infrastructure
/// (`SPARK_FETCH_DENY`), this server's own public addresses (an app calling its own front would
/// skip Caddy and loop) and the cell system's host. The first is the environment's for the
/// process's life ([`static_deny_list`]); the addresses are looked up ([`live_deny_list`]) at
/// start and again whenever the cell link reconnects or on SIGHUP (`refresh_fetch_deny`), so a
/// moved front or cell system is covered without a restart or an edit of the environment.
pub fn fetch_deny_list(cfg: &Config) -> Vec<spark_gw::fetch::DenyNet> {
    let mut out = static_deny_list(cfg);
    for n in live_deny_list(cfg.cell.as_deref(), cfg.listen) {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// `SPARK_FETCH_DENY` (the operator's infrastructure; the code names none).
fn static_deny_list(cfg: &Config) -> Vec<spark_gw::fetch::DenyNet> {
    let mut out = FetchPolicy::default().deny;
    for n in &cfg.fetch_deny {
        if !out.contains(n) {
            out.push(*n);
        }
    }
    out
}

/// This server's own public addresses and the cell system's (`SPARK_CELL`), as they resolve now.
pub fn live_deny_list(cell: Option<&str>, listen: std::net::SocketAddr) -> Vec<spark_gw::fetch::DenyNet> {
    use spark_gw::fetch::DenyNet;
    let mut out: Vec<DenyNet> = Vec::new();
    let ips = own_addresses(listen).into_iter().chain(cell.map(cell_host_addresses).unwrap_or_default());
    for ip in ips {
        let n = DenyNet::host(ip);
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// This server's public addresses: the source address of its default routes (a UDP `connect`
/// sends nothing) and the listen address. Private ones are left out (refused anyway).
fn own_addresses(listen: std::net::SocketAddr) -> Vec<std::net::IpAddr> {
    use std::net::UdpSocket;
    let mut out = Vec::new();
    for (bind, probe) in [("0.0.0.0:0", "1.1.1.1:53"), ("[::]:0", "[2606:4700:4700::1111]:53")] {
        let Ok(s) = UdpSocket::bind(bind) else { continue };
        if s.connect(probe).is_ok() {
            if let Ok(a) = s.local_addr() {
                out.push(a.ip());
            }
        }
    }
    out.push(listen.ip());
    out.retain(|ip| spark_gw::fetch::ip_is_public(*ip));
    out.dedup();
    out
}

/// The cell system's addresses from `SPARK_CELL` (`link:HOST:PORT` or `HOST:PORT`).
fn cell_host_addresses(cell: &str) -> Vec<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    let hp = cell.strip_prefix("link:").unwrap_or(cell);
    let Some((host, port)) = hp.rsplit_once(':') else { return Vec::new() };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(port) = port.parse::<u16>() else { return Vec::new() };
    (host, port).to_socket_addrs().map(|a| a.map(|a| a.ip()).filter(|ip| spark_gw::fetch::ip_is_public(*ip)).collect()).unwrap_or_default()
}

impl Core {
    /// Opens the state, loads the access file and lists the apps on disk (each is loaded on its
    /// first call). An app that does not load is kept (its files, its name) and answers 503 until
    /// it is deployed again.
    pub fn new(cfg: Config, builder: Box<dyn Builder>) -> Result<Core, String> {
        let store = Store::open(&cfg.state_dir)?;
        let ai_keys = Arc::new(crate::ai::AiKeys::open(&cfg.state_dir.join("ai")));
        let machine_keys = Arc::new(crate::machines::MachineKeys::open(&cfg.state_dir.join("machines")));
        let timers = match cfg.timers {
            true => Some(Arc::new(TimerStore::open(Some(cfg.state_dir.join("timers.json")), cfg.timers_limits.clone())?)),
            false => None,
        };
        let access = Access::load(&cfg.access_file)?;
        let uno = match &cfg.uno_console {
            Some(url) => {
                let mut console = crate::uno::Console::new(url)?;
                if let Some(f) = &cfg.uno_gateway_token_file {
                    console = console.with_gateway_token_file(f)?;
                }
                Some(crate::uno::UnoAuth::new(Box::new(console)).with_plans_file(cfg.state_dir.join("plans"))?)
            }
            None => None,
        };
        organizer_accounts_apart(&access, uno.is_some())?;
        // The data link to the cell system (SPARK_CELL_DATA): opened by `link_tick` and on first use.
        let data_link = match &cfg.cell_data {
            Some(addr) => Some(spark_gw::data_link::DataLink::new(addr, cfg.repl_local.as_deref()).map_err(|e| format!("SPARK_CELL_DATA={addr}: {e}"))?),
            None => None,
        };
        let mut kv_move = None;
        let (kv, kv_service, kv_dyn): (Option<Arc<SnapKv>>, _, Arc<dyn Kv>) = match cfg.kv {
            // The node's guardian keeps the apps' KV, and what this gateway kept moves there
            // account by account (docs/KV_MIGRATION.md): each account's keys are read and written
            // where they are until its move switches.
            KvMode::Cell if cfg.kv_from_memory => {
                let link = data_link.clone().ok_or("SPARK_KV=cell needs SPARK_CELL_DATA")?;
                let snap = Arc::new(SnapKv::open(Some(&cfg.state_dir.join("kv").join("snapshot")), cfg.kv_total_max)?);
                let node = Arc::new(spark_gw::kv_link::LinkKv::new(link, cfg.kv_timeout));
                let mc = spark_gw::kv_move::MoveConfig { pause_max: cfg.kv_move_pause, ..Default::default() };
                let m = Arc::new(spark_gw::kv_move::MovingKv::new(snap.clone(), node, cfg.kv_move.clone(), mc, Some(&cfg.state_dir.join("kv").join("homes.json")))?);
                kv_move = Some(m.clone());
                (Some(snap), None, m)
            }
            KvMode::Memory => {
                let k = Arc::new(SnapKv::open(Some(&cfg.state_dir.join("kv").join("snapshot")), cfg.kv_total_max)?);
                (Some(k.clone()), None, k)
            }
            KvMode::Service => {
                let c = spark_gw::kv_http::HttpKvConfig { connect: cfg.kv_connect, request: cfg.kv_timeout, ..Default::default() };
                let k = crate::kv::service_kv(cfg.kv_url.as_deref(), &cfg.kv_token_file, c)?;
                (None, Some(k.clone()), k)
            }
            // The node's guardian keeps the apps' KV (GAPS D1): what the node's edge writes, this
            // gateway reads, and back.
            KvMode::Cell => {
                let link = data_link.clone().ok_or("SPARK_KV=cell needs SPARK_CELL_DATA")?;
                (None, None, Arc::new(spark_gw::kv_link::LinkKv::new(link, cfg.kv_timeout)))
            }
        };
        let space_dyn: Arc<dyn spark_gw::backends::Space> = match &cfg.space_url {
            Some(url) if url == "cell" => {
                let link = data_link.clone().ok_or("SPARK_SPACE_URL=cell needs SPARK_CELL_DATA")?;
                Arc::new(spark_gw::data_link::LinkSpace::new(link, cfg.kv_timeout))
            }
            Some(url) => {
                let token = spark_gw::kv_http::token_from_file(&cfg.space_token_file).map_err(|e| format!("SPARK_SPACE_TOKEN_FILE: {e}"))?;
                Arc::new(spark_gw::space_http::HttpSpace::new(url, token, cfg.kv_connect, cfg.kv_timeout).map_err(|e| format!("SPARK_SPACE_URL: {e}"))?)
            }
            None => Arc::new(spark_gw::backends::NoSpace),
        };
        let fetch_live = Arc::new(RwLock::new(live_deny_list(cfg.cell.as_deref(), cfg.listen)));
        if cfg.fetch {
            let list: Vec<String> = fetch_deny_list(&cfg).iter().map(|n| n.to_string()).collect();
            eprintln!("[spark-serve] fetch: apps never reach private ranges nor {}", list.join(", "));
        }
        let policy = || {
            let mut p = FetchPolicy {
                dev_allow: cfg.fetch_dev_allow.clone(),
                allowed_ports: if cfg.fetch { FetchPolicy::default().allowed_ports } else { Vec::new() },
                max_timeout: cfg.fetch_timeout,
                // On the seL4 preview a fetch waits 5 s: say so in the app's log when it runs out.
                timeout_note: cfg.cell.as_deref().is_some_and(|c| c.starts_with("link:")).then(|| " on Uno Spark".to_string()),
                parallel_free: cfg.fetch_parallel_free,
                parallel_paid: cfg.fetch_parallel_paid,
                threads_max: cfg.fetch_threads_max,
                ..FetchPolicy::default()
            };
            p.deny_more(cfg.fetch_deny.iter().copied());
            p.deny_live = fetch_live.clone();
            p
        };
        let ai = || -> Arc<dyn spark_gw::backends::Ai> {
            match &cfg.ai_url {
                Some(base) => {
                    let keys = ai_keys.clone();
                    Arc::new(spark_gw::backends::HttpAi {
                        base: base.clone(),
                        key_for: Box::new(move |account, _| keys.get(account)),
                        default_model: cfg.ai_model.clone(),
                        agent: ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(3)).user_agent("Uno-Spark-Gateway/1").build(),
                    })
                }
                None => Arc::new(spark_gw::backends::MockAi),
            }
        };
        // Uno machines: with `SPARK_UNO_MACHINES` and the console to sign in at (the keys come
        // from its answers); the base is the console unless `SPARK_UNO_MACHINES_URL` says otherwise.
        let machines = {
            use spark_gw::uno_machines::{Access as MAccess, HttpMachinesApi, UnoMachines};
            match (&cfg.uno_machines, cfg.uno_machines_url.as_ref().or(cfg.uno_console.as_ref())) {
                (MAccess::Off, _) | (_, None) => Arc::new(UnoMachines::off()),
                (access, Some(base)) => {
                    let keys = machine_keys.clone();
                    Arc::new(UnoMachines::new(access.clone(), cfg.uno_machines_caps.clone(), Box::new(HttpMachinesApi::new(base, Box::new(move |account| keys.get(account)))?)))
                }
            }
        };
        // Clean exit IP: one guard for the whole front (the spare cells share it), routes from the
        // console or the dev table.
        let exit: Option<Arc<spark_gw::exit_ip::ExitIp>> = {
            use spark_gw::exit_ip::{ExitGuard, ExitIp, ExitRoutes};
            let made: Option<(Arc<dyn ExitRoutes>, Option<spark_gw::exit_ip::ExitAlert>)> = match &cfg.exit_ip {
                crate::config::ExitMode::Off => None,
                crate::config::ExitMode::File(f) => Some((Arc::new(crate::exit::static_routes(f, &cfg.fetch_dev_allow)?), None)),
                crate::config::ExitMode::Console => {
                    let base = cfg.uno_console.as_deref().ok_or("SPARK_EXIT_IP=console needs SPARK_AUTH=uno")?;
                    let token = cfg.uno_gateway_token_file.as_deref().ok_or("SPARK_EXIT_IP=console needs SPARK_UNO_GATEWAY_TOKEN_FILE")?;
                    let src = Arc::new(crate::exit::ConsoleSource::new(base, token)?);
                    let alert = src.alert();
                    struct Shared(Arc<crate::exit::ConsoleSource>);
                    impl crate::exit::RouteSource for Shared {
                        fn ask(&self, a: u64, c: &str) -> Result<(u16, String), String> {
                            self.0.ask(a, c)
                        }
                    }
                    Some((Arc::new(crate::exit::ConsoleRoutes::new(Box::new(Shared(src)))), Some(alert)))
                }
            };
            made.map(|(routes, alert)| {
                eprintln!("[spark-serve] exit ip: on ({:?}); shared address {}/{} requests a day (Free/paid), {} sites in {} s", cfg.exit_ip, cfg.exit_limits.pool_day_free, cfg.exit_limits.pool_day_paid, cfg.exit_limits.fanout_hosts, cfg.exit_limits.fanout_window.as_secs());
                Arc::new(ExitIp { routes, guard: Arc::new(ExitGuard::new(cfg.exit_limits.clone(), alert)) })
            })
        };
        // One set per gateway (the spare cells have their own), over the same KV.
        let services = || Services {
            kv: kv_dyn.clone(),
            // Off for every app (`Spark::storage`, no databases): these only answer if a binding
            // were on, which none is. AI: only with `SPARK_AI_URL` (`Spark::ai`).
            storage: Arc::new(DirStorage { root: cfg.state_dir.join("storage-off") }),
            db: Arc::new(MockDb),
            ai: ai(),
            fetch: Fetcher::new(policy()),
            machines: machines.clone(),
            timers: timers.clone().map(|t| t as Arc<dyn spark_gw::timers::Timers>),
            exit: exit.clone(),
            space: space_dyn.clone(),
        };
        let svc = services();
        let spare = cfg.spare.then(|| {
            let mut gw = Gateway::new(services());
            gw.set_thread_cpu(true);
            gw.set_call_caps(cfg.call_caps());
            gw.set_stream_max(cfg.stream_max);
            Spare {
                gw,
                on: AtomicBool::new(false),
                down_since: Mutex::new(None),
                up_since: Mutex::new(None),
                since: Mutex::new(None),
                switches: Default::default(),
                gap_calls: Default::default(),
                gap_retries: Default::default(),
                resident: Mutex::new(HashMap::new()),
                copies: Mutex::new(HashMap::new()),
                wanted: Mutex::new(VecDeque::new()),
                failed: Mutex::new(HashMap::new()),
                copying: AtomicBool::new(false),
                copies_built: AtomicU64::new(0),
            }
        });
        let mut gw = match &cfg.cell {
            None => {
                let mut gw = Gateway::new(svc);
                gw.set_thread_cpu(true);
                gw
            }
            // Connected (and reconnected) by `link_tick`, from the keeper thread; until then calls
            // answer 503 at once.
            Some(addr) => Gateway::new_remote_background(svc, addr).map_err(|e| format!("SPARK_CELL={addr}: {e}"))?,
        };
        gw.set_call_caps(cfg.call_caps());
        gw.set_stream_max(cfg.stream_max);
        // A node with an entry that keeps every app: this server brings all of them back after
        // its reboot and tells it which (`rewarm_all`); until then its entry answers 503, not 404.
        gw.set_edge_coming(cfg.rewarm_all && cfg.edge_keep_loaded);
        if let Some((cwasm, signed)) = &cfg.fnd_oprun {
            let read = |p: &std::path::PathBuf| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
            match gw.set_oprun_signed(&read(signed)?, &read(cwasm)?) {
                Ok(true) => eprintln!("[spark-serve] fnd-oprun deployed on the cell system: the guardian's custom ops run there"),
                Ok(false) => eprintln!("[spark-serve] fnd-oprun is deployed when the cell system link comes up"),
                Err(e) => return Err(format!("FND_OPRUN_CWASM: {e}")),
            }
        }
        let spaces_gw: Option<Box<dyn crate::owners::Internal + Send + Sync>> = match (cfg.spaces_from_deploy, cfg.space_url.as_deref()) {
            (crate::spaces::Mode::Off, _) | (_, None) => None,
            (_, Some("cell")) => {
                let link = data_link.clone().ok_or("SPARK_SPACE_URL=cell needs SPARK_CELL_DATA")?;
                Some(Box::new(crate::owners::LinkInternal { link, timeout: cfg.kv_timeout.max(Duration::from_secs(5)) }))
            }
            (_, Some(url)) => {
                let token = spark_gw::kv_http::token_from_file(&cfg.space_token_file).map_err(|e| format!("SPARK_SPACE_TOKEN_FILE: {e}"))?;
                Some(Box::new(spark_gw::space_http::HttpSpace::new(url, token, cfg.kv_connect, cfg.kv_timeout.max(Duration::from_secs(5))).map_err(|e| format!("SPARK_SPACE_URL: {e}"))?))
            }
        };
        if spaces_gw.is_some() {
            eprintln!("[spark-serve] spaces from deploys: on ({:?}): a folder's spaces.json creates its spaces", cfg.spaces_from_deploy);
        }
        let core = Core {
            calls: Slots::new(cfg.max_inflight),
            linux_runs: Slots::new(cfg.run_linux_inflight),
            linux_retry: Mutex::new(None),
            demo: cfg.demo.clone().map(|d| {
                eprintln!("[spark-serve] demo key: on, as account {}, {} code(s), from {}; {} a minute and {} a day per address, {} a day in all", d.account, d.code_hashes.len(), d.countries.join(","), d.per_ip_min, d.per_ip_day, d.day_total);
                demo::Demo::new(d)
            }),
            builds: Slots::new(cfg.max_builds),
            logs: Logs::new(cfg.log_lines),
            usage: Usage::new(cfg.state_dir.join("usage")),
            cfg,
            gw,
            kv,
            kv_service,
            kv_move,
            access: RwLock::new(Arc::new(access)),
            uno,
            apps: RwLock::new(HashMap::new()),
            claims: Mutex::new(HashMap::new()),
            resident: Mutex::new(HashMap::new()),
            link_seen: Mutex::new((0, None)),
            fetch_live,
            data_link,
            spaces_gw,
            ceilings_seen: AtomicU64::new(0),
            rewarm_gen: AtomicU64::new(u64::MAX),
            rewarm_back: Mutex::new(None),
            rewarm_boots: AtomicU64::new(0),
            rewarm_stats: Mutex::new(RewarmStats::default()),
            adopt_done: AtomicBool::new(false),
            cell_stats: Mutex::new(None),
            locks: Mutex::new(HashMap::new()),
            spare,
            builder,
            store,
            rps: Buckets::default(),
            rpm: PerMinute::default(),
            deploys: PerMinute::default(),
            run_builds: PerMinute::default(),
            run_used: Mutex::new(HashMap::new()),
            draining: AtomicBool::new(false),
            started: Instant::now(),
            streams: Arc::new(StreamCount::default()),
            ai_keys,
            machine_keys,
            machines,
            timers,
            exit,
            timer_calls: Arc::new(AtomicUsize::new(0)),
            timers_handed: Mutex::new(HashMap::new()),
            due: Mutex::new(DuePoll::default()),
            due_running: AtomicBool::new(false),
        };
        let (found, bad) = core.store.load_all();
        for b in bad {
            eprintln!("[spark-serve] state: {b}");
        }
        // Nothing is loaded now: each app on its first call.
        for (meta, env) in found {
            let name = meta.name.clone();
            core.apps.write().unwrap().insert(name, App { meta, env, error: None });
        }
        core.spare_copies_scan();
        if core.cfg.cell.is_some() {
            // The apps are deployed from this server's own storage: what a node that keeps its
            // deploys held for the process before this one is taken over (`adopt_tick`).
            core.gw.link_adopt();
        }
        if core.cfg.cell.is_some() || core.data_link.is_some() {
            core.link_tick();
        }
        core.linux_image_tick(true);
        Ok(core)
    }

    /// Remote cell system: one turn of keeping the link (the keeper thread, every
    /// `SPARK_LINK_CHECK_MS`): reconnect when down, probe when idle; say when it comes and goes,
    /// and check once per connection that the system runs the target the builder compiles for.
    pub fn link_tick(&self) {
        if let Some(dl) = &self.data_link {
            dl.maintain();
            self.ceilings_tick(dl);
        }
        if self.cfg.cell.is_none() {
            return;
        }
        let up = self.gw.link_maintain();
        if let Some(sp) = &self.spare {
            self.spare_tick(sp, up);
        }
        let Some(st) = self.gw.link_status() else { return };
        if up && st.connects != self.link_seen.lock().unwrap().0 {
            // The system may have come back at another address: it is denied, the old one freed.
            self.refresh_fetch_deny();
        }
        let mut seen = self.link_seen.lock().unwrap();
        if up && st.connects != seen.0 {
            let first = seen.0 == 0;
            seen.0 = st.connects;
            let want = self.want_target();
            let key = self.builder.key_id();
            let trusted = self.gw.cell_sign_keys();
            let check = match self.gw.sign_target() {
                Ok(t) if t == want => match (&key, &trusted) {
                    (Some(k), Some(ks)) if !ks.iter().any(|(id, _)| id == k) => Some(format!(
                        "the cell system does not trust the builder's signing key {k} (it trusts {}): every deploy would be refused; build the image with this key (docs/SEL4_SATURDAY.md §2.1)",
                        ks.iter().map(|(id, t)| if *t { format!("{id} (test)") } else { id.clone() }).collect::<Vec<_>>().join(", ")
                    )),
                    _ => None,
                },
                Ok(t) => {
                    let set = if t == spark_manifest::OWN_TARGET { "host" } else { t.as_str() };
                    Some(format!("the cell system runs {t}, the builder compiles for {want}: every deploy would be refused (set SPARK_CELL_TARGET={set})"))
                }
                Err(e) => Some(e),
            };
            if let Some(e) = &check {
                eprintln!("[spark-serve] CELL SYSTEM MISMATCH: {e}");
            }
            seen.1 = check;
            let keys = trusted.as_ref().map_or("?".to_string(), |ks| ks.iter().map(|(id, t)| if *t { format!("{id} (test)") } else { id.clone() }).collect::<Vec<_>>().join(", "));
            eprintln!(
                "[spark-serve] cell system {} ({}): {}; trusts keys {keys}, builder key {}; link generation {}",
                if first { "connected" } else { "connected again" },
                self.cfg.cell.as_deref().unwrap_or(""),
                st.system,
                key.as_deref().unwrap_or("-"),
                st.generation
            );
            // The Linux image behind `run`: installed now if the system was away at the start.
            drop(seen);
            self.linux_image_tick(true);
            return;
        }
        drop(seen);
        // Not ready (the system away at the start, the spare cells on since; a failed build): tried
        // again, a minute apart at most.
        self.linux_image_tick(false);
    }

    /// Remote cell system that comes back: the apps called last — in the cell system before, or
    /// in the spare cells while it was away — are loaded into it again, `SPARK_REWARM_APPS` at
    /// most, the most recent first. Otherwise each would wait on its first call for the shared
    /// runtime (tens of MiB, ~8 s measured on an x86 server). Done once the link generation changes (a
    /// reboot that dropped deploys), and once per stretch of the link being up while calls are
    /// still on the spare cells (a quarter of `SPARK_FALLBACK_BACK_S` in): there the reboot drops
    /// nothing, the apps were unloaded meanwhile. From its own thread, every few seconds.
    /// The node's own HTTPS entry (docs/EDGE_CELLS.md, limits): what it served into the gateway's
    /// meter, a new grant per account. Nothing when the system has no entry or the link is down.
    /// Its calls go into the gateway's meter, this front's usage file and the apps' logs.
    pub fn edge_tick(&self) {
        if !self.gw.link_up() || self.spare_on().is_some() {
            return;
        }
        let s = match self.gw.edge_sync() {
            Ok(s) => s,
            Err(e) => return eprintln!("[spark-serve] node entry sync: {e}"),
        };
        if s.unknown > 0 {
            eprintln!("[spark-serve] node entry: {} calls of deploys no longer here (not charged)", s.unknown);
        }
        if s.logs_dropped > 0 {
            eprintln!("[spark-serve] node entry: {} requests' log lines did not fit on the node", s.logs_dropped);
        }
        for (app, l) in &s.logs {
            self.logs.edge(app, l);
        }
        // Called at the node's entry: as if called here, so the least recently called is the
        // one unloaded (`SPARK_EDGE_KEEP_LOADED=0`) and the first reloaded after a reboot.
        let used: Vec<(u64, &str)> = s.used.iter().filter(|(_, _, u)| u.calls > 0).map(|(a, n, _)| (*a, n.as_str())).collect();
        self.touch_used(&used);
        for (account, app, u) in &s.used {
            self.usage.record_edge(*account, app, u);
            if u.rate_limited > 0 {
                self.logs.note(app, &format!("{} requests refused at the node: the account's requests a second are used up", u.rate_limited));
            }
            if u.quota > 0 {
                self.logs.note(app, &format!("{} requests refused at the node: the account's calls this month are used up", u.quota));
            }
        }
    }

    /// Apps (account, name) called somewhere else than through this server (the node's entry):
    /// their last call is now, if they are this account's and loaded in this generation.
    fn touch_used(&self, used: &[(u64, &str)]) {
        if used.is_empty() {
            return;
        }
        let ours: Vec<&str> = {
            let apps = self.apps.read().unwrap();
            used.iter().filter(|(account, name)| apps.get(*name).is_some_and(|a| a.meta.account == *account)).map(|(_, n)| *n).collect()
        };
        let now_gen = self.gw.link_generation();
        let now = Instant::now();
        let mut res = self.resident.lock().unwrap();
        for name in ours {
            if let Some((t, _)) = res.get_mut(name).filter(|(_, g)| *g == now_gen) {
                *t = now;
            }
        }
    }

    /// The remote cell system's counters and the link's (empty for the in-process cell): what
    /// `cell_stats_tick` logs, for a check that reads them (servecheck's stand steps).
    pub fn cell_stats(&self) -> Vec<(String, u64)> {
        self.gw.cell_stats()
    }

    /// Stand checks only (the `dev-builder` feature, never in a production build): account
    /// `account`'s rate at the node's entry is `rps` instead of its plan's, from the next grant on
    /// (`edge_tick`). servecheck's load part (B4) measures the node, not the tariff's 429.
    #[cfg(feature = "dev-builder")]
    pub fn set_dev_edge_rps(&self, account: u64, rps: u32) {
        self.gw.set_dev_edge_rps(account, rps)
    }

    /// The seL4 node's own certificate (`SPARK_ACME_*`): renewed from the CA when due.
    pub fn node_cert_tick(&self, nc: &crate::node_cert::NodeCert) {
        if self.gw.link_up() && self.spare_on().is_none() {
            nc.tick(&self.gw);
        }
    }

    /// ... and at once when the node says a request by itself (`SPARK_ACME_NODE_CSR`, `NodeCsr`).
    pub fn node_cert_said(&self, nc: &crate::node_cert::NodeCert) {
        if self.gw.link_up() && self.spare_on().is_none() {
            nc.said_tick(&self.gw);
        }
    }

    /// Reads the remote cell system's counters (one Stats exchange on the link) and logs what changed
    /// since the last read when a slow call came in between, or every 5 minutes: which of the
    /// manager's jobs (faults, mapping, frame audits, ticks) goes with the slow calls.
    pub fn cell_stats_tick(&self) {
        if self.cfg.cell.is_none() || !self.gw.link_up() || self.spare_on().is_some() {
            *self.cell_stats.lock().unwrap() = None;
            return;
        }
        let now = self.gw.cell_stats();
        if now.is_empty() {
            return;
        }
        let slow = spark_gw::remote::slow_calls();
        let mut last = self.cell_stats.lock().unwrap();
        let Some((before, slow_before, baseline_at)) = last.take() else {
            *last = Some((now, slow, Instant::now()));
            return;
        };
        let baseline = baseline_at.elapsed() >= Duration::from_secs(300);
        if slow > slow_before || baseline {
            let changed = cell_stats_changes(&before, &now);
            eprintln!(
                "[spark-serve] cell stats over {} s ({} slow calls{}): {}",
                self.cfg.cell_stats_every.as_secs(),
                slow - slow_before,
                if baseline { ", baseline" } else { "" },
                changed.join(", ")
            );
        }
        *last = Some((now, slow, if baseline { Instant::now() } else { baseline_at }));
    }

    ///
    /// A node with its own entry that keeps every app (`node_keeps`, `SPARK_REWARM_ALL`): every
    /// app of this server, not `SPARK_REWARM_APPS` of them — [`Core::rewarm_all`]; after every
    /// session on a new boot of the node (this server's first one too, once `adopt_tick` is
    /// done): what the node does not hold by then — even with no deploy dropped here, the node's
    /// entry is told the list.
    pub fn rewarm_tick(&self) {
        let max = self.cfg.rewarm_apps;
        if self.cfg.cell.is_none() || !self.gw.link_up() || self.link_seen.lock().unwrap().1.is_some() {
            return;
        }
        let all = self.cfg.rewarm_all && self.node_keeps();
        if max == 0 && !all {
            return;
        }
        let now_gen = self.gw.link_generation();
        let last = self.rewarm_gen.swap(now_gen, Ordering::AcqRel);
        let on_spare = self.spare_on().is_some();
        let back = self.spare_on().and_then(|sp| *sp.up_since.lock().unwrap()).filter(|t| t.elapsed() >= self.cfg.spare_back / 4);
        let back_due = back.is_some_and(|t| self.rewarm_back.lock().unwrap().replace(t) != Some(t));
        if all {
            let boots = self.gw.link_boots();
            let boot_due = self.adopt_done.load(Ordering::Acquire) && self.rewarm_boots.swap(boots, Ordering::AcqRel) != boots;
            if back_due || boot_due || (last != now_gen && last != u64::MAX) {
                self.rewarm_all(now_gen, on_spare);
            }
            return;
        }
        if !back_due && (last == now_gen || last == u64::MAX) {
            return;
        }
        let mut hot: Vec<(Instant, String)> = Vec::new();
        let mut warm: Vec<String> = Vec::new();
        for (n, (t, g)) in self.resident.lock().unwrap().iter() {
            if *g == now_gen {
                warm.push(n.clone());
            } else {
                hot.push((*t, n.clone()));
            }
        }
        if let Some(sp) = &self.spare {
            hot.extend(sp.resident.lock().unwrap().iter().map(|(n, t)| (*t, n.clone())));
        }
        hot.sort_by(|a, b| b.0.cmp(&a.0));
        let mut names: Vec<String> = Vec::new();
        for (_, n) in hot {
            if names.len() == max {
                break;
            }
            if !names.contains(&n) && !warm.contains(&n) {
                names.push(n);
            }
        }
        if names.is_empty() {
            return;
        }
        let t = Instant::now();
        let mut loaded = 0;
        for name in &names {
            if self.gw.link_generation() != now_gen || !self.gw.link_up() {
                break;
            }
            let lock = self.lock_of(name);
            // On the spare cells its calls do not touch the cell system: it loads beside them.
            // Otherwise an app busy with a call is left to its next call.
            let _excl = if on_spare {
                None
            } else {
                let Ok(g) = lock.calls.try_write() else { continue };
                Some(g)
            };
            match self.load(name) {
                Ok(()) => loaded += 1,
                Err(e) => eprintln!("[spark-serve] app {name} not loaded into the cell system ahead of its calls: {e}"),
            }
        }
        eprintln!(
            "[spark-serve] cell system back{}: {loaded} of {} recently called apps loaded into it in {} ms",
            if on_spare { " (calls still on the spare cells)" } else { " after a reboot" },
            names.len(),
            t.elapsed().as_millis()
        );
    }

    /// Every app of this server back on a node with its own entry (`rewarm_tick`): after the
    /// node's reboot it holds none of them, and its entry — the clients' way in — would answer 404
    /// `not_found` for each until called through this server, which may never happen. The order:
    /// the apps called most recently first (here or at its entry), then the rest by name; an app
    /// asked for at the node's entry meanwhile goes ahead of the queue (`EdgeComingAsk`, once a
    /// second). `SPARK_REWARM_PARALLEL` deploys at once, `SPARK_REWARM_MIB_S` of artifacts a
    /// second at most. The node is told the list first (`caps=coming`, docs/CONTROL_CHANNEL.md
    /// §12): until an app is back its entry answers 503 `unavailable` with `Retry-After`. Past the
    /// node's room for deploys (`MAX_DEPLOYS`, 4096) the least recently called stay off it — said
    /// in the log and `/healthz` (`rewarm.over`) — and their requests there get 503 too, not 404.
    /// An app in a call through this server is left to that call.
    fn rewarm_all(&self, now_gen: u64, on_spare: bool) {
        let t = Instant::now();
        let mut recent: Vec<(Instant, String)> = Vec::new();
        let mut here: HashSet<String> = HashSet::new();
        for (n, (at, g)) in self.resident.lock().unwrap().iter() {
            if *g == now_gen {
                here.insert(n.clone());
            } else {
                recent.push((*at, n.clone()));
            }
        }
        if let Some(sp) = &self.spare {
            recent.extend(sp.resident.lock().unwrap().iter().map(|(n, at)| (*at, n.clone())));
        }
        recent.sort_by(|a, b| b.0.cmp(&a.0));
        let (mut queue, mut bytes): (Vec<String>, HashMap<String, u64>) = (Vec::new(), HashMap::new());
        {
            let apps = self.apps.read().unwrap();
            let wanted = |n: &String| !here.contains(n) && apps.get(n).is_some_and(|a| a.error.is_none());
            for (_, n) in &recent {
                if wanted(n) && !bytes.contains_key(n) {
                    queue.push(n.clone());
                    bytes.insert(n.clone(), 0);
                }
            }
            let mut rest: Vec<&String> = apps.keys().filter(|n| wanted(n) && !bytes.contains_key(*n)).collect();
            rest.sort();
            queue.extend(rest.into_iter().cloned());
            for n in &queue {
                // What goes over the link for it: its own code (a shared runtime goes once) and bundle.
                let m = &apps[n].meta;
                bytes.insert(n.clone(), if m.shared_code { 0 } else { m.code_bytes } + m.bundle_bytes);
            }
        }
        let total = queue.len();
        let at_start = self.rewarm_stats.lock().unwrap().rounds == 0 && self.gw.link_boots() <= 1;
        // Asked for at the node's entry since its boot (503 meanwhile): ahead of the rest, room or not.
        let mut asked_first = 0;
        let room = match self.gw.edge_coming_ask() {
            Ok(Some((asked, _, room))) => {
                for n in asked.iter().rev() {
                    if let Some(i) = queue.iter().position(|x| x == n) {
                        let n = queue.remove(i);
                        queue.insert(0, n);
                        asked_first += 1;
                    }
                }
                Some(room as usize)
            }
            _ => None,
        };
        let over: Vec<String> = match room {
            Some(r) if queue.len() > r => queue.split_off(r),
            _ => Vec::new(),
        };
        // The node's entry: 503 for these until each is back (and for those over its room).
        let told = self.gw.edge_coming(true, false, &[&queue[..], &over[..]].concat());
        if let Err(e) = &told {
            eprintln!("[spark-serve] cell system: the list of apps coming back did not reach it: {e}");
        }
        {
            let mut st = self.rewarm_stats.lock().unwrap();
            st.rounds += 1;
            st.running = true;
            st.apps = total as u64;
            st.over = over.len() as u64;
            (st.loaded, st.failed, st.asked, st.busy, st.ms) = (0, 0, 0, 0, 0);
        }
        if !over.is_empty() {
            eprintln!(
                "[spark-serve] cell system: {} apps do not fit on it (room for {} more deploys): {}{} — their requests at its entry get 503 until there is room",
                over.len(),
                room.unwrap_or(0),
                over.iter().take(20).cloned().collect::<Vec<_>>().join(", "),
                if over.len() > 20 { ", …" } else { "" }
            );
        }
        let rate = self.cfg.rewarm_mib_s << 20;
        let queue = Mutex::new(VecDeque::from(queue));
        let sent = Mutex::new(0u64);
        let failed: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let (loaded, busy, asked) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        let workers = AtomicU64::new(self.cfg.rewarm_parallel as u64);
        let same_link = || self.gw.link_generation() == now_gen && self.gw.link_up();
        std::thread::scope(|s| {
            for _ in 0..self.cfg.rewarm_parallel {
                s.spawn(|| {
                    while same_link() {
                        let Some(name) = queue.lock().unwrap().pop_front() else { break };
                        if rate > 0 {
                            // Paced: this app's bytes start when those before it are through.
                            let due = {
                                let mut b = sent.lock().unwrap();
                                let due = t + Duration::from_secs_f64(*b as f64 / rate as f64);
                                *b += bytes.get(&name).copied().unwrap_or(0);
                                due
                            };
                            std::thread::sleep(due.saturating_duration_since(Instant::now()));
                        }
                        let lock = self.lock_of(&name);
                        // On the spare cells its calls do not touch the cell system: it loads beside them.
                        let _excl = if on_spare {
                            None
                        } else {
                            let Ok(g) = lock.calls.try_write() else {
                                busy.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            Some(g)
                        };
                        match self.load(&name) {
                            Ok(()) => {
                                loaded.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                eprintln!("[spark-serve] app {name} not deployed to the cell system again: {e}");
                                failed.lock().unwrap().push(name);
                            }
                        }
                    }
                    workers.fetch_sub(1, Ordering::AcqRel);
                });
            }
            // The apps asked for at the node's entry go ahead of the rest.
            s.spawn(|| {
                let mut at = Instant::now();
                while workers.load(Ordering::Acquire) > 0 && same_link() {
                    std::thread::sleep(Duration::from_millis(50));
                    if at.elapsed() < Duration::from_secs(1) {
                        continue;
                    }
                    at = Instant::now();
                    let Ok(Some((names, _, _))) = self.gw.edge_coming_ask() else { continue };
                    let mut q = queue.lock().unwrap();
                    for n in names.iter().rev() {
                        if let Some(i) = q.iter().position(|x| x == n) {
                            let n = q.remove(i).unwrap();
                            q.push_front(n);
                            asked.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        });
        let mut left = failed.into_inner().unwrap();
        left.extend(over.iter().cloned());
        let cut = !same_link();
        if !cut && told.is_ok() {
            // The list is what is still not there: the failed ones and those over the room.
            let _ = self.gw.edge_coming(true, false, &left);
        }
        let (loaded, busy, asked) = (loaded.into_inner(), busy.into_inner(), asked_first + asked.into_inner());
        let ms = t.elapsed().as_millis() as u64;
        {
            let mut st = self.rewarm_stats.lock().unwrap();
            st.running = false;
            (st.loaded, st.failed, st.asked, st.busy, st.ms) = (loaded, (left.len() - over.len()) as u64, asked, busy, ms);
        }
        if total == 0 && left.is_empty() {
            return;
        }
        eprintln!(
            "[spark-serve] cell system {}: {loaded} of {total} apps deployed to it again in {ms} ms ({asked} asked for at its entry ahead of the rest, {busy} left to their calls, {} failed, {} over its room){}",
            if at_start { "at this server's start" } else if on_spare { "back (calls still on the spare cells)" } else { "back after a reboot" },
            left.len() - over.len(),
            over.len(),
            if cut { "; the link went on the way, the next session goes on" } else { "" }
        );
    }

    /// Once in the life of this process, on a cell system that keeps what it holds from session
    /// to session (`caps=keep`, docs/CONTROL_CHANNEL.md §7): this server has just started and has
    /// no app loaded, while the node goes on serving the apps the process before this one
    /// deployed. Each of them that is still an app here is loaded from this server's storage —
    /// unchanged it stays at the node as it is, with its warm cells, and is never away from the
    /// node's own entry; a changed one is replaced — and then the node is told to drop the rest
    /// (apps deleted meanwhile). Without this a restart of this server emptied the node: its
    /// entry answered 404 for every app until that app was next called through this server.
    ///
    /// Nothing happens on a node that does not keep (it started the session with nothing) or
    /// with `SPARK_LINK_KEEP=0`. A link that goes on the way: the next session, from the start.
    pub fn adopt_tick(&self) {
        if self.cfg.cell.is_none() || self.adopt_done.load(Ordering::Acquire) || !self.gw.link_up() {
            return;
        }
        let checked = self.gw.link_status().is_some_and(|st| st.connects == self.link_seen.lock().unwrap().0);
        if !checked {
            return; // `link_tick` has not looked at this connection's system yet
        }
        let Some(held) = self.gw.link_held() else {
            if self.gw.link_adopted() {
                self.adopt_done.store(true, Ordering::Release);
            }
            return;
        };
        let t = Instant::now();
        let (mut loaded, mut mine) = (0, 0);
        // A system that would refuse what the builder makes gets no deploy (`load`): the take-over
        // ends with nothing named, as that system's sessions always began.
        let refused = self.link_seen.lock().unwrap().1.is_some();
        for (account, name) in held.iter().filter(|_| !refused) {
            if !self.gw.link_up() {
                return;
            }
            if t.elapsed() >= ADOPT_MAX {
                eprintln!("[spark-serve] cell system: taking over its apps took {} s; the rest are loaded on their next call", ADOPT_MAX.as_secs());
                break;
            }
            if !self.apps.read().unwrap().get(name).is_some_and(|a| a.meta.account == *account) {
                continue; // deleted here, or another account's by now: the node drops it
            }
            mine += 1;
            let lock = self.lock_of(name);
            // An app in a call is in the gateway already, or is being loaded for that call.
            let by = Instant::now() + ADOPT_CALL_WAIT;
            let excl = loop {
                match lock.calls.try_write() {
                    Ok(g) => break Some(g),
                    Err(_) if self.is_resident(name) || Instant::now() >= by => break None,
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            };
            if excl.is_none() {
                loaded += self.is_resident(name) as usize;
                continue;
            }
            match self.load(name) {
                Ok(()) => loaded += 1,
                Err(e) => eprintln!("[spark-serve] app {name} is at the cell system but could not be deployed again: {e}"),
            }
        }
        if self.gw.link_adopted() {
            self.adopt_done.store(true, Ordering::Release);
            if !held.is_empty() {
                eprintln!(
                    "[spark-serve] cell system kept its apps while this server restarted: of {} it held, {mine} are apps here and {loaded} of them are deployed again ({} ms); the rest it dropped",
                    held.len(),
                    t.elapsed().as_millis()
                );
            }
        }
    }

    /// The target the builder compiles for: the cells the apps run in now.
    fn want_target(&self) -> String {
        self.cfg.cell_target.clone().unwrap_or_else(|| spark_manifest::OWN_TARGET.to_string())
    }

    /// Build a stored app again from its source for `want` (the version on disk is for `have`).
    /// Called by `load` with the app's locks held; the new version is written but not yet current.
    fn rebuild(&self, m: &AppMeta, have: &str, want: &str) -> Result<(AppMeta, Version), String> {
        let name = m.name.as_str();
        let source = self.store.read_source(name, m.seq, m.lang)?;
        let Some(slot) = self.builds.take(BUILD_WAIT) else { return Err(BUILDERS_BUSY.into()) };
        let seq = next_seq(m.seq);
        let t = Instant::now();
        let built = self.builder.build(&BuildRequest { account: m.account, app: name, seq, lang: m.lang, source: &source, entry: m.entry.as_deref() });
        drop(slot);
        let built = match built {
            Ok(b) => b,
            Err(BuildError::Busy(_)) => return Err(BUILDERS_BUSY.into()),
            Err(BuildError::User(e) | BuildError::Unsupported(e) | BuildError::Internal(e) | BuildError::Heavy(e)) => {
                eprintln!("[spark-serve] rebuild of {name} for {want}: {e}");
                return Err(format!("could not build it again for the new app servers: {e}; deploy it again"));
            }
        };
        let shared = built.shared_code;
        let v = Version { envelope: built.envelope, cwasm: built.cwasm, bundle: built.bundle };
        self.store.write_version(name, seq, m.lang, &source, &v, shared)?;
        let mut meta = m.clone();
        meta.seq = seq;
        meta.shared_code = shared;
        meta.own_engine = built.own_engine;
        meta.code_bytes = v.cwasm.len() as u64;
        meta.bundle_bytes = v.bundle.as_ref().map_or(0, |b| b.len() as u64);
        let ms = t.elapsed().as_millis();
        eprintln!("[spark-serve] app {name} rebuilt from its source for {want} (was {have}) in {ms} ms");
        self.logs.note(name, &format!("built again for the app servers now in use ({want}) in {ms} ms"));
        Ok((meta, v))
    }

    /// Remote cell system: calls cannot reach it now (they get 503 `unavailable` at once).
    fn cells_down(&self) -> bool {
        self.cfg.cell.is_some() && !self.gw.link_up()
    }

    /// The spare cells take over after the link has been down `spare_after`, and hand back after
    /// it has been up `spare_back` without a break.
    fn spare_tick(&self, sp: &Spare, up: bool) {
        let now = Instant::now();
        if up {
            *sp.down_since.lock().unwrap() = None;
            let since = *sp.up_since.lock().unwrap().get_or_insert(now);
            if sp.on.load(Ordering::SeqCst) && now.duration_since(since) >= self.cfg.spare_back {
                sp.on.store(false, Ordering::SeqCst);
                eprintln!("[spark-serve] cell system steady for {} s: calls go to it again (spare cells off)", self.cfg.spare_back.as_secs());
            }
        } else {
            *sp.up_since.lock().unwrap() = None;
            let since = *sp.down_since.lock().unwrap().get_or_insert(now);
            if !sp.on.load(Ordering::SeqCst) && now.duration_since(since) >= self.cfg.spare_after {
                sp.on.store(true, Ordering::SeqCst);
                sp.switches.fetch_add(1, Ordering::SeqCst);
                *sp.since.lock().unwrap() = Some(now);
                eprintln!("[spark-serve] cell system away for {} ms: calls run on this server's spare cells", now.duration_since(since).as_millis());
            }
        }
    }

    /// The spare cells, if calls run there now.
    fn spare_on(&self) -> Option<&Spare> {
        self.spare.as_ref().filter(|sp| sp.on.load(Ordering::SeqCst))
    }

    /// Where a call runs now: the spare cells when they have taken over (`gap` false), or — the
    /// link already known to be down (`link_up()` false: a cut the keeper or a call found) while
    /// the `SPARK_FALLBACK_AFTER_MS` gap runs, or a cut too short to switch — the spare cells too,
    /// for this call alone (`gap` true): a call that would get 503 otherwise, with cells that can
    /// serve it right here. `None`: the cell system (or no spare cells). The gap calls do not
    /// switch `on`, write no journal line and leave the link's generation alone: a short cut does
    /// not stir the cell system; `spare_tick` alone decides the switch and the way back.
    fn spare_for_call(&self) -> Option<(&Spare, bool)> {
        let sp = self.spare.as_ref()?;
        if sp.on.load(Ordering::SeqCst) {
            return Some((sp, false));
        }
        self.cells_down().then_some((sp, true))
    }

    /// Make sure `name` runs in the spare cells and hold its `calls` lock for a call; the caller
    /// holds no lock of the app. `Err`: the answer for the caller (counted as rejected).
    fn enter_spare<'a>(&self, sp: &Spare, lock: &'a AppLock, name: &str, account: u64, usage: &str) -> Result<std::sync::RwLockReadGuard<'a, ()>, Resp> {
        loop {
            let g = lock.calls.read().unwrap();
            if let Some(t) = sp.resident.lock().unwrap().get_mut(name) {
                *t = Instant::now();
                return Ok(g);
            }
            drop(g);
            let _excl = lock.calls.write().unwrap();
            if let Err(e) = self.load_spare(sp, name) {
                // The app stays as it is: it runs again when the cell system is back.
                eprintln!("[spark-serve] app {name} (account {account}) not on the spare cells: {e}");
                self.usage.reject(account, usage);
                return Err(self.cells_unavailable(Some(&e)));
            }
        }
    }

    /// Make sure `name` runs in the cell system (loaded in the current link generation) and hold
    /// its `calls` lock for a call. `Err`: the answer for the caller (counted as rejected).
    fn enter_cells<'a>(&self, lock: &'a AppLock, name: &str, account: u64, usage: &str) -> Result<std::sync::RwLockReadGuard<'a, ()>, Resp> {
        loop {
            let g = lock.calls.read().unwrap();
            let now_gen = self.gw.link_generation();
            if let Some((t, _)) = self.resident.lock().unwrap().get_mut(name).filter(|(_, g)| *g == now_gen) {
                *t = Instant::now();
                return Ok(g);
            }
            drop(g);
            let _excl = lock.calls.write().unwrap();
            if let Err(e) = self.load(name) {
                if self.transient(&e) {
                    // The cell system is away or full: the app is fine, the next call tries again.
                    eprintln!("[spark-serve] app {name} (account {account}) not loaded now: {e}");
                    self.usage.reject(account, usage);
                    return Err(self.cells_unavailable(Some(&e)));
                }
                eprintln!("[spark-serve] app {name} (account {account}) did not load: {e}");
                self.logs.note(name, &format!("did not load: {e}; deploy it again"));
                if let Some(a) = self.apps.write().unwrap().get_mut(name) {
                    a.error = Some(e);
                }
                self.usage.reject(account, usage);
                return Err(Resp::error(503, "unavailable", "this app did not start; its owner should deploy it again"));
            }
        }
    }

    /// Put an app into the spare cells (the caller holds its `swap` lock). On a shared runtime:
    /// its stored version's bundle on the runtime's host twin, signed again. With an engine of its
    /// own (wasm; JS/Python too large for a shared runtime): the stored version runs on the cells'
    /// CPU only, so its host copy from disk (`spare_copies_tick` made it in the background); none
    /// there yet → a passing refusal (the call answers 503), and the copy is asked for.
    fn activate_spare(&self, sp: &Spare, m: &AppMeta, env: &AppEnv, v: &Version) -> Result<(), String> {
        let mut spark = spark_of(m, env, self.plan_of(m.account, &self.access()), self.cfg.ai_url.is_some(), self.cfg.space_url.is_some())?;
        if linux::is_linux_app(m) {
            linux::tune(&mut spark, &self.cfg);
        }
        if m.shared_code {
            let Some(blob) = &v.bundle else { return Err("spare cells: the version has no bundle".into()) };
            let (envelope, code) = self.builder.sign_host(m.account, &m.name, m.seq, m.lang, blob).map_err(|e| format!("spare cells: {e}"))?;
            sp.gw.undeploy(&m.name);
            sp.gw.deploy_signed(spark, &envelope, (*code).as_ref(), crate::store::bundle_from_blob(blob)?)?;
        } else {
            if self.cfg.spare_copies == 0 {
                return Err(SPARE_OWN_ENGINE.into());
            }
            if !sp.copies.lock().unwrap().get(&m.name).is_some_and(|c| c.seq == m.seq) {
                self.spare_want(sp, &m.name);
                return Err(SPARE_NO_COPY.into());
            }
            let copy = match self.store.read_spare(&m.name, m.seq) {
                Ok(c) => c,
                Err(e) => {
                    self.spare_copy_drop(&m.name);
                    self.spare_want(sp, &m.name);
                    return Err(format!("{SPARE_NO_COPY} ({e})"));
                }
            };
            let bundle = match &copy.bundle {
                Some(b) => crate::store::bundle_from_blob(b)?,
                None => Bundle::empty(),
            };
            sp.gw.undeploy(&m.name);
            // The cells check the copy as any artifact: the manifest's signature (the builder's
            // key, this host as the target), the hashes of the code and the bundle.
            if let Err(e) = sp.gw.deploy_signed(spark, &copy.envelope, &copy.cwasm, bundle) {
                self.spare_copy_drop(&m.name);
                self.spare_want(sp, &m.name);
                return Err(format!("{SPARE_NO_COPY} (the copy on disk was refused and goes: {e})"));
            }
            if let Some(c) = sp.copies.lock().unwrap().get_mut(&m.name) {
                c.used = Instant::now();
            }
        }
        sp.resident.lock().unwrap().insert(m.name.clone(), Instant::now());
        Ok(())
    }

    /// The spare cells, if they are set up and keep host copies (`SPARK_FALLBACK_COPIES` > 0).
    fn spare_copies_on(&self) -> Option<&Spare> {
        self.spare.as_ref().filter(|_| self.cfg.spare_copies > 0)
    }

    /// Ask for the host copy of `name` (made by `spare_copies_tick`), unless it has one for its
    /// current version, is on a shared runtime, or its build failed for good.
    fn spare_want(&self, sp: &Spare, name: &str) {
        let Some(app) = self.apps.read().unwrap().get(name).cloned() else { return };
        if app.meta.shared_code || app.hidden() && !linux::is_linux_app(&app.meta) {
            return;
        }
        if sp.copies.lock().unwrap().get(name).is_some_and(|c| c.seq == app.meta.seq) || sp.failed.lock().unwrap().get(name) == Some(&app.meta.seq) {
            return;
        }
        let mut w = sp.wanted.lock().unwrap();
        if !w.iter().any(|n| n == name) {
            w.push_back(name.to_string());
        }
    }

    /// The host copy of `name` goes (from the index and the disk): the app was deployed anew,
    /// deleted, or there are too many copies.
    fn spare_copy_drop(&self, name: &str) {
        if let Some(sp) = &self.spare {
            sp.copies.lock().unwrap().remove(name);
        }
        self.store.drop_spare(name);
    }

    /// At start: the host copies on disk that still match their app's version are taken as they
    /// are (nothing compiled; the cells check them when they are used), the others go; the apps
    /// with an engine of their own and no copy are queued, the most recently deployed first, as
    /// many as there is room for (the rest at their first call).
    fn spare_copies_scan(&self) {
        let Some(sp) = self.spare_copies_on() else { return };
        let apps = self.apps.read().unwrap();
        let mut copies = sp.copies.lock().unwrap();
        let mut bytes = 0;
        for (name, seq, size, age) in self.store.list_spare() {
            match apps.get(&name) {
                Some(a) if a.meta.seq == seq && !a.meta.shared_code => {
                    bytes += size;
                    copies.insert(name, HostCopy { seq, bytes: size, used: Instant::now().checked_sub(age).unwrap_or_else(Instant::now) });
                }
                _ => self.store.drop_spare(&name),
            }
        }
        let mut want: Vec<(&str, &str)> = apps.values().filter(|a| !a.meta.shared_code && !a.hidden() && !copies.contains_key(&a.meta.name)).map(|a| (a.meta.updated.as_str(), a.meta.name.as_str())).collect();
        want.sort_by(|a, b| b.0.cmp(a.0));
        let room = self.cfg.spare_copies.saturating_sub(copies.len());
        let mut w = sp.wanted.lock().unwrap();
        w.extend(want.into_iter().take(room).map(|(_, n)| n.to_string()));
        if !copies.is_empty() || !w.is_empty() {
            eprintln!("[spark-serve] spare cells: {} host copies on disk ({} MB), {} to make in the background", copies.len(), bytes >> 20, w.len());
        }
    }

    /// Build the host copy of the current version of `m` from its stored source (`source` if the
    /// caller has it) and keep it on disk. The caller holds a build slot. Minutes for a JS or
    /// Python app with an engine of its own (its toolchain runs again, under the builder's
    /// limits), seconds for wasm.
    fn spare_copy_build(&self, sp: &Spare, m: &AppMeta, source: Option<&[u8]>) -> Result<Duration, String> {
        let name = m.name.as_str();
        let owned;
        let source = match source {
            Some(s) => s,
            None => {
                owned = self.store.read_source(name, m.seq, m.lang)?;
                &owned
            }
        };
        let t = Instant::now();
        let req = BuildRequest { account: m.account, app: name, seq: m.seq, lang: m.lang, source, entry: m.entry.as_deref() };
        let built = self.builder.build_host(&req).map_err(|e| match e {
            BuildError::Busy(_) => BUILDERS_BUSY.to_string(),
            BuildError::Internal(e) => format!("build for this host: {e}"),
            BuildError::User(e) | BuildError::Unsupported(e) | BuildError::Heavy(e) => format!("build for this host refused: {e}"),
        })?;
        let v = Version { envelope: built.envelope, cwasm: built.cwasm, bundle: built.bundle };
        // What goes into the spare cells is for this host and nothing else.
        match built_for(&v) {
            Some(t) if t == spark_manifest::OWN_TARGET => {}
            t => return Err(format!("build for this host: the builder made a copy for {} instead", t.as_deref().unwrap_or("?"))),
        }
        let bytes = self.store.write_spare(name, m.seq, &v)?;
        sp.copies.lock().unwrap().insert(name.to_string(), HostCopy { seq: m.seq, bytes, used: Instant::now() });
        sp.failed.lock().unwrap().remove(name);
        sp.copies_built.fetch_add(1, Ordering::Relaxed);
        let took = t.elapsed();
        eprintln!("[spark-serve] app {name} (account {}): host copy for the spare cells made in {} ms ({} KB on disk)", m.account, took.as_millis(), bytes >> 10);
        self.logs.note(name, &format!("copy for this server's spare cells made in {} ms", took.as_millis()));
        self.spare_copies_make_room(sp, name);
        Ok(took)
    }

    /// Keep at most `SPARK_FALLBACK_COPIES` host copies and `SPARK_FALLBACK_COPIES_MB` of them:
    /// the least recently used go (not `keep`). An app in the spare cells now keeps running
    /// without its copy (the cells hold its code); the copy is made again when it is next loaded.
    fn spare_copies_make_room(&self, sp: &Spare, keep: &str) {
        loop {
            let victim = {
                let copies = sp.copies.lock().unwrap();
                let bytes: u64 = copies.values().map(|c| c.bytes).sum();
                if copies.len() <= self.cfg.spare_copies && bytes <= self.cfg.spare_copies_max {
                    return;
                }
                copies.iter().filter(|(n, _)| n.as_str() != keep).min_by_key(|(_, c)| c.used).map(|(n, _)| n.clone())
            };
            let Some(v) = victim else { return };
            self.spare_copy_drop(&v);
            eprintln!("[spark-serve] host copy of {v} removed: at most {} copies, {} MB (SPARK_FALLBACK_COPIES); made again when the app is called", self.cfg.spare_copies, self.cfg.spare_copies_max >> 20);
        }
    }

    /// One turn of making host copies (every 2 s from the keeper, and the tests): the first app
    /// in the queue that still wants one, if a build slot is free at once (deploys come first).
    /// Blocks for the build: the builder's own limits and `nice` apply, as to a deploy.
    pub fn spare_copies_tick(&self) {
        let Some(sp) = self.spare_copies_on() else { return };
        if sp.copying.swap(true, Ordering::AcqRel) {
            return;
        }
        let next = loop {
            let Some(name) = sp.wanted.lock().unwrap().pop_front() else { break None };
            let Some(app) = self.apps.read().unwrap().get(&name).cloned() else { continue };
            if app.meta.shared_code || app.hidden() && !linux::is_linux_app(&app.meta) || sp.copies.lock().unwrap().get(&name).is_some_and(|c| c.seq == app.meta.seq) || sp.failed.lock().unwrap().get(&name) == Some(&app.meta.seq) {
                continue;
            }
            break Some(app);
        };
        if let Some(app) = next {
            match self.builds.take(Duration::ZERO) {
                None => sp.wanted.lock().unwrap().push_front(app.meta.name.clone()),
                Some(_slot) => match self.spare_copy_build(sp, &app.meta, None) {
                    Ok(_) => {}
                    Err(e) if e == BUILDERS_BUSY => sp.wanted.lock().unwrap().push_front(app.meta.name.clone()),
                    Err(e) => {
                        eprintln!("[spark-serve] app {} (account {}): no host copy for the spare cells: {e}", app.meta.name, app.meta.account);
                        sp.failed.lock().unwrap().insert(app.meta.name.clone(), app.meta.seq);
                    }
                },
            }
        }
        sp.copying.store(false, Ordering::Release);
    }

    /// Make sure `name` is in the spare cells; called with its `calls` lock held exclusively.
    fn load_spare(&self, sp: &Spare, name: &str) -> Result<(), String> {
        let lock = self.lock_of(name);
        let swap = lock.swap.lock().unwrap();
        if sp.resident.lock().unwrap().contains_key(name) {
            return Ok(());
        }
        let Some(app) = self.apps.read().unwrap().get(name).cloned() else { return Err("deleted".into()) };
        let t = Instant::now();
        let v = self.store.read_version(name, app.meta.seq)?;
        self.activate_spare(sp, &app.meta, &app.env, &v)?;
        self.logs.note(name, &format!("loaded on this server's spare cells in {} ms (the app servers are away)", t.elapsed().as_millis()));
        drop(swap);
        self.spare_make_room(sp, name);
        Ok(())
    }

    /// Out of the spare cells (the caller holds the app's `swap` lock): after a deploy, a change
    /// of variables, a delete.
    fn spare_evict(&self, name: &str) {
        if let Some(sp) = &self.spare {
            if sp.resident.lock().unwrap().remove(name).is_some() {
                sp.gw.undeploy(name);
            }
        }
    }

    /// Out of the spare cells if no call runs in it and it has not been used since `before`.
    fn spare_unload(&self, sp: &Spare, name: &str, before: Instant) -> bool {
        let lock = self.lock_of(name);
        let Ok(_calls) = lock.calls.try_write() else { return false };
        let _swap = lock.swap.lock().unwrap();
        let mut res = sp.resident.lock().unwrap();
        match res.get(name) {
            Some(&t) if t <= before => {
                res.remove(name);
                drop(res);
                sp.gw.undeploy(name);
                true
            }
            _ => false,
        }
    }

    fn spare_make_room(&self, sp: &Spare, keep: &str) {
        let mut by_age: Vec<(Instant, String)> = {
            let res = sp.resident.lock().unwrap();
            if res.len() <= self.cfg.spare_max_loaded {
                return;
            }
            res.iter().filter(|(n, _)| n.as_str() != keep).map(|(n, t)| (*t, n.clone())).collect()
        };
        by_age.sort();
        let mut over = sp.resident.lock().unwrap().len().saturating_sub(self.cfg.spare_max_loaded);
        for (t, n) in by_age {
            if over == 0 {
                break;
            }
            if self.spare_unload(sp, &n, t) {
                over -= 1;
            }
        }
    }

    /// A load or deploy that failed for a reason that passes: the link, or a cell system with no
    /// room left for artifacts until it restarts. Such a failure does not mark the app as broken.
    fn transient(&self, e: &str) -> bool {
        e == BUILDERS_BUSY || e == SPARE_OWN_ENGINE || e.starts_with(SPARE_NO_COPY) || e.starts_with(CEILING_LINK) || self.cfg.cell.is_some() && (!self.gw.link_up() || e.contains("cell system link") || e.contains("no room to stage") || e.contains("deploys already"))
    }

    /// The answer for a call or deploy that found the cell system away or full.
    fn cells_unavailable(&self, e: Option<&str>) -> Resp {
        if e == Some(BUILDERS_BUSY) {
            return Resp::error(503, "builder_busy", "the app is being prepared for the new app servers; try again in a minute").retry_after(30);
        }
        if e.is_some_and(|e| e.contains("no room to stage") || e.contains("deploys already")) {
            return Resp::error(503, "cells_full", "the server has no room for more apps until its next restart; tell the organisers").retry_after(60);
        }
        if e.is_some_and(|e| e.starts_with(SPARE_NO_COPY)) {
            return Resp::error(503, "unavailable", "the app servers are not reachable right now, and this app's copy for this server is still being prepared; try again in a minute").retry_after(15);
        }
        Resp::error(503, "unavailable", "the app servers are not reachable right now; try again in a few seconds").retry_after(5)
    }

    /// Is `name` loaded in the gateway in the current generation?
    fn is_resident(&self, name: &str) -> bool {
        let now_gen = self.gw.link_generation();
        self.resident.lock().unwrap().get(name).is_some_and(|(_, g)| *g == now_gen)
    }

    /// Tests: the timers this front keeps.
    #[cfg(test)]
    pub fn timer_store(&self) -> Option<Arc<TimerStore>> {
        self.timers.clone()
    }

    /// Tests: Uno sign-in from a table instead of the console.
    #[cfg(test)]
    pub fn set_uno(&mut self, a: crate::uno::UnoAuth) {
        self.uno = Some(a);
    }

    pub fn access(&self) -> Arc<Access> {
        self.access.read().unwrap().clone()
    }

    /// Re-read the access file; a bad one leaves the current one in force.
    pub fn reload_access(&self) -> Result<String, String> {
        let a = Access::load(&self.cfg.access_file)?;
        organizer_accounts_apart(&a, self.uno.is_some())?;
        let s = format!(
            "{} tokens, {} accounts and {} apps disabled{}",
            a.token_count(),
            a.disabled_accounts.len(),
            a.disabled_apps.len(),
            if a.all_disabled { ", ALL DISABLED" } else { "" }
        );
        *self.access.write().unwrap() = Arc::new(a);
        self.refresh_fetch_deny();
        Ok(s)
    }

    /// Looks the server's own and the cell system's addresses up again and puts them in the fetch
    /// deny list (`live_deny_list`): on every new connection of the cell link and on SIGHUP. A
    /// lookup that fails keeps the list as it was.
    pub fn refresh_fetch_deny(&self) {
        let now = live_deny_list(self.cfg.cell.as_deref(), self.cfg.listen);
        let mut live = self.fetch_live.write().unwrap_or_else(|e| e.into_inner());
        if now.is_empty() && !live.is_empty() || now == *live {
            return;
        }
        let list: Vec<String> = now.iter().map(|n| n.to_string()).collect();
        eprintln!("[spark-serve] fetch: this server's and the cell system's addresses are now {}", if list.is_empty() { "none".to_string() } else { list.join(", ") });
        *live = now;
    }

    /// Apps on disk, and of them loaded in the gateway now.
    pub fn app_count(&self) -> (usize, usize) {
        let now_gen = self.gw.link_generation();
        (self.apps.read().unwrap().len(), self.resident.lock().unwrap().values().filter(|(_, g)| *g == now_gen).count())
    }

    /// The files of all apps and the KV, against `SPARK_STATE_MAX_MB`.
    pub fn state_bytes(&self) -> u64 {
        let apps: u64 = self.apps.read().unwrap().values().map(App::disk_bytes).sum();
        apps + self.kv.as_ref().map_or(0, |k| k.total_bytes())
    }

    fn lock_of(&self, name: &str) -> Arc<AppLock> {
        self.locks.lock().unwrap().entry(name.to_string()).or_default().clone()
    }

    /// Make sure `name` is in the gateway; called with its `calls` lock held exclusively.
    fn load(&self, name: &str) -> Result<(), String> {
        let lock = self.lock_of(name);
        let _swap = lock.swap.lock().unwrap();
        if self.is_resident(name) {
            return Ok(());
        }
        let Some(app) = self.apps.read().unwrap().get(name).cloned() else { return Err("deleted".into()) };
        if let Some(e) = self.link_seen.lock().unwrap().1.clone() {
            // A system that would refuse what the builder makes: nothing is built or deployed.
            return Err(format!("cell system link: {e}"));
        }
        let t = Instant::now();
        // Taken before the deploy: if the system reboots meanwhile, the entry is already stale.
        let now_gen = self.gw.link_generation();
        let mut v = self.store.read_version(name, app.meta.seq)?;
        let mut meta = app.meta.clone();
        let want = self.want_target();
        let have = built_for(&v);
        if have.as_deref() != Some(want.as_str()) {
            // Built for other cells (the server moved between the seL4 cell system and the cells
            // in this process): built again from its source, as a new version.
            (meta, v) = self.rebuild(&app.meta, have.as_deref().unwrap_or("?"), &want)?;
        } else if other_engine(&v) {
            // Compiled by another Wasmtime (an engine upgrade of this release): built again from
            // its source, as a new version.
            let had = format!("wasmtime {}", built_with(&v).as_deref().unwrap_or("?"));
            (meta, v) = self.rebuild(&app.meta, &had, &format!("wasmtime {}", spark_manifest::WASMTIME_VERSION))?;
        }
        self.activate(&meta, &app.env, &v)?;
        // Called, with an engine of its own: its host copy for the spare cells, in the background.
        if !meta.shared_code {
            if let Some(sp) = self.spare_copies_on() {
                self.spare_want(sp, name);
            }
        }
        if meta.seq != app.meta.seq {
            if let Err(e) = self.store.set_meta(&meta) {
                eprintln!("[spark-serve] rebuild of {name}: {e}");
            }
            self.store.prune_versions(name, meta.seq);
            if let Some(a) = self.apps.write().unwrap().get_mut(name) {
                a.meta = meta;
            }
        }
        self.resident.lock().unwrap().insert(name.to_string(), (Instant::now(), now_gen));
        self.logs.note(name, &format!("loaded in {} ms", t.elapsed().as_millis()));
        drop(_swap);
        self.make_room(name);
        Ok(())
    }

    /// Out of the gateway, if no call runs in it and it has not been used since `before`.
    fn unload(&self, name: &str, before: Instant) -> bool {
        let lock = self.lock_of(name);
        let Ok(_calls) = lock.calls.try_write() else { return false };
        let _swap = lock.swap.lock().unwrap();
        let mut res = self.resident.lock().unwrap();
        match res.get(name) {
            Some(&(t, _)) if t <= before => {
                res.remove(name);
                drop(res);
                self.gw.undeploy(name);
                true
            }
            _ => false,
        }
    }

    /// The cell system is a node with its own entry that keeps every deploy (`edge_keep_loaded`):
    /// taking one off it would make the entry answer 404 for that app. `caps` are the last
    /// session's, so a link that is down for a moment does not unload either.
    fn node_keeps(&self) -> bool {
        self.cfg.edge_keep_loaded && self.cfg.cell.is_some() && self.gw.has_edge()
    }

    /// Keep at most `SPARK_MAX_LOADED` apps: unload the least recently called (not `keep`). On a
    /// node that keeps its deploys nothing is unloaded: the node evicts idle cells itself and
    /// refuses a deploy it has no room for (`cells_full`), never an app's requests.
    fn make_room(&self, keep: &str) {
        if self.node_keeps() {
            return;
        }
        let mut by_age: Vec<(Instant, String)> = {
            let res = self.resident.lock().unwrap();
            if res.len() <= self.cfg.max_loaded {
                return;
            }
            res.iter().filter(|(n, _)| n.as_str() != keep).map(|(n, (t, _))| (*t, n.clone())).collect()
        };
        by_age.sort();
        let mut over = self.resident.lock().unwrap().len().saturating_sub(self.cfg.max_loaded);
        for (t, n) in by_age {
            if over == 0 {
                break;
            }
            if self.unload(&n, t) {
                over -= 1;
            }
        }
    }

    /// Unload the apps idle for `SPARK_IDLE_UNLOAD_S` (called every few seconds); how many. On a
    /// node that keeps its deploys (`node_keeps`) only those of a generation before the node's
    /// reboot go (they are not on it any more); the spare cells' apps as always.
    pub fn unload_idle(&self) -> usize {
        if self.cfg.idle_unload.is_zero() {
            return 0;
        }
        let Some(before) = Instant::now().checked_sub(self.cfg.idle_unload) else { return 0 };
        let keep_gen = self.node_keeps().then(|| self.gw.link_generation());
        let idle: Vec<String> = self.resident.lock().unwrap().iter().filter(|(_, (t, g))| *t <= before && keep_gen != Some(*g)).map(|(n, _)| n.clone()).collect();
        let mut n = idle.iter().filter(|n| self.unload(n, before)).count();
        if let Some(sp) = &self.spare {
            let idle: Vec<String> = sp.resident.lock().unwrap().iter().filter(|(_, t)| **t <= before).map(|(n, _)| n.clone()).collect();
            n += idle.iter().filter(|n| self.spare_unload(sp, n, before)).count();
        }
        n
    }

    pub fn builder_label(&self) -> String {
        self.builder.label()
    }

    /// Put one version of an app into the gateway (replacing what runs under the name).
    fn activate(&self, m: &AppMeta, env: &AppEnv, v: &Version) -> Result<(), String> {
        let plan = self.plan_of(m.account, &self.access());
        let mut spark = spark_of(m, env, plan, self.cfg.ai_url.is_some(), self.cfg.space_url.is_some())?;
        if linux::is_linux_app(m) {
            linux::tune(&mut spark, &self.cfg);
        }
        // The guardian knows the ceiling before the manager runs the app (its own `space.*` calls
        // carry no manifest): a refusal here is the deploy's.
        self.register_ceiling(m)?;
        let bundle = match &v.bundle {
            Some(b) => crate::store::bundle_from_blob(b)?,
            None => Bundle::empty(),
        };
        self.gw.deploy_signed(spark, &v.envelope, &v.cwasm, bundle)?;
        self.node_timers_leftover(&m.name, m.account)
    }

    /// Timers that a deleted app of this account and name left on the node (`TimerStore::
    /// node_drop_later`) are dropped there before the app just deployed runs: else the new app
    /// would be called by the old one's timers. Not dropped (the link went again): the deploy is
    /// taken back and fails as one that did not reach the cell system.
    fn node_timers_leftover(&self, name: &str, account: u64) -> Result<(), String> {
        let Some(t) = self.timers.as_ref().filter(|t| t.node_drop_due(name, account)) else { return Ok(()) };
        match self.gw.node_timers_drop(name) {
            None => Ok(()), // not on a node that keeps timers: when it is
            Some(Ok(())) => {
                t.node_dropped(name, account);
                self.logs.note(name, "timers: those a deleted app of this name left on the node are dropped");
                Ok(())
            }
            Some(Err(e)) => {
                self.gw.undeploy(name);
                Err(format!("cell system link: the timers a deleted app of this name left on the node were not dropped: {e}"))
            }
        }
    }

    /// `SPARK_SPACE_URL=cell`: the data link the apps' ceilings are registered over.
    fn ceiling_link(&self) -> Option<&Arc<spark_gw::data_link::DataLink>> {
        self.data_link.as_ref().filter(|_| self.cfg.space_url.as_deref() == Some("cell"))
    }

    /// One request of the ceiling registry (`/internal/apps/{account}/{app}`, DATA_LINK.md §5.2
    /// (6b)) over the data link: the answer's status and body. `Err`: the link or the guardian
    /// is away ([`CEILING_LINK`]…).
    fn ceiling_request(&self, dl: &Arc<spark_gw::data_link::DataLink>, method: &str, account: u64, name: &str, body: Vec<u8>) -> Result<(u16, Value), String> {
        let mut headers: Vec<(String, String)> = Vec::new();
        if !body.is_empty() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        let head = json!({ "method": method, "path": format!("/internal/apps/{account}/{name}"), "query": "", "headers": headers }).to_string().into_bytes();
        let (rhead, rbody) = dl.guardian(head, body, self.cfg.kv_timeout).map_err(|e| format!("{CEILING_LINK}: {method} for {name} not answered ({e:?})"))?;
        let status = serde_json::from_slice::<Value>(&rhead).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
        Ok((status, serde_json::from_slice(&rbody).unwrap_or(Value::Null)))
    }

    /// Registers the app's ceiling (its manifest's ticket line) with the guardian, before the app
    /// goes to the manager; idempotent. Nothing without a ticket, or when spaces are not the cell
    /// system's. A ticket the ceiling grammar refuses is the deploy's error (400 `deploy_refused`);
    /// a link that is away is transient (503).
    fn register_ceiling(&self, m: &AppMeta) -> Result<(), String> {
        let (Some(dl), Some(ticket)) = (self.ceiling_link(), m.ticket.as_deref()) else { return Ok(()) };
        let body = json!({ "space_ticket": ticket }).to_string().into_bytes();
        match self.ceiling_request(dl, "PUT", m.account, &m.name, body)? {
            (200, _) => Ok(()),
            (400, v) if v["error"] == "bad_ticket" => Err(format!("ticket: {}", v["message"].as_str().unwrap_or("refused by the guardian"))),
            (st, v) => Err(format!("{CEILING_LINK}: the guardian answered {st} to the app's ceiling ({})", v["error"].as_str().unwrap_or("?"))),
        }
    }

    /// The guardian forgets the app's ceiling (the app is deleted, or its manifest lost the
    /// ticket line). Best effort: a session that ends forgets it anyway.
    fn forget_ceiling(&self, account: u64, name: &str) {
        let Some(dl) = self.ceiling_link() else { return };
        match self.ceiling_request(dl, "DELETE", account, name, Vec::new()) {
            Ok((200, _)) => {}
            Ok((st, _)) => eprintln!("[spark-serve] ceiling of {name}: the guardian answered {st} to DELETE"),
            Err(e) => eprintln!("[spark-serve] ceiling of {name}: {e}"),
        }
    }

    /// Every new session of the data link (`connects` changed) the guardian starts with no
    /// ceilings: every app with a ticket line is registered again, idempotently; what fails is
    /// tried at the next tick (and at the app's next load).
    fn ceilings_tick(&self, dl: &Arc<spark_gw::data_link::DataLink>) {
        if self.ceiling_link().is_none() {
            return;
        }
        let st = dl.status();
        if !st.up || st.connects == self.ceilings_seen.load(Ordering::SeqCst) {
            return;
        }
        let with_ticket: Vec<AppMeta> = self.apps.read().unwrap().values().filter(|a| a.meta.ticket.is_some()).map(|a| a.meta.clone()).collect();
        let mut failed = 0usize;
        for m in &with_ticket {
            if let Err(e) = self.register_ceiling(m) {
                failed += 1;
                eprintln!("[spark-serve] ceiling of {} (session {}): {e}", m.name, st.connects);
                if e.starts_with(CEILING_LINK) {
                    return; // the link went again: the next session starts over
                }
            }
        }
        if failed == 0 && !with_ticket.is_empty() {
            eprintln!("[spark-serve] ceilings of {} apps registered with the guardian (data link session {})", with_ticket.len(), st.connects);
        }
        // A ticket the guardian now refuses (its grammar changed under the app) is logged above
        // and not retried every tick; the app's next deploy says so to its owner.
        self.ceilings_seen.store(st.connects, Ordering::SeqCst);
    }

    pub fn route(&self, host: &str) -> Route {
        let h = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
        let h = h.trim_end_matches('.').to_ascii_lowercase();
        let d = &self.cfg.domain;
        if h.len() > d.len() + 1 && h.ends_with(d.as_str()) && h.as_bytes()[h.len() - d.len() - 1] == b'.' {
            let label = &h[..h.len() - d.len() - 1];
            if label == "api" {
                return Route::Api;
            }
            if !label.contains('.') {
                return Route::App(label.to_string());
            }
        }
        Route::Other
    }

    /// Largest body the front reads for a route (before anything else is decided).
    pub fn body_limit(&self, r: &Route) -> usize {
        match r {
            // A Spark in a cell on the node takes 1 MiB through the gateway (`node_body_max`); the
            // spare cells here, when they serve, take the tariff's.
            Route::App(_) => {
                let max = limits(Plan::Max).body_max;
                match self.gw.node_body_max() {
                    Some(n) if self.spare_for_call().is_none() => n.min(max),
                    _ => max,
                }
            }
            // `POST /v1/run`: a `.wasm` in base64 (4/3) and the request for it.
            Route::Api => self.cfg.wasm_max.max(self.cfg.source_max).max(self.cfg.run_wasm_max.div_ceil(3) * 4 + (1 << 20)) + (64 << 10),
            Route::Other => 64 << 10,
        }
    }

    pub fn dispatch(&self, r: Req) -> Resp {
        self.dispatch_full(r).resp
    }

    /// [`Core::dispatch`] with a streamed body, if the app's answer has one (docs/STREAMING.md).
    pub fn dispatch_full(&self, mut r: Req) -> Answer {
        match self.route(&r.host) {
            Route::App(name) => {
                // Only the gateway's own calls by timers carry these (`timers.rs`).
                r.headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with(timers::H_TIMER) && !k.eq_ignore_ascii_case(timers::H_ATTEMPT));
                self.invoke(&name, r)
            }
            Route::Api => self.api(r),
            Route::Other if r.path == "/healthz" => self.healthz().into(),
            Route::Other => Resp::error(404, "not_found", format!("no such site; apps live at https://<name>.{}", self.cfg.domain)).into(),
        }
    }

    pub fn healthz(&self) -> Resp {
        let (apps, live) = self.app_count();
        let draining = self.draining.load(Ordering::Acquire);
        Resp::json(
            if draining { 503 } else { 200 },
            json!({
                "ok": !draining,
                "apps": apps,
                "loaded": live,
                "shared_files": crate::store::shared_files().0,
                "state_mb": self.state_bytes() >> 20,
                "inflight": self.calls.in_use(),
                // The data link to the cell system: counters only.
                "data_link": self.data_link.as_ref().map(|dl| {
                    let st = dl.status();
                    json!({
                        "up": st.up,
                        "connects": st.connects,
                        "guardian": st.caps_guardian,
                        "repl": st.caps_repl,
                        "parts": st.caps_parts,
                        "requests": st.requests,
                        "answered": st.answered,
                        "timeouts": st.timeouts,
                        "tunnels_open": st.tunnels_open,
                        "tunnels_total": st.tunnels_total,
                        "bytes_to_keeper": st.bytes_to_keeper,
                        "bytes_from_keeper": st.bytes_from_keeper,
                        "parts_sent": st.parts_sent,
                        "parts_got": st.parts_got,
                        "parts_refused": st.parts_refused,
                    })
                }),
                // Counters only (the address and the reasons are in the journal).
                "cells": self.gw.link_status().map(|st| json!({
                    "remote": true,
                    "up": st.up,
                    "connects": st.connects,
                    "generation": st.generation,
                    "offers_hit": st.offers_hit,
                    "offer_bytes_saved": st.offer_bytes_saved,
                    "target_ok": self.link_seen.lock().unwrap().1.is_none(),
                    "spare": self.spare.as_ref().map(|sp| {
                        let on = sp.on.load(Ordering::SeqCst);
                        json!({
                            "active": on,
                            "since_s": if on { sp.since.lock().unwrap().map(|t| t.elapsed().as_secs()) } else { None },
                            "loaded": sp.resident.lock().unwrap().len(),
                            "switches": sp.switches.load(Ordering::SeqCst),
                            // Calls served here while `active` was false (the link already down,
                            // before the switch or in a cut too short for one), and of them the
                            // GET/HEAD the cell system dropped mid-call and made again here.
                            "gap_calls": sp.gap_calls.load(Ordering::Relaxed),
                            "gap_retries": sp.gap_retries.load(Ordering::Relaxed),
                            // Host copies of apps with an engine of their own (docs/FAILOVER.md).
                            "copies": sp.copies.lock().unwrap().len(),
                            "copies_mb": sp.copies.lock().unwrap().values().map(|c| c.bytes).sum::<u64>() >> 20,
                            "copies_wanted": sp.wanted.lock().unwrap().len(),
                            "copies_built": sp.copies_built.load(Ordering::Relaxed),
                        })
                    }),
                })),
                "kv_bytes": self.kv.as_ref().map(|k| k.total_bytes()),
                "kv_move": self.kv_move.as_ref().map(|m| m.status()),
                // Counters only: /healthz is public (api.<domain>); the reason is in the journal.
                "kv_service": self.kv_service.as_ref().map(|k| {
                    let s = k.stats();
                    json!({"requests": s.requests, "down": s.down, "refused_fast": s.refused_fast, "breaker_open": s.breaker_open})
                }),
                "ai": self.cfg.ai_url.as_ref().map(|_| json!({"accounts_with_key": self.ai_keys.count()})),
                "machines": self.machines.is_on().then(|| json!({"accounts_with_key": self.machine_keys.count(), "runs_waited": self.linux_runs.in_use()})),
                // The Linux image behind `run` (docs/RUN_LINUX.md §7): built and in the cells?
                "linux_cell": self.cfg.linux_cell.as_ref().map(|_| json!({"ready": self.linux_ready()})),
                "timers": self.timers.as_ref().map(|t| {
                    let d = self.due.lock().unwrap();
                    json!({"set": t.count(), "calls_now": self.timer_calls.load(Ordering::Relaxed), "parked_apps": t.parked_count(),
                           "node_due": {"asks": d.asks, "loaded": d.loaded, "kept": d.kept, "gone_sent": d.gone_sent, "gone_waiting": d.gone.len(), "errors": d.errors, "last_error": d.last_error}})
                }),
                // Every app brought back to a node with an entry after its reboot (`SPARK_REWARM_ALL`).
                "rewarm": (self.cfg.rewarm_all && self.node_keeps()).then(|| {
                    let r = self.rewarm_stats.lock().unwrap();
                    json!({"coming": self.gw.has_edge_coming(), "rounds": r.rounds, "running": r.running, "apps": r.apps, "loaded": r.loaded,
                           "asked": r.asked, "busy": r.busy, "failed": r.failed, "over": r.over, "ms": r.ms})
                }),
                "demo": self.demo.as_ref().map(|d| d.stats()),
                "uptime_s": self.started.elapsed().as_secs(),
                "all_disabled": self.access().all_disabled,
            }),
        )
    }

    // ------------------------------------------------------------------ app invocations

    /// A call that found every call slot taken for `SPARK_QUEUE_WAIT_MS` (the HTTP layer's gate).
    pub fn busy(&self, name: &str) -> Resp {
        let account = self.apps.read().unwrap().get(name).filter(|a| !a.hidden()).map(|a| a.meta.account);
        match account {
            Some(account) => {
                self.usage.reject(account, name);
                Resp::error(503, "busy", "the server is busy, try again").retry_after(1)
            }
            None => Resp::error(404, "not_found", format!("there is no app {name:?} here")),
        }
    }

    /// A request that builds: `PUT`/`POST /v1/apps/<name>` on the API host.
    pub fn is_deploy(route: &Route, method: &str, path: &str) -> bool {
        matches!(route, Route::Api)
            && (method == "PUT" || method == "POST")
            && path.strip_prefix("/v1/apps/").is_some_and(|n| !n.is_empty() && !n.contains('/'))
    }

    fn invoke(&self, name: &str, r: Req) -> Answer {
        let (account, live) = match self.apps.read().unwrap().get(name) {
            Some(a) if !a.hidden() => (a.meta.account, a.error.is_none()),
            _ => return Resp::error(404, "not_found", format!("there is no app {name:?} here")).into(),
        };
        self.call(name, name, account, live, r)
    }

    /// One call of a loaded (or loadable) app; `usage` names it in the usage counters (the code
    /// of `POST /v1/run` is counted as the account's app `_run`).
    fn call(&self, name: &str, usage: &str, account: u64, live: bool, r: Req) -> Answer {
        self.call_exit(name, usage, account, live, r, None)
    }

    /// [`Core::call`] whose outgoing `fetch` goes out from `exit` (`POST /v1/run {"exit_ip"}`)
    /// when a request does not name its own; `None` — the app's setting.
    fn call_exit(&self, name: &str, usage: &str, account: u64, live: bool, r: Req, exit: Option<String>) -> Answer {
        let access = self.access();
        if access.all_disabled {
            self.usage.reject(account, usage);
            return Resp::error(503, "disabled", "Uno Spark is switched off for now").retry_after(60).into();
        }
        if access.app_off(name, account) {
            self.usage.reject(account, usage);
            return Resp::error(403, "disabled", "this app is switched off").into();
        }
        if !live {
            self.usage.reject(account, usage);
            return Resp::error(503, "unavailable", "this app did not start; its owner should deploy it again").into();
        }
        // A remote cell system that is away: refused at once, before anything is counted — unless
        // the spare cells have taken over, or can serve this call meanwhile (`spare_for_call`).
        let spare = self.spare_for_call();
        if spare.is_none() && self.cells_down() {
            self.usage.reject(account, usage);
            return self.cells_unavailable(None).into();
        }
        let plan = self.plan_of(account, &access);
        let rps = self.account_rps(plan);
        if let Err(wait) = self.rps.take(account, rps) {
            self.usage.reject(account, usage);
            self.logs.note(name, &format!("request refused: the account's limit of {rps} requests a second (bursts up to {}) is used up", rps * BURST));
            return Resp::error(
                429,
                "rate_limited",
                format!("more than {rps} requests a second for this account, all its Sparks together (the {} plan; bursts up to {}); retry after the Retry-After seconds, or move to a larger plan", plan.as_str(), rps * BURST),
            )
            .retry_after(wait)
            .into();
        }
        if let Some(rpm) = self.cfg.account_rpm {
            if let Err(wait) = self.rpm.take(account, rpm) {
                self.usage.reject(account, usage);
                self.logs.note(name, &format!("request refused: the account's limit of {rpm} requests a minute is used up"));
                return Resp::error(429, "rate_limited", format!("more than {rpm} requests a minute for this account")).retry_after(wait).into();
            }
        }
        let Some(_slot) = self.calls.take(self.cfg.queue_wait) else {
            self.usage.reject(account, usage);
            return Resp::error(503, "busy", "the server is busy, try again").retry_after(1).into();
        };
        // In the gateway for the whole call: loaded first if it is not.
        let lock = self.lock_of(name);
        let entered = match spare {
            Some((sp, _)) => self.enter_spare(sp, &lock, name, account, usage),
            None => self.enter_cells(&lock, name, account, usage),
        };
        let mut _in_call = match entered {
            Ok(g) => g,
            Err(resp) => return resp.into(),
        };
        if let Some((sp, true)) = spare {
            sp.gap_calls.fetch_add(1, Ordering::Relaxed);
        }
        let query = if r.query.is_empty() { String::new() } else { format!("?{}", r.query) };
        let url = format!("{}://{}{}{query}", r.scheme, r.host, r.path);
        let headers: Vec<(String, String)> = r.headers.into_iter().filter(|(k, _)| !hop_by_hop(k)).collect();
        let input = HttpIn { method: r.method.clone(), url, headers, body: r.body };
        // Kept for one more try on the spare cells should the cell system drop the call in the
        // middle of the exchange: only a request without side effects (GET/HEAD, no body) — the
        // cells may have run part of it — and only one going to the cell system.
        let again = (spare.is_none() && self.spare.is_some() && (r.method == "GET" || r.method == "HEAD") && input.body.is_empty())
            .then(|| HttpIn { method: input.method.clone(), url: input.url.clone(), headers: input.headers.clone(), body: Vec::new() });
        let t = Instant::now();
        let gw = spare.map_or(&self.gw, |(sp, _)| &sp.gw);
        let mut out = gw.handle_exit(name, input, InvokeOpts::fresh(), exit.clone());
        if let Some(input) = again.filter(|_| link_dropped(&out) && self.cells_down()) {
            // Nothing of the answer has been sent yet (the 503 is not counted either): the one
            // call made again on the spare cells is the call, for usage and the log alike.
            let sp = self.spare.as_ref().expect("checked when `again` was made");
            drop(_in_call);
            _in_call = match self.enter_spare(sp, &lock, name, account, usage) {
                Ok(g) => g,
                Err(resp) => return resp.into(),
            };
            sp.gap_calls.fetch_add(1, Ordering::Relaxed);
            sp.gap_retries.fetch_add(1, Ordering::Relaxed);
            eprintln!("[spark-serve] app {name} (account {account}): the cell system dropped a {} in the middle of the call; made again on this server's spare cells", r.method);
            out = sp.gw.handle_exit(name, input, InvokeOpts::fresh(), exit);
        }
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        self.usage.record(account, usage, &out);
        self.logs.request(name, &r.method, &r.path, &out, ms);
        // The seL4 preview's own ceilings (SPARK_WALL_MAX_S, SPARK_ACCOUNT_CONCURRENCY): name them
        // where the participant looks, the plan's numbers in the docs are higher.
        match (out.error_code, self.cfg.call_caps()) {
            (Some("wall_limit"), spark_gw::CallCaps { wall_s: Some(w), .. }) => {
                self.logs.note(name, &format!("the call ran past {w} s, the longest a call may take here"));
            }
            (Some("concurrency"), spark_gw::CallCaps { concurrency: Some(n), .. }) => {
                self.logs.note(name, &format!("request refused: {n} calls of this account were already running, the most at once here"));
            }
            _ => {}
        }
        let up = out.stream.take();
        let mut resp = to_resp(out);
        let Some(up) = up else { return resp.into() };
        let cap = if up.free { self.cfg.streams_free } else { self.cfg.streams_paid };
        match self.streams.take(account, cap, self.cfg.streams_max) {
            Ok(ticket) => {
                // Proxies in front (Caddy) pass a body of unknown length on as it comes; these
                // keep others from holding it back.
                for (k, v) in [("Cache-Control", "no-cache"), ("X-Accel-Buffering", "no")] {
                    if !resp.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                        resp.headers.push((k.into(), v.into()));
                    }
                }
                Answer { resp, stream: Some(Streamed { up, account, app: usage.to_string(), _ticket: ticket }) }
            }
            Err(whose) => {
                let text = match whose {
                    "account" => format!("{cap} streamed answers of this account are already running, the most at once here"),
                    _ => "the server runs as many streamed answers as it can now".to_string(),
                };
                self.logs.note(name, &format!("stream refused: {text}"));
                Resp::error(429, "streams", text).retry_after(5).into()
            }
        }
    }

    // ------------------------------------------------------------------ control API

    fn api(&self, r: Req) -> Answer {
        if r.path == "/healthz" {
            return self.healthz().into();
        }
        if r.path == "/" || r.path == "/v1" || r.path == "/v1/" {
            return Resp::json(200, json!({"service": "Uno Spark", "api": "/v1", "docs": "https://uno.place/llms.txt"})).into();
        }
        let segs: Vec<&str> = r.path.trim_matches('/').split('/').collect();
        let token = r.header("authorization").and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer "))).map(str::trim).unwrap_or("");
        // The landings' demo key: the page's example and nothing else, every answer says what next.
        if let Some(d) = self.demo.as_ref().filter(|_| token == demo::TOKEN) {
            return self.demo_api(d, &r, &segs);
        }
        if segs.first() != Some(&"v1") {
            return Resp::error(404, "not_found", "the API is under /v1").into();
        }
        let access = self.access();
        let who = match self.who(token, &access) {
            Ok(w) => w,
            Err(e) => return e.into(),
        };
        if access.account_off(who.account) {
            return Resp::error(403, "disabled", if access.all_disabled { "Uno Spark is switched off for now" } else { "this account is switched off" }).into();
        }
        let m = r.method.as_str();
        let resp = match (m, &segs[1..]) {
            ("POST", ["run"]) => return self.run(&who, &r),
            ("GET", ["machines", _]) | ("GET", ["machines", _, "runs", _]) | ("DELETE", ["machines", _]) => return self.run_linux_machines(&who, m, &r.path),
            ("GET", ["whoami"]) => self.whoami(&who, &access),
            ("GET", ["apps"]) => self.list(who.account),
            ("GET", ["usage"]) => self.account_usage(who.account),
            ("PUT" | "POST", ["apps", name]) => self.deploy(&who, &access, name, &r),
            ("GET", ["apps", name]) => self.owned(who.account, name).map_or_else(|e| e, |a| Resp::json(200, self.info(&a, &access))),
            ("DELETE", ["apps", name]) => self.delete(who.account, name),
            (m, ["apps", name, "timers", rest @ ..]) if rest.len() <= 1 => self.app_timers(who.account, &access, name, m, rest.first().copied(), &r),
            ("GET", ["apps", name, "logs"]) => self.app_logs(who.account, name, &r),
            ("GET", ["apps", name, "env"]) => self.owned(who.account, name).map_or_else(|e| e, |a| Resp::json(200, env_view(&a.env))),
            ("PUT", ["apps", name, "env"]) => self.set_vars(who.account, name, &r),
            ("GET", ["apps", name, "exit-ip"]) => self.owned(who.account, name).map_or_else(|e| e, |a| Resp::json(200, self.exit_view(&a, &access))),
            ("PUT", ["apps", name, "exit-ip"]) => self.set_exit_ip(who.account, &access, name, &r),
            ("PUT", ["apps", name, "secrets", s]) => self.put_secret(who.account, name, s, &r),
            ("DELETE", ["apps", name, "secrets", s]) => self.delete_secret(who.account, name, s),
            (_, ["whoami" | "apps" | "usage" | "run"]) | (_, ["apps", _]) | (_, ["apps", _, "logs" | "env" | "exit-ip"]) | (_, ["apps", _, "secrets", _]) => Resp::error(405, "method_not_allowed", format!("{m} is not used on {}", r.path)),
            _ => Resp::error(404, "not_found", format!("no API at {}", r.path)),
        };
        resp.into()
    }

    /// The account behind the bearer token: an organiser's `spk_` token (access file) or, with
    /// `SPARK_AUTH=uno`, a client's Uno token limited to Spark (checked at the console).
    fn who(&self, token: &str, access: &Access) -> Result<TokenEntry, Resp> {
        if let Some(w) = access.who(token) {
            return Ok(w.clone());
        }
        let unauthorized = |msg: &str| {
            let mut e = Resp::error(401, "unauthorized", msg);
            e.headers.push(("WWW-Authenticate".into(), "Bearer".into()));
            e
        };
        let Some(uno) = &self.uno else {
            return Err(unauthorized("send Authorization: Bearer <your spk_ token>"));
        };
        // The account key never leaves the client for this server: say what to send instead.
        if token.starts_with("unoapikey_") || token.starts_with("eyJ") {
            return Err(Resp::error(403, "spark_scoped_token_required", SPARK_TOKEN_HOWTO));
        }
        if !crate::uno::UnoAuth::is_uno_token(token) {
            return Err(unauthorized(&format!("send Authorization: Bearer <an Uno token limited to Spark>. {SPARK_TOKEN_HOWTO}")));
        }
        match uno.check(token) {
            Ok(crate::uno::Answer::Ok(s)) => {
                if let Some(key) = &s.llm_key {
                    if let Err(e) = self.ai_keys.set(s.user_id, key.as_ref().map(|k| k.0.as_str())) {
                        eprintln!("spark-serve: uno:{}: AI key not kept: {e}", s.user_id);
                    }
                }
                if let Some(key) = &s.machine_key {
                    if let Err(e) = self.machine_keys.set(s.user_id, key.as_ref().map(|k| k.0.as_str())) {
                        eprintln!("spark-serve: uno:{}: machine key not kept: {e}", s.user_id);
                    }
                }
                Ok(TokenEntry { account: s.user_id, apps: self.uno_apps(s.plan), plan: s.plan, label: format!("uno:{}", s.user_id) })
            }
            Ok(crate::uno::Answer::No(r)) if r.status == 401 => Err(unauthorized(&r.message)),
            Ok(crate::uno::Answer::No(r)) => Err(Resp::error(403, &r.code, r.message)),
            Err(crate::uno::Unknown::Busy) => Err(Resp::error(503, "busy", "too many sign-ins at once, retry in a second").retry_after(1)),
            Err(crate::uno::Unknown::Unavailable) => Err(Resp::error(503, "uno_unavailable", "cannot check the token with Uno right now, retry in a minute").retry_after(30)),
        }
    }

    /// Sparks an Uno account may hold: the plan's, lowered by `SPARK_UNO_APPS_FREE` / `_PAID`.
    fn uno_apps(&self, plan: Plan) -> u32 {
        let cap = if plan == Plan::Free { self.cfg.uno_apps_free } else { self.cfg.uno_apps_paid };
        let n = limits(plan).sparks;
        cap.map_or(n, |c| n.min(c))
    }

    /// Requests a second an account may send, all its apps together: the plan's.
    fn account_rps(&self, plan: Plan) -> u32 {
        self.cfg.rps_dev_override.unwrap_or(limits(plan).rps).max(1)
    }

    /// Apps the account may hold: an organiser's token line, or an Uno account's plan.
    fn apps_limit(&self, account: u64, access: &Access) -> u32 {
        let by_token = access.apps_limit(account);
        match self.uno.as_ref().filter(|_| account < ORGANIZER_ACCOUNTS) {
            Some(u) => by_token.max(self.uno_apps(u.plan(account).unwrap_or(Plan::Free))),
            None => by_token,
        }
    }

    /// The plan an app runs on: its owner's.
    fn plan_of(&self, account: u64, access: &Access) -> Plan {
        match self.uno.as_ref().filter(|_| account < ORGANIZER_ACCOUNTS) {
            Some(u) => u.plan(account).unwrap_or(Plan::Free),
            None => access.plan(account),
        }
    }

    fn owned(&self, account: u64, name: &str) -> Result<App, Resp> {
        match self.apps.read().unwrap().get(name) {
            Some(a) if a.meta.account == account && !a.hidden() => Ok(a.clone()),
            _ => Err(Resp::error(404, "not_found", format!("you have no app {name:?}"))),
        }
    }

    fn info(&self, a: &App, access: &Access) -> Value {
        let m = &a.meta;
        json!({
            "name": m.name,
            "url": format!("https://{}.{}/", m.name, self.cfg.domain),
            "type": m.lang.as_str(),
            "version": m.seq,
            "created": m.created,
            "updated": m.updated,
            "source_bytes": m.source_bytes,
            "code_bytes": m.code_bytes,
            "bundle_bytes": m.bundle_bytes,
            "loaded": self.is_resident(&m.name),
            "error": a.error,
            "disabled": access.app_off(&m.name, m.account),
            "usage": self.usage.app(m.account, &m.name),
            "exit_ip": a.env.exit_ip,
        })
    }

    /// `GET /v1/apps/{name}/exit-ip`: the app's exit country and what it goes through now.
    fn exit_view(&self, a: &App, access: &Access) -> Value {
        let free = self.plan_of(a.meta.account, access) == Plan::Free;
        let Some(exit) = &self.exit else {
            return json!({"exit_ip": a.env.exit_ip, "available": false, "note": "Clean exit IP is not on this Spark server yet"});
        };
        let (used, cap) = exit.guard.pool_today(a.meta.account, free);
        let mut v = json!({"exit_ip": a.env.exit_ip, "available": true, "shared_today": {"used": used, "limit": cap},
            "how": "PUT this path {\"country\":\"DE\"} (null: off), or ?exit_ip=DE at deploy; one request: the header X-Uno-Exit-IP: US or off"});
        if let Some(c) = &a.env.exit_ip {
            match exit.routes.route(a.meta.account, c) {
                Ok(r) => {
                    v["via"] = json!({"country": r.country, "kind": if r.own { "own" } else { "shared" }, "address": r.exit_ip,
                        "reads_only": !r.own});
                }
                Err(e) => v["via"] = json!({"error": e.line}),
            }
        }
        v
    }

    /// `PUT /v1/apps/{name}/exit-ip {"country": "DE" | null}`.
    fn set_exit_ip(&self, account: u64, access: &Access, name: &str, r: &Req) -> Resp {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct In {
            country: Option<String>,
        }
        let country = match serde_json::from_slice::<In>(&r.body) {
            Ok(i) => match i.country.as_deref().map(spark_gw::exit_ip::parse_country).transpose() {
                Ok(c) => c.flatten(),
                Err(e) => return Resp::error(400, "bad_exit_ip", e),
            },
            Err(_) => return Resp::error(400, "bad_json", "send {\"country\": \"DE\"} (a two-letter code), or {\"country\": null} to go out from Spark's own address"),
        };
        if country.is_some() && self.exit.is_none() {
            return Resp::error(403, "exit_ip_off", "Clean exit IP is not on this Spark server yet");
        }
        let resp = self.set_env(account, name, |env| {
            env.exit_ip = country;
            Ok(())
        });
        if resp.status != 200 {
            return resp;
        }
        match self.owned(account, name) {
            Ok(a) => Resp::json(200, self.exit_view(&a, access)),
            Err(e) => e,
        }
    }

    /// `GET|POST /v1/apps/{name}/timers`, `GET|DELETE /v1/apps/{name}/timers/{id}`: the app's
    /// timers for its owner — the same as `env.TIMERS` inside the app.
    fn app_timers(&self, account: u64, access: &Access, name: &str, method: &str, id: Option<&str>, r: &Req) -> Resp {
        let Some(t) = &self.timers else { return Resp::error(403, "off", "timers are off on this server") };
        if let Err(e) = self.owned(account, name) {
            return e;
        }
        let path = match id {
            Some(id) => format!("/v1/timers/{id}"),
            None => "/v1/timers".into(),
        };
        let free = self.plan_of(account, access) == Plan::Free;
        // An app on a node that keeps its timers (caps=timers), while calls go there: the node answers.
        if self.timers_node_now() {
            if let Some((status, v)) = self.gw.node_timers(account, name, free, method, &path, &r.body) {
                return Resp::json(status, v);
            }
        }
        let (status, v) = t.api(account, name, free, method, &path, &r.body, timers::now_ms());
        Resp::json(status, v)
    }

    /// Apps whose node keeps their timers (`caps=timers`, docs/TIMERS_NODE.md): what this front
    /// still has of them is parked (never fired here) and handed to the node once a session until
    /// it takes it (200: added to its own, the same id replaced — what the app set on the spare
    /// cells while the node was away) or, a node before 11.11, has its own (409); then this front
    /// forgets it. An app no longer on such
    /// a node gets its parked timers back here.
    /// Whether the timers of apps on a `caps=timers` node are the node's now: not while the spare
    /// cells have taken over (review 11.11). Then what this front keeps is its own again — fired
    /// here, on the spare cells, and the owner's API answers from here — instead of parked for a
    /// node that is away the whole outage. A cut too short for the spare cells (or without them)
    /// leaves the timers parked: fired here they would only spend their retries on 503s. What the
    /// node already took stays on the node (this front keeps no copy of it).
    fn timers_node_now(&self) -> bool {
        self.spare_on().is_none()
    }

    fn timers_hand_over(&self, t: &TimerStore) {
        let session = self.gw.link_sessions();
        let node_now = self.timers_node_now();
        for app in t.apps() {
            if !node_now || !self.gw.timers_on_node(&app) {
                t.unpark(&app);
                continue;
            }
            t.park(&app);
            if self.timers_handed.lock().unwrap().get(&app) == Some(&session) {
                continue; // tried in this session already
            }
            let Some(rec) = t.record(&app) else { continue };
            // a deleted app of this name and account may have left timers on the node, to be
            // dropped before this one runs there (`node_timers_leftover`): handed over first, these
            // would go with them (review 11.11) — they wait parked until the drop is done
            let account = serde_json::from_slice::<Value>(&rec).ok().and_then(|v| v.get("account").and_then(|a| a.as_u64()));
            if account.is_some_and(|a| t.node_drop_due(&app, a)) {
                continue;
            }
            match self.gw.node_timers_import(&app, rec) {
                Some(Ok(status @ (200 | 409))) => {
                    t.drop_app(&app);
                    self.timers_handed.lock().unwrap().remove(&app);
                    let note = if status == 200 { "timers: handed to the node (added to any it had), which keeps and fires them from now on" } else { "timers: the node already keeps this app's timers; the server's copy is dropped" };
                    self.logs.note(&app, note);
                }
                Some(r) => {
                    eprintln!("[spark-serve] timers of {app}: not handed to the node yet ({}); again on the next session", match r {
                        Ok(s) => format!("it answered {s}"),
                        Err(e) => e,
                    });
                    self.timers_handed.lock().unwrap().insert(app, session);
                }
                None => t.unpark(&app), // moved off the node meanwhile
            }
        }
    }

    /// Fires the timers that are due: each as an ordinary request of its app (the plan's rate,
    /// quota and usage as for any other), in a thread of its own, at most `SPARK_TIMERS_PARALLEL`
    /// at once. Called every second by the front (`main.rs`).
    pub fn timers_tick(self: &Arc<Self>) {
        let Some(t) = self.timers.clone() else { return };
        if self.draining.load(Ordering::Acquire) {
            return;
        }
        self.timers_hand_over(&t);
        self.timers_due_tick();
        let room = self.cfg.timers_parallel.saturating_sub(self.timer_calls.load(Ordering::Acquire));
        let access = self.access();
        let due = t.take_due(timers::now_ms(), room, |account| self.plan_of(account, &access) == Plan::Free);
        for d in due {
            self.timer_calls.fetch_add(1, Ordering::AcqRel);
            let core = self.clone();
            let t = t.clone();
            std::thread::spawn(move || {
                let status = core.timer_call(&d);
                if let Some(note) = t.finish(&d, status, timers::now_ms()) {
                    core.logs.note(&d.app, &note);
                }
                core.timer_calls.fetch_sub(1, Ordering::AcqRel);
            });
        }
    }

    /// Every `SPARK_TIMERS_DUE_EVERY_S`: [`Core::timers_due_poll`] in a thread of its own (a load
    /// is a deploy; the timers' tick does not wait for it), one at a time.
    fn timers_due_tick(self: &Arc<Self>) {
        let every = self.cfg.timers_due_every;
        if every.is_zero() || self.cfg.cell.is_none() {
            return;
        }
        {
            let mut d = self.due.lock().unwrap();
            if d.last.is_some_and(|t| t.elapsed() < every) {
                return;
            }
            d.last = Some(Instant::now());
        }
        if self.due_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let c = self.clone();
        std::thread::spawn(move || {
            c.timers_due_poll();
            c.due_running.store(false, Ordering::Release);
        });
    }

    /// The idle unload against the timers (GAPS D4, docs/TIMERS_NODE.md): the node keeps and fires
    /// the apps' timers but can call only an app deployed on it, and the server takes an app off
    /// when nobody calls it (`SPARK_IDLE_UNLOAD_S`, `SPARK_MAX_LOADED`). So the server asks the
    /// node (`uno_timers::due`) which apps not deployed there have a timer within
    /// `SPARK_TIMERS_DUE_AHEAD_S` and loads them; the apps deployed there with a timer that soon
    /// count as called now (not unloaded before it); the records of apps the server has not (deleted,
    /// the name another account's) are told to the node with the next ask, and it deletes them.
    /// The node is the source of truth: nothing of it is kept here. How many apps were loaded.
    /// A node without `caps=timers-due` is not asked (it drops an unloaded app's timers).
    pub(crate) fn timers_due_poll(&self) -> usize {
        use uno_timers::due::{Ask, GONE_MAX, Reply};
        if self.cfg.cell.is_none() {
            return 0;
        }
        let gone = std::mem::take(&mut self.due.lock().unwrap().gone);
        let ask = Ask { ahead_ms: self.cfg.timers_due_ahead.as_millis() as u64, gone: gone.clone() };
        let answer = self.gw.node_timers_due(&serde_json::to_vec(&ask).unwrap_or_default());
        let failed = |e: String| {
            let mut d = self.due.lock().unwrap();
            d.errors += 1;
            d.last_error = Some(e);
            let mut back = gone.clone();
            back.extend(std::mem::take(&mut d.gone));
            back.truncate(GONE_MAX);
            d.gone = back; // told again with the next ask
            0
        };
        let r: Reply = match answer {
            None => return 0,
            Some(Err(e)) => return failed(e),
            Some(Ok(json)) => match serde_json::from_slice(&json) {
                Ok(r) => r,
                Err(e) => return failed(format!("the node's answer does not read: {e}")),
            },
        };
        // Deployed there, a timer soon: as if called now, so neither the idle unload nor the
        // room for newer apps takes it off before its timer.
        let now_gen = self.gw.link_generation();
        let kept = {
            let mut res = self.resident.lock().unwrap();
            r.keep.iter().filter(|(_, n)| res.get_mut(n).filter(|(_, g)| *g == now_gen).map(|(t, _)| *t = Instant::now()).is_some()).count()
        };
        let (mut load, mut gone_next) = (Vec::new(), Vec::new());
        {
            let apps = self.apps.read().unwrap();
            let claims = self.claims.lock().unwrap();
            let ours = |acc: u64, n: &str| apps.get(n).is_some_and(|a| a.meta.account == acc);
            for (acc, n, _) in &r.due {
                if ours(*acc, n) {
                    load.push(n.clone());
                } else if !claims.contains_key(n) {
                    gone_next.push((*acc, n.clone()));
                }
            }
            for (acc, n) in &r.known {
                if !ours(*acc, n) && !claims.contains_key(n) {
                    gone_next.push((*acc, n.clone()));
                }
            }
        }
        {
            let mut d = self.due.lock().unwrap();
            d.asks += 1;
            d.kept += kept as u64;
            d.gone_sent += gone.len() as u64;
            for g in gone_next {
                if d.gone.len() < GONE_MAX && !d.gone.contains(&g) {
                    d.gone.push(g);
                }
            }
        }
        let mut n = 0;
        for name in load {
            if self.is_resident(&name) {
                continue;
            }
            let lock = self.lock_of(&name);
            // a call of it under way loads it anyway
            let Ok(_calls) = lock.calls.try_write() else { continue };
            match self.load(&name) {
                Ok(()) => {
                    n += 1;
                    self.logs.note(&name, "loaded for its timer (the node keeps it)");
                }
                Err(e) => eprintln!("[spark-serve] app {name} not loaded for its timer: {e}"),
            }
        }
        self.due.lock().unwrap().loaded += n as u64;
        n
    }

    /// One call of an app by its timer; the status of the app's answer.
    fn timer_call(&self, d: &timers::Due) -> u16 {
        let (path, query) = match d.timer.path.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (d.timer.path.clone(), String::new()),
        };
        let mut headers = vec![
            (timers::H_TIMER.to_string(), d.timer.id.clone()),
            (timers::H_TIMER_AT.to_string(), d.timer.for_ms.to_string()),
            (timers::H_ATTEMPT.to_string(), d.timer.attempts.to_string()),
            ("user-agent".to_string(), "uno-spark-timer".to_string()),
        ];
        if !d.timer.body.is_empty() {
            let json = d.timer.body.starts_with('{') || d.timer.body.starts_with('[');
            headers.push(("content-type".into(), if json { "application/json" } else { "text/plain; charset=utf-8" }.into()));
        }
        let req = Req {
            method: d.timer.method.clone(),
            host: format!("{}.{}", d.app, self.cfg.domain),
            path,
            query,
            scheme: "https".into(),
            headers,
            body: d.timer.body.clone().into_bytes(),
        };
        // A streamed answer is dropped with the call: the timer only needs its status.
        self.invoke(&d.app, req).resp.status
    }

    fn whoami(&self, who: &TokenEntry, access: &Access) -> Resp {
        let used = self.apps.read().unwrap().values().filter(|a| a.meta.account == who.account && !a.hidden()).count();
        let l = self.cfg.call_caps().apply(limits(who.plan));
        let rps = self.account_rps(who.plan);
        let per_minute = self.cfg.account_rpm.map_or(rps.saturating_mul(60), |m| m.min(rps.saturating_mul(60)));
        Resp::json(
            200,
            json!({
                "account": who.account,
                "label": who.label,
                "plan": who.plan.as_str(),
                "apps": {"used": used, "limit": self.apps_limit(who.account, access)},
                "limits": {"cpu_ms_per_call": l.cpu_ms_per_call, "wall_s_per_call": l.wall_s_per_call, "mem_mb": l.mem_mb, "concurrency": l.concurrency,
                           "calls_per_month": l.calls_per_month, "requests_per_second": rps, "requests_burst": rps * BURST, "requests_per_minute": per_minute,
                           "fetch_timeout_s": self.cfg.fetch_timeout.as_secs(), "deploys_per_minute": self.cfg.account_deploys_per_min,
                           "source_bytes": self.cfg.source_max, "wasm_bytes": self.cfg.wasm_max, "kv_bytes": l.kv_bytes, "kv_value_bytes": l.kv_value_max,
                           "run": {"code_bytes": self.cfg.shared_max_app_kb << 10, "wasm_bytes": self.cfg.run_wasm_max, "builds_per_minute": self.cfg.run_builds_per_min,
                                   "build_costs_calls": self.cfg.run_build_weight, "codes_kept": self.cfg.run_cache_max, "compile_max_s": self.cfg.run_compile_max.as_secs(),
                                   "linux": self.run_linux_limits(who.account)},
                           "timers": self.timers.as_ref().map(|t| t.limits.view(who.plan == Plan::Free)),
                           "exit_ip": self.exit.as_ref().map(|e| {
                               let (used, cap) = e.guard.pool_today(who.account, who.plan == Plan::Free);
                               let l = e.guard.limits();
                               json!({"shared_per_day": cap, "shared_used_today": used, "shared_methods": ["GET", "HEAD"], "shared_at_once": l.pool_inflight,
                                      "shared_sites_per_window": l.fanout_hosts, "window_s": l.fanout_window.as_secs(), "own_at_once": l.own_inflight})
                           })},
                "types": self.builder.langs().iter().map(|l| l.as_str()).collect::<Vec<_>>(),
                "domain": self.cfg.domain,
            }),
        )
    }

    fn list(&self, account: u64) -> Resp {
        let access = self.access();
        let mut apps: Vec<App> = self.apps.read().unwrap().values().filter(|a| a.meta.account == account && !a.hidden()).cloned().collect();
        apps.sort_by(|a, b| a.meta.name.cmp(&b.meta.name));
        Resp::json(200, json!({"apps": apps.iter().map(|a| self.info(a, &access)).collect::<Vec<_>>(), "limit": self.apps_limit(account, &access)}))
    }

    fn account_usage(&self, account: u64) -> Resp {
        let m = self.gw.meter().snapshot(account);
        let apps: serde_json::Map<String, Value> = self.usage.totals(account).into_iter().map(|(n, c)| (n, serde_json::to_value(c).unwrap())).collect();
        Resp::json(
            200,
            json!({
                "account": account,
                "since": "the last restart of the server",
                "calls": m.calls, "cpu_us": m.cpu_us, "wall_us": m.wall_us, "kv_reads": m.kv_reads, "kv_writes": m.kv_writes,
                "egress_bytes": m.egress_bytes, "in_flight": m.in_flight,
                "apps": apps,
            }),
        )
    }

    fn app_logs(&self, account: u64, name: &str, r: &Req) -> Resp {
        if let Err(e) = self.owned(account, name) {
            return e;
        }
        let n = r.param("n").and_then(|n| n.parse::<usize>().ok()).unwrap_or(100).clamp(1, self.cfg.log_lines);
        let lines = self.logs.tail(name, n);
        if r.param("format") == Some("json") {
            return Resp::json(200, json!({"app": name, "lines": lines}));
        }
        let mut t = lines.join("\n");
        t.push('\n');
        Resp::text(200, t)
    }

    /// Claim `name` for a change by `account`; `Err` if someone else's change is under way.
    fn claim(&self, name: &str, account: u64) -> Result<Claim<'_>, Resp> {
        let mut c = self.claims.lock().unwrap();
        match c.get(name) {
            Some(&a) if a == account => Err(Resp::error(409, "busy", format!("another change of {name:?} is under way; try again when it is done"))),
            Some(_) => Err(Resp::error(409, "name_taken", format!("the name {name:?} is taken"))),
            None => {
                c.insert(name.to_string(), account);
                Ok(Claim { core: self, name: name.to_string() })
            }
        }
    }

    fn deploy(&self, who: &TokenEntry, access: &Access, name: &str, r: &Req) -> Resp {
        let account = who.account;
        if let Err(e) = check_name(name) {
            return Resp::error(400, "bad_name", e);
        }
        // The ceiling for spaces (the manifest's `ticket` line); the Guardian reads its grants.
        let ticket = match r.param("ticket").map(|t| crate::util::query_decode(t)).as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            None => None,
            Some(t) if t.len() <= 1024 && t.bytes().all(|b| (0x20..0x7f).contains(&b)) => Some(t.to_string()),
            Some(_) => return Resp::error(400, "bad_ticket", "ticket: a grant list like read:shop:main, op:shop/mark_paid (printable ASCII, up to 1024 bytes)"),
        };
        let lang = match r.param("type").or(r.header("x-spark-type")) {
            Some(t) => match Lang::parse(t) {
                Some(l) => l,
                None => return Resp::error(400, "bad_type", format!("type {t:?}: use js, python or wasm")),
            },
            None if r.body.starts_with(b"\0asm") => Lang::Wasm,
            None => match r.header("content-type").map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase()) {
                Some(c) if c == "application/wasm" => Lang::Wasm,
                Some(c) if c.contains("python") => Lang::Python,
                _ => Lang::Js,
            },
        };
        // One source file up to SPARK_SOURCE_MAX_KB; a binary or a .tar.gz of a folder up to SPARK_WASM_MAX_KB.
        let archive = r.body.starts_with(&[0x1f, 0x8b]);
        let max = if lang == Lang::Wasm || archive { self.cfg.wasm_max } else { self.cfg.source_max };
        if r.body.is_empty() {
            return Resp::error(400, "empty", "send the source as the request body");
        }
        if r.body.len() > max {
            return Resp::error(413, "too_large", format!("{} source is {} bytes, the limit is {max}", lang.as_str(), r.body.len()));
        }
        // One source file, or a gzip'd tar of a folder (`?entry=src/index.js`, a `files/` folder
        // becomes the version's read-only file tree): the preview builder unpacks it.
        if lang != Lang::Wasm && !archive && std::str::from_utf8(&r.body).is_err() {
            return Resp::error(400, "bad_source", "the source is not UTF-8 text (or a .tar.gz of a folder)");
        }
        // `?exit_ip=DE` (or `off`): the app's Clean exit IP, kept with its variables.
        let exit_param = match r.param("exit_ip") {
            None => None,
            Some(v) => match spark_gw::exit_ip::parse_country(v) {
                Ok(Some(_)) if self.exit.is_none() => return Resp::error(403, "exit_ip_off", "Clean exit IP is not on this Spark server yet; deploy without exit_ip"),
                Ok(c) => Some(c),
                Err(e) => return Resp::error(400, "bad_exit_ip", e),
            },
        };
        let entry = r.param("entry").filter(|e| !e.is_empty());
        if entry.is_some_and(|e| e.len() > 256 || e.starts_with('/') || e.split('/').any(|p| p == ".." || p.is_empty())) {
            return Resp::error(400, "bad_entry", "entry: a relative path inside the archive");
        }
        if !self.builder.langs().contains(&lang) {
            return Resp::error(400, "unsupported_type", format!("{} apps cannot be deployed on this server (it builds: {})", lang.as_str(), self.builder.langs().iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ")));
        }
        // The name: someone else's, or one app too many, before anything is built.
        let _claim = match self.claim(name, account) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let prev = {
            let apps = self.apps.read().unwrap();
            match apps.get(name) {
                Some(a) if a.meta.account != account => return Resp::error(409, "name_taken", format!("the name {name:?} is taken")),
                Some(a) => Some(a.clone()),
                None => {
                    let mine = apps.values().filter(|a| a.meta.account == account && !a.hidden()).count();
                    // Names of `/v1/run` code (`_run-…`) are no apps of the account.
                    let pending = self.claims.lock().unwrap().iter().filter(|(n, a)| **a == account && n.as_str() != name && !n.starts_with('_') && !apps.contains_key(n.as_str())).count();
                    let limit = self.apps_limit(account, access) as usize;
                    if mine + pending >= limit {
                        return Resp::error(403, "app_limit", format!("this account may hold {limit} apps; delete one first"));
                    }
                    None
                }
            }
        };
        if self.state_bytes() >= self.cfg.state_max {
            eprintln!("[spark-serve] deploy of {name} refused: the state is full ({} MB of {} MB)", self.state_bytes() >> 20, self.cfg.state_max >> 20);
            return Resp::error(507, "server_full", "Uno Spark has no room for more apps right now; delete an app you do not need, or try again later");
        }
        if let Err(wait) = self.deploys.take(account, self.cfg.account_deploys_per_min) {
            return Resp::error(429, "rate_limited", format!("more than {} deploys a minute", self.cfg.account_deploys_per_min)).retry_after(wait);
        }
        // A remote cell system that is away: nothing to deploy to (the build would be thrown away)
        // — unless the spare cells have taken over: built for the cell system as always (for when
        // it is back), run here meanwhile.
        if self.cells_down() && self.spare_on().is_none() {
            return self.cells_unavailable(None);
        }
        // A cell system that runs another target than the builder compiles for would refuse every
        // artifact after the build: refused before it (the operator sees why in the journal).
        if let Some(e) = self.link_seen.lock().unwrap().1.clone() {
            eprintln!("[spark-serve] deploy of {name} refused: {e}");
            return Resp::error(503, "unavailable", "deploys are switched off on this server for now; tell the organisers").retry_after(60);
        }
        let Some(slot) = self.builds.take(BUILD_WAIT) else {
            return Resp::error(503, "builder_busy", "all builders are busy, try again in a minute").retry_after(30);
        };
        let seq = next_seq(prev.as_ref().map_or(0, |a| a.meta.seq));
        let t = Instant::now();
        let built = self.builder.build(&BuildRequest { account, app: name, seq, lang, source: &r.body, entry });
        drop(slot);
        let build_ms = t.elapsed().as_millis() as u64;
        let built = match built {
            Ok(b) => b,
            Err(BuildError::User(e) | BuildError::Heavy(e)) => {
                self.logs.note(name, &format!("deploy failed: {e}"));
                return Resp::error(400, "build_failed", e);
            }
            Err(BuildError::Unsupported(e)) => return Resp::error(400, "unsupported_type", e),
            Err(BuildError::Busy(e)) => return Resp::error(503, "builder_busy", e).retry_after(30),
            Err(BuildError::Internal(e)) => {
                eprintln!("[spark-serve] build of {name} (account {account}): {e}");
                return Resp::error(500, "build_error", "the build failed on our side; try again, and tell the organisers if it repeats");
            }
        };
        let now = now_iso();
        let mut env = prev.as_ref().map(|a| a.env.clone()).unwrap_or_default();
        if let Some(e) = exit_param {
            env.exit_ip = e;
        }
        let meta = AppMeta {
            name: name.to_string(),
            account,
            lang,
            seq,
            created: prev.as_ref().map_or(now.clone(), |a| a.meta.created.clone()),
            updated: now,
            source_sha256: crate::access::sha256_hex(&r.body),
            source_bytes: r.body.len() as u64,
            code_bytes: built.cwasm.len() as u64,
            bundle_bytes: built.bundle.as_ref().map_or(0, |b| b.len() as u64),
            shared_code: built.shared_code,
            own_engine: built.own_engine,
            entry: entry.map(str::to_string),
            run: None,
            ticket,
        };
        // Apps with an engine of their own (too large for the shared runtime) take tens of MB
        // each in the cell system's store: only `SPARK_OWN_ENGINE_MAX` of them at once.
        if built.own_engine {
            let others = self.apps.read().unwrap().values().filter(|a| a.meta.own_engine && a.meta.name != name).count();
            if others >= self.cfg.own_engine_max {
                self.logs.note(name, "deploy refused: too large for the shared engine, and no room for another app with an engine of its own");
                return Resp::error(
                    400,
                    "app_too_large",
                    format!(
                        "this app's code is too large for the shared engine (more than {} KB after bundling), and all {} places for larger apps with an engine of their own are taken; make the app smaller (fewer or lighter packages) or ask the organisers",
                        self.cfg.shared_max_app_kb, self.cfg.own_engine_max
                    ),
                );
            }
        }
        let old = prev.as_ref().map_or(0, App::disk_bytes);
        let new = meta.code_bytes + meta.source_bytes + meta.bundle_bytes;
        let after = self.state_bytes().saturating_sub(old) + new;
        if after > self.cfg.state_max {
            eprintln!("[spark-serve] deploy of {name} refused: {} MB would be over {} MB", after >> 20, self.cfg.state_max >> 20);
            return Resp::error(507, "server_full", format!("Uno Spark has no room for this app ({} MB) right now; delete an app you do not need, or try again later", new >> 20));
        }
        // The spaces its manifest declares (GAPS D2): made before the version goes live.
        let spaces = match self.deploy_spaces(account, name, seq, &r.body) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let version = Version { envelope: built.envelope, cwasm: built.cwasm, bundle: built.bundle };
        let source_bytes = meta.source_bytes;
        let exit_ip = env.exit_ip.clone();
        if let Err(e) = self.install(meta, env, &r.body, version, prev.is_none()) {
            return e;
        }
        self.logs.note(name, &format!("deployed version {seq} ({}, {source_bytes} bytes of source, built in {build_ms} ms)", lang.as_str()));
        let mut body = json!({
            "name": name,
            "url": format!("https://{name}.{}/", self.cfg.domain),
            "type": lang.as_str(),
            "version": seq,
            "build_ms": build_ms,
            "created": prev.is_none(),
            "exit_ip": exit_ip,
            "notes": ["env.KV is this account's own KV (shared by its apps); files and databases are not on Spark yet (calls fail with 'denied')"],
        });
        if let Some(s) = &spaces {
            body["spaces"] = crate::spaces::answer(s);
        }
        Resp::json(if prev.is_none() { 201 } else { 200 }, body)
    }

    /// `SPARK_SPACES_FROM_DEPLOY`: the spaces a folder's `spaces.json` declares, each created by
    /// the guardian if it is not there, as `account`'s (`crate::spaces`). `None`: off, or no
    /// manifest. A manifest or a definition refused is the deploy's 400; a guardian away, 503 —
    /// the spaces made before it stay (a deploy again finds them and goes on).
    fn deploy_spaces(&self, account: u64, name: &str, seq: u64, body: &[u8]) -> Result<Option<Vec<crate::spaces::Outcome>>, Resp> {
        use crate::spaces::{self, CreateError};
        let Some(g) = self.spaces_gw.as_deref() else { return Ok(None) };
        let mode = self.cfg.spaces_from_deploy;
        let file = match spaces::from_archive(body, 1 << 30) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(None),
            Err(e) => return Err(Resp::error(400, "bad_spaces", format!("{}: {e}", spaces::FILE))),
        };
        let declared = spaces::parse(&file, account, mode).map_err(|e| {
            self.logs.note(name, &format!("deploy refused: {e}"));
            Resp::error(400, "bad_spaces", e)
        })?;
        let mut out = Vec::with_capacity(declared.len());
        for d in &declared {
            match spaces::create(g, account, name, seq, mode, d) {
                Ok(o) => {
                    if o.created {
                        eprintln!("[spark-serve] deploy of {name} (account {account}): space {} created (id {})", o.space, o.id);
                        self.logs.note(name, &format!("space {} created", o.space));
                    }
                    out.push(o);
                }
                Err(CreateError::Refused(e)) => {
                    self.logs.note(name, &format!("deploy refused: {e}"));
                    return Err(Resp::error(400, "space_refused", e));
                }
                Err(CreateError::Unavailable(e)) => {
                    eprintln!("[spark-serve] deploy of {name} (account {account}): {e}");
                    return Err(Resp::error(503, "unavailable", "the data service did not answer while making the app's spaces; deploy again in a minute (spaces already made are kept)").retry_after(30));
                }
            }
        }
        Ok(Some(out))
    }

    /// Write a built version and make it current: on disk, in the gateway (or the spare cells
    /// while they run the calls), in the list of apps. The caller holds the name's claim.
    /// `created`: the name had no app before (its files go if this fails).
    fn install(&self, meta: AppMeta, env: AppEnv, source: &[u8], version: Version, created: bool) -> Result<(), Resp> {
        let name = meta.name.clone();
        let (name, seq, account) = (name.as_str(), meta.seq, meta.account);
        if let Err(e) = self.store.write_version(name, seq, meta.lang, source, &version, meta.shared_code) {
            eprintln!("[spark-serve] deploy of {name}: {e}");
            self.store.drop_version(name, seq);
            return Err(Resp::error(500, "storage_error", "could not save the app; try again"));
        }
        // While the spare cells run the calls, an app with an engine of its own needs its host
        // copy now (a call never builds): made in this deploy, before the swap, so calls to the
        // version in force do not wait for it. Minutes for JS/Python, seconds for wasm.
        let shared = meta.shared_code;
        if let (Some(sp), false, true) = (self.spare_on(), shared, self.spare_copies_on().is_some()) {
            let r = match self.builds.take(BUILD_WAIT) {
                Some(_slot) => self.spare_copy_build(sp, &meta, Some(source)),
                None => Err(BUILDERS_BUSY.into()),
            };
            if let Err(e) = r {
                // `activate_spare` below finds no copy and refuses (passing, or the copy's reason).
                eprintln!("[spark-serve] deploy of {name} (account {account}): {e}");
            }
        }
        // Swap the version in the gateway; the apps' list changes under the same lock, so a load
        // racing with this one never brings back the previous version.
        let lock = self.lock_of(name);
        let swap = lock.swap.lock().unwrap();
        let now_gen = self.gw.link_generation();
        self.spare_evict(name);
        let spare = self.spare_on();
        let res = match spare {
            Some(sp) => {
                // Loaded in the cell system on its first call after the link is back.
                self.resident.lock().unwrap().remove(name);
                self.activate_spare(sp, &meta, &env, &version)
            }
            None => self.activate(&meta, &env, &version),
        };
        if let Err(e) = res {
            drop(swap);
            self.store.drop_version(name, seq);
            if created {
                let _ = self.store.delete_app(name);
            }
            if self.transient(&e) {
                eprintln!("[spark-serve] deploy of {name} (account {account}) did not reach the cell system: {e}");
                self.logs.note(name, "deploy did not reach the app servers; the previous version (if any) stays; deploy again");
                return Err(self.cells_unavailable(Some(&e)));
            }
            self.logs.note(name, &format!("deploy refused: {e}"));
            return Err(Resp::error(400, "deploy_refused", e));
        }
        if created {
            if let Err(e) = self.store.set_env(name, &env) {
                eprintln!("[spark-serve] deploy of {name}: {e}");
            }
        }
        if let Err(e) = self.store.set_meta(&meta) {
            // Running, but a restart would bring back the previous version (or nothing).
            eprintln!("[spark-serve] deploy of {name}: {e}");
            self.logs.note(name, "warning: the new version runs but was not saved; deploy again");
        }
        self.store.prune_versions(name, seq);
        let had_ticket = meta.ticket.is_some();
        let before = self.apps.write().unwrap().insert(name.to_string(), App { meta, env, error: None });
        if !had_ticket && before.is_some_and(|a| a.meta.ticket.is_some()) {
            // The new manifest has no ticket line: the guardian forgets the old ceiling (an old
            // one left behind would let the running app keep rights its manifest no longer names).
            self.forget_ceiling(account, name);
        }
        // The host copy of the previous version is stale; the new one is made in the background
        // (or was made above, while the spare cells run the calls).
        if let Some(sp) = self.spare_copies_on().filter(|_| !shared) {
            if !sp.copies.lock().unwrap().get(name).is_some_and(|c| c.seq == seq) {
                self.spare_copy_drop(name);
                self.spare_want(sp, name);
            }
        }
        match spare {
            None => {
                self.resident.lock().unwrap().insert(name.to_string(), (Instant::now(), now_gen));
                drop(swap);
                self.make_room(name);
            }
            Some(sp) => {
                drop(swap);
                self.spare_make_room(sp, name);
            }
        }
        Ok(())
    }

    fn delete(&self, account: u64, name: &str) -> Resp {
        if let Err(e) = self.owned(account, name) {
            return e;
        }
        let _claim = match self.claim(name, account) {
            Ok(c) => c,
            Err(e) => return e,
        };
        self.remove_app(name);
        Resp::json(200, json!({"deleted": name}))
    }

    /// Out of the gateway, the spare cells, the list and the disk (the caller holds its claim).
    fn remove_app(&self, name: &str) {
        let lock = self.lock_of(name);
        {
            let _swap = lock.swap.lock().unwrap();
            let gone = self.apps.write().unwrap().remove(name);
            self.resident.lock().unwrap().remove(name);
            // its timers on a node that keeps them go with it (while the deploy is still there);
            // not dropped (no link, or not loaded on the node now): before the same account's next
            // app of this name runs there. Only with such a node (review 11.11: without one every
            // delete was written down for good)
            let dropped = self.gw.node_timers_drop(name);
            let left = match dropped {
                Some(Ok(())) => false,
                Some(Err(_)) => true,
                None => self.gw.node_keeps_timers(),
            };
            if let (true, Some(t), Some(a)) = (left, &self.timers, &gone) {
                if self.cfg.cell.is_some() {
                    t.node_drop_later(name, a.meta.account);
                }
            }
            if let Some(Err(e)) = dropped {
                eprintln!("[spark-serve] delete {name}: its timers on the node stay there until a new app of this name: {e}");
            }
            self.gw.undeploy(name);
            if let Some(a) = gone.filter(|a| a.meta.ticket.is_some()) {
                self.forget_ceiling(a.meta.account, name);
            }
            self.spare_evict(name);
            self.spare_copy_drop(name);
        }
        self.locks.lock().unwrap().remove(name);
        self.logs.remove(name);
        if let Some(t) = &self.timers {
            t.drop_app(name);
        }
        if let Err(e) = self.store.delete_app(name) {
            eprintln!("[spark-serve] delete {name}: {e}");
        }
    }

    /// Apply a new environment: the same signed version, deployed again with it.
    fn set_env(&self, account: u64, name: &str, f: impl FnOnce(&mut AppEnv) -> Result<(), String>) -> Resp {
        if let Err(e) = self.owned(account, name) {
            return e;
        }
        let _claim = match self.claim(name, account) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let Ok(mut app) = self.owned(account, name) else { return Resp::error(404, "not_found", format!("you have no app {name:?}")) };
        if let Err(e) = f(&mut app.env) {
            return Resp::error(400, "bad_env", e);
        }
        let vars: HashMap<String, String> = app.env.vars.clone().into_iter().collect();
        if let Err(e) = spark_gw::check_env(&vars) {
            return Resp::error(400, "bad_env", e);
        }
        // Loaded: the same version again with the new environment; not loaded: its next load
        // takes the new one.
        let lock = self.lock_of(name);
        let _swap = lock.swap.lock().unwrap();
        // The spare cells load it again with the new variables at its next call there.
        self.spare_evict(name);
        if self.is_resident(name) {
            let res = self.store.read_version(name, app.meta.seq).and_then(|v| self.activate(&app.meta, &app.env, &v));
            if let Err(e) = res {
                eprintln!("[spark-serve] new environment of {name}: {e}");
                if !self.transient(&e) {
                    return Resp::error(500, "env_error", "could not apply the variables; try again");
                }
                // The cell system is away: saved below, the next call deploys with it.
                self.resident.lock().unwrap().remove(name);
            }
        }
        if let Err(e) = self.store.set_env(name, &app.env) {
            eprintln!("[spark-serve] env of {name}: {e}");
            return Resp::error(500, "storage_error", "applied, but not saved: set them again");
        }
        let view = env_view(&app.env);
        self.apps.write().unwrap().insert(name.to_string(), app);
        Resp::json(200, view)
    }

    fn set_vars(&self, account: u64, name: &str, r: &Req) -> Resp {
        let vars: HashMap<String, String> = match serde_json::from_slice(&r.body) {
            Ok(v) => v,
            Err(_) => return Resp::error(400, "bad_json", "send a JSON object of strings: {\"NAME\": \"value\"}"),
        };
        self.set_env(account, name, |env| {
            for k in vars.keys() {
                if !valid_var(k) {
                    return Err(format!("variable {k:?}: letters, digits and '_', a letter or '_' first, up to 64"));
                }
                if env.secrets.contains_key(k) {
                    return Err(format!("{k:?} is a secret of this app; delete the secret first"));
                }
            }
            env.vars = vars.into_iter().collect();
            Ok(())
        })
    }

    fn put_secret(&self, account: u64, name: &str, secret: &str, r: &Req) -> Resp {
        #[derive(serde::Deserialize)]
        struct In {
            value: String,
            #[serde(default)]
            hosts: Vec<String>,
            #[serde(default)]
            readable: bool,
        }
        let s: In = match serde_json::from_slice(&r.body) {
            Ok(s) => s,
            Err(_) => return Resp::error(400, "bad_json", "send {\"value\": \"...\", \"hosts\": [\"api.example.com\"], \"readable\": false}"),
        };
        if !spark_gw::secrets::valid_name(secret) {
            return Resp::error(400, "bad_name", "secret names use A-Z, 0-9 and '_', up to 64");
        }
        if s.value.len() > SECRET_VALUE_MAX || s.value.contains('\0') {
            return Resp::error(400, "bad_secret", format!("a secret is up to {SECRET_VALUE_MAX} bytes, without NUL"));
        }
        if s.hosts.len() > 16 || !s.hosts.iter().all(|h| valid_host_pattern(h)) {
            return Resp::error(400, "bad_hosts", "hosts: up to 16 host names, `*.example.com` for subdomains");
        }
        let secret = secret.to_string();
        self.set_env(account, name, move |env| {
            if env.vars.contains_key(&secret) {
                return Err(format!("{secret:?} is a public variable of this app; remove it first"));
            }
            if !env.secrets.contains_key(&secret) && env.secrets.len() >= SECRETS_MAX {
                return Err(format!("an app has up to {SECRETS_MAX} secrets"));
            }
            env.secrets.insert(secret, SecretRec { value: s.value, hosts: s.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(), readable: s.readable });
            Ok(())
        })
    }

    fn delete_secret(&self, account: u64, name: &str, secret: &str) -> Resp {
        let secret = secret.to_string();
        self.set_env(account, name, move |env| env.secrets.remove(&secret).map(|_| ()).ok_or_else(|| format!("no secret {secret:?}")))
    }

    // ------------------------------------------------------------------ shutdown

    /// After the listener stopped: let the calls in flight finish (up to `drain`), then save.
    pub fn finish(&self, drain: Duration) {
        self.draining.store(true, Ordering::Release);
        if !self.calls.wait_idle(drain) {
            eprintln!("[spark-serve] {} calls still running after {} s; saving anyway", self.calls.in_use(), drain.as_secs());
        }
        self.save();
    }

    /// KV snapshot and usage lines now.
    pub fn save(&self) {
        if let Some(kv) = &self.kv {
            match kv.save() {
                Ok(Some(n)) => eprintln!("[spark-serve] KV saved ({n} bytes, {} keys)", kv.keys()),
                Ok(None) => {}
                Err(e) => eprintln!("[spark-serve] KV snapshot FAILED: {e}"),
            }
        }
        if let Err(e) = self.usage.flush() {
            eprintln!("[spark-serve] usage: {e}");
        }
    }

    pub fn kv(&self) -> Option<&Arc<SnapKv>> {
        self.kv.as_ref()
    }

    /// The apps' KV moving to the node (`SPARK_KV_FROM=memory`), if it is.
    pub fn kv_move(&self) -> Option<&Arc<spark_gw::kv_move::MovingKv>> {
        self.kv_move.as_ref()
    }

    /// The next account the plan (`SPARK_KV_MOVE`, `SPARK_KV_MOVE_BACK`) wants elsewhere, moved;
    /// a move runs to its end on the caller's thread. False: nothing to do.
    pub fn kv_move_tick(&self) -> bool {
        let Some(m) = &self.kv_move else { return false };
        match m.tick_with(|account| self.gw.edge_kv_revoke(account)) {
            None => false,
            Some(r) => {
                if !r.ok {
                    eprintln!("[spark-serve] KV move of account {} NOT done, the account stays where it was: {}", r.account, r.error.as_deref().unwrap_or("?"));
                }
                true
            }
        }
    }
}

fn env_view(env: &AppEnv) -> Value {
    json!({
        "vars": env.vars,
        "secrets": env.secrets.iter().map(|(k, s)| json!({"name": k, "hosts": s.hosts, "readable": s.readable})).collect::<Vec<_>>(),
    })
}

fn to_resp(out: HttpOut) -> Resp {
    let headers = out
        .headers
        .into_iter()
        .filter(|(k, _)| !hop_by_hop(k))
        .map(|(k, v)| if k.eq_ignore_ascii_case("set-cookie") { (k, host_only_cookie(&v)) } else { (k, v) })
        .collect();
    Resp { status: out.status, headers, body: out.body }
}

/// All apps are subdomains of one domain: a cookie with `Domain=` would reach every other app
/// (and could overwrite theirs). Without the attribute it stays with the app that set it.
fn host_only_cookie(v: &str) -> String {
    // The first part is the cookie itself (it may be called `domain`), the rest are attributes.
    let mut parts = v.split(';');
    let first = parts.next().unwrap_or("");
    std::iter::once(first).chain(parts.filter(|a| !a.trim_start().get(..7).is_some_and(|p| p.eq_ignore_ascii_case("domain=")))).collect::<Vec<_>>().join(";")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_stats_line_shows_window_maxima_as_values() {
        let before = vec![("cpu_ticks".to_string(), 100), ("bk_gap_max".to_string(), 10_360), ("mg_busy_op".to_string(), 8), ("same".to_string(), 1)];
        let now = vec![
            ("cpu_ticks".to_string(), 130),
            ("bk_gap_max".to_string(), 331_438),
            ("mg_busy_op".to_string(), 6),
            ("same".to_string(), 1),
            ("nl_tx_wait_max".to_string(), 700),
            ("new_total".to_string(), 5),
        ];
        assert_eq!(
            cell_stats_changes(&before, &now),
            ["cpu_ticks +30", "bk_gap_max =331438", "mg_busy_op =6", "nl_tx_wait_max =700", "new_total +5"]
        );
        // a window maximum that stayed is not a change (nothing happened in the window)
        assert_eq!(cell_stats_changes(&now, &now), Vec::<String>::new());
    }

    #[test]
    fn cookies_stay_with_their_app() {
        assert_eq!(host_only_cookie("sid=1; Domain=.spark.test; Path=/; HttpOnly"), "sid=1; Path=/; HttpOnly");
        assert_eq!(host_only_cookie("sid=1;domain=spark.test"), "sid=1");
        assert_eq!(host_only_cookie("sid=1; Path=/"), "sid=1; Path=/");
        assert_eq!(host_only_cookie("domainx=1; Secure"), "domainx=1; Secure");
        assert_eq!(host_only_cookie("domain=x; Domain=spark.test"), "domain=x");
    }

    #[test]
    fn names() {
        for ok in ["abc", "my-bot", "a1-2-3", "x".repeat(32).as_str()] {
            assert_eq!(check_name(ok), Ok(()), "{ok}");
        }
        for bad in ["ab", "Abc", "1abc", "abc-", "a--b", "a_b", "a.b", "api", "www", "admin", "", &"x".repeat(33), "ééé"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert!(valid_var("API_URL") && valid_var("_X") && valid_var("a1"));
        assert!(!valid_var("1A") && !valid_var("A-B") && !valid_var("") && !valid_var("_"));
    }
}
