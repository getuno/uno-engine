// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Settings of the preview front, all from the environment (the systemd unit's
//! `EnvironmentFile`, deploy/spark-serve.env.example). Every number has a default; only the
//! domain is required.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Where exit routes come from (`Config::exit_ip`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitMode {
    Off,
    Console,
    File(PathBuf),
}

/// The demo key of the uno.place landings (`uno_demo`, core/demo.rs): `SPARK_DEMO_ACCOUNT` turns
/// it on — the Uno account the example runs as (a free service account without computers, so its
/// `fetch` goes through Uno's shared address); `SPARK_DEMO_CODE_SHA256` — the codes it runs (sha256
/// of `<lang>\n<code>`, as `x-spark-code-hash`; comma separated); `SPARK_DEMO_COUNTRIES` (default
/// US,UK,DE,FR,IT,PL,ES,JP); runs per client address a minute and a UTC day
/// (`SPARK_DEMO_PER_IP_MIN` 10, `SPARK_DEMO_PER_IP_DAY` 100), for everyone a UTC day
/// (`SPARK_DEMO_DAY` 240), at once (`SPARK_DEMO_AT_ONCE` 2).
#[derive(Clone, Debug)]
pub struct DemoConfig {
    pub account: u64,
    pub code_hashes: Vec<String>,
    pub countries: Vec<String>,
    pub per_ip_min: u32,
    pub per_ip_day: u32,
    pub day_total: u32,
    pub at_once: usize,
}

impl DemoConfig {
    fn from_env() -> Result<Option<DemoConfig>, String> {
        let Some(a) = var("SPARK_DEMO_ACCOUNT") else { return Ok(None) };
        let account: u64 = a.parse().ok().filter(|&n| n > 0).ok_or_else(|| format!("SPARK_DEMO_ACCOUNT={a:?}: the number of the Uno account the demo runs as"))?;
        let mut code_hashes = Vec::new();
        for h in var("SPARK_DEMO_CODE_SHA256").unwrap_or_default().split([',', ' ']).filter(|x| !x.is_empty()) {
            let h = h.strip_prefix("sha256:").unwrap_or(h).to_ascii_lowercase();
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("SPARK_DEMO_CODE_SHA256: {h:?} is not a sha256 in hex"));
            }
            code_hashes.push(h);
        }
        if code_hashes.is_empty() {
            return Err("SPARK_DEMO_ACCOUNT needs SPARK_DEMO_CODE_SHA256: the hash of the code the demo key runs".into());
        }
        let mut countries = Vec::new();
        for c in var("SPARK_DEMO_COUNTRIES").unwrap_or_else(|| "US,UK,DE,FR,IT,PL,ES,JP".into()).split([',', ' ']).filter(|x| !x.is_empty()) {
            match spark_gw::exit_ip::parse_country(c) {
                Ok(Some(c)) => countries.push(c),
                _ => return Err(format!("SPARK_DEMO_COUNTRIES: {c:?} is not a two-letter country code")),
            }
        }
        if countries.is_empty() {
            return Err("SPARK_DEMO_COUNTRIES is empty".into());
        }
        Ok(Some(DemoConfig {
            account,
            code_hashes,
            countries,
            per_ip_min: num("SPARK_DEMO_PER_IP_MIN", 10u32)?.max(1),
            per_ip_day: num("SPARK_DEMO_PER_IP_DAY", 100u32)?,
            day_total: num("SPARK_DEMO_DAY", 240u32)?,
            at_once: num("SPARK_DEMO_AT_ONCE", 2usize)?.max(1),
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvMode {
    /// In memory, snapshot on disk every few seconds and at shutdown (survives a restart).
    Memory,
    /// The KV service (`internal/kv`): `spark_gw::kv_http::HttpKv`, wired in
    /// `kv::service_kv`.
    Service,
    /// The guardian PD of the cell system over the data link (`SPARK_CELL_DATA`):
    /// `spark_gw::kv_link::LinkKv` — the apps' KV lives in the node's data, the node's edge
    /// requests reach the same keys (GAPS D1).
    Cell,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Where the front listens: loopback, behind the node's TLS proxy.
    pub listen: SocketAddr,
    /// Apps live at `<name>.<domain>`, the control API at `api.<domain>`.
    pub domain: String,
    pub state_dir: PathBuf,
    /// Tokens and switches (`access.rs`); re-read on SIGHUP.
    pub access_file: PathBuf,
    /// `SPARK_AUTH=uno`: the control API also takes Uno tokens (`uno.rs`), checked at this console
    /// (`SPARK_UNO_CONSOLE`, default https://console.uno.place). `None`: `spk_` tokens only.
    pub uno_console: Option<String>,
    /// The gateway's own token for the console (`SPARK_UNO_GATEWAY_TOKEN_FILE`, a file, 0600):
    /// sent as `X-Uno-Spark-Gateway` with each sign-in so the console's answer may carry the
    /// account's machine key (`machines.rs`). `None`: no machine keys come.
    pub uno_gateway_token_file: Option<PathBuf>,
    /// Clean exit IP for apps' `fetch` (`exit.rs`, docs/EXIT_IP.md): `SPARK_EXIT_IP=console` asks
    /// the console where an account's requests to a country go out (needs `SPARK_AUTH=uno` and
    /// `SPARK_UNO_GATEWAY_TOKEN_FILE`); `SPARK_EXIT_ROUTES_FILE` — a fixed table (dev, demos);
    /// unset or `off` — no exit addresses (a request that asks for one is refused).
    pub exit_ip: ExitMode,
    /// The guard of the shared address (`spark_gw::exit_ip::ExitLimits`): `SPARK_EXIT_POOL_DAY_FREE`
    /// 500, `SPARK_EXIT_POOL_DAY_PAID` 5000, `SPARK_EXIT_POOL_INFLIGHT` 2, `SPARK_EXIT_OWN_INFLIGHT`
    /// 16, `SPARK_EXIT_FANOUT_HOSTS` 30 in `SPARK_EXIT_FANOUT_WINDOW_S` 600, closed for
    /// `SPARK_EXIT_FANOUT_BLOCK_S` 3600, `SPARK_EXIT_POOL_DAY_TOTAL` 20000 a country a day for all
    /// accounts together (0 — none).
    pub exit_limits: spark_gw::exit_ip::ExitLimits,
    /// The demo key of the landings (`DemoConfig`); `None` — off (`uno_demo` is then just a wrong token).
    pub demo: Option<DemoConfig>,
    /// Apps (Sparks) an Uno account may hold are its plan's (`plan::limits(plan).sparks`:
    /// 3/5/20/50/200). These only lower it: on Free / on any paid plan
    /// (`SPARK_UNO_APPS_FREE`, `SPARK_UNO_APPS_PAID`; unset or 0 — the plan's).
    pub uno_apps_free: Option<u32>,
    pub uno_apps_paid: Option<u32>,
    /// Uno AI for the apps (`env.AI`): the model gateway (`SPARK_AI_URL`, its
    /// `/v1/chat/completions`), paid with the account's own `unollm_` key from the console
    /// (`ai.rs`). `None`: AI is off for every app.
    pub ai_url: Option<String>,
    /// What an app's `"model": "default"` (or none) asks the model gateway for (`SPARK_AI_MODEL`).
    pub ai_model: String,
    /// Uno machines (docs/RUN_LINUX.md): `POST /v1/run` with `cmd` and an app's `env.UNO.run`, paid
    /// with the account's own machine key from the console (`machines.rs`). `SPARK_UNO_MACHINES`:
    /// `off` (default), `all`, or the Uno accounts allowed (`100,200`). Needs `SPARK_AUTH=uno`.
    pub uno_machines: spark_gw::uno_machines::Access,
    /// The boxes API, `SPARK_UNO_MACHINES_URL`; default the console (`SPARK_UNO_CONSOLE`).
    pub uno_machines_url: Option<String>,
    /// Ceilings on a machine from Spark, below the key's own: the largest size
    /// (`SPARK_UNO_MACHINES_MAX_SIZE`, small), the longest and the default lifetime
    /// (`SPARK_UNO_MACHINES_MAX_TTL_S` 900, `SPARK_UNO_MACHINES_TTL_S` 300), runs a minute per
    /// account (`SPARK_UNO_MACHINES_RUNS_PER_MIN`, 10). Never above medium / 3600 s / 60.
    pub uno_machines_caps: spark_gw::uno_machines::Caps,
    /// Longest one `POST /v1/run` with `cmd` may take, the command's wait included: the front asks
    /// the API for at most ~85 s at a time and polls the run for the rest. `SPARK_RUN_LINUX_MAX_S`,
    /// default 300, 10…3600.
    pub run_linux_max: Duration,
    /// Linux runs waited for at once, all accounts together (each holds a worker thread).
    /// `SPARK_RUN_LINUX_INFLIGHT`, default 32.
    pub run_linux_inflight: usize,
    /// `SPARK_LINUX_CELL`: the Linux image (`rv32fn.snap.wasm`) that answers the Linux form of
    /// `/v1/run` from a cell of this gateway (docs/RUN_LINUX.md §7); `None`: machines only.
    pub linux_cell: Option<PathBuf>,
    /// `SPARK_LINUX_CELL_ACCOUNTS`: whose commands the cell takes — `machines` (the accounts of
    /// `SPARK_UNO_MACHINES`; `None`), `all`, or account ids.
    pub linux_cell_accounts: Option<spark_gw::uno_machines::Access>,
    /// `SPARK_LINUX_CELL_DEFAULT`: where a plain command goes when the cell and a machine could
    /// both take it: `cell` (true) or `machine` (false, the default).
    pub linux_cell_default: bool,
    /// `SPARK_LINUX_CELL_TIMEOUT_S`: a command's limit in the cell when the request names none.
    pub linux_cell_timeout: Duration,
    /// `SPARK_LINUX_CELL_MAX_TIMEOUT_S`: the longest a command in the cell may ask for.
    pub linux_cell_max_timeout: Duration,
    /// `SPARK_LINUX_CELL_CPU_MS`: host CPU one command's cell may spend (the emulator's).
    pub linux_cell_cpu_ms: u64,
    /// Timers and schedules of apps (`env.TIMERS`, `src/timers.rs`): `SPARK_TIMERS` (`on`, the
    /// default, or `off`); timers an app keeps, Free/paid (`SPARK_TIMERS_MAX_FREE` 10,
    /// `SPARK_TIMERS_MAX_PAID` 100); least time between two calls of one app by its timers, s
    /// (`SPARK_TIMERS_GAP_FREE_S` 60, `SPARK_TIMERS_GAP_PAID_S` 1); attempts of one firing
    /// (`SPARK_TIMERS_ATTEMPTS` 5); calls by timers under way at once (`SPARK_TIMERS_PARALLEL` 8).
    pub timers: bool,
    pub timers_limits: crate::timers::Limits,
    pub timers_parallel: usize,
    /// A node that keeps the timers of apps it has not deployed (`caps=timers-due`) is asked this
    /// often which apps to load before their timers come, and for timers this far ahead
    /// (`SPARK_TIMERS_DUE_EVERY_S` 5, zero: never; `SPARK_TIMERS_DUE_AHEAD_S` 120).
    pub timers_due_every: Duration,
    pub timers_due_ahead: Duration,
    /// The preview signing key (private), for the builder. `None`: no builder that signs.
    pub sign_key: Option<PathBuf>,
    /// `preview` (default: the preview builder; wasm only until crates/spark-builder is wired),
    /// `dev` (feature `dev-builder`: in-process compile, TEST key), `none`.
    pub builder: String,
    pub kv: KvMode,
    /// Where the KV service answers (`https://`), service mode.
    pub kv_url: Option<String>,
    /// The gateway's token for the KV service (the service's `KV_SERVICE_TOKEN`): a file, 0600.
    pub kv_token_file: PathBuf,
    /// Connect / whole-exchange deadlines of one KV request, service mode.
    pub kv_connect: Duration,
    pub kv_timeout: Duration,
    /// All KV data of all accounts together (memory mode).
    pub kv_total_max: u64,
    /// `SPARK_KV=cell` with `SPARK_KV_FROM=memory`: the apps' KV moves account by account from
    /// this gateway's KV (the snapshot, as in memory mode) to the node's (docs/KV_MIGRATION.md).
    /// `SPARK_KV_MOVE`: `all`, `none` (default) or account numbers; `SPARK_KV_MOVE_BACK`: account
    /// numbers to bring back (the rollback); `SPARK_KV_MOVE_PAUSE_MS`: how long an account's writes
    /// may wait at its switch (3000).
    pub kv_from_memory: bool,
    pub kv_move: spark_gw::kv_move::MovePlan,
    pub kv_move_pause: Duration,
    /// The Guardian of Uno Foundation spaces (`space.*` host calls): its base URL
    /// (`SPARK_SPACE_URL`, `https://` or loopback), or the word `cell`: over the data link to the
    /// cell system (`SPARK_CELL_DATA`; the guardian PD answers). `None`: apps get no spaces.
    pub space_url: Option<String>,
    /// The data link to the cell system (spark-gw `data_link.rs`): `link:HOST:PORT` (the
    /// authenticated channel, key in `SPARK_LINK_KEY`) or `HOST:PORT` (the native model). Carries
    /// `space.*` calls to the guardian PD (`SPARK_SPACE_URL=cell`) and the data node's copy
    /// stream to its keeper. `SPARK_CELL_DATA`; `None`: no data link.
    pub cell_data: Option<String>,
    /// The guardian PD's op module (DATA_LINK.md §5.2 (6)): the artifact compiled for the cell
    /// system and its signed manifest, `(FND_OPRUN_CWASM, FND_OPRUN_SIGNED)`; the gateway deploys
    /// it under `OPRUN_DEPLOY` at the start of every session. `None`: the guardian's custom ops
    /// answer `503` (built-in ops work).
    pub fnd_oprun: Option<(PathBuf, PathBuf)>,
    /// Where the copy keeper (`uno-repl-recv`) listens, for the copy stream tunnelled over the data
    /// link: `HOST:PORT`. `SPARK_REPL_LOCAL`; `None`: the node's copy connections are refused.
    pub repl_local: Option<String>,
    /// The gateway's service token for the Guardian's internal entry: a file, 0600.
    pub space_token_file: PathBuf,
    /// `SPARK_SPACES_FROM_DEPLOY` (GAPS D2, `crate::spaces`): `off` (default) — a deploy's
    /// `spaces.json` is not looked at; `account` — its spaces are created at deploy, names per
    /// account; `global` — created at deploy, one name for everyone. Needs `SPARK_SPACE_URL`.
    pub spaces_from_deploy: crate::spaces::Mode,
    pub kv_snapshot_every: Duration,

    /// Open client connections (the proxy's, mostly keep-alive).
    pub max_conns: usize,
    /// Invocations running at once, all accounts together.
    pub max_inflight: usize,
    /// How long a request waits for a free invocation slot before 503.
    pub queue_wait: Duration,
    /// Requests a second per account, all its apps together, are the plan's (`plan::limits(plan).rps`:
    /// 5/10/25/100/300, a token bucket with a burst of twice that). This is an extra
    /// ceiling on top, requests a minute per account (`SPARK_ACCOUNT_RPM`; unset or 0 — none): it
    /// can only lower the plan's rate, never raise it.
    pub account_rpm: Option<u32>,
    /// TESTS ONLY, never from the environment: requests a second per account in place of the
    /// plan's (the suites call apps in tight loops).
    pub rps_dev_override: Option<u32>,
    /// Deploys per minute per account.
    pub account_deploys_per_min: u32,
    /// Builds running at once (each one can take several cores for seconds).
    pub max_builds: usize,
    /// Apps kept in memory at once (the least recently called is unloaded): `SPARK_MAX_LOADED`.
    pub max_loaded: usize,
    /// An app not called for this long is unloaded (loaded again on its next call); zero: never.
    pub idle_unload: Duration,
    /// A seL4 node with its own HTTPS entry (`caps=edge`) keeps every deploy of this server's
    /// apps: neither `SPARK_IDLE_UNLOAD_S` nor `SPARK_MAX_LOADED` takes one off it, or the entry
    /// would answer 404 for that app until its next call through this server. The node makes its
    /// own room (idle cells evicted, the deploy stays) and refuses a deploy it has no room for.
    /// `SPARK_EDGE_KEEP_LOADED=0`: unloaded as before (a way back).
    pub edge_keep_loaded: bool,
    /// All apps' files together (code, sources, file trees) plus the KV: `SPARK_STATE_MAX_MB`.
    pub state_max: u64,
    /// Source of a JS or Python app (bytes).
    pub source_max: usize,
    /// A `.wasm` app (bytes).
    pub wasm_max: usize,
    /// Lines of log kept per app (in memory).
    pub log_lines: usize,

    pub header_timeout: Duration,
    /// Whole request body, from the end of the head.
    pub body_timeout: Duration,
    /// A connection is closed after this long, whatever it does.
    pub conn_max: Duration,
    /// On SIGTERM: how long calls in flight may finish.
    pub drain: Duration,
    pub usage_every: Duration,

    /// Outgoing `fetch` from apps.
    pub fetch: bool,
    /// Addresses or networks apps may never fetch (`SPARK_FETCH_DENY`: `1.2.3.4`, `1.2.3.0/24`,
    /// comma or space separated), on top of private ranges, this server's own addresses and the
    /// cell system's, which are always denied. The operator's own infrastructure (console, API
    /// origin, gateway hosts) is named here, not in the code: a production front
    /// (`SPARK_AUTH=uno`) with fetch on does not start without it ([`Config::check_fetch_deny`]).
    pub fetch_deny: Vec<spark_gw::fetch::DenyNet>,
    /// TESTS ONLY, never from the environment: exact addresses apps may fetch despite the guard
    /// (a mock server on loopback).
    pub fetch_dev_allow: Vec<std::net::SocketAddr>,
    /// Allow a binary that trusts a TEST signing key outside the dev builder.
    pub allow_test_keys: bool,

    /// Where apps run: `None` — in this process (the preview); `Some(addr)` — on a remote cell
    /// system, `link:HOST:PORT` (seL4 over the authenticated channel, key file in
    /// `SPARK_LINK_KEY`) or `HOST:PORT` (the native model `spark-cell-sim`, tests). `SPARK_CELL`.
    pub cell: Option<String>,
    /// Target the builder compiles for and the cell system must announce: `None` — this host's
    /// (the in-process cell, the native model); `x86_64-unknown-none` — seL4 cells on x86
    /// (SSE3…SSE4.2 code, docs/X86_COMPONENTS.md §5). `SPARK_CELL_TARGET`; default by `SPARK_CELL`.
    pub cell_target: Option<String>,
    /// How often the link to a remote cell system is kept (reconnect, idle probe).
    pub link_every: Duration,
    /// Spare cells in this process while the remote cell system is away (docs/FAILOVER.md):
    /// `SPARK_CELL_FALLBACK=local` (needs `SPARK_CELL`); off by default.
    pub spare: bool,
    /// The link down this long → calls run on the spare cells. `SPARK_FALLBACK_AFTER_MS`, 10 000.
    pub spare_after: Duration,
    /// The link up and steady this long → calls go back to the cell system. `SPARK_FALLBACK_BACK_S`, 300.
    pub spare_back: Duration,
    /// Apps loaded in the spare cells at most. `SPARK_FALLBACK_MAX_LOADED`, 32.
    pub spare_max_loaded: usize,
    /// Host copies of apps with an engine of their own (wasm, JS/Python too large for the shared
    /// runtime), built in the background and kept on disk for the spare cells (docs/FAILOVER.md):
    /// at most this many, the least recently used go. `SPARK_FALLBACK_COPIES`, 16; 0 — none (such
    /// apps answer 503 while the cell system is away).
    pub spare_copies: usize,
    /// ... and at most this many bytes of them together. `SPARK_FALLBACK_COPIES_MB`, 512.
    pub spare_copies_max: u64,
    /// The remote cell system back (after a reboot, or while calls are still on the spare cells):
    /// this many of the apps called last are loaded into it again, in the background.
    /// `SPARK_REWARM_APPS`, 8; 0 — on their next call only.
    pub rewarm_apps: usize,
    /// A node with its own entry that keeps every app (`edge_keep_loaded`): after its reboot
    /// *every* app of this server is deployed to it again — the most recently called first, any
    /// asked for at its entry ahead of the rest — and its entry answers 503 `unavailable` with
    /// `Retry-After` for those not back yet, not 404 (`caps=coming`, docs/CONTROL_CHANNEL.md §12).
    /// `SPARK_REWARM_ALL`, on; `0` — `SPARK_REWARM_APPS` of them, as before.
    pub rewarm_all: bool,
    /// ... this many deploys at once (`SPARK_REWARM_PARALLEL`, 4; the link uploads one artifact at
    /// a time whatever this is, the rest overlaps) ...
    pub rewarm_parallel: usize,
    /// ... at most this many MiB of artifacts a second (`SPARK_REWARM_MIB_S`, 16; 0 — as fast as
    /// the link goes), so the calls on the link keep their room.
    pub rewarm_mib_s: u64,
    /// The remote cell system's counters are read this often; their change is logged for every
    /// stretch with a slow call (spark-gw `slow_call`), and every 5 minutes as a baseline.
    /// `SPARK_CELL_STATS_S`, 5; 0 — never.
    pub cell_stats_every: Duration,
    /// The seL4 node's own certificate (docs/EDGE_CELLS.md, certificate) from an ACME CA over
    /// DNS-01 (`spark_gw::acme`), needs `SPARK_CELL`: `SPARK_ACME_DIRECTORY` (the CA's directory
    /// URL; unset — off), `SPARK_ACME_DNS` (the zone of `SPARK_DOMAIN`), `SPARK_ACME_CONTACT`
    /// (`mailto:`), `SPARK_ACME_ACCOUNT_KEY` (default `<state>/acme/account.key`),
    /// `SPARK_ACME_EVERY_S` (how often the keeper looks, 300), `SPARK_ACME_NODE_CSR` (1; 0 — a
    /// request the node says by itself waits for the keeper's round, as before).
    pub acme: Option<AcmeSettings>,
    /// Apps with an engine of their own while shared runtimes are on (docs/SHARED_RUNTIME.md):
    /// JS/Python apps too large for the shared runtime. `SPARK_OWN_ENGINE_MAX`, default 10.
    pub own_engine_max: usize,
    /// Largest app code on a shared runtime, KiB (the builder's limit, for the error text).
    /// `SPARK_SHARED_MAX_APP_KB`, default 256.
    pub shared_max_app_kb: u64,
    /// `POST /v1/run` (docs/RUN_INLINE.md): largest `.wasm` sent inline, bytes.
    /// `SPARK_RUN_MAX_WASM_MB`, default 2 (compiling for the seL4 cells: Rust 1.4 MB ~1.6 s, Go
    /// 3.6 MB ~30 s). JS and Python are capped by `SPARK_SHARED_MAX_APP_KB`.
    pub run_wasm_max: usize,
    /// Longest compile step of a `/v1/run` build; past it the build stops (the builder is not
    /// held) and the code is refused with the advice to deploy it. `SPARK_RUN_COMPILE_MAX_S`, 10.
    pub run_compile_max: Duration,
    /// New codes built per account and minute (a code already built is no build). `SPARK_RUN_BUILDS_PER_MIN`, 10.
    pub run_builds_per_min: u32,
    /// What one build costs in calls of the month (the gateway's meter). `SPARK_RUN_BUILD_WEIGHT`, 100.
    pub run_build_weight: u64,
    /// Codes kept built per account; the least recently run goes first. `SPARK_RUN_CACHE_MAX`, 50.
    pub run_cache_max: usize,

    /// Longest wait for an outgoing `fetch`. `SPARK_FETCH_TIMEOUT_S`; default 5 with
    /// `SPARK_CELL=link:` (the seL4 preview), 60 otherwise.
    pub fetch_timeout: Duration,
    /// Cap on a call's wall time, seconds, below the plan's. `SPARK_WALL_MAX_S`; default 10 with
    /// `SPARK_CELL=link:`, none otherwise (0 — none).
    pub wall_max_s: Option<u64>,
    /// Cap on calls in flight per account, below the plan's. `SPARK_ACCOUNT_CONCURRENCY`; default 2
    /// with `SPARK_CELL=link:`, none otherwise (0 — none).
    pub account_concurrency: Option<u32>,
    /// How long a streamed answer may run (docs/STREAMING.md). `SPARK_STREAM_MAX_S`, default 120,
    /// at most 600; 0 — streams off (a streamed `fetch` is then read whole, as any other).
    pub stream_max: Duration,
    /// Streamed answers at once per account: Free (`SPARK_STREAMS_FREE`, 2), paid
    /// (`SPARK_STREAMS_PAID`, 10), and on the whole server (`SPARK_STREAMS_MAX`, 200).
    pub streams_free: u32,
    pub streams_paid: u32,
    pub streams_max: u32,
    /// Parallel `fetch` of components (docs/PARALLEL_FETCH_PLAN.md): requests one call may have
    /// started and not collected, Free (`SPARK_FETCH_PARALLEL_FREE`, 4) and paid
    /// (`SPARK_FETCH_PARALLEL_PAID`, 8), and in flight on the whole server
    /// (`SPARK_FETCH_THREADS_MAX`, 512); over them a start gets `limit`.
    pub fetch_parallel_free: usize,
    pub fetch_parallel_paid: usize,
    pub fetch_threads_max: usize,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn num<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    match var(name) {
        None => Ok(default),
        Some(s) => s.parse().map_err(|_| format!("{name}={s:?} is not a number")),
    }
}

fn secs(name: &str, default: u64) -> Result<Duration, String> {
    num(name, default).map(Duration::from_secs)
}

#[derive(Clone, Debug)]
pub struct AcmeSettings {
    pub directory: String,
    pub dns: AcmeDns,
    /// TESTS ONLY (`SPARK_ACME_CA_PEM`): the TLS root of a test CA on a private address.
    pub ca_pem: Option<PathBuf>,
    pub account_key: PathBuf,
    pub contact: Option<String>,
    pub every: Duration,
    /// `SPARK_ACME_NODE_CSR` (1): a node that says its certificate request by itself (`NodeCsr`,
    /// docs/CONTROL_CHANNEL.md §2.2) has it looked at within `spark_gw::EDGE_SYNC` of saying it
    /// — a new key after its reboot gets its certificate at once, not at the keeper's next round —
    /// and that request is used rather than asked for. 0: as before — asked every `every` only.
    pub node_csr: bool,
}

/// Where the DNS-01 records go.
#[derive(Clone, Debug)]
pub enum AcmeDns {
    /// TESTS ONLY: `challtestsrv:URL`, the management API of pebble-challtestsrv.
    ChallTestSrv(String),
}

fn acme_settings(cell: bool, state_dir: &std::path::Path) -> Result<Option<AcmeSettings>, String> {
    let Some(directory) = var("SPARK_ACME_DIRECTORY") else { return Ok(None) };
    if !cell {
        return Err("SPARK_ACME_DIRECTORY is the seL4 node's certificate: it needs a remote cell system (SPARK_CELL)".into());
    }
    let dns = match var("SPARK_ACME_DNS") {
        Some(d) if d.starts_with("challtestsrv:") => AcmeDns::ChallTestSrv(d["challtestsrv:".len()..].trim_end_matches('/').to_string()),
        Some(d) => return Err(format!("SPARK_ACME_DNS={d:?}: only the test DNS (challtestsrv:URL) so far; the real zone's provider is not wired yet")),
        None => return Err("SPARK_ACME_DIRECTORY needs SPARK_ACME_DNS (where the DNS-01 records go)".into()),
    };
    Ok(Some(AcmeSettings {
        directory,
        dns,
        ca_pem: var("SPARK_ACME_CA_PEM").map(PathBuf::from),
        account_key: var("SPARK_ACME_ACCOUNT_KEY").map_or_else(|| state_dir.join("acme").join("account.key"), PathBuf::from),
        contact: var("SPARK_ACME_CONTACT"),
        every: secs("SPARK_ACME_EVERY_S", 300)?.max(Duration::from_secs(10)),
        node_csr: var("SPARK_ACME_NODE_CSR").is_none_or(|v| v.trim() != "0"),
    }))
}

/// Lowercase DNS name of letters, digits, `-` and dots.
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 200
        && d.split('.').count() >= 2
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// A service base URL from the environment (`name`): tokens and keys go there, so `https://`, plain
/// `http://` only for exact loopback, no credentials, query or fragment — spark-gw's one rule.
fn base_url(name: &str, u: &str) -> Result<String, String> {
    spark_gw::console::http::check_base_url(u).map_err(|e| format!("{name}={u:?}: {}", e.replace("console URL", "the URL")))
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let domain = var("SPARK_DOMAIN").ok_or("SPARK_DOMAIN is not set (apps live at <name>.SPARK_DOMAIN)")?.to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(format!("SPARK_DOMAIN={domain:?} is not a domain name"));
        }
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let kv = match var("SPARK_KV").as_deref() {
            None | Some("memory") => KvMode::Memory,
            Some("service") => KvMode::Service,
            Some("cell") => KvMode::Cell,
            Some(o) => return Err(format!("SPARK_KV={o:?}: memory, service or cell")),
        };
        let fetch_deny = match var("SPARK_FETCH_DENY") {
            None => Vec::new(),
            Some(s) => s.split([',', ' ']).filter(|x| !x.is_empty()).map(|x| x.parse().map_err(|e| format!("SPARK_FETCH_DENY: {e}"))).collect::<Result<_, _>>()?,
        };
        let state_dir: PathBuf = var("SPARK_STATE_DIR").unwrap_or_else(|| "/var/lib/spark-serve".into()).into();
        let cell = match var("SPARK_CELL") {
            None => None,
            Some(c) if c == "inprocess" || c == "local" => None,
            Some(c) if c.starts_with("unix:") => return Err("SPARK_CELL: the emulator's serial line (unix:) is not for a front; use link:HOST:PORT".into()),
            Some(c) => {
                let hp = c.strip_prefix("link:").unwrap_or(&c);
                if hp.rsplit_once(':').is_none_or(|(h, p)| h.is_empty() || p.parse::<u16>().is_err()) {
                    return Err(format!("SPARK_CELL={c:?}: inprocess, link:HOST:PORT or HOST:PORT"));
                }
                Some(c)
            }
        };
        let acme = acme_settings(cell.is_some(), &state_dir)?;
        let cell_target = match (var("SPARK_CELL_TARGET"), &cell) {
            (Some(t), _) if t == "host" => None,
            (Some(t), None) => return Err(format!("SPARK_CELL_TARGET={t:?} needs a remote cell system (SPARK_CELL); in this process the target is this host")),
            (Some(t), Some(_)) => Some(t),
            (None, Some(c)) if c.starts_with("link:") => Some("x86_64-unknown-none".to_string()),
            (None, _) => None,
        };
        if let Some(t) = var("SPARK_BUILD_TARGET").filter(|t| t != "host") {
            if Some(&t) != cell_target.as_ref() {
                return Err(format!("SPARK_BUILD_TARGET={t:?} differs from the cell target ({}): set SPARK_CELL_TARGET instead", cell_target.as_deref().unwrap_or("host")));
            }
        }
        let spare = match var("SPARK_CELL_FALLBACK").as_deref() {
            None | Some("off") => false,
            Some("local") if cell.is_some() => true,
            Some("local") => return Err("SPARK_CELL_FALLBACK=local needs a remote cell system (SPARK_CELL): without one the apps already run here".into()),
            Some(o) => return Err(format!("SPARK_CELL_FALLBACK={o:?}: local or off")),
        };
        // The seL4 preview (`link:`) is one small machine for a whole hackathon: tighter defaults.
        let link = cell.as_deref().is_some_and(|c| c.starts_with("link:"));
        let cell_data = match var("SPARK_CELL_DATA") {
            None => None,
            Some(c) => {
                let hp = c.strip_prefix("link:").unwrap_or(&c);
                if hp.rsplit_once(':').is_none_or(|(h, p)| h.is_empty() || p.parse::<u16>().is_err()) {
                    return Err(format!("SPARK_CELL_DATA={c:?}: link:HOST:PORT or HOST:PORT"));
                }
                Some(c)
            }
        };
        let space_url = var("SPARK_SPACE_URL");
        if space_url.as_deref() == Some("cell") && cell_data.is_none() {
            return Err("SPARK_SPACE_URL=cell needs the data link to the cell system (SPARK_CELL_DATA)".into());
        }
        let spaces_from_deploy = crate::spaces::Mode::parse(var("SPARK_SPACES_FROM_DEPLOY").as_deref())?;
        if spaces_from_deploy != crate::spaces::Mode::Off && space_url.is_none() {
            return Err("SPARK_SPACES_FROM_DEPLOY needs the guardian of spaces (SPARK_SPACE_URL)".into());
        }
        let fnd_oprun = match (var("FND_OPRUN_CWASM"), var("FND_OPRUN_SIGNED")) {
            (None, None) => None,
            (Some(c), Some(m)) if cell_data.is_some() => Some((PathBuf::from(c), PathBuf::from(m))),
            (Some(_), Some(_)) => return Err("FND_OPRUN_CWASM needs the data link to the cell system (SPARK_CELL_DATA): without the guardian nobody asks for the op module".into()),
            (Some(_), None) => return Err("FND_OPRUN_CWASM needs FND_OPRUN_SIGNED (the build service's signed manifest of fnd-oprun)".into()),
            (None, Some(_)) => return Err("FND_OPRUN_SIGNED needs FND_OPRUN_CWASM (the artifact for the cell system)".into()),
        };
        let repl_local = var("SPARK_REPL_LOCAL");
        if repl_local.is_some() && cell_data.is_none() {
            return Err("SPARK_REPL_LOCAL needs the data link to the cell system (SPARK_CELL_DATA)".into());
        }
        let some = |n: u64| (n > 0).then_some(n);
        let c = Config {
            fetch_timeout: secs("SPARK_FETCH_TIMEOUT_S", if link { 5 } else { 60 })?.clamp(Duration::from_secs(1), Duration::from_secs(600)),
            stream_max: secs("SPARK_STREAM_MAX_S", 120)?.min(Duration::from_secs(600)),
            streams_free: num("SPARK_STREAMS_FREE", 2)?,
            streams_paid: num("SPARK_STREAMS_PAID", 10)?,
            streams_max: num("SPARK_STREAMS_MAX", 200)?,
            fetch_parallel_free: num("SPARK_FETCH_PARALLEL_FREE", spark_gw::plan::FETCH_PARALLEL_FREE)?,
            fetch_parallel_paid: num("SPARK_FETCH_PARALLEL_PAID", spark_gw::plan::FETCH_PARALLEL_PAID)?,
            fetch_threads_max: num("SPARK_FETCH_THREADS_MAX", spark_gw::plan::FETCH_THREADS_MAX)?,
            wall_max_s: some(num("SPARK_WALL_MAX_S", if link { 10 } else { 0 })?),
            account_concurrency: some(num("SPARK_ACCOUNT_CONCURRENCY", if link { 2 } else { 0 })?).map(|n| n.min(u32::MAX as u64) as u32),
            cell,
            cell_target,
            link_every: Duration::from_millis(num("SPARK_LINK_CHECK_MS", 250u64)?.clamp(50, 5000)),
            spare,
            spare_after: Duration::from_millis(num("SPARK_FALLBACK_AFTER_MS", 10_000u64)?.max(1000)),
            spare_back: secs("SPARK_FALLBACK_BACK_S", 300)?,
            spare_max_loaded: num("SPARK_FALLBACK_MAX_LOADED", 32)?,
            spare_copies: num("SPARK_FALLBACK_COPIES", 16)?,
            spare_copies_max: num("SPARK_FALLBACK_COPIES_MB", 512u64)? << 20,
            rewarm_apps: num("SPARK_REWARM_APPS", 8)?,
            rewarm_all: !matches!(var("SPARK_REWARM_ALL").as_deref(), Some("off" | "0" | "no")),
            rewarm_parallel: num::<usize>("SPARK_REWARM_PARALLEL", 4)?.clamp(1, 32),
            rewarm_mib_s: num("SPARK_REWARM_MIB_S", 16)?,
            cell_stats_every: secs("SPARK_CELL_STATS_S", 5)?,
            acme,
            listen: var("SPARK_LISTEN").unwrap_or_else(|| "127.0.0.1:8787".into()).parse().map_err(|_| "SPARK_LISTEN is not host:port")?,
            domain,
            state_dir: state_dir.clone(),
            access_file: var("SPARK_ACCESS_FILE").unwrap_or_else(|| "/etc/spark-serve/access.conf".into()).into(),
            uno_console: match var("SPARK_AUTH").as_deref() {
                None | Some("tokens") => None,
                Some("uno") => Some(base_url("SPARK_UNO_CONSOLE", &var("SPARK_UNO_CONSOLE").unwrap_or_else(|| "https://console.uno.place".into()))?),
                Some(o) => return Err(format!("SPARK_AUTH={o:?}: tokens (default) or uno")),
            },
            uno_gateway_token_file: var("SPARK_UNO_GATEWAY_TOKEN_FILE").map(PathBuf::from),
            exit_ip: match (var("SPARK_EXIT_IP").as_deref(), var("SPARK_EXIT_ROUTES_FILE")) {
                (None | Some("") | Some("off"), None) => ExitMode::Off,
                (Some("console"), None) => ExitMode::Console,
                (None | Some("file"), Some(f)) => ExitMode::File(PathBuf::from(f)),
                (Some(o), f) => return Err(format!("SPARK_EXIT_IP={o:?}{}: off, console, or SPARK_EXIT_ROUTES_FILE alone", if f.is_some() { " with SPARK_EXIT_ROUTES_FILE" } else { "" })),
            },
            exit_limits: spark_gw::exit_ip::ExitLimits {
                pool_day_free: num("SPARK_EXIT_POOL_DAY_FREE", 500u32)?,
                pool_day_paid: num("SPARK_EXIT_POOL_DAY_PAID", 5000u32)?,
                pool_inflight: num("SPARK_EXIT_POOL_INFLIGHT", 2u32)?.max(1),
                own_inflight: num("SPARK_EXIT_OWN_INFLIGHT", 16u32)?.max(1),
                fanout_hosts: num("SPARK_EXIT_FANOUT_HOSTS", 30usize)?.max(1),
                fanout_window: secs("SPARK_EXIT_FANOUT_WINDOW_S", 600)?,
                fanout_block: secs("SPARK_EXIT_FANOUT_BLOCK_S", 3600)?,
                pool_day_total: num("SPARK_EXIT_POOL_DAY_TOTAL", 20_000u32)?,
            },
            demo: DemoConfig::from_env()?,
            uno_apps_free: some(num("SPARK_UNO_APPS_FREE", 0)?).map(|n| n.min(u32::MAX as u64) as u32),
            uno_apps_paid: some(num("SPARK_UNO_APPS_PAID", 0)?).map(|n| n.min(u32::MAX as u64) as u32),
            ai_url: match var("SPARK_AI_URL") {
                None => None,
                Some(u) => Some(base_url("SPARK_AI_URL", &u)?),
            },
            ai_model: var("SPARK_AI_MODEL").unwrap_or_else(|| "default".into()),
            uno_machines: spark_gw::uno_machines::Access::parse(&var("SPARK_UNO_MACHINES").unwrap_or_default()).map_err(|e| format!("SPARK_UNO_MACHINES: {e}"))?,
            uno_machines_url: match var("SPARK_UNO_MACHINES_URL") {
                None => None,
                Some(u) => Some(base_url("SPARK_UNO_MACHINES_URL", &u)?),
            },
            uno_machines_caps: spark_gw::uno_machines::Caps::new(
                &var("SPARK_UNO_MACHINES_MAX_SIZE").unwrap_or_else(|| "small".into()),
                num("SPARK_UNO_MACHINES_MAX_TTL_S", 900)?,
                num("SPARK_UNO_MACHINES_TTL_S", 300)?,
                num("SPARK_UNO_MACHINES_RUNS_PER_MIN", 10)?,
            )
            .map_err(|e| format!("SPARK_UNO_MACHINES_*: {e}"))?,
            run_linux_max: secs("SPARK_RUN_LINUX_MAX_S", 300)?.clamp(Duration::from_secs(10), Duration::from_secs(3600)),
            run_linux_inflight: num("SPARK_RUN_LINUX_INFLIGHT", 32usize)?.max(1),
            linux_cell: var("SPARK_LINUX_CELL").filter(|s| !s.is_empty()).map(PathBuf::from),
            linux_cell_accounts: match var("SPARK_LINUX_CELL_ACCOUNTS").as_deref() {
                None | Some("") | Some("machines") => None,
                Some(s) => Some(spark_gw::uno_machines::Access::parse(s).map_err(|e| format!("SPARK_LINUX_CELL_ACCOUNTS: {e}"))?),
            },
            linux_cell_default: match var("SPARK_LINUX_CELL_DEFAULT").as_deref() {
                Some("cell") => true,
                // The image is a small busybox (no python3, node, curl, awk, tar): commands written
                // for a machine go on going to one unless the gateway or the request says cell.
                None | Some("") | Some("machine") => false,
                Some(o) => return Err(format!("SPARK_LINUX_CELL_DEFAULT={o:?}: cell or machine")),
            },
            linux_cell_timeout: secs("SPARK_LINUX_CELL_TIMEOUT_S", 30)?.clamp(Duration::from_secs(1), Duration::from_secs(600)),
            linux_cell_max_timeout: secs("SPARK_LINUX_CELL_MAX_TIMEOUT_S", 120)?.clamp(Duration::from_secs(1), Duration::from_secs(600)),
            linux_cell_cpu_ms: num("SPARK_LINUX_CELL_CPU_MS", 2000u64)?.clamp(10, 600_000),
            timers: match var("SPARK_TIMERS").as_deref() {
                None | Some("") | Some("on") | Some("1") => true,
                Some("off") | Some("0") => false,
                Some(o) => return Err(format!("SPARK_TIMERS={o:?}: on or off")),
            },
            timers_limits: crate::timers::Limits {
                max_free: num("SPARK_TIMERS_MAX_FREE", 10usize)?,
                max_paid: num("SPARK_TIMERS_MAX_PAID", 100usize)?,
                gap_free_s: num("SPARK_TIMERS_GAP_FREE_S", 60u64)?,
                gap_paid_s: num("SPARK_TIMERS_GAP_PAID_S", 1u64)?,
                retries: num("SPARK_TIMERS_ATTEMPTS", 5u32)?.clamp(1, 20),
            },
            timers_parallel: num("SPARK_TIMERS_PARALLEL", 8usize)?.clamp(1, 256),
            timers_due_every: secs("SPARK_TIMERS_DUE_EVERY_S", 5)?,
            timers_due_ahead: secs("SPARK_TIMERS_DUE_AHEAD_S", 120)?,
            sign_key: var("SPARK_SIGN_KEY").map(PathBuf::from),
            builder: var("SPARK_BUILDER").unwrap_or_else(|| "preview".into()),
            kv,
            kv_url: var("SPARK_KV_URL"),
            kv_token_file: var("SPARK_KV_TOKEN_FILE").unwrap_or_else(|| "/etc/spark-serve/kv.token".into()).into(),
            kv_connect: Duration::from_millis(num("SPARK_KV_CONNECT_MS", 1000)?),
            kv_timeout: Duration::from_millis(num("SPARK_KV_TIMEOUT_MS", 3000)?),
            kv_total_max: num("SPARK_KV_TOTAL_MAX_MB", 1024u64)? << 20,
            kv_from_memory: match var("SPARK_KV_FROM").as_deref() {
                None | Some("") | Some("none") => false,
                Some("memory") if kv == KvMode::Cell => true,
                Some("memory") => return Err("SPARK_KV_FROM=memory moves the apps' KV to the node: it goes with SPARK_KV=cell".into()),
                Some(o) => return Err(format!("SPARK_KV_FROM={o:?}: memory (the KV service's data stays in the service)")),
            },
            kv_move: spark_gw::kv_move::MovePlan::parse(&var("SPARK_KV_MOVE").unwrap_or_default(), &var("SPARK_KV_MOVE_BACK").unwrap_or_default())?,
            kv_move_pause: Duration::from_millis(num("SPARK_KV_MOVE_PAUSE_MS", 3000)?.clamp(100, 30_000)),
            space_url,
            cell_data,
            fnd_oprun,
            repl_local,
            space_token_file: var("SPARK_SPACE_TOKEN_FILE").unwrap_or_else(|| "/etc/spark-serve/space.token".into()).into(),
            spaces_from_deploy,
            kv_snapshot_every: secs("SPARK_KV_SNAPSHOT_S", 5)?,
            max_conns: num("SPARK_MAX_CONNS", 1024)?,
            max_inflight: num("SPARK_MAX_INFLIGHT", (cores * 4).max(16))?,
            queue_wait: Duration::from_millis(num("SPARK_QUEUE_WAIT_MS", 2000)?),
            // The plan's rate a second applies; this only lowers it.
            account_rpm: some(num("SPARK_ACCOUNT_RPM", 0)?).map(|n| n.min(u32::MAX as u64) as u32),
            rps_dev_override: None,
            account_deploys_per_min: num("SPARK_ACCOUNT_DEPLOYS_PER_MIN", 10)?,
            max_builds: num("SPARK_MAX_BUILDS", 2)?,
            max_loaded: num("SPARK_MAX_LOADED", if link { 400 } else { 64 })?,
            idle_unload: secs("SPARK_IDLE_UNLOAD_S", 600)?,
            edge_keep_loaded: !matches!(var("SPARK_EDGE_KEEP_LOADED").as_deref(), Some("off" | "0" | "no")),
            state_max: num("SPARK_STATE_MAX_MB", 20480u64)? << 20,
            source_max: num("SPARK_SOURCE_MAX_KB", 1024usize)? << 10,
            wasm_max: num("SPARK_WASM_MAX_KB", 10240usize)? << 10,
            log_lines: num("SPARK_LOG_LINES", 500)?,
            header_timeout: secs("SPARK_HEADER_TIMEOUT_S", 10)?,
            body_timeout: secs("SPARK_BODY_TIMEOUT_S", 30)?,
            conn_max: secs("SPARK_CONN_MAX_S", 600)?,
            drain: secs("SPARK_DRAIN_S", 35)?,
            usage_every: secs("SPARK_USAGE_S", 60)?,
            fetch: !matches!(var("SPARK_FETCH").as_deref(), Some("off" | "0" | "no")),
            fetch_deny,
            fetch_dev_allow: Vec::new(),
            allow_test_keys: matches!(var("SPARK_ALLOW_TEST_KEYS").as_deref(), Some("1" | "yes")),
            own_engine_max: num("SPARK_OWN_ENGINE_MAX", 10)?,
            shared_max_app_kb: num("SPARK_SHARED_MAX_APP_KB", 256u64)?,
            run_wasm_max: num("SPARK_RUN_MAX_WASM_MB", 2usize)? << 20,
            run_compile_max: secs("SPARK_RUN_COMPILE_MAX_S", 10)?.clamp(Duration::from_secs(1), Duration::from_secs(90)),
            run_builds_per_min: num("SPARK_RUN_BUILDS_PER_MIN", 10)?,
            run_build_weight: num("SPARK_RUN_BUILD_WEIGHT", 100)?,
            run_cache_max: num("SPARK_RUN_CACHE_MAX", 50)?,
        };
        if c.kv_connect.is_zero() || c.kv_timeout.is_zero() || c.kv_timeout > Duration::from_secs(30) {
            return Err("SPARK_KV_CONNECT_MS and SPARK_KV_TIMEOUT_MS must be above 0 (and the timeout at most 30 000)".into());
        }
        if c.max_inflight == 0 || c.max_conns == 0 || c.max_builds == 0 || c.max_loaded == 0 || c.spare_max_loaded == 0 {
            return Err("SPARK_MAX_INFLIGHT, SPARK_MAX_CONNS, SPARK_MAX_BUILDS, SPARK_MAX_LOADED and SPARK_FALLBACK_MAX_LOADED must be above 0".into());
        }
        if c.spare_copies > 0 && c.spare_copies_max == 0 {
            return Err("SPARK_FALLBACK_COPIES_MB must be above 0 (SPARK_FALLBACK_COPIES=0 switches the host copies off)".into());
        }
        if c.exit_ip == ExitMode::Console && (c.uno_console.is_none() || c.uno_gateway_token_file.is_none()) {
            return Err("SPARK_EXIT_IP=console needs SPARK_AUTH=uno and SPARK_UNO_GATEWAY_TOKEN_FILE (the console gives routes to the gateway only)".into());
        }
        c.check_fetch_deny()?;
        if let Some(d) = &c.demo {
            if c.exit_ip == ExitMode::Off {
                return Err("SPARK_DEMO_ACCOUNT needs SPARK_EXIT_IP (the example runs from a country)".into());
            }
            if c.uno_console.is_some() && d.account > i32::MAX as u64 {
                return Err(format!("SPARK_DEMO_ACCOUNT={}: with SPARK_AUTH=uno, an Uno account id (the console gives exit routes to Uno accounts)", d.account));
            }
        }
        if c.uno_machines != spark_gw::uno_machines::Access::Off && c.uno_console.is_none() {
            return Err("SPARK_UNO_MACHINES needs SPARK_AUTH=uno (the machine keys come from the console's sign-in answers)".into());
        }
        if c.run_cache_max == 0 {
            return Err("SPARK_RUN_CACHE_MAX must be above 0 (SPARK_RUN_BUILDS_PER_MIN=0 switches new builds of /v1/run off)".into());
        }
        Ok(c)
    }

    /// Caps on every call below the plan's (the seL4 preview's wall time and concurrency).
    pub fn call_caps(&self) -> spark_gw::CallCaps {
        spark_gw::CallCaps { wall_s: self.wall_max_s, concurrency: self.account_concurrency }
    }

    /// For tests: everything default, state in `dir`.
    /// A production front (`SPARK_AUTH=uno`: real accounts) whose apps may fetch must be told the
    /// operator's infrastructure in `SPARK_FETCH_DENY`: the code names no addresses, and without
    /// the list an app could call the console or API origin directly, past Cloudflare.
    pub fn check_fetch_deny(&self) -> Result<(), String> {
        if self.fetch && self.uno_console.is_some() && self.fetch_deny.is_empty() {
            return Err("SPARK_FETCH_DENY is empty on a production front (SPARK_AUTH=uno, SPARK_FETCH on): name the \
                        infrastructure apps may not reach (the console and API origin, the gateway hosts), or set \
                        SPARK_FETCH=off"
                .into());
        }
        Ok(())
    }

    pub fn for_tests(dir: &std::path::Path) -> Config {
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            domain: "spark.test".into(),
            state_dir: dir.join("state"),
            access_file: dir.join("access.conf"),
            uno_console: None,
            uno_gateway_token_file: None,
            exit_ip: ExitMode::Off,
            exit_limits: spark_gw::exit_ip::ExitLimits::default(),
            demo: None,
            uno_apps_free: None,
            uno_apps_paid: None,
            ai_url: None,
            ai_model: "default".into(),
            uno_machines: spark_gw::uno_machines::Access::Off,
            uno_machines_url: None,
            uno_machines_caps: spark_gw::uno_machines::Caps::default(),
            run_linux_max: Duration::from_secs(20),
            run_linux_inflight: 4,
            linux_cell: None,
            linux_cell_accounts: None,
            linux_cell_default: true,
            linux_cell_timeout: Duration::from_secs(5),
            linux_cell_max_timeout: Duration::from_secs(10),
            linux_cell_cpu_ms: 500,
            timers: true,
            timers_limits: crate::timers::Limits { max_free: 3, max_paid: 100, gap_free_s: 60, gap_paid_s: 0, retries: 3 },
            timers_parallel: 4,
            // the tests ask the node themselves (`Core::timers_due_poll`)
            timers_due_every: Duration::ZERO,
            timers_due_ahead: Duration::from_secs(120),
            sign_key: None,
            builder: "none".into(),
            kv: KvMode::Memory,
            kv_url: None,
            kv_token_file: dir.join("kv.token"),
            kv_connect: Duration::from_millis(500),
            kv_timeout: Duration::from_millis(1000),
            kv_total_max: 64 << 20,
            kv_from_memory: false,
            kv_move: Default::default(),
            kv_move_pause: Duration::from_secs(3),
            space_url: None,
            cell_data: None,
            fnd_oprun: None,
            repl_local: None,
            space_token_file: dir.join("space.token"),
            spaces_from_deploy: crate::spaces::Mode::Off,
            kv_snapshot_every: Duration::from_secs(3600),
            max_conns: 64,
            max_inflight: 16,
            queue_wait: Duration::from_millis(200),
            account_rpm: None,
            rps_dev_override: Some(1000),
            account_deploys_per_min: 100,
            max_builds: 2,
            max_loaded: 64,
            idle_unload: Duration::ZERO,
            edge_keep_loaded: true,
            state_max: 1 << 40,
            source_max: 1 << 20,
            wasm_max: 4 << 20,
            log_lines: 50,
            header_timeout: Duration::from_secs(2),
            body_timeout: Duration::from_secs(2),
            conn_max: Duration::from_secs(60),
            drain: Duration::from_secs(5),
            usage_every: Duration::from_secs(3600),
            fetch: false,
            fetch_deny: Vec::new(),
            fetch_dev_allow: Vec::new(),
            allow_test_keys: true,
            cell: None,
            cell_target: None,
            link_every: Duration::from_millis(100),
            spare: false,
            spare_after: Duration::from_millis(1000),
            spare_back: Duration::from_secs(2),
            spare_max_loaded: 32,
            spare_copies: 16,
            spare_copies_max: 512 << 20,
            rewarm_apps: 0,
            rewarm_all: true,
            rewarm_parallel: 4,
            rewarm_mib_s: 0,
            cell_stats_every: Duration::ZERO,
            acme: None,
            own_engine_max: 10,
            shared_max_app_kb: 256,
            run_wasm_max: 2 << 20,
            run_compile_max: Duration::from_secs(10),
            run_builds_per_min: 10,
            run_build_weight: 100,
            run_cache_max: 50,
            fetch_timeout: Duration::from_secs(60),
            wall_max_s: None,
            account_concurrency: None,
            stream_max: Duration::from_secs(5),
            streams_free: 2,
            streams_paid: 10,
            streams_max: 200,
            fetch_parallel_free: spark_gw::plan::FETCH_PARALLEL_FREE,
            fetch_parallel_paid: spark_gw::plan::FETCH_PARALLEL_PAID,
            fetch_threads_max: spark_gw::plan::FETCH_THREADS_MAX,
        }
    }
}

#[cfg(test)]
mod base_url_tests {
    use super::base_url;

    #[test]
    fn service_urls_are_https_unless_exact_loopback() {
        for ok in ["https://console.uno.place", "https://ai.example/v1/", "http://127.0.0.1:41400", "http://localhost:8080", "http://[::1]:8080"] {
            assert!(base_url("SPARK_AI_URL", ok).is_ok(), "{ok} must be taken");
        }
        for bad in [
            "http://console.example",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://127.0.0.1@evil.com",
            "http://localhost@evil.com",
            "http://user@127.0.0.1",
            "https://user:pw@console.example",
            "https://console.example/?x=1",
            "https://console.example/#f",
            "ftp://console.example",
            "console.example",
        ] {
            let e = base_url("SPARK_UNO_MACHINES_URL", bad).expect_err(bad);
            assert!(e.starts_with("SPARK_UNO_MACHINES_URL="), "{e}");
        }
        assert_eq!(base_url("SPARK_UNO_CONSOLE", "https://Console.Uno.Place/").unwrap(), "https://console.uno.place");
    }
}
