// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The outgoing `fetch` of the entry's requests, on the node (docs/FETCH_NODE.md): a cell of a
//! request that came in through the edge PD asks for `Fetch` (ABI v1), `HttpFetch`, `FetchStart`,
//! `FetchWait` or `FetchDrop`; the manager hands the request to the fetch PD over a ring pair of its
//! own (`K_FETCH_START`, `K_FETCH_CANCEL`) and gives the cell what comes back (`K_FETCH_DONE`). The
//! gateway's own invocations keep their path (the gateway fetches for them).
//!
//! The fetch PD faces the internet (through netlog, which lets through only what fetch may send):
//! nothing it writes is trusted — headers pass `spark-bmsg`'s gate, payloads are copied out first,
//! the answer's head is decoded as postcard and refused if it does not decode, and only answers to
//! requests this call has in flight are taken.
//!
//! The manager is single-threaded, but a cell that waits for its fetch does not hold it up: the
//! cell's host call is answered later ([`Step::Wait`], [`resume`]), the manager serves other
//! requests meanwhile, and the fetch PD's answers are routed by request number to whichever call
//! owns them. The manager's own requests for a binding (`env.UNO`, [`own_start`]) park the call
//! the same way. What still waits in place: a secret's Eq/Hmac (no network in it). The node's own cap on a fetch's time, [`NODE_FETCH_MAX_MS`], stays
//! below the edge's 504 at 30 s.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use spark_bmsg::{MsgHdr, Reader, RingError, StreamCredit, Writer, relay};
use spark_proto::cell::CellIn;
use spark_proto::{ErrCode, HostCall, HostReply, ReqHead, RespHead};

use crate::{eng_broker_wait_until, eng_freq, eng_now, push_json, result_err, SyncCell, BUF_MAX};

unsafe extern "C" {
    fn eng_fetch_rings(to_fetch: *mut usize, from_fetch: *mut usize, cap: *mut usize) -> i32;
    fn eng_fetch_notify();
}

/// Requests of one call in flight at once (`FetchStart` not yet collected), unless the deploy's
/// policy says its plan's ([`PLAN_VAR`]): the gateway's Free plan (`FETCH_PARALLEL_FREE`).
pub(crate) const PARALLEL_MAX: usize = 4;
/// `Fetch`, `HttpFetch`, `FetchStart` and `env.AI` of one call at most, unless the policy says its
/// plan's: the Free plan's `subrequests_per_call` (the gateway also counts storage and DB calls;
/// secret ops are local on both, GAPS Z1 M3).
pub(crate) const SUBREQUESTS_MAX: u32 = 50;
/// The deploy's fetch limits from its plan, a hidden variable of its policy (`spark_gw::NODE_FETCH`):
/// `"<subrequests a call> <requests at once>"`. Absent (an older gateway) or unreadable: Free's.
pub(crate) const PLAN_VAR: &[u8] = b"__UNO_FETCH";
/// What a policy may raise them to on this node: the gateway's top (`subrequests_per_call` is at
/// most 100 000 there) and its paid plans' requests at once (`FETCH_PARALLEL_PAID`); the fetch PD
/// still refuses past its own node-wide count with «limit».
const SUBREQUESTS_TOP: u32 = 100_000;
const PARALLEL_TOP: usize = 8;

/// The deploy's Clean exit IP country (`spark_gw::NODE_EXIT_IP`, the app's `exit_ip`), a hidden
/// variable of its policy.
pub(crate) const EXIT_VAR: &[u8] = b"__UNO_EXIT_IP";
/// The request header that picks one request's exit (`spark_gw::exit_ip::EXIT_HEADER`): never sent on.
const EXIT_HEADER: &str = "x-uno-exit-ip";

/// `spark_gw::exit_ip::parse_country`: two letters, upper-cased; `off`, `none`, empty → `None`.
fn parse_country(v: &str) -> Result<Option<String>, ()> {
    let v = v.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(Some(v.to_ascii_uppercase()));
    }
    Err(())
}

/// The deploy's exit addresses (`spark_gw::NODE_EXIT_ROUTES`): `"<CC> own|pool"` per country the
/// gateway sealed a route for, comma-separated. The route itself (proxy, credentials) is the
/// deploy's secret `__UNO_EXIT_<CC>` in the fetch PD: the manager never holds it.
pub(crate) const EXIT_ROUTES_VAR: &[u8] = b"__UNO_EXIT_ROUTES";
/// The guard's figures (`spark_exit_guard::Figures::to_text`, the plan's daily number).
pub(crate) const EXIT_GUARD_VAR: &[u8] = b"__UNO_EXIT_GUARD";
/// Why the gateway has no route for the deploy's `exit_ip` country (its refusal's line).
pub(crate) const EXIT_NO_VAR: &[u8] = b"__UNO_EXIT_NO";
/// The exit route secrets' prefix (`spark_fetch_core::secrets::EXIT_PREFIX`).
const EXIT_SECRET: &str = "__UNO_EXIT_";

/// One request admitted through an exit address: which country, whose place it holds.
#[derive(Clone, Copy)]
pub(crate) struct Exit {
    cc: [u8; 2],
    account: u64,
    own: bool,
}

/// The node's exit guard and the requests that hold a place in it (our request number → whose).
struct ExitState {
    guard: spark_exit_guard::Guard,
    held: BTreeMap<u64, Exit>,
}

static EXIT: SyncCell<ExitState> = SyncCell(UnsafeCell::new(ExitState { guard: spark_exit_guard::Guard::new(), held: BTreeMap::new() }));

fn exit_state() -> &'static mut ExitState {
    // One thread (the manager's).
    unsafe { &mut *EXIT.0.get() }
}

/// A request that held a place is over (answered, cancelled, never sent).
fn exit_done(id: u64) {
    let st = exit_state();
    if let Some(e) = st.held.remove(&id) {
        st.guard.release(e.account, e.own);
    }
}

/// Milliseconds of the node's monotonic clock.
fn mono_ms() -> u64 {
    let (now, f) = unsafe { (eng_now(), eng_freq()) };
    (now as u128 * 1000 / f.max(1) as u128) as u64
}

/// Clean exit IP (the gateway's `GwIo::via_for` and `ExitGuard`): the request's `X-Uno-Exit-IP`
/// is taken out; the country it picks (or the deploy's `exit_ip`) must be one the gateway sealed
/// a route for ([`EXIT_ROUTES_VAR`] and the secret in the fetch PD), and the guard must let it
/// through (Uno's shared address: reading only, the day's number, two at once, the fan-out
/// watch; the account's own: requests at once). `Ok(None)` — from the node's address;
/// a refusal's reason goes to the app's log and the request is never sent from the node's own
/// address instead.
fn exit_check(call: &Call, head: &mut ReqHead, logs: &mut Vec<(u8, String)>, unix_ms: u64) -> Result<Option<Exit>, ErrCode> {
    let mut asked: Option<String> = None;
    head.headers.retain(|(k, v)| {
        if k.eq_ignore_ascii_case(EXIT_HEADER) {
            asked = Some(v.clone());
            false
        } else {
            true
        }
    });
    let mut log = |line: String| {
        if logs.len() < spark_proto::EDGE_LOG_LINES {
            logs.push((3, line));
        }
    };
    let country = match asked {
        Some(v) => match parse_country(&v) {
            Ok(c) => c,
            Err(()) => {
                log(alloc::format!("fetch: exit_ip {v:?}: a two-letter country code (DE, US, JP…) or \"off\""));
                return Err(ErrCode::BadArg);
            }
        },
        None => call.exit_default.clone(),
    };
    let Some(c) = country else { return Ok(None) };
    let route = call.exit_routes.iter().find(|(rc, _)| *rc == c).filter(|_| call.has_secret(&alloc::format!("{EXIT_SECRET}{c}")));
    let Some(&(_, own)) = route else {
        let why = match (&call.exit_no, call.exit_default.as_deref() == Some(c.as_str())) {
            (Some(no), true) => no.clone(),
            _ if call.exit_default.as_deref() == Some(c.as_str()) => alloc::format!("exit ip {c}: Clean exit IP is not on this node yet; the request was not sent"),
            _ => alloc::format!("exit ip {c}: on this node an app goes out only through its own exit_ip country ({}) or \"off\"; the request was not sent", call.exit_default.as_deref().unwrap_or("none")),
        };
        log(why);
        return Err(ErrCode::Denied);
    };
    let method = head.method.to_ascii_uppercase();
    let host = spark_exit_guard::url_host(&head.url);
    let st = exit_state();
    let (r, ev) = st.guard.admit(&call.exit_figs, call.account, own, &c, &method, &host, mono_ms(), unix_ms / 86_400_000);
    if let Some(ev) = ev {
        crate::log(&alloc::format!("cellmgr: exit ip: account {} {}: {}\n", ev.account, ev.kind, ev.detail));
    }
    match r {
        Ok(()) => {
            let b = c.as_bytes();
            Ok(Some(Exit { cc: [b[0], b[1]], account: call.account, own }))
        }
        Err(no) => {
            log(no.line);
            Err(if no.limit { ErrCode::Limit } else { ErrCode::Denied })
        }
    }
}

/// `spark.fetch` of a core module (ABI v1): `{"method"?, "url", "headers"?: [[name, value], …]}`,
/// as the fetch PD and the gateway read it; anything else → `BadArg`.
/// Read without building it (`crate::json`: a cell's head may be a megabyte).
fn v1_head(b: &[u8]) -> Result<ReqHead, ErrCode> {
    let h = crate::json::fetch_head(b).ok_or(ErrCode::BadArg)?;
    let url = h.url.flatten().ok_or(ErrCode::BadArg)?;
    let method = match h.method {
        None => "GET".into(),
        Some(_) if h.method_null => "GET".into(),
        Some(m) => m.ok_or(ErrCode::BadArg)?,
    };
    let headers = match h.headers {
        None => Vec::new(),
        Some(hs) => hs.map_err(|_| ErrCode::BadArg)?,
    };
    Ok(ReqHead { method, url, headers })
}

/// [`PLAN_VAR`]'s value → (subrequests a call, requests at once); `None`: not two numbers in range.
pub(crate) fn plan_limits(v: &[u8]) -> Option<(u32, usize)> {
    let s = core::str::from_utf8(v).ok()?;
    let mut it = s.split(' ');
    let sub: u32 = it.next()?.parse().ok()?;
    let par: usize = it.next()?.parse().ok()?;
    (it.next().is_none() && (1..=SUBREQUESTS_TOP).contains(&sub) && (1..=PARALLEL_TOP).contains(&par)).then_some((sub, par))
}
/// One fetch at most this long on the node, whatever the call's wall time: the edge answers 504 at
/// 30 s, and the manager waits while the fetch runs.
pub(crate) const NODE_FETCH_MAX_MS: u64 = 25_000;
/// Left of the call's wall time for the cell to use the answer.
const WALL_RESERVE_MS: u64 = 2_000;
/// The fetch PD's own timeout comes first; past it plus this, the manager stops waiting.
const GRACE_MS: u64 = 1_500;
/// While it waits for the fetch PD the manager looks into the ring at least this often, the
/// notification or not: a wake that does not come costs this much, not the request.
const RECHECK_MS: u64 = 100;

/// A streamed answer (docs/STREAMING.md): a `fetch` with this request header, or `env.AI` with
/// `stream: true` (`spark_gw::STREAM_HEADER`). The cell gets the head with a token in this header
/// and an empty body; its answer that carries the token on claims the stream. Never sent on.
pub(crate) const STREAM_HEADER: &str = "x-uno-spark-stream";
/// The gateway's `SPARK_STREAM_MAX_S` (120 s): a stream at most this long, and at most
/// `SPARK_STREAM_MAX_BYTES` (64 MiB, [`spark_bmsg::FETCH_STREAM_BODY_MAX`]) — the fetch PD's limits
/// on it; at either the stream ends, and the client's answer with it (GAPS S5: the entry passes
/// the stream on as it comes, `Manager::relay_go`).
pub(crate) const STREAM_MAX_MS: u64 = 120_000;
/// Streams open on the node at once (claimed or not; one per call at most): each holds up to a
/// window ([`spark_bmsg::FETCH_STREAM_WINDOW`]) of the manager's heap — claimed, a window past what
/// went on to the entry ([`relay_take`]). Over it a call's stream is refused with «limit».
const STREAMS_OPEN_MAX: usize = 16;
/// Claimed streams at once (`spark-serve`'s `SPARK_STREAMS_FREE`, `SPARK_STREAMS_PAID`; the node's
/// own for all, as `SPARK_STREAMS_MAX`, by its heap): over them the answer is 429 `streams`.
pub(crate) const STREAMS_FREE: usize = 2;
pub(crate) const STREAMS_PAID: usize = 10;
pub(crate) const STREAMS_NODE_MAX: usize = 8;

/// A streamed answer's body as the fetch PD sends it (`K_FETCH_PIECE`, `K_FETCH_END`).
struct Stream {
    credit: StreamCredit,
    /// its head came (`K_FETCH_DONE` with `FETCH_DONE_STREAM`): pieces are taken from then on
    head: bool,
    /// its answer passed the token on: room is given as the body goes on to the entry
    claimed: bool,
    /// what came and has not gone on yet (a window at most: [`StreamCredit`])
    body: Vec<u8>,
    /// the body's bytes that went on ([`relay_take`])
    taken: u64,
    /// the fetch PD's end: the body is all there, or why it broke off
    end: Option<Result<(), ErrCode>>,
}

struct Link {
    tx: Writer,
    rx: Reader,
    broken: bool,
    next_id: u64,
    st: Stats,
    /// The node's secrets key, public half, as the fetch PD sent it (`K_FETCH_KEY`).
    key: Option<[u8; 32]>,
    /// Per deploy, the names of its secrets the fetch PD holds, with the values of the `readable`
    /// ones (`K_FETCH_SECRETS_TAKEN`). Nothing else of a secret ever reaches the manager.
    secrets: BTreeMap<u64, Vec<(String, Option<Vec<u8>>)>>,
    /// Per deploy, the `K_FETCH_SECRETS` sent and not answered yet: a `K_FETCH_SECRETS_TAKEN` is
    /// taken only for one of them, so the fetch PD cannot fill this heap with lists of deploys
    /// nobody sent it (nor answer one send twice, nor after the deploy's secrets were forgotten).
    expect: BTreeMap<u64, u32>,
    /// Every request in flight of every call (parked or running), by our number, and its answer
    /// once it came: an answer is taken only for a number here, and goes to the call that owns it.
    /// A call removes its numbers when it collects them or ends (cancelling what is still out).
    answers: BTreeMap<u64, Option<Answer>>,
    /// The same for the `K_FETCH_SECRET_OP` waited for.
    ops: BTreeMap<u64, Option<Result<Vec<u8>, ErrCode>>>,
    /// Streamed answers ([`STREAM_HEADER`]) under way, by our number: from the start until the
    /// call gives the stream up or its gathered body is taken.
    streams: BTreeMap<u64, Stream>,
    /// A cell's answers in pieces (GAPS S4, [`spark_bmsg::FETCH_BIG`]), by our number: from the
    /// start until it goes to the cell whole (it ended within its first window) or its last piece
    /// has gone. At most [`spark_bmsg::FETCH_BIG_WINDOW`] of each is here at once.
    big: BTreeMap<u64, relay::Down>,
    /// A cell's request bodies in parts on their way to the fetch PD, by our number: the PD's
    /// words about them ([`spark_bmsg::K_MORE`]) land here, the call drives them ([`Call::up`]).
    ups: BTreeMap<u64, relay::Up>,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Stats {
    pub calls: u64,
    pub ok: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub limited: u64,
    pub late: u64,
    pub bad_msgs: u64,
    pub tx_full: u64,
    pub cancels: u64,
    /// the manager stopped waiting before the fetch PD answered (its own timeout comes first)
    pub no_answer: u64,
    /// sealed bundles passed on (`EdgeSecrets`), taken and refused by the fetch PD
    pub secrets_sent: u64,
    pub secrets_taken: u64,
    pub secrets_refused: u64,
    /// `SecretEq` / `SecretHmac` passed to the fetch PD
    pub secret_ops: u64,
    /// `env.AI` calls made through the fetch PD (GAPS S5)
    pub ai: u64,
    /// streamed answers started, claimed by the app's answer, refused (over [`STREAMS_OPEN_MAX`]
    /// or the account's / node's claimed ones), cut short (their time, their size, a break)
    pub streams: u64,
    pub streams_claimed: u64,
    pub streams_refused: u64,
    pub streams_cut: u64,
    /// an answer found in the ring by the manager's own look every [`RECHECK_MS`], with no
    /// notification of the fetch PD having woken it (one emulator run, 10.11: the manager slept
    /// to its deadline with the answer in the ring, 504 at the edge)
    pub missed_wakes: u64,
    /// GAPS S4: answers that went to the cell in pieces (over their first window), request bodies
    /// that went in parts and their parts, the most of the manager's heap they held at once
    pub big_opened: u64,
    pub ups: u64,
    pub up_parts: u64,
    pub big_held_max: u64,
}

static LINK: SyncCell<Option<Link>> = SyncCell(UnsafeCell::new(None));

fn link() -> Option<&'static mut Link> {
    link_any().filter(|l| !l.broken)
}

/// The link, broken or not (its bookkeeping is cleaned up either way).
fn link_any() -> Option<&'static mut Link> {
    // One thread; set once at start-up (or never: no fetch PD in this image).
    unsafe { (*LINK.0.get()).as_mut() }
}

/// At start-up: the ring pair, when this image has a fetch PD.
pub(crate) fn init() {
    let (mut to, mut from, mut cap) = (0usize, 0usize, 0usize);
    if unsafe { eng_fetch_rings(&mut to, &mut from, &mut cap) } == 1 {
        unsafe {
            *LINK.0.get() = Some(Link {
                tx: Writer::new(to as *mut u8, cap),
                rx: Reader::new(from as *mut u8, cap),
                broken: false,
                next_id: 1,
                st: Stats::default(),
                key: None,
                secrets: BTreeMap::new(),
                expect: BTreeMap::new(),
                answers: BTreeMap::new(),
                ops: BTreeMap::new(),
                streams: BTreeMap::new(),
                big: BTreeMap::new(),
                ups: BTreeMap::new(),
            });
        }
    }
}

/// The counters, for `Stats` (`None`: no fetch PD).
pub(crate) fn stats() -> Option<(Stats, bool)> {
    unsafe { (*LINK.0.get()).as_ref() }.map(|l| (l.st, l.broken))
}

pub(crate) type Answer = Result<(RespHead, Vec<u8>), ErrCode>;

/// One edge invocation's fetches: what is in flight, what has come back, what it has used of its
/// limits. Dropped at the end of the invocation: whatever is still in flight is cancelled.
pub(crate) struct Call {
    t0: u64,
    wall_us: u64,
    /// the guest's numbers (`FetchStart`'s answer) → ours on the ring; guest number 0 (never handed
    /// out) is the one request the call waits for itself (`Fetch`, `HttpFetch`, `env.AI`, `env.UNO`)
    inflight: BTreeMap<u32, u64>,
    /// answers of a reserved origin the manager made itself ([`answer_binding`]), by our number;
    /// the fetch PD's answers wait in the link's `answers`
    ready: BTreeMap<u64, Answer>,
    next_guest: u32,
    subrequests: u32,
    /// the deploy of the call and its nonce: placeholders `__UNO_SECRET_<NAME>_<nonce hex>__`
    /// are this call's only (docs/SECRETS_NODE.md; the gateway's `nonce()`)
    deploy: u64,
    nonce: [u8; spark_bmsg::FETCH_NONCE_LEN],
    /// this call's limits: Free's, or the deploy's plan's ([`Call::set_plan`])
    subrequests_max: u32,
    parallel_max: usize,
    /// the deploy's Clean exit IP country ([`EXIT_VAR`]), if it set one
    exit_default: Option<String>,
    /// The deploy's account and its exit addresses ([`EXIT_ROUTES_VAR`]: country, own), the
    /// guard's figures, the gateway's reason for no route.
    account: u64,
    exit_routes: Vec<(String, bool)>,
    exit_figs: spark_exit_guard::Figures,
    exit_no: Option<String>,
    /// The stream this call opened (one at most, as on the gateway): its token and our number;
    /// cancelled with the call unless its answer claims it ([`Call::claim_stream`]).
    stream: Option<(String, u64)>,
    /// a call nobody answers (a timer's): no stream to claim — `env.AI` with `stream: true` is
    /// refused (`BadArg`, the gateway's without a stream slot), a fetch with [`STREAM_HEADER`] read whole
    no_streams: bool,
    /// the plan's body at most, of a request and of its answer (the gateway's `body_max`, the
    /// policy's `__UNO_BODY_MAX`; at most [`spark_bmsg::FETCH_BIG_BODY_MAX`])
    body_max: usize,
    /// the request whose body the cell is sending in parts now ([`up_part`]), and the answer whose
    /// body it is taking in pieces ([`down_more`]) — one of each at most: the cell does one at a time
    up: Option<UpCall>,
    down: Option<DownCall>,
}

/// A cell's request body in parts under way ([`up_part`]): what its answer is to the cell.
struct UpCall {
    id: u64,
    /// `Fetch` / `HttpFetch`: the answer's shape; `FetchStart`: `None` (the guest's number once sent)
    shape: Option<Shape>,
    t: u64,
    deadline: u64,
}

/// An answer the cell takes in pieces ([`down_more`]).
struct DownCall {
    id: u64,
    deadline: u64,
}

impl Call {
    pub(crate) fn new(wall_us: u64, deploy: u64, seed: [u8; 32]) -> Call {
        drain(); // answers of calls that are over
        let mut nonce = [0u8; spark_bmsg::FETCH_NONCE_LEN];
        nonce.copy_from_slice(&seed[..spark_bmsg::FETCH_NONCE_LEN]);
        Call {
            t0: unsafe { eng_now() },
            wall_us,
            inflight: BTreeMap::new(),
            ready: BTreeMap::new(),
            next_guest: 1,
            subrequests: 0,
            deploy,
            nonce,
            subrequests_max: SUBREQUESTS_MAX,
            parallel_max: PARALLEL_MAX,
            exit_default: None,
            account: 0,
            exit_routes: Vec::new(),
            exit_figs: spark_exit_guard::Figures::default(),
            exit_no: None,
            stream: None,
            no_streams: false,
            body_max: spark_bmsg::EDGE_BODY_MAX.min(spark_bmsg::FETCH_BIG_BODY_MAX),
            up: None,
            down: None,
        }
    }

    /// The plan's body limit (`__UNO_BODY_MAX` of the deploy's policy), for its requests' bodies
    /// and their answers' (the gateway's `body_max`), at most [`spark_bmsg::FETCH_BIG_BODY_MAX`].
    pub(crate) fn set_body_max(&mut self, n: usize) {
        self.body_max = n.clamp(1, spark_bmsg::FETCH_BIG_BODY_MAX);
    }

    /// The cell is sending a request body in parts ([`up_part`]).
    pub(crate) fn up_on(&self) -> bool {
        self.up.is_some()
    }

    /// The cell is taking an answer in pieces ([`down_more`]).
    pub(crate) fn down_on(&self) -> bool {
        self.down.is_some()
    }

    /// The cell said something that is not the next step of its request in parts or its answer in
    /// pieces: it gave them up (its runtime refused the answer as too large, say) — cancelled.
    pub(crate) fn stray(&mut self) {
        if let Some(u) = self.up.take() {
            self.give_up(u.id);
        }
        if let Some(d) = self.down.take() {
            self.give_up(d.id);
        }
    }

    /// A call whose answer goes to nobody (a timer's): no streams ([`Call::no_streams`]).
    pub(crate) fn set_no_streams(&mut self) {
        self.no_streams = true;
    }

    /// The deploy is on the Free plan: its fetch limits are Free's (the gateway's `free`, which
    /// sets the account's streams at once too).
    pub(crate) fn free_plan(&self) -> bool {
        self.parallel_max <= PARALLEL_MAX
    }

    /// The app's answer carries `tokens` in [`STREAM_HEADER`]: the stream this call opened, if one
    /// of them is its token — ours from now on (the call no longer cancels it), its body gathered.
    pub(crate) fn claim_stream(&mut self, tokens: &[String]) -> Option<u64> {
        let (_, id) = self.stream.take_if(|(t, _)| tokens.iter().any(|v| v == t))?;
        let l = link()?;
        let s = l.streams.get_mut(&id)?;
        s.claimed = true;
        l.st.streams_claimed += 1;
        stream_more(l, id);
        Some(id)
    }

    /// The deploy's Clean exit IP ([`EXIT_VAR`] of its policy): its outgoing fetches are refused on
    /// this node (see [`exit_check`]).
    pub(crate) fn set_exit(&mut self, v: &[u8]) {
        self.exit_default = core::str::from_utf8(v).ok().and_then(|v| parse_country(v).ok().flatten());
    }

    /// The deploy's account and the Clean exit IP part of its policy ([`EXIT_ROUTES_VAR`],
    /// [`EXIT_GUARD_VAR`], [`EXIT_NO_VAR`]).
    pub(crate) fn set_exit_policy(&mut self, account: u64, env: &[(Vec<u8>, Vec<u8>)]) {
        self.account = account;
        let var = |n: &[u8]| env.iter().find(|(k, _)| k.as_slice() == n).and_then(|(_, v)| core::str::from_utf8(v).ok());
        if let Some(r) = var(EXIT_ROUTES_VAR) {
            self.exit_routes = r
                .split(',')
                .filter_map(|e| {
                    let (c, kind) = e.trim().split_once(' ')?;
                    let c = parse_country(c).ok().flatten()?;
                    Some((c, kind == "own"))
                })
                .collect();
        }
        if let Some(f) = var(EXIT_GUARD_VAR).and_then(|g| spark_exit_guard::Figures::parse(g.as_bytes())) {
            self.exit_figs = f;
        }
        self.exit_no = var(EXIT_NO_VAR).filter(|n| !n.is_empty()).map(String::from);
    }

    /// The deploy's plan's fetch limits ([`PLAN_VAR`] of its policy); unreadable — Free's stay.
    pub(crate) fn set_plan(&mut self, v: &[u8]) {
        if let Some((sub, par)) = plan_limits(v) {
            self.subrequests_max = sub;
            self.parallel_max = par;
        }
    }

    /// The fetch PD holds secrets of this call's deploy.
    fn has_secrets(&self) -> bool {
        link().is_some_and(|l| l.secrets.contains_key(&self.deploy))
    }

    /// This call's placeholder of the deploy's secret `name` (`__UNO_SECRET_<NAME>_<nonce hex>__`):
    /// the fetch PD puts the value in its place, in a request to the secret's hosts only.
    pub(crate) fn placeholder(&self, name: &str) -> String {
        let mut p = String::with_capacity(16 + name.len() + 2 * self.nonce.len());
        p.push_str("__UNO_SECRET_");
        p.push_str(name);
        p.push('_');
        for b in self.nonce {
            p.push_str(&alloc::format!("{b:02x}"));
        }
        p.push_str("__");
        p
    }

    /// Whether the deploy has the secret `name` on this node.
    pub(crate) fn has_secret(&self, name: &str) -> bool {
        link().and_then(|l| l.secrets.get(&self.deploy)).is_some_and(|s| s.iter().any(|(n, _)| n == name))
    }

    /// What a request of the manager's own may take now (the call's time, the node's cap).
    pub(crate) fn time_left_ms(&self) -> u64 {
        self.timeout_ms(None)
    }

    /// `env.NAME` for a secret of the deploy: the raw value if the owner made it readable, else
    /// this call's placeholder (the gateway's `EnvGet`). `None`: no such secret on the node.
    pub(crate) fn env_secret(&self, name: &[u8]) -> Option<Vec<u8>> {
        if name.starts_with(RESERVED) {
            return None; // the system's (`__UNO_AI`: env.AI's key), never the app's
        }
        let l = link()?;
        let (n, v) = l.secrets.get(&self.deploy)?.iter().find(|(n, _)| n.as_bytes() == name)?;
        Some(match v {
            Some(v) => v.clone(),
            None => {
                let mut p = String::with_capacity(16 + n.len() + 2 * self.nonce.len());
                p.push_str("__UNO_SECRET_");
                p.push_str(n);
                p.push('_');
                for b in self.nonce {
                    p.push_str(&alloc::format!("{b:02x}"));
                }
                p.push_str("__");
                p.into_bytes()
            }
        })
    }

    /// The call's wall time left, in ms.
    fn wall_left_ms(&self) -> u64 {
        (self.wall_us / 1000).saturating_sub(crate::us_since(self.t0) / 1000)
    }

    /// A fetch's timeout: the guest's, inside what is left of the call and the node's cap.
    fn timeout_ms(&self, guest: Option<u64>) -> u64 {
        let left = self.wall_left_ms().saturating_sub(WALL_RESERVE_MS);
        guest.unwrap_or(u64::MAX).min(left).min(NODE_FETCH_MAX_MS)
    }

    /// The answer to our request `id` of this call has come.
    fn is_ready(&self, id: u64) -> bool {
        self.ready.contains_key(&id) || link_any().is_some_and(|l| matches!(l.answers.get(&id), Some(Some(_))) || l.big.get(&id).is_some_and(|d| d.ready()))
    }

    /// The answer to our request `id`, taken (`None`: not here yet).
    fn take(&mut self, id: u64) -> Option<Answer> {
        if let Some(a) = self.ready.remove(&id) {
            return Some(a);
        }
        let l = link_any()?;
        match l.answers.get(&id) {
            Some(Some(_)) => l.answers.remove(&id).flatten(),
            _ => None,
        }
    }

    /// Our request `id` is over without its answer (given up, dropped by the guest): cancelled if
    /// it is still out, forgotten either way.
    fn give_up(&mut self, id: u64) {
        if self.ready.remove(&id).is_some() {
            return;
        }
        match link_any().and_then(|l| l.answers.remove(&id)) {
            Some(None) => cancel(id),
            Some(Some(_)) => {}
            None => exit_done(id),
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        let ids: Vec<u64> = self.inflight.values().copied().collect();
        for id in ids {
            self.give_up(id);
        }
        // a stream its answer did not claim closes with the call (the gateway's)
        if let Some((_, id)) = self.stream.take() {
            cancel(id);
        }
        self.stray();
        drain();
    }
}

fn cancel(id: u64) {
    exit_done(id);
    if let Some(l) = link_any() {
        l.streams.remove(&id);
        l.big.remove(&id);
        l.ups.remove(&id);
    }
    cancel_msg(id);
}

/// The `K_FETCH_CANCEL` of request `id` only (its bookkeeping stays).
fn cancel_msg(id: u64) {
    let Some(l) = link() else { return };
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_CANCEL, 0);
    h.inv = id;
    match l.tx.put(&h, &[]) {
        Ok(true) => {
            l.st.cancels += 1;
            unsafe { eng_fetch_notify() }
        }
        Ok(false) | Err(RingError::TooBig) => l.st.tx_full += 1,
        Err(RingError::PeerBroken) => l.broken = true,
    }
}

/// The fetch PD's answers now in its ring: those for requests some call has in flight (the link's
/// `answers`) are kept for it; others are late (a request whose call is over, or one already given
/// up) and dropped.
pub(crate) fn drain() {
    let Some(l) = link() else { return };
    loop {
        let h = match l.rx.peek() {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(_) => {
                l.broken = true;
                return;
            }
        };
        let mut v = alloc::vec![0u8; h.len as usize];
        let ok = h.valid_from_fetch() && l.rx.payload(&h, 0, &mut v);
        if l.rx.consume(&h) {
            unsafe { eng_fetch_notify() };
        }
        if !ok {
            l.st.bad_msgs += 1;
            note(l.st.bad_msgs, || alloc::format!("a message it may not send (kind {} request {} a {} b {} len {}), skipped", h.kind, h.inv, h.a, h.b, h.len));
            continue;
        }
        match h.kind {
            spark_bmsg::K_FETCH_KEY => {
                let mut k = [0u8; 32];
                if v.len() == 32 {
                    k.copy_from_slice(&v);
                    l.key = Some(k);
                    crate::log("cellmgr: fetch PD: the node's secrets key is there\n");
                }
                continue;
            }
            spark_bmsg::K_FETCH_SECRETS_TAKEN => {
                match l.expect.get_mut(&h.a) {
                    Some(n) if *n > 1 => *n -= 1,
                    Some(_) => {
                        l.expect.remove(&h.a);
                    }
                    None => {
                        l.st.bad_msgs += 1;
                        note(l.st.bad_msgs, || alloc::format!("secrets of deploy {} it was not sent, skipped", h.a));
                        continue;
                    }
                }
                // at most SECRETS_LIST_MAX names, counted before anything is decoded
                let fits = list_len(&v).is_some_and(|n| n <= SECRETS_LIST_MAX);
                let list = (h.b == 0 && fits).then(|| postcard::from_bytes::<Vec<(String, Option<Vec<u8>>)>>(&v).ok()).flatten();
                match list {
                    Some(list) if !list.is_empty() => {
                        l.st.secrets_taken += 1;
                        l.secrets.insert(h.a, list);
                    }
                    Some(_) => {
                        l.st.secrets_taken += 1;
                        l.secrets.remove(&h.a);
                    }
                    None => {
                        l.st.secrets_refused += 1;
                        l.secrets.remove(&h.a);
                        note(l.st.secrets_refused, || alloc::format!("deploy {}: its secrets did not open (another node's key, or changed on the way)", h.a));
                    }
                }
                continue;
            }
            // the PD's word about a request body in parts (GAPS S4)
            spark_bmsg::K_MORE => {
                match l.ups.get_mut(&h.inv).map(|u| u.pd_word(&h)) {
                    Some(Ok(())) => {}
                    Some(Err(_)) => {
                        // out of step: the request ends ([`up_poll`] finds it gone)
                        l.st.bad_msgs += 1;
                        note(l.st.bad_msgs, || alloc::format!("a word about the body of request {} out of its step (at {} b {}), the request ends", h.inv, h.a, h.b));
                        l.ups.remove(&h.inv);
                        cancel_msg(h.inv);
                    }
                    None => l.st.late += 1,
                }
                continue;
            }
            spark_bmsg::K_FETCH_PIECE | spark_bmsg::K_FETCH_END if l.big.contains_key(&h.inv) => {
                let Some(d) = l.big.get_mut(&h.inv) else { continue };
                let ok = if h.kind == spark_bmsg::K_FETCH_PIECE { d.piece(&h, &v) } else { d.end(&h) };
                if !ok {
                    l.st.bad_msgs += 1;
                    note(l.st.bad_msgs, || alloc::format!("a piece of answer {} out of its order or room (at {} len {}), the answer ends", h.inv, h.a, h.len));
                    if d.end.is_none() {
                        d.end = Some(Err(ErrCode::Internal.code()));
                        cancel_msg(h.inv);
                    }
                }
                big_settle(l, h.inv);
                continue;
            }
            spark_bmsg::K_FETCH_PIECE | spark_bmsg::K_FETCH_END => {
                // a stream given up (or never one): late, dropped
                let Some(s) = l.streams.get_mut(&h.inv).filter(|s| s.head) else {
                    l.st.late += 1;
                    continue;
                };
                let ok = if h.kind == spark_bmsg::K_FETCH_PIECE { s.credit.take_piece(&h) } else { s.credit.take_end(&h) };
                if !ok {
                    l.st.bad_msgs += 1;
                    note(l.st.bad_msgs, || alloc::format!("a piece of stream {} out of its order or room (at {} len {}), the stream ends", h.inv, h.a, h.len));
                    s.end.get_or_insert(Err(ErrCode::Internal));
                    continue;
                }
                if h.kind == spark_bmsg::K_FETCH_END {
                    s.end = Some(if h.a == 0 { Ok(()) } else { Err(ErrCode::from_code(-(h.a as i64)).unwrap_or(ErrCode::Internal)) });
                    continue;
                }
                // within the credit: a window past what went on at most
                s.body.extend_from_slice(&v);
                if s.claimed {
                    stream_more(l, h.inv);
                }
                continue;
            }
            // GAPS D5: a time server's answer (or its silence); the manager checks it all itself
            spark_bmsg::K_TIME_ANSWER => {
                crate::nodetime::answer(h.inv, h.a, &v);
                continue;
            }
            spark_bmsg::K_FETCH_SECRET_ANS => {
                match l.ops.get_mut(&h.inv) {
                    Some(slot) if slot.is_none() => {
                        *slot = Some(if h.a == 0 { Ok(v) } else { Err(ErrCode::from_code(-(h.a as i64)).unwrap_or(ErrCode::Internal)) });
                    }
                    _ => l.st.late += 1,
                }
                continue;
            }
            _ => {}
        }
        exit_done(h.inv);
        // a cell's answer in pieces (GAPS S4): its head, then its pieces — or a refusal, whole
        if let Some(d) = l.big.get_mut(&h.inv) {
            if h.a == 0 && h.d == spark_bmsg::FETCH_DONE_STREAM && d.head.is_none() && v.len() == h.b as usize {
                d.head = Some(v);
                big_settle(l, h.inv);
                continue;
            }
            l.big.remove(&h.inv);
        }
        // a stream's head only for a stream (and a stream's answer only as its head, or a refusal)
        let stream = l.streams.get_mut(&h.inv);
        let as_stream = h.a == 0 && h.d == spark_bmsg::FETCH_DONE_STREAM;
        let fits = match stream {
            Some(s) if as_stream && !s.head => {
                s.head = true;
                true
            }
            Some(_) => h.a != 0,
            None => !as_stream,
        };
        if !fits {
            l.st.bad_msgs += 1;
            note(l.st.bad_msgs, || alloc::format!("an answer to request {} that is not of its kind (stream or not), refused", h.inv));
        }
        if h.a != 0 || !fits {
            l.streams.remove(&h.inv);
        }
        match l.answers.get_mut(&h.inv) {
            Some(slot) if slot.is_none() && !fits => {
                l.st.errors += 1;
                *slot = Some(Err(ErrCode::Internal));
            }
            Some(slot) if slot.is_none() => {
                *slot = Some(answer(&h, v, &mut l.st));
            }
            _ => {
                l.st.late += 1;
                note(l.st.late, || alloc::format!("the answer to request {} came after its call was over, dropped", h.inv));
            }
        }
    }
}

/// A cell's answer in pieces whose body ended within its first window (or broke off before the
/// cell had any of it): an answer like any other, whole, for the call to take.
fn big_settle(l: &mut Link, id: u64) {
    let held: usize = l.big.values().map(|d| d.held()).sum::<usize>() + l.ups.values().map(|u| u.held()).sum::<usize>();
    l.st.big_held_max = l.st.big_held_max.max(held as u64);
    let Some(d) = l.big.get_mut(&id) else { return };
    if !d.ready() || d.opened {
        return;
    }
    let Some(w) = d.whole() else { return };
    let head = d.head.take().unwrap_or_default();
    l.big.remove(&id);
    let a = match w {
        Ok(body) => {
            let mut v = head;
            let b = v.len();
            v.extend_from_slice(&body);
            drop(body);
            let mut h = MsgHdr::new(spark_bmsg::K_FETCH_DONE, 0);
            h.inv = id;
            h.b = b as u64;
            answer(&h, v, &mut l.st)
        }
        Err(code) => {
            let mut h = MsgHdr::new(spark_bmsg::K_FETCH_DONE, 0);
            h.inv = id;
            h.a = code.unsigned_abs();
            answer(&h, Vec::new(), &mut l.st)
        }
    };
    match l.answers.get_mut(&id) {
        Some(slot) if slot.is_none() => *slot = Some(a),
        _ => l.st.late += 1,
    }
}

/// Room for more of answer `id` in pieces (`K_FETCH_MORE`) as the cell takes it, when it is
/// worth a message (no room in the ring: the next look asks again).
fn big_more(l: &mut Link, id: u64) {
    let Some(d) = l.big.get_mut(&id) else { return };
    let before = d.credit.limit;
    let Some(upto) = d.more() else { return };
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_MORE, 0);
    h.inv = id;
    h.a = upto;
    match l.tx.put(&h, &[]) {
        Ok(true) => unsafe { eng_fetch_notify() },
        Ok(false) | Err(RingError::TooBig) => {
            l.st.tx_full += 1;
            d.credit.limit = before;
        }
        Err(RingError::PeerBroken) => l.broken = true,
    }
}

/// Room for more of claimed stream `id`'s body (`K_FETCH_MORE`), when it is worth a message. An
/// unclaimed one gets none past its first window: a call's stream holds that much of the heap at
/// most until its answer says it goes to the client.
fn stream_more(l: &mut Link, id: u64) {
    let Some(s) = l.streams.get_mut(&id) else { return };
    let before = s.credit.limit;
    let Some(upto) = s.credit.more(s.taken) else { return };
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_MORE, 0);
    h.inv = id;
    h.a = upto;
    match l.tx.put(&h, &[]) {
        Ok(true) => unsafe { eng_fetch_notify() },
        // no room: the fetch PD holds back; the next look ([`relay_take`]) asks again
        Ok(false) | Err(RingError::TooBig) => {
            l.st.tx_full += 1;
            s.credit.limit = before;
        }
        Err(RingError::PeerBroken) => l.broken = true,
    }
}

/// What [`relay_take`] has of a claimed stream for the entry.
pub(crate) enum Take {
    /// the next bytes of its body
    Piece(Vec<u8>),
    /// nothing now: more is coming
    Wait,
    /// it is over: all of it went (`None`), or why it ended — at its limits (`Timeout`, its
    /// time; `TooLarge`, its size) or broken off
    End(Option<ErrCode>),
}

/// The next bytes of claimed stream `id`'s body for the entry, at most `max`: as they came, the
/// fetch PD given room for a window past them; once all went, its end.
pub(crate) fn relay_take(id: u64, max: usize) -> Take {
    drain();
    let Some(l) = link_any() else { return Take::End(Some(ErrCode::Unavailable)) };
    let Some(s) = l.streams.get_mut(&id) else { return Take::End(Some(ErrCode::Internal)) };
    if !s.body.is_empty() {
        let n = s.body.len().min(max);
        let rest = s.body.split_off(n);
        let piece = core::mem::replace(&mut s.body, rest);
        s.taken += n as u64;
        stream_more(l, id);
        return Take::Piece(piece);
    }
    if !l.broken && s.end.is_none() {
        stream_more(l, id);
        return Take::Wait;
    }
    let broken = l.broken.then_some(ErrCode::Unavailable);
    let Some(s) = l.streams.remove(&id) else { return Take::End(Some(ErrCode::Internal)) };
    if s.end != Some(Ok(())) {
        l.st.streams_cut += 1;
    }
    // ended here (a piece out of its order, the link), not by the fetch PD: it stops too
    if !s.credit.ended {
        cancel(id);
    }
    Take::End(s.end.and_then(|e| e.err()).or(broken))
}

/// A claimed stream nobody takes any more (its client went, its answer was refused): cancelled,
/// what came of it dropped.
pub(crate) fn stream_stop(id: u64) {
    drain();
    if let Some(l) = link_any() {
        if l.streams.remove(&id).is_some_and(|s| s.end != Some(Ok(()))) {
            l.st.streams_cut += 1;
        }
    }
    cancel(id);
}

/// Something waits in the fetch PD's ring (an answer for a parked call, most likely).
/// GAPS D5 (docs/NODE_CLOCK.md «Roughtime»): one Roughtime request (`req`, built and checked here
/// by `crate::nodetime`) through the fetch PD to `ip:port`, its answer awaited `wait_ms`. Our
/// number for it, or `None`: no fetch PD, or its ring is full (the round counts it as silent).
pub(crate) fn time_ask(ip: [u8; 4], port: u16, wait_ms: u64, req: &[u8]) -> Option<u64> {
    let l = link()?;
    let id = l.next_id;
    let mut h = MsgHdr::new(spark_bmsg::K_TIME_ASK, req.len());
    (h.inv, h.a, h.b, h.c) = (id, u32::from_be_bytes(ip) as u64, port as u64, wait_ms);
    match l.tx.put(&h, &[req]) {
        Ok(true) => {
            l.next_id += 1;
            unsafe { eng_fetch_notify() };
            Some(id)
        }
        Ok(false) | Err(RingError::TooBig) => {
            l.st.tx_full += 1;
            None
        }
        Err(RingError::PeerBroken) => {
            l.broken = true;
            None
        }
    }
}

/// Whether the image has a fetch PD to ask the time through.
pub(crate) fn present() -> bool {
    link().is_some()
}

pub(crate) fn has_msgs() -> bool {
    link().is_some_and(|l| matches!(l.rx.peek(), Ok(Some(_))))
}

/// The first few of a kind of trouble with the fetch PD, on the console (the counters have the rest).
fn note(n: u64, what: impl FnOnce() -> String) {
    if n <= 4 {
        crate::log(&alloc::format!("cellmgr: fetch PD: {}\n", what()));
    }
}

/// A `K_FETCH_DONE` (past its gate) as the guest's answer; a head that does not decode → `Internal`.
fn answer(h: &MsgHdr, v: Vec<u8>, st: &mut Stats) -> Answer {
    if h.a != 0 {
        let code = ErrCode::from_code(-(h.a as i64)).unwrap_or(ErrCode::Internal);
        st.errors += 1;
        if code == ErrCode::Timeout {
            st.timeouts += 1;
        }
        return Err(code);
    }
    let b = h.b as usize;
    let Some(head) = spark_proto::head_from_bytes::<RespHead>(&v[..b]) else {
        st.bad_msgs += 1;
        return Err(ErrCode::Internal);
    };
    if head.headers.len() > spark_proto::MAX_PAIRS {
        st.bad_msgs += 1;
        return Err(ErrCode::Internal);
    }
    st.ok += 1;
    let mut v = v;
    let body = v.split_off(b);
    Ok((head, body))
}

/// Whose request goes to the fetch PD: the cell's (its own secrets only) or the manager's own for a
/// binding (`env.AI`, `env.UNO`: [`spark_bmsg::FETCH_SYSTEM`], the system's keys in its headers).
/// The cell's carries the plan's body limit: its answer comes in pieces up to it (GAPS S4,
/// [`spark_bmsg::FETCH_BIG`]) unless it is a stream.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    Cell(usize),
    System,
}

/// Send one request; our number for it.
#[allow(clippy::too_many_arguments)]
fn start(head: &[u8], v1: bool, body: &[u8], timeout_ms: u64, unix_ms: u64, mark: &[u8], sec: Option<(u64, &[u8; spark_bmsg::FETCH_NONCE_LEN])>, exit: Option<Exit>, by: By) -> Result<u64, ErrCode> {
    start_as(head, v1, body, timeout_ms, None, unix_ms, mark, sec, exit, by)
}

/// [`start`], streamed: the body comes in pieces for `stream_ms` from the start at most.
#[allow(clippy::too_many_arguments)]
fn start_as(head: &[u8], v1: bool, body: &[u8], timeout_ms: u64, stream_ms: Option<u64>, unix_ms: u64, mark: &[u8], sec: Option<(u64, &[u8; spark_bmsg::FETCH_NONCE_LEN])>, exit: Option<Exit>, by: By) -> Result<u64, ErrCode> {
    let r = start_inner(head, v1, body, timeout_ms, stream_ms, unix_ms, mark, sec, exit, by);
    if let Some(e) = exit {
        match r {
            // its place is held until the answer (or the cancel)
            Ok(id) => {
                exit_state().held.insert(id, e);
            }
            Err(_) => exit_state().guard.release(e.account, e.own),
        }
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn start_inner(head: &[u8], v1: bool, body: &[u8], timeout_ms: u64, stream_ms: Option<u64>, unix_ms: u64, mark: &[u8], sec: Option<(u64, &[u8; spark_bmsg::FETCH_NONCE_LEN])>, exit: Option<Exit>, by: By) -> Result<u64, ErrCode> {
    // through an exit address: the PD takes the route from the deploy's secrets
    if exit.is_some() && sec.is_none() {
        return Err(ErrCode::Denied);
    }
    // the system's request carries the system's key: without the deploy's secrets there is none
    // (the callers check `has_secret` first), and it never goes out through an exit address
    if by == By::System && (sec.is_none() || exit.is_some()) {
        return Err(ErrCode::Denied);
    }
    // a cell's request (not a stream): its answer in pieces, its body whole up to the mailbox's
    let big = match by {
        By::Cell(max) if stream_ms.is_none() => Some(max.min(spark_bmsg::FETCH_BIG_BODY_MAX)),
        _ => None,
    };
    if body.len() > if big.is_some() { spark_bmsg::FETCH_START_BODY_MAX } else { spark_bmsg::FETCH_BODY_MAX } {
        return Err(ErrCode::TooLarge);
    }
    if head.is_empty() || head.len() > spark_bmsg::FETCH_HEAD_MAX {
        return Err(if head.is_empty() { ErrCode::BadArg } else { ErrCode::TooLarge });
    }
    if timeout_ms == 0 {
        return Err(ErrCode::Timeout);
    }
    let l = link().ok_or(ErrCode::Unavailable)?;
    if stream_ms.is_some() && l.streams.len() >= STREAMS_OPEN_MAX {
        l.st.streams_refused += 1;
        return Err(ErrCode::Limit);
    }
    let id = l.next_id;
    l.next_id += 1;
    let mark = &mark[..mark.len().min(spark_bmsg::EDGE_NAME)];
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_START, 0);
    h.inv = id;
    h.a = head.len() as u64;
    h.b = timeout_ms;
    h.c = spark_bmsg::FETCH_BODY_MAX as u64;
    h.d = unix_ms;
    h.e = if v1 { spark_bmsg::FETCH_V1 } else { 0 };
    h.f = mark.len() as u64;
    if let Some(ms) = stream_ms {
        // the head within the request's timeout, the body within the stream's time and size
        let ms = ms.clamp(timeout_ms, spark_bmsg::FETCH_STREAM_MS_MAX);
        h.e |= spark_bmsg::FETCH_STREAM | ms << spark_bmsg::FETCH_STREAM_MS_SHIFT;
        h.c = spark_bmsg::FETCH_STREAM_BODY_MAX;
    }
    if let Some(max) = big {
        h.e |= spark_bmsg::FETCH_BIG;
        h.c = max as u64;
    }
    let pre = start_pre(&mut h, sec, exit, by);
    let pre = if sec.is_some() { &pre[..] } else { &[][..] };
    match l.tx.put(&h, &[pre, head, mark, body]) {
        Ok(true) => {
            l.st.calls += 1;
            l.answers.insert(id, None);
            if big.is_some() {
                l.big.insert(id, relay::Down::new());
            }
            if stream_ms.is_some() {
                l.st.streams += 1;
                l.streams.insert(id, Stream { credit: StreamCredit::new(), head: false, claimed: false, body: Vec::new(), taken: 0, end: None });
            }
            unsafe { eng_fetch_notify() };
            Ok(id)
        }
        Ok(false) | Err(RingError::TooBig) => {
            // the fetch PD does not read its ring: nothing to wait for
            l.st.tx_full += 1;
            Err(ErrCode::Unavailable)
        }
        Err(RingError::PeerBroken) => {
            l.broken = true;
            Err(ErrCode::Unavailable)
        }
    }
}

/// The flags of a start's exit address and secrets in `h.e`, and what goes in front of its head:
/// the deploy and the call's nonce (the fetch PD fills in this call's placeholders).
fn start_pre(h: &mut MsgHdr, sec: Option<(u64, &[u8; spark_bmsg::FETCH_NONCE_LEN])>, exit: Option<Exit>, by: By) -> [u8; 8 + spark_bmsg::FETCH_NONCE_LEN] {
    if let Some(e) = exit {
        h.e |= spark_bmsg::FETCH_EXIT | (u16::from_be_bytes(e.cc) as u64) << spark_bmsg::FETCH_EXIT_SHIFT;
    }
    let mut pre = [0u8; 8 + spark_bmsg::FETCH_NONCE_LEN];
    if let Some((deploy, nonce)) = sec {
        h.e |= spark_bmsg::FETCH_SECRETS;
        pre[..8].copy_from_slice(&deploy.to_le_bytes());
        pre[8..].copy_from_slice(nonce);
        if by == By::System {
            h.e |= spark_bmsg::FETCH_SYSTEM;
        }
    }
    pre
}

/// How long the manager waits for the fetch PD's answer to a secret's Eq/Hmac (no network in it).
const SECRET_OP_MS: u64 = 2_000;

/// `SecretEq` / `SecretHmac` of the call's deploy, done by the fetch PD (the manager never holds
/// the value). A deploy whose secrets the node does not hold: `NotFound`, as the gateway says for
/// a name it does not know.
fn secret_op(call: &mut Call, op: u64, name: &[u8], alg: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrCode> {
    // the system's secrets (`__UNO_AI`, `__UNO_MACHINES`, exit routes) are not the app's to
    // compare or MAC with: a name it does not have, as on the gateway
    // An empty name is no secret's (the gateway's `valid_name`), and the fetch PD's gate drops
    // such an op unanswered: said here, not waited for ([`SECRET_OP_MS`] of the whole manager).
    if !call.has_secrets() || name.is_empty() || name.starts_with(RESERVED) {
        return Err(ErrCode::NotFound);
    }
    if name.len() > spark_bmsg::SECRET_NAME_MAX || alg.len() > spark_bmsg::SECRET_ALG_MAX || data.len() > spark_bmsg::SECRET_DATA_MAX {
        return Err(if data.len() > spark_bmsg::SECRET_DATA_MAX { ErrCode::TooLarge } else { ErrCode::BadArg });
    }
    // Not one of the call's subrequests: the gateway counts secret ops as local (`OpClass::Local`)
    // and an app must not meet a limit on the node it does not meet there (lead's decision 10.11,
    // GAPS Z1 M3). The stall M3 found is the empty name above; a valid op waits only on a fetch PD
    // that hangs, which a cell does not cause.
    let l = link().ok_or(ErrCode::Unavailable)?;
    let id = l.next_id;
    l.next_id += 1;
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_SECRET_OP, 0);
    h.inv = id;
    h.a = call.deploy;
    h.b = op;
    h.c = name.len() as u64;
    h.d = alg.len() as u64;
    match l.tx.put(&h, &[name, alg, data]) {
        Ok(true) => {
            l.st.secret_ops += 1;
            l.ops.insert(id, None);
            unsafe { eng_fetch_notify() };
        }
        Ok(false) | Err(RingError::TooBig) => {
            l.st.tx_full += 1;
            return Err(ErrCode::Unavailable);
        }
        Err(RingError::PeerBroken) => {
            l.broken = true;
            return Err(ErrCode::Unavailable);
        }
    }
    let deadline = ticks_after_ms(SECRET_OP_MS);
    let got = |id: u64| link_any().is_some_and(|l| matches!(l.ops.get(&id), Some(Some(_))));
    loop {
        drain();
        if got(id) {
            return link_any().and_then(|l| l.ops.remove(&id)).flatten().unwrap_or(Err(ErrCode::Internal));
        }
        if link().is_none() || unsafe { eng_now() } >= deadline {
            if let Some(l) = link_any() {
                l.ops.remove(&id);
            }
            return Err(ErrCode::Timeout);
        }
        if unsafe { eng_broker_wait_until(deadline.min(ticks_after_ms(RECHECK_MS))) } != 0 && {
            drain();
            got(id)
        } {
            missed_wake(id);
        }
    }
}

/// The node's secrets key for the gateway (`EdgeSealKey`): empty while the fetch PD has not sent
/// it, or with no fetch PD in this image.
pub(crate) fn seal_key() -> Vec<u8> {
    drain();
    link().and_then(|l| l.key).map_or(Vec::new(), |k| k.to_vec())
}

/// Deploy `deploy`'s sealed secrets to the fetch PD (`EdgeSecrets`); empty — forget them. What it
/// made of them comes back as `K_FETCH_SECRETS_TAKEN` (read with the next drain).
pub(crate) fn set_secrets(deploy: u64, sealed: &[u8]) {
    drain();
    let Some(l) = link() else { return };
    if sealed.is_empty() {
        l.secrets.remove(&deploy);
    }
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_SECRETS, 0);
    h.a = deploy;
    match l.tx.put(&h, &[sealed]) {
        Ok(true) => {
            l.st.secrets_sent += 1;
            if deploy != spark_bmsg::SECRETS_ALL {
                let n = l.expect.entry(deploy).or_insert(0);
                *n = n.saturating_add(1);
            }
            unsafe { eng_fetch_notify() }
        }
        Ok(false) | Err(RingError::TooBig) => l.st.tx_full += 1,
        Err(RingError::PeerBroken) => l.broken = true,
    }
}

/// A new session: the fetch PD forgets every deploy's secrets ([`spark_bmsg::SECRETS_ALL`]).
pub(crate) fn forget_all_secrets() {
    set_secrets(spark_bmsg::SECRETS_ALL, &[]);
    if let Some(l) = link() {
        l.secrets.clear();
        // answers to the old session's sends are not this session's
        l.expect.clear();
    }
}

/// A deploy's secrets on the node at most, as the manager keeps their names: the gateway's apps
/// have up to 32 (spark-serve `SECRETS_MAX`), the system's few more. A longer list is refused.
const SECRETS_LIST_MAX: u64 = 256;

/// The length of a postcard list (its varint prefix), before the list is decoded.
fn list_len(v: &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for (i, b) in v.iter().take(10).enumerate() {
        n |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

/// Deploys whose secrets the fetch PD holds (as far as the manager has heard).
pub(crate) fn secrets_deploys() -> u64 {
    link().map_or(0, |l| l.secrets.len() as u64)
}

/// An answer that came with no wake: counted, the first few on the console.
fn missed_wake(id: u64) {
    if let Some(l) = link() {
        l.st.missed_wakes += 1;
        note(l.st.missed_wakes, || alloc::format!("the answer to request {id} was in the ring with no notification, found by the manager's own look"));
    }
}

fn ticks_after_ms(ms: u64) -> u64 {
    let (now, f) = unsafe { (eng_now(), eng_freq()) };
    now.saturating_add((ms as u128 * f as u128 / 1000) as u64)
}

fn reply(r: Result<HostReply, ErrCode>) -> Vec<u8> {
    let bytes = postcard::to_allocvec(&CellIn::Result { result: r }).unwrap_or_default();
    if bytes.len() > BUF_MAX {
        return result_err(ErrCode::TooLarge);
    }
    bytes
}

/// The ABI v1 response head (the gateway's `Fetcher::v1_resp_head`): `{"status":N,"headers":[[k,v],…]}`.
pub(crate) fn v1_resp_head(h: &RespHead) -> Vec<u8> {
    let mut o = String::with_capacity(32 + h.headers.iter().map(|(k, v)| k.len() + v.len() + 8).sum::<usize>());
    o.push_str(&alloc::format!("{{\"status\":{},\"headers\":[", h.status));
    for (i, (k, v)) in h.headers.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str("[\"");
        push_json(&mut o, k);
        o.push_str("\",\"");
        push_json(&mut o, v);
        o.push_str("\"]");
    }
    o.push_str("]}");
    o.into_bytes()
}

/// No answer to our request `id` (timeout `t` ms) in time: cancelled, «timeout» to the cell.
fn no_answer(call: &mut Call, id: u64, t: u64) -> Answer {
    call.give_up(id);
    if let Some(l) = link() {
        l.st.timeouts += 1;
        l.st.no_answer += 1;
        note(l.st.no_answer, || alloc::format!("no answer to request {id} in {} ms (its timeout {t} ms): cancelled, «timeout» to the cell", t + GRACE_MS));
    }
    Err(ErrCode::Timeout)
}

/// What a cell's host call gets: its message now, or later — once what it waits for has come (or
/// its time is up), see [`resume`]. Meanwhile the manager serves other requests.
pub(crate) enum Step {
    Reply(Vec<u8>),
    Wait(Pending),
}

/// The shape of the answer to a request the call waits for.
#[derive(Clone, Copy)]
pub(crate) enum Shape {
    /// a core module's `Fetch` (ABI v1): the JSON head
    V1,
    /// a component's `HttpFetch`
    Http,
    /// `env.AI`: the model gateway's body, a refusal by its status
    Ai,
    /// The same three with a streamed answer ([`STREAM_HEADER`], `stream: true`): the head with
    /// the stream's token and an empty body (`env.AI`: `{"stream","status","headers"}`), the body
    /// to come as the stream ([`Call::claim_stream`]).
    V1Stream,
    HttpStream,
    AiStream,
}

/// What a parked call waits for.
pub(crate) enum Pending {
    /// The answer to our request `id` (its timeout `t` ms), until `deadline` (ticks).
    One { id: u64, t: u64, deadline: u64, shape: Shape },
    /// `FetchWait`: the first answer of these (guest number, ours), until `deadline`.
    Any { want: Vec<(u32, u64)>, deadline: u64 },
    /// The answer to a request of the manager's own for the call's binding (`env.UNO`,
    /// [`own_start`]): it goes back to the binding ([`Woke::Own`]), not to the cell.
    Own { id: u64, t: u64, deadline: u64 },
    /// The binding's pause (`env.UNO`'s retry after a moment, [`sleep`]), until `deadline`.
    Sleep { deadline: u64 },
    /// A request body in parts ([`up_part`]): the fetch PD's word for the next part, or room in its
    /// ring, until `deadline` — the cell waits for the answer to its last part meanwhile.
    Up { deadline: u64 },
    /// An answer in pieces ([`down_more`]): its next piece, until `deadline`.
    Down { deadline: u64 },
}

impl Pending {
    /// When the wait ends with no answer (ticks).
    pub(crate) fn deadline(&self) -> u64 {
        match self {
            Pending::One { deadline, .. } | Pending::Any { deadline, .. } | Pending::Own { deadline, .. } | Pending::Sleep { deadline } | Pending::Up { deadline } | Pending::Down { deadline } => *deadline,
        }
    }
}

/// What a parked call's wait ended with ([`wake`]).
pub(crate) enum Woke {
    /// the message for the cell
    Msg(Vec<u8>),
    /// the answer to the binding's own request (a timeout: `Err(Timeout)`)
    Own(Answer),
    /// the binding's pause is over
    Slept,
    /// the wait goes on, for something else now (a request body in parts that has all gone: its
    /// answer)
    Wait(Pending),
}

/// Whether the wait on `p` is over (answers in the ring are read first): what it ended with.
/// `None`: it waits on.
pub(crate) fn wake(call: &mut Call, p: &Pending) -> Option<Woke> {
    match p {
        Pending::One { .. } | Pending::Any { .. } => resume(call, p).map(Woke::Msg),
        &Pending::Own { id, t, deadline } => {
            drain();
            let over = link().is_none() || unsafe { eng_now() } >= deadline;
            let a = match call.take(id) {
                Some(a) => a,
                None if over => no_answer(call, id, t),
                None => return None,
            };
            call.inflight.remove(&0);
            Some(Woke::Own(a))
        }
        &Pending::Sleep { deadline } => (link().is_none() || unsafe { eng_now() } >= deadline).then_some(Woke::Slept),
        &Pending::Up { deadline } => up_poll(call, deadline).map(|s| match s {
            Step::Reply(m) => Woke::Msg(m),
            Step::Wait(p) => Woke::Wait(p),
        }),
        &Pending::Down { deadline } => down_poll(call, deadline).map(Woke::Msg),
    }
}

/// A pause of `ms` for a binding, the manager serving others meanwhile.
pub(crate) fn sleep(ms: u64) -> Pending {
    Pending::Sleep { deadline: ticks_after_ms(ms) }
}

/// The message for a call parked on `p`, if its wait is over: the answer came (answers in the ring
/// are read first), or its time is up — then a request is cancelled and the cell gets «timeout»,
/// a `FetchWait` gets `Unit` as before. `None`: it waits on.
fn resume(call: &mut Call, p: &Pending) -> Option<Vec<u8>> {
    drain();
    let over = link().is_none() || unsafe { eng_now() } >= p.deadline();
    match p {
        &Pending::One { id, t, shape, deadline } => {
            let a = match call.take(id) {
                Some(a) => a,
                // its body is over the first window: the cell takes it in pieces
                None if big_ready(id) => {
                    call.inflight.remove(&0);
                    return Some(open(call, id, Opening::One(shape), deadline));
                }
                None if over => no_answer(call, id, t),
                None => return None,
            };
            call.inflight.remove(&0);
            Some(match shape {
                Shape::V1Stream | Shape::HttpStream | Shape::AiStream => streamed(call, id, shape, a),
                _ => shaped(shape, a),
            })
        }
        Pending::Any { want, .. } => {
            let Some(&(g, id)) = want.iter().find(|w| call.is_ready(w.1)) else {
                return over.then(|| reply(Ok(HostReply::Unit)));
            };
            call.inflight.remove(&g);
            let result = match call.take(id) {
                Some(a) => a,
                None if big_ready(id) => {
                    let deadline = ticks_after_ms(call.timeout_ms(None) + GRACE_MS);
                    return Some(open(call, id, Opening::Start(g), deadline));
                }
                None => Err(ErrCode::Internal),
            };
            Some(reply(Ok(HostReply::FetchDone { id: g, result })))
        }
        Pending::Own { .. } | Pending::Sleep { .. } | Pending::Up { .. } | Pending::Down { .. } => None, // [`wake`]
    }
}

/// An answer in the shape the call asked for.
fn shaped(shape: Shape, a: Answer) -> Vec<u8> {
    match shape {
        Shape::V1 => reply(a.map(|(h, b)| HostReply::Http { head: v1_resp_head(&h), body: b })),
        Shape::Http => reply(a.map(|(head, body)| HostReply::HttpResp { head, body })),
        Shape::Ai => reply(a.and_then(|(rh, b)| ai_status(rh.status).map(|_| HostReply::Bytes(b)))),
        Shape::V1Stream | Shape::HttpStream | Shape::AiStream => reply(Err(ErrCode::Internal)), // [`streamed`]
    }
}

/// The model gateway's refusal by its status, as the gateway's `http_err`.
fn ai_status(status: u16) -> Result<(), ErrCode> {
    match status {
        200..=299 => Ok(()),
        400 => Err(ErrCode::BadArg),
        401 | 403 => Err(ErrCode::Denied),
        402 | 429 => Err(ErrCode::Limit),
        404 => Err(ErrCode::NotFound),
        408 | 504 => Err(ErrCode::Timeout),
        _ => Err(ErrCode::Unavailable),
    }
}

/// A stream's token: 16 random bytes in hex, as the gateway's `nonce()`.
fn stream_token() -> String {
    let mut t = String::with_capacity(32);
    for b in &crate::seed()[..16] {
        t.push_str(&alloc::format!("{b:02x}"));
    }
    t
}

/// The head of streamed request `id` for the cell (the gateway's `fetch_stream`, its `AiChat`
/// with a stream slot): the token among its headers, no length, an empty body; the stream is the
/// call's from now on. Refused (`env.AI`'s by the model gateway's status, a head with no room for
/// the token): the stream ends, the cell gets the error.
fn streamed(call: &mut Call, id: u64, shape: Shape, a: Answer) -> Vec<u8> {
    let came = a.is_ok();
    let r = a.and_then(|(mut rh, _)| {
        if matches!(shape, Shape::AiStream) {
            ai_status(rh.status)?;
            // the model gateway's content type only, as `HttpAi::chat_stream` passes it on
            rh.headers.retain(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        }
        // a length the guest would pass on (and its runtime would hold the answer to) is not the body's
        rh.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER) && !k.eq_ignore_ascii_case("content-length"));
        if rh.headers.len() >= spark_proto::MAX_PAIRS {
            return Err(ErrCode::TooLarge);
        }
        if !link_any().is_some_and(|l| l.streams.get(&id).is_some_and(|s| s.head)) {
            return Err(ErrCode::Internal);
        }
        let token = stream_token();
        rh.headers.push((STREAM_HEADER.into(), token.clone()));
        call.stream = Some((token.clone(), id));
        Ok((rh, token))
    });
    if came && r.is_err() {
        cancel(id);
    }
    match shape {
        Shape::V1Stream => reply(r.map(|(h, _)| HostReply::Http { head: v1_resp_head(&h), body: Vec::new() })),
        Shape::HttpStream => reply(r.map(|(head, _)| HostReply::HttpResp { head, body: Vec::new() })),
        _ => reply(r.map(|(h, token)| HostReply::Bytes(serde_json::to_vec(&serde_json::json!({"stream": token, "status": h.status, "headers": h.headers})).unwrap_or_default()))),
    }
}

/// Takes [`STREAM_HEADER`] out of a request's headers: whether it was there.
fn take_stream_header(headers: &mut Vec<(String, String)>) -> bool {
    let n = headers.len();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER));
    headers.len() != n
}

/// One request through the fetch PD for the cell's own host call: sent, and the wait for its answer
/// ([`Step::Wait`]); refused before it went: the error now.
#[allow(clippy::too_many_arguments)]
fn begin(call: &mut Call, head: &[u8], v1: bool, body: &[u8], guest_ms: Option<u64>, unix_ms: u64, mark: &[u8], exit: Option<Exit>, shape: Shape, by: By) -> Step {
    let t = call.timeout_ms(guest_ms);
    let nonce = call.nonce;
    // a stream: the head within the call's time, the body within the gateway's stream time
    let stream_ms = matches!(shape, Shape::V1Stream | Shape::HttpStream | Shape::AiStream).then_some(STREAM_MAX_MS);
    if stream_ms.is_some() && (call.stream.is_some() || call.no_streams) {
        return Step::Reply(result_err(if call.no_streams { ErrCode::BadArg } else { ErrCode::Limit }));
    }
    match start_as(head, v1, body, t, stream_ms, unix_ms, mark, call.has_secrets().then_some((call.deploy, &nonce)), exit, by) {
        Ok(id) => {
            call.inflight.insert(0, id); // the call's own request: guest number 0, never handed out
            Step::Wait(Pending::One { id, t, deadline: ticks_after_ms(t + GRACE_MS), shape })
        }
        Err(code) => Step::Reply(result_err(code)),
    }
}

/// Names of a deploy's variables and secrets that are the system's (`spark_gw::NODE_RESERVED`).
pub(crate) const RESERVED: &[u8] = b"__UNO_";
/// `env.AI`'s key among the deploy's secrets (`spark_gw::NODE_AI_KEY`).
const AI_KEY: &str = "__UNO_AI";

/// `env.AI` of a cell in a request from the edge (GAPS S5, docs/AI_NODE.md): the call the gateway's
/// `HttpAi` makes — `POST <base>/v1/chat/completions` with the Spark's key, `X-Uno-App`, the
/// default model filled in — made by the fetch PD, which alone holds the key (a secret of the
/// model gateway's host: this call's placeholder in `Authorization`). `base`, `model`: the hidden
/// variables of the deploy's policy; without them, or without the key, the Spark has no `env.AI`
/// on this node: `Denied`, as the gateway says for a Spark without it. The answer's body to the
/// cell as the gateway gives it; a refusal by its status, as `http_err`. With `stream: true` the
/// cell gets the head and the stream's token ([`streamed`]), the events go to the client as they
/// come ([`Call::claim_stream`]). The cell waits for the answer parked ([`Step::Wait`]).
pub(crate) fn ai_chat(call: &mut Call, req: &[u8], conf: Option<(Vec<u8>, Vec<u8>)>, app: &[u8], unix_ms: u64) -> Step {
    let no = |code| Step::Reply(result_err(code));
    let Some((base, model)) = conf else { return no(ErrCode::Denied) };
    if link().is_none() {
        return no(ErrCode::Unavailable);
    }
    if !call.has_secret(AI_KEY) {
        return no(ErrCode::Denied);
    }
    // a `Value` of the request is built: not of one that would cost the manager's heap
    if !crate::json::json_fits(req) {
        return no(ErrCode::TooLarge);
    }
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(req) else { return no(ErrCode::BadArg) };
    let Some(obj) = v.as_object_mut() else { return no(ErrCode::BadArg) };
    // `stream: true`: the model's events go to the client as a streamed answer (the gateway's
    // `AiChat` with a stream slot); a call nobody answers has none: `BadArg`, as there
    let stream = obj.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    if stream && call.no_streams {
        return no(ErrCode::BadArg);
    }
    if matches!(obj.get("model").and_then(|m| m.as_str()), None | Some("default")) {
        obj.insert("model".into(), serde_json::Value::String(String::from_utf8_lossy(&model).into_owned()));
    }
    let Ok(body) = serde_json::to_vec(&v) else { return no(ErrCode::BadArg) };
    call.subrequests += 1;
    if call.subrequests > call.subrequests_max {
        if let Some(l) = link() {
            l.st.limited += 1;
        }
        return no(ErrCode::Limit);
    }
    let base = String::from_utf8_lossy(&base);
    let key = alloc::format!("Bearer {}", call.placeholder(AI_KEY));
    let head = ReqHead {
        method: "POST".into(),
        url: alloc::format!("{}/v1/chat/completions", base.trim_end_matches('/')),
        headers: alloc::vec![
            ("authorization".into(), key),
            ("x-uno-app".into(), alloc::format!("spark:{}", String::from_utf8_lossy(app))),
            ("content-type".into(), "application/json".into()),
        ],
    };
    let h = spark_proto::head_to_bytes::<ReqHead>(&head);
    if let Some(l) = link() {
        l.st.ai += 1;
    }
    begin(call, &h, false, &body, None, unix_ms, app, None, if stream { Shape::AiStream } else { Shape::Ai }, By::System)
}

/// A request of the manager's own for a cell's binding (`env.UNO`, `machines.rs`): through the
/// fetch PD as the system's (`FETCH_SYSTEM`: the binding's key put into its headers, nothing into
/// the app's text), not waited for here — the call parks on the [`Pending::Own`] and its answer
/// goes back to the binding ([`wake`]); the manager serves others meanwhile (review 11.11: it
/// used to wait in place, the whole node stood for up to the call's time). Not a subrequest of its
/// own: the binding's call is one ([`binding_admit`]), as on the gateway.
#[allow(clippy::too_many_arguments)]
pub(crate) fn own_start(call: &mut Call, method: &str, url: String, headers: Vec<(String, String)>, body: &[u8], timeout_ms: u64, unix_ms: u64, mark: &[u8]) -> Result<Pending, ErrCode> {
    link().ok_or(ErrCode::Unavailable)?;
    let head = ReqHead { method: method.into(), url, headers };
    let h = spark_proto::head_to_bytes::<ReqHead>(&head);
    let t = call.timeout_ms(Some(timeout_ms));
    let nonce = call.nonce;
    let id = start(&h, false, body, t, unix_ms, mark, call.has_secrets().then_some((call.deploy, &nonce)), None, By::System)?;
    call.inflight.insert(0, id); // the call's own request: guest number 0, never handed out
    Ok(Pending::Own { id, t, deadline: ticks_after_ms(t + GRACE_MS) })
}

/// A cell's fetch-class host call in a request from the edge: the message for the cell
/// (`CellIn::Result`), now or once its answer has come ([`Step::Wait`]). Not a fetch call, or no
/// fetch PD in this image → `None` (the caller answers `Unavailable`, as before). `unix_ms`: the
/// node's clock (GAPS D5; 0: it knows no time yet), `mark`: the app's name (`X-Uno-Spark`), `logs`:
/// the app's log of this request.
pub(crate) fn host_call(call: &mut Call, hc: &HostCall, unix_ms: u64, mark: &[u8], logs: &mut Vec<(u8, String)>) -> Option<Step> {
    let sent = |call: &mut Call, head: &[u8], body: &[u8], guest_ms: Option<u64>, exit: Option<Exit>, shape: Shape| -> Step {
        let max = call.body_max;
        begin(call, head, false, body, guest_ms, unix_ms, mark, exit, shape, By::Cell(max))
    };
    let now = |m: Vec<u8>| Some(Step::Reply(m));
    match hc {
        HostCall::Fetch { .. } | HostCall::HttpFetch { .. } | HostCall::FetchStart { .. } => {
            link()?;
            call.subrequests += 1;
            if call.subrequests > call.subrequests_max {
                if let Some(l) = link() {
                    l.st.limited += 1;
                }
                return now(result_err(ErrCode::Limit));
            }
        }
        HostCall::FetchWait { .. } | HostCall::FetchDrop { .. } => {
            // an answer of a reserved origin is collected without the fetch PD (`answer_binding`)
            if call.inflight.values().all(|id| id & BINDING_ID == 0) {
                link()?;
            }
        }
        HostCall::SecretEq { name, data } => {
            link()?;
            return now(reply(secret_op(call, spark_bmsg::SECRET_EQ, name, b"", data).map(|v| HostReply::Int(v.first().is_some_and(|b| *b == 1) as i64))));
        }
        HostCall::SecretHmac { name, alg, data } => {
            link()?;
            return now(reply(secret_op(call, spark_bmsg::SECRET_HMAC, name, alg, data).map(HostReply::Bytes)));
        }
        _ => return None,
    }
    Some(match hc {
        HostCall::Fetch { head, body } => {
            let mut rh = match v1_head(head) {
                Ok(h) => h,
                Err(code) => return now(result_err(code)),
            };
            let exit = match exit_check(call, &mut rh, logs, unix_ms) {
                Ok(e) => e,
                Err(code) => return now(result_err(code)),
            };
            let stream = take_stream_header(&mut rh.headers) && !call.no_streams;
            let h = spark_proto::head_to_bytes::<ReqHead>(&rh);
            sent(call, &h, body, None, exit, if stream { Shape::V1Stream } else { Shape::V1 })
        }
        HostCall::HttpFetch { head, body, timeout_ms } => {
            let mut rh = head.clone();
            let exit = match exit_check(call, &mut rh, logs, unix_ms) {
                Ok(e) => e,
                Err(code) => return now(result_err(code)),
            };
            let stream = take_stream_header(&mut rh.headers) && !call.no_streams;
            let h = spark_proto::head_to_bytes::<ReqHead>(&rh);
            sent(call, &h, body, *timeout_ms, exit, if stream { Shape::HttpStream } else { Shape::Http })
        }
        HostCall::FetchStart { head, body, timeout_ms } => {
            let open = call.inflight.keys().filter(|&&g| g != 0).count();
            if open >= call.parallel_max {
                if logs.len() < spark_proto::EDGE_LOG_LINES {
                    logs.push((3, alloc::format!("fetch: more than {} requests at once in one call (the plan's limit); this one was refused with «limit»", call.parallel_max)));
                }
                if let Some(l) = link() {
                    l.st.limited += 1;
                }
                return now(result_err(ErrCode::Limit));
            }
            let mut rh = head.clone();
            let exit = match exit_check(call, &mut rh, logs, unix_ms) {
                Ok(e) => e,
                Err(code) => return now(result_err(code)),
            };
            // a streamed answer is per call and waited for (`HttpFetch`): here the header is only dropped
            take_stream_header(&mut rh.headers);
            let h = spark_proto::head_to_bytes::<ReqHead>(&rh);
            let t = call.timeout_ms(*timeout_ms);
            let nonce = call.nonce;
            match start(&h, false, body, t, unix_ms, mark, call.has_secrets().then_some((call.deploy, &nonce)), exit, By::Cell(call.body_max)) {
                Ok(id) => {
                    let g = call.next_guest;
                    call.next_guest = g.wrapping_add(1).max(1);
                    call.inflight.insert(g, id);
                    Step::Reply(reply(Ok(HostReply::Int(g as i64))))
                }
                Err(code) => Step::Reply(result_err(code)),
            }
        }
        HostCall::FetchWait { ids, timeout_ms } => {
            let want: Vec<(u32, u64)> = ids.iter().filter(|&&g| g != 0).filter_map(|g| call.inflight.get(g).map(|&id| (*g, id))).collect();
            if want.is_empty() {
                return now(result_err(ErrCode::NotFound));
            }
            let wait = (*timeout_ms).min(call.wall_left_ms());
            // the caller looks once right away (an answer already here, or no time to wait)
            Step::Wait(Pending::Any { want, deadline: ticks_after_ms(wait) })
        }
        HostCall::FetchDrop { id } => {
            if let Some(ours) = call.inflight.remove(id) {
                call.give_up(ours);
            }
            Step::Reply(reply(Ok(HostReply::Unit)))
        }
        _ => unreachable!("matched above"),
    })
}

/// Our number of a request answered by the manager itself (`answer_binding`): never one of the
/// ring's, which count up from 1.
const BINDING_ID: u64 = 1 << 63;

/// How a call to a reserved origin the manager serves itself (`env.TIMERS`, `env.UNO`,
/// `env.KV.batch`) wants its answer: `Http` for a core module's `Fetch`, `HttpResp` for a
/// component's `HttpFetch`, and for `FetchStart` a request already done that `FetchWait` collects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    V1,
    Http,
    Start,
}

impl Binding {
    pub(crate) fn of(hc: &HostCall) -> Option<Binding> {
        match hc {
            HostCall::Fetch { .. } => Some(Binding::V1),
            HostCall::HttpFetch { .. } => Some(Binding::Http),
            HostCall::FetchStart { .. } => Some(Binding::Start),
            _ => None,
        }
    }
}

/// A call to a reserved origin is a subrequest like any fetch (the gateway's `OpClass::Fetch`:
/// the plan's per-call cap holds), and a `FetchStart` of one holds a place among the requests at
/// once until collected (review 11.11: answers of `FetchStart` with no `FetchWait` piled up in
/// the call without a bound). Checked before the binding does anything; `Limit` past either.
pub(crate) fn binding_admit(call: &mut Call, b: Binding, logs: &mut Vec<(u8, String)>) -> Result<(), ErrCode> {
    call.subrequests += 1;
    let over_sub = call.subrequests > call.subrequests_max;
    let over_par = b == Binding::Start && call.inflight.keys().filter(|&&g| g != 0).count() >= call.parallel_max;
    if over_par && logs.len() < spark_proto::EDGE_LOG_LINES {
        logs.push((3, alloc::format!("fetch: more than {} requests at once in one call (the plan's limit); this one was refused with «limit»", call.parallel_max)));
    }
    if over_sub || over_par {
        if let Some(l) = link() {
            l.st.limited += 1;
        }
        return Err(ErrCode::Limit);
    }
    Ok(())
}

/// The answer of a reserved origin the manager serves itself, in the shape `b` the call asked for.
pub(crate) fn answer_bound(call: &mut Call, b: Binding, head: RespHead, body: Vec<u8>) -> Vec<u8> {
    match b {
        Binding::V1 => reply(Ok(HostReply::Http { head: v1_resp_head(&head), body })),
        Binding::Http => reply(Ok(HostReply::HttpResp { head, body })),
        Binding::Start => {
            let g = call.next_guest;
            call.next_guest = g.wrapping_add(1).max(1);
            let ours = BINDING_ID | g as u64;
            call.inflight.insert(g, ours);
            call.ready.insert(ours, Ok((head, body)));
            reply(Ok(HostReply::Int(g as i64)))
        }
    }
}

/// [`answer_bound`] for the call `hc` (`None`: no call of the entry — a `FetchStart` is not
/// answered here, `Unavailable`).
pub(crate) fn answer_binding(call: Option<&mut Call>, hc: &HostCall, head: RespHead, body: Vec<u8>) -> Vec<u8> {
    match (Binding::of(hc), call) {
        (Some(Binding::Start), None) => result_err(ErrCode::Unavailable),
        (Some(Binding::V1), _) => reply(Ok(HostReply::Http { head: v1_resp_head(&head), body })),
        (Some(Binding::Http), _) => reply(Ok(HostReply::HttpResp { head, body })),
        (Some(Binding::Start), Some(c)) => answer_bound(c, Binding::Start, head, body),
        (None, _) => result_err(ErrCode::BadArg),
    }
}

// ---------------------------------------------------------------- large bodies (GAPS S4)
// docs/FETCH_NODE.md "Large bodies". A cell's request whose body is over the mailbox comes in
// parts and goes on to the fetch PD part by part, each only when the PD asked for it — so the
// site's pace holds the cell back, and the manager keeps one part at most ([`relay::Up`]). A cell's
// answer whose body is over its first window ([`spark_bmsg::FETCH_BIG_WINDOW`]) goes to the cell
// open ([`CellIn::Opened`]) and then piece by piece, each when the cell asks — the PD gets room
// only as the cell takes it ([`relay::Down`]). Both within the plan's body limit, as the gateway.

/// The answer of request `id` in pieces has its first window (or more): it goes to the cell open.
fn big_ready(id: u64) -> bool {
    link_any().and_then(|l| l.big.get(&id)).is_some_and(|d| d.ready() && !d.opened)
}

/// What the call asked for, of an answer that goes open: `Fetch`'s or `HttpFetch`'s shape, or
/// `FetchWait`'s with the guest's number.
#[derive(Clone, Copy)]
enum Opening {
    One(Shape),
    Start(u32),
}

/// The error for the call in the shape it asked for.
fn opening_err(o: Opening, code: ErrCode) -> Vec<u8> {
    match o {
        Opening::Start(g) => reply(Ok(HostReply::FetchDone { id: g, result: Err(code) })),
        Opening::One(_) => result_err(code),
    }
}

/// The answer of request `id` goes to the cell open: its head and the first bytes of its body,
/// the rest as the cell asks ([`down_more`]) until `deadline`.
fn open(call: &mut Call, id: u64, o: Opening, deadline: u64) -> Vec<u8> {
    let Some(l) = link_any() else { return opening_err(o, ErrCode::Unavailable) };
    let Some(d) = l.big.get_mut(&id) else { return opening_err(o, ErrCode::Internal) };
    let head = d.head.as_deref().and_then(spark_proto::head_from_bytes::<RespHead>).filter(|h| h.headers.len() <= spark_proto::MAX_PAIRS);
    let Some(rh) = head else {
        l.st.bad_msgs += 1;
        l.st.errors += 1;
        call.give_up(id);
        return opening_err(o, ErrCode::Internal);
    };
    let first = d.open();
    let len = rh.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<u64>().ok()).unwrap_or(0);
    l.st.ok += 1;
    l.st.big_opened += 1;
    big_more(l, id);
    let reply = match o {
        Opening::One(Shape::V1) => HostReply::Http { head: v1_resp_head(&rh), body: first },
        Opening::One(_) => HostReply::HttpResp { head: rh, body: first },
        Opening::Start(g) => HostReply::FetchDone { id: g, result: Ok((rh, first)) },
    };
    call.down = Some(DownCall { id, deadline });
    postcard::to_allocvec(&CellIn::Opened { reply, len }).unwrap_or_else(|_| result_err(ErrCode::Internal))
}

/// The cell asks for the next piece of the answer it takes ([`CellIn::Opened`]): the piece now, or
/// the wait for it. `None`: it takes none (the cell broke the protocol).
pub(crate) fn down_more(call: &mut Call) -> Option<Step> {
    let deadline = call.down.as_ref()?.deadline;
    Some(match down_poll(call, deadline) {
        Some(m) => Step::Reply(m),
        None => Step::Wait(Pending::Down { deadline }),
    })
}

/// The next piece of the answer the cell takes, if there is one (or its time is up: the piece
/// that says «timeout»). `None`: it waits on.
fn down_poll(call: &mut Call, deadline: u64) -> Option<Vec<u8>> {
    drain();
    let Some(id) = call.down.as_ref().map(|d| d.id) else { return Some(spark_proto::cell::piece_in(&[], ErrCode::Internal.code() as i32)) };
    let gone = |call: &mut Call, code: ErrCode| {
        call.down = None;
        call.give_up(id);
        Some(spark_proto::cell::piece_in(&[], code.code() as i32))
    };
    let Some(l) = link_any() else { return gone(call, ErrCode::Unavailable) };
    if l.broken {
        return gone(call, ErrCode::Unavailable);
    }
    let Some(d) = l.big.get_mut(&id) else { return gone(call, ErrCode::Internal) };
    match d.take() {
        Some((data, end)) => {
            if end == 0 {
                big_more(l, id);
            } else {
                // all of it (or its break) went: nothing of it is left here
                if end < 0 {
                    l.st.errors += 1;
                    l.st.timeouts += (end == ErrCode::Timeout.code() as i32) as u64;
                }
                l.big.remove(&id);
                l.answers.remove(&id);
                call.down = None;
            }
            Some(spark_proto::cell::piece_in(&data, end))
        }
        None if unsafe { eng_now() } >= deadline => {
            l.st.timeouts += 1;
            l.st.no_answer += 1;
            gone(call, ErrCode::Timeout)
        }
        None => None,
    }
}

/// A cell's message in parts that is a fetch through the fetch PD (GAPS S4): not to a reserved
/// origin the manager serves itself (`reserved`: their hosts — those are gathered whole, as before).
/// Its first part `first`: the head whole in it ([`spark_proto::cell::fetch_call`]).
pub(crate) fn up_relayed(first: &[u8], reserved: &[&str]) -> bool {
    if link().is_none() {
        return false;
    }
    let Some(fc) = spark_proto::cell::fetch_call(first) else { return false };
    let hc = match fc.head {
        spark_proto::cell::FetchHead::V1(head) => HostCall::Fetch { head, body: Vec::new() },
        spark_proto::cell::FetchHead::Http(head) => HostCall::HttpFetch { head, body: Vec::new(), timeout_ms: None },
        spark_proto::cell::FetchHead::Start(head) => HostCall::FetchStart { head, body: Vec::new(), timeout_ms: None },
    };
    !reserved.iter().any(|host| crate::timers::binding_call_to(&hc, host).is_some())
}

/// A part of the cell's fetch whose body is over the mailbox (`total` bytes in all, this one at
/// `offset`): the first starts the request, each next goes on to the fetch PD. What the cell gets
/// for it: `More` (the next part, once the PD asked), `Again` (all of it again: its secrets were
/// counted), the answer (refused, answered early, or all of it went: then as any fetch's) — or
/// the wait ([`Pending::Up`]). `None`: a part out of its place (the cell broke the protocol).
#[allow(clippy::too_many_arguments)]
pub(crate) fn up_part(call: &mut Call, total: u32, offset: u32, data: Vec<u8>, unix_ms: u64, mark: &[u8], logs: &mut Vec<(u8, String)>) -> Option<Step> {
    let Some(id) = call.up.as_ref().map(|u| u.id) else {
        return (offset == 0).then(|| up_begin(call, total as usize, &data, unix_ms, mark, logs));
    };
    let r = link_any().and_then(|l| l.ups.get_mut(&id)).map(|u| u.cell_part(offset as u64, &data));
    drop(data);
    match r {
        Some(Ok(())) => {}
        Some(Err(_)) => {
            call.up = None;
            call.give_up(id);
            return None;
        }
        // gone (a word of the PD's out of step, its ring broken): the answer to this part
        None => {
            call.up = None;
            call.give_up(id);
            return Some(Step::Reply(result_err(ErrCode::Internal)));
        }
    }
    let deadline = call.up.as_ref().map_or(0, |u| u.deadline);
    Some(up_poll(call, deadline).unwrap_or(Step::Wait(Pending::Up { deadline })))
}

/// The first part of a cell's fetch in parts: admitted as [`host_call`] admits one (the call's
/// subrequests, its requests at once, the Clean exit IP), the request's start with this call's
/// secrets and the plan's body limit, the first part on to the PD.
fn up_begin(call: &mut Call, total: usize, first: &[u8], unix_ms: u64, mark: &[u8], logs: &mut Vec<(u8, String)>) -> Step {
    let now = |code: ErrCode| Step::Reply(result_err(code));
    let Some(fc) = spark_proto::cell::fetch_call(first) else { return now(ErrCode::BadArg) };
    let body_end = fc.body_at.saturating_add(fc.body_len);
    if body_end > total || total - body_end > spark_proto::cell::FETCH_TAIL_MAX {
        return now(ErrCode::BadArg);
    }
    if link().is_none() {
        return now(ErrCode::Unavailable);
    }
    call.subrequests += 1;
    if call.subrequests > call.subrequests_max {
        if let Some(l) = link() {
            l.st.limited += 1;
        }
        return now(ErrCode::Limit);
    }
    let (body_at, body_len) = (fc.body_at, fc.body_len);
    let (mut rh, shape) = match fc.head {
        spark_proto::cell::FetchHead::V1(json) => match v1_head(&json) {
            Ok(h) => (h, Some(Shape::V1)),
            Err(code) => return now(code),
        },
        spark_proto::cell::FetchHead::Http(h) => (h, Some(Shape::Http)),
        spark_proto::cell::FetchHead::Start(h) => {
            let open = call.inflight.keys().filter(|&&g| g != 0).count();
            if open >= call.parallel_max {
                if logs.len() < spark_proto::EDGE_LOG_LINES {
                    logs.push((3, alloc::format!("fetch: more than {} requests at once in one call (the plan's limit); this one was refused with «limit»", call.parallel_max)));
                }
                if let Some(l) = link() {
                    l.st.limited += 1;
                }
                return now(ErrCode::Limit);
            }
            (h, None)
        }
    };
    let exit = match exit_check(call, &mut rh, logs, unix_ms) {
        Ok(e) => e,
        Err(code) => return now(code),
    };
    // a body in parts is read as any request's: its answer is not a stream (docs/FETCH_NODE.md)
    take_stream_header(&mut rh.headers);
    let r = up_start(call, &rh, total, body_at, body_len, first, unix_ms, mark, exit);
    match (r, exit) {
        (Ok(id), Some(e)) => {
            exit_state().held.insert(id, e);
        }
        (Err(_), Some(e)) => exit_state().guard.release(e.account, e.own),
        _ => {}
    }
    match r {
        Ok(id) => {
            let t = call.timeout_ms(None);
            call.up = Some(UpCall { id, shape, t, deadline: ticks_after_ms(t + GRACE_MS) });
            let deadline = ticks_after_ms(t + GRACE_MS);
            up_poll(call, deadline).unwrap_or(Step::Wait(Pending::Up { deadline }))
        }
        Err(code) => now(code),
    }
}

/// The request's start for a body in parts: its own header, the deploy and nonce, the head and
/// the mark in front of the body — the transfer's `prefix` ([`relay::Up`]); our number for it.
#[allow(clippy::too_many_arguments)]
fn up_start(call: &mut Call, rh: &ReqHead, total: usize, body_at: usize, body_len: usize, first: &[u8], unix_ms: u64, mark: &[u8], exit: Option<Exit>) -> Result<u64, ErrCode> {
    // the plan's limit is the PD's to say, in the gateway's order (after the URL's checks)
    if body_len > spark_bmsg::FETCH_BIG_BODY_MAX {
        return Err(ErrCode::TooLarge);
    }
    let head = spark_proto::head_to_bytes::<ReqHead>(rh);
    if head.len() > spark_bmsg::FETCH_HEAD_MAX {
        return Err(ErrCode::TooLarge);
    }
    let t = call.timeout_ms(None);
    if t == 0 {
        return Err(ErrCode::Timeout);
    }
    let nonce = call.nonce;
    let sec = call.has_secrets().then_some((call.deploy, &nonce));
    if exit.is_some() && sec.is_none() {
        return Err(ErrCode::Denied);
    }
    let l = link().ok_or(ErrCode::Unavailable)?;
    let id = l.next_id;
    let mark = &mark[..mark.len().min(spark_bmsg::EDGE_NAME)];
    let pre_len = if sec.is_some() { 8 + spark_bmsg::FETCH_NONCE_LEN } else { 0 };
    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_START, pre_len + head.len() + mark.len() + body_len);
    h.inv = id;
    h.a = head.len() as u64;
    h.b = t;
    h.c = call.body_max as u64;
    h.d = unix_ms;
    h.e = spark_bmsg::FETCH_BIG;
    h.f = mark.len() as u64;
    let pre = start_pre(&mut h, sec, exit, By::Cell(call.body_max));
    let mut prefix = Vec::with_capacity(spark_bmsg::MSG_HDR + pre_len + head.len() + mark.len());
    prefix.extend_from_slice(&h.to_bytes());
    prefix.extend_from_slice(&pre[..pre_len]);
    prefix.extend_from_slice(&head);
    prefix.extend_from_slice(mark);
    drop(head);
    let mut up = relay::Up::new(id, prefix, total as u64, body_at as u64, body_len as u64, sec.is_some()).ok_or(ErrCode::BadArg)?;
    up.cell_part(0, first).map_err(|_| ErrCode::BadArg)?;
    l.next_id += 1;
    l.st.calls += 1;
    l.st.ups += 1;
    l.ups.insert(id, up);
    l.answers.insert(id, None);
    l.big.insert(id, relay::Down::new());
    Ok(id)
}

/// The next step of the cell's request body in parts ([`Pending::Up`]): parts into the PD's ring as
/// it asks for them, then the cell's message for its last part — `More`, `Again`, or the answer
/// (`Fetch`/`HttpFetch`: once it comes; `FetchStart`: the guest's number now). `None`: it waits on.
fn up_poll(call: &mut Call, deadline: u64) -> Option<Step> {
    drain();
    let Some(id) = call.up.as_ref().map(|u| u.id) else { return Some(Step::Reply(result_err(ErrCode::Internal))) };
    let end = |call: &mut Call, code: ErrCode| {
        call.up = None;
        call.give_up(id);
        Some(Step::Reply(result_err(code)))
    };
    let Some(l) = link_any() else { return end(call, ErrCode::Unavailable) };
    loop {
        if l.broken {
            return end(call, ErrCode::Unavailable);
        }
        // gone: a word of the PD's out of step
        let Some(u) = l.ups.get_mut(&id) else { return end(call, ErrCode::Internal) };
        match u.next() {
            relay::UpDo::Ring => {
                let Some((h, p)) = u.part() else { return end(call, ErrCode::Internal) };
                match l.tx.put(h, &[p]) {
                    Ok(true) => {
                        u.part_put();
                        l.st.up_parts += 1;
                        unsafe { eng_fetch_notify() };
                        let held: usize = l.big.values().map(|d| d.held()).sum::<usize>() + l.ups.values().map(|u| u.held()).sum::<usize>();
                        l.st.big_held_max = l.st.big_held_max.max(held as u64);
                    }
                    // no room: the next look tries again
                    Ok(false) | Err(RingError::TooBig) => {
                        l.st.tx_full += 1;
                        break;
                    }
                    Err(RingError::PeerBroken) => l.broken = true,
                }
            }
            relay::UpDo::Cell => return Some(Step::Reply(spark_proto::mbox::MORE.to_vec())),
            relay::UpDo::Again => return Some(Step::Reply(spark_proto::cell::AGAIN.to_vec())),
            // its answer came already (refused, answered early): no word is waited for
            relay::UpDo::Wait if matches!(l.answers.get(&id), Some(Some(_))) || l.big.get(&id).is_some_and(|d| d.head.is_some() || d.end.is_some()) => {
                l.ups.remove(&id);
                return Some(up_done(call, id, None));
            }
            relay::UpDo::Wait => break,
            relay::UpDo::Sent | relay::UpDo::Stop => {
                // all of the cell's message is in: the guest's timeout after the body
                let tail = u.cell_all().then(|| u.tail().to_vec());
                l.ups.remove(&id);
                return Some(up_done(call, id, tail));
            }
        }
    }
    if unsafe { eng_now() } >= deadline {
        let t = call.up.take().map_or(0, |u| u.t);
        let code = no_answer(call, id, t).err().unwrap_or(ErrCode::Timeout);
        return Some(Step::Reply(result_err(code)));
    }
    None
}

/// The cell's request body in parts is over (all of it went, or the PD wants no more): the answer
/// to the cell's last part — `Fetch`/`HttpFetch` wait for the request's answer as any fetch's,
/// `FetchStart` gets the guest's number now. `tail`: what the cell's message said after the body
/// (its timeout), once all of it came.
fn up_done(call: &mut Call, id: u64, tail: Option<Vec<u8>>) -> Step {
    let Some(u) = call.up.take() else { return Step::Reply(result_err(ErrCode::Internal)) };
    let mut t = u.t;
    if let Some(tail) = tail {
        let guest = match u.shape {
            Some(Shape::V1) => tail.is_empty().then_some(None),
            _ => match postcard::take_from_bytes::<Option<u64>>(&tail) {
                Ok((g, [])) => Some(g),
                _ => None,
            },
        };
        match guest {
            // not what a fetch call ends with
            None => {
                call.give_up(id);
                return Step::Reply(result_err(ErrCode::BadArg));
            }
            // the guest's timeout, from the request's start: it only shortens
            Some(Some(ms)) if ms < t => {
                t = ms.max(1);
                if let Some(l) = link() {
                    let mut h = MsgHdr::new(spark_bmsg::K_FETCH_MORE, 0);
                    h.inv = id;
                    h.a = t;
                    h.b = spark_bmsg::FETCH_MORE_TIME;
                    match l.tx.put(&h, &[]) {
                        Ok(true) => unsafe { eng_fetch_notify() },
                        // no room: the request keeps the call's time (the manager's wait the guest's)
                        Ok(false) | Err(RingError::TooBig) => l.st.tx_full += 1,
                        Err(RingError::PeerBroken) => l.broken = true,
                    }
                }
            }
            Some(_) => {}
        }
    }
    match u.shape {
        Some(shape) => {
            call.inflight.insert(0, id);
            Step::Wait(Pending::One { id, t, deadline: u.deadline.min(ticks_after_ms(t + GRACE_MS)), shape })
        }
        None => {
            let g = call.next_guest;
            call.next_guest = g.wrapping_add(1).max(1);
            call.inflight.insert(g, id);
            Step::Reply(reply(Ok(HostReply::Int(g as i64))))
        }
    }
}
