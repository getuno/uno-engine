// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetch PD (docs/FETCH_NODE.md): the outgoing `fetch` of the apps' requests that came in
//! through the node's entry (the edge PD), on the node itself.
//!
//! spark-fetch-core between two pairs of rings: netlog's packet rings (`nl_fetch_rx`,
//! `nl_fetch_tx`, channel 4 — netlog lets through only TCP from our ports 49152.. to the allowed
//! ports of public addresses and DNS to the resolvers, and the answers to that) and the cell
//! manager's message rings (`ft_out` from the manager, `ft_in` to it, channel 5): `K_FETCH_START`,
//! `K_FETCH_CANCEL` in, `K_FETCH_DONE` out. netlog wakes us when packets came and every 10 ms: that
//! is our clock tick; each wake-up is one round.
//!
//! Nothing the manager writes is trusted more than it must be: headers pass `spark-bmsg`'s gate,
//! payloads are copied out first. The manager is the trusted side; what comes from the guest (the
//! request head and body) is checked by the core as the gateway checks it.
//!
//! The apps' secrets live here and nowhere else on the node: the
//! node's secrets key is born from RDRAND at boot (its public half goes to the manager once,
//! `K_FETCH_KEY`), the deploys' sets come sealed to it (`K_FETCH_SECRETS`), and a request of a
//! call that has them (`K_FETCH_START` with `FETCH_SECRETS`) gets this call's placeholders
//! replaced by the gateway's rule (`spark_fetch_core::secrets`). `SecretEq` / `SecretHmac` of a
//! cell come as `K_FETCH_SECRET_OP`. No value and no part of the key is ever written to the
//! status page.

#![no_std]
extern crate alloc;

#[path = "../../../../edge/pd/rs/src/ring.rs"]
mod ring;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::net::Ipv4Addr;
use spark_bmsg::{MsgHdr, Reader, RingError, StreamCredit, Writer};
use spark_fetch_core::guard::DenyNet;
use spark_fetch_core::secrets::{Refused, Store};
use spark_fetch_core::{Config, Fetcher, Opts, StreamEv, Upload, Want, Why};
use spark_proto::{ErrCode, ReqHead};

unsafe extern "C" {
    fn fetch_notify_cells();
    static ft_heap_base: usize;
    static nl_fetch_rx_base: usize;
    static nl_fetch_tx_base: usize;
    static nl_tsc_base: usize;
    static ft_in_base: usize;
    static ft_out_base: usize;
    static ft_diag_base: usize;
    static clock_page_base: usize;
}

/// The Microkit tool leaves a symbol at 1 when its region is not mapped into this PD (fetch.c).
const UNMAPPED: usize = 1;
/// ft_in / ft_out: spark-bmsg ring header page + 2 MiB of data (cell-system/gen_system.py).
const CELL_RING_CAP: usize = 0x200000;
/// Packets from netlog waiting for the stack at most (four rounds' worth): ≈ 1.5 MiB.
const RX_QUEUE: usize = 1024;
const HEAP_SIZE: usize = 0x400_0000; // gen_system.py: ft_heap, 64 MiB
/// Status lines at most this often, and only when something changed.
const STATUS_EVERY_MS: u64 = 5_000;

// ------------------------------------------------------------------ the status page
/// Status lines go to the `ft_diag` page in netlog's diag format (netlog/logring.h: magic, head
/// published once a whole line is in place, 4 KiB of data); the manager copies them to its console.
struct Out;

const DIAG_MAGIC: u32 = 0x3147_4944; // NL_DIAG_MAGIC "DIG1"
const DIAG_HDR: usize = 0x1000;
const DIAG_DATA: usize = 0x1000;

struct Shared<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Shared<T> {}
static DIAG_HEAD: Shared<Option<u64>> = Shared(UnsafeCell::new(None));

fn diag_init() {
    let b = unsafe { ft_diag_base };
    if b == UNMAPPED {
        return;
    }
    unsafe {
        core::ptr::write_volatile((b + 8) as *mut u64, 0);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        core::ptr::write_volatile(b as *mut u32, DIAG_MAGIC);
        *DIAG_HEAD.0.get() = Some(0);
    }
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let Some(head) = (unsafe { (*DIAG_HEAD.0.get()).as_mut() }) else { return Ok(()) };
        let b = unsafe { ft_diag_base };
        for c in s.bytes() {
            unsafe { core::ptr::write_volatile((b + DIAG_HDR + (*head as usize & (DIAG_DATA - 1))) as *mut u8, c) };
            *head += 1;
            if c == b'\n' {
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                unsafe { core::ptr::write_volatile((b + 8) as *mut u64, *head) };
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ heap (as edge/pd/rs)
struct Brk {
    next: usize,
    end: usize,
}
struct Sbrk;
static BRK: Shared<Brk> = Shared(UnsafeCell::new(Brk { next: 0, end: 0 }));

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let b = unsafe { &mut *BRK.0.get() };
        let size = (size + 0xfff) & !0xfff;
        if b.next + size > b.end {
            return (core::ptr::null_mut(), 0, 0);
        }
        let p = b.next;
        b.next += size;
        (p as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        core::ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, _: *mut u8, _: usize) -> bool {
        false
    }
    fn can_release_part(&self, _: u32) -> bool {
        false
    }
    fn allocates_zeros(&self) -> bool {
        true
    }
    fn page_size(&self) -> usize {
        0x1000
    }
}

struct Heap(UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>);
unsafe impl Sync for Heap {}
unsafe impl core::alloc::GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: core::alloc::Layout) -> *mut u8 {
        unsafe { (*self.0.get()).malloc(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: core::alloc::Layout) {
        unsafe { (*self.0.get()).free(p, l.size(), l.align()) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: core::alloc::Layout, n: usize) -> *mut u8 {
        unsafe { (*self.0.get()).realloc(p, l.size(), l.align(), n) }
    }
}
#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)));

// ------------------------------------------------------------------ configuration (fetch.c)
#[repr(C)]
#[derive(Clone, Copy)]
struct Net {
    ip: [u8; 4],
    prefix: u8,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct HostPort {
    ip: [u8; 4],
    port: u16,
}
/// fetch.c `struct ft_cfg`: the same layout.
#[repr(C)]
pub struct Cfg {
    ip: *const [u8; 4],
    gw: *const [u8; 4],
    prefix: u32,
    ndns: u32,
    nports: u32,
    ndeny: u32,
    ndev: u32,
    ca_len: u32,
    dns: *const [u8; 4],
    ports: *const u16,
    deny: *const Net,
    dev: *const HostPort,
    ca: *const u8,
    /// The image's time servers (netcfg.py `fetch_time`), the only UDP a time request may use
    ntime: u32,
    time: *const HostPort,
    /// TESTS ONLY (netcfg.py fetch_dev_shift): 0 in every default build
    dev_shift: u32,
}

fn slice<'a, T>(p: *const T, n: u32, max: usize) -> &'a [T] {
    // SAFETY: fetch.c passes static arrays of at least `n` elements (netcfg.py bounds them)
    unsafe { core::slice::from_raw_parts(p, (n as usize).min(max)) }
}

// ------------------------------------------------------------------ the ABI v1 head
/// `spark.fetch` of a core module: `{"method"?, "url", "headers"?: [[name, value], ...]}`, as the
/// gateway reads it (crates/spark-gw/src/fetch.rs `Fetcher::v1_head`).
#[derive(serde::Deserialize)]
struct V1Head {
    #[serde(default)]
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

fn v1_head(b: &[u8]) -> Result<ReqHead, ErrCode> {
    let h: V1Head = serde_json::from_slice(b).map_err(|_| ErrCode::BadArg)?;
    if h.headers.len() > spark_proto::MAX_PAIRS {
        return Err(ErrCode::BadArg);
    }
    Ok(ReqHead { method: h.method.unwrap_or_else(|| "GET".into()), url: h.url, headers: h.headers })
}

/// [`Why`] as a number for the manager's counters (`K_FETCH_DONE` `c`).
fn why_code(w: &Why) -> u64 {
    match w {
        Why::Ok => 0,
        Why::BadUrl => 1,
        Why::Scheme => 2,
        Why::Method => 3,
        Why::BadHeader => 4,
        Why::BodyTooLarge => 5,
        Why::Limit => 6,
        Why::Timeout => 7,
        Why::Denied => 8,
        Why::NoIpv6 => 9,
        Why::NxDomain => 10,
        Why::NoAddress => 11,
        Why::Dns(_) => 12,
        Why::ConnectRefused => 13,
        Why::ConnectTimeout => 14,
        Why::NoClock => 15,
        Why::Cert(_) => 16,
        Why::Tls(_) => 17,
        Why::Http(_) => 18,
        Why::TooManyRedirects => 19,
        Why::BadRedirect => 20,
        Why::NoPort => 21,
        Why::Memory => 22,
        Why::Cancelled => 23,
        Why::Proxy(_) => 24,
        Why::BodyChanged => 25,
        Why::NoSecret => 26,
    }
}

// ------------------------------------------------------------------ state
struct Cells {
    rx: Reader,
    tx: Writer,
    broken: bool,
    bad_msgs: u64,
}

/// A message to the manager (`K_FETCH_DONE`, and the secrets' kinds) waiting for room in its ring.
struct Answer {
    hdr: MsgHdr,
    head: Vec<u8>,
    body: Vec<u8>,
}

impl Answer {
    fn new(kind: u32, inv: u64, body: Vec<u8>) -> Answer {
        let mut hdr = MsgHdr::new(kind, 0);
        hdr.inv = inv;
        Answer { hdr, head: Vec::new(), body }
    }
}

impl Drop for Answer {
    /// A `K_FETCH_SECRETS_TAKEN` carries readable values, a `K_FETCH_SECRET_ANS` a MAC: zeroed once
    /// sent or dropped.
    fn drop(&mut self) {
        if matches!(self.hdr.kind, spark_bmsg::K_FETCH_SECRETS_TAKEN | spark_bmsg::K_FETCH_SECRET_ANS) {
            for b in self.body.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0) };
            }
        }
    }
}

struct State {
    f: Fetcher,
    rx: ring::End,
    tx: ring::End,
    cells: Option<Cells>,
    out: VecDeque<Answer>,
    /// streamed requests whose head went: what the manager has room for (`K_FETCH_MORE`)
    streams: BTreeMap<u64, StreamCredit>,
    /// the node's secrets key and the deploys' secrets
    secrets: Store,
    tsc0: u64,
    tsc_mhz: u64,
    /// The gateway's wall clock from the last `K_FETCH_START` that had one: (Unix ms, our ms then).
    clock: Option<(u64, u64)>,
    next_status_ms: u64,
    last_status: (u64, u64, u64, u64, u64, spark_fetch_core::secrets::StoreStats),
    starts: u64,
    /// requests sent through an exit address (Clean exit IP)
    exits: u64,
    refused: u64,
    cancels: u64,
    answers: u64,
    tx_full: u64,
    ring_full: u64,
    /// the last few refusals and failures, for the status line
    last_why: Option<String>,
    /// streamed bodies' pieces sent
    pieces: u64,
    /// a cell's large requests (`FETCH_BIG`) whose answer's head has not gone yet: it gets the
    /// small window ([`spark_bmsg::FETCH_BIG_WINDOW`])
    bigs: BTreeSet<u64>,
    /// a cell's requests whose body comes in parts (`K_PART`)
    ups: BTreeMap<u64, Up>,
    /// such requests begun, and their parts taken
    up_starts: u64,
    up_parts: u64,
}

/// A request whose start comes in parts ([`spark_bmsg::K_PART`] of the request's number): where
/// the transfer is and what the manager was asked for. Only one part is ever in hand (copied out of
/// the ring, handed to the request's connection or counted, dropped).
struct Up {
    up: Upload,
    /// the transfer's bytes: the start's header, its deploy and nonce, head, mark and the body
    total: u64,
    /// where the body starts in them
    body_at: u64,
    /// the next part's offset
    at: u64,
    /// a `K_MORE` went and its part has not come
    asked: bool,
    /// the guest's timeout, which comes after the body (`K_FETCH_MORE` `FETCH_MORE_TIME`)
    time: Option<u64>,
    /// it carries the call's secrets: the manager waits for a word after each pass (again, or
    /// `UP_STOP` — also when all of it is here)
    sec: bool,
}
static STATE: Shared<Option<State>> = Shared(UnsafeCell::new(None));

fn rdtsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

impl State {
    fn now_ms(&self) -> u64 {
        (rdtsc() - self.tsc0) / self.tsc_mhz / 1000
    }
    /// Wall time for certificate checks (`None`: none — rustls then trusts no certificate, https is
    /// refused). The node's clock: the manager's time page, its offset over the raw TSC;
    /// mapped but empty (the manager knows no time yet) → `None`. Only an image without the page
    /// (before the node had a clock) takes the manager's time from `K_FETCH_START` (the gateway's,
    /// counted on). Never a fixed date.
    fn unix_ms(&self, now: u64) -> Option<u64> {
        let b = unsafe { clock_page_base };
        if b != UNMAPPED {
            return unsafe { uno_clock::page::Page::at(b) }.read().map(|(off, _)| rdtsc() / (self.tsc_mhz * 1000) + off);
        }
        self.clock.map(|(unix, at)| unix + now.saturating_sub(at))
    }
    /// Where [`State::unix_ms`] comes from, for the status line.
    fn clock_src(&self) -> &'static str {
        let b = unsafe { clock_page_base };
        if b != UNMAPPED {
            return match unsafe { uno_clock::page::Page::at(b) }.read() {
                Some((_, uno_clock::page::SRC_RTC)) => "node (RTC)",
                Some((_, uno_clock::page::SRC_ROUGHTIME)) => "node (Roughtime)",
                Some(_) => "node (gateway)",
                None => "none yet (node page empty)",
            };
        }
        if self.clock.is_some() { "manager's" } else { "none yet" }
    }
    fn refuse(&mut self, id: u64, code: ErrCode) {
        self.refused += 1;
        let mut hdr = MsgHdr::new(spark_bmsg::K_FETCH_DONE, 0);
        hdr.inv = id;
        hdr.a = (-code.code()) as u64;
        self.out.push_back(Answer { hdr, head: Vec::new(), body: Vec::new() });
    }
}

/// From `init`: this build's configuration (netlog.json through netcfg.py, fetch.c).
#[unsafe(no_mangle)]
pub extern "C" fn fetch_start(c: &Cfg) {
    let base = unsafe { ft_heap_base };
    unsafe { *BRK.0.get() = Brk { next: base, end: base + HEAP_SIZE } };
    diag_init();
    let mut o = Out;
    let tsc_mhz = match unsafe { core::ptr::read_volatile((nl_tsc_base + 16) as *const u32) } {
        0 => 1000,
        m => u64::from(m),
    };
    let mut seed = [0u8; 8];
    let mut ikm = [0u8; 32];
    if !spark_tls_spike::rng::probe() || spark_tls_spike::rng::fill(&mut seed).is_err() || spark_tls_spike::rng::fill(&mut ikm).is_err() {
        let _ = writeln!(o, "FETCH: no RDRAND on this CPU: not starting (the apps' fetch answers unavailable)");
        return;
    }
    let (ip, gw) = unsafe { (*c.ip, *c.gw) };
    let dns: Vec<[u8; 4]> = slice(c.dns, c.ndns, 4).to_vec();
    let mut cfg = Config::new(ip, c.prefix as u8, gw, dns.clone(), u64::from_le_bytes(seed));
    cfg.guard.allowed_ports = slice(c.ports, c.nports, 8).to_vec();
    // the node's own address and its gateway, and the build's deny list (UNO_INFRA_DENY is in the default)
    cfg.guard.deny.push(DenyNet::host(Ipv4Addr::from(ip).into()));
    cfg.guard.deny.push(DenyNet::host(Ipv4Addr::from(gw).into()));
    for n in slice(c.deny, c.ndeny, 16) {
        if let Ok(d) = alloc::format!("{}/{}", Ipv4Addr::from(n.ip), n.prefix).parse::<DenyNet>() {
            cfg.guard.deny.push(d);
        }
    }
    // TESTS ONLY (netcfg.py fetch_dev_allow): empty in every default build
    cfg.guard.dev_allow = slice(c.dev, c.ndev, 4).iter().map(|d| (Ipv4Addr::from(d.ip), d.port)).collect();
    if c.dev_shift != 0 && !cfg.guard.dev_allow.is_empty() {
        // TESTS ONLY: the stand's servers and resolver on shifted ports (a stand host without root)
        cfg.guard.dev_shift = c.dev_shift as u16;
        cfg.dns.port = 53u16.saturating_add(c.dev_shift as u16);
        let _ = writeln!(o, "FETCH: TEST IMAGE: the stand's servers at port + {}, its resolver at {}", c.dev_shift, cfg.dns.port);
    }
    if c.ca_len != 0 {
        // TESTS ONLY (SPARK_FETCH_TEST_CA): the emulator check's own CA, on top of Mozilla's roots
        cfg.roots.der.push(slice(c.ca, c.ca_len, 64 << 10).to_vec());
    }
    cfg.max_body = spark_bmsg::FETCH_BODY_MAX;
    cfg.time_servers = slice(c.time, c.ntime, 8).iter().map(|t| (t.ip, t.port)).collect();
    let ntime = cfg.time_servers.len();
    let tsc0 = rdtsc();
    let f = match Fetcher::new(cfg, 0) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(o, "FETCH: configuration failed: {e}");
            return;
        }
    };
    let (rx, tx) = unsafe { (ring::End::consumer(nl_fetch_rx_base), ring::End::producer(nl_fetch_tx_base)) };
    let (to_mgr, from_mgr) = unsafe { (ft_in_base, ft_out_base) };
    let cells = (to_mgr != UNMAPPED && from_mgr != UNMAPPED).then(|| Cells {
        // SAFETY: the system file maps both RING_HDR + CELL_RING_CAP bytes read-write at page
        // boundaries; we are the only writer of ft_in and the only reader of ft_out.
        tx: unsafe { Writer::new(to_mgr as *mut u8, CELL_RING_CAP) },
        rx: unsafe { Reader::new(from_mgr as *mut u8, CELL_RING_CAP) },
        broken: false,
        bad_msgs: 0,
    });
    // the node's secrets key: from RDRAND, never out of this PD; the public half to the manager
    let secrets = Store::new(&ikm);
    for b in ikm.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    let mut out = VecDeque::new();
    if cells.is_some() {
        out.push_back(Answer::new(spark_bmsg::K_FETCH_KEY, 0, secrets.public().to_vec()));
    }
    let ipb = ip;
    let _ = write!(o, "FETCH: ready on {}.{}.{}.{}/{}, resolvers", ipb[0], ipb[1], ipb[2], ipb[3], c.prefix);
    for d in &dns {
        let _ = write!(o, " {}.{}.{}.{}", d[0], d[1], d[2], d[3]);
    }
    let _ = write!(o, ", ports {:?}, TLS 1.3 and 1.2 (ECDHE + AEAD), body up to {} KiB whole and {} MiB in parts, TSC {} MHz, wall clock: {}",
        slice(c.ports, c.nports, 8),
        spark_bmsg::FETCH_BODY_MAX >> 10,
        spark_bmsg::FETCH_BIG_BODY_MAX >> 20,
        tsc_mhz,
        if unsafe { clock_page_base } != UNMAPPED { "the node's time page" } else { "the manager's, per request (no time page in this image)" }
    );
    let _ = write!(o, ", time servers {ntime}");
    if c.ndev != 0 || c.ca_len != 0 {
        let _ = write!(o, " - TEST BUILD: {} exceptions to private addresses, extra CA {} bytes", c.ndev, c.ca_len);
    }
    let _ = writeln!(o, "{}", if cells.is_some() { ", the apps' secrets: a node key of this boot" } else { " - NO manager rings: idle" });
    unsafe {
        *STATE.0.get() = Some(State {
            f,
            rx,
            tx,
            cells,
            out,
            secrets,
            tsc0,
            tsc_mhz,
            clock: None,
            next_status_ms: STATUS_EVERY_MS,
            last_status: (0, 0, 0, 0, 0, Default::default()),
            starts: 0,
            exits: 0,
            refused: 0,
            cancels: 0,
            answers: 0,
            tx_full: 0,
            ring_full: 0,
            last_why: None,
            streams: BTreeMap::new(),
            pieces: 0,
            bigs: BTreeSet::new(),
            ups: BTreeMap::new(),
            up_starts: 0,
            up_parts: 0,
        })
    };
}

/// The manager's messages: starts and cancels. True if the manager should be told it has room.
fn take_requests(st: &mut State, now: u64) -> bool {
    let mut notify = false;
    let Some(c) = st.cells.as_mut() else { return false };
    let mut starts = Vec::new();
    while !c.broken {
        match c.rx.peek() {
            Ok(Some(h)) => {
                let mut p = alloc::vec![0u8; h.len as usize];
                let ok = h.valid_for_fetch() && c.rx.payload(&h, 0, &mut p);
                notify |= c.rx.consume(&h);
                if !ok {
                    c.bad_msgs += 1;
                    continue;
                }
                starts.push((h, p));
            }
            Ok(None) => break,
            Err(_) => c.broken = true,
        }
    }
    for (h, mut p) in starts {
        match h.kind {
            spark_bmsg::K_FETCH_CANCEL => forget(st, h.inv),
            // the guest's timeout of a request whose body came in parts (it only shortens)
            spark_bmsg::K_FETCH_MORE if h.b == spark_bmsg::FETCH_MORE_TIME => {
                st.f.shorten(h.inv, h.a);
                if let Some(u) = st.ups.get_mut(&h.inv) {
                    u.time = Some(h.a);
                }
            }
            // room for more of a stream's body; a stream that is over (or never was) — nothing
            spark_bmsg::K_FETCH_MORE => {
                if let Some(c) = st.streams.get_mut(&h.inv) {
                    c.allow(h.a);
                }
            }
            spark_bmsg::K_PART => up_part(st, &h, &p, now),
            spark_bmsg::K_TIME_ASK => time_ask(st, &h, &p, now),
            spark_bmsg::K_FETCH_SECRETS => take_secrets(st, &h, &p),
            spark_bmsg::K_FETCH_SECRET_OP => {
                secret_op(st, &h, &p);
                for b in p.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0) };
                }
            }
            _ => start(st, &h, &p, now),
        }
    }
    notify
}

/// The TSC in ms as the manager and the time page count it (`tsc / (MHz × 1000)`), at our `now`.
fn tsc_ms(st: &State, now: u64) -> u64 {
    st.tsc0 / st.tsc_mhz / 1000 + now
}

/// `K_TIME_ASK`: one datagram to a time server of this image's list, its first answer
/// back as `K_TIME_ANSWER`. Not read here: the manager built it and checks the answer.
fn time_ask(st: &mut State, h: &MsgHdr, p: &[u8], now: u64) {
    let ip = (h.a as u32).to_be_bytes();
    if st.f.time_ask(h.inv, ip, h.b as u16, p, h.c, now).is_err() {
        let mut a = Answer::new(spark_bmsg::K_TIME_ANSWER, h.inv, Vec::new());
        a.hdr.a = spark_bmsg::TIME_REFUSED;
        (a.hdr.b, a.hdr.c) = (tsc_ms(st, now), tsc_ms(st, now));
        st.out.push_back(a);
    }
}

/// A cancel (the call is gone) or the cell gave its request's body up: the request is forgotten,
/// whatever of it waits for the ring is dropped.
fn forget(st: &mut State, id: u64) {
    st.cancels += 1;
    st.f.cancel(id);
    st.streams.remove(&id);
    st.bigs.remove(&id);
    st.ups.remove(&id);
    st.out.retain(|a| a.hdr.inv != id);
}

/// What a start says about its request: the deploy and the call's nonce (`FETCH_SECRETS`), the
/// head, the options, and where its body starts in the payload.
struct Begin {
    sec: Option<(u64, [u8; spark_bmsg::FETCH_NONCE_LEN])>,
    head: ReqHead,
    opts: Opts,
    body_at: usize,
}

/// A start's header and payload up to its body (the gate made sure they are there). `Err`: the
/// request's refusal.
fn begin(st: &mut State, h: &MsgHdr, p: &[u8], now: u64) -> Result<Begin, ErrCode> {
    st.starts += 1;
    if h.d != 0 {
        st.clock = Some((h.d, now));
    }
    // the gate made sure the payload holds the deploy and the nonce in front when the flag is set
    let pre = if h.e & spark_bmsg::FETCH_SECRETS != 0 { 8 + spark_bmsg::FETCH_NONCE_LEN } else { 0 };
    let sec = (pre != 0).then(|| {
        let mut nonce = [0u8; spark_bmsg::FETCH_NONCE_LEN];
        nonce.copy_from_slice(&p[8..pre]);
        (u64::from_le_bytes(p[..8].try_into().unwrap_or([0; 8])), nonce)
    });
    let p = &p[pre..];
    let (a, m) = (h.a as usize, h.f as usize);
    let head = if h.e & spark_bmsg::FETCH_V1 != 0 { v1_head(&p[..a]) } else { spark_proto::head_from_bytes::<ReqHead>(&p[..a]).ok_or(ErrCode::BadArg) }?;
    let mark = core::str::from_utf8(&p[a..a + m]).ok().filter(|s| !s.is_empty()).map(String::from);
    // a stream: its body over all its pieces within the gateway's stream limit, the whole request
    // within its own time (the gate made sure it is there, 1..=FETCH_STREAM_MS_MAX). A cell's
    // large request: its answer as a stream's — the body taken as the cell takes it —
    // within the plan's body limit and the request's own time.
    let stream = h.e & spark_bmsg::FETCH_STREAM != 0;
    let big = h.e & spark_bmsg::FETCH_BIG != 0;
    let max_body = (h.c as usize).min(if big {
        spark_bmsg::FETCH_BIG_BODY_MAX
    } else if stream {
        spark_bmsg::FETCH_STREAM_BODY_MAX as usize
    } else {
        spark_bmsg::FETCH_BODY_MAX
    });
    let stream_ms = if big { Some(h.b) } else { stream.then_some(h.e >> spark_bmsg::FETCH_STREAM_MS_SHIFT) };
    let mut opts = Opts { max_body: Some(max_body), no_redirects: h.e & spark_bmsg::FETCH_NO_REDIRECTS != 0, mark, via: None, stream_ms };
    // Clean exit IP: the route the gateway sealed for the deploy (the gate made sure the
    // deploy is in front); none held — refused, never sent from the node's own address
    if let Some(cc) = h.fetch_exit() {
        let route = sec.and_then(|(deploy, _)| core::str::from_utf8(&cc).ok().and_then(|c| st.secrets.of(deploy).exit_route(c)));
        match route {
            Some(v) => {
                st.exits += 1;
                opts.via = Some(v);
            }
            None => {
                st.last_why = Some(alloc::format!("exit ip {}: no route held for the deploy", core::str::from_utf8(&cc).unwrap_or("??")));
                return Err(ErrCode::Denied);
            }
        }
    }
    Ok(Begin { sec, head, opts, body_at: pre + a + m })
}

/// `K_FETCH_START`: a request of a cell; with `FETCH_SECRETS` its call's placeholders filled in.
fn start(st: &mut State, h: &MsgHdr, p: &[u8], now: u64) {
    let r = begin(st, h, p, now).and_then(|b| {
        let body = &p[b.body_at..];
        let mut opts = b.opts;
        match b.sec {
            // the manager's own request (env.AI, env.UNO): the system's keys, in its headers only;
            // a cell's: its own secrets only, a `__UNO_*` placeholder is refused
            Some((deploy, nonce)) => {
                let max_body = opts.max_body.unwrap_or(spark_bmsg::FETCH_BODY_MAX);
                let req = if h.e & spark_bmsg::FETCH_SYSTEM != 0 { st.secrets.prepare_system(deploy, &nonce, &b.head, body, max_body) } else { st.secrets.prepare(deploy, &nonce, &b.head, body, max_body) }?;
                // a request that carries a secret follows no redirect (the gateway's rule)
                opts.no_redirects |= req.used > 0;
                st.f.start_with(h.inv, &req.head, &req.body, h.b, &opts)
            }
            None => st.f.start_with(h.inv, &b.head, body, h.b, &opts),
        }
    });
    match r {
        Ok(()) if h.e & spark_bmsg::FETCH_BIG != 0 => {
            st.bigs.insert(h.inv);
        }
        Ok(()) => {}
        Err(code) => {
            st.last_why = Some(alloc::format!("{code:?} at the start"));
            st.refuse(h.inv, code);
        }
    }
}

/// A [`spark_bmsg::K_MORE`] to the manager about request `id`'s body in parts.
fn up_word(st: &mut State, id: u64, at: u64, b: u64) {
    let mut hdr = spark_bmsg::more(id, at as usize, false);
    hdr.b = b;
    st.out.push_back(Answer { hdr, head: Vec::new(), body: Vec::new() });
}

/// The end of a request body in parts that went wrong: the manager stops sending it; a request
/// that had not started is refused here, one that had gets its end from the fetcher (cut off).
fn up_fail(st: &mut State, id: u64, code: ErrCode) {
    let Some(u) = st.ups.remove(&id) else { return };
    if u.at < u.total || u.sec {
        up_word(st, id, u.at, spark_bmsg::UP_STOP);
    }
    st.last_why = Some(alloc::format!("{code:?} in a body in parts"));
    if u.up.counting() {
        st.bigs.remove(&id);
        st.refuse(id, code);
    } else {
        // already over: nothing; else its end is a failure's
        st.f.abort(id, Why::BodyChanged);
    }
}

/// `K_PART` of request `h.inv`: its start in parts — the first part holds the start's
/// header, its deploy and nonce, head and mark (the manager sends them so) and the body's first
/// bytes; the next ones only the body, each when asked for. After `UP_AGAIN` it all comes again
/// from offset 0. `c` = 1: the cell gave the request up.
fn up_part(st: &mut State, h: &MsgHdr, p: &[u8], now: u64) {
    let id = h.inv;
    if h.part_aborts() {
        if st.ups.contains_key(&id) {
            forget(st, id);
        }
        return;
    }
    st.up_parts += 1;
    let again = st.ups.get(&id).map(|u| u.at == 0 && u.asked);
    if h.a != 0 || again == Some(true) {
        // the next part of a body under way, or its start again after UP_AGAIN
        let r = match st.ups.get_mut(&id) {
            Some(u) if u.asked && h.a == u.at && h.b == u.total && (h.a != 0 || p.len() as u64 >= u.body_at) => {
                u.asked = false;
                u.at += p.len() as u64;
                if h.a == 0 {
                    // the second time: the head is the first time's (its placeholders were put in
                    // then, for its host); only the body is read again
                    let body0 = &p[u.body_at as usize..];
                    u.up.restart(&mut st.f, &mut st.secrets, body0)
                } else {
                    u.up.part(&mut st.f, &mut st.secrets, p)
                }
            }
            // out of step with what was asked: a manager that cannot be followed
            Some(_) => Err(ErrCode::Internal),
            None => return,
        };
        if let Err(code) = r {
            up_fail(st, id, code);
        } else if let Some(u) = st.ups.get(&id) {
            if let Some(t) = u.time.filter(|_| !u.up.counting()) {
                st.f.shorten(id, t);
            }
        }
        return;
    }
    if again.is_some() {
        up_fail(st, id, ErrCode::Internal);
        return;
    }
    // the first part: the start's own header, checked as one that came whole would be
    let Some((ih, rest)) = p.split_first_chunk::<{ spark_bmsg::MSG_HDR }>() else { return st.refuse(id, ErrCode::BadArg) };
    let ih = MsgHdr::from_bytes(ih);
    let pre = if ih.e & spark_bmsg::FETCH_SECRETS != 0 { 8 + spark_bmsg::FETCH_NONCE_LEN } else { 0 };
    let need = pre + ih.a as usize + ih.f as usize;
    if !ih.valid_for_fetch_whole() || ih.inv != id || spark_bmsg::MSG_HDR as u64 + u64::from(ih.len) != h.b || rest.len() < need {
        if let Some(c) = st.cells.as_mut() {
            c.bad_msgs += 1;
        }
        st.refuse(id, ErrCode::BadArg);
        return;
    }
    let b = match begin(st, &ih, rest, now) {
        Ok(b) => b,
        Err(code) => {
            st.refuse(id, code);
            return;
        }
    };
    let raw_total = ih.len as usize - b.body_at;
    let r = Upload::begin(&mut st.f, &mut st.secrets, id, b.sec, &b.head, raw_total, &rest[b.body_at..], ih.b, b.opts);
    match r {
        Ok(up) => {
            st.up_starts += 1;
            st.bigs.insert(id);
            let at = p.len() as u64;
            st.ups.insert(id, Up { up, total: h.b, body_at: (spark_bmsg::MSG_HDR + b.body_at) as u64, at, asked: false, time: None, sec: b.sec.is_some() });
        }
        Err(code) => {
            st.last_why = Some(alloc::format!("{code:?} at the start (in parts)"));
            // the manager stops sending it; the refusal is its answer
            if (p.len() as u64) < h.b || b.sec.is_some() {
                up_word(st, id, p.len() as u64, spark_bmsg::UP_STOP);
            }
            st.refuse(id, code);
        }
    }
}

/// Each round: what every body in parts needs from the manager — its next part, all of it again,
/// nothing yet, or nothing more.
fn up_round(st: &mut State) {
    let ids: Vec<u64> = st.ups.keys().copied().collect();
    for id in ids {
        let Some(u) = st.ups.get_mut(&id) else { continue };
        if u.asked {
            continue;
        }
        match u.up.want(&st.f, spark_bmsg::PART_MAX) {
            Want::Next if u.at < u.total => {
                u.asked = true;
                let at = u.at;
                up_word(st, id, at, spark_bmsg::UP_NEXT);
            }
            Want::Again => {
                u.asked = true;
                u.at = 0;
                up_word(st, id, 0, spark_bmsg::UP_AGAIN);
            }
            Want::Wait | Want::Next => {}
            Want::Stop => {
                let (at, total, sec) = (u.at, u.total, u.sec);
                st.ups.remove(&id);
                // (of a call with secrets: also the word that all of it is here)
                if at < total || sec {
                    // answered (or refused, or redirected) before the body was all there
                    up_word(st, id, at, spark_bmsg::UP_STOP);
                }
            }
        }
    }
}

/// `K_FETCH_SECRETS`: a deploy's set (or forget it, or every deploy's); the answer the manager
/// reads for `env` — names and readable values, or refused.
fn take_secrets(st: &mut State, h: &MsgHdr, sealed: &[u8]) {
    if h.a == spark_bmsg::SECRETS_ALL {
        st.secrets.forget_all();
        return;
    }
    let mut a = match st.secrets.take(h.a, sealed) {
        Ok(list) => Answer::new(spark_bmsg::K_FETCH_SECRETS_TAKEN, 0, list),
        Err(why) => {
            st.last_why = Some(alloc::format!("deploy {}: secrets refused ({})", h.a, match why {
                Refused::Seal => "did not open with this boot's key",
                Refused::Name => "a bad or repeated name",
                Refused::Bounds => "over the fetch PD's bounds",
            }));
            let mut a = Answer::new(spark_bmsg::K_FETCH_SECRETS_TAKEN, 0, Vec::new());
            a.hdr.b = 1;
            a
        }
    };
    a.hdr.a = h.a;
    st.out.push_back(a);
}

/// `K_FETCH_SECRET_OP`: a cell's `SecretEq` / `SecretHmac`, as the gateway answers them.
fn secret_op(st: &mut State, h: &MsgHdr, p: &[u8]) {
    let (c, d) = (h.c as usize, h.d as usize);
    // not text: no secret has that name / no such algorithm (the gateway's args are strings)
    let name = core::str::from_utf8(&p[..c]).unwrap_or("");
    let alg = core::str::from_utf8(&p[c..c + d]).unwrap_or("?");
    let data = &p[c + d..];
    let r = if h.b == spark_bmsg::SECRET_EQ { st.secrets.eq(h.a, name, data) } else { st.secrets.hmac(h.a, name, alg, data) };
    let a = match r {
        Ok(v) => Answer::new(spark_bmsg::K_FETCH_SECRET_ANS, h.inv, v),
        Err(code) => {
            let mut a = Answer::new(spark_bmsg::K_FETCH_SECRET_ANS, h.inv, Vec::new());
            a.hdr.a = (-code.code()) as u64;
            a
        }
    };
    st.out.push_back(a);
}

/// Streamed requests: a head as a `K_FETCH_DONE` with `FETCH_DONE_STREAM` (no body), then the body
/// as `K_FETCH_PIECE`s while the manager has room, then one `K_FETCH_END` — in this order in `out`.
fn take_streams(st: &mut State) {
    // until nothing moves: the ends of the streams whose last bytes just went come in the next turn
    loop {
        let mut any = false;
        while let Some(ev) = st.f.take_stream() {
            any = true;
            match ev {
                StreamEv::Head { id, head } => {
                    let head = spark_proto::head_to_bytes(&head);
                    let mut hdr = MsgHdr::new(spark_bmsg::K_FETCH_DONE, 0);
                    hdr.inv = id;
                    hdr.d = spark_bmsg::FETCH_DONE_STREAM;
                    if head.len() > spark_bmsg::FETCH_HEAD_MAX {
                        st.f.cancel(id);
                        st.bigs.remove(&id);
                        st.ups.remove(&id);
                        hdr.a = (-ErrCode::TooLarge.code()) as u64;
                        hdr.d = 0;
                        st.out.push_back(Answer { hdr, head: Vec::new(), body: Vec::new() });
                        continue;
                    }
                    hdr.b = head.len() as u64;
                    // a cell's large request: a small first window, more as the cell takes it
                    st.streams.insert(id, if st.bigs.remove(&id) { StreamCredit::window(spark_bmsg::FETCH_BIG_WINDOW) } else { StreamCredit::new() });
                    st.out.push_back(Answer { hdr, head, body: Vec::new() });
                }
                StreamEv::End { id, total, result, why } => {
                    // only a stream whose head went (a cancelled one was forgotten)
                    if st.streams.remove(&id).is_none() {
                        continue;
                    }
                    let mut hdr = MsgHdr::new(spark_bmsg::K_FETCH_END, 0);
                    hdr.inv = id;
                    hdr.a = match result {
                        Ok(()) => 0,
                        Err(code) => (-code.code()) as u64,
                    };
                    hdr.b = total;
                    hdr.c = why_code(&why);
                    if why != Why::Ok {
                        st.last_why = Some(alloc::format!("stream: {why:?}"));
                    }
                    st.out.push_back(Answer { hdr, head: Vec::new(), body: Vec::new() });
                }
            }
        }
        // the bodies, as far as the manager has room; a stream whose bytes are all out may end now
        for (&id, c) in st.streams.iter_mut() {
            while let Some((off, piece)) = st.f.take_piece(id, c.room()) {
                any = true;
                let mut hdr = MsgHdr::new(spark_bmsg::K_FETCH_PIECE, 0);
                hdr.inv = id;
                hdr.a = off;
                c.sent(piece.len());
                st.pieces += 1;
                st.out.push_back(Answer { hdr, head: Vec::new(), body: piece });
            }
        }
        if !any {
            break;
        }
    }
}

/// Answers to the manager, as long as its ring has room. True if one went.
fn send_answers(st: &mut State) -> bool {
    let Some(c) = st.cells.as_mut() else {
        st.out.clear();
        return false;
    };
    let mut sent = false;
    while let Some(a) = st.out.front() {
        if c.broken {
            st.out.clear();
            break;
        }
        match c.tx.put(&a.hdr, &[&a.head, &a.body]) {
            Ok(true) => {
                sent = true;
                st.answers += 1;
                st.out.pop_front();
            }
            Ok(false) => {
                st.ring_full += 1;
                break;
            }
            Err(RingError::TooBig) => {
                st.out.pop_front();
            }
            Err(RingError::PeerBroken) => c.broken = true,
        }
    }
    sent
}

/// From `notified`: one round.
#[unsafe(no_mangle)]
pub extern "C" fn fetch_round() {
    let Some(st) = (unsafe { (*STATE.0.get()).as_mut() }) else { return };
    let mut buf = [0u8; ring::MAX_PKT];
    // at most RX_QUEUE packets wait here: while the stack takes none (its way out is full) the
    // rest stays in netlog's ring, which drops what it has no room for
    for _ in 0..256 {
        if st.f.dev.rx.len() >= RX_QUEUE {
            break;
        }
        let n = st.rx.get(&mut buf);
        if n == 0 {
            break;
        }
        st.f.dev.rx.push_back(buf[..n].to_vec());
    }
    let now = st.now_ms();
    // the answers still waiting for room in the manager's ring count in the fetcher's budget:
    // while the manager does not read, fewer requests start (`Limit`) instead of the heap running out
    st.f.outside = st.out.iter().map(|a| a.head.capacity() + a.body.capacity()).sum();
    let mut notify = take_requests(st, now);
    st.f.poll(now, st.unix_ms(now));
    while let Some(d) = st.f.take_done() {
        st.bigs.remove(&d.id);
        let mut hdr = MsgHdr::new(spark_bmsg::K_FETCH_DONE, 0);
        hdr.inv = d.id;
        hdr.c = why_code(&d.why);
        if d.why != Why::Ok && d.why != Why::Cancelled {
            st.last_why = Some(alloc::format!("{:?}", d.why));
        }
        let a = match d.result {
            Ok((rh, body)) => {
                let head = spark_proto::head_to_bytes(&rh);
                if head.len() > spark_bmsg::FETCH_HEAD_MAX || body.len() > spark_bmsg::FETCH_BODY_MAX {
                    hdr.a = (-ErrCode::TooLarge.code()) as u64;
                    Answer { hdr, head: Vec::new(), body: Vec::new() }
                } else {
                    hdr.b = head.len() as u64;
                    Answer { hdr, head, body }
                }
            }
            Err(code) => {
                hdr.a = (-code.code()) as u64;
                Answer { hdr, head: Vec::new(), body: Vec::new() }
            }
        };
        st.out.push_back(a);
    }
    while let Some(d) = st.f.take_time() {
        let silent = d.answer.is_none();
        let mut a = Answer::new(spark_bmsg::K_TIME_ANSWER, d.id, d.answer.unwrap_or_default());
        a.hdr.a = if silent { spark_bmsg::TIME_SILENT } else { spark_bmsg::TIME_ANSWERED };
        (a.hdr.b, a.hdr.c) = (tsc_ms(st, d.sent_ms), tsc_ms(st, d.recv_ms));
        st.out.push_back(a);
    }
    up_round(st);
    take_streams(st);
    notify |= send_answers(st);
    if notify {
        unsafe { fetch_notify_cells() };
    }
    let stamp = now as u32;
    while let Some(p) = st.f.dev.tx.front() {
        if !st.tx.put(p, stamp) {
            st.tx_full += 1;
            break;
        }
        st.f.dev.tx.pop_front();
    }
    if now >= st.next_status_ms {
        st.next_status_ms = now + STATUS_EVERY_MS;
        let s = st.f.stats;
        let ts = st.f.time_stats();
        let key = (st.starts, st.answers + st.up_parts, st.cancels, s.failed, st.rx.peer_bad + st.tx.peer_bad, st.secrets.stats);
        if key != st.last_status {
            st.last_status = key;
            let heap = unsafe { (*BRK.0.get()).next } - unsafe { ft_heap_base };
            let bad = st.cells.as_ref().map_or(0, |c| c.bad_msgs);
            let _ = writeln!(
                Out,
                "FETCH: {} s: starts {} refused {} ok {} failed {} denied {} timeouts {} cancels {} answers {} redirects {} connects {} handshakes {} cert_fail {} tls_fail {} bad_http {} active {} ring_full {} pkt_full {} ring_bad {} bad_msgs {} clock {} heap {} KiB, exits {} tunnels {} streams {} pieces {} bigs {} ups {} up_starts {} up_parts {}, time asks {} answers {} silent {} refused {} ignored {}, secrets: deploys {} taken {} refused {} substituted {} denied {} ops {}{}{}",
                now / 1000,
                st.starts,
                st.refused,
                s.ok,
                s.failed,
                s.denied,
                s.timeouts,
                st.cancels,
                st.answers,
                s.redirects,
                s.connects,
                s.handshakes,
                s.cert_fail,
                s.tls_fail,
                s.bad_http,
                s.active,
                st.ring_full,
                st.tx_full,
                st.rx.peer_bad + st.tx.peer_bad,
                bad,
                st.clock_src(),
                heap / 1024,
                st.exits,
                st.f.stats.tunnels,
                st.streams.len(),
                st.pieces,
                st.bigs.len(),
                st.ups.len(),
                st.up_starts,
                st.up_parts,
                ts.asks,
                ts.answers,
                ts.silent,
                ts.refused,
                ts.ignored,
                st.secrets.stats.deploys,
                st.secrets.stats.taken,
                st.secrets.stats.refused,
                st.secrets.stats.substituted,
                st.secrets.stats.denied,
                st.secrets.stats.ops,
                if st.last_why.is_some() { ", last failure " } else { "" },
                st.last_why.as_deref().unwrap_or("")
            );
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Out, "FETCH: PANIC {info}");
    loop {
        core::hint::spin_loop();
    }
}
