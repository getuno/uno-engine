// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge PD (docs/EDGE_SEL4.md): spark-edge-core between netlog's two packet rings. netlog wakes
//! us when packets came and every 10 ms; each wake-up is one round of the edge.
//!
//! In the cell image (docs/EDGE_CELLS.md) the PD also has a ring pair to the cell manager
//! (`eg_in`, `eg_out`, channel 4) and its own status page (`eg_diag`, netlog's diag format):
//! every request goes to the manager, a cell answers; status lines go to the page, not COM1
//! (the manager's). Without those mappings (the edge-only image) answers come from a fixed page
//! here and status lines go to COM1.
//!
//! The PD has: the rings, the TSC frequency page, a heap region, COM1 or the status page.
//! Nothing else — no NIC, no cells, no keys but the TLS certificate's.

#![no_std]
extern crate alloc;

mod ring;

use alloc::format;
use core::cell::UnsafeCell;
use core::fmt::Write;
use spark_edge_core::cells::Link;
use spark_edge_core::{Config, Edge};

unsafe extern "C" {
    fn edge_putc(c: u8);
    fn edge_notify_cells();
    static edge_heap_base: usize;
    static edge_heap_size: usize;
    static nl_pub_rx_base: usize;
    static nl_pub_tx_base: usize;
    static nl_tsc_base: usize;
    static eg_in_base: usize;
    static eg_out_base: usize;
    static eg_diag_base: usize;
    static clock_page_base: usize;
}

/// The Microkit tool leaves a symbol at 1 when its region is not mapped into this PD (edge.c).
const UNMAPPED: usize = 1;
/// eg_in / eg_out: spark-bmsg ring header page + 2 MiB of data (the cell image's system file).
const CELL_RING_CAP: usize = 0x200000;
/// The apps' domain: `<app>.DOMAIN` goes to app `<app>`; the node's certificate is asked for
/// `*.DOMAIN` and `DOMAIN`. Set when the image is built (`make SPARK_EDGE_DOMAIN=example.com`,
/// checked there); `spark.test` in the tests.
const DOMAIN: &str = match option_env!("SPARK_EDGE_DOMAIN") {
    Some(d) => d,
    None => "spark.test",
};
/// A request in flight is forgotten this long after it was sent (the edge answered 504 at 30 s).
const KEEP_MS: u64 = 60_000;

/// Packets from netlog waiting for the stack at most (four rounds' worth): ≈ 1.5 MiB.
const RX_QUEUE: usize = 1024;
/// The heap when the system file does not say (`edge_heap_size` left at 1: one from before
/// setvar_size), the region it had then.
const HEAP_OLD: usize = 0x800_0000;

/// A whole number from the build's environment (`None`: not set, or empty); not a number — the
/// build fails.
const fn env_num(v: Option<&str>) -> Option<usize> {
    let b = match v {
        Some(s) if !s.is_empty() => s.as_bytes(),
        _ => return None,
    };
    let (mut n, mut i) = (0usize, 0);
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "not a whole number");
        n = n * 10 + (b[i] - b'0') as usize;
        i += 1;
    }
    Some(n)
}

/// The entry's TLS sockets: `make SPARK_EDGE_SOCKETS=N` (cell-system/Makefile, edge/Makefile), else
/// edge/core's [`spark_edge_core::edge::SOCKETS`] (512: stage B4's 500 clients at once). The heap
/// for them is the system file's (`edge_heap`, the Makefiles' `SPARK_EDGE_HEAP_MIB`: edge/core
/// `heap_for`, 168 MiB for 512 — large bodies up to BIG_MAX, the large windows, every connection's
/// buffers and TLS; edge/core/tests/cells.rs `the_entry_full`).
/// The public demo's TLS key (PKCS#8 DER) and chain ((u32 LE length, DER)..., leaf first), from
/// build.rs; empty: the node's own key (C2).
static DEMO_TLS_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/demo_tls_key.der"));
static DEMO_TLS_CHAIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/demo_tls_chain.bin"));

fn demo_tls_chain() -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    let mut rest = DEMO_TLS_CHAIN;
    while rest.len() >= 4 {
        let n = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let Some(der) = rest.get(4..4 + n) else { break };
        out.push(der.to_vec());
        rest = &rest[4 + n..];
    }
    out
}

const SOCKETS: usize = match env_num(option_env!("SPARK_EDGE_SOCKETS")) {
    Some(n) => n,
    None => spark_edge_core::edge::SOCKETS,
};
const _: () = assert!(SOCKETS >= 16 && SOCKETS <= 1024, "SPARK_EDGE_SOCKETS: 16..1024");
/// TESTS ONLY (`make SPARK_EDGE_TEST_IP_CONNS=N`): connections one address may have, instead of
/// edge/core's IP_CONNS (64); 0 — no bound. For the emulator, whose user network shows every
/// client as one address (10.0.2.2): 500 clients at once need it. Never in a node's image.
const TEST_IP_CONNS: Option<usize> = env_num(option_env!("SPARK_EDGE_TEST_IP_CONNS"));
/// Connections one address may have on the public demo node (docs/DEMO_NODE.md §2.7).
const DEMO_IP_CONNS: usize = 16;
/// The clock rustls is given when the node knows no time (no time page, or the manager has none
/// yet); the server side checks no certificate times.
const NOW_S: u64 = 1_800_000_000;

/// The node's wall clock in seconds: the manager's time page over the TSC, or [`NOW_S`].
fn wall_s(tsc_mhz: u64) -> u64 {
    let b = unsafe { clock_page_base };
    if b == UNMAPPED {
        return NOW_S;
    }
    match unsafe { uno_clock::page::Page::at(b) }.read() {
        Some((off, _)) => (rdtsc() / (tsc_mhz * 1000) + off) / 1000,
        None => NOW_S,
    }
}
const STATUS_EVERY_US: u64 = 5_000_000;

/// Status lines: to COM1 (edge-only image) or to the `eg_diag` page in netlog's diag format
/// (netlog/logring.h: magic, head published once a whole line is in place, 4 KiB of data).
struct Out;

const DIAG_MAGIC: u32 = 0x3147_4944; // NL_DIAG_MAGIC "DIG1"
const DIAG_HDR: usize = 0x1000;
const DIAG_DATA: usize = 0x1000;
/// A word of the header page past magic and head: the TLS handshakes done so far, written with each status line.
/// The cell manager reads it before it marks the boot healthy for the node's watchdog (cell-system/manager/engine.c
/// EG_DIAG_HANDSHAKES_OFF): a handshake with a client outside proves the network, the status lines do not.
const DIAG_HANDSHAKES: usize = 16;
/// The next word: [`DIAG_MAINTENANCE_ASKED`] once the admin asked for maintenance (`POST /admin/maintenance`, the
/// cutover review 4.12 P0-2), else 0. The cell manager (engine.c EG_DIAG_MAINTENANCE_OFF) then writes GRUB's
/// maintenance marker and has wdog reset the node: Ubuntu boots for the deploy.
const DIAG_MAINTENANCE: usize = 24;
const DIAG_MAINTENANCE_ASKED: u64 = 0x4d41_494e_5421_5a5a; // engine.c EG_DIAG_MAINTENANCE_ASKED

struct Diag {
    on: bool,
    head: u64,
}
static DIAG: Shared<Diag> = Shared(UnsafeCell::new(Diag { on: false, head: 0 }));

fn diag_base() -> usize {
    unsafe { eg_diag_base }
}

/// nl_diag_init: head 0, then the magic.
fn diag_init() {
    let b = diag_base();
    unsafe {
        core::ptr::write_volatile((b + 8) as *mut u64, 0);
        core::ptr::write_volatile((b + DIAG_HANDSHAKES) as *mut u64, 0);
        core::ptr::write_volatile((b + DIAG_MAINTENANCE) as *mut u64, 0);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        core::ptr::write_volatile(b as *mut u32, DIAG_MAGIC);
        *DIAG.0.get() = Diag { on: true, head: 0 };
    }
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let d = unsafe { &mut *DIAG.0.get() };
        if d.on {
            let b = diag_base();
            for c in s.bytes() {
                unsafe { core::ptr::write_volatile((b + DIAG_HDR + (d.head as usize & (DIAG_DATA - 1))) as *mut u8, c) };
                d.head += 1;
                if c == b'\n' {
                    // the reader copies up to the published head: whole lines only
                    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                    unsafe { core::ptr::write_volatile((b + 8) as *mut u64, d.head) };
                }
            }
            return Ok(());
        }
        for b in s.bytes() {
            if b == b'\n' {
                unsafe { edge_putc(b'\r') };
            }
            unsafe { edge_putc(b) };
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ heap (as spike/tls-pd)
struct Brk {
    next: usize,
    end: usize,
}
struct Sbrk;
struct Shared<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Shared<T> {}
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

// ------------------------------------------------------------------ state
struct State {
    edge: Edge,
    rx: ring::End,
    tx: ring::End,
    tsc0: u64,
    tsc_mhz: u64,
    next_status_us: u64,
    rounds: u64,
    tx_full: u64,
    /// the ring pair to the cell manager, in the cell image
    cells: Option<Link>,
    /// the node's own TLS key (never leaves this PD) and its certificate request, until the
    /// manager has it
    node_key: spark_edge_core::cert::NodeKey,
    csr: Option<alloc::vec::Vec<u8>>,
    /// chains from the gateway: taken, refused
    certs_ok: u64,
    certs_refused: u64,
}
static STATE: Shared<Option<State>> = Shared(UnsafeCell::new(None));

fn rdtsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

impl State {
    fn now_us(&self) -> u64 {
        (rdtsc() - self.tsc0) / self.tsc_mhz
    }
}

fn b64(d: &[u8]) -> alloc::string::String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = alloc::string::String::with_capacity(d.len().div_ceil(3) * 4);
    for c in d.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

/// From `init`: addresses as netlog has them (netlog.json), the TCP port netlog hands us.
#[unsafe(no_mangle)]
pub extern "C" fn edge_start(ip: u32, prefix: u32, gw: u32, port: u32, http_port: u32) {
    let base = unsafe { edge_heap_base };
    let heap_size = match unsafe { edge_heap_size } {
        UNMAPPED => HEAP_OLD,
        n => n,
    };
    unsafe { *BRK.0.get() = Brk { next: base, end: base + heap_size } };
    if diag_base() != UNMAPPED {
        diag_init();
    }
    let mut o = Out;
    let tsc_mhz = match unsafe { core::ptr::read_volatile((nl_tsc_base + 16) as *const u32) } {
        0 => 1000,
        m => u64::from(m),
    };
    let mut seed = [0u8; 8];
    if !spark_tls_spike::rng::probe() || spark_tls_spike::rng::fill(&mut seed).is_err() {
        let _ = writeln!(o, "EDGE: no RDRAND on this CPU: not starting");
        return;
    }
    // C2: the node's own key, born here from RDRAND; only its certificate request leaves — to
    // the manager, which gives it to the gateway (`Frame::EdgeCsr`); the chain comes back the same
    // way (docs/EDGE_CELLS.md, certificate). Until then: the test certificate. In the edge-only
    // image the request goes to COM1.
    // The public demo (docs/DEMO_NODE.md §2.3) has no gateway to get a chain from: its key and chain
    // are built in (build.rs), and nothing is asked. A key or chain that does not fit: not starting,
    // rather than serving the test certificate under the demo's name.
    let baked = !DEMO_TLS_KEY.is_empty();
    let node_key = if baked {
        match spark_edge_core::cert::NodeKey::from_pkcs8_der(DEMO_TLS_KEY) {
            Some(k) => k,
            None => {
                let _ = writeln!(o, "EDGE: the built-in TLS key does not parse: not starting");
                return;
            }
        }
    } else {
        spark_edge_core::cert::NodeKey::generate(&mut spark_tls_spike::rng::Rng)
    };
    let wildcard = format!("*.{DOMAIN}");
    let csr = if baked {
        None
    } else {
        match node_key.csr(&[wildcard.as_str(), DOMAIN]) {
            Ok(csr) => {
                let _ = writeln!(o, "EDGE: node key ready, csr {} bytes {}", csr.len(), b64(&csr));
                Some(csr)
            }
            Err(e) => {
                let _ = writeln!(o, "EDGE: certificate request failed: {e:?}");
                None
            }
        }
    };
    let server = if baked {
        let chain = demo_tls_chain();
        let n = chain.len();
        match node_key.server_config(chain, NOW_S) {
            Ok(s) => {
                let _ = writeln!(o, "EDGE: built-in certificate for {DOMAIN}, chain of {n}");
                s
            }
            Err(e) => {
                let _ = writeln!(o, "EDGE: the built-in chain does not fit the built-in key ({e:?}): not starting");
                return;
            }
        }
    } else {
        match spark_tls_spike::server_config(NOW_S) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(o, "EDGE: TLS configuration failed: {e:?}");
                return;
            }
        }
    };
    let mut cfg = Config::new(ip.to_be_bytes(), prefix as u8, gw.to_be_bytes(), port as u16, u64::from_le_bytes(seed));
    // the plain HTTP port (80), if netlog hands it over: one redirect to HTTPS per connection
    cfg.http_port = http_port as u16;
    cfg.set_sockets(SOCKETS);
    // the public demo (audit 4.12 P1-6): 16 connections an address, not 64 — 8 addresses took all
    // 512 sockets; a browser opens 6 to a site (12 with www)
    if option_env!("SPARK_DEMO") == Some("1") {
        cfg.ip_conns = DEMO_IP_CONNS;
    }
    if let Some(n) = TEST_IP_CONNS {
        cfg.ip_conns = n;
    }
    let (sockets, listeners, ip_conns) = (cfg.sockets, cfg.listeners, cfg.ip_conns);
    let rule = spark_edge_core::edge::heap_for(sockets);
    if heap_size < rule {
        let _ = writeln!(o, "EDGE: warning: heap {} MiB, below the {} MiB {} sockets may need at the worst (edge/core heap_for)", heap_size >> 20, rule >> 20, sockets);
    }
    let tsc0 = rdtsc();
    let edge = Edge::new(cfg, server, 0);
    let (rx, tx) = unsafe { (ring::End::consumer(nl_pub_rx_base), ring::End::producer(nl_pub_tx_base)) };
    let (eg_in, eg_out) = unsafe { (eg_in_base, eg_out_base) };
    let cells = (eg_in != UNMAPPED && eg_out != UNMAPPED)
        // SAFETY: the system file maps both RING_HDR + CELL_RING_CAP bytes read-write at page
        // boundaries; the edge is the only writer of eg_in and the only reader of eg_out.
        .then(|| unsafe { Link::new(eg_in as *mut u8, eg_out as *mut u8, CELL_RING_CAP, DOMAIN, KEEP_MS) });
    // The public demo's entry (docs/DEMO_NODE.md §1): an image built with SPARK_DEMO=1.
    let mut cells = cells;
    if let (Some(link), Some("1")) = (cells.as_mut(), option_env!("SPARK_DEMO")) {
        let d = spark_edge_core::demo::Limits::default();
        let n = |v: Option<usize>, d: u32| v.map_or(d, |v| v as u32);
        let lim = spark_edge_core::demo::Limits {
            per_minute: n(env_num(option_env!("SPARK_DEMO_RUN_MINUTE")), d.per_minute),
            per_day: n(env_num(option_env!("SPARK_DEMO_RUN_DAY")), d.per_day),
            day_cap: n(env_num(option_env!("SPARK_DEMO_DAY_CAP")), d.day_cap),
            code_max: env_num(option_env!("SPARK_DEMO_CODE_MAX")).unwrap_or(d.code_max),
            input_max: env_num(option_env!("SPARK_DEMO_INPUT_MAX")).unwrap_or(d.input_max),
            // the emulator's pool check (scripts/demo/abuse-node.py pool): every visitor there is one address
            ip_runs_max: env_num(option_env!("SPARK_DEMO_IP_RUNS")).unwrap_or(d.ip_runs_max),
            ..d
        };
        // only the token's SHA-256 is in the image; none (or not 64 hex digits): no admin at all
        let admin = option_env!("SPARK_DEMO_ADMIN_SHA256").and_then(|h| {
            let b = h.as_bytes();
            let hex = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
            (b.len() == 64).then(|| ()).and_then(|_| {
                let mut out = [0u8; 32];
                for (i, o) in out.iter_mut().enumerate() {
                    *o = hex(b[2 * i])? << 4 | hex(b[2 * i + 1])?;
                }
                Some(out)
            })
        });
        let mut demo = spark_edge_core::demo::Demo::new(lim, admin);
        if let Some(langs) = option_env!("SPARK_DEMO_LANGS") {
            demo.set_langs(langs);
        }
        // the wall's writer ids and the runs' numbers: keyed by the CPU's randomness (as the
        // connections' seed above); none — the TSC, and the ids say less about who is who
        let mut key = [0u8; 40];
        if spark_tls_spike::rng::fill(&mut key).is_err() {
            key.iter_mut().enumerate().for_each(|(i, b)| *b = (rdtsc() >> (i % 8 * 8)) as u8);
        }
        demo.client_key.copy_from_slice(&key[..32]);
        demo.salt = u64::from_le_bytes(key[32..].try_into().unwrap());
        let _ = writeln!(o, "EDGE: demo entry on {DOMAIN}: /run ({}), {} a minute, {} a day an address, {} a day in all, admin {}; runs at once {} ({} an address), {} a minute in all", demo.langs.join(", "), lim.per_minute, lim.per_day, lim.day_cap, if admin.is_some() { "on" } else { "off" }, lim.runs_max, lim.ip_runs_max, lim.node_per_minute);
        link.demo = Some(demo);
    }
    let ipb = ip.to_be_bytes();
    let _ = writeln!(
        o,
        "EDGE: listening on {}.{}.{}.{}:{} (TLS 1.3, HTTP/1.1){}, {} sockets, {} listeners, {} connections a client address{}, heap {} MiB, TSC {} MHz, answers from {}",
        ipb[0],
        ipb[1],
        ipb[2],
        ipb[3],
        port,
        if http_port != 0 { format!(" and :{http_port} (to HTTPS)") } else { alloc::string::String::new() },
        sockets,
        listeners,
        if ip_conns == 0 { "any number of".into() } else { format!("{ip_conns}") },
        if TEST_IP_CONNS.is_some() { " (TEST IMAGE: SPARK_EDGE_TEST_IP_CONNS)" } else { "" },
        heap_size >> 20,
        tsc_mhz,
        if cells.is_some() { format!("the cells (<app>.{DOMAIN})") } else { "a fixed page".into() }
    );
    unsafe {
        *STATE.0.get() = Some(State {
            edge,
            rx,
            tx,
            tsc0,
            tsc_mhz,
            next_status_us: STATUS_EVERY_US,
            rounds: 0,
            tx_full: 0,
            cells,
            node_key,
            csr,
            certs_ok: 0,
            certs_refused: 0,
        })
    };
}

/// From `notified`: one round.
#[unsafe(no_mangle)]
pub extern "C" fn edge_round() {
    let st = match unsafe { (*STATE.0.get()).as_mut() } {
        Some(s) => s,
        None => return,
    };
    st.rounds += 1;
    let mut buf = [0u8; ring::MAX_PKT];
    // at most RX_QUEUE packets wait here: while the stack takes none (its way out is full) the
    // rest stays in netlog's ring, which drops what it has no room for
    for _ in 0..256 {
        if st.edge.dev.rx.len() >= RX_QUEUE {
            break;
        }
        let n = st.rx.get(&mut buf);
        if n == 0 {
            break;
        }
        st.edge.dev.rx.push_back(buf[..n].to_vec());
    }
    let now = st.now_us();
    st.edge.poll(now);
    let reqs = st.edge.take_requests();
    if let Some(link) = st.cells.as_mut() {
        // requests out, answers in; one notification for both
        let mut sent = link.send(&mut st.edge, reqs);
        let freed = link.receive(&mut st.edge);
        if let Some(csr) = st.csr.as_ref() {
            match link.send_csr(csr) {
                Some(true) => {
                    st.csr = None;
                    sent = true;
                }
                Some(false) => {} // no room: next round
                None => st.csr = None,
            }
        }
        for (inv, chain) in link.take_certs() {
            let code = match st.node_key.take_chain(&chain, wall_s(st.tsc_mhz)) {
                Ok(cfg) => {
                    st.edge.set_server(cfg);
                    st.certs_ok += 1;
                    spark_bmsg::CERT_OK
                }
                Err(code) => {
                    st.certs_refused += 1;
                    code
                }
            };
            let _ = writeln!(Out, "EDGE: certificate chain {inv}: {}", if code == spark_bmsg::CERT_OK { "serving new connections with it" } else { "refused" });
            sent |= link.cert_done(inv, code);
        }
        if sent || freed {
            unsafe { edge_notify_cells() };
        }
        st.edge.poll(now);
    } else if !reqs.is_empty() {
        for r in reqs {
            let body = format!(
                "hello from the seL4 edge\nhost: {}\npath: {}\nmethod: {}\nbody bytes: {}\nconnection: {}/{}\nrequests served by this node: {}\n",
                r.head.host,
                r.head.path,
                r.head.method,
                r.body.len(),
                r.conn.slot,
                r.conn.epoch,
                st.edge.stats.answered + 1
            );
            st.edge.respond(r.conn, 200, "text/plain; charset=utf-8", body.as_bytes());
        }
        st.edge.poll(now);
    }
    let stamp = now as u32;
    while let Some(p) = st.edge.dev.tx.front() {
        if !st.tx.put(p, stamp) {
            st.tx_full += 1;
            break;
        }
        st.edge.dev.tx.pop_front();
    }
    if now >= st.next_status_us {
        st.next_status_us = now + STATUS_EVERY_US;
        let s = st.edge.stats;
        let heap = unsafe { (*BRK.0.get()).next } - unsafe { edge_heap_base };
        let c = st.cells.as_ref().map(|l| l.stats).unwrap_or_default();
        if unsafe { (*DIAG.0.get()).on } {
            unsafe { core::ptr::write_volatile((diag_base() + DIAG_HANDSHAKES) as *mut u64, s.handshakes) };
            if st.cells.as_ref().and_then(|l| l.demo.as_ref()).is_some_and(|d| d.maintenance) {
                unsafe { core::ptr::write_volatile((diag_base() + DIAG_MAINTENANCE) as *mut u64, DIAG_MAINTENANCE_ASKED) };
            }
        }
        let _ = writeln!(
            Out,
            "EDGE: {} s: accepted {} handshakes {} requests {} answered {} tls_fail {} bad_http {} timeouts {} syn_dropped {} active {} listening {} ring_full {} ring_bad {} to_cells {} from_cells {} cells_full {} certs {}/{} http {}/{}/{}/{} big {} KiB busy {}/{}/{} parked {} win {}/{} lent {} continue {} pass {} heap {} KiB tx {}/{} lent {} passed {} streamed {} cut {} stalled {} syn {}/{} ip {} slow {} app {} chunked {} open {}/{}/{}/{} open_peak {} KiB",
            now / 1_000_000,
            s.accepted,
            s.handshakes,
            s.requests,
            s.answered,
            s.tls_fail,
            s.bad_http,
            s.timeouts,
            s.syn_dropped,
            s.active,
            s.listening,
            st.tx_full,
            st.rx.peer_bad + st.tx.peer_bad,
            c.to_cells,
            c.from_cells,
            c.cells_full,
            st.certs_ok,
            st.certs_refused,
            s.http_accepted,
            s.http_redirects,
            s.http_bad,
            s.http_timeouts + s.http_syn_dropped,
            (st.edge.reading() + st.edge.held + st.edge.out_backlog()) / 1024,
            s.body_busy,
            c.big_full,
            c.gone,
            s.parked,
            st.edge.windows_lent().0,
            st.edge.windows_lent().1,
            s.windows,
            s.continues,
            c.passed,
            heap / 1024,
            st.edge.send_windows_lent().0,
            st.edge.send_windows_lent().1,
            s.send_windows,
            s.send_passed,
            c.streamed,
            c.cut,
            s.stalled,
            s.syn_expired,
            s.syn_evicted,
            s.ip_refused,
            s.slow,
            s.app_parked,
            s.chunked,
            c.open,
            s.opened,
            s.open_ended,
            s.open_short,
            c.open_peak / 1024
        );
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Out, "EDGE: PANIC {info}");
    loop {
        core::hint::spin_loop();
    }
}
