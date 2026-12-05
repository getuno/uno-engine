// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Edge → cell manager → edge, in memory: clients over TCP/TLS, the edge, `cells::Link` on two
//! real spark-bmsg rings, and a fake manager on their other ends that reads `K_EDGE_INVOKE` as
//! the manager does (name, the head for the deploy's kind, body) and answers `K_EDGE_DONE` as a
//! module (JSON head) or a component (postcard `RespHead`) would.

mod common;
use common::*;
use spark_bmsg::{MsgHdr, OpenOut, Reader, Writer, EDGE_BIG, EDGE_DONE_OPEN, OPEN_BROKE, OPEN_END, OPEN_MORE, EDGE_NAME, EDGE_NO_APP, EDGE_PASS, K_EDGE_CHECK, K_EDGE_CHECKED, K_EDGE_DONE, K_EDGE_INVOKE, K_MORE, K_PART, MSG_HDR, PART_MAX, RING_HDR};
use spark_proto::cont::{Assembly, Push};
use std::collections::BTreeMap;
use spark_edge_core::cells::{Link, LinkStats};
use spark_edge_core::{http, Edge};
use spark_proto::{ReqHead, RespHead};
use std::cell::RefCell;
use std::rc::Rc;

const CAP: usize = 0x200000; // as eg_in / eg_out in the cell image
const DOMAIN: &str = "spark.test";

use std::alloc::GlobalAlloc as _;
// The edge's heap on the host: every allocation made while the edge works (its poll, the link's
// send and receive; not the clients, not the fake manager, not the rings — those are the cell
// image's memory) comes from the PD's own allocator (dlmalloc over a bump region) in a heap of the
// PD's size — `edge::heap_for` its sockets, 168 MiB for the 512 of `Config::new` (the image's
// `edge_heap` region, cell-system/Makefile `SPARK_EDGE_HEAP_MIB`; [`pd_heap`] sets another before
// the edge starts) — one per test thread: if the edge needs more, the test dies as the PD would. Counted too: the bytes live and their peak, and how far the region was
// bumped (the PD's status line shows the same as `heap N KiB`).
struct EdgeHeap;
const PD_HEAP: usize = spark_edge_core::edge::heap_for(spark_edge_core::edge::SOCKETS);
struct Region;
thread_local! {
    /// this thread's heap size (0: [`PD_HEAP`])
    static HEAP_CAP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LIVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// this thread's region: (start, bumped to, end)
    static BRK: std::cell::Cell<(usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0)) };
    static DL: std::cell::UnsafeCell<dlmalloc::Dlmalloc<Region>> = const { std::cell::UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Region)) };
}
unsafe impl dlmalloc::Allocator for Region {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let (mut start, next, mut end) = BRK.with(|b| b.get());
        if start == 0 {
            // SAFETY: a fresh zeroed region, never freed (a test's edge lives as long as its thread)
            start = unsafe { std::alloc::System.alloc_zeroed(std::alloc::Layout::from_size_align(cap(), 4096).unwrap()) } as usize;
            assert!(start != 0);
            end = start + cap();
            BRK.with(|b| b.set((start, start, end)));
            return self.alloc(size);
        }
        let size = (size + 0xfff) & !0xfff;
        if next + size > end {
            return (std::ptr::null_mut(), 0, 0);
        }
        BRK.with(|b| b.set((start, next + size, end)));
        (next as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        std::ptr::null_mut()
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
fn in_region(p: *mut u8) -> bool {
    BRK.try_with(|b| {
        let (s, _, e) = b.get();
        (s..e).contains(&(p as usize))
    })
    .unwrap_or(false)
}
unsafe impl std::alloc::GlobalAlloc for EdgeHeap {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        if !ON.try_with(|c| c.get()).unwrap_or(false) {
            // SAFETY: as the caller's
            return unsafe { std::alloc::System.alloc(l) };
        }
        // SAFETY: this thread's own dlmalloc, not reentered (it allocates nothing itself)
        let p = DL.with(|d| unsafe { (*d.get()).malloc(l.size(), l.align()) });
        if p.is_null() {
            eprintln!("the edge's heap of {} MiB is exhausted: {} bytes live", cap() >> 20, LIVE.with(|n| n.get()));
            return p;
        }
        LIVE.with(|n| {
            n.set(n.get() + l.size());
            PEAK.with(|pk| pk.set(pk.get().max(n.get())));
        });
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        if in_region(p) {
            LIVE.with(|n| n.set(n.get().saturating_sub(l.size())));
            // SAFETY: `p` came from this thread's dlmalloc with this layout
            DL.with(|d| unsafe { (*d.get()).free(p, l.size(), l.align()) });
        } else {
            // SAFETY: as the caller's: not from the region, so from System
            unsafe { std::alloc::System.dealloc(p, l) }
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        // SAFETY: as the caller's; a new block from wherever `alloc` takes it now, then the old freed
        unsafe {
            let q = self.alloc(std::alloc::Layout::from_size_align_unchecked(n, l.align()));
            if !q.is_null() {
                std::ptr::copy_nonoverlapping(p, q, l.size().min(n));
                self.dealloc(p, l);
            }
            q
        }
    }
}
#[global_allocator]
static EDGE_HEAP: EdgeHeap = EdgeHeap;

/// This thread's heap size.
fn cap() -> usize {
    match HEAP_CAP.with(|c| c.get()) {
        0 => PD_HEAP,
        n => n,
    }
}

/// The PD's heap on this thread is `n` bytes (before the edge's first allocation).
fn pd_heap(n: usize) {
    assert_eq!(BRK.with(|b| b.get().0), 0, "the region is made already");
    HEAP_CAP.with(|c| c.set(n));
}

/// How far the edge's region was bumped (the PD's `heap N KiB`).
fn brk() -> usize {
    BRK.with(|b| {
        let (s, n, _) = b.get();
        n - s
    })
}

fn mark(on: bool) {
    ON.with(|c| c.set(on));
}
/// (live, peak) bytes of the edge's heap on this thread
fn heap() -> (usize, usize) {
    (LIVE.with(|n| n.get()), PEAK.with(|n| n.get()))
}

fn region(cap: usize) -> *mut u8 {
    Box::leak(vec![0u64; (RING_HDR + cap) / 8].into_boxed_slice()).as_mut_ptr() as *mut u8
}

/// What a deploy does with a request.
#[derive(Clone, Copy, PartialEq)]
enum App {
    Module,
    Component,
    CpuLimit,
    /// answers with a body of 5 MiB
    Big,
    /// a stream (an answer of unknown length, `spark_bmsg::PART_OPEN`): `/sse/<events>/<every
    /// ms, 0: as fast as it is taken>/<bytes each>/<ok|broke|rogue>`
    Open,
    /// a component on a plan whose body is at most [`SMALL_PLAN`] (the policy's `__UNO_BODY_MAX`)
    Small,
    /// a demo runner (docs/DEMO_NODE.md §1.3): its JSON with the code as stdout, the run's number as result
    Runner,
}

const SMALL_PLAN: usize = 1 << 20;

const BIG: usize = 5 << 20;

fn big_body() -> Vec<u8> {
    (0..BIG as u64).map(|i| (i * 31 % 251) as u8).collect()
}

struct Manager {
    rx: Reader,
    tx: Writer,
    /// answer this many rounds late (0: in the same round)
    delay: usize,
    queue: Vec<(usize, MsgHdr, Vec<u8>)>,
    /// stop reading the edge's ring
    stalled: bool,
    seen: Vec<String>,
    /// requests that come in parts, being gathered (a `K_MORE` after each part but the last)
    gather: BTreeMap<u64, Assembly>,
    /// answers on their way in parts: the transfer's bytes and how many are out
    sending: BTreeMap<u64, (Vec<u8>, usize)>,
    /// (requests that came in parts, answers that went in parts, answers the edge stopped)
    parts: (usize, usize, usize),
    /// answer in parts with a gap after the first
    gap: bool,
    /// requests in parts the edge gave up (`K_PART` abort)
    aborted: usize,
    /// the heads asked about (`K_EDGE_CHECK`): app, body length
    checks: Vec<(String, u64)>,
    /// say that a check passed (`EDGE_PASS`), as the manager does for large bodies (false: as the
    /// one before, only refusals)
    pass: bool,
    /// answers whose next part the edge asked for and the ring had no room for yet, in order
    owed: Vec<u64>,
    /// send an answer in parts with a first part too short for its head (32 bytes)
    short_first: bool,
    /// streams on their way (the real manager's `Relay`)
    opens: BTreeMap<u64, Src>,
    /// (streams the edge stopped, streams that went to their end, words about them that did not follow)
    open_words: (usize, usize, usize),
}

/// A stream's source as the manager sees it: events come (from the fetch PD, one window at most
/// held) and go to the edge a part at a time, each when the edge asks.
struct Src {
    out: OpenOut,
    buf: Vec<u8>,
    n: usize,
    made: usize,
    every: usize,
    wait: usize,
    size: usize,
    end: u64,
    /// body bytes handed to the edge
    sent: usize,
}

/// Event `i` of a stream, `size` bytes (at least 16).
fn event(i: usize, size: usize) -> Vec<u8> {
    let mut e = format!("data: {i:05} ").into_bytes();
    e.resize(size - 2, b'x');
    e.extend_from_slice(b"\n\n");
    e
}

fn events(n: usize, size: usize) -> Vec<u8> {
    (0..n).flat_map(|i| event(i, size)).collect()
}

/// The manager's window of a stream's source (`FETCH_STREAM_WINDOW`): what it holds that the edge
/// has not taken.
const SRC_WINDOW: usize = 256 << 10;

fn deploy(name: &str) -> Option<App> {
    match name {
        "mod" => Some(App::Module),
        "comp" => Some(App::Component),
        "busy" => Some(App::CpuLimit),
        "big" => Some(App::Big),
        "small" => Some(App::Small),
        "sse" => Some(App::Open),
        // the demo node's apps (docs/DEMO_NODE.md §1.1)
        "run-js" => Some(App::Runner),
        "run-python" => Some(App::CpuLimit),
        "www" | "wall" | "draw" => Some(App::Module),
        _ => None,
    }
}

impl Manager {
    /// The next parts the edge asked for, while the ring has room (the real manager parks the
    /// call and tries again on its tick).
    fn next_parts(&mut self) {
        while let Some(&inv) = self.owed.first() {
            let (stream, at) = self.sending.get_mut(&inv).unwrap();
            let n = (stream.len() - *at).min(PART_MAX);
            if !self.tx.put(&spark_bmsg::part(inv, stream.len(), *at, n), &[&stream[*at..*at + n]]).unwrap() {
                return;
            }
            *at += n;
            if *at == stream.len() {
                self.sending.remove(&inv);
            }
            self.owed.remove(0);
        }
    }

    /// Streams: their sources go on, and each part the edge asked for goes when there is one.
    fn open_go(&mut self) {
        let invs: Vec<u64> = self.opens.keys().copied().collect();
        for inv in invs {
            let s = self.opens.get_mut(&inv).unwrap();
            while s.made < s.n {
                if s.every == 0 {
                    if s.buf.len() >= SRC_WINDOW {
                        break;
                    }
                } else if s.wait > 0 {
                    s.wait -= 1;
                    break;
                } else {
                    s.wait = s.every - 1;
                }
                s.buf.extend_from_slice(&event(s.made, s.size));
                s.made += 1;
                if s.every != 0 {
                    break;
                }
            }
            if !s.out.asked {
                continue;
            }
            let n = s.buf.len().min(spark_bmsg::OPEN_PART_MAX);
            let last = s.made == s.n && n == s.buf.len();
            if n == 0 && !last {
                continue;
            }
            let end = if last { s.end } else { OPEN_MORE };
            let was = s.out;
            let h = s.out.next(n, end).unwrap();
            assert!(h.valid_for_edge(), "{h:?}");
            if !self.tx.put(&h, &[&s.buf[..n]]).unwrap() {
                s.out = was; // no room: next round
                continue;
            }
            s.buf.drain(..n);
            s.sent += n;
            if end != OPEN_MORE {
                self.opens.remove(&inv);
                self.open_words.1 += 1;
            }
        }
    }

    /// A stream begins: its head goes at once (the first part), its body as the edge asks.
    fn open_begin(&mut self, inv: u64, url: &str) {
        let k: Vec<&str> = url.split_once("/sse/").unwrap().1.split('/').collect();
        let (n, every, size) = (k[0].parse().unwrap(), k[1].parse().unwrap(), k[2].parse().unwrap());
        let head = serde_json::json!({"status": 200, "headers": [["content-type", "text/event-stream"], ["cache-control", "no-cache"], ["content-length", "1"]]}).to_string();
        let mut d = MsgHdr::new(K_EDGE_DONE, head.len());
        (d.inv, d.c, d.f) = (inv, head.len() as u64, EDGE_DONE_OPEN);
        assert!(d.valid_for_edge_open(), "{d:?}");
        let first = [&d.to_bytes()[..], head.as_bytes()].concat();
        let (out, h) = OpenOut::start(inv, first.len());
        assert!(h.valid_for_edge());
        assert!(self.tx.put(&h, &[&first]).unwrap());
        if k[3] == "rogue" {
            // a part nobody asked for (past the next offset)
            let h = spark_bmsg::part_open(inv, first.len() as u64 + 1, 10, OPEN_MORE);
            assert!(h.valid_for_edge());
            assert!(self.tx.put(&h, &[&[b'x'; 10]]).unwrap());
        }
        let end = if k[3] == "ok" { OPEN_END } else { OPEN_BROKE };
        self.opens.insert(inv, Src { out, buf: vec![], n, made: 0, every, wait: 0, size, end, sent: 0 });
    }

    fn round(&mut self) {
        self.next_parts();
        self.open_go();
        while !self.stalled {
            let Some(h) = self.rx.peek().unwrap() else { break };
            assert!(h.valid_from_edge(), "{h:?}");
            let mut p = vec![0u8; h.len as usize];
            assert!(self.rx.payload(&h, 0, &mut p));
            self.rx.consume(&h);
            // a head whose body the edge is still reading: refused now as the real manager does
            // (no such app, over the plan), else no word
            if h.kind == K_EDGE_CHECK {
                let name = std::str::from_utf8(&p[..EDGE_NAME]).unwrap().trim_end_matches('\0').to_string();
                self.checks.push((name.clone(), h.a));
                let code = match deploy(&name) {
                    None => EDGE_NO_APP,
                    Some(App::Small) if h.a as usize > SMALL_PLAN => EDGE_BIG,
                    _ if self.pass => EDGE_PASS,
                    _ => continue,
                };
                let mut r = MsgHdr::new(K_EDGE_CHECKED, 0);
                r.inv = h.inv;
                r.a = code;
                assert!(r.valid_for_edge());
                assert!(self.tx.put(&r, &[]).unwrap());
                continue;
            }
            // the edge's word about an answer in parts: the next part, or stop
            if h.kind == K_MORE && self.opens.contains_key(&h.inv) {
                match self.opens.get_mut(&h.inv).unwrap().out.word(&h) {
                    Some(true) => {}
                    Some(false) => {
                        self.opens.remove(&h.inv);
                        self.open_words.0 += 1;
                    }
                    None => self.open_words.2 += 1,
                }
                continue;
            }
            if h.kind == K_MORE {
                if h.b == 1 {
                    self.parts.2 += self.sending.remove(&h.inv).is_some() as usize;
                    self.owed.retain(|&i| i != h.inv);
                    continue;
                }
                let Some((_, at)) = self.sending.get_mut(&h.inv) else {
                    assert!(self.gap, "K_MORE for no answer: {h:?}"); // the word for the part before the gap
                    continue;
                };
                assert_eq!(h.a as usize, *at, "the edge has taken everything sent");
                self.owed.push(h.inv);
                self.next_parts();
                continue;
            }
            // a request in parts: gathered here (the real manager passes it on to the cell), the
            // next part asked for
            let (h, p) = if h.kind == K_PART {
                if h.part_aborts() {
                    // the edge's client went: the request is over (the real manager ends the cell's)
                    assert!(self.gather.remove(&h.inv).is_some(), "an abort of a request that never started");
                    self.aborted += 1;
                    continue;
                }
                if h.a == 0 {
                    let inner = MsgHdr::from_bytes(p[..MSG_HDR].try_into().unwrap());
                    assert!(inner.valid_from_edge_whole() && inner.inv == h.inv, "{inner:?}");
                    assert!(p.len() >= MSG_HDR + EDGE_NAME + inner.a as usize + inner.b as usize, "the heads are whole in the first part");
                    self.gather.insert(h.inv, Assembly::new(MSG_HDR + spark_bmsg::EDGE_IN_BIG_MAX));
                }
                let a = self.gather.get_mut(&h.inv).expect("a part of a request that never started");
                match a.push(h.b as usize, h.a as usize, &p) {
                    Push::More => {
                        let got = a.got();
                        assert!(self.tx.put(&spark_bmsg::more(h.inv, got, false), &[]).unwrap());
                        continue;
                    }
                    Push::Whole(stream) => {
                        self.gather.remove(&h.inv);
                        self.parts.0 += 1;
                        let (inner, payload) = spark_bmsg::whole(&stream).unwrap();
                        (inner, payload.to_vec())
                    }
                    x => panic!("{x:?}"),
                }
            } else {
                (h, p)
            };
            let name = std::str::from_utf8(&p[..EDGE_NAME]).unwrap().trim_end_matches('\0').to_string();
            let (a, b) = (h.a as usize, h.b as usize);
            let json = &p[EDGE_NAME..EDGE_NAME + a];
            let pc = &p[EDGE_NAME + a..EDGE_NAME + a + b];
            let body = &p[EDGE_NAME + a + b..];
            self.seen.push(name.clone());
            if deploy(&name) == Some(App::Open) {
                let v: serde_json::Value = serde_json::from_slice(json).unwrap();
                self.open_begin(h.inv, v["url"].as_str().unwrap());
                continue;
            }
            let mut d = MsgHdr::new(K_EDGE_DONE, 0);
            d.inv = h.inv;
            let out = match deploy(&name) {
                None => {
                    d.a = EDGE_NO_APP;
                    vec![]
                }
                Some(App::CpuLimit) => {
                    d.a = 2;
                    vec![]
                }
                Some(App::Small) if body.len() > SMALL_PLAN => {
                    d.a = EDGE_BIG;
                    vec![]
                }
                Some(App::Big) => {
                    // `/n/<bytes>`: an answer of that many bytes (`pattern(n, 7)`), else `big_body()`;
                    // `/s204/n/<bytes>`: the same with status 204
                    let v: serde_json::Value = serde_json::from_slice(json).unwrap();
                    let status = if v["url"].as_str().unwrap().contains("/s204/") { 204 } else { 200 };
                    let head = serde_json::json!({"status": status, "headers": [["content-type", "application/octet-stream"]]}).to_string();
                    d.c = head.len() as u64;
                    let n = v["url"].as_str().unwrap().split_once("/n/").map(|(_, n)| n.parse::<usize>().unwrap());
                    let body = n.map_or_else(big_body, |n| pattern(n, 7));
                    [head.as_bytes(), &body[..]].concat()
                }
                Some(App::Module) => {
                    // the cell gets the JSON head as is
                    let v: serde_json::Value = serde_json::from_slice(json).unwrap();
                    let hdrs: Vec<(String, String)> = serde_json::from_value(v["headers"].clone()).unwrap();
                    // the cell never sees how the body came (as spark-serve: no length, no coding)
                    assert!(!hdrs.iter().any(|(k, _)| http::hop_by_hop(k)), "{hdrs:?}");
                    let x = hdrs.iter().find(|(k, _)| k == "x-test").map(|(_, v)| v.as_str()).unwrap_or("-");
                    let mut text = format!("module {} {} x-test={} body={}", v["method"].as_str().unwrap(), v["url"].as_str().unwrap(), x, body.len());
                    // the shared apps' writer id and the admin's word, as the entry set them
                    for k in ["x-demo-client", "x-demo-admin"] {
                        for (_, v) in hdrs.iter().filter(|(n, _)| n == k) {
                            text += &format!(" {k}={v}");
                        }
                    }
                    let head = serde_json::json!({"status": 200, "headers": [["content-type", "text/plain"], ["x-app", "mod"], ["content-length", "1"], ["connection", "close"]]}).to_string();
                    d.c = head.len() as u64;
                    [head.as_bytes(), text.as_bytes()].concat()
                }
                Some(App::Runner) => {
                    let v: serde_json::Value = serde_json::from_slice(json).unwrap();
                    let hdrs: Vec<(String, String)> = serde_json::from_value(v["headers"].clone()).unwrap();
                    assert_eq!((v["method"].as_str(), v["url"].as_str()), (Some("POST"), Some("https://run-js.spark.test/run")));
                    let get = |k: &str| hdrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
                    assert!(get("x-demo-limits").starts_with("cpu_ms=50 wall_ms=5000 mem_mb="), "{}", get("x-demo-limits"));
                    assert_eq!(get("content-type"), "text/plain; charset=utf-8");
                    let code = std::str::from_utf8(body).unwrap();
                    // a guest that took the runner's answer over: a page of its
                    // own in parts (BIG), one message over the bound (MID), the platform's word (FORGE)
                    let (ct, forge, out) = if code.starts_with("BIG:") {
                        ("text/html", false, "<script>alert(1)</script>".repeat(1 << 16))
                    } else if code.starts_with("MID:") {
                        ("application/json", false, serde_json::json!({"ok": true, "stdout": "x".repeat(200 << 10)}).to_string())
                    } else {
                        let out = serde_json::json!({"ok": true, "stdout": code, "stderr": "", "result": get("x-demo-run"), "error": null, "truncated": false, "phases_us": {"load": 7, "exec": 9}}).to_string();
                        ("application/json", code.starts_with("FORGE"), out)
                    };
                    let head = if forge {
                        serde_json::json!({"status": 200, "headers": [["content-type", ct], ["x-uno-spark-error", "cpu_limit"]]}).to_string()
                    } else {
                        serde_json::json!({"status": 200, "headers": [["content-type", ct]]}).to_string()
                    };
                    d.c = head.len() as u64;
                    [head.as_bytes(), out.as_bytes()].concat()
                }
                Some(App::Open) => unreachable!(),
                Some(App::Component | App::Small) => {
                    let r: ReqHead = spark_proto::head_from_bytes(pc).unwrap();
                    assert!(!r.headers.iter().any(|(k, _)| http::hop_by_hop(k)), "{:?}", r.headers);
                    let head = spark_proto::head_to_bytes(&RespHead { status: 201, headers: vec![("x-app".into(), "comp".into()), ("x-url".into(), r.url.clone()), ("x-bad".into(), "a\r\nb".into())] });
                    d.b = 1;
                    d.c = head.len() as u64;
                    // a component that echoes the body
                    [&head[..], body].concat()
                }
            };
            self.queue.push((self.delay, d, out));
        }
        let mut later = vec![];
        for (n, d, out) in self.queue.drain(..) {
            if n > 0 {
                later.push((n - 1, d, out));
            } else if out.len() > spark_bmsg::EDGE_HEAD_MAX + (900 << 10) {
                // more than one ring message: in parts, the first now, the rest on `K_MORE`
                let d = MsgHdr { len: out.len() as u32, ..d };
                assert!(d.valid_for_edge_whole() && !d.valid_for_edge(), "{d:?}");
                let stream = [&d.to_bytes()[..], &out].concat();
                let n = if self.short_first { 32 } else { stream.len().min(PART_MAX) };
                // no room in the ring: next round (the manager parks the call)
                if !self.tx.put(&spark_bmsg::part(d.inv, stream.len(), 0, n), &[&stream[..n]]).unwrap() {
                    later.push((0, d, out));
                    continue;
                }
                self.parts.1 += 1;
                if self.gap {
                    assert!(self.tx.put(&spark_bmsg::part(d.inv, stream.len(), n + 1, 10), &[&stream[n + 1..n + 11]]).unwrap());
                    continue;
                }
                self.sending.insert(d.inv, (stream, n));
            } else if !self.tx.put(&d, &[&out]).unwrap() {
                // no room in the ring: next round
                later.push((0, d, out));
            }
        }
        self.queue = later;
    }
}

struct Cells {
    link: Link,
    mgr: Manager,
}

/// A world whose edge sends every request through the link to the fake manager.
fn world(cap: usize, cfg: spark_edge_core::Config) -> (World, Rc<RefCell<Cells>>) {
    let (eg_in, eg_out) = (region(cap), region(cap));
    // SAFETY: both regions are leaked (live for the test), 8-aligned, RING_HDR + cap bytes;
    // the link writes eg_in and reads eg_out, the manager the other way round.
    let link = unsafe { Link::new(eg_in, eg_out, cap, DOMAIN, 60_000) };
    let mgr = Manager { rx: unsafe { Reader::new(eg_in, cap) }, tx: unsafe { Writer::new(eg_out, cap) }, delay: 0, queue: vec![], stalled: false, seen: vec![], gather: BTreeMap::new(), sending: BTreeMap::new(), parts: (0, 0, 0), gap: false, aborted: 0, checks: vec![], pass: true, owed: vec![], short_first: false, opens: BTreeMap::new(), open_words: (0, 0, 0) };
    let cells = Rc::new(RefCell::new(Cells { link, mgr }));
    mark(true);
    let mut w = World::new(cfg);
    mark(false);
    let c = cells.clone();
    w.serve = Box::new(move |edge: &mut Edge| {
        let mut c = c.borrow_mut();
        mark(true);
        let reqs = edge.take_requests();
        c.link.send(edge, reqs);
        mark(false);
        c.mgr.round();
        mark(true);
        c.link.receive(edge);
        mark(false);
    });
    w.mark = mark;
    (w, cells)
}

fn stats(c: &Rc<RefCell<Cells>>) -> LinkStats {
    c.borrow().link.stats
}

fn post(host: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Test: 42\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// A write of a shared app's page: JSON, from the demo's own origin.
fn post_json(host: &str, path: &str, body: &[u8], extra: &str) -> Vec<u8> {
    let mut r = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Test: 42\r\nContent-Type: application/json\r\nOrigin: https://{host}\r\n{extra}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

fn done(w: &World, i: usize, n: usize) -> bool {
    answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == n
}

#[test]
fn modules_and_components_answer_through_the_manager() {
    let (mut w, cells) = world(CAP, cfg());
    let m = w.tls_client("mod.spark.test", vec![post("mod.spark.test", "/a?b=1", b"abc"), get("mod.spark.test", "/again")]);
    let c = w.tls_client("comp.spark.test", vec![post("comp.spark.test:443", "/echo", b"hello cell")]);
    w.run_until(20_000, |w| done(w, m, 2) && done(w, c, 1));
    let t = w.text(m);
    // the app's headers, the edge's own length and connection (the app's are dropped)
    let text = "module POST https://mod.spark.test/a?b=1 x-test=42 body=3";
    let first = format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nx-app: mod\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{text}", text.len());
    assert!(t.starts_with(&first), "{t}");
    assert!(t.contains("module GET https://mod.spark.test/again x-test=- body=0"), "{t}");
    let t = w.text(c);
    assert!(t.starts_with("HTTP/1.1 201 Created\r\nx-app: comp\r\nx-url: https://comp.spark.test/echo\r\ncontent-length: 10\r\n"), "{t}");
    assert!(t.ends_with("\r\n\r\nhello cell") && !t.contains("x-bad"), "{t}");
    let s = stats(&cells);
    assert_eq!((s.to_cells, s.from_cells, s.stale, s.bad_msgs, s.no_app), (3, 3, 0, 0, 0));
    assert_eq!(cells.borrow().link.in_flight(), 0);
    assert_eq!(cells.borrow().mgr.seen, ["mod", "comp", "mod"]);
}

#[test]
fn refusals_local_and_from_the_manager() {
    let (mut w, cells) = world(CAP, cfg());
    // (the test certificate is for *.spark.test: the client names that, the Host header another)
    let other = w.tls_client("x.spark.test", vec![get("x.other.test", "/")]);
    let api = w.tls_client("api.spark.test", vec![get("api.spark.test", "/")]);
    let ghost = w.tls_client("ghost.spark.test", vec![get("ghost.spark.test", "/")]);
    let busy = w.tls_client("busy.spark.test", vec![get("busy.spark.test", "/")]);
    w.run_until(20_000, |w| [other, api, ghost, busy].iter().all(|&i| done(w, i, 1)));
    for i in [other, api, ghost] {
        let t = w.text(i);
        assert!(t.starts_with("HTTP/1.1 404 Not Found\r\nX-Uno-Spark-Error: not_found\r\nContent-Type: application/json\r\n"), "{t}");
        assert!(t.ends_with("\r\n\r\n{\"error\":\"not_found\"}"), "{t}");
    }
    let t = w.text(busy);
    assert!(t.starts_with("HTTP/1.1 503 Service Unavailable\r\nX-Uno-Spark-Error: cpu_limit\r\n") && t.ends_with("{\"error\":\"cpu_limit\"}"), "{t}");
    let s = stats(&cells);
    // the unknown host and api never went to the manager
    assert_eq!((s.no_app, s.to_cells, s.from_cells), (2, 2, 2));
    assert_eq!(cells.borrow().mgr.seen, ["ghost", "busy"]);
}

#[test]
fn large_bodies_in_and_out() {
    let (mut w, cells) = world(CAP, cfg());
    // more than the edge takes: refused by the length it names, before the body is read
    let over = vec![7u8; http::BODY_MAX + 1];
    let big = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &over)]);
    // what fits one ring message goes there and comes back whole (the component echoes it)
    let fit: Vec<u8> = (0..900u64 << 10).map(|i| (i * 7919 % 251) as u8).collect();
    let echo = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &fit)]);
    w.run_until(120_000, |w| done(w, big, 1) && done(w, echo, 1));
    assert!(w.text(big).starts_with("HTTP/1.1 413 "), "{}", &w.text(big)[..200.min(w.text(big).len())]);
    let got = &w.clients[echo].tls.as_ref().unwrap().plain_in;
    let at = got.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    assert!(got.starts_with(b"HTTP/1.1 201 "));
    assert!(got[..at].windows(22).any(|x| x == b"content-length: 921600"));
    assert!(got[at..] == fit[..], "the body came back intact");
    let s = stats(&cells);
    assert_eq!((s.too_big, s.to_cells, s.from_cells, s.parts_out, s.parts_in), (0, 1, 1, 0, 0), "one message each way, as before");
}

/// Large body in parts: a body that does not fit one ring message goes to the manager in parts and its
/// answer comes back in parts; the client sees one request and one answer.
#[test]
fn bodies_larger_than_a_ring_message_go_in_parts() {
    let (mut w, cells) = world(CAP, cfg());
    // the edge's whole 1 MiB: with its heads it is over one message
    let mib: Vec<u8> = (0..http::BODY_MAX as u64).map(|i| (i * 7919 % 251) as u8).collect();
    let echo = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &mib)]);
    // an answer of 5 MiB
    let down = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    // and small ones go on meanwhile
    let small = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
    w.run_until(400_000, |w| done(w, echo, 1) && done(w, down, 1) && done(w, small, 1));
    let body_of = |w: &World, i: usize| {
        let got = &w.clients[i].tls.as_ref().unwrap().plain_in;
        let at = got.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
        (String::from_utf8_lossy(&got[..at]).into_owned(), got[at..].to_vec())
    };
    let (head, body) = body_of(&w, echo);
    assert!(head.starts_with("HTTP/1.1 201 ") && head.contains("content-length: 1048576"), "{head}");
    assert!(body == mib, "the request's body reached the app and came back intact");
    let (head, body) = body_of(&w, down);
    assert!(head.starts_with("HTTP/1.1 200 ") && head.contains(&format!("content-length: {BIG}")), "{head}");
    assert!(body == big_body(), "5 MiB came back intact");
    assert!(w.text(small).starts_with("HTTP/1.1 200 OK\r\n"));
    let s = stats(&cells);
    assert_eq!((s.to_cells, s.from_cells, s.parts_out, s.parts_in, s.bad_msgs, s.stale, s.big_full), (3, 3, 1, 2, 0, 0, 0));
    assert_eq!(cells.borrow().mgr.parts, (1, 2, 0));
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// The room for large bodies is bounded: past it a large request is 503 at once and a large
/// answer whose first part has no room is refused — the manager is told to stop — while small
/// ones are served.
#[test]
fn large_bodies_over_the_edges_room_are_refused() {
    let (mut w, cells) = world(CAP, cfg());
    cells.borrow_mut().link.big_max = PART_MAX - 1;
    let mib = vec![1u8; 1 << 20];
    let up = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &mib)]);
    let down = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    let small = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
    w.run_until(120_000, |w| done(w, up, 1) && done(w, down, 1) && done(w, small, 1));
    assert!(w.text(up).starts_with("HTTP/1.1 503 "), "{}", &w.text(up)[..100]);
    assert!(w.text(down).starts_with("HTTP/1.1 503 "), "{}", &w.text(down)[..100]);
    assert!(w.text(small).starts_with("HTTP/1.1 200 OK\r\n"));
    let s = stats(&cells);
    assert_eq!((s.big_full, s.parts_out, s.parts_in, s.bad_msgs), (2, 0, 0, 0));
    assert_eq!(cells.borrow().mgr.parts, (0, 1, 1), "the answer was started and stopped");
}

/// Streamed answer in parts: an answer in parts goes to its client as its parts come, in a room of 1 MiB for a
/// 5 MiB answer — the edge never holds more of it than the room, asks for each next part as
/// the client takes the ones before, and the answer comes whole; the head is out long before the
/// last part comes.
#[test]
fn a_large_answer_goes_out_as_its_parts_come_within_the_room() {
    let (mut w, cells) = world(CAP, cfg());
    cells.borrow_mut().link.big_max = 1 << 20;
    w.rtt_us = 20_000;
    (w.client_buf, w.client_polls) = (4 << 20, 64);
    let down = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    let most = std::cell::Cell::new(0usize);
    let head_at = std::cell::Cell::new(None);
    w.run_until(120_000, |w| {
        most.set(most.get().max(w.edge.reading() + w.edge.held + w.edge.out_backlog()));
        if head_at.get().is_none() && w.clients[down].tls.as_ref().unwrap().plain_in.starts_with(b"HTTP/1.1 200 ") {
            head_at.set(Some(cells.borrow().mgr.sending.len()));
        }
        done(w, down, 1)
    });
    let (head, body) = body_of(&w, down);
    assert!(head.starts_with("HTTP/1.1 200 ") && head.contains(&format!("content-length: {BIG}")), "{head}");
    assert!(body == big_body(), "5 MiB came intact");
    assert!(most.get() <= 1 << 20, "the edge held at most its room: {}", most.get());
    assert_eq!(head_at.get(), Some(1), "the head reached the client while the manager still had parts to send");
    let s = stats(&cells);
    assert_eq!((s.streamed, s.parts_in, s.from_cells, s.big_full, s.bad_msgs, s.cut), (1, 1, 1, 0, 0, 0));
    assert_eq!((w.edge.stats.streamed, cells.borrow().link.in_flight()), (1, 0));
    assert_eq!(cells.borrow().mgr.parts, (0, 1, 0));
    assert_eq!(w.edge.out_backlog(), 0);
}

/// Parts that make no answer: the edge lives, the manager is told to stop. The answer's head is
/// out with its first part (written as it comes): a part that does not follow cuts the
/// connection — the client sees the body end short of its length (or a reset), as from any proxy
/// whose upstream broke off. A first part too short for the head is gathered whole as before.
#[test]
fn hostile_parts_get_502() {
    let (mut w, cells) = world(CAP, cfg());
    {
        let mut c = cells.borrow_mut();
        c.mgr.gap = true;
        // parts and words for requests nobody made
        assert!(c.mgr.tx.put(&spark_bmsg::part(99, 1000, 0, 10), &[&[0u8; 10]]).unwrap());
        assert!(c.mgr.tx.put(&spark_bmsg::part(98, 1000, 500, 10), &[&[0u8; 10]]).unwrap());
        assert!(c.mgr.tx.put(&spark_bmsg::part_abort(97), &[]).unwrap());
        assert!(c.mgr.tx.put(&spark_bmsg::more(96, 5, false), &[]).unwrap());
        assert!(c.mgr.tx.put(&spark_bmsg::more(95, 0, true), &[]).unwrap());
    }
    let down = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    let h = w.clients[down].h;
    w.run_until(60_000, |w| w.edge.stats.cut == 1 && !w.sockets.get::<smoltcp::socket::tcp::Socket>(h).is_open());
    // (here the bad part came in the same round as the first: the connection is reset before
    // anything of the answer was written — or, later, after some of it)
    let (head, body) = body_of(&w, down);
    assert!(head.is_empty() || head.starts_with("HTTP/1.1 200 ") && head.contains(&format!("content-length: {BIG}")), "{head}");
    assert!(body.len() < BIG && body[..] == big_body()[..body.len()], "the body ends short: {}", body.len());
    assert!(!done(&w, down, 1));
    cells.borrow_mut().mgr.gap = false;
    let ok = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    w.run_until(400_000, |w| done(w, ok, 1));
    assert!(w.text(ok).starts_with("HTTP/1.1 200 "));
    let s = stats(&cells);
    assert!(!s.broken);
    assert_eq!((s.bad_msgs, s.parts_in, s.cut, s.streamed), (1, 1, 1, 2));
    // a first part too short for the answer's head: gathered whole as before, then answered
    cells.borrow_mut().mgr.short_first = true;
    let short = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
    w.run_until(400_000, |w| done(w, short, 1));
    let (head, body) = body_of(&w, short);
    assert!(head.starts_with("HTTP/1.1 200 ") && body == big_body(), "{head}");
    let s = stats(&cells);
    assert_eq!((s.bad_msgs, s.streamed, s.parts_in), (1, 2, 2));
}

#[test]
fn a_full_ring_gets_503_at_once() {
    // a small ring and a manager that does not read: the first request fits, the next does not
    let (mut w, cells) = world(4096, cfg());
    cells.borrow_mut().mgr.stalled = true;
    let a = w.tls_client("mod.spark.test", vec![post("mod.spark.test", "/", &[1u8; 2000])]);
    w.run_until(20_000, |_| stats(&cells).to_cells == 1);
    let b = w.tls_client("mod.spark.test", vec![post("mod.spark.test", "/", &[1u8; 2000])]);
    w.run_until(20_000, |w| done(w, b, 1));
    assert!(w.text(b).starts_with("HTTP/1.1 503 Service Unavailable\r\nX-Uno-Spark-Error: unavailable\r\n"), "{}", w.text(b));
    assert_eq!(stats(&cells).cells_full, 1);
    // the manager reads again: the first one is answered
    cells.borrow_mut().mgr.stalled = false;
    w.run_until(20_000, |w| done(w, a, 1));
    assert!(w.text(a).starts_with("HTTP/1.1 200 OK\r\n"));
}

#[test]
fn a_late_answer_is_dropped_after_the_504() {
    let mut c = cfg();
    c.answer_ms = 500;
    let (mut w, cells) = world(CAP, c);
    cells.borrow_mut().mgr.delay = 2_000; // rounds, one per ms
    let i = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
    w.run_until(20_000, |w| done(w, i, 1));
    assert!(w.text(i).starts_with("HTTP/1.1 504 "), "{}", w.text(i));
    w.run_until(20_000, |_| stats(&cells).from_cells == 1);
    let s = stats(&cells);
    assert_eq!((s.stale, s.bad_msgs), (1, 0));
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

#[test]
fn a_hostile_manager_cannot_hurt_the_edge() {
    let (mut w, cells) = world(CAP, cfg());
    {
        let mut c = cells.borrow_mut();
        // garbage of every kind before any request: wrong kind, request 0, unknown requests,
        // lengths that do not add up
        let mut h = MsgHdr::new(K_EDGE_INVOKE, 3);
        h.inv = 1;
        assert!(c.mgr.tx.put(&h, &[b"abc"]).unwrap());
        let mut h = MsgHdr::new(K_EDGE_DONE, 0);
        assert!(c.mgr.tx.put(&h, &[]).unwrap());
        h.inv = 77;
        h.c = 5;
        assert!(c.mgr.tx.put(&h, &[b"ab"]).unwrap());
        h.c = 0;
        assert!(c.mgr.tx.put(&h, &[b"\xff\xff"]).unwrap());
    }
    let i = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
    w.run_until(20_000, |w| done(w, i, 1));
    assert!(w.text(i).starts_with("HTTP/1.1 200 OK\r\n"), "{}", w.text(i));
    let s = stats(&cells);
    assert_eq!((s.bad_msgs, s.stale, s.broken), (3, 1, false));
}

#[test]
fn a_broken_ring_turns_the_link_off() {
    let cap = 4096;
    let (eg_in, eg_out) = (region(cap), region(cap));
    let link = unsafe { Link::new(eg_in, eg_out, cap, DOMAIN, 60_000) };
    let mgr = Manager { rx: unsafe { Reader::new(eg_in, cap) }, tx: unsafe { Writer::new(eg_out, cap) }, delay: 0, queue: vec![], stalled: true, seen: vec![], gather: BTreeMap::new(), sending: BTreeMap::new(), parts: (0, 0, 0), gap: false, aborted: 0, checks: vec![], pass: true, owed: vec![], short_first: false, opens: BTreeMap::new(), open_words: (0, 0, 0) };
    let cells = Rc::new(RefCell::new(Cells { link, mgr }));
    let mut w = World::new(cfg());
    let c = cells.clone();
    w.serve = Box::new(move |edge: &mut Edge| {
        let mut c = c.borrow_mut();
        let reqs = edge.take_requests();
        c.link.send(edge, reqs);
        c.link.receive(edge);
    });
    // the manager says it has read more of the edge's ring than the edge ever wrote
    unsafe { *(eg_in.add(64) as *mut u64) = 1 << 40 };
    let i = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/"), get("mod.spark.test", "/2")]);
    w.run_until(20_000, |w| done(w, i, 2));
    assert!(stats(&cells).broken);
    let t = w.text(i);
    assert!(t.contains("HTTP/1.1 503 ") && !t.contains("HTTP/1.1 200 "), "{t}");
}

fn body_of(w: &World, i: usize) -> (String, Vec<u8>) {
    let got = &w.clients[i].tls.as_ref().unwrap().plain_in;
    let at = got.windows(4).position(|x| x == b"\r\n\r\n").map_or(got.len(), |p| p + 4);
    (String::from_utf8_lossy(&got[..at]).into_owned(), got[at..].to_vec())
}

fn pattern(n: usize, seed: u64) -> Vec<u8> {
    (0..n as u64).map(|i| ((i * 7919 + seed * 131) % 251) as u8).collect()
}

/// Plan `body_max` (10 MiB) at the entry: exactly that reaches the app and comes
/// back intact; one byte more is 413 by the length the request names, before its body is read.
#[test]
fn a_10_mib_upload_reaches_the_app_and_10_mib_plus_1_is_413() {
    assert_eq!(http::BODY_MAX, 10 << 20);
    let (mut w, cells) = world(CAP, cfg());
    let ten = pattern(http::BODY_MAX, 1);
    let up = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &ten)]);
    let over = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &vec![0u8; http::BODY_MAX + 1])]);
    w.run_until(400_000, |w| done(w, up, 1) && done(w, over, 1));
    let (head, body) = body_of(&w, up);
    assert!(head.starts_with("HTTP/1.1 201 ") && head.contains("content-length: 10485760"), "{head}");
    assert!(body == ten, "10 MiB reached the app and came back intact");
    let (head, _) = body_of(&w, over);
    assert!(head.starts_with("HTTP/1.1 413 "), "{head}");
    let s = stats(&cells);
    assert_eq!((s.to_cells, s.from_cells, s.parts_out, s.parts_in, s.bad_msgs, s.big_full), (1, 1, 1, 1, 0, 0));
    assert_eq!(cells.borrow().mgr.parts, (1, 1, 0));
    assert_eq!((w.edge.reading(), w.edge.held), (0, 0), "the room is back");
    // the upload was asked about by its head (10 MiB + 1 is refused by the edge itself) and let on
    assert_eq!(cells.borrow().mgr.checks, [("comp".to_string(), http::BODY_MAX as u64)]);
    assert_eq!((s.checks, s.early, w.edge.stats.early_refused), (1, 0, 0));
}

/// `body` as a chunked POST in chunks of `n` bytes.
fn post_chunked(host: &str, body: &[u8], n: usize) -> Vec<u8> {
    let mut r = format!("POST / HTTP/1.1\r\nHost: {host}\r\nX-Test: 42\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
    for c in body.chunks(n) {
        r.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        r.extend_from_slice(c);
        r.extend_from_slice(b"\r\n");
    }
    r.extend_from_slice(b"0\r\nx-trailer: dropped\r\n\r\n");
    r
}

/// Chunked request bodies through the manager: 10 MiB in chunks reaches a
/// component whole (in parts, as one by Content-Length), a module gets its body and neither sees
/// `transfer-encoding` or a length (the fake manager checks every request); 10 MiB + 1 is 413 by
/// the edge itself. Past 16 KiB the head is asked about with the length known so far: a chunk
/// that names more than the app's plan is refused then (413), as is a host with no app (404);
/// a plan's bound reached chunk by chunk is the manager's 413 once the body is in.
#[test]
fn chunked_bodies_through_the_manager() {
    let (mut w, cells) = world(CAP, cfg());
    let ten = pattern(http::BODY_MAX, 9);
    let up = w.tls_client("comp.spark.test", vec![post_chunked("comp.spark.test", &ten, 100_000)]);
    let mut over = post_chunked("comp.spark.test", &ten, 100_000);
    let tail = b"0\r\nx-trailer: dropped\r\n\r\n".len();
    over.truncate(over.len() - tail);
    over.extend_from_slice(b"1\r\nx\r\n0\r\n\r\n");
    let over = w.tls_client("comp.spark.test", vec![over]);
    let small = w.tls_client("mod.spark.test", vec![post_chunked("mod.spark.test", b"hello world", 3)]);
    w.run_until(400_000, |w| done(w, up, 1) && done(w, over, 1) && done(w, small, 1));
    let (head, body) = body_of(&w, up);
    assert!(head.starts_with("HTTP/1.1 201 ") && head.contains("content-length: 10485760"), "{head}");
    assert!(body == ten, "10 MiB in chunks reached the app and came back intact");
    let (head, _) = body_of(&w, over);
    assert!(head.starts_with("HTTP/1.1 413 ") && head.contains("application/json"), "{head}");
    let t = w.text(small);
    assert!(t.contains("module POST https://mod.spark.test/ x-test=42 body=11"), "{t}");
    assert_eq!(w.edge.stats.chunked, 2);
    // asked about once each past 16 KiB, with the length so far and its chunk's
    assert_eq!(cells.borrow().mgr.checks, [("comp".to_string(), 100_000), ("comp".to_string(), 100_000)]);

    // past 16 KiB, a chunk naming 2 MiB to a plan of 1 MiB: 413 by the check, the rest unread;
    // a host with no app: 404 at once; 64 KiB chunks over the plan: the manager's 413 at the end
    let mut named = format!("POST / HTTP/1.1\r\nHost: small.spark.test\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", 2 << 20).into_bytes();
    named.extend(vec![1u8; 1 << 20]);
    let named = w.tls_client("small.spark.test", vec![named]);
    let ghost = w.tls_client("ghost.spark.test", vec![post_chunked("ghost.spark.test", &pattern(1 << 20, 1), 64 << 10)]);
    let steps = w.tls_client("small.spark.test", vec![post_chunked("small.spark.test", &pattern(SMALL_PLAN + 1, 2), 64 << 10)]);
    w.run_until(200_000, |w| done(w, named, 1) && done(w, ghost, 1) && done(w, steps, 1));
    let t = w.text(named);
    assert!(t.starts_with("HTTP/1.1 413 ") && t.contains("too_large"), "{t}");
    let t = w.text(ghost);
    assert!(t.starts_with("HTTP/1.1 404 ") && t.contains("not_found"), "{t}");
    let t = w.text(steps);
    assert!(t.starts_with("HTTP/1.1 413 ") && t.contains("too_large"), "{t}");
    let s = stats(&cells);
    assert_eq!((s.early, w.edge.stats.early_refused), (2, 2));
    let mut later = cells.borrow().mgr.checks[2..].to_vec();
    later.sort();
    assert_eq!(later, [("ghost".to_string(), 64 << 10), ("small".to_string(), 64 << 10), ("small".to_string(), 2 << 20)]);
    w.run_until(20_000, |w| w.edge.reading() == 0 && w.edge.held == 0);
    assert_eq!(stats(&cells).bad_msgs, 0);
}

/// The head of a request with a large body, and nothing of the body sent: a refusal the request
/// would get after its upload comes now, by the head — over the app's plan (413 `too_large`), no
/// such app (404 from the manager), a host that names no app (404 at the edge, the manager not
/// asked) — and the connection is closed, nothing of the body read. Within the plan the request
/// waits for its body as before and is served once it is in; a small body is never asked about.
#[test]
fn a_large_body_is_refused_by_its_head_before_it_is_read() {
    let (mut w, cells) = world(CAP, cfg());
    let head = |host: &str, n: usize| format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {n}\r\n\r\n").into_bytes();
    let over = w.tls_client("small.spark.test", vec![head("small.spark.test", 2 << 20)]);
    let ghost = w.tls_client("ghost.spark.test", vec![head("ghost.spark.test", 2 << 20)]);
    let api = w.tls_client("api.spark.test", vec![head("api.spark.test", 2 << 20)]);
    let t0 = w.t_us;
    w.run_until(20_000, |w| [over, ghost, api].iter().all(|&i| done(w, i, 1)));
    assert!(w.t_us - t0 < 2_000_000, "refused by the head, in {} ms", (w.t_us - t0) / 1000);
    let t = w.text(over);
    assert!(t.starts_with("HTTP/1.1 413 Content Too Large\r\nX-Uno-Spark-Error: too_large\r\nContent-Type: application/json\r\n"), "{t}");
    assert!(t.contains("connection: close\r\n") && t.ends_with("\r\n\r\n{\"error\":\"too_large\"}"), "{t}");
    for i in [ghost, api] {
        let t = w.text(i);
        assert!(t.starts_with("HTTP/1.1 404 Not Found\r\nX-Uno-Spark-Error: not_found\r\n") && t.ends_with("{\"error\":\"not_found\"}"), "{t}");
    }
    let s = stats(&cells);
    assert_eq!((s.checks, s.early, w.edge.stats.early_refused, s.to_cells), (2, 3, 3, 0));
    assert_eq!(cells.borrow().mgr.checks, [("small".to_string(), 2 << 20), ("ghost".to_string(), 2 << 20)]);
    assert!(cells.borrow().mgr.seen.is_empty(), "no request reached the manager");
    assert_eq!(w.edge.reading(), 0, "the room the bodies took is back");
    // the edge closes each of them: nothing of them stays
    w.run_until(20_000, |w| w.edge.stats.closed >= 3);
    assert_eq!(w.edge.buffered(), 0);

    // within the plan: asked about, not refused, served once the body is in; a body of 16 KiB
    // (the edge's `BODY_FREE`) is not asked about; a body over the plan sent whole gets the same
    // 413 (from the request, if the check came too late — here from the check)
    let ok = pattern(SMALL_PLAN, 5);
    let fits = w.tls_client("small.spark.test", vec![post("small.spark.test", "/", &ok), post("small.spark.test", "/", &[7u8; 16 << 10])]);
    w.run_until(200_000, |w| done(w, fits, 2));
    let t = w.text(fits);
    assert_eq!(t.matches("HTTP/1.1 201 ").count(), 2, "{}", &t[..200]);
    let s = stats(&cells);
    assert_eq!((s.checks, s.early, s.to_cells, s.from_cells), (3, 3, 2, 2));
    assert_eq!(cells.borrow().mgr.checks.last(), Some(&("small".to_string(), SMALL_PLAN as u64)));
    assert_eq!(cells.borrow().mgr.seen, ["small", "small"]);
}

/// Uploads read at once share one budget (`BIG_MAX`, 64 MiB): eight uploads of 10 MiB at once —
/// six are read at once, the other two wait for room (their bodies unread) and come in as the
/// first ones are taken; all eight come through intact, none gets 503, small requests are served
/// meanwhile, the room the large bodies take never goes over the budget, and every large receive
/// buffer is back at the end. The edge's heap on the host (every allocation it makes, counted)
/// stays well below the PD's heap.
#[test]
fn concurrent_large_uploads_stay_within_the_edges_budget_and_heap() {
    // the edge's whole budget: no app's share (`big_app_max`) — all eight go to one app
    let mut c = cfg();
    c.big_app_max = 0;
    let (mut w, cells) = world(CAP, c);
    let base = heap().0;
    let bodies: Vec<Vec<u8>> = (0..8).map(|k| pattern(http::BODY_MAX, k)).collect();
    let ups: Vec<usize> = bodies.iter().map(|b| w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", b)])).collect();
    let small: Vec<usize> = (0..20).map(|_| w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/"), post("mod.spark.test", "/s", &[5u8; 4000])])).collect();
    let most = std::cell::Cell::new(0usize);
    let lent = std::cell::Cell::new(0usize);
    w.run_until(600_000, |w| {
        most.set(most.get().max(w.edge.reading() + w.edge.held + w.edge.out_backlog()));
        lent.set(lent.get().max(w.edge.windows_lent().0));
        ups.iter().all(|&i| done(w, i, 1)) && small.iter().all(|&i| done(w, i, 2))
    });
    for (k, &i) in ups.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 201 ") && body == bodies[k], "upload {k}: {head}");
    }
    for &i in &small {
        assert_eq!(w.text(i).matches("HTTP/1.1 200 OK\r\n").count(), 2);
    }
    let peak = heap().1;
    let st = w.edge.stats;
    eprintln!(
        "edge heap (host, dlmalloc in the PD's heap): {} KiB after start, peak {} KiB live, region used {} KiB, with 8 uploads of 10 MiB and 20 small clients; large bodies at most {} KiB (budget {} KiB); waited for room {}, large windows lent {} (at most {} at once)",
        base >> 10,
        peak >> 10,
        brk() >> 10,
        most.get() >> 10,
        spark_edge_core::edge::BIG_MAX >> 10,
        st.parked,
        st.windows,
        lent.get()
    );
    assert_eq!(st.body_busy, 0, "nobody got 503");
    assert!(st.parked >= 2, "six fit 64 MiB, the later ones waited: {st:?}");
    assert!(st.windows >= 8 && lent.get() <= spark_edge_core::edge::WIN_BUFS, "{st:?}");
    assert!(most.get() <= spark_edge_core::edge::BIG_MAX, "{}", most.get());
    assert!(peak < 100 << 20, "the edge's heap peak {peak} leaves room in the PD's heap");
    let s = stats(&cells);
    assert_eq!((s.parts_out, s.big_full, s.bad_msgs, s.passed), (8, 0, 0, 8));
    assert_eq!((w.edge.reading(), w.edge.held), (0, 0));
    assert_eq!(w.edge.windows_lent().0, 0, "every large buffer is back");
}

/// A request waiting for room waits in line and is let in when room comes back (first come first
/// served); one that waits longer than `park_ms` gets 503 with Retry-After, its body unread.
#[test]
fn a_large_request_waits_for_room_then_gets_it_or_503() {
    let mut c = cfg();
    c.big_max = 12 << 20; // room for one upload of 10 MiB
    c.park_ms = 3_000;
    let (mut w, cells) = world(CAP, c);
    // one that sends 3 MiB of its 10 MiB and then nothing: it holds the room
    let mut half = post("comp.spark.test", "/", &pattern(http::BODY_MAX, 3));
    half.truncate(half.len() - (7 << 20));
    let a = w.tls_client("comp.spark.test", vec![half.clone()]);
    w.run_until(100_000, |w| w.edge.reading() == http::BODY_MAX);
    let ten = pattern(http::BODY_MAX, 4);
    let b = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &ten)]);
    w.run_until(10_000, |w| w.edge.stats.parked == 1);
    // b waits; a goes after a second: b is let in and comes through
    for _ in 0..1_000 {
        w.step();
    }
    assert!(!done(&w, b, 1));
    let h = w.clients[a].h;
    w.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h).abort();
    w.run_until(200_000, |w| done(w, b, 1));
    let (head, body) = body_of(&w, b);
    assert!(head.starts_with("HTTP/1.1 201 ") && body == ten, "{head}");
    assert_eq!(w.edge.stats.body_busy, 0);
    // again one holds the room; the next waits 3 s and gets 503
    let a2 = w.tls_client("comp.spark.test", vec![half]);
    w.run_until(100_000, |w| w.edge.reading() == http::BODY_MAX);
    let c2 = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &ten)]);
    let t0 = w.t_us;
    w.run_until(20_000, |w| done(w, c2, 1));
    let waited = (w.t_us - t0) / 1000;
    let (head, _) = body_of(&w, c2);
    assert!(head.starts_with("HTTP/1.1 503 ") && head.contains("Retry-After: 1") && head.contains("unavailable"), "{head}");
    assert!((3_000..5_000).contains(&waited), "503 after the wait: {waited} ms");
    assert_eq!((w.edge.stats.parked, w.edge.stats.body_busy), (2, 1));
    let h = w.clients[a2].h;
    w.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h).abort();
    w.run_until(10_000, |w| w.edge.reading() == 0);
    assert_eq!(stats(&cells).bad_msgs, 0);
}

/// Window scaling and the large receive window, at 50 ms of round trip: the edge
/// announces a window scale in its SYN-ACK, a connection reading a large body gets a window of
/// `WIN_BUF` (512 KiB), and an upload goes many times faster than with the 8 KiB window every
/// socket has (the edge before: `win_bufs` 0, no scale announced). Small requests get neither.
/// (Time: from the client's first byte to the whole request at the edge; the client sends as
/// fast as its window lets it, no slow start.)
#[test]
fn a_large_body_gets_a_large_window_and_uploads_fast() {
    const RTT: u64 = 50_000;
    let up = |win_bufs: usize, n: usize| {
        let mut c = cfg();
        c.win_bufs = win_bufs;
        let (mut w, cells) = world(CAP, c);
        w.rtt_us = RTT;
        (w.client_buf, w.client_polls) = (2 << 20, 64);
        // a small request first: no large window, no 100
        let s = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
        w.run_until(20_000, |w| done(w, s, 1));
        let small_win = w.edge_win_max;
        let small_text = w.text(s);
        assert_eq!(w.edge.stats.windows, 0);
        let body = pattern(n, 9);
        let i = w.tls_client("mod.spark.test", vec![post("mod.spark.test", "/", &body)]);
        let t0 = w.t_us;
        // the upload is in when the edge has the whole request (the answer is small)
        w.run_until(600_000, |w| w.edge.stats.requests == 2);
        let ms = (w.t_us - t0) / 1000;
        w.run_until(60_000, |w| done(w, i, 1));
        let text = w.text(i);
        assert!(text.starts_with("HTTP/1.1 200 ") && text.ends_with(&format!("body={n}")), "{}", &text[..100]);
        assert_eq!(stats(&cells).bad_msgs, 0);
        (ms, w.edge_scale, w.scaled_syn_acks, small_win, w.edge_win_max, w.edge.stats.windows, w.edge.windows_lent().0, small_text)
    };
    let (old_ms, old_scale, old_scaled, _, old_win, old_lent, _, old_small) = up(0, 2 << 20);
    let (new_ms, new_scale, new_scaled, small_win, new_win, new_lent, back, new_small) = up(spark_edge_core::edge::WIN_BUFS, 2 << 20);
    let (ten_ms, ..) = up(spark_edge_core::edge::WIN_BUFS, http::BODY_MAX);
    eprintln!(
        "upload at {} ms RTT (host, simulated time): 2 MiB with 8 KiB windows {old_ms} ms, with a 512 KiB window {new_ms} ms; 10 MiB {ten_ms} ms; window scale announced {new_scale:?} (before {old_scale:?}), largest window {} KiB (before {} KiB)",
        RTT / 1000,
        new_win >> 10,
        old_win >> 10
    );
    assert_eq!((old_scale, old_scaled, old_lent), (Some(0), 2, 0), "the edge before: scale 0 (smoltcp's for 8 KiB)");
    assert_eq!(new_scale, Some(4), "a scale for 512 KiB");
    assert_eq!(new_scaled, 2, "every SYN-ACK carries it");
    assert!(old_win <= 8 << 10 && small_win <= 8 << 10, "{old_win} {small_win}");
    assert!(new_win >= 500 << 10, "the large window was announced: {new_win}");
    assert_eq!((new_lent, back), (1, 0), "lent once, back once the body was in");
    assert!(new_ms * 10 < old_ms, "{new_ms} ms vs {old_ms} ms");
    assert!(ten_ms < 2_000, "10 MiB at 50 ms RTT in {ten_ms} ms");
    // the small request's answer: byte for byte the same either way
    assert_eq!(old_small, new_small);
}

/// More uploads than large buffers: they take turns in the order their heads came, every one
/// gets a large window in the end and comes through, and the buffers are all back.
#[test]
fn more_uploads_than_large_buffers_take_turns() {
    let mut c = cfg();
    c.win_bufs = 2;
    let (mut w, cells) = world(CAP, c);
    w.rtt_us = 20_000;
    w.client_buf = 1 << 20;
    let bodies: Vec<Vec<u8>> = (0..5).map(|k| pattern(3 << 20, 30 + k)).collect();
    let ups: Vec<usize> = bodies.iter().map(|b| w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", b)])).collect();
    let lent = std::cell::Cell::new(0usize);
    w.run_until(600_000, |w| {
        lent.set(lent.get().max(w.edge.windows_lent().0));
        ups.iter().all(|&i| done(w, i, 1))
    });
    for (k, &i) in ups.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 201 ") && body == bodies[k], "upload {k}: {head}");
    }
    let st = w.edge.stats;
    assert_eq!(lent.get(), 2);
    assert!(st.windows >= 5, "each got one in turn: {st:?}");
    assert_eq!(w.edge.windows_lent().0, 0);
    assert_eq!(stats(&cells).bad_msgs, 0);
}

/// `Expect: 100-continue`: `100 Continue` comes once the head passed (the manager's
/// word, at once), then the body, then the answer; a head refused (over the plan, no such app)
/// gets its refusal and no 100, and its body is never sent. A manager that says nothing on a
/// head that passes (the one before) costs `check_ms`. A small body gets its 100 at once.
#[test]
fn expect_100_continue() {
    let (mut w, cells) = world(CAP, cfg());
    let head = |host: &str, n: usize| format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {n}\r\nExpect: 100-continue\r\n\r\n").into_bytes();
    let two = pattern(2 << 20, 11);
    let t0 = w.t_us;
    let ok = w.expect_client("comp.spark.test", head("comp.spark.test", two.len()), two.clone());
    let over = w.expect_client("small.spark.test", head("small.spark.test", 2 << 20), vec![1u8; 2 << 20]);
    let ghost = w.expect_client("ghost.spark.test", head("ghost.spark.test", 2 << 20), vec![1u8; 2 << 20]);
    let tiny = w.expect_client("mod.spark.test", head("mod.spark.test", 5), b"hello".to_vec());
    w.run_until(200_000, |w| [ok, over, ghost, tiny].iter().all(|&i| done(w, i, 1)));
    let t = w.text(ok);
    assert!(t.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n"), "{}", &t[..120]);
    assert!(body_of_final(&w, ok) == two, "the body came after the 100, intact");
    let cont = (w.clients[ok].continued_us.unwrap() - t0) / 1000;
    assert!(cont < 100, "the 100 came by the manager's word, in {cont} ms");
    let t = w.text(over);
    assert!(t.starts_with("HTTP/1.1 413 ") && !t.contains("100 Continue"), "{t}");
    let t = w.text(ghost);
    assert!(t.starts_with("HTTP/1.1 404 ") && !t.contains("100 Continue"), "{t}");
    assert!(w.clients[over].held.is_none() && w.clients[over].continued_us.is_none(), "the refused body was never sent");
    let t = w.text(tiny);
    assert!(t.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n") && t.contains("body=5"), "{t}");
    assert_eq!(w.edge.stats.continues, 2);
    assert_eq!(stats(&cells).passed, 1);

    // the manager before: no word on a head that passes — the 100 comes after `check_ms`
    cells.borrow_mut().mgr.pass = false;
    let t0 = w.t_us;
    let late = w.expect_client("comp.spark.test", head("comp.spark.test", two.len()), two.clone());
    w.run_until(200_000, |w| done(w, late, 1));
    let cont = (w.clients[late].continued_us.unwrap() - t0) / 1000;
    assert!((300..500).contains(&cont), "the 100 after check_ms: {cont} ms");
    assert!(body_of_final(&w, late) == two);
    assert_eq!(w.edge.stats.continues, 3);
}

/// The body of the final answer (after any `100 Continue`).
fn body_of_final(w: &World, i: usize) -> Vec<u8> {
    let got = &w.clients[i].tls.as_ref().unwrap().plain_in;
    let mut at = 0;
    while got[at..].starts_with(b"HTTP/1.1 1") {
        at += got[at..].windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    }
    let p = got[at..].windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    got[at + p..].to_vec()
}

/// A client that goes mid-upload gives its room back at once — while its body is still being
/// read, and when it is already on its way to the manager in parts (the manager is told to stop).
/// The next upload gets the room; nothing of the gone ones stays in the edge.
#[test]
fn a_client_that_goes_mid_upload_frees_its_room() {
    let mut c = cfg();
    c.big_max = 12 << 20; // room for one upload of 10 MiB
    let (mut w, cells) = world(CAP, c);
    // a request of 10 MiB of which the client sends 3 MiB and then goes
    let mut half = post("comp.spark.test", "/", &pattern(http::BODY_MAX, 3));
    half.truncate(half.len() - (7 << 20));
    let a = w.tls_client("comp.spark.test", vec![half]);
    w.run_until(100_000, |w| w.edge.reading() == http::BODY_MAX && w.clients[a].tls.as_ref().unwrap().plain_out.is_empty() && w.clients[a].tls.as_ref().unwrap().out.is_empty());
    let h = w.clients[a].h;
    w.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h).abort();
    w.run_until(10_000, |w| w.edge.reading() == 0);
    // one that is read whole and goes while its parts are on their way to the manager (which
    // has stopped reading its ring)
    let ten = pattern(http::BODY_MAX, 4);
    let b = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &ten)]);
    cells.borrow_mut().mgr.stalled = true;
    w.run_until(100_000, |w| w.edge.held > 0);
    let h = w.clients[b].h;
    w.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h).abort();
    w.run_until(10_000, |w| w.edge.held == 0);
    cells.borrow_mut().mgr.stalled = false;
    w.run_until(10_000, |_| cells.borrow().mgr.aborted == 1);
    // the room is back: the next upload of 10 MiB comes through
    let next = w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", &ten)]);
    w.run_until(400_000, |w| done(w, next, 1));
    let (head, body) = body_of(&w, next);
    assert!(head.starts_with("HTTP/1.1 201 ") && body == ten, "{head}");
    let s = stats(&cells);
    assert_eq!((s.gone, w.edge.stats.body_busy, s.big_full), (1, 0, 0));
    assert_eq!((w.edge.reading(), w.edge.held), (0, 0));
    w.run_until(100_000, |w| w.edge.buffered() < 64 << 10);
}

/// The edge's heap with every connection busy: 200 clients each in the middle of a header block of
/// 15 KiB (the most a connection holds before its head is in) while six uploads of 10 MiB (the
/// budget, 64 MiB, nearly full) go through with their large windows and come back — the worst
/// the budget and the large buffers leave to the rest of the heap.
#[test]
fn the_edges_heap_with_its_connections_full_and_six_uploads() {
    // the worst case held still: the heads are never dropped (`handshake_ms`, 10 s by default,
    // bounds how long they are held, not how much), all six uploads go to one app at once
    let mut c = cfg();
    (c.handshake_ms, c.big_app_max) = (3_600_000, 0);
    let (mut w, cells) = world(CAP, c);
    let base = heap().0;
    let slow: Vec<usize> = (0..200).map(|_| {
        let mut r = b"POST / HTTP/1.1\r\nHost: mod.spark.test\r\nX-Pad: ".to_vec();
        r.resize(15 << 10, b'p');
        w.tls_client("mod.spark.test", vec![r])
    }).collect();
    w.run_until(200_000, |w| w.edge.stats.handshakes >= 200 && w.edge.buffered() >= 200 * (15 << 10));
    let full = heap().0;
    let bodies: Vec<Vec<u8>> = (0..6).map(|k| pattern(http::BODY_MAX, 10 + k)).collect();
    let ups: Vec<usize> = bodies.iter().map(|b| w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", b)])).collect();
    w.run_until(600_000, |w| ups.iter().all(|&i| done(w, i, 1)));
    assert_eq!((w.edge.stats.body_busy, stats(&cells).big_full), (0, 0));
    for (k, &i) in ups.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 201 ") && body == bodies[k], "{head}");
    }
    let peak = heap().1;
    eprintln!(
        "edge heap (host, dlmalloc in the PD's heap): {} KiB after start, {} KiB with 200 connections holding 15 KiB heads, peak {} KiB live with six 10 MiB uploads on top, region used {} KiB",
        base >> 10,
        full >> 10,
        peak >> 10,
        brk() >> 10
    );
    assert!(peak < 112 << 20 && brk() < 120 << 20, "{peak} {}", brk());
    assert_eq!(stats(&cells).bad_msgs, 0);
    assert!(slow.iter().all(|&i| !done(&w, i, 1)));
}

/// Round after round of large bodies both ways: the PD's allocator reuses what was freed — the
/// region the edge has used stops growing after the first rounds (no slow leak to the PD's heap),
/// and once the rounds' connections are gone what is live is back where it was.
#[test]
fn rounds_of_large_bodies_do_not_creep_up_the_edges_heap() {
    let c = cfg();
    let idle_ms = c.idle_ms;
    let (mut w, cells) = world(CAP, c);
    let mut used = vec![];
    let mut live = vec![];
    for round in 0..12u64 {
        let bodies: Vec<Vec<u8>> = (0..2).map(|k| pattern(http::BODY_MAX - (round as usize) * 4099, 20 + round * 2 + k)).collect();
        let ups: Vec<usize> = bodies.iter().map(|b| w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", b)])).collect();
        let down = w.tls_client("big.spark.test", vec![get("big.spark.test", "/")]);
        w.run_until(600_000, |w| ups.iter().all(|&i| done(w, i, 1)) && done(w, down, 1));
        for (k, &i) in ups.iter().enumerate() {
            let (head, body) = body_of(&w, i);
            if head.starts_with("HTTP/1.1 201 ") {
                assert!(body == bodies[k], "round {round} upload {k}");
            } else {
                assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
            }
        }
        used.push(brk() >> 10);
        live.push(heap().0 >> 10);
    }
    // Every round's three connections stay open (keep-alive) until `idle_ms`: ~83 KiB of TLS and
    // socket state each, so what is live grows by ~250 KiB a round (the high-water region took one
    // step of 10 MiB at round 4 — a large body found no free hole big enough — then stayed).
    let accepted = w.edge.stats.accepted;
    for _ in 0..idle_ms + 5_000 {
        w.step();
    }
    let after = heap().0 >> 10;
    eprintln!(
        "edge heap (host, dlmalloc in the PD's heap): region used after each round (KiB): {used:?}; live after each round (KiB): {live:?}; live once the {accepted} connections timed out: {after} KiB"
    );
    // The region against what the edge's bounds allow, not the PD's heap: the large bodies'
    // budget (`big_max`, 64 MiB — the bodies alone, not the region) and the large send and receive
    // buffers made at start (16 + 16 of 512 KiB). On the host this test peaks at ~67 MiB.
    let bound = spark_edge_core::edge::BIG_MAX + (spark_edge_core::edge::SEND_BUFS + spark_edge_core::edge::WIN_BUFS) * spark_edge_core::edge::WIN_BUF;
    assert!(*used.last().unwrap() << 10 < bound, "{used:?} KiB over {} KiB", bound >> 10);
    // The region (dlmalloc never gives it back) may take one step while the keep-alive connections of
    // the rounds pile up — at round 4 or round 9, by the machine's timing (both seen) —
    // but never creep: at most one step over 2 MiB across all rounds; the leak check is `live` below.
    let steps = used.windows(2).filter(|w| w[1] > w[0] + (2 << 10)).count();
    assert!(steps <= 1, "the region keeps growing: {used:?}");
    // No slow leak: with the connections gone nothing of the rounds is left.
    assert_eq!(w.edge.stats.timeouts, accepted, "{:?}", w.edge.stats);
    assert!(after <= live[0], "live {after} KiB after the rounds, {} KiB after the first: {live:?}", live[0]);
    assert_eq!(stats(&cells).bad_msgs, 0);
}

/// One download of `n` bytes from the "big" app at `rtt_us` of round trip, the client's receive
/// window 4 MiB (it announces a window scale, as any modern client): (ms from the request at the
/// edge to the whole answer at the client, bytes per round trip, the edge after it).
fn download(c: spark_edge_core::Config, n: usize, rtt_us: u64) -> (u64, u64, World) {
    let (mut w, cells) = world(CAP, c);
    w.rtt_us = rtt_us;
    (w.client_buf, w.client_polls) = (4 << 20, 64);
    let i = w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{n}"))]);
    w.run_until(60_000, |w| w.edge.stats.requests == 1);
    let t0 = w.t_us;
    w.run_until(900_000, |w| done(w, i, 1));
    let ms = (w.t_us - t0) / 1000;
    let (head, body) = body_of(&w, i);
    assert!(head.starts_with("HTTP/1.1 200 ") && head.contains(&format!("content-length: {n}")), "{head}");
    assert!(body == pattern(n, 7), "{n} bytes came intact");
    assert_eq!(stats(&cells).bad_msgs, 0);
    let per_rtt = n as u64 * rtt_us / 1000 / ms.max(1);
    (ms, per_rtt, w)
}

/// Send window at 50 ms of round trip: an answer over the socket's own 16 KiB send
/// buffer borrows a 512 KiB one (`SEND_BUFS` of them), and a download goes ≈ 512 KiB a round
/// trip instead of ≈ 16 KiB (`send_bufs` 0: the edge's send window as before); the buffer is back
/// once the answer is out. A small answer borrows none. (Time: from the whole request at the
/// edge to the whole answer at the client, whose receive window is 4 MiB — it announces a window
/// scale, as browsers and curl do; nothing on the link limits it but the round trip.)
#[test]
fn a_large_answer_gets_a_large_send_window_and_downloads_fast() {
    const RTT: u64 = 50_000;
    let mut old = cfg();
    old.send_bufs = 0;
    let (old_ms, old_rtt, w) = download(old, 2 << 20, RTT);
    assert_eq!(w.edge.stats.send_windows, 0);
    let (new_ms, new_rtt, mut w) = download(cfg(), 2 << 20, RTT);
    w.run_until(1_000, |w| w.edge.send_windows_lent().0 == 0);
    assert_eq!(w.edge.stats.send_windows, 1, "lent once, back once the answer was out");
    let (ten_ms, ten_rtt, w) = download(cfg(), http::BODY_MAX, RTT);
    assert_eq!(w.edge.stats.streamed, 1, "written as its parts came");
    eprintln!(
        "download at {} ms RTT (host, simulated time): 2 MiB with the 16 KiB send window {old_ms} ms ({} KiB per RTT), with 512 KiB {new_ms} ms ({} KiB per RTT); 10 MiB {ten_ms} ms ({} KiB per RTT)",
        RTT / 1000,
        old_rtt >> 10,
        new_rtt >> 10,
        ten_rtt >> 10
    );
    assert!(old_rtt <= 17 << 10, "{old_rtt}");
    assert!(new_ms * 10 < old_ms, "{new_ms} ms vs {old_ms} ms");
    // (Reno's slow start from 10 segments takes its first round trips)
    assert!(ten_ms < 1_500 && ten_rtt >= 350 << 10, "10 MiB at 50 ms RTT in {ten_ms} ms");
    // a small answer: no large send buffer
    let (mut w, _) = world(CAP, cfg());
    let s = w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")]);
    w.run_until(20_000, |w| done(w, s, 1));
    assert_eq!(w.edge.stats.send_windows, 0);
}

/// Many downloads of 10 MiB at once (16, as many as large send buffers, and 8 more) with small
/// clients meanwhile: every one comes through intact, none gets 503 (the answers are written as
/// their parts come; their next parts leave room for the first parts of the later ones), the
/// room they take never goes over `BIG_MAX`, the edge's heap stays within the PD's heap, and
/// every large send buffer is back at the end.
#[test]
fn many_large_downloads_at_once_stay_within_the_edges_budget_and_heap() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 20_000;
    (w.client_buf, w.client_polls) = (4 << 20, 64);
    let base = heap().0;
    let n = http::BODY_MAX;
    let downs: Vec<usize> = (0..24).map(|k| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", n - k))])).collect();
    let small: Vec<usize> = (0..20).map(|_| w.tls_client("mod.spark.test", vec![get("mod.spark.test", "/")])).collect();
    let most = std::cell::Cell::new(0usize);
    let lent = std::cell::Cell::new(0usize);
    let t0 = w.t_us;
    w.run_until(900_000, |w| {
        most.set(most.get().max(w.edge.reading() + w.edge.held + w.edge.out_backlog()));
        lent.set(lent.get().max(w.edge.send_windows_lent().0));
        downs.iter().all(|&i| done(w, i, 1)) && small.iter().all(|&i| done(w, i, 1))
    });
    let ms = (w.t_us - t0) / 1000;
    for (k, &i) in downs.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(n - k, 7), "download {k}: {head}");
    }
    for &i in &small {
        assert!(w.text(i).starts_with("HTTP/1.1 200 OK\r\n"));
    }
    let peak = heap().1;
    let st = w.edge.stats;
    let s = stats(&cells);
    eprintln!(
        "edge heap (host, dlmalloc in the PD's heap): {} KiB after start, peak {} KiB live, region used {} KiB, with 24 downloads of 10 MiB at once and 20 small clients ({ms} ms at 20 ms RTT); large bodies at most {} KiB (budget {} KiB); large send buffers lent {} (at most {} at once)",
        base >> 10,
        peak >> 10,
        brk() >> 10,
        most.get() >> 10,
        spark_edge_core::edge::BIG_MAX >> 10,
        st.send_windows,
        lent.get()
    );
    assert_eq!((s.big_full, s.bad_msgs, s.cut, s.streamed, s.parts_in), (0, 0, 0, 24, 24));
    assert!(most.get() <= spark_edge_core::edge::BIG_MAX, "{}", most.get());
    assert!(st.send_windows >= 24 && lent.get() == spark_edge_core::edge::SEND_BUFS, "{st:?}");
    assert!(peak < 104 << 20 && brk() < 112 << 20, "the edge's heap peak {peak} leaves room in the PD's heap ({})", brk());
    // (the last bytes' acknowledgements are still on their way when the client has them all)
    w.run_until(1_000, |w| w.edge.send_windows_lent().0 == 0);
    assert_eq!((cells.borrow().link.in_flight(), w.edge.out_backlog()), (0, 0));
}

/// A client that stops reading in the middle of a large answer (its window shut): it holds the
/// answer and a large send buffer only for `idle_ms` — then it is dropped, the buffer is back and
/// the room its answer took is free; the others go on meanwhile.
#[test]
fn a_client_that_stops_reading_a_large_answer_is_dropped_after_idle_ms() {
    let mut c = cfg();
    c.idle_ms = 2_000;
    let (mut w, cells) = world(CAP, c);
    w.rtt_us = 10_000;
    (w.client_buf, w.client_polls) = (1 << 20, 64);
    let stuck = w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", http::BODY_MAX))]);
    // it reads the head and a little, then nothing
    w.run_until(20_000, |w| w.clients[stuck].tls.as_ref().unwrap().plain_in.len() > 64 << 10);
    w.clients[stuck].paused = true;
    w.run_until(20_000, |w| w.edge.send_windows_lent().0 == 1 && w.edge.out_backlog() > 0);
    let ok = w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", 3 << 20))]);
    let t0 = w.t_us;
    w.run_until(20_000, |w| w.edge.stats.stalled == 1);
    let waited = (w.t_us - t0) / 1000;
    assert!(waited <= 2_500, "dropped after idle_ms: {waited} ms");
    w.run_until(20_000, |w| done(w, ok, 1) && w.edge.send_windows_lent().0 == 0);
    let (head, body) = body_of(&w, ok);
    assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(3 << 20, 7), "{head}");
    assert!(!done(&w, stuck, 1));
    assert_eq!(w.edge.out_backlog(), 0, "nothing of the dropped answer stays");
    let s = stats(&cells);
    assert_eq!((s.bad_msgs, s.big_full), (0, 0));
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// The edge's heap at its worst for downloads: 200 connections at once each downloading 2 MiB
/// (an answer in parts: 200 first parts, then the rest as the room allows; 16 of them with a large
/// send buffer, each connection's TLS records waiting for TCP) and 40 more mid-way through a header
/// block — every answer comes through intact, none 503, within the PD's heap.
#[test]
fn the_edges_heap_with_200_downloads_at_once() {
    // (the 40 heads are held all along: see the test above)
    let mut c = cfg();
    c.handshake_ms = 3_600_000;
    let (mut w, cells) = world(CAP, c);
    w.rtt_us = 20_000;
    (w.client_buf, w.client_polls) = (1 << 20, 64);
    let base = heap().0;
    let slow: Vec<usize> = (0..40).map(|_| {
        let mut r = b"POST / HTTP/1.1\r\nHost: mod.spark.test\r\nX-Pad: ".to_vec();
        r.resize(15 << 10, b'p');
        w.tls_client("mod.spark.test", vec![r])
    }).collect();
    let n = 2 << 20;
    let downs: Vec<usize> = (0..200).map(|k| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", n - k))])).collect();
    let most = std::cell::Cell::new(0usize);
    w.run_until(900_000, |w| {
        most.set(most.get().max(w.edge.reading() + w.edge.held + w.edge.out_backlog()));
        downs.iter().all(|&i| done(w, i, 1))
    });
    for (k, &i) in downs.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(n - k, 7), "download {k}: {head}");
    }
    let peak = heap().1;
    let s = stats(&cells);
    eprintln!(
        "edge heap (host, dlmalloc in the PD's heap): {} KiB after start, peak {} KiB live, region used {} KiB, with 200 downloads of 2 MiB at once and 40 connections holding 15 KiB heads; large bodies at most {} KiB; large send buffers lent {}",
        base >> 10,
        peak >> 10,
        brk() >> 10,
        most.get() >> 10,
        w.edge.stats.send_windows
    );
    assert_eq!((s.big_full, s.bad_msgs, s.cut, s.streamed), (0, 0, 0, 200));
    assert!(most.get() <= spark_edge_core::edge::BIG_MAX, "{}", most.get());
    assert!(peak < 112 << 20 && brk() < 120 << 20, "{peak} {}", brk());
    assert!(slow.iter().all(|&i| !done(&w, i, 1)));
}

/// Send-buffer accounting: an answer whole in one ring message (up to ≈ 1 MiB) takes room in
/// `BIG_MAX` as any large body does. 120 clients that ask for 800 KiB each and read nothing: the
/// edge holds no more of their answers than its room (before: all of them — 120 × 800 KiB ≈ 94 MiB
/// over the room; 256 sockets × ≈ 1 MiB would be twice the PD's 128 MiB heap then, and an allocation
/// that fails panics the PD: every connection of the node gone), those past it get 503 at once,
/// and once the clients read, every 200 is whole.
#[test]
fn large_answers_whole_in_one_message_take_room_too() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 2_000;
    let base = heap().0;
    let (n, k) = (800 << 10, 120);
    let downs: Vec<usize> = (0..k).map(|j| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", n - j))])).collect();
    // each reads nothing once its request is out
    for _ in 0..20_000 {
        w.step();
        for &i in &downs {
            let c = &mut w.clients[i];
            let t = c.tls.as_ref().unwrap();
            if c.got.len() == 1 && t.plain_out.is_empty() && t.out.is_empty() {
                c.paused = true;
            }
        }
        if downs.iter().all(|&i| w.clients[i].paused) {
            break;
        }
    }
    let mut most = 0;
    for _ in 0..2_000 {
        w.step();
        most = most.max(w.edge.reading() + w.edge.held + w.edge.out_backlog());
    }
    let peak = heap().1;
    let s = stats(&cells);
    assert_eq!(s.parts_in, 0, "every answer whole in one message");
    assert!(s.big_full > 0 && most <= spark_edge_core::edge::BIG_MAX, "{s:?} {most}");
    // the room and the connections' own (TLS, a record or two each), nothing more
    assert!(peak - base < spark_edge_core::edge::BIG_MAX + k * (128 << 10), "{} KiB over the start", (peak - base) >> 10);
    for &i in &downs {
        w.clients[i].paused = false;
    }
    w.run_until(60_000, |w| downs.iter().all(|&i| done(w, i, 1)));
    let (mut ok, mut refused) = (0, 0);
    for (j, &i) in downs.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        if head.starts_with("HTTP/1.1 503 ") {
            refused += 1;
        } else {
            assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(n - j, 7), "answer {j}: {head}");
            ok += 1;
        }
    }
    eprintln!(
        "whole answers of 800 KiB to {k} clients that do not read (host): {ok} sent, {refused} got 503; the room taken at most {} KiB of {} KiB; the edge's heap {} KiB over the start at its peak (before: every answer held, ≈ {} KiB over the room)",
        most >> 10,
        spark_edge_core::edge::BIG_MAX >> 10,
        (peak - base) >> 10,
        (k * n - spark_edge_core::edge::BIG_MAX) >> 10
    );
    assert_eq!((ok + refused, refused as u64), (k, s.big_full));
    assert!(ok * n >= spark_edge_core::edge::BIG_MAX * 3 / 4, "the room was used: {ok}");
}

/// Stalled-client eviction: clients that stop reading their 10 MiB answers cannot hold the room the
/// others need. Past half of `BIG_MAX` the next part of an answer is asked for only while its
/// connection holds less than `AHEAD` of it; 12 stalled downloads hold no more than half the room
/// and a few parts each, and 4 downloads that start after them go at full speed (before: 7 of the
/// stalled ones filled the room, the others waited for parts until `idle_ms` dropped them).
#[test]
fn clients_that_stop_reading_cannot_hold_the_room_the_others_need() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 20_000;
    (w.client_buf, w.client_polls) = (1 << 20, 64);
    let n = http::BODY_MAX;
    let stuck: Vec<usize> = (0..12).map(|j| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", n - j))])).collect();
    w.run_until(20_000, |w| w.edge.stats.requests >= 12);
    for &i in &stuck {
        w.clients[i].paused = true;
    }
    for _ in 0..1_000 {
        w.step();
    }
    let held = w.edge.out_backlog();
    let t0 = w.t_us;
    let readers: Vec<usize> = (0..4).map(|j| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", n - 100 - j))])).collect();
    let most = std::cell::Cell::new(0usize);
    w.run_until(20_000, |w| {
        most.set(most.get().max(w.edge.reading() + w.edge.held + w.edge.out_backlog()));
        readers.iter().all(|&i| done(w, i, 1))
    });
    let ms = (w.t_us - t0) / 1000;
    for (j, &i) in readers.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(n - 100 - j, 7), "reader {j}: {head}");
    }
    let s = stats(&cells);
    eprintln!(
        "12 stalled downloads of 10 MiB (host, 20 ms RTT): they hold {} KiB of the edge's {} KiB; 4 downloads of 10 MiB after them {ms} ms; the room taken at most {} KiB",
        held >> 10,
        spark_edge_core::edge::BIG_MAX >> 10,
        most.get() >> 10
    );
    assert!(held <= spark_edge_core::edge::BIG_MAX / 2 + 12 * spark_edge_core::cells::AHEAD, "{held}");
    assert!(ms < 5_000 && w.edge.stats.stalled == 0, "{ms} ms {:?}", w.edge.stats);
    assert_eq!((s.big_full, s.cut), (0, 0));
    assert!(most.get() <= spark_edge_core::edge::BIG_MAX);
}

/// Slow-reader eviction: clients that read their answers at a trickle (32 KB/s, so they never go
/// quiet for `idle_ms`) cannot keep every large send buffer: a holder whose client takes less
/// than `SEND_SLOW` a second gives its buffer to a connection waiting for one — what its socket
/// had not sent goes back to its TLS bytes, so the swap is at once — and gets one again only
/// when nobody else waits. A download that starts while 16 trickle readers hold all the buffers
/// gets one within a couple of seconds (before: never; ≈ 16 KiB a round trip for all of it).
#[test]
fn slow_readers_give_their_large_send_buffers_to_a_fast_one() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 50_000;
    (w.client_buf, w.client_polls) = (256 << 10, 64);
    let slow: Vec<usize> = (0..spark_edge_core::edge::SEND_BUFS).map(|j| w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", http::BODY_MAX - j))])).collect();
    for &i in &slow {
        w.clients[i].rate = 32;
    }
    w.run_until(20_000, |w| w.edge.send_windows_lent().0 == spark_edge_core::edge::SEND_BUFS);
    let t0 = w.t_us;
    let fast = w.tls_client("big.spark.test", vec![get("big.spark.test", &format!("/n/{}", 3 << 20))]);
    w.run_until(30_000, |w| done(w, fast, 1));
    let ms = (w.t_us - t0) / 1000;
    let (head, body) = body_of(&w, fast);
    assert!(head.starts_with("HTTP/1.1 200 ") && body == pattern(3 << 20, 7), "{head}");
    let st = w.edge.stats;
    eprintln!(
        "16 trickle readers (32 KB/s) hold every large send buffer (host, 50 ms RTT): a 3 MiB download after them {ms} ms (16 KiB a round trip: ≈ 9 800 ms); buffers passed on {}, lent {}",
        st.send_passed, st.send_windows
    );
    assert!(st.send_passed >= 1 && ms < 4_000, "{ms} ms {st:?}");
    // the trickle readers go on, none dropped, nothing of theirs lost (their answers are still on
    // their way; the first bytes of each are intact)
    assert_eq!(st.stalled, 0);
    for (j, &i) in slow.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 200 ") && pattern(http::BODY_MAX - j, 7).starts_with(&body), "trickle {j}: {head}");
    }
    assert_eq!(stats(&cells).cut, 0);
}

/// Bodyless statuses: an answer in parts with a status that has no body (204, 304; or to a
/// HEAD) goes as its head alone — the parts that come after it are dropped, not written after a
/// head without `content-length`, where a client on a kept-alive connection would read them as
/// its next answer.
#[test]
fn an_answer_in_parts_with_no_body_status_sends_no_body() {
    let (mut w, cells) = world(CAP, cfg());
    let mut first = get("big.spark.test", "/s204/n/2000000");
    // (kept alive: the next request on the same connection)
    first.splice(first.len() - 2..first.len() - 2, b"Connection: keep-alive\r\n".iter().copied());
    let c = w.tls_client("big.spark.test", vec![first, get("big.spark.test", "/n/100")]);
    w.run_until(20_000, |w| done(w, c, 2));
    let text = w.text(c);
    assert!(text.starts_with("HTTP/1.1 204 "), "{:?}", text.chars().take(300).collect::<String>());
    let second = text.find("\r\n\r\n").map(|p| &text[p + 4..]).unwrap_or("");
    assert!(second.starts_with("HTTP/1.1 200 "), "the next answer right after the 204's head: {:?}", second.chars().take(80).collect::<String>());
    let got = &w.clients[c].tls.as_ref().unwrap().plain_in;
    let p = got.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    let q = got[p..].windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&got[p + q..], &pattern(100, 7)[..], "and nothing else");
    assert_eq!(stats(&cells).cut, 0);
}

/// The heap at the entry's full width (stage B4, docs/NODE_ACCEPTANCE.md: 500 HTTPS clients at
/// once): `n` clients on an edge of `sockets` sockets in the PD's heap for them
/// (`edge::heap_for`), ten new ones a millisecond; each gets its answer through the manager and
/// keeps its connection (keep-alive) — all `n` open at once. Then the most each may hold outside
/// the budget: it asks for 64 KiB it hardly reads (a byte a millisecond: its answer waits in the
/// edge's socket and as TLS bytes for TCP, `tls::OUT_KEEP`) with a header block of 15 KiB behind it
/// that never ends (the most a connection reads while its request waits); and six uploads of
/// 10 MiB go through on top, in what is left of the budget, and come back. The heap live (KiB):
/// after start, with the `n` open and idle, with them holding all that, at the peak; the region
/// used at the end.
fn the_entry_full(sockets: usize, n: usize) -> [usize; 5] {
    use spark_edge_core::edge::heap_for;
    assert!(n + 6 <= sockets);
    pd_heap(heap_for(sockets));
    let mut c = cfg();
    c.set_sockets(sockets);
    // the worst case held still: nothing dropped for being slow or idle, nothing refused for
    // waiting for room, all six uploads to one app
    (c.handshake_ms, c.head_ms, c.idle_ms, c.park_ms, c.min_rate, c.big_app_max) = (3_600_000, 3_600_000, 3_600_000, 3_600_000, 0, 0);
    let (mut w, cells) = world(CAP, c);
    let base = heap().0;
    // (the clients' own receive buffers small: what they do not read stays in the edge)
    w.client_buf = 8 << 10;
    let mut open = Vec::new();
    while open.len() < n {
        for _ in 0..10.min(n - open.len()) {
            let k = open.len();
            open.push(w.tls_client("comp.spark.test", vec![get("comp.spark.test", &format!("/c/{k}"))]));
        }
        w.step();
    }
    w.run_until(60_000, |w| open.iter().all(|&i| done(w, i, 1)));
    w.run_until(1_000, |w| w.edge.stats.active as usize == n);
    for (k, &i) in open.iter().enumerate() {
        let t = w.text(i);
        assert!(t.starts_with("HTTP/1.1 201 ") && t.contains(&format!("x-url: https://comp.spark.test/c/{k}\r\n")), "client {k}: {t}");
    }
    let st = w.edge.stats;
    assert_eq!((st.accepted, st.handshakes, st.tls_fail, st.timeouts), (n as u64, n as u64, 0, 0), "{st:?}");
    // every one open at once: none closed, none waiting for a socket
    assert!(open.iter().all(|&i| w.sockets.get::<smoltcp::socket::tcp::Socket>(w.clients[i].h).state() == smoltcp::socket::tcp::State::Established));
    for _ in 0..100 {
        w.step();
    }
    let idle = heap().0;
    for &i in &open {
        let mut r = get("big.spark.test", "/n/65536");
        r.extend_from_slice(b"POST / HTTP/1.1\r\nHost: comp.spark.test\r\nX-Pad: ");
        r.resize(r.len() + (15 << 10) - 48, b'p');
        w.clients[i].to_send.push(r);
        w.clients[i].rate = 1;
    }
    w.run_until(60_000, |w| w.edge.buffered() >= n * (15 << 10) && cells.borrow().mgr.seen.len() == 2 * n);
    for _ in 0..1_000 {
        w.step();
    }
    let held = heap().0;
    let budget = w.edge.reading() + w.edge.held + w.edge.out_backlog();
    w.client_buf = 64 << 10;
    let bodies: Vec<Vec<u8>> = (0..6).map(|k| pattern(http::BODY_MAX, 20 + k)).collect();
    let ups: Vec<usize> = bodies.iter().map(|b| w.tls_client("comp.spark.test", vec![post("comp.spark.test", "/", b)])).collect();
    w.run_until(900_000, |w| ups.iter().all(|&i| done(w, i, 1)));
    assert_eq!((w.edge.stats.body_busy, stats(&cells).big_full, stats(&cells).bad_msgs), (0, 0, 0));
    for (k, &i) in ups.iter().enumerate() {
        let (head, body) = body_of(&w, i);
        assert!(head.starts_with("HTTP/1.1 201 ") && body == bodies[k], "{head}");
    }
    let st = w.edge.stats;
    assert!(st.active as usize == n + 6 && st.timeouts == 0, "the {n} still open: {st:?}");
    assert!(open.iter().all(|&i| !done(&w, i, 2)));
    let peak = heap().1;
    eprintln!(
        "edge heap (host, {sockets} sockets, dlmalloc in {} MiB): {} KiB after start; {} KiB with {n} connections open at once and idle ({} KiB each); {} KiB with each of them holding an unread 64 KiB answer and a 15 KiB head ({} KiB each; {} KiB of it in the budget); peak {} KiB live with six 10 MiB uploads on top; region used {} KiB",
        cap() >> 20,
        base >> 10,
        idle >> 10,
        (idle - base) / n >> 10,
        held >> 10,
        (held - base) / n >> 10,
        budget >> 10,
        peak >> 10,
        brk() >> 10
    );
    // 8 MiB of the region left at the worst
    assert!(brk() + (8 << 20) <= cap(), "the region used {} KiB of {} KiB", brk() >> 10, cap() >> 10);
    [base >> 10, idle >> 10, held >> 10, peak >> 10, brk() >> 10]
}

/// Stage B4 at the entry's width: 500 clients at once on the 512 sockets of `Config::new` (the
/// image's default, `SPARK_EDGE_SOCKETS`), in the PD's heap for them (168 MiB).
#[test]
fn five_hundred_clients_at_once_on_512_sockets_within_the_heap() {
    assert_eq!(cfg().sockets, 512);
    assert_eq!(spark_edge_core::edge::heap_for(512), 168 << 20);
    the_entry_full(512, 500);
}

/// The control: the edge as it was, 256 sockets, 250 clients — the same worst case, the half of it
/// (what 512 sockets add to the heap: this against the test above), in the heap the rule gives
/// them (132 MiB; the PD had 128).
#[test]
fn two_hundred_fifty_clients_on_256_sockets_within_the_heap() {
    assert_eq!(spark_edge_core::edge::heap_for(256), 132 << 20);
    the_entry_full(256, 250);
}

/// What the edge had before: 500 clients at once do not fit 256 sockets — 256 get in, the SYNs of
/// the rest are dropped (they try again and wait), none is answered until a socket is free.
#[test]
fn five_hundred_clients_do_not_fit_256_sockets_at_once() {
    let mut c = cfg();
    c.set_sockets(256);
    (c.handshake_ms, c.head_ms, c.idle_ms) = (3_600_000, 3_600_000, 3_600_000);
    let (mut w, _cells) = world(CAP, c);
    let mut open = Vec::new();
    while open.len() < 500 {
        for _ in 0..10 {
            let k = open.len();
            open.push(w.tls_client("comp.spark.test", vec![get("comp.spark.test", &format!("/c/{k}"))]));
        }
        w.step();
    }
    for _ in 0..5_000 {
        w.step();
    }
    let served = open.iter().filter(|&&i| done(&w, i, 1)).count();
    let st = w.edge.stats;
    assert!(served == 256 && st.active == 256 && st.accepted == 256 && st.syn_dropped + st.ip_refused > 0, "served {served}: {st:?}");
}

// ---- streams (answers of unknown length, `spark_bmsg::PART_OPEN`) ----

/// A client's answer of unknown length: its head, its body (chunks read back), whether the last
/// chunk came.
fn open_body(w: &World, i: usize) -> (String, Vec<u8>, bool) {
    let got = &w.clients[i].tls.as_ref().unwrap().plain_in;
    let at = got.windows(4).position(|x| x == b"\r\n\r\n").map_or(got.len(), |p| p + 4);
    let head = String::from_utf8_lossy(&got[..at]).into_owned();
    let mut out = Vec::new();
    let (_, st) = http::Chunked::new(64 << 20).feed(&got[at..], &mut out, usize::MAX);
    assert!(!matches!(st, http::Chunk::Bad(_)), "{st:?}: {:?}", String::from_utf8_lossy(got));
    (head, out, st == http::Chunk::Done)
}

fn has(w: &World, i: usize, what: &str) -> bool {
    w.clients[i].tls.as_ref().unwrap().plain_in.windows(what.len()).any(|x| x == what.as_bytes())
}

/// What the edge may hold of one stream not yet written to its client: what it asks for at most
/// ([`OPEN_AHEAD`]), a part on its way, and the chunks' framing and a TLS record's overhead.
const OPEN_BOUND: usize = spark_edge_core::cells::OPEN_AHEAD + spark_bmsg::OPEN_PART_MAX + 4096;

/// A stream reaches its client as it comes — events spread in time, chunked, no length, the app's
/// own framing fields dropped — and ends with its last chunk; the connection takes its next
/// request. Three at once.
#[test]
fn a_stream_reaches_its_client_as_it_comes_chunked_and_ends_cleanly() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 10_000;
    let path = "/sse/10/200/100/ok";
    let cs: Vec<usize> = (0..3).map(|_| w.tls_client("sse.spark.test", vec![get("sse.spark.test", path), get("mod.spark.test", "/after")])).collect();
    let first = std::cell::Cell::new(None);
    w.run_until(20_000, |w| {
        if first.get().is_none() && has(w, cs[0], "data: 00000") {
            first.set(Some(w.t_us));
        }
        has(w, cs[0], "data: 00009")
    });
    let spread_ms = (w.t_us - first.get().unwrap()) / 1000;
    assert!(spread_ms >= 1_500, "the events came {spread_ms} ms apart, first to last");
    w.run_until(20_000, |w| cs.iter().all(|&i| has(w, i, "body=0")));
    for &i in &cs {
        let (head, _, _) = open_body(&w, i);
        let h = head.to_ascii_lowercase();
        assert!(h.starts_with("http/1.1 200 ok\r\n"), "{head}");
        assert!(h.contains("\r\ntransfer-encoding: chunked\r\n") && h.contains("\r\ncontent-type: text/event-stream\r\n") && h.contains("\r\ncache-control: no-cache\r\n") && h.contains("\r\nconnection: keep-alive\r\n"), "{head}");
        assert!(!h.contains("content-length"), "{head}");
        let t = w.text(i);
        let at = t.find("0\r\n\r\nHTTP/1.1 200 ").expect("the last chunk, then the next answer");
        let (_, body, whole) = {
            let got = &w.clients[i].tls.as_ref().unwrap().plain_in[..at + 5];
            let p = got.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
            let mut out = Vec::new();
            let (_, st) = http::Chunked::new(1 << 20).feed(&got[p..], &mut out, usize::MAX);
            ((), out, st == http::Chunk::Done)
        };
        assert!(whole && body == events(10, 100), "{t}");
        assert!(t.contains("module GET https://mod.spark.test/after"), "{t}");
    }
    let s = stats(&cells);
    assert_eq!((s.open, s.bad_msgs, s.cut, s.from_cells), (3, 0, 0, 6));
    assert_eq!((w.edge.stats.opened, w.edge.stats.open_ended, w.edge.stats.open_short), (3, 3, 0));
    assert_eq!(cells.borrow().mgr.open_words, (0, 3, 0));
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// A source that breaks off mid-stream: its client has the head (200) and every event that came,
/// then the connection's end with no last chunk — not a reset, so nothing that came is lost.
#[test]
fn a_stream_that_breaks_off_ends_its_connection_without_the_last_chunk() {
    let (mut w, cells) = world(CAP, cfg());
    let c = w.tls_client("sse.spark.test", vec![get("sse.spark.test", "/sse/2/100/40/broke")]);
    w.run_until(20_000, |w| w.edge.stats.open_short == 1 && w.edge.out_backlog() == 0 && w.clients[c].tls.as_ref().unwrap().peer_closed);
    let (head, body, whole) = open_body(&w, c);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("transfer-encoding: chunked"), "{head}");
    assert!(body == events(2, 40) && !whole, "{}", w.text(c));
    let s = stats(&cells);
    assert_eq!((s.open, s.bad_msgs, s.cut), (1, 0, 0));
    assert_eq!(w.edge.stats.cut, 0, "closed, not cut");
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// A client that stops reading a stream that comes faster than it reads: the edge holds at most
/// [`OPEN_BOUND`] of it, the rest waits in the manager's window and at the source (here: the
/// fake's 256 KiB, then nothing more is made); once the client reads again, all of it comes intact.
#[test]
fn a_client_that_stops_reading_a_stream_holds_a_bounded_backlog_on_the_edge() {
    let (mut w, cells) = world(CAP, cfg());
    w.rtt_us = 10_000;
    let (n, size) = (512, 4096); // 2 MiB as fast as it is taken
    let c = w.tls_client("sse.spark.test", vec![get("sse.spark.test", &format!("/sse/{n}/0/{size}/ok"))]);
    w.run_until(20_000, |w| has(w, c, "data: 00000"));
    w.clients[c].paused = true;
    let base = heap().0;
    let most = std::cell::Cell::new((0usize, 0usize));
    for _ in 0..3_000 {
        w.step();
        let (b, h) = most.get();
        most.set((b.max(w.edge.out_backlog()), h.max(heap().0.saturating_sub(base))));
    }
    let (backlog, grew) = most.get();
    let s = stats(&cells);
    let sent = cells.borrow().mgr.opens.values().next().unwrap().sent;
    eprintln!("a paused stream: edge backlog at most {} KiB (link's open_peak {} KiB), heap grew {} KiB; the manager handed over {} KiB of {} KiB", backlog >> 10, s.open_peak >> 10, grew >> 10, sent >> 10, (n * size) >> 10);
    assert!(s.open_peak <= OPEN_BOUND && backlog <= OPEN_BOUND, "{} {}", s.open_peak, backlog);
    assert!(grew <= OPEN_BOUND, "the edge's heap grew {grew} bytes");
    assert!(sent < (n * size) / 2, "the source was held back: {sent} handed over");
    w.clients[c].paused = false;
    w.run_until(120_000, |w| open_body(w, c).2);
    let (_, body, _) = open_body(&w, c);
    assert!(body == events(n, size), "all of it came intact");
    assert_eq!((stats(&cells).bad_msgs, stats(&cells).cut, w.edge.stats.open_ended), (0, 0, 1));
}

/// A client that never reads its stream again is dropped (idle_ms) and the manager is told to
/// stop (the real one cancels the fetch); nothing of it stays on the edge.
#[test]
fn a_client_that_never_reads_its_stream_is_dropped_and_the_manager_stops() {
    let mut c = cfg();
    c.idle_ms = 2_000;
    let (mut w, cells) = world(CAP, c);
    w.rtt_us = 10_000;
    let i = w.tls_client("sse.spark.test", vec![get("sse.spark.test", "/sse/100000/0/4096/ok")]);
    w.run_until(20_000, |w| has(w, i, "data: 00000"));
    w.clients[i].paused = true;
    w.run_until(30_000, |w| w.edge.stats.stalled == 1 && cells.borrow().mgr.open_words.0 == 1);
    w.run_until(5_000, |w| w.edge.out_backlog() == 0 && cells.borrow().link.in_flight() == 0);
    assert!(cells.borrow().mgr.opens.is_empty());
    assert_eq!(stats(&cells).bad_msgs, 0);
}

/// A stream quiet for longer than idle_ms (a model thinking) is not dropped for it.
#[test]
fn a_quiet_stream_outlives_idle_ms() {
    let mut c = cfg();
    c.idle_ms = 1_000;
    let (mut w, cells) = world(CAP, c);
    let i = w.tls_client("sse.spark.test", vec![get("sse.spark.test", "/sse/3/2500/20/ok")]);
    w.run_until(20_000, |w| open_body(w, i).2);
    assert!(open_body(&w, i).1 == events(3, 20));
    assert_eq!((w.edge.stats.stalled, w.edge.stats.open_ended, stats(&cells).cut), (0, 1, 0));
}

/// HTTP/1.0 has no chunks: the body as it is, its end the connection's.
#[test]
fn a_stream_to_http_1_0_ends_with_its_connection() {
    let (mut w, _cells) = world(CAP, cfg());
    let i = w.tls_client("sse.spark.test", vec![b"GET /sse/3/50/30/ok HTTP/1.0\r\nHost: sse.spark.test\r\n\r\n".to_vec()]);
    w.run_until(20_000, |w| w.edge.stats.open_ended == 1 && w.clients[i].tls.as_ref().unwrap().peer_closed);
    let got = w.clients[i].tls.as_ref().unwrap().plain_in.clone();
    let p = got.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&got[..p]).to_ascii_lowercase();
    assert!(head.contains("connection: close") && !head.contains("transfer-encoding") && !head.contains("content-length"), "{head}");
    assert!(got[p..] == events(3, 30)[..]);
}

/// HEAD: the head only, and the manager is told the body is not wanted.
#[test]
fn a_stream_to_head_is_its_head_only() {
    let (mut w, cells) = world(CAP, cfg());
    let i = w.tls_client("sse.spark.test", vec![b"HEAD /sse/3/50/30/ok HTTP/1.1\r\nHost: sse.spark.test\r\n\r\n".to_vec()]);
    w.run_until(20_000, |_| cells.borrow().mgr.open_words.0 == 1);
    w.run_until(1_000, |w| has(w, i, "\r\n\r\n"));
    let t = w.text(i);
    assert!(t.starts_with("HTTP/1.1 200 OK\r\n") && t.ends_with("\r\n\r\n") && !t.to_ascii_lowercase().contains("transfer-encoding"), "{t}");
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// A part nobody asked for (another offset) cuts the stream's client off and stops the manager.
#[test]
fn a_part_not_asked_for_cuts_the_stream() {
    let (mut w, cells) = world(CAP, cfg());
    let i = w.tls_client("sse.spark.test", vec![get("sse.spark.test", "/sse/3/50/30/rogue")]);
    w.run_until(20_000, |_| stats(&cells).cut == 1 && cells.borrow().mgr.open_words.0 == 1);
    let s = stats(&cells);
    assert_eq!((s.bad_msgs, s.open), (1, 1));
    assert!(!open_body(&w, i).2);
    w.run_until(5_000, |_| cells.borrow().link.in_flight() == 0);
}

/// The public demo's entry (docs/DEMO_NODE.md §1): runs go to their runner and come back as the
/// visitor's JSON; limits, the journal and the admin token are the edge's own.
#[test]
fn the_demo_entry() {
    use sha2::Digest;
    let (mut w, cells) = world(CAP, cfg());
    let token = "c0ffee";
    let lim = spark_edge_core::demo::Limits { per_minute: 3, ..Default::default() };
    cells.borrow_mut().link.demo = Some(spark_edge_core::demo::Demo::new(lim, Some(sha2::Sha256::digest(token.as_bytes()).into())));
    let run = |code: &str, lang: &str| run_req(&[], code, lang);
    // (the test certificate is for *.spark.test: the client names one, the Host header is the domain)
    let a = w.tls_client("x.spark.test", vec![run("print(\"hi\")\n", "js"), run("while 1: pass", "python"), run("x", "go"), run("y", "js")]);
    w.run_until(20_000, |w| done(w, a, 4));
    let t = w.text(a);
    let parts: Vec<&str> = t.split("HTTP/1.1 ").skip(1).collect();
    assert_eq!(parts.len(), 4, "{t}");
    let json = |p: &str| -> serde_json::Value { serde_json::from_str(p.split_once("\r\n\r\n").unwrap().1).unwrap() };
    // ran: the runner's output as is, its number, the timings
    assert!(parts[0].starts_with("200 OK\r\n") && parts[0].contains("Server-Timing: edge;dur="), "{}", parts[0]);
    let v = json(parts[0]);
    assert_eq!((v["status"].as_str(), v["lang"].as_str(), v["output"]["stdout"].as_str()), (Some("ok"), Some("js"), Some("print(\"hi\")\n")));
    assert_eq!(v["output"]["result"], v["run"]);
    assert_eq!(v["trace"]["runner"]["exec"], 9);
    // stopped by the cell's limit: no output, the journal has it
    let v = json(parts[1]);
    assert_eq!((v["status"].as_str(), v["error"].as_str()), (Some("limit"), Some("cpu_limit")));
    assert!(parts[2].starts_with("400 Bad Request\r\n") && json(parts[2])["error"] == "unknown_lang", "{}", parts[2]);
    // the 4th try in a minute from the address
    assert!(parts[3].starts_with("429 ") && json(parts[3])["error"] == "rate_minute", "{}", parts[3]);
    assert_eq!(cells.borrow().mgr.seen, ["run-js", "run-python"]);
    // the admin: the journal with the right token, 404 without
    let admin = |tok: &str| format!("GET /admin/abuse HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer {tok}\r\n\r\n").into_bytes();
    let b = w.tls_client("x.spark.test", vec![admin(token), admin("nope"), get("spark.test", "/"), get("spark.test", "/wall/px?x=1")]);
    w.run_until(20_000, |w| done(w, b, 4));
    let t = w.text(b);
    let parts: Vec<&str> = t.split("HTTP/1.1 ").skip(1).collect();
    let v = json(parts[0]);
    let limits: Vec<&str> = v["entries"].as_array().unwrap().iter().map(|e| e["limit"].as_str().unwrap()).collect();
    assert_eq!(limits, ["cpu_limit", "rate_minute"], "{v}");
    assert_eq!(v["entries"][0]["code_bytes"], 13);
    assert!(parts[1].starts_with("404 "), "{}", parts[1]);
    // the rest of the domain: www and wall
    assert!(parts[2].contains("module GET https://www.spark.test/ "), "{}", parts[2]);
    assert!(parts[3].contains("module GET https://wall.spark.test/wall/px?x=1 "), "{}", parts[3]);
    // no direct addresses on the demo node
    let c = w.tls_client("www.spark.test", vec![get("run-js.spark.test", "/"), get("wall.spark.test", "/")]);
    w.run_until(20_000, |w| done(w, c, 2));
    assert_eq!(w.text(c).matches("HTTP/1.1 404 Not Found").count(), 2, "{}", w.text(c));
    assert_eq!(cells.borrow().link.in_flight(), 0);
}

/// `POST /run` of `code` in `lang` as the demo's page sends it (JSON), with `extra` header lines.
fn run_req(extra: &[&str], code: &str, lang: &str) -> Vec<u8> {
    let body = serde_json::json!({"lang": lang, "code": code}).to_string();
    let mut r = format!("POST /run HTTP/1.1\r\nHost: spark.test\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\n\r\n", extra.iter().map(|l| format!("{l}\r\n")).collect::<String>(), body.len()).into_bytes();
    r.extend_from_slice(body.as_bytes());
    r
}

/// A demo world: the entry on, `per_minute` runs a minute from the address, `day_cap` a day.
fn demo_world(per_minute: u32, day_cap: u32) -> (World, Rc<RefCell<Cells>>) {
    use sha2::Digest;
    let (w, cells) = world(CAP, cfg());
    let lim = spark_edge_core::demo::Limits { per_minute, day_cap, ..Default::default() };
    cells.borrow_mut().link.demo = Some(spark_edge_core::demo::Demo::new(lim, Some(sha2::Sha256::digest(b"c0ffee").into())));
    (w, cells)
}

/// The answers a client got: (status, body as JSON or null).
fn statuses(w: &World, i: usize) -> Vec<(u16, serde_json::Value)> {
    w.text(i).split("HTTP/1.1 ").skip(1).map(|p| (p[..3].parse().unwrap(), p.split_once("\r\n\r\n").and_then(|(_, b)| serde_json::from_str(b).ok()).unwrap_or(serde_json::Value::Null))).collect()
}

/// Audit 4.12 P0-4: requests that run nothing (GET /run, a bad admin token) do not spend the
/// node's day — a run after them still goes.
#[test]
fn audit_p0_4_requests_that_run_nothing_do_not_spend_the_day() {
    let (mut w, _cells) = demo_world(100, 3);
    let bad_admin = format!("GET /admin/x HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer nope\r\n\r\n").into_bytes();
    let a = w.tls_client("x.spark.test", vec![get("spark.test", "/run"), get("spark.test", "/run"), bad_admin.clone(), bad_admin, run_req(&[], "1", "js")]);
    w.run_until(20_000, |w| done(w, a, 5));
    let st = statuses(&w, a);
    assert_eq!(st.iter().map(|s| s.0).collect::<Vec<_>>(), [400, 400, 404, 404, 200], "{}", w.text(a));
    assert_eq!(st[4].1["status"], "ok");
}

/// Audit 4.12 P0-2: a run of more than 16 KiB whose body comes after its head is run (it got
/// 404); a body over the bound of `www` is refused by its head, before it is read.
#[test]
fn audit_p0_2_bodies_by_the_entrys_own_bounds() {
    let (mut w, cells) = demo_world(100, 1000);
    let code = "x".repeat(20_000);
    let a = w.tls_client("x.spark.test", vec![run_req(&[], &code, "js")]);
    // www: a head of 10 MiB and the first bytes of it, the rest never sent
    let big = b"POST / HTTP/1.1\r\nHost: www.spark.test\r\nContent-Length: 10485760\r\n\r\n".iter().copied().chain(std::iter::repeat(b'z').take(20_000)).collect();
    let b = w.tls_client("www.spark.test", vec![big]);
    w.run_until(20_000, |w| done(w, a, 1) && done(w, b, 1));
    let st = statuses(&w, a);
    assert_eq!(st[0].0, 200, "{}", &w.text(a)[..200.min(w.text(a).len())]);
    assert_eq!(st[0].1["output"]["stdout"].as_str().map(str::len), Some(20_000));
    assert!(w.text(b).starts_with("HTTP/1.1 413 "), "{}", w.text(b));
    assert!(!cells.borrow().mgr.seen.iter().any(|s| s == "www"), "{:?}", cells.borrow().mgr.seen);
}

/// Runner response isolation: the runner's answer is the entry's to give — never one in parts as the guest
/// wrote it, never past the bound, never with the platform's word from the app.
#[test]
fn audit_runner_answers_are_the_entrys() {
    let (mut w, _cells) = demo_world(100, 1000);
    let a = w.tls_client("x.spark.test", vec![run_req(&[], "BIG:", "js"), run_req(&[], "MID:", "js"), run_req(&[], "FORGE", "js")]);
    w.run_until(30_000, |w| done(w, a, 3));
    let t = w.text(a);
    assert!(!t.contains("<script>"), "the guest's page went out: {}", &t[..300.min(t.len())]);
    let st = statuses(&w, a);
    assert_eq!((st[0].0, st[0].1["error"].as_str()), (502, Some("runner_failed")), "{}", &t[..300.min(t.len())]);
    assert_eq!((st[1].0, st[1].1["error"].as_str()), (502, Some("runner_failed")));
    assert_eq!((st[2].0, st[2].1["status"].as_str()), (200, Some("ok")), "the app named the platform's stop: {}", st[2].1);
    let admin = format!("GET /admin/abuse HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer c0ffee\r\n\r\n").into_bytes();
    let b = w.tls_client("x.spark.test", vec![admin]);
    w.run_until(20_000, |w| done(w, b, 1));
    assert_eq!(statuses(&w, b)[0].1["entries"].as_array().map(Vec::len), Some(0), "{}", w.text(b));
}

/// Cross-site protection: `POST /run` from another site's page or as a form is refused; from the
/// demo's own page and from curl it runs.
#[test]
fn audit_runs_only_from_the_demos_own_pages() {
    let (mut w, _cells) = demo_world(100, 1000);
    let form = b"POST /run HTTP/1.1\r\nHost: spark.test\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n\r\n{\"lang\":\"js\",\"code\":\"1\"}  ".to_vec();
    let a = w.tls_client("x.spark.test", vec![
        run_req(&["Origin: https://evil.example"], "1", "js"),
        run_req(&["Sec-Fetch-Site: cross-site"], "1", "js"),
        form,
        run_req(&["Origin: https://spark.test", "Sec-Fetch-Site: same-origin"], "1", "js"),
        run_req(&["Origin: https://www.spark.test"], "1", "js"),
        run_req(&[], "1", "js"),
    ]);
    w.run_until(20_000, |w| done(w, a, 6));
    assert_eq!(statuses(&w, a).iter().map(|s| s.0).collect::<Vec<_>>(), [403, 403, 415, 200, 200, 200], "{}", w.text(a));
}

/// Audit 4.12 P0-3: runs on their way at once are bounded (the pool's room for www and wall):
/// one address has one, the second waits as busy.
#[test]
fn audit_p0_3_one_run_on_its_way_an_address() {
    let (mut w, cells) = demo_world(100, 1000);
    cells.borrow_mut().mgr.delay = 200;
    let a = w.tls_client("x.spark.test", vec![run_req(&[], "1", "js")]);
    let b = w.tls_client("x.spark.test", vec![run_req(&[], "2", "js")]);
    w.run_until(30_000, |w| done(w, a, 1) && done(w, b, 1));
    let mut st: Vec<u16> = [a, b].iter().map(|&i| statuses(&w, i)[0].0).collect();
    st.sort();
    assert_eq!(st, [200, 503], "{} / {}", w.text(a), w.text(b));
}

/// Audit 4.12 P1-5: pages and wall reads have a rate by address too.
#[test]
fn audit_p1_5_pages_have_a_rate_by_address() {
    let (mut w, cells) = demo_world(100, 1000);
    let reqs: Vec<Vec<u8>> = (0..300).map(|i| get("spark.test", if i % 2 == 0 { "/" } else { "/wall/api/state" })).collect();
    let a = w.tls_client("x.spark.test", reqs);
    w.run_until(60_000, |w| done(w, a, 300));
    let st = statuses(&w, a);
    let n429 = st.iter().filter(|s| s.0 == 429).count();
    assert!((50..=70).contains(&n429), "429s: {n429}");
    assert_eq!(st[299].1["error"], "rate_pages");
    assert_eq!(cells.borrow().mgr.seen.len(), 300 - n429);
}

/// Audit 4.12 P1-5: the admin freezes the wall (every write refused) and clears it (the wall app
/// gets the entry's own word for it).
#[test]
fn audit_p1_5_the_admin_freezes_and_clears_the_wall() {
    let (mut w, cells) = demo_world(100, 1000);
    let adm = |p: &str| format!("POST {p} HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer c0ffee\r\nContent-Length: 0\r\n\r\n").into_bytes();
    let px = post_json("spark.test", "/wall/api/px", b"{\"x\":1,\"y\":2,\"c\":3}", "");
    let a = w.tls_client("x.spark.test", vec![adm("/admin/wall/freeze"), px.clone(), adm("/admin/wall/unfreeze"), px, adm("/admin/wall/clear")]);
    w.run_until(20_000, |w| done(w, a, 5));
    let st = statuses(&w, a);
    assert_eq!(st.iter().map(|s| s.0).collect::<Vec<_>>(), [200, 403, 200, 200, 200], "{}", w.text(a));
    assert_eq!(st[1].1["error"], "wall_frozen");
    assert!(w.text(a).contains("module POST https://wall.spark.test/wall/api/admin/clear "), "{}", w.text(a));
    assert_eq!(cells.borrow().mgr.seen.iter().filter(|s| *s == "wall").count(), 2);
}

/// Cutover review 4.12 P0-2: `POST /admin/maintenance` with the admin token sets the flag the PD puts in its diag
/// page; without the token, with a wrong one, or as a GET it is a 404 like any unknown address and sets nothing.
#[test]
fn cutover_p0_2_maintenance_needs_the_admin_token() {
    let (mut w, cells) = demo_world(100, 1000);
    let req = |m: &str, p: &str, auth: &str| format!("{m} {p} HTTP/1.1\r\nHost: spark.test\r\n{auth}Content-Length: 0\r\n\r\n").into_bytes();
    let a = w.tls_client("x.spark.test", vec![
        req("POST", "/admin/maintenance", ""),
        req("POST", "/admin/maintenance", "Authorization: Bearer c0ffef\r\n"),
        req("GET", "/admin/maintenance", "Authorization: Bearer c0ffee\r\n"),
    ]);
    w.run_until(20_000, |w| done(w, a, 3));
    assert_eq!(statuses(&w, a).iter().map(|s| s.0).collect::<Vec<_>>(), [404, 404, 404], "{}", w.text(a));
    assert!(!cells.borrow().link.demo.as_ref().unwrap().maintenance);
    let b = w.tls_client("x.spark.test", vec![req("POST", "/admin/maintenance", "Authorization: Bearer c0ffee\r\n")]);
    w.run_until(20_000, |w| done(w, b, 1));
    let st = statuses(&w, b);
    assert_eq!(st[0].0, 200, "{}", w.text(b));
    assert_eq!(st[0].1["maintenance"], true);
    assert!(cells.borrow().link.demo.as_ref().unwrap().maintenance);
    assert!(cells.borrow().mgr.seen.is_empty(), "nothing went to an app");
}

/// An abuse review: a chunked `POST /run` whose first chunk passes BODY_FREE was checked once and then read on up
/// to the edge's 10 MiB at the slowest rate, holding big-body room (two addresses took all of it). The demo's entry
/// refuses a chunked body past BODY_FREE at once (411); a chunked one under it and Content-Length bodies run as before.
#[test]
fn abuse3_4_1_a_chunked_run_past_body_free_is_refused_at_once() {
    let (mut w, cells) = demo_world(100, 1000);
    let mut big = b"POST /run HTTP/1.1\r\nHost: spark.test\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4001\r\n".to_vec();
    big.extend(std::iter::repeat(b' ').take(0x4001));
    big.extend_from_slice(b"\r\n"); // the rest never comes
    let a = w.tls_client("x.spark.test", vec![big]);
    let small_body = serde_json::json!({"lang": "js", "code": "return 1"}).to_string();
    let small = format!("POST /run HTTP/1.1\r\nHost: spark.test\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{small_body}\r\n0\r\n\r\n", small_body.len()).into_bytes();
    let b = w.tls_client("x.spark.test", vec![small, run_req(&[], &"x".repeat(20_000), "js")]);
    w.run_until(20_000, |w| done(w, a, 1) && done(w, b, 2));
    assert!(w.text(a).starts_with("HTTP/1.1 411 "), "{}", &w.text(a)[..200.min(w.text(a).len())]);
    let st = statuses(&w, b);
    assert_eq!((st[0].0, st[1].0), (200, 200), "{}", &w.text(b)[..300.min(w.text(b).len())]);
    assert_eq!(cells.borrow().mgr.seen.iter().filter(|s| s.starts_with("run-")).count(), 2, "{:?}", cells.borrow().mgr.seen);
}

/// /draw/ «Draw together»: a shared app as the wall, without a copy of its code — its own app
/// `draw`, the writer's keyed id the visitor cannot set, its own body bound (64 KiB, over the pages' 16), the admin's
/// freeze of all its writes (the wall's stay open), and the admin's words for one room passed to the app.
#[test]
fn draw_is_a_shared_app_like_the_wall() {
    let (mut w, cells) = demo_world(100, 1000);
    let adm = |p: &str| format!("POST {p} HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer c0ffee\r\nContent-Length: 0\r\n\r\n").into_bytes();
    let stroke = |b: &[u8]| post_json("spark.test", "/draw/api/strokes?room=abcd2345", b, "");
    let mut forged = b"POST /draw/api/strokes?room=abcd2345 HTTP/1.1\r\nHost: spark.test\r\nContent-Type: application/json\r\nX-Demo-Client: forged\r\nX-Demo-Admin: clear\r\nContent-Length: 2\r\n\r\n{}".to_vec();
    forged.shrink_to_fit();
    let a = w.tls_client("x.spark.test", vec![
        get("spark.test", "/draw/"),
        forged,
        stroke(&vec![b' '; 12 << 10]),
        adm("/admin/draw/freeze"),
        stroke(b"{}"),
        get("spark.test", "/draw/api/strokes?room=abcd2345&since=0"),
        post_json("spark.test", "/wall/api/px", b"{\"x\":1,\"y\":2,\"c\":3}", ""),
        adm("/admin/draw/unfreeze"),
        stroke(b"{}"),
        adm("/admin/draw/clear?room=abcd2345"),
        adm("/admin/draw/freeze?room=abcd2345"),
    ]);
    w.run_until(30_000, |w| done(w, a, 11));
    let st = statuses(&w, a);
    let t = w.text(a);
    assert_eq!(st.iter().map(|s| s.0).collect::<Vec<_>>(), [200, 200, 200, 200, 403, 200, 200, 200, 200, 200, 200], "{t}");
    assert_eq!(st[4].1["error"], "draw_frozen");
    assert_eq!(st[3].1["frozen"], true);
    assert!(t.contains("module GET https://draw.spark.test/draw/ "), "{t}");
    // the writer's id is the entry's (32 hex digits), the visitor's x-demo-* never reach the app
    let w1 = t.split("HTTP/1.1 ").nth(2).unwrap();
    assert!(!w1.contains("forged") && !w1.contains("x-demo-admin"), "{w1}");
    let id = w1.split("x-demo-client=").nth(1).expect("no writer id").get(..32).unwrap();
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
    // reads carry no writer id; the wall's writes do, and stay open while the board is frozen
    assert!(!t.split("HTTP/1.1 ").nth(6).unwrap().contains("x-demo-client"), "{t}");
    assert!(t.contains("module POST https://wall.spark.test/wall/api/px x-test=42 body=19 x-demo-client="), "{t}");
    assert!(t.contains("module POST https://draw.spark.test/draw/api/admin/clear?room=abcd2345 x-test=- body=0 x-demo-admin=clear"), "{t}");
    assert!(t.contains("module POST https://draw.spark.test/draw/api/admin/freeze?room=abcd2345 x-test=- body=0 x-demo-admin=freeze"), "{t}");
    assert_eq!(cells.borrow().mgr.seen.iter().filter(|s| *s == "draw").count(), 7, "{:?}", cells.borrow().mgr.seen);
    // over its own bound: refused by the head, before the body is read
    let b = w.tls_client("x.spark.test", vec![stroke(&vec![b' '; 17 << 10])]);
    w.run_until(20_000, |w| done(w, b, 1));
    assert!(w.text(b).starts_with("HTTP/1.1 413 "), "{}", &w.text(b)[..200.min(w.text(b).len())]);
}

/// REVIEW-DRAW-ABUSE §1.1–1.4 at the entry: the board's limits as the review's table (a batch of 16 KB, 120 a
/// minute and 3000 a day an address, 500 a minute the node); its writes JSON from the demo's own pages only (415,
/// 403 before the app); its reads under a ceiling of the node's own, so a storm of polls cannot take the
/// single core from `/run` and `www`; the operator's buttons for one board (pin, unpin, stats) reach the app.
#[test]
fn draw_p0_limits_writes_from_its_page_reads_under_a_ceiling() {
    let d = spark_edge_core::demo::Limits::default().draw;
    assert_eq!((d.body_max, d.per_minute, d.per_day, d.node_per_minute), (16 << 10, 120, 3000, 500));
    assert!(d.reads_node_per_minute > 0, "no ceiling on the board's reads");
    let (mut w, cells) = demo_world(100, 1000);
    cells.borrow_mut().link.demo.as_mut().unwrap().lim.draw.reads_node_per_minute = 3;
    let adm = |p: &str| format!("POST {p} HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer c0ffee\r\nContent-Length: 0\r\n\r\n").into_bytes();
    let path = "/draw/api/strokes?room=abcd2345abcd2345";
    let poll = || get("spark.test", "/draw/api/state?room=abcd2345abcd2345&since=0");
    let a = w.tls_client("x.spark.test", vec![
        post("spark.test", path, b"{}"),                                                         // no content type: 415
        post_json("spark.test", path, b"{}", "Sec-Fetch-Site: cross-site\r\n"),                 // another site: 403
        format!("POST {path} HTTP/1.1\r\nHost: spark.test\r\nContent-Type: application/json\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes(),
        format!("POST {path} HTTP/1.1\r\nHost: spark.test\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes(),
        post_json("spark.test", path, b"{}", ""),                                                 // the page: 200
        poll(), poll(), poll(),                                                                   // 3 reads a minute on the node
        poll(),                                                                                   // the 4th: 429
        get("spark.test", "/"),                                                                   // www goes on
        get("spark.test", "/wall/api/state"),                                                     // the wall's reads too
        adm("/admin/draw/pin?room=abcd2345abcd2345"),
        adm("/admin/draw/stats"),
    ]);
    w.run_until(30_000, |w| done(w, a, 13));
    let st = statuses(&w, a);
    let t = w.text(a);
    assert_eq!(st.iter().map(|s| s.0).collect::<Vec<_>>(), [415, 403, 403, 415, 200, 200, 200, 200, 429, 200, 200, 200, 200], "{t}");
    assert_eq!(st[1].1["error"], "cross_site");
    assert_eq!(st[8].1["error"], "draw_reads_node");
    assert!(t.contains("module POST https://draw.spark.test/draw/api/admin/pin?room=abcd2345abcd2345 x-test=- body=0 x-demo-admin=pin"), "{t}");
    assert!(t.contains("module POST https://draw.spark.test/draw/api/admin/stats x-test=- body=0 x-demo-admin=stats"), "{t}");
    // the refused writes never reached the app: the one write, 3 reads and the two buttons did
    assert_eq!(cells.borrow().mgr.seen.iter().filter(|s| *s == "draw").count(), 6, "{:?}", cells.borrow().mgr.seen);
}
